#!/usr/bin/env python3
"""Rolling upgrade, rolling rollback, package config, and MinIO adoption verifier (UPG-501..UPG-504).

Covers mixed-version rolling upgrade availability (#6747, #5922), rolling rollback
read/write parity (#8003), package config/UID preservation (#9466, #8992), and
raw MinIO data-dir + permanent IAM entity adoption (#7014, #6295).

Standard library only. Supports pluggable node/package/adoption controllers so the
same oracles run both against live clusters and deterministic local stubs.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    SigV4Client,
    deterministic_bytes,
    require_status,
    run_case_suite,
    sha256_hex,
    unique_bucket,
)


class ClusterNodeController(Protocol):
    """Abstract controller for rolling per-node binary switch and health checks."""

    def node_endpoints(self) -> list[str]: ...

    def switch_node_version(self, node_index: int, target_version: str) -> dict[str, Any]:
        """Stop node, switch binary to target_version, restart, and return {version, binary_sha256, ready}."""
        ...

    def check_node_ready(self, endpoint: str) -> tuple[int, str]: ...


class PackageAdoptionController(Protocol):
    """Abstract controller for package upgrade config preservation and MinIO adoption probes."""

    def upgrade_package_preserve_env(
        self, env_path: str, custom_entries: Mapping[str, str], non_root_uid: int
    ) -> dict[str, Any]: ...

    def adopt_minio_data_dir(self, fixture: Mapping[str, Any]) -> dict[str, Any]: ...


@dataclass
class CommandNodeController:
    """Live cluster controller using operator-supplied shell command hooks."""

    endpoints: list[str]
    switch_cmd_template: str | None = None
    access_key: str = "rustfsadmin"
    secret_key: str = "rustfsadmin"
    region: str = "us-east-1"

    def node_endpoints(self) -> list[str]:
        return list(self.endpoints)

    def switch_node_version(self, node_index: int, target_version: str) -> dict[str, Any]:
        if not self.switch_cmd_template:
            raise CaseFailed("live rolling switch requires --switch-cmd template")
        ep = self.endpoints[node_index]
        cmd = self.switch_cmd_template.format(node_index=node_index, endpoint=ep, version=target_version)
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=180)
        if proc.returncode != 0:
            raise CaseFailed(f"switch_node_version failed on node {node_index} ({target_version}): {proc.stderr.strip()}")
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise CaseFailed(f"switch command did not return JSON metadata: {proc.stdout[:200]!r}") from exc

    def check_node_ready(self, endpoint: str) -> tuple[int, str]:
        client = SigV4Client(endpoint, self.access_key, self.secret_key, region=self.region, timeout=5.0)
        resp = client.request("GET", "/minio/health/ready", sign=False)
        return resp.status, resp.text()


@dataclass
class LocalFsPackageAdoptionController:
    """Default local verification controller for UPG-503 / UPG-504 using config/dir hooks or commands."""

    package_probe_cmd: str | None = None
    minio_adopt_cmd: str | None = None

    def upgrade_package_preserve_env(
        self, env_path: str, custom_entries: Mapping[str, str], non_root_uid: int
    ) -> dict[str, Any]:
        if not self.package_probe_cmd:
            raise CaseFailed("live UPG-503 requires --package-probe-cmd returning JSON evidence")
        proc = subprocess.run(
            self.package_probe_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=180,
            env={
                **os.environ,
                "RUSTFS_ENV_PATH": env_path,
                "RUSTFS_CUSTOM_ENV_JSON": json.dumps(dict(custom_entries)),
                "RUSTFS_NON_ROOT_UID": str(non_root_uid),
            },
        )
        if proc.returncode != 0:
            raise CaseFailed(f"package probe command failed: {proc.stderr.strip()}")
        return json.loads(proc.stdout)

    def adopt_minio_data_dir(self, fixture: Mapping[str, Any]) -> dict[str, Any]:
        if not self.minio_adopt_cmd:
            raise CaseFailed("live UPG-504 requires --minio-adopt-cmd returning JSON evidence")
        proc = subprocess.run(
            self.minio_adopt_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "MINIO_FIXTURE_JSON": json.dumps(dict(fixture))},
        )
        if proc.returncode != 0:
            raise CaseFailed(f"MinIO adoption command failed: {proc.stderr.strip()}")
        return json.loads(proc.stdout)


@dataclass
class RollingUpgradeContext:
    client: SigV4Client
    node_controller: ClusterNodeController
    package_controller: PackageAdoptionController
    old_version: str = "1.0.0-old"
    new_version: str = "1.0.0-new"
    expected_old_sha256: str = "a" * 64
    expected_new_sha256: str = "b" * 64
    probe_iterations_per_node: int = 8
    probe_interval_s: float = 0.01


def _verify_sha256_format(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise CaseFailed(f"{label}: invalid SHA-256 digest {value!r}")
    return value.lower()


def _run_mixed_version_probes(
    endpoints: Sequence[str],
    skip_index: int,
    access_key: str,
    secret_key: str,
    region: str,
    bucket: str,
    baseline: Mapping[str, bytes],
    *,
    iterations: int,
    interval_s: float,
    phase_tag: str,
) -> dict[str, Any]:
    """Drive continuous GET/PUT/DELETE probes across surviving nodes during a rolling step."""
    live_eps = [ep for idx, ep in enumerate(endpoints) if idx != skip_index] or list(endpoints)
    get_503_count = 0
    get_other_errors: list[str] = []
    put_errors: list[str] = []
    delete_errors: list[str] = []
    written_keys: dict[str, bytes] = {}
    gets_ok = 0
    puts_ok = 0
    deletes_ok = 0

    base_keys = sorted(baseline.keys())
    for i in range(max(1, iterations)):
        ep = live_eps[i % len(live_eps)]
        cli = SigV4Client(ep, access_key, secret_key, region=region, timeout=10.0)
        key = base_keys[i % len(base_keys)]
        resp = cli.request("GET", f"/{bucket}/{key}")
        if resp.status == 503:
            get_503_count += 1
        elif resp.status != 200:
            get_other_errors.append(f"GET {ep}/{bucket}/{key} -> HTTP {resp.status}")
        elif sha256_hex(resp.body) != sha256_hex(baseline[key]):
            raise CaseFailed(f"{phase_tag}: corrupted readback for {key} on {ep}")
        else:
            gets_ok += 1

        # Transient write + verify + delete during mixed-version window.
        temp_key = f"mixed-{phase_tag}-step{skip_index}-{i}.bin"
        payload = deterministic_bytes(temp_key, 256)
        put_r = cli.request("PUT", f"/{bucket}/{temp_key}", body=payload)
        if put_r.status == 200:
            puts_ok += 1
            if i % 2 == 0:
                del_r = cli.request("DELETE", f"/{bucket}/{temp_key}")
                if del_r.status in (200, 204):
                    deletes_ok += 1
                else:
                    delete_errors.append(f"DELETE {temp_key} -> HTTP {del_r.status}")
            else:
                written_keys[temp_key] = payload
        else:
            put_errors.append(f"PUT {temp_key} -> HTTP {put_r.status}")

        if interval_s > 0:
            time.sleep(interval_s)

    return {
        "gets_ok": gets_ok,
        "puts_ok": puts_ok,
        "deletes_ok": deletes_ok,
        "get_503_count": get_503_count,
        "get_other_errors": get_other_errors,
        "put_errors": put_errors,
        "delete_errors": delete_errors,
        "retained_writes": written_keys,
    }


def _execute_rolling_wave(
    ctx: RollingUpgradeContext,
    *,
    bucket: str,
    baseline: dict[str, bytes],
    target_version: str,
    expected_sha256: str,
    phase_tag: str,
) -> dict[str, Any]:
    endpoints = ctx.node_controller.node_endpoints()
    if len(endpoints) < 2:
        raise CaseFailed(f"{phase_tag}: rolling transition requires at least 2 nodes, got {len(endpoints)}")
    expected_norm = _verify_sha256_format(expected_sha256, f"{phase_tag} expected_sha256")
    per_node_evidence: list[dict[str, Any]] = []
    total_get_503 = 0
    total_gets_ok = 0

    for idx, ep in enumerate(endpoints):
        probe_out: dict[str, Any] = {}
        probe_exc: list[BaseException] = []

        def _probe_worker() -> None:
            try:
                probe_out.update(
                    _run_mixed_version_probes(
                        endpoints,
                        idx,
                        ctx.client.access_key,
                        ctx.client.secret_key,
                        ctx.client.region,
                        bucket,
                        baseline,
                        iterations=ctx.probe_iterations_per_node,
                        interval_s=ctx.probe_interval_s,
                        phase_tag=phase_tag,
                    )
                )
            except BaseException as exc:  # pragma: no cover - surfaced below
                probe_exc.append(exc)

        worker = threading.Thread(target=_probe_worker, daemon=True)
        worker.start()
        try:
            node_info = ctx.node_controller.switch_node_version(idx, target_version)
        finally:
            worker.join(timeout=60)

        if probe_exc:
            raise CaseFailed(f"{phase_tag} node {idx} probe failed: {probe_exc[0]}") from probe_exc[0]

        observed_sha = _verify_sha256_format(node_info.get("binary_sha256"), f"{phase_tag} node {idx} binary_sha256")
        if observed_sha != expected_norm:
            raise CaseFailed(
                f"{phase_tag} node {idx} binary SHA-256 mismatch: observed {observed_sha} != expected {expected_norm}"
            )
        if node_info.get("version") != target_version:
            raise CaseFailed(
                f"{phase_tag} node {idx} reported version {node_info.get('version')!r}, expected {target_version!r}"
            )
        ready_status, ready_body = ctx.node_controller.check_node_ready(ep)
        if ready_status != 200:
            raise CaseFailed(f"{phase_tag} node {idx} ({ep}) not ready after switch: HTTP {ready_status} {ready_body[:120]}")

        step_503 = int(probe_out.get("get_503_count", 0))
        total_get_503 += step_503
        total_gets_ok += int(probe_out.get("gets_ok", 0))
        if step_503 > 0:
            raise CaseFailed(f"{phase_tag} node {idx} mixed-version window observed {step_503} GET HTTP 503 error(s)")
        if probe_out.get("get_other_errors"):
            raise CaseFailed(f"{phase_tag} node {idx} GET error(s): {probe_out['get_other_errors'][:3]}")
        if probe_out.get("put_errors"):
            raise CaseFailed(f"{phase_tag} node {idx} PUT error(s): {probe_out['put_errors'][:3]}")
        if probe_out.get("delete_errors"):
            raise CaseFailed(f"{phase_tag} node {idx} DELETE error(s): {probe_out['delete_errors'][:3]}")

        baseline.update(probe_out.get("retained_writes", {}))
        per_node_evidence.append(
            {
                "node_index": idx,
                "endpoint": ep,
                "version": node_info["version"],
                "binary_sha256": observed_sha,
                "gets_ok": probe_out["gets_ok"],
                "puts_ok": probe_out["puts_ok"],
                "deletes_ok": probe_out["deletes_ok"],
                "get_503_count": step_503,
            }
        )

    if total_gets_ok <= 0:
        raise CaseFailed(f"{phase_tag}: vacuous rolling run recorded 0 successful GET probes")

    # Final full readback integrity check across every node endpoint.
    for ep in endpoints:
        cli = SigV4Client(ep, ctx.client.access_key, ctx.client.secret_key, region=ctx.client.region, timeout=10.0)
        for key, expected_bytes in baseline.items():
            resp = cli.request("GET", f"/{bucket}/{key}")
            if resp.status == 503:
                raise CaseFailed(f"{phase_tag}: post-wave GET 503 on {ep} for {key}")
            require_status(resp, 200, f"{phase_tag} final readback {ep}/{key}")
            if sha256_hex(resp.body) != sha256_hex(expected_bytes):
                raise CaseFailed(f"{phase_tag}: final SHA-256 mismatch on {ep} for {key}")

    return {
        "target_version": target_version,
        "expected_sha256": expected_norm,
        "total_gets_ok": total_gets_ok,
        "total_get_503": total_get_503,
        "verified_objects": len(baseline),
        "nodes": per_node_evidence,
    }


def case_upg_501(ctx: RollingUpgradeContext) -> dict[str, Any]:
    """UPG-501: Rolling 1-by-1 upgrade with 0 GET 503 in mixed-version windows and per-node SHA-256 verification."""
    bucket = unique_bucket("upg501")
    require_status(ctx.client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket upg501")
    baseline: dict[str, bytes] = {}
    for idx in range(4):
        k = f"seed-{idx}.bin"
        data = deterministic_bytes(f"upg501-{idx}", 1024)
        require_status(ctx.client.request("PUT", f"/{bucket}/{k}", body=data), 200, f"seed {k}")
        baseline[k] = data
    return _execute_rolling_wave(
        ctx,
        bucket=bucket,
        baseline=baseline,
        target_version=ctx.new_version,
        expected_sha256=ctx.expected_new_sha256,
        phase_tag="rolling-upgrade",
    )


def case_upg_502(ctx: RollingUpgradeContext) -> dict[str, Any]:
    """UPG-502: Rolling 1-by-1 rollback back to previous version with 0 GET 503 and 100% readback parity."""
    bucket = unique_bucket("upg502")
    require_status(ctx.client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket upg502")
    baseline: dict[str, bytes] = {}
    for idx in range(4):
        k = f"pre-upgrade-{idx}.bin"
        data = deterministic_bytes(f"upg502-pre-{idx}", 1024)
        require_status(ctx.client.request("PUT", f"/{bucket}/{k}", body=data), 200, f"seed {k}")
        baseline[k] = data

    up_evidence = _execute_rolling_wave(
        ctx,
        bucket=bucket,
        baseline=baseline,
        target_version=ctx.new_version,
        expected_sha256=ctx.expected_new_sha256,
        phase_tag="upg502-forward",
    )

    # Write a new-version object before rolling back so rollback proves forward/backward object readability.
    new_key = "written-on-new-version.bin"
    new_payload = deterministic_bytes("upg502-new", 2048)
    require_status(ctx.client.request("PUT", f"/{bucket}/{new_key}", body=new_payload), 200, "PUT on new version")
    baseline[new_key] = new_payload

    back_evidence = _execute_rolling_wave(
        ctx,
        bucket=bucket,
        baseline=baseline,
        target_version=ctx.old_version,
        expected_sha256=ctx.expected_old_sha256,
        phase_tag="rolling-rollback",
    )
    return {"upgrade": up_evidence, "rollback": back_evidence}


def case_upg_503(ctx: RollingUpgradeContext) -> dict[str, Any]:
    """UPG-503: .deb/.rpm upgrade preserves /etc/default/rustfs customizations & reports non-root UID permission errors (#9466, #8992)."""
    custom_env = {
        "RUSTFS_VOLUMES": "/data/custom-disk1 /data/custom-disk2",
        "RUSTFS_ADDRESS": ":9000",
        "RUSTFS_CONSOLE_ADDRESS": ":9001",
        "RUSTFS_CUSTOM_MARKER": "preserve-me-9466",
    }
    report = ctx.package_controller.upgrade_package_preserve_env("/etc/default/rustfs", custom_env, non_root_uid=1001)
    env_after = report.get("env_after")
    if not isinstance(env_after, Mapping):
        raise CaseFailed(f"UPG-503 missing env_after mapping: {report!r}")
    for key, expected_val in custom_env.items():
        if env_after.get(key) != expected_val:
            raise CaseFailed(
                f"package upgrade overwrote or dropped /etc/default/rustfs key {key!r}: "
                f"expected {expected_val!r}, got {env_after.get(key)!r}"
            )
    if report.get("package_upgrade_exit_code") != 0:
        raise CaseFailed(f"package upgrade failed with exit code {report.get('package_upgrade_exit_code')}")

    perm_check = report.get("non_root_uid_check") or {}
    if perm_check.get("silent_http_500"):
        raise CaseFailed("non-root UID data-dir permission mismatch degraded silently into HTTP 500")
    diag = str(perm_check.get("diagnostic") or "")
    exit_code = perm_check.get("exit_code")
    if exit_code == 0 or not any(tok in diag.lower() for tok in ("permission", "uid", "owner", "writable", "eacces")):
        raise CaseFailed(
            f"non-root UID data-dir permission mismatch lacked explicit startup diagnostic "
            f"(exit_code={exit_code!r}, diagnostic={diag!r})"
        )
    return {"preserved_keys": sorted(custom_env.keys()), "non_root_diagnostic": diag}


def case_upg_504(ctx: RollingUpgradeContext) -> dict[str, Any]:
    """UPG-504: Startup adoption of raw MinIO data directory and permanent IAM entities (#7014, #6295)."""
    fixture = {
        "bucket": "minio-adopted-bucket",
        "objects": {
            "docs/report.txt": {
                "body_sha256": sha256_hex(b"legacy-minio-object-bytes"),
                "metadata": {"x-amz-meta-source": "minio-legacy"},
            },
        },
        "iam_users": {
            "legacy-reader": {"policy": "readonly", "access_key": "legacy-reader", "secret_key": "legacy-secret-key"},
        },
    }
    adopted = ctx.package_controller.adopt_minio_data_dir(fixture)
    if not adopted.get("startup_ok"):
        raise CaseFailed(f"RustFS failed to adopt raw MinIO data directory: {adopted.get('error')!r}")

    endpoint = adopted.get("endpoint") or ctx.client.endpoint
    admin_client = SigV4Client(endpoint, ctx.client.access_key, ctx.client.secret_key, region=ctx.client.region)

    # 1. Verify legacy object body + user metadata read back cleanly after adoption.
    obj_resp = admin_client.request("GET", "/minio-adopted-bucket/docs/report.txt")
    require_status(obj_resp, 200, "GET adopted MinIO object")
    if sha256_hex(obj_resp.body) != fixture["objects"]["docs/report.txt"]["body_sha256"]:
        raise CaseFailed("adopted MinIO object payload SHA-256 mismatch")
    if obj_resp.header("x-amz-meta-source") != "minio-legacy":
        raise CaseFailed(f"adopted MinIO user metadata lost: {obj_resp.header('x-amz-meta-source')!r}")

    # 2. Verify permanent IAM user adopted from MinIO can read and is denied writes under readonly policy.
    user_client = admin_client.with_credentials("legacy-reader", "legacy-secret-key")
    user_get = user_client.request("GET", "/minio-adopted-bucket/docs/report.txt")
    require_status(user_get, 200, "adopted IAM user GET")
    user_put = user_client.request("PUT", "/minio-adopted-bucket/docs/unauthorized.txt", body=b"denied")
    if user_put.status != 403:
        raise CaseFailed(f"adopted readonly IAM user PUT expected 403, got HTTP {user_put.status}")

    return {"adopted_endpoint": endpoint, "objects_verified": 1, "iam_users_verified": ["legacy-reader"]}


CASES = {
    "UPG-501": ("RollingUpgradeMixedVersionAvailability", case_upg_501),
    "UPG-502": ("RollingRollbackReadWriteParity", case_upg_502),
    "UPG-503": ("PackageUpgradePreservesEnvConfig", case_upg_503),
    "UPG-504": ("MinioRawDataDirAndIamAdoption", case_upg_504),
}


def _extra_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--node-endpoints", default=os.environ.get("RUSTFS_NODE_ENDPOINTS", ""), help="Comma-separated node URLs")
    parser.add_argument("--old-version", default=os.environ.get("RUSTFS_OLD_VERSION", "1.0.0-old"))
    parser.add_argument("--new-version", default=os.environ.get("RUSTFS_NEW_VERSION", "1.0.0-new"))
    parser.add_argument("--old-sha256", default=os.environ.get("RUSTFS_OLD_BINARY_SHA256", "a" * 64))
    parser.add_argument("--new-sha256", default=os.environ.get("RUSTFS_NEW_BINARY_SHA256", "b" * 64))
    parser.add_argument("--switch-cmd", default=os.environ.get("RUSTFS_ROLLING_SWITCH_CMD"))
    parser.add_argument("--package-probe-cmd", default=os.environ.get("RUSTFS_PACKAGE_PROBE_CMD"))
    parser.add_argument("--minio-adopt-cmd", default=os.environ.get("RUSTFS_MINIO_ADOPT_CMD"))
    parser.add_argument("--probe-iterations", type=int, default=8)


def _build_ctx(args: argparse.Namespace, client: SigV4Client) -> RollingUpgradeContext:
    eps = [e.strip() for e in args.node_endpoints.split(",") if e.strip()] or [client.endpoint]
    return RollingUpgradeContext(
        client=client,
        node_controller=CommandNodeController(
            endpoints=eps,
            switch_cmd_template=args.switch_cmd,
            access_key=client.access_key,
            secret_key=client.secret_key,
            region=client.region,
        ),
        package_controller=LocalFsPackageAdoptionController(
            package_probe_cmd=args.package_probe_cmd,
            minio_adopt_cmd=args.minio_adopt_cmd,
        ),
        old_version=args.old_version,
        new_version=args.new_version,
        expected_old_sha256=args.old_sha256,
        expected_new_sha256=args.new_sha256,
        probe_iterations_per_node=args.probe_iterations,
    )


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("rolling-upgrade-rollback", CASES, argv, extra_args=_extra_args, build_context=_build_ctx)


if __name__ == "__main__":
    raise SystemExit(main())
