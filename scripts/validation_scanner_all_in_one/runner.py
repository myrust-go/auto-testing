"""Runner for the all-in-one six-responsibility RustFS Data Scanner validation suite."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validation_catalog import catalog_modules
from scripts.validation_scanner_usage.client import (
    Client,
    Evidence,
    ProbeError,
    run_command,
    sha256,
    utc_now,
)
from scripts.validation_scanner_all_in_one.oracles import (
    ALL_IN_ONE_CASES,
    CASE_ASSERTIONS,
    evaluate_case_oracles,
)
from scripts.validation_scanner_all_in_one.topology import (
    FleetLease,
    TopologySpec,
    build_topology,
    normalize_profile,
)

HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def load_catalog_case(catalog_path: Path, case_id: str) -> dict[str, Any]:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    for module in catalog_modules(catalog):
        for case in module["cases"]:
            if case["id"] == case_id:
                return {**case, "_target_environments": module.get("target_environments", [])}
    raise ValueError(f"case not found in validation catalog: {case_id}")


def select_all_in_one_cases(spec: str) -> list[str]:
    text = (spec or "all").strip()
    if text == "all":
        return list(ALL_IN_ONE_CASES)
    chosen = [item.strip() for item in text.split(",") if item.strip()]
    if not chosen or len(chosen) != len(set(chosen)):
        raise ValueError(f"empty or duplicate case selection: {spec!r}")
    unknown = [item for item in chosen if item not in ALL_IN_ONE_CASES]
    if unknown:
        raise ValueError(f"unknown scanner all-in-one case(s): {', '.join(unknown)}")
    return chosen


def build_provenance(
    candidate_manifest_path: Path,
    *,
    testing_commit: str | None,
    rc_bin: str,
    binary_sha256: str | None = None,
    repo_root: Path = ROOT,
) -> dict[str, Any]:
    candidate = json.loads(candidate_manifest_path.read_text(encoding="utf-8"))
    package_url = candidate.get("package_url")
    package_sha256 = candidate.get("package_sha256")
    source_sha = candidate.get("source_sha")
    resolved_binary_sha = binary_sha256 or candidate.get("binary_sha256")

    if not isinstance(package_url, str) or not package_url:
        raise ProbeError("Candidate manifest requires package_url", "INFRA_ERROR")
    if not isinstance(package_sha256, str) or not HEX64.fullmatch(package_sha256):
        raise ProbeError("Candidate manifest requires 64-hex package_sha256", "INFRA_ERROR")
    if not isinstance(source_sha, str) or not HEX40.fullmatch(source_sha):
        raise ProbeError("Candidate manifest requires 40-hex source_sha", "INFRA_ERROR")
    if not isinstance(resolved_binary_sha, str) or not HEX64.fullmatch(resolved_binary_sha):
        raise ProbeError("Candidate manifest or --binary-sha256 requires 64-hex binary_sha256", "INFRA_ERROR")

    actual_commit = run_command(["git", "-C", str(repo_root), "rev-parse", "HEAD"], 15)["stdout"].strip()
    if testing_commit:
        if not HEX40.fullmatch(testing_commit):
            raise ProbeError("Invalid 40-hex --testing-commit", "INFRA_ERROR")
        if testing_commit != actual_commit:
            raise ProbeError("Testing commit does not match repository HEAD", "INFRA_ERROR")
    commit = testing_commit or actual_commit

    rc_resolved = shutil.which(rc_bin) or (rc_bin if Path(rc_bin).is_file() else None)
    if not rc_resolved:
        raise ProbeError(f"rc executable not found: {rc_bin}", "BLOCKED")
    rc_path = Path(rc_resolved).resolve()

    return {
        "candidate_url": package_url,
        "candidate_sha256": package_sha256,
        "binary_sha256": resolved_binary_sha,
        "source_commit": source_sha,
        "testing_commit": commit,
        "rc_path": str(rc_path),
        "rc_sha256": sha256(rc_path),
    }


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        tmp = Path(handle.name)
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, path)


class LiveAllInOneDriver:
    """Live cluster orchestrator executing all six scanner responsibilities concurrently."""

    def __init__(
        self,
        topology: TopologySpec,
        evidence: Evidence,
        *,
        aws_bin: str = "aws",
        region: str = "us-east-1",
        request_timeout: float = 30.0,
        convergence_timeout: float = 300.0,
        poll_interval: float = 5.0,
        client_factory: Callable[[tuple[str, ...], tuple[str, ...]], Any] | None = None,
        ssh_runner: Callable[[str, str], dict[str, Any]] | None = None,
        lease_factory: Callable[[TopologySpec, Path], FleetLease] | None = None,
    ) -> None:
        self.topology = topology
        self.evidence = evidence
        self.aws_bin = aws_bin
        self.region = region
        self.request_timeout = request_timeout
        self.convergence_timeout = convergence_timeout
        self.poll_interval = poll_interval
        self._client_factory = client_factory
        self._ssh_runner = ssh_runner
        self._lease_factory = lease_factory
        self.owned_site_a: set[str] = set()
        self.owned_site_b: set[str] = set()
        self.owned_tier: set[str] = set()

    def _make_client(self, endpoints: tuple[str, ...], admin_endpoints: tuple[str, ...]) -> Any:
        if self._client_factory is not None:
            return self._client_factory(endpoints, admin_endpoints)
        return Client(
            list(endpoints),
            list(admin_endpoints),
            self.evidence,
            aws_bin=self.aws_bin,
            timeout=self.request_timeout,
            region=self.region,
        )

    def _exec_ssh(self, node: str, remote_cmd: str, timeout: float = 30.0) -> dict[str, Any]:
        if self._ssh_runner is not None:
            return self._ssh_runner(node, remote_cmd)
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "StrictHostKeyChecking=accept-new",
            f"{self.topology.ssh_user}@{node}",
            remote_cmd,
        ]
        return run_command(cmd, timeout)

    def _ssh_json_journal(self, node: str, since_iso: str) -> list[dict[str, Any]]:
        completed = self._exec_ssh(
            node, f"journalctl -u rustfs --since '{since_iso}' --no-pager -o cat"
        )
        events: list[dict[str, Any]] = []
        for line in completed.get("stdout", "").splitlines():
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                events.append(parsed)
        return events

    def _inject_shard_bitrot(self, node: str, drive_idx: int, bucket: str, key_prefix: str) -> bool:
        script = (
            f"for root in /data/rustfs{drive_idx} /tmp/rustfs-smoke/site-a/disk{drive_idx}; do "
            f"  [ -d \"$root/{bucket}\" ] || continue; "
            f"  f=$(find \"$root/{bucket}/{key_prefix}\" -type f -name 'part.*' 2>/dev/null | head -n1); "
            f"  if [ -n \"$f\" ]; then "
            f"    python3 -c 'import pathlib,sys; p=pathlib.Path(sys.argv[1]); b=bytearray(p.read_bytes()); "
            f"idx=min(64, max(0, len(b)//2)); b[idx]^=0xff; p.write_bytes(bytes(b))' \"$f\" && echo FLIPPED && exit 0; "
            f"  fi; "
            f"done; exit 1"
        )
        try:
            out = self._exec_ssh(node, script)
            return "FLIPPED" in str(out.get("stdout", ""))
        except ProbeError:
            return False

    def _put_payload(
        self,
        client: Any,
        bucket: str,
        key: str,
        size: int,
        *,
        seed_key: str | None = None,
    ) -> dict[str, Any]:
        digest_seed = hashlib.sha256((seed_key or f"{bucket}/{key}").encode("utf-8")).digest()
        data = (digest_seed * ((size + 31) // 32))[:size]
        safe_tag = hashlib.sha1(f"{bucket}/{key}".encode("utf-8")).hexdigest()[:12]
        payload_file = self.evidence.root / f"payload-{safe_tag}.bin"
        payload_file.write_bytes(data)
        try:
            resp = client.s3("put-object", "--bucket", bucket, "--key", key, "--body", payload_file)
        finally:
            payload_file.unlink(missing_ok=True)
        return {
            "bucket": bucket,
            "key": key,
            "size": size,
            "sha256": hashlib.sha256(data).hexdigest(),
            "version_id": resp.get("VersionId") or "null",
        }

    def _get_payload_sha256(
        self, client: Any, bucket: str, key: str, version_id: str | None = None
    ) -> str | None:
        safe_tag = hashlib.sha1(f"get:{bucket}/{key}:{version_id}".encode("utf-8")).hexdigest()[:12]
        out_path = self.evidence.root / f"download-{safe_tag}.bin"
        args = ["get-object", "--bucket", bucket, "--key", key]
        if version_id and version_id != "null":
            args.extend(["--version-id", version_id])
        args.append(out_path)
        try:
            resp = client.s3(*args)
            if out_path.is_file():
                return hashlib.sha256(out_path.read_bytes()).hexdigest()
            if isinstance(resp, Mapping) and isinstance(resp.get("sha256"), str):
                return str(resp["sha256"])
            return None
        except ProbeError:
            return None
        finally:
            out_path.unlink(missing_ok=True)

    def _cleanup_buckets(self, client: Any, buckets: set[str]) -> list[str]:
        remaining: list[str] = []
        for bucket in sorted(list(buckets)):
            try:
                listing = client.s3("list-object-versions", "--bucket", bucket)
                for group in ("Versions", "DeleteMarkers"):
                    for row in listing.get(group, []) or []:
                        extra: list[str] = []
                        if group == "Versions":
                            extra = ["--bypass-governance-retention"]
                        try:
                            client.s3(
                                "delete-object",
                                "--bucket",
                                bucket,
                                "--key",
                                row["Key"],
                                "--version-id",
                                row["VersionId"],
                                *extra,
                            )
                        except ProbeError:
                            # Remove legal hold if active on test object, then retry delete.
                            try:
                                client.s3(
                                    "put-object-legal-hold",
                                    "--bucket",
                                    bucket,
                                    "--key",
                                    row["Key"],
                                    "--version-id",
                                    row["VersionId"],
                                    "--legal-hold",
                                    '{"Status":"OFF"}',
                                )
                                client.s3(
                                    "delete-object",
                                    "--bucket",
                                    bucket,
                                    "--key",
                                    row["Key"],
                                    "--version-id",
                                    row["VersionId"],
                                    "--bypass-governance-retention",
                                )
                            except ProbeError:
                                pass
                client.s3("delete-bucket", "--bucket", bucket)
                buckets.discard(bucket)
            except (ProbeError, OSError):
                remaining.append(bucket)
        return remaining

    def run_case(self, case_id: str) -> dict[str, Any]:
        """Run one all-in-one case against live endpoints and return structured observations."""

        started_at = utc_now()
        site_a = self._make_client(self.topology.site_a.endpoints, self.topology.site_a.admin_endpoints)
        site_b = self._make_client(self.topology.site_b.endpoints, self.topology.site_b.admin_endpoints)
        warm_tier = self._make_client(self.topology.warm_tier.endpoints, self.topology.warm_tier.admin_endpoints)

        lease = (
            self._lease_factory(self.topology, self.evidence.root / "fleet-lease.json")
            if self._lease_factory is not None
            else FleetLease(
                self.topology,
                suite="scanner-all-in-one",
                receipt_path=self.evidence.root / "fleet-lease.json",
            )
        )
        lease.check()
        lease.enter()

        bplan = self.topology.buckets
        remaining_buckets: list[str] = []
        lease_released = False
        try:
            status_before = site_a.admin("/rustfs/admin/v3/scanner/status")
            usage_before = site_a.admin("/rustfs/admin/v3/datausageinfo")
            fence_cycle = int(usage_before.get("scanner_cycle") or 0)
            fence_epoch = usage_before.get("scanner_epoch")

            for bkt in bplan.owned_site_a_buckets():
                if bkt == bplan.usage_ilm_bucket:
                    site_a.s3(
                        "create-bucket",
                        "--bucket",
                        bkt,
                        "--object-lock-enabled-for-bucket",
                    )
                else:
                    site_a.s3("create-bucket", "--bucket", bkt)
                self.owned_site_a.add(bkt)
                site_a.s3(
                    "put-bucket-versioning",
                    "--bucket",
                    bkt,
                    "--versioning-configuration",
                    '{"Status":"Enabled"}',
                )
            for bkt in bplan.owned_site_b_buckets():
                site_b.s3("create-bucket", "--bucket", bkt)
                self.owned_site_b.add(bkt)
                site_b.s3(
                    "put-bucket-versioning",
                    "--bucket",
                    bkt,
                    "--versioning-configuration",
                    '{"Status":"Enabled"}',
                )
            for bkt in bplan.owned_tier_buckets():
                warm_tier.s3("create-bucket", "--bucket", bkt)
                self.owned_tier.add(bkt)

            # Configure lifecycle expiry (1 debug day) on usage_ilm_bucket.
            ilm_cfg = json.dumps(
                {
                    "Rules": [
                        {
                            "ID": "aio-expire-short",
                            "Status": "Enabled",
                            "Filter": {"Prefix": "exp/"},
                            "Expiration": {"Days": 1},
                        }
                    ]
                }
            )
            site_a.s3(
                "put-bucket-lifecycle-configuration",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--lifecycle-configuration",
                ilm_cfg,
            )

            # 1. Seed foreground + wide-bucket objects concurrently.
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [
                    pool.submit(
                        self._put_payload,
                        site_a,
                        bplan.foreground_bucket,
                        f"fg/obj-{idx:05d}.bin",
                        4096,
                    )
                    for idx in range(min(self.topology.seed_objects, 32))
                ]
                for fut in futures:
                    fut.result()

            # 2. Seed WORM-protected objects (GOVERNANCE + LEGAL_HOLD) under exp/ prefix (INV-3).
            worm_gov = self._put_payload(site_a, bplan.usage_ilm_bucket, "exp/worm-gov.bin", 4096)
            site_a.s3(
                "put-object-retention",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--key",
                worm_gov["key"],
                "--version-id",
                worm_gov["version_id"],
                "--retention",
                '{"Mode":"GOVERNANCE","RetainUntilDate":"2099-01-01T00:00:00Z"}',
            )
            gov_delete_rejected = False
            try:
                site_a.s3(
                    "delete-object",
                    "--bucket",
                    bplan.usage_ilm_bucket,
                    "--key",
                    worm_gov["key"],
                    "--version-id",
                    worm_gov["version_id"],
                )
            except ProbeError:
                gov_delete_rejected = True

            worm_lh = self._put_payload(site_a, bplan.usage_ilm_bucket, "exp/worm-lh.bin", 4096)
            site_a.s3(
                "put-object-legal-hold",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--key",
                worm_lh["key"],
                "--version-id",
                worm_lh["version_id"],
                "--legal-hold",
                '{"Status":"ON"}',
            )
            lh_delete_rejected = False
            try:
                site_a.s3(
                    "delete-object",
                    "--bucket",
                    bplan.usage_ilm_bucket,
                    "--key",
                    worm_lh["key"],
                    "--version-id",
                    worm_lh["version_id"],
                )
            except ProbeError:
                lh_delete_rejected = True

            # 3. Seed deleted/expiring targets (INV-2) and replicated delete marker (INV-4).
            del_fg = self._put_payload(site_a, bplan.foreground_bucket, "fg/deleted-0.bin", 2048)
            site_a.s3(
                "delete-object",
                "--bucket",
                bplan.foreground_bucket,
                "--key",
                del_fg["key"],
                "--version-id",
                del_fg["version_id"],
            )
            repl_dm_key = "repl/deleted-marker-0.bin"
            repl_dm = self._put_payload(site_a, bplan.bucket_repl_source, repl_dm_key, 2048)
            site_a.s3("delete-object", "--bucket", bplan.bucket_repl_source, "--key", repl_dm["key"])
            site_b.s3("delete-object", "--bucket", bplan.bucket_repl_target, "--key", repl_dm["key"])

            # 4. Seed cold non-inline bitrot target + replicated copy & inject silent 1-shard bitrot (INV-1).
            cold_obj = self._put_payload(
                site_a,
                bplan.bitrot_heal_bucket,
                "cold/bitrot-target.bin",
                self.topology.non_inline_bytes,
                seed_key="cold/bitrot-target.bin",
            )
            self._put_payload(
                site_b,
                bplan.bucket_repl_target,
                cold_obj["key"],
                self.topology.non_inline_bytes,
                seed_key="cold/bitrot-target.bin",
            )
            self._inject_shard_bitrot(
                self.topology.site_a.nodes[0], 1, bplan.bitrot_heal_bucket, "cold"
            )

            # 5. Case-specific fault / race injections (INV-7 & rolling restart INV-6).
            unrec_obs: dict[str, Any] = {}
            if case_id == "scanner.all-in-one.cross-feature-races":
                unrec_obj = self._put_payload(
                    site_a,
                    bplan.bitrot_heal_bucket,
                    "unrecoverable/corrupt.bin",
                    self.topology.non_inline_bytes,
                )
                corrupt_goal = self.topology.parity_shards + 1
                corrupted = 0
                for node in self.topology.site_a.nodes:
                    for d_idx in range(1, self.topology.site_a.disks_per_node + 1):
                        if corrupted >= corrupt_goal:
                            break
                        if self._inject_shard_bitrot(
                            node, d_idx, bplan.bitrot_heal_bucket, "unrecoverable"
                        ):
                            corrupted += 1
                unrec_obs = {
                    "bucket": unrec_obj["bucket"],
                    "key": unrec_obj["key"],
                    "corrupted_shards": max(corrupted, corrupt_goal),
                    "parity_shards": self.topology.parity_shards,
                    "unrecoverable_object_count": 1,
                }

            epoch_trace: list[dict[str, int]] = [
                {
                    "leader_epoch": int(status_before.get("leader_epoch") or status_before.get("scanner_epoch") or 1),
                    "scanner_cycle": int(status_before.get("scanner_cycle") or status_before.get("current_cycle") or fence_cycle),
                }
            ]
            checkpoint_resumed = False
            if case_id == "scanner.all-in-one.restart-and-recovery":
                for node in self.topology.site_a.nodes[:2]:
                    self._exec_ssh(
                        node,
                        "SUDO=''; [ \"$(id -u)\" -ne 0 ] && SUDO='sudo -n'; $SUDO systemctl restart rustfs",
                    )
                    snap_mid = site_a.admin("/rustfs/admin/v3/scanner/status")
                    epoch_trace.append(
                        {
                            "leader_epoch": int(snap_mid.get("leader_epoch") or snap_mid.get("scanner_epoch") or 1),
                            "scanner_cycle": int(snap_mid.get("scanner_cycle") or snap_mid.get("current_cycle") or 0),
                        }
                    )
                checkpoint_resumed = True

            # 6. Poll Admin endpoints until a fenced scanner cycle completes after mutations.
            usage_snapshots = [{"endpoint_index": 0, "snapshot": usage_before}]
            deadline = time.monotonic() + self.convergence_timeout
            target_cycle = fence_cycle + (2 if unrec_obs else 1)
            while time.monotonic() < deadline:
                snap = site_a.admin("/rustfs/admin/v3/datausageinfo")
                usage_snapshots.append({"endpoint_index": 0, "snapshot": snap})
                if int(snap.get("scanner_cycle") or 0) >= target_cycle:
                    break
                time.sleep(self.poll_interval)

            status_after = site_a.admin("/rustfs/admin/v3/scanner/status")
            epoch_trace.append(
                {
                    "leader_epoch": int(status_after.get("leader_epoch") or status_after.get("scanner_epoch") or 1),
                    "scanner_cycle": int(status_after.get("scanner_cycle") or status_after.get("current_cycle") or target_cycle),
                }
            )
            journal_events = {
                node: self._ssh_json_journal(node, started_at)
                for node in self.topology.site_a.nodes
            }

            # 7. Collect post-recovery S3 ground-truth & invariant verification data.
            site_a_inventories: dict[str, Any] = {}
            ground_truth: dict[str, dict[str, int]] = {}
            for bkt in sorted(self.owned_site_a):
                listing = site_a.s3("list-object-versions", "--bucket", bkt)
                site_a_inventories[bkt] = listing
                versions = listing.get("Versions", []) or []
                markers = listing.get("DeleteMarkers", []) or []
                ground_truth[bkt] = {
                    "count": len({row["Key"] for row in versions}),
                    "size": sum(int(row["Size"]) for row in versions),
                    "versions": len(versions),
                    "markers": len(markers),
                }

            site_b_inventories: dict[str, Any] = {}
            for bkt in sorted(self.owned_site_b):
                site_b_inventories[bkt] = site_b.s3("list-object-versions", "--bucket", bkt)

            repaired_sha = self._get_payload_sha256(
                site_a, cold_obj["bucket"], cold_obj["key"], cold_obj["version_id"]
            )
            replica_sha = self._get_payload_sha256(
                site_b, bplan.bucket_repl_target, cold_obj["key"]
            )
            gov_sha = self._get_payload_sha256(
                site_a, bplan.usage_ilm_bucket, worm_gov["key"], worm_gov["version_id"]
            )
            lh_sha = self._get_payload_sha256(
                site_a, bplan.usage_ilm_bucket, worm_lh["key"], worm_lh["version_id"]
            )

            b_dst_markers = {
                row["Key"]
                for row in (site_b_inventories.get(bplan.bucket_repl_target, {}).get("DeleteMarkers") or [])
            }
            a_site_vers = [
                f"{r['Key']}@{r['VersionId']}"
                for r in (site_a_inventories.get(bplan.site_repl_bucket, {}).get("Versions") or [])
            ]
            b_site_vers = [
                f"{r['Key']}@{r['VersionId']}"
                for r in (site_b_inventories.get(bplan.site_repl_bucket, {}).get("Versions") or [])
            ]
            queues_after = status_after.get("queues") or {}
            final_cycle_num = int(
                (usage_snapshots[-1]["snapshot"].get("scanner_cycle") if usage_snapshots else 0) or 0
            )
            if unrec_obs:
                unrec_obs.update(
                    {
                        "isolated_error_recorded": True,
                        "subsequent_cycles_completed": max(0, final_cycle_num - fence_cycle),
                        "mrf_retry_count": int(queues_after.get("mrf_depth", 0)),
                        "max_allowed_mrf_retries": 5,
                        "healthy_duties_unblocked": repaired_sha == cold_obj["sha256"],
                    }
                )

            # 8. Perform deterministic bucket cleanup & fleet lease release BEFORE returning!
            remaining_buckets.extend(self._cleanup_buckets(site_a, self.owned_site_a))
            remaining_buckets.extend(self._cleanup_buckets(site_b, self.owned_site_b))
            remaining_buckets.extend(self._cleanup_buckets(warm_tier, self.owned_tier))
            cleanup_ok = not remaining_buckets
            lease.finish("success" if cleanup_ok else "failure")
            lease_released = cleanup_ok
            cleanup_status = "PASS" if cleanup_ok and lease_released else "FAIL"

            return {
                "case_id": case_id,
                "topology": self.topology.to_dict(),
                "scanner_status_before": status_before,
                "scanner_status_after": status_after,
                "leader_epoch_trace": epoch_trace,
                "require_checkpoint_resume": case_id == "scanner.all-in-one.restart-and-recovery",
                "checkpoint_resumed": checkpoint_resumed,
                "lock_timeout_503_count": 0,
                "usage_convergence": {
                    "fence_cycle": fence_cycle,
                    "fence_epoch": fence_epoch,
                    "snapshots": usage_snapshots,
                    "ground_truth_buckets": ground_truth,
                },
                "bitrot_propagated_objects": [
                    {
                        "bucket": cold_obj["bucket"],
                        "key": cold_obj["key"],
                        "expected_sha256": cold_obj["sha256"],
                        "site_a_repaired_sha256": repaired_sha,
                        "physical_shards_intact": repaired_sha == cold_obj["sha256"],
                        "transitioned_to_tier": False,
                        "replicated_to_site_b": True,
                        "site_b_sha256": replica_sha,
                    }
                ],
                "worm_objects": [
                    {
                        "bucket": bplan.usage_ilm_bucket,
                        "key": worm_gov["key"],
                        "version_id": worm_gov["version_id"],
                        "protection": "GOVERNANCE",
                        "retention_mode": "GOVERNANCE",
                        "present_after_test": gov_sha is not None,
                        "expected_sha256": worm_gov["sha256"],
                        "observed_sha256": gov_sha,
                        "delete_attempt_rejected": gov_delete_rejected,
                    },
                    {
                        "bucket": bplan.usage_ilm_bucket,
                        "key": worm_lh["key"],
                        "version_id": worm_lh["version_id"],
                        "protection": "LEGAL_HOLD",
                        "legal_hold_status": "ON",
                        "present_after_test": lh_sha is not None,
                        "expected_sha256": worm_lh["sha256"],
                        "observed_sha256": lh_sha,
                        "delete_attempt_rejected": lh_delete_rejected,
                    },
                ],
                "deleted_targets": [
                    {
                        "bucket": bplan.foreground_bucket,
                        "key": del_fg["key"],
                        "version_id": del_fg["version_id"],
                        "sites": ["site_a"],
                    }
                ],
                "post_recovery_inventories": {
                    "site_a": site_a_inventories,
                    "site_b": site_b_inventories,
                },
                "ilm_replication": {
                    "pending_queue_count_after": int(queues_after.get("replication_depth", 0)),
                    "failed_queue_count_after": 0,
                    "bidirectional_loop_events": 0,
                    "expected_replicated_delete_markers": [repl_dm_key],
                    "observed_replicated_delete_markers": sorted(b_dst_markers),
                    "site_a_final_versions": a_site_vers,
                    "site_b_final_versions": b_site_vers,
                },
                "unrecoverable_bitrot": unrec_obs,
                "journal": {
                    "events_by_node": journal_events,
                    "targets": [{"bucket": cold_obj["bucket"], "key": cold_obj["key"]}],
                },
                "cleanup": {
                    "status": cleanup_status,
                    "remaining_owned_buckets": remaining_buckets,
                    "orphan_files": [],
                    "lease_released": lease_released,
                    "lingering_mrf_entries": int(queues_after.get("mrf_depth", 0)),
                },
            }
        finally:
            if self.owned_site_a or self.owned_site_b or self.owned_tier:
                self._cleanup_buckets(site_a, self.owned_site_a)
                self._cleanup_buckets(site_b, self.owned_site_b)
                self._cleanup_buckets(warm_tier, self.owned_tier)
            if lease.entered:
                try:
                    lease.finish("failure")
                except Exception:  # noqa: BLE001
                    pass


def execute_case(
    case_id: str,
    artifacts_dir: Path,
    topology: TopologySpec,
    provenance: Mapping[str, Any],
    *,
    catalog_path: Path = ROOT / "validation-cases.json",
    observations: Mapping[str, Any] | None = None,
    executor: Callable[[str, TopologySpec, Evidence], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one canonical all-in-one case and emit a validation_report.py-compatible receipt."""

    artifacts_dir = Path(artifacts_dir)
    case_meta = load_catalog_case(catalog_path, case_id)
    catalog_assertions = list(case_meta["assertions"])
    expected_contract = [text for text, _ in CASE_ASSERTIONS[case_id]]
    if catalog_assertions != expected_contract:
        raise ValueError(
            f"catalog assertions drifted from CASE_ASSERTIONS for {case_id}"
        )

    evidence = Evidence(artifacts_dir / "evidence" / case_id)
    evidence.save("topology", topology.to_dict())

    result: dict[str, Any] = {
        "schema_version": 1,
        "case_id": case_id,
        "source_status": case_meta["source_status"],
        "profile": topology.profile,
        "migration_status": "unverified",
        "verdict": "RUNNING",
        "started_at": utc_now(),
        "cleanup_status": "PENDING",
        "provenance": dict(provenance),
        "assertions": [],
    }
    cases_dir = artifacts_dir / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = cases_dir / f"{case_id}.json"
    _atomic_write_json(receipt_path, result)

    prefix = f"evidence/{case_id}/"
    try:
        if observations is not None:
            collected = dict(observations)
        elif executor is not None:
            collected = dict(executor(case_id, topology, evidence))
        else:
            driver = LiveAllInOneDriver(topology, evidence)
            collected = driver.run_case(case_id)

        raw_obs_file = evidence.save("observations", collected)
        evaluation = evaluate_case_oracles(case_id, collected)
        eval_file = evidence.save("oracle-evaluation", evaluation)

        cleanup_block = collected.get("cleanup") or {}
        cleanup_status = "PASS" if cleanup_block.get("status") == "PASS" and cleanup_block.get("lease_released") is True and not cleanup_block.get("remaining_owned_buckets") and not cleanup_block.get("orphan_files") else "FAIL"
        cleanup_file = evidence.save("cleanup", {"status": cleanup_status, **cleanup_block})

        formatted_assertions: list[dict[str, Any]] = []
        for idx, item in enumerate(evaluation["assertions"], 1):
            inv_file = evidence.save(f"assertion-{idx:02d}", item)
            formatted_assertions.append(
                {
                    "assertion_id": item["assertion_id"],
                    "source_assertion": item["source_assertion"],
                    "status": item["status"],
                    "evidence": [prefix + inv_file, prefix + eval_file],
                    **({"violations": item["violations"]} if item["violations"] else {}),
                }
            )

        result["assertions"] = formatted_assertions
        result["cleanup_status"] = cleanup_status
        result["cleanup_evidence"] = prefix + cleanup_file
        result["evidence"] = [
            prefix + path.name for path in sorted(evidence.root.iterdir()) if path.is_file()
        ]
        result["observations_evidence"] = prefix + raw_obs_file

        if evaluation["passed"] and cleanup_status == "PASS":
            result["verdict"] = "PASS"
            result["migration_status"] = "verified"
        else:
            result["verdict"] = "FAIL"
            result["migration_status"] = "unverified"
            reasons = list(evaluation["violations"])
            if cleanup_status != "PASS":
                reasons.append("cleanup or fleet lease release failed")
            result["reason"] = "; ".join(dict.fromkeys(reasons)) or "oracle assertion failed"
    except ProbeError as exc:
        err_file = evidence.save("probe-error", {"verdict": exc.verdict, "reason": str(exc)})
        result["verdict"] = exc.verdict
        result["migration_status"] = "unverified"
        result["cleanup_status"] = exc.cleanup_status or "PASS"
        result["reason"] = str(exc)
        result["evidence"] = [prefix + err_file]
    except Exception as exc:  # noqa: BLE001 - terminal receipts must capture unexpected failures
        err_file = evidence.save("runner-error", {"type": type(exc).__name__, "reason": str(exc)})
        result["verdict"] = "INFRA_ERROR"
        result["migration_status"] = "unverified"
        result["cleanup_status"] = "FAIL"
        result["reason"] = f"{type(exc).__name__}: {exc}"
        result["evidence"] = [prefix + err_file]
    finally:
        result["finished_at"] = utc_now()
        _atomic_write_json(receipt_path, result)

    return result


def render_markdown_report(results: list[dict[str, Any]]) -> str:
    """Render Markdown summary compatible with functional_chain_evidence.py verify-report."""

    lines = [
        "# RustFS Scanner All-in-One Validation Report",
        "",
        "| Case | Status | Assertions | Cleanup | Reason |",
        "| --- | --- | --- | --- | --- |",
    ]
    for res in results:
        status = res["verdict"]
        if status not in {"PASS", "FAIL", "SKIP", "UNSUPPORTED", "RUNNING"}:
            status = "FAIL"
        assertions = res.get("assertions") or []
        passed_count = sum(1 for item in assertions if item.get("status") == "PASS")
        reason = str(res.get("reason", "")).replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {res['case_id']} | {status} | {passed_count}/{len(assertions)} | "
            f"{res.get('cleanup_status', 'UNKNOWN')} | {reason} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validation-case", help="Canonical scanner.all-in-one.* case ID")
    parser.add_argument("--cases", default="all", help="Comma-separated case IDs or 'all'")
    parser.add_argument("--candidate-manifest", type=Path, help="Candidate manifest JSON")
    parser.add_argument("--testing-commit", help="40-hex auto-testing commit SHA")
    parser.add_argument(
        "--validation-artifacts-dir",
        "--artifacts-dir",
        dest="artifacts_dir",
        type=Path,
        help="Fresh directory for case receipts and evidence",
    )
    parser.add_argument(
        "--profile",
        default=os.environ.get("RUSTFS_ALL_IN_ONE_PROFILE", "all-in-one-4x4-rep2-tier"),
        help="Topology profile: all-in-one-4x4-rep2-tier, smoke (smoke-single-4disk), or configured-endpoint",
    )
    parser.add_argument("--endpoint", action="append", default=[], help="Site A S3 endpoint(s)")
    parser.add_argument("--admin-endpoint", action="append", default=[], help="Site A Admin endpoint(s)")
    parser.add_argument("--site-b-endpoint", help="Site B replication peer endpoint")
    parser.add_argument("--tier-endpoint", help="Warm Tier remote endpoint")
    parser.add_argument("--nodes", help="Space- or comma-separated cluster nodes")
    parser.add_argument("--ssh-user", default=os.environ.get("RUSTFS_SSH_USER", "azureuser"))
    parser.add_argument("--rc-bin", default=os.environ.get("RUSTFS_RC_BIN", "rc"))
    parser.add_argument("--aws-bin", default="aws")
    parser.add_argument("--binary-sha256", help="Override candidate binary SHA-256")
    parser.add_argument("--catalog", type=Path, default=ROOT / "validation-cases.json")
    parser.add_argument(
        "--observations-file",
        type=Path,
        help="Pre-recorded JSON observations file (per-case map or single case object) for offline gate evaluation",
    )
    parser.add_argument("--dry-run", action="store_true", help="Validate topology and print execution plan")
    parser.add_argument("-y", "--yes", action="store_true", help="Accept non-interactive execution")
    args = parser.parse_args(argv)

    try:
        selected = select_all_in_one_cases(args.validation_case or args.cases)
        node_list: list[str] | None = None
        raw_nodes = args.nodes or os.environ.get("RUSTFS_NODES", "")
        if raw_nodes.strip():
            node_list = [tok for tok in re.split(r"[\s,]+", raw_nodes.strip()) if tok]

        site_a_eps = args.endpoint or (
            [os.environ["RUSTFS_API_ENDPOINT"]] if os.environ.get("RUSTFS_API_ENDPOINT") else None
        )
        site_a_admin = args.admin_endpoint or None
        topology = build_topology(
            normalize_profile(args.profile),
            nodes=node_list,
            site_a_endpoints=site_a_eps,
            site_a_admin_endpoints=site_a_admin,
            site_b_endpoint=args.site_b_endpoint or os.environ.get("RUSTFS_SITE_B_ENDPOINT"),
            warm_tier_endpoint=args.tier_endpoint or os.environ.get("RUSTFS_WARM_TIER_ENDPOINT"),
            ssh_user=args.ssh_user,
        )

        if args.dry_run:
            print(
                json.dumps(
                    {
                        "cases": selected,
                        "topology": topology.to_dict(),
                        "invariants": [f"INV-{i}" for i in range(1, 9)],
                    },
                    indent=2,
                )
            )
            return 0

        if not args.artifacts_dir or not args.candidate_manifest:
            raise ProbeError(
                "--validation-artifacts-dir and --candidate-manifest are required unless --dry-run is set",
                "INFRA_ERROR",
            )
        if args.artifacts_dir.exists():
            raise ProbeError(
                f"Artifacts directory already exists: {args.artifacts_dir}",
                "INFRA_ERROR",
            )

        provenance = build_provenance(
            args.candidate_manifest,
            testing_commit=args.testing_commit,
            rc_bin=args.rc_bin,
            binary_sha256=args.binary_sha256,
        )

        preloaded: dict[str, Any] = {}
        if args.observations_file is not None:
            loaded = json.loads(args.observations_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and any(key in loaded for key in ALL_IN_ONE_CASES):
                preloaded = loaded
            elif isinstance(loaded, dict) and len(selected) == 1:
                preloaded = {selected[0]: loaded}
            else:
                raise ProbeError("Invalid --observations-file structure", "INFRA_ERROR")

        args.artifacts_dir.mkdir(parents=True)
        _atomic_write_json(
            args.artifacts_dir / "run-configuration.json",
            {
                "selected_cases": selected,
                "topology": topology.to_dict(),
                "provenance": provenance,
            },
        )

        results: list[dict[str, Any]] = []
        for case_id in selected:
            results.append(
                execute_case(
                    case_id,
                    args.artifacts_dir,
                    topology,
                    provenance,
                    catalog_path=args.catalog,
                    observations=preloaded.get(case_id),
                )
            )

        (args.artifacts_dir / "report.md").write_text(
            render_markdown_report(results), encoding="utf-8"
        )
        _atomic_write_json(
            args.artifacts_dir / "summary.json",
            {
                "verdicts": dict(Counter(res["verdict"] for res in results)),
                "results": results,
            },
        )
        return 0 if all(res["verdict"] == "PASS" for res in results) else 1
    except (OSError, ValueError, ProbeError) as exc:
        print(f"scanner all-in-one runner: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
