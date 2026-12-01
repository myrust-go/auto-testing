#!/usr/bin/env python3
"""Unit & mutation tests for scripts/rolling_upgrade_rollback.py (UPG-501..UPG-504)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading
import unittest
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client
from scripts import rolling_upgrade_rollback as mod


class _SharedClusterStore:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.lock = threading.Lock()
        self.objects: dict[str, bytes] = {}
        self.meta: dict[str, dict[str, str]] = {}
        self.versions: list[str] = ["1.0.0-old", "1.0.0-old", "1.0.0-old", "1.0.0-old"]
        self.ready: list[bool] = [True, True, True, True]

    def is_mixed(self) -> bool:
        return len(set(self.versions)) > 1


def _make_node_handler(store: _SharedClusterStore, node_index: int):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
            self.send_response(status)
            hdrs = dict(headers or {})
            hdrs["Content-Length"] = str(len(body))
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_PUT(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            auth = self.headers.get("Authorization", "")
            if "legacy-reader/" in auth:
                if store.defect == "adopted_readonly_allows_put":
                    self._send(200)
                else:
                    self._send(403, b"<Error><Code>AccessDenied</Code></Error>")
                return
            with store.lock:
                if "/" in self.path.lstrip("/"):
                    store.objects[self.path] = body
                    store.meta[self.path] = {
                        k.lower(): v for k, v in self.headers.items() if k.lower().startswith("x-amz-meta-")
                    }
            self._send(200)

        def do_GET(self):
            if self.path == "/minio/health/ready":
                self._send(200 if store.ready[node_index] else 503, b"ready" if store.ready[node_index] else b"not ready")
                return
            with store.lock:
                if store.defect == "mixed_get_503" and store.is_mixed():
                    self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                    return
                if store.defect == "rollback_get_503" and store.versions[node_index] == "1.0.0-old" and "written-on-new" in self.path:
                    self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                    return
                data = store.objects.get(self.path)
                if data is None:
                    self._send(404, b"<Error><Code>NoSuchKey</Code></Error>")
                    return
                if store.defect == "corrupt_readback" and "written-on-new" in self.path:
                    data = b"corrupted!"
                hdrs = dict(store.meta.get(self.path, {}))
                if store.defect == "drop_adopted_meta":
                    hdrs.pop("x-amz-meta-source", None)
                self._send(200, data, hdrs)

        def do_DELETE(self):
            with store.lock:
                store.objects.pop(self.path, None)
            self._send(204)

    return Handler


class _MockNodeController:
    def __init__(self, store: _SharedClusterStore, endpoints: list[str], old_sha: str, new_sha: str) -> None:
        self.store = store
        self._endpoints = endpoints
        self.old_sha = old_sha
        self.new_sha = new_sha

    def node_endpoints(self) -> list[str]:
        return list(self._endpoints)

    def switch_node_version(self, node_index: int, target_version: str) -> dict[str, Any]:
        with self.store.lock:
            self.store.versions[node_index] = target_version
            if self.store.defect == "node_not_ready" and node_index == 1:
                self.store.ready[node_index] = False
        sha = self.new_sha if target_version == "1.0.0-new" else self.old_sha
        if self.store.defect == "wrong_binary_sha" and node_index == 2:
            sha = "f" * 64
        return {"version": target_version, "binary_sha256": sha, "ready": self.store.ready[node_index]}

    def check_node_ready(self, endpoint: str) -> tuple[int, str]:
        idx = self._endpoints.index(endpoint)
        return (200, "ok") if self.store.ready[idx] else (503, "not ready")


class _MockPackageAdoptionController:
    def __init__(self, store: _SharedClusterStore, endpoint: str) -> None:
        self.store = store
        self.endpoint = endpoint

    def upgrade_package_preserve_env(
        self, env_path: str, custom_entries: Mapping[str, str], non_root_uid: int
    ) -> dict[str, Any]:
        env_after = dict(custom_entries)
        if self.store.defect == "clobber_env":
            env_after["RUSTFS_CUSTOM_MARKER"] = "default-overwritten"
        non_root = {
            "exit_code": 1,
            "silent_http_500": False,
            "diagnostic": f"data directory /data/rustfs not writable by uid {non_root_uid}: permission denied",
        }
        if self.store.defect == "silent_500_uid":
            non_root = {"exit_code": 0, "silent_http_500": True, "diagnostic": ""}
        return {
            "env_path": env_path,
            "env_after": env_after,
            "package_upgrade_exit_code": 0,
            "non_root_uid_check": non_root,
        }

    def adopt_minio_data_dir(self, fixture: Mapping[str, Any]) -> dict[str, Any]:
        if self.store.defect == "adoption_startup_fail":
            return {"startup_ok": False, "error": "cannot parse .minio.sys/format.json"}
        with self.store.lock:
            self.store.objects["/minio-adopted-bucket/docs/report.txt"] = b"legacy-minio-object-bytes"
            self.store.meta["/minio-adopted-bucket/docs/report.txt"] = {"x-amz-meta-source": "minio-legacy"}
        return {"startup_ok": True, "endpoint": self.endpoint}


class RollingUpgradeRollbackTests(unittest.TestCase):
    def _run_case(self, case_id: str, defect: str | None = None):
        store = _SharedClusterStore(defect=defect)
        servers = []
        threads = []
        endpoints = []
        for idx in range(4):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_node_handler(store, idx))
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            servers.append(srv)
            threads.append(t)
            endpoints.append(f"http://127.0.0.1:{srv.server_port}")
        try:
            old_sha = "1" * 64
            new_sha = "2" * 64
            client = SigV4Client(endpoints[0], "rustfsadmin", "rustfsadmin")
            ctx = mod.RollingUpgradeContext(
                client=client,
                node_controller=_MockNodeController(store, endpoints, old_sha, new_sha),
                package_controller=_MockPackageAdoptionController(store, endpoints[0]),
                old_version="1.0.0-old",
                new_version="1.0.0-new",
                expected_old_sha256=old_sha,
                expected_new_sha256=new_sha,
                probe_iterations_per_node=4,
                probe_interval_s=0.0,
            )
            _, fn = mod.CASES[case_id]
            return fn(ctx)
        finally:
            for srv in servers:
                srv.shutdown()
                srv.server_close()
            for t in threads:
                t.join(timeout=2)

    def test_all_four_upgrade_cases_pass_against_compliant_cluster(self):
        for cid in ("UPG-501", "UPG-502", "UPG-503", "UPG-504"):
            with self.subTest(case=cid):
                res = self._run_case(cid)
                self.assertIsInstance(res, dict)

    def test_mutations_fail_every_upgrade_oracle(self):
        cases = [
            ("UPG-501", "mixed_get_503"),
            ("UPG-501", "wrong_binary_sha"),
            ("UPG-501", "node_not_ready"),
            ("UPG-502", "rollback_get_503"),
            ("UPG-502", "corrupt_readback"),
            ("UPG-503", "clobber_env"),
            ("UPG-503", "silent_500_uid"),
            ("UPG-504", "adoption_startup_fail"),
            ("UPG-504", "drop_adopted_meta"),
            ("UPG-504", "adopted_readonly_allows_put"),
        ]
        for cid, defect in cases:
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run_case(cid, defect=defect)


if __name__ == "__main__":
    unittest.main()
