#!/usr/bin/env python3
"""Verify timed-out admin heal retires its durable intent and admits follow-up heals (backlog#3376)."""

from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.parse import quote

if __package__:
    from .sts_root_regression import stop_process
else:
    from sts_root_regression import stop_process


CASE_ID = "admin.heal-timeout-followup"
HOST = "127.0.0.1"
REGION = "us-east-1"
BUCKET = "heal-timeout-followup"
OBJECT_KEY = "probe.bin"
OBJECT_PAYLOAD = b"heal-timeout-followup-payload-v1"
HEAL_ROOT_PATH = "/rustfs/admin/v3/heal/"
HEAL_BACKGROUND_STATUS_PATH = "/rustfs/admin/v3/background-heal/status"
ROOT_INTENT_PREFIX = "root-heal-"
ROOT_TERMINAL_PREFIX = "terminal-root-heal-"
ROOT_REPORT_PREFIX = "heal-terminal-report-"


def canonical_query(params: list[tuple[str, str]] | tuple[tuple[str, str], ...] = ()) -> str:
    encoded = [
        (quote(str(key), safe="-_.~"), quote(str(value), safe="-_.~"))
        for key, value in params
    ]
    encoded.sort()
    return "&".join(f"{key}={value}" for key, value in encoded)


def sigv4_headers(
    host_port: str,
    access_key: str,
    secret_key: str,
    method: str,
    path: str,
    query: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
    body: bytes = b"",
    content_type: str | None = None,
) -> dict[str, str]:
    amz_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {
        "host": host_port,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if content_type:
        headers["content-type"] = content_type
    elif body:
        headers["content-type"] = "application/json"
    signed_names = sorted(headers)
    signed_headers = ";".join(signed_names)
    canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in signed_names)
    canonical_request = "\n".join([
        method,
        path,
        canonical_query(query),
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    scope = f"{date_stamp}/{REGION}/s3/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = ("AWS4" + secret_key).encode("utf-8")
    for part in (date_stamp, REGION, "s3", "aws4_request"):
        signing_key = hmac.new(signing_key, part.encode("utf-8"), hashlib.sha256).digest()
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
    return headers


def signed_request(
    port: int,
    access_key: str,
    secret_key: str,
    method: str,
    path: str,
    query: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
    body: bytes = b"",
    content_type: str | None = None,
) -> tuple[int, bytes]:
    headers = sigv4_headers(f"{HOST}:{port}", access_key, secret_key, method, path, query, body, content_type)
    qs = canonical_query(query)
    target = f"{path}?{qs}" if qs else path
    with closing(HTTPConnection(HOST, port, timeout=15)) as conn:
        conn.request(method, target, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, response.read()


def verify_heal_start_response(
    status: int,
    body: bytes,
    *,
    forbidden_tokens: set[str] | frozenset[str] = frozenset(),
) -> str:
    text = body.decode("utf-8", "replace")
    if status == 409:
        raise ValueError(f"follow-up non-forceStart admin heal was rejected with HTTP 409: {text}")
    if status != 200:
        raise ValueError(f"admin heal start returned HTTP {status}: {text}")
    parsed = json.loads(text)
    token = parsed.get("clientToken")
    if not isinstance(token, str) or not token.strip():
        raise ValueError(f"admin heal start omitted clientToken: {parsed}")
    if token in forbidden_tokens:
        raise ValueError(f"admin heal start unexpectedly reused previous token {token!r}")
    return token


def verify_timeout_status_response(status: int, body: bytes) -> dict:
    text = body.decode("utf-8", "replace")
    if status != 200:
        raise ValueError(f"admin heal status poll returned HTTP {status}: {text}")
    parsed = json.loads(text)
    summary = parsed.get("summary")
    if summary != "stopped":
        raise ValueError(f"expected timed-out heal summary 'stopped', got {summary!r}: {parsed}")
    outcome = parsed.get("outcome")
    if not isinstance(outcome, dict) or outcome.get("execution") != {"state": "aborted", "reason": "deadline"}:
        raise ValueError(f"expected aborted/deadline execution outcome, got: {parsed}")
    detail = parsed.get("detail")
    if detail != "heal task timed out":
        raise ValueError(f"expected detail 'heal task timed out', got {detail!r}: {parsed}")
    return parsed


def verify_finished_status_response(status: int, body: bytes) -> dict:
    text = body.decode("utf-8", "replace")
    if status != 200:
        raise ValueError(f"admin heal status poll returned HTTP {status}: {text}")
    parsed = json.loads(text)
    summary = parsed.get("summary")
    if summary != "finished":
        raise ValueError(f"expected completed heal summary 'finished', got {summary!r}: {parsed}")
    outcome = parsed.get("outcome")
    if not isinstance(outcome, dict) or outcome.get("execution") != {"state": "completed"}:
        raise ValueError(f"expected completed execution outcome, got: {parsed}")
    return parsed


def verify_retired_timeout_journal(disks: list[Path], task_id: str) -> dict:
    intent_name = f"{ROOT_INTENT_PREFIX}{task_id}.json"
    terminal_name = f"{ROOT_TERMINAL_PREFIX}{task_id}.json"
    report_name = f"{ROOT_REPORT_PREFIX}{task_id}.json"

    retained_intents: list[str] = []
    terminals: list[tuple[Path, dict]] = []
    reports: list[tuple[Path, dict]] = []

    for disk in disks:
        sys_dir = disk / ".rustfs.sys"
        intent_path = sys_dir / intent_name
        if intent_path.exists():
            retained_intents.append(str(intent_path))
        terminal_path = sys_dir / terminal_name
        if terminal_path.exists():
            terminals.append((disk, json.loads(terminal_path.read_text(encoding="utf-8"))))
        report_path = sys_dir / report_name
        if report_path.exists():
            reports.append((disk, json.loads(report_path.read_text(encoding="utf-8"))))

    if retained_intents:
        raise ValueError(f"timed-out admin heal left pending intent file(s) on disk: {retained_intents}")
    if len(terminals) != 1:
        raise ValueError(f"expected exactly 1 terminal receipt for {task_id}, found {len(terminals)}")
    if len(reports) != 1:
        raise ValueError(f"expected exactly 1 terminal report for {task_id}, found {len(reports)}")

    terminal_disk, terminal = terminals[0]
    report_disk, report = reports[0]
    if terminal_disk != report_disk:
        raise ValueError(f"terminal receipt ({terminal_disk}) and report ({report_disk}) live on different disks")
    if terminal.get("schema") != 1 or terminal.get("task_id") != task_id or terminal.get("status") != "Timeout":
        raise ValueError(f"unexpected terminal receipt payload: {terminal}")
    if report.get("schema") != 1 or report.get("terminal") != terminal:
        raise ValueError(f"terminal report does not match terminal receipt: {report}")
    outcome = report.get("outcome")
    if not isinstance(outcome, dict) or outcome.get("execution") != {"state": "aborted", "reason": "deadline"}:
        raise ValueError(f"terminal report outcome is not aborted/deadline: {report}")
    return {"ownerDisk": terminal_disk.name, "taskId": task_id, "status": terminal["status"]}


@contextmanager
def four_disk_rustfs(binary: Path, access_key: str, secret_key: str, root: Path, *, task_timeout_secs: int):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        port = listener.getsockname()[1]
    volumes = []
    for idx in range(4):
        disk = root / f"disk-{idx}"
        disk.mkdir(parents=True, exist_ok=True)
        volumes.append(str(disk))
    (root / "logs").mkdir(exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "NO_PROXY": "*",
        "no_proxy": "*",
        "RUSTFS_UNSAFE_BYPASS_DISK_CHECK": "true",
        "RUSTFS_CONSOLE_ENABLE": "false",
        "RUSTFS_CONSOLE_ADDRESS": f"{HOST}:0",
        "RUSTFS_OBS_LOG_DIRECTORY": str(root / "logs"),
        "RUSTFS_OBS_LOGGER_LEVEL": "warn",
        "RUSTFS_SCANNER_ENABLED": "false",
        "RUSTFS_HEAL_AUTO_HEAL_ENABLE": "false",
        "RUSTFS_HEAL_TASK_TIMEOUT_SECS": str(task_timeout_secs),
    }
    cmd = [
        str(binary.resolve()),
        "--address",
        f"{HOST}:{port}",
        "--access-key",
        access_key,
        "--secret-key",
        secret_key,
        "--region",
        REGION,
        *volumes,
    ]
    with (root / "server.log").open("ab") as log:
        process = subprocess.Popen(
            cmd, env=env, cwd=root, start_new_session=True, stdin=subprocess.DEVNULL, stdout=log, stderr=log
        )
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"RustFS exited during startup ({process.returncode})")
            try:
                with closing(HTTPConnection(HOST, port, timeout=1)) as conn:
                    conn.request("GET", "/health/ready")
                    response = conn.getresponse()
                    response.read()
                    if response.status == 200:
                        break
            except OSError:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("RustFS readiness deadline expired")
        yield port, [Path(v) for v in volumes]
    finally:
        stop_process(process)


def poll_until_terminal(port: int, access_key: str, secret_key: str, token: str, *, timeout_secs: float = 30.0) -> tuple[int, bytes]:
    deadline = time.monotonic() + timeout_secs
    last: tuple[int, bytes] = (0, b"")
    while time.monotonic() < deadline:
        status, body = signed_request(port, access_key, secret_key, "POST", HEAL_ROOT_PATH, [("clientToken", token)])
        last = (status, body)
        if status != 200:
            return status, body
        parsed = json.loads(body.decode("utf-8"))
        if parsed.get("summary") != "running":
            return status, body
        time.sleep(0.1)
    raise TimeoutError(f"heal task {token} remained running after {timeout_secs}s: {last}")


def wait_until_heal_idle(port: int, access_key: str, secret_key: str, *, timeout_secs: float = 15.0) -> dict:
    """Wait until the scheduler finishes active retirement after task status transitions."""
    deadline = time.monotonic() + timeout_secs
    last: tuple[int, bytes] = (0, b"")
    while time.monotonic() < deadline:
        status, body = signed_request(port, access_key, secret_key, "POST", HEAL_BACKGROUND_STATUS_PATH)
        last = (status, body)
        if status == 200:
            parsed = json.loads(body.decode("utf-8"))
            if (
                parsed.get("state") == "idle"
                and parsed.get("healActiveTasks", parsed.get("heal_active_tasks", 0)) == 0
                and parsed.get("healQueueLength", parsed.get("heal_queue_length", 0)) == 0
            ):
                return parsed
        time.sleep(0.05)
    raise TimeoutError(f"heal scheduler did not return to idle within {timeout_secs}s: {last}")


def exercise(binary: Path) -> dict:
    access_key = f"heal-timeout-{secrets.token_hex(6)}"
    secret_key = f"heal-secret-{secrets.token_hex(12)}"
    start_body = json.dumps({
        "recursive": True,
        "remove": False,
        "recreate": False,
        "scanMode": 2,
        "dryRun": False,
        "updateParity": False,
        "nolock": False,
        "readRepair": False,
    }).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="rustfs-heal-3376-") as directory:
        root = Path(directory)

        # Phase 1: zero-second task timeout forces deterministic Timeout completion.
        with four_disk_rustfs(binary, access_key, secret_key, root, task_timeout_secs=0) as (port, disks):
            status, body = signed_request(port, access_key, secret_key, "PUT", f"/{BUCKET}")
            if status != 200:
                raise ValueError(f"CreateBucket failed with HTTP {status}: {body.decode('utf-8', 'replace')}")
            status, body = signed_request(
                port,
                access_key,
                secret_key,
                "PUT",
                f"/{BUCKET}/{OBJECT_KEY}",
                body=OBJECT_PAYLOAD,
                content_type="application/octet-stream",
            )
            if status != 200:
                raise ValueError(f"PutObject failed with HTTP {status}: {body.decode('utf-8', 'replace')}")

            status, body = signed_request(port, access_key, secret_key, "POST", HEAL_ROOT_PATH, body=start_body)
            token1 = verify_heal_start_response(status, body)
            poll_status, poll_body = poll_until_terminal(port, access_key, secret_key, token1)
            verify_timeout_status_response(poll_status, poll_body)
            wait_until_heal_idle(port, access_key, secret_key)

            journal1 = verify_retired_timeout_journal(disks, token1)

            # Follow-up non-forceStart admin heal must be admitted (HTTP 200, not HTTP 409 already_running).
            status, body = signed_request(port, access_key, secret_key, "POST", HEAL_ROOT_PATH, body=start_body)
            token2 = verify_heal_start_response(status, body, forbidden_tokens={token1})
            poll_status, poll_body = poll_until_terminal(port, access_key, secret_key, token2)
            verify_timeout_status_response(poll_status, poll_body)
            wait_until_heal_idle(port, access_key, secret_key)
            verify_retired_timeout_journal(disks, token2)

        # Phase 2: restart the same volume with normal timeout; old receipt stays stopped/deadline and new heal completes.
        with four_disk_rustfs(binary, access_key, secret_key, root, task_timeout_secs=60) as (port, _):
            status, body = signed_request(port, access_key, secret_key, "POST", HEAL_ROOT_PATH, [("clientToken", token1)])
            verify_timeout_status_response(status, body)

            status, body = signed_request(port, access_key, secret_key, "POST", HEAL_ROOT_PATH, body=start_body)
            token3 = verify_heal_start_response(status, body, forbidden_tokens={token1, token2})
            poll_status, poll_body = poll_until_terminal(port, access_key, secret_key, token3)
            verify_finished_status_response(poll_status, poll_body)

            status, body = signed_request(port, access_key, secret_key, "GET", f"/{BUCKET}/{OBJECT_KEY}")
            if status != 200 or body != OBJECT_PAYLOAD:
                raise ValueError(f"post-heal GET failed (HTTP {status}, len={len(body)})")

    return {
        "case_id": CASE_ID,
        "tokens": [token1, token2, token3],
        "retired_journal": journal1,
        "restart_timeout_retained": True,
        "followup_completed": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", required=True, type=Path)
    args = parser.parse_args()
    result = exercise(args.rustfs_bin)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
