"""Tests for the timed-out admin heal follow-up regression probe (backlog#3376)."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from scripts.heal_timeout_followup import (
    ROOT_INTENT_PREFIX,
    ROOT_REPORT_PREFIX,
    ROOT_TERMINAL_PREFIX,
    canonical_query,
    exercise,
    sigv4_headers,
    verify_finished_status_response,
    verify_heal_start_response,
    verify_retired_timeout_journal,
    verify_timeout_status_response,
)


class HealTimeoutFollowupTests(unittest.TestCase):
    def test_canonical_query_and_sigv4_sign_client_token(self):
        self.assertEqual(canonical_query([("b", "2"), ("a", "1/2")]), "a=1%2F2&b=2")
        headers = sigv4_headers(
            "127.0.0.1:9000",
            "access-key",
            "secret-key",
            "POST",
            "/rustfs/admin/v3/heal/",
            [("clientToken", "task-123")],
        )
        self.assertIn("Credential=access-key/", headers["Authorization"])
        self.assertNotIn("content-type", headers)

    def test_start_verifier_accepts_fresh_token_and_rejects_409_or_reuse(self):
        token = verify_heal_start_response(200, b'{"clientToken":"tok-2","startTime":"2026-11-30T00:00:00Z"}', forbidden_tokens={"tok-1"})
        self.assertEqual(token, "tok-2")

        with self.assertRaisesRegex(ValueError, "HTTP 409"):
            verify_heal_start_response(
                409,
                b"<Error><Code>OperationAborted</Code><Message>heal request not admitted: admission=dropped, reason=already_running</Message></Error>",
            )
        with self.assertRaisesRegex(ValueError, "reused"):
            verify_heal_start_response(200, b'{"clientToken":"tok-1"}', forbidden_tokens={"tok-1"})
        with self.assertRaisesRegex(ValueError, "omitted clientToken"):
            verify_heal_start_response(200, b'{"clientToken":""}')

    def test_timeout_and_finished_status_verifiers(self):
        timeout_body = json.dumps({
            "summary": "stopped",
            "detail": "heal task timed out",
            "outcome": {"execution": {"state": "aborted", "reason": "deadline"}, "coverage": "partial"},
        }).encode("utf-8")
        self.assertEqual(verify_timeout_status_response(200, timeout_body)["summary"], "stopped")

        for bad in (
            {"summary": "notFound", "detail": "heal task not found or expired"},
            {"summary": "running", "detail": "", "outcome": {"execution": {"state": "running"}}},
            {"summary": "stopped", "detail": "heal task cancelled", "outcome": {"execution": {"state": "aborted", "reason": "cancelled"}}},
            {"summary": "stopped", "detail": "wrong detail", "outcome": {"execution": {"state": "aborted", "reason": "deadline"}}},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify_timeout_status_response(200, json.dumps(bad).encode("utf-8"))

        finished_body = json.dumps({
            "summary": "finished",
            "detail": "",
            "outcome": {"execution": {"state": "completed"}, "coverage": "complete"},
        }).encode("utf-8")
        self.assertEqual(verify_finished_status_response(200, finished_body)["summary"], "finished")

        with self.assertRaises(ValueError):
            verify_finished_status_response(200, timeout_body)

    def test_journal_verifier_requires_retired_intent_and_timeout_receipt(self):
        task_id = "heal-task-timeout-1"
        terminal = {
            "schema": 1,
            "task_id": task_id,
            "heal_type": {"type": "cluster"},
            "status": "Timeout",
            "options": {},
            "progress": None,
            "completed_at": {"secs_since_epoch": 1796000000, "nanos_since_epoch": 0},
        }
        report = {
            "schema": 1,
            "terminal": terminal,
            "outcome": {"execution": {"state": "aborted", "reason": "deadline"}},
            "progress": None,
            "result_items_truncated": False,
            "seqed_items": [],
            "next_seq": 0,
            "min_seq": 0,
        }

        with tempfile.TemporaryDirectory() as directory:
            disks = [Path(directory) / f"disk-{i}" for i in range(4)]
            for disk in disks:
                (disk / ".rustfs.sys").mkdir(parents=True)
            (disks[0] / ".rustfs.sys" / f"{ROOT_TERMINAL_PREFIX}{task_id}.json").write_text(json.dumps(terminal), encoding="utf-8")
            (disks[0] / ".rustfs.sys" / f"{ROOT_REPORT_PREFIX}{task_id}.json").write_text(json.dumps(report), encoding="utf-8")

            proof = verify_retired_timeout_journal(disks, task_id)
            self.assertEqual(proof, {"ownerDisk": "disk-0", "taskId": task_id, "status": "Timeout"})

            # Retained pending intent must fail the verifier (pre-fix regression behavior).
            intent_path = disks[0] / ".rustfs.sys" / f"{ROOT_INTENT_PREFIX}{task_id}.json"
            intent_path.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "pending intent"):
                verify_retired_timeout_journal(disks, task_id)
            intent_path.unlink()

            # Wrong status on terminal receipt must fail.
            bad_terminal = {**terminal, "status": "Cancelled"}
            (disks[0] / ".rustfs.sys" / f"{ROOT_TERMINAL_PREFIX}{task_id}.json").write_text(json.dumps(bad_terminal), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "terminal receipt"):
                verify_retired_timeout_journal(disks, task_id)

    @unittest.skipUnless(os.environ.get("RUSTFS_BIN"), "set RUSTFS_BIN to test a local RustFS binary")
    def test_heal_timeout_followup_on_local_binary(self):
        exercise(Path(os.environ["RUSTFS_BIN"]))


if __name__ == "__main__":
    unittest.main()
