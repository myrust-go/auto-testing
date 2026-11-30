#!/usr/bin/env python3
"""Unit tests for the all-in-one six-responsibility scanner validation suite."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validation_report import validate_results
from scripts.validation_scanner_all_in_one.oracles import (
    ALL_IN_ONE_CASES,
    SCANNER_WORK_SOURCES,
    correlate_scanner_deep_heal_journal,
    evaluate_case_oracles,
    verify_inv1_heal_before_propagate,
    verify_inv2_no_resurrection,
    verify_inv3_worm_supremacy,
    verify_inv4_ilm_replication_convergence,
    verify_inv5_certified_usage_ground_truth,
    verify_inv6_all_sources_anti_starvation,
    verify_inv7_unrecoverable_bitrot_containment,
    verify_inv8_cleanup_and_zero_orphan_residue,
)
from scripts.validation_scanner_all_in_one.runner import (
    LiveAllInOneDriver,
    execute_case,
    main as runner_main,
)
from scripts.validation_scanner_all_in_one.topology import (
    DEFAULT_ALL_IN_ONE_ENV,
    FleetLease,
    build_topology,
    render_systemd_env,
    validate_topology_spec,
)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _make_scanner_status(
    *,
    base: int = 0,
    checked: int = 20,
    queued: int = 5,
    executed: int = 5,
    failed: int = 0,
    missed: int = 0,
    zero_source: str | None = None,
) -> dict:
    sources = {}
    for src in SCANNER_WORK_SOURCES:
        if src == zero_source:
            sources[src] = {
                "checked": base,
                "queued": base,
                "executed": base,
                "failed": 0,
                "skipped": 0,
                "missed": 0,
            }
        else:
            sources[src] = {
                "checked": base + checked,
                "queued": base + queued,
                "executed": base + executed,
                "failed": failed if src in {"bitrot", "heal"} else 0,
                "skipped": 0,
                "missed": missed,
            }
    return {"work_sources": sources}


def _make_certified_usage_snapshot(cycle: int, epoch: int, buckets: dict[str, dict]) -> dict:
    buckets_usage = {}
    for bkt, stats in buckets.items():
        buckets_usage[bkt] = {
            "objects_count": stats["count"],
            "size": stats["size"],
            "versions_count": stats["versions"],
            "delete_markers_count": stats["markers"],
            "usage_value_state": stats.get("state", "certified"),
            "usage_certification": (
                None
                if stats.get("state", "certified") == "observed"
                else {
                    "epoch": epoch,
                    "cycle": cycle,
                    "certified_at": {"secs_since_epoch": 1735689600, "nanos_since_epoch": 0},
                }
            ),
        }
    return {
        "scanner_cycle": cycle,
        "scanner_epoch": epoch,
        "usage_snapshot_complete": True,
        "usage_snapshot_converged": True,
        "usage_snapshot_partial": False,
        "usage_snapshot_observational": False,
        "usage_snapshot_admin_projection": False,
        "usage_snapshot_pending_buckets": [],
        "buckets_usage": buckets_usage,
    }


def _make_journal_events(bucket: str, key: str, *, scan_mode: str = "Deep", source: str = "scanner") -> dict:
    return {
        "vm000": [
            {
                "timestamp": "2026-11-30T01:00:00Z",
                "target": "rustfs::scanner",
                "event": "scanner_cycle_state",
                "state": "started",
                "cycle": 12,
                "scan_mode": scan_mode,
            },
            {
                "timestamp": "2026-11-30T01:00:02Z",
                "target": "rustfs::scanner::folder",
                "event": "scanner_heal_admission",
                "state": "request_started",
                "bucket": bucket,
                "object": key,
            },
            {
                "timestamp": "2026-11-30T01:00:03Z",
                "target": "rustfs::heal::channel",
                "state": "start_received",
                "request_id": "heal-task-001",
                "bucket": bucket,
                "object_prefix": key,
            },
            {
                "timestamp": "2026-11-30T01:00:03Z",
                "target": "rustfs::heal::manager",
                "message": "Heal queue request accepted",
                "request_id": "heal-task-001",
                "source": source,
                "result": "accepted",
            },
            {
                "timestamp": "2026-11-30T01:00:04Z",
                "target": "rustfs::heal::task",
                "task_id": "heal-task-001",
                "bucket": bucket,
                "object": key,
            },
            {
                "timestamp": "2026-11-30T01:00:05Z",
                "target": "rustfs::heal::manager",
                "state": "task_completed",
                "task_id": "heal-task-001",
            },
            {
                "timestamp": "2026-11-30T01:00:10Z",
                "target": "rustfs::scanner",
                "event": "scanner_cycle_state",
                "state": "completed",
                "cycle": 12,
                "scan_mode": scan_mode,
            },
        ]
    }


def _healthy_observations() -> dict:
    payload_sha = _sha("cold-bitrot-payload")
    worm_sha = _sha("worm-payload")
    ground_truth = {
        "aio-test-usage-ilm": {"count": 10, "size": 40960, "versions": 14, "markers": 2},
        "aio-test-site-repl": {"count": 6, "size": 24576, "versions": 6, "markers": 0},
    }
    return {
        "scanner_status_before": _make_scanner_status(base=10, checked=0, queued=0, executed=0),
        "scanner_status_after": _make_scanner_status(base=10, checked=40, queued=12, executed=12),
        "leader_epoch_trace": [
            {"leader_epoch": 1, "scanner_cycle": 10},
            {"leader_epoch": 2, "scanner_cycle": 11},
            {"leader_epoch": 2, "scanner_cycle": 12},
        ],
        "require_checkpoint_resume": True,
        "checkpoint_resumed": True,
        "lock_timeout_503_count": 0,
        "bitrot_propagated_objects": [
            {
                "bucket": "aio-test-bitrot-heal",
                "key": "cold/object-01.bin",
                "expected_sha256": payload_sha,
                "site_a_repaired_sha256": payload_sha,
                "physical_shards_intact": True,
                "transitioned_to_tier": True,
                "warm_tier_sha256": payload_sha,
                "replicated_to_site_b": True,
                "site_b_sha256": payload_sha,
            }
        ],
        "deleted_targets": [
            {
                "bucket": "aio-test-usage-ilm",
                "key": "expired/old-obj.bin",
                "version_id": "v-expired-1",
                "sites": ["site_a", "site_b"],
            }
        ],
        "post_recovery_inventories": {
            "site_a": {
                "aio-test-usage-ilm": {
                    "IsTruncated": False,
                    "Versions": [{"Key": "live/keep.bin", "VersionId": "v-live-1", "IsLatest": True, "Size": 1024, "ETag": "e1"}],
                    "DeleteMarkers": [{"Key": "expired/old-obj.bin", "VersionId": "dm-1", "IsLatest": True}],
                }
            },
            "site_b": {
                "aio-test-usage-ilm": {
                    "IsTruncated": False,
                    "Versions": [{"Key": "live/keep.bin", "VersionId": "v-live-1", "IsLatest": True, "Size": 1024, "ETag": "e1"}],
                    "DeleteMarkers": [{"Key": "expired/old-obj.bin", "VersionId": "dm-1", "IsLatest": True}],
                }
            },
        },
        "worm_objects": [
            {
                "bucket": "aio-test-usage-ilm",
                "key": "worm/compliance.bin",
                "version_id": "v-comp-1",
                "protection": "COMPLIANCE",
                "retention_mode": "COMPLIANCE",
                "present_after_test": True,
                "expected_sha256": worm_sha,
                "observed_sha256": worm_sha,
                "delete_attempt_rejected": True,
            },
            {
                "bucket": "aio-test-usage-ilm",
                "key": "worm/governance.bin",
                "version_id": "v-gov-1",
                "protection": "GOVERNANCE",
                "retention_mode": "GOVERNANCE",
                "present_after_test": True,
                "expected_sha256": worm_sha,
                "observed_sha256": worm_sha,
                "delete_attempt_rejected": True,
            },
            {
                "bucket": "aio-test-usage-ilm",
                "key": "worm/legal-hold.bin",
                "version_id": "v-lh-1",
                "protection": "LEGAL_HOLD",
                "legal_hold_status": "ON",
                "present_after_test": True,
                "expected_sha256": worm_sha,
                "observed_sha256": worm_sha,
                "delete_attempt_rejected": True,
            },
        ],
        "ilm_replication": {
            "pending_queue_count_after": 0,
            "failed_queue_count_after": 0,
            "bidirectional_loop_events": 0,
            "expected_replicated_delete_markers": ["expired/old-obj.bin"],
            "observed_replicated_delete_markers": ["expired/old-obj.bin"],
            "site_a_final_versions": ["live/keep.bin@v-live-1"],
            "site_b_final_versions": ["live/keep.bin@v-live-1"],
        },
        "usage_convergence": {
            "fence_cycle": 10,
            "fence_epoch": 2,
            "snapshots": [
                {"endpoint_index": 0, "snapshot": _make_certified_usage_snapshot(10, 2, ground_truth)},
                {"endpoint_index": 0, "snapshot": _make_certified_usage_snapshot(12, 2, ground_truth)},
            ],
            "ground_truth_buckets": ground_truth,
        },
        "unrecoverable_bitrot": {
            "corrupted_shards": 5,
            "parity_shards": 4,
            "unrecoverable_object_count": 1,
            "isolated_error_recorded": True,
            "subsequent_cycles_completed": 3,
            "mrf_retry_count": 2,
            "max_allowed_mrf_retries": 5,
            "healthy_duties_unblocked": True,
        },
        "journal": {
            "events_by_node": _make_journal_events("aio-test-bitrot-heal", "cold/object-01.bin"),
            "targets": [{"bucket": "aio-test-bitrot-heal", "key": "cold/object-01.bin"}],
        },
        "cleanup": {
            "status": "PASS",
            "remaining_owned_buckets": [],
            "orphan_files": [],
            "lease_released": True,
            "lingering_mrf_entries": 0,
        },
    }


class TopologyAndLeaseTests(unittest.TestCase):
    def test_full_4x4_rep2_tier_topology_and_env_flags(self) -> None:
        spec = build_topology("all-in-one-4x4-rep2-tier", run_prefix="aio-unit")
        self.assertEqual(spec.profile, "all-in-one-4x4-rep2-tier")
        self.assertEqual(len(spec.site_a.nodes), 4)
        self.assertEqual(spec.site_a.port, 9000)
        self.assertEqual(spec.site_b.port, 19000)
        self.assertEqual(spec.warm_tier.port, 19001)
        self.assertTrue(spec.use_fleet_lease)
        for key, value in DEFAULT_ALL_IN_ONE_ENV.items():
            self.assertEqual(spec.site_a.env[key], value)
        systemd = render_systemd_env(spec.site_a.env)
        self.assertIn('Environment="RUSTFS_SCANNER_ENABLED=true"', systemd)
        self.assertIn('Environment="RUSTFS_ILM_DEBUG_DAY_SECS=10"', systemd)

    def test_smoke_profile_topology(self) -> None:
        spec = build_topology("smoke", run_prefix="aio-smoke")
        self.assertEqual(spec.profile, "smoke-single-4disk")
        self.assertEqual(len(spec.site_a.nodes), 1)
        self.assertEqual(spec.site_a.disks_per_node, 4)
        self.assertEqual(spec.seed_objects, 200)
        self.assertFalse(spec.use_fleet_lease)

    def test_disabled_duty_flag_or_endpoint_collision_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "RUSTFS_HEAL_AUTO_HEAL_ENABLE=true"):
            build_topology("smoke", extra_env={"RUSTFS_HEAL_AUTO_HEAL_ENABLE": "false"})
        with self.assertRaisesRegex(ValueError, "endpoint collision"):
            build_topology(
                "smoke",
                site_a_endpoints=["http://127.0.0.1:9000"],
                site_b_endpoint="http://127.0.0.1:9000",
            )
        with self.assertRaisesRegex(ValueError, "at least 4 nodes"):
            build_topology("all-in-one-4x4-rep2-tier", nodes=["vm000", "vm001"])

    def test_fleet_lease_integrates_with_functional_environment(self) -> None:
        spec = build_topology("all-in-one-4x4-rep2-tier", run_prefix="aio-lease")
        calls: list[tuple[str, str]] = []

        def fake_remote(node: str, user: str, mode: str, value: dict) -> None:
            calls.append((node, mode))

        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "lease.json"
            lease = FleetLease(
                spec,
                suite="scanner-all-in-one",
                env={
                    "GITHUB_RUN_ID": "42",
                    "GITHUB_RUN_ATTEMPT": "1",
                    "RUSTFS_NODES": "vm000 vm001 vm002 vm003",
                    "RUSTFS_SSH_USER": "azureuser",
                },
                receipt_path=receipt_path,
                execute=fake_remote,
            )
            entered = lease.enter()
            self.assertEqual(entered["state"], "owned")
            finished = lease.finish("success")
            self.assertEqual(finished["state"], "clean")
            self.assertTrue(receipt_path.is_file())
            self.assertEqual(sum(1 for _, m in calls if m == "enter"), 4)
            self.assertEqual(sum(1 for _, m in calls if m == "finish"), 4)


class InvariantOracleTests(unittest.TestCase):
    def test_all_eight_invariants_and_journal_pass_on_healthy_fixture(self) -> None:
        obs = _healthy_observations()
        self.assertTrue(verify_inv1_heal_before_propagate(obs).passed)
        self.assertTrue(verify_inv2_no_resurrection(obs).passed)
        self.assertTrue(verify_inv3_worm_supremacy(obs).passed)
        self.assertTrue(verify_inv4_ilm_replication_convergence(obs).passed)
        self.assertTrue(verify_inv5_certified_usage_ground_truth(obs).passed)
        self.assertTrue(verify_inv6_all_sources_anti_starvation(obs).passed)
        self.assertTrue(verify_inv7_unrecoverable_bitrot_containment(obs).passed)
        self.assertTrue(verify_inv8_cleanup_and_zero_orphan_residue(obs).passed)
        self.assertTrue(
            correlate_scanner_deep_heal_journal(
                obs["journal"]["events_by_node"], obs["journal"]["targets"]
            ).passed
        )

    def test_inv1_detects_corrupt_tier_or_replica_propagation(self) -> None:
        obs = _healthy_observations()
        obs["bitrot_propagated_objects"][0]["warm_tier_sha256"] = _sha("corrupted")
        res = verify_inv1_heal_before_propagate(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("Warm Tier received corrupt payload" in v for v in res.violations))

    def test_inv2_detects_resurrected_version_after_mrf_replay(self) -> None:
        obs = _healthy_observations()
        obs["post_recovery_inventories"]["site_a"]["aio-test-usage-ilm"]["Versions"].append(
            {"Key": "expired/old-obj.bin", "VersionId": "v-expired-1", "IsLatest": False, "Size": 100, "ETag": "z"}
        )
        res = verify_inv2_no_resurrection(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("resurrected" in v for v in res.violations))

    def test_inv3_detects_worm_deletion_violation(self) -> None:
        obs = _healthy_observations()
        obs["worm_objects"][0]["present_after_test"] = False
        res = verify_inv3_worm_supremacy(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("disappeared" in v for v in res.violations))

    def test_inv4_detects_bidirectional_replication_loop_and_stuck_queue(self) -> None:
        obs = _healthy_observations()
        obs["ilm_replication"]["bidirectional_loop_events"] = 3
        obs["ilm_replication"]["pending_queue_count_after"] = 4
        res = verify_inv4_ilm_replication_convergence(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("loop detected" in v for v in res.violations))
        self.assertTrue(any("did not drain to 0 pending" in v for v in res.violations))

    def test_inv5_detects_uncertified_usage_and_inflation(self) -> None:
        obs = _healthy_observations()
        obs["usage_convergence"]["snapshots"][-1]["snapshot"]["buckets_usage"]["aio-test-site-repl"]["usage_value_state"] = "carried"
        res = verify_inv5_certified_usage_ground_truth(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("expected 'certified'" in v for v in res.violations))

        obs2 = _healthy_observations()
        obs2["usage_convergence"]["snapshots"][-1]["snapshot"]["buckets_usage"]["aio-test-site-repl"]["objects_count"] = 12
        res2 = verify_inv5_certified_usage_ground_truth(obs2)
        self.assertFalse(res2.passed)
        self.assertTrue(any("count mismatch" in v for v in res2.violations))

    def test_inv6_rejects_any_vacuous_scanner_work_source(self) -> None:
        for src in SCANNER_WORK_SOURCES:
            with self.subTest(vacuous_source=src):
                obs = _healthy_observations()
                obs["scanner_status_after"] = _make_scanner_status(
                    base=10, checked=40, queued=12, executed=12, zero_source=src
                )
                res = verify_inv6_all_sources_anti_starvation(obs)
                self.assertFalse(res.passed)
                self.assertTrue(any(f"'{src}'" in v and "anti-vacuity" in v for v in res.violations))

    def test_inv6_detects_leader_epoch_regression_and_lock_timeout(self) -> None:
        obs = _healthy_observations()
        obs["leader_epoch_trace"].append({"leader_epoch": 1, "scanner_cycle": 5})
        obs["lock_timeout_503_count"] = 2
        res = verify_inv6_all_sources_anti_starvation(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("regressed" in v for v in res.violations))
        self.assertTrue(any("503" in v for v in res.violations))

    def test_inv7_detects_scanner_stall_and_mrf_retry_storm(self) -> None:
        obs = _healthy_observations()
        obs["unrecoverable_bitrot"]["subsequent_cycles_completed"] = 0
        obs["unrecoverable_bitrot"]["mrf_retry_count"] = 99
        res = verify_inv7_unrecoverable_bitrot_containment(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("stalled" in v for v in res.violations))
        self.assertTrue(any("retry storm" in v for v in res.violations))

    def test_inv8_detects_leaked_bucket_or_orphan_files(self) -> None:
        obs = _healthy_observations()
        obs["cleanup"]["orphan_files"] = ["/data/rustfs1/.tmp/orphan-part.1"]
        obs["cleanup"]["lease_released"] = False
        res = verify_inv8_cleanup_and_zero_orphan_residue(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("orphan" in v for v in res.violations))
        self.assertTrue(any("lease" in v for v in res.violations))

    def test_journal_correlation_rejects_manual_or_non_deep_heal(self) -> None:
        targets = [{"bucket": "bkt", "key": "k1"}]
        normal_events = _make_journal_events("bkt", "k1", scan_mode="Normal", source="scanner")
        self.assertFalse(correlate_scanner_deep_heal_journal(normal_events, targets).passed)
        manual_events = _make_journal_events("bkt", "k1", scan_mode="Deep", source="manual")
        self.assertFalse(correlate_scanner_deep_heal_journal(manual_events, targets).passed)


class EndToEndReceiptGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.rc_bin = self.root / "rc"
        self.rc_bin.write_bytes(b"fake-rc-binary")
        self.head = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
        ).strip()
        self.manifest = self.root / "candidate.json"
        self.manifest.write_text(
            json.dumps(
                {
                    "package_url": "https://example.invalid/rustfs.deb",
                    "package_sha256": "a" * 64,
                    "binary_sha256": "b" * 64,
                    "source_sha": "c" * 40,
                }
            ),
            encoding="utf-8",
        )
        self.catalog = json.loads((ROOT / "validation-cases.json").read_text(encoding="utf-8"))

    def test_all_three_cases_pass_validation_report_gate(self) -> None:
        obs_file = self.root / "observations.json"
        healthy = _healthy_observations()
        obs_file.write_text(
            json.dumps({case_id: copy.deepcopy(healthy) for case_id in ALL_IN_ONE_CASES}),
            encoding="utf-8",
        )
        artifacts = self.root / "artifacts-pass"
        rc = runner_main(
            [
                "--cases",
                "all",
                "--profile",
                "smoke",
                "--candidate-manifest",
                str(self.manifest),
                "--testing-commit",
                self.head,
                "--validation-artifacts-dir",
                str(artifacts),
                "--rc-bin",
                str(self.rc_bin),
                "--observations-file",
                str(obs_file),
                "-y",
            ]
        )
        self.assertEqual(rc, 0)
        for case_id in ALL_IN_ONE_CASES:
            _, errors = validate_results(
                self.catalog,
                artifacts / "cases",
                gate_statuses=set(),
                gate_cases={case_id},
            )
            self.assertEqual(errors, [], f"validation_report errors for {case_id}: {errors}")

        # Also validate CLI invocation of scripts/validation_report.py directly.
        report_out = self.root / "gate-report.md"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "scripts/validation_report.py"),
                "--catalog",
                str(ROOT / "validation-cases.json"),
                "--results-dir",
                str(artifacts / "cases"),
                "--output",
                str(report_out),
                "--gate-case",
                "scanner.all-in-one.steady-convergence",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Verify generated report.md passes functional_chain_evidence.py verify-report.
        verify_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "scripts/functional_chain_evidence.py"),
                "verify-report",
                "--suite",
                "scanner-all-in-one",
                "--report",
                str(artifacts / "report.md"),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)

    def test_failed_oracle_fails_validation_report_gate(self) -> None:
        broken = _healthy_observations()
        broken["scanner_status_after"] = _make_scanner_status(
            base=10, checked=40, queued=12, executed=12, zero_source="site_replication"
        )
        obs_file = self.root / "broken.json"
        obs_file.write_text(json.dumps(broken), encoding="utf-8")
        artifacts = self.root / "artifacts-fail"
        rc = runner_main(
            [
                "--validation-case",
                "scanner.all-in-one.steady-convergence",
                "--profile",
                "smoke",
                "--candidate-manifest",
                str(self.manifest),
                "--testing-commit",
                self.head,
                "--validation-artifacts-dir",
                str(artifacts),
                "--rc-bin",
                str(self.rc_bin),
                "--observations-file",
                str(obs_file),
                "-y",
            ]
        )
        self.assertEqual(rc, 1)
        _, errors = validate_results(
            self.catalog,
            artifacts / "cases",
            gate_statuses=set(),
            gate_cases={"scanner.all-in-one.steady-convergence"},
        )
        self.assertTrue(any("gate verdict is 'FAIL'" in err for err in errors))

    def test_shell_entrypoint_dry_run_exits_zero(self) -> None:
        proc = subprocess.run(
            [
                "bash",
                str(ROOT / "rustfs-scanner-all-in-one-test.sh"),
                "--validation-case",
                "scanner.all-in-one.steady-convergence",
                "--profile",
                "smoke",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["cases"], ["scanner.all-in-one.steady-convergence"])
        self.assertEqual(parsed["topology"]["profile"], "smoke-single-4disk")

    def test_live_driver_releases_lease_and_populates_all_invariants(self) -> None:
        from scripts.validation_scanner_usage.client import Evidence, ProbeError

        topo = build_topology("smoke", seed_objects=4, run_prefix="aio-live")

        class FakeS3AdminClient:
            def __init__(self) -> None:
                self.buckets: dict[str, dict[str, dict]] = {}
                self.markers: dict[str, list[dict]] = {}
                self.admin_calls = 0

            def s3(self, op: str, *args: object) -> dict:
                tokens = [str(a) for a in args]

                def _arg(flag: str) -> str | None:
                    return tokens[tokens.index(flag) + 1] if flag in tokens else None

                bkt = _arg("--bucket") or ""
                key = _arg("--key") or ""
                vid = _arg("--version-id")
                if op == "create-bucket":
                    self.buckets.setdefault(bkt, {})
                    self.markers.setdefault(bkt, [])
                    return {}
                if op in {
                    "put-bucket-versioning",
                    "put-bucket-lifecycle-configuration",
                    "put-object-retention",
                    "put-object-legal-hold",
                }:
                    if op == "put-object-retention" and vid and vid in self.buckets.get(bkt, {}):
                        self.buckets[bkt][vid]["locked"] = "GOVERNANCE"
                    if op == "put-object-legal-hold" and vid and vid in self.buckets.get(bkt, {}):
                        raw = _arg("--legal-hold") or ""
                        self.buckets[bkt][vid]["legal_hold"] = "ON" in raw
                    return {}
                if op == "put-object":
                    body_path = Path(_arg("--body") or "")
                    payload = body_path.read_bytes()
                    new_vid = f"v{len(self.buckets.setdefault(bkt, {})) + 1}"
                    self.buckets[bkt][new_vid] = {
                        "Key": key,
                        "VersionId": new_vid,
                        "Size": len(payload),
                        "bytes": payload,
                        "locked": None,
                        "legal_hold": False,
                    }
                    return {"VersionId": new_vid}
                if op == "get-object":
                    out_file = Path(tokens[-1])
                    entries = [
                        v
                        for v in self.buckets.get(bkt, {}).values()
                        if v["Key"] == key and (vid is None or v["VersionId"] == vid)
                    ]
                    if not entries:
                        raise ProbeError("NoSuchKey", "FAIL")
                    out_file.write_bytes(entries[-1]["bytes"])
                    return {}
                if op == "delete-object":
                    bypass = "--bypass-governance-retention" in tokens
                    if vid:
                        item = self.buckets.get(bkt, {}).get(vid)
                        if item and (item["legal_hold"] or (item["locked"] and not bypass)):
                            raise ProbeError("AccessDenied", "FAIL")
                        self.buckets.get(bkt, {}).pop(vid, None)
                    else:
                        self.markers.setdefault(bkt, []).append(
                            {"Key": key, "VersionId": f"dm-{len(self.markers.get(bkt, [])) + 1}"}
                        )
                    return {}
                if op == "list-object-versions":
                    return {
                        "Versions": [
                            {"Key": v["Key"], "VersionId": v["VersionId"], "Size": v["Size"], "IsLatest": True}
                            for v in self.buckets.get(bkt, {}).values()
                        ],
                        "DeleteMarkers": list(self.markers.get(bkt, [])),
                    }
                if op == "delete-bucket":
                    self.buckets.pop(bkt, None)
                    self.markers.pop(bkt, None)
                    return {}
                return {}

            def admin(self, path: str) -> dict:
                self.admin_calls += 1
                if path.endswith("/scanner/status"):
                    if self.admin_calls == 1:
                        return _make_scanner_status(base=0, checked=5, queued=1, executed=1)
                    return _make_scanner_status(base=0, checked=35, queued=10, executed=10)
                # /datausageinfo
                cyc = 2 if self.admin_calls <= 2 else 5
                buckets_usage = {}
                for bkt, vers in self.buckets.items():
                    dms = self.markers.get(bkt, [])
                    buckets_usage[bkt] = {
                        "size": sum(v["Size"] for v in vers.values()),
                        "objects_count": len({v["Key"] for v in vers.values()}),
                        "versions_count": len(vers),
                        "delete_markers_count": len(dms),
                        "usage_value_state": "certified",
                        "usage_certification": {
                            "epoch": 1,
                            "cycle": cyc,
                            "certified_at": {"secs_since_epoch": 1735689600, "nanos_since_epoch": 0},
                        },
                    }
                return {
                    "scanner_cycle": cyc,
                    "scanner_epoch": 1,
                    "usage_snapshot_complete": True,
                    "usage_snapshot_converged": True,
                    "usage_snapshot_partial": False,
                    "usage_snapshot_observational": False,
                    "usage_snapshot_admin_projection": False,
                    "usage_snapshot_pending_buckets": [],
                    "buckets_usage": buckets_usage,
                }

        clients: dict[str, FakeS3AdminClient] = {}

        def make_client(eps: tuple[str, ...], _adm: tuple[str, ...]) -> FakeS3AdminClient:
            return clients.setdefault(eps[0], FakeS3AdminClient())

        journal_lines = "\n".join(
            json.dumps(ev)
            for ev in [
                {
                    "timestamp": "2026-11-30T01:00:00Z",
                    "target": "rustfs::scanner",
                    "event": "scanner_cycle_state",
                    "state": "started",
                    "cycle": 3,
                    "scan_mode": "Deep",
                },
                {
                    "timestamp": "2026-11-30T01:00:01Z",
                    "target": "rustfs::scanner::folder",
                    "event": "scanner_heal_admission",
                    "state": "request_started",
                    "bucket": topo.buckets.bitrot_heal_bucket,
                    "object": "cold/bitrot-target.bin",
                },
                {
                    "timestamp": "2026-11-30T01:00:02Z",
                    "target": "rustfs::heal::manager",
                    "message": "Heal queue request accepted",
                    "source": "scanner",
                    "result": "accepted",
                    "task_id": "task-live-1",
                },
                {
                    "timestamp": "2026-11-30T01:00:02Z",
                    "target": "rustfs::heal::task",
                    "task_id": "task-live-1",
                    "bucket": topo.buckets.bitrot_heal_bucket,
                    "object": "cold/bitrot-target.bin",
                },
                {
                    "timestamp": "2026-11-30T01:00:03Z",
                    "target": "rustfs::heal::manager",
                    "state": "task_completed",
                    "task_id": "task-live-1",
                },
                {
                    "timestamp": "2026-11-30T01:00:04Z",
                    "target": "rustfs::scanner",
                    "event": "scanner_cycle_state",
                    "state": "completed",
                    "cycle": 3,
                },
            ]
        )

        def fake_ssh(_node: str, cmd: str) -> dict:
            if "journalctl" in cmd:
                return {"stdout": journal_lines}
            return {"stdout": "FLIPPED\n"}

        ev = Evidence(self.root / "live-driver-ev")
        driver = LiveAllInOneDriver(
            topo,
            ev,
            poll_interval=0.0,
            client_factory=make_client,
            ssh_runner=fake_ssh,
        )
        obs = driver.run_case("scanner.all-in-one.cross-feature-races")
        self.assertTrue(obs["cleanup"]["lease_released"])
        self.assertEqual(obs["cleanup"]["status"], "PASS")
        evaluated = evaluate_case_oracles("scanner.all-in-one.cross-feature-races", obs)
        self.assertTrue(evaluated["passed"], evaluated["violations"])


if __name__ == "__main__":
    unittest.main()
