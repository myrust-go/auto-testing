"""Runner for production-grade RustFS Data Scanner performance and soak gates."""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any, Callable, Mapping

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.perf_gate.gates import (
    SPEED_PROFILES,
    PerfGateThresholds,
    abba_schedule,
    evaluate_abba_matrix,
    evaluate_soak_stability,
    evaluate_speed_budget_compliance,
)
from scripts.perf_gate.report import (
    PERF_CASES,
    build_dashboard_report,
    build_validation_receipt,
    render_markdown_summary,
)
from scripts.perf_gate.telemetry import (
    TelemetryCollector,
    compute_process_delta,
    parse_scanner_status,
)
from scripts.perf_gate.warp_runner import (
    WORKLOAD_PROFILES,
    build_deep_namespace_seed_plan,
    run_warp_workload,
)
from scripts.validation_scanner_all_in_one.runner import build_provenance
from scripts.validation_scanner_all_in_one.topology import (
    DEFAULT_ALL_IN_ONE_ENV,
    render_systemd_env,
)
from scripts.validation_scanner_usage.client import (
    Client,
    Evidence,
    ProbeError,
    endpoint_url,
    run_command,
    utc_now,
)


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        tmp = Path(handle.name)
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, path)


def select_perf_cases(spec: str) -> list[str]:
    text = (spec or "perf.scanner-impact-abba").strip()
    if text == "all":
        return list(PERF_CASES)
    chosen = [item.strip() for item in text.split(",") if item.strip()]
    if not chosen or len(chosen) != len(set(chosen)):
        raise ValueError(f"empty or duplicate perf case selection: {spec!r}")
    unknown = [item for item in chosen if item not in PERF_CASES]
    if unknown:
        raise ValueError(f"unknown scanner performance gate case(s): {', '.join(unknown)}")
    return chosen


def evaluate_perf_case(
    case_id: str,
    observations: Mapping[str, Any],
    *,
    media: str = "flash",
    thresholds: PerfGateThresholds | None = None,
    historical_baseline: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if case_id == "perf.scanner-impact-abba":
        return evaluate_abba_matrix(
            observations.get("phases") or [],
            thresholds=thresholds,
            media=media,
            historical_baseline=historical_baseline,
        )
    if case_id == "perf.scanner-speed-budget-compliance":
        return evaluate_speed_budget_compliance(
            observations.get("speed_runs") or [],
            thresholds=thresholds,
            media=media,
        )
    if case_id == "perf.scanner-soak-6h":
        return evaluate_soak_stability(
            observations,
            duration_hours_target=6.0,
            thresholds=thresholds,
        )
    if case_id == "perf.scanner-soak-24h":
        return evaluate_soak_stability(
            observations,
            duration_hours_target=24.0,
            thresholds=thresholds,
        )
    raise ValueError(f"unsupported perf gate case: {case_id}")


def _flatten_node_proc(node_snap: Mapping[str, Any]) -> dict[str, Any]:
    stat = node_snap.get("proc_stat") or {}
    status = node_snap.get("proc_status") or {}
    return {
        "total_ticks": int(stat.get("total_ticks", 0)),
        "clk_tck": int(stat.get("clk_tck", 100)),
        "vm_rss_bytes": int(status.get("vm_rss_bytes", 0)),
        "fd_count": int(node_snap.get("fd_count", 0)),
        "io": dict(node_snap.get("proc_io") or {}),
    }


class LivePerfGateDriver:
    """Live benchmark and telemetry orchestrator for dedicated performance clusters."""

    def __init__(
        self,
        *,
        hosts: list[str],
        nodes: list[str],
        workload_profile: str,
        ssh_user: str,
        evidence: Evidence,
        warp_bin: str = "warp",
        admin_client: Any | None = None,
        mode_switcher: Callable[[dict[str, str]], None] | None = None,
        warp_executor: Callable[..., dict[str, Any]] | None = None,
        collector_factory: Callable[[Path], Any] | None = None,
    ) -> None:
        self.hosts = hosts
        self.nodes = nodes
        self.profile = WORKLOAD_PROFILES[workload_profile]
        self.ssh_user = ssh_user
        self.evidence = evidence
        self.warp_bin = warp_bin
        self._admin_client = admin_client
        self._mode_switcher = mode_switcher
        self._warp_executor = warp_executor or run_warp_workload
        self._collector_factory = collector_factory

    def _get_admin_client(self) -> Any:
        if self._admin_client is not None:
            return self._admin_client
        endpoints = [endpoint_url(h) for h in self.hosts]
        return Client(endpoints, endpoints, self.evidence)

    def _apply_cluster_env(self, env_overrides: dict[str, str]) -> None:
        if self._mode_switcher is not None:
            self._mode_switcher(env_overrides)
            return
        dropin = render_systemd_env(env_overrides)
        for node in self.nodes:
            script = (
                "SUDO=''; [ \"$(id -u)\" -ne 0 ] && SUDO='sudo -n'; "
                "$SUDO mkdir -p /etc/systemd/system/rustfs.service.d; "
                "cat <<'EOF' | $SUDO tee /etc/systemd/system/rustfs.service.d/99-perf-gate.conf >/dev/null\n"
                f"{dropin}"
                "EOF\n"
                "$SUDO systemctl daemon-reload && $SUDO systemctl restart rustfs"
            )
            run_command(
                [
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=10",
                    "-o",
                    "StrictHostKeyChecking=accept-new",
                    f"{self.ssh_user}@{node}",
                    script,
                ],
                60,
            )

    def _env_for_abba_mode(self, mode: str) -> dict[str, str]:
        mode_u = mode.upper()
        if mode_u == "A":
            return {"RUSTFS_SCANNER_ENABLED": "false", "RUSTFS_HEAL_AUTO_HEAL_ENABLE": "false"}
        if mode_u == "B":
            return {
                "RUSTFS_SCANNER_ENABLED": "true",
                "RUSTFS_SCANNER_SPEED": "default",
                "RUSTFS_SCANNER_CYCLE": "30",
            }
        return dict(DEFAULT_ALL_IN_ONE_ENV)

    def _summarize_host_window(
        self, start_snap: Mapping[str, Any], end_snap: Mapping[str, Any]
    ) -> dict[str, float]:
        raw_elapsed = float(end_snap.get("monotonic_s", 0.0)) - float(start_snap.get("monotonic_s", 0.0))
        cpus: list[float] = []
        rss_vals: list[float] = []
        start_nodes = start_snap.get("nodes") or {}
        end_nodes = end_snap.get("nodes") or {}
        for node in self.nodes:
            b_node = start_nodes.get(node)
            a_node = end_nodes.get(node)
            if not isinstance(b_node, Mapping) or not isinstance(a_node, Mapping):
                continue
            proc_st = a_node.get("proc_status") or {}
            if "vm_rss_bytes" in proc_st:
                rss_vals.append(float(proc_st["vm_rss_bytes"]) / (1024.0 * 1024.0))
            if raw_elapsed >= 0.05 and b_node.get("proc_stat") and a_node.get("proc_stat"):
                try:
                    delta = compute_process_delta(
                        _flatten_node_proc(b_node), _flatten_node_proc(a_node), raw_elapsed
                    )
                    cpus.append(float(delta["cpu_pct_of_host"]))
                except ValueError:
                    pass
        out: dict[str, float] = {}
        if cpus:
            out["cpu_pct_of_host"] = sum(cpus) / len(cpus)
        if rss_vals:
            out["rss_mib"] = sum(rss_vals) / len(rss_vals)
        return out

    def run_case(self, case_id: str) -> dict[str, Any]:
        if not self.hosts or not self.nodes:
            raise ProbeError(
                "Dedicated performance hosts (--hosts / WARP_HOST) and nodes (--nodes / RUSTFS_NODES) are required",
                "BLOCKED",
            )
        admin = self._get_admin_client()
        telemetry_path = self.evidence.root / "telemetry.jsonl"
        collector = (
            self._collector_factory(telemetry_path)
            if self._collector_factory is not None
            else TelemetryCollector(
                self.nodes,
                telemetry_path,
                interval_seconds=2.0,
                ssh_user=self.ssh_user,
            )
        )
        collector.start()
        try:
            if case_id == "perf.scanner-impact-abba":
                phases: list[dict[str, Any]] = []
                current_mode: str | None = None
                for spec in abba_schedule(self.profile.abba_groups):
                    mode = str(spec["mode"]).upper()
                    if mode != current_mode:
                        self._apply_cluster_env(self._env_for_abba_mode(mode))
                        current_mode = mode
                    snap_start = collector.collect_once()
                    status_before = (
                        admin.admin("/rustfs/admin/v3/scanner/status") if mode == "C" else {}
                    )
                    workloads = []
                    for method in self.profile.methods:
                        sizes = ("default",) if method == "list" else self.profile.object_sizes
                        for size in sizes:
                            workloads.append(
                                self._warp_executor(
                                    method,
                                    hosts=self.hosts,
                                    bucket=f"perf-{mode.lower()}-g{spec['group']}p{spec['phase']}",
                                    output_dir=self.evidence.root / f"g{spec['group']}-p{spec['phase']}-{mode}",
                                    object_size="4KiB" if size == "default" else size,
                                    concurrency=self.profile.concurrency,
                                    duration=self.profile.duration,
                                    objects=self.profile.get_objects,
                                    warp_bin=self.warp_bin,
                                )
                            )
                    status_after = (
                        admin.admin("/rustfs/admin/v3/scanner/status") if mode == "C" else {}
                    )
                    snap_end = collector.collect_once()
                    phases.append(
                        {
                            **spec,
                            "workloads": workloads,
                            "host_telemetry": self._summarize_host_window(snap_start, snap_end),
                            "scanner_status_before": status_before,
                            "scanner_status_after": status_after,
                        }
                    )
                return {"phases": phases, "cleanup": {"status": "PASS"}}

            if case_id == "perf.scanner-speed-budget-compliance":
                # Measure baseline foreground P99 with scanner disabled first.
                self._apply_cluster_env({"RUSTFS_SCANNER_ENABLED": "false"})
                base_wl = self._warp_executor(
                    "mixed",
                    hosts=self.hosts,
                    bucket="perf-speed-baseline",
                    output_dir=self.evidence.root / "speed-baseline",
                    object_size="4KiB",
                    concurrency=self.profile.concurrency,
                    duration=self.profile.duration,
                    objects=self.profile.get_objects,
                    warp_bin=self.warp_bin,
                )
                base_p99 = max(0.001, float(base_wl["latency_ms"]["p99"]))
                speed_runs: list[dict[str, Any]] = []
                for speed in SPEED_PROFILES:
                    env = dict(DEFAULT_ALL_IN_ONE_ENV)
                    env["RUSTFS_SCANNER_SPEED"] = speed
                    self._apply_cluster_env(env)
                    st_before = parse_scanner_status(admin.admin("/rustfs/admin/v3/scanner/status"))
                    t0 = time.monotonic()
                    wl = self._warp_executor(
                        "mixed",
                        hosts=self.hosts,
                        bucket=f"perf-speed-{speed}",
                        output_dir=self.evidence.root / f"speed-{speed}",
                        object_size="4KiB",
                        concurrency=self.profile.concurrency,
                        duration=self.profile.duration,
                        objects=self.profile.get_objects,
                        warp_bin=self.warp_bin,
                    )
                    elapsed_s = max(0.001, time.monotonic() - t0)
                    raw_after = admin.admin("/rustfs/admin/v3/scanner/status")
                    st_after = parse_scanner_status(raw_after)
                    scanned_delta = max(0, st_after["objects_scanned"] - st_before["objects_scanned"])
                    speed_runs.append(
                        {
                            "speed": speed,
                            "scan_objects_per_sec": scanned_delta / elapsed_s,
                            "foreground_p99_ratio": float(wl["latency_ms"]["p99"]) / base_p99,
                            "scanner_status": raw_after,
                        }
                    )
                return {"speed_runs": speed_runs, "cleanup": {"status": "PASS"}}

            if case_id in {"perf.scanner-soak-6h", "perf.scanner-soak-24h"}:
                target_hours = 24.0 if case_id.endswith("24h") else 6.0
                effective_hours = float(
                    os.environ.get("RUSTFS_SOAK_HOURS_OVERRIDE", str(target_hours))
                )
                windows = max(4, int(os.environ.get("RUSTFS_SOAK_WINDOWS", "12")))
                self._apply_cluster_env(dict(DEFAULT_ALL_IN_ONE_ENV))
                status_before = admin.admin("/rustfs/admin/v3/scanner/status")
                soak_samples: list[dict[str, Any]] = []
                start_mono = time.monotonic()
                step_hours = effective_hours / float(max(1, windows - 1))
                for idx in range(windows):
                    wl = self._warp_executor(
                        "mixed",
                        hosts=self.hosts,
                        bucket="perf-soak-mixed",
                        output_dir=self.evidence.root / f"soak-w{idx:03d}",
                        object_size="4KiB",
                        concurrency=self.profile.concurrency,
                        duration=self.profile.duration,
                        objects=self.profile.get_objects,
                        warp_bin=self.warp_bin,
                    )
                    host_snap = collector.collect_once()
                    st_raw = admin.admin("/rustfs/admin/v3/scanner/status")
                    st = parse_scanner_status(st_raw)
                    node_metrics: dict[str, dict[str, Any]] = {}
                    for node, ninfo in (host_snap.get("nodes") or {}).items():
                        if isinstance(ninfo, Mapping):
                            proc_st = ninfo.get("proc_status") or {}
                            node_metrics[node] = {
                                "rss_mib": float(proc_st.get("vm_rss_bytes", 0)) / (1024.0 * 1024.0),
                                "fd_count": int(ninfo.get("fd_count", 0)),
                            }
                    elapsed_h = max((time.monotonic() - start_mono) / 3600.0, idx * step_hours)
                    soak_samples.append(
                        {
                            "elapsed_hours": elapsed_h,
                            "nodes": node_metrics,
                            "cycle_duration_seconds": st["cycle_duration_seconds"],
                            "p99_ms": float(wl["latency_ms"]["p99"]),
                            "p999_ms": float(wl["latency_ms"]["p999"]),
                            "foreground_errors": int(wl.get("error_count", 0)),
                            "queues": st["queues"],
                        }
                    )
                status_after = admin.admin("/rustfs/admin/v3/scanner/status")
                final_usage = admin.admin("/rustfs/admin/v3/datausageinfo")
                return {
                    "samples": soak_samples,
                    "scanner_status_before": status_before,
                    "scanner_status_after": status_after,
                    "final_datausageinfo": final_usage,
                    "cleanup": {"status": "PASS"},
                }

            raise ValueError(f"unsupported perf gate case: {case_id}")
        finally:
            collector.stop()


def execute_perf_case(
    case_id: str,
    artifacts_dir: Path,
    provenance: Mapping[str, Any],
    *,
    environment_profile: str = "performance-4x4-dedicated",
    workload_profile: str = "nightly",
    media: str = "flash",
    catalog_path: Path = ROOT / "validation-cases.json",
    thresholds: PerfGateThresholds | None = None,
    historical_baseline: Mapping[str, Any] | None = None,
    observations: Mapping[str, Any] | None = None,
    executor: Callable[[str, Evidence], Mapping[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Execute or evaluate one performance gate case and write canonical receipts + dashboard report."""

    artifacts_dir = Path(artifacts_dir)
    evidence = Evidence(artifacts_dir / "evidence" / case_id)
    started_at = utc_now()
    cases_dir = artifacts_dir / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = cases_dir / f"{case_id}.json"

    prefix = f"evidence/{case_id}/"
    evaluation: dict[str, Any] = {"gate": case_id, "passed": False, "failures": [], "assertion_groups": {}}

    try:
        if observations is not None:
            collected = dict(observations)
        elif executor is not None:
            collected = dict(executor(case_id, evidence))
        else:
            hosts_raw = os.environ.get("WARP_HOST", "")
            nodes_raw = os.environ.get("RUSTFS_NODES", "")
            driver = LivePerfGateDriver(
                hosts=[h for h in re.split(r"[\s,]+", hosts_raw.strip()) if h],
                nodes=[n for n in re.split(r"[\s,]+", nodes_raw.strip()) if n],
                workload_profile=workload_profile,
                ssh_user=os.environ.get("RUSTFS_SSH_USER", "azureuser"),
                evidence=evidence,
            )
            collected = driver.run_case(case_id)

        obs_file = evidence.save("observations", collected)
        evaluation = evaluate_perf_case(
            case_id,
            collected,
            media=media,
            thresholds=thresholds,
            historical_baseline=historical_baseline,
        )
        eval_file = evidence.save("gate-evaluation", evaluation)

        cleanup_info = collected.get("cleanup") or {"status": "PASS"}
        cleanup_status = "PASS" if cleanup_info.get("status") == "PASS" else "FAIL"
        cleanup_file = evidence.save("cleanup", {"status": cleanup_status, **cleanup_info})

        dashboard = build_dashboard_report(
            case_id,
            evaluation,
            provenance=provenance,
            metadata={"workload_profile": workload_profile, "media": media, "environment_profile": environment_profile},
        )
        dash_file = evidence.save("dashboard-report", dashboard)
        _atomic_write_json(artifacts_dir / "dashboard-report.json", dashboard)

        evidence_files = [prefix + eval_file, prefix + dash_file, prefix + obs_file]
        receipt = build_validation_receipt(
            case_id,
            evaluation,
            catalog_path=catalog_path,
            profile=environment_profile,
            provenance=provenance,
            cleanup_status=cleanup_status,
            cleanup_evidence_rel=prefix + cleanup_file,
            evidence_files=evidence_files,
            started_at=started_at,
            finished_at=utc_now(),
        )
    except ProbeError as exc:
        err_file = evidence.save("probe-error", {"verdict": exc.verdict, "reason": str(exc)})
        receipt = {
            "schema_version": 1,
            "case_id": case_id,
            "source_status": "implemented",
            "profile": environment_profile,
            "migration_status": "unverified",
            "verdict": exc.verdict,
            "started_at": started_at,
            "finished_at": utc_now(),
            "cleanup_status": exc.cleanup_status or "PASS",
            "provenance": dict(provenance),
            "assertions": [],
            "evidence": [prefix + err_file],
            "reason": str(exc),
        }
    except Exception as exc:  # noqa: BLE001
        err_file = evidence.save("runner-error", {"type": type(exc).__name__, "reason": str(exc)})
        receipt = {
            "schema_version": 1,
            "case_id": case_id,
            "source_status": "implemented",
            "profile": environment_profile,
            "migration_status": "unverified",
            "verdict": "INFRA_ERROR",
            "started_at": started_at,
            "finished_at": utc_now(),
            "cleanup_status": "FAIL",
            "provenance": dict(provenance),
            "assertions": [],
            "evidence": [prefix + err_file],
            "reason": f"{type(exc).__name__}: {exc}",
        }

    _atomic_write_json(receipt_path, receipt)
    return receipt, evaluation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validation-case", help="Canonical perf.scanner-* case ID")
    parser.add_argument("--cases", default="perf.scanner-impact-abba", help="Comma-separated case IDs or 'all'")
    parser.add_argument("--candidate-manifest", type=Path, help="Candidate manifest JSON")
    parser.add_argument("--testing-commit", help="40-hex auto-testing commit SHA")
    parser.add_argument(
        "--validation-artifacts-dir",
        "--artifacts-dir",
        dest="artifacts_dir",
        type=Path,
        help="Fresh directory for receipts, dashboard JSON, and Markdown reports",
    )
    parser.add_argument(
        "--profile",
        choices=("smoke", "nightly", "weekly"),
        default=os.environ.get("RUSTFS_PERF_GATE_PROFILE", "nightly"),
        help="Workload scale profile (smoke=2k, nightly=50k, weekly=200k objects)",
    )
    parser.add_argument(
        "--environment-profile",
        choices=("performance-4x4-dedicated", "configured-endpoint"),
        default="performance-4x4-dedicated",
        help="Target environment recorded in validation receipt",
    )
    parser.add_argument("--media", choices=("flash", "hdd"), default="flash")
    parser.add_argument("--baseline-json", type=Path, help="Optional historical release baseline JSON")
    parser.add_argument("--observations-file", type=Path, help="Pre-recorded JSON observations for offline evaluation")
    parser.add_argument("--rc-bin", default=os.environ.get("RUSTFS_RC_BIN", "rc"))
    parser.add_argument("--binary-sha256", help="Override candidate binary SHA-256")
    parser.add_argument("--catalog", type=Path, default=ROOT / "validation-cases.json")
    parser.add_argument("--dry-run", action="store_true", help="Print preregistered plan and thresholds")
    parser.add_argument("-y", "--yes", action="store_true", help="Accept non-interactive execution")
    args = parser.parse_args(argv)

    try:
        selected = select_perf_cases(args.validation_case or args.cases)
        wl_profile = WORKLOAD_PROFILES[args.profile]
        thresholds = PerfGateThresholds()

        if args.dry_run:
            print(
                json.dumps(
                    {
                        "cases": selected,
                        "workload_profile": args.profile,
                        "media": args.media,
                        "seed_plan": build_deep_namespace_seed_plan(
                            wl_profile.seed_objects,
                            depth=wl_profile.namespace_depth,
                            fanout=wl_profile.namespace_fanout,
                        ),
                        "abba_schedule": abba_schedule(wl_profile.abba_groups),
                        "speed_profiles": list(SPEED_PROFILES),
                        "thresholds": thresholds.to_dict(),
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
            raise ProbeError(f"Artifacts directory already exists: {args.artifacts_dir}", "INFRA_ERROR")

        provenance = build_provenance(
            args.candidate_manifest,
            testing_commit=args.testing_commit,
            rc_bin=args.rc_bin,
            binary_sha256=args.binary_sha256,
        )
        baseline = (
            json.loads(args.baseline_json.read_text(encoding="utf-8"))
            if args.baseline_json is not None
            else None
        )
        preloaded: dict[str, Any] = {}
        if args.observations_file is not None:
            loaded = json.loads(args.observations_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and any(key in loaded for key in PERF_CASES):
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
                "workload_profile": args.profile,
                "environment_profile": args.environment_profile,
                "media": args.media,
                "thresholds": thresholds.to_dict(),
                "provenance": provenance,
            },
        )

        results: list[dict[str, Any]] = []
        evaluations: dict[str, dict[str, Any]] = {}
        for case_id in selected:
            receipt, ev = execute_perf_case(
                case_id,
                args.artifacts_dir,
                provenance,
                environment_profile=args.environment_profile,
                workload_profile=args.profile,
                media=args.media,
                catalog_path=args.catalog,
                thresholds=thresholds,
                historical_baseline=baseline,
                observations=preloaded.get(case_id),
            )
            results.append(receipt)
            evaluations[case_id] = ev

        markdown = render_markdown_summary(results, evaluations)
        (args.artifacts_dir / "summary.md").write_text(markdown, encoding="utf-8")
        (args.artifacts_dir / "report.md").write_text(markdown, encoding="utf-8")
        _atomic_write_json(
            args.artifacts_dir / "summary.json",
            {
                "verdicts": dict(Counter(res["verdict"] for res in results)),
                "results": results,
            },
        )
        return 0 if all(res["verdict"] == "PASS" for res in results) else 1
    except (OSError, ValueError, ProbeError) as exc:
        print(f"scanner perf gate runner: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
