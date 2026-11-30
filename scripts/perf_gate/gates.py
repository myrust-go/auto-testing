"""Preregistered acceptance gates for ABBA impact, speed budgets, and soak stability."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from typing import Any, Mapping, Sequence

from .telemetry import SCANNER_WORK_SOURCES, parse_datausageinfo, parse_scanner_status

ABBA_GROUP_ORDER: tuple[str, ...] = ("A", "B", "C", "C", "B", "A")
SPEED_PROFILES: tuple[str, ...] = ("slowest", "slow", "default", "fast", "fastest")


@dataclass(frozen=True)
class PerfGateThresholds:
    """Preregistered scanner performance acceptance gates."""

    # Throughput retention ratios
    min_tput_ratio_b_over_a: float = 0.98
    warn_tput_ratio_c_over_a: float = 0.95
    min_tput_ratio_c_over_a: float = 0.92

    # Latency expansion ratios (Flash default / HDD relaxed)
    max_p95_ratio_b_over_a: float = 1.05
    max_p99_ratio_b_over_a: float = 1.05
    max_p999_ratio_b_over_a: float = 1.10
    max_p95_ratio_c_over_a_flash: float = 1.15
    max_p99_ratio_c_over_a_flash: float = 1.15
    max_p999_ratio_c_over_a_flash: float = 1.25
    max_p95_ratio_c_over_a_hdd: float = 1.25
    max_p99_ratio_c_over_a_hdd: float = 1.25
    max_p999_ratio_c_over_a_hdd: float = 1.40

    # Errors & host resource overheads
    max_error_rate: float = 0.0
    max_cpu_delta_pct_idle: float = 3.0
    max_cpu_delta_pct_active: float = 10.0
    max_rss_delta_mib_idle: float = 128.0
    max_rss_delta_mib_active: float = 512.0

    # Per-disk scanner I/O budget compliance
    max_disk_io_budget_ratio: float = 1.15

    # Soak drift & leak limits
    max_soak_rss_slope_mib_per_hour: float = 2.0
    max_soak_fd_count: int = 4096
    max_soak_fd_drift_ratio: float = 1.25
    max_soak_cycle_drift_ratio: float = 1.50
    max_soak_p99_drift_ratio: float = 1.15
    max_soak_p999_drift_ratio: float = 1.25
    max_soak_queue_depth: int = 10_000

    # Historical release regression guard
    max_historical_tput_drop: float = 0.05
    max_historical_p99_ratio: float = 1.15

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def abba_schedule(groups: int = 2) -> list[dict[str, Any]]:
    """Return the exact interleaved A-B-C-C-B-A phase schedule."""

    if groups <= 0:
        raise ValueError("abba_schedule requires at least 1 group")
    rows: list[dict[str, Any]] = []
    for group in range(1, groups + 1):
        for phase_idx, mode in enumerate(ABBA_GROUP_ORDER, 1):
            rows.append({"group": group, "phase": phase_idx, "mode": mode})
    return rows


def linear_regression_slope(xs: Sequence[float], ys: Sequence[float]) -> dict[str, float]:
    """Compute ordinary least-squares slope, intercept, and R^2 for drift/leak detection."""

    if len(xs) != len(ys) or len(xs) < 2:
        raise ValueError("linear regression requires at least two (x, y) points")
    if any(not math.isfinite(v) for v in (*xs, *ys)):
        raise ValueError("linear regression inputs must be finite")
    n = float(len(xs))
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    ss_xx = sum((x - mean_x) ** 2 for x in xs)
    if ss_xx <= 0.0:
        raise ValueError("linear regression requires non-constant x values")
    ss_xy = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    ss_yy = sum((y - mean_y) ** 2 for y in ys)
    slope = ss_xy / ss_xx
    intercept = mean_y - slope * mean_x
    r_squared = (ss_xy**2 / (ss_xx * ss_yy)) if ss_yy > 0 else 1.0
    return {"slope": slope, "intercept": intercept, "r_squared": r_squared}


def _workload_key(item: Mapping[str, Any]) -> str:
    return f"{item.get('method', 'unknown')}:{item.get('object_size', 'default')}"


def _throughput_value(item: Mapping[str, Any]) -> float:
    # LIST workloads have negligible payload bytes so ops/s is the primary throughput metric.
    if str(item.get("method", "")).lower() == "list":
        return float(item.get("ops_per_sec", 0.0))
    mib_s = float(item.get("throughput_mib_s", 0.0))
    return mib_s if mib_s > 0 else float(item.get("ops_per_sec", 0.0))


def _check_disk_io_budgets(
    disk_budgets: Sequence[Mapping[str, Any]],
    max_ratio: float,
    *,
    context: str,
) -> tuple[list[str], list[dict[str, Any]]]:
    failures: list[str] = []
    checks: list[dict[str, Any]] = []
    for disk in disk_budgets:
        name = str(disk.get("disk", "unknown"))
        iops_lim = float(disk.get("iops_limit", 0.0))
        iops_obs = float(disk.get("observed_iops", 0.0))
        bps_lim = float(disk.get("bytes_per_sec_limit", 0.0))
        bps_obs = float(disk.get("observed_bytes_per_sec", 0.0))
        iops_ratio = (iops_obs / iops_lim) if iops_lim > 0 else 0.0
        bps_ratio = (bps_obs / bps_lim) if bps_lim > 0 else 0.0
        ok = True
        if iops_lim > 0 and iops_ratio > max_ratio:
            ok = False
            failures.append(
                f"{context}: disk {name} IOPS budget exceeded "
                f"({iops_obs:.1f}/{iops_lim:.1f} = {iops_ratio:.2f}x > {max_ratio:.2f}x)"
            )
        if bps_lim > 0 and bps_ratio > max_ratio:
            ok = False
            failures.append(
                f"{context}: disk {name} bytes/s budget exceeded "
                f"({bps_obs:.0f}/{bps_lim:.0f} = {bps_ratio:.2f}x > {max_ratio:.2f}x)"
            )
        checks.append(
            {
                "disk": name,
                "iops_limit": iops_lim,
                "observed_iops": iops_obs,
                "iops_ratio": iops_ratio,
                "bytes_per_sec_limit": bps_lim,
                "observed_bytes_per_sec": bps_obs,
                "bytes_ratio": bps_ratio,
                "passed": ok,
            }
        )
    return failures, checks


def compare_historical_baseline(
    current_mode_c: Mapping[str, Mapping[str, Any]],
    historical_baseline: Mapping[str, Any],
    *,
    max_tput_drop: float = 0.05,
    max_p99_ratio: float = 1.15,
) -> dict[str, Any]:
    """Compare current Mode C workload aggregates against a pinned release baseline JSON."""

    base_workloads = (
        historical_baseline.get("mode_c_workloads")
        or historical_baseline.get("workloads")
        or historical_baseline
    )
    failures: list[str] = []
    comparisons: dict[str, dict[str, Any]] = {}
    for key, curr in current_mode_c.items():
        ref = base_workloads.get(key) if isinstance(base_workloads, Mapping) else None
        if not isinstance(ref, Mapping):
            continue
        ref_tput = float(ref.get("throughput", ref.get("throughput_mib_s", 0.0)))
        curr_tput = float(curr.get("throughput", 0.0))
        ref_p99 = float(ref.get("p99_ms", 0.0))
        curr_p99 = float(curr.get("p99_ms", 0.0))
        tput_ratio = (curr_tput / ref_tput) if ref_tput > 0 else 1.0
        p99_ratio = (curr_p99 / ref_p99) if ref_p99 > 0 else 1.0
        ok = True
        if ref_tput > 0 and tput_ratio < (1.0 - max_tput_drop):
            ok = False
            failures.append(
                f"historical regression on {key}: throughput ratio {tput_ratio:.3f} < {1.0 - max_tput_drop:.3f}"
            )
        if ref_p99 > 0 and p99_ratio > max_p99_ratio:
            ok = False
            failures.append(
                f"historical regression on {key}: P99 ratio {p99_ratio:.3f}x > {max_p99_ratio:.3f}x"
            )
        comparisons[key] = {
            "baseline_throughput": ref_tput,
            "current_throughput": curr_tput,
            "throughput_ratio": tput_ratio,
            "baseline_p99_ms": ref_p99,
            "current_p99_ms": curr_p99,
            "p99_ratio": p99_ratio,
            "passed": ok,
        }
    return {
        "baseline_release": historical_baseline.get("release", "unknown"),
        "passed": not failures,
        "failures": failures,
        "comparisons": comparisons,
    }


def evaluate_abba_matrix(
    phases: Sequence[Mapping[str, Any]],
    *,
    thresholds: PerfGateThresholds | None = None,
    media: str = "flash",
    historical_baseline: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate 3-way interleaved A-B-C-C-B-A impact matrix with strict Anti-Vacuity."""

    limits = thresholds or PerfGateThresholds()
    media_norm = media.strip().lower()
    if media_norm not in {"flash", "hdd"}:
        raise ValueError(f"unsupported media class: {media!r}; expected 'flash' or 'hdd'")

    max_p95_c = limits.max_p95_ratio_c_over_a_hdd if media_norm == "hdd" else limits.max_p95_ratio_c_over_a_flash
    max_p99_c = limits.max_p99_ratio_c_over_a_hdd if media_norm == "hdd" else limits.max_p99_ratio_c_over_a_flash
    max_p999_c = limits.max_p999_ratio_c_over_a_hdd if media_norm == "hdd" else limits.max_p999_ratio_c_over_a_flash

    throughput_failures: list[str] = []
    latency_failures: list[str] = []
    telemetry_failures: list[str] = []
    warnings: list[str] = []

    # 1. Verify exact interleaved A-B-C-C-B-A phase ordering.
    if not phases or len(phases) % len(ABBA_GROUP_ORDER) != 0:
        throughput_failures.append(
            f"ABBA matrix requires a positive multiple of 6 phases (A-B-C-C-B-A); got {len(phases)}"
        )
    else:
        groups = len(phases) // len(ABBA_GROUP_ORDER)
        expected_seq = abba_schedule(groups)
        observed_seq = [
            {"group": p.get("group"), "phase": p.get("phase"), "mode": p.get("mode")}
            for p in phases
        ]
        if observed_seq != expected_seq:
            throughput_failures.append(
                "ABBA phase ordering violated preregistered A-B-C-C-B-A schedule"
            )

    by_mode_workloads: dict[str, dict[str, list[Mapping[str, Any]]]] = {"A": {}, "B": {}, "C": {}}
    by_mode_cpu: dict[str, list[float]] = {"A": [], "B": [], "C": []}
    by_mode_rss: dict[str, list[float]] = {"A": [], "B": [], "C": []}

    mode_c_source_totals: dict[str, dict[str, int]] = {
        src: {"checked": 0, "queued": 0, "executed": 0, "failed": 0, "missed": 0}
        for src in SCANNER_WORK_SOURCES
    }
    mode_c_objects_scanned = 0
    mode_c_throttle_events = 0
    mode_c_disk_checks: list[dict[str, Any]] = []

    for idx, phase in enumerate(phases):
        mode = str(phase.get("mode", "")).upper()
        if mode not in by_mode_workloads:
            throughput_failures.append(f"phase #{idx + 1}: unknown mode {mode!r}")
            continue
        for wl in phase.get("workloads") or []:
            key = _workload_key(wl)
            by_mode_workloads[mode].setdefault(key, []).append(wl)
            err_rate = float(wl.get("error_rate", 0.0))
            err_cnt = int(wl.get("error_count", 0))
            if err_rate > limits.max_error_rate or err_cnt > 0:
                throughput_failures.append(
                    f"Mode {mode} phase {phase.get('phase')} {key}: non-zero error rate "
                    f"(errors={err_cnt}, rate={err_rate:.4f})"
                )
            if int(wl.get("http_503_count", 0)) > 0:
                throughput_failures.append(
                    f"Mode {mode} phase {phase.get('phase')} {key}: namespace_lock_timeout/HTTP 503 observed"
                )

        host = phase.get("host_telemetry") or {}
        if "cpu_pct_of_host" in host:
            by_mode_cpu[mode].append(float(host["cpu_pct_of_host"]))
        if "rss_mib" in host:
            by_mode_rss[mode].append(float(host["rss_mib"]))

        if mode == "C":
            before_raw = phase.get("scanner_status_before") or {}
            after_raw = phase.get("scanner_status_after") or phase.get("scanner_status") or {}
            before_st = parse_scanner_status(before_raw) if before_raw else None
            after_st = parse_scanner_status(after_raw)
            obj_delta = after_st["objects_scanned"] - (before_st["objects_scanned"] if before_st else 0)
            mode_c_objects_scanned += max(0, obj_delta)

            for src in SCANNER_WORK_SOURCES:
                a_src = after_st["work_sources"][src]
                b_src = before_st["work_sources"][src] if before_st else {"checked": 0, "queued": 0, "executed": 0, "failed": 0, "missed": 0}
                for field in ("checked", "queued", "executed", "failed", "missed"):
                    mode_c_source_totals[src][field] += max(0, a_src[field] - b_src[field])

            pacing = after_st["pacing_pressure"]
            b_pacing = before_st["pacing_pressure"] if before_st else {"throttle_sleep_events": 0, "disk_io_budget_wait_events": 0}
            sleep_delta = max(0, pacing["throttle_sleep_events"] - b_pacing["throttle_sleep_events"])
            wait_delta = max(0, pacing["disk_io_budget_wait_events"] - b_pacing["disk_io_budget_wait_events"])
            disk_wait_delta = sum(
                max(0, int(d.get("wait_events", 0))) for d in after_st["disk_io_budget"]
            ) - (
                sum(max(0, int(d.get("wait_events", 0))) for d in before_st["disk_io_budget"])
                if before_st
                else 0
            )
            mode_c_throttle_events += sleep_delta + wait_delta + max(0, disk_wait_delta)

            budget_fails, budget_rows = _check_disk_io_budgets(
                after_st["disk_io_budget"],
                limits.max_disk_io_budget_ratio,
                context=f"Mode C group={phase.get('group')} phase={phase.get('phase')}",
            )
            telemetry_failures.extend(budget_fails)
            mode_c_disk_checks.extend(budget_rows)

    # 2. Compute paired Mode B/A and Mode C/A workload comparisons.
    all_keys = sorted(set(by_mode_workloads["A"]) | set(by_mode_workloads["B"]) | set(by_mode_workloads["C"]))
    if not all_keys:
        throughput_failures.append("no workload measurements recorded across ABBA phases")

    comparisons: dict[str, dict[str, Any]] = {}
    mode_c_summary: dict[str, dict[str, Any]] = {}
    for key in all_keys:
        rows_a = by_mode_workloads["A"].get(key, [])
        rows_b = by_mode_workloads["B"].get(key, [])
        rows_c = by_mode_workloads["C"].get(key, [])
        if not rows_a or not rows_b or not rows_c:
            throughput_failures.append(
                f"workload {key} missing measurements in one or more modes "
                f"(A={len(rows_a)}, B={len(rows_b)}, C={len(rows_c)})"
            )
            continue

        def _agg(rows: Sequence[Mapping[str, Any]]) -> dict[str, float]:
            n = float(len(rows))
            return {
                "throughput": sum(_throughput_value(r) for r in rows) / n,
                "ops_per_sec": sum(float(r.get("ops_per_sec", 0.0)) for r in rows) / n,
                "p50_ms": sum(float(r["latency_ms"]["p50"]) for r in rows) / n,
                "p90_ms": sum(float(r["latency_ms"]["p90"]) for r in rows) / n,
                "p95_ms": sum(float(r["latency_ms"]["p95"]) for r in rows) / n,
                "p99_ms": sum(float(r["latency_ms"]["p99"]) for r in rows) / n,
                "p999_ms": sum(float(r["latency_ms"]["p999"]) for r in rows) / n,
            }

        agg_a, agg_b, agg_c = _agg(rows_a), _agg(rows_b), _agg(rows_c)
        mode_c_summary[key] = agg_c

        if agg_a["throughput"] <= 0 or agg_a["p99_ms"] <= 0 or agg_a["p999_ms"] <= 0:
            throughput_failures.append(f"Mode A baseline for {key} has non-positive throughput or latency")
            continue

        tput_b_a = agg_b["throughput"] / agg_a["throughput"]
        tput_c_a = agg_c["throughput"] / agg_a["throughput"]
        p95_b_a = agg_b["p95_ms"] / agg_a["p95_ms"] if agg_a["p95_ms"] > 0 else 1.0
        p99_b_a = agg_b["p99_ms"] / agg_a["p99_ms"]
        p999_b_a = agg_b["p999_ms"] / agg_a["p999_ms"]
        p95_c_a = agg_c["p95_ms"] / agg_a["p95_ms"] if agg_a["p95_ms"] > 0 else 1.0
        p99_c_a = agg_c["p99_ms"] / agg_a["p99_ms"]
        p999_c_a = agg_c["p999_ms"] / agg_a["p999_ms"]

        if tput_b_a < limits.min_tput_ratio_b_over_a:
            throughput_failures.append(
                f"{key}: Mode B/A throughput retention {tput_b_a:.3f} < {limits.min_tput_ratio_b_over_a:.2f}"
            )
        if tput_c_a < limits.min_tput_ratio_c_over_a:
            throughput_failures.append(
                f"{key}: Mode C/A throughput retention {tput_c_a:.3f} < {limits.min_tput_ratio_c_over_a:.2f} (hard gate)"
            )
        elif tput_c_a < limits.warn_tput_ratio_c_over_a:
            warnings.append(
                f"{key}: Mode C/A throughput retention {tput_c_a:.3f} below warning threshold {limits.warn_tput_ratio_c_over_a:.2f}"
            )

        if p95_b_a > limits.max_p95_ratio_b_over_a:
            latency_failures.append(f"{key}: Mode B/A P95 ratio {p95_b_a:.3f}x > {limits.max_p95_ratio_b_over_a:.2f}x")
        if p99_b_a > limits.max_p99_ratio_b_over_a:
            latency_failures.append(f"{key}: Mode B/A P99 ratio {p99_b_a:.3f}x > {limits.max_p99_ratio_b_over_a:.2f}x")
        if p999_b_a > limits.max_p999_ratio_b_over_a:
            latency_failures.append(f"{key}: Mode B/A P99.9 ratio {p999_b_a:.3f}x > {limits.max_p999_ratio_b_over_a:.2f}x")
        if p95_c_a > max_p95_c:
            latency_failures.append(f"{key}: Mode C/A P95 ratio {p95_c_a:.3f}x > {max_p95_c:.2f}x ({media_norm})")
        if p99_c_a > max_p99_c:
            latency_failures.append(f"{key}: Mode C/A P99 ratio {p99_c_a:.3f}x > {max_p99_c:.2f}x ({media_norm})")
        if p999_c_a > max_p999_c:
            latency_failures.append(f"{key}: Mode C/A P99.9 ratio {p999_c_a:.3f}x > {max_p999_c:.2f}x ({media_norm})")

        comparisons[key] = {
            "mode_a": agg_a,
            "mode_b": agg_b,
            "mode_c": agg_c,
            "ratios": {
                "tput_b_over_a": tput_b_a,
                "tput_c_over_a": tput_c_a,
                "p95_b_over_a": p95_b_a,
                "p99_b_over_a": p99_b_a,
                "p999_b_over_a": p999_b_a,
                "p95_c_over_a": p95_c_a,
                "p99_c_over_a": p99_c_a,
                "p999_c_over_a": p999_c_a,
            },
        }

    # 3. Host CPU and RSS overhead checks (Mode B vs A, Mode C vs A).
    resource_summary: dict[str, Any] = {}
    if by_mode_cpu["A"] and by_mode_cpu["B"]:
        cpu_b_delta = (sum(by_mode_cpu["B"]) / len(by_mode_cpu["B"])) - (sum(by_mode_cpu["A"]) / len(by_mode_cpu["A"]))
        resource_summary["cpu_delta_pct_b_vs_a"] = cpu_b_delta
        if cpu_b_delta > limits.max_cpu_delta_pct_idle:
            telemetry_failures.append(
                f"Mode B idle CPU delta {cpu_b_delta:.2f}% > {limits.max_cpu_delta_pct_idle:.1f}%"
            )
    if by_mode_cpu["A"] and by_mode_cpu["C"]:
        cpu_c_delta = (sum(by_mode_cpu["C"]) / len(by_mode_cpu["C"])) - (sum(by_mode_cpu["A"]) / len(by_mode_cpu["A"]))
        resource_summary["cpu_delta_pct_c_vs_a"] = cpu_c_delta
        if cpu_c_delta > limits.max_cpu_delta_pct_active:
            telemetry_failures.append(
                f"Mode C active CPU delta {cpu_c_delta:.2f}% > {limits.max_cpu_delta_pct_active:.1f}%"
            )
    if by_mode_rss["A"] and by_mode_rss["B"]:
        rss_b_delta = (sum(by_mode_rss["B"]) / len(by_mode_rss["B"])) - (sum(by_mode_rss["A"]) / len(by_mode_rss["A"]))
        resource_summary["rss_delta_mib_b_vs_a"] = rss_b_delta
        if rss_b_delta > limits.max_rss_delta_mib_idle:
            telemetry_failures.append(
                f"Mode B idle RSS delta {rss_b_delta:.1f} MiB > {limits.max_rss_delta_mib_idle:.1f} MiB"
            )
    if by_mode_rss["A"] and by_mode_rss["C"]:
        rss_c_delta = (sum(by_mode_rss["C"]) / len(by_mode_rss["C"])) - (sum(by_mode_rss["A"]) / len(by_mode_rss["A"]))
        resource_summary["rss_delta_mib_c_vs_a"] = rss_c_delta
        if rss_c_delta > limits.max_rss_delta_mib_active:
            telemetry_failures.append(
                f"Mode C active RSS delta {rss_c_delta:.1f} MiB > {limits.max_rss_delta_mib_active:.1f} MiB"
            )

    # 4. Anti-Vacuity Gate: ALL 6 ScannerWorkSources MUST perform real work in Mode C!
    vacuous_sources: list[str] = []
    if mode_c_objects_scanned <= 0:
        telemetry_failures.append("vacuous-idle-scanner: Mode C scanned 0 objects")
    for src in SCANNER_WORK_SOURCES:
        row = mode_c_source_totals[src]
        if row["checked"] <= 0 or (row["queued"] + row["executed"]) <= 0:
            vacuous_sources.append(src)
            telemetry_failures.append(
                f"vacuous-idle-scanner: Mode C ScannerWorkSource '{src}' had no active work "
                f"(checked={row['checked']}, queued={row['queued']}, executed={row['executed']})"
            )

    # 5. Throttling activity proof under foreground load.
    if mode_c_throttle_events <= 0:
        telemetry_failures.append(
            "missing throttling proof: Mode C recorded wait_events + throttle_sleep_events == 0 under foreground load"
        )

    # 6. Optional historical release baseline regression comparison.
    historical_report = None
    if historical_baseline is not None:
        historical_report = compare_historical_baseline(
            mode_c_summary,
            historical_baseline,
            max_tput_drop=limits.max_historical_tput_drop,
            max_p99_ratio=limits.max_historical_p99_ratio,
        )
        throughput_failures.extend(historical_report["failures"])

    all_failures = throughput_failures + latency_failures + telemetry_failures
    return {
        "gate": "perf.scanner-impact-abba",
        "media": media_norm,
        "thresholds": limits.to_dict(),
        "passed": not all_failures,
        "warnings": warnings,
        "failures": all_failures,
        "assertion_groups": {
            "throughput_and_errors": {"passed": not throughput_failures, "failures": throughput_failures},
            "tail_latency": {"passed": not latency_failures, "failures": latency_failures},
            "anti_vacuity_and_pacing": {"passed": not telemetry_failures, "failures": telemetry_failures},
        },
        "comparisons": comparisons,
        "resources": resource_summary,
        "anti_vacuity": {
            "passed": mode_c_objects_scanned > 0 and not vacuous_sources,
            "mode_c_objects_scanned": mode_c_objects_scanned,
            "vacuous_sources": vacuous_sources,
            "source_totals": mode_c_source_totals,
        },
        "throttling": {
            "mode_c_wait_and_sleep_events": mode_c_throttle_events,
            "passed": mode_c_throttle_events > 0,
        },
        "disk_io_budgets": mode_c_disk_checks,
        "historical_comparison": historical_report,
    }


def evaluate_speed_budget_compliance(
    speed_runs: Sequence[Mapping[str, Any]],
    *,
    thresholds: PerfGateThresholds | None = None,
    media: str = "flash",
) -> dict[str, Any]:
    """Evaluate monotonicity across slowest..fastest and explicit per-disk I/O budget compliance."""

    limits = thresholds or PerfGateThresholds()
    media_norm = media.strip().lower()
    max_p99_c = limits.max_p99_ratio_c_over_a_hdd if media_norm == "hdd" else limits.max_p99_ratio_c_over_a_flash

    monotonicity_failures: list[str] = []
    budget_failures: list[str] = []
    yield_failures: list[str] = []

    by_speed: dict[str, Mapping[str, Any]] = {}
    for row in speed_runs:
        profile = str(row.get("speed", "")).strip().lower()
        if profile:
            by_speed[profile] = row

    missing = [profile for profile in SPEED_PROFILES if profile not in by_speed]
    if missing:
        monotonicity_failures.append(f"missing RUSTFS_SCANNER_SPEED profile runs: {', '.join(missing)}")

    rates: list[dict[str, Any]] = []
    prev_rate: float | None = None
    prev_name: str | None = None
    for profile in SPEED_PROFILES:
        row = by_speed.get(profile)
        if row is None:
            continue
        rate = float(row.get("scan_objects_per_sec", 0.0))
        if rate <= 0:
            monotonicity_failures.append(f"speed '{profile}' recorded non-positive scan rate {rate}")
        elif prev_rate is not None and rate <= prev_rate:
            monotonicity_failures.append(
                f"non-monotonic scanner throughput: {prev_name} ({prev_rate:.2f} obj/s) >= "
                f"{profile} ({rate:.2f} obj/s)"
            )
        rates.append({"speed": profile, "scan_objects_per_sec": rate})
        prev_rate, prev_name = rate, profile

        status = parse_scanner_status(row.get("scanner_status") or {})
        b_fails, _ = _check_disk_io_budgets(
            status["disk_io_budget"],
            limits.max_disk_io_budget_ratio,
            context=f"speed={profile}",
        )
        budget_failures.extend(b_fails)

        # Cross-check against /proc/diskstats when explicit budget & diskstats are supplied.
        diskstats = row.get("diskstats_delta") or {}
        for disk_entry in status["disk_io_budget"]:
            dev = disk_entry["disk"]
            if dev in diskstats and disk_entry["iops_limit"] > 0:
                host_iops = float(diskstats[dev].get("total_iops", 0.0))
                if host_iops > 0 and disk_entry["observed_iops"] > 0:
                    # Background scanner IOPS must never exceed host total IOPS by more than measurement slack.
                    if disk_entry["observed_iops"] > host_iops * 1.25:
                        budget_failures.append(
                            f"speed={profile} disk {dev}: reported scanner IOPS ({disk_entry['observed_iops']:.1f}) "
                            f"inconsistent with host /proc/diskstats ({host_iops:.1f})"
                        )

        if profile in {"slow", "default"}:
            pacing = status["pacing_pressure"]
            throttle_ratio = (
                pacing["last_cycle_disk_io_budget_wait_ratio"]
                + pacing["last_cycle_throttle_sleep_ratio"]
            )
            if throttle_ratio <= 0.0:
                yield_failures.append(
                    f"speed='{profile}' did not yield under foreground load "
                    f"(wait_ratio + sleep_ratio == {throttle_ratio:.4f})"
                )
            fg_p99_ratio = float(row.get("foreground_p99_ratio", 0.0))
            if fg_p99_ratio <= 0.0:
                yield_failures.append(f"speed='{profile}' missing foreground_p99_ratio observation")
            elif fg_p99_ratio > max_p99_c:
                yield_failures.append(
                    f"speed='{profile}' foreground P99 ratio {fg_p99_ratio:.3f}x > {max_p99_c:.2f}x ({media_norm})"
                )

    all_failures = monotonicity_failures + budget_failures + yield_failures
    return {
        "gate": "perf.scanner-speed-budget-compliance",
        "media": media_norm,
        "thresholds": limits.to_dict(),
        "passed": not all_failures,
        "failures": all_failures,
        "assertion_groups": {
            "monotonicity": {"passed": not monotonicity_failures, "failures": monotonicity_failures},
            "disk_io_budget": {"passed": not budget_failures, "failures": budget_failures},
            "foreground_yield": {"passed": not yield_failures, "failures": yield_failures},
        },
        "speed_rates": rates,
    }


def evaluate_soak_stability(
    soak_data: Mapping[str, Any],
    *,
    duration_hours_target: float = 6.0,
    thresholds: PerfGateThresholds | None = None,
) -> dict[str, Any]:
    """Evaluate 6h/24h soak RSS slope, FD stability, cycle/latency drift, and certified usage."""

    limits = thresholds or PerfGateThresholds()
    leak_failures: list[str] = []
    drift_failures: list[str] = []
    certification_failures: list[str] = []

    samples = soak_data.get("samples") or []
    if len(samples) < 4:
        leak_failures.append(f"soak requires at least 4 periodic telemetry samples; got {len(samples)}")
        return {
            "gate": f"perf.scanner-soak-{int(duration_hours_target)}h",
            "passed": False,
            "failures": leak_failures,
            "assertion_groups": {
                "resource_leaks": {"passed": False, "failures": leak_failures},
                "drift_and_errors": {"passed": False, "failures": ["insufficient soak samples"]},
                "certification_and_anti_vacuity": {"passed": False, "failures": ["insufficient soak samples"]},
            },
        }

    # 1. Per-node RSS linear regression slope (MiB/h) and FD stability.
    node_series: dict[str, list[tuple[float, float, int]]] = {}
    cycle_durations: list[float] = []
    p99_series: list[float] = []
    p999_series: list[float] = []
    total_fg_errors = 0
    max_queue_depths = {"mrf_depth": 0, "ilm_depth": 0, "replication_depth": 0}

    for row in samples:
        hour = float(row.get("elapsed_hours", 0.0))
        for node, metrics in (row.get("nodes") or {}).items():
            node_series.setdefault(str(node), []).append(
                (hour, float(metrics.get("rss_mib", 0.0)), int(metrics.get("fd_count", 0)))
            )
        if "cycle_duration_seconds" in row:
            cycle_durations.append(float(row["cycle_duration_seconds"]))
        if "p99_ms" in row:
            p99_series.append(float(row["p99_ms"]))
        if "p999_ms" in row:
            p999_series.append(float(row["p999_ms"]))
        total_fg_errors += int(row.get("foreground_errors", 0))
        queues = row.get("queues") or {}
        for qk in max_queue_depths:
            max_queue_depths[qk] = max(max_queue_depths[qk], int(queues.get(qk, 0)))

    rss_slopes: dict[str, dict[str, float]] = {}
    fd_summary: dict[str, dict[str, float]] = {}
    for node, points in sorted(node_series.items()):
        xs = [pt[0] for pt in points]
        ys_rss = [pt[1] for pt in points]
        fds = [pt[2] for pt in points]
        reg = linear_regression_slope(xs, ys_rss)
        rss_slopes[node] = reg
        if reg["slope"] > limits.max_soak_rss_slope_mib_per_hour:
            leak_failures.append(
                f"node {node}: RSS leak slope {reg['slope']:.2f} MiB/h > "
                f"{limits.max_soak_rss_slope_mib_per_hour:.2f} MiB/h"
            )
        max_fd = max(fds)
        early_fd = sum(fds[: max(1, len(fds) // 4)]) / max(1, len(fds) // 4)
        late_fd = sum(fds[-max(1, len(fds) // 4) :]) / max(1, len(fds) // 4)
        fd_drift = (late_fd / early_fd) if early_fd > 0 else 1.0
        fd_summary[node] = {"max_fd": float(max_fd), "early_mean_fd": early_fd, "late_mean_fd": late_fd, "drift_ratio": fd_drift}
        if max_fd > limits.max_soak_fd_count:
            leak_failures.append(f"node {node}: FD count {max_fd} exceeded limit {limits.max_soak_fd_count}")
        if fd_drift > limits.max_soak_fd_drift_ratio:
            leak_failures.append(
                f"node {node}: FD leak drift ratio {fd_drift:.2f}x > {limits.max_soak_fd_drift_ratio:.2f}x"
            )

    if not node_series:
        leak_failures.append("soak samples contained no per-node RSS/FD telemetry")

    # 2. Cycle duration, queue depths, and P99/P99.9 drift.
    def _window_drift(values: Sequence[float]) -> float:
        q = max(1, len(values) // 4)
        early = sum(values[:q]) / q
        late = sum(values[-q:]) / q
        return (late / early) if early > 0 else 1.0

    cycle_drift = _window_drift(cycle_durations) if len(cycle_durations) >= 4 else 1.0
    p99_drift = _window_drift(p99_series) if len(p99_series) >= 4 else 1.0
    p999_drift = _window_drift(p999_series) if len(p999_series) >= 4 else 1.0

    if cycle_drift > limits.max_soak_cycle_drift_ratio:
        drift_failures.append(
            f"scanner cycle duration drifted {cycle_drift:.2f}x > {limits.max_soak_cycle_drift_ratio:.2f}x"
        )
    if p99_drift > limits.max_soak_p99_drift_ratio:
        drift_failures.append(f"soak P99 latency drifted {p99_drift:.2f}x > {limits.max_soak_p99_drift_ratio:.2f}x")
    if p999_drift > limits.max_soak_p999_drift_ratio:
        drift_failures.append(
            f"soak P99.9 latency drifted {p999_drift:.2f}x > {limits.max_soak_p999_drift_ratio:.2f}x"
        )
    if total_fg_errors > 0:
        drift_failures.append(f"soak recorded {total_fg_errors} non-fault foreground error(s)")
    for qk, depth in max_queue_depths.items():
        if depth > limits.max_soak_queue_depth:
            drift_failures.append(f"soak queue {qk} grew unbounded ({depth} > {limits.max_soak_queue_depth})")

    # 3. Anti-Vacuity across all 6 sources & final certified usage.
    before_st = parse_scanner_status(soak_data.get("scanner_status_before") or {})
    after_st = parse_scanner_status(soak_data.get("scanner_status_after") or {})
    for src in SCANNER_WORK_SOURCES:
        c_delta = after_st["work_sources"][src]["checked"] - before_st["work_sources"][src]["checked"]
        act_delta = (
            (after_st["work_sources"][src]["queued"] + after_st["work_sources"][src]["executed"])
            - (before_st["work_sources"][src]["queued"] + before_st["work_sources"][src]["executed"])
        )
        if c_delta <= 0 or act_delta <= 0:
            certification_failures.append(
                f"vacuous-soak: ScannerWorkSource '{src}' did not advance during soak "
                f"(checked_delta={c_delta}, active_delta={act_delta})"
            )

    final_usage = parse_datausageinfo(soak_data.get("final_datausageinfo") or {})
    if not final_usage["buckets"]:
        certification_failures.append("missing final /datausageinfo bucket certification snapshot")
    elif not final_usage["all_certified"] or not final_usage["complete"] or not final_usage["converged"]:
        uncertified = [
            name for name, info in final_usage["buckets"].items() if not info["certified"]
        ]
        certification_failures.append(
            f"soak finished without certified usage across all buckets (uncertified={uncertified})"
        )

    all_failures = leak_failures + drift_failures + certification_failures
    return {
        "gate": f"perf.scanner-soak-{int(duration_hours_target)}h",
        "duration_hours_target": duration_hours_target,
        "thresholds": limits.to_dict(),
        "passed": not all_failures,
        "failures": all_failures,
        "assertion_groups": {
            "resource_leaks": {"passed": not leak_failures, "failures": leak_failures},
            "drift_and_errors": {"passed": not drift_failures, "failures": drift_failures},
            "certification_and_anti_vacuity": {
                "passed": not certification_failures,
                "failures": certification_failures,
            },
        },
        "rss_slopes": rss_slopes,
        "fd_summary": fd_summary,
        "drift": {
            "cycle_duration_ratio": cycle_drift,
            "p99_ratio": p99_drift,
            "p999_ratio": p999_drift,
            "foreground_errors": total_fg_errors,
            "max_queue_depths": max_queue_depths,
        },
        "final_usage": final_usage,
    }
