"""Warp command orchestration and exact P50/P90/P95/P99/P99.9 sample parser."""

from __future__ import annotations

import csv
from dataclasses import asdict, dataclass
import io
import json
import math
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Mapping, Sequence

SUPPORTED_METHODS: tuple[str, ...] = ("put", "get", "mixed", "list")
DEFAULT_OBJECT_SIZES: tuple[str, ...] = ("4KiB", "256KiB", "4MiB")
DEFAULT_MIXED_WEIGHTS: tuple[int, int, int, int] = (45, 35, 10, 10)  # GET, PUT, STAT, DELETE


@dataclass(frozen=True)
class WorkloadProfile:
    """Preregistered workload matrix parameters for one cadence tier."""

    name: str
    seed_objects: int
    object_sizes: tuple[str, ...]
    methods: tuple[str, ...]
    concurrency: int
    duration: str
    get_objects: int
    abba_groups: int
    namespace_depth: int
    namespace_fanout: int


WORKLOAD_PROFILES: dict[str, WorkloadProfile] = {
    "smoke": WorkloadProfile(
        name="smoke",
        seed_objects=2_000,
        object_sizes=("4KiB", "256KiB"),
        methods=("put", "get", "mixed", "list"),
        concurrency=16,
        duration="15s",
        get_objects=500,
        abba_groups=1,
        namespace_depth=3,
        namespace_fanout=4,
    ),
    "nightly": WorkloadProfile(
        name="nightly",
        seed_objects=50_000,
        object_sizes=("4KiB", "256KiB", "4MiB"),
        methods=("put", "get", "mixed", "list"),
        concurrency=64,
        duration="2m",
        get_objects=2_500,
        abba_groups=2,
        namespace_depth=4,
        namespace_fanout=8,
    ),
    "weekly": WorkloadProfile(
        name="weekly",
        seed_objects=200_000,
        object_sizes=("4KiB", "256KiB", "4MiB"),
        methods=("put", "get", "mixed", "list"),
        concurrency=64,
        duration="5m",
        get_objects=5_000,
        abba_groups=2,
        namespace_depth=5,
        namespace_fanout=10,
    ),
}

_SIZE_UNITS: dict[str, int] = {
    "b": 1,
    "kb": 1000,
    "kib": 1024,
    "mb": 1000**2,
    "mib": 1024**2,
    "gb": 1000**3,
    "gib": 1024**3,
}

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)\s*$")
_DURATION_PART_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*(ns|us|µs|μs|ms|s|m|h)")
_ERROR_LINE_RE = re.compile(
    r"(<error>|serviceunavailable|the service is unavailable|errors:\s*[1-9][0-9]*)",
    re.IGNORECASE,
)


def parse_size_bytes(size_text: str) -> int:
    """Parse human-readable byte sizes such as 4KiB, 256KiB, 4MiB into integer bytes."""

    match = _SIZE_RE.fullmatch(str(size_text))
    if not match:
        raise ValueError(f"invalid object size: {size_text!r}")
    magnitude = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    if unit not in _SIZE_UNITS or not math.isfinite(magnitude) or magnitude < 0:
        raise ValueError(f"unsupported object size unit: {size_text!r}")
    return int(round(magnitude * _SIZE_UNITS[unit]))


def parse_duration_ms(token: str | int | float) -> float:
    """Parse Go/warp duration tokens (e.g. 1.2ms, 450µs, 1m2.5s) into milliseconds."""

    if isinstance(token, (int, float)) and not isinstance(token, bool):
        value = float(token)
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"invalid numeric duration: {token!r}")
        return value
    text = str(token).strip()
    if not text:
        raise ValueError("empty duration token")
    pos = 0
    total_ms = 0.0
    multipliers = {
        "ns": 1e-6,
        "us": 1e-3,
        "µs": 1e-3,
        "μs": 1e-3,
        "ms": 1.0,
        "s": 1000.0,
        "m": 60_000.0,
        "h": 3_600_000.0,
    }
    for match in _DURATION_PART_RE.finditer(text):
        if match.start() != pos:
            raise ValueError(f"malformed duration token: {token!r}")
        pos = match.end()
        total_ms += float(match.group(1)) * multipliers[match.group(2)]
    if pos != len(text):
        raise ValueError(f"unrecognized duration token: {token!r}")
    return total_ms


def compute_percentiles(samples_ms: Sequence[float]) -> dict[str, float]:
    """Compute exact avg/min/max and nearest-rank P50/P90/P95/P99/P99.9 latencies."""

    if not samples_ms:
        raise ValueError("cannot compute percentiles from an empty sample sequence")
    cleaned: list[float] = []
    for raw in samples_ms:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError(f"non-numeric latency sample: {raw!r}")
        val = float(raw)
        if not math.isfinite(val) or val < 0:
            raise ValueError(f"invalid latency sample: {raw!r}")
        cleaned.append(val)
    ordered = sorted(cleaned)
    n = len(ordered)

    def _rank(fraction: float) -> float:
        index = max(0, min(n - 1, math.ceil(n * fraction) - 1))
        return ordered[index]

    return {
        "avg": sum(ordered) / n,
        "min": ordered[0],
        "p50": _rank(0.50),
        "p90": _rank(0.90),
        "p95": _rank(0.95),
        "p99": _rank(0.99),
        "p999": _rank(0.999),
        "max": ordered[-1],
    }


def build_deep_namespace_seed_plan(
    total_objects: int,
    *,
    depth: int = 4,
    fanout: int = 8,
    bucket: str = "scanner-perf-seed",
    object_size: str = "4KiB",
    versions_per_key: int = 2,
) -> dict[str, Any]:
    """Build deterministic deep-namespace prefix plan for realistic scanner traversal."""

    if total_objects <= 0 or depth <= 0 or fanout <= 0 or versions_per_key <= 0:
        raise ValueError("seed plan dimensions must all be positive")
    leaf_prefixes = fanout ** min(depth, 3)
    per_prefix = max(1, math.ceil(total_objects / leaf_prefixes))
    sample_keys: list[str] = []
    for idx in range(min(16, total_objects)):
        segments = [f"l{lvl}-{(idx // (fanout ** lvl)) % fanout:02d}" for lvl in range(depth)]
        sample_keys.append("/".join(segments) + f"/obj-{idx:07d}.bin")
    return {
        "bucket": bucket,
        "total_objects": total_objects,
        "versions_per_key": versions_per_key,
        "total_versions": total_objects * versions_per_key,
        "object_size": object_size,
        "object_bytes": parse_size_bytes(object_size),
        "depth": depth,
        "fanout": fanout,
        "leaf_prefixes": leaf_prefixes,
        "objects_per_prefix": per_prefix,
        "sample_keys": sample_keys,
    }


def build_warp_command(
    method: str,
    *,
    hosts: Sequence[str] | str,
    bucket: str,
    object_size: str = "256KiB",
    concurrency: int = 64,
    duration: str = "2m",
    objects: int = 2_500,
    benchdata_path: Path | str | None = None,
    json_output: bool = False,
    mixed_weights: tuple[int, int, int, int] = DEFAULT_MIXED_WEIGHTS,
    list_max_keys: int = 1000,
    warp_bin: str = "warp",
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Construct a safe warp CLI invocation without leaking credentials in argv."""

    op = method.strip().lower()
    if op not in SUPPORTED_METHODS:
        raise ValueError(f"unsupported warp method: {method!r}")
    host_str = hosts if isinstance(hosts, str) else ",".join(hosts)
    if not host_str.strip():
        raise ValueError("warp requires at least one host")
    if concurrency <= 0:
        raise ValueError("warp concurrency must be positive")
    parse_size_bytes(object_size)

    cmd = [
        warp_bin,
        op,
        "--host",
        host_str,
        "--bucket",
        bucket,
        "--noclear",
        "--concurrent",
        str(concurrency),
        "--duration",
        duration,
        "--no-color",
    ]
    if benchdata_path is not None:
        cmd.extend(["--benchdata", str(benchdata_path)])
    if json_output:
        cmd.append("--json")

    if op in {"put", "get", "mixed"}:
        cmd.extend(["--obj.size", object_size])
    if op in {"get", "mixed", "list"}:
        cmd.extend(["--objects", str(objects)])
    if op == "mixed":
        get_w, put_w, stat_w, del_w = mixed_weights
        if get_w + put_w + stat_w + del_w != 100:
            raise ValueError(f"mixed weights must sum to 100; got {mixed_weights}")
        cmd.extend(
            [
                "--get-distrib",
                str(get_w),
                "--put-distrib",
                str(put_w),
                "--stat-distrib",
                str(stat_w),
                "--delete-distrib",
                str(del_w),
            ]
        )
    if op == "list":
        cmd.extend(["--max-objects", str(list_max_keys)])
    cmd.extend(str(item) for item in extra_args)
    return cmd


def _extract_sample_duration_ms(row: Mapping[str, Any]) -> float | None:
    if "duration_ms" in row and row["duration_ms"] not in (None, ""):
        return parse_duration_ms(float(row["duration_ms"]) if isinstance(row["duration_ms"], str) and row["duration_ms"].replace(".", "", 1).isdigit() else row["duration_ms"])
    if "duration_ns" in row and row["duration_ns"] not in (None, ""):
        return float(row["duration_ns"]) / 1e6
    if "duration" in row and row["duration"] not in (None, ""):
        raw = row["duration"]
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            # Warp JSON emits nanoseconds when numeric duration is large (>= 1e4).
            return float(raw) / 1e6 if raw >= 10_000 else float(raw)
        return parse_duration_ms(raw)
    if "start_ns" in row and "end_ns" in row:
        delta = float(row["end_ns"]) - float(row["start_ns"])
        if delta >= 0:
            return delta / 1e6
    return None


def _extract_sample_ttfb_ms(row: Mapping[str, Any]) -> float | None:
    if "ttfb_ms" in row and row["ttfb_ms"] not in (None, ""):
        raw = row["ttfb_ms"]
        return float(raw) if isinstance(raw, (int, float)) or (isinstance(raw, str) and raw.replace(".", "", 1).isdigit()) else parse_duration_ms(raw)
    if "ttfb_ns" in row and row["ttfb_ns"] not in (None, ""):
        return float(row["ttfb_ns"]) / 1e6
    if "first_byte_ms" in row and row["first_byte_ms"] not in (None, ""):
        return float(row["first_byte_ms"])
    return None


def _is_error_sample(row: Mapping[str, Any]) -> bool:
    err = row.get("error") or row.get("err")
    if err not in (None, "", False, "false", "0"):
        return True
    status = row.get("http_status") or row.get("status_code")
    if status not in (None, ""):
        try:
            code = int(status)
            if code >= 400:
                return True
        except (TypeError, ValueError):
            return True
    return False


def _summarize_raw_samples(
    records: Sequence[Mapping[str, Any]],
    *,
    method: str,
    object_size: str,
    concurrency: int,
    duration_seconds: float | None = None,
) -> dict[str, Any]:
    if not records:
        raise ValueError("no warp samples found")

    latencies: list[float] = []
    ttfbs: list[float] = []
    total_bytes = 0
    errors = 0
    status_503 = 0
    timestamps_s: list[float] = []

    for row in records:
        dur = _extract_sample_duration_ms(row)
        if dur is not None:
            latencies.append(dur)
        ttfb = _extract_sample_ttfb_ms(row)
        if ttfb is not None:
            ttfbs.append(ttfb)
        size_val = row.get("bytes")
        if size_val is None:
            size_val = row.get("size")
        if size_val not in (None, ""):
            total_bytes += int(float(size_val))
        if _is_error_sample(row):
            errors += 1
        code = row.get("http_status") or row.get("status_code")
        if str(code) == "503":
            status_503 += 1
        for ts_field, scale in (("start_ns", 1e-9), ("end_ns", 1e-9), ("timestamp_ms", 1e-3), ("timestamp_s", 1.0)):
            if row.get(ts_field) not in (None, ""):
                timestamps_s.append(float(row[ts_field]) * scale)

    if not latencies:
        raise ValueError("warp sample payload contained no valid latency measurements")

    elapsed = duration_seconds
    if elapsed is None:
        if len(timestamps_s) >= 2 and max(timestamps_s) > min(timestamps_s):
            elapsed = max(timestamps_s) - min(timestamps_s)
        else:
            # Fall back to effective active wall duration implied by concurrency.
            elapsed = max(1e-3, sum(latencies) / 1000.0 / max(1, concurrency))

    total_ops = len(records)
    successful_ops = total_ops - errors
    if total_bytes == 0 and method != "list":
        total_bytes = successful_ops * parse_size_bytes(object_size)

    return {
        "method": method,
        "object_size": object_size,
        "concurrency": concurrency,
        "duration_seconds": elapsed,
        "sample_count": total_ops,
        "error_count": errors,
        "http_503_count": status_503,
        "error_rate": errors / total_ops,
        "ops_per_sec": successful_ops / elapsed,
        "throughput_mib_s": (total_bytes / (1024.0 * 1024.0)) / elapsed,
        "latency_ms": compute_percentiles(latencies),
        "ttfb_ms": compute_percentiles(ttfbs) if ttfbs else None,
        "source_format": "raw-samples",
    }


def parse_warp_json_samples(
    raw_text: str,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
    duration_seconds: float | None = None,
) -> dict[str, Any]:
    """Parse warp JSON or JSONL raw operation samples into exact percentiles and rates."""

    stripped = raw_text.strip()
    if not stripped:
        raise ValueError("empty warp JSON payload")

    records: list[Mapping[str, Any]] = []
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            records = [item for item in parsed if isinstance(item, Mapping)]
        elif isinstance(parsed, Mapping):
            if isinstance(parsed.get("samples"), list):
                records = [item for item in parsed["samples"] if isinstance(item, Mapping)]
                if duration_seconds is None and isinstance(parsed.get("duration_seconds"), (int, float)):
                    duration_seconds = float(parsed["duration_seconds"])
            elif isinstance(parsed.get("operations"), list):
                records = [item for item in parsed["operations"] if isinstance(item, Mapping)]
            else:
                records = [parsed]
    except json.JSONDecodeError:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if isinstance(item, Mapping):
                records.append(item)

    return _summarize_raw_samples(
        records,
        method=method,
        object_size=object_size,
        concurrency=concurrency,
        duration_seconds=duration_seconds,
    )


def parse_warp_csv_samples(
    raw_text: str,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
    duration_seconds: float | None = None,
) -> dict[str, Any]:
    """Parse raw warp CSV sample records into exact P50/P90/P95/P99/P99.9 metrics."""

    reader = csv.DictReader(io.StringIO(raw_text))
    if not reader.fieldnames:
        raise ValueError("warp CSV sample file has no header")
    records = [row for row in reader if any(val not in (None, "") for val in row.values())]
    return _summarize_raw_samples(
        records,
        method=method,
        object_size=object_size,
        concurrency=concurrency,
        duration_seconds=duration_seconds,
    )


def parse_warp_text_report(
    text: str,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
) -> dict[str, Any]:
    """Parse warp text summary report when raw sample exports are unavailable."""

    target_section = "Total" if method == "mixed" else method.upper()
    current = None
    avg_line = None
    reqs_line = None
    ttfb_line = None
    error_lines = 0

    for line in text.splitlines():
        if _ERROR_LINE_RE.search(line):
            error_lines += 1
        if line.startswith("Report: "):
            current = line.split()[1].rstrip(".")
            continue
        if current == target_section:
            if "* Average:" in line:
                avg_line = line
            elif "* Reqs:" in line:
                reqs_line = line
            elif "* TTFB:" in line:
                ttfb_line = line

    if not avg_line or not reqs_line:
        raise ValueError(f"missing warp text summary metrics for section {target_section!r}")

    tp_match = re.search(r"Average:\s*([0-9.]+)\s*([A-Za-z]+)/s,\s*([0-9.]+)\s*obj/s", avg_line)
    if not tp_match:
        raise ValueError(f"unparseable warp Average line: {avg_line!r}")
    tp_val = float(tp_match.group(1))
    tp_unit = tp_match.group(2).lower()
    mib_scale = {
        "b": 1.0 / (1024.0 * 1024.0),
        "kib": 1.0 / 1024.0,
        "kb": 1000.0 / (1024.0 * 1024.0),
        "mib": 1.0,
        "mb": (1000.0 * 1000.0) / (1024.0 * 1024.0),
        "gib": 1024.0,
        "gb": (1000.0**3) / (1024.0 * 1024.0),
    }.get(tp_unit, 1.0)
    throughput_mib_s = tp_val * mib_scale
    ops_per_sec = float(tp_match.group(3))

    def _extract_metric(line: str, label: str) -> float | None:
        m = re.search(rf"{re.escape(label)}:\s*([^,\s]+)", line)
        return parse_duration_ms(m.group(1)) if m else None

    avg_ms = _extract_metric(reqs_line, "Avg")
    p50_ms = _extract_metric(reqs_line, "50%")
    p90_ms = _extract_metric(reqs_line, "90%")
    p95_ms = _extract_metric(reqs_line, "95%")
    p99_ms = _extract_metric(reqs_line, "99%")
    p999_ms = _extract_metric(reqs_line, "99.9%")
    fastest_ms = _extract_metric(reqs_line, "Fastest")
    slowest_ms = _extract_metric(reqs_line, "Slowest")
    if None in (avg_ms, p50_ms, p90_ms, p99_ms):
        raise ValueError(f"incomplete warp Reqs line: {reqs_line!r}")

    latency = {
        "avg": avg_ms,
        "min": fastest_ms if fastest_ms is not None else p50_ms,
        "p50": p50_ms,
        "p90": p90_ms,
        "p95": p95_ms if p95_ms is not None else (p90_ms + p99_ms) / 2.0,
        "p99": p99_ms,
        "p999": p999_ms if p999_ms is not None else (slowest_ms if slowest_ms is not None else p99_ms),
        "max": slowest_ms if slowest_ms is not None else p99_ms,
    }
    ttfb = None
    if ttfb_line:
        t_avg = _extract_metric(ttfb_line, "Avg")
        t_p99 = _extract_metric(ttfb_line, "99th") or _extract_metric(ttfb_line, "99%")
        t_worst = _extract_metric(ttfb_line, "Worst")
        if t_avg is not None:
            ttfb = {"avg": t_avg, "p99": t_p99 or t_avg, "max": t_worst or t_p99 or t_avg}

    return {
        "method": method,
        "object_size": object_size,
        "concurrency": concurrency,
        "sample_count": 0,
        "error_count": error_lines,
        "http_503_count": 0,
        "error_rate": 1.0 if error_lines > 0 else 0.0,
        "ops_per_sec": ops_per_sec,
        "throughput_mib_s": throughput_mib_s,
        "latency_ms": latency,
        "ttfb_ms": ttfb,
        "source_format": "text-summary",
    }


def load_warp_samples_file(
    path: Path,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
    duration_seconds: float | None = None,
) -> dict[str, Any]:
    """Load and parse a warp output file (.json, .jsonl, .csv, .csv.zst, or .txt)."""

    path = Path(path)
    name = path.name.lower()
    if name.endswith(".csv.zst"):
        completed = subprocess.run(
            ["zstd", "-dc", str(path)],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        return parse_warp_csv_samples(
            completed.stdout,
            method=method,
            object_size=object_size,
            concurrency=concurrency,
            duration_seconds=duration_seconds,
        )
    text = path.read_text(encoding="utf-8")
    if name.endswith((".json", ".jsonl")):
        return parse_warp_json_samples(
            text,
            method=method,
            object_size=object_size,
            concurrency=concurrency,
            duration_seconds=duration_seconds,
        )
    if name.endswith(".csv"):
        return parse_warp_csv_samples(
            text,
            method=method,
            object_size=object_size,
            concurrency=concurrency,
            duration_seconds=duration_seconds,
        )
    return parse_warp_text_report(
        text,
        method=method,
        object_size=object_size,
        concurrency=concurrency,
    )


def run_warp_workload(
    method: str,
    *,
    hosts: Sequence[str] | str,
    bucket: str,
    output_dir: Path,
    object_size: str = "256KiB",
    concurrency: int = 64,
    duration: str = "2m",
    objects: int = 2_500,
    timeout_seconds: int = 900,
    warp_bin: str = "warp",
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute one live warp workload and parse raw samples or text output."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = f"warp-{method}-{object_size}"
    benchdata = output_dir / f"{stem}.benchdata"
    stdout_path = output_dir / f"{stem}.out"
    cmd = build_warp_command(
        method,
        hosts=hosts,
        bucket=bucket,
        object_size=object_size,
        concurrency=concurrency,
        duration=duration,
        objects=objects,
        benchdata_path=benchdata,
        json_output=True,
        warp_bin=warp_bin,
    )
    run_env = dict(os.environ if env is None else env)
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        env=run_env,
        timeout=timeout_seconds,
    )
    stdout_path.write_text(completed.stdout, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(
            f"warp {method} ({object_size}) exited with code {completed.returncode}: "
            f"{completed.stderr.strip()[:400]}"
        )
    try:
        metrics = parse_warp_json_samples(
            completed.stdout,
            method=method,
            object_size=object_size,
            concurrency=concurrency,
        )
    except (ValueError, json.JSONDecodeError):
        metrics = parse_warp_text_report(
            completed.stdout,
            method=method,
            object_size=object_size,
            concurrency=concurrency,
        )
    metrics["command"] = cmd
    metrics["stdout_file"] = str(stdout_path)
    return metrics


def profile_summary(profile_name: str) -> dict[str, Any]:
    if profile_name not in WORKLOAD_PROFILES:
        raise ValueError(f"unknown workload profile: {profile_name!r}")
    return asdict(WORKLOAD_PROFILES[profile_name])
