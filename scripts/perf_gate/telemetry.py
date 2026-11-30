"""Host /proc, Admin scanner/usage JSON, Prometheus parsers, and background polling."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import subprocess
import threading
import time
from typing import Any, Callable, Mapping, Sequence

SCANNER_WORK_SOURCES: tuple[str, ...] = (
    "usage",
    "lifecycle",
    "bucket_replication",
    "site_replication",
    "heal",
    "bitrot",
)

_SOURCE_ALIASES: dict[str, tuple[str, ...]] = {
    "usage": ("usage", "Usage"),
    "lifecycle": ("lifecycle", "Lifecycle", "ilm", "ILM"),
    "bucket_replication": ("bucket_replication", "BucketReplication", "bucketReplication"),
    "site_replication": ("site_replication", "SiteReplication", "siteReplication"),
    "heal": ("heal", "Heal"),
    "bitrot": ("bitrot", "Bitrot"),
}

_PROM_LINE_RE = re.compile(
    r"^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)"
    r"(?:\{(?P<labels>[^}]*)\})?"
    r"\s+(?P<value>[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|[+-]?Inf|NaN)"
    r"(?:\s+(?P<timestamp>\d+))?$"
)
_PROM_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"((?:\\.|[^"\\])*)"')


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite numeric value: {value!r}")
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return default
        try:
            parsed = float(text)
        except ValueError:
            return default
        if not math.isfinite(parsed):
            raise ValueError(f"non-finite numeric value: {value!r}")
        return int(parsed)
    return default


def _as_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise ValueError(f"non-finite float metric: {value!r}")
        return parsed
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return default
        try:
            parsed = float(text)
        except ValueError:
            return default
        if not math.isfinite(parsed):
            raise ValueError(f"non-finite float metric: {value!r}")
        return parsed
    return default


def parse_proc_stat(text: str, *, clk_tck: int = 100) -> dict[str, Any]:
    """Parse /proc/<pid>/stat handling spaces or parentheses inside process comm."""

    line = text.strip()
    open_paren = line.find("(")
    close_paren = line.rfind(")")
    if open_paren < 0 or close_paren <= open_paren:
        raise ValueError("malformed /proc/<pid>/stat content")
    pid = int(line[:open_paren].strip())
    comm = line[open_paren + 1 : close_paren]
    rest = line[close_paren + 1 :].split()
    # Field indices in `rest` start at field 3 (state) -> index 0.
    # utime = field 14 -> index 11, stime = field 15 -> index 12,
    # num_threads = field 20 -> index 17, rss_pages = field 24 -> index 21.
    if len(rest) < 22:
        raise ValueError(f"truncated /proc/<pid>/stat: expected >= 22 trailing fields, got {len(rest)}")
    utime = int(rest[11])
    stime = int(rest[12])
    cutime = int(rest[13])
    cstime = int(rest[14])
    num_threads = int(rest[17])
    rss_pages = int(rest[21])
    return {
        "pid": pid,
        "comm": comm,
        "state": rest[0],
        "utime_ticks": utime,
        "stime_ticks": stime,
        "total_ticks": utime + stime,
        "children_ticks": cutime + cstime,
        "clk_tck": clk_tck,
        "num_threads": num_threads,
        "rss_pages": rss_pages,
    }


def parse_proc_status(text: str) -> dict[str, int]:
    """Parse /proc/<pid>/status for VmRSS, VmHWM, VmSize, and Threads."""

    unit_scale = {"b": 1, "kb": 1024, "mb": 1024**2, "gb": 1024**3}
    parsed: dict[str, int] = {
        "vm_rss_bytes": 0,
        "vm_hwm_bytes": 0,
        "vm_size_bytes": 0,
        "threads": 0,
    }
    key_map = {
        "VmRSS": "vm_rss_bytes",
        "VmHWM": "vm_hwm_bytes",
        "VmSize": "vm_size_bytes",
    }
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, raw_val = line.split(":", 1)
        key = key.strip()
        parts = raw_val.strip().split()
        if not parts:
            continue
        if key in key_map:
            amount = int(parts[0])
            unit = parts[1].lower() if len(parts) > 1 else "kb"
            parsed[key_map[key]] = amount * unit_scale.get(unit, 1024)
        elif key == "Threads":
            parsed["threads"] = int(parts[0])
    return parsed


def parse_proc_io(text: str) -> dict[str, int]:
    """Parse /proc/<pid>/io counters into a normalized dict."""

    fields = (
        "rchar",
        "wchar",
        "syscr",
        "syscw",
        "read_bytes",
        "write_bytes",
        "cancelled_write_bytes",
    )
    result = {name: 0 for name in fields}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        if key in result:
            result[key] = int(val.strip())
    return result


def compute_process_delta(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    elapsed_seconds: float,
    *,
    total_host_cores: int | None = None,
) -> dict[str, Any]:
    """Compute CPU cores/pct, RSS MiB, FD counts, and /proc/<pid>/io deltas."""

    if not _is_finite_number(elapsed_seconds) or elapsed_seconds <= 0:
        raise ValueError("elapsed_seconds must be a finite positive number")
    if total_host_cores is not None and (
        isinstance(total_host_cores, bool)
        or not isinstance(total_host_cores, int)
        or total_host_cores <= 0
    ):
        raise ValueError("total_host_cores must be a positive integer")
    clk_tck = int(before.get("clk_tck") or after.get("clk_tck") or 100)
    tick_delta = int(after["total_ticks"]) - int(before["total_ticks"])
    if tick_delta < 0:
        raise ValueError("process CPU tick counter regressed")
    cpu_cores = (tick_delta / clk_tck) / elapsed_seconds
    cpu_pct_of_host = (
        (cpu_cores / total_host_cores) * 100.0
        if total_host_cores is not None
        else cpu_cores * 100.0
    )

    rss_before = int(before.get("vm_rss_bytes", 0))
    rss_after = int(after.get("vm_rss_bytes", 0))
    io_before = before.get("io") or {}
    io_after = after.get("io") or {}
    io_delta: dict[str, int] = {}
    for field in ("rchar", "wchar", "syscr", "syscw", "read_bytes", "write_bytes"):
        if field in io_before and field in io_after:
            diff = int(io_after[field]) - int(io_before[field])
            if diff < 0:
                raise ValueError(f"process IO counter {field} regressed")
            io_delta[field] = diff

    return {
        "elapsed_seconds": elapsed_seconds,
        "cpu_cores": cpu_cores,
        "cpu_pct_of_host": cpu_pct_of_host,
        "rss_before_mib": rss_before / (1024.0 * 1024.0),
        "rss_after_mib": rss_after / (1024.0 * 1024.0),
        "rss_delta_mib": (rss_after - rss_before) / (1024.0 * 1024.0),
        "max_rss_mib": max(rss_before, rss_after) / (1024.0 * 1024.0),
        "fd_count": int(after.get("fd_count", 0)),
        "io_delta": io_delta,
    }


def parse_proc_diskstats(
    text: str,
    *,
    devices: Sequence[str] | None = None,
    sector_bytes: int = 512,
) -> dict[str, dict[str, int]]:
    """Parse Linux /proc/diskstats into per-device counter dicts."""

    allowed = set(devices) if devices is not None else None
    stats: dict[str, dict[str, int]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        dev = parts[2]
        if allowed is not None and dev not in allowed:
            continue
        stats[dev] = {
            "major": int(parts[0]),
            "minor": int(parts[1]),
            "reads_completed": int(parts[3]),
            "reads_merged": int(parts[4]),
            "sectors_read": int(parts[5]),
            "read_ms": int(parts[6]),
            "writes_completed": int(parts[7]),
            "writes_merged": int(parts[8]),
            "sectors_written": int(parts[9]),
            "write_ms": int(parts[10]),
            "ios_in_progress": int(parts[11]),
            "io_ticks_ms": int(parts[12]),
            "weighted_io_ticks_ms": int(parts[13]),
            "sector_bytes": sector_bytes,
        }
    return stats


def compute_diskstats_delta(
    before: Mapping[str, Mapping[str, int]],
    after: Mapping[str, Mapping[str, int]],
    elapsed_seconds: float,
) -> dict[str, dict[str, float]]:
    """Compute per-drive read/write IOPS, MB/s (MiB/s), and utilization %."""

    if not _is_finite_number(elapsed_seconds) or elapsed_seconds <= 0:
        raise ValueError("elapsed_seconds must be a finite positive number")
    out: dict[str, dict[str, float]] = {}
    for dev, end in after.items():
        if dev not in before:
            continue
        start = before[dev]
        sector_bytes = int(end.get("sector_bytes") or start.get("sector_bytes") or 512)
        d_reads = end["reads_completed"] - start["reads_completed"]
        d_writes = end["writes_completed"] - start["writes_completed"]
        d_sec_r = end["sectors_read"] - start["sectors_read"]
        d_sec_w = end["sectors_written"] - start["sectors_written"]
        d_io_ticks = end["io_ticks_ms"] - start["io_ticks_ms"]
        if min(d_reads, d_writes, d_sec_r, d_sec_w, d_io_ticks) < 0:
            raise ValueError(f"diskstats counter regressed for device {dev}")
        read_iops = d_reads / elapsed_seconds
        write_iops = d_writes / elapsed_seconds
        read_bytes_s = (d_sec_r * sector_bytes) / elapsed_seconds
        write_bytes_s = (d_sec_w * sector_bytes) / elapsed_seconds
        util_pct = min(100.0, (d_io_ticks / (elapsed_seconds * 1000.0)) * 100.0)
        out[dev] = {
            "read_iops": read_iops,
            "write_iops": write_iops,
            "total_iops": read_iops + write_iops,
            "read_bytes_per_sec": read_bytes_s,
            "write_bytes_per_sec": write_bytes_s,
            "total_bytes_per_sec": read_bytes_s + write_bytes_s,
            "read_mib_s": read_bytes_s / (1024.0 * 1024.0),
            "write_mib_s": write_bytes_s / (1024.0 * 1024.0),
            "total_mib_s": (read_bytes_s + write_bytes_s) / (1024.0 * 1024.0),
            "utilization_pct": util_pct,
        }
    return out


def parse_proc_net_dev(
    text: str,
    *,
    interfaces: Sequence[str] | None = None,
) -> dict[str, dict[str, int]]:
    """Parse Linux /proc/net/dev interface byte and packet counters."""

    allowed = set(interfaces) if interfaces is not None else None
    result: dict[str, dict[str, int]] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        iface, body = line.split(":", 1)
        iface = iface.strip()
        if allowed is not None and iface not in allowed:
            continue
        cols = body.split()
        if len(cols) < 16:
            continue
        result[iface] = {
            "rx_bytes": int(cols[0]),
            "rx_packets": int(cols[1]),
            "rx_errs": int(cols[2]),
            "rx_drop": int(cols[3]),
            "tx_bytes": int(cols[8]),
            "tx_packets": int(cols[9]),
            "tx_errs": int(cols[10]),
            "tx_drop": int(cols[11]),
        }
    return result


def compute_net_dev_delta(
    before: Mapping[str, Mapping[str, int]],
    after: Mapping[str, Mapping[str, int]],
    elapsed_seconds: float,
) -> dict[str, dict[str, float]]:
    """Compute per-interface RX/TX MiB/s and error/drop deltas."""

    if not _is_finite_number(elapsed_seconds) or elapsed_seconds <= 0:
        raise ValueError("elapsed_seconds must be a finite positive number")
    out: dict[str, dict[str, float]] = {}
    for iface, end in after.items():
        if iface not in before:
            continue
        start = before[iface]
        d_rx = end["rx_bytes"] - start["rx_bytes"]
        d_tx = end["tx_bytes"] - start["tx_bytes"]
        if d_rx < 0 or d_tx < 0:
            raise ValueError(f"/proc/net/dev counter regressed for {iface}")
        out[iface] = {
            "rx_mib_s": (d_rx / (1024.0 * 1024.0)) / elapsed_seconds,
            "tx_mib_s": (d_tx / (1024.0 * 1024.0)) / elapsed_seconds,
            "rx_errs_delta": float(end["rx_errs"] - start["rx_errs"]),
            "tx_errs_delta": float(end["tx_errs"] - start["tx_errs"]),
            "rx_drop_delta": float(end["rx_drop"] - start["rx_drop"]),
            "tx_drop_delta": float(end["tx_drop"] - start["tx_drop"]),
        }
    return out


def parse_scanner_status(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize /rustfs/admin/v3/scanner/status into cycle, source, pacing, and disk-budget views."""

    cycle_work = payload.get("cycle_work") or payload.get("cycleWork") or {}
    raw_sources = (
        payload.get("work_sources")
        or payload.get("workSources")
        or cycle_work.get("work_sources")
        or cycle_work.get("workSources")
        or payload.get("sources")
        or {}
    )
    sources: dict[str, dict[str, int]] = {}
    for canonical in SCANNER_WORK_SOURCES:
        entry = None
        for alias in _SOURCE_ALIASES[canonical]:
            candidate = raw_sources.get(alias)
            if isinstance(candidate, Mapping):
                entry = candidate
                break
        if entry is None:
            sources[canonical] = {
                "checked": 0,
                "queued": 0,
                "executed": 0,
                "failed": 0,
                "skipped": 0,
                "missed": 0,
                "present": 0,
            }
        else:
            sources[canonical] = {
                "present": 1,
                "checked": _as_int(entry.get("checked")),
                "queued": _as_int(entry.get("queued")),
                "executed": _as_int(entry.get("executed")),
                "failed": _as_int(entry.get("failed")),
                "skipped": _as_int(entry.get("skipped")),
                "missed": _as_int(entry.get("missed")),
            }

    pacing_raw = payload.get("pacing_pressure") or payload.get("pacingPressure") or {}
    pacing = {
        "throttle_sleep_events": _as_int(
            pacing_raw.get("throttle_sleep_events", pacing_raw.get("throttleSleepEvents"))
        ),
        "disk_io_budget_wait_events": _as_int(
            pacing_raw.get("disk_io_budget_wait_events", pacing_raw.get("diskIoBudgetWaitEvents"))
        ),
        "yield_events": _as_int(
            pacing_raw.get("yield_events", pacing_raw.get("yieldEvents"))
        ),
        "last_cycle_throttle_sleep_ratio": _as_float(
            pacing_raw.get(
                "last_cycle_throttle_sleep_ratio",
                pacing_raw.get("lastCycleThrottleSleepRatio"),
            )
        ),
        "last_cycle_disk_io_budget_wait_ratio": _as_float(
            pacing_raw.get(
                "last_cycle_disk_io_budget_wait_ratio",
                pacing_raw.get("lastCycleDiskIoBudgetWaitRatio"),
            )
        ),
        "concurrency": _as_int(pacing_raw.get("concurrency"), default=1),
    }

    raw_budget = payload.get("disk_io_budget") or payload.get("diskIoBudget") or {}
    disk_budgets: list[dict[str, Any]] = []
    if isinstance(raw_budget, list):
        entries = raw_budget
    elif isinstance(raw_budget, Mapping):
        if isinstance(raw_budget.get("disks"), list):
            entries = raw_budget["disks"]
        elif isinstance(raw_budget.get("drives"), list):
            entries = raw_budget["drives"]
        else:
            entries = [{"disk": k, **v} for k, v in raw_budget.items() if isinstance(v, Mapping)]
    else:
        entries = []

    for item in entries:
        if not isinstance(item, Mapping):
            continue
        disk_budgets.append(
            {
                "disk": str(item.get("disk") or item.get("path") or item.get("device") or "unknown"),
                "media": str(item.get("media") or item.get("media_class") or "unknown").lower(),
                "iops_limit": _as_float(item.get("iops_limit", item.get("iopsLimit"))),
                "bytes_per_sec_limit": _as_float(
                    item.get("bytes_per_sec_limit", item.get("bytesPerSecLimit"))
                ),
                "charged_ops": _as_int(item.get("charged_ops", item.get("chargedOps"))),
                "charged_bytes": _as_int(item.get("charged_bytes", item.get("chargedBytes"))),
                "wait_events": _as_int(item.get("wait_events", item.get("waitEvents"))),
                "wait_seconds": _as_float(item.get("wait_seconds", item.get("waitSeconds"))),
                "observed_iops": _as_float(item.get("observed_iops", item.get("observedIops"))),
                "observed_bytes_per_sec": _as_float(
                    item.get("observed_bytes_per_sec", item.get("observedBytesPerSec"))
                ),
            }
        )

    objects_scanned = _as_int(
        payload.get(
            "objects_scanned",
            cycle_work.get("objects_scanned", cycle_work.get("objectsScanned", 0)),
        )
    )
    if objects_scanned == 0:
        objects_scanned = sum(src["checked"] for src in sources.values())

    return {
        "scanner_cycle": _as_int(
            payload.get("scanner_cycle", payload.get("current_cycle", cycle_work.get("cycle", 0)))
        ),
        "leader_epoch": _as_int(payload.get("leader_epoch", payload.get("scanner_epoch", 0))),
        "cycle_duration_seconds": _as_float(
            payload.get(
                "last_cycle_duration_seconds",
                cycle_work.get("duration_seconds", cycle_work.get("durationSeconds", 0.0)),
            )
        ),
        "objects_scanned": objects_scanned,
        "work_sources": sources,
        "pacing_pressure": pacing,
        "disk_io_budget": disk_budgets,
        "queues": {
            "mrf_depth": _as_int((payload.get("queues") or {}).get("mrf_depth", payload.get("mrf_queue_depth", 0))),
            "ilm_depth": _as_int((payload.get("queues") or {}).get("ilm_depth", payload.get("ilm_queue_depth", 0))),
            "replication_depth": _as_int(
                (payload.get("queues") or {}).get("replication_depth", payload.get("replication_queue_depth", 0))
            ),
        },
    }


def parse_datausageinfo(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize /rustfs/admin/v3/datausageinfo for telemetry and soak certification checks."""

    raw_buckets = payload.get("buckets_usage") or {}
    buckets: dict[str, dict[str, Any]] = {}
    if isinstance(raw_buckets, Mapping):
        for name, info in raw_buckets.items():
            if not isinstance(info, Mapping):
                continue
            buckets[str(name)] = {
                "objects_count": _as_int(info.get("objects_count")),
                "versions_count": _as_int(info.get("versions_count")),
                "delete_markers_count": _as_int(info.get("delete_markers_count")),
                "size": _as_int(info.get("size")),
                "usage_value_state": info.get("usage_value_state"),
                "certified": info.get("usage_value_state") == "certified",
            }
    return {
        "scanner_cycle": _as_int(payload.get("scanner_cycle")),
        "scanner_epoch": _as_int(payload.get("scanner_epoch")),
        "complete": payload.get("usage_snapshot_complete") is True,
        "converged": payload.get("usage_snapshot_converged") is True,
        "buckets": buckets,
        "all_certified": bool(buckets) and all(entry["certified"] for entry in buckets.values()),
    }


def parse_prometheus_text(text: str) -> list[dict[str, Any]]:
    """Parse Prometheus text exposition format into structured metric samples."""

    samples: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _PROM_LINE_RE.fullmatch(line)
        if not match:
            continue
        labels: dict[str, str] = {}
        label_str = match.group("labels")
        if label_str:
            for key, val in _PROM_LABEL_RE.findall(label_str):
                unescaped = val.replace(r"\"", '"').replace(r"\n", "\n").replace(r"\\", "\\")
                labels[key] = unescaped
        samples.append(
            {
                "name": match.group("name"),
                "labels": labels,
                "value": float(match.group("value")),
                "timestamp": int(match.group("timestamp")) if match.group("timestamp") else None,
            }
        )
    return samples


class TelemetryCollector:
    """Background multi-node SSH and HTTP telemetry poller writing JSONL samples."""

    def __init__(
        self,
        nodes: Sequence[str],
        output_path: Path,
        *,
        interval_seconds: float = 2.0,
        ssh_user: str = "azureuser",
        devices: Sequence[str] | None = None,
        node_fetcher: Callable[[str], Mapping[str, Any]] | None = None,
        admin_fetcher: Callable[[], Mapping[str, Any]] | None = None,
        prom_fetcher: Callable[[str], str] | None = None,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.nodes = list(nodes)
        self.output_path = Path(output_path)
        self.interval_seconds = interval_seconds
        self.ssh_user = ssh_user
        self.devices = list(devices) if devices is not None else None
        self.node_fetcher = node_fetcher or self._ssh_fetch_node
        self.admin_fetcher = admin_fetcher
        self.prom_fetcher = prom_fetcher
        self.clock_fn = clock_fn
        self.samples: list[dict[str, Any]] = []
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def _ssh_fetch_node(self, node: str) -> dict[str, Any]:
        remote_script = (
            "set -euo pipefail; "
            "SUDO=''; [ \"$(id -u)\" -ne 0 ] && SUDO='sudo -n'; "
            "PID=$(pgrep -xo rustfs || ps -eo pid=,comm= | awk '$2==\"rustfs\"{print $1; exit}'); "
            "[ -n \"$PID\" ] || { echo 'rustfs process not found' >&2; exit 3; }; "
            "echo '===PID==='; echo \"$PID\"; "
            "echo '===NPROC==='; nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1; "
            "echo '===STAT==='; cat \"/proc/$PID/stat\"; "
            "echo '===STATUS==='; cat \"/proc/$PID/status\"; "
            "echo '===IO==='; $SUDO cat \"/proc/$PID/io\" 2>/dev/null || cat \"/proc/$PID/io\" 2>/dev/null || true; "
            "echo '===FD==='; ($SUDO ls -1 \"/proc/$PID/fd\" 2>/dev/null || ls -1 \"/proc/$PID/fd\" 2>/dev/null) | wc -l; "
            "echo '===DISKSTATS==='; cat /proc/diskstats 2>/dev/null || true; "
            "echo '===NETDEV==='; cat /proc/net/dev 2>/dev/null || true"
        )
        completed = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "StrictHostKeyChecking=accept-new",
                f"{self.ssh_user}@{node}",
                remote_script,
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"SSH telemetry probe failed on {node} (exit={completed.returncode}): "
                f"{completed.stderr.strip()[:200]}"
            )
        sections: dict[str, list[str]] = {}
        current = ""
        for line in completed.stdout.splitlines():
            if line.startswith("===") and line.endswith("==="):
                current = line.strip("=")
                sections[current] = []
            elif current:
                sections[current].append(line)

        pid_text = "\n".join(sections.get("PID", [])).strip()
        nproc_text = "\n".join(sections.get("NPROC", [])).strip()
        stat_text = "\n".join(sections.get("STAT", [])).strip()
        status_text = "\n".join(sections.get("STATUS", [])).strip()
        io_text = "\n".join(sections.get("IO", [])).strip()
        fd_text = "\n".join(sections.get("FD", [])).strip()
        disk_text = "\n".join(sections.get("DISKSTATS", []))
        net_text = "\n".join(sections.get("NETDEV", []))

        pid_val = _as_int(pid_text, default=0)
        nproc_val = _as_int(nproc_text, default=1)
        if pid_val <= 0 or not stat_text or not status_text:
            raise RuntimeError(f"missing rustfs PID or /proc telemetry on {node}")
        if nproc_val <= 0:
            raise RuntimeError(f"invalid nproc value on {node}: {nproc_text!r}")

        return {
            "pid": pid_val,
            "nproc": nproc_val,
            "proc_stat": parse_proc_stat(stat_text),
            "proc_status": parse_proc_status(status_text),
            "proc_io": parse_proc_io(io_text) if io_text else {},
            "fd_count": _as_int(fd_text),
            "diskstats": parse_proc_diskstats(disk_text, devices=self.devices),
            "net_dev": parse_proc_net_dev(net_text),
        }

    def collect_once(self) -> dict[str, Any]:
        """Collect one synchronized sample across all configured nodes and endpoints."""

        node_data: dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=max(1, len(self.nodes))) as pool:
            futures = {pool.submit(self.node_fetcher, node): node for node in self.nodes}
            for fut, node in futures.items():
                try:
                    node_data[node] = dict(fut.result())
                except Exception as exc:  # noqa: BLE001 - retain telemetry errors without crashing poller
                    node_data[node] = {"error": str(exc)}

        admin_data: dict[str, Any] = {}
        if self.admin_fetcher is not None:
            try:
                raw_admin = dict(self.admin_fetcher())
                if "scanner_status" in raw_admin and isinstance(raw_admin["scanner_status"], Mapping):
                    admin_data["scanner_status"] = parse_scanner_status(raw_admin["scanner_status"])
                if "datausageinfo" in raw_admin and isinstance(raw_admin["datausageinfo"], Mapping):
                    admin_data["datausageinfo"] = parse_datausageinfo(raw_admin["datausageinfo"])
            except Exception as exc:  # noqa: BLE001
                admin_data["error"] = str(exc)

        prom_data: dict[str, Any] = {}
        if self.prom_fetcher is not None:
            for node in self.nodes:
                try:
                    prom_data[node] = parse_prometheus_text(self.prom_fetcher(node))
                except Exception as exc:  # noqa: BLE001
                    prom_data[node] = {"error": str(exc)}

        sample = {
            "collected_at": _utc_now(),
            "monotonic_s": self.clock_fn(),
            "nodes": node_data,
            "admin": admin_data,
            "prometheus": prom_data,
        }
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self.samples.append(sample)
            with self.output_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(sample, sort_keys=True) + "\n")
        return sample

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.collect_once()
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="perf-gate-telemetry", daemon=True)
        self._thread.start()

    def stop(self) -> list[dict[str, Any]]:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=max(5.0, self.interval_seconds * 2))
            self._thread = None
        with self._lock:
            return list(self.samples)
