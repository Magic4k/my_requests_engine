"""
Thread-safe Telemetry, ANSI Console Formatting, Live HUD & Atomic File Sinks.
"""

from __future__ import annotations

import csv
import json
import os
import re
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple


def _enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


_enable_windows_ansi()


def green(s: Any) -> str:
    return f"\033[32m{s}\033[0m"


def red(s: Any) -> str:
    return f"\033[31m{s}\033[0m"


def yellow(s: Any) -> str:
    return f"\033[33m{s}\033[0m"


def cyan(s: Any) -> str:
    return f"\033[36m{s}\033[0m"


def gold(s: Any) -> str:
    return f"\033[38;5;220m\033[1m{s}\033[0m"


def dim(s: Any) -> str:
    return f"\033[2m{s}\033[0m"


def bold(s: Any) -> str:
    return f"\033[1m{s}\033[0m"


def clean_error(reason: Optional[str]) -> str:
    """Normalize raw exception or error strings into concise telemetry labels."""
    if not reason:
        return "unknown_error"
    text = str(reason).strip()
    m = re.search(r"msg=(.+)", text)
    if m:
        return m.group(1).strip()[:120]
    if "timeout" in text.lower():
        return "Timeout"
    if ":" in text:
        tail = text.split(":")[-1].strip()
        if tail:
            return tail[:120]
    return text[:120]


class ExecutionMetrics:
    """Thread-safe throughput, latency, success-rate, and error tracker."""

    def __init__(self, clear_interval_sec: int = 0) -> None:
        self._lock = threading.RLock()
        self.clear_interval_sec = max(0, int(clear_interval_sec))
        self.reset()

    def reset(self) -> None:
        with self._lock:
            now = time.time()
            self.start_time = now
            self.last_clear_time = now
            self.total_started = 0
            self.success_count = 0
            self.failed_count = 0
            self.requeued_count = 0
            self.retried_count = 0
            self.skipped_count = 0
            self.active_workers: Set[int] = set()
            self.failure_reasons: Dict[str, int] = {}
            self.custom_counters: Dict[str, int] = {}
            self.success_timestamps: Deque[float] = deque()
            self.latencies_ms: Deque[float] = deque(maxlen=2000)

    def record_start(self, worker_id: int) -> None:
        with self._lock:
            self.total_started += 1
            self.active_workers.add(worker_id)

    def record_finish(self, worker_id: int) -> None:
        with self._lock:
            self.active_workers.discard(worker_id)

    def record_success(self, duration_ms: float = 0.0) -> None:
        with self._lock:
            self.success_count += 1
            now = time.time()
            self.success_timestamps.append(now)
            cutoff = now - 3600.0
            while self.success_timestamps and self.success_timestamps[0] < cutoff:
                self.success_timestamps.popleft()
            if duration_ms > 0:
                self.latencies_ms.append(float(duration_ms))

    def record_failure(self, reason: str, duration_ms: float = 0.0) -> None:
        with self._lock:
            self.failed_count += 1
            short = clean_error(reason)
            self.failure_reasons[short] = self.failure_reasons.get(short, 0) + 1
            if duration_ms > 0:
                self.latencies_ms.append(float(duration_ms))

    def record_requeue(self, reason: str = "") -> None:
        with self._lock:
            self.requeued_count += 1
            if reason:
                key = f"requeue:{clean_error(reason)}"
                self.custom_counters[key] = self.custom_counters.get(key, 0) + 1

    def record_retry(self, reason: str = "") -> None:
        with self._lock:
            self.retried_count += 1
            if reason:
                key = f"retry:{clean_error(reason)}"
                self.custom_counters[key] = self.custom_counters.get(key, 0) + 1

    def record_skip(self) -> None:
        with self._lock:
            self.skipped_count += 1

    def increment_custom(self, name: str, delta: int = 1) -> int:
        with self._lock:
            val = self.custom_counters.get(name, 0) + int(delta)
            self.custom_counters[name] = val
            return val

    def get_rate_per_minute(self) -> float:
        with self._lock:
            now = time.time()
            elapsed_min = max(0.05, (now - self.start_time) / 60.0)
            if elapsed_min < 3.0:
                return round(self.success_count / elapsed_min, 2)
            cutoff = now - 300.0
            recent = sum(1 for ts in self.success_timestamps if ts >= cutoff)
            return round(recent / 5.0, 2)

    def get_success_rate(self) -> float:
        with self._lock:
            total = self.success_count + self.failed_count
            if total == 0:
                return 0.0
            return round((self.success_count / total) * 100.0, 1)

    def get_latency_stats(self) -> Tuple[float, float]:
        with self._lock:
            if not self.latencies_ms:
                return 0.0, 0.0
            sorted_vals = sorted(self.latencies_ms)
            avg = sum(sorted_vals) / len(sorted_vals)
            p95_idx = min(len(sorted_vals) - 1, int(0.95 * (len(sorted_vals) - 1)))
            return round(avg, 2), round(sorted_vals[p95_idx], 2)

    def top_failures(self, n: int = 5) -> List[Tuple[str, int]]:
        with self._lock:
            return sorted(self.failure_reasons.items(), key=lambda kv: kv[1], reverse=True)[:n]

    def format_runtime(self) -> str:
        with self._lock:
            elapsed = max(0, int(time.time() - self.start_time))
        hrs, rem = divmod(elapsed, 3600)
        mins, secs = divmod(rem, 60)
        if hrs > 0:
            return f"{hrs:02d}h {mins:02d}m {secs:02d}s"
        return f"{mins:02d}m {secs:02d}s"

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            avg_ms, p95_ms = self.get_latency_stats()
            return {
                "runtime": self.format_runtime(),
                "total_started": self.total_started,
                "active_workers": len(self.active_workers),
                "success_count": self.success_count,
                "failed_count": self.failed_count,
                "requeued_count": self.requeued_count,
                "retried_count": self.retried_count,
                "skipped_count": self.skipped_count,
                "rate_per_min": self.get_rate_per_minute(),
                "success_rate_pct": self.get_success_rate(),
                "avg_latency_ms": avg_ms,
                "p95_latency_ms": p95_ms,
                "top_failures": self.top_failures(),
                "custom_counters": dict(self.custom_counters),
            }

    def format_hud(self) -> str:
        snap = self.snapshot()
        done = snap["success_count"] + snap["failed_count"]
        return (
            f"Runtime: {snap['runtime']} | OK: {snap['success_count']}/{done} "
            f"| Fail: {snap['failed_count']} | Rate: {snap['success_rate_pct']:.1f}% "
            f"| Speed: {snap['rate_per_min']:.2f}/min | Active: {snap['active_workers']}"
        )

    def render_dashboard(self, clear_screen: bool = False) -> None:
        if clear_screen:
            os.system("cls" if os.name == "nt" else "clear")
        print(f"\n  {cyan(self.format_hud())}\n", flush=True)

    def start_dashboard_thread(
        self,
        interval_sec: int,
        stop_event: threading.Event,
        *,
        clear_screen: bool = False,
    ) -> Optional[threading.Thread]:
        if interval_sec <= 0:
            return None

        def _loop() -> None:
            while not stop_event.wait(interval_sec):
                self.render_dashboard(clear_screen=clear_screen)

        t = threading.Thread(target=_loop, daemon=True, name="RequestCoreMetricsHUD")
        t.start()
        return t


class ThreadSafeFileSink:
    """Lock-protected, optionally deduplicated append writer for lines, CSV, and JSONL."""

    def __init__(self) -> None:
        self._meta_lock = threading.Lock()
        self._file_locks: Dict[str, threading.Lock] = {}
        self._seen_keys: Dict[str, Set[str]] = {}

    def _get_lock(self, norm_path: str) -> threading.Lock:
        with self._meta_lock:
            if norm_path not in self._file_locks:
                self._file_locks[norm_path] = threading.Lock()
            return self._file_locks[norm_path]

    def _preload_keys(self, norm_path: str, extractor: Optional[Any] = None) -> Set[str]:
        if norm_path in self._seen_keys:
            return self._seen_keys[norm_path]
        keys: Set[str] = set()
        if os.path.exists(norm_path):
            with open(norm_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    val = line.rstrip("\r\n")
                    if not val:
                        continue
                    keys.add(extractor(val) if extractor else val)
        self._seen_keys[norm_path] = keys
        return keys

    def append_line(
        self,
        path: str,
        line: str,
        *,
        dedupe_key: Optional[str] = None,
        preload_dedupe: bool = True,
    ) -> bool:
        norm = os.path.abspath(path)
        lock = self._get_lock(norm)
        clean_line = line.rstrip("\r\n")
        with lock:
            if dedupe_key is not None:
                seen = (
                    self._preload_keys(norm)
                    if preload_dedupe
                    else self._seen_keys.setdefault(norm, set())
                )
                if dedupe_key in seen:
                    return False
                seen.add(dedupe_key)
            os.makedirs(os.path.dirname(norm) or ".", exist_ok=True)
            with open(norm, "a", encoding="utf-8", newline="") as fh:
                fh.write(clean_line + "\n")
            return True

    def append_csv(
        self,
        path: str,
        row: Iterable[Any],
        *,
        header: Optional[Iterable[str]] = None,
        dedupe_key: Optional[str] = None,
    ) -> bool:
        norm = os.path.abspath(path)
        lock = self._get_lock(norm)
        row_list = list(row)
        with lock:
            if dedupe_key is not None:
                seen = self._seen_keys.setdefault(norm, set())
                if dedupe_key in seen:
                    return False
                seen.add(dedupe_key)
            os.makedirs(os.path.dirname(norm) or ".", exist_ok=True)
            write_header = bool(header) and (not os.path.exists(norm) or os.path.getsize(norm) == 0)
            with open(norm, "a", encoding="utf-8", newline="") as fh:
                writer = csv.writer(fh)
                if write_header and header is not None:
                    writer.writerow(list(header))
                writer.writerow(row_list)
            return True

    def append_jsonl(
        self,
        path: str,
        obj: Any,
        *,
        dedupe_key: Optional[str] = None,
    ) -> bool:
        payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        return self.append_line(path, payload, dedupe_key=dedupe_key, preload_dedupe=False)
