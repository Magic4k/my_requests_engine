"""
Unique Multithreading Flow Engine.

Provides drop-in concurrent orchestration for any requests-based workflow:
- Per-worker & per-task isolation (unique BrowserFingerprint, TLS profile, proxy IP, state)
- Batch queues (AtomicWorkQueue, crash-safe FileLineQueue) & continuous Target-Count mode
- Structured FlowStatus outcomes (SUCCESS, FAIL, RETRY, REQUEUE, SKIP, STOP_WORKER, STOP_ALL)
- Token-bucket global & per-domain rate limiters (interruptible via stop_event)
- Adaptive CircuitBreaker with cooldown
- Cooperative SIGINT/SIGTERM graceful drain & OS-level SingleInstanceLock
"""

from __future__ import annotations

import itertools
import os
import random
import re
import signal
import tempfile
import threading
import time
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Deque, Dict, Generic, Iterable, List, Optional, Tuple, TypeVar, Union

from .config import EngineConfig
from .session import RequestSession, SessionFactory
from .telemetry import ExecutionMetrics, clean_error, cyan, green, red, yellow

T = TypeVar("T")


class FlowStatus(str, Enum):
    SUCCESS = "success"
    FAIL = "fail"
    RETRY = "retry"
    REQUEUE = "requeue"
    SKIP = "skip"
    STOP_WORKER = "stop_worker"
    STOP_ALL = "stop_all"


@dataclass
class FlowResult:
    """Standardized return object from any flow function or BaseFlow.execute()."""

    status: FlowStatus
    data: Any = None
    reason: str = ""
    delay: float = 0.0
    rotate_identity: bool = True
    item: Any = None
    task_id: int = 0
    worker_id: int = 0
    attempts: int = 1
    duration_ms: float = 0.0

    @property
    def is_success(self) -> bool:
        return self.status == FlowStatus.SUCCESS

    @classmethod
    def ok(cls, data: Any = None, reason: str = "") -> "FlowResult":
        return cls(status=FlowStatus.SUCCESS, data=data, reason=reason)

    @classmethod
    def fail(cls, reason: str = "", *, data: Any = None) -> "FlowResult":
        return cls(status=FlowStatus.FAIL, data=data, reason=reason)

    @classmethod
    def retry(
        cls,
        reason: str = "",
        *,
        delay: float = 0.0,
        rotate_identity: bool = True,
    ) -> "FlowResult":
        return cls(
            status=FlowStatus.RETRY,
            reason=reason,
            delay=max(0.0, float(delay)),
            rotate_identity=rotate_identity,
        )

    @classmethod
    def requeue(cls, reason: str = "", *, delay: float = 0.0) -> "FlowResult":
        return cls(
            status=FlowStatus.REQUEUE,
            reason=reason,
            delay=max(0.0, float(delay)),
        )

    @classmethod
    def skip(cls, reason: str = "") -> "FlowResult":
        return cls(status=FlowStatus.SKIP, reason=reason)

    @classmethod
    def stop_worker(cls, reason: str = "") -> "FlowResult":
        return cls(status=FlowStatus.STOP_WORKER, reason=reason)

    @classmethod
    def stop_all(cls, reason: str = "") -> "FlowResult":
        return cls(status=FlowStatus.STOP_ALL, reason=reason)


def normalize_flow_result(raw: Any) -> FlowResult:
    """Accept FlowResult, bool, (bool, reason), or (bool, reason, data)."""
    if isinstance(raw, FlowResult):
        return raw
    if isinstance(raw, bool):
        return FlowResult.ok() if raw else FlowResult.fail("flow_returned_false")
    if isinstance(raw, tuple):
        if len(raw) == 2 and isinstance(raw[0], bool):
            ok, reason = raw
            msg = "" if reason is None else str(reason)
            return FlowResult.ok(reason=msg) if ok else FlowResult.fail(reason=msg)
        if len(raw) == 3 and isinstance(raw[0], bool):
            ok, reason, data = raw
            msg = "" if reason is None else str(reason)
            return FlowResult.ok(data=data, reason=msg) if ok else FlowResult.fail(reason=msg, data=data)
    raise TypeError(f"Unsupported flow return value {raw!r}; expected FlowResult, bool, or (bool, reason[, data])")


# ============================================================
# THREAD-SAFE WORK QUEUES
# ============================================================
@dataclass
class WorkItem(Generic[T]):
    value: T
    item_id: int
    attempts: int = 0
    requeues: int = 0
    raw_line: Optional[str] = None


class WorkQueue(Generic[T]):
    """Abstract thread-safe work queue interface."""

    def claim(self) -> Optional[WorkItem[T]]:
        raise NotImplementedError

    def requeue(self, item: WorkItem[T]) -> bool:
        raise NotImplementedError

    def remaining(self) -> Optional[int]:
        return None


class AtomicWorkQueue(WorkQueue[T]):
    """Thread-safe in-memory queue with bounded requeue protection."""

    def __init__(self, items: Iterable[T], max_requeues: int = 5) -> None:
        self._lock = threading.Lock()
        self.max_requeues = max(0, int(max_requeues))
        self._queue: Deque[WorkItem[T]] = deque(
            WorkItem(value=val, item_id=idx) for idx, val in enumerate(items, start=1)
        )

    def claim(self) -> Optional[WorkItem[T]]:
        with self._lock:
            if not self._queue:
                return None
            return self._queue.popleft()

    def requeue(self, item: WorkItem[T]) -> bool:
        with self._lock:
            if item.requeues >= self.max_requeues:
                return False
            item.requeues += 1
            self._queue.append(item)
            return True

    def remaining(self) -> int:
        with self._lock:
            return len(self._queue)


class FileLineQueue(WorkQueue[Any]):
    """Crash-safe, lock-protected file-backed queue (pops atomically; restores on REQUEUE)."""

    def __init__(
        self,
        file_path: str,
        *,
        max_requeues: int = 5,
        skip_comments: bool = True,
        line_parser: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self.file_path = os.path.abspath(file_path)
        self.max_requeues = max(0, int(max_requeues))
        self.skip_comments = skip_comments
        self.line_parser = line_parser
        self._lock = threading.Lock()
        self._seq = itertools.count(1)

    def _is_active_line(self, raw_line: str) -> bool:
        stripped = raw_line.strip()
        if not stripped:
            return False
        if self.skip_comments and stripped.startswith("#"):
            return False
        return True

    def _atomic_write_lines(self, lines: List[str]) -> None:
        parent = os.path.dirname(self.file_path) or "."
        os.makedirs(parent, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".queue_tmp_", dir=parent, text=True)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.writelines(lines)
            os.replace(tmp_path, self.file_path)
        except Exception:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except Exception:
                pass
            raise

    def claim(self) -> Optional[WorkItem[Any]]:
        with self._lock:
            if not os.path.exists(self.file_path):
                return None
            with open(self.file_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()

            chosen_idx: Optional[int] = None
            for i, line in enumerate(lines):
                if self._is_active_line(line):
                    chosen_idx = i
                    break

            if chosen_idx is None:
                return None

            raw_line = lines[chosen_idx].rstrip("\r\n")
            remaining_lines = lines[:chosen_idx] + lines[chosen_idx + 1 :]
            self._atomic_write_lines(remaining_lines)

            parsed = self.line_parser(raw_line) if self.line_parser else raw_line
            return WorkItem(value=parsed, item_id=next(self._seq), raw_line=raw_line)

    def requeue(self, item: WorkItem[Any]) -> bool:
        with self._lock:
            if item.requeues >= self.max_requeues:
                return False
            item.requeues += 1
            line_text = (item.raw_line if item.raw_line is not None else str(item.value)).rstrip("\r\n")
            parent = os.path.dirname(self.file_path) or "."
            os.makedirs(parent, exist_ok=True)
            with open(self.file_path, "a", encoding="utf-8", newline="") as fh:
                fh.write(line_text + "\n")
            return True

    def remaining(self) -> int:
        with self._lock:
            if not os.path.exists(self.file_path):
                return 0
            with open(self.file_path, "r", encoding="utf-8", errors="replace") as fh:
                return sum(1 for line in fh if self._is_active_line(line))


class InfiniteSlotQueue(WorkQueue[Any]):
    """Continuous slot generator for open-ended / target-success flows."""

    def __init__(
        self,
        *,
        item_factory: Optional[Callable[[int], Any]] = None,
        max_requeues: int = 5,
    ) -> None:
        self._lock = threading.Lock()
        self._seq = itertools.count(1)
        self._requeued: Deque[WorkItem[Any]] = deque()
        self._item_factory = item_factory
        self.max_requeues = max(0, int(max_requeues))

    def claim(self) -> WorkItem[Any]:
        with self._lock:
            if self._requeued:
                return self._requeued.popleft()
            slot_id = next(self._seq)
            val = self._item_factory(slot_id) if self._item_factory else slot_id
            return WorkItem(value=val, item_id=slot_id)

    def requeue(self, item: WorkItem[Any]) -> bool:
        with self._lock:
            if item.requeues >= self.max_requeues:
                return False
            item.requeues += 1
            self._requeued.append(item)
            return True


# ============================================================
# RATE LIMITERS, CIRCUIT BREAKER & SINGLE-INSTANCE LOCK
# ============================================================
class TokenBucketRateLimiter:
    """Thread-safe, interruptible token-bucket rate limiter."""

    def __init__(self, rps: float, burst: int = 1) -> None:
        if rps <= 0:
            raise ValueError("rps must be > 0")
        self.rps = float(rps)
        self.capacity = max(1.0, float(burst))
        self._tokens = self.capacity
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, stop_event: Optional[threading.Event] = None) -> bool:
        while True:
            if stop_event is not None and stop_event.is_set():
                return False
            with self._lock:
                now = time.monotonic()
                elapsed = max(0.0, now - self._last_refill)
                self._tokens = min(self.capacity, self._tokens + elapsed * self.rps)
                self._last_refill = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True
                wait_sec = (1.0 - self._tokens) / self.rps

            if stop_event is not None:
                if stop_event.wait(wait_sec):
                    return False
            else:
                time.sleep(wait_sec)


class DomainRateLimiter:
    """Global + per-hostname token-bucket rate limiter."""

    def __init__(
        self,
        *,
        default_rps: Optional[float] = None,
        default_burst: int = 1,
        domain_limits: Optional[Dict[str, Tuple[float, int]]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._default_rps = default_rps
        self._default_burst = max(1, int(default_burst))
        self._global_limiter = (
            TokenBucketRateLimiter(default_rps, default_burst) if default_rps and default_rps > 0 else None
        )
        self._limiters: Dict[str, TokenBucketRateLimiter] = {}
        if domain_limits:
            for host, (rps, burst) in domain_limits.items():
                self._limiters[host.strip().lower()] = TokenBucketRateLimiter(rps, burst)

    def acquire(self, url: str = "", stop_event: Optional[threading.Event] = None) -> bool:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        limiter: Optional[TokenBucketRateLimiter] = None
        if host:
            with self._lock:
                limiter = self._limiters.get(host)
                if limiter is None and self._default_rps and self._default_rps > 0:
                    limiter = TokenBucketRateLimiter(self._default_rps, self._default_burst)
                    self._limiters[host] = limiter
        if limiter is not None:
            return limiter.acquire(stop_event=stop_event)
        if self._global_limiter is not None:
            return self._global_limiter.acquire(stop_event=stop_event)
        return True


class CircuitBreaker:
    """Auto-pauses workers when consecutive failures reach a threshold."""

    def __init__(self, threshold: int = 0, cooldown_sec: float = 30.0) -> None:
        self.threshold = max(0, int(threshold))
        self.cooldown_sec = max(0.1, float(cooldown_sec))
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._open_until = 0.0
        self.trip_count = 0

    def is_open(self) -> bool:
        if self.threshold <= 0:
            return False
        with self._lock:
            return time.monotonic() < self._open_until

    def record_success(self) -> None:
        if self.threshold <= 0:
            return
        with self._lock:
            self._consecutive_failures = 0

    def record_failure(self) -> bool:
        """Record a failure; returns True if the breaker just tripped."""
        if self.threshold <= 0:
            return False
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.threshold:
                self._consecutive_failures = 0
                self._open_until = time.monotonic() + self.cooldown_sec
                self.trip_count += 1
                return True
            return False

    def wait_if_open(self, stop_event: Optional[threading.Event] = None) -> bool:
        if self.threshold <= 0:
            return True
        while True:
            if stop_event is not None and stop_event.is_set():
                return False
            with self._lock:
                remaining = self._open_until - time.monotonic()
            if remaining <= 0:
                return True
            step = min(remaining, 0.5)
            if stop_event is not None:
                if stop_event.wait(step):
                    return False
            else:
                time.sleep(step)


class SingleInstanceLock:
    """OS-level non-blocking exclusive lock preventing duplicate script runs."""

    def __init__(self, name: str) -> None:
        safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", name.strip()) or "sw_module"
        self.lock_path = os.path.join(tempfile.gettempdir(), f"{safe}.lock")
        self._fh: Optional[Any] = None
        self._acquired = False

    def acquire(self) -> bool:
        if self._acquired:
            return True
        fh = open(self.lock_path, "a+b")
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"0")
                fh.flush()
            fh.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fh = fh
            self._acquired = True
            return True
        except OSError:
            try:
                fh.close()
            except Exception:
                pass
            return False

    def release(self) -> None:
        if not self._acquired or self._fh is None:
            return
        fh = self._fh
        self._fh = None
        self._acquired = False
        try:
            fh.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            fh.close()
        except Exception:
            pass

    def __enter__(self) -> "SingleInstanceLock":
        if not self.acquire():
            raise RuntimeError(f"Another instance is already holding lock: {self.lock_path}")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


# ============================================================
# WORKER CONTEXT & BASE FLOW
# ============================================================
class WorkerContext:
    """Execution context injected into every flow invocation."""

    def __init__(
        self,
        *,
        worker_id: int,
        session: RequestSession,
        state: Dict[str, Any],
        metrics: ExecutionMetrics,
        engine_config: EngineConfig,
        stop_event: threading.Event,
        stop_callback: Callable[[str], None],
    ) -> None:
        self.worker_id = worker_id
        self.task_id = 0
        self.attempt = 1
        self.log_prefix = f"[W{worker_id:02d}] "
        self.session = session
        self.state = state
        self.metrics = metrics
        self.engine_config = engine_config
        self._stop_event = stop_event
        self._stop_callback = stop_callback

    def should_stop(self) -> bool:
        return self._stop_event.is_set()

    def sleep(self, seconds: float) -> bool:
        """Interruptible sleep; returns False if stop was requested during wait."""
        if seconds <= 0:
            return not self._stop_event.is_set()
        return not self._stop_event.wait(seconds)

    def human_delay(self, min_s: float, max_s: float, reason: str = "") -> bool:
        delay = random.uniform(min(min_s, max_s), max(min_s, max_s))
        if reason:
            self.log(f"[delay] {reason} ({delay:.2f}s)", level="info")
        return self.sleep(delay)

    def rotate_proxy(self, warm_ip: Optional[bool] = None) -> Any:
        return self.session.rotate_proxy(warm_ip=warm_ip)

    def rotate_identity(
        self,
        *,
        seed_key: Optional[str] = None,
        rotate_proxy: bool = True,
        warm_ip: Optional[bool] = None,
    ) -> Any:
        return self.session.rotate_identity(
            seed_key=seed_key, rotate_proxy=rotate_proxy, warm_ip=warm_ip
        )

    def stop_all(self, reason: str = "worker_requested_stop") -> None:
        self._stop_callback(reason)

    def log(self, message: str, level: str = "info") -> None:
        mode = self.engine_config.output_mode
        if mode == "SILENT":
            return
        if mode == "COMPACT" and level == "debug":
            return
        prefix = cyan(self.log_prefix)
        if level == "success":
            body = green(message)
        elif level == "warn":
            body = yellow(message)
        elif level == "error":
            body = red(message)
        else:
            body = str(message)
        print(f"  {prefix}{body}", flush=True)


class BaseFlow:
    """Optional class-based lifecycle interface for complex multi-step flows."""

    def setup_worker(self, ctx: WorkerContext) -> None:
        _ = ctx

    def execute(self, ctx: WorkerContext, item: Any) -> FlowResult:
        raise NotImplementedError

    def teardown_worker(self, ctx: WorkerContext) -> None:
        _ = ctx


@dataclass
class RunSummary:
    """Structured final telemetry summary returned by FlowEngine.run()."""

    total_tasks: int
    succeeded: int
    failed: int
    requeued: int
    retried: int
    skipped: int
    runtime_sec: float
    rate_per_min: float
    success_rate_pct: float
    avg_latency_ms: float
    p95_latency_ms: float
    top_failures: List[Tuple[str, int]]
    stopped_reason: str
    results: List[FlowResult] = field(default_factory=list)


# ============================================================
# FLOW ENGINE
# ============================================================
class FlowEngine:
    """Unique multithreaded execution engine for any requests-based flow."""

    def __init__(
        self,
        flow_fn: Optional[Callable[[WorkerContext, Any], Any]] = None,
        *,
        flow: Optional[BaseFlow] = None,
        session_factory: Optional[SessionFactory] = None,
        config: Optional[EngineConfig] = None,
        rate_limiter: Optional[Union[TokenBucketRateLimiter, DomainRateLimiter]] = None,
        on_success: Optional[Callable[[FlowResult, Any], None]] = None,
        on_failure: Optional[Callable[[FlowResult, Any], None]] = None,
        on_result: Optional[Callable[[FlowResult, Any], None]] = None,
        seed_key_fn: Optional[Callable[[Any, int], Optional[str]]] = None,
    ) -> None:
        if flow_fn is None and flow is None:
            raise ValueError("Provide either flow_fn or flow (BaseFlow instance)")
        if flow_fn is not None and flow is not None:
            raise ValueError("Provide either flow_fn or flow, not both")

        self._flow_fn = flow_fn
        self._flow_obj = flow
        self.config = config or EngineConfig()
        self.rate_limiter = rate_limiter
        if self.rate_limiter is None and self.config.rate_limit_rps and self.config.rate_limit_rps > 0:
            self.rate_limiter = TokenBucketRateLimiter(
                self.config.rate_limit_rps, burst=self.config.rate_limit_burst
            )

        self.session_factory = session_factory or SessionFactory(rate_limiter=self.rate_limiter)
        if self.session_factory.rate_limiter is None and self.rate_limiter is not None:
            self.session_factory.rate_limiter = self.rate_limiter

        self.on_success = on_success
        self.on_failure = on_failure
        self.on_result = on_result
        self.seed_key_fn = seed_key_fn

        self.metrics = ExecutionMetrics(clear_interval_sec=self.config.dashboard_interval_sec)
        self._stop_event = threading.Event()
        self._stop_lock = threading.Lock()
        self._stopped_reason = "completed"
        self._coord_lock = threading.Condition(threading.Lock())
        self._claimed_count = 0
        self._in_flight_success_slots = 0
        self._results_lock = threading.Lock()
        self._results: List[FlowResult] = []
        self._task_seq = itertools.count(1)
        self._circuit_breaker = CircuitBreaker(
            threshold=self.config.circuit_breaker_threshold,
            cooldown_sec=self.config.circuit_breaker_cooldown,
        )

    def stop(self, reason: str = "manual_stop") -> None:
        """Cooperatively signal all workers to stop after current safe point."""
        with self._stop_lock:
            if not self._stop_event.is_set():
                self._stopped_reason = reason
                self._stop_event.set()
        with self._coord_lock:
            self._coord_lock.notify_all()

    def _safe_callback(self, cb: Optional[Callable[[FlowResult, Any], None]], res: FlowResult, item: Any) -> None:
        if cb is None:
            return
        try:
            cb(res, item)
        except Exception as exc:
            if self.config.output_mode != "SILENT":
                print(f"  {yellow('[callback warning]')} {exc}", flush=True)

    def _acquire_run_slot(self) -> bool:
        """Reserve an execution slot respecting max_iterations and exact target_successes."""
        target = self.config.target_successes
        max_iter = self.config.max_iterations
        with self._coord_lock:
            while True:
                if self._stop_event.is_set():
                    return False
                if max_iter > 0 and self._claimed_count >= max_iter:
                    return False
                if target > 0:
                    done = self.metrics.success_count
                    if done >= target:
                        return False
                    if done + self._in_flight_success_slots < target:
                        self._in_flight_success_slots += 1
                        self._claimed_count += 1
                        return True
                    # Wait briefly until an active slot finishes or stop triggers
                    self._coord_lock.wait(timeout=0.1)
                    continue
                self._claimed_count += 1
                return True

    def _release_run_slot(self) -> None:
        if self.config.target_successes <= 0:
            return
        with self._coord_lock:
            if self._in_flight_success_slots > 0:
                self._in_flight_success_slots -= 1
            self._coord_lock.notify_all()

    def _invoke_flow(self, ctx: WorkerContext, item: Any) -> FlowResult:
        raw = (
            self._flow_obj.execute(ctx, item)
            if self._flow_obj is not None
            else self._flow_fn(ctx, item)  # type: ignore[misc]
        )
        return normalize_flow_result(raw)

    def _new_session(self, seed_key: Optional[str], log_prefix: str) -> RequestSession:
        def _log_bridge(msg: str) -> None:
            if self.config.output_mode == "VERBOSE":
                print(f"  {cyan(log_prefix)}{msg}", flush=True)

        return self.session_factory.create(
            seed_key=seed_key,
            stop_event=self._stop_event,
            log_fn=_log_bridge,
        )

    def _execute_work_item(
        self,
        *,
        worker_id: int,
        ctx_state: Dict[str, Any],
        persistent_session: Optional[RequestSession],
        work_item: WorkItem[Any],
        queue: WorkQueue[Any],
    ) -> Tuple[Optional[FlowResult], bool]:
        """Run one claimed WorkItem (including internal RETRY attempts). Returns (final_result, stop_worker)."""
        task_id = next(self._task_seq)
        log_prefix = f"[W{worker_id:02d}] "
        seed_key = self.seed_key_fn(work_item.value, task_id) if self.seed_key_fn else None
        owns_session = persistent_session is None
        session = persistent_session if persistent_session is not None else self._new_session(seed_key, log_prefix)

        ctx = WorkerContext(
            worker_id=worker_id,
            session=session,
            state=ctx_state,
            metrics=self.metrics,
            engine_config=self.config,
            stop_event=self._stop_event,
            stop_callback=self.stop,
        )
        ctx.task_id = task_id

        final_res: Optional[FlowResult] = None
        stop_worker = False
        t0 = time.perf_counter()

        try:
            max_tries = self.config.max_item_retries + 1
            for attempt_idx in range(1, max_tries + 1):
                if self._stop_event.is_set():
                    if self.config.session_policy == "per_task" or isinstance(queue, (AtomicWorkQueue, FileLineQueue)):
                        queue.requeue(work_item)
                    return None, True

                ctx.attempt = attempt_idx
                work_item.attempts += 1

                try:
                    res = self._invoke_flow(ctx, work_item.value)
                except Exception as exc:
                    res = FlowResult.fail(str(exc))

                res.item = work_item.value
                res.task_id = task_id
                res.worker_id = worker_id
                res.attempts = attempt_idx

                if res.status == FlowStatus.RETRY:
                    self.metrics.record_retry(res.reason)
                    if attempt_idx < max_tries:
                        if res.rotate_identity and self.config.rotate_identity_on_retry:
                            ctx.rotate_identity(seed_key=None, rotate_proxy=True)
                        if res.delay > 0 and not ctx.sleep(res.delay):
                            queue.requeue(work_item)
                            return None, True
                        continue
                    res = FlowResult.fail(
                        reason=res.reason or "max_retries_exceeded",
                        data=res.data,
                    )
                    res.item = work_item.value
                    res.task_id = task_id
                    res.worker_id = worker_id
                    res.attempts = attempt_idx

                final_res = res
                break
        finally:
            if owns_session:
                session.close()

        if final_res is None:
            return None, True

        final_res.duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if final_res.status == FlowStatus.SUCCESS:
            self.metrics.record_success(duration_ms=final_res.duration_ms)
            self._circuit_breaker.record_success()
            self._safe_callback(self.on_success, final_res, work_item.value)
            self._safe_callback(self.on_result, final_res, work_item.value)
            if self.config.target_successes > 0 and self.metrics.success_count >= self.config.target_successes:
                self.stop("target_successes_reached")
            return final_res, False

        if final_res.status == FlowStatus.REQUEUE:
            if queue.requeue(work_item):
                self.metrics.record_requeue(final_res.reason)
                if final_res.delay > 0:
                    self._stop_event.wait(final_res.delay)
                self._safe_callback(self.on_result, final_res, work_item.value)
                return final_res, False
            # Exceeded max requeues -> convert to FAIL
            final_res = FlowResult.fail(reason=final_res.reason or "max_requeues_exceeded", data=final_res.data)
            final_res.item = work_item.value
            final_res.task_id = task_id
            final_res.worker_id = worker_id
            final_res.attempts = work_item.attempts
            final_res.duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if final_res.status == FlowStatus.SKIP:
            self.metrics.record_skip()
            self._safe_callback(self.on_result, final_res, work_item.value)
            return final_res, False

        if final_res.status == FlowStatus.STOP_WORKER:
            stop_worker = True
            self._safe_callback(self.on_result, final_res, work_item.value)
            return final_res, stop_worker

        if final_res.status == FlowStatus.STOP_ALL:
            self.stop(final_res.reason or "stop_all")
            self._safe_callback(self.on_result, final_res, work_item.value)
            return final_res, True

        # FlowStatus.FAIL
        self.metrics.record_failure(final_res.reason or "flow_failed", duration_ms=final_res.duration_ms)
        tripped = self._circuit_breaker.record_failure()
        if tripped and self.config.output_mode != "SILENT":
            print(
                f"  {yellow('[circuit-breaker]')} tripped after {self.config.circuit_breaker_threshold} "
                f"consecutive failures; pausing {self.config.circuit_breaker_cooldown:.1f}s",
                flush=True,
            )
        self._safe_callback(self.on_failure, final_res, work_item.value)
        self._safe_callback(self.on_result, final_res, work_item.value)
        return final_res, False

    def _worker_loop(self, worker_id: int, queue: WorkQueue[Any]) -> None:
        if self.config.ramp_up_delay > 0 and worker_id > 1:
            if self._stop_event.wait((worker_id - 1) * self.config.ramp_up_delay):
                return

        worker_state: Dict[str, Any] = {}
        persistent_session: Optional[RequestSession] = None
        setup_ctx: Optional[WorkerContext] = None

        try:
            if self.config.session_policy == "per_worker":
                persistent_session = self._new_session(None, f"[W{worker_id:02d}] ")

            if self._flow_obj is not None:
                setup_ctx = WorkerContext(
                    worker_id=worker_id,
                    session=persistent_session if persistent_session is not None else self._new_session(None, f"[W{worker_id:02d}] "),
                    state=worker_state,
                    metrics=self.metrics,
                    engine_config=self.config,
                    stop_event=self._stop_event,
                    stop_callback=self.stop,
                )
                try:
                    self._flow_obj.setup_worker(setup_ctx)
                finally:
                    if persistent_session is None and setup_ctx is not None:
                        setup_ctx.session.close()

            while not self._stop_event.is_set():
                if not self._circuit_breaker.wait_if_open(stop_event=self._stop_event):
                    break

                if not self._acquire_run_slot():
                    break

                claimed_item: Optional[WorkItem[Any]] = None
                try:
                    claimed_item = queue.claim()
                    if claimed_item is None:
                        break

                    self.metrics.record_start(worker_id)
                    try:
                        res, should_stop_worker = self._execute_work_item(
                            worker_id=worker_id,
                            ctx_state=worker_state,
                            persistent_session=persistent_session,
                            work_item=claimed_item,
                            queue=queue,
                        )
                    finally:
                        self.metrics.record_finish(worker_id)

                    if res is not None and self.config.collect_results:
                        with self._results_lock:
                            self._results.append(res)

                    if should_stop_worker:
                        break
                finally:
                    self._release_run_slot()

                lo, hi = self.config.iteration_delay
                if hi > 0:
                    delay = random.uniform(lo, hi)
                    if self._stop_event.wait(delay):
                        break
        finally:
            if self._flow_obj is not None and setup_ctx is not None:
                try:
                    self._flow_obj.teardown_worker(setup_ctx)
                except Exception:
                    pass
            if persistent_session is not None:
                persistent_session.close()

    def run(self, items: Optional[Union[WorkQueue[Any], Iterable[Any]]] = None) -> RunSummary:
        """Execute the configured flow across worker threads and return a RunSummary."""
        if items is None:
            queue: WorkQueue[Any] = InfiniteSlotQueue(max_requeues=self.config.max_item_requeues)
        elif isinstance(items, WorkQueue):
            queue = items
        else:
            queue = AtomicWorkQueue(items, max_requeues=self.config.max_item_requeues)

        # Reset run-scoped state
        self.metrics.reset()
        self._stop_event.clear()
        self._stopped_reason = "completed"
        with self._coord_lock:
            self._claimed_count = 0
            self._in_flight_success_slots = 0
        with self._results_lock:
            self._results = []

        instance_lock: Optional[SingleInstanceLock] = None
        if self.config.single_instance_lock:
            instance_lock = SingleInstanceLock(self.config.single_instance_lock)
            if not instance_lock.acquire():
                raise RuntimeError(
                    f"Another instance is already running (lock: {instance_lock.lock_path})"
                )

        old_sigint = None
        old_sigterm = None
        installed_signals = False
        interrupt_count = 0

        if self.config.graceful_shutdown and threading.current_thread() is threading.main_thread():
            def _handle_signal(signum: int, frame: Any) -> None:
                nonlocal interrupt_count
                _ = frame
                interrupt_count += 1
                if interrupt_count == 1:
                    if self.config.output_mode != "SILENT":
                        print(f"\n  {yellow('[!] Graceful shutdown requested (signal ' + str(signum) + ')...')}", flush=True)
                    self.stop(f"signal_{signum}")
                else:
                    raise KeyboardInterrupt

            try:
                old_sigint = signal.getsignal(signal.SIGINT)
                signal.signal(signal.SIGINT, _handle_signal)
                if hasattr(signal, "SIGTERM"):
                    old_sigterm = signal.getsignal(signal.SIGTERM)
                    signal.signal(signal.SIGTERM, _handle_signal)
                installed_signals = True
            except Exception:
                installed_signals = False

        hud_thread = None
        t_start = time.perf_counter()
        try:
            if self.config.dashboard_interval_sec > 0:
                hud_thread = self.metrics.start_dashboard_thread(
                    self.config.dashboard_interval_sec, self._stop_event
                )

            threads: List[threading.Thread] = []
            for wid in range(1, self.config.num_threads + 1):
                t = threading.Thread(
                    target=self._worker_loop,
                    args=(wid, queue),
                    name=f"FlowWorker-{wid}",
                    daemon=False,
                )
                t.start()
                threads.append(t)

            for t in threads:
                t.join()
        finally:
            self._stop_event.set()
            if hud_thread is not None:
                hud_thread.join(timeout=1.0)
            if installed_signals:
                try:
                    if old_sigint is not None:
                        signal.signal(signal.SIGINT, old_sigint)
                    if old_sigterm is not None and hasattr(signal, "SIGTERM"):
                        signal.signal(signal.SIGTERM, old_sigterm)
                except Exception:
                    pass
            if instance_lock is not None:
                instance_lock.release()

        runtime_sec = round(time.perf_counter() - t_start, 3)
        snap = self.metrics.snapshot()
        return RunSummary(
            total_tasks=snap["total_started"],
            succeeded=snap["success_count"],
            failed=snap["failed_count"],
            requeued=snap["requeued_count"],
            retried=snap["retried_count"],
            skipped=snap["skipped_count"],
            runtime_sec=runtime_sec,
            rate_per_min=snap["rate_per_min"],
            success_rate_pct=snap["success_rate_pct"],
            avg_latency_ms=snap["avg_latency_ms"],
            p95_latency_ms=snap["p95_latency_ms"],
            top_failures=snap["top_failures"],
            stopped_reason=self._stopped_reason,
            results=list(self._results),
        )
