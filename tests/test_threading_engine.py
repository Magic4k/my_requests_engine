import concurrent.futures
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_SW_ROOT = str(Path(__file__).resolve().parent.parent)
if _SW_ROOT not in sys.path:
    sys.path.insert(0, _SW_ROOT)

import request_core as rc


class TestThreadingEngine(unittest.TestCase):
    def test_batch_mode_unique_fingerprints_per_task(self):
        seen_fps = set()
        lock = threading.Lock()

        def flow(ctx: rc.WorkerContext, item: str) -> rc.FlowResult:
            with lock:
                seen_fps.add(ctx.session.fingerprint.fingerprint_id)
            return rc.FlowResult.ok(data=f"done:{item}")

        engine = rc.FlowEngine(
            flow_fn=flow,
            session_factory=rc.SessionFactory(proxy_config=rc.ProxyConfig.direct()),
            config=rc.EngineConfig(num_threads=8, output_mode="SILENT"),
        )
        items = [f"item_{i}" for i in range(40)]
        summary = engine.run(items=items)

        self.assertEqual(summary.succeeded, 40)
        self.assertEqual(summary.failed, 0)
        self.assertEqual(len(seen_fps), 40)

    def test_file_line_queue_atomic_pop_and_requeue(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            qpath = Path(tmpdir) / "items.txt"
            qpath.write_text("# header\nalpha\n\nbeta\ngamma\n", encoding="utf-8")
            fq = rc.FileLineQueue(str(qpath), max_requeues=2)

            requeued_once = set()
            lock = threading.Lock()

            def flow(ctx: rc.WorkerContext, item: str) -> rc.FlowResult:
                with lock:
                    if item == "beta" and item not in requeued_once:
                        requeued_once.add(item)
                        return rc.FlowResult.requeue("try_later")
                return rc.FlowResult.ok(data=item)

            engine = rc.FlowEngine(
                flow_fn=flow,
                session_factory=rc.SessionFactory(proxy_config=rc.ProxyConfig.direct()),
                config=rc.EngineConfig(num_threads=3, output_mode="SILENT"),
            )
            summary = engine.run(items=fq)
            self.assertEqual(summary.succeeded, 3)
            self.assertEqual(summary.requeued, 1)
            self.assertEqual(fq.remaining(), 0)

    def test_retry_with_identity_rotation(self):
        attempts_by_item = {}
        fp_by_attempt = {}
        lock = threading.Lock()

        def flow(ctx: rc.WorkerContext, item: str) -> rc.FlowResult:
            with lock:
                cnt = attempts_by_item.get(item, 0) + 1
                attempts_by_item[item] = cnt
                fp_by_attempt.setdefault(item, []).append(ctx.session.fingerprint.fingerprint_id)
            if cnt == 1:
                return rc.FlowResult.retry("blocked", rotate_identity=True)
            return rc.FlowResult.ok(data=item)

        engine = rc.FlowEngine(
            flow_fn=flow,
            session_factory=rc.SessionFactory(proxy_config=rc.ProxyConfig.direct()),
            config=rc.EngineConfig(num_threads=3, max_item_retries=2, output_mode="SILENT"),
        )
        summary = engine.run(items=["a", "b", "c"])
        self.assertEqual(summary.succeeded, 3)
        self.assertEqual(summary.retried, 3)
        for item in ("a", "b", "c"):
            self.assertEqual(len(fp_by_attempt[item]), 2)
            self.assertNotEqual(fp_by_attempt[item][0], fp_by_attempt[item][1])

    def test_continuous_target_successes_exact_stop(self):
        def flow(ctx: rc.WorkerContext, slot: int) -> rc.FlowResult:
            time.sleep(0.01)
            if slot % 5 == 0:
                return rc.FlowResult.fail("simulated_skip")
            return rc.FlowResult.ok(data=slot)

        engine = rc.FlowEngine(
            flow_fn=flow,
            session_factory=rc.SessionFactory(proxy_config=rc.ProxyConfig.direct()),
            config=rc.EngineConfig(num_threads=6, target_successes=10, output_mode="SILENT"),
        )
        summary = engine.run()
        self.assertEqual(summary.succeeded, 10)
        self.assertEqual(summary.stopped_reason, "target_successes_reached")

    def test_rate_limiter_and_circuit_breaker(self):
        limiter = rc.TokenBucketRateLimiter(rps=25.0, burst=1)
        t0 = time.perf_counter()
        for _ in range(5):
            self.assertTrue(limiter.acquire())
        elapsed = time.perf_counter() - t0
        self.assertGreaterEqual(elapsed, 0.14)

        breaker = rc.CircuitBreaker(threshold=3, cooldown_sec=0.15)
        self.assertFalse(breaker.record_failure())
        self.assertFalse(breaker.record_failure())
        self.assertTrue(breaker.record_failure())
        self.assertTrue(breaker.is_open())
        t1 = time.perf_counter()
        self.assertTrue(breaker.wait_if_open())
        self.assertGreaterEqual(time.perf_counter() - t1, 0.10)
        self.assertFalse(breaker.is_open())

    def test_interruptible_sleep_wakes_on_stop_all(self):
        def flow(ctx: rc.WorkerContext, item: int) -> rc.FlowResult:
            if item == 1:
                time.sleep(0.05)
                return rc.FlowResult.stop_all("urgent_stop")
            woke_normally = ctx.sleep(10.0)
            return rc.FlowResult.fail("interrupted" if not woke_normally else "slept_full")

        t0 = time.perf_counter()
        engine = rc.FlowEngine(
            flow_fn=flow,
            session_factory=rc.SessionFactory(proxy_config=rc.ProxyConfig.direct()),
            config=rc.EngineConfig(num_threads=4, output_mode="SILENT"),
        )
        summary = engine.run(items=[1, 2, 3, 4])
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.5)
        self.assertEqual(summary.stopped_reason, "urgent_stop")

    def test_single_instance_lock_and_file_sink(self):
        lock_name = f"sw_modules_test_{int(time.time() * 1000)}"
        l1 = rc.SingleInstanceLock(lock_name)
        l2 = rc.SingleInstanceLock(lock_name)
        self.assertTrue(l1.acquire())
        try:
            self.assertFalse(l2.acquire())
        finally:
            l1.release()
        self.assertTrue(l2.acquire())
        l2.release()

        with tempfile.TemporaryDirectory() as tmpdir:
            sink = rc.ThreadSafeFileSink()
            txt_p = str(Path(tmpdir) / "out.txt")
            csv_p = str(Path(tmpdir) / "out.csv")
            jsonl_p = str(Path(tmpdir) / "out.jsonl")

            def _write(i: int) -> None:
                key = f"k_{i % 20}"
                sink.append_line(txt_p, key, dedupe_key=key)
                sink.append_csv(csv_p, [key, i], header=["key", "val"], dedupe_key=key)
                sink.append_jsonl(jsonl_p, {"k": key}, dedupe_key=key)

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(_write, range(80)))

            self.assertEqual(len(Path(txt_p).read_text(encoding="utf-8").splitlines()), 20)
            self.assertEqual(len(Path(csv_p).read_text(encoding="utf-8").splitlines()), 21)
            self.assertEqual(len(Path(jsonl_p).read_text(encoding="utf-8").splitlines()), 20)


if __name__ == "__main__":
    unittest.main()
