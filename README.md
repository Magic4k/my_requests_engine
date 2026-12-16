# my_requests_engine (`request_core`)

[![CI](https://github.com/Magic4k/my_requests_engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Magic4k/my_requests_engine/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A modular, credential-free Python HTTP infrastructure and multithreaded workflow engine. It separates session identity, proxy allocation, request signing, header normalization, retry/backoff handling, and concurrent execution into reusable, unit-tested components.

## Architecture

```mermaid
flowchart LR
    Q["WorkQueue (Atomic / FileLine / InfiniteSlot)"] --> E["FlowEngine + WorkerContext"]
    E --> RL["TokenBucket / DomainRateLimiter"]
    E --> CB["CircuitBreaker"]
    E --> SF["SessionFactory"]
    SF --> PM["ProxyManager + StickyPortAllocator"]
    SF --> FE["FingerprintEngine + UserAgentPool"]
    SF --> RS["RequestSigner (HMAC / Trace / Digest)"]
    PM --> S["RequestSession (curl_cffi / requests)"]
    FE --> S
    RS --> S
    S --> M["ExecutionMetrics + ThreadSafeFileSink"]
```

## Modules (`request_core/`)

| Module | Responsibility |
| --- | --- |
| `config.py` | Typed dataclasses (`ProxyConfig`, `FingerprintConfig`, `RetryConfig`, `EngineConfig`) plus JSON, key-value, and environment loaders. |
| `useragents.py` | Curated desktop and mobile browser catalog paired with verified `curl_cffi` TLS profiles and high-entropy Client Hints. |
| `fingerprint.py` | Thread-safe, deduplicated or deterministic (`seed_key`) browser personas aligning UA, TLS, `sec-ch-ua*`, locale, and DST timezone. |
| `metadata.py` | Origin-isolated header builders (`navigate`, `xhr`, `form`, `cors`), automatic `Origin` and `Sec-Fetch-Site` computation, `Retry-After` parsing, and `Set-Cookie` syncing. |
| `signatures.py` | TLS profile resolution/fallback, HMAC signing, SHA/MD5 digests, RFC 9530 `Content-Digest`, W3C `traceparent`, Hashcash PoW, and pluggable `RequestSigner` hooks. |
| `proxy.py` | Thread-safe `ProxyManager`, `StickyPortAllocator`, URL/list/file/rotating proxy modes, credential masking, geo lookup, and IP warming. |
| `session.py` | Context-managed `RequestSession` and `SessionFactory` with automatic 429/transient retry backoff and graceful fallback from `curl_cffi` to `requests`. |
| `threading_engine.py` | `FlowEngine`, `WorkerContext`, `BaseFlow`, `AtomicWorkQueue`, crash-safe `FileLineQueue` (with `REQUEUE` line restoration), `InfiniteSlotQueue`, exact `target_successes` stop, rate limiters, `CircuitBreaker`, `SingleInstanceLock`, and cooperative signal drain. |
| `telemetry.py` | Thread-safe `ExecutionMetrics` (throughput, failure breakdown, ETA) and deduplicated `ThreadSafeFileSink`. |

## Installation

```bash
git clone https://github.com/Magic4k/my_requests_engine.git
cd my_requests_engine
pip install -e .
```

Optional extras:

```bash
# Enable curl_cffi TLS impersonation support
pip install -e ".[tls]"

# Install pytest for running the test suite
pip install -e ".[dev]"
```

## Quickstart

```python
import request_core as rc

sink = rc.ThreadSafeFileSink()

def my_flow(ctx: rc.WorkerContext, item: str) -> rc.FlowResult:
    page = ctx.session.get_page("https://example.com/login")
    if page.status_code == 403:
        return rc.FlowResult.retry("blocked_403", rotate_identity=True)

    res = ctx.session.api_post(
        "https://example.com/api/verify",
        referer="https://example.com/login",
        json={"item": item},
    )
    if res.status_code == 200:
        sink.append_line("output/results.txt", item, dedupe_key=item)
        return rc.FlowResult.ok(data=res.json())
    if res.status_code >= 500:
        return rc.FlowResult.requeue(f"server_{res.status_code}")
    return rc.FlowResult.fail(f"http_{res.status_code}")

factory = rc.SessionFactory(proxy_config=rc.ProxyConfig.direct())
summary = rc.FlowEngine(
    flow_fn=my_flow,
    session_factory=factory,
    config=rc.EngineConfig(num_threads=5, ramp_up_delay=0.2, max_item_retries=2),
).run(items=["item_1", "item_2", "item_3"])

print(f"Done: {summary.succeeded}/{summary.total_tasks} ({summary.rate_per_min}/min)")
```

## Offline Demos & Tests

Both examples spin up a local loopback HTTP server and require no external network access or credentials:

```bash
python examples/quickstart_batch.py
python examples/quickstart_continuous.py
```

Run the unit test suite:

```bash
pytest -v
# or using the standard library runner:
python -m unittest discover -s tests -v
```

## License

MIT
