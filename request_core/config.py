"""
Typed configuration dataclasses and file loaders for request_core.

All shared library code is strictly credential-free: proxy settings, API keys,
and runtime defaults are supplied externally via these typed configs, JSON files,
or environment variables.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, Mapping, Optional, Tuple

DEFAULT_DATACENTER_ASNS: FrozenSet[str] = frozenset(
    {
        "9009",
        "16509",
        "14618",
        "15169",
        "8075",
        "4837",
        "4134",
        "60068",
        "212238",
        "14061",
        "20473",
        "24940",
        "16276",
        "13335",
    }
)


def _normalize_str_tuple(values: Optional[Iterable[str]], *, lower: bool = True) -> Optional[Tuple[str, ...]]:
    if values is None:
        return None
    if isinstance(values, str):
        items = [v.strip() for v in values.split(",") if v.strip()]
    else:
        items = [str(v).strip() for v in values if str(v).strip()]
    if not items:
        return None
    return tuple(v.lower() if lower else v for v in items)


@dataclass
class ProxyConfig:
    """Configuration for proxy acquisition, rotation, and IP warming."""

    mode: str = "direct"  # direct | url | list | dataimpulse | evomi | rotating
    host: str = ""
    port: int = 0
    username: str = ""
    password: str = ""
    country: str = ""
    sticky_port_min: int = 10000
    sticky_port_max: int = 20000
    proxy_urls: Tuple[str, ...] = ()
    proxy_file: Optional[str] = None
    list_strategy: str = "round_robin"  # round_robin | random
    url_template: str = ""
    warm_ip: bool = False
    warm_max_retries: int = 5
    geo_timeout: float = 8.0
    datacenter_asns: FrozenSet[str] = field(default_factory=lambda: DEFAULT_DATACENTER_ASNS)
    label: str = "direct"

    def __post_init__(self) -> None:
        self.mode = (self.mode or "direct").strip().lower()
        self.list_strategy = (self.list_strategy or "round_robin").strip().lower()
        self.port = int(self.port or 0)
        self.sticky_port_min = int(self.sticky_port_min)
        self.sticky_port_max = int(self.sticky_port_max)
        if self.sticky_port_min > self.sticky_port_max:
            self.sticky_port_min, self.sticky_port_max = self.sticky_port_max, self.sticky_port_min
        if not isinstance(self.proxy_urls, tuple):
            self.proxy_urls = tuple(str(u).strip() for u in self.proxy_urls if str(u).strip())
        if not isinstance(self.datacenter_asns, frozenset):
            self.datacenter_asns = frozenset(str(a).strip() for a in self.datacenter_asns if str(a).strip())

    @classmethod
    def direct(cls, *, warm_ip: bool = False, geo_timeout: float = 8.0, label: str = "direct") -> "ProxyConfig":
        return cls(mode="direct", warm_ip=warm_ip, geo_timeout=geo_timeout, label=label)

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        warm_ip: bool = False,
        geo_timeout: float = 8.0,
        label: str = "url",
    ) -> "ProxyConfig":
        return cls(
            mode="url",
            url_template=url.strip(),
            warm_ip=warm_ip,
            geo_timeout=geo_timeout,
            label=label,
        )

    @classmethod
    def from_list(
        cls,
        urls: Iterable[str],
        *,
        strategy: str = "round_robin",
        warm_ip: bool = False,
        geo_timeout: float = 8.0,
        label: str = "list",
    ) -> "ProxyConfig":
        cleaned = tuple(str(u).strip() for u in urls if str(u).strip())
        return cls(
            mode="list",
            proxy_urls=cleaned,
            list_strategy=strategy,
            warm_ip=warm_ip,
            geo_timeout=geo_timeout,
            label=label,
        )

    @classmethod
    def from_file(
        cls,
        path: str,
        *,
        strategy: str = "round_robin",
        warm_ip: bool = False,
        geo_timeout: float = 8.0,
        label: str = "file",
    ) -> "ProxyConfig":
        return cls(
            mode="list",
            proxy_file=path,
            list_strategy=strategy,
            warm_ip=warm_ip,
            geo_timeout=geo_timeout,
            label=label,
        )

    @classmethod
    def dataimpulse(
        cls,
        host: str,
        username: str,
        password: str,
        *,
        port: int = 823,
        sticky_port_min: int = 10000,
        sticky_port_max: int = 20000,
        sticky: bool = True,
        warm_ip: bool = True,
        warm_max_retries: int = 5,
        geo_timeout: float = 8.0,
        label: str = "dataimpulse",
    ) -> "ProxyConfig":
        return cls(
            mode="dataimpulse" if sticky else "rotating",
            host=host.strip(),
            port=int(port),
            username=username.strip(),
            password=password,
            sticky_port_min=int(sticky_port_min),
            sticky_port_max=int(sticky_port_max),
            warm_ip=warm_ip,
            warm_max_retries=warm_max_retries,
            geo_timeout=geo_timeout,
            label=label,
        )

    @classmethod
    def evomi(
        cls,
        host: str,
        port: int,
        username: str,
        password: str,
        *,
        country: str = "",
        warm_ip: bool = True,
        warm_max_retries: int = 5,
        geo_timeout: float = 8.0,
        label: str = "evomi",
    ) -> "ProxyConfig":
        return cls(
            mode="evomi",
            host=host.strip(),
            port=int(port),
            username=username.strip(),
            password=password,
            country=country.strip(),
            warm_ip=warm_ip,
            warm_max_retries=warm_max_retries,
            geo_timeout=geo_timeout,
            label=label,
        )

    @classmethod
    def rotating(
        cls,
        host: str,
        port: int,
        username: str,
        password: str,
        *,
        warm_ip: bool = True,
        warm_max_retries: int = 5,
        geo_timeout: float = 8.0,
        label: str = "rotating",
    ) -> "ProxyConfig":
        return cls(
            mode="rotating",
            host=host.strip(),
            port=int(port),
            username=username.strip(),
            password=password,
            warm_ip=warm_ip,
            warm_max_retries=warm_max_retries,
            geo_timeout=geo_timeout,
            label=label,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ProxyConfig":
        asns = data.get("datacenter_asns")
        dc_asns = (
            frozenset(str(x).strip() for x in asns if str(x).strip())
            if asns is not None
            else DEFAULT_DATACENTER_ASNS
        )
        return cls(
            mode=str(data.get("mode", "direct")),
            host=str(data.get("host", "")),
            port=int(data.get("port", 0) or 0),
            username=str(data.get("username", "")),
            password=str(data.get("password", "")),
            country=str(data.get("country", "")),
            sticky_port_min=int(data.get("sticky_port_min", 10000)),
            sticky_port_max=int(data.get("sticky_port_max", 20000)),
            proxy_urls=tuple(data.get("proxy_urls") or ()),
            proxy_file=data.get("proxy_file"),
            list_strategy=str(data.get("list_strategy", "round_robin")),
            url_template=str(data.get("url_template", "") or data.get("url", "")),
            warm_ip=bool(data.get("warm_ip", False)),
            warm_max_retries=int(data.get("warm_max_retries", 5)),
            geo_timeout=float(data.get("geo_timeout", 8.0)),
            datacenter_asns=dc_asns,
            label=str(data.get("label", data.get("mode", "direct"))),
        )

    @classmethod
    def from_env(cls, prefix: str = "SW_PROXY_") -> "ProxyConfig":
        mode = os.environ.get(f"{prefix}MODE", "direct").strip().lower()
        warm = os.environ.get(f"{prefix}WARM_IP", "false").strip().lower() in ("1", "true", "yes", "on")
        url_tpl = os.environ.get(f"{prefix}URL", "").strip()
        if url_tpl and mode == "direct":
            mode = "url"
        return cls(
            mode=mode,
            host=os.environ.get(f"{prefix}HOST", "").strip(),
            port=int(os.environ.get(f"{prefix}PORT", "0") or 0),
            username=os.environ.get(f"{prefix}USER", "").strip(),
            password=os.environ.get(f"{prefix}PASS", ""),
            country=os.environ.get(f"{prefix}COUNTRY", "").strip(),
            sticky_port_min=int(os.environ.get(f"{prefix}STICKY_MIN", "10000") or 10000),
            sticky_port_max=int(os.environ.get(f"{prefix}STICKY_MAX", "20000") or 20000),
            url_template=url_tpl,
            proxy_file=os.environ.get(f"{prefix}FILE") or None,
            warm_ip=warm,
            label=f"env:{mode}",
        )


@dataclass
class FingerprintConfig:
    """Configuration for browser fingerprint sampling and uniqueness."""

    device: str = "desktop"  # desktop | mobile | any
    browsers: Optional[Tuple[str, ...]] = None
    os_families: Optional[Tuple[str, ...]] = None
    country: Optional[str] = None
    timezone: Optional[str] = None
    include_high_entropy_ch: bool = False
    unique: bool = True
    max_tracked_unique: int = 10_000

    def __post_init__(self) -> None:
        self.device = (self.device or "desktop").strip().lower()
        self.browsers = _normalize_str_tuple(self.browsers, lower=True)
        self.os_families = _normalize_str_tuple(self.os_families, lower=True)
        if self.country:
            self.country = self.country.strip().upper()
        if self.timezone:
            self.timezone = self.timezone.strip()
        self.max_tracked_unique = max(1, int(self.max_tracked_unique))


@dataclass
class RetryConfig:
    """Retry, rate-limit (HTTP 429), and proxy-rotation policy for HTTP requests."""

    max_retries: int = 3
    backoff_base: float = 1.0
    backoff_max: float = 60.0
    jitter: float = 0.35
    retry_statuses: FrozenSet[int] = field(default_factory=lambda: frozenset({408, 425, 429, 500, 502, 503, 504}))
    max_retry_after: float = 120.0
    rotate_proxy_on_retry: bool = False
    rotate_on_statuses: FrozenSet[int] = field(default_factory=lambda: frozenset({403, 407, 429}))

    def __post_init__(self) -> None:
        self.max_retries = max(0, int(self.max_retries))
        self.backoff_base = max(0.0, float(self.backoff_base))
        self.backoff_max = max(self.backoff_base, float(self.backoff_max))
        self.jitter = max(0.0, float(self.jitter))
        self.max_retry_after = max(1.0, float(self.max_retry_after))
        if not isinstance(self.retry_statuses, frozenset):
            self.retry_statuses = frozenset(int(s) for s in self.retry_statuses)
        if not isinstance(self.rotate_on_statuses, frozenset):
            self.rotate_on_statuses = frozenset(int(s) for s in self.rotate_on_statuses)


@dataclass
class EngineConfig:
    """Configuration for FlowEngine multithreaded execution."""

    num_threads: int = 1
    target_successes: int = 0
    max_iterations: int = 0
    max_item_retries: int = 2
    max_item_requeues: int = 5
    ramp_up_delay: float = 0.0
    iteration_delay: Tuple[float, float] = (0.0, 0.0)
    session_policy: str = "per_task"  # per_task | per_worker
    rotate_identity_on_retry: bool = True
    rate_limit_rps: Optional[float] = None
    rate_limit_burst: int = 1
    circuit_breaker_threshold: int = 0
    circuit_breaker_cooldown: float = 30.0
    graceful_shutdown: bool = True
    single_instance_lock: Optional[str] = None
    output_mode: str = "VERBOSE"  # VERBOSE | COMPACT | SILENT
    dashboard_interval_sec: int = 0
    collect_results: bool = True

    def __post_init__(self) -> None:
        self.num_threads = max(1, int(self.num_threads))
        self.target_successes = max(0, int(self.target_successes))
        self.max_iterations = max(0, int(self.max_iterations))
        self.max_item_retries = max(0, int(self.max_item_retries))
        self.max_item_requeues = max(0, int(self.max_item_requeues))
        self.ramp_up_delay = max(0.0, float(self.ramp_up_delay))
        self.session_policy = (self.session_policy or "per_task").strip().lower()
        if self.session_policy not in ("per_task", "per_worker"):
            raise ValueError(f"Unsupported session_policy: {self.session_policy!r}")
        if isinstance(self.iteration_delay, (int, float)):
            d = max(0.0, float(self.iteration_delay))
            self.iteration_delay = (d, d)
        else:
            lo, hi = self.iteration_delay
            self.iteration_delay = (max(0.0, float(lo)), max(float(lo), float(hi)))
        self.output_mode = (self.output_mode or "VERBOSE").strip().upper()
        self.dashboard_interval_sec = max(0, int(self.dashboard_interval_sec))


def load_kv_config(path: str) -> Dict[str, str]:
    """Load simple key=value text configuration files (ignoring # comments)."""
    config: Dict[str, str] = {}
    if not path or not os.path.exists(path):
        return config
    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            config[key.strip()] = val.strip()
    return config


def load_json_config(path: str) -> Dict[str, Any]:
    """Load a JSON object config file; returns empty dict if file does not exist."""
    if not path or not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in config file {path!r}, got {type(data).__name__}")
    return data
