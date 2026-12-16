"""
Thread-safe Proxy Management, DataImpulse Sticky Port Allocation,
Evomi Session Routing, Geo Lookup & IP Warming.
"""

from __future__ import annotations

import os
import random
import re
import secrets
import threading
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple

from .config import DEFAULT_DATACENTER_ASNS, ProxyConfig
from .fingerprint import format_gmt_offset


@dataclass
class GeoInfo:
    """Exit IP geolocation & ASN metadata."""

    ip: Optional[str] = None
    country_code: Optional[str] = None
    timezone: Optional[str] = None
    gmt_offset: Optional[str] = None
    asn: str = "?"
    org: str = ""
    is_datacenter: bool = False


class StickyPortAllocator:
    """Thread-safe non-colliding port allocator for DataImpulse sticky IPs."""

    def __init__(self, min_port: int = 10000, max_port: int = 20000, recent_size: int = 600) -> None:
        self.min_port = int(min_port)
        self.max_port = int(max_port)
        if self.min_port > self.max_port:
            self.min_port, self.max_port = self.max_port, self.min_port
        self._lock = threading.Lock()
        self._active: Set[int] = set()
        self._recent: Deque[int] = deque(maxlen=max(1, int(recent_size)))

    def acquire(self, preferred: Optional[int] = None) -> int:
        with self._lock:
            if preferred is not None:
                port = int(preferred)
                self._active.add(port)
                return port

            chosen: Optional[int] = None
            for _ in range(150):
                cand = random.randint(self.min_port, self.max_port)
                if cand not in self._active and cand not in self._recent:
                    chosen = cand
                    break

            if chosen is None:
                for _ in range(150):
                    cand = random.randint(self.min_port, self.max_port)
                    if cand not in self._active:
                        chosen = cand
                        break

            if chosen is None:
                chosen = random.randint(self.min_port, self.max_port)

            self._active.add(chosen)
            self._recent.append(chosen)
            return chosen

    def release(self, port: Optional[int]) -> None:
        if port is None:
            return
        with self._lock:
            self._active.discard(int(port))

    def active_count(self) -> int:
        with self._lock:
            return len(self._active)


@dataclass
class ProxyLease:
    """Allocated proxy endpoint lease tied to a RequestSession."""

    url: Optional[str]
    session_id: str
    sticky_port: Optional[int] = None
    provider: str = "direct"
    label: str = "direct"
    _allocator: Optional[StickyPortAllocator] = field(default=None, repr=False, compare=False)

    @property
    def is_direct(self) -> bool:
        return not self.url

    @property
    def masked_url(self) -> str:
        if not self.url:
            return "direct"
        return re.sub(r":([^:@/]+)@", ":****@", self.url)

    def as_requests_proxies(self) -> Dict[str, str]:
        if not self.url:
            return {}
        return {"http": self.url, "https": self.url}

    def release(self) -> None:
        port = self.sticky_port
        alloc = self._allocator
        self.sticky_port = None
        if port is not None and alloc is not None:
            alloc.release(port)


def normalize_proxy_line(line: str) -> Optional[str]:
    """Normalize common proxy string formats into a standard proxy URL."""
    s = (line or "").strip()
    if not s or s.startswith("#"):
        return None
    lower = s.lower()
    if lower.startswith(("http://", "https://", "socks5://", "socks5h://", "socks4://")):
        return s
    if "@" in s:
        return f"http://{s}"
    parts = s.split(":")
    if len(parts) == 2:
        host, port = parts
        return f"http://{host.strip()}:{port.strip()}"
    if len(parts) == 4:
        host, port, user, pwd = parts
        return (
            f"http://{urllib.parse.quote(user.strip(), safe='')}:"
            f"{urllib.parse.quote(pwd.strip(), safe='')}@{host.strip()}:{port.strip()}"
        )
    return f"http://{s}"


def build_evomi_password(
    base_password: str,
    session_id: Optional[str] = None,
    country: Optional[str] = None,
) -> str:
    """Build Evomi residential password string with country and session directives."""
    base_pass = base_password or ""
    country_val = country or ""

    if "_country-" in base_pass:
        head, tail = base_pass.split("_country-", 1)
        base_pass = head
        if not country_val:
            country_val = tail.split("_", 1)[0]
    if "_session-" in base_pass:
        base_pass = base_pass.split("_session-", 1)[0]

    parts = [base_pass]
    if country_val:
        cleaned = country_val.replace("country-", "").strip("_ ")
        if cleaned and cleaned.lower() not in ("*", "all", "none", "worldwide", "any"):
            parts.append(f"country-{cleaned}")

    if session_id:
        sid = str(session_id)
        if len(sid) > 15:
            sid = sid[:12]
        elif len(sid) < 6:
            sid = sid.ljust(8, "0")
        parts.append(f"session-{sid}")

    return "_".join(parts)


class ProxyManager:
    """Thread-safe factory issuing and tracking ProxyLease instances."""

    def __init__(self, config: Optional[ProxyConfig] = None) -> None:
        self.config = config or ProxyConfig.direct()
        self._lock = threading.Lock()
        self._rr_index = 0
        self._allocator = StickyPortAllocator(
            self.config.sticky_port_min, self.config.sticky_port_max
        )
        self._proxy_list: List[str] = self._load_proxy_list()

    def _load_proxy_list(self) -> List[str]:
        urls: List[str] = []
        for raw in self.config.proxy_urls:
            norm = normalize_proxy_line(raw)
            if norm:
                urls.append(norm)
        if self.config.proxy_file and os.path.exists(self.config.proxy_file):
            with open(self.config.proxy_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    norm = normalize_proxy_line(line)
                    if norm:
                        urls.append(norm)
        return urls

    def reload_list(self) -> int:
        with self._lock:
            self._proxy_list = self._load_proxy_list()
            return len(self._proxy_list)

    def active_sticky_ports(self) -> int:
        return self._allocator.active_count()

    def acquire(self) -> ProxyLease:
        cfg = self.config
        mode = cfg.mode
        sid = secrets.token_hex(8)

        if mode in ("direct", "none", ""):
            return ProxyLease(url=None, session_id=sid, provider="direct", label=cfg.label)

        if mode == "url":
            tpl = cfg.url_template
            if not tpl:
                raise ValueError("ProxyConfig(mode='url') requires url_template")
            url = tpl.replace("{session_id}", sid) if "{session_id}" in tpl else tpl
            return ProxyLease(url=url, session_id=sid, provider="url", label=cfg.label)

        if mode == "list":
            with self._lock:
                if not self._proxy_list:
                    raise ValueError("ProxyConfig(mode='list') has no proxy entries")
                if cfg.list_strategy == "random":
                    url = random.choice(self._proxy_list)
                else:
                    url = self._proxy_list[self._rr_index % len(self._proxy_list)]
                    self._rr_index += 1
            if "{session_id}" in url:
                url = url.replace("{session_id}", sid)
            return ProxyLease(url=url, session_id=sid, provider="list", label=cfg.label)

        if mode == "dataimpulse":
            if not cfg.host or not cfg.username:
                raise ValueError("ProxyConfig(mode='dataimpulse') requires host and username")
            port = self._allocator.acquire()
            u = urllib.parse.quote(cfg.username, safe="")
            p = urllib.parse.quote(cfg.password, safe="")
            url = f"http://{u}:{p}@{cfg.host}:{port}"
            return ProxyLease(
                url=url,
                session_id=sid,
                sticky_port=port,
                provider="dataimpulse",
                label=cfg.label,
                _allocator=self._allocator,
            )

        if mode == "evomi":
            if not cfg.host or not cfg.username:
                raise ValueError("ProxyConfig(mode='evomi') requires host and username")
            port = cfg.port or 1000
            evomi_pass = build_evomi_password(cfg.password, session_id=sid, country=cfg.country)
            u = urllib.parse.quote(cfg.username, safe="")
            p = urllib.parse.quote(evomi_pass, safe="-_,")
            url = f"http://{u}:{p}@{cfg.host}:{port}"
            return ProxyLease(url=url, session_id=sid, provider="evomi", label=cfg.label)

        if mode == "rotating":
            if not cfg.host or not cfg.username:
                raise ValueError("ProxyConfig(mode='rotating') requires host and username")
            port = cfg.port or 823
            user_with_sid = f"{cfg.username}__sid.{sid}"
            u = urllib.parse.quote(user_with_sid, safe="")
            p = urllib.parse.quote(cfg.password, safe="")
            url = f"http://{u}:{p}@{cfg.host}:{port}"
            return ProxyLease(url=url, session_id=sid, provider="rotating", label=cfg.label)

        raise ValueError(f"Unsupported proxy mode: {mode!r}")

    def release(self, lease: Optional[ProxyLease]) -> None:
        if lease is not None:
            lease.release()


def geo_lookup(
    raw_session: object,
    *,
    timeout: float = 8.0,
    datacenter_asns: Iterable[str] = DEFAULT_DATACENTER_ASNS,
) -> GeoInfo:
    """Query the current exit IP's country, timezone, and ASN via ip-api with ipinfo fallback."""
    dc_set = set(str(x) for x in datacenter_asns)
    info = GeoInfo()

    try:
        r = raw_session.get(  # type: ignore[attr-defined]
            "http://ip-api.com/json/?fields=status,countryCode,timezone,as,isp,org,query",
            timeout=timeout,
        )
        if getattr(r, "status_code", 0) == 200:
            data = r.json() or {}
            if data.get("status") == "success":
                as_str = str(data.get("as") or "")
                m = re.search(r"AS(\d+)", as_str)
                asn = m.group(1) if m else "?"
                tz = data.get("timezone")
                info = GeoInfo(
                    ip=data.get("query"),
                    country_code=data.get("countryCode"),
                    timezone=tz,
                    gmt_offset=format_gmt_offset(tz) if tz else None,
                    asn=asn,
                    org=str(data.get("isp") or data.get("org") or as_str),
                    is_datacenter=asn in dc_set,
                )
    except Exception:
        pass

    if not info.ip:
        try:
            r = raw_session.get("https://ipinfo.io/json", timeout=timeout)  # type: ignore[attr-defined]
            if getattr(r, "status_code", 0) == 200:
                data = r.json() or {}
                org = str(data.get("org") or "")
                m = re.search(r"AS(\d+)", org)
                asn = m.group(1) if m else "?"
                tz = data.get("timezone")
                info = GeoInfo(
                    ip=data.get("ip"),
                    country_code=data.get("country"),
                    timezone=tz,
                    gmt_offset=format_gmt_offset(tz) if tz else None,
                    asn=asn,
                    org=org,
                    is_datacenter=asn in dc_set,
                )
        except Exception:
            pass

    return info


def detect_timezone(raw_session: object, timeout: float = 8.0) -> Tuple[str, str]:
    """Return (iana_timezone, 'GMT+/-HH:MM') matching the session's current IP."""
    geo = geo_lookup(raw_session, timeout=timeout)
    if geo.timezone:
        return geo.timezone, geo.gmt_offset or format_gmt_offset(geo.timezone)
    return "America/New_York", "GMT-05:00"


def warm_proxy_ip(
    request_session: object,
    *,
    max_retries: int = 5,
    timeout: float = 8.0,
    datacenter_asns: Iterable[str] = DEFAULT_DATACENTER_ASNS,
    stop_event: Optional[threading.Event] = None,
    log_fn: Optional[Callable[[str], None]] = None,
) -> GeoInfo:
    """Rotate proxy exit IP until a non-datacenter IP is observed or retries exhaust."""
    last_geo = GeoInfo()
    raw = getattr(request_session, "raw", request_session)
    for attempt in range(max(1, int(max_retries))):
        if stop_event is not None and stop_event.is_set():
            break
        geo = geo_lookup(raw, timeout=timeout, datacenter_asns=datacenter_asns)
        last_geo = geo
        if log_fn and geo.ip:
            kind = "DATACENTER" if geo.is_datacenter else "residential"
            log_fn(f"[ip-warming] {geo.ip} ({geo.country_code or '?'}) AS{geo.asn} {geo.org} [{kind}]")
        if geo.ip and not geo.is_datacenter:
            return geo
        if geo.is_datacenter and attempt + 1 < max_retries and hasattr(request_session, "rotate_proxy"):
            request_session.rotate_proxy(warm_ip=False)  # type: ignore[attr-defined]
            if stop_event is not None:
                if stop_event.wait(1.5):
                    break
            else:
                import time
                time.sleep(1.5)
            continue
        return geo
    return last_geo
