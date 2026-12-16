"""
Context-managed RequestSession & SessionFactory.

Unifies curl_cffi TLS/HTTP2 impersonation (with pooled requests.Session fallback),
coherent browser fingerprints, origin-isolated per-request metadata headers,
proxy lease lifecycle, geo/timezone alignment, automatic 429/transient retries,
and pluggable per-request signing hooks.
"""

from __future__ import annotations

import json as _json
import random
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import requests
import urllib3

from .config import FingerprintConfig, ProxyConfig, RetryConfig
from .fingerprint import BrowserFingerprint, FingerprintEngine, generate_fingerprint
from .metadata import (
    build_form_headers,
    build_navigation_headers,
    build_xhr_headers,
    parse_retry_after,
    sync_response_cookies,
)
from .proxy import GeoInfo, ProxyLease, ProxyManager, warm_proxy_ip
from .signatures import RequestSigner, build_fd_client_info, resolve_tls_profile

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    from curl_cffi import requests as curl_requests
    CURL_CFFI_AVAILABLE = True
except Exception:
    curl_requests = None  # type: ignore[assignment]
    CURL_CFFI_AVAILABLE = False


def _build_transport_session(tls_profile: str) -> Tuple[Any, bool, str]:
    resolved = resolve_tls_profile(tls_profile)
    if CURL_CFFI_AVAILABLE and curl_requests is not None:
        for cand in (resolved, "chrome146", "chrome131"):
            if not cand:
                continue
            try:
                sess = curl_requests.Session(impersonate=cand, verify=False)
                return sess, True, cand
            except Exception:
                continue
        try:
            sess = curl_requests.Session(verify=False)
            return sess, True, resolved
        except Exception:
            pass

    sess_req = requests.Session()
    sess_req.verify = False
    adapter = requests.adapters.HTTPAdapter(
        pool_connections=20, pool_maxsize=100, max_retries=0, pool_block=False
    )
    sess_req.mount("https://", adapter)
    sess_req.mount("http://", adapter)
    return sess_req, False, resolved


def _apply_proxy_to_raw(raw_session: Any, lease: Optional[ProxyLease], *, is_curl: bool) -> None:
    if lease is None or not lease.url:
        raw_session.proxies = {}
    else:
        raw_session.proxies = lease.as_requests_proxies()
    # Note: NEVER call close() on curl_cffi.Session when updating proxies,
    # as curl_cffi marks _closed=True permanently and blocks future requests.
    if not is_curl and hasattr(raw_session, "adapters"):
        try:
            for adapter in raw_session.adapters.values():
                if hasattr(adapter, "close"):
                    adapter.close()
        except Exception:
            pass


def _serialize_body_preview(data: Any, json_payload: Any) -> Optional[bytes]:
    if json_payload is not None:
        return _json.dumps(json_payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if data is None:
        return None
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, Mapping):
        return urllib.parse.urlencode(list(data.items())).encode("utf-8")
    return None


class RequestSession:
    """Isolated, TLS-matched HTTP session with retry, proxy rotation, and signing support."""

    def __init__(
        self,
        *,
        fingerprint: BrowserFingerprint,
        proxy_manager: ProxyManager,
        fp_engine: Optional[FingerprintEngine] = None,
        fp_config: Optional[FingerprintConfig] = None,
        retry_config: Optional[RetryConfig] = None,
        signers: Optional[Sequence[RequestSigner]] = None,
        rate_limiter: Optional[Any] = None,
        stop_event: Optional[threading.Event] = None,
        log_fn: Optional[Callable[[str], None]] = None,
        warm_ip: Optional[bool] = None,
    ) -> None:
        self._fp_engine = fp_engine or FingerprintEngine()
        self._fp_config = fp_config or FingerprintConfig()
        self._proxy_manager = proxy_manager
        self._retry_config = retry_config or RetryConfig()
        self._signers: List[RequestSigner] = list(signers or ())
        self._rate_limiter = rate_limiter
        self._stop_event = stop_event
        self._log_fn = log_fn
        self._closed = False

        self._fingerprint = fingerprint
        self._raw, self._is_curl, self._resolved_tls = _build_transport_session(fingerprint.tls_profile)
        self._lease: Optional[ProxyLease] = self._proxy_manager.acquire()
        _apply_proxy_to_raw(self._raw, self._lease, is_curl=self._is_curl)

        self._geo = GeoInfo()
        should_warm = self._proxy_manager.config.warm_ip if warm_ip is None else bool(warm_ip)
        if should_warm and not self._lease.is_direct:
            self._geo = warm_proxy_ip(
                self,
                max_retries=self._proxy_manager.config.warm_max_retries,
                timeout=self._proxy_manager.config.geo_timeout,
                datacenter_asns=self._proxy_manager.config.datacenter_asns,
                stop_event=self._stop_event,
                log_fn=self._log_fn,
            )
            if self._geo.timezone or self._geo.country_code:
                self._fingerprint = self._fingerprint.align_with_geo(
                    country=self._geo.country_code,
                    timezone_name=self._geo.timezone,
                )

        self._apply_fingerprint_headers()
        self._last_url: Optional[str] = None
        self._request_count = 0
        self._telemetry_calls = 0

    def _apply_fingerprint_headers(self) -> None:
        # Clear previous browser-level headers then install only browser-global headers
        for k in (
            "User-Agent",
            "Accept-Language",
            "Accept-Encoding",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "sec-ch-ua-platform-version",
            "sec-ch-ua-full-version-list",
            "sec-ch-ua-arch",
            "sec-ch-ua-bitness",
            "sec-ch-ua-model",
        ):
            self._raw.headers.pop(k, None)
        self._raw.headers.update(
            self._fingerprint.session_headers(include_high_entropy=self._fp_config.include_high_entropy_ch)
        )

    def __enter__(self) -> "RequestSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @property
    def raw(self) -> Any:
        return self._raw

    @property
    def headers(self) -> Any:
        return self._raw.headers

    @property
    def cookies(self) -> Any:
        return self._raw.cookies

    @property
    def fingerprint(self) -> BrowserFingerprint:
        return self._fingerprint

    @property
    def proxy_lease(self) -> Optional[ProxyLease]:
        return self._lease

    @property
    def geo(self) -> GeoInfo:
        return self._geo

    @property
    def user_agent(self) -> str:
        return self._fingerprint.user_agent

    @property
    def tls_profile(self) -> str:
        return self._resolved_tls

    @property
    def timezone(self) -> str:
        return self._fingerprint.timezone

    @property
    def gmt_offset(self) -> str:
        return self._fingerprint.gmt_offset

    @property
    def last_url(self) -> Optional[str]:
        return self._last_url

    @property
    def request_count(self) -> int:
        return self._request_count

    @property
    def is_curl_cffi(self) -> bool:
        return self._is_curl

    def add_signer(self, signer: RequestSigner) -> None:
        self._signers.append(signer)

    def clear_signers(self) -> None:
        self._signers.clear()

    def build_headers(
        self,
        mode: str = "xhr",
        *,
        url: Optional[str] = None,
        referer: Optional[str] = None,
        origin: Optional[str] = None,
        extra: Optional[Mapping[str, str]] = None,
        **kwargs: Any,
    ) -> Dict[str, str]:
        m = (mode or "raw").strip().lower()
        inc_he = self._fp_config.include_high_entropy_ch
        if m == "navigate":
            return build_navigation_headers(
                self._fingerprint,
                url=url,
                referer=referer,
                include_high_entropy_ch=inc_he,
                extra=extra,
                **kwargs,
            )
        if m == "xhr":
            return build_xhr_headers(
                self._fingerprint,
                url=url,
                referer=referer,
                origin=origin,
                include_high_entropy_ch=inc_he,
                extra=extra,
                **kwargs,
            )
        if m == "form":
            return build_form_headers(
                self._fingerprint,
                url=url,
                referer=referer,
                origin=origin,
                include_high_entropy_ch=inc_he,
                extra=extra,
                **kwargs,
            )
        return dict(extra or {})

    def _sleep_interruptible(self, seconds: float) -> bool:
        if seconds <= 0:
            return not (self._stop_event and self._stop_event.is_set())
        if self._stop_event is not None:
            return not self._stop_event.wait(seconds)
        time.sleep(seconds)
        return True

    def request(
        self,
        method: str,
        url: str,
        *,
        mode: str = "raw",
        referer: Optional[str] = None,
        auto_referer: bool = False,
        origin: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        params: Optional[Mapping[str, Any]] = None,
        data: Any = None,
        json: Any = None,
        timeout: float = 20.0,
        retry: bool = True,
        retry_config: Optional[RetryConfig] = None,
        sync_cookies: bool = False,
        sign: bool = True,
        allow_redirects: bool = True,
        **kwargs: Any,
    ) -> Any:
        if self._closed:
            raise RuntimeError("Cannot send request on a closed RequestSession")

        eff_referer = referer if referer is not None else (self._last_url if auto_referer else None)
        req_headers = self.build_headers(mode, url=url, referer=eff_referer, origin=origin)
        if headers:
            req_headers.update({str(k): str(v) for k, v in headers.items()})

        send_data = data
        send_json = json
        if sign and self._signers:
            body_preview = _serialize_body_preview(data, json)
            if json is not None and data is None and body_preview is not None:
                # Send the exact serialized bytes that were signed so wire bytes match
                # across both curl_cffi and requests transports (which differ on JSON spacing).
                send_data = body_preview
                send_json = None
                if not any(k.lower() == "content-type" for k in req_headers):
                    req_headers["content-type"] = "application/json"
            param_dict = dict(params) if params else None
            for signer in self._signers:
                signed_hdrs = signer.sign(method.upper(), url, dict(req_headers), body_preview, param_dict)
                if signed_hdrs:
                    req_headers.update({str(k): str(v) for k, v in signed_hdrs.items()})

        rc = retry_config or self._retry_config
        attempts = (rc.max_retries + 1) if retry else 1
        last_exc: Optional[BaseException] = None
        last_resp: Any = None

        for attempt in range(attempts):
            if self._stop_event is not None and self._stop_event.is_set():
                raise InterruptedError("Session stopped via stop_event")

            if self._rate_limiter is not None:
                if hasattr(self._rate_limiter, "acquire"):
                    try:
                        ok = self._rate_limiter.acquire(url, stop_event=self._stop_event)
                    except TypeError:
                        ok = self._rate_limiter.acquire(stop_event=self._stop_event)
                    if ok is False:
                        raise InterruptedError("Rate limiter interrupted via stop_event")

            self._request_count += 1
            try:
                resp = self._raw.request(
                    method=method.upper(),
                    url=url,
                    headers=req_headers if req_headers else None,
                    params=params,
                    data=send_data,
                    json=send_json,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    **kwargs,
                )
            except Exception as exc:
                last_exc = exc
                if attempt + 1 >= attempts:
                    raise
                if rc.rotate_proxy_on_retry:
                    self.rotate_proxy(warm_ip=False)
                delay = min(rc.backoff_max, rc.backoff_base * (2**attempt)) + random.uniform(0.0, rc.jitter)
                if not self._sleep_interruptible(delay):
                    raise InterruptedError("Retry sleep interrupted") from exc
                continue

            status = int(getattr(resp, "status_code", 0) or 0)
            if status in rc.retry_statuses and attempt + 1 < attempts:
                last_resp = resp
                retry_wait = parse_retry_after(resp, max_wait=rc.max_retry_after)
                if retry_wait is None:
                    retry_wait = min(rc.backoff_max, rc.backoff_base * (2**attempt))
                retry_wait += random.uniform(0.0, rc.jitter)
                if rc.rotate_proxy_on_retry or status in rc.rotate_on_statuses:
                    self.rotate_proxy(warm_ip=False)
                try:
                    resp.close()
                except Exception:
                    pass
                if not self._sleep_interruptible(retry_wait):
                    return last_resp
                continue

            if sync_cookies:
                sync_response_cookies(self, resp)
            self._last_url = str(getattr(resp, "url", url) or url)
            return resp

        if last_resp is not None:
            return last_resp
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("Request failed without response or exception")

    def get(self, url: str, **kwargs: Any) -> Any:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Any:
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> Any:
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> Any:
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Any:
        return self.request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Any:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Any:
        return self.request("OPTIONS", url, **kwargs)

    def get_page(self, url: str, *, referer: Optional[str] = None, auto_referer: bool = True, **kwargs: Any) -> Any:
        """Issue a browser navigation GET request with Sec-Fetch-Dest=document headers."""
        return self.request("GET", url, mode="navigate", referer=referer, auto_referer=auto_referer, **kwargs)

    def api_get(self, url: str, *, referer: Optional[str] = None, auto_referer: bool = True, **kwargs: Any) -> Any:
        """Issue an XHR/CORS GET request with Origin/Sec-Fetch-* headers."""
        return self.request("GET", url, mode="xhr", referer=referer, auto_referer=auto_referer, **kwargs)

    def api_post(self, url: str, *, referer: Optional[str] = None, auto_referer: bool = True, **kwargs: Any) -> Any:
        """Issue an XHR/CORS POST request with Origin/Sec-Fetch-* headers."""
        return self.request("POST", url, mode="xhr", referer=referer, auto_referer=auto_referer, **kwargs)

    def rotate_proxy(self, warm_ip: Optional[bool] = None) -> ProxyLease:
        """Release current sticky lease (if any) and bind a fresh proxy IP/port."""
        old_lease = self._lease
        new_lease = self._proxy_manager.acquire()
        self._lease = new_lease
        _apply_proxy_to_raw(self._raw, new_lease, is_curl=self._is_curl)
        self._proxy_manager.release(old_lease)
        self._geo = GeoInfo()

        should_warm = self._proxy_manager.config.warm_ip if warm_ip is None else bool(warm_ip)
        if should_warm and not new_lease.is_direct:
            self._geo = warm_proxy_ip(
                self,
                max_retries=self._proxy_manager.config.warm_max_retries,
                timeout=self._proxy_manager.config.geo_timeout,
                datacenter_asns=self._proxy_manager.config.datacenter_asns,
                stop_event=self._stop_event,
                log_fn=self._log_fn,
            )
            if self._geo.timezone or self._geo.country_code:
                self._fingerprint = self._fingerprint.align_with_geo(
                    country=self._geo.country_code,
                    timezone_name=self._geo.timezone,
                )
                self._apply_fingerprint_headers()
        return new_lease

    def rotate_identity(
        self,
        *,
        seed_key: Optional[str] = None,
        rotate_proxy: bool = True,
        warm_ip: Optional[bool] = None,
    ) -> BrowserFingerprint:
        """Rebuild transport + TLS profile + fingerprint (and optionally proxy) cleanly."""
        try:
            self._raw.close()
        except Exception:
            pass

        fp = self._fp_engine.generate(config=self._fp_config, seed_key=seed_key)
        self._fingerprint = fp
        self._raw, self._is_curl, self._resolved_tls = _build_transport_session(fp.tls_profile)
        self._last_url = None
        self._telemetry_calls = 0

        if rotate_proxy:
            self.rotate_proxy(warm_ip=warm_ip)
        else:
            _apply_proxy_to_raw(self._raw, self._lease, is_curl=self._is_curl)

        self._apply_fingerprint_headers()
        return self._fingerprint

    def get_cookie(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return self.export_cookies().get(name, default)

    def set_cookie(self, name: str, value: str, *, domain: Optional[str] = None, path: str = "/") -> None:
        if domain:
            self._raw.cookies.set(name, value, domain=domain, path=path)
        else:
            self._raw.cookies.set(name, value, path=path)

    def export_cookies(self) -> Dict[str, str]:
        cookies = getattr(self._raw, "cookies", None)
        if cookies is None:
            return {}
        if hasattr(cookies, "get_dict"):
            return dict(cookies.get_dict())
        if hasattr(cookies, "items"):
            return {str(k): str(v) for k, v in cookies.items()}
        return {}

    def build_client_info(self, is_first: Optional[bool] = None, encoder: Optional[Callable[[str], str]] = None) -> str:
        self._telemetry_calls += 1
        first_flag = (self._telemetry_calls == 1) if is_first is None else bool(is_first)
        return build_fd_client_info(self, is_first=first_flag, encoder=encoder)

    def snapshot(self) -> Dict[str, Any]:
        return {
            "fingerprint_id": self._fingerprint.fingerprint_id,
            "browser": self._fingerprint.browser,
            "os": self._fingerprint.os,
            "device": self._fingerprint.device,
            "user_agent": self._fingerprint.user_agent,
            "tls_profile": self._resolved_tls,
            "is_curl_cffi": self._is_curl,
            "timezone": self._fingerprint.timezone,
            "gmt_offset": self._fingerprint.gmt_offset,
            "country": self._fingerprint.country,
            "proxy": self._lease.masked_url if self._lease else "direct",
            "sticky_port": self._lease.sticky_port if self._lease else None,
            "exit_ip": self._geo.ip,
            "exit_country": self._geo.country_code,
            "cookie_count": len(self.export_cookies()),
            "request_count": self._request_count,
        }

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._proxy_manager.release(self._lease)
        except Exception:
            pass
        self._lease = None
        try:
            self._raw.close()
        except Exception:
            pass


class SessionFactory:
    """Thread-safe factory shared across workers to spawn isolated RequestSessions."""

    def __init__(
        self,
        *,
        proxy_config: Optional[ProxyConfig] = None,
        fp_config: Optional[FingerprintConfig] = None,
        retry_config: Optional[RetryConfig] = None,
        signers: Optional[Iterable[RequestSigner]] = None,
        rate_limiter: Optional[Any] = None,
        fp_engine: Optional[FingerprintEngine] = None,
        proxy_manager: Optional[ProxyManager] = None,
    ) -> None:
        self.proxy_config = proxy_config or ProxyConfig.direct()
        self.fp_config = fp_config or FingerprintConfig()
        self.retry_config = retry_config or RetryConfig()
        self.signers: List[RequestSigner] = list(signers or ())
        self.rate_limiter = rate_limiter
        self.fp_engine = fp_engine or FingerprintEngine(max_tracked_unique=self.fp_config.max_tracked_unique)
        self.proxy_manager = proxy_manager or ProxyManager(self.proxy_config)

    def create(
        self,
        *,
        seed_key: Optional[str] = None,
        proxy_config: Optional[ProxyConfig] = None,
        fp_config: Optional[FingerprintConfig] = None,
        warm_ip: Optional[bool] = None,
        stop_event: Optional[threading.Event] = None,
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> RequestSession:
        eff_fp_cfg = fp_config or self.fp_config
        eff_pm = ProxyManager(proxy_config) if proxy_config is not None else self.proxy_manager
        fp = self.fp_engine.generate(config=eff_fp_cfg, seed_key=seed_key)
        return RequestSession(
            fingerprint=fp,
            proxy_manager=eff_pm,
            fp_engine=self.fp_engine,
            fp_config=eff_fp_cfg,
            retry_config=self.retry_config,
            signers=self.signers,
            rate_limiter=self.rate_limiter,
            stop_event=stop_event,
            log_fn=log_fn,
            warm_ip=warm_ip,
        )


def create_session(
    *,
    proxy_config: Optional[ProxyConfig] = None,
    fp_config: Optional[FingerprintConfig] = None,
    retry_config: Optional[RetryConfig] = None,
    seed_key: Optional[str] = None,
    warm_ip: Optional[bool] = None,
    signers: Optional[Iterable[RequestSigner]] = None,
) -> RequestSession:
    """Convenience helper to create a standalone RequestSession without a factory."""
    factory = SessionFactory(
        proxy_config=proxy_config,
        fp_config=fp_config,
        retry_config=retry_config,
        signers=signers,
    )
    return factory.create(seed_key=seed_key, warm_ip=warm_ip)
