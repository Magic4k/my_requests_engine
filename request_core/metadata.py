"""
Origin-isolated HTTP request metadata builders, Fetch Metadata (sec-fetch-*),
rate-limit parsing, and response/cookie synchronization helpers.
"""

from __future__ import annotations

import re
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from .fingerprint import BrowserFingerprint

_MULTIPART_PUBLIC_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "com.br",
        "com.eg",
        "com.mx",
        "co.jp",
        "co.kr",
        "co.za",
        "com.tr",
        "com.sg",
        "com.my",
        "com.hk",
        "com.tw",
        "com.sa",
        "com.ua",
        "com.ar",
        "co.in",
        "co.nz",
        "com.cn",
    }
)


def extract_origin(url: str) -> str:
    """Return 'scheme://host[:port]' stripping default :80/:443 ports."""
    parsed = urllib.parse.urlsplit(url)
    if not parsed.scheme or not parsed.hostname:
        return ""
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) or port is None:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _registrable_domain(hostname: str) -> str:
    host = hostname.strip(".").lower()
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    tail2 = ".".join(parts[-2:])
    if tail2 in _MULTIPART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _effective_port(parsed: urllib.parse.SplitResult) -> Optional[int]:
    if parsed.port is not None:
        return parsed.port
    if parsed.scheme.lower() == "https":
        return 443
    if parsed.scheme.lower() == "http":
        return 80
    return None


def compute_sec_fetch_site(target_url: str, referer: Optional[str]) -> str:
    """Compute browser Sec-Fetch-Site ('none', 'same-origin', 'same-site', or 'cross-site')."""
    if not referer:
        return "none"
    t = urllib.parse.urlsplit(target_url)
    r = urllib.parse.urlsplit(referer)
    if not t.hostname or not r.hostname:
        return "cross-site"

    t_scheme = t.scheme.lower()
    r_scheme = r.scheme.lower()
    t_host = t.hostname.lower()
    r_host = r.hostname.lower()

    if t_scheme == r_scheme and t_host == r_host and _effective_port(t) == _effective_port(r):
        return "same-origin"

    if t_scheme == r_scheme and _registrable_domain(t_host) == _registrable_domain(r_host):
        return "same-site"

    return "cross-site"


def _unpack_fp(fp_or_session: Any) -> Dict[str, Any]:
    """Normalize RequestSession, raw session, BrowserFingerprint, or dict into field lookup."""
    fp = getattr(fp_or_session, "fingerprint", None) or getattr(fp_or_session, "_fingerprint", None)
    if fp is None:
        fp = fp_or_session

    if isinstance(fp, BrowserFingerprint):
        return {
            "browser": fp.browser,
            "is_chromium": fp.is_chromium,
            "accept_language": fp.accept_language,
            "ch": fp.ua_profile.client_hint_headers,
        }
    if isinstance(fp, Mapping):
        browser = str(fp.get("browser") or fp.get("name") or "Chrome")
        is_chromium = browser in ("Chrome", "Edge", "Brave")
        ch_low = {}
        if fp.get("sec_ch_ua"):
            ch_low = {
                "sec-ch-ua": str(fp["sec_ch_ua"]),
                "sec-ch-ua-mobile": str(fp.get("sec_ch_ua_mobile") or "?0"),
                "sec-ch-ua-platform": str(fp.get("sec_ch_ua_platform") or '"Windows"'),
            }
        return {
            "browser": browser,
            "is_chromium": is_chromium,
            "accept_language": str(fp.get("accept_language", "en-US,en;q=0.9")),
            "ch": (lambda include_high_entropy=False: dict(ch_low)),
        }
    return {
        "browser": "Chrome",
        "is_chromium": True,
        "accept_language": "en-US,en;q=0.9",
        "ch": (lambda include_high_entropy=False: {}),
    }


def _apply_common_ch_and_extra(
    headers: Dict[str, str],
    meta: Dict[str, Any],
    *,
    include_high_entropy_ch: bool,
    extra: Optional[Mapping[str, str]],
) -> Dict[str, str]:
    ch_headers = meta["ch"](include_high_entropy=include_high_entropy_ch)
    if ch_headers:
        headers.update(ch_headers)
    if extra:
        headers.update({str(k): str(v) for k, v in extra.items()})
    return headers


def build_navigation_headers(
    fp_or_session: Any,
    url: Optional[str] = None,
    referer: Optional[str] = None,
    *,
    sec_fetch_dest: str = "document",
    sec_fetch_mode: str = "navigate",
    sec_fetch_site: Optional[str] = None,
    user_initiated: bool = True,
    include_high_entropy_ch: bool = False,
    extra: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Build per-request page/iframe navigation headers consistent with browser type."""
    meta = _unpack_fp(fp_or_session)
    site = sec_fetch_site or (compute_sec_fetch_site(url, referer) if url else ("same-origin" if referer else "none"))
    is_safari = meta["browser"] == "Safari"

    accept_val = (
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        if is_safari
        else "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
    )
    headers: Dict[str, str] = {
        "accept": accept_val,
        "accept-language": meta["accept_language"],
        "sec-fetch-dest": sec_fetch_dest,
        "sec-fetch-mode": sec_fetch_mode,
        "sec-fetch-site": site,
    }
    if user_initiated and sec_fetch_mode == "navigate":
        headers["sec-fetch-user"] = "?1"
    if not is_safari:
        headers["upgrade-insecure-requests"] = "1"
    if meta["is_chromium"]:
        headers["priority"] = "u=0, i"
    if referer:
        headers["referer"] = referer
    return _apply_common_ch_and_extra(
        headers, meta, include_high_entropy_ch=include_high_entropy_ch, extra=extra
    )


def build_xhr_headers(
    fp_or_session: Any,
    url: Optional[str] = None,
    referer: Optional[str] = None,
    *,
    origin: Optional[str] = None,
    accept: str = "application/json, text/plain, */*",
    content_type: Optional[str] = "application/json",
    sec_fetch_dest: str = "empty",
    sec_fetch_mode: str = "cors",
    sec_fetch_site: Optional[str] = None,
    priority: Optional[str] = "u=1, i",
    no_cache: bool = False,
    include_high_entropy_ch: bool = False,
    extra: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Build per-request API/XHR/Fetch headers without cross-origin leakage."""
    meta = _unpack_fp(fp_or_session)
    site = sec_fetch_site or (compute_sec_fetch_site(url, referer) if url else "same-origin")
    derived_origin = origin if origin is not None else (extract_origin(referer) if referer else (extract_origin(url) if url and sec_fetch_mode == "cors" else ""))

    headers: Dict[str, str] = {
        "accept": accept,
        "accept-language": meta["accept_language"],
        "sec-fetch-dest": sec_fetch_dest,
        "sec-fetch-mode": sec_fetch_mode,
        "sec-fetch-site": site,
    }
    if content_type:
        headers["content-type"] = content_type
    if derived_origin:
        headers["origin"] = derived_origin
    if referer:
        headers["referer"] = referer
    if no_cache:
        headers["cache-control"] = "no-cache"
        headers["pragma"] = "no-cache"
    if meta["is_chromium"] and priority:
        headers["priority"] = priority
    return _apply_common_ch_and_extra(
        headers, meta, include_high_entropy_ch=include_high_entropy_ch, extra=extra
    )


build_request_headers = build_xhr_headers


def build_form_headers(
    fp_or_session: Any,
    url: Optional[str] = None,
    referer: Optional[str] = None,
    *,
    origin: Optional[str] = None,
    content_type: str = "application/x-www-form-urlencoded",
    include_high_entropy_ch: bool = False,
    extra: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Build per-request browser form submission headers."""
    meta = _unpack_fp(fp_or_session)
    site = compute_sec_fetch_site(url, referer) if url else ("same-origin" if referer else "none")
    derived_origin = origin if origin is not None else (extract_origin(referer) if referer else (extract_origin(url) if url else ""))

    headers: Dict[str, str] = {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept-language": meta["accept_language"],
        "content-type": content_type,
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": site,
        "sec-fetch-user": "?1",
    }
    if derived_origin:
        headers["origin"] = derived_origin
    if referer:
        headers["referer"] = referer
    if meta["browser"] != "Safari":
        headers["upgrade-insecure-requests"] = "1"
    return _apply_common_ch_and_extra(
        headers, meta, include_high_entropy_ch=include_high_entropy_ch, extra=extra
    )


def build_cors_preflight_headers(
    fp_or_session: Any,
    url: str,
    origin: str,
    request_method: str,
    request_headers: Optional[Iterable[str]] = None,
    referer: Optional[str] = None,
) -> Dict[str, str]:
    """Build OPTIONS CORS preflight headers."""
    meta = _unpack_fp(fp_or_session)
    req_hdrs = ", ".join(h.strip().lower() for h in (request_headers or ()) if h.strip())
    headers: Dict[str, str] = {
        "accept": "*/*",
        "accept-language": meta["accept_language"],
        "access-control-request-method": request_method.strip().upper(),
        "origin": origin,
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": compute_sec_fetch_site(url, referer or origin),
    }
    if req_hdrs:
        headers["access-control-request-headers"] = req_hdrs
    if referer:
        headers["referer"] = referer
    return headers


# ============================================================
# RESPONSE METADATA & COOKIE SYNCHRONIZATION
# ============================================================
@dataclass
class ResponseMetadata:
    status_code: int
    final_url: str
    elapsed_ms: float
    content_type: str
    retry_after_sec: Optional[float]
    ratelimit_remaining: Optional[int]
    ratelimit_reset_sec: Optional[float]
    set_cookies: List[str]
    headers_lower: Dict[str, str]


def _iter_header_items(response_or_headers: Any) -> List[Tuple[str, str]]:
    if response_or_headers is None:
        return []
    raw_headers = getattr(getattr(response_or_headers, "raw", None), "headers", None)
    if raw_headers is not None:
        if hasattr(raw_headers, "items"):
            return [(str(k), str(v)) for k, v in raw_headers.items()]
    hdrs = getattr(response_or_headers, "headers", response_or_headers)
    if hasattr(hdrs, "multi_items"):
        return [(str(k), str(v)) for k, v in hdrs.multi_items()]
    if hasattr(hdrs, "items"):
        return [(str(k), str(v)) for k, v in hdrs.items()]
    return []


def parse_retry_after(headers: Any, max_wait: float = 120.0) -> Optional[float]:
    """Parse Retry-After (integer/float/HTTP-date) or X-RateLimit-Reset header into delay seconds."""
    lower = {str(k).lower(): str(v).strip() for k, v in _iter_header_items(headers)}
    retry_after = lower.get("retry-after")
    if retry_after:
        try:
            secs = float(retry_after)
            return max(0.0, min(secs, max_wait))
        except ValueError:
            pass
        try:
            dt = parsedate_to_datetime(retry_after)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            secs = (dt - datetime.now(timezone.utc)).total_seconds()
            return max(0.0, min(secs, max_wait))
        except Exception:
            pass

    rl_reset = lower.get("x-ratelimit-reset")
    if rl_reset:
        try:
            reset_val = float(rl_reset)
            now = time.time()
            # Heuristic: epoch timestamp vs relative seconds
            secs = (reset_val - now) if reset_val > 1_000_000_000 else reset_val
            return max(0.0, min(secs, max_wait))
        except ValueError:
            pass
    return None


def extract_response_metadata(response: Any, elapsed_ms: float = 0.0) -> ResponseMetadata:
    """Normalize headers, rate-limit metadata, and Set-Cookie values from a response."""
    items = _iter_header_items(response)
    headers_lower: Dict[str, str] = {}
    set_cookies: List[str] = []
    for k, v in items:
        kl = k.lower()
        if kl == "set-cookie":
            set_cookies.append(v)
        else:
            headers_lower[kl] = v

    rem: Optional[int] = None
    for key in ("x-ratelimit-remaining", "ratelimit-remaining"):
        if key in headers_lower:
            try:
                rem = int(float(headers_lower[key]))
                break
            except ValueError:
                pass

    reset_sec: Optional[float] = None
    if "x-ratelimit-reset" in headers_lower:
        try:
            val = float(headers_lower["x-ratelimit-reset"])
            reset_sec = max(0.0, (val - time.time()) if val > 1_000_000_000 else val)
        except ValueError:
            pass

    return ResponseMetadata(
        status_code=int(getattr(response, "status_code", 0) or 0),
        final_url=str(getattr(response, "url", "") or ""),
        elapsed_ms=float(elapsed_ms),
        content_type=headers_lower.get("content-type", ""),
        retry_after_sec=parse_retry_after(headers_lower),
        ratelimit_remaining=rem,
        ratelimit_reset_sec=reset_sec,
        set_cookies=set_cookies,
        headers_lower=headers_lower,
    )


def sync_response_cookies(
    session: Any,
    response: Any,
    default_domain: Optional[str] = None,
) -> Dict[str, str]:
    """Extract all Set-Cookie headers across requests/curl_cffi responses and sync onto session.cookies."""
    captured: Dict[str, str] = {}
    if response is None:
        return captured

    raw_sess = getattr(session, "raw", session)
    jar = getattr(raw_sess, "cookies", None)
    for k, v in _iter_header_items(response):
        if k.lower() != "set-cookie":
            continue
        cookie_part = v.split(";", 1)[0]
        if "=" not in cookie_part:
            continue
        name, value = cookie_part.split("=", 1)
        name = name.strip()
        value = value.strip()
        if not name:
            continue
        captured[name] = value
        if jar is None:
            continue

        domain = default_domain
        dom_match = re.search(r";\s*domain=([^;]+)", v, flags=re.IGNORECASE)
        if dom_match:
            domain = dom_match.group(1).strip()
        path = "/"
        path_match = re.search(r";\s*path=([^;]+)", v, flags=re.IGNORECASE)
        if path_match:
            path = path_match.group(1).strip() or "/"

        try:
            if domain:
                jar.set(name, value, domain=domain, path=path)
            else:
                jar.set(name, value, path=path)
        except Exception:
            try:
                jar.set(name, value)
            except Exception:
                pass
    return captured
