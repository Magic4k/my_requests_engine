"""
Transport TLS signature symmetry & application-layer request signing primitives.

Provides:
- curl_cffi TLS/HTTP2 profile validation & same-family fallback resolution
- Cryptographic hash/HMAC/RFC-9530 Content-Digest/W3C TraceContext helpers
- Proof-of-Work Hashcash solver & verifier
- Dynamic client telemetry / F-token generator
- Pluggable RequestSigner hook protocol for automatic request signing
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import secrets
import string
import time
import urllib.parse
import uuid
import zoneinfo
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Mapping, Optional, Protocol, Set, Tuple, Union

try:
    from curl_cffi.requests import BrowserType as _CurlBrowserType
except Exception:
    _CurlBrowserType = None  # type: ignore[assignment]


_SUPPORTED_TLS_CACHE: Optional[Set[str]] = None

TLS_FALLBACK_CHAINS: Dict[str, Tuple[str, ...]] = {
    "chrome": ("chrome146", "chrome145", "chrome142", "chrome136", "chrome131", "chrome124", "chrome110"),
    "chrome_android": ("chrome131_android", "chrome99_android", "chrome131"),
    "safari": ("safari184", "safari180", "safari170", "safari260", "safari155"),
    "safari_ios": ("safari184_ios", "safari180_ios", "safari172_ios", "safari260_ios"),
    "firefox": ("firefox147", "firefox144", "firefox135", "firefox133"),
}


def get_supported_tls_profiles() -> Set[str]:
    """Return the set of TLS impersonation profile names supported by installed curl_cffi."""
    global _SUPPORTED_TLS_CACHE
    if _SUPPORTED_TLS_CACHE is not None:
        return set(_SUPPORTED_TLS_CACHE)
    if _CurlBrowserType is None:
        _SUPPORTED_TLS_CACHE = set()
    else:
        _SUPPORTED_TLS_CACHE = {str(b.value) for b in _CurlBrowserType}
    return set(_SUPPORTED_TLS_CACHE)


def _tls_family(profile: str) -> str:
    p = (profile or "").strip().lower()
    if p.endswith("_android"):
        return "chrome_android"
    if p.endswith("_ios"):
        return "safari_ios"
    if p.startswith("safari"):
        return "safari"
    if p.startswith("firefox"):
        return "firefox"
    return "chrome"


def resolve_tls_profile(requested: str) -> str:
    """Resolve requested TLS profile against live curl_cffi BrowserType without cross-family leaks."""
    supported = get_supported_tls_profiles()
    if not supported:
        return requested or "chrome146"
    if requested in supported:
        return requested

    family = _tls_family(requested)
    for cand in TLS_FALLBACK_CHAINS.get(family, ()):
        if cand in supported:
            return cand
    for cand in TLS_FALLBACK_CHAINS["chrome"]:
        if cand in supported:
            return cand
    return next(iter(supported))


def _to_bytes(data: Union[str, bytes, bytearray]) -> bytes:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    return str(data).encode("utf-8")


# ============================================================
# CRYPTOGRAPHIC HASHES, HMAC, DIGESTS, NONCES & TRACE CONTEXT
# ============================================================
def sha256_hex(data: Union[str, bytes]) -> str:
    return hashlib.sha256(_to_bytes(data)).hexdigest()


def sha256_b64(data: Union[str, bytes]) -> str:
    return base64.b64encode(hashlib.sha256(_to_bytes(data)).digest()).decode("ascii")


def sha512_hex(data: Union[str, bytes]) -> str:
    return hashlib.sha512(_to_bytes(data)).hexdigest()


def md5_hex(data: Union[str, bytes]) -> str:
    return hashlib.md5(_to_bytes(data)).hexdigest()


def sign_hmac(
    secret: Union[str, bytes],
    payload: Union[str, bytes],
    algorithm: str = "sha256",
    encoding: str = "hex",
) -> str:
    """Compute HMAC signature over payload using sha256, sha512, or sha1."""
    alg_map = {
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512,
        "sha1": hashlib.sha1,
    }
    hash_cls = alg_map.get(algorithm.strip().lower())
    if hash_cls is None:
        raise ValueError(f"Unsupported HMAC algorithm: {algorithm!r}")
    mac = hmac.new(_to_bytes(secret), _to_bytes(payload), hash_cls).digest()
    enc = encoding.strip().lower()
    if enc == "hex":
        return mac.hex()
    if enc == "base64":
        return base64.b64encode(mac).decode("ascii")
    if enc in ("urlsafe_b64", "base64url"):
        return base64.urlsafe_b64encode(mac).decode("ascii").rstrip("=")
    raise ValueError(f"Unsupported encoding: {encoding!r}")


def build_canonical_string(
    method: str,
    path: str,
    query: Union[str, Mapping[str, Any]] = "",
    headers: Optional[Mapping[str, str]] = None,
    body: Union[str, bytes] = b"",
) -> str:
    """Construct a deterministic canonical request string for HMAC/API signing."""
    if isinstance(query, Mapping):
        sorted_items = sorted((str(k), str(v)) for k, v in query.items())
        query_str = urllib.parse.urlencode(sorted_items)
    else:
        query_str = str(query or "").lstrip("?")

    header_lines = ""
    if headers:
        norm = sorted((str(k).strip().lower(), str(v).strip()) for k, v in headers.items())
        header_lines = "\n".join(f"{k}:{v}" for k, v in norm)

    body_hash = sha256_hex(body)
    return "\n".join((method.strip().upper(), path or "/", query_str, header_lines, body_hash))


def content_digest_header(body: Union[str, bytes], algorithm: str = "sha-256") -> str:
    """Build an RFC 9530 Content-Digest header value (e.g. 'sha-256=:<base64>:')."""
    alg = algorithm.strip().lower()
    raw = _to_bytes(body)
    if alg in ("sha-256", "sha256"):
        b64 = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
        return f"sha-256=:{b64}:"
    if alg in ("sha-512", "sha512"):
        b64 = base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
        return f"sha-512=:{b64}:"
    raise ValueError(f"Unsupported Content-Digest algorithm: {algorithm!r}")


def generate_request_id() -> str:
    return str(uuid.uuid4())


def generate_session_id(length: int = 20) -> str:
    return "".join(secrets.choice(string.ascii_uppercase) for _ in range(max(1, int(length))))


def generate_nonce(nbytes: int = 16) -> str:
    return secrets.token_hex(max(1, int(nbytes)))


def generate_traceparent(sampled: bool = True) -> str:
    """Generate a W3C Trace Context 'traceparent' header."""
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    flags = "01" if sampled else "00"
    return f"00-{trace_id}-{span_id}-{flags}"


def utc_timestamp() -> int:
    return int(time.time())


def utc_timestamp_ms() -> int:
    return int(time.time() * 1000)


def iso_utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ============================================================
# PROOF-OF-WORK & CLIENT TELEMETRY PRIMITIVES
# ============================================================
def _has_leading_zero_bits(digest: bytes, bits: int) -> bool:
    if bits <= 0:
        return True
    zero_bytes, remaining_bits = divmod(bits, 8)
    if zero_bytes > len(digest):
        return False
    for i in range(zero_bytes):
        if digest[i] != 0:
            return False
    if remaining_bits > 0:
        mask = (0xFF << (8 - remaining_bits)) & 0xFF
        if (digest[zero_bytes] & mask) != 0:
            return False
    return True


def solve_hashcash(
    bits: int,
    challenge: str,
    date_str: Optional[str] = None,
    *,
    separator: str = ":",
    max_iterations: int = 10_000_000,
    hash_alg: str = "sha1",
) -> str:
    """Solve a Hashcash proof-of-work challenge matching the configured bit difficulty."""
    if date_str is None:
        date_str = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    hash_fn = getattr(hashlib, hash_alg.strip().lower(), None)
    if hash_fn is None:
        raise ValueError(f"Unsupported hash algorithm: {hash_alg!r}")

    prefix = f"1:{bits}:{date_str}:{challenge}{separator}:"
    for counter in range(max_iterations + 1):
        stamp = f"{prefix}{counter}"
        if _has_leading_zero_bits(hash_fn(stamp.encode("utf-8")).digest(), bits):
            return stamp
    return f"{prefix}{max_iterations}"


def verify_hashcash(stamp: str, bits: int, hash_alg: str = "sha1") -> bool:
    """Verify that a Hashcash stamp satisfies the required leading zero bit count."""
    hash_fn = getattr(hashlib, hash_alg.strip().lower(), None)
    if hash_fn is None:
        raise ValueError(f"Unsupported hash algorithm: {hash_alg!r}")
    return _has_leading_zero_bits(hash_fn(stamp.encode("utf-8")).digest(), bits)


def generate_f_field(
    fp_or_ua: Any = "",
    *,
    tz_name: Optional[str] = None,
    span_height: Optional[int] = None,
    is_first: bool = False,
    mode: str = "real",
    encoder: Optional[Callable[[str], str]] = None,
) -> str:
    """Generate dynamic client telemetry payload matching browser timezone/DST metadata."""
    _ = fp_or_ua
    if (mode or "real").strip().lower() == "random":
        charset = string.ascii_letters + string.digits + "._-"
        prefix = "".join(random.choices(string.ascii_letters + string.digits, k=32))
        entropy = "".join(random.choices(charset, k=random.randint(75, 95)))
        return f"{prefix}{entropy}"

    resolved_tz = tz_name
    resolved_span = span_height
    if hasattr(fp_or_ua, "timezone") and not resolved_tz:
        resolved_tz = getattr(fp_or_ua, "timezone", None)
    if hasattr(fp_or_ua, "span_height") and resolved_span is None:
        resolved_span = getattr(fp_or_ua, "span_height", 25)
    resolved_tz = resolved_tz or "America/New_York"
    resolved_span = int(resolved_span or 25)

    try:
        tzinfo = zoneinfo.ZoneInfo(resolved_tz)
        jan = datetime(2005, 1, 15, 12, 0, 0, tzinfo=tzinfo)
        jul = datetime(2005, 7, 15, 12, 0, 0, tzinfo=tzinfo)
        now = datetime.now(tzinfo)
        jan_off = -int((jan.utcoffset() or timedelta(0)).total_seconds() // 60)
        jul_off = -int((jul.utcoffset() or timedelta(0)).total_seconds() // 60)
        cur_off = -int((now.utcoffset() or timedelta(0)).total_seconds() // 60)
    except Exception:
        now = datetime.now(timezone.utc) - timedelta(hours=5)
        jan_off, jul_off, cur_off = 300, 240, 300

    has_dst = abs(jan_off - jul_off) != 0
    in_dst = has_dst and (cur_off == min(jan_off, jul_off))
    delta = abs(jan_off - jul_off) if in_dst else 0
    tz_hours = -(cur_off + delta) / 60.0
    tz_str = str(int(tz_hours)) if tz_hours.is_integer() else str(tz_hours)
    h12 = now.hour % 12 or 12
    ampm = "AM" if now.hour < 12 else "PM"
    loc_dt = urllib.parse.quote(
        f"{now.month}/{now.day}/{now.year}, {h12}:{now.minute:02d}:{now.second:02d} {ampm}",
        safe="/",
    )

    fields = [""] * 98
    fields[0] = "TF1"
    fields[1] = "020"
    fields[41] = "true" if has_dst else "false"
    fields[42] = "true" if in_dst else "false"
    fields[43] = str(utc_timestamp_ms())
    fields[44] = tz_str
    fields[45] = "6/7/2005%2C%209%3A33%3A44%20PM"
    fields[54] = str(random.randint(18, 46) if is_first else random.randint(1, 5))
    fields[55] = str(jan_off)
    fields[56] = str(jul_off)
    fields[57] = loc_dt
    fields[81] = str(resolved_span)
    fields[96] = "5.6.1-0"
    raw_q = ";".join(fields) + ";"
    return encoder(raw_q) if encoder is not None else raw_q


def build_fd_client_info(
    session_or_fp: Any,
    *,
    is_first: bool = False,
    encoder: Optional[Callable[[str], str]] = None,
) -> str:
    """Build compact JSON client telemetry string from a RequestSession or BrowserFingerprint."""
    fp = getattr(session_or_fp, "fingerprint", None) or getattr(session_or_fp, "_fingerprint", None)
    if fp is None and hasattr(session_or_fp, "user_agent"):
        fp = session_or_fp

    if fp is not None and not isinstance(fp, dict):
        ua = fp.user_agent
        locale = fp.locale
        gmt = fp.gmt_offset
        tz_name = fp.timezone
        span_h = fp.span_height
    elif isinstance(fp, dict):
        ua = fp.get("user_agent", "")
        locale = fp.get("fd_locale") or fp.get("locale", "en-US")
        gmt = fp.get("gmt_offset", "GMT-05:00")
        tz_name = fp.get("timezone", "America/New_York")
        span_h = int(fp.get("span_height", 25))
    else:
        ua = ""
        locale = "en-US"
        gmt = "GMT-05:00"
        tz_name = "America/New_York"
        span_h = 25

    f_val = generate_f_field(
        fp or ua,
        tz_name=tz_name,
        span_height=span_h,
        is_first=is_first,
        encoder=encoder,
    )
    return json.dumps(
        {"U": ua, "L": locale, "Z": gmt, "V": "1.1", "F": f_val},
        separators=(",", ":"),
    )


# ============================================================
# PLUGGABLE PER-REQUEST SIGNER PROTOCOL
# ============================================================
class RequestSigner(Protocol):
    """Protocol implemented by per-request signature hooks attached to RequestSession."""

    def sign(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        ...


class HmacHeaderSigner:
    """Signs outgoing requests with an HMAC header, timestamp, and optional nonce/digest."""

    def __init__(
        self,
        secret: Union[str, bytes],
        *,
        header_name: str = "X-Signature",
        timestamp_header: Optional[str] = "X-Timestamp",
        nonce_header: Optional[str] = "X-Nonce",
        algorithm: str = "sha256",
        encoding: str = "hex",
        include_body_digest: bool = False,
        canonical_builder: Optional[Callable[[str, str, Dict[str, str], Optional[bytes], Optional[Dict[str, Any]]], str]] = None,
    ) -> None:
        self.secret = secret
        self.header_name = header_name
        self.timestamp_header = timestamp_header
        self.nonce_header = nonce_header
        self.algorithm = algorithm
        self.encoding = encoding
        self.include_body_digest = include_body_digest
        self.canonical_builder = canonical_builder

    def sign(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        out: Dict[str, str] = {}
        ts = str(utc_timestamp())
        nonce = generate_nonce(12)
        if self.timestamp_header:
            out[self.timestamp_header] = ts
        if self.nonce_header:
            out[self.nonce_header] = nonce
        if self.include_body_digest and body is not None:
            out["Content-Digest"] = content_digest_header(body)

        if self.canonical_builder is not None:
            payload = self.canonical_builder(method, url, {**headers, **out}, body, params)
        else:
            parsed = urllib.parse.urlsplit(url)
            q_pairs = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
            if params:
                for k, v in params.items():
                    q_pairs[str(k)] = str(v)
            sign_headers: Dict[str, str] = {}
            if self.timestamp_header:
                sign_headers[self.timestamp_header] = ts
            if self.nonce_header:
                sign_headers[self.nonce_header] = nonce
            payload = build_canonical_string(
                method,
                parsed.path or "/",
                q_pairs,
                headers=sign_headers,
                body=body or b"",
            )

        out[self.header_name] = sign_hmac(
            self.secret, payload, algorithm=self.algorithm, encoding=self.encoding
        )
        return out


class TraceContextSigner:
    """Injects W3C traceparent and X-Request-Id headers on every outgoing request."""

    def __init__(self, *, include_request_id: bool = True, request_id_header: str = "X-Request-Id") -> None:
        self.include_request_id = include_request_id
        self.request_id_header = request_id_header

    def sign(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        _ = (method, url, headers, body, params)
        out = {"traceparent": generate_traceparent()}
        if self.include_request_id and self.request_id_header:
            out[self.request_id_header] = generate_request_id()
        return out


class CallableSigner:
    """Wraps a plain callable into the RequestSigner protocol."""

    def __init__(
        self,
        fn: Callable[[str, str, Dict[str, str], Optional[bytes], Optional[Dict[str, Any]]], Dict[str, str]],
    ) -> None:
        self._fn = fn

    def sign(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        return self._fn(method, url, headers, body, params)
