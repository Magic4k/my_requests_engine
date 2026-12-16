"""
Coherent Browser Fingerprint Engine.

Generates realistic, thread-safe, deduplicated (or seed-deterministic) browser
fingerprints where UA, TLS profile, Client Hints, screen geometry, hardware
capabilities, WebGL renderer, locale, and timezone/GMT offset stay aligned.
"""

from __future__ import annotations

import hashlib
import random
import threading
import zoneinfo
from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

from .config import FingerprintConfig
from .useragents import UserAgentPool, UserAgentProfile

# country -> (default_locale, accept_language_choices, default_timezone)
COUNTRY_LOCALE_MAP: Dict[str, Tuple[str, Tuple[str, ...], str]] = {
    "US": ("en-US", ("en-US,en;q=0.9", "en-US,en;q=0.9,es;q=0.8", "en,en-US;q=0.9"), "America/New_York"),
    "GB": ("en-GB", ("en-GB,en;q=0.9", "en-GB,en-US;q=0.8,en;q=0.7"), "Europe/London"),
    "CA": ("en-CA", ("en-CA,en;q=0.9", "en-CA,en-US;q=0.9,fr-CA;q=0.7"), "America/Toronto"),
    "AU": ("en-AU", ("en-AU,en;q=0.9", "en-AU,en-GB;q=0.8,en;q=0.7"), "Australia/Sydney"),
    "DE": ("de-DE", ("de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7", "en-US,en;q=0.8,de;q=0.6"), "Europe/Berlin"),
    "FR": ("fr-FR", ("fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7", "en-US,en;q=0.8,fr;q=0.6"), "Europe/Paris"),
    "ES": ("es-ES", ("es-ES,es;q=0.9,en-US;q=0.8,en;q=0.7", "en-US,en;q=0.9,es;q=0.8"), "Europe/Madrid"),
    "IT": ("it-IT", ("it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7",), "Europe/Rome"),
    "NL": ("nl-NL", ("nl-NL,nl;q=0.9,en-US;q=0.8,en;q=0.7", "en-GB,en;q=0.9"), "Europe/Amsterdam"),
    "PL": ("pl-PL", ("pl-PL,pl;q=0.9,en-US;q=0.8,en;q=0.7",), "Europe/Warsaw"),
    "SE": ("sv-SE", ("sv-SE,sv;q=0.9,en-US;q=0.8,en;q=0.7",), "Europe/Stockholm"),
    "NO": ("nb-NO", ("nb-NO,nb;q=0.9,en-US;q=0.8,en;q=0.7",), "Europe/Oslo"),
    "CH": ("de-CH", ("de-CH,de;q=0.9,fr-CH;q=0.8,en;q=0.7",), "Europe/Zurich"),
    "AT": ("de-AT", ("de-AT,de;q=0.9,en-US;q=0.8,en;q=0.7",), "Europe/Vienna"),
    "BE": ("fr-BE", ("fr-BE,fr;q=0.9,nl-BE;q=0.8,en;q=0.7",), "Europe/Brussels"),
    "RO": ("ro-RO", ("ro-RO,ro;q=0.9,en-US;q=0.8,en;q=0.7",), "Europe/Bucharest"),
    "EG": ("ar-EG", ("ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7", "en-US,en;q=0.9,ar;q=0.8"), "Africa/Cairo"),
    "AE": ("ar-AE", ("ar-AE,ar;q=0.9,en-US;q=0.8,en;q=0.7", "en-US,en;q=0.9,ar;q=0.8"), "Asia/Dubai"),
    "SA": ("ar-SA", ("ar-SA,ar;q=0.9,en-US;q=0.8,en;q=0.7", "en-US,en;q=0.9,ar;q=0.8"), "Asia/Riyadh"),
    "JO": ("ar-JO", ("ar-JO,ar;q=0.9,en-US;q=0.8,en;q=0.7",), "Asia/Amman"),
    "TR": ("tr-TR", ("tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",), "Europe/Istanbul"),
    "JP": ("ja-JP", ("ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",), "Asia/Tokyo"),
    "KR": ("ko-KR", ("ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",), "Asia/Seoul"),
    "SG": ("en-SG", ("en-SG,en-US;q=0.9,en;q=0.8",), "Asia/Singapore"),
    "MY": ("ms-MY", ("en-US,en;q=0.9,ms-MY;q=0.8",), "Asia/Kuala_Lumpur"),
    "IN": ("en-IN", ("en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7",), "Asia/Kolkata"),
    "BR": ("pt-BR", ("pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7",), "America/Sao_Paulo"),
    "MX": ("es-MX", ("es-MX,es;q=0.9,en-US;q=0.8,en;q=0.7",), "America/Mexico_City"),
    "CL": ("es-CL", ("es-CL,es;q=0.9,en-US;q=0.8,en;q=0.7",), "America/Santiago"),
    "ZA": ("en-ZA", ("en-ZA,en-GB;q=0.9,en-US;q=0.8,en;q=0.7",), "Africa/Johannesburg"),
}

TIMEZONE_TO_COUNTRY: Dict[str, str] = {
    "America/New_York": "US",
    "America/Chicago": "US",
    "America/Denver": "US",
    "America/Los_Angeles": "US",
    "America/Phoenix": "US",
    "America/Toronto": "CA",
    "America/Vancouver": "CA",
    "America/Mexico_City": "MX",
    "America/Sao_Paulo": "BR",
    "America/Santiago": "CL",
    "Europe/London": "GB",
    "Europe/Berlin": "DE",
    "Europe/Paris": "FR",
    "Europe/Madrid": "ES",
    "Europe/Rome": "IT",
    "Europe/Amsterdam": "NL",
    "Europe/Warsaw": "PL",
    "Europe/Stockholm": "SE",
    "Europe/Oslo": "NO",
    "Europe/Zurich": "CH",
    "Europe/Vienna": "AT",
    "Europe/Brussels": "BE",
    "Europe/Bucharest": "RO",
    "Europe/Istanbul": "TR",
    "Africa/Cairo": "EG",
    "Africa/Johannesburg": "ZA",
    "Asia/Dubai": "AE",
    "Asia/Riyadh": "SA",
    "Asia/Amman": "JO",
    "Asia/Tokyo": "JP",
    "Asia/Seoul": "KR",
    "Asia/Singapore": "SG",
    "Asia/Kuala_Lumpur": "MY",
    "Asia/Kolkata": "IN",
    "Australia/Sydney": "AU",
    "Australia/Melbourne": "AU",
}

_TIMEZONE_REGION_FALLBACK: Tuple[Tuple[str, str], ...] = (
    ("America/", "US"),
    ("Europe/London", "GB"),
    ("Europe/", "DE"),
    ("Australia/", "AU"),
    ("Asia/Tokyo", "JP"),
    ("Asia/Seoul", "KR"),
    ("Asia/", "SG"),
    ("Africa/", "EG"),
)

# (screen_w, screen_h, taskbar_h, color_depth, dpr)
_DESKTOP_SCREENS_WIN_LINUX: Tuple[Tuple[int, int, int, int, float], ...] = (
    (1920, 1080, 48, 24, 1.0),
    (1920, 1080, 48, 24, 1.25),
    (2560, 1440, 48, 24, 1.0),
    (2560, 1440, 48, 24, 1.25),
    (1366, 768, 40, 24, 1.0),
    (1536, 864, 48, 24, 1.25),
    (1600, 900, 40, 24, 1.0),
    (3840, 2160, 48, 24, 1.5),
)

_DESKTOP_SCREENS_MAC: Tuple[Tuple[int, int, int, int, float], ...] = (
    (1440, 900, 38, 30, 2.0),
    (1680, 1050, 38, 30, 2.0),
    (2560, 1600, 38, 30, 2.0),
    (2880, 1800, 38, 30, 2.0),
    (1512, 982, 38, 30, 2.0),
)

_MOBILE_SCREENS_ANDROID: Tuple[Tuple[int, int, int, int, float], ...] = (
    (412, 915, 0, 24, 2.625),
    (393, 873, 0, 24, 2.75),
    (360, 800, 0, 24, 3.0),
    (412, 892, 0, 24, 3.5),
)

_MOBILE_SCREENS_IOS: Tuple[Tuple[int, int, int, int, float], ...] = (
    (390, 844, 0, 30, 3.0),
    (393, 852, 0, 30, 3.0),
    (430, 932, 0, 30, 3.0),
    (375, 812, 0, 30, 3.0),
)

_WEBGL_BY_OS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "Windows": (
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ),
    "macOS": (
        ("Apple Inc.", "Apple GPU"),
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"),
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)"),
    ),
    "Linux": (
        ("Intel", "Mesa Intel(R) UHD Graphics 620 (KBL GT2)"),
        ("AMD", "AMD Radeon Graphics (radeonsi, renoir, LLVM 17.0.6, DRM 3.54, 6.8.0)"),
    ),
    "Android": (
        ("Qualcomm", "Adreno (TM) 740"),
        ("Qualcomm", "Adreno (TM) 730"),
        ("ARM", "Mali-G715 Immortalis MC11"),
    ),
    "iOS": (
        ("Apple Inc.", "Apple GPU"),
    ),
}


def format_gmt_offset(tz_name: str) -> str:
    """Compute DST-aware 'GMT+/-HH:MM' offset string for an IANA timezone name."""
    try:
        tzinfo = zoneinfo.ZoneInfo(tz_name)
        now = datetime.now(tzinfo)
        offset = now.utcoffset() or timedelta(0)
        total_minutes = int(round(offset.total_seconds() / 60.0))
        sign = "+" if total_minutes >= 0 else "-"
        total_minutes = abs(total_minutes)
        hours, mins = divmod(total_minutes, 60)
        return f"GMT{sign}{hours:02d}:{mins:02d}"
    except Exception:
        return "GMT-05:00"


def _infer_country_from_tz(tz_name: Optional[str]) -> Optional[str]:
    if not tz_name:
        return None
    if tz_name in TIMEZONE_TO_COUNTRY:
        return TIMEZONE_TO_COUNTRY[tz_name]
    for prefix, cc in _TIMEZONE_REGION_FALLBACK:
        if tz_name.startswith(prefix):
            return cc
    return None


def _resolve_geo_fields(
    country: Optional[str],
    timezone_name: Optional[str],
    browser: str,
    rng: random.Random,
) -> Tuple[str, str, str, str, str]:
    cc = (country or "").strip().upper()
    if not cc and timezone_name:
        cc = _infer_country_from_tz(timezone_name) or "US"
    if not cc:
        cc = "US"

    locale, accept_choices, default_tz = COUNTRY_LOCALE_MAP.get(cc, COUNTRY_LOCALE_MAP["US"])
    tz = (timezone_name or default_tz).strip()
    gmt = format_gmt_offset(tz)

    if browser == "Firefox":
        accept_lang = f"{locale},{locale.split('-')[0]};q=0.5" if "-" in locale else "en-US,en;q=0.5"
    else:
        accept_lang = rng.choice(accept_choices)
    return cc, locale, accept_lang, tz, gmt


@dataclass
class BrowserFingerprint:
    """Full coherent browser persona tied to a specific TLS profile."""

    ua_profile: UserAgentProfile
    country: str
    locale: str
    accept_language: str
    timezone: str
    gmt_offset: str
    screen_width: int
    screen_height: int
    avail_width: int
    avail_height: int
    color_depth: int
    device_pixel_ratio: float
    hardware_concurrency: int
    device_memory: Optional[int]
    webgl_vendor: str
    webgl_renderer: str
    span_height: int
    fingerprint_id: str

    @property
    def user_agent(self) -> str:
        return self.ua_profile.user_agent

    @property
    def browser(self) -> str:
        return self.ua_profile.browser

    @property
    def os(self) -> str:
        return self.ua_profile.os

    @property
    def device(self) -> str:
        return self.ua_profile.device

    @property
    def tls_profile(self) -> str:
        return self.ua_profile.tls_profile

    @property
    def is_chromium(self) -> bool:
        return self.ua_profile.is_chromium

    @property
    def sec_ch_ua(self) -> Optional[str]:
        return self.ua_profile.sec_ch_ua

    @property
    def sec_ch_ua_mobile(self) -> Optional[str]:
        return self.ua_profile.sec_ch_ua_mobile

    @property
    def sec_ch_ua_platform(self) -> Optional[str]:
        return self.ua_profile.sec_ch_ua_platform

    @property
    def accept_encoding(self) -> str:
        return self.ua_profile.accept_encoding

    @property
    def platform_js(self) -> str:
        return self.ua_profile.platform_js

    def session_headers(self, include_high_entropy: bool = False) -> Dict[str, str]:
        """Return ONLY browser-global headers so origin-specific headers never leak."""
        headers: Dict[str, str] = {
            "User-Agent": self.ua_profile.user_agent,
            "Accept-Language": self.accept_language,
            "Accept-Encoding": self.ua_profile.accept_encoding,
        }
        headers.update(self.ua_profile.client_hint_headers(include_high_entropy=include_high_entropy))
        return headers

    def align_with_geo(self, country: Optional[str] = None, timezone_name: Optional[str] = None) -> "BrowserFingerprint":
        """Return a new fingerprint aligned to a proxy exit IP's country and timezone."""
        rng = random.Random(int.from_bytes(hashlib.sha256(self.fingerprint_id.encode("utf-8")).digest()[:8], "big"))
        cc, locale, accept_lang, tz, gmt = _resolve_geo_fields(
            country or self.country,
            timezone_name or self.timezone,
            self.browser,
            rng,
        )
        return replace(
            self,
            country=cc,
            locale=locale,
            accept_language=accept_lang,
            timezone=tz,
            gmt_offset=gmt,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Export modern fields plus legacy compatibility keys."""
        return {
            "fingerprint_id": self.fingerprint_id,
            "name": self.browser,
            "browser": self.browser,
            "os": self.os,
            "device": self.device,
            "user_agent": self.user_agent,
            "accept_language": self.accept_language,
            "accept_encoding": self.accept_encoding,
            "sec_ch_ua": self.sec_ch_ua,
            "sec_ch_ua_mobile": self.sec_ch_ua_mobile,
            "sec_ch_ua_platform": self.sec_ch_ua_platform,
            "fd_locale": self.locale,
            "locale": self.locale,
            "country": self.country,
            "timezone": self.timezone,
            "gmt_offset": self.gmt_offset,
            "screen_res": (self.screen_width, self.screen_height, self.color_depth),
            "screen": {
                "width": self.screen_width,
                "height": self.screen_height,
                "avail_width": self.avail_width,
                "avail_height": self.avail_height,
                "color_depth": self.color_depth,
                "dpr": self.device_pixel_ratio,
            },
            "hardware_concurrency": self.hardware_concurrency,
            "device_memory": self.device_memory,
            "webgl_vendor": self.webgl_vendor,
            "webgl_renderer": self.webgl_renderer,
            "platform_js": self.platform_js,
            "tls_profile": self.tls_profile,
        }


def _rng_from_seed(seed_key: Optional[str]) -> Tuple[random.Random, bool]:
    if seed_key is None or seed_key == "":
        return random.SystemRandom(), False  # type: ignore[return-value]
    digest = hashlib.sha256(seed_key.encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "big")), True


def _pick_hardware(ua_profile: UserAgentProfile, rng: random.Random) -> Tuple[int, int, int, int, int, float, int, Optional[int], str, str, int]:
    os_name = ua_profile.os
    if os_name == "Android":
        sw, sh, bar, cd, dpr = rng.choice(_MOBILE_SCREENS_ANDROID)
        hw_conc = rng.choice((6, 8))
        dev_mem: Optional[int] = rng.choice((4, 6, 8, 12))
    elif os_name == "iOS":
        sw, sh, bar, cd, dpr = rng.choice(_MOBILE_SCREENS_IOS)
        hw_conc = rng.choice((6,))
        dev_mem = None
    elif os_name == "macOS":
        sw, sh, bar, cd, dpr = rng.choice(_DESKTOP_SCREENS_MAC)
        hw_conc = rng.choice((8, 10, 12, 16))
        dev_mem = rng.choice((8, 16)) if ua_profile.is_chromium else None
    else:
        sw, sh, bar, cd, dpr = rng.choice(_DESKTOP_SCREENS_WIN_LINUX)
        hw_conc = rng.choice((4, 6, 8, 12, 16))
        dev_mem = rng.choice((8, 16, 32)) if ua_profile.is_chromium else None

    webgl_pool = _WEBGL_BY_OS.get(os_name, _WEBGL_BY_OS["Windows"])
    if os_name == "macOS" and ua_profile.browser == "Safari":
        vendor, renderer = ("Apple Inc.", "Apple GPU")
    else:
        vendor, renderer = rng.choice(webgl_pool)

    span_h = rng.choice((24, 25, 26))
    return sw, sh, sw, max(100, sh - bar), cd, dpr, hw_conc, dev_mem, vendor, renderer, span_h


class FingerprintEngine:
    """Thread-safe generator maintaining non-repeating fingerprint uniqueness."""

    def __init__(self, max_tracked_unique: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._max_tracked = max(1, int(max_tracked_unique))
        self._ua_pool = UserAgentPool(max_tracked_unique=self._max_tracked)
        self._seen: Set[Tuple[Any, ...]] = set()
        self._order: Deque[Tuple[Any, ...]] = deque()

    def _build_candidate(
        self,
        *,
        device: str,
        browsers: Optional[Iterable[str]],
        os_families: Optional[Iterable[str]],
        country: Optional[str],
        timezone_name: Optional[str],
        seed_key: Optional[str],
        unique: bool,
    ) -> BrowserFingerprint:
        rng, is_deterministic = _rng_from_seed(seed_key)
        ua_prof = self._ua_pool.sample(
            device=device,
            browsers=browsers,
            os_families=os_families,
            seed_key=seed_key,
            unique=unique and not is_deterministic,
        )
        cc, locale, accept_lang, tz, gmt = _resolve_geo_fields(
            country, timezone_name, ua_prof.browser, rng
        )
        sw, sh, aw, ah, cd, dpr, hw_c, d_mem, w_vend, w_rend, span_h = _pick_hardware(ua_prof, rng)
        raw_id = f"{ua_prof.user_agent}|{ua_prof.sec_ch_ua}|{sw}x{sh}|{accept_lang}|{tz}|{w_rend}|{hw_c}"
        fp_id = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:16]
        return BrowserFingerprint(
            ua_profile=ua_prof,
            country=cc,
            locale=locale,
            accept_language=accept_lang,
            timezone=tz,
            gmt_offset=gmt,
            screen_width=sw,
            screen_height=sh,
            avail_width=aw,
            avail_height=ah,
            color_depth=cd,
            device_pixel_ratio=dpr,
            hardware_concurrency=hw_c,
            device_memory=d_mem,
            webgl_vendor=w_vend,
            webgl_renderer=w_rend,
            span_height=span_h,
            fingerprint_id=fp_id,
        )

    def generate(
        self,
        config: Optional[FingerprintConfig] = None,
        *,
        seed_key: Optional[str] = None,
        country: Optional[str] = None,
        timezone_name: Optional[str] = None,
        device: Optional[str] = None,
        browsers: Optional[Iterable[str]] = None,
        os_families: Optional[Iterable[str]] = None,
        unique: Optional[bool] = None,
    ) -> BrowserFingerprint:
        cfg = config or FingerprintConfig()
        eff_device = device if device is not None else cfg.device
        eff_browsers = browsers if browsers is not None else cfg.browsers
        eff_os = os_families if os_families is not None else cfg.os_families
        eff_country = country if country is not None else cfg.country
        eff_tz = timezone_name if timezone_name is not None else cfg.timezone
        eff_unique = cfg.unique if unique is None else bool(unique)

        if seed_key is not None and seed_key != "":
            return self._build_candidate(
                device=eff_device,
                browsers=eff_browsers,
                os_families=eff_os,
                country=eff_country,
                timezone_name=eff_tz,
                seed_key=seed_key,
                unique=False,
            )

        if not eff_unique:
            return self._build_candidate(
                device=eff_device,
                browsers=eff_browsers,
                os_families=eff_os,
                country=eff_country,
                timezone_name=eff_tz,
                seed_key=None,
                unique=False,
            )

        last_fp: Optional[BrowserFingerprint] = None
        for _ in range(64):
            cand = self._build_candidate(
                device=eff_device,
                browsers=eff_browsers,
                os_families=eff_os,
                country=eff_country,
                timezone_name=eff_tz,
                seed_key=None,
                unique=False,
            )
            last_fp = cand
            sig = (
                cand.user_agent,
                cand.sec_ch_ua,
                cand.screen_width,
                cand.screen_height,
                cand.accept_language,
                cand.webgl_renderer,
            )
            with self._lock:
                if sig not in self._seen:
                    self._seen.add(sig)
                    self._order.append(sig)
                    if len(self._order) > self._max_tracked:
                        oldest = self._order.popleft()
                        self._seen.discard(oldest)
                    return cand
        return last_fp  # type: ignore[return-value]


_DEFAULT_FINGERPRINT_ENGINE = FingerprintEngine()


def generate_fingerprint(
    config: Optional[FingerprintConfig] = None,
    *,
    seed_key: Optional[str] = None,
    country: Optional[str] = None,
    timezone: Optional[str] = None,
    device: Optional[str] = None,
    browsers: Optional[Iterable[str]] = None,
    os_families: Optional[Iterable[str]] = None,
    unique: Optional[bool] = None,
) -> BrowserFingerprint:
    """Generate a coherent BrowserFingerprint using the default thread-safe engine."""
    return _DEFAULT_FINGERPRINT_ENGINE.generate(
        config=config,
        seed_key=seed_key,
        country=country,
        timezone_name=timezone,
        device=device,
        browsers=browsers,
        os_families=os_families,
        unique=unique,
    )


def generate_stealth_fingerprint(
    tz_name: Optional[str] = None,
    tz_gmt: Optional[str] = None,
    seed_key: Optional[str] = None,
    device: str = "desktop",
) -> Dict[str, Any]:
    """Legacy dictionary-style wrapper returning a full fingerprint dict."""
    _ = tz_gmt  # GMT is computed live from tz_name when provided
    return generate_fingerprint(
        seed_key=seed_key,
        timezone=tz_name,
        device=device,
    ).to_dict()
