"""
Coherent User-Agent & TLS-profile catalog.

Every UserAgentProfile strictly pairs its User-Agent, browser/OS platform,
Accept-Encoding, and Client Hints (sec-ch-ua*) with a verified curl_cffi
TLS/HTTP2 impersonation profile so wire handshakes never contradict HTTP headers.
"""

from __future__ import annotations

import hashlib
import random
import re
import threading
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

# Verified curl_cffi 0.16.0 impersonation profiles
_CHROME_DESKTOP_PROFILES: Tuple[Tuple[int, str, Tuple[int, int]], ...] = (
    (146, "chrome146", (7200, 7450)),
    (145, "chrome145", (7050, 7250)),
    (142, "chrome142", (6850, 7040)),
    (136, "chrome136", (6550, 6800)),
    (131, "chrome131", (6300, 6540)),
)

_EDGE_DESKTOP_PROFILES: Tuple[Tuple[int, str, Tuple[int, int]], ...] = (
    (146, "chrome146", (3200, 3450)),
    (145, "chrome145", (3050, 3250)),
    (142, "chrome142", (2850, 3050)),
)

_BRAVE_DESKTOP_PROFILES: Tuple[Tuple[int, str, Tuple[int, int]], ...] = (
    (146, "chrome146", (7200, 7450)),
    (145, "chrome145", (7050, 7250)),
    (142, "chrome142", (6850, 7040)),
    (136, "chrome136", (6550, 6800)),
)

# (safari_ver, mac_os_token, mac_platform_ver, tls_profile)
_SAFARI_DESKTOP_PROFILES: Tuple[Tuple[str, str, str, str], ...] = (
    ("18.4", "15_1", "15.1", "safari184"),
    ("18.0", "14_5", "14.5", "safari180"),
    ("17.0", "10_15_7", "14.2", "safari170"),
    ("26.0", "15_6", "15.6", "safari260"),
)

_FIREFOX_DESKTOP_PROFILES: Tuple[Tuple[int, str], ...] = (
    (147, "firefox147"),
    (144, "firefox144"),
    (135, "firefox135"),
    (133, "firefox133"),
)

_CHROME_ANDROID_PROFILES: Tuple[Tuple[int, str, Tuple[int, int]], ...] = (
    (131, "chrome131_android", (6778, 6790)),
)

_ANDROID_DEVICES: Tuple[Tuple[str, str], ...] = (
    ("15", "Pixel 9"),
    ("15", "Pixel 8 Pro"),
    ("14", "SM-S928B"),
    ("14", "SM-S918B"),
    ("14", "CPH2581"),
)

# (ios_ver_underscore, safari_ver, tls_profile, model)
_SAFARI_IOS_PROFILES: Tuple[Tuple[str, str, str, str], ...] = (
    ("18_4", "18.4", "safari184_ios", "iPhone"),
    ("18_0", "18.0", "safari180_ios", "iPhone"),
)

_GREASE_BY_BUCKET: Tuple[Tuple[str, str], ...] = (
    ('"Not:A-Brand"', "8"),
    ('"Not(A:Brand"', "99"),
    ('"Not-A.Brand"', "24"),
    ('"Not_A Brand"', "8"),
)

# Realistic desktop & mobile sampling weights
_DESKTOP_ARCHETYPES: Tuple[Tuple[str, int], ...] = (
    ("chrome_win", 38),
    ("edge_win", 18),
    ("chrome_mac", 14),
    ("safari_mac", 10),
    ("firefox_win", 8),
    ("brave_win", 6),
    ("chrome_linux", 4),
    ("firefox_mac", 2),
)

_MOBILE_ARCHETYPES: Tuple[Tuple[str, int], ...] = (
    ("chrome_android", 55),
    ("safari_ios", 45),
)

_ARCHETYPE_META: Dict[str, Tuple[str, str, str]] = {
    "chrome_win": ("chrome", "windows", "desktop"),
    "edge_win": ("edge", "windows", "desktop"),
    "brave_win": ("brave", "windows", "desktop"),
    "chrome_mac": ("chrome", "macos", "desktop"),
    "safari_mac": ("safari", "macos", "desktop"),
    "firefox_win": ("firefox", "windows", "desktop"),
    "firefox_mac": ("firefox", "macos", "desktop"),
    "chrome_linux": ("chrome", "linux", "desktop"),
    "chrome_android": ("chrome", "android", "mobile"),
    "safari_ios": ("safari", "ios", "mobile"),
}


@dataclass(frozen=True)
class UserAgentProfile:
    """Immutable, internally coherent browser User-Agent & TLS pairing."""

    user_agent: str
    browser: str  # Chrome | Edge | Brave | Safari | Firefox
    os: str  # Windows | macOS | Linux | Android | iOS
    device: str  # desktop | mobile
    major_version: str
    full_version: str
    tls_profile: str
    is_chromium: bool
    sec_ch_ua: Optional[str]
    sec_ch_ua_mobile: Optional[str]
    sec_ch_ua_platform: Optional[str]
    sec_ch_ua_platform_version: Optional[str]
    sec_ch_ua_full_version_list: Optional[str]
    sec_ch_ua_arch: Optional[str]
    sec_ch_ua_bitness: Optional[str]
    sec_ch_ua_model: Optional[str]
    platform_js: str
    accept_encoding: str

    def client_hint_headers(self, include_high_entropy: bool = False) -> Dict[str, str]:
        """Return Chromium Client Hint headers (empty dict for Safari/Firefox)."""
        if not self.is_chromium or not self.sec_ch_ua:
            return {}
        headers: Dict[str, str] = {
            "sec-ch-ua": self.sec_ch_ua,
            "sec-ch-ua-mobile": self.sec_ch_ua_mobile or "?0",
            "sec-ch-ua-platform": self.sec_ch_ua_platform or '"Windows"',
        }
        if include_high_entropy:
            if self.sec_ch_ua_platform_version:
                headers["sec-ch-ua-platform-version"] = self.sec_ch_ua_platform_version
            if self.sec_ch_ua_full_version_list:
                headers["sec-ch-ua-full-version-list"] = self.sec_ch_ua_full_version_list
            if self.sec_ch_ua_arch:
                headers["sec-ch-ua-arch"] = self.sec_ch_ua_arch
            if self.sec_ch_ua_bitness:
                headers["sec-ch-ua-bitness"] = self.sec_ch_ua_bitness
            if self.sec_ch_ua_model is not None:
                headers["sec-ch-ua-model"] = self.sec_ch_ua_model
        return headers


def _build_chromium_ch(
    rng: random.Random,
    *,
    brand_name: str,
    major: int,
    full_version: str,
    os_name: str,
    is_mobile: bool,
    platform_version: str,
    arch: str,
    model: str = "",
) -> Tuple[str, str, str, str, str, str, str, str]:
    grease_brand, grease_ver = rng.choice(_GREASE_BY_BUCKET)
    grease_full = f"{grease_ver}.0.0.0"

    entries_low = [
        f'{grease_brand};v="{grease_ver}"',
        f'"Chromium";v="{major}"',
        f'"{brand_name}";v="{major}"',
    ]
    entries_high = [
        f'{grease_brand};v="{grease_full}"',
        f'"Chromium";v="{full_version}"',
        f'"{brand_name}";v="{full_version}"',
    ]
    return (
        ", ".join(entries_low),
        "?1" if is_mobile else "?0",
        f'"{os_name}"',
        f'"{platform_version}"',
        ", ".join(entries_high),
        f'"{arch}"',
        '"64"',
        f'"{model}"',
    )


def _sample_from_archetype(archetype: str, rng: random.Random) -> UserAgentProfile:
    if archetype == "chrome_win":
        major, tls_prof, (b_lo, b_hi) = rng.choice(_CHROME_DESKTOP_PROFILES)
        patch = f"{major}.0.{rng.randint(b_lo, b_hi)}.{rng.randint(10, 199)}"
        ua = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{patch} Safari/537.36"
        )
        ch = _build_chromium_ch(
            rng,
            brand_name="Google Chrome",
            major=major,
            full_version=patch,
            os_name="Windows",
            is_mobile=False,
            platform_version=rng.choice(("15.0.0", "10.0.0")),
            arch="x86",
        )
        return UserAgentProfile(
            user_agent=ua,
            browser="Chrome",
            os="Windows",
            device="desktop",
            major_version=str(major),
            full_version=patch,
            tls_profile=tls_prof,
            is_chromium=True,
            sec_ch_ua=ch[0],
            sec_ch_ua_mobile=ch[1],
            sec_ch_ua_platform=ch[2],
            sec_ch_ua_platform_version=ch[3],
            sec_ch_ua_full_version_list=ch[4],
            sec_ch_ua_arch=ch[5],
            sec_ch_ua_bitness=ch[6],
            sec_ch_ua_model=ch[7],
            platform_js="Win32",
            accept_encoding="gzip, deflate, br, zstd",
        )

    if archetype == "edge_win":
        major, tls_prof, (b_lo, b_hi) = rng.choice(_EDGE_DESKTOP_PROFILES)
        edg_ver = f"{major}.0.{rng.randint(b_lo, b_hi)}.{rng.randint(10, 140)}"
        ua = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36 Edg/{edg_ver}"
        )
        ch = _build_chromium_ch(
            rng,
            brand_name="Microsoft Edge",
            major=major,
            full_version=edg_ver,
            os_name="Windows",
            is_mobile=False,
            platform_version=rng.choice(("15.0.0", "10.0.0")),
            arch="x86",
        )
        return UserAgentProfile(
            user_agent=ua,
            browser="Edge",
            os="Windows",
            device="desktop",
            major_version=str(major),
            full_version=edg_ver,
            tls_profile=tls_prof,
            is_chromium=True,
            sec_ch_ua=ch[0],
            sec_ch_ua_mobile=ch[1],
            sec_ch_ua_platform=ch[2],
            sec_ch_ua_platform_version=ch[3],
            sec_ch_ua_full_version_list=ch[4],
            sec_ch_ua_arch=ch[5],
            sec_ch_ua_bitness=ch[6],
            sec_ch_ua_model=ch[7],
            platform_js="Win32",
            accept_encoding="gzip, deflate, br, zstd",
        )

    if archetype == "brave_win":
        major, tls_prof, (b_lo, b_hi) = rng.choice(_BRAVE_DESKTOP_PROFILES)
        patch = f"{major}.0.{rng.randint(b_lo, b_hi)}.{rng.randint(10, 199)}"
        ua = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{patch} Safari/537.36"
        )
        ch = _build_chromium_ch(
            rng,
            brand_name="Brave",
            major=major,
            full_version=patch,
            os_name="Windows",
            is_mobile=False,
            platform_version=rng.choice(("15.0.0", "10.0.0")),
            arch="x86",
        )
        return UserAgentProfile(
            user_agent=ua,
            browser="Brave",
            os="Windows",
            device="desktop",
            major_version=str(major),
            full_version=patch,
            tls_profile=tls_prof,
            is_chromium=True,
            sec_ch_ua=ch[0],
            sec_ch_ua_mobile=ch[1],
            sec_ch_ua_platform=ch[2],
            sec_ch_ua_platform_version=ch[3],
            sec_ch_ua_full_version_list=ch[4],
            sec_ch_ua_arch=ch[5],
            sec_ch_ua_bitness=ch[6],
            sec_ch_ua_model=ch[7],
            platform_js="Win32",
            accept_encoding="gzip, deflate, br, zstd",
        )

    if archetype == "chrome_mac":
        major, tls_prof, (b_lo, b_hi) = rng.choice(_CHROME_DESKTOP_PROFILES)
        patch = f"{major}.0.{rng.randint(b_lo, b_hi)}.{rng.randint(10, 199)}"
        ua = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{patch} Safari/537.36"
        )
        ch = _build_chromium_ch(
            rng,
            brand_name="Google Chrome",
            major=major,
            full_version=patch,
            os_name="macOS",
            is_mobile=False,
            platform_version=rng.choice(("14.6.1", "15.1.0", "15.3.1")),
            arch="arm",
        )
        return UserAgentProfile(
            user_agent=ua,
            browser="Chrome",
            os="macOS",
            device="desktop",
            major_version=str(major),
            full_version=patch,
            tls_profile=tls_prof,
            is_chromium=True,
            sec_ch_ua=ch[0],
            sec_ch_ua_mobile=ch[1],
            sec_ch_ua_platform=ch[2],
            sec_ch_ua_platform_version=ch[3],
            sec_ch_ua_full_version_list=ch[4],
            sec_ch_ua_arch=ch[5],
            sec_ch_ua_bitness=ch[6],
            sec_ch_ua_model=ch[7],
            platform_js="MacIntel",
            accept_encoding="gzip, deflate, br, zstd",
        )

    if archetype == "chrome_linux":
        major, tls_prof, (b_lo, b_hi) = rng.choice(_CHROME_DESKTOP_PROFILES)
        patch = f"{major}.0.{rng.randint(b_lo, b_hi)}.{rng.randint(10, 199)}"
        ua = (
            "Mozilla/5.0 (X11; Linux x86_64) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{patch} Safari/537.36"
        )
        ch = _build_chromium_ch(
            rng,
            brand_name="Google Chrome",
            major=major,
            full_version=patch,
            os_name="Linux",
            is_mobile=False,
            platform_version="6.8.0",
            arch="x86",
        )
        return UserAgentProfile(
            user_agent=ua,
            browser="Chrome",
            os="Linux",
            device="desktop",
            major_version=str(major),
            full_version=patch,
            tls_profile=tls_prof,
            is_chromium=True,
            sec_ch_ua=ch[0],
            sec_ch_ua_mobile=ch[1],
            sec_ch_ua_platform=ch[2],
            sec_ch_ua_platform_version=ch[3],
            sec_ch_ua_full_version_list=ch[4],
            sec_ch_ua_arch=ch[5],
            sec_ch_ua_bitness=ch[6],
            sec_ch_ua_model=ch[7],
            platform_js="Linux x86_64",
            accept_encoding="gzip, deflate, br, zstd",
        )

    if archetype == "safari_mac":
        ver, os_tok, _plat_ver, tls_prof = rng.choice(_SAFARI_DESKTOP_PROFILES)
        ua = (
            f"Mozilla/5.0 (Macintosh; Intel Mac OS X {os_tok}) "
            f"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{ver} Safari/605.1.15"
        )
        return UserAgentProfile(
            user_agent=ua,
            browser="Safari",
            os="macOS",
            device="desktop",
            major_version=ver.split(".")[0],
            full_version=ver,
            tls_profile=tls_prof,
            is_chromium=False,
            sec_ch_ua=None,
            sec_ch_ua_mobile=None,
            sec_ch_ua_platform=None,
            sec_ch_ua_platform_version=None,
            sec_ch_ua_full_version_list=None,
            sec_ch_ua_arch=None,
            sec_ch_ua_bitness=None,
            sec_ch_ua_model=None,
            platform_js="MacIntel",
            accept_encoding="gzip, deflate, br",
        )

    if archetype in ("firefox_win", "firefox_mac"):
        major, tls_prof = rng.choice(_FIREFOX_DESKTOP_PROFILES)
        if archetype == "firefox_win":
            os_name = "Windows"
            os_part = "Windows NT 10.0; Win64; x64"
            plat_js = "Win32"
        else:
            os_name = "macOS"
            os_part = "Macintosh; Intel Mac OS X 14.5"
            plat_js = "MacIntel"
        ua = f"Mozilla/5.0 ({os_part}; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        return UserAgentProfile(
            user_agent=ua,
            browser="Firefox",
            os=os_name,
            device="desktop",
            major_version=str(major),
            full_version=f"{major}.0",
            tls_profile=tls_prof,
            is_chromium=False,
            sec_ch_ua=None,
            sec_ch_ua_mobile=None,
            sec_ch_ua_platform=None,
            sec_ch_ua_platform_version=None,
            sec_ch_ua_full_version_list=None,
            sec_ch_ua_arch=None,
            sec_ch_ua_bitness=None,
            sec_ch_ua_model=None,
            platform_js=plat_js,
            accept_encoding="gzip, deflate, br, zstd",
        )

    if archetype == "chrome_android":
        major, tls_prof, (b_lo, b_hi) = rng.choice(_CHROME_ANDROID_PROFILES)
        and_ver, model = rng.choice(_ANDROID_DEVICES)
        patch = f"{major}.0.{rng.randint(b_lo, b_hi)}.{rng.randint(10, 199)}"
        ua = (
            f"Mozilla/5.0 (Linux; Android {and_ver}; {model}) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{patch} Mobile Safari/537.36"
        )
        ch = _build_chromium_ch(
            rng,
            brand_name="Google Chrome",
            major=major,
            full_version=patch,
            os_name="Android",
            is_mobile=True,
            platform_version=f"{and_ver}.0.0",
            arch="",
            model=model,
        )
        return UserAgentProfile(
            user_agent=ua,
            browser="Chrome",
            os="Android",
            device="mobile",
            major_version=str(major),
            full_version=patch,
            tls_profile=tls_prof,
            is_chromium=True,
            sec_ch_ua=ch[0],
            sec_ch_ua_mobile=ch[1],
            sec_ch_ua_platform=ch[2],
            sec_ch_ua_platform_version=ch[3],
            sec_ch_ua_full_version_list=ch[4],
            sec_ch_ua_arch=None,
            sec_ch_ua_bitness=None,
            sec_ch_ua_model=ch[7],
            platform_js="Linux armv8l",
            accept_encoding="gzip, deflate, br, zstd",
        )

    # safari_ios
    ios_tok, saf_ver, tls_prof, model = rng.choice(_SAFARI_IOS_PROFILES)
    ua = (
        f"Mozilla/5.0 ({model}; CPU iPhone OS {ios_tok} like Mac OS X) "
        f"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{saf_ver} Mobile/15E148 Safari/604.1"
    )
    return UserAgentProfile(
        user_agent=ua,
        browser="Safari",
        os="iOS",
        device="mobile",
        major_version=saf_ver.split(".")[0],
        full_version=saf_ver,
        tls_profile=tls_prof,
        is_chromium=False,
        sec_ch_ua=None,
        sec_ch_ua_mobile=None,
        sec_ch_ua_platform=None,
        sec_ch_ua_platform_version=None,
        sec_ch_ua_full_version_list=None,
        sec_ch_ua_arch=None,
        sec_ch_ua_bitness=None,
        sec_ch_ua_model=None,
        platform_js="iPhone",
        accept_encoding="gzip, deflate, br",
    )


def _seeded_rng(seed_key: Optional[str]) -> Tuple[random.Random, bool]:
    if seed_key is None or seed_key == "":
        return random.SystemRandom(), False  # type: ignore[return-value]
    digest = hashlib.sha256(seed_key.encode("utf-8")).digest()
    seed_int = int.from_bytes(digest[:8], "big")
    return random.Random(seed_int), True


class UserAgentPool:
    """Thread-safe, filterable, TLS-locked User-Agent generator."""

    def __init__(self, max_tracked_unique: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._max_tracked = max(1, int(max_tracked_unique))
        self._seen: Set[Tuple[str, Optional[str]]] = set()
        self._order: Deque[Tuple[str, Optional[str]]] = deque()

    def _eligible_archetypes(
        self,
        *,
        device: str = "desktop",
        browsers: Optional[Iterable[str]] = None,
        os_families: Optional[Iterable[str]] = None,
    ) -> List[Tuple[str, int]]:
        dev = (device or "desktop").strip().lower()
        b_filter = {b.strip().lower() for b in browsers} if browsers else None
        o_filter = {o.strip().lower() for o in os_families} if os_families else None

        pool: Tuple[Tuple[str, int], ...]
        if dev == "desktop":
            pool = _DESKTOP_ARCHETYPES
        elif dev == "mobile":
            pool = _MOBILE_ARCHETYPES
        elif dev == "any":
            pool = _DESKTOP_ARCHETYPES + _MOBILE_ARCHETYPES
        else:
            raise ValueError(f"Unsupported device filter: {device!r}")

        matched: List[Tuple[str, int]] = []
        for arch, weight in pool:
            b_name, o_name, _d = _ARCHETYPE_META[arch]
            if b_filter and b_name not in b_filter:
                continue
            if o_filter and o_name not in o_filter:
                continue
            matched.append((arch, weight))

        if not matched:
            raise ValueError(
                f"No UserAgent archetypes match device={device!r}, browsers={browsers!r}, os_families={os_families!r}"
            )
        return matched

    def sample(
        self,
        *,
        device: str = "desktop",
        browsers: Optional[Iterable[str]] = None,
        os_families: Optional[Iterable[str]] = None,
        seed_key: Optional[str] = None,
        unique: bool = True,
    ) -> UserAgentProfile:
        """Pick a coherent UserAgentProfile matching optional device/browser/OS filters."""
        archetypes = self._eligible_archetypes(device=device, browsers=browsers, os_families=os_families)
        names = [a for a, _ in archetypes]
        weights = [w for _, w in archetypes]

        rng, is_deterministic = _seeded_rng(seed_key)
        if is_deterministic or not unique:
            arch = rng.choices(names, weights=weights, k=1)[0]
            return _sample_from_archetype(arch, rng)

        last_candidate: Optional[UserAgentProfile] = None
        for _ in range(48):
            arch = rng.choices(names, weights=weights, k=1)[0]
            candidate = _sample_from_archetype(arch, rng)
            last_candidate = candidate
            key = (candidate.user_agent, candidate.sec_ch_ua)
            with self._lock:
                if key not in self._seen:
                    self._seen.add(key)
                    self._order.append(key)
                    if len(self._order) > self._max_tracked:
                        evicted = self._order.popleft()
                        self._seen.discard(evicted)
                    return candidate
        return last_candidate  # type: ignore[return-value]


_DEFAULT_UA_POOL = UserAgentPool()


def get_ua_profile(
    *,
    device: str = "desktop",
    browsers: Optional[Iterable[str]] = None,
    os_families: Optional[Iterable[str]] = None,
    seed_key: Optional[str] = None,
    unique: bool = True,
) -> UserAgentProfile:
    """Sample a full UserAgentProfile from the shared default pool."""
    return _DEFAULT_UA_POOL.sample(
        device=device,
        browsers=browsers,
        os_families=os_families,
        seed_key=seed_key,
        unique=unique,
    )


def get_user_agent(
    *,
    device: str = "desktop",
    browsers: Optional[Iterable[str]] = None,
    os_families: Optional[Iterable[str]] = None,
    seed_key: Optional[str] = None,
    unique: bool = True,
) -> str:
    """Return only a realistic User-Agent string matching the given constraints."""
    return get_ua_profile(
        device=device,
        browsers=browsers,
        os_families=os_families,
        seed_key=seed_key,
        unique=unique,
    ).user_agent


def parse_ua_summary(user_agent: str) -> Dict[str, Any]:
    """Extract browser, version, OS, and device class from an arbitrary User-Agent string."""
    ua = user_agent or ""
    device = "mobile" if ("Mobile" in ua or "Android" in ua or "iPhone" in ua) else "desktop"

    if "Android" in ua:
        os_name = "Android"
    elif "iPhone" in ua or "iPad" in ua or "CPU OS" in ua:
        os_name = "iOS"
    elif "Windows" in ua:
        os_name = "Windows"
    elif "Macintosh" in ua or "Mac OS X" in ua:
        os_name = "macOS"
    elif "Linux" in ua:
        os_name = "Linux"
    else:
        os_name = "Unknown"

    browser = "Unknown"
    major = ""
    if m := re.search(r"Edg(?:A|iOS)?/(\d+)", ua):
        browser, major = "Edge", m.group(1)
    elif m := re.search(r"Firefox/(\d+)", ua):
        browser, major = "Firefox", m.group(1)
    elif m := re.search(r"Chrome/(\d+)", ua):
        browser, major = "Chrome", m.group(1)
    elif "Safari/" in ua and (m := re.search(r"Version/(\d+(?:\.\d+)?)", ua)):
        browser, major = "Safari", m.group(1)

    return {"browser": browser, "major_version": major, "os": os_name, "device": device}
