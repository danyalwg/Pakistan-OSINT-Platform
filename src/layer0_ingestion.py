from __future__ import annotations



# =============================================================================
# MERGED FROM tor_client.py
# =============================================================================

import os
import socket
import subprocess
import time
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

import requests

try:
    from stem.process import launch_tor_with_config  # type: ignore
    HAS_STEM = True
except Exception:
    launch_tor_with_config = None  # type: ignore
    HAS_STEM = False


# -----------------------
# Helpers
# -----------------------
def _can_connect(host: str, port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _find_free_port(host: str = "127.0.0.1") -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((host, 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _default_tor_exe_candidates(app_base_dir: Optional[str] = None) -> list[str]:
    """
    Try common locations without relying on GUI:
    - env TOR_EXE
    - ./data/tor/tor.exe, ./data/tor.exe relative to app_base_dir or cwd
    """
    cands: list[str] = []
    env = os.environ.get("TOR_EXE", "").strip()
    if env:
        cands.append(env)

    roots = []
    if app_base_dir:
        roots.append(app_base_dir)
    roots.append(os.getcwd())

    for root in roots:
        cands.append(os.path.join(root, "data", "tor", "tor.exe"))
        cands.append(os.path.join(root, "data", "tor.exe"))
        cands.append(os.path.join(root, "tor.exe"))

    out: list[str] = []
    seen = set()
    for p in cands:
        p2 = os.path.normpath(p)
        if p2 not in seen:
            seen.add(p2)
            out.append(p2)
    return out


def _resolve_tor_exe(app_base_dir: Optional[str]) -> Optional[str]:
    for p in _default_tor_exe_candidates(app_base_dir):
        if p and os.path.isfile(p):
            return p
    return None


def _default_headers() -> dict[str, str]:
    return {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/122.0.0.0 Safari/537.36"
        )
    }


# -----------------------
# Data structures
# -----------------------
@dataclass
class TorConfig:
    enabled: bool = True
    socks_proxy: str = "socks5h://127.0.0.1:9050"
    socks_port: int = 9050

    start_tor: bool = False
    tor_exe: Optional[str] = None
    data_dir: Optional[str] = None


class TorManager:
    def __init__(self, cfg: TorConfig) -> None:
        self.cfg = cfg
        self._proc = None

    def start(self) -> None:
        if not self.cfg.start_tor:
            return

        if not self.cfg.tor_exe:
            raise RuntimeError("Tor auto-start requested but tor_exe is not set.")
        if not os.path.isfile(self.cfg.tor_exe):
            raise RuntimeError(f"tor.exe not found at: {self.cfg.tor_exe}")

        data_dir = self.cfg.data_dir or os.path.join(os.getcwd(), "tor_data")
        os.makedirs(data_dir, exist_ok=True)

        if HAS_STEM and launch_tor_with_config is not None:
            self._proc = launch_tor_with_config(
                config={
                    "SocksPort": str(self.cfg.socks_port),
                    "DataDirectory": data_dir,
                    "Log": "notice stdout",
                },
                tor_cmd=self.cfg.tor_exe,
                init_msg_handler=lambda line: None,
            )
            return

        torrc_path = os.path.join(data_dir, "torrc")
        with open(torrc_path, "w", encoding="utf-8") as f:
            f.write(f"SocksPort {self.cfg.socks_port}\n")
            f.write(f"DataDirectory {data_dir}\n")
            f.write("Log notice stdout\n")

        self._proc = subprocess.Popen(
            [self.cfg.tor_exe, "-f", torrc_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="ignore",
        )

        deadline = time.time() + 60
        if self._proc.stdout:
            while time.time() < deadline:
                line = self._proc.stdout.readline()
                if not line:
                    time.sleep(0.2)
                    continue
                if "Bootstrapped 100%" in line:
                    return

        raise RuntimeError("Tor started but did not bootstrap in time.")

    def stop(self) -> None:
        if not self.cfg.start_tor:
            return
        if self._proc is None:
            return
        try:
            self._proc.terminate()
        except Exception:
            pass


class DirectHTTPClient:
    """
    Plain direct internet session.
    """
    def __init__(self) -> None:
        self.session = requests.Session()
        self.session.headers.update(_default_headers())

    def start(self) -> "DirectHTTPClient":
        return self

    def close(self) -> None:
        try:
            self.session.close()
        except Exception:
            pass


class TorHTTPClient:
    """
    Tor-proxied session.
    """
    def __init__(self, cfg: TorConfig) -> None:
        self.cfg = cfg
        self.tor_mgr = TorManager(cfg)
        self.session = requests.Session()
        self.session.headers.update(_default_headers())

        if self.cfg.enabled:
            self.session.proxies.update({
                "http": self.cfg.socks_proxy,
                "https": self.cfg.socks_proxy,
            })

    def start(self) -> "TorHTTPClient":
        if self.cfg.enabled and self.cfg.start_tor:
            self.tor_mgr.start()
        return self

    def close(self) -> None:
        try:
            self.session.close()
        finally:
            self.tor_mgr.stop()


class HybridHTTPClient:
    """
    Direct-first client with lazy Tor fallback support.

    Usage pattern:
      client = get_hybrid_http_client(...)
      direct_session = client.direct_session
      tor_session = client.get_tor_session()  # starts Tor only if needed
    """
    def __init__(
        self,
        app_base_dir: Optional[str] = None,
        prefer_ports: Tuple[int, int] = (9050, 9150),
        tor_data_dir: Optional[str] = None,
    ) -> None:
        self.app_base_dir = app_base_dir
        self.prefer_ports = prefer_ports
        self.tor_data_dir = tor_data_dir

        self.direct_client = DirectHTTPClient().start()
        self.direct_session = self.direct_client.session

        self._tor_client: Optional[TorHTTPClient] = None

    def get_tor_session(self) -> requests.Session:
        """
        Create or reuse a Tor-backed session lazily.
        """
        if self._tor_client is None:
            self._tor_client = get_managed_tor_session(
                app_base_dir=self.app_base_dir,
                prefer_ports=self.prefer_ports,
                tor_data_dir=self.tor_data_dir,
            )
        return self._tor_client.session

    def has_tor_session(self) -> bool:
        return self._tor_client is not None

    def close(self) -> None:
        try:
            self.direct_client.close()
        finally:
            if self._tor_client is not None:
                self._tor_client.close()
                self._tor_client = None


# -----------------------
# Session factories
# -----------------------
def get_direct_session() -> DirectHTTPClient:
    """
    Returns a plain direct-internet client.
    """
    return DirectHTTPClient().start()


def get_managed_tor_session(
    app_base_dir: Optional[str] = None,
    prefer_ports: Tuple[int, int] = (9050, 9150),
    tor_data_dir: Optional[str] = None,
) -> TorHTTPClient:
    """
    Returns a Tor-proxied session.
    - If Tor already running on preferred ports -> use it
    - Else -> start tor.exe on a suitable port
    """
    host = "127.0.0.1"

    # 1) If Tor already running, use it
    for p in prefer_ports:
        if _can_connect(host, p):
            proxy = f"socks5h://{host}:{p}"
            cfg = TorConfig(
                enabled=True,
                socks_proxy=proxy,
                socks_port=p,
                start_tor=False,
                tor_exe=None,
                data_dir=tor_data_dir,
            )
            return TorHTTPClient(cfg).start()

    # 2) Need to start Tor
    tor_exe = _resolve_tor_exe(app_base_dir)
    if not tor_exe:
        raise RuntimeError(
            "Tor is not running and tor.exe could not be found. "
            "Set TOR_EXE env var or place tor.exe in ./data/tor/tor.exe "
            "(or ./data/tor.exe)."
        )

    # Try preferred ports first
    for p in prefer_ports:
        try:
            proxy = f"socks5h://127.0.0.1:{p}"
            cfg = TorConfig(
                enabled=True,
                socks_proxy=proxy,
                socks_port=p,
                start_tor=True,
                tor_exe=tor_exe,
                data_dir=tor_data_dir,
            )
            client = TorHTTPClient(cfg).start()
            if _can_connect("127.0.0.1", p, timeout=0.8):
                return client
            client.close()
        except Exception:
            continue

    # Fallback: random free port
    p = _find_free_port("127.0.0.1")
    proxy = f"socks5h://127.0.0.1:{p}"
    cfg = TorConfig(
        enabled=True,
        socks_proxy=proxy,
        socks_port=p,
        start_tor=True,
        tor_exe=tor_exe,
        data_dir=tor_data_dir,
    )
    client = TorHTTPClient(cfg).start()
    if not _can_connect("127.0.0.1", p, timeout=0.8):
        client.close()
        raise RuntimeError("Tor failed to start (no SOCKS listener detected).")
    return client


def get_hybrid_http_client(
    app_base_dir: Optional[str] = None,
    prefer_ports: Tuple[int, int] = (9050, 9150),
    tor_data_dir: Optional[str] = None,
) -> HybridHTTPClient:
    """
    Returns a direct-first client that can lazily create a Tor session later.
    """
    return HybridHTTPClient(
        app_base_dir=app_base_dir,
        prefer_ports=prefer_ports,
        tor_data_dir=tor_data_dir,
    )



# =============================================================================
# MERGED FROM fetcher.py
# =============================================================================

import hashlib
import random
import re
import time
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Dict, List, Optional, Set, Tuple, Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .core import normalize_source_metadata
from .models import Article, Source


# -----------------------
# Config / heuristics
# -----------------------
RETRIES = 3
TIMEOUT = 30
BACKOFF_BASE = 1.7
MAX_FETCH_BYTES = 3_000_000

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
]

BAD_URL_PARTS = [
    "/tag/", "/tags/", "/topics/", "/topic/", "/category/", "/categories/",
    "/author/", "/authors/",
    "/privacy", "/terms", "/contact", "/about",
    "/login", "/signin", "/signup", "/register",
    "/epaper", "/e-paper",
    "javascript:", "mailto:",
]

ARTICLE_URL_RE = re.compile(
    r"("
    r"/\d{4}/\d{2}/\d{2}/"
    r"|/news/|/article|/story|/stories"
    r"|/latest/|/detail/|/content/|/post/|/posts/"
    r"|/world/|/pakistan/|/international/|/business/|/politics/|/sports/|/entertainment/"
    r"|/amp/|/amp$"
    r"|/(?:\d{5,})(?:[-/]|$)"
    r")",
    re.I,
)

LOOSE_ARTICLE_SIGNAL_RE = re.compile(
    r"([a-z0-9]{8,}-[a-z0-9-]{6,}|/(\d{5,})(-|/|$))",
    re.I,
)


# -----------------------
# Fetch modes
# -----------------------
FETCH_MODE_ANY = "ANY"
FETCH_MODE_LATEST_N = "LATEST_N"
FETCH_MODE_ON_DATE = "ON_DATE"
FETCH_MODE_DATE_RANGE = "DATE_RANGE"


# -----------------------
# Optional: better WAF bypass
# -----------------------
try:
    from curl_cffi import requests as curl_requests  # type: ignore
    HAS_CURL_CFFI = True
except Exception:
    curl_requests = None  # type: ignore
    HAS_CURL_CFFI = False


# -----------------------
# Utilities
# -----------------------
def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_slug(s: str) -> str:
    s = (s or "").strip().lower()
    s = re.sub(r"[^a-z0-9]+", "_", s)
    s = re.sub(r"_+", "_", s).strip("_")
    return s[:80] if s else "source"


def normalize_url(u: str) -> str:
    u = (u or "").strip()
    u = u.split("#", 1)[0]
    return u


def _same_domain(base: str, link: str) -> bool:
    try:
        b = urlparse(base)
        l = urlparse(link)
        if not l.netloc:
            return True
        return (b.netloc or "").lower() == (l.netloc or "").lower()
    except Exception:
        return False


def is_probably_article_url(
    u: str,
    *,
    base_url: Optional[str] = None,
    allow_unknown: bool = False,
) -> bool:
    u = normalize_url(u)
    if not u.startswith("http"):
        return False

    ul = u.lower()

    if any(p in ul for p in BAD_URL_PARTS):
        return False
    if "/video/" in ul or "/videos/" in ul or "/watch/" in ul or "/player/" in ul:
        return False

    if ARTICLE_URL_RE.search(u):
        return True

    if not allow_unknown:
        return False

    if base_url and not _same_domain(base_url, u):
        return False

    try:
        p = urlparse(u).path or "/"
        if p.count("/") < 2:
            return False
        if not LOOSE_ARTICLE_SIGNAL_RE.search(p):
            return False
    except Exception:
        return False

    return True


def _article_id(source_slug: str, url: str, published_at: Optional[str]) -> str:
    h = hashlib.sha256()
    h.update((source_slug + "|" + url + "|" + (published_at or "")).encode("utf-8", errors="ignore"))
    return h.hexdigest()[:24]


def rand_headers(referer: Optional[str] = None) -> Dict[str, str]:
    h = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "identity",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
        "Connection": "keep-alive",
        "DNT": "1",
        "Upgrade-Insecure-Requests": "1",
    }
    if referer:
        h["Referer"] = referer
    return h


def _sniff_text(b: Optional[bytes], n: int = 220) -> str:
    if not b:
        return ""
    try:
        s = b[:n].decode("utf-8", errors="ignore")
    except Exception:
        return ""
    s = s.replace("\r", " ").replace("\n", " ").strip()
    s = re.sub(r"\s+", " ", s)
    return s[:n]


def _looks_like_html(b: Optional[bytes]) -> bool:
    s = (_sniff_text(b, 400) or "").lower()
    if not s:
        return False
    return (
        "<!doctype html" in s
        or "<html" in s
        or "<head" in s
        or "<body" in s
        or "just a moment" in s
        or "access denied" in s
        or "forbidden" in s
        or "attention required" in s
        or "captcha" in s
        or "cloudflare" in s
        or "verify you are human" in s
    )


def _looks_like_xml(b: Optional[bytes]) -> bool:
    s = (_sniff_text(b, 200) or "").lower()
    if not s:
        return False
    return (
        s.startswith("<?xml")
        or s.startswith("<rss")
        or s.startswith("<feed")
        or s.startswith("<urlset")
        or s.startswith("<sitemapindex")
    )


def _ctype_is_xmlish(ctype: str) -> bool:
    cl = (ctype or "").lower()
    return ("xml" in cl) or ("rss" in cl) or ("atom" in cl)


def _soup_from_markup(markup: Any, *, prefer_xml: bool = False) -> BeautifulSoup:
    parser = "xml" if prefer_xml else "lxml"
    if not prefer_xml and _looks_like_xml(markup):
        parser = "xml"
    return BeautifulSoup(markup, parser)


def _is_probable_block_response(status: Optional[int], content_type: str, data: Optional[bytes], sniff: str) -> bool:
    if status in (403, 429):
        return True

    text = (sniff or "").lower()
    if any(x in text for x in [
        "access denied",
        "attention required",
        "verify you are human",
        "captcha",
        "just a moment",
        "cloudflare",
        "forbidden",
    ]):
        return True

    if data and _looks_like_html(data):
        htmlish = (data[:6000].decode("utf-8", errors="ignore") if data else "").lower()
        if any(x in htmlish for x in [
            "access denied",
            "attention required",
            "verify you are human",
            "captcha",
            "just a moment",
            "cloudflare",
            "forbidden",
        ]):
            return True

    return False


# -----------------------
# Smart HTTP client
# -----------------------
@dataclass
class FetchResult:
    ok: bool
    status: Optional[int] = None
    error: Optional[str] = None
    content_type: str = ""
    insecure_tls_used: bool = False
    sniff: str = ""
    via: str = "direct"   # direct | tor | curl_cffi_direct | curl_cffi_tor
    used_tor: bool = False
    fallback_used: bool = False


class SmartHTTP:
    """
    Direct-first HTTP with optional lazy Tor fallback.

    Accepted constructor inputs:
    - plain requests.Session
    - HybridHTTPClient-like object with:
        - direct_session
        - get_tor_session()
    """

    def __init__(self, transport: Any) -> None:
        if hasattr(transport, "direct_session") and hasattr(transport, "get_tor_session"):
            self.direct_session = transport.direct_session
            self._hybrid = transport
        else:
            self.direct_session = transport
            self._hybrid = None

    def _tor_available(self) -> bool:
        return self._hybrid is not None

    def _get_tor_session(self) -> Optional[requests.Session]:
        if self._hybrid is None:
            return None
        try:
            return self._hybrid.get_tor_session()
        except Exception:
            return None

    def _curl_cffi_get(
        self,
        session: requests.Session,
        url: str,
        allow_redirects: bool,
        referer: Optional[str],
        via: str,
    ) -> Tuple[FetchResult, Optional[bytes], Dict[str, str]]:
        if not (HAS_CURL_CFFI and curl_requests is not None):
            return FetchResult(ok=False, error="curl_cffi not available", via=via, used_tor=("tor" in via)), None, {}

        hdrs = rand_headers(referer=referer)
        rr = curl_requests.get(
            url,
            headers=hdrs,
            timeout=TIMEOUT,
            allow_redirects=allow_redirects,
            impersonate="chrome",
            proxies=session.proxies if getattr(session, "proxies", None) else None,
        )
        ctype2 = (rr.headers.get("Content-Type") or "").strip()
        data2 = rr.content[:MAX_FETCH_BYTES]
        fr2 = FetchResult(
            ok=(200 <= rr.status_code < 400),
            status=rr.status_code,
            content_type=ctype2,
            sniff=_sniff_text(data2),
            via=via,
            used_tor=("tor" in via),
        )
        hdr2 = {k.lower(): v for k, v in rr.headers.items()}
        return fr2, data2, hdr2

    def _single_get(
        self,
        session: requests.Session,
        url: str,
        allow_redirects: bool,
        expect: str,
        *,
        via_label: str,
    ) -> Tuple[FetchResult, Optional[bytes], Dict[str, str]]:
        url = normalize_url(url)
        parsed = urlparse(url)
        host = parsed.hostname or ""
        referer = f"{parsed.scheme}://{host}/" if host else None

        last_err: Optional[str] = None
        insecure_used = False

        for attempt in range(1, RETRIES + 1):
            try:
                h = rand_headers(referer=referer)
                r = session.get(
                    url,
                    headers=h,
                    timeout=TIMEOUT,
                    allow_redirects=allow_redirects,
                    stream=True,
                )
                status = r.status_code
                ctype = (r.headers.get("Content-Type") or "").strip()

                if not (200 <= status < 400):
                    if status in (403, 429) and HAS_CURL_CFFI:
                        curl_via = "curl_cffi_tor" if "tor" in via_label else "curl_cffi_direct"
                        fr2, data2, hdr2 = self._curl_cffi_get(session, url, allow_redirects, referer, curl_via)
                        if fr2.ok and data2:
                            return fr2, data2, hdr2
                    last_err = f"HTTP {status}"
                    raise RuntimeError(last_err)

                if getattr(r, "raw", None) is not None:
                    try:
                        r.raw.decode_content = True  # type: ignore[attr-defined]
                    except Exception:
                        pass

                data = r.raw.read(MAX_FETCH_BYTES) if r.raw else r.content[:MAX_FETCH_BYTES]
                hdr = {k.lower(): v for k, v in r.headers.items()}
                sniff = _sniff_text(data)

                fr = FetchResult(
                    ok=True,
                    status=status,
                    content_type=ctype,
                    insecure_tls_used=insecure_used,
                    sniff=sniff,
                    via=via_label,
                    used_tor=("tor" in via_label),
                )

                if expect == "xml":
                    xmlish = _ctype_is_xmlish(ctype) or _looks_like_xml(data)
                    if (not xmlish) and _looks_like_html(data) and HAS_CURL_CFFI:
                        curl_via = "curl_cffi_tor" if "tor" in via_label else "curl_cffi_direct"
                        fr2, data2, hdr2 = self._curl_cffi_get(session, url, allow_redirects, referer, curl_via)
                        if fr2.ok and data2 and (_ctype_is_xmlish(fr2.content_type) or _looks_like_xml(data2)):
                            return fr2, data2, hdr2
                        return (
                            FetchResult(
                                ok=False,
                                status=status,
                                content_type=ctype,
                                error="Expected XML but received HTML/blocked page",
                                sniff=sniff,
                                via=via_label,
                                used_tor=("tor" in via_label),
                            ),
                            data,
                            hdr,
                        )

                return fr, data, hdr

            except requests.exceptions.SSLError as e:
                last_err = str(e)

                if HAS_CURL_CFFI:
                    try:
                        curl_via = "curl_cffi_tor" if "tor" in via_label else "curl_cffi_direct"
                        fr2, data2, hdr2 = self._curl_cffi_get(session, url, allow_redirects, referer, curl_via)
                        if fr2.ok and data2:
                            if expect != "xml" or _ctype_is_xmlish(fr2.content_type) or _looks_like_xml(data2):
                                return fr2, data2, hdr2
                    except Exception:
                        pass

                if not insecure_used:
                    try:
                        insecure_used = True
                        h = rand_headers(referer=referer)
                        r = session.get(
                            url,
                            headers=h,
                            timeout=TIMEOUT,
                            allow_redirects=allow_redirects,
                            verify=False,
                            stream=True,
                        )
                        status = r.status_code
                        ctype = (r.headers.get("Content-Type") or "").strip()

                        if getattr(r, "raw", None) is not None:
                            try:
                                r.raw.decode_content = True  # type: ignore[attr-defined]
                            except Exception:
                                pass

                        data = r.raw.read(MAX_FETCH_BYTES) if r.raw else r.content[:MAX_FETCH_BYTES]
                        hdr = {k.lower(): v for k, v in r.headers.items()}
                        sniff = _sniff_text(data)
                        return (
                            FetchResult(
                                ok=(200 <= status < 400),
                                status=status,
                                content_type=ctype,
                                insecure_tls_used=True,
                                sniff=sniff,
                                via=via_label,
                                used_tor=("tor" in via_label),
                            ),
                            data,
                            hdr,
                        )
                    except Exception as e2:
                        last_err = f"TLS verify failed then insecure failed: {e2}"

            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
                last_err = str(e)

                if HAS_CURL_CFFI and expect == "xml":
                    try:
                        curl_via = "curl_cffi_tor" if "tor" in via_label else "curl_cffi_direct"
                        fr2, data2, hdr2 = self._curl_cffi_get(session, url, allow_redirects, referer, curl_via)
                        if fr2.ok and data2 and (_ctype_is_xmlish(fr2.content_type) or _looks_like_xml(data2)):
                            return fr2, data2, hdr2
                    except Exception:
                        pass

            except Exception as e:
                last_err = str(e)

            time.sleep((BACKOFF_BASE ** attempt) + random.random() * 0.25)

        return (
            FetchResult(
                ok=False,
                error=last_err,
                insecure_tls_used=insecure_used,
                via=via_label,
                used_tor=("tor" in via_label),
            ),
            None,
            {},
        )

    def _should_fallback_to_tor(
        self,
        fr: FetchResult,
        data: Optional[bytes],
        expect: str,
    ) -> bool:
        if not self._tor_available():
            return False
        if fr.used_tor:
            return False

        if not fr.ok:
            err = (fr.error or "").lower()
            if any(x in err for x in [
                "timed out",
                "timeout",
                "connection",
                "403",
                "429",
                "expected xml but received html",
                "access denied",
                "forbidden",
            ]):
                return True
            return False

        if _is_probable_block_response(fr.status, fr.content_type, data, fr.sniff):
            return True

        if expect == "xml" and data is not None:
            xmlish = _ctype_is_xmlish(fr.content_type) or _looks_like_xml(data)
            if not xmlish and _looks_like_html(data):
                return True

        return False

    def get(
        self,
        url: str,
        allow_redirects: bool = True,
        expect: str = "any",  # "any" | "xml"
    ) -> Tuple[FetchResult, Optional[bytes], Dict[str, str]]:
        fr, data, hdr = self._single_get(
            self.direct_session,
            url,
            allow_redirects,
            expect,
            via_label="direct",
        )

        if self._should_fallback_to_tor(fr, data, expect):
            tor_session = self._get_tor_session()
            if tor_session is not None:
                fr2, data2, hdr2 = self._single_get(
                    tor_session,
                    url,
                    allow_redirects,
                    expect,
                    via_label="tor",
                )
                fr2.fallback_used = True
                return fr2, data2, hdr2

        return fr, data, hdr


# -----------------------
# XML parsing helpers
# -----------------------
def parse_sitemap_urls(xml_bytes: bytes, base_url: str) -> List[str]:
    soup = _soup_from_markup(xml_bytes, prefer_xml=True)
    urls = [loc.text.strip() for loc in soup.find_all("loc") if loc and loc.text]
    out: List[str] = []
    for u in urls:
        u = normalize_url(u)
        if not u:
            continue
        if u.startswith("/"):
            u = urljoin(base_url, u)
        if u not in out:
            out.append(u)
    return out


def parse_sitemap_index_urls(xml_bytes: bytes, base_url: str) -> List[str]:
    soup = _soup_from_markup(xml_bytes, prefer_xml=True)
    urls = [loc.text.strip() for loc in soup.find_all("loc") if loc and loc.text]
    out: List[str] = []
    for u in urls:
        u = normalize_url(u)
        if not u:
            continue
        if u.startswith("/"):
            u = urljoin(base_url, u)
        if u not in out:
            out.append(u)
    return out


def discover_from_html_listing(html_bytes: bytes, base_url: str) -> List[str]:
    soup = _soup_from_markup(html_bytes)
    links: List[str] = []
    for a in soup.find_all("a", href=True):
        href = (a.get("href", "") or "").strip()
        if not href:
            continue
        if href.startswith("/"):
            href = urljoin(base_url, href)
        href = normalize_url(href)
        if href.startswith("http"):
            links.append(href)

    out: List[str] = []
    for u in links:
        if is_probably_article_url(u, base_url=base_url, allow_unknown=False) and u not in out:
            out.append(u)
    return out


def discover_feed_links_from_directory_page(html_bytes: bytes, base_url: str) -> List[str]:
    soup = _soup_from_markup(html_bytes)
    cands: List[str] = []

    for tag in soup.find_all("link"):
        rel = tag.get("rel") or []
        if isinstance(rel, str):
            rel = [rel]
        rel = [r.lower() for r in rel]
        t = (tag.get("type") or "").lower()
        href = (tag.get("href") or "").strip()
        if not href:
            continue
        if "alternate" in rel and ("rss" in t or "atom" in t or "xml" in t):
            if href.startswith("/"):
                href = urljoin(base_url, href)
            href = normalize_url(href)
            if href.startswith("http") and href not in cands:
                cands.append(href)

    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href:
            continue
        if href.startswith("/"):
            href = urljoin(base_url, href)
        href = normalize_url(href)
        low = href.lower()
        if any(x in low for x in ["rss", "feed", "atom", ".xml", ".rss"]):
            if href.startswith("http") and href not in cands:
                cands.append(href)

    same = [u for u in cands if _same_domain(base_url, u)]
    other = [u for u in cands if u not in same]
    return (same + other)[:50]


# -----------------------
# RSS parsing with metadata
# -----------------------
@dataclass
class RSSItem:
    url: str
    title: str = ""
    summary: str = ""
    author: str = ""
    published_at: Optional[str] = None


def _parse_date_to_iso(dt_obj) -> Optional[str]:
    if dt_obj is None:
        return None

    try:
        import time as _time
        if isinstance(dt_obj, _time.struct_time):
            return datetime(*dt_obj[:6], tzinfo=timezone.utc).isoformat()
    except Exception:
        pass

    if isinstance(dt_obj, datetime):
        if dt_obj.tzinfo is None:
            dt_obj = dt_obj.replace(tzinfo=timezone.utc)
        return dt_obj.astimezone(timezone.utc).isoformat()

    if isinstance(dt_obj, str):
        s = dt_obj.strip()
        if re.match(r"^\d{4}-\d{2}-\d{2}", s):
            try:
                d = datetime.fromisoformat(s.replace("Z", "+00:00"))
                if d.tzinfo is None:
                    d = d.replace(tzinfo=timezone.utc)
                return d.astimezone(timezone.utc).isoformat()
            except Exception:
                return s
        return None

    return None


def parse_rss_items(xml_bytes: bytes, base_url: str) -> List[RSSItem]:
    try:
        import feedparser
    except Exception:
        soup = _soup_from_markup(xml_bytes, prefer_xml=True)
        out_urls: List[str] = []
        for it in soup.find_all(["item", "entry"]):
            link = it.find("link")
            if link and link.text:
                out_urls.append(link.text.strip())
        return [RSSItem(url=urljoin(base_url, u) if u.startswith("/") else u) for u in out_urls]

    feed = feedparser.parse(xml_bytes)
    out: List[RSSItem] = []

    for e in feed.entries or []:
        url = (e.get("link") or "").strip()
        if not url and "links" in e:
            for lk in e.get("links") or []:
                if (lk.get("rel") or "").lower() == "alternate" and lk.get("href"):
                    url = (lk.get("href") or "").strip()
                    break

        if not url:
            guid = (e.get("id") or e.get("guid") or "").strip()
            if guid.startswith("http"):
                url = guid

        if not url:
            continue

        if url.startswith("/"):
            url = urljoin(base_url, url)
        url = normalize_url(url)

        title = (e.get("title") or "").strip()
        author = (e.get("author") or "").strip()

        summary = ""
        if e.get("summary"):
            summary = str(e.get("summary") or "").strip()
        elif e.get("description"):
            summary = str(e.get("description") or "").strip()

        pub_iso = None
        if e.get("published_parsed"):
            pub_iso = _parse_date_to_iso(e.get("published_parsed"))
        if not pub_iso and e.get("updated_parsed"):
            pub_iso = _parse_date_to_iso(e.get("updated_parsed"))
        if not pub_iso and e.get("published"):
            pub_iso = _parse_date_to_iso(str(e.get("published")))
        if not pub_iso and e.get("updated"):
            pub_iso = _parse_date_to_iso(str(e.get("updated")))

        out.append(RSSItem(url=url, title=title, summary=summary, author=author, published_at=pub_iso))

    dedup: List[RSSItem] = []
    seen = set()
    for it in out:
        if it.url not in seen:
            seen.add(it.url)
            dedup.append(it)
    return dedup


# -----------------------
# Fast HTML published date sniffing
# -----------------------
_DATE_META_KEYS = [
    "article:published_time",
    "article:modified_time",
    "og:updated_time",
    "publish_date",
    "published_time",
    "date",
    "datePublished",
    "dateModified",
    "parsely-pub-date",
]


def _extract_meta_article(soup: BeautifulSoup) -> Dict[str, str]:
    meta: Dict[str, str] = {}
    for m in soup.find_all("meta"):
        k = m.get("property") or m.get("name") or ""
        v = m.get("content") or ""
        k = (k or "").strip()
        v = (v or "").strip()
        if k and v and k not in meta:
            meta[k] = v
    return meta


def _extract_jsonld_dates(soup: BeautifulSoup) -> List[str]:
    out: List[str] = []
    for tag in soup.find_all("script", type=re.compile(r"ld\+json", re.I)):
        txt = tag.get_text(strip=True) or ""
        if not txt:
            continue
        try:
            import json
            j = json.loads(txt)
            candidates = []
            if isinstance(j, dict):
                candidates.append(j)
            elif isinstance(j, list):
                candidates.extend([x for x in j if isinstance(x, dict)])
            for obj in candidates:
                for k in ("datePublished", "dateModified", "uploadDate", "dateCreated"):
                    v = obj.get(k)
                    if isinstance(v, str) and v.strip():
                        out.append(v.strip())
        except Exception:
            continue
    return out


def _normalize_any_date_to_iso(s: str) -> Optional[str]:
    s = (s or "").strip()
    if not s:
        return None
    if re.match(r"^\d{4}-\d{2}-\d{2}", s):
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.astimezone(timezone.utc).isoformat()
        except Exception:
            return s

    try:
        from dateutil import parser as dtparser  # type: ignore
        d = dtparser.parse(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc).isoformat()
    except Exception:
        return None


def sniff_published_at_fast(http: SmartHTTP, url: str) -> Optional[str]:
    fr, data, _ = http.get(url, allow_redirects=True, expect="any")
    if not fr.ok or not data:
        return None

    if not _looks_like_html(data) and ("html" not in (fr.content_type or "").lower()):
        return None

    try:
        html = data.decode("utf-8", errors="ignore")
    except Exception:
        return None

    soup = _soup_from_markup(html)
    meta = _extract_meta(soup)

    for k in _DATE_META_KEYS:
        v = meta.get(k)
        if v:
            iso = _normalize_any_date_to_iso(v)
            if iso:
                return iso

    for v in _extract_jsonld_dates(soup):
        iso = _normalize_any_date_to_iso(v)
        if iso:
            return iso

    return None


# -----------------------
# Date filtering utilities
# -----------------------
def _iso_to_date(iso_str: Optional[str]) -> Optional[date]:
    if not iso_str:
        return None
    s = iso_str.strip()
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc).date()
    except Exception:
        m = re.match(r"^(\d{4}-\d{2}-\d{2})", s)
        if m:
            try:
                return datetime.fromisoformat(m.group(1)).date()
            except Exception:
                return None
    return None


def _in_date_range(d: Optional[date], start: Optional[date], end: Optional[date]) -> bool:
    if d is None:
        return False
    if start and d < start:
        return False
    if end and d > end:
        return False
    return True


# -----------------------
# Core: discovery / fetch
# -----------------------
def fetch_discovery_items(
    session: Any,
    source: Source,
    limit_items: int = 100,
    timeout: int = 30,
    *,
    mode: str = FETCH_MODE_ANY,
    latest_n: Optional[int] = None,
    on_date: Optional[date] = None,
    date_from: Optional[date] = None,
    date_to: Optional[date] = None,
    prefetch_multiplier: int = 6,
    allow_unknown_article_urls: bool = False,
) -> Tuple[List[Article], List[str]]:
    del timeout  # SmartHTTP handles timeouts internally
    source = normalize_source_metadata(source)
    http = SmartHTTP(session)
    log: List[str] = []
    now_iso = _iso_now()
    source.last_checked_at = now_iso
    source.last_error = ""
    source.last_status = "UNKNOWN"
    source.last_article_count = 0

    source_slug = _safe_slug(source.name)
    base_url_guess = ""
    if source.endpoints:
        try:
            base_url_guess = source.endpoints[0].url
        except Exception:
            base_url_guess = ""

    mode = (mode or FETCH_MODE_ANY).strip().upper()
    if mode not in (FETCH_MODE_ANY, FETCH_MODE_LATEST_N, FETCH_MODE_ON_DATE, FETCH_MODE_DATE_RANGE):
        mode = FETCH_MODE_ANY

    target_n = int(latest_n) if (latest_n is not None and int(latest_n) > 0) else int(limit_items)
    if target_n <= 0:
        target_n = 1

    want_date_filter = mode in (FETCH_MODE_ON_DATE, FETCH_MODE_DATE_RANGE)
    max_candidates = max(target_n * max(1, int(prefetch_multiplier)), target_n)

    rss_items: List[RSSItem] = []
    url_candidates: List[str] = []

    def push_url(u: str) -> None:
        u = normalize_url(u)
        if not u or not u.startswith("http"):
            return
        if u not in url_candidates:
            url_candidates.append(u)

    def push_rss_item(it: RSSItem) -> None:
        if not it.url.startswith("http"):
            return
        if all(x.url != it.url for x in rss_items):
            rss_items.append(it)

    def mark_endpoint(ep, *, status: str, error: str = "", article_count: int = 0) -> None:
        ep.last_checked_at = now_iso
        ep.last_status = status
        ep.last_error = error
        if status == "WORKING":
            ep.last_success_at = now_iso
        if article_count > 0:
            source.last_success_at = now_iso
            source.last_article_count = max(source.last_article_count, article_count)

    enabled_endpoints = [e for e in (source.endpoints or []) if getattr(e, "enabled", True)]
    if not enabled_endpoints:
        source.last_status = "FAILING"
        source.last_error = "No enabled endpoints configured"
        return [], [f"[{source.country} | {source.name}] No enabled endpoints configured."]

    endpoint_used = None
    discovery_method = ""
    last_via = "direct"

    for ep in enabled_endpoints:
        ep_type = (ep.type or "").strip().upper()
        ep_url = (ep.url or "").strip()
        if not ep_url:
            continue

        endpoint_used = ep_url
        base_url_guess = ep_url

        if ep_type == "RSS":
            discovery_method = "rss"
            fr, data, _ = http.get(ep_url, allow_redirects=True, expect="xml")
            last_via = fr.via
            if not fr.ok or not data:
                mark_endpoint(ep, status="FAILING", error=fr.error or "RSS fetch failed")
                log.append(f"[{source.country} | {source.name}] RSS fetch failed via={fr.via}: {ep_url} err={fr.error}")
                continue

            items = parse_rss_items(data, ep_url)
            mark_endpoint(ep, status="WORKING" if items else "PARTIAL", article_count=len(items))
            log.append(f"[{source.country} | {source.name}] RSS parsed via={fr.via}: {len(items)} entries from {ep_url}")

            for it in items:
                push_rss_item(it)
                if len(rss_items) >= max_candidates:
                    break

            if rss_items:
                break
            continue

        if ep_type == "FEED_DIRECTORY":
            discovery_method = "feed_directory"
            fr, data, _ = http.get(ep_url, allow_redirects=True, expect="any")
            last_via = fr.via
            if not fr.ok or not data:
                mark_endpoint(ep, status="FAILING", error=fr.error or "FEED_DIRECTORY fetch failed")
                log.append(f"[{source.country} | {source.name}] FEED_DIRECTORY fetch failed via={fr.via}: {ep_url} err={fr.error}")
                continue

            feed_links = discover_feed_links_from_directory_page(data, ep_url)
            log.append(f"[{source.country} | {source.name}] FEED_DIRECTORY found {len(feed_links)} feed candidates via={fr.via}")

            def feed_score(u: str) -> Tuple[int, int, int]:
                same = 1 if _same_domain(ep_url, u) else 0
                low = u.lower()
                has_rss = 1 if ("rss" in low or "feed" in low or "atom" in low) else 0
                return (same, has_rss, -len(u))

            feed_links_sorted = sorted(feed_links, key=feed_score, reverse=True)

            picked = None
            picked_via = ""
            for feed_url in feed_links_sorted[:15]:
                fr2, data2, _ = http.get(feed_url, allow_redirects=True, expect="xml")
                picked_via = fr2.via
                if fr2.ok and data2 and (_ctype_is_xmlish(fr2.content_type) or _looks_like_xml(data2)):
                    parsed_items = parse_rss_items(data2, feed_url)
                    if parsed_items:
                        picked = feed_url
                        mark_endpoint(ep, status="WORKING", article_count=len(parsed_items))
                        for it in parsed_items:
                            push_rss_item(it)
                            if len(rss_items) >= max_candidates:
                                break
                        break

            if picked:
                log.append(
                    f"[{source.country} | {source.name}] FEED_DIRECTORY picked feed via={picked_via}: {picked} items={len(rss_items)}"
                )
                last_via = picked_via or last_via
                break

            mark_endpoint(ep, status="PARTIAL", error="Could not validate any feed")
            log.append(f"[{source.country} | {source.name}] FEED_DIRECTORY could not validate any feed.")
            continue

        if ep_type == "HTML_LISTING":
            discovery_method = "html_listing"
            fr, data, _ = http.get(ep_url, allow_redirects=True, expect="any")
            last_via = fr.via
            if not fr.ok or not data:
                mark_endpoint(ep, status="FAILING", error=fr.error or "HTML_LISTING fetch failed")
                log.append(f"[{source.country} | {source.name}] HTML_LISTING fetch failed via={fr.via}: {ep_url} err={fr.error}")
                continue

            urls = discover_from_html_listing(data, ep_url)
            mark_endpoint(ep, status="WORKING" if urls else "PARTIAL", article_count=len(urls))
            log.append(f"[{source.country} | {source.name}] HTML_LISTING discovered via={fr.via}: {len(urls)} urls")
            for u in urls:
                if is_probably_article_url(u, base_url=ep_url, allow_unknown=allow_unknown_article_urls):
                    push_url(u)
                    if len(url_candidates) >= max_candidates:
                        break

            if url_candidates:
                break
            continue

        if ep_type == "SITEMAP_INDEX":
            discovery_method = "sitemap"
            fr, data, _ = http.get(ep_url, allow_redirects=True, expect="xml")
            last_via = fr.via
            if not fr.ok or not data:
                mark_endpoint(ep, status="FAILING", error=fr.error or "SITEMAP_INDEX fetch failed")
                log.append(f"[{source.country} | {source.name}] SITEMAP_INDEX fetch failed via={fr.via}: {ep_url} err={fr.error}")
                continue

            urls_found = 0
            if b"<sitemapindex" in data.lower():
                child_sitemaps = parse_sitemap_index_urls(data, ep_url)
                log.append(f"[{source.country} | {source.name}] Sitemap index via={fr.via} has {len(child_sitemaps)} child sitemaps")
                for sm in child_sitemaps[:30]:
                    fr2, data2, _ = http.get(sm, allow_redirects=True, expect="xml")
                    if not fr2.ok or not data2:
                        continue
                    last_via = fr2.via
                    urls = parse_sitemap_urls(data2, ep_url)
                    for u in urls:
                        if is_probably_article_url(u, base_url=ep_url, allow_unknown=allow_unknown_article_urls):
                            urls_found += 1
                            push_url(u)
                            if len(url_candidates) >= max_candidates:
                                break
                    if len(url_candidates) >= max_candidates:
                        break
            else:
                urls = parse_sitemap_urls(data, ep_url)
                log.append(f"[{source.country} | {source.name}] Sitemap urlset via={fr.via} has {len(urls)} urls")
                for u in urls:
                    if is_probably_article_url(u, base_url=ep_url, allow_unknown=allow_unknown_article_urls):
                        urls_found += 1
                        push_url(u)
                        if len(url_candidates) >= max_candidates:
                            break

            mark_endpoint(ep, status="WORKING" if urls_found else "PARTIAL", article_count=urls_found)
            if url_candidates:
                break
            continue

        mark_endpoint(ep, status="FAILING", error=f"Unknown endpoint type: {ep_type}")
        log.append(f"[{source.country} | {source.name}] Unknown endpoint type: {ep_type} url={ep_url}")

    if not endpoint_used:
        return [], [f"[{source.country} | {source.name}] No endpoint used (configuration issue)."]

    items: List[Article] = []
    seen_urls: Set[str] = set()

    def make_article(
        url: str,
        *,
        title: str = "",
        author: str = "",
        summary: str = "",
        published_at: Optional[str] = None,
        extraction_method: str = "",
        raw_extra: Optional[Dict[str, Any]] = None,
    ) -> Article:
        url2 = normalize_url(url)
        pub = published_at
        aid = _article_id(source_slug, url2, pub)
        a = Article(
            source_region=source.region,
            source_languages=list(source.languages or []),
            source_primary_language=source.primary_language,
            source_type=source.source_type,
            source_reliability_tier=source.reliability_tier,
            source_priority=source.priority,
            id=aid,
            country=source.country,
            source_name=source.name,
            source_slug=source_slug,
            url=url2,
            title=title or url2,
            published_at=pub,
            author=author or None,
            summary=summary or None,
            content_text=None,
            content_length=0,
            extraction_method=extraction_method,
            extraction_notes=[],
            raw={
                "discovery_method": discovery_method,
                "endpoint_used": endpoint_used,
                "fetched_at": _iso_now(),
                "fetch_via": last_via,
            },
        )
        if raw_extra:
            try:
                a.raw.update(raw_extra)
            except Exception:
                pass
        return a

    if rss_items:
        for it in rss_items:
            if it.url in seen_urls:
                continue
            seen_urls.add(it.url)
            items.append(
                make_article(
                    it.url,
                    title=it.title,
                    author=it.author,
                    summary=it.summary,
                    published_at=it.published_at,
                    extraction_method="rss",
                    raw_extra={"rss": {"published_at": it.published_at}},
                )
            )
            if len(items) >= max_candidates:
                break
    else:
        for u in url_candidates:
            if u in seen_urls:
                continue
            seen_urls.add(u)
            items.append(
                make_article(
                    u,
                    extraction_method=discovery_method or "listing",
                )
            )
            if len(items) >= max_candidates:
                break

    if want_date_filter:
        missing = [a for a in items if not a.published_at]
        if missing:
            log.append(f"[{source.country} | {source.name}] Date filter enabled; sniffing published dates for {len(missing)} items...")
        for idx, a in enumerate(missing):
            pub_iso = sniff_published_at_fast(http, a.url)
            if pub_iso:
                a.published_at = pub_iso
                a.id = _article_id(source_slug, a.url, a.published_at)
            else:
                a.extraction_notes.append("date_sniff_failed")
            if (idx + 1) % 25 == 0:
                log.append(f"[{source.country} | {source.name}] Date sniff progress: {idx+1}/{len(missing)}")

    if mode == FETCH_MODE_ON_DATE:
        if on_date is None:
            raise ValueError("mode=ON_DATE requires on_date=<datetime.date>")
        filtered: List[Article] = []
        for a in items:
            d = _iso_to_date(a.published_at)
            if d == on_date:
                filtered.append(a)
        items = filtered
        log.append(f"[{source.country} | {source.name}] ON_DATE={on_date.isoformat()} kept {len(items)} items")

    elif mode == FETCH_MODE_DATE_RANGE:
        if date_from is None and date_to is None:
            raise ValueError("mode=DATE_RANGE requires date_from and/or date_to")
        filtered = []
        for a in items:
            d = _iso_to_date(a.published_at)
            if _in_date_range(d, date_from, date_to):
                filtered.append(a)
        items = filtered
        log.append(
            f"[{source.country} | {source.name}] DATE_RANGE {date_from.isoformat() if date_from else '...'} -> "
            f"{date_to.isoformat() if date_to else '...'} kept {len(items)} items"
        )

    if mode in (FETCH_MODE_LATEST_N, FETCH_MODE_ON_DATE, FETCH_MODE_DATE_RANGE):
        def sort_key(a: Article) -> Tuple[int, str]:
            d = a.published_at or ""
            return (1 if d else 0, d)
        items.sort(key=sort_key, reverse=True)

    items = items[:target_n]
    if items:
        source.last_status = "WORKING"
        source.last_success_at = now_iso
        source.last_article_count = len(items)
        source.last_error = ""
    elif any(ep.last_status == "WORKING" for ep in enabled_endpoints):
        source.last_status = "PARTIAL"
        source.last_error = "No articles matched final selection criteria"
    else:
        source.last_status = "FAILING"
        if not source.last_error:
            source.last_error = "All endpoints failed or returned no usable items"

    log.append(
        f"[{source.country} | {source.name}] Discovery={discovery_method} endpoint={endpoint_used} "
        f"mode={mode} returned={len(items)} (target={target_n}) via={last_via}"
    )

    return items, log



# =============================================================================
# MERGED FROM extractor.py
# =============================================================================

import json
import random
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from bs4 import BeautifulSoup
import trafilatura


# -----------------------
# Robust fetch config
# -----------------------
RETRIES = 3
TIMEOUT_DEFAULT = 30
BACKOFF_BASE = 1.7
MAX_FETCH_BYTES = 3_000_000

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
]

try:
    from curl_cffi import requests as curl_requests  # type: ignore
    HAS_CURL_CFFI = True
except Exception:
    curl_requests = None  # type: ignore
    HAS_CURL_CFFI = False


# -----------------------
# Fetch primitives
# -----------------------
def _rand_headers(url: str) -> Dict[str, str]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    referer = f"{parsed.scheme}://{host}/" if host else ""

    return {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "identity",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
        "Connection": "keep-alive",
        "DNT": "1",
        "Upgrade-Insecure-Requests": "1",
        "Referer": referer,
    }


@dataclass
class FetchOutcome:
    ok: bool
    status: Optional[int] = None
    final_url: Optional[str] = None
    error: Optional[str] = None
    method: str = "requests"  # requests / requests_insecure_tls / curl_cffi / tor / tor_insecure_tls / curl_cffi_tor
    content_type: str = ""
    content_encoding: str = ""
    used_tor: bool = False
    fallback_used: bool = False


_TEXTLIKE_CT_RE = re.compile(
    r"(text/|application/(xml|rss\+xml|atom\+xml|xhtml\+xml|json))",
    re.I,
)


def _content_type_is_textlike(content_type: str) -> bool:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if not ct:
        return True
    return bool(_TEXTLIKE_CT_RE.search(ct))


def _looks_binary(raw: bytes) -> bool:
    if not raw:
        return True
    if b"\x00" in raw[:2000]:
        return True
    sample = raw[:4000]
    printable = 0
    for b in sample:
        if b in (9, 10, 13):
            printable += 1
        elif 32 <= b <= 126:
            printable += 1
        elif b >= 0xC0:
            printable += 1
    ratio = printable / max(1, len(sample))
    return ratio < 0.55


def _decode_html_bytes(raw: bytes, content_type: str) -> str:
    enc = ""
    m = re.search(r"charset=([A-Za-z0-9_\-]+)", content_type or "", re.I)
    if m:
        enc = m.group(1).strip()

    if enc:
        try:
            return raw.decode(enc, errors="replace")
        except Exception:
            pass

    try:
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return raw.decode("latin-1", errors="replace")


def _sniff_text_html(s: Any, n: int = 260) -> str:
    if s is None:
        return ""
    if isinstance(s, bytes):
        try:
            s = s[:n].decode("utf-8", errors="ignore")
        except Exception:
            return ""
    else:
        s = str(s)
    s = s.replace("\r", " ").replace("\n", " ")
    s = re.sub(r"\s+", " ", s).strip()
    return s[:n]


def _looks_like_block_page(html: str) -> bool:
    h = (html or "").lower()
    if not h:
        return False
    signals = [
        "just a moment",
        "attention required",
        "cf-browser-verification",
        "verify you are human",
        "enable javascript and cookies",
        "captcha",
        "access denied",
        "cloudflare",
        "forbidden",
    ]
    return any(x in h for x in signals)


def _is_probable_block_response_html(status: Optional[int], html: Optional[str]) -> bool:
    if status in (403, 429):
        return True
    h = (html or "").lower()
    if not h:
        return False
    signals = [
        "just a moment",
        "attention required",
        "verify you are human",
        "captcha",
        "access denied",
        "cloudflare",
        "forbidden",
    ]
    return any(x in h for x in signals)


def _extract_sessions(session_like) -> Tuple[Any, Optional[Any]]:
    """
    Supports:
    - plain requests.Session-like object
    - HybridHTTPClient-like object with:
        - direct_session
        - get_tor_session()
    """
    if hasattr(session_like, "direct_session") and hasattr(session_like, "get_tor_session"):
        direct = session_like.direct_session
        try:
            tor = session_like.get_tor_session
        except Exception:
            tor = None
        return direct, tor
    return session_like, None


def _curl_cffi_fetch(
    session,
    url: str,
    headers: Dict[str, str],
    timeout: int,
    *,
    used_tor: bool,
) -> Tuple[FetchOutcome, Optional[str]]:
    if not (HAS_CURL_CFFI and curl_requests is not None):
        return FetchOutcome(ok=False, error="curl_cffi not available", used_tor=used_tor), None

    rr = curl_requests.get(
        url,
        headers=headers,
        timeout=timeout,
        allow_redirects=True,
        impersonate="chrome",
        proxies=session.proxies if getattr(session, "proxies", None) else None,
    )
    ctype2 = (rr.headers.get("Content-Type") or "").strip()
    cenc2 = (rr.headers.get("Content-Encoding") or "").strip()
    raw2 = rr.content[:MAX_FETCH_BYTES]

    if not _content_type_is_textlike(ctype2) and _looks_binary(raw2):
        return (
            FetchOutcome(
                ok=False,
                status=rr.status_code,
                final_url=str(getattr(rr, "url", url)),
                method="curl_cffi_tor" if used_tor else "curl_cffi",
                content_type=ctype2,
                content_encoding=cenc2,
                error=f"non-text response: Content-Type={ctype2}",
                used_tor=used_tor,
            ),
            None,
        )

    html2 = _decode_html_bytes(raw2, ctype2)
    if 200 <= rr.status_code < 400 and html2:
        return (
            FetchOutcome(
                ok=True,
                status=rr.status_code,
                final_url=str(getattr(rr, "url", url)),
                method="curl_cffi_tor" if used_tor else "curl_cffi",
                content_type=ctype2,
                content_encoding=cenc2,
                used_tor=used_tor,
            ),
            html2,
        )

    return (
        FetchOutcome(
            ok=False,
            status=rr.status_code,
            final_url=str(getattr(rr, "url", url)),
            method="curl_cffi_tor" if used_tor else "curl_cffi",
            content_type=ctype2,
            content_encoding=cenc2,
            error=f"curl_cffi HTTP {rr.status_code}",
            used_tor=used_tor,
        ),
        None,
    )


def _fetch_html_once(session, url: str, timeout: int, *, used_tor: bool) -> Tuple[FetchOutcome, Optional[str]]:
    last_err: Optional[str] = None
    insecure_tls_used = False

    for attempt in range(1, RETRIES + 1):
        try:
            headers = _rand_headers(url)
            r = session.get(
                url,
                headers=headers,
                timeout=timeout,
                allow_redirects=True,
                stream=True,
            )
            status = r.status_code
            ctype = (r.headers.get("Content-Type") or "").strip()
            cenc = (r.headers.get("Content-Encoding") or "").strip()
            final_url = getattr(r, "url", url)

            if status in (403, 429) and HAS_CURL_CFFI and curl_requests is not None:
                try:
                    return _curl_cffi_fetch(session, url, headers, timeout, used_tor=used_tor)
                except Exception as ex2:
                    last_err = f"curl_cffi failed: {type(ex2).__name__}: {ex2}"

            if not (200 <= status < 400):
                last_err = f"HTTP {status}"
                raise RuntimeError(last_err)

            if getattr(r, "raw", None) is not None:
                try:
                    r.raw.decode_content = True  # type: ignore[attr-defined]
                except Exception:
                    pass

            raw = r.raw.read(MAX_FETCH_BYTES) if getattr(r, "raw", None) else (r.content[:MAX_FETCH_BYTES])
            if not raw:
                last_err = "empty response body"
                raise RuntimeError(last_err)

            if not _content_type_is_textlike(ctype) and _looks_binary(raw):
                return (
                    FetchOutcome(
                        ok=False,
                        status=status,
                        final_url=final_url,
                        method="tor" if used_tor else "requests",
                        content_type=ctype,
                        content_encoding=cenc,
                        error=f"non-text response: Content-Type={ctype}",
                        used_tor=used_tor,
                    ),
                    None,
                )

            html = _decode_html_bytes(raw, ctype)
            return (
                FetchOutcome(
                    ok=True,
                    status=status,
                    final_url=final_url,
                    method="tor" if used_tor else "requests",
                    content_type=ctype,
                    content_encoding=cenc,
                    used_tor=used_tor,
                ),
                html,
            )

        except Exception as ex:
            if ("SSLError" in type(ex).__name__ or "CERTIFICATE" in str(ex).upper()) and not insecure_tls_used:
                try:
                    insecure_tls_used = True
                    headers = _rand_headers(url)
                    r = session.get(
                        url,
                        headers=headers,
                        timeout=timeout,
                        allow_redirects=True,
                        verify=False,
                        stream=True,
                    )
                    status = r.status_code
                    ctype = (r.headers.get("Content-Type") or "").strip()
                    cenc = (r.headers.get("Content-Encoding") or "").strip()
                    final_url = getattr(r, "url", url)

                    if not (200 <= status < 400):
                        last_err = f"HTTP {status}"
                        raise RuntimeError(last_err)

                    if getattr(r, "raw", None) is not None:
                        try:
                            r.raw.decode_content = True  # type: ignore[attr-defined]
                        except Exception:
                            pass

                    raw = r.raw.read(MAX_FETCH_BYTES) if getattr(r, "raw", None) else (r.content[:MAX_FETCH_BYTES])
                    if not raw:
                        last_err = "empty response body"
                        raise RuntimeError(last_err)

                    if not _content_type_is_textlike(ctype) and _looks_binary(raw):
                        return (
                            FetchOutcome(
                                ok=False,
                                status=status,
                                final_url=final_url,
                                method="tor_insecure_tls" if used_tor else "requests_insecure_tls",
                                content_type=ctype,
                                content_encoding=cenc,
                                error=f"non-text response: Content-Type={ctype}",
                                used_tor=used_tor,
                            ),
                            None,
                        )

                    html = _decode_html_bytes(raw, ctype)
                    return (
                        FetchOutcome(
                            ok=True,
                            status=status,
                            final_url=final_url,
                            method="tor_insecure_tls" if used_tor else "requests_insecure_tls",
                            content_type=ctype,
                            content_encoding=cenc,
                            used_tor=used_tor,
                        ),
                        html,
                    )
                except Exception as ex2:
                    last_err = f"insecure TLS fetch failed: {type(ex2).__name__}: {ex2}"
            else:
                last_err = f"{type(ex).__name__}: {ex}"

        time.sleep((BACKOFF_BASE ** attempt) + random.random() * 0.25)

    return FetchOutcome(ok=False, error=last_err, method="tor" if used_tor else "requests", used_tor=used_tor), None


def _should_retry_with_tor(outcome: FetchOutcome, html: Optional[str]) -> bool:
    if outcome.used_tor:
        return False

    err = (outcome.error or "").lower()
    if any(x in err for x in [
        "timed out",
        "timeout",
        "connection",
        "403",
        "429",
        "access denied",
        "forbidden",
    ]):
        return True

    if _is_probable_block_response_html(outcome.status, html):
        return True

    return False


def _fetch_html(session_like, url: str, timeout: int) -> Tuple[FetchOutcome, Optional[str]]:
    direct_session, tor_getter = _extract_sessions(session_like)

    # 1) direct first
    outcome, html = _fetch_html_once(direct_session, url, timeout, used_tor=False)

    # 2) automatic Tor fallback if needed and available
    if tor_getter is not None and _should_retry_with_tor(outcome, html):
        try:
            tor_session = tor_getter()
            outcome2, html2 = _fetch_html_once(tor_session, url, timeout, used_tor=True)
            outcome2.fallback_used = True
            return outcome2, html2
        except Exception as ex:
            if outcome.ok and html:
                return outcome, html
            return (
                FetchOutcome(
                    ok=False,
                    status=outcome.status,
                    final_url=outcome.final_url,
                    error=f"{outcome.error or 'direct failed'} | tor fallback failed: {type(ex).__name__}: {ex}",
                    method=outcome.method,
                    content_type=outcome.content_type,
                    content_encoding=outcome.content_encoding,
                    used_tor=False,
                    fallback_used=True,
                ),
                html,
            )

    return outcome, html


# -----------------------
# Metadata extraction helpers
# -----------------------
DATE_META_KEYS = [
    "article:published_time",
    "article:modified_time",
    "og:updated_time",
    "publish_date",
    "published_time",
    "date",
    "datePublished",
    "dateModified",
    "parsely-pub-date",
]

AUTHOR_META_KEYS = [
    "author",
    "article:author",
    "parsely-author",
    "byline",
    "dc.creator",
]


def _clean_text(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "")).strip()


def _clean_title(s: str) -> str:
    s = _clean_text(s)
    s = re.sub(r"\s*[\|\-–—]\s*[^|\-–—]{2,60}$", "", s).strip()
    return s


def _clean_author(s: str) -> str:
    s = _clean_text(s)
    s = re.sub(r"^(by|written by)\s+", "", s, flags=re.I).strip()
    return s


def _extract_meta(soup: BeautifulSoup) -> Dict[str, str]:
    meta: Dict[str, str] = {}
    for m in soup.find_all("meta"):
        k = m.get("property") or m.get("name") or ""
        v = m.get("content") or ""
        k = (k or "").strip()
        v = (v or "").strip()
        if k and v and k not in meta:
            meta[k] = v
    return meta


def _extract_jsonld_objects(soup: BeautifulSoup) -> List[Dict[str, Any]]:
    objs: List[Dict[str, Any]] = []
    for tag in soup.find_all("script", type=re.compile(r"ld\+json", re.I)):
        txt = tag.get_text(strip=True) or ""
        if not txt:
            continue
        try:
            j = json.loads(txt)
            if isinstance(j, dict):
                objs.append(j)
            elif isinstance(j, list):
                objs.extend([x for x in j if isinstance(x, dict)])
        except Exception:
            continue
    return objs


def _normalize_any_date_to_iso_article(s: Optional[str]) -> Optional[str]:
    if not s:
        return None
    s = s.strip()
    if not s:
        return None

    if re.match(r"^\d{4}-\d{2}-\d{2}", s):
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.astimezone(timezone.utc).isoformat()
        except Exception:
            return s

    try:
        from dateutil import parser as dtparser  # type: ignore
        d = dtparser.parse(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc).isoformat()
    except Exception:
        return None


def _strip_html_tags(s: str) -> str:
    return re.sub(r"<[^>]+>", " ", s or "")


def _maybe_text_from_htmlish(s: str) -> str:
    if "<" in s and ">" in s:
        s = _strip_html_tags(s)
    return _clean_text(s)


def _deep_find_text_fields(obj: Any, keys: List[str], max_hits: int = 8) -> List[str]:
    hits: List[str] = []

    def walk(x: Any) -> None:
        nonlocal hits
        if len(hits) >= max_hits:
            return
        if isinstance(x, dict):
            for k, v in x.items():
                if len(hits) >= max_hits:
                    return
                lk = str(k).lower()
                if any(lk == kk or lk.endswith(kk) for kk in keys):
                    if isinstance(v, str) and len(v.strip()) >= 120:
                        hits.append(_maybe_text_from_htmlish(v))
                    elif isinstance(v, list):
                        parts = []
                        for it in v:
                            if isinstance(it, str) and it.strip():
                                parts.append(_maybe_text_from_htmlish(it))
                        joined = _clean_text(" ".join(parts))
                        if len(joined) >= 200:
                            hits.append(joined)
                walk(v)
        elif isinstance(x, list):
            for it in x:
                if len(hits) >= max_hits:
                    return
                walk(it)

    walk(obj)

    out: List[str] = []
    seen = set()
    for h in hits:
        hh = h.strip()
        if not hh:
            continue
        if hh not in seen:
            seen.add(hh)
            out.append(hh)
    return out


def _extract_next_data(soup: BeautifulSoup) -> Optional[Dict[str, Any]]:
    tag = soup.find("script", id="__NEXT_DATA__")
    if not tag:
        return None
    txt = tag.get_text(strip=True) or ""
    if not txt:
        return None
    try:
        j = json.loads(txt)
        if isinstance(j, dict):
            return j
    except Exception:
        return None
    return None


def _extract_article_text_fallback(soup: BeautifulSoup) -> str:
    art = soup.find("article")
    if art:
        txt = _clean_text(art.get_text(" ", strip=True))
        if len(txt) > 200:
            return txt

    for sel in [
        "div.article-body",
        "div.story-body",
        "div.story",
        "div#story",
        "div#article",
        "div[itemprop='articleBody']",
        "section.article",
        "main",
    ]:
        node = soup.select_one(sel)
        if node:
            txt = _clean_text(node.get_text(" ", strip=True))
            if len(txt) > 200:
                return txt

    paras = []
    for p in soup.find_all("p"):
        t = _clean_text(p.get_text(" ", strip=True))
        if len(t) >= 40:
            paras.append(t)
    return _clean_text(" ".join(paras))


# -----------------------
# Public API
# -----------------------
def extract_article_metadata_and_text(
    session,
    url: str,
    timeout: int = TIMEOUT_DEFAULT,
) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str], str]:
    """
    Returns: (title, author, published_date_iso, text, note)

    Works with:
    - plain requests.Session
    - HybridHTTPClient from tor_client.py
    """
    outcome, html = _fetch_html(session, url, timeout=timeout)
    if not (outcome.ok and html):
        return None, None, None, None, f"fetch failed: {outcome.error or 'unknown'}"

    notes: List[str] = []
    if _looks_like_block_page(html):
        notes.append(
            f"possible botwall content (fetch={outcome.method}, status={outcome.status}, tor={outcome.used_tor})"
        )

    title: Optional[str] = None
    author: Optional[str] = None
    published_iso: Optional[str] = None
    text: Optional[str] = None

    # 1) trafilatura text + metadata
    try:
        t = trafilatura.extract(
            html,
            include_comments=False,
            include_tables=False,
            no_fallback=False,
        )
        if t and t.strip():
            text = t.strip()

        try:
            meta_obj = trafilatura.metadata.extract_metadata(html)
            if meta_obj:
                if meta_obj.title and not title:
                    title = _clean_title(str(meta_obj.title))
                if meta_obj.author and not author:
                    author = _clean_author(str(meta_obj.author))
                if meta_obj.date and not published_iso:
                    published_iso = _normalize_any_date_to_iso(str(meta_obj.date))
        except Exception:
            pass

    except Exception:
        pass

    # 2) soup + JSON-LD + Next.js fallback
    try:
        soup = _soup_from_markup(html)

        if soup.title and soup.title.text:
            title = _clean_title(soup.title.text) or title

        og_title = soup.find("meta", property="og:title")
        if og_title and og_title.get("content"):
            title = _clean_title(og_title.get("content", "")) or title

        meta = _extract_meta_article(soup)

        if not published_iso:
            raw_date = None
            for k in DATE_META_KEYS:
                if k in meta:
                    raw_date = (meta[k] or "").strip()
                    break
            published_iso = _normalize_any_date_to_iso(raw_date)

        if not author:
            raw_author = None
            for k in AUTHOR_META_KEYS:
                if k in meta:
                    raw_author = (meta[k] or "").strip()
                    break
            if raw_author:
                author = _clean_author(raw_author)

        jsonld_objs = _extract_jsonld_objects(soup)
        if jsonld_objs:
            if not published_iso:
                for obj in jsonld_objs:
                    for k in ("datePublished", "dateModified", "uploadDate", "dateCreated"):
                        v = obj.get(k)
                        if isinstance(v, str) and v.strip():
                            published_iso = _normalize_any_date_to_iso(v.strip()) or published_iso
                            break
                    if published_iso:
                        break

            if not author:
                for obj in jsonld_objs:
                    a = obj.get("author")
                    if isinstance(a, dict) and isinstance(a.get("name"), str):
                        author = _clean_author(a["name"])
                        break
                    if isinstance(a, list):
                        for it in a:
                            if isinstance(it, dict) and isinstance(it.get("name"), str):
                                author = _clean_author(it["name"])
                                break
                        if author:
                            break

            if (not text) or len(text) < 200:
                for obj in jsonld_objs:
                    ab = obj.get("articleBody")
                    if isinstance(ab, str) and len(ab.strip()) > 200:
                        text = _maybe_text_from_htmlish(ab)
                        notes.append("text from JSON-LD articleBody")
                        break

        if (not text) or len(text) < 200:
            next_data = _extract_next_data(soup)
            if next_data:
                candidates = _deep_find_text_fields(
                    next_data,
                    keys=[
                        "articlebody",
                        "body",
                        "content",
                        "text",
                        "description",
                        "html",
                        "longdescription",
                        "story",
                        "storybody",
                        "maincontent",
                    ],
                    max_hits=6,
                )
                best = ""
                for c in candidates:
                    if len(c) > len(best):
                        best = c
                if best and len(best) >= 250:
                    text = best
                    notes.append("text from __NEXT_DATA__ (deep search)")

        if not text or len(text) < 200:
            fallback = _extract_article_text_fallback(soup)
            if fallback and len(fallback) > 120:
                text = fallback
                notes.append("text from DOM fallback")

    except Exception as ex:
        if text:
            return (
                title,
                author,
                published_iso,
                text,
                "; ".join(notes + [f"ok (trafilatura only; fetch={outcome.method}, tor={outcome.used_tor})"]),
            )
        return None, None, None, None, f"soup parse failed: {type(ex).__name__}: {ex}"

    if title:
        title = _clean_title(title)
    if author:
        author = _clean_author(author)

    if text and len(text) > 80:
        return (
            title,
            author,
            published_iso,
            text,
            "; ".join(
                notes
                + [
                    f"ok (fetch={outcome.method}, status={outcome.status}, tor={outcome.used_tor}, fallback={outcome.fallback_used})"
                ]
            ),
        )

    sniff = _sniff_text_html(html)
    return (
        title,
        author,
        published_iso,
        None,
        "; ".join(
            notes
            + [f"no usable text extracted (sniff='{sniff}', fetch={outcome.method}, tor={outcome.used_tor})"]
        ),
    )




LANGUAGE_RANGE_HINTS = [
    ("ur", [(0x0600, 0x06FF), (0x0750, 0x077F)]),
    ("ar", [(0x0600, 0x06FF)]),
    ("fa", [(0x0600, 0x06FF)]),
    ("ps", [(0x0600, 0x06FF)]),
    ("hi", [(0x0900, 0x097F)]),
    ("zh", [(0x4E00, 0x9FFF)]),
    ("ru", [(0x0400, 0x04FF)]),
]


def detect_language(text: str, *, fallback: str = "en") -> str:
    sample = (text or "").strip()
    if not sample:
        return fallback
    for lang, ranges in LANGUAGE_RANGE_HINTS:
        for ch in sample:
            cp = ord(ch)
            if any(lo <= cp <= hi for lo, hi in ranges):
                return lang
    return fallback if fallback else "en"


def enrich_article_language_and_translation(article: Article, source: Source, *, target_language: str = "en", translator: Optional[Callable[[str, str, str], Optional[str]]] = None) -> Article:
    source = normalize_source_metadata(source)
    article.source_region = article.source_region or source.region
    article.source_languages = list(article.source_languages or source.languages or [])
    article.source_primary_language = article.source_primary_language or source.primary_language
    article.source_type = article.source_type or source.source_type
    article.source_reliability_tier = article.source_reliability_tier or source.reliability_tier
    article.source_priority = article.source_priority or source.priority
    fallback_lang = article.source_primary_language or (article.source_languages[0] if article.source_languages else "en")
    base_text = " ".join([article.title or "", article.summary or "", article.content_text or ""]).strip()
    article.detected_language = detect_language(base_text, fallback=fallback_lang)
    article.translation_source_language = article.detected_language
    article.translation_target_language = target_language
    if article.detected_language == target_language:
        article.translated_title = article.translated_title or article.title
        article.translated_text = article.translated_text or article.content_text or article.summary
        article.translation_status = article.translation_status or "not_required"
        article.translation_provider = article.translation_provider or "identity"
        return article
    if translator is None:
        article.translation_status = article.translation_status or "not_available"
        article.translation_provider = article.translation_provider or "none"
        return article
    try:
        translated = translator(article.analysis_text(), article.detected_language or fallback_lang, target_language)
    except Exception as ex:
        article.translation_status = "failed"
        article.translation_provider = "custom"
        article.extraction_notes.append(f"translation_failed: {type(ex).__name__}: {ex}")
        return article
    if translated:
        article.translated_text = translated
        article.translated_title = article.translated_title or article.title
        article.translation_status = "translated"
        article.translation_provider = "custom"
    else:
        article.translation_status = article.translation_status or "not_available"
        article.translation_provider = article.translation_provider or "custom"
    return article


def _normalize_title_for_dupe(title: str) -> str:
    t = (title or "").strip().lower()
    t = re.sub(r"[^a-z0-9\s]", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t


def dedupe_articles(articles: List[Article]) -> List[Article]:
    seen_url = set()
    seen_story = {}
    out: List[Article] = []
    for article in articles:
        norm_url = normalize_url(article.url or "")
        title_norm = _normalize_title_for_dupe(article.translated_title or article.title or "")
        pub_day = (article.published_at or "")[:10]
        story_key = (title_norm, pub_day) if title_norm else None
        if norm_url and norm_url in seen_url:
            article.is_duplicate = True
            article.duplicate_group_key = norm_url
            article.extraction_notes.append("duplicate_removed:url")
            continue
        if story_key and story_key in seen_story:
            article.is_duplicate = True
            article.duplicate_group_key = seen_story[story_key]
            article.extraction_notes.append("duplicate_removed:story")
            continue
        article.is_duplicate = False
        article.duplicate_group_key = norm_url or ("story:" + "|".join(story_key) if story_key else None)
        if norm_url:
            seen_url.add(norm_url)
        if story_key and article.duplicate_group_key:
            seen_story[story_key] = article.duplicate_group_key
        out.append(article)
    return out

def main(argv: list[str] | None = None) -> int:
    import argparse
    from .core import load_sources
    parser = argparse.ArgumentParser(prog="layer0_ingestion")
    parser.add_argument("--base-dir", default=".")
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--source-name", default="", help="Optional source name filter.")
    parser.add_argument("--extract-full-text", action="store_true")
    args = parser.parse_args(argv)

    sources = load_sources(args.base_dir)
    if args.source_name.strip():
        sources = [s for s in sources if s.name.casefold() == args.source_name.strip().casefold()]
    if not sources:
        raise SystemExit("No matching sources found.")

    client = get_hybrid_http_client(app_base_dir=args.base_dir)
    try:
        for src in sources[:1]:
            items, logs = fetch_discovery_items(
                session=client,
                source=src,
                limit_items=args.limit,
                timeout=30,
                mode=FETCH_MODE_LATEST_N,
                latest_n=args.limit,
            )
            if args.extract_full_text:
                for a in items:
                    title, author, published_iso, text, note = extract_article_metadata_and_text(client, a.url, timeout=30)
                    if title and (not a.title or a.title == a.url):
                        a.title = title
                    if author and not a.author:
                        a.author = author
                    if published_iso and not a.published_at:
                        a.published_at = published_iso
                    if text:
                        a.content_text = text
                        a.content_length = len(text)
                    if note:
                        a.extraction_notes.append(note)
            print(json.dumps({
                "source": src.name,
                "count": len(items),
                "logs": logs,
                "articles": [a.to_dict() for a in items],
            }, ensure_ascii=False, indent=2))
            break
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
