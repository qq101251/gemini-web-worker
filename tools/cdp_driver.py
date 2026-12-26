#!/usr/bin/env python3
"""Pure Python standard-library Chrome DevTools Protocol (CDP) driver for gemini-web-worker.

Zero third-party dependencies (Python 3.11+ standard library only).

Architecture (three clean layers):
  1. Protocol layer (`RFC6455WebSocket`, `CDPClient`, `cdp_http_json`):
     - Loopback HTTP via `urllib.request.ProxyHandler({})` (strictly bypasses WinInet/Clash proxies).
     - Complete RFC 6455 WebSocket client handling leftover bytes after HTTP 101,
       client masking, 126/127 extended payload lengths, FIN=0 fragmentation reassembly,
       interleaved Ping->Pong replies, hard timeouts, and thread-safe clean shutdown.
  2. Lifecycle & config layer (`ChromeAccountManager`):
     - Per-account isolated `--user-data-dir=<state_dir>/chrome-profiles/acct-<N>`
       and loopback-only port `127.0.0.1:(19220 + N)`.
     - Supports auto-detecting Chrome / configured Edge, plus external `cdp_endpoints`
       (e.g., AdsPower or externally managed browsers: attach-only, never kill).
     - Windows Mode B zero-focus-steal launch: `SW_SHOWNOACTIVATE` + Win32
       `SetWindowPos(HWND_BOTTOM, SWP_NOACTIVATE)` (never `--enable-automation`,
       never default `--headless=new`, never `SW_SHOWMINNOACTIVE`), with Z-order
       re-verification after `tab create` / `Page.bringToFront`, and automatic
       deference whenever `login_acct_<N>.marker` is active.
  3. 8-verb compatibility adapter (`CDPRunner`):
     - Drop-in `runner(args, stdin_text=..., timeout=...)` adapter matching
       `web_worker.py`'s existing contract (`tab create`, `tab close`, `tab list`,
       `goto`, `eval`, `snapshot --interactive`, `click`, `fill`, `upload`).
"""

from __future__ import annotations

import base64
from collections import deque
import contextlib
import ctypes
from ctypes import wintypes
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import parse_qsl, quote, urlparse, urlunparse
import urllib.error
import urllib.request

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import bridge_server  # noqa: E402

VALID_BROWSER_DRIVERS = ("orca", "cdp")
DEFAULT_BROWSER_DRIVER = "orca"
DEFAULT_CDP_HOST = "127.0.0.1"
DEFAULT_CDP_PORT_BASE = 19220
DEFAULT_CDP_WINDOW_SIZE = "1280,900"
MIN_USABLE_CDP_WINDOW_WIDTH = 400
MIN_USABLE_CDP_WINDOW_HEIGHT = 300
OFFSCREEN_WINDOW_COORD_THRESHOLD = -16000
DEFAULT_CDP_RPC_TIMEOUT_SEC = 45.0
DEFAULT_CDP_STARTUP_TIMEOUT_SEC = 20.0
DEFAULT_CDP_PROBE_TIMEOUT_SEC = 6.0
DEFAULT_CDP_WS_VERIFY_TIMEOUT_SEC = 6.0
DEFAULT_CDP_WS_CONNECT_TIMEOUT_SEC = 20.0
DEFAULT_CDP_WS_CLOSE_TIMEOUT_SEC = 5.0
MAX_WS_HEADER_BYTES = 64 * 1024
MAX_WS_FRAME_BYTES = 64 * 1024 * 1024

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

SW_SHOWNORMAL = 1
SW_SHOWNOACTIVATE = 4
SW_RESTORE = 9
HWND_BOTTOM = 1
SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_NOACTIVATE = 0x0010
LSFW_LOCK = 1
LSFW_UNLOCK = 2

_FG_LOCK_MUTEX = threading.Lock()
_FG_LOCK_DEPTH = 0
_FG_LOCK_HELD = False
_FG_LOCK_UNLOCK_FAILURES = 0

LOGIN_MARKER_PREFIX = "login_acct_"
LOGIN_MARKER_SUFFIX = ".marker"

_STATIC_CDP_PATH_SEGMENTS = frozenset({
    "devtools",
    "browser",
    "page",
    "json",
    "version",
    "list",
    "protocol",
    "new",
    "close",
    "activate",
    "cdp",
    "ws",
    "api",
    "v1",
    "v2",
    "<redacted>",
})
_URL_IN_TEXT_RE = re.compile(r"(?:https?|wss?)://(?:<redacted>|[^\s\"'<>)\]},;])+", re.IGNORECASE)

_ALLOWED_BROWSER_EXE_BASENAMES = frozenset({
    "chrome",
    "chrome.exe",
    "msedge",
    "msedge.exe",
    "chromium",
    "chromium.exe",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "google chrome",
    "microsoft edge",
})

CDP_CONFIG_EXTRA_KEYS = (
    "browser_driver",
    "browser_exe",
    "cdp_port_base",
    "cdp_endpoints",
    "chrome_profiles_dir",
    "cdp_window_size",
    "cdp_startup_timeout_sec",
    "cdp_headless",
)

# Role normalization map from Chromium AXTree roles to Orca-compatible snapshot roles.
_INTERACTIVE_ROLE_MAP: dict[str, str] = {
    "button": "button",
    "togglebutton": "button",
    "popupbutton": "button",
    "disclosuretriangle": "button",
    "link": "link",
    "textbox": "textbox",
    "textfield": "textbox",
    "textarea": "textbox",
    "searchbox": "searchbox",
    "menuitem": "menuitem",
    "menuitemradio": "menuitemradio",
    "menuitemcheckbox": "menuitemcheckbox",
    "option": "option",
    "menulistoption": "option",
    "listboxoption": "option",
    "checkbox": "checkbox",
    "radio": "radio",
    "radiobutton": "radio",
    "switch": "switch",
    "tab": "tab",
    "combobox": "combobox",
    "comboboxgrouping": "combobox",
    "comboboxmenubutton": "combobox",
    "slider": "slider",
    "spinbutton": "spinbutton",
    "treeitem": "treeitem",
}
_ALERT_ROLES = frozenset({"alert", "alertdialog"})
_HEADING_ROLES = frozenset({"heading"})
_NAMED_CONTAINER_ROLES = frozenset({"dialog"})
_UNNAMED_KEEP_ROLES = frozenset({"textbox", "searchbox", "combobox"})

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def sanitize_cdp_url(url: str) -> str:
    """Strip credentials, query params, fragments, and token-like path segments from a CDP URL."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
    except Exception:
        return "<redacted-url>"
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https", "ws", "wss") or not parsed.hostname:
        if "://" in raw:
            prefix = raw.split("://", 1)[0]
            return f"{prefix}://<redacted>"
        return raw

    host = parsed.hostname
    host_fmt = f"[{host}]" if ":" in host else host
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt

    clean_segments: list[str] = []
    for seg in (parsed.path or "").split("/"):
        if not seg:
            continue
        if seg.lower() in _STATIC_CDP_PATH_SEGMENTS:
            clean_segments.append(seg)
        else:
            clean_segments.append("<redacted>")
    clean_path = ("/" + "/".join(clean_segments)) if clean_segments else ""
    return urlunparse((scheme, netloc, clean_path, "", "", ""))


def _extract_url_secret_fragments(url: str) -> list[str]:
    """Extract raw sensitive components (userinfo, query values, non-static path segments) for redaction."""
    secrets_found: list[str] = []
    try:
        parsed = urlparse(str(url or "").strip())
    except Exception:
        return secrets_found
    for part in (parsed.username, parsed.password, parsed.fragment):
        if part and len(part) >= 4:
            secrets_found.append(part)
    if parsed.query:
        if len(parsed.query) >= 4:
            secrets_found.append(parsed.query)
        for _k, v in parse_qsl(parsed.query, keep_blank_values=False):
            if v and len(v) >= 4:
                secrets_found.append(v)
    for seg in (parsed.path or "").split("/"):
        if seg and seg.lower() not in _STATIC_CDP_PATH_SEGMENTS and len(seg) >= 4:
            secrets_found.append(seg)
    # Longest first so partial tokens never leave tails behind.
    return sorted(set(secrets_found), key=len, reverse=True)


def redact_urls_in_text(text: str, *, extra_urls: Iterable[str] = ()) -> str:
    """Sanitize all HTTP/WS URLs and known credential/token fragments embedded in `text`."""
    out = str(text or "")
    if not out:
        return out
    out = _URL_IN_TEXT_RE.sub(lambda m: sanitize_cdp_url(m.group(0)), out)
    for raw_url in extra_urls:
        if not raw_url:
            continue
        for secret in _extract_url_secret_fragments(raw_url):
            if secret in out:
                out = out.replace(secret, "<redacted>")
    return out


_STATIC_PAGE_PATH_SEGMENTS = frozenset({
    "app",
    "u",
    "o",
    "oauth2",
    "v2",
    "v3",
    "auth",
    "signin",
    "servicelogin",
    "accountchooser",
    "signoutoptions",
    "callback",
    "consent",
    "challenge",
    "identifier",
    "pwd",
    "<redacted>",
})


def sanitize_page_url(url: str) -> str:
    """Sanitize a browser/OAuth page URL for logs/JSON: strip userinfo, query (state/code/token), fragment, and secret path tokens."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith(("about:", "chrome:", "edge:")):
        return raw.split("?", 1)[0].split("#", 1)[0]
    try:
        parsed = urlparse(raw)
    except Exception:
        return "<redacted-url>"
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https", "ws", "wss") or not parsed.hostname:
        return sanitize_cdp_url(raw)
    host = parsed.hostname
    host_fmt = f"[{host}]" if ":" in host else host
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt

    clean_segments: list[str] = []
    segs = [s for s in (parsed.path or "").split("/") if s]
    for i, seg in enumerate(segs):
        low = seg.lower()
        if low in _STATIC_PAGE_PATH_SEGMENTS:
            clean_segments.append(seg)
        elif seg.isdigit() and i > 0 and segs[i - 1].lower() == "u" and len(seg) <= 3:
            clean_segments.append(seg)
        else:
            clean_segments.append("<redacted>")
    clean_path = ("/" + "/".join(clean_segments)) if clean_segments else ""
    return urlunparse((scheme, netloc, clean_path, "", "", ""))


def _sanitize_error_obj(error: Any, *, extra_urls: Iterable[str] = ()) -> Any:
    if isinstance(error, str):
        return redact_urls_in_text(error, extra_urls=extra_urls)
    if isinstance(error, dict):
        return {k: _sanitize_error_obj(v, extra_urls=extra_urls) for k, v in error.items()}
    if isinstance(error, list):
        return [_sanitize_error_obj(v, extra_urls=extra_urls) for v in error]
    return error


_CDP_SESSION_NOT_FOUND_RE = re.compile(
    r"session\s+with\s+given\s+id\s+not\s+found",
    re.IGNORECASE,
)
_CDP_TARGET_NOT_FOUND_RE = re.compile(
    r"(?:no\s+target\s+with\s+given\s+id|target\s+with\s+given\s+id\s+not\s+found"
    r"|target\s+(?:has\s+been\s+)?closed|inspected\s+target\s+navigated\s+or\s+closed)",
    re.IGNORECASE,
)


class CDPError(RuntimeError):
    """Raised when Chrome DevTools Protocol returns an RPC error response."""

    def __init__(
        self,
        method: str,
        error: Any,
        *,
        extra_urls: Iterable[str] = (),
        retryable_session_error: bool = False,
    ) -> None:
        self.method = method
        self.error = _sanitize_error_obj(error, extra_urls=extra_urls)
        self.retryable_session_error = bool(retryable_session_error)
        msg = redact_urls_in_text(f"CDP {method} failed: {self.error}", extra_urls=extra_urls)
        super().__init__(msg)


def is_cdp_session_not_found_error(exc: BaseException) -> bool:
    """Return True iff `exc` represents CDP -32001 ('Session with given id not found')."""
    if isinstance(exc, CDPError):
        err = exc.error
        if isinstance(err, dict):
            if err.get("code") == -32001:
                return True
            if _CDP_SESSION_NOT_FOUND_RE.search(str(err.get("message") or "")):
                return True
    return bool(_CDP_SESSION_NOT_FOUND_RE.search(str(exc)))


def is_cdp_target_not_found_error(exc: BaseException) -> bool:
    """Return True iff `exc` indicates a CDP target/tab disappeared or closed."""
    if isinstance(exc, CDPError):
        err = exc.error
        msg = str(err.get("message") or "") if isinstance(err, dict) else str(err or "")
        if _CDP_TARGET_NOT_FOUND_RE.search(msg):
            return True
    return bool(_CDP_TARGET_NOT_FOUND_RE.search(str(exc)))


def is_retryable_cdp_session_error(exc: BaseException) -> bool:
    """Return True iff `exc` is a transient CDP -32001 / target-gone session error safe to retry pre-send."""
    if bool(getattr(exc, "retryable_session_error", False)):
        return True
    if is_cdp_session_not_found_error(exc):
        return True
    if (
        isinstance(exc, CDPError)
        and exc.method == "Target.attachToTarget"
        and is_cdp_target_not_found_error(exc)
    ):
        return True
    return False


_CDP_WS_TRANSIENT_TIMEOUT_RE = re.compile(
    r"websocket handshake timed out|websocket connect timed out"
    r"|timed out reading websocket frame|timed out sending websocket frame",
    re.IGNORECASE,
)
_CDP_WS_TRANSIENT_CONN_RE = re.compile(
    r"websocket connect failed|eof during websocket handshake|unexpected eof on websocket"
    r"|websocket is closed|websocket closed by remote peer",
    re.IGNORECASE,
)


def is_retryable_cdp_transport_error(exc: BaseException) -> bool:
    """Return True iff `exc` is a transient CDP WebSocket transport failure safe to retry pre-send."""
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return True
    msg = str(exc or "")
    if isinstance(exc, TimeoutError) and _CDP_WS_TRANSIENT_TIMEOUT_RE.search(msg):
        return True
    if isinstance(exc, ConnectionError) and _CDP_WS_TRANSIENT_CONN_RE.search(msg):
        return True
    return False


def _cdp_log_warning(message: str) -> None:
    try:
        sys.stderr.write(f"[cdp] WARNING: {redact_urls_in_text(message)}\n")
        sys.stderr.flush()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Config resolution helpers (read config.json extras without modifying bridge_server)
# ---------------------------------------------------------------------------


def load_raw_config_dict(cfg: dict[str, Any] | None) -> dict[str, Any]:
    """Read raw JSON object from `cfg['config_path']` when present on disk."""
    if not isinstance(cfg, dict):
        return {}
    if not cfg.get("config_exists"):
        return {}
    raw_path = cfg.get("config_path")
    if not raw_path:
        return {}
    path = Path(str(raw_path)).expanduser()
    if not path.is_file():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8-sig"))
        return loaded if isinstance(loaded, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def resolve_browser_driver(
    cfg: dict[str, Any] | None = None,
    *,
    driver_override: str | None = None,
) -> str:
    """Resolve effective browser driver (`orca` default, or `cdp`).

    Precedence: `driver_override` > `cfg['browser_driver']` > raw config.json > `'orca'`.
    """
    raw_val: Any = None
    if driver_override is not None and str(driver_override).strip():
        raw_val = driver_override
    elif isinstance(cfg, dict) and cfg.get("browser_driver") is not None and str(cfg.get("browser_driver")).strip():
        raw_val = cfg.get("browser_driver")
    else:
        raw_cfg = load_raw_config_dict(cfg)
        if raw_cfg.get("browser_driver") is not None and str(raw_cfg.get("browser_driver")).strip():
            raw_val = raw_cfg.get("browser_driver")
    driver = str(raw_val or DEFAULT_BROWSER_DRIVER).strip().lower()
    if driver not in VALID_BROWSER_DRIVERS:
        raise ValueError(
            f"Invalid browser_driver {driver!r}; expected one of {VALID_BROWSER_DRIVERS}"
        )
    return driver


def enrich_config(
    cfg: dict[str, Any],
    *,
    driver_override: str | None = None,
) -> dict[str, Any]:
    """Populate CDP-related settings from raw config.json onto `cfg` without overwriting explicit keys."""
    raw = load_raw_config_dict(cfg)
    for key in CDP_CONFIG_EXTRA_KEYS:
        if key not in cfg and key in raw:
            cfg[key] = raw[key]
    cfg["browser_driver"] = resolve_browser_driver(cfg, driver_override=driver_override)
    return cfg


def _parse_account_key(raw_key: Any) -> int | None:
    if isinstance(raw_key, bool):
        return None
    if isinstance(raw_key, int):
        return raw_key if raw_key >= 0 else None
    text = str(raw_key or "").strip()
    if text.lower().startswith("u/"):
        text = text[2:].strip()
    elif text.lower().startswith("acct-"):
        text = text[5:].strip()
    if text.isdigit():
        return int(text)
    return None


def get_cdp_endpoints(cfg: dict[str, Any]) -> dict[int, str]:
    """Extract normalized `{account_index: endpoint_url}` map from `cfg` or raw config.json."""
    raw_cfg = load_raw_config_dict(cfg)
    merged_raw: dict[int, str] = {}

    # 1. Per-account `cdp_endpoint` in raw config `accounts` list (if object entries used).
    raw_accounts = raw_cfg.get("accounts")
    if isinstance(raw_accounts, list):
        for item in raw_accounts:
            if isinstance(item, dict) and item.get("cdp_endpoint"):
                idx = _parse_account_key(item.get("index"))
                ep = str(item["cdp_endpoint"]).strip()
                if idx is not None and ep:
                    merged_raw[idx] = ep

    # 2. Top-level `cdp_endpoints` from raw config.json, then in-memory `cfg` (highest priority).
    for source in (raw_cfg.get("cdp_endpoints"), cfg.get("cdp_endpoints")):
        if not isinstance(source, dict):
            continue
        for k, v in source.items():
            idx = _parse_account_key(k)
            if idx is None or v is None:
                continue
            ep = str(v).strip()
            if not ep:
                merged_raw.pop(idx, None)
                continue
            parsed = urlparse(ep)
            if parsed.scheme.lower() not in ("http", "https", "ws", "wss") or not parsed.netloc:
                raise ValueError(
                    f"Invalid CDP endpoint URL for account {idx}: {sanitize_cdp_url(ep)!r}"
                )
            merged_raw[idx] = ep
    return merged_raw


def extract_cdp_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return a clean merged view of all CDP settings for `cfg`."""
    raw = load_raw_config_dict(cfg)

    def _pick(key: str, default: Any = None) -> Any:
        if key in cfg and cfg[key] is not None:
            return cfg[key]
        if key in raw and raw[key] is not None:
            return raw[key]
        return default

    state_dir = Path(str(cfg.get("state_dir") or bridge_server._default_state_dir())).expanduser()
    profiles_raw = _pick("chrome_profiles_dir")
    profiles_dir = (
        Path(str(profiles_raw)).expanduser()
        if profiles_raw
        else (state_dir / "chrome-profiles")
    )
    port_base_raw = _pick("cdp_port_base", DEFAULT_CDP_PORT_BASE)
    if isinstance(port_base_raw, bool):
        raise ValueError(f"Invalid cdp_port_base: {port_base_raw!r}")
    port_base = int(port_base_raw)
    if port_base < 1024 or port_base > 65000:
        raise ValueError(f"cdp_port_base must be in [1024, 65000], got {port_base}")

    startup_timeout = float(_pick("cdp_startup_timeout_sec", DEFAULT_CDP_STARTUP_TIMEOUT_SEC))
    window_size = str(_pick("cdp_window_size", DEFAULT_CDP_WINDOW_SIZE) or DEFAULT_CDP_WINDOW_SIZE).strip()
    headless_raw = _pick("cdp_headless", False)
    headless = bool(headless_raw) if isinstance(headless_raw, bool) else str(headless_raw).strip().lower() == "true"

    return {
        "browser_driver": resolve_browser_driver(cfg),
        "browser_exe": str(_pick("browser_exe") or "").strip() or None,
        "cdp_port_base": port_base,
        "cdp_endpoints": get_cdp_endpoints(cfg),
        "chrome_profiles_dir": profiles_dir,
        "cdp_window_size": window_size,
        "cdp_startup_timeout_sec": max(1.0, startup_timeout),
        "cdp_headless": headless,
    }


# ---------------------------------------------------------------------------
# Safety guards, login marker, PID & Win32 Z-order helpers
# ---------------------------------------------------------------------------


def _default_browser_user_data_dirs() -> list[Path]:
    """Return standard daily browser User Data directories that MUST NEVER be touched."""
    dirs: list[Path] = []
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            la = Path(local_app)
            dirs.extend([
                la / "Google" / "Chrome" / "User Data",
                la / "Google" / "Chrome Beta" / "User Data",
                la / "Google" / "Chrome SxS" / "User Data",
                la / "Microsoft" / "Edge" / "User Data",
                la / "Chromium" / "User Data",
            ])
        home_la = Path.home() / "AppData" / "Local"
        dirs.extend([
            home_la / "Google" / "Chrome" / "User Data",
            home_la / "Microsoft" / "Edge" / "User Data",
        ])
    elif sys.platform == "darwin":
        app_sup = Path.home() / "Library" / "Application Support"
        dirs.extend([
            app_sup / "Google" / "Chrome",
            app_sup / "Microsoft Edge",
            app_sup / "Chromium",
        ])
    else:
        cfg_dir = Path.home() / ".config"
        dirs.extend([
            cfg_dir / "google-chrome",
            cfg_dir / "microsoft-edge",
            cfg_dir / "chromium",
        ])
    deduped: list[Path] = []
    seen: set[str] = set()
    for d in dirs:
        try:
            r = d.resolve()
        except OSError:
            r = d
        key = os.path.normcase(str(r))
        if key not in seen:
            seen.add(key)
            deduped.append(r)
    return deduped


def assert_safe_profile_dir(profile_dir: Path | str) -> Path:
    """Resolve `profile_dir` and strictly refuse any daily Chrome/Edge User Data path."""
    resolved = Path(profile_dir).expanduser().resolve()
    norm_target = os.path.normcase(str(resolved))
    for forbidden in _default_browser_user_data_dirs():
        norm_forb = os.path.normcase(str(forbidden))
        if norm_target == norm_forb or norm_target.startswith(norm_forb + os.sep):
            raise PermissionError(
                f"Refusing to use default daily browser User Data directory: {resolved}"
            )
    return resolved


def is_pid_alive(pid: int) -> bool:
    """Return True if process `pid` is alive and has not exited."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
            k32.GetExitCodeProcess.restype = ctypes.c_int
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return ctypes.get_last_error() == ERROR_ACCESS_DENIED
            try:
                exit_code = ctypes.c_uint32(0)
                if not k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                return int(exit_code.value) == STILL_ACTIVE
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def login_marker_path(state_dir: Path | str, account: int) -> Path:
    return Path(state_dir) / f"{LOGIN_MARKER_PREFIX}{int(account)}{LOGIN_MARKER_SUFFIX}"


def _login_marker_lock(state_dir: Path | str, account: int) -> bridge_server.PersistentFileLock:
    return bridge_server.PersistentFileLock(
        Path(state_dir) / "locks" / f"login_marker_{int(account)}.lock",
        timeout_sec=10.0,
        poll_sec=0.02,
    )


def read_login_marker(state_dir: Path | str, account: int) -> dict[str, Any] | None:
    path = login_marker_path(state_dir, account)
    if not path.is_file():
        return None
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


def _is_marker_alive_unlocked(
    path: Path,
    *,
    pid_alive_fn: Callable[[int], bool] | None = None,
    creation_time_fn: Callable[[int], int | None] | None = None,
) -> tuple[bool, int | None, str | None]:
    """Check whether `path` represents a live login marker (caller holds marker lock when mutating)."""
    if not path.is_file():
        return False, None, None
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return True, None, None
    if not raw:
        return True, None, None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return True, None, None
    if isinstance(data, dict) and "pid" in data:
        rec_pid = data.get("pid")
        rec_token = data.get("token")
        rec_ct = data.get("creation_time")
        if isinstance(rec_pid, int) and not isinstance(rec_pid, bool) and rec_pid > 0:
            alive_fn = pid_alive_fn or is_pid_alive
            alive = bool(alive_fn(rec_pid))
            ct_mismatch = False
            if alive and isinstance(rec_ct, int) and not isinstance(rec_ct, bool):
                ct_fn = creation_time_fn or (get_process_creation_time if pid_alive_fn is None else None)
                if ct_fn is not None:
                    cur_ct = ct_fn(rec_pid)
                    if cur_ct is not None and cur_ct != rec_ct:
                        ct_mismatch = True
            if alive and not ct_mismatch:
                return True, rec_pid, (str(rec_token) if rec_token is not None else None)
            return False, rec_pid, (str(rec_token) if rec_token is not None else None)
    return True, None, None


def acquire_login_marker(
    state_dir: Path | str,
    account: int,
    *,
    pid: int | None = None,
    token: str | None = None,
    exclusive: bool = False,
    pid_alive_fn: Callable[[int], bool] | None = None,
) -> tuple[Path, str]:
    """Atomically write an owner-tokenized login marker and return `(path, token)`.

    When `exclusive=True`, atomically refuses with `FileExistsError("login_already_in_progress...")`
    if another live login marker already exists for `account` (never overwrites or deletes it).
    """
    eff_pid = int(pid if pid is not None else os.getpid())
    eff_token = str(token or secrets.token_hex(16))
    ct = get_process_creation_time(eff_pid) if eff_pid > 0 else None
    path = login_marker_path(state_dir, account)
    payload: dict[str, Any] = {
        "account": int(account),
        "pid": eff_pid,
        "token": eff_token,
        "created_at": round(time.time(), 3),
    }
    if ct is not None:
        payload["creation_time"] = ct
    with _login_marker_lock(state_dir, account):
        if exclusive:
            live, owner_pid, _owner_tok = _is_marker_alive_unlocked(
                path, pid_alive_fn=pid_alive_fn
            )
            if live:
                raise FileExistsError(
                    f"login_already_in_progress: account {int(account)} already has an active login session"
                    + (f" (pid={owner_pid})" if owner_pid else "")
                )
        bridge_server.atomic_write_json(path, payload)
    return path, eff_token


def write_login_marker(
    state_dir: Path | str,
    account: int,
    *,
    pid: int | None = None,
    token: str | None = None,
) -> Path:
    path, _tok = acquire_login_marker(state_dir, account, pid=pid, token=token)
    return path


def clear_login_marker(
    state_dir: Path | str,
    account: int,
    *,
    token: str | None = None,
) -> bool:
    """Remove `login_acct_<N>.marker` (when `token` is provided, ONLY if the stored token matches)."""
    path = login_marker_path(state_dir, account)
    try:
        with _login_marker_lock(state_dir, account):
            if not path.is_file():
                return False
            if token is not None:
                data = read_login_marker(state_dir, account)
                if not isinstance(data, dict) or data.get("token") != token:
                    return False
            path.unlink(missing_ok=True)
            return True
    except OSError:
        return False


def is_login_active(
    state_dir: Path | str,
    account: int,
    *,
    pid_alive_fn: Callable[[int], bool] | None = None,
    creation_time_fn: Callable[[int], int | None] | None = None,
) -> bool:
    """Return True if an interactive login session is active for `account`.

    Automatically cleans up stale JSON markers whose recorded PID is dead or recycled
    (matching the marker's exact owner token before deletion so a newer session's marker
    is never removed). Plain/non-JSON marker files are treated as fail-safe active.
    """
    path = login_marker_path(state_dir, account)
    if not path.is_file():
        return False
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return True
    if not raw:
        return True
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return True
    if isinstance(data, dict) and "pid" in data:
        rec_pid = data.get("pid")
        rec_token = data.get("token")
        rec_ct = data.get("creation_time")
        if isinstance(rec_pid, int) and not isinstance(rec_pid, bool) and rec_pid > 0:
            alive_fn = pid_alive_fn or is_pid_alive
            alive = bool(alive_fn(rec_pid))
            ct_mismatch = False
            if alive and isinstance(rec_ct, int) and not isinstance(rec_ct, bool):
                ct_fn = creation_time_fn or (get_process_creation_time if pid_alive_fn is None else None)
                if ct_fn is not None:
                    cur_ct = ct_fn(rec_pid)
                    if cur_ct is not None and cur_ct != rec_ct:
                        ct_mismatch = True
            if alive and not ct_mismatch:
                return True
            try:
                with _login_marker_lock(state_dir, account):
                    cur_data = read_login_marker(state_dir, account)
                    if isinstance(cur_data, dict):
                        if rec_token is not None and cur_data.get("token") != rec_token:
                            # A newer login session replaced the marker concurrently.
                            return True
                        if rec_token is None and cur_data.get("pid") != rec_pid:
                            return True
                    path.unlink(missing_ok=True)
            except OSError:
                pass
            return False
    return True


def _set_windows_foreground_lock(lock: bool) -> bool:
    if os.name != "nt":
        return False
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.LockSetForegroundWindow.argtypes = [ctypes.c_uint]
        user32.LockSetForegroundWindow.restype = ctypes.c_int
        return bool(user32.LockSetForegroundWindow(LSFW_LOCK if lock else LSFW_UNLOCK))
    except Exception:
        return False


def get_foreground_lock_state() -> dict[str, Any]:
    """Return a snapshot of the Windows foreground lock state for diagnostics/testing."""
    with _FG_LOCK_MUTEX:
        return {
            "depth": _FG_LOCK_DEPTH,
            "held": _FG_LOCK_HELD,
            "unlock_failures": _FG_LOCK_UNLOCK_FAILURES,
        }


def release_stuck_foreground_lock() -> bool:
    """Retry unlocking OS foreground lock if a prior LSFW_UNLOCK call failed."""
    global _FG_LOCK_HELD
    with _FG_LOCK_MUTEX:
        if not _FG_LOCK_HELD or _FG_LOCK_DEPTH > 0:
            return not _FG_LOCK_HELD
        if _set_windows_foreground_lock(False):
            _FG_LOCK_HELD = False
            return True
        return False


@contextlib.contextmanager
def windows_no_focus_steal_guard(*, active: bool = True) -> Iterator[None]:
    """Strictly micro-scoped, ref-counted Win32 LockSetForegroundWindow guard for Mode B Chrome.

    Rules enforced:
      - Checks the return value of `LSFW_LOCK`; if acquisition fails, does NOT bump depth
        and does NOT call `LSFW_UNLOCK` on exit.
      - Always unlocks in `finally` (including on `KeyboardInterrupt`) only when acquired
        and the last active holder leaves.
      - Never silently clears `_FG_LOCK_HELD` if `LSFW_UNLOCK` fails; records failure count
        so subsequent entries/recovery can retry unlocking cleanly.
      - Must NEVER wrap long network polling or multi-RPC setup sequences.
    """
    global _FG_LOCK_DEPTH, _FG_LOCK_HELD, _FG_LOCK_UNLOCK_FAILURES
    if not active or os.name != "nt":
        yield
        return

    acquired = False
    os_lock_attempted = False
    try:
        with _FG_LOCK_MUTEX:
            if _FG_LOCK_HELD:
                _FG_LOCK_DEPTH += 1
                acquired = True
            else:
                os_lock_attempted = True
                if _set_windows_foreground_lock(True):
                    acquired = True
                    _FG_LOCK_HELD = True
                    _FG_LOCK_DEPTH = 1
                    os_lock_attempted = False
                else:
                    os_lock_attempted = False
        yield
    finally:
        if acquired or os_lock_attempted:
            with _FG_LOCK_MUTEX:
                if acquired and _FG_LOCK_DEPTH > 1:
                    _FG_LOCK_DEPTH -= 1
                elif acquired or (os_lock_attempted and not _FG_LOCK_HELD):
                    unlocked = False
                    for _ in range(3):
                        if _set_windows_foreground_lock(False):
                            unlocked = True
                            break
                    if unlocked:
                        _FG_LOCK_DEPTH = 0
                        _FG_LOCK_HELD = False
                    else:
                        # Do NOT silently clear _FG_LOCK_HELD when OS unlock failed.
                        _FG_LOCK_DEPTH = 0
                        _FG_LOCK_HELD = True
                        _FG_LOCK_UNLOCK_FAILURES += 1
                        sys.stderr.write(
                            "[cdp] WARNING: LockSetForegroundWindow(LSFW_UNLOCK) failed; "
                            "OS foreground lock remains marked held\n"
                        )
                        sys.stderr.flush()


def send_process_windows_to_bottom(pid: int | None) -> int:
    """Push all visible top-level windows owned by `pid` to HWND_BOTTOM without stealing focus."""
    if os.name != "nt" or not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return 0
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        enum_proc_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        user32.EnumWindows.argtypes = [enum_proc_type, ctypes.c_void_p]
        user32.EnumWindows.restype = ctypes.c_int
        user32.GetWindowThreadProcessId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
        user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
        user32.IsWindowVisible.restype = ctypes.c_int
        user32.SetWindowPos.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint,
        ]
        user32.SetWindowPos.restype = ctypes.c_int

        moved = 0

        def _callback(hwnd: int, _lparam: int) -> int:
            nonlocal moved
            win_pid = ctypes.c_uint32(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
            if int(win_pid.value) == pid and user32.IsWindowVisible(hwnd):
                ok = user32.SetWindowPos(
                    hwnd,
                    HWND_BOTTOM,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                )
                if ok:
                    moved += 1
            return 1

        cb = enum_proc_type(_callback)
        user32.EnumWindows(cb, 0)
        return moved
    except Exception:
        return 0


def bring_process_windows_to_front(pid: int | None) -> int:
    """Bring visible top-level windows owned by `pid` to foreground (interactive login only)."""
    if os.name != "nt" or not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return 0
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        enum_proc_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        user32.EnumWindows.argtypes = [enum_proc_type, ctypes.c_void_p]
        user32.EnumWindows.restype = ctypes.c_int
        user32.GetWindowThreadProcessId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
        user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
        user32.IsWindowVisible.restype = ctypes.c_int
        user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
        user32.ShowWindow.restype = ctypes.c_int
        user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
        user32.SetForegroundWindow.restype = ctypes.c_int

        shown = 0

        def _callback(hwnd: int, _lparam: int) -> int:
            nonlocal shown
            win_pid = ctypes.c_uint32(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
            if int(win_pid.value) == pid and user32.IsWindowVisible(hwnd):
                user32.ShowWindow(hwnd, SW_RESTORE)
                user32.SetForegroundWindow(hwnd)
                shown += 1
            return 1

        cb = enum_proc_type(_callback)
        user32.EnumWindows(cb, 0)
        return shown
    except Exception:
        return 0


def _split_command_line(cmdline: str) -> list[str]:
    """Parse a Windows/POSIX command line accurately preserving spaces inside quoted paths."""
    text = str(cmdline or "").strip()
    if not text:
        return []
    # Windows CommandLineToArgvW / CRT rules preserve backslashes unless immediately preceding `"`,
    # handling both `"--user-data-dir=D:\my dir\acct-1"` and `--user-data-dir="D:\my dir\acct-1"`.
    if os.name != "nt" and "\\" not in text and ".exe" not in text.lower():
        try:
            return shlex.split(text, posix=True)
        except ValueError:
            pass

    args: list[str] = []
    buf: list[str] = []
    in_quotes = False
    i = 0
    n = len(text)
    in_token = False

    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n") and not in_quotes:
            if in_token:
                args.append("".join(buf))
                buf.clear()
                in_token = False
            i += 1
            continue

        in_token = True
        if ch == "\\":
            bs_count = 0
            while i < n and text[i] == "\\":
                bs_count += 1
                i += 1
            if i < n and text[i] == '"':
                buf.append("\\" * (bs_count // 2))
                if bs_count % 2 == 1:
                    buf.append('"')
                else:
                    in_quotes = not in_quotes
                i += 1
            else:
                buf.append("\\" * bs_count)
            continue

        if ch == '"':
            if in_quotes and i + 1 < n and text[i + 1] == '"':
                buf.append('"')
                i += 2
            else:
                in_quotes = not in_quotes
                i += 1
            continue

        buf.append(ch)
        i += 1

    if in_token:
        args.append("".join(buf))
    return args


def _is_allowed_browser_exe(arg0: str, configured_exe: str | None = None) -> bool:
    """Verify argv[0] refers to a Chromium/Chrome/Edge browser executable (or configured browser_exe)."""
    raw = str(arg0 or "").strip().strip('"').strip("'")
    if not raw:
        return False
    norm_raw = raw.replace("\\", "/")
    base = norm_raw.rsplit("/", 1)[-1].lower()
    if base in _ALLOWED_BROWSER_EXE_BASENAMES:
        return True
    if configured_exe:
        cfg_norm = str(configured_exe).strip().replace("\\", "/")
        cfg_base = cfg_norm.rsplit("/", 1)[-1].lower()
        if base == cfg_base:
            return True
        try:
            if os.path.normcase(str(Path(raw).resolve())) == os.path.normcase(
                str(Path(configured_exe).expanduser().resolve())
            ):
                return True
        except OSError:
            pass
    return False


def _cmdline_matches_profile_dir(
    cmdline: str,
    profile_dir: Path | str,
    *,
    expected_port: int | None = None,
    browser_exe: str | None = None,
    require_browser_exe: bool = True,
) -> bool:
    """Strictly verify a main browser process argv carries exact `--user-data-dir=<profile_dir>` (and port)."""
    if not cmdline:
        return False
    argv = _split_command_line(cmdline)
    if not argv:
        return False
    if require_browser_exe and not _is_allowed_browser_exe(argv[0], browser_exe):
        return False

    try:
        resolved = str(Path(profile_dir).expanduser().resolve())
    except OSError:
        resolved = str(profile_dir)
    candidates = {
        os.path.normcase(resolved).rstrip("\\/"),
        os.path.normcase(resolved.replace("\\", "/")).rstrip("/"),
    }

    found_user_data_dir: str | None = None
    found_debug_port: int | None = None
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--":
            break
        low = tok.lower()
        if low == "--type" or low.startswith("--type="):
            # Reject renderer/gpu/utility child processes; only the main browser process owns CDP.
            return False
        if low.startswith("--user-data-dir="):
            found_user_data_dir = tok.split("=", 1)[1].strip()
        elif low == "--user-data-dir" and idx + 1 < len(argv):
            idx += 1
            found_user_data_dir = argv[idx].strip()
        elif low.startswith("--remote-debugging-port="):
            port_txt = tok.split("=", 1)[1].strip()
            if port_txt.isdigit():
                found_debug_port = int(port_txt)
        elif low == "--remote-debugging-port" and idx + 1 < len(argv):
            idx += 1
            port_txt = argv[idx].strip()
            if port_txt.isdigit():
                found_debug_port = int(port_txt)
        idx += 1

    if not found_user_data_dir:
        return False
    if expected_port is not None and found_debug_port != int(expected_port):
        return False

    try:
        norm_arg = os.path.normcase(str(Path(found_user_data_dir).resolve())).rstrip("\\/")
    except OSError:
        norm_arg = os.path.normcase(found_user_data_dir).rstrip("\\/")
    norm_slash = os.path.normcase(found_user_data_dir.replace("\\", "/")).rstrip("/")
    return norm_arg in candidates or norm_slash in candidates


def get_process_creation_time(pid: int) -> int | None:
    """Return an OS-unique process start timestamp (FILETIME ticks on Windows, starttime on Linux)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetProcessTimes.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
            ]
            k32.GetProcessTimes.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return None
            try:
                ft_c = wintypes.FILETIME()
                ft_e = wintypes.FILETIME()
                ft_k = wintypes.FILETIME()
                ft_u = wintypes.FILETIME()
                if not k32.GetProcessTimes(
                    handle, ctypes.byref(ft_c), ctypes.byref(ft_e), ctypes.byref(ft_k), ctypes.byref(ft_u)
                ):
                    return None
                return (int(ft_c.dwHighDateTime) << 32) | int(ft_c.dwLowDateTime)
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return None

    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.is_file():
        try:
            raw = proc_stat.read_text(encoding="utf-8", errors="replace")
            rparen = raw.rfind(")")
            if rparen != -1:
                fields = raw[rparen + 2 :].split()
                if len(fields) >= 20 and fields[19].isdigit():
                    return int(fields[19])
        except OSError:
            pass
    return None


def is_pid_descendant_of(
    child_pid: int,
    ancestor_pid: int,
    *,
    max_depth: int = 32,
) -> bool | None:
    """Return True if `child_pid` is `ancestor_pid` or a descendant, False if confirmed not, or None if unknown."""
    if (
        not isinstance(child_pid, int)
        or isinstance(child_pid, bool)
        or child_pid <= 0
        or not isinstance(ancestor_pid, int)
        or isinstance(ancestor_pid, bool)
        or ancestor_pid <= 0
    ):
        return False
    if child_pid == ancestor_pid:
        return True
    limit = max(1, int(max_depth))

    if os.name == "nt":
        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class _PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32FirstW.restype = wintypes.BOOL
            k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32NextW.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if not snap or snap == INVALID_HANDLE_VALUE:
                return None
            ppid_map: dict[int, int] = {}
            try:
                entry = _PROCESSENTRY32W()
                entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
                if not k32.Process32FirstW(snap, ctypes.byref(entry)):
                    return None
                while True:
                    ppid_map[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
                    entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
                    if not k32.Process32NextW(snap, ctypes.byref(entry)):
                        break
            finally:
                k32.CloseHandle(snap)
        except Exception:
            return None

        visited: set[int] = {child_pid}
        cur = child_pid
        for _ in range(limit):
            parent = ppid_map.get(cur)
            if parent is None or parent <= 0 or parent == cur:
                return False
            if parent == ancestor_pid:
                return True
            if parent in visited:
                return False
            visited.add(parent)
            cur = parent
        return False

    if not Path("/proc").is_dir():
        return None
    visited_posix: set[int] = {child_pid}
    cur_posix = child_pid
    for _ in range(limit):
        proc_stat = Path(f"/proc/{cur_posix}/stat")
        try:
            raw = proc_stat.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return False
        except OSError:
            return None
        rparen = raw.rfind(")")
        if rparen == -1:
            return None
        fields = raw[rparen + 2 :].split()
        if len(fields) < 2:
            return None
        try:
            parent_posix = int(fields[1])
        except ValueError:
            return None
        if parent_posix <= 0 or parent_posix == cur_posix:
            return False
        if parent_posix == ancestor_pid:
            return True
        if parent_posix in visited_posix:
            return False
        visited_posix.add(parent_posix)
        cur_posix = parent_posix
    return False


def get_process_cmdline(pid: int) -> str | None:
    """Return full command line of process `pid` (fast NtQueryInformationProcess on Windows)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        PROCESS_COMMAND_LINE_INFORMATION = 60
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            ntdll = ctypes.WinDLL("ntdll")
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if handle:
                try:
                    buf_size = 8192
                    for _ in range(3):
                        buf = ctypes.create_string_buffer(buf_size)
                        ret_len = wintypes.ULONG(0)
                        status = int(
                            ntdll.NtQueryInformationProcess(
                                handle,
                                PROCESS_COMMAND_LINE_INFORMATION,
                                buf,
                                buf_size,
                                ctypes.byref(ret_len),
                            )
                        ) & 0xFFFFFFFF
                        if status == 0:
                            length, _max_len = struct.unpack_from("<HH", buf.raw, 0)
                            if length == 0:
                                return ""
                            ptr_off = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 4
                            ptr_fmt = "<Q" if ptr_off == 8 else "<I"
                            ptr = struct.unpack_from(ptr_fmt, buf.raw, ptr_off)[0]
                            if not ptr:
                                return ""
                            return ctypes.wstring_at(ptr, length // 2)
                        if status in (0xC0000004, 0xC0000023) and ret_len.value > buf_size:
                            buf_size = min(262144, int(ret_len.value) + 256)
                            continue
                        break
                finally:
                    k32.CloseHandle(handle)
        except Exception:
            pass
        # Fallback via Win32_Process for single PID when NtQueryInformationProcess is unavailable.
        try:
            ps_cmd = (
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}' "
                "-ErrorAction SilentlyContinue).CommandLine"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
            )
            out = (proc.stdout or "").strip()
            return out or None
        except Exception:
            return None

    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.is_file():
        try:
            raw = proc_cmd.read_bytes()
            parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
            if parts:
                return " ".join(shlex.quote(p) for p in parts)
        except OSError:
            pass
    try:
        proc = subprocess.run(
            ["ps", "-p", str(int(pid)), "-o", "args="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        out = (proc.stdout or "").strip()
        return out or None
    except Exception:
        return None


def find_listening_pid_on_port(port: int, *, host: str = DEFAULT_CDP_HOST) -> int | None:
    """Return kernel-verified PID listening on local TCP `port` (IPv4 loopback or wildcard)."""
    if not isinstance(port, int) or isinstance(port, bool) or port <= 0 or port > 65535:
        return None
    if os.name == "nt":
        AF_INET = 2
        TCP_TABLE_OWNER_PID_LISTENER = 3
        ERROR_INSUFFICIENT_BUFFER = 122
        try:
            iphlp = ctypes.WinDLL("iphlpapi")
            size = wintypes.DWORD(0)
            rc = int(
                iphlp.GetExtendedTcpTable(
                    None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0
                )
            )
            if rc not in (0, ERROR_INSUFFICIENT_BUFFER) or size.value <= 0:
                return None
            buf_len = int(size.value) + 4096
            tbuf = ctypes.create_string_buffer(buf_len)
            size2 = wintypes.DWORD(buf_len)
            rc2 = int(
                iphlp.GetExtendedTcpTable(
                    tbuf, ctypes.byref(size2), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0
                )
            )
            if rc2 != 0:
                return None
            num = struct.unpack_from("<I", tbuf.raw, 0)[0]
            wanted_ips = {host, "127.0.0.1", "0.0.0.0"}
            fallback_pid: int | None = None
            for i in range(num):
                off = 4 + i * 24
                if off + 24 > len(tbuf.raw):
                    break
                _state, laddr, lport, _raddr, _rport, pid = struct.unpack_from("<6I", tbuf.raw, off)
                host_port = socket.ntohs(lport & 0xFFFF)
                if host_port != port or pid <= 0:
                    continue
                ip_str = socket.inet_ntoa(struct.pack("<I", laddr))
                if ip_str == host:
                    return int(pid)
                if ip_str in wanted_ips and fallback_pid is None:
                    fallback_pid = int(pid)
            return fallback_pid
        except Exception:
            return None

    try:
        proc = subprocess.run(
            ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if line.isdigit():
                return int(line)
    except Exception:
        pass
    return None


def verify_cdp_ws_target_matches_port(ws_url: str, expected_port: int) -> bool:
    """Verify a local CDP WebSocket debugger URL targets loopback `expected_port` and `/devtools/browser/`."""
    raw = str(ws_url or "").strip()
    if not raw:
        return False
    try:
        parsed = urlparse(raw)
    except Exception:
        return False
    if (parsed.scheme or "").lower() not in ("ws", "wss"):
        return False
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return False
    try:
        ws_port = parsed.port
    except ValueError:
        return False
    if ws_port != int(expected_port):
        return False
    return str(parsed.path or "").startswith("/devtools/browser/")


def verify_cdp_ws_identity(
    ws_url: str,
    expected_port: int,
    *,
    expected_browser_version: str | None = None,
    timeout: float = DEFAULT_CDP_WS_VERIFY_TIMEOUT_SEC,
) -> tuple[bool, str]:
    """Connect to local CDP WS target and verify `Browser.getVersion` matches the expected browser."""
    if not verify_cdp_ws_target_matches_port(ws_url, expected_port):
        return False, f"CDP WS URL does not match local port {expected_port}: {sanitize_cdp_url(ws_url)}"
    try:
        with CDPClient(ws_url, connect_timeout=timeout) as cli:
            ver = cli.send("Browser.getVersion", timeout=timeout)
        product = str(ver.get("product") or "").strip()
        if not product:
            return False, "CDP Browser.getVersion returned empty product"
        if expected_browser_version and expected_browser_version.strip():
            if product.lower() != expected_browser_version.strip().lower():
                return (
                    False,
                    f"CDP WS product {product!r} != HTTP /json/version {expected_browser_version!r}",
                )
        return True, "verified"
    except Exception as exc:
        return False, f"CDP WS identity check failed: {redact_urls_in_text(str(exc), extra_urls=[ws_url])}"


def verify_managed_process_identity(
    pid: int | None,
    profile_dir: Path | str,
    port: int,
    *,
    expected_creation_time: int | None = None,
    browser_exe: str | None = None,
    require_port_listener: bool = False,
) -> tuple[bool, str]:
    """Strictly verify a PID belongs to this account's managed browser process (no PID reuse/spoof)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False, "invalid_pid"
    if not is_pid_alive(pid):
        return False, f"pid_{pid}_not_alive"
    if expected_creation_time is not None:
        cur_ct = get_process_creation_time(pid)
        if cur_ct is None or cur_ct != expected_creation_time:
            return False, f"pid_{pid}_creation_time_mismatch"
    cmdline = get_process_cmdline(pid)
    if not cmdline:
        return False, f"pid_{pid}_cmdline_unavailable"
    if not _cmdline_matches_profile_dir(
        cmdline,
        profile_dir,
        expected_port=port,
        browser_exe=browser_exe,
        require_browser_exe=True,
    ):
        return False, f"pid_{pid}_cmdline_profile_or_port_mismatch"
    if require_port_listener:
        listener_pid = find_listening_pid_on_port(port)
        if listener_pid != pid:
            return False, f"port_{port}_listener_mismatch(expected={pid},actual={listener_pid})"
    return True, "verified"


def find_pids_by_profile_dir(
    profile_dir: Path | str,
    *,
    expected_port: int | None = None,
    browser_exe: str | None = None,
) -> list[int]:
    """Return PIDs of main browser processes strictly matching `--user-data-dir=<profile_dir>`."""
    resolved = assert_safe_profile_dir(profile_dir)
    self_pid = os.getpid()
    pids: list[int] = []
    try:
        if os.name == "nt":
            ps_cmd = (
                "Get-CimInstance Win32_Process | "
                "Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and "
                "$_.CommandLine -match '--user-data-dir=' -and $_.CommandLine -notmatch '--type=' } | "
                "Select-Object -Property @{n='pid';e={$_.ProcessId}},@{n='cmdline';e={$_.CommandLine}} | "
                "ConvertTo-Json -Compress"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            raw = (proc.stdout or "").strip()
            if not raw:
                return []
            parsed = json.loads(raw)
            items = parsed if isinstance(parsed, list) else [parsed]
            for item in items:
                if not isinstance(item, dict) or "pid" not in item:
                    continue
                pid = int(item["pid"])
                if pid == self_pid:
                    continue
                if _cmdline_matches_profile_dir(
                    str(item.get("cmdline") or ""),
                    resolved,
                    expected_port=expected_port,
                    browser_exe=browser_exe,
                    require_browser_exe=True,
                ):
                    pids.append(pid)
            return pids

        proc = subprocess.run(
            ["ps", "-eo", "pid=,args="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        for line in (proc.stdout or "").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            cmdline = parts[1]
            if pid == self_pid or "--type=" in cmdline:
                continue
            if _cmdline_matches_profile_dir(
                cmdline,
                resolved,
                expected_port=expected_port,
                browser_exe=browser_exe,
                require_browser_exe=True,
            ):
                pids.append(pid)
    except Exception:
        return []
    return pids


def find_browser_executable(configured_exe: str | None = None) -> str:
    """Locate Chrome (preferred) or Edge executable on the host."""
    if configured_exe:
        cand = Path(configured_exe).expanduser()
        if cand.is_file():
            return str(cand.resolve())
        which_hit = shutil.which(configured_exe)
        if which_hit:
            return which_hit
        raise FileNotFoundError(f"Configured browser_exe not found: {configured_exe}")

    candidates: list[Path] = []
    if os.name == "nt":
        for env_key in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(env_key)
            if not base:
                continue
            bp = Path(base)
            candidates.append(bp / "Google" / "Chrome" / "Application" / "chrome.exe")
        candidates.extend([
            Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        ])
        for env_key in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
            base = os.environ.get(env_key)
            if not base:
                continue
            bp = Path(base)
            candidates.append(bp / "Microsoft" / "Edge" / "Application" / "msedge.exe")
    elif sys.platform == "darwin":
        candidates.extend([
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        ])
    else:
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
            hit = shutil.which(name)
            if hit:
                return hit

    for cand in candidates:
        if cand.is_file():
            return str(cand.resolve())

    for name in ("chrome", "chrome.exe", "msedge", "msedge.exe"):
        hit = shutil.which(name)
        if hit:
            return hit

    raise FileNotFoundError(
        "No Chrome or Edge executable found; install Google Chrome or configure 'browser_exe' in config.json"
    )


def build_chrome_launch_args(
    browser_exe: str,
    profile_dir: Path | str,
    port: int,
    *,
    window_size: str = DEFAULT_CDP_WINDOW_SIZE,
    start_url: str = "about:blank",
    headless: bool = False,
) -> list[str]:
    """Build Mode B Chrome launch arguments (never `--enable-automation`, never default headless)."""
    safe_dir = assert_safe_profile_dir(profile_dir)
    args = [
        str(browser_exe),
        f"--user-data-dir={safe_dir}",
        f"--remote-debugging-address={DEFAULT_CDP_HOST}",
        f"--remote-debugging-port={int(port)}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        f"--window-size={window_size or DEFAULT_CDP_WINDOW_SIZE}",
    ]
    if headless:
        args.append("--headless=new")
    args.append(start_url or "about:blank")
    return args


# ---------------------------------------------------------------------------
# Layer 1: Protocol layer (no-proxy HTTP + RFC 6455 WebSocket + CDPClient)
# ---------------------------------------------------------------------------


def build_no_proxy_opener() -> urllib.request.OpenerDirector:
    """Build an urllib opener with empty ProxyHandler({}) to strictly bypass WinInet/Clash proxies."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def cdp_http_json(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    timeout: float = 5.0,
    opener: urllib.request.OpenerDirector | None = None,
) -> Any:
    """Call a loopback CDP HTTP endpoint (e.g. /json/version) strictly bypassing OS proxies."""
    url = base_url.rstrip("/") + "/" + path.lstrip("/")
    req = urllib.request.Request(url, method=method)
    eff_opener = opener or _NO_PROXY_OPENER
    err_type: type[Exception] | None = None
    err_msg: str | None = None
    try:
        with eff_opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except TimeoutError as exc:
        err_type = TimeoutError
        err_msg = redact_urls_in_text(str(exc), extra_urls=[base_url, url])
    except Exception as exc:
        err_type = ConnectionError
        err_msg = redact_urls_in_text(str(exc), extra_urls=[base_url, url])
    # Raise outside except-block so __context__ and __cause__ never retain raw credentials/tokens.
    assert err_type is not None and err_msg is not None
    raise err_type(err_msg)


def cdp_endpoint_http_base(endpoint_url: str) -> str | None:
    """Return the loopback HTTP base URL for a CDP HTTP or WS endpoint."""
    parsed = urlparse(str(endpoint_url or "").strip())
    scheme = parsed.scheme.lower()
    if not parsed.netloc:
        return None
    if scheme in ("http", "https"):
        return f"{scheme}://{parsed.netloc}"
    if scheme == "ws":
        return f"http://{parsed.netloc}"
    if scheme == "wss":
        return f"https://{parsed.netloc}"
    return None


def cdp_http_list_targets(
    base_url: str,
    *,
    timeout: float = 5.0,
    opener: urllib.request.OpenerDirector | None = None,
) -> list[dict[str, Any]]:
    base = cdp_endpoint_http_base(base_url)
    if not base:
        raise ValueError(f"Unsupported CDP HTTP endpoint URL: {sanitize_cdp_url(base_url)!r}")
    data = cdp_http_json(base, "/json/list", timeout=timeout, opener=opener)
    if not isinstance(data, list):
        raise ValueError("CDP /json/list returned a non-list payload")
    return [item for item in data if isinstance(item, dict)]


def cdp_http_close_target(
    base_url: str,
    target_id: str,
    *,
    timeout: float = 5.0,
    opener: urllib.request.OpenerDirector | None = None,
) -> bool:
    """Close one CDP page target via Chrome's HTTP /json/close/<id> fallback."""
    base = cdp_endpoint_http_base(base_url)
    tid = str(target_id or "").strip()
    if not base or not tid:
        return False
    url = base.rstrip("/") + "/json/close/" + quote(tid, safe="")
    req = urllib.request.Request(url, method="GET")
    eff_opener = opener or _NO_PROXY_OPENER
    try:
        with eff_opener.open(req, timeout=max(0.5, float(timeout))) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            try:
                resp.read()
            except Exception:
                pass
        return 200 <= status < 300
    except urllib.error.HTTPError as exc:
        try:
            exc.read()
        except Exception:
            pass
        return int(getattr(exc, "code", 0) or 0) == 404
    except Exception:
        return False


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    """Fast pure-Python XOR masking for RFC 6455 frames."""
    n = len(data)
    if n == 0:
        return b""
    full_mask = (mask * ((n // 4) + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(full_mask, "big")).to_bytes(n, "big")


class RFC6455WebSocket:
    """Pure standard-library RFC 6455 WebSocket client for Chrome DevTools Protocol.

    Handles:
      - Leftover bytes coalesced right after HTTP 101 `\\r\\n\\r\\n`
      - Client frame masking (4-byte random mask)
      - 7-bit, 16-bit (126), and 64-bit (127) extended payload lengths
      - FIN=0 fragmented message reassembly across continuation frames
      - Interleaved Ping (0x9) -> automatic Pong (0xA) response, Pong (0xA), Close (0x8)
      - Hard monotonic per-operation timeouts and clean idempotent shutdown
    """

    def __init__(
        self,
        ws_url: str,
        *,
        connect_timeout: float = 10.0,
        sock: socket.socket | None = None,
    ) -> None:
        self._raw_ws_url = str(ws_url or "")
        self.ws_url = sanitize_cdp_url(self._raw_ws_url)
        self._buf = bytearray()
        self._write_lock = threading.Lock()
        self._closed = False
        self._handshake_done = False
        self._close_sent = False
        self._sock: socket.socket | None = None

        parsed = urlparse(self._raw_ws_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("ws", "wss"):
            raise ValueError(f"Unsupported WebSocket URL scheme: {self.ws_url!r}")
        host = parsed.hostname
        if not host:
            raise ValueError(f"Missing host in WebSocket URL: {self.ws_url!r}")
        port = parsed.port or (443 if scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        conn_err_type: type[Exception] | None = None
        conn_err_msg: str | None = None
        raw_sock: socket.socket | None = None
        try:
            raw_sock = sock or socket.create_connection((host, port), timeout=connect_timeout)
        except TimeoutError as exc:
            conn_err_type = TimeoutError
            conn_err_msg = redact_urls_in_text(
                f"WebSocket connect timed out for {self.ws_url}: {exc}", extra_urls=[self._raw_ws_url]
            )
        except Exception as exc:
            conn_err_type = ConnectionError
            conn_err_msg = redact_urls_in_text(
                f"WebSocket connect failed for {self.ws_url}: {exc}", extra_urls=[self._raw_ws_url]
            )
        if conn_err_type is not None and conn_err_msg is not None:
            raise conn_err_type(conn_err_msg)
        assert raw_sock is not None

        hs_err_type: type[Exception] | None = None
        hs_err_msg: str | None = None
        try:
            try:
                raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            if scheme == "wss" and sock is None:
                ctx = ssl.create_default_context()
                raw_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            self._sock = raw_sock
            self._perform_handshake(host, port, scheme, path, timeout=connect_timeout)
            self._handshake_done = True
        except TimeoutError as exc:
            self.close(send_close=False)
            hs_err_type = TimeoutError
            hs_err_msg = redact_urls_in_text(str(exc), extra_urls=[self._raw_ws_url])
        except Exception as exc:
            self.close(send_close=False)
            hs_err_type = ConnectionError
            hs_err_msg = redact_urls_in_text(str(exc), extra_urls=[self._raw_ws_url])
        if hs_err_type is not None and hs_err_msg is not None:
            raise hs_err_type(hs_err_msg)

    @property
    def closed(self) -> bool:
        return self._closed or self._sock is None

    def _perform_handshake(
        self, host: str, port: int, scheme: str, path: str, *, timeout: float
    ) -> None:
        assert self._sock is not None
        key_bytes = os.urandom(16)
        sec_key = base64.b64encode(key_bytes).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((sec_key + WS_MAGIC_GUID).encode("ascii")).digest()
        ).decode("ascii")

        default_port = 443 if scheme == "wss" else 80
        host_fmt = f"[{host}]" if ":" in host else host
        host_header = host_fmt if port == default_port else f"{host_fmt}:{port}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {sec_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")

        deadline = time.monotonic() + max(0.5, float(timeout))
        self._sock.settimeout(max(0.1, deadline - time.monotonic()))
        self._sock.sendall(request)

        header_end = -1
        while header_end == -1:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"WebSocket handshake timed out for {self.ws_url}")
            self._sock.settimeout(remaining)
            try:
                chunk = self._sock.recv(4096)
            except socket.timeout:
                raise TimeoutError(f"WebSocket handshake timed out for {self.ws_url}") from None
            if not chunk:
                raise ConnectionError(f"EOF during WebSocket handshake for {self.ws_url}")
            self._buf.extend(chunk)
            header_end = self._buf.find(b"\r\n\r\n")
            if header_end == -1 and len(self._buf) > MAX_WS_HEADER_BYTES:
                raise ConnectionError("WebSocket HTTP response headers exceed maximum size")

        raw_headers = bytes(self._buf[:header_end]).decode("latin-1", errors="replace")
        # Preserve any bytes already received right after \r\n\r\n (TCP coalesced frames).
        del self._buf[: header_end + 4]

        lines = raw_headers.split("\r\n")
        status_line = lines[0] if lines else ""
        if not re.match(r"^HTTP/1\.\d+\s+101(?:\s|$)", status_line):
            raise ConnectionError(f"WebSocket upgrade rejected ({status_line!r}) for {self.ws_url}")

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                lk = k.strip().lower()
                val = v.strip()
                if lk in headers and headers[lk]:
                    headers[lk] = f"{headers[lk]}, {val}"
                else:
                    headers[lk] = val

        upgrade_hdr = headers.get("upgrade", "").strip().lower()
        if upgrade_hdr != "websocket":
            raise ConnectionError(
                f"Invalid Upgrade header in WebSocket handshake: {headers.get('upgrade', '')!r}"
            )
        conn_tokens = [tok.strip().lower() for tok in headers.get("connection", "").split(",") if tok.strip()]
        if "upgrade" not in conn_tokens:
            raise ConnectionError(
                f"Invalid Connection header in WebSocket handshake: {headers.get('connection', '')!r}"
            )
        accept = headers.get("sec-websocket-accept", "")
        if accept != expected_accept:
            raise ConnectionError(
                f"Invalid Sec-WebSocket-Accept header: expected {expected_accept!r}, got {accept!r}"
            )

    def _read_exact(self, n: int, deadline: float) -> bytes:
        if n == 0:
            return b""
        if self._closed or self._sock is None:
            raise ConnectionError("WebSocket is closed")
        while len(self._buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out reading WebSocket frame")
            self._sock.settimeout(remaining)
            need = max(4096, n - len(self._buf))
            try:
                chunk = self._sock.recv(min(need, 262144))
            except socket.timeout as exc:
                raise TimeoutError("Timed out reading WebSocket frame") from exc
            if not chunk:
                raise ConnectionError("Unexpected EOF on WebSocket")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def send_frame(self, opcode: int, payload: bytes, *, fin: bool = True, timeout: float = 15.0) -> None:
        if self._closed or self._sock is None:
            raise ConnectionError("WebSocket is closed")
        b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
        length = len(payload)
        header = bytearray([b0])
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked_payload = _xor_mask(payload, mask)
        wire = bytes(header) + masked_payload
        with self._write_lock:
            if self._closed or self._sock is None:
                raise ConnectionError("WebSocket is closed")
            self._sock.settimeout(max(0.5, float(timeout)))
            try:
                self._sock.sendall(wire)
            except socket.timeout as exc:
                raise TimeoutError("Timed out sending WebSocket frame") from exc

    def send_text(self, text: str, *, timeout: float = 15.0) -> None:
        self.send_frame(0x1, text.encode("utf-8"), fin=True, timeout=timeout)

    def send_pong(self, payload: bytes = b"") -> None:
        self.send_frame(0xA, payload[:125], fin=True, timeout=5.0)

    def _send_close_once(self, payload: bytes = b"", *, timeout: float = 0.5) -> None:
        """Send at most one polite RFC 6455 Close frame."""
        with self._write_lock:
            if self._close_sent or not self._handshake_done or self._sock is None:
                return
            self._close_sent = True
            body = payload[:125]
            mask = os.urandom(4)
            wire = bytes([0x88, 0x80 | len(body)]) + mask + _xor_mask(body, mask)
            try:
                self._sock.settimeout(max(0.1, float(timeout)))
                self._sock.sendall(wire)
            except Exception:
                pass

    def recv_message(self, timeout: float = DEFAULT_CDP_RPC_TIMEOUT_SEC) -> tuple[int, bytes]:
        """Receive one complete RFC 6455 data message (text or binary), auto-handling control frames."""
        deadline = time.monotonic() + max(0.05, float(timeout))
        frag_opcode: int | None = None
        frag_chunks: list[bytes] = []
        frag_total = 0

        while True:
            hdr = self._read_exact(2, deadline)
            b0, b1 = hdr[0], hdr[1]
            fin = bool(b0 & 0x80)
            rsv = b0 & 0x70
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F

            # RFC 6455 §5.2: RSV1/RSV2/RSV3 MUST be 0 when no extension is negotiated.
            if rsv != 0:
                self.close(send_close=False)
                raise ConnectionError(f"Received WebSocket frame with non-zero RSV bits: 0x{rsv:02x}")
            # RFC 6455 §5.1: server-to-client frames MUST NOT be masked.
            if masked:
                self.close(send_close=False)
                raise ConnectionError("Received masked WebSocket frame from server")

            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2, deadline))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8, deadline))
            if length > MAX_WS_FRAME_BYTES:
                self.close(send_close=False)
                raise ConnectionError(f"WebSocket frame too large: {length} bytes")

            payload = self._read_exact(length, deadline)

            # Control frames (0x8..0xF) may appear interleaved inside fragmented messages.
            if opcode >= 0x8:
                if not fin or length > 125:
                    self.close(send_close=False)
                    raise ConnectionError(f"Malformed WebSocket control frame opcode={opcode}")
                if opcode == 0x9:  # Ping -> reply Pong immediately with same payload
                    self.send_pong(payload)
                    continue
                if opcode == 0xA:  # Pong -> ignore
                    continue
                if opcode == 0x8:  # Close -> reply with ONE Close frame and close socket cleanly
                    self._send_close_once(payload[:2], timeout=1.0)
                    self.close(send_close=False)
                    raise ConnectionError("WebSocket closed by remote peer")
                self.close(send_close=False)
                raise ConnectionError(f"Unsupported WebSocket control opcode: {opcode}")

            if opcode in (0x1, 0x2):
                if frag_opcode is not None:
                    self.close(send_close=False)
                    raise ConnectionError("Received new data frame while fragmented message incomplete")
                if fin:
                    return opcode, payload
                frag_opcode = opcode
                frag_chunks = [payload]
                frag_total = len(payload)
            elif opcode == 0x0:
                if frag_opcode is None:
                    self.close(send_close=False)
                    raise ConnectionError("Received unexpected WebSocket continuation frame")
                frag_total += len(payload)
                if frag_total > MAX_WS_FRAME_BYTES:
                    self.close(send_close=False)
                    raise ConnectionError(f"Fragmented WebSocket message too large: {frag_total} bytes")
                frag_chunks.append(payload)
                if fin:
                    return frag_opcode, b"".join(frag_chunks)
            else:
                self.close(send_close=False)
                raise ConnectionError(f"Unsupported WebSocket data opcode: {opcode}")

    def close(self, *, send_close: bool = True) -> None:
        if self._closed:
            return
        if send_close and self._handshake_done and not self._close_sent:
            self._send_close_once(b"", timeout=0.3)
        self._closed = True
        sock = self._sock
        self._sock = None
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


class CDPClient:
    """Thread-safe synchronous CDP JSON-RPC client built on `RFC6455WebSocket`."""

    def __init__(
        self,
        ws_url: str,
        *,
        connect_timeout: float = 10.0,
        ws: RFC6455WebSocket | None = None,
    ) -> None:
        self._raw_ws_url = str(ws_url or "")
        self.ws_url = sanitize_cdp_url(self._raw_ws_url)
        self._ws = ws if ws is not None else RFC6455WebSocket(ws_url, connect_timeout=connect_timeout)
        self._lock = threading.RLock()
        self._next_id = 0
        self._broken = False
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=200)

    def is_open(self) -> bool:
        return not self._broken and not self._ws.closed

    def drain_events(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._recent_events)
            self._recent_events.clear()
            return items

    def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        timeout: float = DEFAULT_CDP_RPC_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        with self._lock:
            if not self.is_open():
                raise ConnectionError(f"CDPClient is closed (method={method})")
            self._next_id += 1
            req_id = self._next_id
            payload: dict[str, Any] = {"id": req_id, "method": method}
            if params is not None:
                payload["params"] = params
            if session_id:
                payload["sessionId"] = session_id

            deadline = time.monotonic() + max(0.1, float(timeout))
            try:
                self._ws.send_text(
                    json.dumps(payload, ensure_ascii=False),
                    timeout=min(15.0, max(0.5, deadline - time.monotonic())),
                )
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(f"CDP {method} timed out after {timeout:.1f}s")
                    opcode, raw = self._ws.recv_message(timeout=remaining)
                    if opcode != 0x1:
                        continue
                    msg = json.loads(raw.decode("utf-8", errors="replace"))
                    if not isinstance(msg, dict):
                        continue
                    if "id" not in msg:
                        self._recent_events.append(msg)
                        continue
                    if msg.get("id") != req_id:
                        continue
                    if "error" in msg:
                        raise CDPError(method, msg["error"], extra_urls=[self._raw_ws_url])
                    res = msg.get("result")
                    return res if isinstance(res, dict) else {}
            except CDPError:
                raise
            except Exception:
                # Close socket on transport/timeout desync so next command never reads stale frames.
                self._broken = True
                self._ws.close()
                raise

    def close(self) -> None:
        with self._lock:
            self._broken = True
            self._ws.close()

    def __enter__(self) -> CDPClient:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()


def probe_cdp_endpoint(
    endpoint_url: str,
    *,
    timeout: float = DEFAULT_CDP_PROBE_TIMEOUT_SEC,
    opener: urllib.request.OpenerDirector | None = None,
) -> dict[str, Any]:
    """Probe an HTTP or WS CDP endpoint, returning connectivity, browser version, WS URL, and tab count."""
    t0 = time.monotonic()
    ep = str(endpoint_url or "").strip()
    safe_ep = sanitize_cdp_url(ep)
    parsed = urlparse(ep)
    scheme = parsed.scheme.lower()
    if scheme in ("http", "https"):
        try:
            ver = cdp_http_json(ep, "/json/version", timeout=timeout, opener=opener)
            if not isinstance(ver, dict) or not ver.get("webSocketDebuggerUrl"):
                return {
                    "ok": False,
                    "endpoint": safe_ep,
                    "error": "missing webSocketDebuggerUrl in /json/version",
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                }
            open_tabs = 0
            try:
                targets = cdp_http_json(ep, "/json/list", timeout=min(timeout, 2.0), opener=opener)
                if isinstance(targets, list):
                    open_tabs = sum(
                        1 for t in targets if isinstance(t, dict) and t.get("type") == "page"
                    )
            except Exception:
                pass
            return {
                "ok": True,
                "endpoint": safe_ep,
                "ws_url": str(ver["webSocketDebuggerUrl"]),
                "browser_version": str(ver.get("Browser") or ""),
                "protocol_version": str(ver.get("Protocol-Version") or ""),
                "open_tabs": open_tabs,
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }
        except Exception as exc:
            return {
                "ok": False,
                "endpoint": safe_ep,
                "error": redact_urls_in_text(str(exc), extra_urls=[ep]),
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }

    if scheme in ("ws", "wss"):
        try:
            with CDPClient(ep, connect_timeout=timeout) as client:
                ver = client.send("Browser.getVersion", timeout=timeout)
                tgts = client.send("Target.getTargets", timeout=timeout)
                infos = tgts.get("targetInfos") if isinstance(tgts, dict) else []
                open_tabs = (
                    sum(1 for t in infos if isinstance(t, dict) and t.get("type") == "page")
                    if isinstance(infos, list)
                    else 0
                )
            return {
                "ok": True,
                "endpoint": safe_ep,
                "ws_url": ep,
                "browser_version": str(ver.get("product") or ""),
                "protocol_version": str(ver.get("protocolVersion") or ""),
                "open_tabs": open_tabs,
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }
        except Exception as exc:
            return {
                "ok": False,
                "endpoint": safe_ep,
                "error": redact_urls_in_text(str(exc), extra_urls=[ep]),
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }

    return {
        "ok": False,
        "endpoint": safe_ep,
        "error": f"Unsupported CDP endpoint URL: {safe_ep!r}",
        "latency_ms": int((time.monotonic() - t0) * 1000),
    }


# ---------------------------------------------------------------------------
# Layer 2: Per-account Chrome lifecycle manager
# ---------------------------------------------------------------------------


class ChromeAccountManager:
    """Manages per-account isolated background Chrome instances and external CDP endpoints."""

    def __init__(
        self,
        cfg: dict[str, Any],
        *,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self.cfg = cfg
        self.state_dir = Path(str(cfg.get("state_dir") or bridge_server._default_state_dir())).expanduser()
        cdp_cfg = extract_cdp_config(cfg)
        self.browser_driver: str = cdp_cfg["browser_driver"]
        self.browser_exe: str | None = cdp_cfg["browser_exe"]
        self.cdp_port_base: int = cdp_cfg["cdp_port_base"]
        self.cdp_endpoints: dict[int, str] = cdp_cfg["cdp_endpoints"]
        self.chrome_profiles_dir: Path = cdp_cfg["chrome_profiles_dir"]
        self.window_size: str = cdp_cfg["cdp_window_size"]
        self.startup_timeout_sec: float = cdp_cfg["cdp_startup_timeout_sec"]
        self.headless: bool = cdp_cfg["cdp_headless"]
        self._opener = opener
        self._cached_pids: dict[int, tuple[int, int | None]] = {}
        self._pid_scan_attempted: set[int] = set()

    def external_endpoint(self, account: int) -> str | None:
        return self.cdp_endpoints.get(int(account))

    def is_external(self, account: int) -> bool:
        return int(account) in self.cdp_endpoints

    def account_port(self, account: int) -> int:
        return self.cdp_port_base + int(account)

    def account_profile_dir(self, account: int) -> Path:
        return assert_safe_profile_dir(self.chrome_profiles_dir / f"acct-{int(account)}")

    def endpoint_url(self, account: int) -> str:
        ext = self.external_endpoint(account)
        if ext:
            return ext
        return f"http://{DEFAULT_CDP_HOST}:{self.account_port(account)}"

    def safe_endpoint_url(self, account: int) -> str:
        return sanitize_cdp_url(self.endpoint_url(account))

    def pid_file_path(self, account: int) -> Path:
        return self.state_dir / "chrome-pids" / f"acct-{int(account)}.json"

    def _save_pid_record(
        self,
        account: int,
        pid: int,
        port: int,
        profile_dir: Path,
        *,
        creation_time: int | None = None,
    ) -> None:
        ct = creation_time if creation_time is not None else get_process_creation_time(pid)
        self._cached_pids[int(account)] = (int(pid), ct)
        self._pid_scan_attempted.discard(int(account))
        payload: dict[str, Any] = {
            "account": int(account),
            "pid": int(pid),
            "port": int(port),
            "profile_dir": str(profile_dir),
            "updated_at": round(time.time(), 3),
        }
        if ct is not None:
            payload["creation_time"] = ct
        try:
            bridge_server.atomic_write_json(self.pid_file_path(account), payload)
        except OSError:
            pass

    def _clear_pid_record(self, account: int) -> None:
        self._cached_pids.pop(int(account), None)
        self._pid_scan_attempted.discard(int(account))
        try:
            self.pid_file_path(account).unlink(missing_ok=True)
        except OSError:
            pass

    def _clear_pid_record_if_pid(self, account: int, pid: int | None) -> None:
        acc = int(account)
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            return
        cached = self._cached_pids.get(acc)
        if cached and cached[0] == pid:
            self._cached_pids.pop(acc, None)
        pfile = self.pid_file_path(acc)
        if pfile.is_file():
            try:
                data = json.loads(pfile.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("pid") == pid:
                    pfile.unlink(missing_ok=True)
            except (OSError, json.JSONDecodeError):
                pass

    def _expected_creation_time(self, account: int, pid: int) -> int | None:
        acc = int(account)
        cached = self._cached_pids.get(acc)
        if cached and cached[0] == pid and cached[1] is not None:
            return cached[1]
        pfile = self.pid_file_path(acc)
        if pfile.is_file():
            try:
                data = json.loads(pfile.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("pid") == pid:
                    ct = data.get("creation_time")
                    if isinstance(ct, int) and not isinstance(ct, bool):
                        return ct
            except (OSError, json.JSONDecodeError):
                pass
        return None

    def resolve_known_pid(
        self,
        account: int,
        *,
        scan_processes: bool = False,
        require_port_listener: bool = False,
    ) -> int | None:
        acc = int(account)
        if self.is_external(acc):
            return None
        profile_dir = self.account_profile_dir(acc)
        port = self.account_port(acc)

        cached = self._cached_pids.get(acc)
        if cached:
            c_pid, c_ct = cached
            ok, _reason = verify_managed_process_identity(
                c_pid,
                profile_dir,
                port,
                expected_creation_time=c_ct,
                browser_exe=self.browser_exe,
                require_port_listener=require_port_listener,
            )
            if ok:
                return c_pid
            self._cached_pids.pop(acc, None)

        pfile = self.pid_file_path(acc)
        if pfile.is_file():
            try:
                data = json.loads(pfile.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    rec_pid = data.get("pid")
                    rec_port = data.get("port")
                    rec_ct = data.get("creation_time")
                    exp_ct = rec_ct if isinstance(rec_ct, int) and not isinstance(rec_ct, bool) else None
                    if (
                        isinstance(rec_pid, int)
                        and not isinstance(rec_pid, bool)
                        and (rec_port is None or rec_port == port)
                    ):
                        ok, _reason = verify_managed_process_identity(
                            rec_pid,
                            profile_dir,
                            port,
                            expected_creation_time=exp_ct,
                            browser_exe=self.browser_exe,
                            require_port_listener=require_port_listener,
                        )
                        if ok:
                            self._cached_pids[acc] = (rec_pid, exp_ct or get_process_creation_time(rec_pid))
                            return rec_pid
            except (OSError, json.JSONDecodeError):
                pass

        # Fast path: check kernel TCP listener PID on this account's exact port.
        listener_pid = find_listening_pid_on_port(port)
        if listener_pid is not None:
            ok, _reason = verify_managed_process_identity(
                listener_pid,
                profile_dir,
                port,
                browser_exe=self.browser_exe,
                require_port_listener=False,
            )
            if ok:
                self._cached_pids[acc] = (listener_pid, get_process_creation_time(listener_pid))
                return listener_pid

        if scan_processes and acc not in self._pid_scan_attempted:
            self._pid_scan_attempted.add(acc)
            pids = find_pids_by_profile_dir(
                profile_dir, expected_port=port, browser_exe=self.browser_exe
            )
            for cand in pids:
                ok, _reason = verify_managed_process_identity(
                    cand,
                    profile_dir,
                    port,
                    browser_exe=self.browser_exe,
                    require_port_listener=require_port_listener,
                )
                if ok:
                    self._cached_pids[acc] = (cand, get_process_creation_time(cand))
                    return cand
        return None

    def check_local_port_listener(self, account: int) -> tuple[str, int | None, str]:
        """Read-only check whether local CDP port is unowned ('none'), verified ours ('managed'), or 'foreign'."""
        acc = int(account)
        if self.is_external(acc):
            return "none", None, "external_endpoint"
        port = self.account_port(acc)
        profile_dir = self.account_profile_dir(acc)
        listener_pid = find_listening_pid_on_port(port)
        if listener_pid is None:
            return "none", None, f"no_listener_on_port_{port}"
        exp_ct = self._expected_creation_time(acc, listener_pid)
        ok_proc, proc_reason = verify_managed_process_identity(
            listener_pid,
            profile_dir,
            port,
            expected_creation_time=exp_ct,
            browser_exe=self.browser_exe,
            require_port_listener=False,
        )
        if ok_proc:
            return "managed", listener_pid, "verified"
        return "foreign", listener_pid, f"foreign_process_on_port_{port}:{proc_reason}"

    def verify_local_endpoint_ownership(
        self,
        account: int,
        probe_res: dict[str, Any] | None = None,
        *,
        verify_ws: bool = True,
        expected_pid: int | None = None,
        expected_creation_time: int | None = None,
        timeout: float = DEFAULT_CDP_WS_VERIFY_TIMEOUT_SEC,
    ) -> tuple[bool, int | None, str]:
        """Strictly verify local CDP port listener, process identity, profile dir, and WS target."""
        acc = int(account)
        if self.is_external(acc):
            return False, None, "external_endpoint_not_locally_managed"
        profile_dir = self.account_profile_dir(acc)
        port = self.account_port(acc)
        eff_timeout = max(0.1, float(timeout))
        probe = (
            probe_res
            if isinstance(probe_res, dict)
            else self.probe_account(acc, timeout=eff_timeout)
        )
        if not probe.get("ok"):
            return False, None, str(probe.get("error") or "endpoint_unreachable")

        ws_url = str(probe.get("ws_url") or "")
        if not verify_cdp_ws_target_matches_port(ws_url, port):
            return False, None, f"cdp_ws_port_or_path_mismatch({sanitize_cdp_url(ws_url)})"

        listener_pid = find_listening_pid_on_port(port)
        if listener_pid is None:
            return False, None, f"no_verified_listener_pid_on_port_{port}"

        if expected_pid is not None and listener_pid != int(expected_pid):
            return (
                False,
                None,
                f"port_{port}_listener_pid_mismatch(expected={expected_pid},actual={listener_pid})",
            )

        exp_ct = (
            expected_creation_time
            if expected_creation_time is not None
            else self._expected_creation_time(acc, listener_pid)
        )
        ok_proc, proc_reason = verify_managed_process_identity(
            listener_pid,
            profile_dir,
            port,
            expected_creation_time=exp_ct,
            browser_exe=self.browser_exe,
            require_port_listener=False,
        )
        if not ok_proc:
            return False, None, f"foreign_process_on_port_{port}:{proc_reason}"

        if verify_ws:
            ok_ws, ws_reason = verify_cdp_ws_identity(
                ws_url,
                port,
                expected_browser_version=str(probe.get("browser_version") or "") or None,
                timeout=eff_timeout,
            )
            if not ok_ws:
                return False, None, ws_reason

        self._save_pid_record(acc, listener_pid, port, profile_dir, creation_time=exp_ct)
        return True, listener_pid, "verified"

    def push_account_to_bottom(self, account: int, *, pid: int | None = None) -> int:
        """Re-assert HWND_BOTTOM on Windows ONLY for a verified managed Chrome (never external/login)."""
        acc = int(account)
        if os.name != "nt" or self.is_external(acc):
            return 0
        if is_login_active(self.state_dir, acc):
            return 0
        profile_dir = self.account_profile_dir(acc)
        port = self.account_port(acc)
        if pid is not None:
            ok, _reason = verify_managed_process_identity(
                pid,
                profile_dir,
                port,
                expected_creation_time=self._expected_creation_time(acc, pid),
                browser_exe=self.browser_exe,
                require_port_listener=False,
            )
            if not ok:
                return 0
            target_pid: int | None = pid
        else:
            target_pid = self.resolve_known_pid(acc, scan_processes=True)
        if not target_pid:
            return 0
        return send_process_windows_to_bottom(target_pid)

    def probe_account(
        self, account: int, *, timeout: float = DEFAULT_CDP_PROBE_TIMEOUT_SEC
    ) -> dict[str, Any]:
        acc = int(account)
        ext = self.external_endpoint(acc)
        ep = ext or self.endpoint_url(acc)
        res = probe_cdp_endpoint(ep, timeout=timeout, opener=self._opener)
        res["account"] = acc
        res["external"] = bool(ext)
        res["port"] = None if ext else self.account_port(acc)
        res["profile_dir"] = None if ext else str(self.account_profile_dir(acc))
        res["login_active"] = is_login_active(self.state_dir, acc)
        return res

    def launch_account(
        self,
        account: int,
        *,
        visible_interactive: bool = False,
        start_url: str = "about:blank",
        wait_ready: bool = True,
        startup_timeout_sec: float | None = None,
        popen_fn: Callable[..., Any] | None = None,
        bind_job_object: bool = False,
    ) -> dict[str, Any]:
        """Launch an isolated Chrome process for `account` (Mode B by default, or visible login)."""
        acc = int(account)
        eff_popen = subprocess.Popen if popen_fn is None else popen_fn
        if self.is_external(acc):
            raise ValueError(
                f"Account {acc} uses external cdp_endpoint ({self.safe_endpoint_url(acc)}); refusing to launch"
            )
        profile_dir = self.account_profile_dir(acc)
        profile_dir.mkdir(parents=True, exist_ok=True)
        port = self.account_port(acc)
        exe = find_browser_executable(self.browser_exe)
        use_headless = False if visible_interactive else self.headless
        cmd = build_chrome_launch_args(
            exe,
            profile_dir,
            port,
            window_size=self.window_size,
            start_url=start_url,
            headless=use_headless,
        )

        job_obj: bridge_server.WindowsJobObject | None = None
        use_fg_guard = (
            os.name == "nt"
            and not visible_interactive
            and eff_popen is subprocess.Popen
            and not is_login_active(self.state_dir, acc)
        )

        def _spawn_proc() -> tuple[Any, bridge_server.WindowsJobObject | None]:
            local_job: bridge_server.WindowsJobObject | None = None
            if eff_popen is subprocess.Popen:
                kwargs: dict[str, Any] = {
                    "stdin": subprocess.DEVNULL,
                    "stdout": subprocess.DEVNULL,
                    "stderr": subprocess.DEVNULL,
                }
                if os.name == "nt":
                    si = subprocess.STARTUPINFO()
                    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                    si.wShowWindow = SW_SHOWNORMAL if visible_interactive else SW_SHOWNOACTIVATE
                    kwargs["startupinfo"] = si
                    if not bind_job_object:
                        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                else:
                    kwargs["start_new_session"] = True
                spawned = subprocess.Popen(cmd, **kwargs)
                if os.name == "nt" and bind_job_object:
                    candidate_job = bridge_server.WindowsJobObject()
                    if candidate_job.assign(spawned):
                        local_job = candidate_job
                    else:
                        candidate_job.close()
                return spawned, local_job
            return eff_popen(cmd), None

        def _settle_first_window_bottom(p_obj: Any, p_pid: int | None, max_wait_sec: float = 1.5) -> bool:
            if not (os.name == "nt" and not visible_interactive and isinstance(p_pid, int) and p_pid > 0):
                return False
            end_t = time.monotonic() + max_wait_sec
            while time.monotonic() < end_t:
                if p_obj.poll() is not None or is_login_active(self.state_dir, acc):
                    return False
                if send_process_windows_to_bottom(p_pid) > 0:
                    return True
                time.sleep(0.02)
            return False

        ep = f"http://{DEFAULT_CDP_HOST}:{port}"
        if not wait_ready:
            # Hold LSFW_LOCK strictly for immediate Popen only (NEVER during SetWindowPos or polling).
            with windows_no_focus_steal_guard(active=use_fg_guard):
                proc, job_obj = _spawn_proc()

            pid = getattr(proc, "pid", None)
            spawn_ct = get_process_creation_time(pid) if isinstance(pid, int) and pid > 0 else None
            if isinstance(pid, int) and pid > 0:
                self._save_pid_record(acc, pid, port, profile_dir, creation_time=spawn_ct)
                if use_fg_guard:
                    t_watch = threading.Thread(
                        target=_settle_first_window_bottom,
                        args=(proc, pid, 1.5),
                        name=f"gww-cdp-zorder-{acc}",
                        daemon=True,
                    )
                    t_watch.start()
            return {
                "ok": True,
                "account": acc,
                "endpoint": ep,
                "port": port,
                "profile_dir": str(profile_dir),
                "pid": pid,
                "creation_time": spawn_ct,
                "proc": proc,
                "job_obj": job_obj,
                "cmd": cmd,
                "adopted": False,
                "external": False,
            }

        eff_timeout = float(
            startup_timeout_sec if startup_timeout_sec is not None else self.startup_timeout_sec
        )
        # Hold LSFW_LOCK strictly for immediate Popen only (NEVER across SetWindowPos or HTTP polling!).
        with windows_no_focus_steal_guard(active=use_fg_guard):
            proc, job_obj = _spawn_proc()

        pid = getattr(proc, "pid", None)
        spawn_ct = get_process_creation_time(pid) if isinstance(pid, int) and pid > 0 else None
        if isinstance(pid, int) and pid > 0:
            self._save_pid_record(acc, pid, port, profile_dir, creation_time=spawn_ct)
        zorder_done = _settle_first_window_bottom(proc, pid, max_wait_sec=1.5)

        last_probe: dict[str, Any] = {}
        deadline = time.monotonic() + max(1.0, eff_timeout)
        while time.monotonic() < deadline:
            if not visible_interactive and isinstance(pid, int) and not zorder_done:
                if self.push_account_to_bottom(acc, pid=pid) > 0:
                    zorder_done = True
            last_probe = probe_cdp_endpoint(ep, timeout=1.5, opener=self._opener)
            if last_probe.get("ok"):
                owned_ok, owned_pid, owned_reason = self.verify_local_endpoint_ownership(
                    acc,
                    last_probe,
                    verify_ws=True,
                    expected_pid=pid if isinstance(pid, int) and proc.poll() is None else None,
                    expected_creation_time=spawn_ct if isinstance(pid, int) and proc.poll() is None else None,
                )
                if not owned_ok or owned_pid is None:
                    # If our spawned process is still alive (or handed off to an unverified listener),
                    # clean up ONLY our own proc and strictly refuse to control the unverified port!
                    self.stop_account(
                        acc,
                        proc=proc,
                        job_obj=job_obj,
                        expected_creation_time=spawn_ct,
                        force_login=True,
                    )
                    raise PermissionError(
                        f"Account {acc} local CDP port {port} failed ownership verification after launch "
                        f"({owned_reason}); refusing to control unverified process"
                    )
                if not visible_interactive:
                    self.push_account_to_bottom(acc, pid=owned_pid)
                return {
                    **last_probe,
                    "account": acc,
                    "port": port,
                    "profile_dir": str(profile_dir),
                    "pid": owned_pid,
                    "creation_time": spawn_ct if owned_pid == pid else get_process_creation_time(owned_pid),
                    "proc": proc if owned_pid == pid else None,
                    "job_obj": job_obj if owned_pid == pid else None,
                    "cmd": cmd,
                    "adopted": (owned_pid != pid),
                    "external": False,
                }
            if proc.poll() is not None:
                # Chrome may have handed off to an existing process; ONLY adopt if strict ownership matches!
                re_probe = probe_cdp_endpoint(ep, timeout=1.5, opener=self._opener)
                if re_probe.get("ok"):
                    owned_ok, owned_pid, owned_reason = self.verify_local_endpoint_ownership(
                        acc, re_probe, verify_ws=True
                    )
                    if owned_ok and owned_pid is not None:
                        if not visible_interactive:
                            self.push_account_to_bottom(acc, pid=owned_pid)
                        return {
                            **re_probe,
                            "account": acc,
                            "port": port,
                            "profile_dir": str(profile_dir),
                            "pid": owned_pid,
                            "creation_time": get_process_creation_time(owned_pid),
                            "proc": None,
                            "job_obj": None,
                            "cmd": cmd,
                            "adopted": True,
                            "external": False,
                        }
                    raise PermissionError(
                        f"Refusing to adopt unverified process on port {port} after Chrome handoff: {owned_reason}"
                    )
                break
            time.sleep(0.15)

        # Startup failed -> clean up ONLY our own spawned process tree cleanly.
        self.stop_account(
            acc,
            proc=proc,
            job_obj=job_obj,
            expected_creation_time=spawn_ct,
            force_login=True,
        )
        raise RuntimeError(
            f"Chrome for account {acc} failed to expose CDP at {ep} within {eff_timeout:.1f}s: "
            f"{last_probe.get('error') or 'process exited'}"
        )

    def ensure_running(
        self,
        account: int,
        *,
        visible_interactive: bool = False,
        start_url: str = "about:blank",
        popen_fn: Callable[..., Any] | None = None,
        bind_job_object: bool = False,
        probe_timeout_sec: float = DEFAULT_CDP_PROBE_TIMEOUT_SEC,
        startup_timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Ensure account's CDP endpoint is reachable (adopt verified existing or launch isolated Chrome)."""
        acc = int(account)
        eff_probe_timeout = max(0.1, float(probe_timeout_sec))
        ws_timeout = max(DEFAULT_CDP_WS_VERIFY_TIMEOUT_SEC, eff_probe_timeout)
        ext = self.external_endpoint(acc)
        if ext:
            probe = self.probe_account(acc, timeout=eff_probe_timeout)
            if not probe.get("ok"):
                raise RuntimeError(
                    f"External CDP endpoint for account {acc} is unreachable ({self.safe_endpoint_url(acc)}): "
                    f"{redact_urls_in_text(str(probe.get('error') or ''), extra_urls=[ext])}"
                ) from None
            probe["adopted"] = True
            return probe

        if not visible_interactive and is_login_active(self.state_dir, acc):
            raise RuntimeError(
                f"Account {acc} has active interactive login ({login_marker_path(self.state_dir, acc)}); "
                "refusing to touch or launch background Chrome"
            )

        def _finalize_adopted(probe_res: dict[str, Any], pid: int) -> dict[str, Any]:
            if visible_interactive:
                bring_process_windows_to_front(pid)
            else:
                self.push_account_to_bottom(acc, pid=pid)
            probe_res["adopted"] = True
            probe_res["pid"] = pid
            return probe_res

        def _try_verify_and_adopt(probe_res: dict[str, Any]) -> tuple[dict[str, Any] | None, bool, str]:
            owned_ok, owned_pid, owned_reason = self.verify_local_endpoint_ownership(
                acc, probe_res, verify_ws=True, timeout=ws_timeout
            )
            if owned_ok and owned_pid is not None:
                return _finalize_adopted(probe_res, owned_pid), False, "verified"
            if "CDP WS identity check failed" in owned_reason:
                l_state_ws, _l_pid_ws, _l_reason_ws = self.check_local_port_listener(acc)
                if l_state_ws == "managed":
                    # Transient WS timeout on verified managed Chrome -> retry once before treating as busy.
                    owned_ok2, owned_pid2, owned_reason2 = self.verify_local_endpoint_ownership(
                        acc, probe_res, verify_ws=True, timeout=ws_timeout
                    )
                    if owned_ok2 and owned_pid2 is not None:
                        return _finalize_adopted(probe_res, owned_pid2), False, "verified"
                    if "CDP WS identity check failed" in owned_reason2:
                        l_state_ws2, _l_pid_ws2, _l_reason_ws2 = self.check_local_port_listener(acc)
                        if l_state_ws2 == "managed":
                            return None, True, owned_reason2
                    owned_reason = owned_reason2
            return None, False, owned_reason

        probe = self.probe_account(acc, timeout=eff_probe_timeout)
        managed_ws_busy = False
        if probe.get("ok"):
            adopted_res, managed_ws_busy, owned_reason = _try_verify_and_adopt(probe)
            if adopted_res is not None:
                return adopted_res
            if not managed_ws_busy:
                raise PermissionError(
                    f"Account {acc} local CDP port {self.account_port(acc)} failed ownership verification "
                    f"({owned_reason}); refusing to adopt or control foreign process"
                )

        port = self.account_port(acc)
        l_state, l_pid, l_reason = self.check_local_port_listener(acc)
        if l_state == "foreign":
            raise PermissionError(
                f"Refusing to launch account {acc} on port {port}: "
                f"foreign process listening (pid={l_pid}, reason={l_reason})"
            )

        if l_state == "managed":
            eff_wait = max(
                0.0,
                float(startup_timeout_sec if startup_timeout_sec is not None else self.startup_timeout_sec),
            )
            deadline = time.monotonic() + eff_wait
            while time.monotonic() < deadline:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                time.sleep(min(0.5, remaining))
                retry_probe = self.probe_account(acc, timeout=eff_probe_timeout)
                if retry_probe.get("ok"):
                    owned_ok, owned_pid, owned_reason = self.verify_local_endpoint_ownership(
                        acc, retry_probe, verify_ws=True, timeout=ws_timeout
                    )
                    if owned_ok and owned_pid is not None:
                        return _finalize_adopted(retry_probe, owned_pid)
                    if "CDP WS identity check failed" not in owned_reason:
                        raise PermissionError(
                            f"Account {acc} local CDP port {port} failed ownership verification "
                            f"({owned_reason}); refusing to adopt or control foreign process"
                        )
                l_state, l_pid, l_reason = self.check_local_port_listener(acc)
                if l_state == "foreign":
                    raise PermissionError(
                        f"Refusing to launch account {acc} on port {port}: "
                        f"foreign process listening (pid={l_pid}, reason={l_reason})"
                    )
                if l_state == "none":
                    break

            if l_state == "managed":
                raise TimeoutError(
                    f"Managed Chrome for account {acc} (pid={l_pid}) is listening on port {port} "
                    f"but did not respond to CDP within {eff_wait:.1f}s; refusing to launch duplicate Chrome"
                )

        return self.launch_account(
            acc,
            visible_interactive=visible_interactive,
            start_url=start_url,
            wait_ready=True,
            startup_timeout_sec=startup_timeout_sec,
            popen_fn=popen_fn,
            bind_job_object=bind_job_object,
        )

    def stop_account(
        self,
        account: int,
        *,
        proc: Any = None,
        job_obj: bridge_server.WindowsJobObject | None = None,
        graceful_timeout: float = 3.0,
        force_login: bool = False,
        expected_creation_time: int | None = None,
    ) -> tuple[bool, str | None]:
        """Precisely stop ONLY this account's verified managed isolated Chrome (never external, never `/IM chrome.exe`)."""
        acc = int(account)
        if self.is_external(acc):
            return True, None
        if not force_login and is_login_active(self.state_dir, acc):
            return True, None

        profile_dir = self.account_profile_dir(acc)
        port = self.account_port(acc)

        if proc is not None:
            proc_pid = getattr(proc, "pid", None)
            # If the self-spawned process already exited, NEVER probe the port or send Browser.close
            # to a potentially recycled/replacement process now bound to the same port!
            if proc.poll() is not None:
                self._clear_pid_record_if_pid(acc, proc_pid)
                if job_obj is not None:
                    job_obj.close()
                return True, None

            exp_ct = (
                expected_creation_time
                if expected_creation_time is not None
                else (self._expected_creation_time(acc, proc_pid) if isinstance(proc_pid, int) else None)
            )
            if isinstance(proc_pid, int) and proc_pid > 0 and exp_ct is not None:
                cur_ct = get_process_creation_time(proc_pid)
                if cur_ct is not None and cur_ct != exp_ct:
                    self._clear_pid_record_if_pid(acc, proc_pid)
                    return False, f"Refusing to terminate PID {proc_pid}: process creation_time mismatch"

            # Best-effort graceful Browser.close ONLY when the listening process is verified to be THIS exact proc_pid!
            if isinstance(proc_pid, int) and proc_pid > 0:
                try:
                    probe = probe_cdp_endpoint(self.endpoint_url(acc), timeout=1.5, opener=self._opener)
                    if probe.get("ok") and probe.get("ws_url"):
                        owned_ok, owned_pid, _reason = self.verify_local_endpoint_ownership(
                            acc,
                            probe,
                            verify_ws=True,
                            expected_pid=proc_pid,
                            expected_creation_time=exp_ct,
                        )
                        if owned_ok and owned_pid == proc_pid:
                            with CDPClient(str(probe["ws_url"]), connect_timeout=1.5) as client:
                                client.send("Browser.close", timeout=2.0)
                except Exception:
                    pass

            exited, err = bridge_server.terminate_process_tree(
                proc,
                job_obj=job_obj,
                graceful_timeout=graceful_timeout,
                kill_timeout=3.0,
            )
            if exited:
                self._clear_pid_record_if_pid(acc, proc_pid)
            return exited, err

        # No Popen handle: best-effort graceful Browser.close ONLY after strict local endpoint ownership verification!
        try:
            probe = probe_cdp_endpoint(self.endpoint_url(acc), timeout=1.5, opener=self._opener)
            if probe.get("ok") and probe.get("ws_url"):
                owned_ok, _owned_pid, _reason = self.verify_local_endpoint_ownership(
                    acc, probe, verify_ws=True
                )
                if owned_ok:
                    with CDPClient(str(probe["ws_url"]), connect_timeout=1.5) as client:
                        client.send("Browser.close", timeout=2.0)
        except Exception:
            pass

        # No Popen handle: strictly match verified browser processes carrying exact --user-data-dir & port!
        def _scan_verified_pids() -> list[int]:
            raw_pids = find_pids_by_profile_dir(
                profile_dir, expected_port=port, browser_exe=self.browser_exe
            )
            verified: list[int] = []
            for cand in raw_pids:
                ok, _r = verify_managed_process_identity(
                    cand,
                    profile_dir,
                    port,
                    expected_creation_time=self._expected_creation_time(acc, cand),
                    browser_exe=self.browser_exe,
                    require_port_listener=False,
                )
                if ok:
                    verified.append(cand)
            return verified

        wait_sec = max(0.0, float(graceful_timeout))
        deadline = time.monotonic() + wait_sec
        while True:
            pids = _scan_verified_pids()
            if not pids:
                self._clear_pid_record(acc)
                return True, None
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            time.sleep(min(0.2, rem))

        pids = _scan_verified_pids()
        errors: list[str] = []
        for pid in pids:
            try:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(pid)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        check=False,
                        timeout=10,
                    )
                else:
                    os.kill(pid, signal.SIGTERM)
            except Exception as exc:
                errors.append(f"pid {pid}: {exc}")

        remaining = _scan_verified_pids()
        if not remaining:
            self._clear_pid_record(acc)
            return True, None
        return False, "; ".join(errors) or f"account {acc} Chrome pids still alive: {remaining}"

    def terminate_verified_managed_pid(
        self,
        account: int,
        pid: int,
        *,
        timeout_sec: float = 5.0,
    ) -> tuple[bool, str | None]:
        """Precisely terminate one verified managed Chrome PID tree (never external/login, never `/IM chrome.exe`)."""
        acc = int(account)
        if self.is_external(acc):
            return False, "external_endpoint_not_managed"
        if is_login_active(self.state_dir, acc):
            return False, "login_active"
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            return False, "invalid_pid"

        profile_dir = self.account_profile_dir(acc)
        port = self.account_port(acc)
        exp_ct = self._expected_creation_time(acc, pid)
        ok_id, id_reason = verify_managed_process_identity(
            pid,
            profile_dir,
            port,
            expected_creation_time=exp_ct,
            browser_exe=self.browser_exe,
            require_port_listener=False,
        )
        if not ok_id:
            return False, f"identity_verification_failed:{id_reason}"

        err: str | None = None
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                    timeout=10,
                )
            else:
                os.kill(pid, signal.SIGTERM)
        except Exception as exc:
            err = str(exc)

        deadline = time.monotonic() + max(0.2, float(timeout_sec))
        while is_pid_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.1)

        if is_pid_alive(pid) and os.name != "nt":
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception as exc:
                err = err or str(exc)
            kill_deadline = time.monotonic() + 2.0
            while is_pid_alive(pid) and time.monotonic() < kill_deadline:
                time.sleep(0.1)

        if not is_pid_alive(pid):
            self._clear_pid_record_if_pid(acc, pid)
            return True, None
        return False, err or f"managed Chrome pid={pid} still alive after termination"


# ---------------------------------------------------------------------------
# Layer 3: AXTree formatting & 8-verb CDPRunner compatible with web_worker.py
# ---------------------------------------------------------------------------


def _ax_value(field: Any) -> Any:
    if isinstance(field, dict):
        return field.get("value")
    return field


def _ax_props_dict(node: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for prop in node.get("properties") or ():
        if not isinstance(prop, dict):
            continue
        pname = str(prop.get("name") or "").strip().lower()
        if pname:
            out[pname] = _ax_value(prop.get("value"))
    return out


def _clean_ax_name(raw: Any) -> str:
    text = re.sub(r"\s+", " ", str(raw or "")).strip()
    # Replace literal ASCII double-quote so `role "name" [ref=eN]` stays regex-clean.
    return text.replace('"', "'")


def _collect_descendant_text(
    node_id: str,
    nodes_by_id: dict[str, dict[str, Any]],
    *,
    visited: set[str] | None = None,
) -> str:
    seen = visited if visited is not None else set()
    if node_id in seen:
        return ""
    seen.add(node_id)
    node = nodes_by_id.get(node_id)
    if not node or node.get("ignored"):
        return ""
    role = str(_ax_value(node.get("role")) or "").strip().lower()
    name = _clean_ax_name(_ax_value(node.get("name")))
    parts: list[str] = []
    if role in ("statictext", "inlinetextbox") and name:
        parts.append(name)
    for cid in node.get("childIds") or ():
        sub = _collect_descendant_text(str(cid), nodes_by_id, visited=seen)
        if sub:
            parts.append(sub)
    return " ".join(parts).strip()


def format_ax_tree_snapshot(nodes: list[dict[str, Any]]) -> tuple[str, dict[str, int]]:
    """Convert Chrome `Accessibility.getFullAXTree` nodes into Orca-compatible snapshot lines + ref map.

    Output format per line:
      `role "name" [ref=eN] [pressed=true|false] [checked=true|false] [expanded=true|false] [disabled]`
    """
    nodes_by_id: dict[str, dict[str, Any]] = {}
    for n in nodes or ():
        if isinstance(n, dict) and n.get("nodeId") is not None:
            nodes_by_id[str(n["nodeId"])] = n

    lines: list[str] = []
    ref_map: dict[str, int] = {}
    ref_idx = 0

    for node in nodes or ():
        if not isinstance(node, dict) or node.get("ignored"):
            continue
        raw_role = str(_ax_value(node.get("role")) or "").strip().lower()
        if not raw_role:
            continue

        is_alert = raw_role in _ALERT_ROLES
        is_heading = raw_role in _HEADING_ROLES
        is_named_container = raw_role in _NAMED_CONTAINER_ROLES
        is_non_interactive = is_alert or is_heading or is_named_container
        mapped_role = raw_role if is_non_interactive else _INTERACTIVE_ROLE_MAP.get(raw_role)
        if not mapped_role:
            continue

        backend_id = node.get("backendDOMNodeId")
        has_backend = isinstance(backend_id, int) and not isinstance(backend_id, bool) and backend_id > 0
        if not is_non_interactive and not has_backend:
            continue

        name = _clean_ax_name(_ax_value(node.get("name")))
        if (is_alert or is_heading) and not name and node.get("nodeId") is not None:
            name = _clean_ax_name(_collect_descendant_text(str(node["nodeId"]), nodes_by_id))
        if not name and mapped_role not in _UNNAMED_KEEP_ROLES:
            continue

        props = _ax_props_dict(node)
        tags: list[str] = []
        # Non-interactive contextual landmarks (heading/alert/dialog) keep text without allocating interactive refs.
        if has_backend and not is_non_interactive:
            ref_idx += 1
            ref_tok = f"e{ref_idx}"
            ref_map[f"@{ref_tok}"] = backend_id
            ref_map[ref_tok] = backend_id
            tags.append(f"[ref={ref_tok}]")

        pressed = props.get("pressed")
        if pressed is not None:
            p_low = str(pressed).strip().lower()
            if p_low in ("true", "false", "mixed"):
                tags.append(f"[pressed={p_low}]")

        checked = props.get("checked")
        if checked is not None:
            c_low = str(checked).strip().lower()
            if c_low in ("true", "false", "mixed"):
                tags.append(f"[checked={c_low}]")

        expanded = props.get("expanded")
        if isinstance(expanded, bool):
            tags.append(f"[expanded={'true' if expanded else 'false'}]")

        selected = props.get("selected")
        if selected is True:
            tags.append("[selected=true]")

        disabled = props.get("disabled")
        if disabled is True or str(disabled).strip().lower() == "true":
            tags.append("[disabled]")

        suffix = (" " + " ".join(tags)) if tags else ""
        lines.append(f'{mapped_role} "{name}"{suffix}')

    return "\n".join(lines), ref_map


def parse_upload_files_arg(raw_files: str | list[str]) -> list[str]:
    """Parse upload file paths without corrupting filenames containing commas.

    Accepts:
      - `list[str]`: exact literal file paths (never split on commas, duplicate basenames preserved).
      - `str`: checked as a single existing file path FIRST, then JSON string array, with
        legacy comma-split fallback ONLY when the string is not itself a file or JSON array.
    """
    if isinstance(raw_files, list):
        candidates = [str(x).strip() for x in raw_files if str(x).strip()]
    else:
        raw_str = str(raw_files or "").strip()
        if not raw_str:
            raise ValueError("No upload files specified")
        direct = Path(raw_str).expanduser()
        if direct.is_file():
            candidates = [raw_str]
        elif raw_str.startswith("["):
            try:
                parsed_json = json.loads(raw_str)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON upload files list: {exc}") from None
            if not isinstance(parsed_json, list):
                raise ValueError("JSON upload files argument must be a list of file paths")
            candidates = [str(x).strip() for x in parsed_json if str(x).strip()]
        else:
            candidates = [part.strip() for part in raw_str.split(",") if part.strip()]

    resolved: list[str] = []
    for item in candidates:
        p = Path(item).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Upload file not found: {item}")
        resolved.append(str(p))
    if not resolved:
        raise ValueError("No upload files specified")
    return resolved


def _flag_value(args: list[str], flag: str) -> str | None:
    try:
        idx = args.index(flag)
    except ValueError:
        return None
    if idx + 1 >= len(args):
        raise ValueError(f"Missing value after {flag} in runner args: {args}")
    return args[idx + 1]


def _flag_values(args: list[str], flag: str) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(args):
        if args[i] == flag:
            if i + 1 >= len(args):
                raise ValueError(f"Missing value after {flag} in runner args: {args}")
            out.append(args[i + 1])
            i += 2
            continue
        i += 1
    return out


def _parse_window_size(window_size: str | None) -> tuple[int, int]:
    """Parse `'width,height'` string into clamped usable pixel dimensions."""
    default_w, default_h = 1280, 900
    raw = str(window_size or DEFAULT_CDP_WINDOW_SIZE).strip()
    parts = [p.strip() for p in re.split(r"[,xX]", raw) if p.strip()]
    if len(parts) >= 2:
        try:
            w = int(parts[0])
            h = int(parts[1])
            if w > 0 and h > 0:
                return (
                    max(MIN_USABLE_CDP_WINDOW_WIDTH, w),
                    max(MIN_USABLE_CDP_WINDOW_HEIGHT, h),
                )
        except ValueError:
            pass
    return default_w, default_h


_CLICK_PREPARE_JS = (
    "async function(expectedSelector) {"
    "  if (!this || !this.isConnected) return {ok: false, reason: 'disconnected'};"
    "  if (this.disabled === true || (this.getAttribute && this.getAttribute('aria-disabled') === 'true')) {"
    "    return {ok: false, reason: 'disabled'};"
    "  }"
    "  if (expectedSelector) {"
    "    if (!this.matches || !this.matches(expectedSelector)) {"
    "      return {ok: false, reason: 'selector_mismatch'};"
    "    }"
    "    const all = document.querySelectorAll(expectedSelector);"
    "    if (!all || all.length !== 1 || all[0] !== this) {"
    "      return {ok: false, reason: 'selector_not_unique', matchCount: all ? all.length : 0};"
    "    }"
    "  }"
    "  const waitFrame = () => new Promise(resolve => {"
    "    let done = false;"
    "    const fin = () => { if (!done) { done = true; resolve(); } };"
    "    try {"
    "      if (typeof requestAnimationFrame === 'function') {"
    "        requestAnimationFrame(() => {"
    "          try { requestAnimationFrame(fin); } catch (_) { fin(); }"
    "        });"
    "      }"
    "    } catch (_) {}"
    "    setTimeout(fin, 120);"
    "  });"
    "  if (typeof this.scrollIntoView === 'function') {"
    "    this.scrollIntoView({block: 'center', inline: 'nearest', behavior: 'instant'});"
    "    await waitFrame();"
    "  }"
    "  if (!this.isConnected) return {ok: false, reason: 'disconnected'};"
    "  const cs = window.getComputedStyle ? window.getComputedStyle(this) : null;"
    "  if (cs && (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity || '1') <= 0)) {"
    "    return {ok: false, reason: 'hidden_style'};"
    "  }"
    "  const r = this.getBoundingClientRect ? this.getBoundingClientRect() : null;"
    "  if (!r || !Number.isFinite(r.width) || !Number.isFinite(r.height) || r.width <= 0 || r.height <= 0) {"
    "    return {ok: false, reason: 'zero_rect', width: r ? r.width : 0, height: r ? r.height : 0};"
    "  }"
    "  const cx = r.left + r.width / 2;"
    "  const cy = r.top + r.height / 2;"
    "  const vw = typeof window.innerWidth === 'number' && Number.isFinite(window.innerWidth) ? window.innerWidth : Number((document.documentElement && document.documentElement.clientWidth) || 0);"
    "  const vh = typeof window.innerHeight === 'number' && Number.isFinite(window.innerHeight) ? window.innerHeight : Number((document.documentElement && document.documentElement.clientHeight) || 0);"
    "  if ("
    "    !Number.isFinite(vw) || !Number.isFinite(vh) || vw <= 0 || vh <= 0 ||"
    "    !Number.isFinite(cx) || !Number.isFinite(cy) || cx < 0 || cx >= vw || cy < 0 || cy >= vh"
    "  ) {"
    "    return {"
    "      ok: false, reason: 'off_viewport',"
    "      x: cx, y: cy, width: r.width, height: r.height,"
    "      viewportWidth: vw, viewportHeight: vh"
    "    };"
    "  }"
    "  if (typeof document.elementFromPoint === 'function') {"
    "    const isTargetHit = (hit) => {"
    "      if (!hit) return false;"
    "      if (hit === this) return true;"
    "      try { if (this.contains(hit) || hit.contains(this)) return true; } catch (_) {}"
    "      let cur = this;"
    "      let depth = 0;"
    "      while (cur && depth < 16) {"
    "        depth += 1;"
    "        const root = cur.getRootNode ? cur.getRootNode() : null;"
    "        if (!root || !root.host) break;"
    "        cur = root.host;"
    "        if (cur === hit) return true;"
    "      }"
    "      return false;"
    "    };"
    "    let hit = document.elementFromPoint(cx, cy);"
    "    let matched = false;"
    "    let guard = 0;"
    "    while (hit && guard < 16) {"
    "      guard += 1;"
    "      if (isTargetHit(hit)) { matched = true; break; }"
    "      const sr = hit.shadowRoot;"
    "      if (sr && typeof sr.elementFromPoint === 'function') {"
    "        const next = sr.elementFromPoint(cx, cy);"
    "        if (next && next !== hit) { hit = next; continue; }"
    "      }"
    "      break;"
    "    }"
    "    if (!matched) {"
    "      return {"
    "        ok: false, reason: 'occluded_by_other_element',"
    "        x: cx, y: cy, width: r.width, height: r.height,"
    "        viewportWidth: vw, viewportHeight: vh"
    "      };"
    "    }"
    "  }"
    "  return {ok: true, x: cx, y: cy, width: r.width, height: r.height, viewportWidth: vw, viewportHeight: vh};"
    "}"
)


def _format_off_viewport_detail(rect: dict[str, Any]) -> str:
    parts: list[str] = []
    if "x" in rect or "y" in rect:
        parts.append(f"x={rect.get('x')}, y={rect.get('y')}")
    if "viewportWidth" in rect or "viewportHeight" in rect:
        parts.append(f"viewport={rect.get('viewportWidth')}x{rect.get('viewportHeight')}")
    return f"off_viewport ({', '.join(parts)})" if parts else "off_viewport"


class _PageSession:
    def __init__(self, target_id: str, session_id: str) -> None:
        self.target_id = target_id
        self.session_id = session_id
        self.ref_map: dict[str, int] = {}


class CDPRunner:
    """8-verb runner compatible with `web_worker.py`'s `runner(args, stdin_text=..., timeout=...)`."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        client: CDPClient | None = None,
        manager: ChromeAccountManager | None = None,
        account: int | None = None,
        default_timeout: float = DEFAULT_CDP_RPC_TIMEOUT_SEC,
        sleep_fn: Callable[[float], None] = time.sleep,
        bring_to_front_on_create: bool = True,
        allow_during_login: bool = False,
        http_opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self._raw_endpoint_url = str(endpoint_url or "")
        self.endpoint_url = sanitize_cdp_url(self._raw_endpoint_url)
        self._client = client
        self._manager = manager
        self._account = account
        self.default_timeout = float(default_timeout)
        self._sleep = sleep_fn
        self._bring_to_front_on_create = bool(bring_to_front_on_create)
        self._allow_during_login = bool(allow_during_login)
        self._http_opener = http_opener
        self._sessions: dict[str, _PageSession] = {}
        self._lock = threading.RLock()

    @classmethod
    def for_account(
        cls,
        cfg: dict[str, Any],
        account: int,
        *,
        ensure_started: bool = True,
        bring_to_front_on_create: bool = True,
        allow_during_login: bool = False,
        manager: ChromeAccountManager | None = None,
    ) -> CDPRunner:
        mgr = manager or ChromeAccountManager(cfg)
        if not allow_during_login and not mgr.is_external(account) and is_login_active(mgr.state_dir, account):
            raise RuntimeError(
                f"Account {account} has active interactive login; refusing to open background CDPRunner"
            )
        if ensure_started:
            info = mgr.ensure_running(account)
            ws_url = str(info["ws_url"])
        else:
            info = mgr.probe_account(account)
            if not info.get("ok") or not info.get("ws_url"):
                raise RuntimeError(
                    f"CDP endpoint for account {account} is unavailable ({mgr.safe_endpoint_url(account)}): "
                    f"{redact_urls_in_text(str(info.get('error') or ''), extra_urls=[mgr.endpoint_url(account)])}"
                ) from None
            ws_url = str(info["ws_url"])
        return cls(
            ws_url,
            manager=mgr,
            account=account,
            bring_to_front_on_create=bring_to_front_on_create,
            allow_during_login=allow_during_login,
        )

    def _resolve_ws_url(self) -> str:
        parsed = urlparse(self._raw_endpoint_url)
        if parsed.scheme.lower() in ("ws", "wss"):
            return self._raw_endpoint_url
        probe = probe_cdp_endpoint(self._raw_endpoint_url, timeout=5.0)
        if not probe.get("ok") or not probe.get("ws_url"):
            raise RuntimeError(
                f"Failed to resolve CDP WebSocket URL from {self.endpoint_url}: "
                f"{redact_urls_in_text(str(probe.get('error') or ''), extra_urls=[self._raw_endpoint_url])}"
            ) from None
        return str(probe["ws_url"])

    def _ensure_client(self) -> CDPClient:
        if self._client is not None and self._client.is_open():
            return self._client
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
        self._sessions.clear()
        ws_url = self._resolve_ws_url()
        self._client = CDPClient(ws_url, connect_timeout=DEFAULT_CDP_WS_CONNECT_TIMEOUT_SEC)
        return self._client

    def reset_transport(self) -> None:
        """Discard a broken/closed CDP transport (if any) and clear stale page sessions."""
        with self._lock:
            if self._client is not None and not self._client.is_open():
                try:
                    self._client.close()
                except Exception:
                    pass
                self._client = None
            self._sessions.clear()

    def _http_base_url(self) -> str | None:
        base = cdp_endpoint_http_base(self._raw_endpoint_url)
        if base:
            return base
        if self._manager is not None and self._account is not None:
            try:
                return cdp_endpoint_http_base(self._manager.endpoint_url(self._account))
            except Exception:
                return None
        return None

    def _http_close_target(self, target_id: str, *, timeout: float) -> bool:
        base = self._http_base_url()
        if not base:
            _cdp_log_warning(f"HTTP /json/close fallback unavailable for target {target_id}")
            return False
        ok = cdp_http_close_target(
            base,
            target_id,
            timeout=min(DEFAULT_CDP_WS_CLOSE_TIMEOUT_SEC, max(0.5, float(timeout))),
            opener=self._http_opener,
        )
        if ok:
            sys.stderr.write(f"[cdp] INFO: HTTP /json/close fallback closed target {target_id}\n")
            sys.stderr.flush()
        else:
            _cdp_log_warning(f"HTTP /json/close fallback failed for target {target_id}")
        return ok

    def _close_target_best_effort(self, client: CDPClient | None, target_id: str, *, timeout: float) -> bool:
        if client is not None and client.is_open():
            try:
                res = client.send(
                    "Target.closeTarget",
                    {"targetId": target_id},
                    timeout=min(DEFAULT_CDP_WS_CLOSE_TIMEOUT_SEC, timeout),
                )
                if bool(res.get("success", True)):
                    return True
            except CDPError as exc:
                if is_cdp_target_not_found_error(exc):
                    return True
                _cdp_log_warning(f"Target.closeTarget failed for target {target_id}: {exc}")
            except Exception as exc:
                _cdp_log_warning(
                    f"Target.closeTarget transport error for target {target_id}: {exc}; trying HTTP /json/close"
                )
                self.close()
        return self._http_close_target(target_id, timeout=timeout)

    def _assert_not_blocked_by_login(self, op_name: str) -> None:
        if self._allow_during_login or self._manager is None or self._account is None:
            return
        try:
            if hasattr(self._manager, "is_external") and self._manager.is_external(self._account):
                return
            state_dir = getattr(self._manager, "state_dir", None)
            if state_dir is not None and is_login_active(state_dir, self._account):
                raise RuntimeError(
                    f"Account {self._account} has active interactive login; refusing CDP {op_name}"
                )
        except RuntimeError:
            raise
        except Exception:
            return

    def _is_background_mode(self) -> bool:
        if os.name != "nt" or self._manager is None or self._account is None:
            return False
        try:
            if hasattr(self._manager, "is_external") and self._manager.is_external(self._account):
                return False
            state_dir = getattr(self._manager, "state_dir", None)
            if state_dir is not None and is_login_active(state_dir, self._account):
                return False
        except Exception:
            return False
        return True

    def _reassert_background_zorder(self) -> None:
        if self._allow_during_login:
            return
        if self._manager is not None and self._account is not None:
            try:
                self._manager.push_account_to_bottom(self._account)
            except Exception:
                pass

    def _bring_tab_to_front_safe(self, sess: _PageSession, timeout: float) -> None:
        self._assert_not_blocked_by_login("bringToFront")
        client = self._ensure_client()
        with windows_no_focus_steal_guard(active=self._is_background_mode()):
            try:
                client.send("Page.bringToFront", session_id=sess.session_id, timeout=min(10.0, timeout))
            except CDPError as exc:
                if is_cdp_session_not_found_error(exc):
                    self._invalidate_session(sess.target_id, expected_session_id=sess.session_id)
            except Exception:
                pass
        # Run synchronous Win32 SetWindowPos strictly OUTSIDE LSFW_LOCK!
        self._reassert_background_zorder()

    def _ensure_usable_window_bounds(self, page_id: str, timeout: float) -> bool:
        """Restore a minimized or collapsed Chrome window (e.g. Win32 -32000,-32000 / 500x87) to a usable size."""
        client = self._ensure_client()
        try:
            win_info = client.send(
                "Browser.getWindowForTarget",
                {"targetId": page_id},
                timeout=min(5.0, timeout),
            )
        except Exception:
            return False
        if not isinstance(win_info, dict):
            return False
        window_id = win_info.get("windowId")
        bounds = win_info.get("bounds")
        if (
            not isinstance(window_id, int)
            or isinstance(window_id, bool)
            or not isinstance(bounds, dict)
        ):
            return False

        state = str(bounds.get("windowState") or "").strip().lower()
        raw_left = bounds.get("left")
        raw_top = bounds.get("top")
        raw_width = bounds.get("width")
        raw_height = bounds.get("height")
        left = int(raw_left) if isinstance(raw_left, (int, float)) and not isinstance(raw_left, bool) else None
        top = int(raw_top) if isinstance(raw_top, (int, float)) and not isinstance(raw_top, bool) else None
        width = int(raw_width) if isinstance(raw_width, (int, float)) and not isinstance(raw_width, bool) else None
        height = int(raw_height) if isinstance(raw_height, (int, float)) and not isinstance(raw_height, bool) else None

        is_minimized = state == "minimized"
        is_too_small = (
            (width is not None and width < MIN_USABLE_CDP_WINDOW_WIDTH)
            or (height is not None and height < MIN_USABLE_CDP_WINDOW_HEIGHT)
        )
        is_offscreen = (
            (left is not None and left <= OFFSCREEN_WINDOW_COORD_THRESHOLD)
            or (top is not None and top <= OFFSCREEN_WINDOW_COORD_THRESHOLD)
        )
        if not (is_minimized or is_too_small or is_offscreen):
            return False

        target_w, target_h = _parse_window_size(
            getattr(self._manager, "window_size", DEFAULT_CDP_WINDOW_SIZE)
            if self._manager is not None
            else DEFAULT_CDP_WINDOW_SIZE
        )
        new_bounds: dict[str, Any] = {
            "width": max(target_w, width) if (width is not None and width > 0) else target_w,
            "height": max(target_h, height) if (height is not None and height > 0) else target_h,
        }
        if is_offscreen or left is None or top is None:
            new_bounds["left"] = 40
            new_bounds["top"] = 40

        repaired = False
        with windows_no_focus_steal_guard(active=self._is_background_mode()):
            try:
                if state and state != "normal":
                    client.send(
                        "Browser.setWindowBounds",
                        {"windowId": window_id, "bounds": {"windowState": "normal"}},
                        timeout=min(5.0, timeout),
                    )
                client.send(
                    "Browser.setWindowBounds",
                    {"windowId": window_id, "bounds": new_bounds},
                    timeout=min(5.0, timeout),
                )
                repaired = True
            except Exception:
                repaired = False
        # Run synchronous Win32 SetWindowPos strictly OUTSIDE LSFW_LOCK!
        self._reassert_background_zorder()
        return repaired

    def _invalidate_session(
        self, page_id: str, *, expected_session_id: str | None = None
    ) -> None:
        cur = self._sessions.get(page_id)
        if cur is None:
            return
        if expected_session_id is not None and cur.session_id != expected_session_id:
            return
        self._sessions.pop(page_id, None)

    def _get_session(self, page_id: str, *, timeout: float) -> _PageSession:
        sess = self._sessions.get(page_id)
        if sess is not None:
            return sess
        client = self._ensure_client()
        for attach_try in range(2):
            try:
                attached = client.send(
                    "Target.attachToTarget",
                    {"targetId": page_id, "flatten": True},
                    timeout=timeout,
                )
            except CDPError as exc:
                if is_cdp_session_not_found_error(exc) or is_cdp_target_not_found_error(exc):
                    exc.retryable_session_error = True
                raise
            sid = str(attached.get("sessionId") or "")
            if not sid:
                raise RuntimeError(f"Target.attachToTarget returned empty sessionId for {page_id}")
            sess = _PageSession(page_id, sid)
            self._sessions[page_id] = sess
            detached_during_enable = False
            for domain in ("Page.enable", "DOM.enable", "Runtime.enable", "Accessibility.enable"):
                try:
                    client.send(domain, session_id=sid, timeout=min(10.0, timeout))
                except CDPError as exc:
                    if is_cdp_session_not_found_error(exc):
                        self._invalidate_session(page_id, expected_session_id=sid)
                        if attach_try == 0:
                            detached_during_enable = True
                            break
                        raise
                except Exception:
                    pass
            if not detached_during_enable:
                return sess
        raise RuntimeError(f"Failed to attach stable CDP session for {page_id}")

    def _send_session_idempotent(
        self,
        page_id: str,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float,
        clear_ref_map: bool = False,
    ) -> tuple[_PageSession, dict[str, Any]]:
        """Send an idempotent session-scoped CDP command; on -32001 evict stale session, re-attach once, and retry."""
        sess = self._get_session(page_id, timeout=timeout)
        if clear_ref_map:
            sess.ref_map.clear()
        client = self._ensure_client()
        try:
            res = client.send(
                method,
                params,
                session_id=sess.session_id,
                timeout=timeout,
            )
            return sess, res
        except CDPError as exc:
            if not is_cdp_session_not_found_error(exc):
                raise
            self._invalidate_session(page_id, expected_session_id=sess.session_id)
            try:
                sess = self._get_session(page_id, timeout=timeout)
            except CDPError as attach_exc:
                if is_cdp_session_not_found_error(attach_exc) or is_cdp_target_not_found_error(attach_exc):
                    attach_exc.retryable_session_error = True
                raise attach_exc from exc
            if clear_ref_map:
                sess.ref_map.clear()
            client = self._ensure_client()
            try:
                res = client.send(
                    method,
                    params,
                    session_id=sess.session_id,
                    timeout=timeout,
                )
                return sess, res
            except CDPError as retry_exc:
                if is_cdp_session_not_found_error(retry_exc):
                    self._invalidate_session(page_id, expected_session_id=sess.session_id)
                raise

    def _wait_ready_state(
        self,
        sess: _PageSession,
        *,
        expected_url: str,
        timeout: float,
    ) -> None:
        page_id = sess.target_id
        client = self._ensure_client()
        deadline = time.monotonic() + min(15.0, max(1.0, float(timeout)))
        expect_non_blank = bool(expected_url and expected_url != "about:blank")
        reattach_attempts = 0
        if self._sessions.get(page_id) is None:
            reattach_attempts += 1
            sess = self._get_session(page_id, timeout=min(5.0, max(0.5, deadline - time.monotonic())))
            client = self._ensure_client()
        while time.monotonic() < deadline:
            try:
                res = client.send(
                    "Runtime.evaluate",
                    {
                        "expression": "({state: document.readyState, href: location.href})",
                        "returnByValue": True,
                    },
                    session_id=sess.session_id,
                    timeout=min(5.0, max(0.5, deadline - time.monotonic())),
                )
                val = (res.get("result") or {}).get("value")
                if isinstance(val, dict):
                    state = str(val.get("state") or "")
                    href = str(val.get("href") or "")
                    if state in ("interactive", "complete"):
                        if not expect_non_blank or (href and href != "about:blank"):
                            return
            except CDPError as exc:
                if is_cdp_session_not_found_error(exc):
                    self._invalidate_session(page_id, expected_session_id=sess.session_id)
                    if reattach_attempts < 2:
                        reattach_attempts += 1
                        rem = max(0.5, deadline - time.monotonic())
                        try:
                            sess = self._get_session(page_id, timeout=min(5.0, rem))
                            client = self._ensure_client()
                            continue
                        except CDPError as attach_exc:
                            if is_cdp_session_not_found_error(attach_exc) or is_cdp_target_not_found_error(attach_exc):
                                attach_exc.retryable_session_error = True
                            raise attach_exc from exc
                    raise
            except Exception:
                pass
            self._sleep(0.15)

    def _resolve_target_object_id(
        self,
        sess: _PageSession,
        *,
        element_ref: str | None = None,
        selector: str | None = None,
        timeout: float,
    ) -> str:
        client = self._ensure_client()
        if element_ref:
            key = element_ref.strip()
            backend_id = sess.ref_map.get(key) or sess.ref_map.get(key.lstrip("@"))
            if not backend_id:
                raise RuntimeError(
                    f"Unknown or stale accessibility ref {element_ref!r} on page {sess.target_id}"
                )
            resolved = client.send(
                "DOM.resolveNode",
                {"backendNodeId": backend_id},
                session_id=sess.session_id,
                timeout=timeout,
            )
            obj_id = str((resolved.get("object") or {}).get("objectId") or "")
            if not obj_id:
                raise RuntimeError(f"DOM.resolveNode returned empty objectId for {element_ref!r}")
            return obj_id

        if selector:
            doc = client.send(
                "DOM.getDocument",
                {"depth": 1},
                session_id=sess.session_id,
                timeout=timeout,
            )
            root_id = int((doc.get("root") or {}).get("nodeId") or 0)
            node_id = 0
            if root_id > 0:
                qres = client.send(
                    "DOM.querySelector",
                    {"nodeId": root_id, "selector": selector},
                    session_id=sess.session_id,
                    timeout=timeout,
                )
                node_id = int(qres.get("nodeId") or 0)
            if node_id > 0:
                resolved = client.send(
                    "DOM.resolveNode",
                    {"nodeId": node_id},
                    session_id=sess.session_id,
                    timeout=timeout,
                )
                obj_id = str((resolved.get("object") or {}).get("objectId") or "")
                if obj_id:
                    return obj_id
            # Fallback via Runtime.evaluate in case document root refreshed dynamically.
            eval_res = client.send(
                "Runtime.evaluate",
                {
                    "expression": f"document.querySelector({json.dumps(selector)})",
                    "returnByValue": False,
                },
                session_id=sess.session_id,
                timeout=timeout,
            )
            obj_id = str((eval_res.get("result") or {}).get("objectId") or "")
            if not obj_id:
                raise RuntimeError(f"Element not found for selector {selector!r} on page {sess.target_id}")
            return obj_id

        raise ValueError("Either --element or --selector is required")

    def _release_object(self, sess: _PageSession, object_id: str) -> None:
        try:
            self._ensure_client().send(
                "Runtime.releaseObject",
                {"objectId": object_id},
                session_id=sess.session_id,
                timeout=3.0,
            )
        except Exception:
            pass

    def _cmd_tab_create(self, args: list[str], timeout: float) -> dict[str, Any]:
        self._assert_not_blocked_by_login("tab create")
        url = _flag_value(args, "--url") or "about:blank"
        client = self._ensure_client()
        created = client.send("Target.createTarget", {"url": url}, timeout=timeout)
        target_id = str(created.get("targetId") or "")
        if not target_id:
            raise RuntimeError(f"Target.createTarget returned empty targetId for {url}")
        try:
            sess = self._get_session(target_id, timeout=timeout)
            self._ensure_usable_window_bounds(target_id, timeout)
            if self._bring_to_front_on_create:
                self._bring_tab_to_front_safe(sess, timeout)
            else:
                self._reassert_background_zorder()
            self._wait_ready_state(sess, expected_url=url, timeout=timeout)
            self._reassert_background_zorder()
        except Exception:
            # Best-effort cleanup of ONLY the newly created target so attach/setup errors never leak tabs.
            self._sessions.pop(target_id, None)
            self._close_target_best_effort(client, target_id, timeout=timeout)
            raise
        return {"ok": True, "result": {"browserPageId": target_id}}

    def _cmd_tab_close(self, args: list[str], timeout: float) -> dict[str, Any]:
        page_id = _flag_value(args, "--page")
        if not page_id:
            raise ValueError("tab close requires --page")
        connect_error: Exception | None = None
        try:
            client = self._ensure_client()
        except Exception as exc:
            client = None
            connect_error = exc
            _cdp_log_warning(
                f"tab close WS connect failed for target {page_id}: {exc}; trying HTTP /json/close"
            )
        sess = self._sessions.pop(page_id, None) if client is not None else None
        detach_error: Exception | None = None
        if client is not None and sess is not None:
            try:
                client.send(
                    "Target.detachFromTarget",
                    {"sessionId": sess.session_id},
                    timeout=min(5.0, timeout),
                )
            except CDPError:
                # Benign protocol error (e.g., session already detached); client transport is still healthy.
                pass
            except Exception as exc:
                # Detach is housekeeping only: destroy the broken client but NEVER skip closing the target.
                detach_error = exc
                _cdp_log_warning(
                    f"tab detach failed for target {page_id}: {exc}; continuing to close target"
                )
                self.close()
        close_error: Exception | None = None
        closed = False
        if client is not None and client.is_open():
            try:
                res = client.send("Target.closeTarget", {"targetId": page_id}, timeout=min(10.0, timeout))
                closed = bool(res.get("success", True))
            except CDPError as exc:
                if is_cdp_target_not_found_error(exc):
                    closed = True
                else:
                    close_error = exc
                    _cdp_log_warning(f"Target.closeTarget failed for target {page_id}: {exc}")
            except Exception as exc:
                close_error = exc
                _cdp_log_warning(
                    f"Target.closeTarget transport error for target {page_id}: {exc}; trying HTTP /json/close"
                )
                self.close()
        if not closed:
            closed = self._http_close_target(page_id, timeout=timeout)
        if not closed:
            if connect_error is not None:
                raise connect_error
            if close_error is not None:
                raise close_error
            if detach_error is not None:
                raise detach_error
            raise RuntimeError(f"Failed to close CDP target {page_id}")
        return {"ok": True, "result": {"closed": True}}

    def _cmd_tab_list(self, timeout: float) -> dict[str, Any]:
        client = self._ensure_client()
        res = client.send("Target.getTargets", timeout=timeout)
        infos = res.get("targetInfos") if isinstance(res, dict) else []
        tabs = [
            {
                "browserPageId": str(t.get("targetId") or ""),
                "url": str(t.get("url") or ""),
                "title": str(t.get("title") or ""),
            }
            for t in (infos or ())
            if isinstance(t, dict) and t.get("type") == "page"
        ]
        return {"ok": True, "result": {"tabs": tabs}}

    def _cmd_goto(self, args: list[str], timeout: float) -> dict[str, Any]:
        self._assert_not_blocked_by_login("goto")
        page_id = _flag_value(args, "--page")
        url = _flag_value(args, "--url")
        if not page_id or not url:
            raise ValueError("goto requires --page and --url")
        sess, _ = self._send_session_idempotent(
            page_id,
            "Page.navigate",
            {"url": url},
            timeout=timeout,
            clear_ref_map=True,
        )
        self._wait_ready_state(sess, expected_url=url, timeout=timeout)
        return {"ok": True, "result": {"url": url}}

    def _cmd_eval(self, args: list[str], timeout: float) -> dict[str, Any]:
        page_id = _flag_value(args, "--page")
        expr = _flag_value(args, "--expression")
        if not page_id or expr is None:
            raise ValueError("eval requires --page and --expression")
        _sess, res = self._send_session_idempotent(
            page_id,
            "Runtime.evaluate",
            {
                "expression": expr,
                "awaitPromise": True,
                "returnByValue": True,
            },
            timeout=timeout,
        )
        if "exceptionDetails" in res:
            exc_info = res["exceptionDetails"]
            desc = (exc_info.get("exception") or {}).get("description") or exc_info.get("text") or str(exc_info)
            raise RuntimeError(f"CDP eval exception: {desc}")
        result_obj = res.get("result") or {}
        if "value" in result_obj:
            val = result_obj["value"]
        elif result_obj.get("type") == "undefined":
            val = None
        else:
            val = result_obj.get("unserializableValue")
        return {"ok": True, "result": {"result": val}}

    def _cmd_snapshot(self, args: list[str], timeout: float) -> dict[str, Any]:
        page_id = _flag_value(args, "--page")
        if not page_id:
            raise ValueError("snapshot requires --page")
        sess, tree = self._send_session_idempotent(
            page_id,
            "Accessibility.getFullAXTree",
            {},
            timeout=timeout,
        )
        nodes = tree.get("nodes") if isinstance(tree, dict) else []
        text, ref_map = format_ax_tree_snapshot(nodes if isinstance(nodes, list) else [])
        sess.ref_map = ref_map
        return {"ok": True, "text": text}

    def _cmd_click(self, args: list[str], timeout: float) -> dict[str, Any]:
        self._assert_not_blocked_by_login("click")
        page_id = _flag_value(args, "--page")
        element_ref = _flag_value(args, "--element")
        selector = _flag_value(args, "--selector")
        if not page_id or (not element_ref and not selector):
            raise ValueError("click requires --page and (--element or --selector)")
        sess = self._get_session(page_id, timeout=timeout)
        client = self._ensure_client()
        self._bring_tab_to_front_safe(sess, timeout)

        obj_id: str | None = None
        try:
            obj_id = self._resolve_target_object_id(
                sess, element_ref=element_ref, selector=selector, timeout=timeout
            )
            call_params: dict[str, Any] = {
                "objectId": obj_id,
                "functionDeclaration": _CLICK_PREPARE_JS,
                "arguments": [{"value": selector or ""}],
                "awaitPromise": True,
                "returnByValue": True,
            }

            def _eval_click_rect() -> Any:
                rect_res = client.send(
                    "Runtime.callFunctionOn",
                    call_params,
                    session_id=sess.session_id,
                    timeout=timeout,
                )
                if isinstance(rect_res, dict) and "exceptionDetails" in rect_res:
                    exc_info = rect_res["exceptionDetails"]
                    desc = (
                        (exc_info.get("exception") or {}).get("description")
                        or exc_info.get("text")
                        or str(exc_info)
                    )
                    raise RuntimeError(
                        f"Target element click verification exception on page {page_id}: {desc}"
                    )
                return (rect_res.get("result") or {}).get("value")

            rect = _eval_click_rect()
            if isinstance(rect, dict) and rect.get("ok") is False and rect.get("reason") == "off_viewport":
                if self._ensure_usable_window_bounds(page_id, timeout):
                    self._sleep(0.2)
                    self._bring_tab_to_front_safe(sess, timeout)
                    rect = _eval_click_rect()

            if isinstance(rect, dict) and rect.get("ok") is False:
                reason = str(rect.get("reason") or "verification_failed")
                if reason == "zero_rect":
                    raise RuntimeError(
                        f"Target element is not visible (zero bounding rect) on page {page_id}: "
                        f"{element_ref or selector}"
                    )
                if reason == "off_viewport":
                    raise RuntimeError(
                        f"Target element click verification failed ({_format_off_viewport_detail(rect)}) "
                        f"on page {page_id}: {element_ref or selector}"
                    )
                raise RuntimeError(
                    f"Target element click verification failed ({reason}) on page {page_id}: "
                    f"{element_ref or selector}"
                )
            if not isinstance(rect, dict):
                raise RuntimeError(
                    f"Target element is not visible (zero bounding rect) on page {page_id}: "
                    f"{element_ref or selector}"
                )
            try:
                rect_w = float(rect.get("width") or 0)
                rect_h = float(rect.get("height") or 0)
            except (TypeError, ValueError):
                rect_w, rect_h = 0.0, 0.0
            if not math.isfinite(rect_w) or not math.isfinite(rect_h) or rect_w <= 0 or rect_h <= 0:
                raise RuntimeError(
                    f"Target element is not visible (zero bounding rect) on page {page_id}: "
                    f"{element_ref or selector}"
                )
            try:
                x = float(rect["x"])
                y = float(rect["y"])
            except (KeyError, TypeError, ValueError):
                raise RuntimeError(
                    f"Target element click verification failed ({_format_off_viewport_detail(rect)}) "
                    f"on page {page_id}: {element_ref or selector}"
                ) from None
            if not math.isfinite(x) or not math.isfinite(y) or x < 0.0 or y < 0.0:
                raise RuntimeError(
                    f"Target element click verification failed ({_format_off_viewport_detail(rect)}) "
                    f"on page {page_id}: {element_ref or selector}"
                )
            if "viewportWidth" in rect or "viewportHeight" in rect:
                try:
                    vw = float(rect.get("viewportWidth") or 0)
                    vh = float(rect.get("viewportHeight") or 0)
                except (TypeError, ValueError):
                    vw, vh = 0.0, 0.0
                if (
                    not math.isfinite(vw)
                    or not math.isfinite(vh)
                    or vw <= 0.0
                    or vh <= 0.0
                    or x >= vw
                    or y >= vh
                ):
                    raise RuntimeError(
                        f"Target element click verification failed ({_format_off_viewport_detail(rect)}) "
                        f"on page {page_id}: {element_ref or selector}"
                    )
            client.send(
                "Input.dispatchMouseEvent",
                {"type": "mouseMoved", "x": x, "y": y, "button": "none", "buttons": 0},
                session_id=sess.session_id,
                timeout=timeout,
            )
            client.send(
                "Input.dispatchMouseEvent",
                {"type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1},
                session_id=sess.session_id,
                timeout=timeout,
            )
            client.send(
                "Input.dispatchMouseEvent",
                {"type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1},
                session_id=sess.session_id,
                timeout=timeout,
            )
        except CDPError as exc:
            if is_cdp_session_not_found_error(exc):
                self._invalidate_session(page_id, expected_session_id=sess.session_id)
            raise
        finally:
            if obj_id:
                self._release_object(sess, obj_id)
            self._reassert_background_zorder()

        return {"ok": True, "result": {"clicked": True, "x": x, "y": y}}

    def _cmd_fill(self, args: list[str], stdin_text: str | None, timeout: float) -> dict[str, Any]:
        self._assert_not_blocked_by_login("fill")
        page_id = _flag_value(args, "--page")
        element_ref = _flag_value(args, "--element")
        selector = _flag_value(args, "--selector")
        if not page_id or (not element_ref and not selector):
            raise ValueError("fill requires --page and (--element or --selector)")
        if "--value-stdin" in args:
            value = "" if stdin_text is None else str(stdin_text)
        else:
            val_arg = _flag_value(args, "--value")
            value = "" if val_arg is None else str(val_arg)
        # Normalize CRLF/CR to LF; Input.insertText commits literal text without synthetic Enter keydown.
        normalized = value.replace("\r\n", "\n").replace("\r", "\n")

        sess = self._get_session(page_id, timeout=timeout)
        client = self._ensure_client()
        self._bring_tab_to_front_safe(sess, timeout)

        obj_id: str | None = None
        try:
            obj_id = self._resolve_target_object_id(
                sess, element_ref=element_ref, selector=selector, timeout=timeout
            )
            prep_res = client.send(
                "Runtime.callFunctionOn",
                {
                    "objectId": obj_id,
                    "functionDeclaration": (
                        "function() {"
                        "  let el = this;"
                        "  if (!el) return {ok: false, error: 'null_element'};"
                        "  const tag0 = (el.tagName || '').toLowerCase();"
                        "  const isStd0 = (tag0 === 'input' || tag0 === 'textarea');"
                        "  const isCe0 = Boolean(el.isContentEditable || (el.getAttribute && el.getAttribute('contenteditable') === 'true'));"
                        "  if (!isStd0 && !isCe0 && el.querySelector) {"
                        "    const inner = el.querySelector('[contenteditable=\"true\"], textarea, input');"
                        "    if (inner) el = inner;"
                        "  }"
                        "  if (typeof el.scrollIntoView === 'function') {"
                        "    el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});"
                        "  }"
                        "  const r = el.getBoundingClientRect ? el.getBoundingClientRect() : null;"
                        "  const tag = (el.tagName || '').toLowerCase();"
                        "  const isStd = (tag === 'input' || tag === 'textarea');"
                        "  const isCe = Boolean(el.isContentEditable || (el.getAttribute && el.getAttribute('contenteditable') === 'true'));"
                        "  el.focus();"
                        "  if (isStd) {"
                        "    if (el.value) {"
                        "      el.select();"
                        "      try { document.execCommand('delete', false); } catch (_) {}"
                        "      if (el.value) {"
                        "        const proto = tag === 'textarea' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;"
                        "        const desc = Object.getOwnPropertyDescriptor(proto, 'value');"
                        "        if (desc && desc.set) desc.set.call(el, ''); else el.value = '';"
                        "        el.dispatchEvent(new Event('input', {bubbles: true}));"
                        "      }"
                        "    }"
                        "  } else if (isCe) {"
                        "    const sel = window.getSelection();"
                        "    if (sel) {"
                        "      const range = document.createRange();"
                        "      range.selectNodeContents(el);"
                        "      sel.removeAllRanges();"
                        "      sel.addRange(range);"
                        "    }"
                        "    const curTxt = (el.innerText || el.textContent || '');"
                        "    if (curTxt.length > 0) {"
                        "      try { document.execCommand('delete', false); } catch (_) {}"
                        "      if ((el.textContent || '').length > 0) {"
                        "        el.textContent = '';"
                        "        el.dispatchEvent(new Event('input', {bubbles: true}));"
                        "      }"
                        "    }"
                        "    if (sel) {"
                        "      const endRange = document.createRange();"
                        "      endRange.selectNodeContents(el);"
                        "      endRange.collapse(false);"
                        "      sel.removeAllRanges();"
                        "      sel.addRange(endRange);"
                        "    }"
                        "  }"
                        "  return {"
                        "    ok: true,"
                        "    kind: isStd ? tag : (isCe ? 'contenteditable' : tag),"
                        "    x: r ? (r.left + r.width / 2) : 0,"
                        "    y: r ? (r.top + r.height / 2) : 0,"
                        "    width: r ? r.width : 0,"
                        "    height: r ? r.height : 0"
                        "  };"
                        "}"
                    ),
                    "returnByValue": True,
                },
                session_id=sess.session_id,
                timeout=timeout,
            )
            prep = (prep_res.get("result") or {}).get("value")
            if not isinstance(prep, dict) or not prep.get("ok"):
                raise RuntimeError(f"Failed to focus/clear fill target on page {page_id}: {prep}")
            if normalized:
                client.send(
                    "Input.insertText",
                    {"text": normalized},
                    session_id=sess.session_id,
                    timeout=timeout,
                )
        except CDPError as exc:
            if is_cdp_session_not_found_error(exc):
                self._invalidate_session(page_id, expected_session_id=sess.session_id)
            raise
        finally:
            if obj_id:
                self._release_object(sess, obj_id)
            self._reassert_background_zorder()

        return {"ok": True, "result": {"filled": True, "length": len(normalized)}}

    def _cmd_upload(self, args: list[str], timeout: float) -> dict[str, Any]:
        self._assert_not_blocked_by_login("upload")
        page_id = _flag_value(args, "--page")
        selector = _flag_value(args, "--selector")
        repeated_files = _flag_values(args, "--file")
        files_json_raw = _flag_value(args, "--files-json")
        raw_files = _flag_value(args, "--files")
        if not page_id or not selector:
            raise ValueError("upload requires --page, --selector, and (--file, --files-json, or --files)")
        if repeated_files:
            files = parse_upload_files_arg(repeated_files)
        elif files_json_raw is not None:
            try:
                parsed = json.loads(files_json_raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid --files-json payload: {exc}") from None
            if not isinstance(parsed, list):
                raise ValueError("--files-json must be a JSON array of file paths")
            files = parse_upload_files_arg([str(x) for x in parsed])
        elif raw_files is not None:
            files = parse_upload_files_arg(raw_files)
        else:
            raise ValueError("upload requires --file, --files-json, or --files")

        sess = self._get_session(page_id, timeout=timeout)
        client = self._ensure_client()
        try:
            doc = client.send("DOM.getDocument", {"depth": 1}, session_id=sess.session_id, timeout=timeout)
            root_id = int((doc.get("root") or {}).get("nodeId") or 0)
            node_id = 0
            if root_id > 0:
                qres = client.send(
                    "DOM.querySelector",
                    {"nodeId": root_id, "selector": selector},
                    session_id=sess.session_id,
                    timeout=timeout,
                )
                node_id = int(qres.get("nodeId") or 0)
            if node_id <= 0:
                # Fallback via Runtime.evaluate + DOM.requestNode
                eval_res = client.send(
                    "Runtime.evaluate",
                    {
                        "expression": f"document.querySelector({json.dumps(selector)})",
                        "returnByValue": False,
                    },
                    session_id=sess.session_id,
                    timeout=timeout,
                )
                obj_id = str((eval_res.get("result") or {}).get("objectId") or "")
                if obj_id:
                    try:
                        req_res = client.send(
                            "DOM.requestNode",
                            {"objectId": obj_id},
                            session_id=sess.session_id,
                            timeout=timeout,
                        )
                        node_id = int(req_res.get("nodeId") or 0)
                    finally:
                        self._release_object(sess, obj_id)
            if node_id <= 0:
                raise RuntimeError(f"File input not found for selector {selector!r} on page {page_id}")

            client.send(
                "DOM.setFileInputFiles",
                {"files": files, "nodeId": node_id},
                session_id=sess.session_id,
                timeout=timeout,
            )
        except CDPError as exc:
            if is_cdp_session_not_found_error(exc):
                self._invalidate_session(page_id, expected_session_id=sess.session_id)
            raise
        return {"ok": True, "result": {"selector": selector, "files": files}}

    def __call__(
        self,
        args: list[str],
        stdin_text: str | None = None,
        timeout: int | float = DEFAULT_CDP_RPC_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        if not args:
            raise ValueError("Empty runner args")
        eff_timeout = float(timeout or self.default_timeout)
        with self._lock:
            cmd = args[0]
            if cmd == "tab":
                if len(args) < 2:
                    raise ValueError(f"Incomplete tab command: {args}")
                sub = args[1]
                if sub == "create":
                    return self._cmd_tab_create(args, eff_timeout)
                if sub == "close":
                    return self._cmd_tab_close(args, eff_timeout)
                if sub == "list":
                    return self._cmd_tab_list(eff_timeout)
                raise ValueError(f"Unsupported tab subcommand: {sub!r}")
            if cmd == "goto":
                return self._cmd_goto(args, eff_timeout)
            if cmd == "eval":
                return self._cmd_eval(args, eff_timeout)
            if cmd == "snapshot":
                return self._cmd_snapshot(args, eff_timeout)
            if cmd == "click":
                return self._cmd_click(args, eff_timeout)
            if cmd == "fill":
                return self._cmd_fill(args, stdin_text, eff_timeout)
            if cmd == "upload":
                return self._cmd_upload(args, eff_timeout)
            raise ValueError(f"Unsupported CDPRunner verb: {cmd!r}")

    def close(self) -> None:
        with self._lock:
            self._sessions.clear()
            if self._client is not None:
                self._client.close()
                self._client = None

    def __enter__(self) -> CDPRunner:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()
