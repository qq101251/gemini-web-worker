#!/usr/bin/env python3
"""Unified concurrent dispatcher CLI for Gemini web workers.

Supports dual backends:
  - bridge (default): local isolated zero-limit StreamableHTTP MCP bridge
  - dc (fallback): Desktop Commander Remote MCP

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import concurrent.futures
import contextlib
import ctypes
import inspect
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from typing import Any, Callable, Iterator, Mapping
import urllib.error
from urllib.parse import urlparse
import urllib.request
import uuid

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import bridge_server  # noqa: E402
import cdp_driver  # noqa: E402
import orca_item_binding  # noqa: E402
import orca_notifications  # noqa: E402

CHAT_URL_RE = re.compile(r"/app/[A-Za-z0-9]{8,}")
REF_RE = re.compile(r"\[(?:[^\]]*?,\s*)?ref=(e\d+)\]")
VALID_MODES = ("coding", "review", "verify", "content")
VALID_MODELS = ("neon", "carbon")
VALID_BACKENDS = ("bridge", "dc")
VALID_DRIVERS = cdp_driver.VALID_BROWSER_DRIVERS
DEFAULT_DRIVER = cdp_driver.DEFAULT_BROWSER_DRIVER
CDP_GEMINI_BASE_URL = "https://gemini.google.com/app?pli=1"
DEFAULT_LOGIN_URL = "https://gemini.google.com/app"
DEFAULT_LOGIN_TIMEOUT_SEC = 300.0
GOOGLE_LOGIN_HOST_RE = re.compile(
    r"(?:^|\.)(?:accounts|myaccount|consent)\.google\.com$", re.IGNORECASE
)
SIGN_IN_BUTTON_RE = r'(?:button|link) "(?:登录|Sign in|Log in)"'
SIGNED_IN_ACCOUNT_RE = r'(?:button|link) "(?:Google\s*(?:账号|账户|Account)|账户信息|Account)[^"]*"'
ACTIVE_JOB_STATUSES = frozenset({"queued", "dispatched", "running"})
POLLABLE_JOB_STATUSES = frozenset({"queued", "dispatched", "running", "uncertain"})
TERMINAL_JOB_STATUSES = bridge_server.TERMINAL_JOB_STATUSES
OWNER_MARKER_NAME = ".gww-owner.json"

DEFAULT_TIMEOUT_SEC = 900
DEFAULT_NEON_TIMEOUT_SEC = DEFAULT_TIMEOUT_SEC
DEFAULT_CARBON_REVIEW_TIMEOUT_SEC = 1800
DEFAULT_CARBON_CODING_TIMEOUT_SEC = 3600
DEFAULT_RETRIES = 1
DEFAULT_WATCHDOG_SEC = 35
DEFAULT_POLL_SEC = 3.0
DEFAULT_LOCK_TIMEOUT_SEC = 120.0
DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC = 600.0
DEFAULT_MODEL_SELECTOR_WAIT_SEC = 20.0
DEFAULT_MODEL_SELECTOR_POLL_SEC = 0.5
DEFAULT_TASK_BUTTON_WAIT_SEC = 20.0
DEFAULT_TASK_BUTTON_POLL_SEC = 0.5
DEFAULT_TASK_CLICK_LAYOUT_WAIT_SEC = 10.0
DEFAULT_POST_SEND_CHAT_URL_WAIT_SEC = 36.0
DEFAULT_POST_SEND_CHAT_URL_POLL_SEC = 0.4
DEFAULT_MODEL_CONFIRM_ATTEMPTS = 5
DEFAULT_MODEL_CONFIRM_POLL_SEC = 0.4
MODEL_COOLDOWN_FILE = "model-cooldowns.json"
DEFAULT_MODEL_COOLDOWN_SEC = 1800.0
MODEL_COOLDOWN_RESET_MARGIN_SEC = 60.0
DEFAULT_PRESEND_VERIFY_ATTEMPTS = 4
DEFAULT_PRESEND_VERIFY_POLL_SEC = 0.4
DEFAULT_RESCUE_IDLE_SEC = 120.0
DEFAULT_RESCUE_MAX_NUDGES = 3
DEFAULT_STALE_REAP_SEC = 3600.0
DEFAULT_DEADLINE_REAP_GRACE_SEC = 180.0
DEFAULT_RESCUE_RENDER_TIMEOUT_SEC = 12.0
DEFAULT_RESCUE_YIELD_LOCK_TIMEOUT_SEC = 2.0
DEFAULT_CDP_RESCUE_FAST_PROBE_SEC = 0.15
DEFAULT_WAIT_RESCUE_MAX_JOBS = 2
DEFAULT_WAIT_RESCUE_LOCK_TIMEOUT_SEC = 3.0
DEFAULT_ACTIVE_CMDS_MAX_AGE_SEC = 300.0
UPLOAD_READY_POLL_INTERVAL_SEC = 0.5
DEFAULT_UPLOAD_READY_MAX_POLLS = 180
DEFAULT_ORPHAN_TAB_SWEEP_LOCK_TIMEOUT_SEC = 0.2
DEFAULT_ORPHAN_TAB_SWEEP_HTTP_TIMEOUT_SEC = 4.0
GEMINI_APP_TAB_PATH_RE = re.compile(r"^/(?:u/\d+/)?(?:app|chat)(?:/|$)")

MODEL_SELECTOR_PATTERN = (
    r'button ["\'](?:打开模式选择器|[Oo]pen [Mm]ode (?:[Ss]elector|[Pp]icker)'
    r'|[Ss]elect [Mm]odel|[Cc]hoose [Mm]odel|[Ss]witch [Mm]odel)'
)
TASK_BUTTON_RE = r'button "(?:任务|Tasks?)"'
TASK_ACTIVE_BUTTON_RE = r'button "[^"]*(?:取消选择|移除|退出|Deselect|Remove|Exit)[^"]*(?:任务|Tasks?)[^"]*"'
PROMPT_TEXTBOX_RE = r'textbox "(?:为 Gemini 输入提示|Enter a prompt for Gemini|Ask Gemini|Message Gemini|Prompt)"'
SEND_BUTTON_RE = r'button "(?:发送|Send(?:\s+message)?)"'
NEW_CHAT_RE = r'(?:link|button) "(?:发起新对话|新对话|New chat)"'
STOP_GENERATING_RE = r'button "(?:停止回答|停止生成|Stop response|Stop generating|Stop)"'
ALLOW_BUTTON_RE = r'button "(?:允许|Allow)"'
ALWAYS_ALLOW_BUTTON_RE = r'button "(?:始终允许|Always\s+allow)"'
ALLOW_ONCE_BUTTON_RE = r'button "(?:允许一次|Allow\s+once)"'

MEDIA_ATTACHMENT_EXTS = frozenset({
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".bmp",
    ".svg",
    ".avif",
    ".heic",
    ".heif",
    ".mp4",
    ".mov",
    ".webm",
    ".mkv",
    ".avi",
    ".m4v",
})
MEDIA_UPLOAD_SELECTOR = 'input.hidden-file-input[accept*="image"]'
DOC_UPLOAD_SELECTOR = 'input.hidden-file-input[accept*=".pdf"]'

ALLOWED_RESCUE_BRIDGE_TOOLS = frozenset({
    "claim_job",
    "list_files",
    "read_files",
    "grep_files",
    "write_file",
    "edit_file",
    "run_command",
    "submit_done",
})
SENSITIVE_REVIEW_PHRASES_RE = re.compile(
    r"(?:请审核你认为可能敏感的操作和信息"
    r"|要允许\s*Gemini\s*共享信息来完成任务吗"
    r"|allow\s+gemini\s+to\s+share\s+information"
    r"|review\s+potentially\s+sensitive)",
    re.IGNORECASE,
)
SENSITIVE_NEW_CARD_A_TITLE_LINE_RE = re.compile(
    r"^Let\s+Gemini\s+use\s+[“\"'「『]([^“”\"'「」『』\r\n]{1,80})[”\"'」』]\s+from\s+Orca\s+Local\s+Worktree\s+Bridge$",
    re.IGNORECASE,
)
CONNECTOR_EXACT_LINE_RE = re.compile(
    r"^Orca\s+Local\s+Worktree\s+Bridge$",
    re.IGNORECASE,
)
SENSITIVE_LET_GEMINI_USE_RE = re.compile(
    r"Let\s+Gemini\s+use\s+[“\"'「『]([^“”\"'「」『』\r\n]{1,80})[”\"'」』]\s+from\s+([^\r\n]+)",
    re.IGNORECASE,
)
TOOL_PERMISSION_PHRASES_RE = re.compile(
    r"(?:要允许\s*Gemini\s*使用"
    r"|在此应用上执行操作"
    r"|allow\s+gemini\s+to\s+use"
    r"|perform\s+actions\s+in\s+this\s+app)",
    re.IGNORECASE,
)
CARD_A_FIELD_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:job[\s_]*id|attempt)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
TOOL_PERMISSION_QUESTION_PREFIX_RE = re.compile(
    r"(?:要允许\s*Gemini\s*使用|allow\s+gemini\s+to\s+use)",
    re.IGNORECASE,
)
TOOL_PERMISSION_QUESTION_STRICT_ZH_RE = re.compile(
    r"^要允许\s*Gemini\s*使用\s*[“\"「『']([^“”\"'「」『』\r\n]+)[”\"」』']\s*吗\s*[？?]?(?:\s*[∨⌄▾▼^⌃▴▲])?$",
    re.IGNORECASE,
)
TOOL_PERMISSION_QUESTION_STRICT_EN_RE = re.compile(
    r"^Allow\s+Gemini\s+to\s+use\s+[“\"']([^“”\"'\r\n]+)[”\"']\s*\??(?:\s*[∨⌄▾▼^⌃▴▲])?$",
    re.IGNORECASE,
)
TOOL_PERMISSION_QUOTED_CAND_RE = re.compile(
    r"“([^“”\r\n]{1,80})”"
    r'|"([^"\r\n]{1,80})"'
    r"|「([^「」\r\n]{1,80})」"
    r"|『([^『』\r\n]{1,80})』"
    r"|(?:^|[\s(（])'([^'\r\n]{1,80})'(?=$|[\s.,?!;:)）？。])"
)
TOOL_PERMISSION_QUOTED_TOOL_RE = re.compile(
    r"(?:要允许\s*Gemini\s*使用|allow\s+gemini\s+to\s+use)\s*[“\"「『']\s*([^”\"」』'\r\n]{1,80}?)\s*[”\"」』']",
    re.IGNORECASE,
)
HARD_ERROR_TEXT_RE = re.compile(
    r"(?:已达到[^\n]{0,20}(?:使用上限|限额|限制)"
    r"|reached\s+your\s+[^\n]{0,20}limit"
    r"|usage\s+limit|rate\s+limit|quota\s+exceeded"
    r"|出了点问题|something\s+went\s+wrong"
    r"|无法继续此对话|conversation\s+[^\n]{0,20}unavailable)",
    re.IGNORECASE,
)
THINKING_TEXT_RE = re.compile(
    r"(?:正在思考|思考中|Thinking(?:\.\.\.|…)?|正在运行|Running(?:\.\.\.|…)?|Generating(?:\.\.\.|…)?|正在生成)",
    re.IGNORECASE,
)
THINKING_STATUS_LINE_RE = re.compile(
    r"^\s*(?:正在思考|思考中|Thinking(?:\.\.\.|…)|正在运行|Running(?:\.\.\.|…)|Generating(?:\.\.\.|…)|正在生成)\s*[.。…]*\s*$",
    re.IGNORECASE,
)
STOPPED_TURN_EVIDENCE_RE = re.compile(
    r"(?:(?:^|[\s\n•·\-✓✔【\[])(?:完成|已完成|任务已完成|已停止|Completed|Task completed|Stopped|Done)(?:$|[\s\n。！!】\]])"
    r"|(?:状态|Status)\s*[：:]\s*(?:完成|已完成|Completed|Done|Stopped)\b)"
)

OrcaRunner = Callable[..., dict[str, Any]]


def resolve_orca_command() -> str:
    """Resolve the Orca CLI executable, prioritizing ORCA_CLI_COMMAND env var."""
    env_cmd = os.environ.get("ORCA_CLI_COMMAND", "").strip()
    if env_cmd:
        return shutil.which(env_cmd) or env_cmd
    return shutil.which("orca") or "orca"


def run_orca(
    args: list[str], stdin_text: str | None = None, timeout: int = 45
) -> dict[str, Any]:
    """Invoke the local `orca` CLI with explicit UTF-8 encoding."""
    orca_bin = resolve_orca_command()
    proc = subprocess.run(
        [orca_bin, *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    out = (proc.stdout or "").strip()
    if "--json" in args:
        idx = out.find("{")
        if idx == -1:
            raise RuntimeError(
                f"orca {args} failed rc={proc.returncode}: {out} {(proc.stderr or '').strip()}"
            )
        data = json.loads(out[idx:])
        if not data.get("ok"):
            raise RuntimeError(f"orca {args} error: {data}")
        return data
    if proc.returncode != 0:
        raise RuntimeError(
            f"orca {args} failed rc={proc.returncode}: {out} {(proc.stderr or '').strip()}"
        )
    return {"ok": True, "text": out}


def find_ref(snapshot_text: str, pattern: str, *, flags: int = re.IGNORECASE) -> str | None:
    """Find the first interactive accessibility ref matching regex `pattern`."""
    for line in (snapshot_text or "").splitlines():
        if re.search(pattern, line, flags):
            match = REF_RE.search(line)
            if match:
                return "@" + match.group(1)
    return None


def find_all_refs(snapshot_text: str, pattern: str, *, flags: int = re.IGNORECASE) -> list[str]:
    """Find all interactive accessibility refs matching regex `pattern`."""
    refs: list[str] = []
    for line in (snapshot_text or "").splitlines():
        if re.search(pattern, line, flags):
            match = REF_RE.search(line)
            if match:
                ref = "@" + match.group(1)
                if ref not in refs:
                    refs.append(ref)
    return refs


def _effects_lines(orca_result: dict[str, Any]) -> str:
    try:
        lines = orca_result["result"]["effects"]["page"]["lines"]
        if isinstance(lines, list):
            return "\n".join(str(x) for x in lines)
    except (KeyError, TypeError):
        pass
    return ""


class AccountLock(bridge_server.PersistentFileLock):
    """Persistent OS-kernel file lock per Gemini account."""

    def __init__(
        self,
        state_dir: Path | str,
        account: int,
        *,
        timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC,
        poll_sec: float = 0.05,
    ) -> None:
        super().__init__(
            Path(state_dir) / "locks" / f"account_{int(account)}.lock",
            timeout_sec=timeout_sec,
            poll_sec=poll_sec,
        )


class BrowserUILock(bridge_server.PersistentFileLock):
    """Global cross-process OS file lock serializing Orca embedded browser UI focus windows.

    Strict lock hierarchy (never inverted): BrowserUILock -> job_<id>.lock.
    Never acquire BrowserUILock while holding job_<id>.lock or AccountLock.
    """

    def __init__(
        self,
        state_dir: Path | str,
        *,
        timeout_sec: float = DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC,
        poll_sec: float = 0.05,
    ) -> None:
        super().__init__(
            Path(state_dir) / "locks" / "browser_ui.lock",
            timeout_sec=timeout_sec,
            poll_sec=poll_sec,
        )


def resolve_browser_driver(
    cfg: dict[str, Any] | None = None, *, driver_override: str | None = None
) -> str:
    """Resolve active browser driver (`orca` default, or `cdp`)."""
    return cdp_driver.resolve_browser_driver(cfg, driver_override=driver_override)


def base_url_for_account(account: int, driver: str = DEFAULT_DRIVER) -> str:
    """Return Gemini launch URL for `account` under `driver` (`cdp` omits `/u/N`)."""
    if str(driver or DEFAULT_DRIVER).strip().lower() == "cdp":
        return CDP_GEMINI_BASE_URL
    return f"https://gemini.google.com/u/{int(account)}/app?pli=1"


def normalize_chat_url_for_driver(
    url: str,
    driver: str = DEFAULT_DRIVER,
    *,
    account: int | None = None,
    source_driver: str | None = None,
) -> str:
    """Validate and normalize chat URLs for `cdp` vs `orca` while preventing cross-account routing.

    Distinguishes isolated single-account `cdp` profiles (where Chrome legitimately redirects
    `/app/<id>` to `/u/0/app/<id>` regardless of account index N) from shared multi-account `orca`
    pools (where `/u/<N>/app/<id>` must strictly match `account == N`).
    """
    raw = str(url or "").strip()
    if not raw:
        return raw
    eff_driver = str(driver or DEFAULT_DRIVER).strip().lower()
    if eff_driver not in VALID_DRIVERS:
        raise ValueError(f"Invalid browser_driver {driver!r}; expected one of {VALID_DRIVERS}")
    src_driver = str(source_driver or "").strip().lower() or None
    parsed = urlparse(raw)
    if parsed.netloc.lower() != "gemini.google.com" or not parsed.path:
        return raw

    u_match = ACCOUNT_URL_SEG_RE.search(parsed.path)
    has_acct = account is not None and not isinstance(account, bool)
    acc_int = int(account) if has_acct else None

    if eff_driver == "cdp":
        if u_match:
            url_acc = int(u_match.group(1))
            # Isolated CDP profiles only sign in one Google account, so /u/0/ is valid for a cdp-origin job;
            # any other cross-account /u/M/ (or /u/0/ from an orca-origin job on account!=0) is rejected!
            allowed_cdp_u0 = (url_acc == 0 and src_driver == "cdp")
            if acc_int is not None and url_acc != acc_int and not allowed_cdp_u0:
                raise ValueError(
                    f"Cross-account chat_url mismatch under cdp: URL targets /u/{url_acc}/ "
                    f"but job belongs to account {acc_int}"
                )
            new_path = re.sub(r"^/u/\d+(?=/app(?:/|$))", "", parsed.path)
            if new_path != parsed.path:
                return parsed._replace(path=new_path).geturl()
        return raw

    # orca mode: strictly verify /u/<N>/ matches account; backfill/rewrite when falling back from cdp.
    if u_match:
        url_acc = int(u_match.group(1))
        if url_acc == 0 and src_driver == "cdp" and acc_int is not None and acc_int != 0:
            new_path = re.sub(r"^/u/0(?=/app(?:/|$))", f"/u/{acc_int}", parsed.path)
            return parsed._replace(path=new_path).geturl()
        if acc_int is not None and url_acc != acc_int:
            raise ValueError(
                f"Cross-account chat_url mismatch under orca: URL targets /u/{url_acc}/ "
                f"but job belongs to account {acc_int}"
            )
        return raw
    if CHAT_URL_RE.search(parsed.path):
        if acc_int is None:
            raise ValueError(
                "Cannot open /app/<id> chat_url under orca driver without an explicit job account"
            )
        new_path = f"/u/{acc_int}" + (parsed.path if parsed.path.startswith("/") else "/" + parsed.path)
        return parsed._replace(path=new_path).geturl()
    return raw


def build_ui_lock(
    state_dir: Path | str,
    driver: str,
    account: int | None = None,
    timeout_sec: float = DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC,
) -> bridge_server.PersistentFileLock:
    """Return per-account AccountLock for `cdp` or global BrowserUILock for `orca`.

    Strict lock hierarchy (never inverted): UI/AccountLock -> job_<id>.lock.
    """
    norm_driver = str(driver or DEFAULT_DRIVER).strip().lower()
    if norm_driver == "cdp":
        if account is None or isinstance(account, bool):
            raise ValueError("account is required for cdp AccountLock")
        return AccountLock(state_dir, int(account), timeout_sec=timeout_sec)
    if norm_driver != "orca":
        raise ValueError(f"Invalid browser_driver {driver!r}; expected one of {VALID_DRIVERS}")
    return BrowserUILock(state_dir, timeout_sec=timeout_sec)


@contextlib.contextmanager
def acquire_ui_lock(
    state_dir: Path | str,
    driver: str,
    account: int | None = None,
    timeout_sec: float = DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC,
) -> Iterator[bridge_server.PersistentFileLock]:
    """Context manager acquiring per-account AccountLock (`cdp`) or global BrowserUILock (`orca`)."""
    lock = build_ui_lock(state_dir, driver, account, timeout_sec=timeout_sec)
    lock.acquire()
    try:
        yield lock
    finally:
        lock.release()


def claim_output_dir_exclusive(output_dir: Path, job_id: str) -> Path:
    """Atomically claim exclusive ownership of output_dir via O_EXCL .gww-owner.json."""
    output_dir.mkdir(parents=True, exist_ok=True)
    owner_path = output_dir / OWNER_MARKER_NAME
    payload = (
        json.dumps({"job_id": job_id, "created_at": round(time.time(), 3)}, ensure_ascii=False)
        + "\n"
    )
    try:
        with open(owner_path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError as exc:
        existing = "unknown"
        try:
            data = json.loads(owner_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("job_id"):
                existing = str(data["job_id"])
        except (OSError, json.JSONDecodeError):
            pass
        raise FileExistsError(
            f"Output directory {output_dir} is already claimed by job {existing!r}; "
            "use a dedicated --output-dir per job"
        ) from exc
    except Exception:
        try:
            owner_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return owner_path


def generate_job_id(mode: str = "coding") -> str:
    stamp = time.strftime("%Y%m%d_%H%M%S")
    suffix = uuid.uuid4().hex[:6]
    clean_mode = re.sub(r"[^a-z0-9]+", "", (mode or "job").lower()) or "job"
    return f"gww_{clean_mode}_{stamp}_{suffix}"


def generate_batch_id() -> str:
    stamp = time.strftime("%Y%m%d_%H%M%S")
    suffix = uuid.uuid4().hex[:6]
    return f"gww_batch_{stamp}_{suffix}"


def resolve_orca_notify_target(
    *,
    notify_orca: bool = False,
    notify_session: str | None = None,
    bot: str | None = None,
    item: Any = None,
) -> dict[str, Any] | None:
    """Resolve optional Orca terminal notification config; fail-fast if enabled without session ID."""
    if notify_session is not None:
        raw_session = str(notify_session).strip()
        if not raw_session:
            raise ValueError("Invalid Orca session ID: empty string")
    else:
        raw_session = ""
    norm_bot = orca_notifications.normalize_bot(bot)
    norm_item = orca_notifications.normalize_item(item)
    has_bot_item = norm_bot is not None and norm_item is not None
    if not notify_orca and not raw_session and not has_bot_item:
        return None
    if not raw_session:
        raw_session = os.environ.get("ORCA_AGENT_SESSION_ID", "").strip()
    if not raw_session and not has_bot_item:
        raise ValueError(
            "--notify-orca requires --notify-session <id> or environment variable ORCA_AGENT_SESSION_ID"
        )
    session_id = bridge_server.normalize_orca_session_id(raw_session) if raw_session else None
    resolved_cli = bridge_server._resolve_orca_notify_executable()
    target: dict[str, Any] = {
        "session_id": session_id,
        "orca_cli": resolved_cli,
        "sent_at": None,
        "notification_version": 2,
    }
    if norm_bot is not None:
        target["bot"] = norm_bot
    if norm_item is not None:
        target["item"] = norm_item
    return target


def _notify_orca_terminal_safe(
    state_dir: Path | str, job_id: str, cfg: dict[str, Any] | None = None
) -> None:
    """Best-effort synchronous Orca terminal notification; never raises or blocks caller flow."""
    try:
        secret_path = str((cfg or {}).get("secret_path") or "") or None
        bridge_server.notify_orca_job_terminal(
            state_dir,
            job_id,
            async_dispatch=False,
            secret_path=secret_path,
        )
    except Exception:
        pass


def load_all_jobs(state_dir: Path | str) -> list[dict[str, Any]]:
    jdir = bridge_server.jobs_dir_path(state_dir)
    if not jdir.is_dir():
        return []
    records: list[dict[str, Any]] = []
    for path in sorted(jdir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("job_id"):
                records.append(data)
        except (OSError, json.JSONDecodeError):
            continue
    return records


def save_job_record(state_dir: Path | str, job: dict[str, Any]) -> Path:
    jid = bridge_server.validate_job_id(job["job_id"])
    path = bridge_server.job_file_path(state_dir, jid)
    bridge_server.atomic_write_json(path, job)
    return path


def load_job_record(state_dir: Path | str, job_id: str) -> dict[str, Any]:
    path = bridge_server.job_file_path(state_dir, job_id)
    if not path.is_file():
        raise FileNotFoundError(f"Job not found: {job_id}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Corrupt job record: {path}")
    return data


def done_file_for_job(job: dict[str, Any]) -> Path:
    if job.get("done_file"):
        return Path(job["done_file"])
    return Path(job["output_dir"]) / "DONE.json"


def summary_file_for_job(job: dict[str, Any]) -> Path:
    if job.get("summary_file"):
        return Path(job["summary_file"])
    return Path(job["output_dir"]) / "SUMMARY.md"


def read_verified_done(job: dict[str, Any]) -> dict[str, Any] | None:
    """Parse DONE.json and verify job_id (and active attempt) before treating job as done."""
    done_path = done_file_for_job(job)
    if not done_path.is_file():
        return None
    try:
        raw = done_path.read_text(encoding="utf-8-sig")
        if not raw.strip():
            return None
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None

    expected_jid = str(job.get("job_id") or "")
    if str(data.get("job_id") or "") != expected_jid:
        return None

    active_attempt = int(job.get("active_attempt", job.get("attempt", 0)) or 0)
    backend = str(job.get("backend") or "bridge").lower()
    if active_attempt > 0:
        if "attempt" in data:
            if isinstance(data["attempt"], bool):
                return None
            try:
                if int(data["attempt"]) != active_attempt:
                    return None
            except (TypeError, ValueError):
                return None
        elif backend == "bridge":
            return None
    return data


def _is_valid_bridge_call_record(
    rec: dict[str, Any],
    *,
    attempt: int | None = None,
    include_rejected: bool = False,
) -> bool:
    """Return True iff `rec` is an accepted bridge call matching `attempt` (excludes ok=False rejections)."""
    if not include_rejected and rec.get("ok") is False:
        return False
    if attempt is not None:
        rec_att = rec.get("attempt")
        if rec_att is None or isinstance(rec_att, bool):
            return False
        try:
            if int(rec_att) != int(attempt):
                return False
        except (TypeError, ValueError):
            return False
    return True


def count_bridge_calls(
    state_dir: Path | str,
    job_id: str,
    *,
    attempt: int | None = None,
    since_epoch: float | None = None,
    include_rejected: bool = False,
) -> int:
    log_path = bridge_server.call_log_path(state_dir, job_id)
    if not log_path.is_file():
        return 0
    count = 0
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                if not _is_valid_bridge_call_record(
                    rec, attempt=attempt, include_rejected=include_rejected
                ):
                    continue
                if since_epoch is not None:
                    ep = rec.get("epoch")
                    if ep is not None and float(ep) < since_epoch:
                        continue
                count += 1
    except OSError:
        return 0
    return count


def read_last_bridge_call(
    state_dir: Path | str,
    job_id: str,
    *,
    attempt: int | None = None,
    include_rejected: bool = False,
) -> dict[str, Any] | None:
    """Read the latest valid accepted JSON call record from calls/<job_id>.jsonl."""
    log_path = bridge_server.call_log_path(state_dir, job_id)
    if not log_path.is_file():
        return None
    last_rec: dict[str, Any] | None = None
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                if not _is_valid_bridge_call_record(
                    rec, attempt=attempt, include_rejected=include_rejected
                ):
                    continue
                last_rec = rec
    except OSError:
        return None
    return last_rec


def _is_pid_alive(pid: int) -> bool:
    """Return True if process `pid` is currently alive and has not exited."""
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


def read_active_commands_by_job(
    state_dir: Path | str,
    *,
    max_age_sec: float = DEFAULT_ACTIVE_CMDS_MAX_AGE_SEC,
    now_fn: Callable[[], float] = time.time,
    pid_alive_fn: Callable[[int], bool] | None = None,
) -> dict[str, int]:
    """Read real-time in-flight command counts per job from <state_dir>/active-cmds.json.

    Returns `{}` when the bridge PID is dead or the snapshot timestamp is stale/invalid,
    preventing crashed or restarted bridges from wedging rescue patrol.
    """
    path = bridge_server.active_cmds_path(state_dir)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}

    raw_pid = data.get("bridge_pid", data.get("pid"))
    if not isinstance(raw_pid, int) or isinstance(raw_pid, bool) or raw_pid <= 0:
        return {}
    alive_checker = pid_alive_fn or _is_pid_alive
    if not alive_checker(raw_pid):
        return {}

    updated_at = data.get("updated_at")
    if not isinstance(updated_at, (int, float)) or isinstance(updated_at, bool):
        return {}
    age = float(now_fn()) - float(updated_at)
    if max_age_sec > 0 and (age > float(max_age_sec) or age < -30.0):
        return {}

    by_job = data.get("by_job")
    if not isinstance(by_job, dict):
        return {}
    out: dict[str, int] = {}
    for k, v in by_job.items():
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            out[str(k)] = v
    return out


def _job_last_activity_epoch(job: dict[str, Any], state_dir: Path | str) -> float | None:
    jid = str(job.get("job_id") or "")
    active_attempt = int(job.get("active_attempt", job.get("attempt", 0)) or 0)
    last_call = (
        read_last_bridge_call(
            state_dir, jid, attempt=active_attempt if active_attempt > 0 else None
        )
        if jid
        else None
    )
    candidates: list[float] = []
    if last_call and isinstance(last_call.get("epoch"), (int, float)):
        candidates.append(float(last_call["epoch"]))
    for key in ("last_rescue_at", "dispatched_at", "created_at"):
        val = job.get(key)
        if isinstance(val, (int, float)) and val > 0:
            candidates.append(float(val))
    return max(candidates) if candidates else None


def _has_dispatcher_pid(job: dict[str, Any]) -> bool:
    dpid = job.get("dispatcher_pid")
    return isinstance(dpid, int) and not isinstance(dpid, bool) and dpid > 0


def _is_orphaned_queued_job(
    job: dict[str, Any],
    *,
    now: float | None = None,
    pid_alive_fn: Callable[[int], bool] | None = None,
) -> str | None:
    """Detect a `queued` job ONLY when it records a valid `dispatcher_pid` whose process has exited.

    Legacy `queued` jobs lacking `dispatcher_pid` have no ownership proof and must never be
    mutated to terminal `failed`/`timeout` on disk based on age.
    """
    _ = now
    if str(job.get("status") or "").lower() != "queued":
        return None
    dpid = job.get("dispatcher_pid")
    if isinstance(dpid, int) and not isinstance(dpid, bool) and dpid > 0:
        if dpid == os.getpid():
            return None
        alive_checker = pid_alive_fn or _is_pid_alive
        if not alive_checker(dpid):
            return "orphaned_queued_dispatcher_dead"
    return None


def count_active_jobs_by_account(
    state_dir: Path | str,
    *,
    stale_reap_sec: float = DEFAULT_STALE_REAP_SEC,
    now_fn: Callable[[], float] = time.time,
) -> dict[int, int]:
    counts: dict[int, int] = defaultdict(int)
    active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)
    now = now_fn()
    for job in load_all_jobs(state_dir):
        status = str(job.get("status") or "").lower()
        if status not in POLLABLE_JOB_STATUSES:
            continue
        if read_verified_done(job) is not None:
            continue
        if status == "queued" and _is_orphaned_queued_job(job, now=now) is not None:
            continue
        jid = str(job.get("job_id") or "")
        # Stale abandoned jobs older than stale_reap_sec with 0 active commands no longer pollute balance.
        if active_cmds.get(jid, 0) == 0 and stale_reap_sec > 0:
            last_act = _job_last_activity_epoch(job, state_dir)
            if last_act is not None and (now - last_act) >= float(stale_reap_sec):
                continue
        acc = job.get("account")
        if isinstance(acc, int) and not isinstance(acc, bool):
            counts[acc] += 1
    return dict(counts)


_EN_MONTH_NUMBERS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}
_QUOTA_MENU_ITEM_RE = re.compile(
    r'(?:menuitemradio|menuitem|option)\s+(?:"([^"]+)"|\'([^\']+)\')',
    re.IGNORECASE,
)
_QUOTA_DISABLED_RE = re.compile(
    r'aria-disabled\s*=\s*["\']?true\b'
    r'|\[[^\]]*\bdisabled\b[^\]]*\]'
    r'|\(\s*disabled\s*\)'
    r'|\bdisabled\s*=\s*["\']?true\b'
    r'|(?:^|\s)disabled(?:\s|$)',
    re.IGNORECASE,
)
_QUOTA_MODEL_ALIASES: dict[str, tuple[str, ...]] = {
    "neon": (
        "neon",
        "deeper analysis",
        "更深入的分析",
        "更深入分析",
        "深度分析",
        "深入分析",
    ),
    "carbon": (
        "carbon",
        "code & complex work",
        "code and complex work",
        "coding & complex work",
        "编程与复杂任务",
        "编程和复杂任务",
        "代码与复杂任务",
        "代码和复杂任务",
    ),
}


def _normalize_model_key(model: str | None) -> str:
    return "carbon" if str(model or "").strip().lower() == "carbon" else "neon"


def _model_cooldowns_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / MODEL_COOLDOWN_FILE


def _model_cooldown_key(account: int, model: str | None) -> str:
    return f"{int(account)}:{_normalize_model_key(model)}"


def _read_model_cooldowns(state_dir: Path | str) -> dict[str, dict[str, Any]]:
    try:
        raw = json.loads(_model_cooldowns_path(state_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    entries = raw.get("cooldowns") if isinstance(raw, dict) else None
    if not isinstance(entries, dict):
        return {}
    cooldowns: dict[str, dict[str, Any]] = {}
    for key, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        try:
            until = float(entry.get("until"))
        except (TypeError, ValueError):
            continue
        if not math.isfinite(until) or until <= 0:
            continue
        clean = dict(entry)
        clean["until"] = until
        cooldowns[str(key)] = clean
    return cooldowns


def _update_model_cooldowns(
    state_dir: Path | str,
    mutate: Callable[[dict[str, dict[str, Any]]], None],
    *,
    now: float,
) -> None:
    state_path = Path(state_dir)
    lock_path = state_path / "locks" / "model-cooldowns.lock"
    with bridge_server.PersistentFileLock(lock_path, timeout_sec=5.0, poll_sec=0.02):
        cooldowns = _read_model_cooldowns(state_path)
        mutate(cooldowns)
        payload = {
            "version": 1,
            "updated_at": round(float(now), 3),
            "cooldowns": cooldowns,
        }
        bridge_server.atomic_write_json(_model_cooldowns_path(state_path), payload)


def _prune_expired_model_cooldowns(state_dir: Path | str, *, now: float) -> bool:
    existing = _read_model_cooldowns(state_dir)
    if not any(float(entry.get("until", 0.0)) <= now for entry in existing.values()):
        return False

    def _mutate(cooldowns: dict[str, dict[str, Any]]) -> None:
        for key in [k for k, v in cooldowns.items() if float(v.get("until", 0.0)) <= now]:
            cooldowns.pop(key, None)

    _update_model_cooldowns(state_dir, _mutate, now=now)
    return True


def _resolve_local_epoch(
    year: int | None,
    month: int,
    day: int,
    hour: int,
    minute: int,
    *,
    now: float,
) -> float | None:
    try:
        if year is None:
            base_year = datetime.fromtimestamp(now).year
            candidate = datetime(base_year, month, day, hour, minute).timestamp()
            if candidate < now - 180 * 86400:
                base_year += 1
            elif candidate > now + 180 * 86400:
                base_year -= 1
            year = base_year
        return datetime(int(year), int(month), int(day), int(hour), int(minute)).timestamp()
    except (ValueError, OSError, OverflowError):
        return None


def _parse_quota_reset_epoch(label: str, now: float) -> float | None:
    """Best-effort local-time parse of a quota reset hint; None when unparseable."""
    text = _collapse_single_line(label)
    if not text:
        return None

    m = re.search(
        r"(\d{4})\s*[-/年]\s*(\d{1,2})\s*[-/月]\s*(\d{1,2})\s*[日号]?"
        r"(?:[ T,，]+(\d{1,2})\s*[:：时点]\s*(\d{1,2}))?",
        text,
    )
    if m:
        hour = int(m.group(4)) if m.group(4) is not None else 0
        minute = int(m.group(5)) if m.group(5) is not None else 0
        return _resolve_local_epoch(
            int(m.group(1)), int(m.group(2)), int(m.group(3)), hour, minute, now=now
        )

    m = re.search(
        r"\b(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|"
        r"Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+"
        r"(\d{1,2})(?:st|nd|rd|th)?"
        r"(?:\s*,?\s*(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*([AaPp]\.?[Mm]\.?)?)?",
        text,
        re.IGNORECASE,
    )
    if m:
        month = _EN_MONTH_NUMBERS[m.group(1)[:3].lower()]
        day = int(m.group(2))
        hour = 0
        minute = 0
        ampm = (m.group(5) or "").replace(".", "").lower()
        if m.group(3) is not None:
            hour = int(m.group(3))
            minute = int(m.group(4) or 0)
            if ampm:
                if hour < 1 or hour > 12:
                    return None
                if ampm == "am":
                    hour = 0 if hour == 12 else hour
                else:
                    hour = 12 if hour == 12 else hour + 12
        return _resolve_local_epoch(None, month, day, hour, minute, now=now)

    m = re.search(
        r"(?:(\d{4})\s*年\s*)?(\d{1,2})\s*月\s*(\d{1,2})\s*[日号]?"
        r"\s*(?:(上午|下午|凌晨|早上|早晨|晚上|傍晚|中午)\s*)?"
        r"(?:(\d{1,2})\s*[:：时点]\s*(\d{1,2})?\s*分?)?",
        text,
    )
    if m:
        year = int(m.group(1)) if m.group(1) else None
        month = int(m.group(2))
        day = int(m.group(3))
        period = m.group(4) or ""
        hour = int(m.group(5)) if m.group(5) is not None else 0
        minute = int(m.group(6)) if m.group(6) is not None else 0
        if period in ("下午", "晚上", "傍晚") and hour < 12:
            hour += 12
        elif period == "中午" and hour < 11:
            hour += 12
        elif period in ("凌晨", "上午", "早上", "早晨") and hour == 12:
            hour = 0
        return _resolve_local_epoch(year, month, day, hour, minute, now=now)

    m = re.search(
        r"\b(?:in|after)\s+(\d+(?:\.\d+)?)\s*(sec(?:ond)?s?|min(?:ute)?s?|hours?|hrs?|days?)\b",
        text,
        re.IGNORECASE,
    )
    if m:
        amount = float(m.group(1))
        unit = m.group(2).lower()
        if unit.startswith("sec"):
            return now + amount
        if unit.startswith("min"):
            return now + amount * 60.0
        if unit.startswith("h"):
            return now + amount * 3600.0
        return now + amount * 86400.0
    m = re.search(r"(\d+(?:\.\d+)?)\s*(秒|分钟|分|小时|钟头|天)\s*(?:后|之后)", text)
    if m:
        amount = float(m.group(1))
        unit = m.group(2)
        if unit == "秒":
            return now + amount
        if unit in ("分钟", "分"):
            return now + amount * 60.0
        if unit in ("小时", "钟头"):
            return now + amount * 3600.0
        return now + amount * 86400.0

    m = re.search(
        r"(?:resets?|重置|恢复)\D{0,8}(\d{1,2})\s*[:：]\s*(\d{2})(?:\s*([AaPp]\.?[Mm]\.?))?",
        text,
        re.IGNORECASE,
    )
    if not m:
        m = re.search(
            r"(\d{1,2})\s*[:：]\s*(\d{2})(?:\s*([AaPp]\.?[Mm]\.?))?\s*(?:重置|恢复)",
            text,
            re.IGNORECASE,
        )
    if m:
        hour = int(m.group(1))
        minute = int(m.group(2))
        ampm = (m.group(3) or "").replace(".", "").lower()
        if ampm:
            if hour < 1 or hour > 12:
                return None
            if ampm == "am":
                hour = 0 if hour == 12 else hour
            else:
                hour = 12 if hour == 12 else hour + 12
        if hour > 23 or minute > 59:
            return None
        now_dt = datetime.fromtimestamp(now)
        candidate = datetime(now_dt.year, now_dt.month, now_dt.day, hour, minute).timestamp()
        if candidate <= now:
            next_dt = datetime.fromtimestamp(now + 86400)
            candidate = datetime(
                next_dt.year, next_dt.month, next_dt.day, hour, minute
            ).timestamp()
        return candidate
    return None


def _model_quota_cooldown_until(label: str, now: float) -> tuple[float, float | None]:
    reset_epoch = _parse_quota_reset_epoch(label, now)
    if reset_epoch is not None and reset_epoch > now:
        return reset_epoch + MODEL_COOLDOWN_RESET_MARGIN_SEC, reset_epoch
    return now + DEFAULT_MODEL_COOLDOWN_SEC, reset_epoch


def _record_model_quota_cooldown(
    state_dir: Path | str,
    account: int,
    model: str | None,
    *,
    label: str,
    now: float,
) -> dict[str, Any]:
    model_key = _normalize_model_key(model)
    key = _model_cooldown_key(account, model_key)
    until, reset_epoch = _model_quota_cooldown_until(label, now)
    entry: dict[str, Any] = {
        "until": round(until, 3),
        "reset_at": round(reset_epoch, 3) if reset_epoch is not None else None,
        "detected_at": round(now, 3),
        "reason": "quota_exhausted",
        "label": label,
    }
    result: dict[str, Any] = dict(entry)

    def _mutate(cooldowns: dict[str, dict[str, Any]]) -> None:
        for stale in [k for k, v in cooldowns.items() if float(v.get("until", 0.0)) <= now]:
            cooldowns.pop(stale, None)
        existing = cooldowns.get(key)
        if isinstance(existing, dict) and float(existing.get("until", 0.0)) >= entry["until"]:
            result.update(existing)
            return
        cooldowns[key] = entry

    _update_model_cooldowns(state_dir, _mutate, now=now)
    return result


def _clear_model_quota_cooldown(
    state_dir: Path | str,
    account: int,
    model: str | None,
    *,
    now: float,
) -> bool:
    key = _model_cooldown_key(account, model)
    existing = _read_model_cooldowns(state_dir)
    has_expired = any(float(v.get("until", 0.0)) <= now for v in existing.values())
    if key not in existing and not has_expired:
        return False
    removed = False

    def _mutate(cooldowns: dict[str, dict[str, Any]]) -> None:
        nonlocal removed
        if cooldowns.pop(key, None) is not None:
            removed = True
        for stale in [k for k, v in cooldowns.items() if float(v.get("until", 0.0)) <= now]:
            cooldowns.pop(stale, None)

    _update_model_cooldowns(state_dir, _mutate, now=now)
    return removed


def _label_matches_model(label: str, model_key: str) -> bool:
    low = (label or "").lower()
    for alias in _QUOTA_MODEL_ALIASES.get(model_key, ()):
        if alias.isascii():
            if re.search(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])", low):
                return True
        elif alias in low:
            return True
    return False


def _find_model_quota_block(text: str, want_label: str) -> dict[str, Any] | None:
    """Return the disabled quota-exhausted menu item matching `want_label`, if any."""
    model_key = _normalize_model_key(want_label)
    for line in (text or "").splitlines():
        m = _QUOTA_MENU_ITEM_RE.search(line)
        if not m:
            continue
        label = (m.group(1) or m.group(2) or "").strip()
        rest = line[m.end() :]
        if not _QUOTA_DISABLED_RE.search(rest):
            continue
        if not _label_matches_model(label, model_key):
            continue
        return {"label": label, "model": model_key}
    return None


def select_account(
    state_dir: Path | str,
    accounts: list[int],
    model: str | None = None,
    now: float | None = None,
) -> int:
    """Select the least-loaded account from single on-disk job state (no concurrency cap).

    When `model` is given, accounts cooling down after a quota-exhausted model menu are
    skipped; if every enabled account is cooling down, raise with the earliest recovery time.
    """
    if not accounts:
        raise ValueError("No accounts configured")
    active = count_active_jobs_by_account(state_dir)
    now_ts = time.time() if now is None else float(now)
    candidates = list(accounts)
    if model is not None:
        model_key = _normalize_model_key(model)
        cooldowns = _read_model_cooldowns(state_dir)
        if any(float(entry.get("until", 0.0)) <= now_ts for entry in cooldowns.values()):
            _prune_expired_model_cooldowns(state_dir, now=now_ts)
        available: list[int] = []
        blocked: list[tuple[int, float]] = []
        for acc in candidates:
            entry = cooldowns.get(_model_cooldown_key(acc, model_key))
            until = float(entry["until"]) if isinstance(entry, dict) else 0.0
            if until > now_ts:
                blocked.append((acc, until))
            else:
                available.append(acc)
        if not available:
            earliest = min(until for _, until in blocked)
            earliest_txt = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(earliest))
            blocked_txt = ", ".join(str(acc) for acc, _ in blocked)
            raise RuntimeError(
                f"all enabled accounts are in quota cooldown for model {model_key} "
                f"(accounts: {blocked_txt}); earliest recovery at {earliest_txt} "
                f"(in {max(0, int(round(earliest - now_ts)))}s); "
                "retry after reset or pass an explicit --account to override"
            )
        candidates = available
    return min(candidates, key=lambda acc: (active.get(acc, 0), candidates.index(acc)))


def _collapse_single_line(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def build_dispatch_prompt(
    job: dict[str, Any],
    cfg: dict[str, Any],
    *,
    dc_task_spec_file: Path | None = None,
) -> str:
    """Build a crisp 1-line MCP dispatch prompt for either `bridge` or `dc` backend."""
    job_id = job["job_id"]
    attempt = int(job.get("active_attempt", job.get("attempt", 1)) or 1)
    backend = str(job.get("backend") or cfg.get("default_backend") or "bridge").lower()
    mode = str(job.get("mode") or "coding").lower()
    readonly = bool(job.get("readonly", False))
    done_file = str(done_file_for_job(job))
    summary_file = str(summary_file_for_job(job))

    if backend == "bridge":
        app_name = cfg.get("bridge_app_name") or bridge_server.DEFAULT_BRIDGE_APP_NAME
        if readonly:
            work_clause = (
                "本单为只读模式（readonly=true），严禁修改工作区任何文件，仅可用 "
                "list_files/read_files(items=...,line_numbers=true)/grep_files 及无 shell 只读 git/gh 查询"
                "（git status/diff/log/show/rev-parse，gh pr view/diff/checks/list、gh issue view/list、gh run view/list）；"
                "大型只读审计/多文件分析可原生开启单会话并行子代理分头调桥读取（仅主代理调用 submit_done），"
            )
            done_clause = (
                f"完成后调用 submit_done(job_id=\"{job_id}\", attempt={attempt}, result={{...}}, summary_md=\"...\") 正式交卷。"
            )
        elif mode == "verify":
            work_clause = (
                "本单为验收模式（mode=verify），严禁调用 write_file/edit_file、写态 git/gh 命令或修改工作树任何文件"
                "（submit_done 须待全部在途命令退出后执行，自动按基线对比 git status --porcelain 并记录 git_dirty、newly_dirty_files 与 verify_clean），"
                "可用 list_files/read_files(items=...,line_numbers=true)/grep_files 读码，"
                "并用 run_command（超 30s 命令用 background=true+wait_sec）运行单测、构建校验、只读分析脚本与只读 git/gh 查询；"
                "大型只读审计/多文件分析可原生开启单会话并行子代理分头调桥读取（仅主代理调用 submit_done），"
            )
            done_clause = (
                f"完成后调用 submit_done(job_id=\"{job_id}\", attempt={attempt}, result={{...}}, summary_md=\"...\") 正式交卷。"
            )
        elif mode == "content":
            work_clause = (
                "按 task_prompt 要求生成内容与产物（批量修改用 edit_file(edits=[...])，长脚本先 write_file 落盘再跑，"
                "超 30s 命令用 run_command(background=true)+wait_sec，含哈希长报告可先 write_file 写 SUMMARY.md 再用 submit_done 传 summary_path）；"
                "大型只读分析可原生开启单会话并行子代理分头调桥读取（写码禁多子代理同时改同一文件，且仅主代理调用 submit_done），"
            )
            done_clause = (
                f"完成后调用 submit_done(job_id=\"{job_id}\", attempt={attempt}, result={{...}}, summary_md=\"...\" 或 summary_path=\"SUMMARY.md\") 正式交卷。"
            )
        else:
            work_clause = (
                "用 list_files/read_files(items=...,line_numbers=true)/grep_files 读码，"
                "批量修改用 edit_file(edits=[...])，长脚本先 write_file 落盘再跑，"
                "超 30s 命令用 run_command(background=true)+wait_sec 跑完检查与测试直至通过，"
                "含哈希长报告可先 write_file 写 SUMMARY.md 再用 submit_done 传 summary_path；"
                "大型只读审计/多文件分析可原生开启单会话并行子代理分头调桥读取（写码禁多子代理同时改同一文件，且仅主代理调用 submit_done），"
            )
            done_clause = (
                f"完成后调用 submit_done(job_id=\"{job_id}\", attempt={attempt}, result={{...}}, summary_md=\"...\" 或 summary_path=\"SUMMARY.md\") 正式交卷。"
            )
        prompt = (
            f"请调用 @{app_name} 的 claim_job(job_id=\"{job_id}\", attempt={attempt}) "
            f"读取任务规格与文件列表（所有工具调用均携带 attempt={attempt}）；"
            f"{work_clause}"
            f"{done_clause}"
        )
        return _collapse_single_line(prompt)

    if backend == "dc":
        app_name = cfg.get("dc_app_name") or bridge_server.DEFAULT_DC_APP_NAME
        root_dir = str(job["root_dir"])
        if readonly or mode == "verify":
            scope_clause = (
                f"严格只读目录 `{root_dir}`（严禁修改或新增该目录内任何文件），"
            )
        else:
            scope_clause = f"严格仅在目录 `{root_dir}` 内工作（严禁越权读写目录外路径），"

        if dc_task_spec_file is not None:
            task_clause = f"先读取任务说明文件 `{dc_task_spec_file}` 并完整执行其中全部要求，"
        else:
            inline_task = _collapse_single_line(str(job.get("task_prompt") or ""))
            task_clause = f"任务要求：{inline_task}；"

        prompt = (
            f"请调用 @{app_name}，{scope_clause}"
            f"{task_clause}"
            f"全部完成后先将 Markdown 总结写入 `{summary_file}`，再将包含 "
            f"`\"job_id\":\"{job_id}\",\"attempt\":{attempt},\"status\":\"done\"` 的结构化 JSON 写入 `{done_file}`。"
        )
        return _collapse_single_line(prompt)

    raise ValueError(f"Unsupported backend: {backend}")


def is_task_mode_active(snap: str, *, clicked_task: bool = False) -> bool:
    """Check whether Gemini web UI snapshot explicitly confirms Task (`任务` / `Tasks`) mode is active."""
    del clicked_task  # Missing 任务 button must never be treated as positive proof.
    if re.search(TASK_ACTIVE_BUTTON_RE, snap, re.IGNORECASE):
        return True
    if re.search(
        r'button "(?:任务|Tasks?)"[^\n]*\[[^\]]*(?:pressed|selected|checked|active)(?!\s*=\s*false)',
        snap,
        re.IGNORECASE,
    ):
        return True
    return False


def take_snapshot(runner: OrcaRunner, page_id: str) -> str:
    """Capture the interactive accessibility snapshot text for `page_id`."""
    res = runner(["snapshot", "--page", page_id, "--interactive"])
    return str((res or {}).get("text") or "")


def find_model_selector(snap: str) -> str | None:
    """Locate the mode/model selector button ref in a Gemini snapshot (ZH/EN)."""
    return find_ref(snap, MODEL_SELECTOR_PATTERN)


def _is_model_selected(snap: str, want_label: str) -> bool:
    escaped = re.escape(want_label)
    zh_pat = re.compile(
        rf'当前模式为\s*[“"「『\']?\s*(?:gemini\s+)?(?:4\s+)?{escaped}(?![A-Za-z0-9])',
        re.IGNORECASE,
    )
    en_pat = re.compile(
        rf'(?:\bcurrent mode\b(?:\s+is\b|\s*:)\s*|\bcurrently\s+)'
        rf'(?:["\'“]?\s*(?:gemini\s+)?(?:4\s+)?)?{escaped}\b',
        re.IGNORECASE,
    )
    for line in (snap or "").splitlines():
        m = re.search(MODEL_SELECTOR_PATTERN, line, re.IGNORECASE)
        if not m:
            continue
        tail = line[m.end() :]
        ref_cut = re.search(r'["\']\s*\[ref=', tail)
        if ref_cut:
            tail = tail[: ref_cut.start()]
        if zh_pat.search(tail) or en_pat.search(tail):
            return True
    return False


def _dismiss_known_popups(
    runner: OrcaRunner, page_id: str, snap: str, sleep_fn: Callable[[float], None]
) -> bool:
    """Click known Gemini onboarding dialogs if present; return True if dismissed."""
    skip_ref = find_ref(
        snap, r'button "(?:不关联内容应用，直接使用|Continue without[^"]*|Use without[^"]*)"'
    )
    if skip_ref:
        runner(["click", "--page", page_id, "--element", skip_ref, "--json"])
        sleep_fn(0.6)
        return True
    cont_ref = find_ref(snap, r'button "(?:继续|Continue)"')
    if cont_ref and re.search(
        r"(?:将任务交给\s*Gemini|Hand off tasks|Delegate tasks|tasks to Gemini)",
        snap,
        re.IGNORECASE,
    ):
        runner(["click", "--page", page_id, "--element", cont_ref, "--json"])
        sleep_fn(0.6)
        return True
    return False


def _navigate_fresh_chat(
    runner: OrcaRunner,
    page_id: str,
    base_url: str,
    prev_chat_url: str | None,
    sleep_fn: Callable[[float], None],
) -> None:
    """Fast-path click sidebar `发起新对话` / `New chat`, falling back to `orca goto`."""
    try:
        snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        new_chat_ref = find_ref(snap, NEW_CHAT_RE)
        if new_chat_ref:
            runner(["click", "--page", page_id, "--element", new_chat_ref, "--json"])
            for _ in range(8):
                sleep_fn(0.4)
                cur = str(
                    runner(["eval", "--page", page_id, "--expression", "location.href", "--json"])
                    .get("result", {})
                    .get("result", "")
                )
                if cur and cur != prev_chat_url and not CHAT_URL_RE.search(cur):
                    return
                snap_check = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
                if find_ref(snap_check, TASK_BUTTON_RE) and cur != prev_chat_url:
                    return
    except Exception:
        pass
    runner(["goto", "--page", page_id, "--url", base_url, "--json"])


TASK_MODE_DOM_EXPR = (
    '[...document.querySelectorAll("button")].some('
    'b => /任务|Tasks?/i.test((b.innerText||"").trim()) && '
    'b.getAttribute("aria-pressed") === "true")'
)

TASK_BUTTON_RECT_DOM_EXPR = (
    '(() => {'
    '  const vw = typeof window.innerWidth === "number" && Number.isFinite(window.innerWidth)'
    '    ? window.innerWidth : Number((document.documentElement && document.documentElement.clientWidth) || 0);'
    '  const vh = typeof window.innerHeight === "number" && Number.isFinite(window.innerHeight)'
    '    ? window.innerHeight : Number((document.documentElement && document.documentElement.clientHeight) || 0);'
    '  const btns = [...document.querySelectorAll("button")].filter('
    '    b => /^(?:任务|Tasks?)$/i.test((b.innerText || b.getAttribute("aria-label") || "").trim())'
    '  );'
    '  if (!btns.length) return {found: false, in_viewport: false, vw, vh};'
    '  for (const b of btns) {'
    '    const r = b.getBoundingClientRect ? b.getBoundingClientRect() : null;'
    '    if (!r) continue;'
    '    const cx = r.left + r.width / 2;'
    '    const cy = r.top + r.height / 2;'
    '    const inVp = Number.isFinite(vw) && Number.isFinite(vh) && vw > 0 && vh > 0 &&'
    '      Number.isFinite(r.width) && Number.isFinite(r.height) && r.width > 0 && r.height > 0 &&'
    '      Number.isFinite(cx) && Number.isFinite(cy) && cx >= 0 && cx < vw && cy >= 0 && cy < vh;'
    '    if (inVp) return {found: true, in_viewport: true, x: cx, y: cy, width: r.width, height: r.height, vw, vh};'
    '  }'
    '  const r = btns[0].getBoundingClientRect ? btns[0].getBoundingClientRect() : null;'
    '  return {'
    '    found: true, in_viewport: false,'
    '    x: r ? (r.left + r.width / 2) : null,'
    '    y: r ? (r.top + r.height / 2) : null,'
    '    width: r ? r.width : 0,'
    '    height: r ? r.height : 0,'
    '    vw, vh'
    '  };'
    '})()'
)

_RETRYABLE_CLICK_LAYOUT_ERROR_RE = re.compile(
    r"(?:off_viewport|zero_rect|zero bounding rect|occluded_by_other_element|disconnected|stale accessibility ref)",
    re.IGNORECASE,
)


def _query_dom_task_button_rect(runner: OrcaRunner, page_id: str) -> dict[str, Any] | None:
    """Query viewport & bounding rect of Gemini 任务/Tasks button via eval.

    Returns a structured dict when supported by the runner, or None if unsupported
    (e.g. test fakes returning strings/booleans/None).
    """
    try:
        res = runner(["eval", "--page", page_id, "--expression", TASK_BUTTON_RECT_DOM_EXPR, "--json"])
    except Exception:
        return None
    if not isinstance(res, dict):
        return None
    inner = res.get("result")
    if not isinstance(inner, dict) or "result" not in inner:
        return None
    val = inner["result"]
    if not isinstance(val, dict) or "found" not in val or "in_viewport" not in val:
        return None
    return val


def _is_retryable_click_layout_error(exc: Exception) -> bool:
    return bool(_RETRYABLE_CLICK_LAYOUT_ERROR_RE.search(str(exc)))


def _query_dom_task_mode_active(runner: OrcaRunner, page_id: str) -> bool | None:
    """Query real DOM aria-pressed state on the Gemini 任务/Tasks button via orca eval.

    Returns True/False when DOM evaluation yields a boolean result, or None if the runner
    does not provide a boolean result (allowing fallback to snapshot heuristics).
    """
    try:
        res = runner(["eval", "--page", page_id, "--expression", TASK_MODE_DOM_EXPR, "--json"])
    except Exception:
        return None
    if not isinstance(res, dict):
        return None
    inner = res.get("result")
    if not isinstance(inner, dict) or "result" not in inner:
        return None
    val = inner["result"]
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _is_task_mode_confirmed(
    runner: OrcaRunner,
    page_id: str,
    snap: str,
    *,
    clicked_task: bool = False,
) -> bool:
    """Prefer real DOM aria-pressed check; fall back only to explicit active/pressed snapshot evidence."""
    dom_active = _query_dom_task_mode_active(runner, page_id)
    if dom_active is not None:
        return dom_active
    return is_task_mode_active(snap, clicked_task=clicked_task)


def _activate_task_mode(
    runner: OrcaRunner,
    page_id: str,
    job_id: str,
    sleep_fn: Callable[[float], None],
) -> str:
    """Wait for `任务` / `Tasks` button to enter viewport and stabilize, click it, and strictly confirm Task mode."""
    task_ref = None
    snap = ""
    eff_poll = max(0.05, float(DEFAULT_TASK_BUTTON_POLL_SEC))
    max_polls = max(1, int(round(max(0.0, float(DEFAULT_TASK_BUTTON_WAIT_SEC)) / eff_poll)))
    prev_in_vp_pos: tuple[float, float] | None = None
    for poll_idx in range(max_polls):
        snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        if _dismiss_known_popups(runner, page_id, snap, sleep_fn):
            prev_in_vp_pos = None
            continue
        if _is_task_mode_confirmed(runner, page_id, snap, clicked_task=False):
            return snap
        task_ref = find_ref(snap, TASK_BUTTON_RE)
        if task_ref:
            rect_info = _query_dom_task_button_rect(runner, page_id)
            if rect_info is None:
                break
            try:
                vw = float(rect_info.get("vw") or 0)
                vh = float(rect_info.get("vh") or 0)
            except (TypeError, ValueError):
                vw, vh = 0.0, 0.0
            if rect_info.get("in_viewport"):
                try:
                    pos = (float(rect_info["x"]), float(rect_info["y"]))
                except (KeyError, TypeError, ValueError):
                    break
                if (
                    prev_in_vp_pos is not None
                    and abs(pos[0] - prev_in_vp_pos[0]) <= 2.0
                    and abs(pos[1] - prev_in_vp_pos[1]) <= 2.0
                ):
                    break
                prev_in_vp_pos = pos
                if poll_idx + 1 < max_polls:
                    sleep_fn(min(eff_poll, 0.25))
                continue
            prev_in_vp_pos = None
            # Collapsed/zero viewport requires click-time CDP window recovery instead of spinning here.
            if not math.isfinite(vw) or not math.isfinite(vh) or vw <= 0.0 or vh <= 0.0:
                break
            if poll_idx + 1 < max_polls:
                sleep_fn(eff_poll)
            continue
        prev_in_vp_pos = None
        if poll_idx + 1 < max_polls:
            sleep_fn(eff_poll)

    if not task_ref:
        raise RuntimeError(f"[{job_id}] missing 任务/Tasks button on page {page_id}")

    max_layout_retries = max(
        1,
        int(round(max(0.0, float(DEFAULT_TASK_CLICK_LAYOUT_WAIT_SEC)) / eff_poll)),
    )
    click_attempts = 0
    layout_retries = 0
    last_click_err: str | None = None

    while click_attempts < 3:
        try:
            runner(["click", "--page", page_id, "--element", task_ref, "--json"])
        except RuntimeError as exc:
            if not _is_retryable_click_layout_error(exc):
                raise
            last_click_err = str(exc)
            if layout_retries >= max_layout_retries:
                break
            layout_retries += 1
            sleep_fn(eff_poll)
            snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
            if _dismiss_known_popups(runner, page_id, snap, sleep_fn):
                snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
            if _is_task_mode_confirmed(runner, page_id, snap, clicked_task=False):
                return snap
            next_ref = find_ref(snap, TASK_BUTTON_RE)
            if not next_ref:
                while layout_retries < max_layout_retries:
                    layout_retries += 1
                    sleep_fn(eff_poll)
                    snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
                    if _dismiss_known_popups(runner, page_id, snap, sleep_fn):
                        snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
                    if _is_task_mode_confirmed(runner, page_id, snap, clicked_task=False):
                        return snap
                    next_ref = find_ref(snap, TASK_BUTTON_RE)
                    if next_ref:
                        break
            if not next_ref:
                break
            task_ref = next_ref
            continue

        click_attempts += 1
        last_click_err = None
        sleep_fn(0.5)
        snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        if _dismiss_known_popups(runner, page_id, snap, sleep_fn):
            snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        if _is_task_mode_confirmed(runner, page_id, snap, clicked_task=True):
            return snap
        next_ref = find_ref(snap, TASK_BUTTON_RE)
        if not next_ref:
            break
        task_ref = next_ref
        if click_attempts < 3:
            sleep_fn(0.5)

    detail = f" (last click error: {last_click_err})" if last_click_err else ""
    raise RuntimeError(
        f"[{job_id}] failed to confirm 任务 mode activation on page {page_id}; aborting before send{detail}"
    )


def _find_model_option(text: str, want_label: str) -> str | None:
    escaped = re.escape(want_label)
    role_pat = r'(?:menuitemradio|menuitem|option)'
    direct = (
        find_ref(text, rf'{role_pat} "\s*(?:gemini\s+)?4\s+{escaped}(?![A-Za-z0-9])[^"]*"')
        or find_ref(text, rf'{role_pat} "\s*(?:gemini\s+)?{escaped}(?![A-Za-z0-9])[^"]*"')
    )
    if direct:
        return direct
    other_label = (
        "Neon"
        if want_label.lower() == "carbon"
        else ("Carbon" if want_label.lower() == "neon" else None)
    )
    other_pat = (
        re.compile(rf'(?<![A-Za-z0-9]){re.escape(other_label)}(?![A-Za-z0-9])', re.IGNORECASE)
        if other_label
        else None
    )
    prefixed_pat = re.compile(
        rf'{role_pat} "([^"]*(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])[^"]*)"',
        re.IGNORECASE,
    )
    for line in (text or "").splitlines():
        m = prefixed_pat.search(line)
        if not m:
            continue
        if other_pat and other_pat.search(m.group(1)):
            continue
        ref_m = REF_RE.search(line[m.end() :]) or REF_RE.search(line)
        if ref_m:
            return "@" + ref_m.group(1)
    return None


def _raise_if_model_unlock_required(snap: str, want_label: str, job_id: str) -> None:
    """Report the account's model unlock dialog without clicking its paid action."""
    label = re.escape(want_label)
    if re.search(
        rf'''^\s*(?:-\s*)?dialog ["'](?:解锁\s*|Unlock\s+){label}["'](?:\s|$)''',
        snap or "",
        re.IGNORECASE | re.MULTILINE,
    ):
        raise RuntimeError(
            f"[{job_id}] model_unavailable: {want_label} is blocked by the account's paid unlock dialog; "
            "check model access for this account; no upgrade clicked; aborting before send"
        )


def _ensure_model_selected(
    runner: OrcaRunner,
    page_id: str,
    job_id: str,
    snap: str,
    model: str,
    sleep_fn: Callable[[float], None],
    *,
    max_wait_sec: float = DEFAULT_MODEL_SELECTOR_WAIT_SEC,
    poll_sec: float = DEFAULT_MODEL_SELECTOR_POLL_SEC,
    account: int | None = None,
    state_dir: Path | str | None = None,
    now: float | None = None,
) -> str:
    """Confirm target model (4 Neon / 4 Carbon) is active, polling until selector renders.

    A disabled quota-exhausted menu item for the target model records a per-account/model
    cooldown in `<state_dir>/model-cooldowns.json` and raises a `quota_exhausted` error.
    """
    want_label = "Carbon" if str(model).lower() == "carbon" else "Neon"
    now_ts = time.time() if now is None else float(now)
    cooldown_account: int | None = None
    if account is not None and not isinstance(account, bool):
        try:
            cooldown_account = int(account)
        except (TypeError, ValueError):
            cooldown_account = None
    cooldown_state_dir = Path(state_dir) if state_dir is not None else None
    can_track_cooldown = cooldown_account is not None and cooldown_state_dir is not None

    def _clear_ok_cooldown() -> None:
        if not can_track_cooldown:
            return
        try:
            _clear_model_quota_cooldown(
                cooldown_state_dir, cooldown_account, want_label, now=now_ts
            )
        except Exception as exc:
            _log_worker_warning(f"failed to clear model quota cooldown: {exc}")

    def _raise_if_quota_blocked(menu_text: str) -> None:
        block = _find_model_quota_block(menu_text, want_label)
        if not block:
            return
        label = str(block["label"])
        until, reset_epoch = _model_quota_cooldown_until(label, now_ts)
        if can_track_cooldown:
            try:
                entry = _record_model_quota_cooldown(
                    cooldown_state_dir,
                    cooldown_account,
                    want_label,
                    label=label,
                    now=now_ts,
                )
                until = float(entry["until"])
            except Exception as exc:
                _log_worker_warning(f"failed to record model quota cooldown: {exc}")
        until_txt = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(until))
        if reset_epoch is not None and reset_epoch > now_ts:
            reset_txt = (
                f"reset hint '{label}' (resets at "
                f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(reset_epoch))})"
            )
        else:
            reset_txt = (
                f"reset hint '{label}' (reset time unparsed or elapsed; "
                f"default {int(DEFAULT_MODEL_COOLDOWN_SEC // 60)}m cooldown)"
            )
        raise RuntimeError(
            f"[{job_id}] quota_exhausted: target model 4 {want_label} is disabled in the model menu; "
            f"{reset_txt}; cooling down until {until_txt}; no upgrade clicked; aborting before send"
        )

    _raise_if_model_unlock_required(snap, want_label, job_id)
    if _is_model_selected(snap, want_label):
        _clear_ok_cooldown()
        return snap
    _raise_if_quota_blocked(snap)

    mode_ref = find_model_selector(snap)
    if not mode_ref and _dismiss_known_popups(runner, page_id, snap, sleep_fn):
        snap = take_snapshot(runner, page_id)
        if _is_model_selected(snap, want_label):
            _clear_ok_cooldown()
            return snap
        _raise_if_quota_blocked(snap)
        mode_ref = find_model_selector(snap)

    if not mode_ref:
        eff_poll = max(0.05, float(poll_sec))
        max_polls = max(0, int(round(max(0.0, float(max_wait_sec)) / eff_poll)))
        for _ in range(max_polls):
            sleep_fn(eff_poll)
            snap = take_snapshot(runner, page_id)
            _raise_if_model_unlock_required(snap, want_label, job_id)
            if _dismiss_known_popups(runner, page_id, snap, sleep_fn):
                snap = take_snapshot(runner, page_id)
            if _is_model_selected(snap, want_label):
                _clear_ok_cooldown()
                return snap
            _raise_if_quota_blocked(snap)
            mode_ref = find_model_selector(snap)
            if mode_ref:
                break

    if not mode_ref:
        raise RuntimeError(
            f"[{job_id}] missing model selector; cannot confirm model 4 {want_label} before send"
        )

    res = runner(["click", "--page", page_id, "--element", mode_ref, "--json"])
    menu_text = _effects_lines(res)
    _raise_if_quota_blocked(menu_text)
    mref = _find_model_option(menu_text, want_label)
    if not mref:
        snap2 = take_snapshot(runner, page_id)
        _raise_if_quota_blocked(snap2)
        mref = _find_model_option(snap2, want_label)
    if not mref:
        for _ in range(3):
            sleep_fn(0.4)
            snap2 = take_snapshot(runner, page_id)
            _raise_if_quota_blocked(snap2)
            mref = _find_model_option(snap2, want_label)
            if mref:
                break
    if not mref:
        raise RuntimeError(
            f"[{job_id}] target model option '4 {want_label}' not found; aborting before send"
        )

    runner(["click", "--page", page_id, "--element", mref, "--json"])
    sleep_fn(0.3)
    snap_after = take_snapshot(runner, page_id)
    confirm_attempts = max(1, DEFAULT_MODEL_CONFIRM_ATTEMPTS)
    for attempt in range(confirm_attempts):
        _raise_if_model_unlock_required(snap_after, want_label, job_id)
        if _is_model_selected(snap_after, want_label):
            _clear_ok_cooldown()
            return snap_after
        if _dismiss_known_popups(runner, page_id, snap_after, sleep_fn):
            snap_after = take_snapshot(runner, page_id)
            if _is_model_selected(snap_after, want_label):
                _clear_ok_cooldown()
                return snap_after
        if attempt + 1 < confirm_attempts:
            sleep_fn(DEFAULT_MODEL_CONFIRM_POLL_SEC)
            snap_after = take_snapshot(runner, page_id)

    raise RuntimeError(
        f"[{job_id}] model selector did not confirm 4 {want_label} after click; aborting before send"
    )


def _verify_ready_before_send(
    runner: OrcaRunner,
    page_id: str,
    job_id: str,
    model: str,
    sleep_fn: Callable[[float], None] = time.sleep,
    *,
    max_attempts: int = DEFAULT_PRESEND_VERIFY_ATTEMPTS,
    poll_sec: float = DEFAULT_PRESEND_VERIFY_POLL_SEC,
) -> tuple[str, str]:
    """Verify Task mode active (real DOM aria-pressed preferred) + target model + textbox."""
    want_label = "Carbon" if str(model).lower() == "carbon" else "Neon"
    attempts = max(1, int(max_attempts))
    task_ok = False
    model_ok = False
    box_ref: str | None = None

    for attempt in range(attempts):
        snap = take_snapshot(runner, page_id)
        if _dismiss_known_popups(runner, page_id, snap, sleep_fn):
            snap = take_snapshot(runner, page_id)
        task_ok = _is_task_mode_confirmed(runner, page_id, snap, clicked_task=False)
        model_ok = _is_model_selected(snap, want_label)
        box_ref = find_ref(snap, PROMPT_TEXTBOX_RE)
        if task_ok and model_ok and box_ref:
            return snap, box_ref
        if attempt + 1 < attempts:
            sleep_fn(poll_sec)

    if not task_ok:
        raise RuntimeError(
            f"[{job_id}] pre-send verification failed: 任务 mode is no longer active; aborting before send"
        )
    if not model_ok:
        raise RuntimeError(
            f"[{job_id}] pre-send verification failed: target model 4 {want_label} is not selected on latest snapshot; aborting before send"
        )
    raise RuntimeError(f"[{job_id}] missing prompt textbox on verified snapshot on page {page_id}")


def classify_attachment_selector(file_path: str | Path) -> str:
    """Route image/video files to the image file input and PDFs/docs to the document file input."""
    ext = Path(file_path).suffix.lower()
    if ext in MEDIA_ATTACHMENT_EXTS:
        return MEDIA_UPLOAD_SELECTOR
    return DOC_UPLOAD_SELECTOR


def validate_attachment_file(raw_path: str | Path, *, job_id: str | None = None) -> Path:
    """Validate an attachment path for hygiene, sensitive-file denylist, existence, and readability."""
    prefix = f"[{job_id}] " if job_id else ""
    raw_str = str(raw_path or "").strip()
    if not raw_str:
        raise ValueError(f"{prefix}attachment path must be non-empty")
    bridge_server._validate_raw_path_hygiene(raw_str)

    raw_p = Path(raw_str)
    expanded = raw_p.expanduser()
    if bridge_server._has_sensitive_part_sequence(raw_p.parts) or bridge_server._has_sensitive_part_sequence(
        expanded.parts
    ):
        raise PermissionError(f"{prefix}sensitive attachment path blocked: {raw_path}")

    resolved = expanded.resolve()
    if bridge_server._has_sensitive_part_sequence(resolved.parts):
        raise PermissionError(f"{prefix}sensitive attachment path blocked: {raw_path}")
    if not resolved.is_file():
        raise FileNotFoundError(f"{prefix}attachment file not found: {raw_path}")

    try:
        with resolved.open("rb") as handle:
            handle.read(1)
    except OSError as exc:
        raise PermissionError(
            f"{prefix}attachment file is not readable: {raw_path} ({exc})"
        ) from exc
    return resolved


UPLOAD_READY_DOM_EXPR = (
    "(() => {"
    " const isVis = (el) => {"
    "   if (!el) return false;"
    "   const st = (typeof window !== 'undefined' && window.getComputedStyle) ? window.getComputedStyle(el) : null;"
    "   if (st && (st.display === 'none' || st.visibility === 'hidden' || (st.opacity !== '' && st.opacity != null && Number(st.opacity) === 0))) return false;"
    "   const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 0, height: 0};"
    "   return r.width > 0 && r.height > 0;"
    " };"
    " const isSidebarNode = (node) => {"
    "   if (!node) return false;"
    "   const tag = (node.tagName || '').toLowerCase();"
    "   if (tag === 'bard-sidenav' || tag === 'mat-sidenav' || tag === 'side-navigation' || tag === 'side-navigation-content' || tag === 'nav') return true;"
    "   const role = (node.getAttribute ? (node.getAttribute('role') || '') : '').toLowerCase();"
    "   if (role === 'navigation') return true;"
    "   const c = typeof node.className === 'string' ? node.className : (node.getAttribute ? (node.getAttribute('class') || '') : '');"
    "   const low = c.toLowerCase();"
    "   if (low.includes('side-navigation') || low.includes('chat-history')) return true;"
    "   if (low.includes('sidenav') && !/sidenav-(?:container|content)/.test(low)) return true;"
    "   return false;"
    " };"
    " const inSidebar = (el) => {"
    "   for (let cur = el; cur && cur !== document.body && cur !== document.documentElement; cur = cur.parentElement) {"
    "     if (isSidebarNode(cur)) return true;"
    "   }"
    "   return false;"
    " };"
    " const busySel = '[role=\"progressbar\"], .upload-progress, [aria-busy=\"true\"][class*=\"upload\"], mat-progress-bar, mat-progress-spinner';"
    " const uploadCtxSel = 'uploader, uploader-file-preview, .file-preview-container, .input-area-container, .input-area, .file-upload-container, [class*=\"uploader\"], [class*=\"attachment\"], rich-textarea, form';"
    " const exclMetaRe = /(?:sidenav(?!-(?:container|content))|side-navigation|chat-history|正在加载\\s*Gem)/i;"
    " const uploadSemRe = /(?:upload|上传|附件)/i;"
    " const busy = [...document.querySelectorAll(busySel)].some(el => {"
    "   if (!isVis(el)) return false;"
    "   const cls = typeof el.className === 'string' ? el.className : (el.getAttribute('class') || '');"
    "   const lbl = el.getAttribute('aria-label') || '';"
    "   const meta = cls + ' ' + lbl;"
    "   if (exclMetaRe.test(meta)) return false;"
    "   if (inSidebar(el)) return false;"
    "   const inUploadCtx = Boolean(el.closest && el.closest(uploadCtxSel));"
    "   return inUploadCtx || uploadSemRe.test(meta);"
    " });"
    " const chipSels = ["
    "   'uploader-file-preview', '.file-preview-container',"
    "   '[class*=\"attachment-chip\"]', '[data-test-id*=\"file-preview\"]'"
    " ];"
    " const rawChips = [...document.querySelectorAll(chipSels.join(','))];"
    " const topChips = rawChips.filter(c => !rawChips.some(o => o !== c && o.contains(c)));"
    " const rmPreviewSel = 'uploader, uploader-file-preview, .file-preview-container, [class*=\"file-preview\"], [class*=\"attachment-chip\"], [data-test-id*=\"file-preview\"]';"
    " const rmExplicitRe = /(?:移除|删除)(?:该|此)?(?:文件|附件|图片|图像|视频)|Remove\\s+(?:file|attachment|image|video)/i;"
    " const rmTaskRe = /(?:任务|Tasks?)/i;"
    " const pressedAttr = 'aria' + '-pressed';"
    " const rmBtns = [...document.querySelectorAll("
    "   'button[aria-label*=\"移除\"], button[aria-label*=\"删除\"], button[aria-label*=\"Remove\"], button[aria-label*=\"remove\"]'"
    " )].filter(b => {"
    "   const aria = b.getAttribute ? (b.getAttribute('aria-label') || '') : '';"
    "   if (rmTaskRe.test(aria)) return false;"
    "   if ((b.getAttribute ? (b.getAttribute(pressedAttr) || '') : '').toLowerCase() === 'true') return false;"
    "   const inPrev = Boolean(b.closest && b.closest(rmPreviewSel));"
    "   return inPrev || rmExplicitRe.test(aria);"
    " }).length;"
    " const blobImgs = document.querySelectorAll('img[src^=\"blob:\"]').length;"
    " const previewCount = topChips.length > 0 ? topChips.length : Math.max(rmBtns, blobImgs);"
    " const previewNames = [];"
    " for (const c of topChips) {"
    "   const t = (c.innerText || c.textContent || c.getAttribute('aria-label') || c.getAttribute('title') || '').trim();"
    "   if (t) previewNames.push(t.slice(0, 200));"
    " }"
    " const selectorCounts = {};"
    " const inputNames = [];"
    " const trackSels = ['input.hidden-file-input[accept*=\"image\"]', 'input.hidden-file-input[accept*=\".pdf\"]'];"
    " for (const sel of trackSels) {"
    "   let cnt = 0;"
    "   for (const inp of document.querySelectorAll(sel)) {"
    "     if (inp.files) {"
    "       cnt += inp.files.length;"
    "       for (const f of inp.files) {"
    "         if (f && f.name) inputNames.push(String(f.name));"
    "       }"
    "     }"
    "   }"
    "   selectorCounts[sel] = cnt;"
    " }"
    " let inputFilesCount = 0;"
    " for (const inp of document.querySelectorAll('input.hidden-file-input[type=\"file\"], input[type=\"file\"]')) {"
    "   if (inp.files) {"
    "     inputFilesCount += inp.files.length;"
    "     for (const f of inp.files) {"
    "       if (f && f.name && !inputNames.includes(String(f.name))) inputNames.push(String(f.name));"
    "     }"
    "   }"
    " }"
    " const mounted = Math.max(previewCount, inputFilesCount);"
    " return JSON.stringify({"
    "   busy: busy,"
    "   mounted_count: mounted,"
    "   preview_count: previewCount,"
    "   input_files_count: inputFilesCount,"
    "   selector_counts: selectorCounts,"
    "   input_names: inputNames,"
    "   preview_names: previewNames,"
    "   ready: (!busy && mounted > 0)"
    " });"
    "})()"
)
# Backward-compatible alias for tests/callers inspecting the upload readiness expression.
UPLOAD_BUSY_DOM_EXPR = UPLOAD_READY_DOM_EXPR


def _safe_nonneg_int(raw: Any) -> int:
    if isinstance(raw, bool) or raw is None:
        return 0
    try:
        val = int(raw)
        return val if val >= 0 else 0
    except (TypeError, ValueError):
        return 0


def _all_names_present(expected_names: list[str], reported_blobs: list[str]) -> bool:
    if not expected_names:
        return True
    low_blobs = [str(b).lower() for b in reported_blobs if b]
    if not low_blobs:
        return False
    for name in expected_names:
        target = name.lower()
        if not any(target in blob for blob in low_blobs):
            return False
    return True


def _parse_upload_ready_eval(
    res: Any,
    *,
    expected_total: int = 1,
    expected_names: list[str] | None = None,
    group_selector: str | None = None,
    expected_group_count: int = 0,
    expected_group_names: list[str] | None = None,
) -> tuple[bool, bool, int, str]:
    """Parse upload readiness DOM eval into `(ready, busy, mounted_count, detail)`.

    Fail-closed: enforces non-busy state, cumulative mounted_count >= expected_total,
    per-group selector count or group filename presence, and all reported filenames.
    """
    inner = res.get("result") if isinstance(res, dict) else None
    val = inner.get("result") if isinstance(inner, dict) else None
    if isinstance(val, str):
        try:
            val = json.loads(val)
        except ValueError:
            return False, False, 0, "invalid_json"
    if isinstance(val, dict):
        busy = bool(val.get("busy", False))
        preview_cnt = _safe_nonneg_int(val.get("preview_count"))
        mounted = max(
            _safe_nonneg_int(val.get("mounted_count")),
            preview_cnt,
            _safe_nonneg_int(val.get("input_files_count")),
        )
        if busy:
            return False, True, mounted, f"busy=True, mounted_count={mounted}"

        req_total = max(1, int(expected_total))
        if mounted < req_total:
            return (
                False,
                False,
                mounted,
                f"mounted_count={mounted} < expected_total={req_total}",
            )

        raw_in_names = val.get("input_names")
        raw_prev_names = val.get("preview_names")
        in_names = [str(x) for x in raw_in_names if x] if isinstance(raw_in_names, list) else []
        prev_names = [str(x) for x in raw_prev_names if x] if isinstance(raw_prev_names, list) else []
        reported_names = in_names + prev_names

        # Per-group selector verification when selector_counts is reported by DOM.
        sel_counts = val.get("selector_counts")
        if group_selector and expected_group_count > 0 and isinstance(sel_counts, dict):
            if group_selector in sel_counts:
                grp_cnt = _safe_nonneg_int(sel_counts.get(group_selector))
                grp_names_ok = bool(
                    expected_group_names and _all_names_present(expected_group_names, reported_names)
                )
                if grp_cnt < int(expected_group_count) and not grp_names_ok and preview_cnt < req_total:
                    return (
                        False,
                        False,
                        mounted,
                        f"group {group_selector} count={grp_cnt} < expected={expected_group_count}",
                    )

        # Whenever DOM name/selector telemetry is present, verify both non-media document names and
        # media names (allowing unnamed media only up to available anonymous preview chip slots).
        has_dom_name_telemetry = (
            isinstance(raw_in_names, list)
            or isinstance(raw_prev_names, list)
            or isinstance(sel_counts, dict)
        )
        if expected_names and has_dom_name_telemetry:
            expected_media = [
                n for n in expected_names if Path(n).suffix.lower() in MEDIA_ATTACHMENT_EXTS
            ]
            expected_non_media = [
                n for n in expected_names if Path(n).suffix.lower() not in MEDIA_ATTACHMENT_EXTS
            ]
            missing_non_media = [
                n for n in expected_non_media if not any(n.lower() in b.lower() for b in reported_names)
            ]
            doc_input_cnt = (
                _safe_nonneg_int(sel_counts.get(DOC_UPLOAD_SELECTOR))
                if isinstance(sel_counts, dict)
                else 0
            )
            if missing_non_media and (reported_names or doc_input_cnt < len(expected_non_media)):
                return (
                    False,
                    False,
                    mounted,
                    f"missing_mounted_files={missing_non_media}",
                )

            missing_media = [
                n for n in expected_media if not any(n.lower() in b.lower() for b in reported_names)
            ]
            if missing_media:
                anon_preview_slots = max(0, preview_cnt - len(prev_names))
                if not (not in_names and preview_cnt >= req_total and len(missing_media) <= anon_preview_slots):
                    return (
                        False,
                        False,
                        mounted,
                        f"missing_mounted_files={missing_media}",
                    )

        return True, False, mounted, "ready"
    if val is True:
        return False, True, 0, "busy=True"
    return False, False, 0, "invalid_dom_shape"


def _poll_upload_ready(
    runner: OrcaRunner,
    page_id: str,
    job_id: str,
    sleep_fn: Callable[[float], None],
    *,
    polls: int,
    expected_total: int,
    expected_names: list[str],
    group_selector: str | None = None,
    expected_group_count: int = 0,
    expected_group_names: list[str] | None = None,
    initial_sleep: float = 0.5,
) -> None:
    if initial_sleep > 0:
        sleep_fn(initial_sleep)
    last_detail = "unknown"
    last_err: str | None = None
    for idx in range(polls):
        try:
            res = runner(["eval", "--page", page_id, "--expression", UPLOAD_READY_DOM_EXPR, "--json"])
            ready, _busy, _mounted, detail = _parse_upload_ready_eval(
                res,
                expected_total=expected_total,
                expected_names=expected_names,
                group_selector=group_selector,
                expected_group_count=expected_group_count,
                expected_group_names=expected_group_names,
            )
            last_detail = detail
            last_err = None
            if ready:
                return
        except Exception as exc:
            last_err = str(exc)
        if idx + 1 < polls:
            sleep_fn(UPLOAD_READY_POLL_INTERVAL_SEC)

    window_sec = max(0.0, float(initial_sleep)) + max(0, polls - 1) * UPLOAD_READY_POLL_INTERVAL_SEC
    detail_msg = f"eval_error={last_err}" if last_err else last_detail
    raise RuntimeError(
        f"[{job_id}] attachment upload did not become ready after {polls} polls (~{window_sec:g}s) ({detail_msg}); aborting before send"
    )


def _upload_attachments(
    runner: OrcaRunner,
    page_id: str,
    job_id: str,
    attachments: list[str],
    sleep_fn: Callable[[float], None],
    *,
    driver: str = DEFAULT_DRIVER,
    max_polls: int = DEFAULT_UPLOAD_READY_MAX_POLLS,
) -> None:
    """Validate & upload native attachments per group, verifying every group & total mount."""
    if not attachments:
        return
    eff_driver = str(driver or DEFAULT_DRIVER).strip().lower()
    media_files: list[str] = []
    doc_files: list[str] = []
    all_validated: list[Path] = []
    for raw in attachments:
        p = validate_attachment_file(raw, job_id=job_id)
        all_validated.append(p)
        if classify_attachment_selector(p) == MEDIA_UPLOAD_SELECTOR:
            media_files.append(str(p))
        else:
            doc_files.append(str(p))

    polls = max(1, int(max_polls))
    cumulative_names: list[str] = []
    non_empty_groups = [
        (sel, grp)
        for sel, grp in (
            (MEDIA_UPLOAD_SELECTOR, media_files),
            (DOC_UPLOAD_SELECTOR, doc_files),
        )
        if grp
    ]
    for grp_idx, (selector, group) in enumerate(non_empty_groups):
        if eff_driver == "cdp":
            upload_cmd = ["upload", "--page", page_id, "--selector", selector]
            for file_path in group:
                upload_cmd.extend(["--file", file_path])
            upload_cmd.append("--json")
        else:
            if len(group) > 1 and any("," in file_path for file_path in group):
                raise ValueError(
                    f"[{job_id}] Orca upload --files cannot safely pass multiple files when a path "
                    f"contains a comma ({group}); use --driver cdp or rename the file"
                )
            upload_cmd = [
                "upload",
                "--page",
                page_id,
                "--selector",
                selector,
                "--files",
                ",".join(group),
                "--json",
            ]
        runner(upload_cmd)
        grp_names = [Path(f).name for f in group]
        cumulative_names.extend(grp_names)
        _poll_upload_ready(
            runner,
            page_id,
            job_id,
            sleep_fn,
            polls=polls,
            expected_total=len(cumulative_names),
            expected_names=list(cumulative_names),
            group_selector=selector,
            expected_group_count=len(group),
            expected_group_names=grp_names,
            initial_sleep=1.0 if grp_idx == len(non_empty_groups) - 1 else 0.5,
        )

    # Final full-batch confirmation when multiple groups were uploaded.
    if len(non_empty_groups) > 1:
        _poll_upload_ready(
            runner,
            page_id,
            job_id,
            sleep_fn,
            polls=min(5, polls),
            expected_total=len(all_validated),
            expected_names=[p.name for p in all_validated],
            initial_sleep=0.0,
        )


def resolve_default_timeout_sec(
    model: str | None,
    mode: str | None = None,
) -> int:
    """Resolve model/mode-aware default timeout in seconds.

    - neon (or unspecified): 900s (15 min)
    - carbon + coding: 3600s (60 min)
    - carbon + review/verify/content/other: 1800s (30 min)
    """
    norm_model = str(model or "neon").strip().lower()
    norm_mode = str(mode or "").strip().lower()
    if norm_model == "carbon":
        if norm_mode == "coding":
            return DEFAULT_CARBON_CODING_TIMEOUT_SEC
        return DEFAULT_CARBON_REVIEW_TIMEOUT_SEC
    return DEFAULT_NEON_TIMEOUT_SEC


def _parse_timeout_sec(
    raw: Any,
    *,
    field_name: str = "timeout_sec",
    job_id: str | None = None,
) -> int | float | None:
    """Validate an optional non-negative finite timeout value (rejects bool/NaN/inf/negative)."""
    if raw is None:
        return None
    prefix = f"Job {job_id}: " if job_id else ""
    if isinstance(raw, bool):
        raise ValueError(f"{prefix}invalid {field_name} {raw!r}; expected non-negative number")
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"{prefix}invalid {field_name} {raw!r}; expected non-negative number"
        ) from exc
    if not math.isfinite(val) or val < 0:
        raise ValueError(f"{prefix}invalid {field_name} {raw!r}; expected finite number >= 0")
    return int(val) if val.is_integer() else val


def _resolve_job_timeout_sec(job: dict[str, Any]) -> float:
    """Return effective per-job timeout in seconds from job record or model/mode default."""
    raw = job.get("timeout_sec")
    if raw is not None and not isinstance(raw, bool):
        try:
            val = float(raw)
            if math.isfinite(val) and val >= 0:
                return val
        except (TypeError, ValueError):
            pass
    return float(resolve_default_timeout_sec(job.get("model"), job.get("mode")))


def _reserve_job_attempt(
    state_dir: Path,
    job_id: str,
    account: int,
    *,
    now_fn: Callable[[], float],
    deadline_at: float | None,
    timeout_sec: float | None,
    expected_attempt: int | None = None,
    max_retries: int | None = None,
    presend_retry: bool = False,
    cfg: dict[str, Any] | None = None,
) -> tuple[bool, dict[str, Any], int]:
    """Under shared per-job lock, verify state/deadline/activity and atomically bump attempt."""
    notify_after_unlock = False
    try:
        with bridge_server.job_lock(state_dir, job_id):
            latest = load_job_record(state_dir, job_id)
            cur_status = str(latest.get("status") or "").lower()
            if cur_status in TERMINAL_JOB_STATUSES:
                return False, latest, 0
            if read_verified_done(latest) is not None:
                latest["status"] = "done"
                latest.setdefault("finished_at", round(now_fn(), 3))
                save_job_record(state_dir, latest)
                notify_after_unlock = True
                return False, latest, 0

            now_pre = now_fn()
            cur_attempt = int(latest.get("active_attempt", latest.get("attempt", 0)) or 0)
            if expected_attempt is not None:
                if cur_attempt != int(expected_attempt):
                    return False, latest, 0
                is_bridge = str(latest.get("backend") or "bridge").lower() == "bridge"
                if not presend_retry and not is_bridge:
                    return False, latest, 0
                if is_bridge:
                    calls_now = count_bridge_calls(state_dir, job_id, attempt=cur_attempt)
                    active_cmds_now = read_active_commands_by_job(state_dir, now_fn=now_fn)
                    if calls_now > int(latest.get("baseline_calls", 0)) or active_cmds_now.get(job_id, 0) > 0:
                        if cur_status != "running":
                            latest["status"] = "running"
                            save_job_record(state_dir, latest)
                        return False, latest, 0
                if max_retries is not None and cur_attempt > max(0, int(max_retries)):
                    return False, latest, 0

            eff_deadline = deadline_at if deadline_at is not None else latest.get("deadline_at")
            eff_timeout_sec = timeout_sec if timeout_sec is not None else latest.get("timeout_sec")
            if (
                eff_timeout_sec is not None
                and not isinstance(eff_timeout_sec, bool)
                and float(eff_timeout_sec) <= 0
            ) or (eff_deadline is not None and now_pre >= float(eff_deadline)):
                if expected_attempt is not None and not presend_retry:
                    # Retry expired before firing: abort retry without bypassing wait_for_jobs's active-grace check.
                    return False, latest, 0
                latest["status"] = "timeout"
                latest["finished_at"] = round(now_pre, 3)
                save_job_record(state_dir, latest)
                notify_after_unlock = True
                return False, latest, 0

            next_attempt = cur_attempt + 1
            history = list(latest.get("history") or [])
            if latest.get("chat_url") or latest.get("dispatched_at"):
                history.append(
                    {
                        "attempt": cur_attempt,
                        "chat_url": latest.get("chat_url"),
                        "dispatched_at": latest.get("dispatched_at"),
                    }
                )
            latest["status"] = "queued"
            latest["chat_url"] = None
            latest["dispatched_at"] = None
            latest["dispatcher_pid"] = os.getpid()
            latest["active_attempt"] = next_attempt
            latest["attempt"] = next_attempt
            latest["attempts"] = next_attempt
            latest["account"] = account
            latest["history"] = history
            for stale_key in (
                "last_rescue_check_at",
                "last_rescue_reason",
                "last_rescue_at",
                "grace_started_at",
                "grace_reason",
                "deadline_probe_deferred_reason",
            ):
                latest.pop(stale_key, None)
            if eff_deadline is not None:
                latest["deadline_at"] = round(float(eff_deadline), 3)
            save_job_record(state_dir, latest)
            baseline_calls = count_bridge_calls(state_dir, job_id, attempt=next_attempt)
            return True, latest, baseline_calls
    finally:
        if notify_after_unlock:
            _notify_orca_terminal_safe(state_dir, job_id, cfg)


def _log_worker_warning(message: str) -> None:
    try:
        safe = bridge_server.redact_output_secrets(message, secret_path="")
        sys.stderr.write(f"[worker] WARNING: {safe}\n")
        sys.stderr.flush()
    except Exception:
        pass


def _safe_close_tab(active_runner: OrcaRunner | None, pid: str | None) -> bool:
    if not pid or active_runner is None:
        return False
    try:
        res = active_runner(["tab", "close", "--page", pid, "--json"])
    except Exception as exc:
        safe = cdp_driver.redact_urls_in_text(str(exc))
        _log_worker_warning(f"tab close failed for {pid}: {safe[:300]}")
        return False
    if isinstance(res, dict) and res.get("ok") is False:
        _log_worker_warning(f"tab close returned ok=false for {pid}")
        return False
    return True


def fire_account_batch(
    account: int,
    jobs: list[dict[str, Any]],
    cfg: dict[str, Any],
    *,
    runner: OrcaRunner | None = None,
    driver: str | None = None,
    cdp_runner_factory: Callable[[int], Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
    lock_timeout_sec: float = DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC,
    deadline_at: float | None = None,
    timeout_sec: float | None = None,
    isolate_errors: bool | None = None,
    retries: int | None = None,
) -> list[dict[str, Any]]:
    """Dispatch eligible jobs for one account using per-account AccountLock (cdp) or BrowserUILock (orca)."""
    if not jobs:
        return []
    state_dir = Path(cfg["state_dir"])
    explicit_driver = resolve_browser_driver(cfg, driver_override=driver) if driver is not None else None
    results: list[dict[str, Any]] = []
    first_exc: Exception | None = None
    should_isolate = (len(jobs) > 1) if isolate_errors is None else bool(isolate_errors)
    prev_chat_url: str | None = None
    owned_cdp_runner: Any = None

    def _resolve_runner(eff_job_driver: str) -> OrcaRunner:
        nonlocal owned_cdp_runner
        if runner is not None:
            return runner
        if eff_job_driver == "cdp":
            if owned_cdp_runner is None:
                factory = cdp_runner_factory or (
                    lambda acc: cdp_driver.CDPRunner.for_account(cfg, acc)
                )
                owned_cdp_runner = factory(int(account))
            return owned_cdp_runner
        return run_orca

    try:
        for job in jobs:
            jid = job["job_id"]
            item_retry_deadline = job.get("_retry_deadline_at")
            job_deadline_override = (
                item_retry_deadline if item_retry_deadline is not None else deadline_at
            )
            raw_job_retries = (
                job.get("_retry_max_retries")
                if job.get("_retry_max_retries") is not None
                else (retries if retries is not None else DEFAULT_RETRIES)
            )
            eff_max_retries = max(0, int(raw_job_retries))
            reserve_expected_attempt = job.get("_retry_expected_attempt")
            reserve_max_retries = job.get("_retry_max_retries")
            is_presend_retry = False

            while True:
                # Reserve attempt under job_<id>.lock BEFORE acquiring UI/AccountLock (never invert lock order).
                should_fire, latest, baseline_calls = _reserve_job_attempt(
                    state_dir,
                    jid,
                    account,
                    now_fn=now_fn,
                    deadline_at=job_deadline_override,
                    timeout_sec=timeout_sec,
                    expected_attempt=reserve_expected_attempt,
                    max_retries=reserve_max_retries,
                    presend_retry=is_presend_retry,
                    cfg=cfg,
                )
                if not should_fire:
                    results.append(latest)
                    break

                cur_attempt_num = int(latest.get("active_attempt", latest.get("attempt", 1)) or 1)
                job_driver = (
                    explicit_driver
                    if explicit_driver is not None
                    else resolve_browser_driver(
                        cfg,
                        driver_override=latest.get("browser_driver") or job.get("browser_driver"),
                    )
                )
                base_url = base_url_for_account(account, job_driver)

                t0 = now_fn()
                eff_deadline = (
                    job_deadline_override if job_deadline_override is not None else latest.get("deadline_at")
                )
                eff_lock_timeout = float(lock_timeout_sec)
                if eff_deadline is not None:
                    rem_lock = float(eff_deadline) - t0
                    if rem_lock <= 0:
                        became_timeout = False
                        with bridge_server.job_lock(state_dir, jid):
                            cur_rec = load_job_record(state_dir, jid)
                            if str(cur_rec.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                                cur_rec["status"] = "timeout"
                                cur_rec["finished_at"] = round(t0, 3)
                                save_job_record(state_dir, cur_rec)
                                became_timeout = True
                            results.append(cur_rec)
                        if became_timeout:
                            _notify_orca_terminal_safe(state_dir, jid, cfg)
                        break
                    eff_lock_timeout = min(eff_lock_timeout, max(0.05, rem_lock))

                send_clicked = False
                notify_after_ui_lock = False
                retry_presend_transient = False
                active_runner: OrcaRunner | None = None
                try:
                    with acquire_ui_lock(state_dir, job_driver, account, timeout_sec=eff_lock_timeout) as ui_lock:
                        ui_lock.touch()
                        if job_driver == "cdp" and cdp_driver.is_login_active(state_dir, account):
                            raise RuntimeError(
                                f"[{jid}] Account {account} has active interactive login; refusing to dispatch"
                            )
                        # Re-verify terminal state & deadline after acquiring UI/AccountLock, before opening a tab.
                        now_locked = now_fn()
                        with bridge_server.job_lock(state_dir, jid):
                            pre_rec = load_job_record(state_dir, jid)
                            if str(pre_rec.get("status") or "").lower() in TERMINAL_JOB_STATUSES:
                                results.append(pre_rec)
                                break
                            pre_timeout_sec = (
                                timeout_sec if timeout_sec is not None else pre_rec.get("timeout_sec")
                            )
                            if (
                                pre_timeout_sec is not None
                                and not isinstance(pre_timeout_sec, bool)
                                and float(pre_timeout_sec) <= 0
                            ) or (eff_deadline is not None and now_locked >= float(eff_deadline)):
                                pre_rec["status"] = "timeout"
                                pre_rec["finished_at"] = round(now_locked, 3)
                                save_job_record(state_dir, pre_rec)
                                notify_after_ui_lock = True
                                results.append(pre_rec)
                                break

                        page_id: str | None = None
                        try:
                            active_runner = _resolve_runner(job_driver)
                            tab = active_runner(["tab", "create", "--url", base_url, "--json"])
                            page_id = tab["result"]["browserPageId"]

                            target_model = str(latest.get("model") or cfg.get("default_model") or "neon")
                            try:
                                snap = _activate_task_mode(active_runner, page_id, jid, sleep_fn)
                            except RuntimeError as task_exc:
                                if "missing 任务/Tasks button" not in str(task_exc):
                                    raise
                                _safe_close_tab(active_runner, page_id)
                                page_id = None
                                sleep_fn(1.0)
                                ui_lock.touch()
                                tab = active_runner(["tab", "create", "--url", base_url, "--json"])
                                page_id = tab["result"]["browserPageId"]
                                snap = _activate_task_mode(active_runner, page_id, jid, sleep_fn)
                            _ensure_model_selected(
                                active_runner,
                                page_id,
                                jid,
                                snap,
                                target_model,
                                sleep_fn,
                                account=account,
                                state_dir=state_dir,
                                now=now_fn(),
                            )
                            # Single latest snapshot must simultaneously confirm Task mode + target model.
                            _, box_ref = _verify_ready_before_send(
                                active_runner, page_id, jid, target_model, sleep_fn=sleep_fn
                            )

                            attachments = list(latest.get("attachments") or [])
                            if attachments:
                                _upload_attachments(
                                    active_runner,
                                    page_id,
                                    jid,
                                    attachments,
                                    sleep_fn,
                                    driver=job_driver,
                                )
                                # Re-verify Task mode + target model + fresh textbox after upload (guards UI reset).
                                _, box_ref = _verify_ready_before_send(
                                    active_runner, page_id, jid, target_model, sleep_fn=sleep_fn
                                )

                            dc_spec_file: Path | None = None
                            if str(latest.get("backend") or "bridge").lower() == "dc":
                                out_dir = Path(latest["output_dir"])
                                out_dir.mkdir(parents=True, exist_ok=True)
                                dc_spec_file = out_dir / "TASK_PROMPT.md"
                                bridge_server.atomic_write_text(
                                    dc_spec_file, str(latest.get("task_prompt") or "") + "\n"
                                )

                            prompt = build_dispatch_prompt(latest, cfg, dc_task_spec_file=dc_spec_file)

                            fill_res = active_runner(
                                ["fill", "--page", page_id, "--element", box_ref, "--value-stdin", "--json"],
                                stdin_text=prompt,
                            )
                            lines = _effects_lines(fill_res)
                            send_ref = find_ref(lines, SEND_BUTTON_RE)
                            if not send_ref:
                                snap_send = active_runner(["snapshot", "--page", page_id, "--interactive"])["text"]
                                send_ref = find_ref(snap_send, SEND_BUTTON_RE)
                            if not send_ref:
                                raise RuntimeError(f"[{jid}] missing 发送/Send button on page {page_id}")

                            # Final pre-send deadline & terminal-state check right before clicking Send.
                            now_before_send = now_fn()
                            with bridge_server.job_lock(state_dir, jid):
                                cur_rec = load_job_record(state_dir, jid)
                                if str(cur_rec.get("status") or "").lower() in TERMINAL_JOB_STATUSES:
                                    results.append(cur_rec)
                                    break
                                cur_timeout_sec = (
                                    timeout_sec if timeout_sec is not None else cur_rec.get("timeout_sec")
                                )
                                if (
                                    cur_timeout_sec is not None
                                    and not isinstance(cur_timeout_sec, bool)
                                    and float(cur_timeout_sec) <= 0
                                ) or (
                                    eff_deadline is not None and now_before_send >= float(eff_deadline)
                                ):
                                    cur_rec["status"] = "timeout"
                                    cur_rec["finished_at"] = round(now_before_send, 3)
                                    save_job_record(state_dir, cur_rec)
                                    notify_after_ui_lock = True
                                    results.append(cur_rec)
                                    break

                            send_clicked = True
                            active_runner(["click", "--page", page_id, "--element", send_ref, "--json"])

                            chat_url: str | None = None
                            url_poll = max(0.05, float(DEFAULT_POST_SEND_CHAT_URL_POLL_SEC))
                            url_max_polls = max(
                                1,
                                int(round(max(0.0, float(DEFAULT_POST_SEND_CHAT_URL_WAIT_SEC)) / url_poll)),
                            )
                            for _ in range(url_max_polls):
                                cur = str(
                                    active_runner(
                                        ["eval", "--page", page_id, "--expression", "location.href", "--json"]
                                    )
                                    .get("result", {})
                                    .get("result", "")
                                )
                                if cur and CHAT_URL_RE.search(cur):
                                    norm_cur = (
                                        normalize_chat_url_for_driver(
                                            cur,
                                            "cdp",
                                            account=account,
                                            source_driver="cdp",
                                        )
                                        if job_driver == "cdp"
                                        else cur
                                    )
                                    if norm_cur != prev_chat_url and cur != prev_chat_url:
                                        chat_url = norm_cur
                                        break
                                sleep_fn(url_poll)

                            now_sent = now_fn()
                            fire_sec = round(max(0.0, now_sent - t0), 2)
                            with bridge_server.job_lock(state_dir, jid):
                                updated = load_job_record(state_dir, jid)
                                cur_after = str(updated.get("status") or "").lower()
                                if cur_after not in TERMINAL_JOB_STATUSES:
                                    if chat_url is not None:
                                        updated["status"] = "dispatched"
                                        updated["send_uncertain"] = False
                                        updated.pop("error", None)
                                    else:
                                        updated["status"] = "uncertain"
                                        updated["send_uncertain"] = True
                                per_job_timeout = _resolve_job_timeout_sec(updated)
                                updated.setdefault(
                                    "timeout_sec",
                                    int(per_job_timeout)
                                    if float(per_job_timeout).is_integer()
                                    else per_job_timeout,
                                )
                                preserve_deadline = job_deadline_override is not None and (
                                    deadline_at is not None
                                    or bool(job.get("_retry_preserve_deadline"))
                                )
                                final_deadline_at = (
                                    round(float(job_deadline_override), 3)
                                    if preserve_deadline
                                    else round(now_sent + per_job_timeout, 3)
                                )
                                updated.update(
                                    {
                                        "account": account,
                                        "browser_driver": job_driver,
                                        "chat_url": chat_url,
                                        "fire_sec": fire_sec,
                                        "dispatched_at": round(now_sent, 3),
                                        "deadline_at": final_deadline_at,
                                        "baseline_calls": baseline_calls,
                                    }
                                )
                                save_job_record(state_dir, updated)
                            prev_chat_url = chat_url or prev_chat_url
                            results.append(updated)
                        finally:
                            # Always close this job's tab BEFORE releasing UI/AccountLock.
                            _safe_close_tab(active_runner, page_id)
                except Exception as exc:
                    now_err = now_fn()
                    if isinstance(exc, TimeoutError) and eff_deadline is not None and now_err >= float(eff_deadline):
                        became_timeout = False
                        with bridge_server.job_lock(state_dir, jid):
                            cur_rec = load_job_record(state_dir, jid)
                            if str(cur_rec.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                                cur_rec["status"] = "timeout"
                                cur_rec["finished_at"] = round(now_err, 3)
                                save_job_record(state_dir, cur_rec)
                                became_timeout = True
                            results.append(cur_rec)
                        if became_timeout:
                            _notify_orca_terminal_safe(state_dir, jid, cfg)
                        break
                    extra_urls: list[str] = []
                    try:
                        ext_ep = cdp_driver.get_cdp_endpoints(cfg).get(int(account))
                        if ext_ep:
                            extra_urls.append(ext_ep)
                    except Exception:
                        pass
                    safe_err = cdp_driver.redact_urls_in_text(
                        bridge_server.redact_output_secrets(
                            str(exc), secret_path=str(cfg.get("secret_path") or "")
                        ),
                        extra_urls=extra_urls,
                    )
                    retryable_transport = (
                        job_driver == "cdp" and cdp_driver.is_retryable_cdp_transport_error(exc)
                    )
                    can_retry_transient = (
                        (not send_clicked)
                        and (
                            cdp_driver.is_retryable_cdp_session_error(exc)
                            or retryable_transport
                        )
                        and cur_attempt_num <= eff_max_retries
                        and (eff_deadline is None or now_err < float(eff_deadline))
                    )
                    handled_by_retry_guard = False
                    if can_retry_transient:
                        with bridge_server.job_lock(state_dir, jid):
                            cur_rec = load_job_record(state_dir, jid)
                            cur_st = str(cur_rec.get("status") or "").lower()
                            cur_att_disk = int(
                                cur_rec.get("active_attempt", cur_rec.get("attempt", 0)) or 0
                            )
                            if (
                                cur_st not in TERMINAL_JOB_STATUSES
                                and read_verified_done(cur_rec) is None
                                and cur_att_disk == cur_attempt_num
                                and cur_att_disk <= eff_max_retries
                            ):
                                history = list(cur_rec.get("history") or [])
                                history.append(
                                    {
                                        "attempt": cur_att_disk,
                                        "chat_url": None,
                                        "dispatched_at": None,
                                        "error": safe_err,
                                        "failed_at": round(now_err, 3),
                                    }
                                )
                                cur_rec["history"] = history
                                cur_rec["status"] = "queued"
                                cur_rec["chat_url"] = None
                                cur_rec["dispatched_at"] = None
                                save_job_record(state_dir, cur_rec)
                                retry_presend_transient = True
                                handled_by_retry_guard = True
                            elif (
                                cur_st in TERMINAL_JOB_STATUSES
                                or read_verified_done(cur_rec) is not None
                                or cur_att_disk != cur_attempt_num
                            ):
                                results.append(cur_rec)
                                handled_by_retry_guard = True
                    if not handled_by_retry_guard:
                        if first_exc is None:
                            if safe_err != str(exc):
                                try:
                                    clean_exc = type(exc)(safe_err)
                                except TypeError:
                                    clean_exc = RuntimeError(safe_err)
                                clean_exc.__cause__ = None
                                clean_exc.__context__ = None
                                first_exc = clean_exc
                            else:
                                first_exc = exc
                        became_failed = False
                        with bridge_server.job_lock(state_dir, jid):
                            cur_rec = load_job_record(state_dir, jid)
                            if str(cur_rec.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                                if send_clicked:
                                    cur_rec["status"] = "uncertain"
                                    cur_rec["send_uncertain"] = True
                                    cur_rec["error"] = safe_err
                                    cur_rec["dispatched_at"] = round(now_err, 3)
                                    per_job_timeout = _resolve_job_timeout_sec(cur_rec)
                                    preserve_deadline = job_deadline_override is not None and (
                                        deadline_at is not None
                                        or bool(job.get("_retry_preserve_deadline"))
                                    )
                                    cur_rec["deadline_at"] = (
                                        round(float(job_deadline_override), 3)
                                        if preserve_deadline
                                        else round(now_err + per_job_timeout, 3)
                                    )
                                else:
                                    cur_rec["status"] = "failed"
                                    cur_rec["error"] = safe_err
                                    cur_rec["finished_at"] = round(now_err, 3)
                                    became_failed = True
                                save_job_record(state_dir, cur_rec)
                            results.append(cur_rec)
                        if became_failed:
                            _notify_orca_terminal_safe(state_dir, jid, cfg)
                finally:
                    if notify_after_ui_lock:
                        _notify_orca_terminal_safe(state_dir, jid, cfg)

                if retry_presend_transient:
                    if active_runner is not None and retryable_transport:
                        reset_fn = getattr(active_runner, "reset_transport", None)
                        if callable(reset_fn):
                            try:
                                reset_fn()
                            except Exception:
                                pass
                        else:
                            close_runner = getattr(active_runner, "close", None)
                            if callable(close_runner):
                                try:
                                    close_runner()
                                except Exception:
                                    pass
                    reserve_expected_attempt = cur_attempt_num
                    reserve_max_retries = eff_max_retries
                    is_presend_retry = True
                    sleep_fn(1.0)
                    continue
                break
    finally:
        if owned_cdp_runner is not None and hasattr(owned_cdp_runner, "close"):
            try:
                owned_cdp_runner.close()
            except Exception:
                pass

    if first_exc is not None and not should_isolate:
        raise first_exc
    return results


def dispatch_jobs(
    jobs: list[dict[str, Any]],
    cfg: dict[str, Any],
    *,
    runner: OrcaRunner | None = None,
    driver: str | None = None,
    cdp_runner_factory: Callable[[int], Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
    deadline_at: float | None = None,
    timeout_sec: float | None = None,
    isolate_errors: bool | None = None,
    retries: int | None = None,
) -> list[dict[str, Any]]:
    """Dispatch jobs across accounts concurrently (honoring per-job `browser_driver` when `driver` is None)."""
    if not jobs:
        return []
    eff_isolate = (len(jobs) > 1) if isolate_errors is None else bool(isolate_errors)
    explicit_driver = resolve_browser_driver(cfg, driver_override=driver) if driver is not None else None
    grouped: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    order_index = {job["job_id"]: idx for idx, job in enumerate(jobs)}
    for job in jobs:
        job_driver = (
            explicit_driver
            if explicit_driver is not None
            else resolve_browser_driver(cfg, driver_override=job.get("browser_driver"))
        )
        grouped[(job_driver, int(job["account"]))].append(job)

    base_fire_kwargs: dict[str, Any] = {
        "runner": runner,
        "sleep_fn": sleep_fn,
        "now_fn": now_fn,
        "deadline_at": deadline_at,
        "timeout_sec": timeout_sec,
        "isolate_errors": eff_isolate,
        "retries": retries,
    }
    if cdp_runner_factory is not None:
        base_fire_kwargs["cdp_runner_factory"] = cdp_runner_factory

    if len(grouped) == 1:
        (grp_driver, acc), acc_jobs = next(iter(grouped.items()))
        dispatched = fire_account_batch(acc, acc_jobs, cfg, driver=grp_driver, **base_fire_kwargs)
    else:
        dispatched = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(grouped)) as pool:
            futures = [
                pool.submit(
                    fire_account_batch,
                    acc,
                    acc_jobs,
                    cfg,
                    driver=grp_driver,
                    **base_fire_kwargs,
                )
                for (grp_driver, acc), acc_jobs in grouped.items()
            ]
            for fut in futures:
                dispatched.extend(fut.result())

    dispatched.sort(key=lambda item: order_index.get(item["job_id"], 0))
    return dispatched


def should_retry_zero_call(
    job: dict[str, Any],
    *,
    now: float,
    watchdog_sec: float,
    max_retries: int,
    calls_count: int,
    deadline_at: float | None = None,
) -> bool:
    """Decide whether a bridge job stalled at 0 calls and should auto-retry.

    Never blindly retries DC backend jobs (which lack per-job call telemetry) or
    uncertain sends (whose server-side acceptance is unconfirmed).
    """
    status = str(job.get("status") or "").lower()
    if status == "queued" or status not in ACTIVE_JOB_STATUSES:
        return False
    backend = str(job.get("backend") or "bridge").lower()
    if backend != "bridge":
        return False
    if deadline_at is not None and now >= float(deadline_at):
        return False
    active_attempt = int(job.get("active_attempt", job.get("attempts", 1)) or 1)
    if active_attempt > max(0, int(max_retries)):
        return False
    dispatched_at = float(job.get("dispatched_at") or 0.0)
    if dispatched_at <= 0 or (now - dispatched_at) < float(watchdog_sec):
        return False
    baseline = int(job.get("baseline_calls", 0))
    return calls_count <= baseline


APPROVAL_CARD_DOM_EXPR = (
    "(() => {"
    " const isVisEn = (b) => {"
    "   if (!b || b.disabled) return false;"
    "   if ((b.getAttribute('aria-disabled') || '').toLowerCase() === 'true') return false;"
    "   const st = (typeof window !== 'undefined' && window.getComputedStyle) ? window.getComputedStyle(b) : null;"
    "   if (st && (st.display === 'none' || st.visibility === 'hidden' || (st.opacity !== '' && st.opacity != null && Number(st.opacity) === 0))) return false;"
    "   const r = b.getBoundingClientRect ? b.getBoundingClientRect() : {width: 0, height: 0};"
    "   return r.width > 0 && r.height > 0;"
    " };"
    " const btnText = (b) => (b.innerText || b.textContent || b.getAttribute('aria-label') || '').trim();"
    " const isAllowBtn = (b) => /^(允许|Allow)$/i.test(btnText(b)) && isVisEn(b);"
    " const isAlwaysAllowBtn = (b) => /^(始终允许|Always\\s+allow)$/i.test(btnText(b)) && isVisEn(b);"
    " const isAllowOnceBtn = (b) => /^(允许一次|Allow\\s+once)$/i.test(btnText(b)) && isVisEn(b);"
    " const isDenyBtn = (b) => /^(不允许|拒绝|取消|Deny|Decline|Disallow|Reject|Cancel)$/i.test(btnText(b)) && isVisEn(b);"
    " const legacyPhraseRe = /(请审核你认为可能敏感的操作和信息|要允许\\s*Gemini\\s*共享信息来完成任务吗|Allow\\s+Gemini\\s+to\\s+share\\s+information|Review\\s+potentially\\s+sensitive)/i;"
    " const newCardATitleLineRe = /^Let\\s+Gemini\\s+use\\s+[“\"'「『][^“”\"'「」『』\\r\\n]{1,80}[”\"'」』]\\s+from\\s+Orca\\s+Local\\s+Worktree\\s+Bridge$/i;"
    " const anyLetGeminiUseGlobalRe = /Let\\s+Gemini\\s+use\\s+[“\"'「『][^“”\"'「」『』\\r\\n]{1,80}[”\"'」』]\\s+from\\s+[^\\r\\n]+/ig;"
    " const cardAMarkerRe = /(请审核你认为可能敏感的操作和信息|要允许\\s*Gemini\\s*共享信息来完成任务吗|Allow\\s+Gemini\\s+to\\s+share\\s+information|Review\\s+potentially\\s+sensitive|Let\\s+Gemini\\s+use\\s+[“\"'「『][^“”\"'「」『』\\r\\n]{1,80}[”\"'」』]\\s+from\\s+[^\\r\\n]+|(?<![A-Za-z0-9_])job[\\s_]*id(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])attempt(?![A-Za-z0-9_]))/i;"
    " const toolPermRe = /(要允许\\s*Gemini\\s*使用|在此应用上执行操作|Allow\\s+Gemini\\s+to\\s+use|perform\\s+actions\\s+in\\s+this\\s+app)/i;"
    " const toolQuestionPrefixRe = /(?:要允许\\s*Gemini\\s*使用|Allow\\s+Gemini\\s+to\\s+use)/i;"
    " const toolQuestionStrictZhRe = /^要允许\\s*Gemini\\s*使用\\s*[“\"「『']([^“”\"'「」『』\\r\\n]+)[”\"」』']\\s*吗\\s*[？?]?(?:\\s*[∨⌄▾▼^⌃▴▲])?$/i;"
    " const toolQuestionStrictEnRe = /^Allow\\s+Gemini\\s+to\\s+use\\s+[“\"']([^“”\"'\\r\\n]+)[”\"']\\s*\\??(?:\\s*[∨⌄▾▼^⌃▴▲])?$/i;"
    " const connectorExactRe = /^Orca Local Worktree Bridge$/i;"
    " const matchesSensitiveCardText = (txt) => {"
    "   if (legacyPhraseRe.test(txt)) return true;"
    "   const lines = txt.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);"
    "   if (!lines.length) return false;"
    "   const anchored = newCardATitleLineRe.test(lines[0]) || ("
    "     lines.length >= 2 && connectorExactRe.test(lines[0]) && newCardATitleLineRe.test(lines[1])"
    "   );"
    "   if (!anchored) return false;"
    "   const allLetMatches = txt.match(anyLetGeminiUseGlobalRe) || [];"
    "   return allLetMatches.length === 1;"
    " };"
    " const quotedCandRe = /“([^“”\\r\\n]{1,80})”|\"([^\"\\r\\n]{1,80})\"|「([^「」\\r\\n]{1,80})」|『([^『』\\r\\n]{1,80})』|(?:^|[\\s(（])'([^'\\r\\n]{1,80})'(?=$|[\\s.,?!;:)）？。])/g;"
    " const normTool = (s) => String(s || '').replace(/[^A-Za-z0-9_\\-\\s]/g, '').trim().toLowerCase().replace(/[\\s\\-]+/g, '_');"
    " const bridgeTools = ["
    "   ['claim_job', /(?<![A-Za-z0-9_])claim[\\s_]+job(?![A-Za-z0-9_])/i],"
    "   ['list_files', /(?<![A-Za-z0-9_])list[\\s_]+files(?![A-Za-z0-9_])/i],"
    "   ['read_files', /(?<![A-Za-z0-9_])read[\\s_]+files(?![A-Za-z0-9_])/i],"
    "   ['grep_files', /(?<![A-Za-z0-9_])grep[\\s_]+files(?![A-Za-z0-9_])/i],"
    "   ['write_file', /(?<![A-Za-z0-9_])write[\\s_]+file(?![A-Za-z0-9_])/i],"
    "   ['edit_file', /(?<![A-Za-z0-9_])edit[\\s_]+file(?![A-Za-z0-9_])/i],"
    "   ['run_command', /(?<![A-Za-z0-9_])run[\\s_]+command(?![A-Za-z0-9_])/i],"
    "   ['submit_done', /(?<![A-Za-z0-9_])submit[\\s_]+done(?![A-Za-z0-9_])/i]"
    " ];"
    " const bridgeToolNames = new Set(bridgeTools.map(x => x[0]));"
    " const footerNoiseRe = /(正在等待你输入|Waiting\\s+for\\s+(?:your\\s+)?input|请审核你认为可能敏感的操作和信息|Review\\s+potentially\\s+sensitive)/ig;"
    " const explicitCardSel = '[role=\"dialog\"], [role=\"alertdialog\"], .v2-body-content, .confirmation-card, .approval-card, .permission-card, .tool-confirmation, [data-test-id*=\"confirm\"], [data-test-id*=\"approval\"], [data-test-id*=\"permission\"], mat-dialog-container, mat-card';"
    " const threadBoundarySel = 'main, chat-window, infinite-scroller, [role=\"log\"], [role=\"feed\"], .chat-history, .conversation-container, .chat-thread';"
    " const turnBlockSels = ['model-response', 'user-query', 'message-content', '[data-turn-id]', '[data-message-id]', '.conversation-turn', '.response-container', 'article'];"
    " const turnBlockSelAll = turnBlockSels.join(',');"
    " const convoTurnSel = 'user-query, model-response, .conversation-turn, [data-turn-id]';"
    " const isNodeAfter = (a, b) => {"
    "   if (!a || !b || a === b) return false;"
    "   if (typeof a.compareDocumentPosition === 'function') {"
    "     const pos = a.compareDocumentPosition(b);"
    "     return Boolean((pos & 4) && !(pos & 16));"
    "   }"
    "   const all = [...document.querySelectorAll('*')];"
    "   const ia = all.indexOf(a);"
    "   const ib = all.indexOf(b);"
    "   return ia !== -1 && ib !== -1 && ib > ia && !(a.contains && a.contains(b));"
    " };"
    " const isStaleCard = (card) => {"
    "   const turns = [...document.querySelectorAll(convoTurnSel)];"
    "   if (!turns.length) return false;"
    "   for (const t of turns) {"
    "     if (t === card) continue;"
    "     if (t.contains && t.contains(card)) continue;"
    "     if (card.contains && card.contains(t)) continue;"
    "     if (isNodeAfter(card, t)) return true;"
    "   }"
    "   return false;"
    " };"
    " const crossesTurnBoundary = (el, kind, btn, isClimb) => {"
    "   if (!el || el === document.body || el === document.documentElement) return true;"
    "   if (el.matches && el.matches(threadBoundarySel)) return true;"
    "   const rawTurns = el.querySelectorAll ? [...el.querySelectorAll(turnBlockSelAll)] : [];"
    "   if (isClimb && rawTurns.length > 0) return true;"
    "   const topTurns = rawTurns.filter(n => !rawTurns.some(o => o !== n && o.contains && o.contains(n)));"
    "   if (topTurns.length > 1) return true;"
    "   if (topTurns.length === 1) {"
    "     const tb = topTurns[0];"
    "     if (btn && (!tb.contains || !tb.contains(btn))) return true;"
    "     const tbTxt = (tb.innerText || tb.textContent || '').trim();"
    "     const elTxt = (el.innerText || el.textContent || '').trim();"
    "     if (elTxt.length > tbTxt.length) return true;"
    "     if (el.children) {"
    "       for (const ch of el.children) {"
    "         if (ch !== tb && (!ch.contains || !ch.contains(tb))) return true;"
    "       }"
    "     }"
    "   }"
    "   if (kind === 'tool_permission' && el.querySelectorAll && el.querySelectorAll('user-query').length > 0) return true;"
    "   const allBtns = el.querySelectorAll ? [...el.querySelectorAll('button, [role=\"button\"]')] : [];"
    "   if (kind === 'sensitive_review') {"
    "     if (allBtns.filter(isAllowBtn).length !== 1) return true;"
    "     if (allBtns.filter(isAlwaysAllowBtn).length > 0 || allBtns.filter(isAllowOnceBtn).length > 0) return true;"
    "   } else {"
    "     if (allBtns.filter(isAllowBtn).length > 0) return true;"
    "     if (allBtns.filter(isAlwaysAllowBtn).length > 1 || allBtns.filter(isAllowOnceBtn).length > 1) return true;"
    "   }"
    "   if (allBtns.filter(isDenyBtn).length > 1) return true;"
    "   return false;"
    " };"
    " const nonButtonOwnedText = (el) => {"
    "   let raw = (el.innerText || el.textContent || '').trim();"
    "   if (!raw) return '';"
    "   const bs = el.querySelectorAll ? [...el.querySelectorAll('button, [role=\"button\"]')] : [];"
    "   for (const b of bs) {"
    "     const bt = btnText(b);"
    "     if (bt) raw = raw.split(bt).join(' ');"
    "   }"
    "   return raw.replace(footerNoiseRe, ' ').replace(/\\s+/g, ' ').trim();"
    " };"
    " const tagAndReturn = (btn, card, kind, extra) => {"
    "   const tok = 'gww-approve-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);"
    "   for (const old of document.querySelectorAll('[data-gww-approve-target]')) {"
    "     old.removeAttribute('data-gww-approve-target');"
    "   }"
    "   btn.setAttribute('data-gww-approve-target', tok);"
    "   return JSON.stringify(Object.assign({"
    "     button_count: 1,"
    "     ambiguous: false,"
    "     card_found: true,"
    "     card_kind: kind,"
    "     button_label: btnText(btn),"
    "     card_text: (card.innerText || card.textContent || '').trim().slice(0, 4000),"
    "     button_selector: '[data-gww-approve-target=\"' + tok + '\"]'"
    "   }, extra || {}));"
    " };"
    " const allPageBtns = [...document.querySelectorAll('button, [role=\"button\"]')];"
    " const allowBtns = allPageBtns.filter(isAllowBtn);"
    " const alwaysBtns = allPageBtns.filter(isAlwaysAllowBtn);"
    " const onceBtns = allPageBtns.filter(isAllowOnceBtn);"
    " const hasA = allowBtns.length > 0;"
    " const hasB = alwaysBtns.length > 0 || onceBtns.length > 0;"
    " if (!hasA && !hasB) return JSON.stringify({button_count: 0, ambiguous: false, card_found: false});"
    " if (hasA && hasB) return JSON.stringify({button_count: allowBtns.length + Math.max(alwaysBtns.length, onceBtns.length), ambiguous: true, card_found: false});"
    " if (hasA) {"
    "   if (allowBtns.length > 1) return JSON.stringify({button_count: allowBtns.length, ambiguous: true, card_found: false});"
    "   const btn = allowBtns[0];"
    "   let card = null;"
    "   const explicit = btn.closest ? btn.closest(explicitCardSel) : null;"
    "   if (explicit) {"
    "     if (!crossesTurnBoundary(explicit, 'sensitive_review', btn, false)) {"
    "       const txt = (explicit.innerText || explicit.textContent || '').trim();"
    "       if (txt.length >= 40 && txt.length <= 4000 && matchesSensitiveCardText(txt)) card = explicit;"
    "     }"
    "   } else {"
    "     let el = btn.parentElement;"
    "     for (let i = 0; i < 5 && el; i++, el = el.parentElement) {"
    "       if (crossesTurnBoundary(el, 'sensitive_review', btn, true)) break;"
    "       const txt = (el.innerText || el.textContent || '').trim();"
    "       if (txt.length >= 40 && txt.length <= 4000 && matchesSensitiveCardText(txt)) { card = el; break; }"
    "       if (nonButtonOwnedText(el).length >= 8) break;"
    "     }"
    "   }"
    "   if (!card) return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'sensitive_review'});"
    "   if (isStaleCard(card)) return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'sensitive_review', stale_card: true, reject_reason: 'stale_card'});"
    "   return tagAndReturn(btn, card, 'sensitive_review');"
    " }"
    " if (alwaysBtns.length > 1 || onceBtns.length > 1) {"
    "   return JSON.stringify({button_count: Math.max(alwaysBtns.length, onceBtns.length), ambiguous: true, card_found: false, card_kind: 'tool_permission'});"
    " }"
    " const btn = alwaysBtns.length === 1 ? alwaysBtns[0] : onceBtns[0];"
    " let card = null;"
    " const explicit = btn.closest ? btn.closest(explicitCardSel) : null;"
    " if (explicit) {"
    "   if (!crossesTurnBoundary(explicit, 'tool_permission', btn, false)) {"
    "     const txt = (explicit.innerText || explicit.textContent || '').trim();"
    "     if (txt.length >= 25 && txt.length <= 4000 && toolPermRe.test(txt)) card = explicit;"
    "   }"
    " } else {"
    "   let el = btn.parentElement;"
    "   for (let i = 0; i < 5 && el; i++, el = el.parentElement) {"
    "     if (crossesTurnBoundary(el, 'tool_permission', btn, true)) break;"
    "     const txt = (el.innerText || el.textContent || '').trim();"
    "     if (txt.length >= 25 && txt.length <= 4000 && toolPermRe.test(txt)) {"
    "       card = el;"
    "       break;"
    "     }"
    "     if (nonButtonOwnedText(el).length >= 8) break;"
    "   }"
    " }"
    " if (card) {"
    "   const txt = (card.innerText || card.textContent || '').trim();"
    "   const linesCard = txt.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);"
    "   const cardIsTurn = Boolean(card.matches && card.matches(turnBlockSelAll));"
    "   if (!(linesCard.length && connectorExactRe.test(linesCard[0])) && !cardIsTurn) {"
    "     const mPhrase = toolPermRe.exec(txt);"
    "     const preTxt = mPhrase ? txt.slice(0, mPhrase.index).trim() : '';"
    "     if (!preTxt) {"
    "       let p = card.parentElement;"
    "       for (let depth = 0; depth < 3 && p; depth++, p = p.parentElement) {"
    "         if ((p.matches && p.matches(turnBlockSelAll)) || crossesTurnBoundary(p, 'tool_permission', btn, true)) break;"
    "         const pTxt = (p.innerText || p.textContent || '').trim();"
    "         if (pTxt === txt) continue;"
    "         if (pTxt.length > txt.length && pTxt.length <= 4000 && pTxt.endsWith(txt)) {"
    "           const rawHead = pTxt.slice(0, pTxt.length - txt.length);"
    "           const extraHead = rawHead.trim();"
    "           if (/(?:\\r?\\n)\\s*$/.test(rawHead) && extraHead.length <= 80 && connectorExactRe.test(extraHead)) {"
    "             card = p;"
    "           }"
    "         }"
    "         break;"
    "       }"
    "     }"
    "   }"
    " }"
    " if (!card) return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'approval_card_not_found'});"
    " if (alwaysBtns.length === 1 && onceBtns.length === 1 && (!card.contains || !card.contains(onceBtns[0]))) {"
    "   return JSON.stringify({button_count: 2, ambiguous: true, card_found: false, card_kind: 'tool_permission'});"
    " }"
    " if (isStaleCard(card)) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', stale_card: true, reject_reason: 'stale_card'});"
    " }"
    " const cardTxt = (card.innerText || card.textContent || '').trim();"
    " if (cardAMarkerRe.test(cardTxt)) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'card_a_markers_in_tool_permission'});"
    " }"
    " const cardLines = cardTxt.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);"
    " const firstLine = cardLines.length ? cardLines[0] : '';"
    " if (!connectorExactRe.test(firstLine)) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'connector_mismatch'});"
    " }"
    " const qLines = cardLines.filter(ln => toolQuestionPrefixRe.test(ln));"
    " if (qLines.length === 0) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'missing_tool_permission_question'});"
    " }"
    " if (qLines.length > 1) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'multiple_tool_questions'});"
    " }"
    " const qMatch = toolQuestionStrictZhRe.exec(qLines[0]) || toolQuestionStrictEnRe.exec(qLines[0]);"
    " if (!qMatch || !qMatch[1]) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'invalid_tool_question_format'});"
    " }"
    " const qNorm = normTool(qMatch[1]);"
    " if (!bridgeToolNames.has(qNorm)) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'tool_not_whitelisted:' + qMatch[1].trim()});"
    " }"
    " quotedCandRe.lastIndex = 0;"
    " let qcm;"
    " while ((qcm = quotedCandRe.exec(cardTxt)) !== null) {"
    "   const rawCand = (qcm[1] || qcm[2] || qcm[3] || qcm[4] || qcm[5] || '').trim();"
    "   if (!rawCand) continue;"
    "   const cNorm = normTool(rawCand);"
    "   if (!bridgeToolNames.has(cNorm)) {"
    "     return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'tool_not_whitelisted:' + rawCand});"
    "   }"
    "   if (cNorm !== qNorm) {"
    "     return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'multiple_tools_in_card:' + [qNorm, cNorm].sort().join(',')});"
    "   }"
    " }"
    " const matchedTools = bridgeTools.filter(pair => pair[1].test(cardTxt)).map(pair => pair[0]);"
    " if (matchedTools.length === 0) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'tool_not_whitelisted'});"
    " }"
    " if (matchedTools.length > 1 || matchedTools[0] !== qNorm) {"
    "   return JSON.stringify({button_count: 1, ambiguous: false, card_found: false, card_kind: 'tool_permission', reject_reason: 'multiple_tools_in_card:' + [...new Set(matchedTools.concat([qNorm]))].sort().join(',')});"
    " }"
    " return tagAndReturn(btn, card, 'tool_permission', {tool: qNorm});"
    "})()"
)
_JS_IS_VISIBLE_HELPER = (
    " const isVis = (el) => {"
    "   if (!el) return false;"
    "   const st = (typeof window !== 'undefined' && window.getComputedStyle) ? window.getComputedStyle(el) : null;"
    "   if (st && (st.display === 'none' || st.visibility === 'hidden' || (st.opacity !== '' && st.opacity != null && Number(st.opacity) === 0))) return false;"
    "   const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 0, height: 0};"
    "   return r.width > 0 && r.height > 0;"
    " };"
)
LAST_ASSISTANT_TURN_DOM_EXPR = (
    "(() => {"
    + _JS_IS_VISIBLE_HELPER
    + " const sels = ["
    "   'model-response', '.model-response', '[data-message-author-role=\"model\"]',"
    "   '[data-message-author-role=\"assistant\"]', '.response-container', 'message-content'"
    " ];"
    " for (const sel of sels) {"
    "   const nodes = [...document.querySelectorAll(sel)].filter(el => {"
    "     const t = (el.innerText || el.textContent || '').trim();"
    "     if (!t) return false;"
    "     const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 1, height: 1};"
    "     return r.width > 0 && r.height > 0;"
    "   });"
    "   if (nodes.length > 0) {"
    "     const last = nodes[nodes.length - 1];"
    "     const busy = Boolean("
    "       (isVis(last) && last.getAttribute('aria-busy') === 'true') ||"
    "       [...last.querySelectorAll('[aria-busy=\"true\"], [role=\"progressbar\"], mat-progress-bar, .response-streaming, .thinking-spinner')].some(isVis)"
    "     );"
    "     return JSON.stringify({"
    "       found: true,"
    "       turn_count: nodes.length,"
    "       busy: busy,"
    "       text: (last.innerText || last.textContent || '').trim().slice(-4000)"
    "     });"
    "   }"
    " }"
    " return JSON.stringify({found: false, turn_count: 0, busy: false, text: ''});"
    "})()"
)
PLATFORM_ERROR_DOM_EXPR = (
    "(() => {"
    " const sels = ["
    "   '[role=\"alert\"]', '[role=\"alertdialog\"]', '.error-banner', '.rate-limit-banner',"
    "   '.quota-error', 'mat-snack-bar-container', '.mat-mdc-snack-bar-container',"
    "   'message-error', '.model-response-error', '[data-test-id*=\"error\"]', '[data-testid*=\"error\"]'"
    " ];"
    " const seen = new Set();"
    " const parts = [];"
    " for (const el of document.querySelectorAll(sels.join(','))) {"
    "   if (seen.has(el)) continue;"
    "   seen.add(el);"
    "   const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 1, height: 1};"
    "   if (r.width <= 0 || r.height <= 0) continue;"
    "   const t = (el.innerText || el.textContent || '').trim();"
    "   if (t) parts.push(t.slice(0, 600));"
    " }"
    " return parts.join('\\n').slice(0, 4000);"
    "})()"
)
_DOM_GENERATING_CHECK_JS_BODY = (
    _JS_IS_VISIBLE_HELPER
    + " const isSidebarNode = (node) => {"
    "   if (!node) return false;"
    "   const tag = (node.tagName || '').toLowerCase();"
    "   if (tag === 'bard-sidenav' || tag === 'mat-sidenav' || tag === 'side-navigation' || tag === 'side-navigation-content' || tag === 'nav') return true;"
    "   const role = (node.getAttribute ? (node.getAttribute('role') || '') : '').toLowerCase();"
    "   if (role === 'navigation') return true;"
    "   const c = typeof node.className === 'string' ? node.className : (node.getAttribute ? (node.getAttribute('class') || '') : '');"
    "   const low = c.toLowerCase();"
    "   if (low.includes('side-navigation')) return true;"
    "   if (low.includes('sidenav') && !/sidenav-(?:container|content)/.test(low)) return true;"
    "   return false;"
    " };"
    " const inSidebar = (el) => {"
    "   for (let cur = el; cur && cur !== document.body && cur !== document.documentElement; cur = cur.parentElement) {"
    "     if (isSidebarNode(cur)) return true;"
    "   }"
    "   return false;"
    " };"
    " const genSel = '[aria-busy=\"true\"], [role=\"progressbar\"], mat-progress-bar, .response-streaming, .thinking-spinner';"
    " const exclMetaRe = /(?:sidenav(?!-(?:container|content))|side-navigation|正在加载\\s*Gem)/i;"
    " const domGenerating = [...document.querySelectorAll(genSel)].some(el => {"
    "   if (!isVis(el)) return false;"
    "   const cls = typeof el.className === 'string' ? el.className : (el.getAttribute('class') || '');"
    "   const lbl = el.getAttribute('aria-label') || '';"
    "   if (exclMetaRe.test(cls + ' ' + lbl)) return false;"
    "   if (inSidebar(el)) return false;"
    "   return true;"
    " });"
)
GENERATING_STATE_DOM_EXPR = (
    "(() => {"
    + _DOM_GENERATING_CHECK_JS_BODY
    + " return domGenerating;"
    + "})()"
)
PAGE_BODY_TEXT_DOM_EXPR = "(document.body && document.body.innerText) ? document.body.innerText.slice(-12000) : ''"
RESCUE_POLL_STATE_DOM_EXPR = (
    "(() => {"
    " const pageText = (document.body && document.body.innerText) ? document.body.innerText.slice(-12000) : '';"
    " const errSels = ["
    "   '[role=\"alert\"]', '[role=\"alertdialog\"]', '.error-banner', '.rate-limit-banner',"
    "   '.quota-error', 'mat-snack-bar-container', '.mat-mdc-snack-bar-container',"
    "   'message-error', '.model-response-error', '[data-test-id*=\"error\"]', '[data-testid*=\"error\"]'"
    " ];"
    " const seen = new Set();"
    " const errParts = [];"
    " for (const el of document.querySelectorAll(errSels.join(','))) {"
    "   if (seen.has(el)) continue;"
    "   seen.add(el);"
    "   const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 1, height: 1};"
    "   if (r.width <= 0 || r.height <= 0) continue;"
    "   const t = (el.innerText || el.textContent || '').trim();"
    "   if (t) errParts.push(t.slice(0, 600));"
    " }"
    " const platformErrText = errParts.join('\\n').slice(0, 4000);"
    + _DOM_GENERATING_CHECK_JS_BODY
    + " return JSON.stringify({"
    "   page_text: pageText,"
    "   platform_err_text: platformErrText,"
    "   dom_generating: domGenerating"
    " });"
    "})()"
)
ACCOUNT_URL_SEG_RE = re.compile(r"/u/(\d+)/")
AWAITING_HUMAN_INPUT_RE = re.compile(
    r"(?:正在等待你输入|waiting\s+for\s+(?:your\s+)?input"
    r"|请确认|需要你确认|需要确认|是否确认|confirm\s+before|please\s+confirm"
    r"|不允许|要允许\s*Gemini|allow\s+gemini"
    r"|^Let\s+Gemini\s+use\s+[“\"'「『][^“”\"'「」『』\r\n]{1,80}[”\"'」』]\s+from\s+Orca\s+Local\s+Worktree\s+Bridge$)",
    re.IGNORECASE | re.MULTILINE,
)
AWAITING_HUMAN_INPUT_CORE_RE = re.compile(
    r"(?:正在等待你输入|waiting\s+for\s+(?:your\s+)?input"
    r"|请确认|需要你确认|需要确认|是否确认|confirm\s+before|please\s+confirm"
    r"|不允许|要允许\s*Gemini|allow\s+gemini)",
    re.IGNORECASE,
)
DENY_BUTTON_SNAP_RE = r'button "(?:不允许|拒绝|Deny|Decline)"'
TRAILING_CHROME_LINE_RE = re.compile(
    r"^\s*(?:为\s*Gemini\s*输入提示|Enter a prompt for Gemini|Ask Gemini|Message Gemini"
    r"|发送|Send(?:\s+message)?|Gemini\s*(?:可能会犯错|can make mistakes).*)\s*$",
    re.IGNORECASE,
)
STOPPED_TURN_CLOSING_LINE_RE = re.compile(
    r"^\s*(?:[•·\-✓✔]\s*)?(?:完成|已完成|任务已完成|已停止|Completed|Task completed|Stopped|Done)\s*[。！!]?\s*$"
    r"|^\s*(?:状态|Status)\s*[：:]\s*(?:完成|已完成|Completed|Done|Stopped)\s*[。！!]?\s*$"
    r"|^\s*[【\[](?:完成|已完成|Completed|Done|Stopped)[】\]]\s*$"
)
STOPPED_TURN_STALL_PROSE_RE = re.compile(
    r"(?:请求超时|网络超时|连接超时|读取超时|响应超时|MCP\s*请求超时"
    r"|无法连接(?:到)?|连接(?:中断|失败|被重置|超时)|网络(?:故障|错误|异常|中断)"
    r"|桥接(?:服务)?(?:未响应|无响应|不可用|失败|中断|异常)"
    r"|(?:请求|调用|操作|执行).{0,12}(?:超时|失败)"
    r"|(?:502|503|504)\b|bad\s+gateway|gateway\s+timeout"
    r"|timed?\s*out|timeout|request\s+failed"
    r"|connection\s+(?:failed|refused|reset|lost|timed\s+out)"
    r"|unable\s+to\s+connect|network\s+(?:error|failure|unreachable)"
    r"|bridge.{0,24}(?:unreachable|unavailable|not\s+responding|no\s+response|timed?\s*out|down))",
    re.IGNORECASE,
)
BRIDGE_TROUBLE_PROSE_RE = re.compile(
    r"(?:Orca\s+Local\s+Worktree\s+Bridge|Worktree\s+Bridge|MCP\s*请求|桥接|隧道|tunnel"
    r"|本地\s*(?:桥|Bridge)|内网穿透|请求超时|网络超时|连接超时|无法连接(?:到)?"
    r"|request\s+timeout|timed?\s*out|unreachable|unavailable)",
    re.IGNORECASE,
)
AWAITING_HUMAN_SOFT_CONFIRM_RE = re.compile(r"(?:请确认|please\s+confirm)", re.IGNORECASE)


def _find_all_whitelisted_tools_in_text(text: str) -> set[str]:
    found: set[str] = set()
    if not text:
        return found
    for canonical in sorted(ALLOWED_RESCUE_BRIDGE_TOOLS):
        spaced = canonical.replace("_", r"[\s_]+")
        if re.search(rf"(?<![A-Za-z0-9_]){spaced}(?![A-Za-z0-9_])", text, re.IGNORECASE):
            found.add(canonical)
    return found


def _inspect_last_assistant_turn_dom(runner: OrcaRunner, page_id: str) -> dict[str, Any] | None:
    val = _eval_raw_or_none(runner, page_id, LAST_ASSISTANT_TURN_DOM_EXPR)
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    if isinstance(val, dict):
        return val
    return None


def _is_page_actively_generating(
    runner: OrcaRunner,
    page_id: str,
    snap_text: str,
    *,
    dom_gen_hint: bool | None = None,
    last_turn_dom: dict[str, Any] | None = None,
    eval_fresh_dom: bool = True,
) -> tuple[bool, bool, dict[str, Any] | None]:
    """Check active generating state via stop button, visibility/sidebar-filtered GENERATING_STATE_DOM_EXPR, and last assistant turn busy flag."""
    stop_ref = find_ref(snap_text, STOP_GENERATING_RE)
    if dom_gen_hint is not None and not eval_fresh_dom:
        dom_generating = bool(dom_gen_hint)
    elif eval_fresh_dom:
        dom_generating = _eval_bool_or_none(runner, page_id, GENERATING_STATE_DOM_EXPR) is True
    else:
        dom_generating = False
    turn_dom = last_turn_dom
    if turn_dom is None and eval_fresh_dom:
        turn_dom = _inspect_last_assistant_turn_dom(runner, page_id)
    dom_turn_busy = bool(
        isinstance(turn_dom, dict) and turn_dom.get("found") and turn_dom.get("busy")
    )
    return bool(stop_ref or dom_generating or dom_turn_busy), dom_generating, turn_dom


def _extract_meaningful_turn_lines(text: str) -> list[str]:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    while lines and TRAILING_CHROME_LINE_RE.match(lines[-1]):
        lines.pop()
    return lines


def _has_last_turn_completion_stop(turn_text: str) -> bool:
    """Require the VERY LAST meaningful line of the current assistant turn to close at completion."""
    cleaned = (turn_text or "").strip()
    if len(cleaned) < 10:
        return False
    lines = _extract_meaningful_turn_lines(cleaned)
    if not lines:
        return False
    return bool(STOPPED_TURN_CLOSING_LINE_RE.match(lines[-1]))


def _has_last_turn_stalled_prose_stop(
    turn_dom: dict[str, Any] | None, turn_text: str
) -> bool:
    """Return True when a non-busy assistant turn stopped on a timeout/connection-error report.

    A clean stop does not always end with a literal "完成" line: bridge/network timeouts often
    close with a prose explanation such as "请求超时...恢复后告诉我，我再继续". Without this,
    rescue classified the turn as `no_stopped_turn_evidence` and never nudged (nudges=0 until
    deadline reap). Requires a real last-turn DOM element that is not busy.
    """
    if not isinstance(turn_dom, dict) or not turn_dom.get("found") or turn_dom.get("busy"):
        return False
    text = (turn_text or "").strip()
    if len(text) < 10:
        return False
    return bool(STOPPED_TURN_STALL_PROSE_RE.search(text))


def _has_trailing_thinking_status_line(turn_text: str) -> bool:
    """Return True ONLY when the final meaningful line is a standalone thinking/generating status indicator."""
    lines = _extract_meaningful_turn_lines(turn_text or "")
    if not lines:
        return False
    return bool(THINKING_STATUS_LINE_RE.match(lines[-1]))


def _normalize_bridge_tool_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_\-\s]", "", str(raw or "")).strip().lower()
    return re.sub(r"[\s\-]+", "_", cleaned)


def _contains_exact_job_id(text: str, job_id: str) -> bool:
    if not text or not job_id:
        return False
    return bool(
        re.search(rf"(?<![A-Za-z0-9._-]){re.escape(job_id)}(?![A-Za-z0-9._-])", text)
    )


def _extract_declared_tools(text: str) -> list[str]:
    matches = re.findall(r"(?:工具|Tool)\s*[：:]\s*([^\r\n/|,;]+)", text or "", re.IGNORECASE)
    return [m.strip() for m in matches if m.strip()]


def _chat_urls_match(
    expected_url: str,
    actual_url: str | None,
    *,
    driver: str | None = None,
    account: int | None = None,
) -> bool:
    """Verify the current browser tab URL matches the job's exact chat_url & account isolation."""
    if not expected_url or not actual_url:
        return False
    eff_driver = str(driver or "").strip().lower()
    exp_parsed = urlparse(expected_url.strip())
    act_parsed = urlparse(actual_url.strip())
    if exp_parsed.netloc and act_parsed.netloc and exp_parsed.netloc.lower() != act_parsed.netloc.lower():
        return False
    m_exp = CHAT_URL_RE.search(exp_parsed.path or expected_url)
    m_act = CHAT_URL_RE.search(act_parsed.path or actual_url)
    if m_exp:
        if not m_act or m_exp.group(0) != m_act.group(0):
            return False
        u_exp = ACCOUNT_URL_SEG_RE.search(exp_parsed.path or "")
        u_act = ACCOUNT_URL_SEG_RE.search(act_parsed.path or "")
        if u_exp and u_act and u_exp.group(1) != u_act.group(1):
            return False
        # In orca (or non-cdp when expecting explicit /u/N/ with N!=0), missing /u/ in actual_url routes to /u/0!
        if u_exp and not u_act:
            if eff_driver == "orca" or (eff_driver != "cdp" and u_exp.group(1) != "0"):
                return False
        # In isolated cdp Chrome, /app/<id> may redirect to /u/0/app/<id> (single signed-in user),
        # never to an unrelated /u/M/ index!
        if eff_driver == "cdp" and not u_exp and u_act:
            act_u = int(u_act.group(1))
            if act_u != 0 and (account is None or act_u != int(account)):
                return False
        return True
    return (exp_parsed.netloc.lower(), exp_parsed.path.rstrip("/")) == (
        act_parsed.netloc.lower(),
        act_parsed.path.rstrip("/"),
    )


def _find_enabled_allow_refs(snapshot_text: str) -> list[str]:
    refs: list[str] = []
    for line in (snapshot_text or "").splitlines():
        if not re.search(ALLOW_BUTTON_RE, line, re.IGNORECASE):
            continue
        if re.search(r"\bdisabled\b", line, re.IGNORECASE):
            continue
        match = REF_RE.search(line)
        if match:
            ref = "@" + match.group(1)
            if ref not in refs:
                refs.append(ref)
    return refs


def _find_enabled_tool_perm_refs(snapshot_text: str) -> tuple[list[str], list[str]]:
    always_refs: list[str] = []
    once_refs: list[str] = []
    for line in (snapshot_text or "").splitlines():
        if re.search(r"\bdisabled\b", line, re.IGNORECASE):
            continue
        if re.search(ALWAYS_ALLOW_BUTTON_RE, line, re.IGNORECASE):
            match = REF_RE.search(line)
            if match:
                ref = "@" + match.group(1)
                if ref not in always_refs:
                    always_refs.append(ref)
        elif re.search(ALLOW_ONCE_BUTTON_RE, line, re.IGNORECASE):
            match = REF_RE.search(line)
            if match:
                ref = "@" + match.group(1)
                if ref not in once_refs:
                    once_refs.append(ref)
    return always_refs, once_refs


def verify_tool_permission_dialog(
    card_text: str,
    *,
    connector_name: str = bridge_server.DEFAULT_BRIDGE_APP_NAME,
) -> tuple[bool, str, str | None]:
    """Strictly verify a single bridge tool-level re-authorization card (e.g. [始终允许]/[允许一次]).

    Fail-closed:
      1. Refuses any Card A markers (`SENSITIVE_REVIEW_PHRASES_RE`, `Job id`, `Attempt`) — never downgrades A->B;
      2. Requires the FIRST non-empty standalone line to exactly match `connector_name` (no prefixes/suffixes);
      3. Requires strictly 1 full-line single-tool permission question (ZH/EN);
      4. Requires every quoted candidate and all whitelisted tool mentions in the card to equal that 1 tool.
    """
    expected_conn = (connector_name or bridge_server.DEFAULT_BRIDGE_APP_NAME).strip()
    if not card_text:
        return False, "missing_tool_permission_phrase", None
    if (
        SENSITIVE_REVIEW_PHRASES_RE.search(card_text)
        or SENSITIVE_LET_GEMINI_USE_RE.search(card_text)
        or CARD_A_FIELD_RE.search(card_text)
    ):
        return False, "card_a_markers_in_tool_permission", None

    lines = [ln.strip() for ln in card_text.splitlines() if ln.strip()]
    first_line = lines[0] if lines else ""
    if not expected_conn or not re.fullmatch(re.escape(expected_conn), first_line, re.IGNORECASE):
        return False, "connector_mismatch", None

    q_lines = [ln for ln in lines if TOOL_PERMISSION_QUESTION_PREFIX_RE.search(ln)]
    if not q_lines:
        return False, "missing_tool_permission_question", None
    if len(q_lines) > 1:
        return False, "multiple_tool_questions", None

    q_match = TOOL_PERMISSION_QUESTION_STRICT_ZH_RE.match(
        q_lines[0]
    ) or TOOL_PERMISSION_QUESTION_STRICT_EN_RE.match(q_lines[0])
    if not q_match:
        return False, "invalid_tool_question_format", None

    raw_q_tool = q_match.group(1).strip()
    q_norm = _normalize_bridge_tool_name(raw_q_tool)
    if q_norm not in ALLOWED_RESCUE_BRIDGE_TOOLS:
        return False, f"tool_not_whitelisted:{raw_q_tool}", None

    for m in TOOL_PERMISSION_QUOTED_CAND_RE.finditer(card_text):
        raw_cand = next((g for g in m.groups() if g), "").strip()
        if not raw_cand:
            continue
        c_norm = _normalize_bridge_tool_name(raw_cand)
        if c_norm not in ALLOWED_RESCUE_BRIDGE_TOOLS:
            return False, f"tool_not_whitelisted:{raw_cand}", None
        if c_norm != q_norm:
            return False, f"multiple_tools_in_card:{sorted({q_norm, c_norm})}", None

    all_matched_tools = _find_all_whitelisted_tools_in_text(card_text)
    if not all_matched_tools:
        return False, "tool_not_whitelisted", None
    if all_matched_tools != {q_norm}:
        return (
            False,
            f"multiple_tools_in_card:{sorted(all_matched_tools | {q_norm})}",
            None,
        )
    return True, "verified_tool_permission", q_norm


def _has_anchored_new_card_a_title(card_text: str) -> bool:
    lines = [ln.strip() for ln in (card_text or "").splitlines() if ln.strip()]
    if not lines:
        return False
    if SENSITIVE_NEW_CARD_A_TITLE_LINE_RE.fullmatch(lines[0]):
        return True
    if (
        len(lines) >= 2
        and CONNECTOR_EXACT_LINE_RE.fullmatch(lines[0])
        and SENSITIVE_NEW_CARD_A_TITLE_LINE_RE.fullmatch(lines[1])
    ):
        return True
    return False


def verify_sensitive_approval_dialog(
    card_text: str,
    job_id: str,
    *,
    expected_attempt: int,
) -> tuple[bool, str, str | None]:
    """Strictly verify a single active confirmation card for `job_id`, `expected_attempt`, and bridge tool.

    Fail-closed: requires ALL FOUR explicitly present inside `card_text` with zero ambiguity:
      1. Legacy sensitive-review phrase OR anchored new Card A title (line 1, or line 2 after exact connector);
      2. Explicit `Job id: <job_id>` exact whole-token match (every displayed Job id matches);
      3. Explicit `Attempt: <expected_attempt>` exact integer match (every displayed Attempt matches);
      4. Explicit `工具`/`Tool: <name>` matching `ALLOWED_RESCUE_BRIDGE_TOOLS` (no unknown tool).
    """
    if not card_text:
        return False, "missing_sensitive_review_phrase", None
    has_legacy_phrase = bool(SENSITIVE_REVIEW_PHRASES_RE.search(card_text))
    has_new_title = _has_anchored_new_card_a_title(card_text)
    if not has_legacy_phrase and not has_new_title:
        return False, "missing_sensitive_review_phrase", None

    explicit_jids = re.findall(
        r"(?<![A-Za-z0-9_])job[\s_]*id\s*[：:]\s*([A-Za-z0-9._-]+)(?![A-Za-z0-9._-])",
        card_text,
        re.IGNORECASE,
    )
    if not explicit_jids:
        return False, "explicit_job_id_missing", None
    if any(v != job_id for v in explicit_jids):
        return False, f"job_id_mismatch:{explicit_jids}", None

    explicit_attempts_raw = re.findall(
        r"(?<![A-Za-z0-9_])attempt\s*[：:]\s*(\d+)(?![A-Za-z0-9_])",
        card_text,
        re.IGNORECASE,
    )
    if not explicit_attempts_raw:
        return False, "explicit_attempt_missing", None
    explicit_attempts = [int(v) for v in explicit_attempts_raw]
    if any(v != int(expected_attempt) for v in explicit_attempts):
        return False, f"attempt_mismatch:{explicit_attempts}!=expected:{int(expected_attempt)}", None

    declared_tools = _extract_declared_tools(card_text)
    if not declared_tools:
        return False, "declared_tool_missing", None
    declared_set: set[str] = set()
    for raw_tool in declared_tools:
        norm = _normalize_bridge_tool_name(raw_tool)
        if norm not in ALLOWED_RESCUE_BRIDGE_TOOLS:
            return False, f"tool_not_whitelisted:{raw_tool}", None
        declared_set.add(norm)
    if len(declared_set) != 1:
        return False, f"multiple_tools_in_card:{sorted(declared_set)}", None

    declared_tool = next(iter(declared_set))
    let_matches = list(SENSITIVE_LET_GEMINI_USE_RE.finditer(card_text))
    for m in let_matches:
        raw_quoted_tool = m.group(1).strip()
        raw_connector = m.group(2).strip()
        if not re.fullmatch(
            r"Orca\s+Local\s+Worktree\s+Bridge", raw_connector, re.IGNORECASE
        ):
            return False, f"connector_mismatch:{raw_connector}", None
        quoted_norm = _normalize_bridge_tool_name(raw_quoted_tool)
        if quoted_norm not in ALLOWED_RESCUE_BRIDGE_TOOLS:
            return False, f"tool_not_whitelisted:{raw_quoted_tool}", None
        if quoted_norm != declared_tool:
            return False, f"quoted_tool_mismatch:{quoted_norm}!={declared_tool}", None
    if len(let_matches) > 1:
        return False, "multiple_let_gemini_use_phrases", None
    if not has_legacy_phrase and len(let_matches) != 1:
        return False, "missing_sensitive_review_phrase", None

    # Also verify the entire card mentions strictly 1 distinct whitelisted bridge tool name.
    all_matched_tools = _find_all_whitelisted_tools_in_text(card_text)
    if len(all_matched_tools) != 1 or all_matched_tools != declared_set:
        return (
            False,
            f"multiple_tools_in_card:{sorted(all_matched_tools | declared_set)}",
            None,
        )
    return True, "verified", declared_tool


def _eval_raw_or_none(runner: OrcaRunner, page_id: str, expr: str) -> Any:
    try:
        res = runner(["eval", "--page", page_id, "--expression", expr, "--json"])
    except Exception:
        return None
    if not isinstance(res, dict):
        return None
    inner = res.get("result")
    if not isinstance(inner, dict):
        return None
    return inner.get("result")


def _eval_string_or_none(runner: OrcaRunner, page_id: str, expr: str) -> str | None:
    val = _eval_raw_or_none(runner, page_id, expr)
    if isinstance(val, str) and val.strip():
        return val
    return None


def _eval_bool_or_none(runner: OrcaRunner, page_id: str, expr: str) -> bool | None:
    val = _eval_raw_or_none(runner, page_id, expr)
    if isinstance(val, bool):
        return val
    return None


def _inspect_approval_card_dom(runner: OrcaRunner, page_id: str) -> dict[str, Any] | None:
    """Inspect active confirmation card via DOM eval; returns structured dict or None (fail-closed)."""
    val = _eval_raw_or_none(runner, page_id, APPROVAL_CARD_DOM_EXPR)
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    if isinstance(val, dict):
        return val
    return None


def _extract_snap_alert_lines(interactive_snap: str) -> list[str]:
    return [
        line.strip()
        for line in (interactive_snap or "").splitlines()
        if re.match(r"^\s*(?:-\s*)?alert(?:dialog)?\b", line, re.IGNORECASE)
    ]


def _collect_platform_error_text(
    runner: OrcaRunner, page_id: str, interactive_snap: str
) -> str:
    """Collect text ONLY from platform alert/error UI controls (never general conversation body prose)."""
    parts: list[str] = []
    dom_err = _eval_string_or_none(runner, page_id, PLATFORM_ERROR_DOM_EXPR)
    if dom_err:
        parts.append(dom_err)
    parts.extend(_extract_snap_alert_lines(interactive_snap))
    return "\n".join(parts).strip()


def _poll_rescue_page_state(
    runner: OrcaRunner, page_id: str, interactive_snap: str
) -> tuple[str, str, bool | None]:
    """Fetch (page_text, platform_err_text, dom_generating) in one eval, falling back for legacy stubs."""
    raw = _eval_raw_or_none(runner, page_id, RESCUE_POLL_STATE_DOM_EXPR)
    parsed: dict[str, Any] | None = None
    if isinstance(raw, dict):
        parsed = raw
    elif isinstance(raw, str):
        stripped = raw.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    parsed = obj
            except ValueError:
                parsed = None

    if parsed is not None and (
        "page_text" in parsed or "platform_err_text" in parsed or "dom_generating" in parsed
    ):
        page_text = str(parsed.get("page_text") or "")
        parts: list[str] = []
        dom_err = str(parsed.get("platform_err_text") or "").strip()
        if dom_err:
            parts.append(dom_err)
        parts.extend(_extract_snap_alert_lines(interactive_snap))
        platform_err_text = "\n".join(parts).strip()
        raw_gen = parsed.get("dom_generating")
        dom_generating: bool | None = raw_gen if isinstance(raw_gen, bool) else None
        return page_text, platform_err_text, dom_generating

    eval_text = _eval_string_or_none(runner, page_id, PAGE_BODY_TEXT_DOM_EXPR)
    page_text = eval_text if eval_text is not None else ""
    platform_err_text = _collect_platform_error_text(runner, page_id, interactive_snap)
    return page_text, platform_err_text, None


def _call_with_supported_kwargs(
    fn: Callable[..., Any], *args: Any, **kwargs: Any
) -> Any:
    """Invoke `fn` passing only keyword arguments accepted by its signature."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*args, **kwargs)
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(*args, **kwargs)
    supported = {
        k: v
        for k, v in kwargs.items()
        if k in params
        and params[k].kind
        in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    return fn(*args, **supported)


def _pre_action_recheck(
    state_dir: Path,
    job_id: str,
    *,
    expected_attempt: int,
    now_fn: Callable[[], float],
    allow_dispatched: bool = False,
) -> dict[str, Any] | None:
    """Re-verify fresh on-disk job state, attempt, DONE.json, and active commands right before acting."""
    active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)
    if active_cmds.get(job_id, 0) > 0:
        return {
            "job_id": job_id,
            "action": "skipped_active_commands",
            "active_cmds_count": active_cmds[job_id],
            "status": "running",
        }
    latest = load_job_record(state_dir, job_id)
    if read_verified_done(latest) is not None:
        now = now_fn()
        with bridge_server.job_lock(state_dir, job_id):
            cur = load_job_record(state_dir, job_id)
            if read_verified_done(cur) is not None:
                cur["status"] = "done"
                cur.setdefault("finished_at", round(now, 3))
                save_job_record(state_dir, cur)
        return {"job_id": job_id, "action": "already_done", "status": "done"}
    cur_status = str(latest.get("status") or "").lower()
    allowed_statuses = ("running", "dispatched") if allow_dispatched else ("running",)
    if cur_status not in allowed_statuses:
        return {"job_id": job_id, "action": "skipped_not_running", "status": cur_status}
    cur_attempt = int(latest.get("active_attempt", latest.get("attempt", 1)) or 1)
    if cur_attempt != int(expected_attempt):
        return {
            "job_id": job_id,
            "action": "skipped_attempt_changed",
            "expected_attempt": int(expected_attempt),
            "actual_attempt": cur_attempt,
            "status": cur_status,
        }
    return None


def _is_rescue_eligible_status(
    job: dict[str, Any],
    state_dir: Path | str,
    *,
    allow_dc_liveness_probe: bool = False,
) -> tuple[bool, bool]:
    """Return `(eligible, approval_only)` for rescue/liveness inspection.

    `running` bridge jobs get full 4-branch rescue; `dispatched` bridge jobs with a valid
    `chat_url` and 0 calls on the active attempt get approval-dialog + read-only generating
    liveness checks without nudging or reaping. When `allow_dc_liveness_probe=True`,
    `dc` backend jobs with a valid `chat_url` are also eligible for read-only generating checks.
    """
    backend = str(job.get("backend") or "bridge").lower()
    status = str(job.get("status") or "").lower()
    if backend == "dc":
        if not allow_dc_liveness_probe:
            return False, False
        if status in ("running", "dispatched"):
            chat_url = str(job.get("chat_url") or "").strip()
            if chat_url and CHAT_URL_RE.search(chat_url):
                return True, True
        return False, False
    if backend != "bridge":
        return False, False
    if status == "running":
        return True, False
    if status == "dispatched":
        chat_url = str(job.get("chat_url") or "").strip()
        if not chat_url or not CHAT_URL_RE.search(chat_url):
            return False, False
        jid = str(job.get("job_id") or "")
        active_attempt = int(job.get("active_attempt", job.get("attempt", 1)) or 1)
        calls_count = count_bridge_calls(
            state_dir, jid, attempt=active_attempt if active_attempt > 0 else None
        )
        if calls_count <= int(job.get("baseline_calls", 0)):
            return True, True
    return False, False


def _rescue_priority_key(idle_age: float, job: dict[str, Any]) -> tuple[float, float, str]:
    """Fair rotation order: never-checked (0.0) first, then least-recently checked, then oldest idle."""
    return (
        float(job.get("last_rescue_check_at") or 0.0),
        -float(idle_age),
        str(job.get("job_id") or ""),
    )


def _job_recent_bridge_call_age_sec(
    job: dict[str, Any], state_dir: Path | str, *, now: float
) -> tuple[float | None, dict[str, Any] | None]:
    """Return age (sec) of the latest bridge call for the active attempt, or (None, None).

    Unlike `_job_idle_age_sec`, never falls back to `dispatched_at` or prior attempts,
    so a 0-call job or stale attempt call is never mistaken for active bridge tool traffic.
    """
    if str(job.get("backend") or "bridge").lower() != "bridge":
        return None, None
    jid = str(job.get("job_id") or "")
    if not jid:
        return None, None
    active_attempt = int(job.get("active_attempt", job.get("attempt", 0)) or 0)
    if active_attempt <= 0:
        return None, None
    last_call = read_last_bridge_call(state_dir, jid, attempt=active_attempt)
    if not last_call:
        return None, None
    ep = last_call.get("epoch")
    if not isinstance(ep, (int, float)) or isinstance(ep, bool):
        return None, None
    return max(0.0, float(now) - float(ep)), last_call


def _check_job_active_grace_signal(
    job: dict[str, Any],
    state_dir: Path | str,
    *,
    now: float,
    active_cmds: dict[str, int],
    rescue_idle_sec: float,
    probe_fresh_sec: float,
    mem_probe: tuple[float, str, int] | tuple[float, str] | None = None,
) -> str | None:
    """Return an objective active-work grace reason if job is currently working, else None.

    Checks three live signals:
      1. In-flight bridge command (`active_cmds[jid] > 0`);
      2. Recent accepted bridge tool call on active attempt (`< rescue_idle_sec`);
      3. Fresh webpage confirmation (`still_generating` from active controls/DOM or newly
         approved dialog, recorded within `probe_fresh_sec`, for the current attempt and not
         predating current `dispatched_at`).
    """
    jid = str(job.get("job_id") or "")
    if jid and active_cmds.get(jid, 0) > 0:
        return "active_commands"

    call_age, _ = _job_recent_bridge_call_age_sec(job, state_dir, now=now)
    if call_age is not None and call_age < float(rescue_idle_sec):
        return "recent_bridge_call"

    if float(probe_fresh_sec) <= 0:
        return None

    cur_attempt = int(job.get("active_attempt", job.get("attempt", 1)) or 1)
    raw_disp = job.get("dispatched_at")
    disp_ts = (
        float(raw_disp)
        if isinstance(raw_disp, (int, float)) and not isinstance(raw_disp, bool) and raw_disp > 0
        else 0.0
    )
    raw_disk_ts = job.get("last_rescue_check_at")
    disk_ts = (
        float(raw_disk_ts)
        if isinstance(raw_disk_ts, (int, float))
        and not isinstance(raw_disk_ts, bool)
        and raw_disk_ts > 0
        else 0.0
    )
    disk_reason = str(job.get("last_rescue_reason") or "").strip()

    check_ts = disk_ts
    reason_str = disk_reason
    if mem_probe is not None:
        if len(mem_probe) == 3:
            mem_ts, mem_reason, mem_att = mem_probe
            att_matches = int(mem_att) == cur_attempt
        else:
            mem_ts, mem_reason = mem_probe
            att_matches = True
        if att_matches and float(mem_ts) >= disk_ts:
            check_ts = float(mem_ts)
            reason_str = str(mem_reason or "").strip()

    if check_ts <= 0:
        return None
    if disp_ts > 0 and check_ts < disp_ts:
        return None
    probe_age = float(now) - check_ts
    if probe_age < -30.0 or probe_age >= float(probe_fresh_sec):
        return None
    if reason_str == "still_generating":
        return "still_generating"
    if reason_str == "approved" or reason_str.startswith("auto_approved"):
        return "approved_dialog"
    return None


def _job_idle_age_sec(
    job: dict[str, Any], state_dir: Path | str, *, now: float
) -> tuple[float | None, dict[str, Any] | None]:
    jid = str(job.get("job_id") or "")
    active_attempt = int(job.get("active_attempt", job.get("attempt", 0)) or 0)
    last_call = read_last_bridge_call(
        state_dir, jid, attempt=active_attempt if active_attempt > 0 else None
    )
    dispatched_at = job.get("dispatched_at")
    disp_ts = (
        float(dispatched_at)
        if isinstance(dispatched_at, (int, float)) and dispatched_at > 0
        else 0.0
    )
    if last_call and isinstance(last_call.get("epoch"), (int, float)):
        return max(0.0, now - max(float(last_call["epoch"]), disp_ts)), last_call
    if disp_ts > 0:
        return max(0.0, now - disp_ts), None
    return None, None


def _job_deadline_ts(job: dict[str, Any]) -> float | None:
    raw = job.get("deadline_at")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if math.isfinite(val) and val > 0.0:
            return val
    return None


def _is_job_deadline_expired(job: dict[str, Any], *, now: float) -> bool:
    deadline_ts = _job_deadline_ts(job)
    return deadline_ts is not None and float(now) >= deadline_ts


def _reap_trigger_kind(
    job: dict[str, Any],
    *,
    now: float,
    idle_age: float | None,
    idle_sec: float,
    stale_reap_sec: float,
    deadline_reap_grace_sec: float,
    allow_stale: bool = True,
) -> str | None:
    if allow_stale and idle_age is not None and float(idle_age) >= float(stale_reap_sec):
        return "stale"
    deadline_ts = _job_deadline_ts(job)
    if (
        deadline_ts is not None
        and float(now) >= deadline_ts + max(0.0, float(deadline_reap_grace_sec))
        and idle_age is not None
        and float(idle_age) >= float(idle_sec)
    ):
        return "deadline"
    return None


def reap_expired_uncertain_jobs(
    state_dir: Path | str,
    cfg: dict[str, Any] | None = None,
    *,
    job_ids: list[str] | None = None,
    expected_attempts: dict[str, int] | None = None,
    idle_sec: float = DEFAULT_RESCUE_IDLE_SEC,
    stale_reap_sec: float = DEFAULT_STALE_REAP_SEC,
    deadline_reap_grace_sec: float = DEFAULT_DEADLINE_REAP_GRACE_SEC,
    now_fn: Callable[[], float] = time.time,
) -> list[dict[str, Any]]:
    """Pure file/lock-state reaper for expired no-URL bridge jobs (zero browser tabs, zero AccountLock)."""
    state_path = Path(state_dir)
    now = now_fn()
    active_cmds = read_active_commands_by_job(state_path, now_fn=now_fn)
    if job_ids is not None:
        jobs = [load_job_record(state_path, jid) for jid in job_ids]
    else:
        jobs = load_all_jobs(state_path)

    reapable_statuses = ("uncertain", "running", "dispatched")
    actions: list[dict[str, Any]] = []
    for job in jobs:
        job_status = str(job.get("status") or "").lower()
        if job_status not in reapable_statuses:
            continue
        if str(job.get("backend") or "bridge").lower() != "bridge":
            continue
        if str(job.get("chat_url") or "").strip():
            continue
        jid = str(job.get("job_id") or "")
        if not jid:
            continue
        target_attempt = int(job.get("active_attempt", job.get("attempt", 1)) or 1)
        if expected_attempts is not None and jid in expected_attempts:
            if target_attempt != int(expected_attempts[jid]):
                continue

        # 1. Verified DONE.json -> promote to done and notify after unlocking.
        if read_verified_done(job) is not None:
            became_done = False
            with bridge_server.job_lock(state_path, jid):
                cur = load_job_record(state_path, jid)
                cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                if (
                    cur_att == target_attempt
                    and read_verified_done(cur) is not None
                    and str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES
                ):
                    now_lock = now_fn()
                    cur["status"] = "done"
                    cur.setdefault("finished_at", round(now_lock, 3))
                    save_job_record(state_path, cur)
                    became_done = True
            if became_done:
                _notify_orca_terminal_safe(state_path, jid, cfg)
                actions.append({"job_id": jid, "action": "already_done", "status": "done"})
            continue

        # 2. Active bridge command running -> never kill.
        if active_cmds.get(jid, 0) > 0:
            continue

        # 3. Recent bridge call on active attempt -> promote uncertain -> running, never reap.
        last_call = read_last_bridge_call(
            state_path, jid, attempt=target_attempt if target_attempt > 0 else None
        )
        recent_call_age = (
            max(0.0, now - float(last_call["epoch"]))
            if (last_call and isinstance(last_call.get("epoch"), (int, float)))
            else None
        )
        if recent_call_age is not None and recent_call_age < float(idle_sec):
            if job_status == "uncertain":
                with bridge_server.job_lock(state_path, jid):
                    cur = load_job_record(state_path, jid)
                    cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                    cur_status = str(cur.get("status") or "").lower()
                    if (
                        cur_att == target_attempt
                        and cur_status == "uncertain"
                        and cur_status not in TERMINAL_JOB_STATUSES
                    ):
                        cur["status"] = "running"
                        cur["send_uncertain"] = False
                        save_job_record(state_path, cur)
            continue

        # 4. Check deadline/stale reap trigger and re-verify everything inside job_lock.
        idle_age, _ = _job_idle_age_sec(job, state_path, now=now)
        trig = _reap_trigger_kind(
            job,
            now=now,
            idle_age=idle_age,
            idle_sec=idle_sec,
            stale_reap_sec=stale_reap_sec,
            deadline_reap_grace_sec=deadline_reap_grace_sec,
            allow_stale=(_job_deadline_ts(job) is None),
        )
        if trig is None:
            continue

        became_done_lock = False
        reaped_reason: str | None = None
        with bridge_server.job_lock(state_path, jid):
            cur = load_job_record(state_path, jid)
            cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
            if cur_att != target_attempt:
                continue
            cur_status = str(cur.get("status") or "").lower()
            if cur_status not in reapable_statuses:
                continue
            if str(cur.get("backend") or "bridge").lower() != "bridge":
                continue
            if str(cur.get("chat_url") or "").strip():
                continue
            if read_verified_done(cur) is not None:
                now_lock = now_fn()
                cur["status"] = "done"
                cur.setdefault("finished_at", round(now_lock, 3))
                save_job_record(state_path, cur)
                became_done_lock = True
            else:
                if read_active_commands_by_job(state_path, now_fn=now_fn).get(jid, 0) > 0:
                    continue
                now_lock = now_fn()
                fresh_call = read_last_bridge_call(
                    state_path, jid, attempt=target_attempt if target_attempt > 0 else None
                )
                fresh_call_age = (
                    max(0.0, now_lock - float(fresh_call["epoch"]))
                    if (fresh_call and isinstance(fresh_call.get("epoch"), (int, float)))
                    else None
                )
                if fresh_call_age is not None and fresh_call_age < float(idle_sec):
                    if cur_status == "uncertain":
                        cur["status"] = "running"
                        cur["send_uncertain"] = False
                        save_job_record(state_path, cur)
                    continue
                fresh_idle_age, _ = _job_idle_age_sec(cur, state_path, now=now_lock)
                fresh_trig = _reap_trigger_kind(
                    cur,
                    now=now_lock,
                    idle_age=fresh_idle_age,
                    idle_sec=idle_sec,
                    stale_reap_sec=stale_reap_sec,
                    deadline_reap_grace_sec=deadline_reap_grace_sec,
                    allow_stale=(_job_deadline_ts(cur) is None),
                )
                if fresh_trig is None or fresh_idle_age is None:
                    continue
                if cur_status == "uncertain":
                    reaped_reason = f"{fresh_trig}_reaped_uncertain_idle_{int(fresh_idle_age)}s"
                else:
                    reaped_reason = (
                        f"{fresh_trig}_reaped_no_url_{cur_status}_idle_{int(fresh_idle_age)}s"
                    )
                cur["status"] = "timeout"
                cur["finished_at"] = round(now_lock, 3)
                cur["last_rescue_check_at"] = round(now_lock, 3)
                cur["last_rescue_reason"] = reaped_reason
                cur.pop("deadline_probe_deferred_reason", None)
                save_job_record(state_path, cur)

        if became_done_lock:
            _notify_orca_terminal_safe(state_path, jid, cfg)
            actions.append({"job_id": jid, "action": "already_done", "status": "done"})
        elif reaped_reason is not None:
            _notify_orca_terminal_safe(state_path, jid, cfg)
            actions.append(
                {
                    "job_id": jid,
                    "action": "reaped_timeout",
                    "reason": reaped_reason,
                    "status": "timeout",
                }
            )
    return actions


def find_rescue_candidates(
    state_dir: Path | str,
    *,
    job_ids: list[str] | None = None,
    idle_sec: float = DEFAULT_RESCUE_IDLE_SEC,
    respect_cooldown: bool = False,
    now_fn: Callable[[], float] = time.time,
) -> list[dict[str, Any]]:
    """Pure-filesystem fast filter for running bridge jobs eligible for rescue inspection."""
    now = now_fn()
    active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)
    if job_ids is not None:
        jobs = [load_job_record(state_dir, jid) for jid in job_ids]
    else:
        jobs = load_all_jobs(state_dir)

    candidates: list[tuple[float, dict[str, Any]]] = []
    check_cooldown = min(120.0, max(15.0, float(idle_sec) * 0.6))
    for job in jobs:
        jid = str(job.get("job_id") or "")
        eligible_status, _approval_only = _is_rescue_eligible_status(job, state_dir)
        if not eligible_status:
            continue
        if not str(job.get("chat_url") or "").strip():
            continue
        if read_verified_done(job) is not None:
            continue
        if active_cmds.get(jid, 0) > 0:
            continue
        idle_age, _ = _job_idle_age_sec(job, state_dir, now=now)
        if idle_age is None or idle_age < float(idle_sec):
            continue
        if respect_cooldown:
            last_rescue = float(job.get("last_rescue_at") or 0.0)
            if last_rescue > 0.0 and (now - last_rescue) < float(idle_sec):
                continue
            last_check = float(job.get("last_rescue_check_at") or 0.0)
            if last_check > 0.0 and (now - last_check) < check_cooldown:
                continue
        candidates.append((idle_age, job))
    candidates.sort(key=lambda pair: _rescue_priority_key(pair[0], pair[1]))
    return [job for _, job in candidates]


def _inspect_and_rescue_one_locked(
    state_dir: Path,
    job: dict[str, Any],
    *,
    idle_sec: float,
    max_nudges: int,
    stale_reap_sec: float,
    render_timeout_sec: float,
    deadline_reap_grace_sec: float = DEFAULT_DEADLINE_REAP_GRACE_SEC,
    runner: OrcaRunner | None = None,
    runner_provider: Callable[[int], OrcaRunner] | None = None,
    driver: str = DEFAULT_DRIVER,
    sleep_fn: Callable[[float], None],
    now_fn: Callable[[], float],
    lock_timeout_sec: float = DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC,
    skip_on_lock_busy: bool = False,
    ignore_idle_threshold: bool = False,
    deadline_probe: bool = False,
    allow_stale_reap: bool = True,
    expected_attempt: int | None = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Inspect one idle running job's chat_url in a fresh tab, holding AccountLock (cdp) or BrowserUILock (orca)."""
    jid = job["job_id"]
    now = now_fn()
    eff_driver = str(driver or DEFAULT_DRIVER).strip().lower()

    # Pre-check fresh state & active commands BEFORE acquiring UI/AccountLock (never hold job_lock here).
    fresh = load_job_record(state_dir, jid)
    cur_att_pre = int(fresh.get("active_attempt", fresh.get("attempt", 1)) or 1)
    if expected_attempt is not None and cur_att_pre != int(expected_attempt):
        return {
            "job_id": jid,
            "action": "skipped_attempt_changed",
            "expected_attempt": int(expected_attempt),
            "actual_attempt": cur_att_pre,
            "status": fresh.get("status"),
        }
    eligible_status, approval_only = _is_rescue_eligible_status(
        fresh, state_dir, allow_dc_liveness_probe=deadline_probe
    )
    if not eligible_status:
        return {"job_id": jid, "action": "skipped_not_running", "status": fresh.get("status")}
    fresh_status = str(fresh.get("status") or "running")
    if read_verified_done(fresh) is not None:
        became_done_pre = False
        with bridge_server.job_lock(state_dir, jid):
            cur = load_job_record(state_dir, jid)
            if read_verified_done(cur) is not None:
                cur["status"] = "done"
                cur.setdefault("finished_at", round(now, 3))
                save_job_record(state_dir, cur)
                became_done_pre = True
        if became_done_pre:
            _notify_orca_terminal_safe(state_dir, jid, cfg)
        return {"job_id": jid, "action": "already_done", "status": "done"}

    active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)
    if active_cmds.get(jid, 0) > 0:
        return {
            "job_id": jid,
            "action": "skipped_active_commands",
            "active_cmds_count": active_cmds[jid],
            "status": fresh_status,
        }

    if deadline_probe:
        recent_call_age, _ = _job_recent_bridge_call_age_sec(fresh, state_dir, now=now)
        if recent_call_age is not None and recent_call_age < float(idle_sec):
            return {
                "job_id": jid,
                "action": "skipped_not_idle",
                "idle_age_sec": round(recent_call_age, 1),
                "status": fresh_status,
            }
    idle_age, _ = _job_idle_age_sec(fresh, state_dir, now=now)
    if not ignore_idle_threshold and (idle_age is None or idle_age < float(idle_sec)):
        return {
            "job_id": jid,
            "action": "skipped_not_idle",
            "idle_age_sec": round(idle_age, 1) if idle_age is not None else None,
            "status": fresh_status,
        }

    chat_url = str(fresh.get("chat_url") or "").strip()
    if not chat_url:
        return {"job_id": jid, "action": "skipped_no_chat_url", "status": fresh_status}

    account_raw = fresh.get("account")
    if eff_driver == "cdp" and (not isinstance(account_raw, int) or isinstance(account_raw, bool)):
        return {"job_id": jid, "action": "skipped_no_account", "status": fresh_status}
    account_int = int(account_raw) if isinstance(account_raw, int) and not isinstance(account_raw, bool) else None

    ui_lock = build_ui_lock(state_dir, eff_driver, account_int, timeout_sec=lock_timeout_sec)
    try:
        ui_lock.acquire()
    except TimeoutError:
        if skip_on_lock_busy:
            res_busy: dict[str, Any] = {
                "job_id": jid,
                "action": "skipped_ui_busy",
                "status": fresh_status,
            }
            if account_int is not None:
                res_busy["account"] = account_int
            return res_busy
        raise
    notify_terminal_after_unlock = False
    try:
        # Re-verify state & active commands after acquiring UI/AccountLock, before opening any tab.
        now = now_fn()
        fresh = load_job_record(state_dir, jid)
        cur_att_locked = int(fresh.get("active_attempt", fresh.get("attempt", 1)) or 1)
        if expected_attempt is not None and cur_att_locked != int(expected_attempt):
            return {
                "job_id": jid,
                "action": "skipped_attempt_changed",
                "expected_attempt": int(expected_attempt),
                "actual_attempt": cur_att_locked,
                "status": fresh.get("status"),
            }
        eligible_status, approval_only = _is_rescue_eligible_status(
            fresh, state_dir, allow_dc_liveness_probe=deadline_probe
        )
        if not eligible_status:
            return {"job_id": jid, "action": "skipped_not_running", "status": fresh.get("status")}
        fresh_status = str(fresh.get("status") or "running")
        if read_verified_done(fresh) is not None:
            with bridge_server.job_lock(state_dir, jid):
                cur = load_job_record(state_dir, jid)
                if read_verified_done(cur) is not None:
                    cur["status"] = "done"
                    cur.setdefault("finished_at", round(now, 3))
                    save_job_record(state_dir, cur)
                    notify_terminal_after_unlock = True
            return {"job_id": jid, "action": "already_done", "status": "done"}
        active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)
        if active_cmds.get(jid, 0) > 0:
            return {
                "job_id": jid,
                "action": "skipped_active_commands",
                "active_cmds_count": active_cmds[jid],
                "status": fresh_status,
            }
        if deadline_probe:
            recent_call_age, _ = _job_recent_bridge_call_age_sec(fresh, state_dir, now=now)
            if recent_call_age is not None and recent_call_age < float(idle_sec):
                return {
                    "job_id": jid,
                    "action": "skipped_not_idle",
                    "idle_age_sec": round(recent_call_age, 1),
                    "status": fresh_status,
                }
        idle_age, _ = _job_idle_age_sec(fresh, state_dir, now=now)
        if not ignore_idle_threshold and (idle_age is None or idle_age < float(idle_sec)):
            return {
                "job_id": jid,
                "action": "skipped_not_idle",
                "idle_age_sec": round(idle_age, 1) if idle_age is not None else None,
                "status": fresh_status,
            }
        chat_url = str(fresh.get("chat_url") or "").strip()
        if not chat_url:
            return {"job_id": jid, "action": "skipped_no_chat_url", "status": fresh_status}

        if eff_driver == "cdp" and account_int is not None and cdp_driver.is_login_active(state_dir, account_int):
            return {
                "job_id": jid,
                "action": "skipped_login_active",
                "account": account_int,
                "status": fresh_status,
            }

        try:
            target_chat_url = normalize_chat_url_for_driver(
                chat_url,
                eff_driver,
                account=account_int,
                source_driver=fresh.get("browser_driver"),
            )
        except ValueError as exc:
            with bridge_server.job_lock(state_dir, jid):
                cur = load_job_record(state_dir, jid)
                cur["last_rescue_check_at"] = round(now, 3)
                cur["last_rescue_reason"] = "url_mismatch"
                save_job_record(state_dir, cur)
            return {
                "job_id": jid,
                "action": "url_mismatch",
                "reason": str(exc),
                "expected_account": account_int,
                "chat_url": chat_url,
                "status": fresh_status,
            }
        if runner is not None:
            active_runner = runner
        elif runner_provider is not None and account_int is not None:
            active_runner = runner_provider(account_int)
        else:
            active_runner = run_orca

        target_attempt = (
            int(expected_attempt)
            if expected_attempt is not None
            else int(fresh.get("active_attempt", fresh.get("attempt", 1)) or 1)
        )
        is_dc_liveness = bool(
            deadline_probe and str(fresh.get("backend") or "bridge").lower() == "dc"
        )
        tab_open_ts = round(now_fn(), 3)
        tab = active_runner(["tab", "create", "--url", target_chat_url, "--json"])
        page_id = tab["result"]["browserPageId"]
        try:
            interactive_snap = ""
            page_text = ""
            platform_err_text = ""
            dom_generating_polled: bool | None = None
            poll_step = 0.5
            max_polls = max(1, int(round(float(render_timeout_sec) / poll_step)))
            for idx in range(max_polls):
                interactive_snap = active_runner(["snapshot", "--page", page_id, "--interactive"])["text"]
                page_text, platform_err_text, dom_generating_polled = _poll_rescue_page_state(
                    active_runner, page_id, interactive_snap
                )
                has_turn_hydrated = bool(
                    _contains_exact_job_id(page_text, jid)
                    or STOPPED_TURN_EVIDENCE_RE.search(page_text)
                    or "正在等待你输入" in page_text
                    or AWAITING_HUMAN_INPUT_RE.search(page_text)
                    or SENSITIVE_LET_GEMINI_USE_RE.search(page_text)
                )
                has_signal = bool(
                    _find_enabled_allow_refs(interactive_snap)
                    or any(_find_enabled_tool_perm_refs(interactive_snap))
                    or find_ref(interactive_snap, STOP_GENERATING_RE)
                    or (bool(dom_generating_polled) and has_turn_hydrated)
                    or (platform_err_text and HARD_ERROR_TEXT_RE.search(platform_err_text))
                    or (find_ref(interactive_snap, PROMPT_TEXTBOX_RE) and has_turn_hydrated)
                )
                if has_signal:
                    break
                if idx < max_polls - 1:
                    sleep_fn(poll_step)

            now = now_fn()
            # Re-check DONE.json & attempt right after page render.
            after_render = load_job_record(state_dir, jid)
            if read_verified_done(after_render) is not None:
                with bridge_server.job_lock(state_dir, jid):
                    cur = load_job_record(state_dir, jid)
                    if read_verified_done(cur) is not None:
                        cur["status"] = "done"
                        cur.setdefault("finished_at", round(now, 3))
                        save_job_record(state_dir, cur)
                        notify_terminal_after_unlock = True
                return {"job_id": jid, "action": "already_done", "status": "done"}
            cur_att_render = int(after_render.get("active_attempt", after_render.get("attempt", 1)) or 1)
            if cur_att_render != target_attempt:
                return {
                    "job_id": jid,
                    "action": "skipped_attempt_changed",
                    "expected_attempt": target_attempt,
                    "actual_attempt": cur_att_render,
                    "status": after_render.get("status"),
                }

            def _save_check_reason_if_same_attempt(reason_val: str) -> bool:
                with bridge_server.job_lock(state_dir, jid):
                    cur = load_job_record(state_dir, jid)
                    cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                    if cur_att != target_attempt:
                        return False
                    if str(cur.get("status") or "").lower() in TERMINAL_JOB_STATUSES:
                        return False
                    cur["last_rescue_check_at"] = round(now, 3)
                    cur["last_rescue_reason"] = reason_val
                    cur.pop("deadline_probe_deferred_reason", None)
                    save_job_record(state_dir, cur)
                return True

            def _reap_timeout_if_eligible(
                *,
                allow_stale: bool,
                reason_builder: Callable[[str, float, dict[str, Any]], str],
            ) -> dict[str, Any] | None:
                nonlocal notify_terminal_after_unlock
                if not allow_stale_reap or deadline_probe:
                    return None
                reap_res: dict[str, Any] | None = None
                with bridge_server.job_lock(state_dir, jid):
                    cur = load_job_record(state_dir, jid)
                    now_lock = now_fn()
                    cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                    if cur_att != target_attempt:
                        reap_res = {
                            "job_id": jid,
                            "action": "skipped_attempt_changed",
                            "expected_attempt": target_attempt,
                            "actual_attempt": cur_att,
                            "status": cur.get("status"),
                        }
                    elif read_verified_done(cur) is not None:
                        cur["status"] = "done"
                        cur.setdefault("finished_at", round(now_lock, 3))
                        save_job_record(state_dir, cur)
                        notify_terminal_after_unlock = True
                        reap_res = {"job_id": jid, "action": "already_done", "status": "done"}
                    elif str(cur.get("status") or "").lower() in TERMINAL_JOB_STATUSES:
                        reap_res = {
                            "job_id": jid,
                            "action": "skipped_not_running",
                            "status": str(cur.get("status") or ""),
                        }
                    else:
                        lock_active_cmds = read_active_commands_by_job(
                            state_dir, now_fn=now_fn
                        )
                        fresh_idle_age, _ = _job_idle_age_sec(cur, state_dir, now=now_lock)
                        fresh_call_age, fresh_last_call = _job_recent_bridge_call_age_sec(
                            cur, state_dir, now=now_lock
                        )
                        lock_trigger = _reap_trigger_kind(
                            cur,
                            now=now_lock,
                            idle_age=fresh_idle_age,
                            idle_sec=idle_sec,
                            stale_reap_sec=stale_reap_sec,
                            deadline_reap_grace_sec=deadline_reap_grace_sec,
                            allow_stale=allow_stale,
                        )
                        if lock_active_cmds.get(jid, 0) > 0:
                            reap_res = {
                                "job_id": jid,
                                "action": "skipped_active_commands",
                                "active_cmds_count": lock_active_cmds[jid],
                                "status": str(cur.get("status") or fresh_status),
                            }
                        elif (
                            (fresh_call_age is not None and fresh_call_age < float(idle_sec))
                            or (
                                fresh_last_call is not None
                                and isinstance(fresh_last_call.get("epoch"), (int, float))
                                and not isinstance(fresh_last_call.get("epoch"), bool)
                                and float(fresh_last_call["epoch"]) >= tab_open_ts
                            )
                            or fresh_idle_age is None
                            or lock_trigger is None
                        ):
                            reap_res = {
                                "job_id": jid,
                                "action": "skipped_not_idle",
                                "idle_age_sec": round(fresh_idle_age, 1)
                                if fresh_idle_age is not None
                                else None,
                                "status": str(cur.get("status") or fresh_status),
                            }
                        else:
                            reason_str = reason_builder(lock_trigger, fresh_idle_age, cur)
                            cur["status"] = "timeout"
                            cur["finished_at"] = round(now_lock, 3)
                            cur["last_rescue_check_at"] = round(now_lock, 3)
                            cur["last_rescue_reason"] = reason_str
                            cur.pop("deadline_probe_deferred_reason", None)
                            save_job_record(state_dir, cur)
                            notify_terminal_after_unlock = True
                            reap_res = {
                                "job_id": jid,
                                "action": "reaped_timeout",
                                "reason": reason_str,
                                "status": "timeout",
                            }
                return reap_res

            # Guard: verify active browser tab URL matches this job's exact chat_url before any action.
            actual_url = _eval_string_or_none(active_runner, page_id, "location.href")
            if not _chat_urls_match(target_chat_url, actual_url, driver=eff_driver, account=account_int):
                _save_check_reason_if_same_attempt("url_mismatch")
                return {
                    "job_id": jid,
                    "action": "url_mismatch",
                    "expected_url": target_chat_url,
                    "actual_url": actual_url,
                    "status": fresh_status,
                }

            initial_liveness_cache: dict[str, Any] = {}

            def _get_initial_liveness() -> tuple[bool, bool, dict[str, Any] | None]:
                if "result" not in initial_liveness_cache:
                    if dom_generating_polled is not None:
                        dom_gen_val = bool(dom_generating_polled)
                        turn_dom_val = _inspect_last_assistant_turn_dom(active_runner, page_id)
                        active_val, _, turn_dom_val = _is_page_actively_generating(
                            active_runner,
                            page_id,
                            interactive_snap,
                            dom_gen_hint=dom_gen_val,
                            last_turn_dom=turn_dom_val,
                            eval_fresh_dom=False,
                        )
                    else:
                        active_val, dom_gen_val, turn_dom_val = _is_page_actively_generating(
                            active_runner,
                            page_id,
                            interactive_snap,
                            dom_gen_hint=None,
                            last_turn_dom=None,
                            eval_fresh_dom=True,
                        )
                    initial_liveness_cache["result"] = (active_val, dom_gen_val, turn_dom_val)
                return initial_liveness_cache["result"]

            # DC deadline liveness probe: strictly read-only check of active generating controls/DOM
            # (zero bridge approval clicks, zero nudges, zero stale reaps).
            if is_dc_liveness:
                dc_active_gen, _, _ = _get_initial_liveness()
                if dc_active_gen:
                    if not _save_check_reason_if_same_attempt("still_generating"):
                        return {
                            "job_id": jid,
                            "action": "skipped_attempt_changed",
                            "expected_attempt": target_attempt,
                            "status": fresh_status,
                        }
                    return {"job_id": jid, "action": "still_generating", "status": fresh_status}
                _save_check_reason_if_same_attempt("dc_not_generating")
                return {
                    "job_id": jid,
                    "action": "noop",
                    "reason": "dc_not_generating",
                    "status": fresh_status,
                }

            # Branch 1: Approval dialogs (Card A: sensitive-review, Card B: bridge tool-permission; strict single card).
            allow_refs = _find_enabled_allow_refs(interactive_snap)
            always_allow_refs, allow_once_refs = _find_enabled_tool_perm_refs(interactive_snap)
            has_tool_perm_snap = bool(always_allow_refs or allow_once_refs)
            dom_card = _inspect_approval_card_dom(active_runner, page_id)
            dom_btn_count = (
                int(dom_card.get("button_count") or 0)
                if isinstance(dom_card, dict) and not isinstance(dom_card.get("button_count"), bool)
                else 0
            )
            has_allow_ui = bool(
                allow_refs
                or has_tool_perm_snap
                or dom_btn_count > 0
                or (
                    isinstance(dom_card, dict)
                    and (dom_card.get("card_found") or dom_card.get("ambiguous"))
                )
            )
            if has_allow_ui:
                def _block_approval(reason_code: str) -> dict[str, Any]:
                    dom_active_blk, _, last_turn_blk = _get_initial_liveness()
                    if dom_active_blk:
                        if not _save_check_reason_if_same_attempt("still_generating"):
                            return {
                                "job_id": jid,
                                "action": "skipped_attempt_changed",
                                "expected_attempt": target_attempt,
                                "status": fresh_status,
                            }
                        return {"job_id": jid, "action": "still_generating", "status": fresh_status}
                    blk_turn_found = bool(
                        isinstance(last_turn_blk, dict) and last_turn_blk.get("found")
                    )
                    blk_turn_text = (
                        str(last_turn_blk.get("text") or "").strip()
                        if blk_turn_found
                        else page_text.strip()
                    )
                    blk_has_thinking = _has_trailing_thinking_status_line(blk_turn_text)
                    blk_thinking_protect = bool(
                        (not deadline_probe)
                        and blk_has_thinking
                        and not find_ref(interactive_snap, DENY_BUTTON_SNAP_RE)
                    )
                    reap_trigger = (
                        _reap_trigger_kind(
                            after_render,
                            now=now,
                            idle_age=idle_age,
                            idle_sec=idle_sec,
                            stale_reap_sec=stale_reap_sec,
                            deadline_reap_grace_sec=deadline_reap_grace_sec,
                            allow_stale=not approval_only,
                        )
                        if (allow_stale_reap and not deadline_probe and not blk_thinking_protect)
                        else None
                    )
                    if reap_trigger is not None:
                        reap_res = _reap_timeout_if_eligible(
                            allow_stale=not approval_only,
                            reason_builder=lambda trig, _age, _cur: (
                                f"{trig}_reaped_approval_blocked:{reason_code}"
                            ),
                        )
                        if reap_res is not None:
                            return reap_res
                    _save_check_reason_if_same_attempt(f"approval_blocked:{reason_code}")
                    return {
                        "job_id": jid,
                        "action": "approval_blocked",
                        "warning": f"Refused to click Allow: {reason_code}",
                        "reason": reason_code,
                        "status": fresh_status,
                    }

                snap_ambiguous = bool(
                    len(allow_refs) > 1
                    or len(always_allow_refs) > 1
                    or len(allow_once_refs) > 1
                    or (bool(allow_refs) and has_tool_perm_snap)
                )
                if snap_ambiguous or (
                    isinstance(dom_card, dict) and (dom_card.get("ambiguous") or dom_btn_count > 1)
                ):
                    return _block_approval("multiple_allow_buttons")
                if not isinstance(dom_card, dict) or not dom_card.get("card_found"):
                    reject_reason = (
                        str(dom_card.get("reject_reason") or "").strip()
                        if isinstance(dom_card, dict)
                        else ""
                    )
                    return _block_approval(reject_reason or "approval_card_not_found")

                card_text = str(dom_card.get("card_text") or "")
                button_selector = str(dom_card.get("button_selector") or "").strip()
                card_kind = str(dom_card.get("card_kind") or "sensitive_review").strip().lower()
                if not button_selector:
                    return _block_approval("missing_card_button_selector")

                if card_kind == "tool_permission":
                    if (
                        SENSITIVE_REVIEW_PHRASES_RE.search(card_text)
                        or SENSITIVE_LET_GEMINI_USE_RE.search(card_text)
                        or CARD_A_FIELD_RE.search(card_text)
                    ):
                        return _block_approval("card_a_markers_in_tool_permission")
                    ok_approve, reason, matched_tool = verify_tool_permission_dialog(card_text)
                elif card_kind == "sensitive_review":
                    ok_approve, reason, matched_tool = verify_sensitive_approval_dialog(
                        card_text, jid, expected_attempt=target_attempt
                    )
                else:
                    return _block_approval(f"unknown_card_kind:{card_kind}")
                if not ok_approve:
                    return _block_approval(reason)

                # Pre-action fresh recheck right before clicking Allow / Always allow.
                abort_res = _pre_action_recheck(
                    state_dir,
                    jid,
                    expected_attempt=target_attempt,
                    now_fn=now_fn,
                    allow_dispatched=approval_only,
                )
                if abort_res is not None:
                    if abort_res.get("action") == "already_done":
                        notify_terminal_after_unlock = True
                    return abort_res

                active_runner(["click", "--page", page_id, "--selector", button_selector, "--json"])
                sleep_fn(3.0)
                after_dom = _inspect_approval_card_dom(active_runner, page_id)
                after_snap = ""
                try:
                    after_snap = str(
                        active_runner(["snapshot", "--page", page_id, "--interactive"]).get("text") or ""
                    )
                except Exception:
                    after_snap = ""
                after_always, after_once = _find_enabled_tool_perm_refs(after_snap)
                dom_still_present = isinstance(after_dom, dict) and (
                    bool(after_dom.get("card_found"))
                    or int(after_dom.get("button_count") or 0) > 0
                    or bool(after_dom.get("ambiguous"))
                )
                snap_still_present = bool(
                    _find_enabled_allow_refs(after_snap) or after_always or after_once
                )
                dom_explicitly_clear = (
                    isinstance(after_dom, dict)
                    and not after_dom.get("card_found")
                    and int(after_dom.get("button_count") or 0) == 0
                    and not after_dom.get("ambiguous")
                )
                # Fail-closed: MUST have positive DOM confirmation that the card cleared AND zero allow refs in snapshot.
                dialog_cleared = (
                    dom_explicitly_clear
                    and (not dom_still_present)
                    and (not snap_still_present)
                )
                if not dialog_cleared:
                    after_active_generating, _, _ = _is_page_actively_generating(
                        active_runner,
                        page_id,
                        after_snap,
                        dom_gen_hint=None,
                        last_turn_dom=None,
                        eval_fresh_dom=True,
                    )
                    if after_active_generating:
                        if not _save_check_reason_if_same_attempt("still_generating"):
                            return {
                                "job_id": jid,
                                "action": "skipped_attempt_changed",
                                "expected_attempt": target_attempt,
                                "status": fresh_status,
                            }
                        return {"job_id": jid, "action": "still_generating", "status": fresh_status}
                    now_unconf = now_fn()
                    unconf_idle_age, _ = _job_idle_age_sec(
                        after_render, state_dir, now=now_unconf
                    )
                    unconf_trigger = (
                        _reap_trigger_kind(
                            after_render,
                            now=now_unconf,
                            idle_age=unconf_idle_age,
                            idle_sec=idle_sec,
                            stale_reap_sec=stale_reap_sec,
                            deadline_reap_grace_sec=deadline_reap_grace_sec,
                            allow_stale=not approval_only,
                        )
                        if (allow_stale_reap and not deadline_probe)
                        else None
                    )
                    if unconf_trigger is not None:
                        reap_res = _reap_timeout_if_eligible(
                            allow_stale=not approval_only,
                            reason_builder=lambda trig, _age, _cur: (
                                f"{trig}_reaped_approval_unconfirmed:{matched_tool}"
                            ),
                        )
                        if reap_res is not None:
                            return reap_res
                    auto_approvals_val = 0
                    with bridge_server.job_lock(state_dir, jid):
                        cur = load_job_record(state_dir, jid)
                        auto_approvals_val = int(cur.get("auto_approvals", 0) or 0)
                        cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                        if (
                            cur_att == target_attempt
                            and str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES
                        ):
                            cur["last_rescue_check_at"] = round(now_unconf, 3)
                            cur["last_rescue_reason"] = f"approval_unconfirmed:{matched_tool}"
                            cur.pop("deadline_probe_deferred_reason", None)
                            save_job_record(state_dir, cur)
                    return {
                        "job_id": jid,
                        "action": "approval_unconfirmed",
                        "card_kind": card_kind,
                        "tool": matched_tool,
                        "dialog_cleared": False,
                        "reason": "approval_dialog_not_cleared_after_click",
                        "auto_approvals": auto_approvals_val,
                        "status": fresh_status,
                    }
                reason_tag = (
                    f"auto_approved_tool_permission:{matched_tool}"
                    if card_kind == "tool_permission"
                    else f"auto_approved:{matched_tool}"
                )
                auto_approvals_after = 0
                with bridge_server.job_lock(state_dir, jid):
                    cur = load_job_record(state_dir, jid)
                    auto_approvals_after = int(cur.get("auto_approvals", 0) or 0)
                    cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                    if (
                        cur_att == target_attempt
                        and str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES
                    ):
                        now_app = now_fn()
                        auto_approvals_after += 1
                        cur["auto_approvals"] = auto_approvals_after
                        cur["last_rescue_at"] = round(now_app, 3)
                        cur["last_rescue_check_at"] = round(now_app, 3)
                        cur["last_rescue_reason"] = reason_tag
                        save_job_record(state_dir, cur)
                return {
                    "job_id": jid,
                    "action": "approved",
                    "card_kind": card_kind,
                    "tool": matched_tool,
                    "dialog_cleared": True,
                    "auto_approvals": auto_approvals_after,
                    "status": fresh_status,
                }

            # Inspect last assistant turn state via DOM (preferred) with fallback to page_text,
            # reusing the shared liveness helper (zero duplicate CDP evals).
            dom_active_generating, dom_generating, last_turn_dom = _get_initial_liveness()
            dom_turn_found = bool(isinstance(last_turn_dom, dict) and last_turn_dom.get("found"))
            last_turn_text = (
                str(last_turn_dom.get("text") or "").strip()
                if dom_turn_found
                else page_text.strip()
            )
            last_turn_tail = last_turn_text[-1500:]

            has_thinking_text = _has_trailing_thinking_status_line(last_turn_text)
            has_stalled_prose_stop = _has_last_turn_stalled_prose_stop(
                last_turn_dom, last_turn_text
            )

            # Dispatched (0-call) jobs unlock Card A/B permission dialogs or confirm live
            # generating state; only reap after deadline_at + grace when not generating!
            if approval_only:
                if dom_active_generating:
                    if not _save_check_reason_if_same_attempt("still_generating"):
                        return {
                            "job_id": jid,
                            "action": "skipped_attempt_changed",
                            "expected_attempt": target_attempt,
                            "status": fresh_status,
                        }
                    return {"job_id": jid, "action": "still_generating", "status": fresh_status}
                if (
                    allow_stale_reap
                    and not deadline_probe
                    and not has_thinking_text
                    and _reap_trigger_kind(
                        after_render,
                        now=now,
                        idle_age=idle_age,
                        idle_sec=idle_sec,
                        stale_reap_sec=stale_reap_sec,
                        deadline_reap_grace_sec=deadline_reap_grace_sec,
                        allow_stale=False,
                    )
                    == "deadline"
                ):
                    reap_res = _reap_timeout_if_eligible(
                        allow_stale=False,
                        reason_builder=lambda _trig, age, _cur: (
                            f"deadline_reaped_dispatched_idle_{int(age)}s"
                        ),
                    )
                    if reap_res is not None:
                        return reap_res
                _save_check_reason_if_same_attempt("dispatched_no_approval_dialog")
                return {
                    "job_id": jid,
                    "action": "noop",
                    "reason": "dispatched_no_approval_dialog",
                    "status": fresh_status,
                }

            # Guard: pending human input / confirmation in page or last turn -> NEVER nudge!
            has_deny_button = bool(find_ref(interactive_snap, DENY_BUTTON_SNAP_RE))
            human_confirm_tail = last_turn_tail
            if (
                has_stalled_prose_stop
                and not has_deny_button
                and BRIDGE_TROUBLE_PROSE_RE.search(last_turn_text)
            ):
                # Timeout prose like "请确认本地桥接/隧道恢复后告知我" reports bridge trouble; it is
                # not a pending approval dialog, so the soft "请确认" must not block nudges.
                human_confirm_tail = AWAITING_HUMAN_SOFT_CONFIRM_RE.sub("", last_turn_tail)
            has_human_confirm_signal = bool(
                has_deny_button or AWAITING_HUMAN_INPUT_RE.search(human_confirm_tail)
            )
            has_thinking_blocking_confirm = bool(
                has_deny_button or AWAITING_HUMAN_INPUT_CORE_RE.search(human_confirm_tail)
            )
            if dom_active_generating:
                if not _save_check_reason_if_same_attempt("still_generating"):
                    return {
                        "job_id": jid,
                        "action": "skipped_attempt_changed",
                        "expected_attempt": target_attempt,
                        "status": fresh_status,
                    }
                return {"job_id": jid, "action": "still_generating", "status": "running"}
            if (not deadline_probe) and has_thinking_text and not has_thinking_blocking_confirm:
                if not _save_check_reason_if_same_attempt("still_generating_text"):
                    return {
                        "job_id": jid,
                        "action": "skipped_attempt_changed",
                        "expected_attempt": target_attempt,
                        "status": fresh_status,
                    }
                return {"job_id": jid, "action": "still_generating", "status": "running"}

            # Branch 4a: Explicit unrecoverable platform error widget ONLY (never match conversation body prose!).
            if platform_err_text and HARD_ERROR_TEXT_RE.search(platform_err_text):
                reap_abort: dict[str, Any] | None = None
                with bridge_server.job_lock(state_dir, jid):
                    cur = load_job_record(state_dir, jid)
                    now_lock = now_fn()
                    cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                    if cur_att != target_attempt:
                        reap_abort = {
                            "job_id": jid,
                            "action": "skipped_attempt_changed",
                            "expected_attempt": target_attempt,
                            "actual_attempt": cur_att,
                            "status": cur.get("status"),
                        }
                    elif read_verified_done(cur) is not None:
                        cur["status"] = "done"
                        cur.setdefault("finished_at", round(now_lock, 3))
                        save_job_record(state_dir, cur)
                        notify_terminal_after_unlock = True
                        reap_abort = {"job_id": jid, "action": "already_done", "status": "done"}
                    elif str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                        lock_active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)
                        lock_call_age, lock_last_call = _job_recent_bridge_call_age_sec(
                            cur, state_dir, now=now_lock
                        )
                        if lock_active_cmds.get(jid, 0) > 0:
                            reap_abort = {
                                "job_id": jid,
                                "action": "skipped_active_commands",
                                "active_cmds_count": lock_active_cmds[jid],
                                "status": str(cur.get("status") or fresh_status),
                            }
                        elif (
                            (lock_call_age is not None and lock_call_age < float(idle_sec))
                            or (
                                lock_last_call is not None
                                and isinstance(lock_last_call.get("epoch"), (int, float))
                                and float(lock_last_call["epoch"]) >= tab_open_ts
                            )
                        ):
                            reap_abort = {
                                "job_id": jid,
                                "action": "skipped_not_idle",
                                "idle_age_sec": round(lock_call_age, 1)
                                if lock_call_age is not None
                                else None,
                                "status": str(cur.get("status") or fresh_status),
                            }
                        elif deadline_probe:
                            cur["last_rescue_check_at"] = round(now_lock, 3)
                            cur["last_rescue_reason"] = "hard_error_or_rate_limit"
                            save_job_record(state_dir, cur)
                            reap_abort = {
                                "job_id": jid,
                                "action": "noop",
                                "reason": "hard_error_or_rate_limit",
                                "status": str(cur.get("status") or fresh_status),
                            }
                        else:
                            cur["status"] = "timeout"
                            cur["finished_at"] = round(now_lock, 3)
                            cur["last_rescue_check_at"] = round(now_lock, 3)
                            cur["last_rescue_reason"] = "hard_error_or_rate_limit"
                            cur.pop("deadline_probe_deferred_reason", None)
                            save_job_record(state_dir, cur)
                            notify_terminal_after_unlock = True
                if reap_abort is not None:
                    return reap_abort
                return {
                    "job_id": jid,
                    "action": "reaped_timeout",
                    "reason": "hard_error_or_rate_limit",
                    "status": "timeout",
                }

            # Branch 2: Stopped turn without verified DONE.json: either an explicit completion
            # closing line or a non-busy timeout/connection-error prose stop, with zero pending
            # human input/confirmation/thinking signal.
            nudges = int(fresh.get("rescue_nudges", 0) or 0)
            last_nudge_at = float(fresh.get("last_nudge_at") or 0.0)
            box_ref = find_ref(interactive_snap, PROMPT_TEXTBOX_RE)
            has_stopped_evidence = (
                not has_human_confirm_signal
                and not has_thinking_text
                and (
                    _has_last_turn_completion_stop(last_turn_text)
                    or has_stalled_prose_stop
                )
            )
            deadline_expired = _is_job_deadline_expired(after_render, now=now)
            if (
                box_ref
                and has_stopped_evidence
                and nudges < max(0, int(max_nudges))
                and not deadline_expired
            ):
                if last_nudge_at > 0 and (now - last_nudge_at) < float(idle_sec):
                    _save_check_reason_if_same_attempt("nudge_cooldown")
                    return {"job_id": jid, "action": "nudge_cooldown", "status": "running"}

                def _abort_nudge_if_deadline_expired() -> dict[str, Any] | None:
                    now_chk = now_fn()
                    latest_rec = load_job_record(state_dir, jid)
                    if not _is_job_deadline_expired(latest_rec, now=now_chk):
                        return None
                    chk_idle_age, _ = _job_idle_age_sec(latest_rec, state_dir, now=now_chk)
                    chk_trigger = (
                        _reap_trigger_kind(
                            latest_rec,
                            now=now_chk,
                            idle_age=chk_idle_age,
                            idle_sec=idle_sec,
                            stale_reap_sec=stale_reap_sec,
                            deadline_reap_grace_sec=deadline_reap_grace_sec,
                            allow_stale=True,
                        )
                        if (allow_stale_reap and not deadline_probe)
                        else None
                    )
                    if chk_trigger is not None:
                        reap_res_chk = _reap_timeout_if_eligible(
                            allow_stale=True,
                            reason_builder=lambda trig, age, cur: (
                                f"stale_reaped_idle_{int(age)}s_nudges_{int(cur.get('rescue_nudges', nudges) or 0)}"
                                if trig == "stale"
                                else f"deadline_reaped_idle_{int(age)}s_nudges_{int(cur.get('rescue_nudges', nudges) or 0)}"
                            ),
                        )
                        if reap_res_chk is not None:
                            return reap_res_chk
                    _save_check_reason_if_same_attempt("deadline_expired_waiting_reap")
                    return {
                        "job_id": jid,
                        "action": "noop",
                        "reason": "deadline_expired_waiting_reap",
                        "status": str(latest_rec.get("status") or fresh_status),
                    }

                # Pre-action fresh recheck right before filling/sending nudge.
                abort_res = _pre_action_recheck(
                    state_dir, jid, expected_attempt=target_attempt, now_fn=now_fn
                )
                if abort_res is not None:
                    if abort_res.get("action") == "already_done":
                        notify_terminal_after_unlock = True
                    return abort_res
                dl_abort_pre_fill = _abort_nudge_if_deadline_expired()
                if dl_abort_pre_fill is not None:
                    return dl_abort_pre_fill

                app_name = (
                    str(
                        (cfg or {}).get("bridge_app_name")
                        or bridge_server.DEFAULT_BRIDGE_APP_NAME
                    ).strip()
                    or bridge_server.DEFAULT_BRIDGE_APP_NAME
                )
                nudge_text = (
                    f"请调用 @{app_name} 继续完成剩余步骤；长命令请先 write_file 写脚本再运行，"
                    f"全部验收通过后请立即调用 submit_done（job_id={jid}, attempt={target_attempt}）正式交卷。"
                )
                fill_res = active_runner(
                    ["fill", "--page", page_id, "--element", box_ref, "--value-stdin", "--json"],
                    stdin_text=nudge_text,
                )
                lines = _effects_lines(fill_res)
                send_ref = find_ref(lines, SEND_BUTTON_RE)
                if not send_ref:
                    snap_send = active_runner(["snapshot", "--page", page_id, "--interactive"])["text"]
                    send_ref = find_ref(snap_send, SEND_BUTTON_RE)
                if send_ref:
                    # Final fresh recheck right before clicking Send.
                    abort_send = _pre_action_recheck(
                        state_dir, jid, expected_attempt=target_attempt, now_fn=now_fn
                    )
                    if abort_send is not None:
                        if abort_send.get("action") == "already_done":
                            notify_terminal_after_unlock = True
                        return abort_send
                    dl_abort_pre_send = _abort_nudge_if_deadline_expired()
                    if dl_abort_pre_send is not None:
                        return dl_abort_pre_send
                    active_runner(["click", "--page", page_id, "--element", send_ref, "--json"])
                    sleep_fn(1.0)
                    new_nudges = nudges
                    with bridge_server.job_lock(state_dir, jid):
                        cur = load_job_record(state_dir, jid)
                        new_nudges = int(cur.get("rescue_nudges", 0) or 0)
                        cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                        if (
                            cur_att == target_attempt
                            and str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES
                        ):
                            now_nudge = now_fn()
                            new_nudges += 1
                            cur["rescue_nudges"] = new_nudges
                            cur["last_nudge_at"] = round(now_nudge, 3)
                            cur["last_rescue_at"] = round(now_nudge, 3)
                            cur["last_rescue_check_at"] = round(now_nudge, 3)
                            cur["last_rescue_reason"] = f"nudged_{new_nudges}_of_{max_nudges}"
                            save_job_record(state_dir, cur)
                    return {
                        "job_id": jid,
                        "action": "nudged",
                        "rescue_nudges": new_nudges,
                        "status": "running",
                    }

            # Branch 4b: Stuck beyond stale_reap_sec or deadline_at + grace -> re-verify live activity
            # inside job_lock before marking timeout so mid-render bridge calls are never killed!
            reap_trigger_4b = (
                _reap_trigger_kind(
                    after_render,
                    now=now,
                    idle_age=idle_age,
                    idle_sec=idle_sec,
                    stale_reap_sec=stale_reap_sec,
                    deadline_reap_grace_sec=deadline_reap_grace_sec,
                    allow_stale=True,
                )
                if (allow_stale_reap and not deadline_probe)
                else None
            )
            if reap_trigger_4b is not None:
                reap_res = _reap_timeout_if_eligible(
                    allow_stale=True,
                    reason_builder=lambda trig, age, cur: (
                        f"stale_reaped_idle_{int(age)}s_nudges_{int(cur.get('rescue_nudges', nudges) or 0)}"
                        if trig == "stale"
                        else f"deadline_reaped_idle_{int(age)}s_nudges_{int(cur.get('rescue_nudges', nudges) or 0)}"
                    ),
                )
                if reap_res is not None:
                    return reap_res

            if has_human_confirm_signal:
                noop_reason = "awaiting_human_input_or_confirmation"
            elif deadline_expired:
                noop_reason = "deadline_expired_waiting_reap"
            elif nudges >= max_nudges:
                noop_reason = "nudges_exhausted_waiting_reap"
            elif box_ref and not has_stopped_evidence:
                noop_reason = "no_stopped_turn_evidence"
            else:
                noop_reason = "no_actionable_state"
            _save_check_reason_if_same_attempt(noop_reason)
            return {"job_id": jid, "action": "noop", "reason": noop_reason, "status": "running"}
        finally:
            _safe_close_tab(active_runner, page_id)
    finally:
        ui_lock.release()
        if notify_terminal_after_unlock:
            _notify_orca_terminal_safe(state_dir, jid, cfg)


def rescue_jobs(
    cfg: dict[str, Any],
    *,
    job_ids: list[str] | None = None,
    idle_sec: float = DEFAULT_RESCUE_IDLE_SEC,
    max_nudges: int = DEFAULT_RESCUE_MAX_NUDGES,
    stale_reap_sec: float = DEFAULT_STALE_REAP_SEC,
    render_timeout_sec: float = DEFAULT_RESCUE_RENDER_TIMEOUT_SEC,
    deadline_reap_grace_sec: float = DEFAULT_DEADLINE_REAP_GRACE_SEC,
    runner: OrcaRunner | None = None,
    driver: str | None = None,
    cdp_runner_factory: Callable[[int], Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
    lock_timeout_sec: float | None = None,
    max_jobs: int | None = None,
    skip_on_lock_busy: bool = False,
    ignore_idle_threshold: bool = False,
    deadline_probe: bool = False,
    allow_stale_reap: bool = True,
    expected_attempts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Run 4-branch anti-hang rescue across idle running/dispatched bridge jobs.

    In `cdp` mode, uses per-account AccountLock (skipping busy account A immediately
    continues to scan and rescue account B) and reuses one hot CDPRunner per account,
    closing all connections cleanly in `finally`.
    """
    state_dir = Path(cfg["state_dir"])
    eff_driver = resolve_browser_driver(cfg, driver_override=driver)
    now = now_fn()
    eff_lock_timeout = (
        float(lock_timeout_sec)
        if lock_timeout_sec is not None
        else (
            DEFAULT_RESCUE_YIELD_LOCK_TIMEOUT_SEC
            if skip_on_lock_busy
            else DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC
        )
    )
    active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)

    if job_ids is not None:
        all_targets = [load_job_record(state_dir, jid) for jid in job_ids]
    else:
        all_targets = [
            j
            for j in load_all_jobs(state_dir)
            if str(j.get("status") or "").lower() in ("running", "dispatched")
            and str(j.get("backend") or "bridge").lower() == "bridge"
        ]

    actions: list[dict[str, Any]] = []
    handled_uncertain_ids: set[str] = set()
    if allow_stale_reap and not deadline_probe:
        uncertain_actions = reap_expired_uncertain_jobs(
            state_dir,
            cfg,
            job_ids=job_ids,
            expected_attempts=expected_attempts,
            idle_sec=idle_sec,
            stale_reap_sec=stale_reap_sec,
            deadline_reap_grace_sec=deadline_reap_grace_sec,
            now_fn=now_fn,
        )
        actions.extend(uncertain_actions)
        handled_uncertain_ids = {
            str(a.get("job_id") or "")
            for a in uncertain_actions
            if isinstance(a, dict) and a.get("job_id")
        }

    eligible: list[tuple[float, dict[str, Any]]] = []

    for job in all_targets:
        jid = job["job_id"]
        if jid in handled_uncertain_ids:
            continue
        status = str(job.get("status") or "").lower()
        eligible_status, _approval_only = _is_rescue_eligible_status(
            job, state_dir, allow_dc_liveness_probe=deadline_probe
        )
        if not eligible_status:
            if job_ids is not None:
                actions.append({"job_id": jid, "action": "skipped_not_running", "status": status})
            continue
        if read_verified_done(job) is not None:
            became_done = False
            with bridge_server.job_lock(state_dir, jid):
                cur = load_job_record(state_dir, jid)
                if read_verified_done(cur) is not None:
                    cur["status"] = "done"
                    cur.setdefault("finished_at", round(now, 3))
                    save_job_record(state_dir, cur)
                    became_done = True
            if became_done:
                _notify_orca_terminal_safe(state_dir, jid, cfg)
            actions.append({"job_id": jid, "action": "already_done", "status": "done"})
            continue
        if active_cmds.get(jid, 0) > 0:
            if job_ids is not None:
                actions.append(
                    {
                        "job_id": jid,
                        "action": "skipped_active_commands",
                        "active_cmds_count": active_cmds[jid],
                        "status": status,
                    }
                )
            continue
        idle_age, _ = _job_idle_age_sec(job, state_dir, now=now)
        if not ignore_idle_threshold and (idle_age is None or idle_age < float(idle_sec)):
            if job_ids is not None:
                actions.append(
                    {
                        "job_id": jid,
                        "action": "skipped_not_idle",
                        "idle_age_sec": round(idle_age, 1) if idle_age is not None else None,
                        "status": status,
                    }
                )
            continue
        acc = job.get("account")
        if not isinstance(acc, int) or isinstance(acc, bool):
            actions.append({"job_id": jid, "action": "skipped_no_account", "status": status})
            continue
        if not str(job.get("chat_url") or "").strip():
            if job_ids is not None:
                actions.append({"job_id": jid, "action": "skipped_no_chat_url", "status": status})
            continue
        eligible.append((idle_age if idle_age is not None else 0.0, job))

    eligible.sort(key=lambda pair: _rescue_priority_key(pair[0], pair[1]))
    if eff_driver != "cdp" and max_jobs is not None:
        eligible = eligible[: max(0, int(max_jobs))]

    cdp_runners: dict[int, Any] = {}

    def _get_cdp_runner(acc: int) -> OrcaRunner:
        if acc not in cdp_runners:
            factory = cdp_runner_factory or (
                lambda a: cdp_driver.CDPRunner.for_account(cfg, a)
            )
            cdp_runners[acc] = factory(acc)
        return cdp_runners[acc]

    busy_accounts: set[int] = set()
    login_active_accounts: set[int] = set()
    deferred_busy: list[dict[str, Any]] = []
    inspected_count = 0
    max_jobs_limit = max(0, int(max_jobs)) if max_jobs is not None else None

    def _run_one(job_rec: dict[str, Any], *, timeout_arg: float, skip_busy_arg: bool) -> dict[str, Any]:
        try:
            return _inspect_and_rescue_one_locked(
                state_dir,
                job_rec,
                idle_sec=idle_sec,
                max_nudges=max_nudges,
                stale_reap_sec=stale_reap_sec,
                render_timeout_sec=render_timeout_sec,
                deadline_reap_grace_sec=deadline_reap_grace_sec,
                runner=runner,
                runner_provider=_get_cdp_runner if (runner is None and eff_driver == "cdp") else None,
                driver=eff_driver,
                sleep_fn=sleep_fn,
                now_fn=now_fn,
                lock_timeout_sec=timeout_arg,
                skip_on_lock_busy=skip_busy_arg,
                ignore_idle_threshold=ignore_idle_threshold,
                deadline_probe=deadline_probe,
                allow_stale_reap=allow_stale_reap,
                expected_attempt=(
                    expected_attempts.get(job_rec["job_id"])
                    if expected_attempts is not None
                    else None
                ),
                cfg=cfg,
            )
        except Exception as exc:
            err_msg = cdp_driver.redact_urls_in_text(str(exc))
            is_ui_lock_timeout = isinstance(exc, TimeoutError) and (
                "browser_ui.lock" in err_msg or "account_" in err_msg
            )
            if not is_ui_lock_timeout:
                err_now = now_fn()
                exp_att = (
                    expected_attempts.get(job_rec["job_id"])
                    if expected_attempts is not None
                    else None
                )
                try:
                    with bridge_server.job_lock(state_dir, job_rec["job_id"]):
                        cur = load_job_record(state_dir, job_rec["job_id"])
                        cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                        if (
                            (exp_att is None or cur_att == int(exp_att))
                            and str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES
                        ):
                            cur["last_rescue_check_at"] = round(err_now, 3)
                            cur["last_rescue_reason"] = f"error:{err_msg[:160]}"
                            save_job_record(state_dir, cur)
                except Exception:
                    pass
            return {
                "job_id": job_rec["job_id"],
                "action": "error",
                "error": err_msg,
                "status": job_rec.get("status"),
            }

    try:
        if eff_driver == "cdp":
            # Pass 1: fast non-blocking probe across ALL eligible accounts so free account B is rescued
            # immediately without waiting 600s behind busy account A, and busy accounts never burn max_jobs.
            fast_probe_timeout = min(eff_lock_timeout, DEFAULT_CDP_RESCUE_FAST_PROBE_SEC)
            for _idle_age, job in eligible:
                if max_jobs_limit is not None and inspected_count >= max_jobs_limit:
                    break
                acc = int(job["account"])
                if acc in login_active_accounts:
                    actions.append(
                        {
                            "job_id": job["job_id"],
                            "action": "skipped_login_active",
                            "account": acc,
                            "status": job.get("status"),
                        }
                    )
                    continue
                if acc in busy_accounts:
                    if skip_on_lock_busy:
                        actions.append(
                            {
                                "job_id": job["job_id"],
                                "action": "skipped_ui_busy",
                                "account": acc,
                                "status": job.get("status"),
                            }
                        )
                    else:
                        deferred_busy.append(job)
                    continue

                res = _run_one(job, timeout_arg=fast_probe_timeout, skip_busy_arg=True)
                if res.get("action") == "skipped_ui_busy":
                    busy_accounts.add(acc)
                    if skip_on_lock_busy:
                        actions.append(res)
                    else:
                        deferred_busy.append(job)
                    continue
                if res.get("action") == "skipped_login_active":
                    login_active_accounts.add(acc)
                    actions.append(res)
                    continue
                actions.append(res)
                inspected_count += 1

            # Pass 2: only after free accounts are rescued, wait on deferred busy accounts if quota remains.
            if not skip_on_lock_busy and deferred_busy:
                for job in deferred_busy:
                    if max_jobs_limit is not None and inspected_count >= max_jobs_limit:
                        actions.append(
                            {
                                "job_id": job["job_id"],
                                "action": "skipped_ui_busy",
                                "account": int(job["account"]),
                                "status": job.get("status"),
                            }
                        )
                        continue
                    res = _run_one(job, timeout_arg=eff_lock_timeout, skip_busy_arg=False)
                    actions.append(res)
                    inspected_count += 1
        else:
            # Orca mode: preserve original global-lock rescue semantics 100% unchanged.
            for _idle_age, job in eligible:
                res = _run_one(job, timeout_arg=eff_lock_timeout, skip_busy_arg=skip_on_lock_busy)
                actions.append(res)
                if skip_on_lock_busy and res.get("action") == "skipped_ui_busy":
                    break
                inspected_count += 1
    finally:
        for r_obj in cdp_runners.values():
            if hasattr(r_obj, "close"):
                try:
                    r_obj.close()
                except Exception:
                    pass

    return {
        "ok": True,
        "checked": len(actions),
        "approved": sum(1 for a in actions if a.get("action") == "approved"),
        "nudged": sum(1 for a in actions if a.get("action") == "nudged"),
        "reaped": sum(1 for a in actions if a.get("action") == "reaped_timeout"),
        "blocked": sum(1 for a in actions if a.get("action") == "approval_blocked"),
        "skipped_ui_busy": sum(1 for a in actions if a.get("action") == "skipped_ui_busy"),
        "actions": actions,
    }


def is_orphan_closeable_gemini_tab(target: Mapping[str, Any]) -> bool:
    """Return True only for Gemini app/chat page targets safe for orphan cleanup."""
    if str(target.get("type") or "") != "page":
        return False
    url = str(target.get("url") or "").strip()
    if not url:
        return False
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if (parsed.hostname or "").lower() != "gemini.google.com":
        return False
    return bool(GEMINI_APP_TAB_PATH_RE.search(parsed.path or ""))


def sweep_orphan_gemini_tabs(
    cfg: dict[str, Any],
    *,
    accounts: list[int] | None = None,
    lock_timeout_sec: float = DEFAULT_ORPHAN_TAB_SWEEP_LOCK_TIMEOUT_SEC,
    http_timeout: float = DEFAULT_ORPHAN_TAB_SWEEP_HTTP_TIMEOUT_SEC,
    manager: cdp_driver.ChromeAccountManager | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    list_targets_fn: Callable[..., list[dict[str, Any]]] | None = None,
    close_target_fn: Callable[..., bool] | None = None,
) -> dict[str, Any]:
    """Close provably ownerless Gemini tabs while holding each account's AccountLock.

    Skips accounts with an active login marker or busy AccountLock (active dispatch/rescue/doctor),
    never touches non-Gemini pages, and keeps one page target open when every remaining page is a
    Gemini orphan so Chrome is never left with zero tabs.
    """
    state_dir = Path(cfg["state_dir"])
    driver = resolve_browser_driver(cfg)
    if driver != "cdp":
        return {
            "ok": True,
            "skipped": "driver_not_cdp",
            "closed": 0,
            "failed": 0,
            "kept_safeguard": 0,
            "accounts": {},
        }
    mgr = manager or cdp_driver.ChromeAccountManager(cfg)
    accts = list(accounts) if accounts is not None else list(bridge_server.account_indices(cfg))
    lister = list_targets_fn or cdp_driver.cdp_http_list_targets
    closer = close_target_fn or cdp_driver.cdp_http_close_target
    summary: dict[str, Any] = {
        "ok": True,
        "closed": 0,
        "failed": 0,
        "kept_safeguard": 0,
        "skipped_lock_busy": 0,
        "skipped_login_active": 0,
        "errors": [],
        "accounts": {},
    }
    for raw_acc in accts:
        acc = int(raw_acc)
        acc_res: dict[str, Any] = {
            "account": acc,
            "closed": 0,
            "failed": 0,
            "kept_safeguard": 0,
        }
        summary["accounts"][str(acc)] = acc_res
        if cdp_driver.is_login_active(state_dir, acc):
            acc_res["skipped"] = "login_active"
            summary["skipped_login_active"] += 1
            continue
        lock = AccountLock(
            state_dir,
            acc,
            timeout_sec=max(0.01, float(lock_timeout_sec)),
            poll_sec=0.05,
        )
        try:
            lock.acquire()
        except TimeoutError:
            acc_res["skipped"] = "lock_busy"
            summary["skipped_lock_busy"] += 1
            continue
        try:
            if cdp_driver.is_login_active(state_dir, acc):
                acc_res["skipped"] = "login_active"
                summary["skipped_login_active"] += 1
                continue
            base = cdp_driver.cdp_endpoint_http_base(mgr.endpoint_url(acc))
            if not base:
                acc_res["skipped"] = "no_http_endpoint"
                continue
            try:
                targets = _call_with_supported_kwargs(
                    lister, base, timeout=float(http_timeout), opener=opener
                )
            except Exception as exc:
                err_msg = cdp_driver.redact_urls_in_text(str(exc))[:200]
                acc_res["error"] = err_msg
                summary["errors"].append(f"account {acc}: {err_msg}")
                continue
            if not isinstance(targets, list):
                continue
            pages = [
                item
                for item in targets
                if isinstance(item, dict) and str(item.get("type") or "") == "page"
            ]
            orphans = [item for item in pages if is_orphan_closeable_gemini_tab(item)]
            if not orphans:
                continue
            has_non_orphan_page = any(not is_orphan_closeable_gemini_tab(item) for item in pages)
            keep_first = not has_non_orphan_page
            if keep_first:
                acc_res["kept_safeguard"] = 1
                summary["kept_safeguard"] += 1
            for idx, target in enumerate(orphans):
                if keep_first and idx == 0:
                    continue
                tid = str(target.get("id") or target.get("targetId") or "")
                if not tid:
                    continue
                try:
                    ok = bool(
                        _call_with_supported_kwargs(
                            closer, base, tid, timeout=float(http_timeout), opener=opener
                        )
                    )
                except Exception as exc:
                    ok = False
                    err_msg = cdp_driver.redact_urls_in_text(str(exc))[:200]
                    acc_res["error"] = err_msg
                    summary["errors"].append(f"account {acc} target {tid}: {err_msg}")
                if ok:
                    acc_res["closed"] += 1
                    summary["closed"] += 1
                else:
                    acc_res["failed"] += 1
                    summary["failed"] += 1
                    _log_worker_warning(f"orphan tab close failed for account {acc} target {tid}")
        finally:
            lock.release()
    return summary


def wait_for_jobs(
    job_ids: list[str],
    cfg: dict[str, Any],
    *,
    timeout_sec: float | None = None,
    observe_only_timeout: bool = False,
    retries: int = DEFAULT_RETRIES,
    watchdog_sec: float = DEFAULT_WATCHDOG_SEC,
    poll_sec: float = DEFAULT_POLL_SEC,
    wait_any: bool = False,
    auto_rescue: bool = True,
    rescue_idle_sec: float = DEFAULT_RESCUE_IDLE_SEC,
    rescue_max_nudges: int = DEFAULT_RESCUE_MAX_NUDGES,
    stale_reap_sec: float = DEFAULT_STALE_REAP_SEC,
    runner: OrcaRunner | None = None,
    cdp_runner_factory: Callable[[int], Any] | None = None,
    dispatch_fn: Callable[..., list[dict[str, Any]]] = dispatch_jobs,
    rescue_fn: Callable[..., dict[str, Any]] | None = None,
    now_fn: Callable[[], float] = time.time,
    sleep_fn: Callable[[float], None] = time.sleep,
    pid_alive_fn: Callable[[int], bool] | None = None,
) -> dict[str, Any]:
    """Poll jobs until verified DONE.json (all or --any) or per-job timeout with active-work grace.

    Timing semantics:
      - When `timeout_sec` is None (default for `run`, `batch`, and `wait` without `--timeout`),
        each job is timed independently from its own `dispatched_at + job["timeout_sec"]`
        (falling back to model/mode default: neon=900s, carbon/review|verify|content=1800s,
        carbon/coding=3600s); `queued` jobs do not start ticking until dispatched (unless their
        dispatcher process has exited / orphaned).
      - When `observe_only_timeout=True` and `timeout_sec` is explicitly provided (default for
        CLI `wait --timeout <N>`), `timeout_sec` acts as a non-destructive observe-only window
        (`observer_deadline = t_start + timeout_sec`): each job retains its own per-job deadline
        (`dispatched_at + job["timeout_sec"]`) and normal active-work grace / rescue, and when the
        observe window elapses with jobs still active, `wait_for_jobs` exits cleanly with
        `wait_window_elapsed=True` without sealing running/queued jobs as `timeout` on disk.
      - When `observe_only_timeout=False` and `timeout_sec` is explicitly > 0 (e.g., `wait
        --timeout <N> --seal-on-timeout` or direct programmatic callers), already-dispatched jobs
        are anchored at `t_start + timeout_sec` so reattaching to an old running job never causes
        an instant 0-second kill or stale reap, while newly dispatched jobs start from
        `dispatched_at`.
      - When `observe_only_timeout=False` and `timeout_sec` is explicitly 0, immediate timeout
        check applies without grace.
      - Negative / NaN / inf `timeout_sec` raises `ValueError` (matching `run`/`batch`).

    Active-work grace:
      Before sealing an expired job as `timeout`, verifies live activity (in-flight bridge
      commands, recent accepted bridge tool call on active attempt within `rescue_idle_sec`, or
      fresh active-control/DOM webpage `still_generating` / unlocked approval dialog — probing
      live if stale and `auto_rescue` is enabled, including `dispatched` 0-call and `dc` jobs).
      Lock-busy or unexecuted probes defer safely to the next poll without sealing `timeout`.
    """
    state_dir = Path(cfg["state_dir"])
    parsed_timeout = _parse_timeout_sec(timeout_sec, field_name="timeout_sec")
    jobs_map: dict[str, dict[str, Any]] = {
        jid: load_job_record(state_dir, jid) for jid in job_ids
    }
    t_start = now_fn()
    observe_window_mode = bool(observe_only_timeout) and parsed_timeout is not None
    observer_deadline: float | None = (
        (t_start + float(parsed_timeout)) if observe_window_mode else None
    )
    explicit_timeout_mode = (parsed_timeout is not None) and not observe_window_mode
    explicit_timeout_val = float(parsed_timeout) if explicit_timeout_mode else None
    immediate_timeout = explicit_timeout_mode and float(parsed_timeout) <= 0
    wait_window_elapsed = False
    rescue_cooldown = min(120.0, max(15.0, float(rescue_idle_sec) * 0.6))
    probe_fresh_sec = (
        min(float(rescue_idle_sec), rescue_cooldown) if float(rescue_idle_sec) > 0 else 0.0
    )
    explicit_anchor: dict[str, float] = {}
    mem_probes: dict[str, tuple[float, str, int]] = {}

    def _effective_job_deadline(job_rec: dict[str, Any], jid: str) -> tuple[float | None, bool]:
        if immediate_timeout:
            return t_start, True
        st = str(job_rec.get("status") or "").lower()
        raw_disp = job_rec.get("dispatched_at")
        disp_ts = (
            float(raw_disp)
            if isinstance(raw_disp, (int, float))
            and not isinstance(raw_disp, bool)
            and raw_disp > 0
            else 0.0
        )
        if explicit_timeout_mode:
            assert explicit_timeout_val is not None
            if st == "queued" or disp_ts <= 0:
                return t_start + explicit_timeout_val, False
            if jid not in explicit_anchor:
                explicit_anchor[jid] = max(disp_ts, t_start)
            return explicit_anchor[jid] + explicit_timeout_val, False

        per_job_timeout = _resolve_job_timeout_sec(job_rec)
        if per_job_timeout <= 0:
            return t_start, True
        if st == "queued":
            return None, False
        if disp_ts > 0:
            return disp_ts + per_job_timeout, False
        raw_created = job_rec.get("created_at")
        base_ts = (
            float(raw_created)
            if isinstance(raw_created, (int, float))
            and not isinstance(raw_created, bool)
            and raw_created > 0
            else t_start
        )
        return base_ts + per_job_timeout, False

    def _record_grace_state(
        jid: str, reason: str, now_ts: float, expected_attempt: int | None = None
    ) -> None:
        cached = jobs_map.get(jid) or {}
        if (
            cached.get("grace_started_at") is not None
            and cached.get("grace_reason") == reason
            and not cached.get("deadline_probe_deferred_reason")
        ):
            return
        with bridge_server.job_lock(state_dir, jid):
            cur = load_job_record(state_dir, jid)
            cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
            if expected_attempt is not None and cur_att != int(expected_attempt):
                jobs_map[jid] = cur
                return
            if str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                cur.setdefault("grace_started_at", round(now_ts, 3))
                cur["grace_reason"] = reason
                cur.pop("deadline_probe_deferred_reason", None)
                save_job_record(state_dir, cur)
            jobs_map[jid] = cur

    def _record_probe_deferred(
        jid: str, defer_reason: str, expected_attempt: int | None = None
    ) -> None:
        cached = jobs_map.get(jid) or {}
        if cached.get("deadline_probe_deferred_reason") == defer_reason:
            return
        with bridge_server.job_lock(state_dir, jid):
            cur = load_job_record(state_dir, jid)
            cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
            if expected_attempt is not None and cur_att != int(expected_attempt):
                jobs_map[jid] = cur
                return
            if str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                cur["deadline_probe_deferred_reason"] = defer_reason
                save_job_record(state_dir, cur)
            jobs_map[jid] = cur

    def _finalize_done_locked(jid: str, now_ts: float) -> dict[str, Any]:
        became_done = False
        with bridge_server.job_lock(state_dir, jid):
            cur = load_job_record(state_dir, jid)
            if read_verified_done(cur) is not None:
                cur["status"] = "done"
                cur.setdefault("finished_at", round(now_ts, 3))
                cur.pop("deadline_probe_deferred_reason", None)
                disp_at = float(cur.get("dispatched_at") or t_start)
                if cur.get("done_sec") is None:
                    cur["done_sec"] = round(max(0.0, now_ts - disp_at), 2)
                save_job_record(state_dir, cur)
                became_done = True
            jobs_map[jid] = cur
        if became_done:
            _notify_orca_terminal_safe(state_dir, jid, cfg)
        return cur

    while True:
        now = now_fn()
        pending_ids: list[str] = []
        pending_deadlines: dict[str, float | None] = {}
        completed_ids: list[str] = []
        ownerless_queued_ids: list[str] = []
        to_retry: list[dict[str, Any]] = []
        to_rescue_candidates: list[tuple[float, dict[str, Any]]] = []
        expired_to_probe: list[tuple[dict[str, Any], int]] = []
        expired_to_timeout: list[tuple[str, bool, int | None]] = []
        active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)

        for jid in job_ids:
            job = load_job_record(state_dir, jid)
            jobs_map[jid] = job
            status = str(job.get("status") or "").lower()
            if status == "done":
                if read_verified_done(job) is None:
                    became_failed = False
                    with bridge_server.job_lock(state_dir, jid):
                        cur = load_job_record(state_dir, jid)
                        if read_verified_done(cur) is None:
                            cur["status"] = "failed"
                            cur["error"] = (
                                "Job marked done but DONE.json is missing, invalid JSON, or mismatched job_id/attempt"
                            )
                            cur.setdefault("finished_at", round(now, 3))
                            save_job_record(state_dir, cur)
                            jobs_map[jid] = cur
                            became_failed = True
                    if became_failed:
                        _notify_orca_terminal_safe(state_dir, jid, cfg)
                completed_ids.append(jid)
                continue
            if status in TERMINAL_JOB_STATUSES:
                completed_ids.append(jid)
                continue

            verified_done = read_verified_done(job)
            if verified_done is not None:
                _finalize_done_locked(jid, now)
                completed_ids.append(jid)
                continue

            if status == "queued" and not _has_dispatcher_pid(job):
                ownerless_window = (
                    float(explicit_timeout_val)
                    if explicit_timeout_mode and explicit_timeout_val is not None
                    else float(_resolve_job_timeout_sec(job))
                )
                ownerless_deadline = t_start + max(0.0, ownerless_window)
                if now >= ownerless_deadline:
                    ownerless_queued_ids.append(jid)
                else:
                    pending_ids.append(jid)
                    pending_deadlines[jid] = ownerless_deadline
                continue

            if status == "queued" and not immediate_timeout:
                orphan_reason = _is_orphaned_queued_job(
                    job, now=now, pid_alive_fn=pid_alive_fn
                )
                if orphan_reason is not None:
                    closed_orphan = False
                    with bridge_server.job_lock(state_dir, jid):
                        cur = load_job_record(state_dir, jid)
                        now_lock = now_fn()
                        cur_st = str(cur.get("status") or "").lower()
                        if cur_st in TERMINAL_JOB_STATUSES:
                            jobs_map[jid] = cur
                            closed_orphan = True
                        elif read_verified_done(cur) is not None:
                            cur["status"] = "done"
                            cur.setdefault("finished_at", round(now_lock, 3))
                            save_job_record(state_dir, cur)
                            jobs_map[jid] = cur
                            closed_orphan = True
                        elif (
                            cur_st == "queued"
                            and _is_orphaned_queued_job(
                                cur, now=now_lock, pid_alive_fn=pid_alive_fn
                            )
                            is not None
                        ):
                            dpid = cur.get("dispatcher_pid")
                            cur["status"] = "failed"
                            cur["finished_at"] = round(now_lock, 3)
                            cur["error"] = (
                                f"Orphaned queued job: dispatcher process {dpid} is no longer running"
                            )
                            cur.pop("deadline_probe_deferred_reason", None)
                            save_job_record(state_dir, cur)
                            jobs_map[jid] = cur
                            closed_orphan = True
                        else:
                            jobs_map[jid] = cur
                            job = cur
                            status = cur_st
                    if closed_orphan:
                        _notify_orca_terminal_safe(state_dir, jid, cfg)
                        completed_ids.append(jid)
                        continue

            active_attempt = int(job.get("active_attempt", job.get("attempt", 1)) or 1)
            backend = str(job.get("backend") or "bridge").lower()
            calls_count = (
                count_bridge_calls(state_dir, jid, attempt=active_attempt)
                if backend == "bridge"
                else 0
            )
            if (
                backend == "bridge"
                and calls_count > int(job.get("baseline_calls", 0))
                and status != "running"
            ):
                with bridge_server.job_lock(state_dir, jid):
                    cur = load_job_record(state_dir, jid)
                    if str(cur.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                        cur["status"] = "running"
                        save_job_record(state_dir, cur)
                        jobs_map[jid] = cur
                        job = cur
                        status = "running"

            job_deadline, job_zero_timeout = _effective_job_deadline(job, jid)
            is_expired = job_zero_timeout or (
                job_deadline is not None and now >= job_deadline
            )

            if not is_expired:
                observer_elapsed_now = (
                    observe_window_mode
                    and observer_deadline is not None
                    and now >= observer_deadline
                )
                if not observer_elapsed_now and should_retry_zero_call(
                    job,
                    now=now,
                    watchdog_sec=watchdog_sec,
                    max_retries=retries,
                    calls_count=calls_count,
                    deadline_at=job_deadline,
                ):
                    to_retry.append(
                        {
                            **job,
                            "_retry_expected_attempt": active_attempt,
                            "_retry_max_retries": retries,
                            "_retry_deadline_at": job_deadline,
                            "_retry_preserve_deadline": explicit_timeout_mode,
                        }
                    )
                elif (
                    not observer_elapsed_now
                    and auto_rescue
                    and str(job.get("chat_url") or "").strip()
                    and active_cmds.get(jid, 0) == 0
                    and _is_rescue_eligible_status(job, state_dir)[0]
                ):
                    idle_age, _ = _job_idle_age_sec(job, state_dir, now=now)
                    last_check = float(job.get("last_rescue_check_at") or 0.0)
                    if (
                        idle_age is not None
                        and idle_age >= float(rescue_idle_sec)
                        and (last_check <= 0.0 or (now - last_check) >= rescue_cooldown)
                    ):
                        to_rescue_candidates.append((idle_age, job))
                pending_ids.append(jid)
                pending_deadlines[jid] = job_deadline
            elif job_zero_timeout:
                expired_to_timeout.append((jid, True, active_attempt))
                pending_ids.append(jid)
                pending_deadlines[jid] = None
            else:
                grace_reason = _check_job_active_grace_signal(
                    job,
                    state_dir,
                    now=now,
                    active_cmds=active_cmds,
                    rescue_idle_sec=rescue_idle_sec,
                    probe_fresh_sec=probe_fresh_sec,
                    mem_probe=mem_probes.get(jid),
                )
                if grace_reason is not None:
                    _record_grace_state(jid, grace_reason, now, expected_attempt=active_attempt)
                    pending_ids.append(jid)
                    pending_deadlines[jid] = None
                else:
                    can_probe = bool(
                        auto_rescue
                        and str(job.get("chat_url") or "").strip()
                        and _is_rescue_eligible_status(
                            job, state_dir, allow_dc_liveness_probe=True
                        )[0]
                    )
                    if can_probe:
                        expired_to_probe.append((job, active_attempt))
                    else:
                        expired_to_timeout.append((jid, False, active_attempt))
                    pending_ids.append(jid)
                    pending_deadlines[jid] = None

        if wait_any and completed_ids:
            break

        if to_retry and not immediate_timeout:
            retry_kw: dict[str, Any] = {
                "runner": runner,
                "sleep_fn": sleep_fn,
                "now_fn": now_fn,
                "retries": retries,
            }
            if cdp_runner_factory is not None:
                retry_kw["cdp_runner_factory"] = cdp_runner_factory
            retried = _call_with_supported_kwargs(
                dispatch_fn,
                to_retry,
                cfg,
                **retry_kw,
            )
            for updated in retried:
                jobs_map[updated["job_id"]] = updated

        if to_rescue_candidates and not immediate_timeout:
            to_rescue_candidates.sort(key=lambda pair: _rescue_priority_key(pair[0], pair[1]))
            eff_rescue = rescue_fn or rescue_jobs
            by_driver: dict[str, list[str]] = defaultdict(list)
            for _, cand_job in to_rescue_candidates:
                cand_driver = resolve_browser_driver(
                    cfg, driver_override=cand_job.get("browser_driver")
                )
                by_driver[cand_driver].append(cand_job["job_id"])
            for grp_driver, grp_ids in by_driver.items():
                try:
                    rescue_kw: dict[str, Any] = {
                        "job_ids": grp_ids,
                        "driver": grp_driver,
                        "idle_sec": rescue_idle_sec,
                        "max_nudges": rescue_max_nudges,
                        "stale_reap_sec": stale_reap_sec,
                        "allow_stale_reap": not explicit_timeout_mode,
                        "max_jobs": DEFAULT_WAIT_RESCUE_MAX_JOBS,
                        "lock_timeout_sec": DEFAULT_WAIT_RESCUE_LOCK_TIMEOUT_SEC,
                        "skip_on_lock_busy": True,
                        "runner": runner,
                        "sleep_fn": sleep_fn,
                        "now_fn": now_fn,
                    }
                    if cdp_runner_factory is not None:
                        rescue_kw["cdp_runner_factory"] = cdp_runner_factory
                    _call_with_supported_kwargs(eff_rescue, cfg, **rescue_kw)
                except Exception:
                    pass

        if expired_to_probe and not immediate_timeout:
            eff_rescue = rescue_fn or rescue_jobs
            probe_by_driver: dict[str, list[tuple[str, int]]] = defaultdict(list)
            for exp_job, exp_att in expired_to_probe:
                exp_driver = resolve_browser_driver(
                    cfg, driver_override=exp_job.get("browser_driver")
                )
                probe_by_driver[exp_driver].append((exp_job["job_id"], exp_att))
            for grp_driver, grp_pairs in probe_by_driver.items():
                grp_ids = [jid for jid, _ in grp_pairs]
                exp_att_map = {jid: att for jid, att in grp_pairs}
                probe_start_ts = round(now_fn(), 3)
                probe_res: dict[str, Any] | None = None
                probe_exc: Exception | None = None
                try:
                    probe_kw: dict[str, Any] = {
                        "job_ids": grp_ids,
                        "driver": grp_driver,
                        "idle_sec": rescue_idle_sec,
                        "max_nudges": 0,
                        "stale_reap_sec": stale_reap_sec,
                        "max_jobs": None,
                        "lock_timeout_sec": DEFAULT_WAIT_RESCUE_LOCK_TIMEOUT_SEC,
                        "skip_on_lock_busy": True,
                        "ignore_idle_threshold": True,
                        "deadline_probe": True,
                        "allow_stale_reap": False,
                        "expected_attempts": exp_att_map,
                        "runner": runner,
                        "sleep_fn": sleep_fn,
                        "now_fn": now_fn,
                    }
                    if cdp_runner_factory is not None:
                        probe_kw["cdp_runner_factory"] = cdp_runner_factory
                    raw_res = _call_with_supported_kwargs(eff_rescue, cfg, **probe_kw)
                    if isinstance(raw_res, dict):
                        probe_res = raw_res
                except Exception as exc:
                    probe_res = None
                    probe_exc = exc

                has_actions_list = isinstance(probe_res, dict) and isinstance(
                    probe_res.get("actions"), list
                )
                action_by_jid: dict[str, str] = {}
                if has_actions_list:
                    assert probe_res is not None
                    for item in probe_res["actions"]:
                        if isinstance(item, dict) and item.get("job_id"):
                            action_by_jid[str(item["job_id"])] = str(item.get("action") or "")

                active_cmds_after = read_active_commands_by_job(state_dir, now_fn=now_fn)
                for jid, exp_att in grp_pairs:
                    fresh = load_job_record(state_dir, jid)
                    jobs_map[jid] = fresh
                    now_after = now_fn()
                    fresh_status = str(fresh.get("status") or "").lower()
                    if read_verified_done(fresh) is not None:
                        if fresh_status != "done":
                            _finalize_done_locked(jid, now_after)
                        if jid in pending_ids:
                            pending_ids.remove(jid)
                        if jid not in completed_ids:
                            completed_ids.append(jid)
                        continue
                    if fresh_status in TERMINAL_JOB_STATUSES:
                        if jid in pending_ids:
                            pending_ids.remove(jid)
                        if jid not in completed_ids:
                            completed_ids.append(jid)
                        continue

                    fresh_att = int(fresh.get("active_attempt", fresh.get("attempt", 1)) or 1)
                    if fresh_att != exp_att:
                        mem_probes.pop(jid, None)
                        continue

                    act = action_by_jid.get(jid)
                    if act == "skipped_attempt_changed":
                        mem_probes.pop(jid, None)
                        continue
                    if act in ("still_generating", "approved"):
                        mem_probes[jid] = (round(now_after, 3), act, exp_att)
                        _record_grace_state(
                            jid,
                            "still_generating" if act == "still_generating" else "approved_dialog",
                            now_after,
                            expected_attempt=exp_att,
                        )
                        continue
                    if act == "skipped_active_commands":
                        _record_grace_state(
                            jid, "active_commands", now_after, expected_attempt=exp_att
                        )
                        continue
                    if act in ("skipped_ui_busy", "skipped_login_active"):
                        _record_probe_deferred(jid, act, expected_attempt=exp_att)
                        continue
                    if act == "skipped_not_idle":
                        post_call_age, _ = _job_recent_bridge_call_age_sec(
                            fresh, state_dir, now=now_after
                        )
                        if post_call_age is not None and post_call_age < float(rescue_idle_sec):
                            _record_grace_state(
                                jid, "recent_bridge_call", now_after, expected_attempt=exp_att
                            )
                        else:
                            _record_probe_deferred(jid, "probe_skipped_not_idle", expected_attempt=exp_att)
                        continue

                    if act is not None:
                        mem_probes.pop(jid, None)

                    # Re-verify pure-fs activity before deferring or sealing timeout.
                    post_reason: str | None = None
                    if active_cmds_after.get(jid, 0) > 0:
                        post_reason = "active_commands"
                    else:
                        post_call_age, _ = _job_recent_bridge_call_age_sec(
                            fresh, state_dir, now=now_after
                        )
                        if post_call_age is not None and post_call_age < float(rescue_idle_sec):
                            post_reason = "recent_bridge_call"
                        elif act is None:
                            raw_chk = fresh.get("last_rescue_check_at")
                            if (
                                isinstance(raw_chk, (int, float))
                                and not isinstance(raw_chk, bool)
                                and float(raw_chk) >= probe_start_ts
                            ):
                                post_reason = _check_job_active_grace_signal(
                                    fresh,
                                    state_dir,
                                    now=now_after,
                                    active_cmds=active_cmds_after,
                                    rescue_idle_sec=rescue_idle_sec,
                                    probe_fresh_sec=probe_fresh_sec,
                                    mem_probe=None,
                                )
                                if post_reason is None:
                                    expired_to_timeout.append((jid, False, exp_att))
                                    continue
                    if post_reason is not None:
                        _record_grace_state(jid, post_reason, now_after, expected_attempt=exp_att)
                        continue

                    if act is None and (
                        has_actions_list or isinstance(probe_exc, TimeoutError)
                    ):
                        # B1: Probe skipped/unexecuted (e.g. lock-busy early break omitted this job
                        # from `actions`) -> defer cleanly to next poll, NEVER seal `timeout`!
                        defer_tag = (
                            "skipped_ui_busy"
                            if (
                                isinstance(probe_exc, TimeoutError)
                                or (
                                    isinstance(probe_res, dict)
                                    and int(probe_res.get("skipped_ui_busy", 0) or 0) > 0
                                )
                            )
                            else "probe_unexecuted"
                        )
                        _record_probe_deferred(jid, defer_tag, expected_attempt=exp_att)
                        continue

                    expired_to_timeout.append((jid, False, exp_att))

        if expired_to_timeout:
            for jid, is_zero, exp_att in expired_to_timeout:
                became_terminal = False
                with bridge_server.job_lock(state_dir, jid):
                    cur = load_job_record(state_dir, jid)
                    now_lock = now_fn()
                    cur_status = str(cur.get("status") or "").lower()
                    if cur_status in TERMINAL_JOB_STATUSES:
                        jobs_map[jid] = cur
                        if jid in pending_ids:
                            pending_ids.remove(jid)
                        if jid not in completed_ids:
                            completed_ids.append(jid)
                        continue
                    if read_verified_done(cur) is not None:
                        cur["status"] = "done"
                        cur["finished_at"] = round(now_lock, 3)
                        cur.pop("deadline_probe_deferred_reason", None)
                        disp_at = float(cur.get("dispatched_at") or t_start)
                        cur["done_sec"] = round(max(0.0, now_lock - disp_at), 2)
                        save_job_record(state_dir, cur)
                        jobs_map[jid] = cur
                        became_terminal = True
                        if jid in pending_ids:
                            pending_ids.remove(jid)
                        if jid not in completed_ids:
                            completed_ids.append(jid)
                    elif not is_zero:
                        cur_att = int(cur.get("active_attempt", cur.get("attempt", 1)) or 1)
                        if exp_att is not None and cur_att != int(exp_att):
                            jobs_map[jid] = cur
                            continue
                        cur_deadline, cur_zero = _effective_job_deadline(cur, jid)
                        if not cur_zero and (
                            cur_deadline is None or now_lock < float(cur_deadline)
                        ):
                            jobs_map[jid] = cur
                            continue
                        lock_active_cmds = read_active_commands_by_job(state_dir, now_fn=now_fn)
                        lock_call_age, _ = _job_recent_bridge_call_age_sec(
                            cur, state_dir, now=now_lock
                        )
                        if lock_active_cmds.get(jid, 0) > 0:
                            cur.setdefault("grace_started_at", round(now_lock, 3))
                            cur["grace_reason"] = "active_commands"
                            cur.pop("deadline_probe_deferred_reason", None)
                            save_job_record(state_dir, cur)
                            jobs_map[jid] = cur
                            continue
                        if lock_call_age is not None and lock_call_age < float(rescue_idle_sec):
                            cur.setdefault("grace_started_at", round(now_lock, 3))
                            cur["grace_reason"] = "recent_bridge_call"
                            cur.pop("deadline_probe_deferred_reason", None)
                            save_job_record(state_dir, cur)
                            jobs_map[jid] = cur
                            continue
                        cur["status"] = "timeout"
                        cur["finished_at"] = round(now_lock, 3)
                        cur.pop("deadline_probe_deferred_reason", None)
                        save_job_record(state_dir, cur)
                        jobs_map[jid] = cur
                        became_terminal = True
                    else:
                        cur["status"] = "timeout"
                        cur["finished_at"] = round(now_lock, 3)
                        cur.pop("deadline_probe_deferred_reason", None)
                        save_job_record(state_dir, cur)
                        jobs_map[jid] = cur
                        became_terminal = True
                if became_terminal:
                    _notify_orca_terminal_safe(state_dir, jid, cfg)
                if jid in pending_ids:
                    pending_ids.remove(jid)
                if jid not in completed_ids:
                    completed_ids.append(jid)

        if wait_any and completed_ids:
            break

        if not pending_ids:
            break

        now_end = now_fn()
        if observe_window_mode and observer_deadline is not None and now_end >= observer_deadline:
            wait_window_elapsed = True
            break

        positive_rem = [
            float(d) - now_end
            for jid in pending_ids
            for d in (pending_deadlines.get(jid),)
            if d is not None and float(d) > now_end
        ]
        if observe_window_mode and observer_deadline is not None and observer_deadline > now_end:
            positive_rem.append(observer_deadline - now_end)
        if positive_rem:
            sleep_dur = min(max(0.01, float(poll_sec)), max(0.01, min(positive_rem)))
        else:
            sleep_dur = max(0.01, float(poll_sec))
        sleep_fn(sleep_dur)

    ordered_jobs = [load_job_record(state_dir, jid) for jid in job_ids]
    done_count = sum(
        1 for j in ordered_jobs if j.get("status") == "done" and read_verified_done(j) is not None
    )
    failed_count = sum(
        1
        for j in ordered_jobs
        if j.get("status") == "failed"
        or (j.get("status") == "done" and read_verified_done(j) is None)
    )
    timeout_count = sum(1 for j in ordered_jobs if j.get("status") == "timeout")
    uncertain_count = sum(1 for j in ordered_jobs if bool(j.get("send_uncertain")))
    terminal_ids = [
        j["job_id"]
        for j in ordered_jobs
        if str(j.get("status") or "").lower() in TERMINAL_JOB_STATUSES
    ]
    ownerless_queued_set = set(ownerless_queued_ids)
    final_ownerless_ids = [
        j["job_id"]
        for j in ordered_jobs
        if j["job_id"] in ownerless_queued_set
        and str(j.get("status") or "").lower() == "queued"
        and not _has_dispatcher_pid(j)
    ]
    final_ownerless_set = set(final_ownerless_ids)
    job_summaries = []
    for j in ordered_jobs:
        summary_item = _summarize_job(j, state_dir, now_fn=now_fn)
        if summary_item["job_id"] in final_ownerless_set and summary_item.get("status") == "queued":
            summary_item["wait_diagnostic"] = "unverified_ownerless_queued"
        job_summaries.append(summary_item)

    still_active_ids = [
        s["job_id"]
        for s in job_summaries
        if str(s.get("status") or "").lower() not in TERMINAL_JOB_STATUSES
    ]

    overall_ok = (done_count >= 1) if wait_any else (done_count == len(ordered_jobs))
    result_payload: dict[str, Any] = {
        "ok": overall_ok,
        "total": len(ordered_jobs),
        "done_count": done_count,
        "failed_count": failed_count,
        "timeout_count": timeout_count,
        "uncertain_count": uncertain_count,
        "wall_sec": round(max(0.0, now_fn() - t_start), 2),
        "jobs": job_summaries,
    }
    if wait_window_elapsed and still_active_ids:
        result_payload["wait_window_elapsed"] = True
        result_payload["still_active_count"] = len(still_active_ids)
        result_payload["still_active_ids"] = still_active_ids
    if final_ownerless_ids:
        result_payload["unverified_ownerless_queued_count"] = len(final_ownerless_ids)
        result_payload["unverified_ownerless_queued_ids"] = final_ownerless_ids
        result_payload["diagnostic"] = (
            "unverified_ownerless_queued: legacy queued job(s) without dispatcher_pid "
            "remained queued through the wait window; on-disk status left untouched."
        )
    if wait_any:
        result_payload["wait_any"] = True
        result_payload["completed_ids"] = terminal_ids
    return result_payload


def _summarize_notify_state(
    job: Mapping[str, Any], state_dir: Path | str
) -> dict[str, Any]:
    """Read-only notification runtime state surfaced by status --json."""
    no = job.get("notify_orca")
    source: Mapping[str, Any] = no if isinstance(no, Mapping) else job
    batch_id = str(job.get("notify_batch_id") or "").strip()
    if batch_id:
        try:
            batch_path = bridge_server.batch_file_path(state_dir, batch_id)
            if batch_path.is_file():
                brec = json.loads(batch_path.read_text(encoding="utf-8"))
                if isinstance(brec, Mapping):
                    source = brec
        except Exception:
            pass
    out: dict[str, Any] = {
        "configured": bool(batch_id or isinstance(no, Mapping)),
        "delivery_unknown": bool(source.get("delivery_unknown")),
        "pending_enqueue": bool(
            source.get("pending_enqueue")
            or source.get("notify_pending_enqueue")
            or job.get("notify_pending_enqueue")
        ),
    }
    for key in ("sent_at", "message_id", "last_error", "next_attempt_at", "retry_count"):
        value = source.get(key)
        if value is not None:
            out[key] = value
    if batch_id:
        out["batch_id"] = batch_id
    return out


def _summarize_job(
    job: dict[str, Any],
    state_dir: Path | str,
    *,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    jid = job["job_id"]
    done_file = done_file_for_job(job)
    summary_file = summary_file_for_job(job)
    done_on_disk = done_file.is_file()
    verified_done_obj = read_verified_done(job)
    verified = verified_done_obj is not None
    status = str(job.get("status") or "unknown")
    error_msg = job.get("error")
    done_valid: bool | None = True if verified else None
    output_cleaned = False

    if status in POLLABLE_JOB_STATUSES and verified:
        status = "done"
        done_valid = True
    elif status == "done":
        if verified:
            done_valid = True
            output_cleaned = False
        elif not done_on_disk:
            # Terminal `done` jobs stay `status: "done"` when their external output dir was cleaned later.
            done_valid = None
            output_cleaned = True
        else:
            # Existing DONE.json on disk failed JSON/job_id/attempt verification -> MUST report failed!
            status = "failed"
            done_valid = False
            output_cleaned = False
            if not error_msg:
                error_msg = (
                    "DONE.json exists on disk but is invalid JSON or mismatched job_id/attempt"
                )
    elif done_on_disk and not verified:
        done_valid = False

    now = now_fn()
    dispatched_at = job.get("dispatched_at")
    finished_at = job.get("finished_at")
    elapsed_sec = None
    if isinstance(dispatched_at, (int, float)) and dispatched_at > 0:
        end_t = float(finished_at) if isinstance(finished_at, (int, float)) else now
        elapsed_sec = round(max(0.0, end_t - float(dispatched_at)), 2)

    last_call = read_last_bridge_call(state_dir, jid)
    last_call_epoch = (
        float(last_call["epoch"])
        if last_call and isinstance(last_call.get("epoch"), (int, float))
        else None
    )
    last_call_age_sec = (
        round(max(0.0, now - last_call_epoch), 1) if last_call_epoch is not None else None
    )
    last_tool = str(last_call["tool"]) if last_call and last_call.get("tool") else None
    active_cmds_count = int(read_active_commands_by_job(state_dir, now_fn=now_fn).get(jid, 0))
    eff_timeout = _resolve_job_timeout_sec(job)
    timeout_display: int | float = (
        int(eff_timeout) if float(eff_timeout).is_integer() else eff_timeout
    )

    summary: dict[str, Any] = {
        "job_id": jid,
        "status": status,
        "send_uncertain": bool(job.get("send_uncertain", False)),
        "notify": _summarize_notify_state(job, state_dir),
        "mode": job.get("mode"),
        "model": job.get("model"),
        "backend": job.get("backend"),
        "browser_driver": job.get("browser_driver") or DEFAULT_DRIVER,
        "readonly": bool(job.get("readonly", False)),
        "allow_git_push": bool(job.get("allow_git_push", False)),
        "account": job.get("account"),
        "root_dir": job.get("root_dir"),
        "output_dir": job.get("output_dir"),
        "done_file": str(done_file),
        "done_exists": verified,
        "done_valid": done_valid,
        "output_cleaned": output_cleaned,
        "summary_file": str(summary_file),
        "chat_url": job.get("chat_url"),
        "attempt": int(job.get("active_attempt", job.get("attempt", 0)) or 0),
        "attempts": int(job.get("attempts", 0)),
        "calls_count": count_bridge_calls(state_dir, jid),
        "last_call_epoch": last_call_epoch,
        "last_call_age_sec": last_call_age_sec,
        "last_tool": last_tool,
        "active_cmds_count": active_cmds_count,
        "done_sec": job.get("done_sec"),
        "elapsed_sec": elapsed_sec,
        "timeout_sec": timeout_display,
        "auto_approvals": int(job.get("auto_approvals", 0) or 0),
        "rescue_nudges": int(job.get("rescue_nudges", 0) or 0),
    }
    if error_msg:
        summary["error"] = error_msg
    if job.get("last_rescue_reason"):
        summary["last_rescue_reason"] = job.get("last_rescue_reason")
    if job.get("grace_started_at") is not None:
        summary["grace_started_at"] = job.get("grace_started_at")
    if job.get("grace_reason"):
        summary["grace_reason"] = job.get("grace_reason")
    if job.get("deadline_probe_deferred_reason"):
        summary["deadline_probe_deferred_reason"] = job.get("deadline_probe_deferred_reason")
    if "git_dirty" in job and isinstance(job["git_dirty"], bool):
        summary["git_dirty"] = job["git_dirty"]
        if isinstance(job.get("git_dirty_files"), list):
            summary["git_dirty_files"] = list(job["git_dirty_files"])
    elif isinstance(verified_done_obj, dict) and isinstance(verified_done_obj.get("git_dirty"), bool):
        summary["git_dirty"] = verified_done_obj["git_dirty"]
        if isinstance(verified_done_obj.get("git_dirty_files"), list):
            summary["git_dirty_files"] = list(verified_done_obj["git_dirty_files"])
    if "verify_clean" in job and isinstance(job["verify_clean"], bool):
        summary["verify_clean"] = job["verify_clean"]
        if isinstance(job.get("newly_dirty_files"), list):
            summary["newly_dirty_files"] = list(job["newly_dirty_files"])
    elif isinstance(verified_done_obj, dict) and isinstance(verified_done_obj.get("verify_clean"), bool):
        summary["verify_clean"] = verified_done_obj["verify_clean"]
        if isinstance(verified_done_obj.get("newly_dirty_files"), list):
            summary["newly_dirty_files"] = list(verified_done_obj["newly_dirty_files"])
    return summary


def prepare_job_record(
    spec: dict[str, Any],
    cfg: dict[str, Any],
    *,
    default_model: str | None = None,
    default_backend: str | None = None,
    cli_driver_override: str | None = None,
    default_timeout_sec: float | None = None,
    notify_orca: dict[str, Any] | None = None,
    notify_batch_id: str | None = None,
) -> dict[str, Any]:
    """Validate and exclusively create a job record in <state_dir>/jobs/<job_id>.json."""
    state_dir = Path(cfg["state_dir"])
    mode = str(spec.get("mode") or "coding").strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}; expected one of {VALID_MODES}")

    model = str(
        spec.get("model") or default_model or cfg.get("default_model") or "neon"
    ).strip().lower()
    if model not in VALID_MODELS:
        raise ValueError(f"Invalid model {model!r}; expected one of {VALID_MODELS}")

    backend = str(
        spec.get("backend") or default_backend or cfg.get("default_backend") or "bridge"
    ).strip().lower()
    if backend not in VALID_BACKENDS:
        raise ValueError(f"Invalid backend {backend!r}; expected one of {VALID_BACKENDS}")

    job_id = bridge_server.validate_job_id(spec.get("job_id") or generate_job_id(mode))

    if spec.get("task") and spec.get("task_file"):
        raise ValueError(f"Job {job_id}: specify only one of 'task' or 'task_file'")
    if spec.get("task_file"):
        task_path = Path(str(spec["task_file"])).expanduser()
        task_prompt = task_path.read_text(encoding="utf-8")
    else:
        task_prompt = str(spec.get("task") or spec.get("task_prompt") or "")
    if not task_prompt.strip():
        raise ValueError(f"Job {job_id}: task prompt is required")

    if "readonly" in spec and spec["readonly"] is not None:
        if not isinstance(spec["readonly"], bool):
            raise ValueError(
                f"Job {job_id}: readonly must be a boolean (got {spec['readonly']!r})"
            )
        readonly = spec["readonly"]
    else:
        readonly = mode == "review"

    raw_allow_push = spec.get("allow_git_push")
    if raw_allow_push is None:
        allow_git_push = mode == "coding" and not readonly
    else:
        if not isinstance(raw_allow_push, bool):
            raise ValueError(
                f"Job {job_id}: allow_git_push must be a boolean (got {raw_allow_push!r})"
            )
        if raw_allow_push and (readonly or mode == "verify"):
            raise ValueError(
                f"Job {job_id}: allow_git_push=true is forbidden when readonly=true or mode='verify'"
            )
        allow_git_push = raw_allow_push

    worktree_raw = spec.get("worktree") or spec.get("root_dir")
    if worktree_raw:
        root_dir = Path(str(worktree_raw)).expanduser().resolve()
        if not root_dir.is_dir():
            if mode == "content":
                root_dir.mkdir(parents=True, exist_ok=True)
            else:
                raise FileNotFoundError(
                    f"Job {job_id}: worktree directory does not exist: {root_dir}"
                )
    elif mode == "content":
        root_dir = (state_dir / "workspaces" / job_id).resolve()
        root_dir.mkdir(parents=True, exist_ok=True)
    else:
        raise ValueError(f"Job {job_id}: --worktree is required for mode={mode!r}")

    out_raw = spec.get("output_dir")
    output_dir = (
        Path(str(out_raw)).expanduser().resolve()
        if out_raw
        else (state_dir / "outputs" / job_id).resolve()
    )

    # Validate external output boundary BEFORE creating output_dir (readonly & verify modes).
    if readonly or mode == "verify":
        bridge_server.validate_readonly_output_dir(root_dir, output_dir)

    # Refuse to dispatch into an output directory that already contains DONE.json.
    done_file = output_dir / "DONE.json"
    if done_file.exists():
        raise FileExistsError(
            f"Job {job_id}: target DONE.json already exists at {done_file}; "
            "use a fresh --output-dir"
        )

    # Validate account against configured enabled accounts (single on-disk load counting).
    acc_raw = spec.get("account", "auto")
    accounts = bridge_server.account_indices(cfg)
    if acc_raw is None or str(acc_raw).strip().lower() == "auto":
        account = select_account(state_dir, accounts, model=model)
    else:
        if isinstance(acc_raw, bool):
            raise ValueError(f"Job {job_id}: invalid account {acc_raw!r}")
        account = int(acc_raw)
        if account not in accounts:
            raise ValueError(
                f"Job {job_id}: account {account} is not configured or is disabled "
                f"(enabled accounts: {accounts})"
            )

    # Validate native multimodal attachments (supports `attachments` or alias `files`).
    raw_attachments = spec.get("attachments")
    if raw_attachments is None:
        raw_attachments = spec.get("files")
    attachments: list[str] = []
    if raw_attachments is not None:
        if isinstance(raw_attachments, str):
            raw_list = [raw_attachments]
        elif isinstance(raw_attachments, list):
            raw_list = list(raw_attachments)
        else:
            raise ValueError(f"Job {job_id}: attachments/files must be a list of file paths")
        for item in raw_list:
            p = validate_attachment_file(item, job_id=job_id)
            attachments.append(str(p))

    def _parse_spec_driver(field_name: str, raw_val: Any) -> str | None:
        if raw_val is None:
            return None
        if isinstance(raw_val, bool) or not isinstance(raw_val, str):
            raise ValueError(
                f"Job {job_id}: invalid {field_name} {raw_val!r}; expected one of {VALID_DRIVERS}"
            )
        norm = raw_val.strip().lower()
        if not norm:
            return None
        if norm not in VALID_DRIVERS:
            raise ValueError(
                f"Job {job_id}: invalid {field_name} {raw_val!r}; expected one of {VALID_DRIVERS}"
            )
        return norm

    spec_bd = _parse_spec_driver("browser_driver", spec.get("browser_driver"))
    spec_dr = _parse_spec_driver("driver", spec.get("driver"))
    if spec_bd is not None and spec_dr is not None and spec_bd != spec_dr:
        raise ValueError(
            f"Job {job_id}: conflicting 'driver' ({spec_dr!r}) and 'browser_driver' ({spec_bd!r})"
        )
    item_driver = spec_bd if spec_bd is not None else spec_dr
    cli_driver_norm = _parse_spec_driver("--driver", cli_driver_override)
    if item_driver is not None and cli_driver_norm is not None and item_driver != cli_driver_norm:
        raise ValueError(
            f"Job {job_id}: manifest driver {item_driver!r} conflicts with CLI --driver {cli_driver_norm!r}"
        )
    browser_driver = resolve_browser_driver(
        cfg, driver_override=item_driver if item_driver is not None else cli_driver_norm
    )

    spec_timeout = _parse_timeout_sec(
        spec.get("timeout_sec"), field_name="timeout_sec", job_id=job_id
    )
    fallback_timeout = _parse_timeout_sec(
        default_timeout_sec, field_name="default_timeout_sec", job_id=job_id
    )
    if spec_timeout is not None:
        timeout_sec_val: int | float = spec_timeout
    elif fallback_timeout is not None:
        timeout_sec_val = fallback_timeout
    else:
        timeout_sec_val = resolve_default_timeout_sec(model, mode)

    record: dict[str, Any] = {
        "job_id": job_id,
        "mode": mode,
        "model": model,
        "backend": backend,
        "browser_driver": browser_driver,
        "readonly": readonly,
        "allow_git_push": allow_git_push,
        "allow_commands": bool(spec.get("allow_commands", True)),
        "account": account,
        "root_dir": str(root_dir),
        "output_dir": str(output_dir),
        "done_file": str(done_file),
        "summary_file": str(output_dir / "SUMMARY.md"),
        "task_prompt": task_prompt,
        "attachments": attachments,
        "timeout_sec": timeout_sec_val,
        "dispatcher_pid": os.getpid(),
        "status": "queued",
        "created_at": round(time.time(), 3),
        "attempt": 0,
        "active_attempt": 0,
        "attempts": 0,
    }
    eff_batch_id = notify_batch_id if notify_batch_id is not None else spec.get("notify_batch_id")
    eff_notify_orca = notify_orca if notify_orca is not None else spec.get("notify_orca")
    if eff_batch_id:
        record["notify_batch_id"] = bridge_server.validate_batch_id(str(eff_batch_id))
    elif orca_notifications.has_notify_target(eff_notify_orca):
        parsed_notify = orca_notifications.parse_target(
            eff_notify_orca, session_normalizer=bridge_server.normalize_orca_session_id
        )
        notify_record: dict[str, Any] = {
            "session_id": parsed_notify.get("session_id"),
            "orca_cli": eff_notify_orca.get("orca_cli"),
            "sent_at": None,
            "notification_version": 2,
        }
        norm_bot = orca_notifications.normalize_bot(eff_notify_orca.get("bot"))
        norm_item = orca_notifications.normalize_item(eff_notify_orca.get("item"))
        if norm_bot is not None:
            notify_record["bot"] = norm_bot
        if norm_item is not None:
            notify_record["item"] = norm_item
        record["notify_orca"] = notify_record
    if mode == "verify" and root_dir.is_dir():
        base_snap = bridge_server.inspect_git_worktree_dirty_full(
            root_dir, secret_path=str(cfg.get("secret_path") or "")
        )
        if base_snap is not None:
            record["baseline_dirty_files"] = base_snap[0]
            record["baseline_dirty_fingerprints"] = base_snap[1]
            head_sha = bridge_server.inspect_git_worktree_head_sha(root_dir)
            if head_sha is not None:
                record["baseline_head_sha"] = head_sha
    owner_marker = claim_output_dir_exclusive(output_dir, job_id)
    try:
        bridge_server.create_job_record_exclusive(state_dir, record)
    except Exception:
        try:
            owner_marker.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return record


def _check_http_healthz(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    url = f"http://{host}:{port}/healthz"
    t0 = time.time()
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            ok = resp.status == 200 and bool(body.get("ok"))
            return {
                "ok": ok,
                "url": url,
                "status_code": resp.status,
                "latency_ms": int((time.time() - t0) * 1000),
                "details": body,
            }
    except Exception as exc:
        return {
            "ok": False,
            "url": url,
            "error": str(exc),
            "latency_ms": int((time.time() - t0) * 1000),
        }


def _check_public_mcp_ping(public_url: str, timeout: float = 10.0) -> dict[str, Any]:
    """Probe public MCP URL with an authenticated JSON-RPC ping POST (redacts path)."""
    if not public_url:
        return {"ok": False, "configured": False, "error": "public_url is not configured"}
    parsed = urlparse(public_url)
    redacted = f"{parsed.scheme}://{parsed.netloc}/mcp/[redacted]" if parsed.netloc else "<invalid>"
    t0 = time.time()
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "doctor-ping", "method": "ping"},
        ensure_ascii=False,
    ).encode("utf-8")
    try:
        req = urllib.request.Request(
            public_url,
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            rpc_ok = (
                resp.status == 200
                and isinstance(data, dict)
                and data.get("jsonrpc") == "2.0"
                and data.get("id") == "doctor-ping"
                and "result" in data
                and "error" not in data
            )
            return {
                "ok": rpc_ok,
                "configured": True,
                "endpoint": redacted,
                "method": "POST ping",
                "status_code": resp.status,
                "latency_ms": int((time.time() - t0) * 1000),
            }
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "configured": True,
            "endpoint": redacted,
            "method": "POST ping",
            "status_code": exc.code,
            "error": f"HTTP {exc.code}",
            "latency_ms": int((time.time() - t0) * 1000),
        }
    except Exception as exc:
        return {
            "ok": False,
            "configured": True,
            "endpoint": redacted,
            "method": "POST ping",
            "error": str(exc),
            "latency_ms": int((time.time() - t0) * 1000),
        }


def _check_orca(runner: OrcaRunner = run_orca) -> dict[str, Any]:
    t0 = time.time()
    try:
        res = runner(["tab", "list", "--json"], timeout=15)
        result_obj = res.get("result")
        tabs = (
            result_obj.get("tabs", [])
            if isinstance(result_obj, dict)
            else (result_obj if isinstance(result_obj, list) else [])
        )
        return {
            "ok": True,
            "open_tabs": len(tabs),
            "latency_ms": int((time.time() - t0) * 1000),
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc),
            "latency_ms": int((time.time() - t0) * 1000),
        }


def _filter_dc_process_records(
    records: list[dict[str, Any]], *, self_pid: int, probe_pid: int | None = None
) -> list[int]:
    """Filter candidate process records to exclude current process and probe shells."""
    excluded_pids = {int(self_pid)}
    if probe_pid is not None:
        excluded_pids.add(int(probe_pid))
    matched: list[int] = []
    for item in records:
        if not isinstance(item, dict) or "pid" not in item:
            continue
        pid = int(item["pid"])
        if pid in excluded_pids:
            continue
        cmdline = str(item.get("cmdline") or "")
        low = cmdline.lower()
        # Exclude any Win32_Process/Get-CimInstance/pgrep probe command line.
        if "win32_process" in low or "get-ciminstance" in low or "pgrep" in low:
            continue
        if "desktop-commander" in low or "dc-remote" in low:
            matched.append(pid)
    return matched


def _check_dc_remote_process() -> dict[str, Any]:
    """Detect Desktop Commander Remote process while excluding current & probe processes."""
    self_pid = os.getpid()
    try:
        if os.name == "nt":
            ps_cmd = (
                "Get-CimInstance Win32_Process | "
                "Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match 'desktop-commander|dc-remote' "
                "-and $_.CommandLine -notmatch 'Win32_Process|Get-CimInstance' } | "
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
                return {"running": False, "pids": []}
            parsed = json.loads(raw)
            items = parsed if isinstance(parsed, list) else [parsed]
            pids = _filter_dc_process_records(items, self_pid=self_pid)
            return {"running": bool(pids), "pids": pids}

        proc = subprocess.run(
            ["ps", "-eo", "pid=,args="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        records: list[dict[str, Any]] = []
        for line in (proc.stdout or "").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                records.append({"pid": int(parts[0]), "cmdline": parts[1]})
        pids = _filter_dc_process_records(records, self_pid=self_pid)
        return {"running": bool(pids), "pids": pids}
    except Exception as exc:
        return {"running": False, "pids": [], "error": str(exc)}


GEMINI_LOGIN_DOM_EXPR = (
    "(() => {"
    " const href = String(location.href || '');"
    " const readyState = String(document.readyState || '');"
    " const title = String(document.title || '');"
    " const isVis = (el) => {"
    "   if (!el) return false;"
    "   const cs = window.getComputedStyle ? window.getComputedStyle(el) : null;"
    "   if (cs && (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity || '1') <= 0)) return false;"
    "   const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 0, height: 0};"
    "   return r.width > 0 && r.height > 0;"
    " };"
    " const hasSignInLink = Boolean("
    "   [...document.querySelectorAll('a[href*=\"accounts.google.com/ServiceLogin\"], a[href*=\"accounts.google.com/v3/signin\"], a[href*=\"accounts.google.com/AccountChooser\"]')].some(isVis)"
    "   || [...document.querySelectorAll('a, button')].some(el => {"
    "     if (!isVis(el)) return false;"
    "     const t = (el.innerText || el.textContent || el.getAttribute('aria-label') || '').trim();"
    "     return /^(登录|Sign in|Log in)$/i.test(t);"
    "   })"
    " );"
    " const hasAccountMenu = Boolean("
    "   [...document.querySelectorAll('a[aria-label*=\"Google 账号\"], button[aria-label*=\"Google 账号\"], a[aria-label*=\"Google 账户\"], button[aria-label*=\"Google 账户\"], a[aria-label*=\"Google Account\"], button[aria-label*=\"Google Account\"], a[href*=\"accounts.google.com/SignOutOptions\"]')].some(isVis)"
    " );"
    " const hasPrompt = Boolean("
    "   document.querySelector('rich-textarea [contenteditable=\"true\"], [role=\"textbox\"][contenteditable=\"true\"], textarea[aria-label*=\"Gemini\"]')"
    " );"
    " const hasTaskBtn = [...document.querySelectorAll('button')].some("
    "   b => isVis(b) && /^(任务|Tasks?)$/i.test((b.innerText || b.getAttribute('aria-label') || '').trim())"
    " );"
    " return JSON.stringify({href, readyState, title, hasSignInLink, hasAccountMenu, hasPrompt, hasTaskBtn});"
    "})()"
)


def classify_gemini_login_state(
    url: str,
    dom_info: dict[str, Any] | None = None,
    snapshot_text: str = "",
) -> tuple[bool, str]:
    """Classify whether a Gemini tab is genuinely logged in vs logged-out/ambiguous.

    Fail-closed rules:
      - Signed-out Gemini pages can still render both prompt textbox and `任务`/Tasks button,
        so prompt/task presence alone NEVER proves login.
      - Any sign-in button/link or accounts.google.com URL ALWAYS fails closed (`login_required`),
        even if other controls are also present.
      - `logged_in` requires BOTH zero sign-in conflict AND positive authenticated account evidence
        (Google account button/avatar/SignOutOptions).
    """
    raw_url = str(url or (dom_info or {}).get("href") or "").strip()
    if not raw_url or raw_url == "about:blank":
        return False, "loading"
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    path_low = (parsed.path or "").lower()
    if (
        GOOGLE_LOGIN_HOST_RE.search(host)
        or "/servicelogin" in path_low
        or "/v3/signin" in path_low
        or "/accountchooser" in path_low
    ):
        return False, "login_required"
    if host != "gemini.google.com":
        return False, "not_on_gemini"

    info = dom_info if isinstance(dom_info, dict) else {}
    ready_state = str(info.get("readyState") or "").lower()
    ready = ready_state in ("interactive", "complete") or bool(snapshot_text.strip())
    has_signin = bool(info.get("hasSignInLink")) or bool(find_ref(snapshot_text, SIGN_IN_BUTTON_RE))
    has_acct = bool(info.get("hasAccountMenu")) or bool(find_ref(snapshot_text, SIGNED_IN_ACCOUNT_RE))

    if has_signin:
        return False, "login_required"
    if ready and has_acct:
        return True, "logged_in"
    return False, "loading"


def _probe_page_login_state(
    runner: OrcaRunner,
    page_id: str,
    *,
    raise_on_error: bool = False,
) -> tuple[bool, str, str]:
    """Evaluate URL, DOM markers, and interactive snapshot on `page_id` to classify login state."""
    dom_info: dict[str, Any] = {}
    eval_exc: Exception | None = None
    if raise_on_error:
        try:
            res = runner(["eval", "--page", page_id, "--expression", GEMINI_LOGIN_DOM_EXPR, "--json"])
            inner = res.get("result") if isinstance(res, dict) else None
            raw_dom = inner.get("result") if isinstance(inner, dict) else None
        except Exception as exc:
            raw_dom = None
            eval_exc = exc
    else:
        raw_dom = _eval_raw_or_none(runner, page_id, GEMINI_LOGIN_DOM_EXPR)

    if isinstance(raw_dom, dict):
        dom_info = raw_dom
    elif isinstance(raw_dom, str) and raw_dom.strip().startswith("{"):
        try:
            parsed = json.loads(raw_dom)
            if isinstance(parsed, dict):
                dom_info = parsed
        except ValueError:
            dom_info = {}

    url = str(dom_info.get("href") or "").strip()
    if not url:
        if raise_on_error:
            if eval_exc is not None:
                raise eval_exc
            href_res = runner(["eval", "--page", page_id, "--expression", "location.href", "--json"])
            href_inner = href_res.get("result") if isinstance(href_res, dict) else None
            url = str((href_inner or {}).get("result") or "").strip()
        else:
            url = str(_eval_string_or_none(runner, page_id, "location.href") or "").strip()

    if url:
        logged_fast, state_fast = classify_gemini_login_state(url, dom_info, "")
        if state_fast in ("login_required", "not_on_gemini") or logged_fast:
            return logged_fast, state_fast, url

    snap = ""
    try:
        snap = str(runner(["snapshot", "--page", page_id, "--interactive"]).get("text") or "")
    except Exception:
        if raise_on_error and not url:
            raise
        snap = ""
    logged, state = classify_gemini_login_state(url, dom_info, snap)
    return logged, state, url


def register_account_in_config(config_path: Path | str, account: int) -> bool:
    """Atomically and concurrently safely add/enable `account` in external config.json's `accounts`."""
    if isinstance(account, bool) or int(account) < 0:
        raise ValueError(f"Invalid account index: {account!r}")
    acc = int(account)
    path = Path(config_path).expanduser()
    lock_path = path.parent / "config.lock"

    with bridge_server.PersistentFileLock(lock_path, timeout_sec=30.0, poll_sec=0.02):
        if not path.is_file():
            raise FileNotFoundError(f"Config file not found for --register: {path}")
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(raw, dict):
            raise ValueError(f"Config file must contain a JSON object: {path}")

        accounts_raw = raw.get("accounts")
        if accounts_raw is None or (isinstance(accounts_raw, list) and len(accounts_raw) == 0):
            # Match bridge_server.normalize_accounts(): both missing and [] implicitly default to [1].
            implicit_defaults = [e["index"] for e in bridge_server.normalize_accounts(None)]
            merged = list(implicit_defaults)
            if acc not in merged:
                merged.append(acc)
            raw["accounts"] = merged
            bridge_server.atomic_write_json(path, raw)
            return True
        if not isinstance(accounts_raw, list):
            raise ValueError(f"Config 'accounts' must be a list: {path}")

        uses_dicts = any(isinstance(item, dict) for item in accounts_raw)
        changed = False
        found = False
        new_list: list[Any] = []
        for item in accounts_raw:
            if isinstance(item, int) and not isinstance(item, bool) and item == acc:
                found = True
                new_list.append(item)
            elif isinstance(item, dict) and not isinstance(item.get("index"), bool) and item.get("index") == acc:
                found = True
                updated = dict(item)
                if updated.get("enabled") is False:
                    updated["enabled"] = True
                    changed = True
                new_list.append(updated)
            else:
                new_list.append(item)

        if not found:
            if uses_dicts:
                new_list.append({"index": acc, "label": f"u/{acc}", "enabled": True})
            else:
                new_list.append(acc)
            changed = True

        if changed:
            raw["accounts"] = new_list
            bridge_server.atomic_write_json(path, raw)
        return changed


def _classify_login_tab_url(url: str) -> str | None:
    """Return `'gemini'` or `'google_auth'` ONLY for real login-relevant HTTP(S) URLs (never `about:blank`)."""
    raw = str(url or "").strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower()
    if host == "gemini.google.com":
        return "gemini"
    if GOOGLE_LOGIN_HOST_RE.search(host):
        return "google_auth"
    return None


def _pick_login_tab_id(
    tabs: Any,
    *,
    exclude_page_id: str | None = None,
) -> str | None:
    """Pick ONLY an existing real Gemini or Google Auth tab; NEVER select `about:blank` or unrelated pages."""
    if not isinstance(tabs, list):
        return None
    gemini_id: str | None = None
    google_id: str | None = None
    for t in tabs:
        if not isinstance(t, dict):
            continue
        tid = str(t.get("browserPageId") or "").strip()
        if not tid or tid == exclude_page_id:
            continue
        kind = _classify_login_tab_url(str(t.get("url") or ""))
        if kind == "gemini" and gemini_id is None:
            gemini_id = tid
        elif kind == "google_auth" and google_id is None:
            google_id = tid
    return gemini_id or google_id


def login_account(
    cfg: dict[str, Any],
    account: int,
    *,
    timeout_sec: float = DEFAULT_LOGIN_TIMEOUT_SEC,
    register: bool = False,
    start_url: str = DEFAULT_LOGIN_URL,
    poll_sec: float = 1.0,
    manager: cdp_driver.ChromeAccountManager | None = None,
    runner_factory: Callable[[str], Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Open visible official Chrome for `acct-<account>`, wait until Gemini login is verified, and clean marker."""
    if isinstance(account, bool) or int(account) < 0:
        raise ValueError(f"Invalid account index: {account!r}")
    acc = int(account)
    state_dir = Path(cfg["state_dir"])
    state_dir.mkdir(parents=True, exist_ok=True)
    mgr = manager or cdp_driver.ChromeAccountManager(cfg)

    t0 = now_fn()
    deadline = t0 + max(1.0, float(timeout_sec))
    marker_token: str | None = None
    cdp_runner: Any = None
    sanitized_err: tuple[type[Exception], str] | None = None
    try:
        # Coordinate exclusive marker acquisition & browser startup/foreground handoff under AccountLock(acc).
        handoff_lock_timeout = min(30.0, max(1.0, float(timeout_sec)))
        with AccountLock(state_dir, acc, timeout_sec=handoff_lock_timeout):
            try:
                _marker_path, marker_token = cdp_driver.acquire_login_marker(
                    state_dir, acc, exclusive=True
                )
            except FileExistsError as exc:
                safe_ep = cdp_driver.sanitize_cdp_url(str(mgr.endpoint_url(acc)))
                return {
                    "ok": False,
                    "account": acc,
                    "logged_in": False,
                    "login_state": "login_already_in_progress",
                    "error": str(exc),
                    "url": "",
                    "endpoint": safe_ep,
                    "profile_dir": None if mgr.is_external(acc) else str(mgr.account_profile_dir(acc)),
                    "external": bool(mgr.is_external(acc)),
                    "registered": False,
                    "elapsed_sec": round(max(0.0, now_fn() - t0), 2),
                }
            launch_info = _call_with_supported_kwargs(
                mgr.ensure_running,
                acc,
                visible_interactive=True,
                start_url=start_url,
                bind_job_object=False,
            )

        ws_url = str(launch_info.get("ws_url") or "")
        if not ws_url:
            raise RuntimeError(f"Account {acc} Chrome started without webSocketDebuggerUrl")

        if runner_factory is not None:
            cdp_runner = runner_factory(ws_url)
        else:
            cdp_runner = cdp_driver.CDPRunner(
                ws_url,
                manager=mgr,
                account=acc,
                bring_to_front_on_create=True,
                allow_during_login=True,
            )

        # Reuse ONLY an existing real Gemini/Google login tab; NEVER reuse `about:blank` (open start_url instead!).
        page_id: str | None = None
        try:
            tabs = cdp_runner(["tab", "list", "--json"]).get("result", {}).get("tabs", [])
        except Exception:
            tabs = []
        page_id = _pick_login_tab_id(tabs)
        if not page_id:
            created = cdp_runner(["tab", "create", "--url", start_url, "--json"])
            page_id = str(created["result"]["browserPageId"])

        logged_in = False
        login_state = "loading"
        last_url = start_url
        while True:
            need_rediscover = False
            try:
                logged_in, login_state, cur_url = _probe_page_login_state(
                    cdp_runner, page_id, raise_on_error=True
                )
                if cur_url:
                    last_url = cur_url
                else:
                    need_rediscover = True
            except Exception:
                need_rediscover = True

            if need_rediscover:
                # Target may have closed or swapped during OAuth redirect; re-discover ONLY real Gemini/Google tabs.
                try:
                    tabs_now = cdp_runner(["tab", "list", "--json"]).get("result", {}).get("tabs", [])
                    replacement = _pick_login_tab_id(tabs_now, exclude_page_id=page_id) or _pick_login_tab_id(tabs_now)
                    if replacement:
                        page_id = replacement
                    else:
                        recreated = cdp_runner(["tab", "create", "--url", start_url, "--json"])
                        new_pid = str((recreated.get("result") or {}).get("browserPageId") or "")
                        if new_pid:
                            page_id = new_pid
                except Exception:
                    pass

            if logged_in and login_state == "logged_in":
                break
            if now_fn() >= deadline:
                break
            sleep_fn(max(0.05, float(poll_sec)))

        registered = False
        if logged_in and login_state == "logged_in" and register:
            registered = register_account_in_config(cfg["config_path"], acc)

        safe_ep = cdp_driver.sanitize_cdp_url(str(launch_info.get("endpoint") or mgr.endpoint_url(acc)))
        safe_url = cdp_driver.sanitize_page_url(last_url)
        return {
            "ok": bool(logged_in and login_state == "logged_in"),
            "account": acc,
            "logged_in": bool(logged_in and login_state == "logged_in"),
            "login_state": login_state,
            "url": safe_url,
            "endpoint": safe_ep,
            "profile_dir": launch_info.get("profile_dir") or (
                None if mgr.is_external(acc) else str(mgr.account_profile_dir(acc))
            ),
            "external": bool(mgr.is_external(acc)),
            "registered": registered,
            "elapsed_sec": round(max(0.0, now_fn() - t0), 2),
        }
    except Exception as exc:
        raw_ep = mgr.endpoint_url(acc)
        redacted_msg = cdp_driver.redact_urls_in_text(str(exc), extra_urls=[raw_ep])
        sanitized_err = (type(exc), redacted_msg)
    finally:
        if cdp_runner is not None and hasattr(cdp_runner, "close"):
            try:
                cdp_runner.close()
            except Exception:
                pass
        if marker_token is not None:
            cdp_driver.clear_login_marker(state_dir, acc, token=marker_token)
    assert sanitized_err is not None
    raise sanitized_err[0](sanitized_err[1])


def _check_cdp_accounts(
    cfg: dict[str, Any],
    *,
    manager: cdp_driver.ChromeAccountManager | None = None,
    runner_factory: Callable[[int], Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Probe each configured account's CDP endpoint & Gemini login state without disturbing running jobs."""
    state_dir = Path(cfg["state_dir"])
    mgr = manager or cdp_driver.ChromeAccountManager(cfg)
    accounts = bridge_server.account_indices(cfg)
    results: dict[str, dict[str, Any]] = {}

    for acc in accounts:
        t0 = time.monotonic()
        raw_ep = mgr.endpoint_url(acc)
        probe = mgr.probe_account(acc, timeout=cdp_driver.DEFAULT_CDP_PROBE_TIMEOUT_SEC)
        safe_ep = cdp_driver.sanitize_cdp_url(str(probe.get("endpoint") or raw_ep))
        entry: dict[str, Any] = {
            "account": acc,
            "endpoint": safe_ep,
            "external": bool(probe.get("external", mgr.is_external(acc))),
            "reachable": bool(probe.get("ok")),
            "browser_version": str(probe.get("browser_version") or ""),
            "open_tabs": int(probe.get("open_tabs") or 0),
            "login_active": bool(probe.get("login_active", False)),
            "logged_in": None,
            "login_state": "unreachable",
            "current_url": None,
            "ok": False,
            "latency_ms": int(probe.get("latency_ms") or 0),
        }
        login_hint = f"python -B tools/web_worker.py login --account {acc}"

        if entry["login_active"]:
            entry["login_state"] = "login_in_progress"
            entry["ok"] = True
            results[str(acc)] = entry
            continue

        if not entry["reachable"]:
            entry["error"] = cdp_driver.redact_urls_in_text(
                str(probe.get("error") or "CDP endpoint unreachable"),
                extra_urls=[raw_ep],
            )
            entry["hint"] = login_hint
            results[str(acc)] = entry
            continue

        # Acquire per-account lock briefly so doctor NEVER interferes with an active dispatch/rescue.
        acct_lock = AccountLock(state_dir, acc, timeout_sec=0.5, poll_sec=0.05)
        try:
            acct_lock.acquire()
        except TimeoutError:
            entry["login_state"] = "lock_busy_skipped"
            entry["ok"] = True
            entry["latency_ms"] = int((time.monotonic() - t0) * 1000)
            results[str(acc)] = entry
            continue

        probe_runner: Any = None
        probe_page_id: str | None = None
        try:
            if cdp_driver.is_login_active(state_dir, acc):
                entry["login_active"] = True
                entry["login_state"] = "login_in_progress"
                entry["ok"] = True
                results[str(acc)] = entry
                continue
            if not entry["external"]:
                verify_fn = getattr(mgr, "verify_local_endpoint_ownership", None)
                if callable(verify_fn):
                    owned_ok, _owned_pid, owned_reason = verify_fn(acc, probe, verify_ws=True)
                    if not owned_ok:
                        entry["login_state"] = "ownership_mismatch"
                        entry["error"] = cdp_driver.redact_urls_in_text(
                            f"Local CDP endpoint failed ownership verification: {owned_reason}",
                            extra_urls=[raw_ep],
                        )
                        entry["ok"] = False
                        entry["hint"] = login_hint
                        results[str(acc)] = entry
                        continue
            if runner_factory is not None:
                probe_runner = runner_factory(acc)
            else:
                probe_runner = cdp_driver.CDPRunner(
                    str(probe["ws_url"]),
                    manager=mgr,
                    account=acc,
                    bring_to_front_on_create=False,
                )
            tab = probe_runner(["tab", "create", "--url", DEFAULT_LOGIN_URL, "--json"], timeout=15)
            probe_page_id = str(tab["result"]["browserPageId"])

            logged_in = False
            login_state = "loading"
            cur_url = DEFAULT_LOGIN_URL
            for idx in range(12):
                logged_in, login_state, seen_url = _probe_page_login_state(probe_runner, probe_page_id)
                if seen_url:
                    cur_url = seen_url
                if logged_in or login_state in ("login_required", "not_on_gemini"):
                    break
                if idx < 11:
                    sleep_fn(0.4)

            entry["current_url"] = cdp_driver.sanitize_page_url(cur_url)
            entry["login_state"] = login_state
            entry["logged_in"] = bool(logged_in)
            entry["ok"] = bool(logged_in)
            if not logged_in:
                entry["hint"] = login_hint
        except Exception as exc:
            entry["login_state"] = "error"
            entry["error"] = cdp_driver.redact_urls_in_text(str(exc), extra_urls=[raw_ep])
            entry["ok"] = False
            entry["hint"] = login_hint
        finally:
            if probe_page_id and probe_runner is not None:
                _safe_close_tab(probe_runner, probe_page_id)
            if probe_runner is not None and hasattr(probe_runner, "close"):
                try:
                    probe_runner.close()
                except Exception:
                    pass
            acct_lock.release()
            entry["latency_ms"] = int((time.monotonic() - t0) * 1000)

        results[str(acc)] = entry

    all_ok = bool(results) and all(item["ok"] for item in results.values())
    return {
        "ok": all_ok,
        "driver": "cdp",
        "accounts": results,
    }


def run_doctor(
    cfg: dict[str, Any],
    *,
    runner: OrcaRunner | None = None,
    driver: str | None = None,
    dc_checker: Callable[[], dict[str, Any]] = _check_dc_remote_process,
    cdp_manager: cdp_driver.ChromeAccountManager | None = None,
    cdp_runner_factory: Callable[[int], Any] | None = None,
) -> dict[str, Any]:
    eff_driver = resolve_browser_driver(cfg, driver_override=driver)
    secret_valid = False
    secret_error: str | None = None
    try:
        bridge_server.validate_secret_path(cfg.get("secret_path", ""))
        secret_valid = True
    except ValueError as exc:
        secret_error = str(exc)

    config_ok = bool(cfg.get("config_exists")) and secret_valid
    healthz = _check_http_healthz(cfg["local_host"], int(cfg["local_port"]))
    public = _check_public_mcp_ping(cfg.get("public_url", ""))
    dc_remote = dc_checker()

    keeper_path = Path(cfg["state_dir"]) / "keeper-status.json"
    keeper: dict[str, Any] = {"present": False}
    if keeper_path.is_file():
        try:
            keeper = {"present": True, "status": json.loads(keeper_path.read_text(encoding="utf-8"))}
        except (OSError, json.JSONDecodeError) as exc:
            keeper = {"present": True, "error": str(exc)}

    config_check: dict[str, Any] = {
        "ok": config_ok,
        "path": cfg["config_path"],
        "exists": cfg["config_exists"],
        "accounts": bridge_server.account_indices(cfg),
        "default_backend": cfg["default_backend"],
        "default_model": cfg["default_model"],
        "secret_path_valid": secret_valid,
    }
    if secret_error:
        config_check["secret_error"] = secret_error

    if eff_driver == "cdp":
        config_check["browser_driver"] = "cdp"
        cdp_check = _check_cdp_accounts(
            cfg,
            manager=cdp_manager,
            runner_factory=cdp_runner_factory,
        )
        overall_ok = bool(config_ok and healthz["ok"] and public["ok"] and cdp_check["ok"])
        return {
            "ok": overall_ok,
            "checks": {
                "config": config_check,
                "local_healthz": healthz,
                "public_url": public,
                "cdp": cdp_check,
                "orca": {"ok": True, "skipped": True, "reason": "browser_driver=cdp"},
                "dc_remote": dc_remote,
                "keeper": keeper,
            },
        }

    orca = _check_orca(runner=runner or run_orca)
    overall_ok = bool(config_ok and healthz["ok"] and public["ok"] and orca["ok"])
    return {
        "ok": overall_ok,
        "checks": {
            "config": config_check,
            "local_healthz": healthz,
            "public_url": public,
            "orca": orca,
            "dc_remote": dc_remote,
            "keeper": keeper,
        },
    }


def _emit(payload: dict[str, Any], as_json: bool, summary_lines: list[str]) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for line in summary_lines:
            print(line)


def _is_async_dispatch_ok(summary: dict[str, Any]) -> bool:
    """Return True iff an async-dispatched job actually fired (not failed/timeout/cancelled/0-attempt)."""
    st = str(summary.get("status") or "").lower()
    if st in ("failed", "timeout", "cancelled"):
        return False
    if st == "done":
        return bool(summary.get("done_exists"))
    return int(summary.get("attempts", 0) or 0) > 0


_ITEM_TITLE_MAX_CHARS = 80
_ITEM_TITLE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/]|\\\\)[^\s，。；;]+"
    r"|/(?:Users|home|root|tmp|var|opt|mnt|workspaces)/[^\s，。；;]+"
    r"|~[/\\][^\s，。；;]+"
)


def _item_binding_redact_fn(cfg: dict[str, Any]):
    secret_path = str(cfg.get("secret_path") or "")

    def _redact(text: str) -> str:
        return bridge_server.redact_output_secrets(str(text), secret_path=secret_path)

    return _redact


def _sanitize_item_title_line(
    line: str, cfg: dict[str, Any], extra_paths: list[str] | tuple[str, ...] = ()
) -> str:
    text = bridge_server.redact_output_secrets(
        str(line), secret_path=str(cfg.get("secret_path") or "")
    )
    for raw_path in (cfg.get("secret_path"), cfg.get("state_dir"), *extra_paths):
        path_text = str(raw_path or "").strip()
        if path_text and path_text in text:
            text = text.replace(path_text, "[redacted]")
    text = _ITEM_TITLE_PATH_RE.sub("[path]", text)
    return re.sub(r"\s+", " ", text).strip()


def _first_nonempty_line(text: str) -> str:
    for line in str(text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


def _default_single_item_title(
    args: argparse.Namespace, job_id: str, mode: str, cfg: dict[str, Any]
) -> str:
    raw_line = ""
    inline_task = getattr(args, "task", None)
    if inline_task:
        raw_line = _first_nonempty_line(str(inline_task))
    elif getattr(args, "task_file", None):
        try:
            with open(Path(str(args.task_file)).expanduser(), "r", encoding="utf-8") as handle:
                raw_line = _first_nonempty_line(handle.read())
        except (OSError, UnicodeError):
            raw_line = ""
    if raw_line:
        cleaned = _sanitize_item_title_line(
            raw_line,
            cfg,
            (getattr(args, "worktree", None), getattr(args, "output_dir", None)),
        )
        cleaned = cleaned[:_ITEM_TITLE_MAX_CHARS].strip()
        if cleaned:
            return cleaned
    return f"{mode} {job_id}"


def _default_batch_item_title(batch_id: str) -> str:
    return f"批任务 {batch_id}"


def _bind_dispatch_item(
    item_spec: Any,
    *,
    cfg: dict[str, Any],
    title: str,
    done_means: str,
    job_id: str | None = None,
    batch_id: str | None = None,
    mode: str | None = None,
    model: str | None = None,
    worktree: str | None = None,
    output_dir: str | None = None,
    job_count: int | None = None,
    item_runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    return orca_item_binding.bind_item_for_dispatch(
        item_spec,
        job_id=job_id,
        batch_id=batch_id,
        mode=mode,
        model=model,
        worktree=worktree,
        output_dir=output_dir,
        job_count=job_count,
        title=title,
        done_means=done_means,
        runner=item_runner,
        redact_fn=_item_binding_redact_fn(cfg),
    )


def _validate_notify_args(notify_session: Any) -> None:
    """Validate --notify-session before any auto-created card can be left behind."""
    if notify_session is None:
        return
    resolve_orca_notify_target(notify_orca=False, notify_session=notify_session)


def _cancel_auto_item_if_needed(
    bound: dict[str, Any] | None,
    *,
    cfg: dict[str, Any],
    item_runner: Callable[..., Any] | None,
    job: dict[str, Any] | None = None,
) -> None:
    """Best-effort close an auto-created card when dispatch never started; never masks errors."""
    if not isinstance(bound, dict) or not bound.get("created"):
        return
    if isinstance(job, dict):
        status = str(job.get("status") or "").lower()
        if status in ("running", "dispatched", "uncertain") or job.get("send_uncertain"):
            # Sending may already have happened; keep the card in progress for the owner to inspect.
            return
    try:
        orca_item_binding.cancel_auto_created_item(
            bound.get("item"),
            orca_exe=bridge_server._resolve_orca_notify_executable(),
            runner=item_runner,
            redact_fn=_item_binding_redact_fn(cfg),
        )
    except Exception:
        pass


def _cancel_auto_item_after_failure(
    bound: dict[str, Any] | None,
    *,
    cfg: dict[str, Any],
    item_runner: Callable[..., Any] | None,
    job_ids: list[str],
) -> None:
    """Cancel an auto-created card only when no job shows signs of an attempted send."""
    if not isinstance(bound, dict) or not bound.get("created"):
        return
    state_dir = Path(cfg["state_dir"])
    for jid in job_ids:
        try:
            rec = load_job_record(state_dir, jid)
        except Exception:
            continue
        status = str(rec.get("status") or "").lower()
        if (
            status in ("running", "dispatched", "uncertain")
            or rec.get("send_uncertain")
            or rec.get("dispatched_at")
        ):
            # A send may already have happened; keep the card visible instead of canceling.
            return
    _cancel_auto_item_if_needed(bound, cfg=cfg, item_runner=item_runner)


def _cmd_run(
    args: argparse.Namespace,
    cfg: dict[str, Any],
    *,
    item_runner: Callable[..., Any] | None = None,
) -> int:
    if args.timeout is not None:
        _parse_timeout_sec(args.timeout, field_name="--timeout")
    item_spec = getattr(args, "item", None)
    _validate_notify_args(getattr(args, "notify_session", None))
    job_id = args.job_id
    bound: dict[str, Any] | None = None
    if item_spec is not None:
        job_id = bridge_server.validate_job_id(args.job_id or generate_job_id(args.mode))
        custom_title = str(getattr(args, "item_title", "") or "").strip()
        title = custom_title or _default_single_item_title(args, job_id, args.mode, cfg)
        bound = _bind_dispatch_item(
            item_spec,
            cfg=cfg,
            title=title,
            done_means="网页版任务交卷并核对产物",
            job_id=job_id,
            mode=args.mode,
            model=args.model or cfg.get("default_model"),
            worktree=args.worktree,
            output_dir=args.output_dir,
            item_runner=item_runner,
        )
    notify_target = resolve_orca_notify_target(
        notify_orca=bool(getattr(args, "notify_orca", False)) or bound is not None,
        notify_session=getattr(args, "notify_session", None),
        bot=bound["bot"] if bound is not None else getattr(args, "notify_bot", None),
        item=bound["item"] if bound is not None else getattr(args, "notify_item", None),
    )
    spec_job_id = job_id if item_spec is not None else args.job_id
    spec: dict[str, Any] = {
        "job_id": spec_job_id,
        "mode": args.mode,
        "model": args.model,
        "worktree": args.worktree,
        "readonly": True if args.readonly else (True if args.mode == "review" else False),
        "task": args.task,
        "task_file": args.task_file,
        "account": args.account,
        "backend": args.backend,
        "output_dir": args.output_dir,
        "attachments": list(args.attach or []),
        "allow_git_push": args.allow_git_push,
        "allow_commands": not bool(args.no_commands),
        "timeout_sec": args.timeout,
    }
    try:
        job = prepare_job_record(spec, cfg, notify_orca=notify_target)
    except Exception:
        _cancel_auto_item_if_needed(bound, cfg=cfg, item_runner=item_runner)
        raise
    timeout_opt = None if args.async_mode else float(job["timeout_sec"])
    try:
        dispatched = dispatch_jobs([job], cfg, timeout_sec=timeout_opt, retries=args.retries)
    except Exception:
        _cancel_auto_item_after_failure(
            bound,
            cfg=cfg,
            item_runner=item_runner,
            job_ids=[job["job_id"]],
        )
        raise
    if args.async_mode:
        state_dir = Path(cfg["state_dir"])
        summaries = [_summarize_job(j, state_dir) for j in dispatched]
        async_ok = bool(summaries) and all(_is_async_dispatch_ok(s) for s in summaries)
        summary = {
            "ok": async_ok,
            "async": True,
            "jobs": summaries,
        }
        j0 = summaries[0]
        _emit(
            summary,
            args.json,
            [
                f"{j0['status'].upper()} {j0['job_id']} account=u/{j0['account']} model={j0['model']} "
                f"backend={j0['backend']} chat={j0['chat_url']}",
                f"output_dir={j0['output_dir']}",
            ],
        )
        return 0 if async_ok else 1

    result = wait_for_jobs(
        [job["job_id"]],
        cfg,
        timeout_sec=None,
        retries=args.retries,
        watchdog_sec=args.watchdog_sec,
        auto_rescue=not bool(args.no_rescue),
    )
    j0 = result["jobs"][0]
    _emit(
        result,
        args.json,
        [
            f"{j0['status'].upper()} {j0['job_id']} account=u/{j0['account']} "
            f"attempts={j0['attempts']} calls={j0['calls_count']} elapsed={j0['elapsed_sec']}s",
            f"done_file={j0['done_file']}",
        ],
    )
    return 0 if result["ok"] else 1


def prepare_batch_records(
    items: list[Any],
    cfg: dict[str, Any],
    *,
    default_model: str | None = None,
    default_backend: str | None = None,
    cli_driver_override: str | None = None,
    default_timeout_sec: float | None = None,
    notify_batch_id: str | None = None,
) -> tuple[list[tuple[int, dict[str, Any]]], list[tuple[int, dict[str, Any]]]]:
    """Prepare manifest jobs while isolating per-item validation/attachment failures."""
    prepared: list[tuple[int, dict[str, Any]]] = []
    prep_failed: list[tuple[int, dict[str, Any]]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            prep_failed.append(
                (
                    idx,
                    {
                        "job_id": f"batch_invalid_{idx}",
                        "status": "failed",
                        "error": f"Manifest item #{idx} must be a JSON object",
                        "mode": None,
                        "model": default_model or cfg.get("default_model"),
                        "backend": default_backend or cfg.get("default_backend"),
                        "account": None,
                        "attempts": 0,
                        "calls_count": 0,
                        "chat_url": None,
                        "done_exists": False,
                        "done_valid": False,
                        "output_cleaned": False,
                    },
                )
            )
            continue
        try:
            rec = prepare_job_record(
                item,
                cfg,
                default_model=default_model,
                default_backend=default_backend,
                cli_driver_override=cli_driver_override,
                default_timeout_sec=default_timeout_sec,
                notify_batch_id=notify_batch_id,
            )
            prepared.append((idx, rec))
        except Exception as exc:
            raw_jid = str(item.get("job_id") or "").strip() or f"batch_invalid_{idx}"
            prep_failed.append(
                (
                    idx,
                    {
                        "job_id": raw_jid,
                        "status": "failed",
                        "error": str(exc),
                        "mode": item.get("mode") or "coding",
                        "model": item.get("model") or default_model or cfg.get("default_model"),
                        "backend": item.get("backend") or default_backend or cfg.get("default_backend"),
                        "account": item.get("account"),
                        "attempts": 0,
                        "calls_count": 0,
                        "chat_url": None,
                        "done_exists": False,
                        "done_valid": False,
                        "output_cleaned": False,
                    },
                )
            )
    return prepared, prep_failed


def execute_batch_items(
    items: list[Any],
    cfg: dict[str, Any],
    *,
    default_model: str | None = None,
    default_backend: str | None = None,
    cli_driver_override: str | None = None,
    async_mode: bool = False,
    timeout_sec: float | None = None,
    retries: int = DEFAULT_RETRIES,
    watchdog_sec: float = DEFAULT_WATCHDOG_SEC,
    auto_rescue: bool = True,
    notify_orca: bool = False,
    notify_session: str | None = None,
    bot: str | None = None,
    item: Any = None,
    item_spec: Any = None,
    item_title: str | None = None,
    item_runner: Callable[..., Any] | None = None,
    runner: OrcaRunner | None = None,
    cdp_runner_factory: Callable[[int], Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Prepare, dispatch, and optionally wait on batch manifest items with per-item failure isolation."""
    state_dir = Path(cfg["state_dir"])
    _validate_notify_args(notify_session)
    batch_id: str | None = None
    bound: dict[str, Any] | None = None
    if item_spec is not None:
        batch_id = generate_batch_id()
        custom_title = str(item_title).strip() if item_title is not None else ""
        title = custom_title or _default_batch_item_title(batch_id)
        bound = _bind_dispatch_item(
            item_spec,
            cfg=cfg,
            title=title,
            done_means="整批交卷并核对产物",
            batch_id=batch_id,
            model=default_model or cfg.get("default_model") or "neon",
            job_count=len(items),
            item_runner=item_runner,
        )
        notify_target = resolve_orca_notify_target(
            notify_orca=True,
            notify_session=notify_session,
            bot=bound["bot"],
            item=bound["item"],
        )
    else:
        notify_target = resolve_orca_notify_target(
            notify_orca=notify_orca,
            notify_session=notify_session,
            bot=bot,
            item=item,
        )
        batch_id = generate_batch_id() if notify_target is not None else None
    try:
        prepared_indexed, prep_failed_indexed = prepare_batch_records(
            items,
            cfg,
            default_model=default_model,
            default_backend=default_backend,
            cli_driver_override=cli_driver_override,
            default_timeout_sec=timeout_sec,
            notify_batch_id=batch_id,
        )
    except Exception:
        _cancel_auto_item_if_needed(bound, cfg=cfg, item_runner=item_runner)
        raise
    prepared_records = [rec for _, rec in prepared_indexed]
    idx_by_jid = {rec["job_id"]: idx for idx, rec in prepared_indexed}
    if not prepared_records:
        # Nothing can be dispatched (all items failed validation): close an auto-created card.
        _cancel_auto_item_if_needed(bound, cfg=cfg, item_runner=item_runner)
    if notify_target is not None and batch_id is not None and prepared_records:
        batch_manifest = {
            "batch_id": batch_id,
            "session_id": notify_target.get("session_id"),
            "orca_cli": notify_target.get("orca_cli"),
            "notification_version": 2,
            "job_ids": [rec["job_id"] for rec in prepared_records],
            "prep_failed": [
                {
                    "job_id": str(pf.get("job_id") or ""),
                    "status": "failed",
                    "error": bridge_server.redact_output_secrets(
                        str(pf.get("error") or ""),
                        secret_path=str(cfg.get("secret_path") or ""),
                    )[:200],
                }
                for _, pf in prep_failed_indexed
            ],
            "created_at": round(now_fn(), 3),
            "sent_at": None,
            "error": None,
        }
        if notify_target.get("bot") is not None:
            batch_manifest["bot"] = notify_target["bot"]
        if notify_target.get("item") is not None:
            batch_manifest["item"] = notify_target["item"]
        bridge_server.atomic_write_json(
            bridge_server.batch_file_path(state_dir, batch_id),
            batch_manifest,
        )

    t_start = now_fn()

    dispatched: list[dict[str, Any]] = []
    if prepared_records:
        # Per-job independent timing: do not stamp a shared batch wall-clock deadline before
        # dispatch; each job starts its own timeout clock at its actual `dispatched_at`.
        dispatch_kw: dict[str, Any] = {
            "runner": runner,
            "sleep_fn": sleep_fn,
            "now_fn": now_fn,
            "deadline_at": None,
            "timeout_sec": None,
            "isolate_errors": True,
            "retries": retries,
        }
        if cdp_runner_factory is not None:
            dispatch_kw["cdp_runner_factory"] = cdp_runner_factory
        try:
            dispatched = dispatch_jobs(prepared_records, cfg, **dispatch_kw)
        except Exception:
            _cancel_auto_item_after_failure(
                bound,
                cfg=cfg,
                item_runner=item_runner,
                job_ids=[rec["job_id"] for rec in prepared_records],
            )
            raise

    if async_mode:
        combined_indexed: list[tuple[int, dict[str, Any]]] = [
            (idx_by_jid[j["job_id"]], _summarize_job(j, state_dir, now_fn=now_fn))
            for j in dispatched
        ] + list(prep_failed_indexed)
        combined_indexed.sort(key=lambda pair: pair[0])
        summaries = [s for _, s in combined_indexed]
        failed_count = sum(1 for j in summaries if j["status"] == "failed")
        timeout_count = sum(1 for j in summaries if j["status"] == "timeout")
        async_ok = bool(summaries) and all(_is_async_dispatch_ok(j) for j in summaries)
        return {
            "ok": async_ok,
            "async": True,
            "total": len(summaries),
            "failed_count": failed_count,
            "timeout_count": timeout_count,
            "jobs": summaries,
        }

    if dispatched:
        wait_kw: dict[str, Any] = {
            "timeout_sec": None,
            "retries": retries,
            "watchdog_sec": watchdog_sec,
            "auto_rescue": auto_rescue,
            "runner": runner,
            "sleep_fn": sleep_fn,
            "now_fn": now_fn,
        }
        if cdp_runner_factory is not None:
            wait_kw["cdp_runner_factory"] = cdp_runner_factory
        wait_res = wait_for_jobs(
            [j["job_id"] for j in dispatched],
            cfg,
            **wait_kw,
        )
        wait_summaries = [(idx_by_jid[j["job_id"]], j) for j in wait_res["jobs"]]
        done_count = int(wait_res["done_count"])
        failed_count = int(wait_res["failed_count"]) + len(prep_failed_indexed)
        timeout_count = int(wait_res["timeout_count"])
        uncertain_count = int(wait_res["uncertain_count"])
        wall_sec = wait_res["wall_sec"]
    else:
        wait_summaries = []
        done_count = 0
        failed_count = len(prep_failed_indexed)
        timeout_count = 0
        uncertain_count = 0
        wall_sec = round(max(0.0, now_fn() - t_start), 2)

    merged_indexed = wait_summaries + list(prep_failed_indexed)
    merged_indexed.sort(key=lambda pair: pair[0])
    merged_jobs = [s for _, s in merged_indexed]
    total = len(merged_jobs)
    return {
        "ok": (done_count == total and failed_count == 0 and total > 0),
        "total": total,
        "done_count": done_count,
        "failed_count": failed_count,
        "timeout_count": timeout_count,
        "uncertain_count": uncertain_count,
        "wall_sec": wall_sec,
        "jobs": merged_jobs,
    }


def _cmd_batch(
    args: argparse.Namespace,
    cfg: dict[str, Any],
    *,
    item_runner: Callable[..., Any] | None = None,
) -> int:
    if args.timeout is not None:
        _parse_timeout_sec(args.timeout, field_name="--timeout")
    manifest_path = Path(args.jobs_file).expanduser()
    raw = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    items = raw["jobs"] if isinstance(raw, dict) and isinstance(raw.get("jobs"), list) else raw
    if not isinstance(items, list) or not items:
        raise ValueError(f"Batch manifest must be a non-empty list of jobs: {manifest_path}")

    result = execute_batch_items(
        items,
        cfg,
        default_model=args.model,
        default_backend=args.backend,
        cli_driver_override=getattr(args, "driver", None),
        async_mode=bool(args.async_mode),
        timeout_sec=(float(args.timeout) if args.timeout is not None else None),
        retries=args.retries,
        watchdog_sec=args.watchdog_sec,
        auto_rescue=not bool(args.no_rescue),
        notify_orca=bool(getattr(args, "notify_orca", False)),
        notify_session=getattr(args, "notify_session", None),
        bot=getattr(args, "notify_bot", None),
        item=getattr(args, "notify_item", None),
        item_spec=getattr(args, "item", None),
        item_title=getattr(args, "item_title", None),
        item_runner=item_runner,
    )
    if args.async_mode:
        summaries = result["jobs"]
        failed_count = result["failed_count"]
        timeout_count = int(result.get("timeout_count", 0) or 0)
        extra_to = f", timeout={timeout_count}" if timeout_count else ""
        lines = [f"DISPATCHED {len(summaries)} jobs (async, failed={failed_count}{extra_to}):"] + [
            f"  - {j['job_id']} [{j['status']}] u/{j['account']} {j['model']} {j['backend']} {j['chat_url']}"
            for j in summaries
        ]
        _emit(result, args.json, lines)
        return 0 if result["ok"] else 1

    lines = [
        f"BATCH {result['done_count']}/{result['total']} done "
        f"(failed={result['failed_count']} timeout={result['timeout_count']} uncertain={result['uncertain_count']}) "
        f"in {result['wall_sec']}s"
    ] + [
        f"  - {j['job_id']} [{j['status']}] u/{j['account']} attempts={j['attempts']} calls={j['calls_count']}"
        for j in result["jobs"]
    ]
    _emit(result, args.json, lines)
    return 0 if result["ok"] else 1


def _collect_wait_job_ids(args: argparse.Namespace, state_dir: Path) -> list[str]:
    ids: list[str] = []
    for raw in list(args.job_id or []) + list(args.job_ids or []):
        for part in str(raw).split(","):
            part = part.strip()
            if part:
                ids.append(bridge_server.validate_job_id(part))
    if args.all_active:
        for job in load_all_jobs(state_dir):
            if str(job.get("status") or "").lower() in POLLABLE_JOB_STATUSES:
                ids.append(job["job_id"])
    deduped = list(dict.fromkeys(ids))
    if not deduped:
        raise ValueError("Specify at least one --job-id or pass --all-active")
    return deduped


def _cmd_wait(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    if args.timeout is not None:
        _parse_timeout_sec(args.timeout, field_name="--timeout")
    state_dir = Path(cfg["state_dir"])
    job_ids = _collect_wait_job_ids(args, state_dir)
    seal_on_timeout = bool(getattr(args, "seal_on_timeout", False))
    result = wait_for_jobs(
        job_ids,
        cfg,
        timeout_sec=args.timeout,
        observe_only_timeout=(args.timeout is not None and not seal_on_timeout),
        retries=args.retries,
        watchdog_sec=args.watchdog_sec,
        poll_sec=args.poll_sec,
        wait_any=bool(args.any_mode),
        auto_rescue=not bool(args.no_rescue),
    )
    mode_tag = "WAIT --any" if args.any_mode else "WAIT"
    unverified_q = int(result.get("unverified_ownerless_queued_count", 0) or 0)
    extra_uq = f" unverified_ownerless_queued={unverified_q}" if unverified_q else ""
    still_active = int(result.get("still_active_count", 0) or 0)
    extra_sa = (
        f" still_active={still_active} (wait window elapsed; jobs left running)"
        if result.get("wait_window_elapsed")
        else ""
    )
    lines = [
        f"{mode_tag} {result['done_count']}/{result['total']} done "
        f"(failed={result['failed_count']} timeout={result['timeout_count']} uncertain={result['uncertain_count']}{extra_uq}{extra_sa}) "
        f"in {result['wall_sec']}s"
    ] + [
        f"  - {j['job_id']} [{j['status']}] u/{j['account']} attempts={j['attempts']} calls={j['calls_count']}"
        for j in result["jobs"]
    ]
    _emit(result, args.json, lines)
    return 0 if result["ok"] else 1


def _cmd_rescue(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ids: list[str] = []
    for raw in list(args.job_id or []) + list(args.job_ids or []):
        for part in str(raw).split(","):
            part = part.strip()
            if part:
                ids.append(bridge_server.validate_job_id(part))
    deduped = list(dict.fromkeys(ids))
    target_ids = None if (args.all_active or not deduped) else deduped
    skip_busy = bool(args.skip_on_lock_busy)
    lock_timeout = (
        float(args.lock_timeout)
        if args.lock_timeout is not None
        else (
            DEFAULT_RESCUE_YIELD_LOCK_TIMEOUT_SEC
            if skip_busy
            else DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC
        )
    )
    result = rescue_jobs(
        cfg,
        job_ids=target_ids,
        idle_sec=args.idle_sec,
        max_nudges=args.max_nudges,
        stale_reap_sec=args.stale_reap_sec,
        deadline_reap_grace_sec=getattr(
            args, "deadline_reap_grace_sec", DEFAULT_DEADLINE_REAP_GRACE_SEC
        ),
        max_jobs=args.max_jobs,
        lock_timeout_sec=lock_timeout,
        skip_on_lock_busy=skip_busy,
    )
    skipped_busy = int(result.get("skipped_ui_busy", 0) or 0)
    lines = [
        f"RESCUE checked={result['checked']} approved={result['approved']} "
        f"nudged={result['nudged']} reaped={result['reaped']} blocked={result['blocked']}"
        + (f" skipped_ui_busy={skipped_busy}" if skipped_busy else "")
    ] + [
        f"  - {a['job_id']} [{a['action']}] status={a.get('status')} {a.get('warning') or a.get('reason') or a.get('error') or ''}".rstrip()
        for a in result["actions"]
    ]
    _emit(result, args.json, lines)
    return 0


def _cmd_status(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    state_dir = Path(cfg["state_dir"])
    if args.job_id:
        jobs = [load_job_record(state_dir, jid) for jid in args.job_id]
    else:
        jobs = load_all_jobs(state_dir)
    summaries = [_summarize_job(j, state_dir) for j in jobs]
    if args.active_only:
        summaries = [s for s in summaries if s["status"] in POLLABLE_JOB_STATUSES]
    payload = {"ok": True, "count": len(summaries), "jobs": summaries}
    lines = [f"JOBS ({len(summaries)}):"] + [
        f"  - {s['job_id']} [{s['status']}] u/{s['account']} {s['model']} {s['backend']} "
        f"attempts={s['attempts']} calls={s['calls_count']} done={s['done_exists']}"
        + (" cleaned=true" if s.get("output_cleaned") else "")
        + (f" active_cmds={s['active_cmds_count']}" if s.get("active_cmds_count") else "")
        for s in summaries
    ]
    _emit(payload, args.json, lines)
    return 0


def _cmd_doctor(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    report = run_doctor(cfg)
    c = report["checks"]
    lines = [
        f"DOCTOR: {'OK' if report['ok'] else 'DEGRADED'}",
        f"  config       : {'OK' if c['config']['ok'] else 'FAIL'} ({c['config']['path']}, accounts={c['config']['accounts']})",
        f"  local_healthz: {'OK' if c['local_healthz']['ok'] else 'FAIL'} ({c['local_healthz'].get('status_code', c['local_healthz'].get('error'))})",
        f"  public_url   : {'OK' if c['public_url']['ok'] else 'FAIL'} ({c['public_url'].get('endpoint', '')} [{c['public_url'].get('method', 'POST ping')}] -> {c['public_url'].get('status_code', c['public_url'].get('error'))})",
    ]
    if "cdp" in c:
        cdp = c["cdp"]
        lines.append(f"  cdp          : {'OK' if cdp['ok'] else 'FAIL'} (driver=cdp)")
        for acc_key, info in (cdp.get("accounts") or {}).items():
            ver = info.get("browser_version") or "n/a"
            tabs = info.get("open_tabs", 0)
            state = info.get("login_state", "unknown")
            status_tag = "OK" if info.get("ok") else "FAIL"
            line = (
                f"    - acct-{acc_key}: {status_tag} "
                f"endpoint={cdp_driver.sanitize_cdp_url(str(info.get('endpoint') or ''))} "
                f"version={ver} tabs={tabs} login={state}"
            )
            if info.get("hint"):
                line += f" | hint: {info['hint']}"
            lines.append(line)
    else:
        lines.append(
            f"  orca         : {'OK' if c['orca']['ok'] else 'FAIL'} (tabs={c['orca'].get('open_tabs', c['orca'].get('error'))})"
        )
    lines.append(
        f"  dc_remote    : {'RUNNING' if c['dc_remote'].get('running') else 'STOPPED'} (fallback backend)"
    )
    _emit(report, args.json, lines)
    return 0 if report["ok"] else 1


def _cmd_login(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    result = login_account(
        cfg,
        int(args.account),
        timeout_sec=float(args.timeout),
        register=bool(args.register),
        start_url=str(args.url or DEFAULT_LOGIN_URL),
    )
    lines = [
        f"LOGIN acct-{result['account']}: {'READY' if result['ok'] else 'TIMEOUT/PENDING'} "
        f"(state={result['login_state']}, elapsed={result['elapsed_sec']}s)",
        f"  endpoint   : {cdp_driver.sanitize_cdp_url(str(result.get('endpoint') or ''))}",
        f"  profile_dir: {result['profile_dir'] or '(external)'}",
        f"  url        : {cdp_driver.sanitize_page_url(str(result.get('url') or ''))}",
        f"  registered : {result['registered']}",
    ]
    _emit(result, args.json, lines)
    return 0 if result["ok"] else 1


def build_arg_parser() -> argparse.ArgumentParser:
    common_cfg = argparse.ArgumentParser(add_help=False)
    common_cfg.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help="Path to external config.json (overrides GWW_CONFIG).",
    )
    common_cfg.add_argument(
        "--driver",
        choices=VALID_DRIVERS,
        default=argparse.SUPPRESS,
        help="Browser driver override: 'orca' (default fallback) or 'cdp' (per-account Chrome).",
    )

    parser = argparse.ArgumentParser(
        prog="web-worker",
        description="Dispatch single or concurrent tasks to Gemini web workers.",
        parents=[common_cfg],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", parents=[common_cfg], help="Dispatch a single task.")
    p_run.add_argument("--mode", choices=VALID_MODES, default="coding")
    p_run.add_argument("--model", choices=VALID_MODELS, default=None)
    p_run.add_argument("--worktree", default=None, help="Isolated target worktree/directory.")
    p_run.add_argument("--readonly", action="store_true", help="Forbid file writes inside worktree.")
    task_group = p_run.add_mutually_exclusive_group(required=True)
    task_group.add_argument("--task", default=None, help="Inline task prompt.")
    task_group.add_argument("--task-file", default=None, help="Path to UTF-8 task prompt file.")
    p_run.add_argument("--account", default="auto", help="auto or configured integer account index.")
    p_run.add_argument("--backend", choices=VALID_BACKENDS, default=None)
    p_run.add_argument("--output-dir", default=None, help="Directory for DONE.json and SUMMARY.md.")
    p_run.add_argument(
        "--attach",
        action="append",
        default=[],
        help="Attach local image/video/PDF/doc file(s) via native upload (repeatable).",
    )
    p_run.add_argument("--async", dest="async_mode", action="store_true", help="Return immediately after firing.")
    p_run.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Per-job timeout in seconds (default: neon=900, carbon/review|verify|content=1800, carbon/coding=3600).",
    )
    p_run.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    p_run.add_argument(
        "--watchdog-sec",
        type=int,
        default=DEFAULT_WATCHDOG_SEC,
        help=(
            "Seconds after dispatch with zero bridge calls before re-dispatching during wait "
            "(zero-call retry only; idle-stall nudges use rescue --idle-sec / keeper --rescue-idle-sec)."
        ),
    )
    p_run.add_argument("--no-rescue", action="store_true", help="Disable automatic hang/dialog rescue during wait.")
    p_run.add_argument("--job-id", default=None, help="Optional custom job_id.")
    push_group = p_run.add_mutually_exclusive_group()
    push_group.add_argument(
        "--allow-git-push",
        dest="allow_git_push",
        action="store_true",
        default=None,
        help="Allow safe feature-branch git push (enabled by default for writable mode=coding).",
    )
    push_group.add_argument(
        "--no-git-push",
        dest="allow_git_push",
        action="store_false",
        help="Explicitly forbid git push for this job (even in mode=coding).",
    )
    p_run.add_argument("--no-commands", action="store_true", help="Disable run_command entirely for this job.")
    p_run.add_argument(
        "--notify-orca",
        action="store_true",
        default=False,
        help="Send an Orca handoff notification to the originating session upon terminal state (uses --notify-session or ORCA_AGENT_SESSION_ID).",
    )
    p_run.add_argument(
        "--notify-session",
        default=None,
        help="Explicit target Orca session ID for terminal notification (automatically enables notification).",
    )
    p_run.add_argument(
        "--item",
        default=None,
        help="Bind an existing Orca item number, or 'auto' to create one in the current bot chat before dispatch; omitted means no item binding.",
    )
    p_run.add_argument(
        "--item-title",
        default=None,
        help="Optional title override for --item auto.",
    )
    p_run.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_batch = sub.add_parser("batch", parents=[common_cfg], help="Dispatch a concurrent batch from manifest JSON.")
    p_batch.add_argument("--jobs-file", required=True, help="JSON file containing job list or {\"jobs\": [...]}.")
    p_batch.add_argument("--model", choices=VALID_MODELS, default=None)
    p_batch.add_argument("--backend", choices=VALID_BACKENDS, default=None)
    p_batch.add_argument("--async", dest="async_mode", action="store_true", help="Return immediately after firing.")
    p_batch.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Batch default per-job timeout in seconds (applies to items without timeout_sec; overrides model/mode default).",
    )
    p_batch.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    p_batch.add_argument(
        "--watchdog-sec",
        type=int,
        default=DEFAULT_WATCHDOG_SEC,
        help=(
            "Seconds after dispatch with zero bridge calls before re-dispatching during wait "
            "(zero-call retry only; idle-stall nudges use rescue --idle-sec / keeper --rescue-idle-sec)."
        ),
    )
    p_batch.add_argument("--no-rescue", action="store_true", help="Disable automatic hang/dialog rescue during wait.")
    p_batch.add_argument(
        "--notify-orca",
        action="store_true",
        default=False,
        help="Send one aggregated Orca handoff notification once all batch jobs reach terminal states (uses --notify-session or ORCA_AGENT_SESSION_ID).",
    )
    p_batch.add_argument(
        "--notify-session",
        default=None,
        help="Explicit target Orca session ID for batch aggregate terminal notification (automatically enables notification).",
    )
    p_batch.add_argument(
        "--item",
        default=None,
        help="Bind one Orca item for the whole batch: existing item number, or 'auto' to create one in the current bot chat before dispatch.",
    )
    p_batch.add_argument(
        "--item-title",
        default=None,
        help="Optional title override for --item auto.",
    )
    p_batch.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_wait = sub.add_parser("wait", parents=[common_cfg], help="Wait for async jobs with 35s retry and auto-rescue.")
    p_wait.add_argument("job_ids", nargs="*", help="Optional positional job IDs.")
    p_wait.add_argument("--job-id", action="append", default=[], help="Job ID(s) to wait on (repeatable or comma-separated).")
    p_wait.add_argument("--all-active", action="store_true", help="Wait for all currently active jobs.")
    p_wait.add_argument("--any", dest="any_mode", action="store_true", help="Return as soon as any monitored job reaches a terminal state.")
    p_wait.add_argument(
        "--timeout",
        type=int,
        default=None,
        help=(
            "Observe-only wait window in seconds from now: observe up to N seconds and return "
            "latest status without modifying on-disk job state or killing running/queued jobs "
            "(default: honor each job's timeout_sec from dispatched_at)."
        ),
    )
    p_wait.add_argument(
        "--seal-on-timeout",
        action="store_true",
        default=False,
        help="Explicitly seal still-active jobs as 'timeout' on disk when --timeout elapses (legacy destructive behavior).",
    )
    p_wait.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    p_wait.add_argument(
        "--watchdog-sec",
        type=int,
        default=DEFAULT_WATCHDOG_SEC,
        help=(
            "Seconds after dispatch with zero bridge calls before re-dispatching during wait "
            "(zero-call retry only; idle-stall nudges use rescue --idle-sec / keeper --rescue-idle-sec)."
        ),
    )
    p_wait.add_argument("--poll-sec", type=float, default=DEFAULT_POLL_SEC)
    p_wait.add_argument("--no-rescue", action="store_true", help="Disable automatic hang/dialog rescue during wait.")
    p_wait.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_rescue = sub.add_parser(
        "rescue",
        parents=[common_cfg],
        help="Inspect idle running jobs and auto-approve verified bridge dialogs or nudge stalled turns.",
    )
    p_rescue.add_argument("job_ids", nargs="*", help="Optional positional job IDs.")
    p_rescue.add_argument("--job-id", action="append", default=[], help="Job ID(s) to rescue (repeatable or comma-separated).")
    p_rescue.add_argument("--all-active", action="store_true", help="Inspect all idle running bridge jobs.")
    p_rescue.add_argument("--idle-sec", type=float, default=DEFAULT_RESCUE_IDLE_SEC)
    p_rescue.add_argument("--max-nudges", type=int, default=DEFAULT_RESCUE_MAX_NUDGES)
    p_rescue.add_argument("--stale-reap-sec", type=float, default=DEFAULT_STALE_REAP_SEC)
    p_rescue.add_argument(
        "--deadline-reap-grace-sec",
        type=float,
        default=DEFAULT_DEADLINE_REAP_GRACE_SEC,
    )
    p_rescue.add_argument(
        "--max-jobs",
        type=int,
        default=None,
        help="Maximum oldest idle jobs to inspect in this run (default: inspect all).",
    )
    p_rescue.add_argument(
        "--skip-on-lock-busy",
        action="store_true",
        help="Yield immediately if UI/AccountLock is busy instead of waiting (defaults --lock-timeout to 2.0s).",
    )
    p_rescue.add_argument(
        "--lock-timeout",
        type=float,
        default=None,
        help="Max seconds to wait for UI/AccountLock (default: 2.0 with --skip-on-lock-busy, else 600.0).",
    )
    p_rescue.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_status = sub.add_parser("status", parents=[common_cfg], help="Inspect registered jobs and telemetry.")
    p_status.add_argument("--job-id", action="append", default=[], help="Filter specific job_id (repeatable).")
    p_status.add_argument("--active-only", action="store_true", help="Show only unfinished active jobs.")
    p_status.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_doctor = sub.add_parser("doctor", parents=[common_cfg], help="Check bridge, public MCP ping, browser driver (Orca/CDP), and DC fallback.")
    p_doctor.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_login = sub.add_parser(
        "login",
        parents=[common_cfg],
        help="Open visible official Chrome for acct-<N> to complete Gemini login interactively.",
    )
    p_login.add_argument("--account", type=int, required=True, help="Account index N (profile acct-<N>).")
    p_login.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_LOGIN_TIMEOUT_SEC,
        help="Max seconds to wait for Gemini login completion (default: 300).",
    )
    p_login.add_argument(
        "--register",
        action="store_true",
        help="Automatically add/enable this account in config.json's accounts list after login succeeds.",
    )
    p_login.add_argument(
        "--url",
        default=DEFAULT_LOGIN_URL,
        help="Initial Gemini URL to open (default: https://gemini.google.com/app).",
    )
    p_login.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    cfg = bridge_server.load_config(getattr(args, "config", None))
    cdp_driver.enrich_config(cfg, driver_override=getattr(args, "driver", None))

    if args.command == "run":
        return _cmd_run(args, cfg)
    if args.command == "batch":
        return _cmd_batch(args, cfg)
    if args.command == "wait":
        return _cmd_wait(args, cfg)
    if args.command == "rescue":
        return _cmd_rescue(args, cfg)
    if args.command == "status":
        return _cmd_status(args, cfg)
    if args.command == "doctor":
        return _cmd_doctor(args, cfg)
    if args.command == "login":
        return _cmd_login(args, cfg)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
