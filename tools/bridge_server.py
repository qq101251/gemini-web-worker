#!/usr/bin/env python3
"""Local isolated StreamableHTTP MCP bridge for Gemini web workers.

Zero third-party dependencies (Python 3.11+ standard library only).
Reads runtime settings from an external config file (default:
~/.orca/gemini-web-worker/config.json, override via GWW_CONFIG).
"""

from __future__ import annotations

import argparse
import ast
import ctypes
import difflib
import fnmatch
import hmac
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping
from urllib.parse import urlparse

if os.name == "nt":
    import msvcrt
else:
    import fcntl

PROTOCOL_VERSION = "2025-11-25"
SERVER_VERSION = "2.0.0"

DEFAULT_CONFIG_PATH = Path.home() / ".orca" / "gemini-web-worker" / "config.json"
DEFAULT_BRIDGE_APP_NAME = "Orca Local Worktree Bridge"
DEFAULT_DC_APP_NAME = "Desktop Commander Remote Mcp"
DEFAULT_MAX_CHARS_PER_FILE = 60000
DEFAULT_MAX_MATCHES = 200
DEFAULT_COMMAND_TIMEOUT_SEC = 120
DEFAULT_CLAIM_PREVIEW_FILES = 200
DEFAULT_COMPACT_THRESHOLD_CHARS = 8192
MAX_ASYNC_WAIT_SEC = 25.0
WIN_MAX_SHELL_CMD_LEN = 7500
ASYNC_CMD_MAX_BUFFER_CHARS = 256 * 1024  # 256 KiB per stream
ASYNC_CMD_TERMINAL_TTL_SEC = 300.0
ASYNC_CMD_WATCHDOG_INTERVAL_SEC = 3.0

MIN_SECRET_TOKEN_LEN = 20
REQUEST_READ_TIMEOUT_SEC = 30.0
MAX_BODY_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_LINE_BYTES = 8 * 1024  # 8 KiB

SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SKIP_WALK_DIRS = frozenset({
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    ".next",
    ".turbo",
    ".pytest_cache",
    "coverage",
    ".mypy_cache",
})
BLOCKED_PATH_PARTS_LOWER = frozenset({
    ".ssh",
    ".aws",
    ".gnupg",
    "secrets",
})
SAFE_ENV_TEMPLATE_NAMES = frozenset({".env.example", ".env.sample", ".env.template"})
SENSITIVE_FILE_EXTENSIONS = frozenset({".pem", ".key", ".p12", ".pfx", ".kdbx"})
SENSITIVE_FILE_EXACT_LOWER = frozenset({".netrc", "_netrc", ".npmrc", ".git-credentials"})
SENSITIVE_FILE_PREFIXES_LOWER = ("id_rsa", "id_ed25519")
TERMINAL_JOB_STATUSES = frozenset({"done", "timeout", "cancelled", "failed"})

PLACEHOLDER_SECRET_RE = re.compile(
    r"(?i)(?:[<>]|(?:^|[/\-_])(?:placeholder|changeme|your[-_]?secret|replace[-_]?me|random[-_]?secret|todo|example)(?:$|[/\-_]))"
)

GIT_PUSH_RE = re.compile(
    r"(?i)(?:^|[\s;&|`$()'\"])git\s+(?:-[A-Za-z]\s+\S+\s+|--[A-Za-z0-9-]+(?:=\S+)?\s+)*push\b"
)

ALWAYS_BLOCKED_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "destructive_format",
        re.compile(
            r"(?i)(?:(?:^|[;&|\n]\s*|cmd(?:\.exe)?\s+/c\s+|powershell(?:\.exe)?\s+[^\n;|&]*)(?:format(?:\.com)?|format-volume)\b|\bformat(?:\.com)?\s+[a-z]:)"
        ),
    ),
    (
        "system_power_or_registry",
        re.compile(r"(?i)\b(?:shutdown|restart-computer|stop-computer|reg\s+add|reg\s+delete)\b"),
    ),
    (
        "sensitive_credentials",
        re.compile(r"(?i)(?:bitwarden|id_rsa|id_ed25519|library\.json|\.dpapi\b|\bdpapi\b)"),
    ),
    (
        "sensitive_secret_dirs",
        re.compile(r"(?i)(?:^|[\s\"'/\\])(?:\.ssh|\.aws|\.gnupg)(?:$|[\s\"'/\\])"),
    ),
    (
        "drive_root_recursive_delete",
        re.compile(
            r"(?i)(?:\brm\s+[^\n;|&]*-[^\n;|&]*r[^\n;|&]*\s+(?:/(?:\*|\s|$)|[a-z]:[/\\](?:\*|\s|$))"
            r"|\bremove-item\b[^\n;|&]*-recurse[^\n;|&]*[a-z]:[/\\](?:[\s\"'\*]|$)"
            r"|\bremove-item\b[^\n;|&]*[a-z]:[/\\][^\n;|&]*-recurse\b"
            r"|\b(?:rmdir|rd|del|erase)\b[^\n;|&]*(?:/[sq]|-recurse)[^\n;|&]*[a-z]:[/\\](?:[\s\"'\*]|$))"
        ),
    ),
    (
        "local_control_ports",
        re.compile(
            r"(?i)(?:127\.0\.0\.1|localhost|\[::1\]|::1)\s*[:\s]\s*(?:18791|13427|7890|7897|3425)\b"
            r"|\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|nc|ncat|telnet|test-netconnection|tnc)\b"
            r"[^\n;|&]*\b(?:18791|13427|7890|7897|3425)\b"
        ),
    ),
)

PEM_BEGIN_LINE_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PEM_END_LINE_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
PEM_FULL_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
PEM_TRUNCATED_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{40,}"
)
STREAM_SECRET_OVERLAP_CHARS = 1024
STREAM_LONG_LINE_COMMIT_TRIGGER = 3072
STREAM_TOKEN_DELIM_RE = re.compile(r"[\s\"'`,;}\]\r\n]")
STREAM_REDACTED_END_RE = re.compile(
    r"\[REDACTED(?:_API_KEY|_GH_TOKEN|_AWS_KEY)?\]$"
)

# Output and error secret redaction patterns (precision-tuned to avoid corrupting SHA-256 or variable names).
SECRET_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (PEM_FULL_BLOCK_RE, "[REDACTED_PRIVATE_KEY]"),
    (PEM_TRUNCATED_BLOCK_RE, "[REDACTED_PRIVATE_KEY]"),
    (
        re.compile(
            r'(?i)("(?:authorization|proxy-authorization)"\s*:\s*")((?:Bearer|Basic|Token|Digest)\s+[^"\r\n]{6,})(")'
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(r'(?i)("(?:set-cookie|cookie)"\s*:\s*")([^"\r\n]{6,})(")'),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r'(?i)("(?:x-api-key|api[_-]?key|secret[_-]?key|access[_-]?key|access[_-]?token'
            r'|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|token)"\s*:\s*")'
            r'([^"\r\n]{6,})(")'
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r"(?i)(\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token|Digest)\s+)([^\s\"'`,;}\]]{6,})"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)((?:^|[\r\n])\s*(?:Set-Cookie|Cookie)\s*:\s*)([^\r\n]+)"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(\b(?:Set-Cookie|Cookie)\s*:\s*)([^\r\n\"'=;,\s]+=[^\r\n\"']+)"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"\b__Secure-[13]PSID(?:TS|CC)?=[^\s;\"',]+"),
        "[REDACTED_COOKIE]",
    ),
    (
        re.compile(
            r"(?i)(\bx-api-key\s*[:=]\s*[\"']?)([^\s\"'`,;}\]]{6,})"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r'(?i)(\b(?:[A-Z0-9_]*?(?:API_?KEY|SECRET_?KEY|ACCESS_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN'
            r'|REFRESH_?TOKEN|PRIVATE_?KEY|CLIENT_?SECRET|PASSWORD|PASSWD)|TOKEN|[A-Z0-9_]+_TOKEN)\s*=\s*")'
            r'([^"\r\n]{6,})(")'
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r"(?i)(\b(?:[A-Z0-9_]*?(?:API_?KEY|SECRET_?KEY|ACCESS_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN"
            r"|REFRESH_?TOKEN|PRIVATE_?KEY|CLIENT_?SECRET|PASSWORD|PASSWD)|TOKEN|[A-Z0-9_]+_TOKEN)\s*=\s*')"
            r"([^'\r\n]{6,})(')"
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r"(?i)(\b(?:[A-Z0-9_]*?(?:API_?KEY|SECRET_?KEY|ACCESS_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN"
            r"|REFRESH_?TOKEN|PRIVATE_?KEY|CLIENT_?SECRET|PASSWORD|PASSWD)|TOKEN|[A-Z0-9_]+_TOKEN)\s*=\s*)"
            r"(?!True\b|False\b|None\b|null\b|undefined\b|os\.|sys\.|env\.|process\.|self\.|cfg\.|args\.)"
            r"([A-Za-z0-9_./+:@%=-]{6,})(?![A-Za-z0-9_]*\()"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED_GH_TOKEN]",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        re.compile(
            r"([a-zA-Z][a-zA-Z0-9+.-]{1,15}://)([^/\s:@\"'`<>]*):([^/\s@\"'`<>]+)@"
        ),
        r"\1[REDACTED]:[REDACTED]@",
    ),
)

PURE_SLEEP_CMD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^\s*sleep\s+\d+(?:\.\d+)?[smhd]?\s*$"),
    re.compile(
        r"(?i)^\s*(?:(?:powershell|pwsh)(?:\.exe)?\s+(?:-[A-Za-z]+\s+)*-c(?:ommand)?\s+[\"']?)?"
        r"start-sleep\b(?:\s+-(?:seconds|s|milliseconds|m))?\s+\d+(?:\.\d+)?[\"']?\s*$"
    ),
    re.compile(r"(?i)^\s*timeout(?:\.exe)?\s+/t\s+\d+(?:\s+/nobreak)?(?:\s*>\s*nul)?\s*$"),
    re.compile(
        r"(?i)^\s*ping(?:\.exe)?\s+(?:-[nc]\s+\d+\s+(?:127\.0\.0\.1|localhost)|(?:127\.0\.0\.1|localhost)\s+-[nc]\s+\d+)"
        r"(?:\s*>\s*(?:nul|/dev/null))?(?:\s+2>&1)?\s*$"
    ),
)

ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
CLIXML_BLOCK_RE = re.compile(
    r"(?:#<\s*CLIXML\r?\n?)?<Objs\b[^>]*>[\s\S]*?</Objs>\r?\n?"
)
HIGH_SIGNAL_LINE_RE = re.compile(
    r"(?i)(?:\b(?:FAIL|FAILED|ERROR|EXCEPTION|TRACEBACK|ASSERTIONERROR|PANIC|FATAL)\b"
    r"|error\s+TS\d+|error\[E\d+\]|^\s*Ran\s+\d+\s+tests|^\s*OK\b|^\s*E\s+|^\s*File\s+\")"
)

# Readonly mode allows ONLY shell=False read-only git inspection commands.
READONLY_SHELL_META_RE = re.compile(r"[;|&><`\r\n]|\$\(")
READONLY_GIT_SAFE_GLOBAL_FLAGS = frozenset({
    "--no-pager",
    "--literal-pathspecs",
    "--no-optional-locks",
})
READONLY_GIT_SUBCOMMANDS = frozenset({"status", "diff", "log", "show", "rev-parse"})
READONLY_GIT_FORBIDDEN_FLAGS = frozenset({
    "-c",
    "-C",
    "-o",
    "--config",
    "--config-env",
    "--exec-path",
    "--git-dir",
    "--work-tree",
    "--upload-pack",
    "--no-index",
    "--output",
    "--ext-diff",
    "--textconv",
    "--exec",
    "--paginate",
})
READONLY_GIT_FORBIDDEN_PREFIXES = (
    "--output=",
    "--config=",
    "--config-env=",
    "--exec-path=",
    "--git-dir=",
    "--work-tree=",
    "--upload-pack=",
    "--exec=",
    "-c",
    "-C",
    "-o",
)

SENSITIVE_ENV_DENY_RE = re.compile(
    r"(?i)(?:^BITWARDEN|^BW_|^AWS_|^AZURE_|^GCP_|^GOOGLE_APPLICATION_CREDENTIALS$"
    r"|^SSH_AUTH_SOCK$|^SSH_AGENT_PID$|^GH_|^GITHUB_|^GWW_|^DOCKER_AUTH"
    r"|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|API_?KEY|ACCESS_KEY|AUTH_KEY|KEY)"
)

ALLOWED_ENV_KEYS = frozenset({
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "CI",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "SYSTEMDRIVE",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "VIRTUAL_ENV",
})
ALLOWED_ENV_PREFIXES = ("NODE_", "NPM_", "PNPM_", "PYTHON", "CONDA_")

_LOCK_GUARD = threading.Lock()
_IN_PROCESS_LOCKS: dict[str, threading.Lock] = {}


def _get_in_process_lock(lock_key: str) -> threading.Lock:
    with _LOCK_GUARD:
        lock = _IN_PROCESS_LOCKS.get(lock_key)
        if lock is None:
            lock = threading.Lock()
            _IN_PROCESS_LOCKS[lock_key] = lock
        return lock


class PersistentFileLock:
    """Cross-process + cross-thread persistent OS file lock (msvcrt / flock)."""

    def __init__(
        self,
        lock_path: Path | str,
        *,
        timeout_sec: float = 120.0,
        poll_sec: float = 0.05,
    ) -> None:
        self.lock_path = Path(lock_path)
        self.lock_dir = self.lock_path.parent
        self.timeout_sec = max(0.05, float(timeout_sec))
        self.poll_sec = max(0.01, float(poll_sec))
        self._thread_lock = _get_in_process_lock(str(self.lock_path.resolve()))
        self._thread_acquired = False
        self._handle: Any = None

    def _try_lock_handle(self, handle: Any) -> bool:
        try:
            if os.name == "nt":
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def acquire(self) -> None:
        self.lock_dir.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_sec
        while True:
            if self._thread_lock.acquire(blocking=False):
                self._thread_acquired = True
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Timed out waiting for lock {self.lock_path} after {self.timeout_sec:.1f}s"
                )
            time.sleep(min(self.poll_sec, max(0.01, deadline - time.monotonic())))

        handle = None
        try:
            handle = open(self.lock_path, "a+b")
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\x00")
                handle.flush()
            while True:
                if self._try_lock_handle(handle):
                    self._handle = handle
                    return
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out waiting for OS lock {self.lock_path} after {self.timeout_sec:.1f}s"
                    )
                time.sleep(min(self.poll_sec, max(0.01, deadline - time.monotonic())))
        except Exception:
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
            if self._thread_acquired:
                self._thread_acquired = False
                self._thread_lock.release()
            raise

    def touch(self) -> None:
        """Retained as no-op for caller compatibility; OS kernel holds the lock."""

    def release(self) -> None:
        handle = self._handle
        self._handle = None
        if handle is not None:
            try:
                if os.name == "nt":
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                handle.close()
            except OSError:
                pass
        if self._thread_acquired:
            self._thread_acquired = False
            self._thread_lock.release()

    def __enter__(self) -> PersistentFileLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def job_lock(
    state_dir: Path | str, job_id: str, *, timeout_sec: float = 120.0
) -> PersistentFileLock:
    """Return the shared cross-process lock <state_dir>/locks/job_<job_id>.lock."""
    jid = validate_job_id(job_id)
    return PersistentFileLock(Path(state_dir) / "locks" / f"job_{jid}.lock", timeout_sec=timeout_sec)

def _get_file_write_lock(path: Path) -> threading.Lock:
    """Return an in-process mutex keyed by canonical normalized file path."""
    return _get_in_process_lock("file:" + os.path.normcase(str(path.resolve())))


def _parse_bool_arg(args: Mapping[str, Any], key: str, default: bool | None = False) -> bool | None:
    """Strictly parse a boolean tool argument (refuses truthy strings like 'false')."""
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool):
        return val
    raise ValueError(f"{key} must be a boolean (got {type(val).__name__}: {val!r})")


def _parse_int_arg(
    args: Mapping[str, Any], key: str, default: int, *, minimum: int | None = None
) -> int:
    if key not in args or args[key] is None:
        val = default
    else:
        raw = args[key]
        if isinstance(raw, bool):
            raise ValueError(f"{key} must be an integer (got boolean {raw!r})")
        try:
            val = int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{key} must be an integer (got {raw!r})") from exc
    if minimum is not None and val < minimum:
        raise ValueError(f"{key} must be >= {minimum}")
    return val


def redact_pem_preserve_lines(text: str) -> str:
    """Replace multiline PEM private key blocks line-for-line so line numbers remain intact."""
    if not text or "PRIVATE KEY-----" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        line_count = max(1, match.group(0).count("\n") + 1)
        return "\n".join(["[REDACTED_PRIVATE_KEY]"] * line_count)

    out = PEM_FULL_BLOCK_RE.sub(_repl, text)
    out = PEM_TRUNCATED_BLOCK_RE.sub(_repl, out)
    return out


def redact_output_secrets(text: str, *, secret_path: str = "") -> str:
    """Redact common credentials, tokens, private keys, and URL passwords from output/errors.

    Designed to leave ordinary SHA-256 hex digests, Git SHAs, and code variable names untouched.
    """
    if not text:
        return text
    out = str(text)
    if secret_path and secret_path in out:
        out = out.replace(secret_path, "/mcp/[redacted]")
    for rx, repl in SECRET_REDACTION_PATTERNS:
        out = rx.sub(repl, out)
    return out


def is_pure_sleep_command(command: str) -> bool:
    """Return True if `command` is purely an idle sleep/wait shell invocation."""
    cmd = (command or "").strip()
    if not cmd:
        return False
    return any(rx.match(cmd) for rx in PURE_SLEEP_CMD_PATTERNS)


def clean_terminal_output(text: str) -> str:
    """Strip PowerShell CLIXML progress blocks, ANSI escapes, and CR spinner noise."""
    if not text:
        return ""
    cleaned = CLIXML_BLOCK_RE.sub("", text)
    cleaned = cleaned.replace("#< CLIXML\r\n", "").replace("#< CLIXML\n", "").replace("#< CLIXML", "")
    cleaned = ANSI_ESCAPE_RE.sub("", cleaned)
    cleaned = cleaned.replace("\r\n", "\n")
    if "\r" in cleaned:
        cleaned = "\n".join(line.rsplit("\r", 1)[-1] for line in cleaned.split("\n"))
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned


def compact_command_output(
    text: str, *, threshold: int = DEFAULT_COMPACT_THRESHOLD_CHARS
) -> tuple[str, bool]:
    """Compress verbose test/build output (>threshold chars) while keeping head, errors, and tail."""
    if not text or threshold <= 0 or len(text) <= threshold:
        return text, False
    lines = text.splitlines()
    if len(lines) <= 90:
        head_budget = max(1000, threshold // 3)
        tail_budget = max(1000, threshold - head_budget - 120)
        omitted = len(text) - head_budget - tail_budget
        if omitted <= 0:
            return text, False
        return (
            text[:head_budget]
            + f"\n... [compacted {omitted} chars omitted] ...\n"
            + text[-tail_budget:],
            True,
        )

    head_lines: list[str] = []
    head_chars = 0
    for line in lines[:40]:
        if head_chars + len(line) + 1 > 2400 and head_lines:
            break
        head_lines.append(line)
        head_chars += len(line) + 1

    tail_lines: list[str] = []
    tail_chars = 0
    for line in reversed(lines[len(head_lines) :]):
        if len(tail_lines) >= 50 or (tail_chars + len(line) + 1 > 3200 and tail_lines):
            break
        tail_lines.append(line)
        tail_chars += len(line) + 1
    tail_lines.reverse()

    mid_start = len(head_lines)
    mid_end = max(mid_start, len(lines) - len(tail_lines))
    signal_lines: list[str] = []
    signal_chars = 0
    for idx in range(mid_start, mid_end):
        line = lines[idx]
        if HIGH_SIGNAL_LINE_RE.search(line):
            entry = f"L{idx + 1}: {line[:300]}"
            if signal_chars + len(entry) + 1 > 2400:
                break
            signal_lines.append(entry)
            signal_chars += len(entry) + 1

    omitted_lines = max(0, (mid_end - mid_start) - len(signal_lines))
    parts = ["\n".join(head_lines)]
    if signal_lines:
        parts.append(
            f"... [compacted {omitted_lines} non-signal lines; high-signal excerpts below] ...\n"
            + "\n".join(signal_lines)
        )
    else:
        parts.append(f"... [compacted {omitted_lines} lines omitted] ...")
    parts.append("\n".join(tail_lines))
    return "\n".join(parts), True


def _find_brace_block_end(lines: list[str], start_idx: int) -> int:
    depth = 0
    seen_open = False
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        for ch in line:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return idx + 1
        if not seen_open and idx > start_idx + 3 and ";" in line:
            return idx + 1
    return min(len(lines), start_idx + 1)


def extract_file_outline(path: Path, text: str) -> list[dict[str, Any]]:
    """Lightweight stdlib-only outline extractor (Python AST + TS/JS/Go/Rust/Markdown regex)."""
    suffix = path.suffix.lower()
    lines = text.splitlines()
    entries: list[dict[str, Any]] = []

    if suffix == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            tree = None
        if tree is not None:
            def _visit_body(stmts: list[ast.stmt], prefix: str = "") -> None:
                for node in stmts:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        full_name = f"{prefix}{node.name}" if prefix else node.name
                        kind = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                        start_l = int(getattr(node, "lineno", 1))
                        end_l = int(getattr(node, "end_lineno", start_l) or start_l)
                        sig = lines[start_l - 1].strip() if 1 <= start_l <= len(lines) else f"{kind} {node.name}"
                        entries.append(
                            {
                                "name": full_name,
                                "short_name": node.name,
                                "kind": kind,
                                "start_line": start_l,
                                "end_line": end_l,
                                "signature": sig[:160],
                            }
                        )
                    elif isinstance(node, ast.ClassDef):
                        full_name = f"{prefix}{node.name}" if prefix else node.name
                        start_l = int(getattr(node, "lineno", 1))
                        end_l = int(getattr(node, "end_lineno", start_l) or start_l)
                        sig = lines[start_l - 1].strip() if 1 <= start_l <= len(lines) else f"class {node.name}"
                        entries.append(
                            {
                                "name": full_name,
                                "short_name": node.name,
                                "kind": "class",
                                "start_line": start_l,
                                "end_line": end_l,
                                "signature": sig[:160],
                            }
                        )
                        _visit_body(node.body, prefix=f"{full_name}.")
            _visit_body(tree.body)
            return entries

    if suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        pat = re.compile(
            r"^\s*(?:export\s+(?:default\s+)?)?"
            r"(?:(?P<kind>async\s+function|function|class|interface|type|enum)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
            r"|(?:const|let|var)\s+(?P<arrow>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>)"
        )
        for idx, line in enumerate(lines):
            m = pat.match(line)
            if not m:
                continue
            name = m.group("name") or m.group("arrow")
            kind = m.group("kind") or "const=>"
            if not name:
                continue
            end_l = _find_brace_block_end(lines, idx)
            entries.append(
                {
                    "name": name,
                    "short_name": name,
                    "kind": kind,
                    "start_line": idx + 1,
                    "end_line": end_l,
                    "signature": line.strip()[:160],
                }
            )
        return entries

    if suffix == ".go":
        pat = re.compile(
            r"^\s*(?:func\s+(?:\([^)]*\)\s*)?(?P<fn>[A-Za-z_][A-Za-z0-9_]*)\s*\(|type\s+(?P<tp>[A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b)"
        )
        for idx, line in enumerate(lines):
            m = pat.match(line)
            if not m:
                continue
            name = m.group("fn") or m.group("tp")
            kind = "func" if m.group("fn") else "type"
            if not name:
                continue
            end_l = _find_brace_block_end(lines, idx)
            entries.append(
                {
                    "name": name,
                    "short_name": name,
                    "kind": kind,
                    "start_line": idx + 1,
                    "end_line": end_l,
                    "signature": line.strip()[:160],
                }
            )
        return entries

    if suffix == ".rs":
        pat = re.compile(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?P<kind>fn|struct|enum|trait|impl)\s+(?:<[^>]+>\s*)?(?P<name>[A-Za-z_][A-Za-z0-9_:]*)"
        )
        for idx, line in enumerate(lines):
            m = pat.match(line)
            if not m:
                continue
            name = m.group("name")
            kind = m.group("kind")
            end_l = _find_brace_block_end(lines, idx)
            entries.append(
                {
                    "name": name,
                    "short_name": name,
                    "kind": kind,
                    "start_line": idx + 1,
                    "end_line": end_l,
                    "signature": line.strip()[:160],
                }
            )
        return entries

    if suffix in (".md", ".markdown"):
        headings: list[tuple[int, int, str]] = []
        for idx, line in enumerate(lines):
            m = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
            if m:
                headings.append((idx + 1, len(m.group(1)), m.group(2).strip()))
        for i, (start_l, lvl, title) in enumerate(headings):
            end_l = len(lines)
            for next_l, next_lvl, _ in headings[i + 1 :]:
                if next_lvl <= lvl:
                    end_l = next_l - 1
                    break
            entries.append(
                {
                    "name": title,
                    "short_name": title,
                    "kind": f"h{lvl}",
                    "start_line": start_l,
                    "end_line": max(start_l, end_l),
                    "signature": f"{'#' * lvl} {title}"[:160],
                }
            )
        return entries

    return entries


def resolve_symbol_slice(
    path: Path, text: str, symbol: str
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Find a symbol's line range in `text` using `extract_file_outline`."""
    outline = extract_file_outline(path, text)
    target = (symbol or "").strip()
    if not target or target == "__outline__":
        return outline, None
    for entry in outline:
        if entry["name"] == target:
            return outline, entry
    for entry in outline:
        if entry.get("short_name") == target:
            return outline, entry
    low = target.lower()
    for entry in outline:
        if entry["name"].lower() == low or str(entry.get("short_name") or "").lower() == low:
            return outline, entry
    return outline, None


def find_closest_patch_hint(text: str, old_text: str, *, max_preview_chars: int = 220) -> str:
    """Use difflib.SequenceMatcher sliding window to suggest closest lines when edit_file misses."""
    file_lines = text.splitlines()
    needle_lines = old_text.splitlines()
    if not file_lines or not needle_lines:
        return ""
    window = max(1, len(needle_lines))
    needle_norm = "\n".join(ln.strip() for ln in needle_lines)
    if not needle_norm:
        return ""

    # Narrow candidate start indices for large files so fuzzy search stays fast.
    first_nonempty = next((ln.strip() for ln in needle_lines if ln.strip()), "")
    total_starts = max(1, len(file_lines) - window + 1)
    if total_starts > 800 and first_nonempty:
        scored_starts: list[tuple[float, int]] = []
        for idx, fline in enumerate(file_lines[:total_starts]):
            r = difflib.SequenceMatcher(None, first_nonempty, fline.strip()).quick_ratio()
            if r >= 0.35:
                scored_starts.append((r, idx))
        scored_starts.sort(reverse=True)
        candidates = [idx for _, idx in scored_starts[:200]]
    else:
        candidates = list(range(total_starts))

    best_ratio = 0.0
    best_start = 0
    best_end = 0
    for start in candidates:
        end = min(len(file_lines), start + window)
        chunk_norm = "\n".join(ln.strip() for ln in file_lines[start:end])
        ratio = difflib.SequenceMatcher(None, needle_norm, chunk_norm).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_start = start
            best_end = end

    if best_ratio < 0.45:
        return ""
    snippet = "\n".join(file_lines[best_start:best_end])
    if len(snippet) > max_preview_chars:
        snippet = snippet[:max_preview_chars] + "..."
    snippet = redact_output_secrets(snippet)
    return (
        f"closest_match_hint: lines {best_start + 1}-{best_end} "
        f"(similarity {best_ratio:.0%}): {snippet!r}"
    )


def active_cmds_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "active-cmds.json"


TOOLS: list[dict[str, Any]] = [
    {
        "name": "claim_job",
        "description": (
            "Claim a registered job by job_id (and optional attempt) and retrieve its mode, "
            "readonly flag, active attempt, workspace root, task specification, and capped file preview "
            "(up to 200 files with total_files/files_truncated)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "list_files",
        "description": (
            "Recursively list relative POSIX file paths inside the job workspace "
            "(skips build/cache/vendor dirs and sensitive paths)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "subdir": {"type": "string", "default": ""},
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "read_files",
        "description": (
            "Batch-read UTF-8 text files inside the job workspace. Supports `paths` or per-file `items` "
            "([{path, start_line?, end_line?, symbol?}]), optional `line_numbers` (L<n>:), and "
            "symbol slicing (pass symbol='__outline__' for file outline)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "paths": {"type": "array", "items": {"type": "string"}},
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "start_line": {"type": "integer", "minimum": 1},
                            "end_line": {"type": "integer", "minimum": 1},
                            "symbol": {"type": "string"},
                        },
                        "required": ["path"],
                    },
                },
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
                "symbol": {"type": "string"},
                "line_numbers": {"type": "boolean", "default": False},
                "max_chars_per_file": {
                    "type": "integer",
                    "default": DEFAULT_MAX_CHARS_PER_FILE,
                },
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "grep_files",
        "description": (
            "Fast regex search across text files strictly inside the job workspace (uses ripgrep when "
            "available with Python fallback); supports optional `glob` filter and `output_mode`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "pattern": {"type": "string"},
                "subdir": {"type": "string", "default": ""},
                "glob": {"type": "string"},
                "output_mode": {
                    "type": "string",
                    "enum": ["matches", "files_with_matches"],
                    "default": "matches",
                },
                "max_matches": {"type": "integer", "default": DEFAULT_MAX_MATCHES},
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id", "pattern"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "write_file",
        "description": (
            "Atomically create or overwrite a full UTF-8 text file inside the job workspace "
            "(no line limit; per-file lock; forbidden when job is readonly or terminal)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "path": {"type": "string"},
                "content": {"type": "string"},
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id", "path", "content"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "edit_file",
        "description": (
            "Atomic single or batch (`edits: [{old_text, new_text, replace_all?}]`) search-and-replace "
            "inside an existing workspace file; preserves CRLF/LF and returns closest_match_hint on miss "
            "(forbidden when job is readonly or terminal)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "path": {"type": "string"},
                "old_text": {"type": "string"},
                "new_text": {"type": "string"},
                "replace_all": {"type": "boolean", "default": False},
                "edits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {"type": "string"},
                            "new_text": {"type": "string"},
                            "replace_all": {"type": "boolean", "default": False},
                        },
                        "required": ["old_text", "new_text"],
                    },
                },
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id", "path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "run_command",
        "description": (
            "Run a command in workspace root (or poll an async command via `cmd_id` + `wait_sec`<=25). "
            "Use `background=true` for >30s builds/tests to avoid HTTP timeouts; readonly allows only "
            "shell-free read-only git queries; cleans ANSI/CLIXML and redacts secrets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "command": {"type": "string"},
                "timeout_sec": {
                    "type": "integer",
                    "default": DEFAULT_COMMAND_TIMEOUT_SEC,
                },
                "background": {"type": "boolean", "default": False},
                "cmd_id": {"type": "string"},
                "wait_sec": {"type": "number", "minimum": 0, "maximum": 25},
                "stdout_offset": {"type": "integer", "minimum": 0, "default": 0},
                "stderr_offset": {"type": "integer", "minimum": 0, "default": 0},
                "compact": {"type": "boolean"},
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "submit_done",
        "description": (
            "Complete the job by atomically writing SUMMARY.md first and DONE.json last to output_dir "
            "(accepts `summary_md` or `summary_path` pointing to an existing report inside worktree/output_dir; "
            "allowed even when job is readonly)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "result": {"type": "object"},
                "summary_md": {"type": "string"},
                "summary_path": {"type": "string"},
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id", "result"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


class PayloadTooLargeError(ValueError):
    """Raised when an HTTP request exceeds MAX_BODY_BYTES or MAX_LINE_BYTES."""


class BadRequestFramingError(ValueError):
    """Raised when HTTP framing violates RFC 9112 (short read or truncated chunked stream)."""


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class WindowsJobObject:
    """Win32 Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE."""

    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0001

    def __init__(self) -> None:
        self.handle: int | None = None
        self._k32: Any = None
        if os.name != "nt":
            return
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        k32.CreateJobObjectW.restype = ctypes.c_void_p
        k32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        k32.SetInformationJobObject.restype = ctypes.c_int
        k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.AssignProcessToJobObject.restype = ctypes.c_int
        k32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.TerminateJobObject.restype = ctypes.c_int
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        self._k32 = k32

        hjob = k32.CreateJobObjectW(None, None)
        if not hjob:
            return
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = k32.SetInformationJobObject(
            hjob,
            self.JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            k32.CloseHandle(hjob)
            return
        self.handle = int(hjob)

    def assign(self, proc: Any) -> bool:
        if not self.handle or not self._k32:
            return False
        raw_handle = getattr(proc, "_handle", None)
        opened_handle = None
        try:
            if raw_handle is not None:
                proc_handle = int(raw_handle)
            else:
                pid = getattr(proc, "pid", None)
                if not isinstance(pid, int) or pid <= 0:
                    return False
                opened_handle = self._k32.OpenProcess(
                    self.PROCESS_SET_QUOTA | self.PROCESS_TERMINATE, False, pid
                )
                if not opened_handle:
                    return False
                proc_handle = int(opened_handle)
            return bool(self._k32.AssignProcessToJobObject(self.handle, proc_handle))
        except Exception:
            return False
        finally:
            if opened_handle:
                self._k32.CloseHandle(opened_handle)

    def terminate(self, exit_code: int = 1) -> bool:
        if not self.handle or not self._k32:
            return False
        try:
            return bool(self._k32.TerminateJobObject(self.handle, int(exit_code)))
        except Exception:
            return False

    def close(self) -> None:
        if self.handle and self._k32:
            h = self.handle
            self.handle = None
            try:
                self._k32.CloseHandle(h)
            except Exception:
                pass


def terminate_process_tree(
    proc: Any,
    *,
    job_obj: WindowsJobObject | None = None,
    graceful_timeout: float = 3.0,
    kill_timeout: float = 3.0,
    force_immediately: bool = False,
) -> tuple[bool, str | None]:
    """Terminate a process and its entire descendant tree, verifying exit via wait().

    On Windows without a bound Job Object, runs `taskkill /F /T /PID <pid>` FIRST while
    the parent PID is still alive so descendant processes are not orphaned.
    """
    if proc is None:
        if job_obj is not None:
            job_obj.close()
        return True, None
    if proc.poll() is not None:
        if job_obj is not None:
            job_obj.close()
        return True, None

    errors: list[str] = []
    pid = getattr(proc, "pid", None)

    if os.name == "nt":
        has_valid_job = job_obj is not None and bool(getattr(job_obj, "handle", None))
        if has_valid_job:
            if not force_immediately:
                try:
                    proc.terminate()
                    proc.wait(timeout=max(0.1, float(graceful_timeout)))
                except subprocess.TimeoutExpired:
                    pass
                except Exception as exc:
                    errors.append(f"graceful_terminate: {exc}")
            # Always terminate and close the Job Object to clean any remaining descendants.
            if not job_obj.terminate(1):  # type: ignore[union-attr]
                errors.append("TerminateJobObject returned false")
            job_obj.close()  # type: ignore[union-attr]
            if proc.poll() is None and isinstance(pid, int) and pid > 0:
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(pid)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        check=False,
                        timeout=10,
                    )
                except Exception as exc:
                    errors.append(f"taskkill: {exc}")
        else:
            if job_obj is not None:
                job_obj.close()
            # No Job Object: run taskkill /F /T FIRST while parent PID is still alive!
            if isinstance(pid, int) and pid > 0:
                try:
                    tk = subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(pid)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        check=False,
                        timeout=10,
                    )
                    if tk.returncode != 0 and proc.poll() is None:
                        errors.append(
                            f"taskkill rc={tk.returncode}: {(tk.stderr or tk.stdout or '').strip()}"
                        )
                except Exception as exc:
                    errors.append(f"taskkill: {exc}")
            if proc.poll() is None:
                try:
                    proc.kill()
                except Exception as exc:
                    errors.append(f"kill: {exc}")
    else:
        if not force_immediately:
            try:
                if isinstance(pid, int) and pid > 0:
                    try:
                        os.killpg(pid, signal.SIGTERM)
                    except OSError:
                        proc.terminate()
                else:
                    proc.terminate()
                proc.wait(timeout=max(0.1, float(graceful_timeout)))
                if proc.poll() is not None:
                    return True, None
            except subprocess.TimeoutExpired:
                pass
            except Exception as exc:
                errors.append(f"graceful_terminate: {exc}")

        if isinstance(pid, int) and pid > 0:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except Exception as exc:
                    errors.append(f"kill: {exc}")
        else:
            try:
                proc.kill()
            except Exception as exc:
                errors.append(f"kill: {exc}")

    try:
        proc.wait(timeout=max(0.2, float(kill_timeout)))
    except subprocess.TimeoutExpired:
        errors.append(f"process pid={pid} did not exit within {kill_timeout:.1f}s")
    except Exception as exc:
        errors.append(f"wait: {exc}")

    exited = proc.poll() is not None
    if exited:
        return True, None
    return False, "; ".join(errors) or f"process pid={pid} still running"


def _default_state_dir() -> str:
    if os.name == "nt" and Path("D:/Temp").is_dir():
        return str(Path("D:/Temp/gemini-web-worker"))
    return str(Path(tempfile.gettempdir()) / "gemini-web-worker")


def normalize_secret_path(path: str) -> str:
    cleaned = (path or "").strip()
    if not cleaned:
        return ""
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    if len(cleaned) > 1:
        cleaned = cleaned.rstrip("/")
    return cleaned


def validate_secret_path(path: str) -> str:
    """Validate secret_path; refuse empty, static '/mcp', short (<20), or placeholder paths."""
    norm = normalize_secret_path(path)
    if not norm or norm in ("/", "/mcp"):
        raise ValueError(
            "secret_path is missing or insecure (refusing empty or static '/mcp'); "
            "configure a high-entropy path in external config.json or GWW_SECRET_PATH"
        )
    if PLACEHOLDER_SECRET_RE.search(norm):
        raise ValueError(
            "secret_path contains placeholder text; configure a real random secret path"
        )
    if norm.lower().startswith("/mcp/"):
        token = norm[len("/mcp/") :]
    else:
        token = norm.lstrip("/")
    if len(token) < MIN_SECRET_TOKEN_LEN:
        raise ValueError(
            f"secret_path token too short ({len(token)} chars < {MIN_SECRET_TOKEN_LEN}); "
            "configure a high-entropy secret path"
        )
    if len(set(token)) < 6:
        raise ValueError("secret_path token entropy too low; use a random secret")
    return norm


def redact_request_path(raw_path: str, secret_path: str = "") -> str:
    """Redact secret path segments and query strings before emitting any log output."""
    parsed_path = urlparse(raw_path or "").path
    if parsed_path == "/healthz":
        return "/healthz"
    norm = parsed_path.rstrip("/") if len(parsed_path) > 1 else parsed_path
    if secret_path and hmac.compare_digest(norm, secret_path):
        return "/mcp/[redacted]"
    if norm.startswith("/mcp"):
        return "/mcp/[redacted]"
    return "/[redacted]"


def normalize_origin(origin: str) -> str:
    parsed = urlparse((origin or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        return ""
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    port = parsed.port
    default_port = 80 if parsed.scheme == "http" else 443
    if ":" in host:
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    if port is None or port == default_port:
        return f"{parsed.scheme.lower()}://{host_fmt}"
    return f"{parsed.scheme.lower()}://{host_fmt}:{port}"


def build_allowed_origins(
    *,
    local_host: str = "127.0.0.1",
    local_port: int | None = None,
    extra_origins: list[str] | tuple[str, ...] | None = None,
) -> set[str]:
    allowed: set[str] = {"https://gemini.google.com"}
    if local_port is not None and int(local_port) > 0:
        for candidate in (
            f"http://{local_host}:{int(local_port)}",
            f"http://127.0.0.1:{int(local_port)}",
            f"http://localhost:{int(local_port)}",
        ):
            norm = normalize_origin(candidate)
            if norm:
                allowed.add(norm)
    for item in extra_origins or ():
        norm = normalize_origin(str(item))
        if norm:
            allowed.add(norm)
    return allowed


def is_origin_allowed(origin: str | None, allowed_origins: set[str] | frozenset[str]) -> bool:
    """Per MCP 2025-11-25: allow requests without Origin; validate Origin strictly when present."""
    if origin is None or not str(origin).strip():
        return True
    norm = normalize_origin(str(origin))
    if not norm:
        return False
    return norm in allowed_origins


def sanitize_subprocess_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Allowlist-only subprocess environment filter; strips all unlisted secrets/URLs."""
    source = os.environ if env is None else env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if upper not in ALLOWED_ENV_KEYS and not upper.startswith(ALLOWED_ENV_PREFIXES):
            continue
        if SENSITIVE_ENV_DENY_RE.search(key):
            continue
        cleaned[key] = value
    cleaned.setdefault("PYTHONIOENCODING", "utf-8")
    return cleaned


def normalize_accounts(raw_accounts: Any) -> list[dict[str, Any]]:
    """Normalize configured accounts (supports list[int] or list[dict])."""
    if not raw_accounts:
        return [{"index": 1, "label": "u/1"}]
    if not isinstance(raw_accounts, list):
        raise ValueError("config 'accounts' must be a list")
    normalized: list[dict[str, Any]] = []
    seen: set[int] = set()
    for item in raw_accounts:
        if isinstance(item, bool):
            raise ValueError(f"Invalid account entry: {item!r}")
        if isinstance(item, int):
            idx = item
            label = f"u/{idx}"
            enabled = True
        elif isinstance(item, dict):
            if "index" not in item or isinstance(item["index"], bool):
                raise ValueError(f"Account dict missing integer 'index': {item!r}")
            idx = int(item["index"])
            enabled = bool(item.get("enabled", True))
            label = str(item.get("label") or f"u/{idx}")
        else:
            raise ValueError(f"Invalid account entry: {item!r}")
        if idx < 0:
            raise ValueError(f"Account index must be >= 0, got {idx}")
        if not enabled or idx in seen:
            continue
        seen.add(idx)
        normalized.append({"index": idx, "label": label})
    if not normalized:
        raise ValueError("config 'accounts' has no enabled accounts")
    return normalized


def account_indices(cfg: dict[str, Any]) -> list[int]:
    return [entry["index"] for entry in normalize_accounts(cfg.get("accounts"))]


def resolve_config_path(config_path: str | Path | None = None) -> Path:
    if config_path is not None:
        return Path(config_path).expanduser()
    env_path = os.environ.get("GWW_CONFIG", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return DEFAULT_CONFIG_PATH


def load_config(
    config_path: str | Path | None = None, *, require_file: bool = False
) -> dict[str, Any]:
    path = resolve_config_path(config_path)
    raw: dict[str, Any] = {}
    config_exists = path.is_file()
    if config_exists:
        loaded = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Config file must contain a JSON object: {path}")
        raw = loaded
    elif require_file:
        raise FileNotFoundError(f"Config file not found: {path}")

    local_port = int(raw.get("local_port", 18791))
    remote_port = int(raw.get("remote_port", local_port))
    ssh_host = str(raw.get("remote_ssh_host") or raw.get("ssh_host") or "").strip()
    secret_raw = os.environ.get("GWW_SECRET_PATH") or str(raw.get("secret_path") or "")
    secret_path = normalize_secret_path(secret_raw)
    state_dir = str(
        os.environ.get("GWW_STATE_DIR") or raw.get("state_dir") or _default_state_dir()
    )
    allowed_origins_raw = raw.get("allowed_origins")
    allowed_origins = (
        [str(x) for x in allowed_origins_raw] if isinstance(allowed_origins_raw, list) else []
    )

    cfg: dict[str, Any] = {
        "config_path": str(path),
        "config_exists": config_exists,
        "local_host": str(raw.get("local_host") or "127.0.0.1"),
        "local_port": local_port,
        "remote_ssh_host": ssh_host,
        "remote_port": remote_port,
        "secret_path": secret_path,
        "public_url": str(raw.get("public_url") or "").strip(),
        "allowed_origins": allowed_origins,
        "bridge_app_name": str(raw.get("bridge_app_name") or DEFAULT_BRIDGE_APP_NAME).strip(),
        "dc_app_name": str(raw.get("dc_app_name") or DEFAULT_DC_APP_NAME).strip(),
        "state_dir": state_dir,
        "default_backend": str(raw.get("default_backend") or "bridge").strip().lower(),
        "default_model": str(raw.get("default_model") or "neon").strip().lower(),
        "accounts": normalize_accounts(raw.get("accounts")),
    }
    return cfg


def validate_job_id(job_id: str) -> str:
    jid = str(job_id or "").strip()
    if not jid or ".." in jid or not SAFE_JOB_ID_RE.match(jid):
        raise ValueError(
            f"Invalid job_id {job_id!r}: must match {SAFE_JOB_ID_RE.pattern} without '..'"
        )
    return jid


def jobs_dir_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "jobs"


def calls_dir_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "calls"


def job_file_path(state_dir: Path | str, job_id: str) -> Path:
    jid = validate_job_id(job_id)
    return jobs_dir_path(state_dir) / f"{jid}.json"


def call_log_path(state_dir: Path | str, job_id: str) -> Path:
    jid = validate_job_id(job_id)
    return calls_dir_path(state_dir) / f"{jid}.jsonl"


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=f".tmp.{uuid.uuid4().hex[:8]}", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "nt":
            # Retry briefly on transient Windows WinError 5/32 sharing collisions during os.replace.
            last_err: OSError | None = None
            for attempt in range(12):
                try:
                    os.replace(tmp_path, path)
                    last_err = None
                    break
                except PermissionError as exc:
                    if getattr(exc, "winerror", None) not in (5, 32):
                        raise
                    last_err = exc
                    time.sleep(min(0.05, 0.01 * (attempt + 1)))
            if last_err is not None:
                raise last_err
        else:
            os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, obj: Any) -> None:
    atomic_write_text(path, json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def create_job_record_exclusive(state_dir: Path | str, job: dict[str, Any]) -> Path:
    """Atomically create <state_dir>/jobs/<job_id>.json via O_CREAT|O_EXCL; reject duplicates."""
    jid = validate_job_id(job["job_id"])
    path = job_file_path(state_dir, jid)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = dict(job)
    record["job_id"] = jid
    payload = json.dumps(record, ensure_ascii=False, indent=2) + "\n"
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError as exc:
        raise FileExistsError(f"Job already exists and cannot be overwritten: {jid}") from exc
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def _is_safe_env_template(name: str) -> bool:
    return (name or "").lower() in SAFE_ENV_TEMPLATE_NAMES


def _is_sensitive_part(part: str) -> bool:
    low = (part or "").lower()
    if not low:
        return False
    if low in BLOCKED_PATH_PARTS_LOWER:
        return True
    if low.startswith(".env"):
        return not _is_safe_env_template(low)
    if low in SENSITIVE_FILE_EXACT_LOWER:
        return True
    if any(low.startswith(pref) for pref in SENSITIVE_FILE_PREFIXES_LOWER):
        return True
    _, ext = os.path.splitext(low)
    if ext in SENSITIVE_FILE_EXTENSIONS:
        return True
    return False


def _has_sensitive_part_sequence(parts: tuple[str, ...] | list[str]) -> bool:
    lowered = [str(p).lower() for p in parts]
    for idx, part in enumerate(lowered):
        if _is_sensitive_part(part):
            return True
        if part == ".git" and idx + 1 < len(lowered) and lowered[idx + 1] == "config":
            return True
    return False


def _validate_raw_path_hygiene(raw: str) -> None:
    if "\x00" in raw:
        raise PermissionError("NUL byte in path is blocked")
    # Allow a single Windows drive letter prefix like C:\..., block any other colon (NTFS ADS).
    tail = raw[2:] if re.match(r"^[A-Za-z]:", raw) else raw
    if ":" in tail:
        raise PermissionError(f"NTFS alternate data stream / colon path blocked: {raw}")
    # Block Windows trailing dots or trailing spaces on any path segment.
    for comp in re.split(r"[/\\]", tail):
        if not comp or comp in (".", ".."):
            continue
        if comp != comp.rstrip(" ."):
            raise PermissionError(f"Path component with trailing dot or space blocked: {raw}")


def validate_readonly_output_dir(root_dir: Path | str, output_dir: Path | str) -> None:
    """Enforce that a readonly job's output_dir is strictly outside root_dir."""
    root_res = Path(root_dir).resolve()
    out_res = Path(output_dir).resolve()
    try:
        out_res.relative_to(root_res)
        inside = True
    except ValueError:
        inside = False
    if inside:
        raise PermissionError(
            f"Readonly job output_dir must be strictly outside root_dir: "
            f"output_dir={out_res}, root_dir={root_res}"
        )


def resolve_safe_path(root: Path, rel_path: str) -> Path:
    """Resolve a path strictly confined to root_dir and rejecting sensitive/unsafe components."""
    root_res = root.resolve()
    raw_orig = "" if rel_path is None else str(rel_path)
    raw_stripped = raw_orig.strip()
    if not raw_stripped or raw_stripped in (".", "./", ".\\"):
        return root_res

    _validate_raw_path_hygiene(raw_orig)

    p = Path(raw_orig)
    if _has_sensitive_part_sequence(p.parts):
        raise PermissionError(f"Access to sensitive path blocked: {rel_path}")

    candidate = p.resolve() if p.is_absolute() else (root_res / p).resolve()
    try:
        rel = candidate.relative_to(root_res)
    except ValueError as exc:
        raise PermissionError(f"Path escapes job root_dir: {rel_path}") from exc

    if _has_sensitive_part_sequence(rel.parts):
        raise PermissionError(f"Access to sensitive path blocked: {rel_path}")

    # Reject hard-linked regular files (nlink > 1) that could alias files outside workspace.
    st: os.stat_result | None = None
    try:
        st = os.lstat(candidate)
    except OSError:
        st = None
    if st is not None and stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
        raise PermissionError(
            f"Hard-linked file blocked (st_nlink={st.st_nlink}): {rel_path}"
        )

    return candidate


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    return hasattr(os.path, "isjunction") and os.path.isjunction(path)


def _entry_is_link_or_reparse(entry: os.DirEntry[str], path: Path) -> bool:
    try:
        if entry.is_symlink():
            return True
    except OSError:
        return True
    if os.name == "nt":
        try:
            st = entry.stat(follow_symlinks=False)
            if getattr(st, "st_reparse_tag", 0) != 0:
                return True
        except OSError:
            return True
    return _is_link_or_junction(path)


def walk_safe_files(root: Path, base: Path | None = None) -> list[str]:
    """Fast safe relative POSIX file walk under base, relative to root (Python 3.11+ safe).

    Avoids per-file `.resolve()` on ordinary files inside verified directories while keeping
    full symlink, Windows junction, and sensitive-path containment checks intact.
    """
    root_res = root.resolve()
    target_res = (base or root_res).resolve()
    if not target_res.is_dir():
        return []
    try:
        rel_target = target_res.relative_to(root_res)
    except ValueError:
        return []

    out: list[str] = []
    visited_dirs: set[Path] = {target_res}
    init_prefix = "" if rel_target == Path(".") else rel_target.as_posix()
    stack: list[tuple[Path, str]] = [(target_res, init_prefix)]

    while stack:
        cur_dir, cur_prefix = stack.pop()
        sub_dirs: list[tuple[str, Path]] = []
        file_entries: list[tuple[str, os.DirEntry[str]]] = []
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    name = entry.name
                    if not name or name != name.rstrip(" .") or ":" in name:
                        continue
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    if is_dir:
                        if name in SKIP_WALK_DIRS or _is_sensitive_part(name):
                            continue
                        dpath = cur_dir / name
                        if _entry_is_link_or_reparse(entry, dpath):
                            continue
                        try:
                            resolved_dir = dpath.resolve()
                            rel_dir = resolved_dir.relative_to(root_res)
                        except (OSError, ValueError):
                            continue
                        if _has_sensitive_part_sequence(rel_dir.parts):
                            continue
                        if resolved_dir in visited_dirs:
                            continue
                        visited_dirs.add(resolved_dir)
                        sub_dirs.append((name, resolved_dir))
                    else:
                        if _is_sensitive_part(name):
                            continue
                        file_entries.append((name, entry))
        except OSError:
            continue

        file_entries.sort(key=lambda item: item[0])
        for name, entry in file_entries:
            fpath = cur_dir / name
            logical_rel = f"{cur_prefix}/{name}" if cur_prefix else name
            if _has_sensitive_part_sequence(logical_rel.split("/")):
                continue
            if _entry_is_link_or_reparse(entry, fpath):
                try:
                    resolved = fpath.resolve()
                    rel = resolved.relative_to(root_res)
                except (OSError, ValueError):
                    continue
                if _has_sensitive_part_sequence(rel.parts):
                    continue
            # Filter out hard-linked regular files (st_nlink > 1) from directory listings too.
            try:
                st = os.lstat(fpath)
                if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    continue
            except OSError:
                continue
            out.append(logical_rel)

        # Push subdirectories in reverse sorted order so DFS emits deterministic sorted order.
        sub_dirs.sort(key=lambda item: item[0], reverse=True)
        for name, resolved_dir in sub_dirs:
            next_prefix = f"{cur_prefix}/{name}" if cur_prefix else name
            stack.append((resolved_dir, next_prefix))

    return out


def parse_readonly_git_argv(command: str, root: Path) -> list[str]:
    """Parse and strictly validate a shell-free read-only git query command."""
    cmd = str(command or "").strip()
    if not cmd:
        raise ValueError("command must be a non-empty string")
    if READONLY_SHELL_META_RE.search(cmd):
        raise PermissionError(
            "Command blocked by readonly policy: shell operators and chaining are forbidden"
        )
    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError as exc:
        raise PermissionError(f"Command blocked by readonly policy: invalid syntax ({exc})") from exc
    if len(tokens) < 2:
        raise PermissionError(
            "Command blocked by readonly policy: only read-only git subcommands "
            "(status/diff/log/show/rev-parse) are permitted"
        )
    if tokens[0].lower() not in ("git", "git.exe"):
        raise PermissionError(
            "Command blocked by readonly policy: arbitrary host commands are forbidden; "
            "only read-only git queries (status/diff/log/show/rev-parse) are permitted"
        )

    idx = 1
    while idx < len(tokens) and tokens[idx].startswith("-"):
        flag = tokens[idx]
        if flag not in READONLY_GIT_SAFE_GLOBAL_FLAGS:
            raise PermissionError(
                f"Command blocked by readonly policy: git global option {flag!r} is forbidden"
            )
        idx += 1

    if idx >= len(tokens):
        raise PermissionError("Command blocked by readonly policy: missing git subcommand")

    subcmd = tokens[idx]
    if subcmd not in READONLY_GIT_SUBCOMMANDS:
        raise PermissionError(
            f"Command blocked by readonly policy: git subcommand {subcmd!r} is not in "
            f"read-only allowlist {sorted(READONLY_GIT_SUBCOMMANDS)}"
        )

    rest = tokens[idx + 1 :]
    for arg in rest:
        low = arg.lower()
        if arg in READONLY_GIT_FORBIDDEN_FLAGS or any(
            low.startswith(pref.lower()) for pref in READONLY_GIT_FORBIDDEN_PREFIXES
        ):
            raise PermissionError(
                f"Command blocked by readonly policy: git argument {arg!r} is forbidden"
            )
        if ".." in arg and not re.fullmatch(r"[A-Za-z0-9_./^~@-]+\.\.\.?[A-Za-z0-9_./^~@-]*", arg):
            raise PermissionError(
                f"Command blocked by readonly policy: suspicious traversal argument {arg!r}"
            )
        # Reject filesystem paths escaping root or touching sensitive files.
        check_target = arg.split(":", 1)[1] if (subcmd == "show" and ":" in arg and not re.match(r"^[A-Za-z]:[/\\]", arg)) else arg
        if not arg.startswith("-"):
            if (
                check_target.startswith(("/", "\\", "~"))
                or re.match(r"^[A-Za-z]:", check_target)
                or any(part == ".." for part in Path(check_target).parts)
                or _has_sensitive_part_sequence(Path(check_target).parts)
            ):
                raise PermissionError(
                    f"Command blocked by readonly policy: path argument {arg!r} is forbidden"
                )
            if Path(check_target).exists() or (root / check_target).exists():
                resolve_safe_path(root, check_target)

    git_bin = shutil.which("git") or "git"
    extra_sub_flags = (
        ["--no-ext-diff", "--no-textconv"] if subcmd in ("diff", "show", "log") else []
    )
    return [
        git_bin,
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.pager=cat",
        subcmd,
        *extra_sub_flags,
        *rest,
    ]


def validate_command(command: str, job: dict[str, Any], root: Path | None = None) -> list[str] | None:
    """Enforce bridge command security policy.

    Returns a shell-free argv list for readonly jobs, or None for writable shell commands.
    """
    cmd = str(command or "").strip()
    if not cmd:
        raise ValueError("command must be a non-empty string")
    if job.get("allow_commands", True) is False:
        raise PermissionError("Commands are disabled for this job (allow_commands=false)")

    allow_git_push = bool(job.get("allow_git_push", False))
    if not allow_git_push and GIT_PUSH_RE.search(cmd):
        raise PermissionError("Command blocked by bridge safety policy: git push is forbidden")

    for rule_name, rx in ALWAYS_BLOCKED_CMD_PATTERNS:
        if rx.search(cmd):
            raise PermissionError(f"Command blocked by bridge safety policy: {rule_name}")

    if bool(job.get("readonly", False)):
        return parse_readonly_git_argv(cmd, root or Path(job.get("root_dir") or "."))
    return None


def _validate_shell_cmd_length(cmd: str) -> None:
    if os.name == "nt" and len(cmd) > WIN_MAX_SHELL_CMD_LEN:
        raise ValueError(
            f"Command length ({len(cmd)} chars) exceeds Windows safe shell limit "
            f"(~{WIN_MAX_SHELL_CMD_LEN} chars, risks WinError 206). "
            "Write the script with write_file (e.g. _tmp_run.py) and execute it via run_command."
        )


def _format_win206_error(exc: OSError) -> ValueError:
    return ValueError(
        f"Command hit Windows command-line length limit ({exc}). "
        "Write the script with write_file (e.g. _tmp_run.py) and execute it via run_command."
    )


def _format_command_output(
    stdout_raw: str,
    stderr_raw: str,
    *,
    compact: bool | None = None,
    secret_path: str = "",
) -> tuple[str, str, bool]:
    out_clean = redact_output_secrets(clean_terminal_output(stdout_raw or ""), secret_path=secret_path)
    err_clean = redact_output_secrets(clean_terminal_output(stderr_raw or ""), secret_path=secret_path)
    was_compacted = False
    if compact is not False:
        out_clean, c_out = compact_command_output(
            out_clean, threshold=DEFAULT_COMPACT_THRESHOLD_CHARS
        )
        err_clean, c_err = compact_command_output(
            err_clean, threshold=DEFAULT_COMPACT_THRESHOLD_CHARS
        )
        was_compacted = c_out or c_err
    if len(out_clean) > 20000:
        out_clean = out_clean[-20000:]
        was_compacted = True
    if len(err_clean) > 10000:
        err_clean = err_clean[-10000:]
        was_compacted = True
    return out_clean, err_clean, was_compacted


def _run_command_process(
    cmd: str | list[str],
    cwd: Path,
    timeout_sec: int,
    *,
    use_shell: bool,
    compact: bool | None = None,
    secret_path: str = "",
) -> dict[str, Any]:
    """Execute command with stripped env and kill full process tree on timeout."""
    if use_shell and isinstance(cmd, str):
        _validate_shell_cmd_length(cmd)
    t0 = time.time()
    env = sanitize_subprocess_env()
    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "shell": use_shell,
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    job_obj = WindowsJobObject() if os.name == "nt" else None
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except OSError as exc:
        if job_obj is not None:
            job_obj.close()
        if getattr(exc, "winerror", None) == 206:
            raise _format_win206_error(exc) from exc
        raise
    if job_obj is not None and not job_obj.assign(proc):
        job_obj.close()
        job_obj = None
    try:
        stdout_str, stderr_str = proc.communicate(timeout=timeout_sec)
        if job_obj is not None:
            job_obj.close()
        out_txt, err_txt, compacted = _format_command_output(
            stdout_str or "", stderr_str or "", compact=compact, secret_path=secret_path
        )
        return {
            "exit_code": int(proc.returncode or 0),
            "timed_out": False,
            "compacted": compacted,
            "duration_ms": int((time.time() - t0) * 1000),
            "stdout": out_txt,
            "stderr": err_txt,
        }
    except subprocess.TimeoutExpired:
        exited, kill_err = terminate_process_tree(
            proc, job_obj=job_obj, force_immediately=True, kill_timeout=4.0
        )
        try:
            stdout_str, stderr_str = proc.communicate(timeout=2)
        except Exception:
            stdout_str, stderr_str = "", ""
        out_txt, err_txt, compacted = _format_command_output(
            stdout_str or "", stderr_str or "", compact=compact, secret_path=secret_path
        )
        payload: dict[str, Any] = {
            "exit_code": -1,
            "timed_out": True,
            "tree_cleaned": exited,
            "compacted": compacted,
            "duration_ms": int((time.time() - t0) * 1000),
            "stdout": out_txt,
            "stderr": err_txt,
        }
        if kill_err:
            payload["cleanup_error"] = redact_output_secrets(kill_err, secret_path=secret_path)
        return payload


def _is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            sample = handle.read(8192)
        return b"\x00" in sample
    except OSError:
        return True


def _matches_glob(rel_posix: str, glob_pattern: str | None) -> bool:
    if not glob_pattern:
        return True
    pat = glob_pattern.strip().replace("\\", "/")
    if not pat:
        return True
    name = rel_posix.rsplit("/", 1)[-1]
    if "/" not in pat:
        return fnmatch.fnmatchcase(name, pat) or fnmatch.fnmatchcase(rel_posix, pat)
    if fnmatch.fnmatchcase(rel_posix, pat):
        return True
    if pat.startswith("**/") and fnmatch.fnmatchcase(rel_posix, pat[3:]):
        return True
    # Translate `**/` for nested path matching in Python fnmatch.
    alt = pat.replace("/**/", "/")
    return fnmatch.fnmatchcase(rel_posix, alt)


def _grep_with_rg(
    root: Path,
    sub: Path,
    pattern: str,
    rx: re.Pattern[str],
    *,
    glob_pattern: str | None,
    output_mode: str,
    max_matches: int,
    secret_path: str = "",
) -> tuple[list[str], bool] | None:
    """Try ripgrep (`shell=False`) with sensitive exclusions, strict post-filtering, and PEM-safe matching.

    Returns `(hits, hit_limit)` on success, or `None` to fall back to pure-Python search.
    """
    rg_bin = shutil.which("rg")
    if not rg_bin:
        return None
    root_res = root.resolve()
    sub_res = sub.resolve()
    rel_sub = sub_res.relative_to(root_res)
    target_arg = "." if rel_sub == Path(".") else rel_sub.as_posix()

    argv = [
        rg_bin,
        "--no-config",
        "--color=never",
        "--hidden",
        "--no-ignore",
        "--no-follow",
        "--sort=path",
        "--max-columns=2048",
        "--max-columns-preview",
    ]
    if output_mode == "files_with_matches":
        argv.append("--files-with-matches")
    else:
        argv.extend(["--with-filename", "--line-number", "--max-count", str(max_matches)])

    if glob_pattern and glob_pattern.strip():
        argv.extend(["--glob", glob_pattern.strip()])

    for d in sorted(SKIP_WALK_DIRS | BLOCKED_PATH_PARTS_LOWER):
        argv.extend(["--glob", f"!{d}/**", "--glob", f"!**/{d}/**"])
    for ext in sorted(SENSITIVE_FILE_EXTENSIONS):
        argv.extend(["--glob", f"!*{ext}"])
    for exact in sorted(SENSITIVE_FILE_EXACT_LOWER):
        argv.extend(["--glob", f"!{exact}", "--glob", f"!**/{exact}"])
    for pref in SENSITIVE_FILE_PREFIXES_LOWER:
        argv.extend(["--glob", f"!{pref}*", "--glob", f"!**/{pref}*"])
    argv.extend(["--glob", "!.env", "--glob", "!**/.env"])
    argv.extend(["--", pattern, target_arg])

    try:
        proc = subprocess.run(
            argv,
            cwd=str(root_res),
            env=sanitize_subprocess_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None

    if proc.returncode not in (0, 1):
        return None

    hits: list[str] = []
    seen_files: set[str] = set()
    # Cache per relative path: (allowed, fp_or_None, has_pem_block)
    file_meta_cache: dict[str, tuple[bool, Path | None, bool]] = {}
    pem_handled_files: set[str] = set()
    hit_limit = False

    def _inspect_file(rel_p: str) -> tuple[bool, Path | None, bool]:
        cached = file_meta_cache.get(rel_p)
        if cached is not None:
            return cached
        try:
            fp = resolve_safe_path(root_res, rel_p)
            if not fp.is_file() or _is_binary_file(fp):
                meta = (False, None, False)
            else:
                raw_text = fp.read_text(encoding="utf-8", errors="replace")
                meta = (True, fp, "PRIVATE KEY-----" in raw_text)
        except (PermissionError, ValueError, OSError):
            meta = (False, None, False)
        file_meta_cache[rel_p] = meta
        return meta

    def _rematch_pem_safe_file(rel_p: str, fp: Path) -> None:
        nonlocal hit_limit
        if rel_p in pem_handled_files:
            return
        pem_handled_files.add(rel_p)
        try:
            raw_text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        safe_full = redact_output_secrets(
            redact_pem_preserve_lines(raw_text), secret_path=secret_path
        )
        if output_mode == "files_with_matches":
            if rx.search(safe_full):
                seen_files.add(rel_p)
                hits.append(rel_p)
                if len(hits) >= max_matches:
                    hit_limit = True
            return
        for lno, line in enumerate(safe_full.splitlines(), 1):
            if rx.search(line):
                hits.append(f"{rel_p}:{lno}: {line}")
                if len(hits) >= max_matches:
                    hit_limit = True
                    return

    for raw_line in (proc.stdout or "").splitlines():
        if not raw_line:
            continue
        if output_mode == "files_with_matches":
            rel_raw = raw_line.strip().replace("\\", "/")
            while rel_raw.startswith("./"):
                rel_raw = rel_raw[2:]
            if not rel_raw or rel_raw in seen_files:
                continue
            allowed, fp, has_pem = _inspect_file(rel_raw)
            if not allowed or fp is None:
                continue
            if has_pem:
                _rematch_pem_safe_file(rel_raw, fp)
                if hit_limit:
                    break
                continue
            seen_files.add(rel_raw)
            hits.append(rel_raw)
            if len(hits) >= max_matches:
                hit_limit = True
                break
        else:
            parts = raw_line.split(":", 2)
            if len(parts) < 3:
                continue
            rel_raw, line_no, text_part = parts[0], parts[1], parts[2]
            rel_posix = rel_raw.replace("\\", "/")
            while rel_posix.startswith("./"):
                rel_posix = rel_posix[2:]
            if not rel_posix:
                continue
            allowed, fp, has_pem = _inspect_file(rel_posix)
            if not allowed or fp is None:
                continue
            if has_pem:
                _rematch_pem_safe_file(rel_posix, fp)
                if hit_limit:
                    break
                continue
            safe_text = redact_output_secrets(text_part, secret_path=secret_path)
            hits.append(f"{rel_posix}:{line_no}: {safe_text}")
            if len(hits) >= max_matches:
                hit_limit = True
                break

    return hits, hit_limit


class _StreamSanitizingBuffer:
    """Bounded rolling stream buffer that redacts secrets BEFORE head truncation.

    Maintains a cross-chunk PEM private-key state machine (`_in_pem`) and a bounded
    overlap/incomplete-line pending window so multi-chunk secrets (e.g. Authorization: Bearer,
    JSON tokens, API_KEY=..., PEM blocks) are redacted before entering the rolling committed
    buffer; once committed, any head truncation cuts already-redacted text and can never expose
    a trailing secret suffix.
    """

    def __init__(self, *, max_buffer_chars: int, secret_path: str = "") -> None:
        self.max_buffer_chars = max(1024, int(max_buffer_chars))
        self.secret_path = secret_path
        self._committed = ""
        self._pending = ""
        self._in_pem = False
        self._in_redacted_token = False
        self._dropped = 0
        self._truncated = False

    def _append_committed(self, safe_text: str) -> None:
        if not safe_text:
            return
        merged = self._committed + safe_text
        cap = max(0, self.max_buffer_chars - len(self._pending))
        if len(merged) > cap:
            excess = len(merged) - cap
            merged = merged[excess:]
            self._dropped += excess
            self._truncated = True
        self._committed = merged

    def _ingest_non_pem(self, seg: str) -> None:
        if not seg:
            return
        if "\n" in seg:
            complete_part, tail = seg.rsplit("\n", 1)
            safe_complete = redact_output_secrets(
                clean_terminal_output(complete_part + "\n"), secret_path=self.secret_path
            )
            self._pending = tail
            self._append_committed(safe_complete)
        else:
            self._pending = seg

        # Guard very long newline-free lines: redact BEFORE slicing while keeping a 512-char overlap tail.
        if len(self._pending) > STREAM_LONG_LINE_COMMIT_TRIGGER:
            red = redact_output_secrets(
                clean_terminal_output(self._pending), secret_path=self.secret_path
            )
            if STREAM_REDACTED_END_RE.search(red):
                # An active secret extended right to the end of this chunk; absorb continuation chars.
                self._in_redacted_token = True
            keep = min(STREAM_SECRET_OVERLAP_CHARS, len(red))
            commit_part = red[:-keep] if keep > 0 else red
            self._pending = red[-keep:] if keep > 0 else ""
            self._append_committed(commit_part)

    def append(self, chunk: str) -> None:
        if not chunk:
            return
        piece = chunk.replace("\r\n", "\n")

        if self._in_redacted_token:
            m_del = STREAM_TOKEN_DELIM_RE.search(piece)
            if m_del is None:
                return
            self._in_redacted_token = False
            piece = piece[m_del.start() :]

        work = self._pending + piece
        self._pending = ""
        non_pem_pieces: list[str] = []
        pem_marker_tail = ""

        while work:
            if self._in_pem:
                m_end = PEM_END_LINE_RE.search(work)
                if m_end is not None:
                    self._in_pem = False
                    work = work[m_end.end() :]
                    continue
                # Still inside PEM block across chunks: keep only 64 chars to detect split END marker.
                self._pending = work[-64:]
                work = ""
                break

            m_beg = PEM_BEGIN_LINE_RE.search(work)
            if m_beg is not None:
                non_pem_pieces.append(work[: m_beg.start()])
                non_pem_pieces.append("[REDACTED_PRIVATE_KEY]")
                self._in_pem = True
                work = work[m_beg.end() :]
                continue

            # Hold back a trailing "-----" fragment in case "-----BEGIN ... PRIVATE KEY-----" spans chunks.
            dash_pos = work.rfind("-----", max(0, len(work) - 64))
            if dash_pos != -1:
                non_pem_pieces.append(work[:dash_pos])
                pem_marker_tail = work[dash_pos:]
            else:
                non_pem_pieces.append(work)
            work = ""
            break

        seg = "".join(non_pem_pieces)
        if self._in_pem:
            # Flush all non-PEM text strictly before the open PEM header; keep _pending as hidden PEM tail.
            saved_pem_tail = self._pending
            self._pending = ""
            if seg:
                safe_seg = redact_output_secrets(
                    clean_terminal_output(seg), secret_path=self.secret_path
                )
                self._append_committed(safe_seg)
            self._pending = saved_pem_tail
            return

        self._ingest_non_pem(seg)
        if pem_marker_tail:
            self._pending += pem_marker_tail

    def flush(self) -> None:
        if self._in_pem:
            # Unclosed PEM block at EOF: drop interior payload completely.
            self._in_pem = False
            self._pending = ""
            self._in_redacted_token = False
            return
        if self._pending:
            final_safe = redact_output_secrets(
                clean_terminal_output(self._pending), secret_path=self.secret_path
            )
            self._pending = ""
            self._append_committed(final_safe)
        self._in_redacted_token = False

    def read_from(self, offset: int) -> tuple[str, int, int, bool]:
        rel = max(0, int(offset) - self._dropped)
        delta = self._committed[rel:]
        total = self._dropped + len(self._committed)
        return delta, total, total, self._truncated

    def release(self) -> None:
        self._dropped += len(self._committed)
        self._committed = ""
        self._pending = ""
        self._in_pem = False
        self._in_redacted_token = False

    def buffered_chars(self) -> int:
        return len(self._committed) + len(self._pending)

    @property
    def total_chars(self) -> int:
        return self._dropped + len(self._committed)

    @property
    def truncated(self) -> bool:
        return self._truncated


class _AsyncCommandRecord:
    """In-memory handle for a background `run_command` subprocess with bounded stream buffers."""

    def __init__(
        self,
        *,
        cmd_id: str,
        job_id: str,
        attempt: int,
        timeout_sec: int,
        secret_path: str,
        max_buffer_chars: int = ASYNC_CMD_MAX_BUFFER_CHARS,
    ) -> None:
        self.cmd_id = cmd_id
        self.job_id = job_id
        self.attempt = attempt
        self.timeout_sec = timeout_sec
        self.secret_path = secret_path
        self.max_buffer_chars = max(1024, int(max_buffer_chars))
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.running = True
        self.eof_drained = False
        self.exit_code: int | None = None
        self.timed_out = False
        self.tree_cleaned = False
        self.termination_failed = False
        self.reaping = False
        self.cleanup_error: str | None = None
        self.proc: subprocess.Popen[str] | None = None
        self.job_obj: WindowsJobObject | None = None
        self.lock = threading.Lock()
        self.done_event = threading.Event()
        self._stdout = _StreamSanitizingBuffer(
            max_buffer_chars=self.max_buffer_chars, secret_path=secret_path
        )
        self._stderr = _StreamSanitizingBuffer(
            max_buffer_chars=self.max_buffer_chars, secret_path=secret_path
        )

    def append_stdout(self, chunk: str) -> None:
        if not chunk:
            return
        with self.lock:
            self._stdout.append(chunk)

    def append_stderr(self, chunk: str) -> None:
        if not chunk:
            return
        with self.lock:
            self._stderr.append(chunk)

    def _flush_streams_locked(self) -> None:
        self._stdout.flush()
        self._stderr.flush()

    def _release_buffers_locked(self) -> None:
        self._stdout.release()
        self._stderr.release()

    def read_delta(self, stdout_offset: int, stderr_offset: int) -> dict[str, Any]:
        with self.lock:
            out_delta, out_next, out_total, out_trunc = self._stdout.read_from(stdout_offset)
            err_delta, err_next, err_total, err_trunc = self._stderr.read_from(stderr_offset)
            return {
                "stdout": out_delta,
                "stderr": err_delta,
                "stdout_offset": out_next,
                "stderr_offset": err_next,
                "stdout_total_chars": out_total,
                "stderr_total_chars": err_total,
                "buffer_truncated": out_trunc or err_trunc,
            }

    def release_buffers(self) -> None:
        """Free retained stream buffers after terminal drain or job completion."""
        with self.lock:
            self._release_buffers_locked()

    def buffered_chars(self) -> int:
        with self.lock:
            return self._stdout.buffered_chars() + self._stderr.buffered_chars()

    @property
    def buffer_truncated(self) -> bool:
        with self.lock:
            return self._stdout.truncated or self._stderr.truncated

    @property
    def stdout_total_chars(self) -> int:
        with self.lock:
            return self._stdout.total_chars


def _build_tool_error_hint(tool_name: str, exc: Exception) -> str | None:
    msg = str(exc)
    low = msg.lower()
    if "unknown tool" in low:
        names = ", ".join(t["name"] for t in TOOLS)
        return f"Valid tools are: {names}."
    if "stale attempt" in low or "has moved to attempt=" in low:
        return "Re-read the active attempt from claim_job and pass matching `attempt` on every call."
    if "pure sleep" in low:
        return "Use run_command(job_id=..., cmd_id=..., wait_sec=15) to wait for async commands."
    if "winerror 206" in low or "windows safe shell limit" in low or "command-line length limit" in low:
        return "Write the script to a file via write_file (e.g. _tmp_run.py) then run it with run_command."
    if "readonly policy" in low and tool_name == "run_command":
        return "Readonly jobs only allow shell-free git queries: git status/diff/log/show/rev-parse."
    if "escapes job root_dir" in low or "sensitive path blocked" in low or "hard-linked" in low or "ntfs" in low:
        return "Use relative paths strictly inside the job workspace and avoid secrets, keys, ADS colons, or hardlinks."
    if tool_name == "edit_file" and ("old_text not found" in low or "matched" in low):
        return "Use read_files(items=[{path, start_line, end_line}], line_numbers=true) to inspect exact lines, or pass edits=[...]."
    if tool_name == "read_files" and ("paths" in low or "items" in low or "start_line" in low or "end_line" in low):
        return "Pass paths=[...] or items=[{path, start_line?, end_line?, symbol?}] with 1-based line numbers."
    if tool_name == "run_command" and ("command" in low or "cmd_id" in low):
        return "Pass `command` (optionally background=true) or `cmd_id` (optionally wait_sec<=25) to poll."
    if tool_name == "submit_done" and ("summary_md" in low or "result" in low or "summary_path" in low):
        return "Pass `result` (JSON object) and either `summary_md` or `summary_path` (inside worktree/output_dir)."
    return None


class BridgeService:
    """Stateful core executing isolated MCP tool calls against per-job files."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        secret_path: str,
        server_name: str = DEFAULT_BRIDGE_APP_NAME,
        allowed_origins: set[str] | frozenset[str] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.secret_path = validate_secret_path(secret_path)
        self.server_name = server_name
        self.allowed_origins = (
            set(allowed_origins)
            if allowed_origins is not None
            else build_allowed_origins()
        )
        self.started_at = time.time()
        self._call_lock = threading.Lock()
        self._job_state_lock = threading.Lock()
        # Consistent lock order: _active_cmds_pub_lock -> _async_cmds_lock -> rec.lock
        self._active_cmds_pub_lock = threading.Lock()
        self._async_cmds_lock = threading.Lock()
        self._async_cmds: dict[str, _AsyncCommandRecord] = {}
        self._sync_cmds_by_job: dict[str, int] = {}
        self._watchdog_interval_sec = ASYNC_CMD_WATCHDOG_INTERVAL_SEC
        self._cmd_ttl_sec = ASYNC_CMD_TERMINAL_TTL_SEC
        self._max_cmd_buffer_chars = ASYNC_CMD_MAX_BUFFER_CHARS
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: threading.Thread | None = None
        jobs_dir_path(self.state_dir).mkdir(parents=True, exist_ok=True)
        calls_dir_path(self.state_dir).mkdir(parents=True, exist_ok=True)

    def _compute_active_cmds_locked(self) -> dict[str, int]:
        by_job: dict[str, int] = {}
        for rec in self._async_cmds.values():
            if rec.running:
                by_job[rec.job_id] = by_job.get(rec.job_id, 0) + 1
        for jid, cnt in self._sync_cmds_by_job.items():
            if cnt > 0:
                by_job[jid] = by_job.get(jid, 0) + cnt
        return by_job

    def _sync_active_cmds_snapshot(self) -> dict[str, Any]:
        # Serialize snapshot computation + temp write + os.replace under one publication lock.
        with self._active_cmds_pub_lock:
            with self._async_cmds_lock:
                by_job = self._compute_active_cmds_locked()
            pid = os.getpid()
            payload = {
                "updated_at": round(time.time(), 3),
                "bridge_pid": pid,
                "pid": pid,
                "total_active": sum(by_job.values()),
                "by_job": by_job,
            }
            try:
                if self.state_dir.exists():
                    atomic_write_json(active_cmds_path(self.state_dir), payload)
            except OSError:
                pass
            return payload

    def get_active_commands_summary(self) -> dict[str, Any]:
        with self._async_cmds_lock:
            by_job = self._compute_active_cmds_locked()
        if by_job:
            self._sync_active_cmds_snapshot()
        return {"total_active": sum(by_job.values()), "by_job": by_job}

    def _prune_terminal_commands(self, *, job_id: str | None = None, force: bool = False) -> int:
        now = time.time()
        removed = 0
        with self._async_cmds_lock:
            to_remove: list[str] = []
            for cid, rec in self._async_cmds.items():
                if rec.running:
                    continue
                if job_id is not None and rec.job_id != job_id:
                    continue
                age = (now - rec.finished_at) if rec.finished_at is not None else 0.0
                if force or age >= float(self._cmd_ttl_sec):
                    rec.release_buffers()
                    to_remove.append(cid)
            for cid in to_remove:
                self._async_cmds.pop(cid, None)
                removed += 1
        return removed

    def _ensure_cmd_watchdog_started(self) -> None:
        with self._async_cmds_lock:
            if self._watchdog_thread is not None and self._watchdog_thread.is_alive():
                return
            self._watchdog_stop.clear()
            t = threading.Thread(
                target=self._cmd_watchdog_loop, name="gww-bridge-cmd-watchdog", daemon=True
            )
            self._watchdog_thread = t
            t.start()

    def _check_external_job_states_once(self) -> int:
        """Inspect disk job files for active async commands and reap terminal/superseded jobs."""
        self._prune_terminal_commands()
        with self._async_cmds_lock:
            active_jids = sorted({rec.job_id for rec in self._async_cmds.values() if rec.running})
        if not active_jids:
            return 0
        reaped = 0
        for jid in active_jids:
            jpath = job_file_path(self.state_dir, jid)
            if not jpath.is_file():
                reaped += self._reap_job_commands(jid, release_terminal=True)
                continue
            try:
                disk_job = json.loads(jpath.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(disk_job, dict):
                continue
            disk_status = str(disk_job.get("status") or "").lower()
            if disk_status in TERMINAL_JOB_STATUSES:
                reaped += self._reap_job_commands(jid, release_terminal=True)
                continue
            disk_attempt = int(disk_job.get("active_attempt", disk_job.get("attempt", 1)) or 1)
            reaped += self._reap_job_commands(jid, exclude_attempt=disk_attempt)
        # Keep active-cmds.json heartbeat fresh while live commands are still executing.
        self._sync_active_cmds_snapshot()
        return reaped

    def _next_watchdog_wait_sec(self) -> float | None:
        now = time.time()
        with self._async_cmds_lock:
            if not self._async_cmds:
                return None
            has_running = False
            min_ttl_rem: float | None = None
            for rec in self._async_cmds.values():
                if rec.running:
                    has_running = True
                else:
                    fin = rec.finished_at if rec.finished_at is not None else now
                    rem = max(0.0, float(self._cmd_ttl_sec) - max(0.0, now - fin))
                    if min_ttl_rem is None or rem < min_ttl_rem:
                        min_ttl_rem = rem
        base = max(0.05, float(self._watchdog_interval_sec))
        if has_running:
            return min(base, max(0.05, min_ttl_rem)) if min_ttl_rem is not None else base
        # Keep low-frequency vigil while uncollected terminal records await TTL eviction.
        if min_ttl_rem is None:
            return base
        return min(30.0, max(0.05, min_ttl_rem))

    def _cmd_watchdog_loop(self) -> None:
        while True:
            wait_sec = self._next_watchdog_wait_sec()
            if wait_sec is None:
                with self._async_cmds_lock:
                    if not self._async_cmds:
                        self._watchdog_thread = None
                        return
                continue
            if self._watchdog_stop.wait(timeout=wait_sec):
                with self._async_cmds_lock:
                    self._watchdog_thread = None
                return
            try:
                self._check_external_job_states_once()
                with self._async_cmds_lock:
                    if not self._async_cmds:
                        self._watchdog_thread = None
                        return
            except Exception:
                pass

    def _reap_job_commands(
        self,
        job_id: str,
        *,
        exclude_attempt: int | None = None,
        release_terminal: bool = False,
    ) -> int:
        to_kill: list[_AsyncCommandRecord] = []
        with self._async_cmds_lock:
            for rec in self._async_cmds.values():
                if rec.job_id != job_id or not rec.running:
                    continue
                if exclude_attempt is not None and rec.attempt == exclude_attempt:
                    continue
                to_kill.append(rec)
        reaped = 0
        changed = False
        for rec in to_kill:
            with rec.lock:
                if not rec.running:
                    continue
                rec.reaping = True
                proc = rec.proc
                job_obj = rec.job_obj
                rec.job_obj = None
            exited, err = terminate_process_tree(
                proc, job_obj=job_obj, force_immediately=True, kill_timeout=3.0
            )
            verified_exited = bool(exited) and (proc is None or proc.poll() is not None)
            with rec.lock:
                rec.reaping = False
                if verified_exited:
                    rec._flush_streams_locked()
                    rec.eof_drained = True
                    rec.running = False
                    rec.finished_at = time.time()
                    if rec.exit_code is None:
                        rc = proc.poll() if proc is not None else -1
                        rec.exit_code = int(rc) if rc is not None else -1
                    rec.tree_cleaned = True
                    rec.termination_failed = False
                    rec.proc = None
                    if err:
                        rec.cleanup_error = redact_output_secrets(err, secret_path=self.secret_path)
                    reaped += 1
                    changed = True
                else:
                    # Honest failure reporting: keep running=True and retain handle/error!
                    rec.running = True
                    rec.tree_cleaned = False
                    rec.termination_failed = True
                    if job_obj is not None and getattr(job_obj, "handle", None):
                        rec.job_obj = job_obj
                    rec.cleanup_error = redact_output_secrets(
                        err or f"failed to terminate process pid={getattr(proc, 'pid', None)}",
                        secret_path=self.secret_path,
                    )
                    changed = True
            if verified_exited:
                if release_terminal:
                    rec.release_buffers()
                rec.done_event.set()
        if release_terminal:
            self._prune_terminal_commands(job_id=job_id, force=True)
        if changed:
            self._sync_active_cmds_snapshot()
        return reaped

    def shutdown(self) -> None:
        """Reap all running background commands cleanly on server shutdown."""
        self._watchdog_stop.set()
        wt = self._watchdog_thread
        if wt is not None and wt.is_alive():
            wt.join(timeout=1.0)
        with self._async_cmds_lock:
            jids = sorted({rec.job_id for rec in self._async_cmds.values() if rec.running})
        for jid in jids:
            self._reap_job_commands(jid, release_terminal=True)
        self._prune_terminal_commands(force=True)
        self._sync_active_cmds_snapshot()

    def _start_background_command(
        self,
        *,
        job_id: str,
        attempt: int,
        cmd: str | list[str],
        cwd: Path,
        timeout_sec: int,
        use_shell: bool,
    ) -> dict[str, Any]:
        if use_shell and isinstance(cmd, str):
            _validate_shell_cmd_length(cmd)
        self._prune_terminal_commands()
        env = sanitize_subprocess_env()
        popen_kwargs: dict[str, Any] = {
            "cwd": str(cwd),
            "shell": use_shell,
            "env": env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True

        job_obj = WindowsJobObject() if os.name == "nt" else None
        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
        except OSError as exc:
            if job_obj is not None:
                job_obj.close()
            if getattr(exc, "winerror", None) == 206:
                raise _format_win206_error(exc) from exc
            raise
        if job_obj is not None and not job_obj.assign(proc):
            job_obj.close()
            job_obj = None

        cmd_id = f"cmd_{uuid.uuid4().hex[:10]}"
        rec = _AsyncCommandRecord(
            cmd_id=cmd_id,
            job_id=job_id,
            attempt=attempt,
            timeout_sec=timeout_sec,
            secret_path=self.secret_path,
            max_buffer_chars=self._max_cmd_buffer_chars,
        )
        rec.proc = proc
        rec.job_obj = job_obj

        def _drain(stream: Any, sink: Any) -> None:
            if stream is None:
                return
            try:
                while True:
                    chunk = stream.readline(4096)
                    if not chunk:
                        break
                    sink(chunk)
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        t_out = threading.Thread(
            target=_drain, args=(proc.stdout, rec.append_stdout), daemon=True
        )
        t_err = threading.Thread(
            target=_drain, args=(proc.stderr, rec.append_stderr), daemon=True
        )
        t_out.start()
        t_err.start()

        def _waiter() -> None:
            try:
                proc.wait(timeout=timeout_sec)
                t_out.join(timeout=5.0)
                t_err.join(timeout=5.0)
                with rec.lock:
                    job_obj_to_close = rec.job_obj
                    rec.job_obj = None
                if job_obj_to_close is not None:
                    job_obj_to_close.close()
                with rec.lock:
                    if rec.running and not rec.reaping and proc.poll() is not None:
                        rec._flush_streams_locked()
                        rec.eof_drained = True
                        rec.exit_code = int(proc.returncode or 0)
                        rec.running = False
                        rec.finished_at = time.time()
                        rec.proc = None
            except subprocess.TimeoutExpired:
                with rec.lock:
                    job_obj_to_kill = rec.job_obj
                    rec.job_obj = None
                exited, kill_err = terminate_process_tree(
                    proc, job_obj=job_obj_to_kill, force_immediately=True, kill_timeout=4.0
                )
                verified_exited = bool(exited) and (proc.poll() is not None)
                if verified_exited:
                    t_out.join(timeout=5.0)
                    t_err.join(timeout=5.0)
                with rec.lock:
                    rec.timed_out = True
                    rec.tree_cleaned = verified_exited
                    if verified_exited:
                        rec._flush_streams_locked()
                        rec.eof_drained = True
                        rec.exit_code = -1
                        rec.running = False
                        rec.finished_at = time.time()
                        rec.proc = None
                        rec.termination_failed = False
                    else:
                        rec.running = True
                        rec.termination_failed = True
                        if job_obj_to_kill is not None and getattr(job_obj_to_kill, "handle", None):
                            rec.job_obj = job_obj_to_kill
                    if kill_err:
                        rec.cleanup_error = redact_output_secrets(
                            kill_err, secret_path=self.secret_path
                        )
                    elif not verified_exited:
                        rec.cleanup_error = f"process pid={getattr(proc, 'pid', None)} refused to exit after timeout"
            finally:
                with rec.lock:
                    is_done = (not rec.running) and rec.eof_drained
                if is_done:
                    rec.done_event.set()
                self._sync_active_cmds_snapshot()

        with self._async_cmds_lock:
            self._async_cmds[cmd_id] = rec
        self._sync_active_cmds_snapshot()
        threading.Thread(target=_waiter, daemon=True).start()
        self._ensure_cmd_watchdog_started()

        return {
            "cmd_id": cmd_id,
            "running": True,
            "job_id": job_id,
            "attempt": attempt,
            "timeout_sec": timeout_sec,
        }

    def _poll_background_command(
        self,
        *,
        job_id: str,
        attempt: int,
        cmd_id: str,
        wait_sec: float,
        stdout_offset: int,
        stderr_offset: int,
        compact: bool | None,
    ) -> tuple[dict[str, Any], bool]:
        self._prune_terminal_commands()
        with self._async_cmds_lock:
            rec = self._async_cmds.get(cmd_id)
        if rec is None:
            raise ValueError(f"Unknown cmd_id: {cmd_id}")
        if rec.job_id != job_id:
            raise PermissionError(f"cmd_id {cmd_id} does not belong to job {job_id}")
        if rec.attempt != attempt:
            raise PermissionError(
                f"cmd_id {cmd_id} belongs to stale attempt={rec.attempt} (active_attempt={attempt})"
            )

        clamped_wait = min(max(0.0, float(wait_sec)), MAX_ASYNC_WAIT_SEC)
        if clamped_wait > 0:
            with rec.lock:
                still_waiting = rec.running or (not rec.eof_drained)
            if still_waiting:
                rec.done_event.wait(timeout=clamped_wait)

        # Single atomic lock acquisition: read stream deltas + terminal state together, and
        # ONLY release stream buffers when finished, EOF is drained, and all remaining bytes are captured!
        req_out_off = max(0, int(stdout_offset))
        req_err_off = max(0, int(stderr_offset))
        with rec.lock:
            is_done = (not rec.running) and rec.eof_drained
            effective_running = not is_done
            delta_out, out_next, out_total, out_trunc = rec._stdout.read_from(req_out_off)
            delta_err, err_next, err_total, err_trunc = rec._stderr.read_from(req_err_off)
            end_t = rec.finished_at if (is_done and rec.finished_at is not None) else time.time()
            exit_code = rec.exit_code if is_done else None
            timed_out = rec.timed_out
            tree_cleaned = rec.tree_cleaned
            termination_failed = rec.termination_failed
            cleanup_error = rec.cleanup_error
            buf_trunc = out_trunc or err_trunc
            if is_done and out_next >= out_total and err_next >= err_total:
                rec._release_buffers_locked()

        compacted = False
        if compact is not False:
            delta_out, c_out = compact_command_output(
                delta_out, threshold=DEFAULT_COMPACT_THRESHOLD_CHARS
            )
            delta_err, c_err = compact_command_output(
                delta_err, threshold=DEFAULT_COMPACT_THRESHOLD_CHARS
            )
            compacted = c_out or c_err
        if len(delta_out) > 20000:
            delta_out = delta_out[-20000:]
            compacted = True
        if len(delta_err) > 10000:
            delta_err = delta_err[-10000:]
            compacted = True

        payload: dict[str, Any] = {
            "cmd_id": cmd_id,
            "running": effective_running,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "compacted": compacted,
            "buffer_truncated": bool(buf_trunc),
            "duration_ms": int(max(0.0, end_t - rec.started_at) * 1000),
            "stdout": delta_out,
            "stderr": delta_err,
            "stdout_offset": out_next,
            "stderr_offset": err_next,
            "stdout_total_chars": out_total,
            "stderr_total_chars": err_total,
        }
        if timed_out or termination_failed:
            payload["tree_cleaned"] = tree_cleaned
        if termination_failed:
            payload["termination_failed"] = True
        if cleanup_error:
            payload["cleanup_error"] = cleanup_error
        return payload, compacted

    def register_job(self, job: dict[str, Any]) -> Path:
        record = dict(job)
        record.setdefault("backend", "bridge")
        record.setdefault("status", "queued")
        active_attempt = int(record.get("active_attempt", record.get("attempt", 1)) or 1)
        record["attempt"] = active_attempt
        record["active_attempt"] = active_attempt
        if bool(record.get("readonly", False)) and record.get("root_dir") and record.get("output_dir"):
            validate_readonly_output_dir(record["root_dir"], record["output_dir"])
        return create_job_record_exclusive(self.state_dir, record)

    def load_job(self, job_id: str) -> dict[str, Any]:
        jid = validate_job_id(job_id)
        path = job_file_path(self.state_dir, jid)
        if not path.is_file():
            raise ValueError(f"Unknown job_id: {jid}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Corrupt job registry file for {jid}")
        return data

    def _update_job_status(self, job_id: str, new_status: str, **extra: Any) -> None:
        with job_lock(self.state_dir, job_id):
            path = job_file_path(self.state_dir, job_id)
            if not path.is_file():
                return
            current = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(current, dict):
                return
            cur_status = str(current.get("status") or "").lower()
            if cur_status in TERMINAL_JOB_STATUSES and new_status != cur_status:
                return
            current["status"] = new_status
            current.update(extra)
            atomic_write_json(path, current)

    def log_call(self, job_id: str | None, record: dict[str, Any]) -> None:
        entry = dict(record)
        entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        entry["epoch"] = round(time.time(), 3)
        try:
            jid = validate_job_id(job_id or "")
            target = call_log_path(self.state_dir, jid)
        except ValueError:
            target = calls_dir_path(self.state_dir) / "_invalid.jsonl"
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._call_lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line)
                handle.flush()

    def _job_output_dir(self, job: dict[str, Any], job_id: str) -> Path:
        if job.get("output_dir"):
            return Path(job["output_dir"]).resolve()
        if job.get("done_file"):
            return Path(job["done_file"]).resolve().parent
        return (self.state_dir / "outputs" / job_id).resolve()

    def _enforce_job_fence(self, job: dict[str, Any], args: dict[str, Any]) -> int:
        job_id = job["job_id"]
        backend = str(job.get("backend") or "bridge").lower()
        if backend != "bridge":
            raise PermissionError(
                f"Job {job_id} belongs to backend={backend!r} and cannot use bridge tools"
            )
        status = str(job.get("status") or "queued").lower()
        if status in TERMINAL_JOB_STATUSES:
            self._reap_job_commands(job_id, release_terminal=True)
            raise PermissionError(
                f"Job {job_id} is in terminal state {status!r}; further tool calls are rejected"
            )
        active_attempt = int(job.get("active_attempt", job.get("attempt", 1)) or 1)
        # Reap any lingering async commands left over from superseded attempts.
        self._reap_job_commands(job_id, exclude_attempt=active_attempt)
        passed_attempt = args.get("attempt")
        if passed_attempt is not None:
            if isinstance(passed_attempt, bool):
                raise ValueError("attempt must be an integer")
            if int(passed_attempt) != active_attempt:
                raise PermissionError(
                    f"Stale attempt {passed_attempt} rejected for job {job_id} "
                    f"(active_attempt={active_attempt})"
                )
        elif active_attempt > 1:
            raise PermissionError(
                f"Job {job_id} has moved to attempt={active_attempt}; "
                "caller must provide matching attempt to prevent stale-attempt writes"
            )
        return active_attempt

    def _resolve_summary_path(self, root: Path, output_dir: Path, raw_path: str) -> Path:
        """Resolve summary_path strictly inside either job root_dir or job output_dir."""
        last_exc: Exception | None = None
        for base_dir in (root, output_dir):
            try:
                candidate = resolve_safe_path(base_dir, raw_path)
                if candidate.is_file():
                    return candidate
            except PermissionError as exc:
                last_exc = exc
        # Try again to distinguish missing file inside allowed dir vs boundary escape.
        for base_dir in (root, output_dir):
            try:
                resolve_safe_path(base_dir, raw_path)
                raise FileNotFoundError(f"summary_path not found: {raw_path}")
            except PermissionError as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise PermissionError(f"summary_path outside allowed job root_dir/output_dir: {raw_path}")

    def handle_tool(self, name: str, args: dict[str, Any]) -> str:
        t0 = time.time()
        if not isinstance(args, dict):
            raise ValueError("Tool arguments must be a JSON object")
        job_id = validate_job_id(args.get("job_id", ""))
        job = self.load_job(job_id)
        active_attempt = self._enforce_job_fence(job, args)

        root_raw = job.get("root_dir")
        if not root_raw:
            raise ValueError(f"Job {job_id} is missing root_dir")
        root = Path(root_raw).resolve()
        readonly = bool(job.get("readonly", False))
        telemetry_extra: dict[str, Any] = {}

        if name == "claim_job":
            if str(job.get("status") or "").lower() in ("queued", "dispatched"):
                self._update_job_status(job_id, "running")
            all_files = walk_safe_files(root) if root.is_dir() else []
            total_files = len(all_files)
            preview_limit = DEFAULT_CLAIM_PREVIEW_FILES
            files_truncated = total_files > preview_limit
            preview_files = all_files[:preview_limit]
            payload: dict[str, Any] = {
                "job_id": job_id,
                "attempt": active_attempt,
                "mode": job.get("mode", "coding"),
                "readonly": readonly,
                "root_dir": str(root),
                "task_prompt": redact_output_secrets(
                    str(job.get("task_prompt", "")), secret_path=self.secret_path
                ),
                "files": preview_files,
                "total_files": total_files,
                "files_truncated": files_truncated,
            }
            if files_truncated:
                payload["files_hint"] = (
                    f"Showing first {preview_limit} of {total_files} files; "
                    "use list_files(subdir=...) or grep_files(pattern=...) to explore further."
                )
            telemetry_extra["truncated"] = files_truncated
            res = json.dumps(payload, ensure_ascii=False, indent=2)

        elif name == "list_files":
            sub = resolve_safe_path(root, args.get("subdir", ""))
            if not sub.is_dir():
                raise ValueError(f"Directory not found: {args.get('subdir', '')}")
            files = walk_safe_files(root, sub)
            telemetry_extra["truncated"] = False
            res = json.dumps({"files": files}, ensure_ascii=False, indent=2)

        elif name == "read_files":
            raw_paths = args.get("paths")
            raw_items = args.get("items")
            if raw_paths is None and raw_items is None:
                raise ValueError("Provide 'paths' (list of strings) or 'items' (list of objects)")
            if raw_paths is not None and not isinstance(raw_paths, list):
                raise ValueError("paths must be a list of file paths")
            if raw_items is not None and not isinstance(raw_items, list):
                raise ValueError("items must be a list of read specification objects")

            def _parse_line_bounds(s_raw: Any, e_raw: Any) -> tuple[int | None, int | None]:
                s_val = None
                e_val = None
                if s_raw is not None:
                    if isinstance(s_raw, bool):
                        raise ValueError("start_line must be an integer >= 1")
                    s_val = int(s_raw)
                    if s_val < 1:
                        raise ValueError("start_line must be >= 1")
                if e_raw is not None:
                    if isinstance(e_raw, bool):
                        raise ValueError("end_line must be an integer >= 1")
                    e_val = int(e_raw)
                    if e_val < 1:
                        raise ValueError("end_line must be >= 1")
                    if s_val is not None and e_val < s_val:
                        raise ValueError("end_line must be >= start_line")
                return s_val, e_val

            top_start, top_end = _parse_line_bounds(args.get("start_line"), args.get("end_line"))
            top_symbol = args.get("symbol")
            line_numbers = bool(_parse_bool_arg(args, "line_numbers", False))
            max_chars = _parse_int_arg(
                args, "max_chars_per_file", DEFAULT_MAX_CHARS_PER_FILE, minimum=0
            )

            specs: list[dict[str, Any]] = []
            if raw_items is not None:
                for it in raw_items:
                    if not isinstance(it, dict) or not isinstance(it.get("path"), str) or not it["path"].strip():
                        raise ValueError("Each item in 'items' must be an object with non-empty 'path'")
                    it_s, it_e = _parse_line_bounds(
                        it.get("start_line", top_start), it.get("end_line", top_end)
                    )
                    specs.append(
                        {
                            "path": it["path"],
                            "start_line": it_s,
                            "end_line": it_e,
                            "symbol": it.get("symbol", top_symbol),
                        }
                    )
            if raw_paths is not None:
                for rp in raw_paths:
                    specs.append(
                        {
                            "path": str(rp),
                            "start_line": top_start,
                            "end_line": top_end,
                            "symbol": top_symbol,
                        }
                    )

            chunks: list[str] = []
            any_truncated = False
            for spec in specs:
                rp = spec["path"]
                fp = resolve_safe_path(root, rp)
                if not fp.is_file():
                    chunks.append(f"=== {rp} (NOT FOUND) ===")
                    continue
                raw_txt = fp.read_text(encoding="utf-8", errors="replace")
                txt = redact_output_secrets(
                    redact_pem_preserve_lines(raw_txt), secret_path=self.secret_path
                )
                lines = txt.splitlines()
                total_lines = len(lines)
                eff_symbol = spec.get("symbol")
                eff_start = spec.get("start_line")
                eff_end = spec.get("end_line")
                base_start_line = 1

                if isinstance(eff_symbol, str) and eff_symbol.strip():
                    sym = eff_symbol.strip()
                    outline, matched = resolve_symbol_slice(fp, txt, sym)
                    if sym == "__outline__":
                        if outline:
                            body = "\n".join(
                                f"L{ent['start_line']}-L{ent['end_line']} [{ent['kind']}] {ent['signature']}"
                                for ent in outline
                            )
                        else:
                            body = "(no symbols found)"
                        header = f"=== {rp} (outline, {len(outline)} symbols, {total_lines} lines) ==="
                    elif matched is not None:
                        s = matched["start_line"]
                        e = matched["end_line"]
                        base_start_line = s
                        sliced = lines[s - 1 : e]
                        body = (
                            "\n".join(f"L{idx}: {ln}" for idx, ln in enumerate(sliced, s))
                            if line_numbers
                            else "\n".join(sliced)
                        )
                        header = f"=== {rp} (symbol {matched['name']}, lines {s}-{min(e, total_lines)} of {total_lines}) ==="
                    else:
                        avail = ", ".join(ent["name"] for ent in outline[:30]) or "(none)"
                        body = f"(symbol {sym!r} not found; available symbols: {avail})"
                        header = f"=== {rp} (symbol NOT FOUND, {total_lines} lines) ==="
                elif eff_start is not None or eff_end is not None:
                    s = eff_start or 1
                    e = eff_end if eff_end is not None else total_lines
                    base_start_line = s
                    sliced = lines[s - 1 : e]
                    body = (
                        "\n".join(f"L{idx}: {ln}" for idx, ln in enumerate(sliced, s))
                        if line_numbers
                        else "\n".join(sliced)
                    )
                    shown_end = min(e, total_lines)
                    header = f"=== {rp} (lines {s}-{shown_end} of {total_lines}) ==="
                else:
                    body = (
                        "\n".join(f"L{idx}: {ln}" for idx, ln in enumerate(lines, 1))
                        if line_numbers
                        else txt
                    )
                    header = f"=== {rp} ({total_lines} lines) ==="

                if max_chars > 0 and len(body) > max_chars:
                    any_truncated = True
                    orig_len = len(body)
                    prefix = body[:max_chars]
                    lines_shown = prefix.count("\n")
                    next_start = base_start_line + max(1, lines_shown)
                    cont = (
                        f" | has_more=true next_start_line={next_start}"
                        if (eff_symbol != "__outline__" and next_start <= total_lines)
                        else " | has_more=true"
                    )
                    body = (
                        prefix
                        + f"\n... [TRUNCATED: showed {max_chars} of {orig_len} chars{cont}]"
                    )
                chunks.append(f"{header}\n{body}")
            telemetry_extra["truncated"] = any_truncated
            res = "\n\n".join(chunks)

        elif name == "grep_files":
            pattern = args.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                raise ValueError("pattern must be a non-empty regex string")
            try:
                rx = re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex pattern: {exc}") from exc
            sub = resolve_safe_path(root, args.get("subdir", ""))
            if not sub.is_dir():
                raise ValueError(f"Directory not found: {args.get('subdir', '')}")
            glob_pat = args.get("glob")
            if glob_pat is not None and not isinstance(glob_pat, str):
                raise ValueError("glob must be a string")
            output_mode = str(args.get("output_mode") or "matches").strip().lower()
            if output_mode not in ("matches", "files_with_matches"):
                raise ValueError("output_mode must be 'matches' or 'files_with_matches'")
            max_matches = _parse_int_arg(args, "max_matches", DEFAULT_MAX_MATCHES, minimum=1)

            rg_result = _grep_with_rg(
                root,
                sub,
                pattern,
                rx,
                glob_pattern=glob_pat,
                output_mode=output_mode,
                max_matches=max_matches,
                secret_path=self.secret_path,
            )
            if rg_result is not None:
                hits, hit_limit = rg_result
            else:
                hits = []
                hit_limit = False
                for rel in walk_safe_files(root, sub):
                    if not _matches_glob(rel, glob_pat):
                        continue
                    try:
                        fp = resolve_safe_path(root, rel)
                    except (PermissionError, ValueError):
                        continue
                    if _is_binary_file(fp):
                        continue
                    try:
                        content = fp.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    # Redact multiline PEM private key blocks BEFORE splitting lines & matching.
                    safe_content = redact_output_secrets(
                        redact_pem_preserve_lines(content), secret_path=self.secret_path
                    )
                    if output_mode == "files_with_matches":
                        if rx.search(safe_content):
                            hits.append(rel)
                            if len(hits) >= max_matches:
                                hit_limit = True
                                break
                    else:
                        for line_no, line in enumerate(safe_content.splitlines(), 1):
                            if rx.search(line):
                                hits.append(f"{rel}:{line_no}: {line}")
                                if len(hits) >= max_matches:
                                    hit_limit = True
                                    break
                        if hit_limit:
                            break
            telemetry_extra["truncated"] = hit_limit
            res = "\n".join(hits) if hits else "(no matches)"

        elif name == "write_file":
            if readonly:
                raise PermissionError(f"Job {job_id} is readonly: write_file is forbidden")
            rel_path = args.get("path")
            if not isinstance(rel_path, str) or not rel_path.strip():
                raise ValueError("path must be a non-empty string")
            content = args.get("content")
            if not isinstance(content, str):
                raise ValueError("content must be a string")
            fp = resolve_safe_path(root, rel_path)
            if fp == root:
                raise ValueError("path cannot point to root_dir itself")
            with job_lock(self.state_dir, job_id):
                fresh_job = self.load_job(job_id)
                active_attempt = self._enforce_job_fence(fresh_job, args)
                if bool(fresh_job.get("readonly", False)):
                    raise PermissionError(f"Job {job_id} is readonly: write_file is forbidden")
                with _get_file_write_lock(fp):
                    atomic_write_text(fp, content)
            telemetry_extra["truncated"] = False
            res = json.dumps(
                {
                    "ok": True,
                    "path": rel_path,
                    "bytes": len(content.encode("utf-8")),
                    "lines": len(content.splitlines()),
                },
                ensure_ascii=False,
            )

        elif name == "edit_file":
            if readonly:
                raise PermissionError(f"Job {job_id} is readonly: edit_file is forbidden")
            rel_path = args.get("path")
            if not isinstance(rel_path, str) or not rel_path.strip():
                raise ValueError("path must be a non-empty string")

            raw_edits = args.get("edits")
            edit_list: list[dict[str, Any]] = []
            if raw_edits is not None:
                if not isinstance(raw_edits, list) or not raw_edits:
                    raise ValueError("edits must be a non-empty list of {old_text, new_text} objects")
                for idx, item in enumerate(raw_edits):
                    if not isinstance(item, dict):
                        raise ValueError(f"edits[{idx}] must be an object")
                    o_txt = item.get("old_text")
                    n_txt = item.get("new_text")
                    if not isinstance(o_txt, str) or not o_txt:
                        raise ValueError(f"edits[{idx}].old_text must be a non-empty string")
                    if not isinstance(n_txt, str):
                        raise ValueError(f"edits[{idx}].new_text must be a string")
                    edit_list.append(
                        {
                            "old_text": o_txt,
                            "new_text": n_txt,
                            "replace_all": bool(_parse_bool_arg(item, "replace_all", False)),
                        }
                    )
            else:
                old_text = args.get("old_text")
                new_text = args.get("new_text")
                if not isinstance(old_text, str) or not old_text:
                    raise ValueError("old_text must be a non-empty string (or provide edits=[...])")
                if not isinstance(new_text, str):
                    raise ValueError("new_text must be a string")
                edit_list.append(
                    {
                        "old_text": old_text,
                        "new_text": new_text,
                        "replace_all": bool(_parse_bool_arg(args, "replace_all", False)),
                    }
                )

            fp = resolve_safe_path(root, rel_path)
            with job_lock(self.state_dir, job_id):
                fresh_job = self.load_job(job_id)
                active_attempt = self._enforce_job_fence(fresh_job, args)
                if bool(fresh_job.get("readonly", False)):
                    raise PermissionError(f"Job {job_id} is readonly: edit_file is forbidden")
                if not fp.is_file():
                    raise FileNotFoundError(f"File not found: {rel_path}")
                with _get_file_write_lock(fp):
                    with fp.open("r", encoding="utf-8", newline="") as handle:
                        raw_txt = handle.read()
                    crlf_count = raw_txt.count("\r\n")
                    lf_only_count = raw_txt.count("\n") - crlf_count
                    is_crlf = crlf_count > 0 and crlf_count >= lf_only_count
                    working = raw_txt.replace("\r\n", "\n")

                    total_replacements = 0
                    for idx, ed in enumerate(edit_list):
                        ed_old = ed["old_text"].replace("\r\n", "\n")
                        ed_new = ed["new_text"].replace("\r\n", "\n")
                        cnt = working.count(ed_old)
                        if cnt == 0:
                            hint = find_closest_patch_hint(working, ed_old)
                            suffix = f" ({hint})" if hint else ""
                            raise ValueError(
                                f"old_text not found in {rel_path} (edit #{idx + 1}){suffix}"
                            )
                        if cnt > 1 and not ed["replace_all"]:
                            raise ValueError(
                                f"old_text matched {cnt} times in {rel_path} (edit #{idx + 1}); "
                                "provide more surrounding context or set replace_all=true"
                            )
                        if ed["replace_all"]:
                            working = working.replace(ed_old, ed_new)
                            total_replacements += cnt
                        else:
                            working = working.replace(ed_old, ed_new, 1)
                            total_replacements += 1

                    final_txt = working.replace("\n", "\r\n") if is_crlf else working
                    atomic_write_text(fp, final_txt)

            telemetry_extra["truncated"] = False
            res = json.dumps(
                {
                    "ok": True,
                    "path": rel_path,
                    "edits_applied": len(edit_list),
                    "replacements": total_replacements,
                    "lines": len(working.splitlines()),
                    "eol": "crlf" if is_crlf else "lf",
                },
                ensure_ascii=False,
            )

        elif name == "run_command":
            cmd_id_raw = args.get("cmd_id")
            compact_opt = _parse_bool_arg(args, "compact", None)
            if cmd_id_raw is not None and str(cmd_id_raw).strip():
                wait_raw = args.get("wait_sec")
                if isinstance(wait_raw, bool):
                    raise ValueError("wait_sec must be a number")
                wait_sec = 0.0 if wait_raw is None else float(wait_raw)
                stdout_offset = _parse_int_arg(args, "stdout_offset", 0, minimum=0)
                stderr_offset = _parse_int_arg(args, "stderr_offset", 0, minimum=0)
                payload, compacted = self._poll_background_command(
                    job_id=job_id,
                    attempt=active_attempt,
                    cmd_id=str(cmd_id_raw).strip(),
                    wait_sec=wait_sec,
                    stdout_offset=stdout_offset,
                    stderr_offset=stderr_offset,
                    compact=compact_opt,
                )
                telemetry_extra["truncated"] = compacted
                if payload.get("exit_code") is not None:
                    telemetry_extra["exit_code"] = int(payload["exit_code"])
                res = json.dumps(payload, ensure_ascii=False, indent=2)
            else:
                cmd = str(args.get("command") or "")
                if is_pure_sleep_command(cmd):
                    raise ValueError(
                        "Pure sleep/wait command blocked. Do not busy-wait with sleep; "
                        "use run_command(job_id=..., cmd_id=..., wait_sec=15) to long-poll background commands."
                    )
                timeout_sec = _parse_int_arg(
                    args, "timeout_sec", DEFAULT_COMMAND_TIMEOUT_SEC, minimum=1
                )
                background = bool(_parse_bool_arg(args, "background", False))
                if background:
                    with job_lock(self.state_dir, job_id):
                        fresh_job = self.load_job(job_id)
                        active_attempt = self._enforce_job_fence(fresh_job, args)
                        fresh_root = Path(fresh_job["root_dir"]).resolve()
                        readonly_argv = validate_command(cmd, fresh_job, root=fresh_root)
                        payload = self._start_background_command(
                            job_id=job_id,
                            attempt=active_attempt,
                            cmd=readonly_argv if readonly_argv is not None else cmd,
                            cwd=fresh_root,
                            timeout_sec=timeout_sec,
                            use_shell=(readonly_argv is None),
                        )
                    telemetry_extra["truncated"] = False
                    res = json.dumps(payload, ensure_ascii=False, indent=2)
                else:
                    with job_lock(self.state_dir, job_id):
                        fresh_job = self.load_job(job_id)
                        active_attempt = self._enforce_job_fence(fresh_job, args)
                        fresh_root = Path(fresh_job["root_dir"]).resolve()
                        readonly_argv = validate_command(cmd, fresh_job, root=fresh_root)
                        with self._async_cmds_lock:
                            self._sync_cmds_by_job[job_id] = self._sync_cmds_by_job.get(job_id, 0) + 1
                    self._sync_active_cmds_snapshot()
                    try:
                        if readonly_argv is not None:
                            payload = _run_command_process(
                                readonly_argv,
                                fresh_root,
                                timeout_sec,
                                use_shell=False,
                                compact=compact_opt,
                                secret_path=self.secret_path,
                            )
                        else:
                            payload = _run_command_process(
                                cmd,
                                fresh_root,
                                timeout_sec,
                                use_shell=True,
                                compact=compact_opt,
                                secret_path=self.secret_path,
                            )
                    finally:
                        with self._async_cmds_lock:
                            cur_cnt = self._sync_cmds_by_job.get(job_id, 0) - 1
                            if cur_cnt <= 0:
                                self._sync_cmds_by_job.pop(job_id, None)
                            else:
                                self._sync_cmds_by_job[job_id] = cur_cnt
                        self._sync_active_cmds_snapshot()
                    telemetry_extra["truncated"] = bool(payload.get("compacted", False))
                    telemetry_extra["exit_code"] = int(payload.get("exit_code", 0))
                    res = json.dumps(payload, ensure_ascii=False, indent=2)

        elif name == "submit_done":
            result_obj = args.get("result")
            if not isinstance(result_obj, dict):
                raise ValueError("result must be a JSON object")
            summary_md = args.get("summary_md")
            summary_path_raw = args.get("summary_path")
            has_summary_path = isinstance(summary_path_raw, str) and bool(summary_path_raw.strip())
            if not has_summary_path and not isinstance(summary_md, str):
                raise ValueError("summary_md must be a string (or provide summary_path)")

            with job_lock(self.state_dir, job_id):
                fresh_job = self.load_job(job_id)
                active_attempt = self._enforce_job_fence(fresh_job, args)
                fresh_root = Path(fresh_job["root_dir"]).resolve()
                fresh_readonly = bool(fresh_job.get("readonly", False))
                output_dir = self._job_output_dir(fresh_job, job_id)
                if fresh_readonly:
                    validate_readonly_output_dir(fresh_root, output_dir)

                if has_summary_path:
                    src_summary = self._resolve_summary_path(
                        fresh_root, output_dir, str(summary_path_raw).strip()
                    )
                    final_summary_md = src_summary.read_text(encoding="utf-8", errors="replace")
                else:
                    final_summary_md = str(summary_md)

                output_dir.mkdir(parents=True, exist_ok=True)
                summary_file = output_dir / "SUMMARY.md"
                done_file = output_dir / "DONE.json"

                # Publish SUMMARY.md atomically FIRST, then DONE.json LAST, then commit status=done.
                atomic_write_text(summary_file, final_summary_md)
                done_payload = dict(result_obj)
                done_payload["job_id"] = job_id
                done_payload["attempt"] = active_attempt
                done_payload.setdefault("status", "done")
                atomic_write_json(done_file, done_payload)

                finished_at = round(time.time(), 3)
                fresh_job["status"] = "done"
                fresh_job["finished_at"] = finished_at
                dispatched_at = fresh_job.get("dispatched_at")
                if isinstance(dispatched_at, (int, float)) and dispatched_at > 0:
                    fresh_job["done_sec"] = round(max(0.0, finished_at - float(dispatched_at)), 2)
                atomic_write_json(job_file_path(self.state_dir, job_id), fresh_job)

            self._reap_job_commands(job_id, release_terminal=True)
            telemetry_extra["truncated"] = False
            res = json.dumps(
                {
                    "ok": True,
                    "job_id": job_id,
                    "attempt": active_attempt,
                    "done_sec": fresh_job.get("done_sec"),
                    "output_dir": str(output_dir),
                    "done_file": str(done_file),
                    "summary_file": str(summary_file),
                },
                ensure_ascii=False,
            )

        else:
            raise ValueError(f"Unknown tool: {name}")

        res = redact_output_secrets(res, secret_path=self.secret_path)
        self.log_call(
            job_id,
            {
                "job_id": job_id,
                "attempt": active_attempt,
                "tool": name,
                "ms": int((time.time() - t0) * 1000),
                "out_chars": len(res),
                "ok": True,
                **telemetry_extra,
            },
        )
        return res


class BridgeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        service: BridgeService,
        *,
        request_timeout: float = REQUEST_READ_TIMEOUT_SEC,
        max_body_bytes: int = MAX_BODY_BYTES,
        max_line_bytes: int = MAX_LINE_BYTES,
    ) -> None:
        self.service = service
        self.request_timeout = float(request_timeout)
        self.max_body_bytes = int(max_body_bytes)
        self.max_line_bytes = int(max_line_bytes)
        super().__init__(server_address, MCPRequestHandler)
        # Ensure actual bound loopback port is in allowed_origins (handles ephemeral port 0).
        bound_host, bound_port = self.server_address[0], int(self.server_address[1])
        self.service.allowed_origins.update(
            build_allowed_origins(local_host=str(bound_host), local_port=bound_port)
        )


class MCPRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: BridgeHTTPServer

    def setup(self) -> None:
        self.timeout = self.server.request_timeout
        self._requests_handled = 0
        super().setup()

    def handle_one_request(self) -> None:
        """Handle a single HTTP/1.1 request, silently closing idle keep-alive timeouts."""
        try:
            self.raw_requestline = self.rfile.readline(self.server.max_line_bytes + 1)
        except (TimeoutError, socket.timeout):
            # Idle keep-alive wait (or pre-opened socket) before any request line arrives:
            # close silently without spamming keeper.log with `ERROR Request timed out`.
            self.close_connection = True
            return
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            self.close_connection = True
            return

        if len(self.raw_requestline) > self.server.max_line_bytes:
            self.requestline = ""
            self.request_version = ""
            self.command = ""
            try:
                self.send_error(414)
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass
            self.close_connection = True
            return
        if not self.raw_requestline:
            self.close_connection = True
            return

        try:
            if not self.parse_request():
                return
            mname = "do_" + self.command
            if not hasattr(self, mname):
                self.send_error(501, f"Unsupported method ({self.command!r})")
                return
            method = getattr(self, mname)
            method()
            self.wfile.flush()
            self._requests_handled += 1
        except (TimeoutError, socket.timeout) as exc:
            self.log_error("Request timed out during active request: %r", exc)
            self.close_connection = True
        except (ConnectionAbortedError, BrokenPipeError, ConnectionResetError):
            # Silently ignore early client disconnects (e.g. /healthz probes aborting early).
            self.close_connection = True

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        method = getattr(self, "command", "-") or "-"
        safe_path = redact_request_path(
            getattr(self, "path", ""), self.server.service.secret_path
        )
        sys.stderr.write(f"[bridge] {method} {safe_path} {code}\n")

    def log_error(self, fmt: str, *args: Any) -> None:
        msg = fmt % args if args else fmt
        secret = self.server.service.secret_path
        if secret and secret in msg:
            msg = msg.replace(secret, "/mcp/[redacted]")
        sys.stderr.write(f"[bridge] ERROR {msg}\n")

    def log_message(self, fmt: str, *args: Any) -> None:
        msg = fmt % args if args else fmt
        secret = self.server.service.secret_path
        if secret and secret in msg:
            msg = msg.replace(secret, "/mcp/[redacted]")
        sys.stderr.write(f"[bridge] {msg}\n")

    def _check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if is_origin_allowed(origin, self.server.service.allowed_origins):
            return True
        self.close_connection = True
        self._send_json(403, {"error": "origin not allowed"})
        return False

    def _readline_limited(self) -> bytes:
        limit = self.server.max_line_bytes
        line = self.rfile.readline(limit + 1)
        if len(line) > limit:
            raise PayloadTooLargeError(f"HTTP line exceeds MAX_LINE_BYTES ({limit})")
        return line

    def _read_exact(self, length: int) -> bytes:
        buf = bytearray()
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(remaining)
            if not chunk:
                raise BadRequestFramingError(
                    f"Truncated request body: expected {length} bytes, got {len(buf)}"
                )
            buf.extend(chunk)
            remaining -= len(chunk)
        return bytes(buf)

    def _read_body(self) -> bytes:
        max_body = self.server.max_body_bytes
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            buf = bytearray()
            while True:
                line = self._readline_limited()
                if not line:
                    raise BadRequestFramingError(
                        "Incomplete chunked body: EOF before terminating 0 chunk"
                    )
                if not line.endswith(b"\r\n"):
                    raise BadRequestFramingError("Chunk size line missing CRLF terminator")
                size_token = line[:-2].split(b";", 1)[0].strip()
                if not size_token or not re.fullmatch(rb"[0-9A-Fa-f]+", size_token):
                    raise BadRequestFramingError("Invalid chunk size header")
                size = int(size_token, 16)
                if size == 0:
                    while True:
                        trailer = self._readline_limited()
                        if not trailer:
                            raise BadRequestFramingError(
                                "Incomplete chunked body: EOF before final CRLF"
                            )
                        if trailer == b"\r\n":
                            return bytes(buf)
                        if not trailer.endswith(b"\r\n"):
                            raise BadRequestFramingError("Malformed chunk trailer line")
                if len(buf) + size > max_body:
                    raise PayloadTooLargeError(
                        f"Chunked body exceeds MAX_BODY_BYTES ({max_body})"
                    )
                buf.extend(self._read_exact(size))
                eol = self._read_exact(2)
                if eol != b"\r\n":
                    raise BadRequestFramingError("Chunk payload missing trailing CRLF")

        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            return b""
        cl_str = cl_raw.strip()
        if not re.fullmatch(r"\d+", cl_str):
            raise BadRequestFramingError("Invalid Content-Length header")
        cl = int(cl_str)
        if cl > max_body:
            raise PayloadTooLargeError(
                f"Content-Length {cl} exceeds MAX_BODY_BYTES ({max_body})"
            )
        if cl == 0:
            return b""
        return self._read_exact(cl)

    def _send_json(self, status: int, obj: dict[str, Any] | None) -> None:
        body = (
            b""
            if obj is None
            else json.dumps(obj, ensure_ascii=False).encode("utf-8")
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("MCP-Protocol-Version", PROTOCOL_VERSION)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        if not self._check_origin():
            return
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("MCP-Protocol-Version", PROTOCOL_VERSION)
        self.end_headers()

    def do_GET(self) -> None:
        if not self._check_origin():
            return
        path = urlparse(self.path).path
        if path == "/healthz":
            active_summary = self.server.service.get_active_commands_summary()
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "gemini-web-worker-bridge",
                    "protocolVersion": PROTOCOL_VERSION,
                    "tools_count": len(TOOLS),
                    "uptime_sec": round(time.time() - self.server.service.started_at, 1),
                    "active_cmds_total": active_summary["total_active"],
                },
            )
            return
        self.send_response(405)
        self.send_header("Allow", "POST")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self) -> None:
        if not self._check_origin():
            return
        path = urlparse(self.path).path
        if len(path) > 1:
            path = path.rstrip("/")
        if not hmac.compare_digest(path, self.server.service.secret_path):
            self._send_json(404, {"error": "not found"})
            return

        try:
            raw = self._read_body()
        except PayloadTooLargeError as exc:
            self.close_connection = True
            self._send_json(413, {"error": str(exc)})
            return
        except (BadRequestFramingError, TimeoutError, socket.timeout) as exc:
            self.log_error("Request body error: %s", exc)
            self.close_connection = True
            self._send_json(400, {"error": f"invalid request body: {exc}"})
            return

        if not raw:
            self._send_json(400, {"error": "empty body"})
            return

        try:
            msg = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
            )
            return

        if not isinstance(msg, dict):
            self._send_json(400, {"error": "JSON-RPC payload must be an object"})
            return

        method = msg.get("method")
        req_id = msg.get("id")
        if req_id is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.send_header("MCP-Protocol-Version", PROTOCOL_VERSION)
            self.end_headers()
            return

        try:
            if method == "initialize":
                result: dict[str, Any] = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": self.server.service.server_name,
                        "version": SERVER_VERSION,
                    },
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = msg.get("params") or {}
                tname = str(params.get("name") or "")
                targs = params.get("arguments") or {}
                try:
                    txt = self.server.service.handle_tool(tname, targs)
                    result = {"content": [{"type": "text", "text": txt}], "isError": False}
                except Exception as exc:
                    jid = targs.get("job_id") if isinstance(targs, dict) else None
                    safe_err = redact_output_secrets(
                        str(exc), secret_path=self.server.service.secret_path
                    )
                    hint = _build_tool_error_hint(tname, exc)
                    self.server.service.log_call(
                        jid,
                        {"job_id": jid, "tool": tname, "ok": False, "error": safe_err},
                    )
                    err_text = f"ERROR: {safe_err}"
                    if hint:
                        err_text += f"\nHINT: {hint}"
                    result = {
                        "content": [{"type": "text", "text": err_text}],
                        "isError": True,
                    }
            else:
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Method not found: {method}"},
                    },
                )
                return

            self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": result})
        except Exception as exc:
            safe_err = redact_output_secrets(
                str(exc), secret_path=self.server.service.secret_path
            )
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": safe_err},
                },
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the isolated StreamableHTTP MCP bridge for Gemini web workers. "
            "secret_path is loaded exclusively from external config.json or GWW_SECRET_PATH."
        )
    )
    parser.add_argument("--config", help="Path to external config.json (overrides GWW_CONFIG).")
    parser.add_argument("--host", help="Bind host (default from config: 127.0.0.1).")
    parser.add_argument("--port", type=int, help="Bind port (default from config: 18791).")
    parser.add_argument("--state-dir", help="State directory for jobs/ and calls/ (default from config).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = load_config(args.config)
    host = args.host or cfg["local_host"]
    port = args.port if args.port is not None else int(cfg["local_port"])
    secret_path = validate_secret_path(cfg["secret_path"])
    state_dir = Path(args.state_dir or cfg["state_dir"])
    allowed_origins = build_allowed_origins(
        local_host=host, local_port=port, extra_origins=cfg.get("allowed_origins")
    )

    service = BridgeService(
        state_dir=state_dir,
        secret_path=secret_path,
        server_name=cfg["bridge_app_name"],
        allowed_origins=allowed_origins,
    )
    server = BridgeHTTPServer((host, port), service)

    def _request_shutdown(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _request_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _request_shutdown)

    print(
        f"Gemini web-worker bridge listening on http://{host}:{port} "
        f"(healthz=/healthz, mcp=/mcp/[redacted], state_dir={state_dir})",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        service.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
