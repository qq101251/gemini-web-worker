#!/usr/bin/env python3
"""Local isolated StreamableHTTP MCP bridge for Gemini web workers.

Zero third-party dependencies (Python 3.11+ standard library only).
Reads runtime settings from an external config file (default:
~/.orca/gemini-web-worker/config.json, override via GWW_CONFIG).
"""

from __future__ import annotations

import argparse
import ast
import base64
import ctypes
import difflib
import fnmatch
import hashlib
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
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import orca_notifications  # noqa: E402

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
SAFE_BATCH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_ORCA_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")
SAFE_SKILL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SKILL_URI_PREFIX = "skill://"
MAX_SKILL_DESCRIPTION_CHARS = 260
ORCA_NOTIFY_TIMEOUT_SEC = orca_notifications.ORCA_NOTIFY_TIMEOUT_SEC
ORCA_NOTIFY_TERMINAL_STATUSES = orca_notifications.ORCA_NOTIFY_TERMINAL_STATUSES
ORCA_NOTIFY_FOOTER = (
    "[web-worker 自动交卷通知 · 非跨岗对话，无需 orchestration reply，请直接读取上述输出目录验收下一步]"
)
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
    "bitwardenmcpdaemon",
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
    r"(?i)(?:^|[\s;&|`$()'\"\\/])git(?:\.exe)?(?:[\"'])?\s+"
    r"(?:(?:-[cC]\s*(?:\S+|\"[^\"]*\"|'[^']*')|-[A-Za-z0-9]+|--[A-Za-z0-9-]+(?:=(?:\S+|\"[^\"]*\"|'[^']*'))?)\s+)*"
    r"['\"]?(?:push|send-pack|http-push)['\"]?(?=$|[\s;&|`$()'\"])"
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

# Readonly mode allows ONLY shell=False read-only git and gh inspection commands.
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
READONLY_GH_ALLOWED_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "pr": frozenset({"view", "diff", "checks", "list"}),
    "issue": frozenset({"view", "list"}),
    "run": frozenset({"view", "list"}),
}
READONLY_GH_REPO_SPEC_RE = re.compile(
    r"^(?:github\.com/)?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$",
    re.IGNORECASE,
)
READONLY_GH_FORBIDDEN_FLAGS = frozenset({
    "-w",
    "--web",
    "--watch",
    "-i",
    "--interval",
    "--hostname",
})
READONLY_GH_FORBIDDEN_PREFIXES = (
    "-w=",
    "--web=",
    "--watch=",
    "-i=",
    "--interval=",
    "--hostname=",
)
READONLY_GH_SAFE_SHORT_BOOL_CHARS = frozenset({"c", "d", "v", "p"})

PROTECTED_PUSH_TARGETS = frozenset({
    "main",
    "master",
    "heads/main",
    "heads/master",
    "refs/heads/main",
    "refs/heads/master",
    "refs/main",
    "refs/master",
    "remotes/origin/main",
    "remotes/origin/master",
    "refs/remotes/origin/main",
    "refs/remotes/origin/master",
    "tags/main",
    "tags/master",
    "refs/tags/main",
    "refs/tags/master",
    "head",
    "heads/head",
    "refs/heads/head",
    "refs/head",
})
SAFE_GIT_GLOBAL_BOOL_FLAGS = frozenset({
    "--no-pager",
    "-p",
    "--paginate",
    "-P",
    "--no-replace-objects",
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
    "--no-optional-locks",
    "--no-lazy-fetch",
})
GIT_GLOBAL_VALUE_FLAGS = frozenset({
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--exec-path",
    "--super-prefix",
    "--config-env",
})
SAFE_GIT_PUSH_LONG_BOOL_FLAGS = frozenset({
    "--set-upstream",
    "--dry-run",
    "--porcelain",
    "--follow-tags",
    "--atomic",
    "--no-atomic",
    "--verify",
    "--no-verify",
    "--quiet",
    "--verbose",
    "--progress",
    "--no-progress",
    "--thin",
    "--no-thin",
    "--ipv4",
    "--ipv6",
    "--signed",
    "--no-signed",
})
SAFE_GIT_PUSH_LONG_EQ_PREFIXES = (
    "--push-option=",
    "--signed=",
    "--recurse-submodules=",
)
BLOCKED_GIT_PUSH_LONG_FLAGS = frozenset({
    "--force",
    "--force-with-lease",
    "--force-if-includes",
    "--mirror",
    "--all",
    "--branches",
    "--prune",
    "--delete",
})
BLOCKED_GIT_PUSH_LONG_PREFIXES = (
    "--force-with-lease=",
    "--force=",
    "--receive-pack=",
    "--exec=",
    "--repo=",
)
SAFE_GIT_PUSH_SHORT_BOOL_CHARS = frozenset({"u", "v", "q", "n", "4", "6"})
SHELL_WRAPPER_EXES = frozenset({
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "eval",
})
TRANSPARENT_CMD_PREFIX_EXES = frozenset({"env", "command", "nohup"})
CD_EXES = frozenset({
    "cd",
    "chdir",
    "pushd",
    "popd",
    "set-location",
    "sl",
    "push-location",
    "pop-location",
})
CD_CMD_COMPACT_RE = re.compile(r"(?i)^(?:cd|chdir)(?:$|[.\\/])")
GIT_PUSH_PRECEDING_MUTATION_SUBCOMMANDS = frozenset({
    "checkout",
    "switch",
    "branch",
    "symbolic-ref",
    "config",
    "remote",
    "update-ref",
    "reset",
    "worktree",
    "init",
    "clone",
})
GIT_PUSH_ISOLATION_HINT = "请将 `git push` 单独作为一条命令在目标工作树根目录执行"
UNSAFE_GIT_ENV_ASSIGN_RE = re.compile(r"(?i)^GIT_")

VERIFY_ALLOWED_READONLY_GIT_SUBCOMMANDS = frozenset({
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "rev-list",
    "ls-files",
    "ls-tree",
    "ls-remote",
    "grep",
    "blame",
    "annotate",
    "shortlog",
    "describe",
    "cat-file",
    "diff-tree",
    "diff-files",
    "diff-index",
    "merge-base",
    "for-each-ref",
    "show-ref",
    "show-branch",
    "name-rev",
    "check-ignore",
    "check-attr",
    "check-ref-format",
    "count-objects",
    "fsck",
    "verify-commit",
    "verify-tag",
    "verify-pack",
    "var",
    "version",
    "help",
})
VERIFY_ALLOWED_GH_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "pr": frozenset({"view", "diff", "checks", "list", "status", "--help", "-h"}),
    "issue": frozenset({"view", "list", "status", "--help", "-h"}),
    "run": frozenset({"view", "list", "--help", "-h"}),
    "workflow": frozenset({"view", "list", "--help", "-h"}),
    "search": frozenset({"prs", "issues", "commits", "code", "repos", "--help", "-h"}),
}

SENSITIVE_ENV_DENY_RE = re.compile(
    r"(?i)(?:^BITWARDEN|^BW_|^AWS_|^AZURE_|^GCP_|^GOOGLE_APPLICATION_CREDENTIALS$"
    r"|^SSH_AUTH_SOCK$|^SSH_AGENT_PID$|^GH_|^GITHUB_|^GWW_|^DOCKER_AUTH"
    r"|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|API_?KEY|ACCESS_KEY|AUTH_KEY|KEY)"
)
ENV_VALUE_EMBEDDED_CRED_RE = re.compile(
    r"(?i)(?:[a-z][a-z0-9+.-]{1,15}://[^/\s?#\"'`<>]*@|//[^/\s?#\"'`<>]+/:_auth(?:token)?\s*=)"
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
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "CI",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMW6432",
    "SYSTEMDRIVE",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "VIRTUAL_ENV",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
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


def normalize_orca_session_id(raw: Any) -> str:
    """Validate and normalize an Orca session ID (strips whitespace and optional 'orca_session_id:' prefix)."""
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"Invalid Orca session ID: {raw!r}")
    sid = str(raw).strip()
    if sid.lower().startswith("orca_session_id:"):
        sid = sid.split(":", 1)[1].strip()
    if not sid or ".." in sid or not SAFE_ORCA_SESSION_ID_RE.match(sid):
        raise ValueError(
            f"Invalid Orca session ID {raw!r}: must match {SAFE_ORCA_SESSION_ID_RE.pattern} without '..'"
        )
    return sid


def validate_batch_id(batch_id: str) -> str:
    """Validate a batch identifier to prevent path traversal."""
    bid = str(batch_id or "").strip()
    if not bid or ".." in bid or not SAFE_BATCH_ID_RE.match(bid):
        raise ValueError(
            f"Invalid batch_id {batch_id!r}: must match {SAFE_BATCH_ID_RE.pattern} without '..'"
        )
    return bid


def batches_dir_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "batches"


def batch_file_path(state_dir: Path | str, batch_id: str) -> Path:
    bid = validate_batch_id(batch_id)
    return batches_dir_path(state_dir) / f"{bid}.json"


def batch_lock(
    state_dir: Path | str, batch_id: str, *, timeout_sec: float = 120.0
) -> PersistentFileLock:
    """Return the shared cross-process lock <state_dir>/locks/batch_<batch_id>.lock."""
    bid = validate_batch_id(batch_id)
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", bid)
    return PersistentFileLock(
        Path(state_dir) / "locks" / f"batch_{safe_name}.lock", timeout_sec=timeout_sec
    )


def _resolve_orca_notify_executable(
    saved_cli: Any = None, *, allow_unresolved: bool = False
) -> str | None:
    """Resolve Orca CLI executable via the shared notification adapter."""
    return orca_notifications.resolve_orca_executable(
        saved_cli, allow_unresolved=allow_unresolved
    )


def _build_orca_notify_env() -> dict[str, str]:
    """Copy os.environ and strip all ORCA_* variables (case-insensitive)."""
    return orca_notifications.build_notify_env()


def _format_single_job_notify_message(
    job: Mapping[str, Any], *, secret_path: str = ""
) -> tuple[str, str]:
    jid = str(job.get("job_id") or "")
    status = str(job.get("status") or "unknown").lower()
    model = str(job.get("model") or "")
    account = job.get("account")
    done_sec = job.get("done_sec")
    output_dir = str(job.get("output_dir") or "")
    done_file = str(job.get("done_file") or (Path(output_dir) / "DONE.json" if output_dir else ""))
    summary_file = str(
        job.get("summary_file") or (Path(output_dir) / "SUMMARY.md" if output_dir else "")
    )
    subject = redact_output_secrets(
        f"[web-worker] {status.upper()} {jid}", secret_path=secret_path
    )
    lines = [
        f"job_id: {jid}",
        f"status: {status}",
        f"model: {model}",
        f"account: {account}",
        f"done_sec: {done_sec if done_sec is not None else 'n/a'}",
        f"output_dir: {output_dir}",
        f"DONE.json: {done_file}",
        f"SUMMARY.md: {summary_file}",
    ]
    raw_err = job.get("error") or job.get("last_rescue_reason")
    if raw_err and status != "done":
        safe_err = redact_output_secrets(str(raw_err), secret_path=secret_path).strip()
        if len(safe_err) > 300:
            safe_err = safe_err[:300] + "..."
        lines.append(f"error: {safe_err}")
    lines.append("")
    lines.append(ORCA_NOTIFY_FOOTER)
    body = redact_output_secrets("\n".join(lines), secret_path=secret_path)
    return subject, body


def _format_batch_notify_message(
    batch_id: str,
    job_records: list[Mapping[str, Any]],
    *,
    prep_failed: list[Mapping[str, Any]] | None = None,
    secret_path: str = "",
) -> tuple[str, str]:
    all_records: list[Mapping[str, Any]] = list(job_records)
    if prep_failed:
        all_records.extend(r for r in prep_failed if isinstance(r, Mapping))
    total = len(all_records)
    done_count = sum(1 for j in all_records if str(j.get("status") or "").lower() == "done")
    failed_count = sum(1 for j in all_records if str(j.get("status") or "").lower() == "failed")
    timeout_count = sum(1 for j in all_records if str(j.get("status") or "").lower() == "timeout")
    subject = redact_output_secrets(
        f"[web-worker] BATCH {batch_id}: {done_count}/{total} done "
        f"(failed={failed_count}, timeout={timeout_count})",
        secret_path=secret_path,
    )
    lines = [
        f"batch_id: {batch_id}",
        f"total: {total} | done: {done_count} | failed: {failed_count} | timeout: {timeout_count}",
        "",
    ]
    for j in all_records:
        jid = str(j.get("job_id") or "")
        st = str(j.get("status") or "unknown").lower()
        model = str(j.get("model") or "")
        account = j.get("account")
        done_sec = j.get("done_sec")
        output_dir = str(j.get("output_dir") or "")
        summary_file = str(
            j.get("summary_file") or (Path(output_dir) / "SUMMARY.md" if output_dir else "")
        )
        done_file = str(
            j.get("done_file") or (Path(output_dir) / "DONE.json" if output_dir else "")
        )
        entry = (
            f"- {jid} | status={st} | model={model} | account={account} | "
            f"done_sec={done_sec if done_sec is not None else 'n/a'} | "
            f"output_dir={output_dir} | DONE.json={done_file} | SUMMARY.md={summary_file}"
        )
        raw_err = j.get("error") or j.get("last_rescue_reason")
        if raw_err and st != "done":
            safe_err = redact_output_secrets(str(raw_err), secret_path=secret_path).strip()
            if len(safe_err) > 200:
                safe_err = safe_err[:200] + "..."
            entry += f" | error={safe_err}"
        lines.append(entry)
    lines.append("")
    lines.append(ORCA_NOTIFY_FOOTER)
    body = redact_output_secrets("\n".join(lines), secret_path=secret_path)
    return subject, body


def _record_notify_error(
    state_dir: Path | str,
    *,
    job_id: str | None = None,
    batch_id: str | None = None,
    error_msg: str,
    retry_count: int | None = None,
    next_attempt_at: float | None = None,
) -> None:
    """Best-effort persist non-sensitive notify_error onto job or batch manifest."""
    try:
        if batch_id:
            with batch_lock(state_dir, batch_id, timeout_sec=5.0):
                bpath = batch_file_path(state_dir, batch_id)
                if bpath.is_file():
                    brec = json.loads(bpath.read_text(encoding="utf-8"))
                    if isinstance(brec, dict):
                        brec["error"] = error_msg
                        brec["last_error"] = error_msg
                        if retry_count is not None:
                            brec["retry_count"] = int(retry_count)
                        if next_attempt_at is not None:
                            brec["next_attempt_at"] = float(next_attempt_at)
                        atomic_write_json(bpath, brec)
        elif job_id:
            with job_lock(state_dir, job_id, timeout_sec=5.0):
                jpath = job_file_path(state_dir, job_id)
                if jpath.is_file():
                    jrec = json.loads(jpath.read_text(encoding="utf-8"))
                    if isinstance(jrec, dict):
                        no = jrec.get("notify_orca")
                        if isinstance(no, dict):
                            no["error"] = error_msg
                            no["last_error"] = error_msg
                            if retry_count is not None:
                                no["retry_count"] = int(retry_count)
                            if next_attempt_at is not None:
                                no["next_attempt_at"] = float(next_attempt_at)
                            jrec["notify_orca"] = no
                        jrec["notify_error"] = error_msg
                        atomic_write_json(jpath, jrec)
    except Exception:
        pass


def _record_pending_enqueue(
    state_dir: Path | str,
    *,
    job_id: str | None = None,
    batch_id: str | None = None,
    error_msg: str,
) -> None:
    """Persist a recoverable pending-enqueue marker when the outbox write itself failed."""
    try:
        if batch_id:
            with batch_lock(state_dir, batch_id, timeout_sec=5.0):
                bpath = batch_file_path(state_dir, batch_id)
                if bpath.is_file():
                    brec = json.loads(bpath.read_text(encoding="utf-8"))
                    if isinstance(brec, dict):
                        brec["notification_version"] = 2
                        brec["notify_pending_enqueue"] = True
                        brec["notify_pending_error"] = error_msg
                        atomic_write_json(bpath, brec)
            _write_pending_enqueue_marker(state_dir, job_id=batch_id, kind="batch")
        elif job_id:
            with job_lock(state_dir, job_id, timeout_sec=5.0):
                jpath = job_file_path(state_dir, job_id)
                if jpath.is_file():
                    jrec = json.loads(jpath.read_text(encoding="utf-8"))
                    if isinstance(jrec, dict):
                        no = jrec.get("notify_orca")
                        if isinstance(no, dict):
                            no["notification_version"] = 2
                            no["pending_enqueue"] = True
                            no["pending_enqueue_error"] = error_msg
                            jrec["notify_orca"] = no
                        jrec["notify_pending_enqueue"] = True
                        jrec["notify_pending_error"] = error_msg
                        atomic_write_json(jpath, jrec)
            _write_pending_enqueue_marker(state_dir, job_id=job_id, kind="single")
    except Exception:
        pass


def _pending_enqueue_dir(state_dir: Path | str) -> Path:
    return Path(state_dir) / "notifications" / "pending_enqueue"


def _pending_enqueue_marker_path(
    state_dir: Path | str, job_id: str, kind: str
) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", f"{kind}_{job_id}")
    return _pending_enqueue_dir(state_dir) / f"{safe}.json"


def _write_pending_enqueue_marker(
    state_dir: Path | str, *, job_id: str, kind: str
) -> None:
    try:
        path = _pending_enqueue_marker_path(state_dir, job_id, kind)
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(
            path,
            {
                "job_id": job_id,
                "kind": kind,
                "created_at": round(time.time(), 3),
            },
        )
    except Exception:
        pass


def _clear_pending_enqueue_marker(
    state_dir: Path | str, *, job_id: str, kind: str
) -> None:
    try:
        _pending_enqueue_marker_path(state_dir, job_id, kind).unlink(missing_ok=True)
    except Exception:
        pass


def recover_pending_orca_enqueues(
    state_dir: Path | str,
    *,
    runner: Callable[..., Any] | None = None,
    secret_path: str | None = None,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Re-enqueue v2 notifications whose first outbox write never landed.

    The job/batch record is the source of truth: the notifications directory may itself be
    the thing that was unwritable, so no second marker file is required. Records without
    ``notification_version == 2`` are historical and are never replayed.
    """
    scanned = recovered = failed = skipped = 0

    def _recover(job_id: str, kind: str) -> None:
        nonlocal recovered, failed, skipped
        try:
            res = notify_orca_job_terminal(
                state_dir,
                job_id,
                async_dispatch=False,
                runner=runner,
                secret_path=secret_path,
                now_fn=now_fn,
            )
        except Exception:
            failed += 1
            return
        reason = res.get("reason")
        if res.get("notified") is True or reason == "already_sent":
            recovered += 1
            if kind == "batch":
                _clear_pending_enqueue(state_dir, batch_id=job_id)
            else:
                _clear_pending_enqueue(state_dir, job_id=job_id)
        elif reason in ("batch_incomplete", "not_configured", "not_terminal"):
            skipped += 1
        else:
            failed += 1

    jobs_dir = jobs_dir_path(state_dir)
    if jobs_dir.is_dir():
        for path in sorted(jobs_dir.glob("*.json")):
            try:
                rec = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(rec, dict) or not rec.get("notify_pending_enqueue"):
                continue
            no = rec.get("notify_orca")
            if not isinstance(no, dict) or no.get("notification_version") != 2:
                continue
            scanned += 1
            _recover(str(rec.get("job_id") or path.stem), "single")

    batches_dir = Path(state_dir) / "batches"
    if batches_dir.is_dir():
        for path in sorted(batches_dir.glob("*.json")):
            try:
                brec = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if (
                not isinstance(brec, dict)
                or not brec.get("notify_pending_enqueue")
                or brec.get("notification_version") != 2
            ):
                continue
            raw_ids = brec.get("job_ids")
            if not isinstance(raw_ids, list) or not raw_ids:
                skipped += 1
                continue
            scanned += 1
            _recover(str(raw_ids[0]), "batch")

    return {
        "scanned": scanned,
        "recovered": recovered,
        "failed": failed,
        "skipped": skipped,
    }


def _clear_pending_enqueue(
    state_dir: Path | str, *, job_id: str | None = None, batch_id: str | None = None
) -> None:
    try:
        if batch_id:
            with batch_lock(state_dir, batch_id, timeout_sec=5.0):
                bpath = batch_file_path(state_dir, batch_id)
                if bpath.is_file():
                    brec = json.loads(bpath.read_text(encoding="utf-8"))
                    if isinstance(brec, dict) and brec.pop("notify_pending_enqueue", None) is not None:
                        brec.pop("notify_pending_error", None)
                        atomic_write_json(bpath, brec)
            _clear_pending_enqueue_marker(state_dir, job_id=batch_id, kind="batch")
        elif job_id:
            with job_lock(state_dir, job_id, timeout_sec=5.0):
                jpath = job_file_path(state_dir, job_id)
                if jpath.is_file():
                    jrec = json.loads(jpath.read_text(encoding="utf-8"))
                    if isinstance(jrec, dict):
                        changed = jrec.pop("notify_pending_enqueue", None) is not None
                        jrec.pop("notify_pending_error", None)
                        no = jrec.get("notify_orca")
                        if isinstance(no, dict) and no.pop("pending_enqueue", None) is not None:
                            no.pop("pending_enqueue_error", None)
                            jrec["notify_orca"] = no
                            changed = True
                        if changed:
                            atomic_write_json(jpath, jrec)
            _clear_pending_enqueue_marker(state_dir, job_id=job_id, kind="single")
    except Exception:
        pass


def _mirror_orca_notification_result(
    state_dir: Path | str,
    event: Mapping[str, Any],
    result: Mapping[str, Any],
    *,
    current_event_key_fn: Callable[[Mapping[str, Any]], str | None] | None = None,
) -> None:
    """Best-effort mirror outbox delivery state onto legacy job/batch fields."""
    try:
        kind = str(event.get("kind") or "")
        success = result.get("notified") is True and bool(event.get("sent_at"))
        err_text = str(result.get("notify_error") or result.get("last_error") or "")[:300]
        event_key = str(event.get("event_key") or "")
        if event.get("superseded"):
            # Older timeout event must not overwrite a newer done event's receipt.
            return
        current_key: str | None = None
        if current_event_key_fn is not None:
            try:
                current_key = current_event_key_fn(event)
            except Exception:
                current_key = None
        if kind == "batch":
            batch_id = str(event.get("batch_id") or "")
            if not batch_id:
                return
            with batch_lock(state_dir, batch_id, timeout_sec=5.0):
                bpath = batch_file_path(state_dir, batch_id)
                if not bpath.is_file():
                    return
                brec = json.loads(bpath.read_text(encoding="utf-8"))
                if not isinstance(brec, dict):
                    return
                brec["notification_version"] = 2
                if success:
                    new_sent = event.get("sent_at")
                    old_sent = brec.get("sent_at")
                    old_key = str(brec.get("last_sent_event_key") or "")
                    if (
                        old_key
                        and event_key
                        and old_key != event_key
                        and event_key != current_key
                    ):
                        # Causal monotonicity: an older event must never overwrite a newer receipt,
                        # even if its local finish timestamp happens to be later.
                        brec["sent_stale_event_keys"] = sorted(
                            set(list(brec.get("sent_stale_event_keys") or []) + [event_key])
                        )[-20:]
                        atomic_write_json(bpath, brec)
                        return
                    if not old_sent or (
                        isinstance(new_sent, (int, float))
                        and float(new_sent) >= float(old_sent or 0.0)
                    ):
                        brec["sent_at"] = new_sent
                        brec["message_id"] = event.get("message_id")
                        brec["receipt"] = event.get("receipt")
                        brec["last_event_key"] = event.get("event_key")
                        brec["last_sent_event_key"] = event.get("event_key")
                    brec.pop("notify_pending_enqueue", None)
                    brec.pop("notify_pending_error", None)
                    brec["error"] = None
                    brec["last_error"] = None
                    brec["next_attempt_at"] = None
                else:
                    brec["error"] = err_text
                    brec["last_error"] = err_text
                    if result.get("delivery_unknown"):
                        brec["delivery_unknown"] = True
                    if result.get("retry_count") is not None:
                        brec["retry_count"] = int(result.get("retry_count") or 0)
                    if result.get("next_attempt_at") is not None:
                        brec["next_attempt_at"] = result.get("next_attempt_at")
                atomic_write_json(bpath, brec)
            return

        if kind == "single":
            job_id = str(event.get("job_id") or "")
            if not job_id:
                return
            with job_lock(state_dir, job_id, timeout_sec=5.0):
                jpath = job_file_path(state_dir, job_id)
                if not jpath.is_file():
                    return
                jrec = json.loads(jpath.read_text(encoding="utf-8"))
                if not isinstance(jrec, dict):
                    return
                no = jrec.get("notify_orca")
                if not isinstance(no, dict):
                    return
                no["notification_version"] = 2
                if success:
                    new_sent = event.get("sent_at")
                    old_sent = no.get("sent_at")
                    old_key = str(no.get("last_sent_event_key") or "")
                    if (
                        old_key
                        and event_key
                        and old_key != event_key
                        and event_key != current_key
                    ):
                        # A different event already won: record this one as stale, never overwrite.
                        no["sent_stale_event_keys"] = sorted(
                            set(list(no.get("sent_stale_event_keys") or []) + [event_key])
                        )[-20:]
                        jrec["notify_orca"] = no
                        atomic_write_json(jpath, jrec)
                        return
                    if not old_sent or (
                        isinstance(new_sent, (int, float))
                        and float(new_sent) >= float(old_sent or 0.0)
                    ):
                        no["sent_at"] = new_sent
                        no["message_id"] = event.get("message_id")
                        no["receipt"] = event.get("receipt")
                        no["last_event_key"] = event.get("event_key")
                        no["last_sent_event_key"] = event.get("event_key")
                    no.pop("pending_enqueue", None)
                    no.pop("pending_enqueue_error", None)
                    jrec.pop("notify_pending_enqueue", None)
                    jrec.pop("notify_pending_error", None)
                    no["error"] = None
                    no["last_error"] = None
                    no["next_attempt_at"] = None
                    jrec["notify_orca"] = no
                    jrec.pop("notify_error", None)
                else:
                    no["error"] = err_text
                    no["last_error"] = err_text
                    if result.get("delivery_unknown"):
                        no["delivery_unknown"] = True
                    if result.get("retry_count") is not None:
                        no["retry_count"] = int(result.get("retry_count") or 0)
                    if result.get("next_attempt_at") is not None:
                        no["next_attempt_at"] = result.get("next_attempt_at")
                    jrec["notify_orca"] = no
                    jrec["notify_error"] = err_text
                atomic_write_json(jpath, jrec)
    except Exception:
        pass


def _execute_orca_notify_command(
    orca_exe: str,
    session_id: str,
    sender_tag: str,
    subject: str,
    body: str,
    *,
    state_dir: Path | str,
    job_id: str | None = None,
    batch_id: str | None = None,
    runner: Callable[..., Any] | None = None,
    secret_path: str = "",
    payload: Mapping[str, Any] | None = None,
    bot: str | None = None,
    item: Any = None,
) -> dict[str, Any]:
    redact_fn = lambda text: redact_output_secrets(text, secret_path=secret_path)
    payload_data = (
        dict(payload)
        if isinstance(payload, Mapping)
        else {"job_id": job_id, "batch_id": batch_id}
    )
    res = orca_notifications.execute_notify_command(
        orca_exe,
        sender_tag=sender_tag,
        subject=subject,
        body=body,
        payload=payload_data,
        target={"session_id": session_id, "bot": bot, "item": item},
        runner=runner,
        redact_fn=redact_fn,
    )
    if not res.get("notified"):
        _record_notify_error(
            state_dir,
            job_id=job_id,
            batch_id=batch_id,
            error_msg=str(res.get("notify_error") or res.get("reason") or "send_failed"),
        )
    else:
        res.setdefault("session_id", session_id)
        res["sender"] = sender_tag
    return res


def _make_current_event_key_fn(
    state_dir: Path | str,
) -> Callable[[Mapping[str, Any]], str | None]:
    """Build a resolver that reports the event_key a job/batch currently implies.

    Used to supersede stale (e.g. old timeout) events once a newer terminal event exists.
    Never raises: unknown/partial state returns None so delivery proceeds as before.
    """

    def _resolve(event: Mapping[str, Any]) -> str | None:
        try:
            kind = str(event.get("kind") or "")
            if kind == "single":
                job_id = str(event.get("job_id") or "")
                if not job_id:
                    return None
                jpath = job_file_path(state_dir, job_id)
                if not jpath.is_file():
                    return None
                jrec = json.loads(jpath.read_text(encoding="utf-8"))
                if not isinstance(jrec, dict):
                    return None
                st = str(jrec.get("status") or "").strip().lower()
                if st not in ORCA_NOTIFY_TERMINAL_STATUSES:
                    return None
                attempt = int(jrec.get("active_attempt", jrec.get("attempt", 0)) or 0)
                return orca_notifications.single_event_key(job_id, attempt, st)
            if kind == "batch":
                batch_id = str(event.get("batch_id") or "")
                if not batch_id:
                    return None
                bpath = batch_file_path(state_dir, batch_id)
                if not bpath.is_file():
                    return None
                brec = json.loads(bpath.read_text(encoding="utf-8"))
                if not isinstance(brec, dict):
                    return None
                raw_ids = brec.get("job_ids")
                if not isinstance(raw_ids, list) or not raw_ids:
                    return None
                records: list[dict[str, Any]] = []
                for item_jid in raw_ids:
                    ipath = job_file_path(state_dir, str(item_jid))
                    if not ipath.is_file():
                        return None
                    irec = json.loads(ipath.read_text(encoding="utf-8"))
                    if not isinstance(irec, dict):
                        return None
                    if str(irec.get("status") or "").lower() not in ORCA_NOTIFY_TERMINAL_STATUSES:
                        return None
                    records.append(irec)
                raw_pf = brec.get("prep_failed")
                if isinstance(raw_pf, list):
                    records.extend(dict(r) for r in raw_pf if isinstance(r, dict))
                return orca_notifications.batch_event_key(batch_id, records)
        except Exception:
            return None
        return None

    return _resolve


def notify_orca_job_terminal(
    state_dir: Path | str,
    job_id: str,
    *,
    async_dispatch: bool = False,
    runner: Callable[..., Any] | None = None,
    secret_path: str | None = None,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """SSOT terminal notification helper shared by bridge_server and web_worker.

    Silent zero-overhead by default when neither `notify_orca.session_id` nor `notify_batch_id`
    is configured. Never raises exceptions to callers.
    """
    sec = str(secret_path or "")

    def _redact(text: str) -> str:
        return redact_output_secrets(text, secret_path=sec)

    def _on_result(event: dict[str, Any], result: dict[str, Any]) -> None:
        _mirror_orca_notification_result(
            state_dir,
            event,
            result,
            current_event_key_fn=_make_current_event_key_fn(state_dir),
        )

    try:
        jpath = job_file_path(state_dir, job_id)
        if not jpath.is_file():
            return {"notified": False, "reason": "job_not_found"}
        job_data = json.loads(jpath.read_text(encoding="utf-8"))
        if not isinstance(job_data, dict):
            return {"notified": False, "reason": "invalid_job_record"}

        raw_batch_id = job_data.get("notify_batch_id")
        notify_orca = job_data.get("notify_orca")
        has_batch = isinstance(raw_batch_id, str) and bool(raw_batch_id.strip())
        has_single = orca_notifications.has_notify_target(notify_orca)
        if not has_batch and not has_single:
            return {"notified": False, "reason": "not_configured"}

        if has_batch:
            bid = validate_batch_id(str(raw_batch_id))
            batch_records: list[dict[str, Any]] = []
            prep_failed_records: list[dict[str, Any]] = []
            with batch_lock(state_dir, bid):
                bpath = batch_file_path(state_dir, bid)
                if not bpath.is_file():
                    return {"notified": False, "reason": "batch_not_found", "batch_id": bid}
                brec = json.loads(bpath.read_text(encoding="utf-8"))
                if not isinstance(brec, dict):
                    return {"notified": False, "reason": "invalid_batch_record", "batch_id": bid}
                if orca_notifications.is_legacy_sent(brec):
                    return {"notified": False, "reason": "already_sent", "batch_id": bid}

                raw_ids = brec.get("job_ids")
                if not isinstance(raw_ids, list) or not raw_ids:
                    return {
                        "notified": False,
                        "reason": "batch_incomplete",
                        "batch_id": bid,
                        "pending_count": 0,
                    }

                pending_count = 0
                for item_jid in raw_ids:
                    try:
                        item_path = job_file_path(state_dir, str(item_jid))
                        if not item_path.is_file():
                            pending_count += 1
                            continue
                        item_rec = json.loads(item_path.read_text(encoding="utf-8"))
                        if not isinstance(item_rec, dict):
                            pending_count += 1
                            continue
                    except (OSError, ValueError, json.JSONDecodeError):
                        pending_count += 1
                        continue
                    item_st = str(item_rec.get("status") or "").lower()
                    if item_st not in ORCA_NOTIFY_TERMINAL_STATUSES:
                        pending_count += 1
                    else:
                        batch_records.append(item_rec)

                if pending_count > 0:
                    return {
                        "notified": False,
                        "reason": "batch_incomplete",
                        "batch_id": bid,
                        "pending_count": pending_count,
                    }

                raw_pf = brec.get("prep_failed")
                if isinstance(raw_pf, list):
                    prep_failed_records = [dict(r) for r in raw_pf if isinstance(r, dict)]
                target = orca_notifications.parse_target(
                    brec, session_normalizer=normalize_orca_session_id
                )
                terminal_records = batch_records + prep_failed_records
                event_key = orca_notifications.batch_event_key(bid, terminal_records)

            subject, body = _format_batch_notify_message(
                bid, batch_records, prep_failed=prep_failed_records, secret_path=sec
            )
            item = target.get("item") if target.get("item") is not None else None
            payload = orca_notifications.build_batch_payload(
                bid,
                batch_records,
                prep_failed=prep_failed_records,
                item=item,
                redact_fn=_redact,
            )
            created_at = round(float(now_fn()), 3)
            event_data = orca_notifications.create_event_data(
                event_key,
                kind="batch",
                target=target,
                sender_tag=bid,
                subject=subject,
                body=body,
                payload=payload,
                status=str(payload.get("status") or "done"),
                attempt=int(payload.get("attempt") or 0),
                batch_id=bid,
                output_dir=str(payload.get("output_dir") or ""),
                created_at=created_at,
            )
            resolved_exe = orca_notifications.resolve_orca_executable(
                target.get("orca_cli"), allow_unresolved=(runner is not None)
            )
            res = orca_notifications.submit_event(
                state_dir,
                event_key,
                event_data,
                runner=runner,
                redact_fn=_redact,
                async_dispatch=async_dispatch,
                now_fn=now_fn,
                on_result=_on_result,
                resolved_exe=resolved_exe,
                respect_backoff=False,
                current_event_key_fn=_make_current_event_key_fn(state_dir),
            )
            if res.get("reason") in ("error", "lock_busy", "invalid_event") and res.get(
                "notified"
            ) is not True:
                _record_pending_enqueue(
                    state_dir,
                    batch_id=bid,
                    error_msg=str(res.get("notify_error") or res.get("reason"))[:300],
                )
            else:
                _clear_pending_enqueue(state_dir, batch_id=bid)
            res.setdefault("mode", "batch")
            res.setdefault("batch_id", bid)
            if target.get("session_id"):
                res.setdefault("session_id", target["session_id"])
            return res

        # Single-job notification mode
        with job_lock(state_dir, job_id):
            fresh_path = job_file_path(state_dir, job_id)
            if not fresh_path.is_file():
                return {"notified": False, "reason": "job_not_found"}
            fresh = json.loads(fresh_path.read_text(encoding="utf-8"))
            if not isinstance(fresh, dict):
                return {"notified": False, "reason": "invalid_job_record"}
            st = str(fresh.get("status") or "").lower()
            if st not in ORCA_NOTIFY_TERMINAL_STATUSES:
                return {"notified": False, "reason": "not_terminal", "status": st}
            no = fresh.get("notify_orca")
            if not orca_notifications.has_notify_target(no):
                return {"notified": False, "reason": "not_configured"}
            if orca_notifications.is_legacy_sent(no):
                return {"notified": False, "reason": "already_sent", "job_id": job_id}
            target = orca_notifications.parse_target(
                no, session_normalizer=normalize_orca_session_id
            )
            attempt = int(fresh.get("active_attempt", fresh.get("attempt", 0)) or 0)
            event_key = orca_notifications.single_event_key(job_id, attempt, st)

        subject, body = _format_single_job_notify_message(fresh, secret_path=sec)
        item = target.get("item") if target.get("item") is not None else None
        payload = orca_notifications.build_single_payload(
            fresh, item=item, redact_fn=_redact
        )
        created_at = round(float(now_fn()), 3)
        event_data = orca_notifications.create_event_data(
            event_key,
            kind="single",
            target=target,
            sender_tag=job_id,
            subject=subject,
            body=body,
            payload=payload,
            status=st,
            attempt=attempt,
            job_id=job_id,
            output_dir=str(payload.get("output_dir") or ""),
            created_at=created_at,
        )
        resolved_exe = orca_notifications.resolve_orca_executable(
            target.get("orca_cli"), allow_unresolved=(runner is not None)
        )
        res = orca_notifications.submit_event(
            state_dir,
            event_key,
            event_data,
            runner=runner,
            redact_fn=_redact,
            async_dispatch=async_dispatch,
            now_fn=now_fn,
            on_result=_on_result,
            resolved_exe=resolved_exe,
            respect_backoff=False,
            current_event_key_fn=_make_current_event_key_fn(state_dir),
        )
        if res.get("reason") in ("error", "lock_busy", "invalid_event") and res.get(
            "notified"
        ) is not True:
            _record_pending_enqueue(
                state_dir,
                job_id=job_id,
                error_msg=str(res.get("notify_error") or res.get("reason"))[:300],
            )
        else:
            _clear_pending_enqueue(state_dir, job_id=job_id)
        res.setdefault("mode", "single")
        res.setdefault("job_id", job_id)
        if target.get("session_id"):
            res.setdefault("session_id", target["session_id"])
        return res
    except Exception as exc:
        err = _redact(str(exc))[:300]
        return {"notified": False, "reason": "error", "notify_error": err}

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
            "(no line limit; per-file lock; forbidden when job is readonly, mode='verify', or terminal)."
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
            "(forbidden when job is readonly, mode='verify', or terminal)."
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
            "shell-free read-only git and gh queries; cleans ANSI/CLIXML and redacts secrets."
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


def build_sanitized_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Allowlist-only subprocess environment filter; strips GH_TOKEN/GITHUB_TOKEN & unlisted secrets/URLs."""
    source = os.environ if env is None else env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if upper not in ALLOWED_ENV_KEYS and not upper.startswith(ALLOWED_ENV_PREFIXES):
            continue
        if SENSITIVE_ENV_DENY_RE.search(key):
            continue
        if upper not in ("PATH", "PATHEXT") and ENV_VALUE_EMBEDDED_CRED_RE.search(str(value)):
            continue
        cleaned[key] = value
    cleaned.setdefault("PYTHONIOENCODING", "utf-8")
    cleaned.setdefault("GIT_TERMINAL_PROMPT", "0")
    cleaned.setdefault("GCM_INTERACTIVE", "never")
    return cleaned


def sanitize_subprocess_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Backward-compatible alias for build_sanitized_env()."""
    return build_sanitized_env(env)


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
    global_rules_file_path = _normalize_optional_path(raw.get("global_rules_file"))
    global_skills_dirs = [str(p) for p in _normalize_optional_paths(raw.get("global_skills_dirs"))]
    excluded_skills = list(_normalize_skill_patterns(raw.get("excluded_skills")))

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
        "global_rules_file": str(global_rules_file_path) if global_rules_file_path is not None else None,
        "global_skills_dirs": global_skills_dirs,
        "excluded_skills": excluded_skills,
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


def is_sensitive_path(path: Path | str) -> bool:
    """Return True if any path segment or filename matches sensitive credential/key patterns."""
    return _has_sensitive_part_sequence(Path(path).parts)


def _normalize_optional_path(raw: Any) -> Path | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (str, Path)):
        cleaned = str(raw).strip()
        if not cleaned:
            return None
        return Path(cleaned).expanduser()
    return None


def _normalize_optional_paths(raw: Any) -> tuple[Path, ...]:
    if raw is None or isinstance(raw, bool):
        return ()
    if isinstance(raw, (str, Path)):
        p = _normalize_optional_path(raw)
        return (p,) if p is not None else ()
    if isinstance(raw, (list, tuple)):
        out: list[Path] = []
        for item in raw:
            p = _normalize_optional_path(item)
            if p is not None:
                out.append(p)
        return tuple(out)
    return ()


def _normalize_skill_patterns(raw: Any) -> tuple[str, ...]:
    if raw is None or isinstance(raw, bool):
        return ()
    if isinstance(raw, str):
        cleaned = raw.strip()
        return (cleaned,) if cleaned else ()
    if isinstance(raw, (list, tuple)):
        out: list[str] = []
        for item in raw:
            if isinstance(item, str):
                cleaned = item.strip()
                if cleaned:
                    out.append(cleaned)
        return tuple(out)
    return ()


def _is_valid_skill_name(name: str) -> bool:
    if not name or ".." in name or name != name.rstrip(" ."):
        return False
    return bool(SAFE_SKILL_NAME_RE.match(name))


def _is_skill_excluded(skill_name: str, patterns: tuple[str, ...]) -> bool:
    low = (skill_name or "").strip().lower()
    if not low or not patterns:
        return False
    return any(
        fnmatch.fnmatchcase(low, pat.strip().lower()) for pat in patterns if pat and pat.strip()
    )


def _unquote_yaml_scalar(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        inner = s[1:-1]
        if s[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    return s


def _truncate_skill_description(text: str, *, max_chars: int = MAX_SKILL_DESCRIPTION_CHARS) -> str:
    collapsed = re.sub(r"\s+", " ", (text or "")).strip()
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max(0, max_chars - 3)].rstrip() + "..."


def _parse_skill_frontmatter(text: str) -> tuple[str | None, str]:
    """Parse YAML frontmatter name & description using stdlib only; fallback to first paragraph."""
    normalized = (text or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    fields: dict[str, str] = {}
    body_start_idx = 0

    if lines and lines[0].strip() == "---":
        close_idx: int | None = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() in ("---", "..."):
                close_idx = idx
                break
        if close_idx is not None:
            fm_lines = lines[1:close_idx]
            body_start_idx = close_idx + 1
            cur_key: str | None = None
            cur_chunks: list[str] = []
            for raw_line in fm_lines:
                if cur_key is not None and (
                    not raw_line.strip() or raw_line.startswith((" ", "\t"))
                ):
                    stripped = raw_line.strip()
                    if stripped:
                        cur_chunks.append(stripped)
                    continue
                if cur_key is not None:
                    fields[cur_key] = _unquote_yaml_scalar(" ".join(cur_chunks).strip())
                    cur_key = None
                    cur_chunks = []
                m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", raw_line)
                if not m:
                    continue
                key = m.group(1).strip().lower()
                raw_val = m.group(2).strip()
                if raw_val in ("|", "|-", "|+", ">", ">-", ">+", ""):
                    cur_key = key
                    cur_chunks = []
                else:
                    cur_key = key
                    cur_chunks = [raw_val]
            if cur_key is not None:
                fields[cur_key] = _unquote_yaml_scalar(" ".join(cur_chunks).strip())

    raw_name = re.sub(r"\s+", " ", fields.get("name", "")).strip()
    parsed_name = raw_name if raw_name else None
    desc = _truncate_skill_description(fields.get("description", ""))

    if not desc:
        body_lines = lines[body_start_idx:]
        paragraphs: list[str] = []
        buf: list[str] = []
        for ln in body_lines:
            s = ln.strip()
            if not s:
                if buf:
                    paragraphs.append(" ".join(buf))
                    buf = []
                continue
            buf.append(s)
        if buf:
            paragraphs.append(" ".join(buf))

        chosen = ""
        for para in paragraphs:
            if not para.startswith("#"):
                chosen = para
                break
        if not chosen and paragraphs:
            chosen = re.sub(r"^#+\s*", "", paragraphs[0]).strip()
        desc = _truncate_skill_description(chosen)

    return parsed_name, desc


def _read_safe_rule_file(
    path: Path,
    *,
    secret_path: str | None = None,
    max_chars: int = DEFAULT_MAX_CHARS_PER_FILE,
) -> dict[str, Any] | None:
    """Safely read a regular, non-symlink, non-hardlink, non-sensitive UTF-8 rule/skill file."""
    try:
        _validate_raw_path_hygiene(str(path))
    except PermissionError:
        return None
    if is_sensitive_path(path):
        return None
    if _is_link_or_junction(path):
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if os.name == "nt" and getattr(st, "st_reparse_tag", 0) != 0:
        return None
    if st.st_nlink > 1:
        return None
    try:
        resolved = path.resolve()
    except OSError:
        return None
    if is_sensitive_path(resolved):
        return None
    try:
        raw_txt = resolved.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    sec = str(secret_path or "")
    redacted = redact_output_secrets(redact_pem_preserve_lines(raw_txt), secret_path=sec)
    truncated = False
    if max_chars > 0 and len(redacted) > max_chars:
        redacted = redacted[:max_chars]
        truncated = True
    return {"content": redacted, "truncated": truncated}


def _scan_project_rules(root: Path, *, secret_path: str | None = None) -> list[dict[str, Any]]:
    """Dynamically scan root_dir for AGENTS.md and CLAUDE.md, deduplicating identical contents."""
    if not root.is_dir():
        return []
    rules: list[dict[str, Any]] = []
    seen_contents: set[str] = set()
    for rel_name in ("AGENTS.md", "CLAUDE.md"):
        raw_target = root / rel_name
        if _is_link_or_junction(raw_target):
            continue
        try:
            fp = resolve_safe_path(root, rel_name)
        except (PermissionError, ValueError, OSError):
            continue
        doc = _read_safe_rule_file(fp, secret_path=secret_path)
        if doc is None:
            continue
        if doc["content"] in seen_contents:
            continue
        seen_contents.add(doc["content"])
        rules.append(
            {
                "path": rel_name,
                "content": doc["content"],
                "truncated": doc["truncated"],
            }
        )
    return rules


def _scan_project_skills(root: Path, *, secret_path: str | None = None) -> list[dict[str, Any]]:
    """Dynamically scan .agents/skills and .claude/skills under root_dir (.agents takes priority)."""
    if not root.is_dir():
        return []
    skills: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for rel_base in (".agents/skills", ".claude/skills"):
        raw_base = root / rel_base
        if _is_link_or_junction(raw_base):
            continue
        try:
            base_dir = resolve_safe_path(root, rel_base)
        except (PermissionError, ValueError, OSError):
            continue
        if not base_dir.is_dir():
            continue
        try:
            entries = sorted(os.scandir(base_dir), key=lambda e: e.name.lower())
        except OSError:
            continue
        for entry in entries:
            dir_name = entry.name
            if dir_name.startswith(".") or not _is_valid_skill_name(dir_name):
                continue
            dpath = base_dir / dir_name
            if _entry_is_link_or_reparse(entry, dpath):
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            rel_skill_md = f"{rel_base}/{dir_name}/SKILL.md"
            raw_skill_md = dpath / "SKILL.md"
            if _is_link_or_junction(raw_skill_md):
                continue
            try:
                fp = resolve_safe_path(root, rel_skill_md)
            except (PermissionError, ValueError, OSError):
                continue
            doc = _read_safe_rule_file(fp, secret_path=secret_path)
            if doc is None:
                continue
            parsed_name, desc = _parse_skill_frontmatter(doc["content"])
            skill_name = parsed_name or dir_name
            key = skill_name.lower()
            if key in seen_names:
                continue
            seen_names.add(key)
            skills.append(
                {
                    "name": skill_name,
                    "path": rel_skill_md,
                    "description": desc,
                }
            )
    skills.sort(key=lambda item: (item["name"].lower(), item["path"]))
    return skills


def _scan_global_skills(
    skills_dirs: tuple[Path, ...],
    excluded_skills: tuple[str, ...] = (),
    *,
    secret_path: str | None = None,
) -> list[dict[str, Any]]:
    """Dynamically scan configured global skills dirs, applying exclusion patterns and deduping."""
    if not skills_dirs:
        return []
    skills: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    seen_dirs: set[str] = set()
    for base_dir in skills_dirs:
        if _is_link_or_junction(base_dir) or not base_dir.is_dir():
            continue
        try:
            entries = sorted(os.scandir(base_dir), key=lambda e: e.name.lower())
        except OSError:
            continue
        for entry in entries:
            dir_name = entry.name
            if dir_name.startswith(".") or not _is_valid_skill_name(dir_name):
                continue
            if _is_skill_excluded(dir_name, excluded_skills):
                continue
            dpath = base_dir / dir_name
            if _entry_is_link_or_reparse(entry, dpath):
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            raw_skill_md = dpath / "SKILL.md"
            if _is_link_or_junction(raw_skill_md):
                continue
            try:
                fp = resolve_safe_path(dpath, "SKILL.md")
            except (PermissionError, ValueError, OSError):
                continue
            doc = _read_safe_rule_file(fp, secret_path=secret_path)
            if doc is None:
                continue
            parsed_name, desc = _parse_skill_frontmatter(doc["content"])
            skill_name = parsed_name or dir_name
            dir_key = dir_name.lower()
            if _is_skill_excluded(skill_name, excluded_skills):
                seen_dirs.add(dir_key)
                continue
            name_key = skill_name.lower()
            if name_key in seen_names or dir_key in seen_dirs:
                continue
            seen_names.add(name_key)
            seen_dirs.add(dir_key)
            skills.append(
                {
                    "name": skill_name,
                    "ref": f"{SKILL_URI_PREFIX}{dir_name}/SKILL.md",
                    "description": desc,
                }
            )
    skills.sort(key=lambda item: (item["name"].lower(), item["ref"]))
    return skills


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


_WIN_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    return hasattr(os.path, "isjunction") and os.path.isjunction(path)


def _inspect_entry_link_or_reparse(
    entry: os.DirEntry[str], path: Path | None = None
) -> tuple[bool, os.stat_result | None, bool]:
    """Check symlink/junction/reparse status from DirEntry data before falling back to path stats.

    Returns (is_link_or_reparse, entry_stat, stat_authoritative).
    On Windows, DirEntry.stat(follow_symlinks=False) reads WIN32_FIND_DATA with no extra syscall
    and populates st_file_attributes and st_reparse_tag (while leaving st_nlink=0).
    On POSIX, it calls lstat once (cached on DirEntry) including st_mode and st_nlink.
    """
    try:
        if entry.is_symlink():
            return True, None, True
    except OSError:
        return True, None, True
    try:
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return True, None, True
    if stat.S_ISLNK(st.st_mode):
        return True, st, True
    if os.name == "nt":
        reparse_tag = getattr(st, "st_reparse_tag", None)
        file_attrs = getattr(st, "st_file_attributes", None)
        if reparse_tag not in (None, 0):
            return True, st, True
        if file_attrs is not None and (file_attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT):
            return True, st, True
        if reparse_tag is not None and file_attrs is not None:
            return False, st, True
        return _is_link_or_junction(path if path is not None else Path(entry.path)), st, False
    return False, st, True


def _entry_is_link_or_reparse(entry: os.DirEntry[str], path: Path) -> bool:
    is_link, _, _ = _inspect_entry_link_or_reparse(entry, path)
    return is_link


def walk_safe_files(root: Path, base: Path | None = None) -> list[str]:
    """Fast safe relative POSIX file walk under base, relative to root (Python 3.11+ safe).

    Reuses DirEntry.stat(follow_symlinks=False) to avoid per-entry path.is_symlink(),
    os.path.isjunction(), and per-directory .resolve() syscalls while keeping full symlink,
    Windows junction/reparse point, hard-link, and sensitive-path containment checks intact.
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
                        is_link, _, stat_authoritative = _inspect_entry_link_or_reparse(
                            entry, dpath
                        )
                        if is_link:
                            continue
                        try:
                            resolved_dir = dpath if stat_authoritative else dpath.resolve()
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
            logical_rel = f"{cur_prefix}/{name}" if cur_prefix else name
            if _has_sensitive_part_sequence(logical_rel.split("/")):
                continue
            is_link, st, _ = _inspect_entry_link_or_reparse(entry)
            if is_link:
                fpath = cur_dir / name
                try:
                    resolved = fpath.resolve()
                    rel = resolved.relative_to(root_res)
                except (OSError, ValueError):
                    continue
                if _has_sensitive_part_sequence(rel.parts):
                    continue
            # Filter out hard-linked regular files (st_nlink > 1) from directory listings too.
            # Reuse DirEntry.stat when st_nlink is populated (POSIX); Windows leaves st_nlink=0.
            if st is not None and st.st_nlink > 0:
                if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    continue
            else:
                try:
                    lstat_res = os.lstat(entry.path)
                    if stat.S_ISREG(lstat_res.st_mode) and lstat_res.st_nlink > 1:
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


def _is_verify_mode(job: Mapping[str, Any]) -> bool:
    return str(job.get("mode") or "").strip().lower() == "verify"


def _is_file_write_forbidden(job: Mapping[str, Any]) -> bool:
    return bool(job.get("readonly", False)) or _is_verify_mode(job)


def _requires_external_output_dir(job: Mapping[str, Any]) -> bool:
    return bool(job.get("readonly", False)) or _is_verify_mode(job)


def _is_valid_git_worktree_dir(root_res: Path, git_bin: str, env: dict[str, str]) -> bool:
    """Return True iff `root_res` belongs to an actual target git worktree (never an outer temp parent)."""
    if not root_res.is_dir():
        return False
    if (root_res / ".git").exists():
        return True
    try:
        top_proc = subprocess.run(
            [git_bin, "--no-pager", "--no-optional-locks", "rev-parse", "--show-toplevel"],
            cwd=str(root_res),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if top_proc.returncode != 0:
        return False
    top_raw = (top_proc.stdout or "").strip()
    if not top_raw:
        return False
    try:
        top_res = Path(top_raw).resolve()
        tmp_res = Path(tempfile.gettempdir()).resolve()
        if (tmp_res == top_res or tmp_res.is_relative_to(top_res)) and root_res.is_relative_to(tmp_res):
            return False
    except OSError:
        return False
    return True


def _fingerprint_dirty_worktree_entry(root_res: Path, status_xy: str, rel_path: str) -> str:
    """Compute a deterministic content/stat fingerprint for a porcelain dirty entry."""
    target = root_res / rel_path
    try:
        st = os.lstat(target)
    except OSError:
        return f"{status_xy}:missing"
    try:
        safe_target = resolve_safe_path(root_res, rel_path)
    except (PermissionError, ValueError, OSError):
        return f"{status_xy}:skipped_sensitive_or_link:{st.st_mode}:{st.st_size}:{st.st_mtime_ns}"
    if stat.S_ISREG(st.st_mode) and st.st_size <= 4 * 1024 * 1024:
        try:
            digest = hashlib.sha256(safe_target.read_bytes()).hexdigest()
            return f"{status_xy}:sha256:{digest}"
        except OSError:
            pass
    return f"{status_xy}:stat:{st.st_mode}:{st.st_size}:{st.st_mtime_ns}"


def inspect_git_worktree_dirty_full(
    root: Path | str,
    *,
    secret_path: str = "",
) -> tuple[list[str], dict[str, str]] | None:
    """Inspect full uncapped dirty file list & fingerprints via shell-free `git status --porcelain -uall`.

    Returns `(dirty_files, fingerprints_by_file)` when `root` is a git worktree,
    or `None` if `root` is not a git repository.
    """
    root_res = Path(root).resolve()
    git_bin = shutil.which("git") or "git"
    env = build_sanitized_env()
    if not _is_valid_git_worktree_dir(root_res, git_bin, env):
        return None
    try:
        proc = subprocess.run(
            [
                git_bin,
                "--no-pager",
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.quotepath=false",
                "status",
                "--porcelain",
                "-uall",
            ],
            cwd=str(root_res),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ["<git_status_error>"], {"<git_status_error>": "error"}
    if proc.returncode != 0:
        return ["<git_status_error>"], {"<git_status_error>": f"rc={proc.returncode}"}

    dirty_files: list[str] = []
    fingerprints: dict[str, str] = {}
    for raw_line in (proc.stdout or "").splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            continue
        if len(line) >= 4 and line[2] == " ":
            status_xy = line[:2]
            path_part = line[3:]
        else:
            parts = line.strip().split(None, 1)
            status_xy = parts[0] if parts else ""
            path_part = parts[1] if len(parts) > 1 else line.strip()
        if ("R" in status_xy or "C" in status_xy) and " -> " in path_part:
            path_part = path_part.split(" -> ", 1)[1]
        path_part = path_part.strip()
        if len(path_part) >= 2 and path_part[0] == '"' and path_part[-1] == '"':
            path_part = path_part[1:-1]
        safe_path = redact_output_secrets(path_part, secret_path=secret_path)
        if safe_path:
            dirty_files.append(safe_path)
            fingerprints[safe_path] = _fingerprint_dirty_worktree_entry(
                root_res, status_xy, path_part
            )

    return dirty_files, fingerprints


def inspect_git_worktree_dirty(
    root: Path | str,
    *,
    secret_path: str = "",
    max_files: int = 20,
) -> tuple[bool, list[str]] | None:
    """Inspect a git worktree via shell-free `git status --porcelain`.

    Returns `(git_dirty, git_dirty_files[:max_files])` when `root` is a git worktree,
    or `None` if `root` is not a git repository.
    """
    full = inspect_git_worktree_dirty_full(root, secret_path=secret_path)
    if full is None:
        return None
    dirty_files, _ = full
    return (len(dirty_files) > 0), dirty_files[: max(1, int(max_files))]


def inspect_git_worktree_head_sha(root: Path | str) -> str | None:
    """Return current `HEAD` commit SHA for a valid git worktree, or None if not a git worktree."""
    root_res = Path(root).resolve()
    git_bin = shutil.which("git") or "git"
    env = build_sanitized_env()
    if not _is_valid_git_worktree_dir(root_res, git_bin, env):
        return None
    try:
        proc = subprocess.run(
            [git_bin, "--no-pager", "--no-optional-locks", "rev-parse", "--verify", "HEAD"],
            cwd=str(root_res),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "<head_error>"
    if proc.returncode != 0:
        return "<unborn_head>"
    return (proc.stdout or "").strip() or "<unborn_head>"


def compute_verify_dirty_report(
    root: Path | str,
    job: Mapping[str, Any],
    *,
    secret_path: str = "",
    max_files: int = 20,
) -> dict[str, Any] | None:
    """Compare current git worktree dirty state against job baseline (`baseline_dirty_files`)."""
    cur_snap = inspect_git_worktree_dirty_full(root, secret_path=secret_path)
    if cur_snap is None:
        return None
    cur_files, cur_fps = cur_snap
    raw_base_files = job.get("baseline_dirty_files")
    base_files = [str(x) for x in raw_base_files] if isinstance(raw_base_files, list) else []
    base_set = set(base_files)
    raw_base_fps = job.get("baseline_dirty_fingerprints")
    has_base_fps = isinstance(raw_base_fps, dict)
    base_fps = raw_base_fps if has_base_fps else {}

    newly_dirty_all: list[str] = []
    for f in cur_files:
        if f not in base_set:
            newly_dirty_all.append(f)
        elif has_base_fps and f in base_fps and cur_fps.get(f) != base_fps.get(f):
            newly_dirty_all.append(f)
    for f in base_files:
        if f not in cur_fps and f not in newly_dirty_all:
            newly_dirty_all.append(f)

    has_status_error = (
        "<git_status_error>" in cur_files
        or "<git_status_error>" in base_set
        or "<git_status_error>" in cur_fps
        or "<git_status_error>" in base_fps
    )
    if has_status_error and "<git_status_error>" not in newly_dirty_all:
        newly_dirty_all.insert(0, "<git_status_error>")

    has_head_error = False
    base_head = job.get("baseline_head_sha")
    cur_head = inspect_git_worktree_head_sha(root)
    if base_head == "<head_error>" or cur_head == "<head_error>":
        has_head_error = True
        if "<head_error>" not in newly_dirty_all:
            newly_dirty_all.insert(0, "<head_error>")
    elif isinstance(base_head, str) and base_head and cur_head != base_head:
        newly_dirty_all.append(f"<HEAD_changed:{base_head[:8]}->{(cur_head or 'none')[:8]}>")

    cap = max(1, int(max_files))
    return {
        "git_dirty": len(cur_files) > 0,
        "git_dirty_files": cur_files[:cap],
        "newly_dirty_files": newly_dirty_all[:cap],
        "verify_clean": (len(newly_dirty_all) == 0) and not has_status_error and not has_head_error,
    }


def parse_readonly_gh_argv(command: str, root: Path) -> list[str]:
    """Parse and strictly validate a shell-free read-only `gh` query command.

    Permits ONLY:
      - `gh pr view|diff|checks|list`
      - `gh issue view|list`
      - `gh run view|list`
    Blocks all shell metacharacters, write subcommands, `gh api`, `--web`/`-w`, `--watch`, and `--hostname`.
    """
    _ = root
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
    if len(tokens) < 3 or tokens[0].lower() not in ("gh", "gh.exe"):
        raise PermissionError(
            "Command blocked by readonly policy: only read-only gh queries "
            "(gh pr view/diff/checks/list, gh issue view/list, gh run view/list) are permitted"
        )

    def _validate_repo_spec(spec: str) -> None:
        if not READONLY_GH_REPO_SPEC_RE.fullmatch(spec.strip()):
            raise PermissionError(
                f"Command blocked by readonly policy: invalid gh --repo value {spec!r}"
            )

    idx = 1
    global_args: list[str] = []
    while idx < len(tokens) and tokens[idx].startswith("-"):
        flag = tokens[idx]
        if flag in ("-R", "--repo"):
            if idx + 1 >= len(tokens):
                raise PermissionError(f"Command blocked by readonly policy: {flag} missing value")
            _validate_repo_spec(tokens[idx + 1])
            global_args.extend([flag, tokens[idx + 1]])
            idx += 2
            continue
        if flag.startswith("-R") and len(flag) > 2:
            _validate_repo_spec(flag[2:])
            global_args.append(flag)
            idx += 1
            continue
        if flag.startswith("--repo="):
            _validate_repo_spec(flag.split("=", 1)[1])
            global_args.append(flag)
            idx += 1
            continue
        raise PermissionError(
            f"Command blocked by readonly policy: gh global option {flag!r} is forbidden"
        )

    if idx + 1 >= len(tokens):
        raise PermissionError(
            "Command blocked by readonly policy: missing gh <pr|issue|run> <subcommand>"
        )

    group = tokens[idx].lower()
    subcmd = tokens[idx + 1].lower()
    allowed_subs = READONLY_GH_ALLOWED_SUBCOMMANDS.get(group)
    if allowed_subs is None:
        raise PermissionError(
            f"Command blocked by readonly policy: gh command group {group!r} is not in "
            f"read-only allowlist {sorted(READONLY_GH_ALLOWED_SUBCOMMANDS)}"
        )
    if subcmd not in allowed_subs:
        raise PermissionError(
            f"Command blocked by readonly policy: 'gh {group} {subcmd}' is not in "
            f"read-only allowlist {sorted(allowed_subs)}"
        )

    rest = tokens[idx + 2 :]
    r_idx = 0
    while r_idx < len(rest):
        arg = rest[r_idx]
        low = arg.lower()
        if low in READONLY_GH_FORBIDDEN_FLAGS or any(
            low.startswith(pref) for pref in READONLY_GH_FORBIDDEN_PREFIXES
        ):
            raise PermissionError(
                f"Command blocked by readonly policy: gh option {arg!r} is forbidden"
            )
        if "://" in arg and not low.startswith("https://github.com/"):
            raise PermissionError(
                f"Command blocked by readonly policy: non-github.com URL argument {arg!r} is forbidden"
            )
        if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
            # Block -w / -w=... / -i / -i=... and clustered short flags containing -w or -i (e.g. -cw, -wc, -cw=true).
            s_pos = 1
            while s_pos < len(arg):
                s_ch = arg[s_pos]
                if s_ch == "=":
                    break
                if s_ch in ("w", "i"):
                    raise PermissionError(
                        f"Command blocked by readonly policy: gh option {arg!r} (-w/--web or -i/--interval) is forbidden"
                    )
                if s_ch in READONLY_GH_SAFE_SHORT_BOOL_CHARS:
                    s_pos += 1
                    continue
                break
        if arg in ("-R", "--repo"):
            if r_idx + 1 >= len(rest):
                raise PermissionError(f"Command blocked by readonly policy: {arg} missing value")
            _validate_repo_spec(rest[r_idx + 1])
            r_idx += 2
            continue
        if arg.startswith("-R") and len(arg) > 2:
            _validate_repo_spec(arg[2:])
        elif low.startswith("--repo="):
            _validate_repo_spec(arg.split("=", 1)[1])
        r_idx += 1

    gh_bin = shutil.which("gh") or "gh"
    return [gh_bin, *global_args, group, subcmd, *rest]


def parse_readonly_command_argv(command: str, root: Path) -> list[str]:
    """Dispatch a readonly command strictly to shell-free git or gh read-only parsers."""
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
    if not tokens:
        raise PermissionError("Command blocked by readonly policy: empty command")
    exe = tokens[0].lower()
    if exe in ("git", "git.exe"):
        return parse_readonly_git_argv(cmd, root)
    if exe in ("gh", "gh.exe"):
        return parse_readonly_gh_argv(cmd, root)
    raise PermissionError(
        "Command blocked by readonly policy: arbitrary host commands are forbidden; "
        "only read-only git (status/diff/log/show/rev-parse) and gh "
        "(pr view/diff/checks/list, issue view/list, run view/list) queries are permitted"
    )


class _ParsedShellToken:
    __slots__ = ("value", "raw", "has_dynamic", "had_quotes")

    def __init__(self, *, value: str, raw: str, has_dynamic: bool, had_quotes: bool) -> None:
        self.value = value
        self.raw = raw
        self.has_dynamic = has_dynamic
        self.had_quotes = had_quotes


def _extract_balanced_dollar_paren(cmd: str, dollar_idx: int) -> tuple[str, int]:
    """Extract inner command of `$(...)` starting at `dollar_idx` (where cmd[dollar_idx:dollar_idx+2] == '$(')."""
    depth = 1
    i = dollar_idx + 2
    n = len(cmd)
    in_sq = False
    in_dq = False
    while i < n and depth > 0:
        ch = cmd[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
                i += 1
                continue
        if ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return cmd[dollar_idx + 2 : i], i + 1
        i += 1
    raise ValueError("unclosed $(...) command substitution")


_CMD_VAR_EXPANSION_RE = re.compile(r"%[^%\s]+%|![A-Za-z_][A-Za-z0-9_]*!")


def _split_shell_segments_with_subs(
    cmd: str,
) -> list[tuple[list[_ParsedShellToken], list[str]]]:
    """Tokenize `cmd` into ordered `(segment_tokens, segment_subcommands)` pairs."""
    pairs: list[tuple[list[_ParsedShellToken], list[str]]] = []
    cur_seg: list[_ParsedShellToken] = []
    cur_subs: list[str] = []
    cur_val: list[str] = []
    cur_raw: list[str] = []
    cur_dyn = False
    cur_quoted = False
    in_token = False
    skip_next_redir_target = False

    def _flush_token() -> None:
        nonlocal cur_dyn, cur_quoted, in_token, skip_next_redir_target
        if not in_token:
            return
        raw_s = "".join(cur_raw)
        val_s = "".join(cur_val)
        is_dyn = cur_dyn or bool(_CMD_VAR_EXPANSION_RE.search(raw_s))
        tok = _ParsedShellToken(
            value=val_s, raw=raw_s, has_dynamic=is_dyn, had_quotes=cur_quoted
        )
        cur_val.clear()
        cur_raw.clear()
        cur_dyn = False
        cur_quoted = False
        in_token = False
        if skip_next_redir_target:
            skip_next_redir_target = False
        else:
            cur_seg.append(tok)

    def _flush_segment() -> None:
        nonlocal skip_next_redir_target
        _flush_token()
        skip_next_redir_target = False
        if cur_seg or cur_subs:
            pairs.append((list(cur_seg), list(cur_subs)))
            cur_seg.clear()
            cur_subs.clear()

    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if ch in (" ", "\t"):
            _flush_token()
            i += 1
            continue
        if ch == "\r":
            i += 1
            continue
        if ch in ("\n", ";"):
            _flush_segment()
            i += 1
            continue

        if ch == "'":
            in_token = True
            cur_quoted = True
            end_sq = cmd.find("'", i + 1)
            if end_sq == -1:
                raise ValueError("unclosed single quote")
            inner = cmd[i + 1 : end_sq]
            cur_val.append(inner)
            cur_raw.append(cmd[i : end_sq + 1])
            i = end_sq + 1
            continue

        if ch == '"':
            in_token = True
            cur_quoted = True
            cur_raw.append('"')
            i += 1
            closed = False
            while i < n:
                c = cmd[i]
                if c == "\\" and i + 1 < n and cmd[i + 1] in ('"', "$", "`", "\\"):
                    cur_raw.append(cmd[i : i + 2])
                    cur_val.append(cmd[i + 1])
                    i += 2
                    continue
                if c == '"':
                    cur_raw.append('"')
                    i += 1
                    closed = True
                    break
                if c == "`":
                    end_bt = cmd.find("`", i + 1)
                    if end_bt == -1:
                        raise ValueError("unclosed backtick in double quotes")
                    cur_subs.append(cmd[i + 1 : end_bt])
                    cur_dyn = True
                    cur_raw.append(cmd[i : end_bt + 1])
                    cur_val.append(cmd[i : end_bt + 1])
                    i = end_bt + 1
                    continue
                if c == "$":
                    if i + 1 < n and cmd[i + 1] == "(":
                        inner_sub, next_i = _extract_balanced_dollar_paren(cmd, i)
                        cur_subs.append(inner_sub)
                        cur_dyn = True
                        cur_raw.append(cmd[i:next_i])
                        cur_val.append(cmd[i:next_i])
                        i = next_i
                        continue
                    if i + 1 < n and (
                        cmd[i + 1] == "{"
                        or cmd[i + 1].isalnum()
                        or cmd[i + 1] in "_?@#*"
                    ):
                        cur_dyn = True
                cur_raw.append(c)
                cur_val.append(c)
                i += 1
            if not closed:
                raise ValueError("unclosed double quote")
            continue

        if ch == "`":
            in_token = True
            cur_dyn = True
            end_bt = cmd.find("`", i + 1)
            if end_bt == -1:
                raise ValueError("unclosed backtick")
            cur_subs.append(cmd[i + 1 : end_bt])
            cur_raw.append(cmd[i : end_bt + 1])
            cur_val.append(cmd[i : end_bt + 1])
            i = end_bt + 1
            continue

        if ch == "$":
            in_token = True
            if i + 1 < n and cmd[i + 1] == "(":
                cur_dyn = True
                inner_sub, next_i = _extract_balanced_dollar_paren(cmd, i)
                cur_subs.append(inner_sub)
                cur_raw.append(cmd[i:next_i])
                cur_val.append(cmd[i:next_i])
                i = next_i
                continue
            if i + 1 < n and (
                cmd[i + 1] in "{("
                or cmd[i + 1].isalnum()
                or cmd[i + 1] in "_?@#*!"
            ):
                cur_dyn = True
            cur_raw.append("$")
            cur_val.append("$")
            i += 1
            continue

        if ch in ("(", ")"):
            _flush_segment()
            i += 1
            continue

        if ch in ("{", "}") and not in_token and not cur_seg:
            i += 1
            continue

        if ch in (">", "<"):
            # Handle optional leading unquoted fd number like `2>&1` or `2>err.log`.
            if in_token and not cur_quoted and "".join(cur_val).isdigit():
                cur_val.clear()
                cur_raw.clear()
                cur_dyn = False
                in_token = False
            else:
                _flush_token()
            m_red = re.match(r"^(?:>>?&[0-9-]+|<&[0-9-]+|<<<|<<|>>|>|<)", cmd[i:])
            op = m_red.group(0) if m_red else ch
            i += len(op)
            if not re.search(r"&[0-9-]+$", op):
                skip_next_redir_target = True
            continue

        if cmd[i : i + 2] == "&>":
            _flush_token()
            i += 3 if cmd[i : i + 3] == "&>>" else 2
            skip_next_redir_target = True
            continue

        if cmd[i : i + 2] in ("&&", "||", "|&"):
            _flush_segment()
            i += 2
            continue

        if ch in ("|", "&"):
            _flush_segment()
            i += 1
            continue

        in_token = True
        if ch == "\\" and i + 1 < n and cmd[i + 1] in (
            " ",
            '"',
            "'",
            ";",
            "&",
            "|",
            "$",
            "`",
            "(",
            ")",
        ):
            cur_raw.append(cmd[i : i + 2])
            cur_val.append(cmd[i + 1])
            i += 2
            continue

        cur_raw.append(ch)
        cur_val.append(ch)
        i += 1

    _flush_segment()
    return pairs


def _split_shell_segments_for_push_guard(
    cmd: str,
) -> tuple[list[list[_ParsedShellToken]], list[str]]:
    """Tokenize `cmd` into command segments and extracted `$(...)` / `` `...` `` subcommands."""
    pairs = _split_shell_segments_with_subs(cmd)
    segments = [seg for seg, _ in pairs if seg]
    subcommands = [s for _, subs in pairs for s in subs]
    return segments, subcommands


def _normalize_git_ref_target(ref: str) -> str:
    cleaned = str(ref or "").strip().replace("\\", "/")
    cleaned = re.sub(r"/+", "/", cleaned).strip("/")
    return cleaned.lower()


def _extract_git_branch_name_preserve_case(ref: str) -> str:
    cleaned = re.sub(r"/+", "/", str(ref or "").strip().replace("\\", "/")).strip("/")
    low = cleaned.lower()
    if low.startswith("refs/heads/"):
        return cleaned[len("refs/heads/") :]
    if low.startswith("heads/"):
        return cleaned[len("heads/") :]
    return cleaned


def _validate_configured_push_refspec(cfg_refspec: str) -> None:
    """Validate a `remote.<name>.push` config refspec (fail-closed on force, wildcard, deletion, or protected target)."""
    rs = str(cfg_refspec or "")
    if not rs or rs != rs.strip() or any(ch.isspace() for ch in rs):
        raise PermissionError(
            f"Command blocked by git push safety policy: malformed configured push refspec {cfg_refspec!r}"
        )
    if rs.startswith("+"):
        raise PermissionError(
            f"Command blocked by git push safety policy: force push refspec {cfg_refspec!r} in git config is forbidden"
        )
    if rs.startswith("^"):
        raise PermissionError(
            f"Command blocked by git push safety policy: negative push refspec {cfg_refspec!r} in git config is forbidden"
        )
    if any(c in rs for c in ("*", "?", "[", "$", "%", "!", "`", "\x00")):
        raise PermissionError(
            f"Command blocked by git push safety policy: wildcard/ambiguous push refspec {cfg_refspec!r} in git config is forbidden"
        )
    if rs.count(":") > 1:
        raise PermissionError(
            f"Command blocked by git push safety policy: invalid configured push refspec {cfg_refspec!r}"
        )
    if ":" in rs:
        src, dst = rs.split(":", 1)
        if not src or re.fullmatch(r"0{4,64}", src) or not dst:
            raise PermissionError(
                f"Command blocked by git push safety policy: deletion/empty push refspec {cfg_refspec!r} in git config is forbidden"
            )
        norm_dst = _normalize_git_ref_target(dst)
        if not norm_dst or norm_dst in PROTECTED_PUSH_TARGETS:
            raise PermissionError(
                f"Command blocked by git push safety policy: configured push refspec {cfg_refspec!r} maps to protected target {dst!r}"
            )
        return
    norm_single = _normalize_git_ref_target(rs)
    if not norm_single or norm_single in PROTECTED_PUSH_TARGETS or norm_single in ("head", "@"):
        raise PermissionError(
            f"Command blocked by git push safety policy: configured push refspec {cfg_refspec!r} targets protected/ambiguous ref"
        )


def _verify_single_source_push_target_config(
    src_branch: str,
    push_root: Path | None,
    *,
    remote_name: str | None = None,
    is_bare_push: bool = False,
) -> None:
    """Verify `remote.<remote>.push`, `push.default`, and `branch.<src>.merge` for single-source or bare git push."""
    if push_root is None or not push_root.is_dir():
        raise PermissionError(
            f"Command blocked by git push safety policy: cannot verify push target without valid worktree; {GIT_PUSH_ISOLATION_HINT}"
        )
    git_bin = shutil.which("git") or "git"
    env = build_sanitized_env()
    if not _is_valid_git_worktree_dir(push_root, git_bin, env):
        if is_bare_push:
            raise PermissionError(
                "Command blocked by git push safety policy: bare/HEAD git push requires a valid git worktree"
            )
        # Non-worktree dir: fail-closed if an outer ancestor git repo exists; otherwise not a git repo at all.
        try:
            gd = subprocess.run(
                [git_bin, "--no-pager", "--no-optional-locks", "rev-parse", "--git-dir"],
                cwd=str(push_root),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PermissionError(
                f"Command blocked by git push safety policy: failed to inspect git worktree ({exc})"
            ) from exc
        if gd.returncode == 0:
            raise PermissionError(
                f"Command blocked by git push safety policy: directory is not a dedicated git worktree; {GIT_PUSH_ISOLATION_HINT}"
            )
        return

    def _git_cfg_strict(args_cfg: list[str]) -> tuple[int, str]:
        try:
            cp = subprocess.run(
                [git_bin, "--no-pager", "--no-optional-locks", "config", *args_cfg],
                cwd=str(push_root),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PermissionError(
                f"Command blocked by git push safety policy: failed to query git config ({exc})"
            ) from exc
        if cp.returncode not in (0, 1):
            raise PermissionError(
                f"Command blocked by git push safety policy: git config query failed (rc={cp.returncode})"
            )
        return cp.returncode, (cp.stdout or "").strip()

    eff_remote = (remote_name or "").strip()
    if not eff_remote:
        for cfg_key in (
            f"branch.{src_branch}.pushRemote",
            "remote.pushDefault",
            f"branch.{src_branch}.remote",
        ):
            rc, val = _git_cfg_strict(["--get", cfg_key])
            if rc == 0 and val:
                eff_remote = val.splitlines()[0].strip()
                break
        if not eff_remote:
            eff_remote = "origin"

    rc_push, raw_push_specs = _git_cfg_strict(["--get-all", f"remote.{eff_remote}.push"])
    if rc_push == 0 and raw_push_specs:
        for cfg_spec in raw_push_specs.splitlines():
            if cfg_spec.strip():
                _validate_configured_push_refspec(cfg_spec.strip())

    rc_def, push_def_raw = _git_cfg_strict(["--get", "push.default"])
    push_def = (
        push_def_raw.splitlines()[0].strip().lower()
        if rc_def == 0 and push_def_raw.strip()
        else "simple"
    )
    if push_def not in ("simple", "current", "upstream", "tracking", "matching", "nothing"):
        raise PermissionError(
            f"Command blocked by git push safety policy: unrecognized push.default={push_def!r}"
        )
    if push_def == "matching":
        raise PermissionError(
            "Command blocked by git push safety policy: git push with push.default=matching is forbidden"
        )
    if push_def == "nothing" and is_bare_push:
        raise PermissionError(
            "Command blocked by git push safety policy: git push with push.default=nothing has no target"
        )

    merge_effective_modes = (
        ("upstream", "tracking", "simple") if is_bare_push else ("upstream", "tracking")
    )
    if src_branch and push_def in merge_effective_modes:
        rc_merge, merge_val = _git_cfg_strict(["--get", f"branch.{src_branch}.merge"])
        if rc_merge == 0 and merge_val:
            norm_merge = _normalize_git_ref_target(merge_val)
            if norm_merge in PROTECTED_PUSH_TARGETS:
                raise PermissionError(
                    f"Command blocked by git push safety policy: branch {src_branch!r} maps to protected upstream {merge_val!r} under push.default={push_def!r}"
                )


def _verify_worktree_branch_safe_for_implicit_push(
    push_root: Path | None,
    *,
    remote_name: str | None = None,
    is_explicit_head: bool = False,
) -> None:
    """Verify worktree is on an attached non-protected feature branch for implicit/HEAD git push."""
    if push_root is None or not push_root.is_dir():
        raise PermissionError(
            f"Command blocked by git push safety policy: cannot verify current branch without valid worktree; {GIT_PUSH_ISOLATION_HINT}"
        )
    git_bin = shutil.which("git") or "git"
    env = build_sanitized_env()
    if not _is_valid_git_worktree_dir(push_root, git_bin, env):
        raise PermissionError(
            "Command blocked by git push safety policy: bare/HEAD git push requires a valid git worktree"
        )
    try:
        sym_proc = subprocess.run(
            [git_bin, "--no-pager", "--no-optional-locks", "symbolic-ref", "--quiet", "HEAD"],
            cwd=str(push_root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PermissionError(
            f"Command blocked by git push safety policy: failed to inspect HEAD branch ({exc})"
        ) from exc

    if sym_proc.returncode != 0:
        raise PermissionError(
            "Command blocked by git push safety policy: bare/HEAD git push is forbidden on detached HEAD"
        )
    symref = (sym_proc.stdout or "").strip()
    if not symref.startswith("refs/heads/"):
        raise PermissionError(
            f"Command blocked by git push safety policy: unexpected HEAD symbolic ref {symref!r}"
        )
    branch = symref[len("refs/heads/") :].strip()
    norm_branch = _normalize_git_ref_target(branch)
    if not norm_branch or norm_branch in PROTECTED_PUSH_TARGETS:
        raise PermissionError(
            f"Command blocked by git push safety policy: direct push from protected branch {branch!r} is forbidden"
        )

    _verify_single_source_push_target_config(
        branch,
        push_root,
        remote_name=remote_name,
        is_bare_push=not is_explicit_head,
    )


def _validate_explicit_push_refspec(
    refspec: str,
    push_root: Path | None,
    *,
    remote_name: str | None = None,
) -> None:
    """Validate a single explicit `<refspec>` argument to `git push` (fail-closed)."""
    rs = str(refspec or "")
    if not rs or rs != rs.strip() or any(ch.isspace() for ch in rs):
        raise PermissionError(
            f"Command blocked by git push safety policy: malformed refspec {refspec!r}"
        )
    if rs.startswith("+"):
        raise PermissionError(
            f"Command blocked by git push safety policy: force refspec {refspec!r} ('+' prefix) is forbidden"
        )
    if rs.startswith("^"):
        raise PermissionError(
            f"Command blocked by git push safety policy: negative refspec {refspec!r} is forbidden"
        )
    if any(c in rs for c in ("*", "?", "[", "$", "%", "!", "`", "\x00")):
        raise PermissionError(
            f"Command blocked by git push safety policy: wildcard or dynamic refspec {refspec!r} is forbidden"
        )
    if rs.count(":") > 1:
        raise PermissionError(
            f"Command blocked by git push safety policy: invalid multi-colon refspec {refspec!r}"
        )

    if ":" in rs:
        src, dst = rs.split(":", 1)
        if not src or re.fullmatch(r"0{4,64}", src):
            raise PermissionError(
                f"Command blocked by git push safety policy: remote branch deletion refspec {refspec!r} is forbidden"
            )
        if not dst:
            raise PermissionError(
                f"Command blocked by git push safety policy: empty destination in refspec {refspec!r} is forbidden"
            )
        if (
            ".." in dst
            or "@{" in dst
            or dst.endswith((".lock", "."))
            or any(c in dst for c in ("~", "^", "\\"))
        ):
            raise PermissionError(
                f"Command blocked by git push safety policy: invalid destination ref {dst!r}"
            )
        norm_dst = _normalize_git_ref_target(dst)
        if not norm_dst or norm_dst in PROTECTED_PUSH_TARGETS:
            raise PermissionError(
                f"Command blocked by git push safety policy: pushing to protected branch/ref {dst!r} is forbidden"
            )
        return

    # Single refspec without colon (`<ref>`):
    if (
        ".." in rs
        or "@{" in rs
        or rs.endswith((".lock", "."))
        or any(c in rs for c in ("~", "^", "\\"))
    ):
        raise PermissionError(
            f"Command blocked by git push safety policy: unqualified revision {refspec!r} without ':dst' is forbidden"
        )
    if re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", rs):
        raise PermissionError(
            f"Command blocked by git push safety policy: unqualified commit SHA {refspec!r} without ':dst' is forbidden"
        )
    norm_ref = _normalize_git_ref_target(rs)
    if norm_ref in ("head", "@", "refs/head"):
        _verify_worktree_branch_safe_for_implicit_push(
            push_root, remote_name=remote_name, is_explicit_head=True
        )
        return
    if not norm_ref or norm_ref in PROTECTED_PUSH_TARGETS:
        raise PermissionError(
            f"Command blocked by git push safety policy: direct push to protected branch/ref {refspec!r} is forbidden"
        )
    src_branch = _extract_git_branch_name_preserve_case(rs)
    _verify_single_source_push_target_config(
        src_branch, push_root, remote_name=remote_name, is_bare_push=False
    )


class _PushScanState:
    __slots__ = ("prior_dir_mutation", "prior_git_state_mutation")

    def __init__(self) -> None:
        self.prior_dir_mutation: str | None = None
        self.prior_git_state_mutation: str | None = None


def _is_cd_command(eff_exe_str: str, exe_base: str) -> bool:
    return exe_base in CD_EXES or bool(CD_CMD_COMPACT_RE.match(eff_exe_str.strip()))


_WIN_IF_COMPARE_OPS = frozenset({"==", "equ", "neq", "lss", "leq", "gtr", "geq"})
_WIN_IF_UNARY_KEYWORDS = frozenset({"exist", "defined", "errorlevel", "cmdextversion"})


def _strip_win_cmd_control_prefix(
    seg: list[_ParsedShellToken],
    cmd_idx: int,
) -> tuple[int, bool]:
    """Strip a single Windows `cmd.exe` IF/FOR/DO/ELSE (or POSIX `then`) control prefix at `cmd_idx`."""
    tok = seg[cmd_idx]
    if tok.had_quotes:
        return cmd_idx, False
    raw_clean = tok.value.replace("^", "").strip()
    kw = raw_clean.lstrip("@").lower()
    if raw_clean and not kw:
        return cmd_idx + 1, False
    if kw in ("else", "do", "then"):
        return cmd_idx + 1, False
    if kw == "for":
        for j in range(cmd_idx + 1, len(seg)):
            if (
                not seg[j].had_quotes
                and seg[j].value.replace("^", "").strip().lower() == "do"
            ):
                return j + 1, False
        return cmd_idx, True
    if kw == "if":
        j = cmd_idx + 1
        if (
            j < len(seg)
            and not seg[j].had_quotes
            and seg[j].value.replace("^", "").strip().lower() == "/i"
        ):
            j += 1
        if (
            j < len(seg)
            and not seg[j].had_quotes
            and seg[j].value.replace("^", "").strip().lower() == "not"
        ):
            j += 1
        if j >= len(seg):
            return len(seg), False
        cond_tok = seg[j]
        cond_low = (
            cond_tok.value if cond_tok.had_quotes else cond_tok.value.replace("^", "")
        ).strip().lower()
        if not cond_tok.had_quotes and cond_low in _WIN_IF_UNARY_KEYWORDS:
            return (j + 2 if j + 1 < len(seg) else len(seg)), False
        if "==" in cond_tok.raw:
            if cond_tok.raw.endswith("==") and j + 1 < len(seg):
                return j + 2, False
            return j + 1, False
        if (
            j + 2 < len(seg)
            and not seg[j + 1].had_quotes
            and seg[j + 1].value.replace("^", "").strip().lower() in _WIN_IF_COMPARE_OPS
        ):
            return j + 3, False
        if j + 1 < len(seg) and seg[j + 1].raw.startswith("=="):
            return j + 2, False
        return cmd_idx, True
    return cmd_idx, False


def _scan_git_push_invocations(
    command: str,
    root: Path | str | None = None,
    *,
    allow_push: bool,
    _depth: int = 0,
    _state: _PushScanState | None = None,
) -> None:
    """Scan `command` across all chained segments/wrappers/substitutions and enforce git push policy."""
    if _depth > 6:
        raise PermissionError(
            "Command blocked by git push safety policy: excessive shell nesting depth"
        )
    cmd = str(command or "").strip()
    if not cmd:
        return
    base_root = Path(root).resolve() if root is not None else None
    state = _state if _state is not None else _PushScanState()

    try:
        seg_pairs = _split_shell_segments_with_subs(cmd)
    except ValueError as exc:
        caret_free = cmd.replace("^", "")
        if re.search(r"(?i)\bgit\b|push|send-pack|http-push", caret_free):
            if not allow_push:
                raise PermissionError(
                    "Command blocked by bridge safety policy: git push is forbidden"
                ) from exc
            raise PermissionError(
                f"Command blocked by git push safety policy: unparseable shell syntax ({exc})"
            ) from exc
        return

    current_root: Path | None = base_root

    for seg, seg_subs in seg_pairs:
        for sub_cmd in seg_subs:
            _scan_git_push_invocations(
                sub_cmd,
                current_root,
                allow_push=allow_push,
                _depth=_depth + 1,
                _state=state,
            )
        if not seg:
            continue
        cmd_idx = 0
        has_unsafe_git_env = False

        while cmd_idx < len(seg):
            next_ctrl_idx, ctrl_unresolved = _strip_win_cmd_control_prefix(seg, cmd_idx)
            if ctrl_unresolved:
                tail_words = [
                    re.split(
                        r"[/\\]",
                        (t.value if t.had_quotes else t.value.replace("^", "")).strip().lstrip("@"),
                    )[-1].lower()
                    for t in seg[cmd_idx + 1 :]
                ]
                if any(
                    w in ("git", "git.exe", "push", "send-pack", "http-push")
                    or w in SHELL_WRAPPER_EXES
                    for w in tail_words
                ):
                    if not allow_push:
                        raise PermissionError(
                            "Command blocked by bridge safety policy: git push is forbidden"
                        )
                    raise PermissionError(
                        "Command blocked by git push safety policy: unsupported conditional/loop command near git push"
                    )
                if any(_is_cd_command(w, w) for w in tail_words):
                    state.prior_dir_mutation = state.prior_dir_mutation or "conditional cd"
                    current_root = None
                cmd_idx = len(seg)
                break
            if next_ctrl_idx != cmd_idx:
                cmd_idx = next_ctrl_idx
                continue
            tok = seg[cmd_idx]
            val_clean = tok.value if tok.had_quotes else tok.value.replace("^", "")
            if not tok.had_quotes and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", val_clean):
                var_name = val_clean.split("=", 1)[0]
                if UNSAFE_GIT_ENV_ASSIGN_RE.match(var_name):
                    has_unsafe_git_env = True
                cmd_idx += 1
                continue
            exe_cand = re.split(r"[/\\]", val_clean.strip())[-1].lower()
            if exe_cand in TRANSPARENT_CMD_PREFIX_EXES:
                cmd_idx += 1
                while cmd_idx < len(seg):
                    pt = seg[cmd_idx]
                    pv = pt.value if pt.had_quotes else pt.value.replace("^", "")
                    if exe_cand == "env":
                        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", pv):
                            if UNSAFE_GIT_ENV_ASSIGN_RE.match(pv.split("=", 1)[0]):
                                has_unsafe_git_env = True
                            cmd_idx += 1
                            continue
                        if pv in ("-C", "--chdir") or pv.startswith("--chdir="):
                            has_unsafe_git_env = True
                            state.prior_dir_mutation = state.prior_dir_mutation or f"env {pv}"
                            cmd_idx += 1 if pv.startswith("--chdir=") else 2
                            continue
                        if pv in ("-u", "--unset"):
                            has_unsafe_git_env = True
                            cmd_idx += 2
                            continue
                        if pv.startswith("-"):
                            cmd_idx += 1
                            continue
                    elif exe_cand == "command" and pv in ("-p", "--"):
                        cmd_idx += 1
                        continue
                    break
                continue
            break

        if cmd_idx >= len(seg):
            continue

        first_tok = seg[cmd_idx]
        eff_exe_str = (
            first_tok.value
            if first_tok.had_quotes
            else first_tok.value.replace("^", "").lstrip("@")
        )
        exe_base = re.split(r"[/\\]", eff_exe_str.strip())[-1].lower()

        if _is_cd_command(eff_exe_str, exe_base):
            state.prior_dir_mutation = state.prior_dir_mutation or eff_exe_str.strip()
            current_root = None
            continue

        if exe_base in SHELL_WRAPPER_EXES:
            w_args = seg[cmd_idx + 1 :]
            eff_wrapper_root = current_root if not has_unsafe_git_env else None
            if exe_base == "eval" and w_args:
                _scan_git_push_invocations(
                    " ".join(t.raw for t in w_args),
                    eff_wrapper_root,
                    allow_push=allow_push,
                    _depth=_depth + 1,
                    _state=state,
                )
            is_ps_wrapper = exe_base in ("powershell", "powershell.exe", "pwsh", "pwsh.exe")
            w_idx = 0
            while w_idx < len(w_args):
                wt = w_args[w_idx]
                wv = wt.value if wt.had_quotes else wt.value.replace("^", "")
                wlow = wv.lower()
                is_enc_flag = wlow in ("-enc", "-encodedcommand", "/enc") or (
                    is_ps_wrapper and bool(re.fullmatch(r"[-/](?:e|ec|en|enc[a-z]*)", wlow))
                )
                is_cmd_flag = wlow in ("/c", "/k", "-c", "-command") or (
                    is_ps_wrapper and bool(re.fullmatch(r"[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?", wlow))
                )
                if is_enc_flag:
                    if w_idx + 1 >= len(w_args) or w_args[w_idx + 1].has_dynamic:
                        raise PermissionError(
                            "Command blocked by git push safety policy: dynamic or missing -EncodedCommand payload"
                        )
                    b64_raw = w_args[w_idx + 1].value.strip()
                    try:
                        decoded = base64.b64decode(b64_raw, validate=True).decode("utf-16-le")
                    except Exception as exc:
                        raise PermissionError(
                            f"Command blocked by git push safety policy: invalid -EncodedCommand ({exc})"
                        ) from exc
                    _scan_git_push_invocations(
                        decoded,
                        eff_wrapper_root,
                        allow_push=allow_push,
                        _depth=_depth + 1,
                        _state=state,
                    )
                    w_idx += 2
                    continue
                if is_cmd_flag:
                    tail_tokens = w_args[w_idx + 1 :]
                    for tt in tail_tokens:
                        if tt.has_dynamic and re.search(
                            r"(?i)git|push|send-pack|http-push", tt.raw.replace("^", "")
                        ):
                            if not allow_push:
                                raise PermissionError(
                                    "Command blocked by bridge safety policy: git push is forbidden"
                                )
                            raise PermissionError(
                                "Command blocked by git push safety policy: dynamic expansion in shell wrapper"
                            )
                    if tail_tokens:
                        _scan_git_push_invocations(
                            tail_tokens[0].value,
                            eff_wrapper_root,
                            allow_push=allow_push,
                            _depth=_depth + 1,
                            _state=state,
                        )
                    if len(tail_tokens) > 1:
                        _scan_git_push_invocations(
                            " ".join(t.raw for t in tail_tokens),
                            eff_wrapper_root,
                            allow_push=allow_push,
                            _depth=_depth + 1,
                            _state=state,
                        )
                    break
                if (wlow.startswith("/c") or wlow.startswith("/k")) and len(wv) > 2:
                    _scan_git_push_invocations(
                        wv[2:],
                        eff_wrapper_root,
                        allow_push=allow_push,
                        _depth=_depth + 1,
                        _state=state,
                    )
                    w_idx += 1
                    continue
                if wt.has_dynamic and re.search(
                    r"(?i)git|push|send-pack|http-push", wt.raw.replace("^", "")
                ):
                    if not allow_push:
                        raise PermissionError(
                            "Command blocked by bridge safety policy: git push is forbidden"
                        )
                    raise PermissionError(
                        "Command blocked by git push safety policy: dynamic expansion in shell wrapper"
                    )
                if not wv.startswith("-"):
                    _scan_git_push_invocations(
                        wv,
                        eff_wrapper_root,
                        allow_push=allow_push,
                        _depth=_depth + 1,
                        _state=state,
                    )
                w_idx += 1
            continue

        if first_tok.has_dynamic or (not first_tok.had_quotes and eff_exe_str.startswith("%")):
            if any(
                (t.value if t.had_quotes else t.value.replace("^", "")).lower()
                in ("push", "send-pack", "http-push")
                for t in seg[cmd_idx + 1 :]
            ):
                if not allow_push:
                    raise PermissionError(
                        "Command blocked by bridge safety policy: git push is forbidden"
                    )
                raise PermissionError(
                    "Command blocked by git push safety policy: dynamic executable with push is forbidden"
                )
            state.prior_dir_mutation = state.prior_dir_mutation or first_tok.raw
            continue

        if exe_base not in ("git", "git.exe"):
            continue

        # Parse git global options before subcommand.
        push_root = current_root
        unsafe_global_opts: list[str] = []
        i = cmd_idx + 1
        while i < len(seg):
            gt = seg[i]
            gv = gt.value if gt.had_quotes else gt.value.replace("^", "")
            if not gv.startswith("-") or gv == "-":
                break
            if gt.has_dynamic:
                unsafe_global_opts.append(gt.raw)
                i += 1
                continue
            if gv == "--":
                unsafe_global_opts.append("--")
                i += 1
                break
            if gv in SAFE_GIT_GLOBAL_BOOL_FLAGS:
                i += 1
                continue
            if gv == "-C" or gv.startswith("-C"):
                if gv == "-C":
                    if i + 1 >= len(seg):
                        unsafe_global_opts.append("-C")
                        i += 1
                        break
                    dir_tok = seg[i + 1]
                    dir_str = dir_tok.value
                    dir_dyn = dir_tok.has_dynamic
                    i += 2
                else:
                    dir_str = gv[2:]
                    dir_dyn = gt.has_dynamic
                    i += 1
                if dir_dyn or push_root is None or base_root is None:
                    push_root = None
                    unsafe_global_opts.append("-C")
                else:
                    cand_c = (
                        Path(dir_str)
                        if Path(dir_str).is_absolute()
                        else (push_root / dir_str)
                    )
                    try:
                        push_root = resolve_safe_path(base_root, str(cand_c))
                    except (PermissionError, ValueError, OSError):
                        push_root = None
                        unsafe_global_opts.append(f"-C {dir_str}")
                continue
            if gv == "-c" or gv.startswith("-c"):
                unsafe_global_opts.append("-c")
                i += 2 if gv == "-c" else 1
                continue
            if gv in GIT_GLOBAL_VALUE_FLAGS:
                unsafe_global_opts.append(gv)
                i += 2
                continue
            if any(
                gv.startswith(f + "=")
                for f in GIT_GLOBAL_VALUE_FLAGS
                if f.startswith("--")
            ):
                unsafe_global_opts.append(gv)
                i += 1
                continue
            unsafe_global_opts.append(gv)
            i += 1

        if i >= len(seg):
            continue

        sub_tok = seg[i]
        if sub_tok.has_dynamic:
            if not allow_push:
                raise PermissionError(
                    "Command blocked by bridge safety policy: dynamic git subcommand is forbidden"
                )
            raise PermissionError(
                "Command blocked by git push safety policy: dynamic git subcommand is forbidden"
            )
        sub_val = (
            sub_tok.value if sub_tok.had_quotes else sub_tok.value.replace("^", "")
        ).lower()
        if sub_val in ("send-pack", "http-push"):
            if not allow_push:
                raise PermissionError(
                    "Command blocked by bridge safety policy: git push is forbidden"
                )
            raise PermissionError(
                f"Command blocked by git push safety policy: plumbing {sub_val!r} is forbidden"
            )
        if sub_val != "push":
            if sub_val in GIT_PUSH_PRECEDING_MUTATION_SUBCOMMANDS:
                state.prior_git_state_mutation = (
                    state.prior_git_state_mutation or f"git {sub_val}"
                )
            continue

        if not allow_push:
            raise PermissionError("Command blocked by bridge safety policy: git push is forbidden")

        if state.prior_dir_mutation:
            raise PermissionError(
                f"Command blocked by git push safety policy: directory change ({state.prior_dir_mutation!r}) before git push is forbidden; {GIT_PUSH_ISOLATION_HINT}"
            )
        if state.prior_git_state_mutation:
            raise PermissionError(
                f"Command blocked by git push safety policy: branch/config command ({state.prior_git_state_mutation!r}) before git push is forbidden; {GIT_PUSH_ISOLATION_HINT}"
            )
        if has_unsafe_git_env:
            raise PermissionError(
                "Command blocked by git push safety policy: GIT_* environment override on git push is forbidden"
            )
        if unsafe_global_opts:
            raise PermissionError(
                f"Command blocked by git push safety policy: unsafe git global option(s) {unsafe_global_opts!r} on git push"
            )
        if base_root is None or push_root is None or not push_root.is_dir() or push_root != base_root:
            raise PermissionError(
                f"Command blocked by git push safety policy: git push must execute at worktree root; {GIT_PUSH_ISOLATION_HINT}"
            )

        push_args = seg[i + 1 :]
        for ptok in push_args:
            if ptok.has_dynamic:
                raise PermissionError(
                    f"Command blocked by git push safety policy: variable or command expansion {ptok.raw!r} in git push is forbidden"
                )

        positionals: list[str] = []
        end_of_opts = False
        k = 0
        while k < len(push_args):
            ptok = push_args[k]
            arg = ptok.value if ptok.had_quotes else ptok.value.replace("^", "")
            if end_of_opts:
                positionals.append(arg)
                k += 1
                continue
            if arg == "--":
                end_of_opts = True
                k += 1
                continue
            if arg.startswith("--"):
                low_arg = arg.lower()
                if low_arg in BLOCKED_GIT_PUSH_LONG_FLAGS or any(
                    low_arg.startswith(p) for p in BLOCKED_GIT_PUSH_LONG_PREFIXES
                ):
                    raise PermissionError(
                        f"Command blocked by git push safety policy: flag {arg!r} is forbidden"
                    )
                if low_arg in SAFE_GIT_PUSH_LONG_BOOL_FLAGS:
                    k += 1
                    continue
                if low_arg == "--push-option":
                    if k + 1 >= len(push_args):
                        raise PermissionError(
                            "Command blocked by git push safety policy: --push-option missing value"
                        )
                    k += 2
                    continue
                if any(low_arg.startswith(p) for p in SAFE_GIT_PUSH_LONG_EQ_PREFIXES):
                    k += 1
                    continue
                raise PermissionError(
                    f"Command blocked by git push safety policy: disallowed or unrecognized option {arg!r}"
                )
            if arg.startswith("-") and len(arg) >= 2:
                m_idx = 1
                while m_idx < len(arg):
                    ch = arg[m_idx]
                    if ch == "f":
                        raise PermissionError(
                            f"Command blocked by git push safety policy: force push (-f in {arg!r}) is forbidden"
                        )
                    if ch == "d":
                        raise PermissionError(
                            f"Command blocked by git push safety policy: remote branch delete (-d in {arg!r}) is forbidden"
                        )
                    if ch == "o":
                        if m_idx + 1 < len(arg):
                            break
                        if k + 1 >= len(push_args):
                            raise PermissionError(
                                "Command blocked by git push safety policy: -o missing value"
                            )
                        k += 1
                        break
                    if ch in SAFE_GIT_PUSH_SHORT_BOOL_CHARS:
                        m_idx += 1
                        continue
                    raise PermissionError(
                        f"Command blocked by git push safety policy: disallowed short option '-{ch}' in {arg!r}"
                    )
                k += 1
                continue
            positionals.append(arg)
            k += 1

        if positionals:
            remote_arg = positionals[0].strip()
            if not remote_arg or any(
                c in remote_arg for c in ("$", "%", "`", "\x00", "\n", "\r")
            ):
                raise PermissionError(
                    f"Command blocked by git push safety policy: invalid remote {positionals[0]!r}"
                )

        if len(positionals) <= 1:
            _verify_worktree_branch_safe_for_implicit_push(
                push_root, remote_name=(positionals[0] if positionals else None)
            )
        else:
            remote_name = positionals[0]
            for refspec in positionals[1:]:
                _validate_explicit_push_refspec(
                    refspec, push_root, remote_name=remote_name
                )


def validate_git_push_safety(command: str, root: Path | str | None = None) -> None:
    """Strictly validate feature-branch `git push` safety (fail-closed)."""
    _scan_git_push_invocations(command, root, allow_push=True)


def _validate_verify_git_invocation(sub_val: str, sub_args: list[_ParsedShellToken]) -> None:
    """Allow strictly read-only `git` inspection subcommands in `mode='verify'`; block all write/mutating git calls."""
    cleaned_args: list[str] = []
    for tok in sub_args:
        v = tok.value if tok.had_quotes else tok.value.replace("^", "")
        low = v.lower()
        if low in ("--output", "-o") and sub_val in ("diff", "log", "show", "format-patch", "archive"):
            raise PermissionError(
                f"Command blocked by verify mode policy: 'git {sub_val} {v}' file output is forbidden"
            )
        if low.startswith("--output="):
            raise PermissionError(
                f"Command blocked by verify mode policy: 'git {sub_val} {v}' file output is forbidden"
            )
        cleaned_args.append(v)

    if sub_val in VERIFY_ALLOWED_READONLY_GIT_SUBCOMMANDS:
        return

    if sub_val == "branch":
        has_list_flag = any(a in ("-l", "--list") for a in cleaned_args)
        safe_bool = {
            "--show-current",
            "-l",
            "--list",
            "-a",
            "--all",
            "-r",
            "--remotes",
            "-v",
            "-vv",
            "--verbose",
            "--color",
            "--no-color",
            "-h",
            "--help",
        }
        safe_prefixes = ("--format=", "--sort=", "--color=", "--points-at=", "--contains=", "--merged=", "--no-merged=")
        for a in cleaned_args:
            if a in safe_bool or any(a.startswith(p) for p in safe_prefixes):
                continue
            if has_list_flag and not a.startswith("-"):
                continue
            raise PermissionError(
                f"Command blocked by verify mode policy: mutating 'git branch' ({a!r}) is forbidden"
            )
        return

    if sub_val == "tag":
        if not cleaned_args:
            return
        if any(a in ("-l", "--list", "-h", "--help") for a in cleaned_args) and not any(
            a in ("-d", "--delete", "-a", "--annotate", "-s", "--sign", "-u", "-f", "--force", "-m", "-F")
            for a in cleaned_args
        ):
            return
        raise PermissionError("Command blocked by verify mode policy: mutating 'git tag' is forbidden")

    if sub_val == "config":
        ro_flags = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list", "-h", "--help"}
        mut_flags = {
            "--unset",
            "--unset-all",
            "--add",
            "--replace-all",
            "--remove-section",
            "--rename-section",
            "-e",
            "--edit",
        }
        if any(a in ro_flags for a in cleaned_args) and not any(a in mut_flags for a in cleaned_args):
            return
        raise PermissionError("Command blocked by verify mode policy: mutating 'git config' is forbidden")

    if sub_val == "remote":
        if not cleaned_args or cleaned_args[0] in ("-v", "--verbose", "show", "get-url", "-h", "--help"):
            return
        raise PermissionError(
            f"Command blocked by verify mode policy: mutating 'git remote {cleaned_args[0]}' is forbidden"
        )

    if sub_val == "worktree":
        if cleaned_args and cleaned_args[0] in ("list", "-h", "--help"):
            return
        raise PermissionError("Command blocked by verify mode policy: mutating 'git worktree' is forbidden")

    if sub_val == "symbolic-ref":
        non_flags = [a for a in cleaned_args if not a.startswith("-")]
        if len(non_flags) <= 1 and not any(a in ("-d", "--delete") for a in cleaned_args):
            return
        raise PermissionError("Command blocked by verify mode policy: mutating 'git symbolic-ref' is forbidden")

    raise PermissionError(
        f"Command blocked by verify mode policy: write-state git subcommand 'git {sub_val}' is forbidden"
    )


def _validate_verify_gh_invocation(gh_tokens: list[_ParsedShellToken]) -> None:
    """Allow strictly read-only `gh` queries in `mode='verify'`; block write-state PR/Issue/Repo/Release/API calls."""
    idx = 0
    while idx < len(gh_tokens):
        tok = gh_tokens[idx]
        v = tok.value if tok.had_quotes else tok.value.replace("^", "")
        if not v.startswith("-"):
            break
        if tok.has_dynamic:
            raise PermissionError("Command blocked by verify mode policy: dynamic gh global option is forbidden")
        if v in ("--version", "-v", "--help", "-h"):
            return
        if v in ("-R", "--repo", "--hostname"):
            idx += 2
            continue
        if v.startswith("-R") or v.startswith("--repo=") or v.startswith("--hostname="):
            idx += 1
            continue
        raise PermissionError(f"Command blocked by verify mode policy: unsupported gh global option {v!r}")

    if idx >= len(gh_tokens):
        return

    group_tok = gh_tokens[idx]
    if group_tok.has_dynamic:
        raise PermissionError("Command blocked by verify mode policy: dynamic gh command group is forbidden")
    group = (group_tok.value if group_tok.had_quotes else group_tok.value.replace("^", "")).lower()

    if group in ("version", "help", "status"):
        return

    if group in VERIFY_ALLOWED_GH_SUBCOMMANDS:
        if idx + 1 >= len(gh_tokens):
            raise PermissionError(f"Command blocked by verify mode policy: missing subcommand for 'gh {group}'")
        sub_tok = gh_tokens[idx + 1]
        if sub_tok.has_dynamic:
            raise PermissionError(f"Command blocked by verify mode policy: dynamic 'gh {group}' subcommand is forbidden")
        subcmd = (sub_tok.value if sub_tok.had_quotes else sub_tok.value.replace("^", "")).lower()
        if subcmd not in VERIFY_ALLOWED_GH_SUBCOMMANDS[group]:
            raise PermissionError(
                f"Command blocked by verify mode policy: write-state 'gh {group} {subcmd}' is forbidden"
            )
        return

    if group == "api":
        rest = gh_tokens[idx + 1 :]
        explicit_method: str | None = None
        has_body_fields = False
        has_graphql_endpoint = False
        has_graphql_mutation = False
        k = 0
        while k < len(rest):
            rt = rest[k]
            rv = rt.value if rt.had_quotes else rt.value.replace("^", "")
            rlow = rv.lower()
            if rlow in ("-x", "--method"):
                if k + 1 >= len(rest) or rest[k + 1].has_dynamic:
                    raise PermissionError("Command blocked by verify mode policy: missing or dynamic gh api -X/--method")
                m_val = (
                    rest[k + 1].value
                    if rest[k + 1].had_quotes
                    else rest[k + 1].value.replace("^", "")
                ).upper()
                explicit_method = m_val
                if explicit_method not in ("GET", "HEAD"):
                    raise PermissionError(
                        f"Command blocked by verify mode policy: 'gh api -X {m_val}' write request is forbidden"
                    )
                k += 2
                continue
            if rv.startswith("-X") and len(rv) > 2:
                if rt.has_dynamic:
                    raise PermissionError("Command blocked by verify mode policy: dynamic gh api -X is forbidden")
                explicit_method = rv[2:].upper()
                if explicit_method not in ("GET", "HEAD"):
                    raise PermissionError(
                        f"Command blocked by verify mode policy: 'gh api {rv}' write request is forbidden"
                    )
                k += 1
                continue
            if rlow.startswith("--method="):
                if rt.has_dynamic:
                    raise PermissionError("Command blocked by verify mode policy: dynamic gh api --method is forbidden")
                explicit_method = rv.split("=", 1)[1].upper()
                if explicit_method not in ("GET", "HEAD"):
                    raise PermissionError(
                        f"Command blocked by verify mode policy: 'gh api {rv}' write request is forbidden"
                    )
                k += 1
                continue
            if rv in ("-f", "--raw-field", "-F", "--field", "--input") or rlow.startswith(
                ("--raw-field=", "--field=", "--input=")
            ) or (rv.startswith(("-f", "-F")) and len(rv) > 2):
                has_body_fields = True
                val_blob = rv
                if rv in ("-f", "--raw-field", "-F", "--field", "--input") and k + 1 < len(rest):
                    val_blob += " " + rest[k + 1].value
                if re.search(r"(?i)\bmutation\b", val_blob):
                    has_graphql_mutation = True
            if rlow.strip("/") == "graphql":
                has_graphql_endpoint = True
            if re.search(r"(?i)\bmutation\b", rv):
                has_graphql_mutation = True
            k += 1

        if has_graphql_endpoint and has_graphql_mutation:
            raise PermissionError(
                "Command blocked by verify mode policy: 'gh api graphql' mutation is forbidden"
            )
        if has_body_fields and explicit_method not in ("GET", "HEAD"):
            raise PermissionError(
                "Command blocked by verify mode policy: 'gh api' with field/--input parameters defaults to POST unless '-X GET' is explicit"
            )
        return

    raise PermissionError(
        f"Command blocked by verify mode policy: 'gh {group}' is forbidden in verify mode"
    )


def _scan_verify_mode_commands(command: str, *, _depth: int = 0) -> None:
    """Enforce `mode='verify'` git/gh write-command blocking while keeping test & check runners free."""
    if _depth > 6:
        raise PermissionError("Command blocked by verify mode policy: excessive shell nesting depth")
    cmd = str(command or "").strip()
    if not cmd:
        return
    try:
        seg_pairs = _split_shell_segments_with_subs(cmd)
    except ValueError as exc:
        caret_free = cmd.replace("^", "")
        if re.search(r"(?i)\b(?:git|gh)(?:\.exe)?\b", caret_free):
            raise PermissionError(
                f"Command blocked by verify mode policy: unparseable shell syntax near git/gh ({exc})"
            ) from exc
        return

    for seg, seg_subs in seg_pairs:
        for sub_cmd in seg_subs:
            _scan_verify_mode_commands(sub_cmd, _depth=_depth + 1)
        if not seg:
            continue
        cmd_idx = 0
        while cmd_idx < len(seg):
            next_ctrl_idx, ctrl_unresolved = _strip_win_cmd_control_prefix(seg, cmd_idx)
            if ctrl_unresolved:
                tail_words = [
                    re.split(
                        r"[/\\]",
                        (t.value if t.had_quotes else t.value.replace("^", "")).strip().lstrip("@"),
                    )[-1].lower()
                    for t in seg[cmd_idx + 1 :]
                ]
                if any(
                    w in ("git", "git.exe", "gh", "gh.exe") or w in SHELL_WRAPPER_EXES
                    for w in tail_words
                ):
                    raise PermissionError(
                        "Command blocked by verify mode policy: unsupported conditional/loop command near git/gh"
                    )
                cmd_idx = len(seg)
                break
            if next_ctrl_idx != cmd_idx:
                cmd_idx = next_ctrl_idx
                continue
            tok = seg[cmd_idx]
            val_clean = tok.value if tok.had_quotes else tok.value.replace("^", "")
            if not tok.had_quotes and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", val_clean):
                cmd_idx += 1
                continue
            exe_cand = re.split(r"[/\\]", val_clean.strip())[-1].lower()
            if exe_cand in TRANSPARENT_CMD_PREFIX_EXES:
                cmd_idx += 1
                while cmd_idx < len(seg):
                    pt = seg[cmd_idx]
                    pv = pt.value if pt.had_quotes else pt.value.replace("^", "")
                    if exe_cand == "env":
                        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", pv):
                            cmd_idx += 1
                            continue
                        if pv in ("-u", "--unset", "-C", "--chdir"):
                            cmd_idx += 2
                            continue
                        if pv.startswith("-"):
                            cmd_idx += 1
                            continue
                    elif exe_cand == "command" and pv in ("-p", "--"):
                        cmd_idx += 1
                        continue
                    break
                continue
            break

        if cmd_idx >= len(seg):
            continue

        first_tok = seg[cmd_idx]
        eff_exe_str = (
            first_tok.value
            if first_tok.had_quotes
            else first_tok.value.replace("^", "").lstrip("@")
        )
        exe_base = re.split(r"[/\\]", eff_exe_str.strip())[-1].lower()

        if exe_base in SHELL_WRAPPER_EXES:
            w_args = seg[cmd_idx + 1 :]
            if exe_base == "eval" and w_args:
                _scan_verify_mode_commands(" ".join(t.raw for t in w_args), _depth=_depth + 1)
            is_ps_wrapper = exe_base in ("powershell", "powershell.exe", "pwsh", "pwsh.exe")
            w_idx = 0
            while w_idx < len(w_args):
                wt = w_args[w_idx]
                wv = wt.value if wt.had_quotes else wt.value.replace("^", "")
                wlow = wv.lower()
                is_enc_flag = wlow in ("-enc", "-encodedcommand", "/enc") or (
                    is_ps_wrapper and bool(re.fullmatch(r"[-/](?:e|ec|en|enc[a-z]*)", wlow))
                )
                is_cmd_flag = wlow in ("/c", "/k", "-c", "-command") or (
                    is_ps_wrapper and bool(re.fullmatch(r"[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?", wlow))
                )
                if is_enc_flag:
                    if w_idx + 1 >= len(w_args) or w_args[w_idx + 1].has_dynamic:
                        raise PermissionError(
                            "Command blocked by verify mode policy: dynamic or missing -EncodedCommand payload"
                        )
                    try:
                        decoded = base64.b64decode(w_args[w_idx + 1].value.strip(), validate=True).decode(
                            "utf-16-le"
                        )
                    except Exception as exc:
                        raise PermissionError(
                            f"Command blocked by verify mode policy: invalid -EncodedCommand ({exc})"
                        ) from exc
                    _scan_verify_mode_commands(decoded, _depth=_depth + 1)
                    w_idx += 2
                    continue
                if is_cmd_flag:
                    tail_tokens = w_args[w_idx + 1 :]
                    for tt in tail_tokens:
                        if tt.has_dynamic and re.search(r"(?i)\b(?:git|gh)\b", tt.raw.replace("^", "")):
                            raise PermissionError(
                                "Command blocked by verify mode policy: dynamic expansion near git/gh in shell wrapper"
                            )
                    if tail_tokens:
                        _scan_verify_mode_commands(tail_tokens[0].value, _depth=_depth + 1)
                    if len(tail_tokens) > 1:
                        _scan_verify_mode_commands(
                            " ".join(t.raw for t in tail_tokens), _depth=_depth + 1
                        )
                    break
                if (wlow.startswith("/c") or wlow.startswith("/k")) and len(wv) > 2:
                    _scan_verify_mode_commands(wv[2:], _depth=_depth + 1)
                    w_idx += 1
                    continue
                if wt.has_dynamic and re.search(r"(?i)\b(?:git|gh)\b", wt.raw.replace("^", "")):
                    raise PermissionError(
                        "Command blocked by verify mode policy: dynamic expansion near git/gh in shell wrapper"
                    )
                if not wv.startswith("-"):
                    _scan_verify_mode_commands(wv, _depth=_depth + 1)
                w_idx += 1
            continue

        if first_tok.has_dynamic or (not first_tok.had_quotes and eff_exe_str.startswith("%")):
            if any(
                (t.value if t.had_quotes else t.value.replace("^", "")).lower()
                in (
                    "restore",
                    "checkout",
                    "switch",
                    "reset",
                    "clean",
                    "commit",
                    "merge",
                    "rebase",
                    "cherry-pick",
                    "apply",
                    "am",
                    "stash",
                    "add",
                    "rm",
                    "mv",
                    "push",
                    "pr",
                    "issue",
                    "repo",
                    "release",
                )
                for t in seg[cmd_idx + 1 :]
            ):
                raise PermissionError(
                    "Command blocked by verify mode policy: dynamic executable with mutating git/gh subcommand"
                )
            continue

        if exe_base in ("git", "git.exe"):
            i = cmd_idx + 1
            while i < len(seg):
                gt = seg[i]
                gv = gt.value if gt.had_quotes else gt.value.replace("^", "")
                if not gv.startswith("-") or gv == "-":
                    break
                if gt.has_dynamic:
                    raise PermissionError(
                        "Command blocked by verify mode policy: dynamic git global option is forbidden"
                    )
                if gv in ("--version", "-v", "--help", "-h"):
                    i = len(seg)
                    break
                if gv in SAFE_GIT_GLOBAL_BOOL_FLAGS or gv == "--bare":
                    i += 1
                    continue
                if gv in GIT_GLOBAL_VALUE_FLAGS:
                    i += 2
                    continue
                if gv.startswith(("-C", "-c")) or any(
                    gv.startswith(f + "=") for f in GIT_GLOBAL_VALUE_FLAGS if f.startswith("--")
                ):
                    i += 1
                    continue
                raise PermissionError(
                    f"Command blocked by verify mode policy: unsupported git global option {gv!r}"
                )
            if i < len(seg):
                sub_tok = seg[i]
                if sub_tok.has_dynamic:
                    raise PermissionError(
                        "Command blocked by verify mode policy: dynamic git subcommand is forbidden"
                    )
                sub_val = (
                    sub_tok.value if sub_tok.had_quotes else sub_tok.value.replace("^", "")
                ).lower()
                _validate_verify_git_invocation(sub_val, seg[i + 1 :])
            continue

        if exe_base in ("gh", "gh.exe"):
            _validate_verify_gh_invocation(seg[cmd_idx + 1 :])
            continue


def validate_command(command: str, job: dict[str, Any], root: Path | None = None) -> list[str] | None:
    """Enforce bridge command security policy.

    Returns a shell-free argv list for readonly jobs, or None for writable/verify shell commands.
    """
    cmd = str(command or "").strip()
    if not cmd:
        raise ValueError("command must be a non-empty string")
    if job.get("allow_commands", True) is False:
        raise PermissionError("Commands are disabled for this job (allow_commands=false)")

    eff_root = root or (Path(job["root_dir"]).resolve() if job.get("root_dir") else None)
    is_readonly = bool(job.get("readonly", False))
    is_verify = _is_verify_mode(job)
    allow_git_push = bool(job.get("allow_git_push", False)) and not is_readonly and not is_verify

    if not allow_git_push:
        if GIT_PUSH_RE.search(cmd):
            raise PermissionError("Command blocked by bridge safety policy: git push is forbidden")
        _scan_git_push_invocations(cmd, eff_root, allow_push=False)
    else:
        validate_git_push_safety(cmd, eff_root)

    for rule_name, rx in ALWAYS_BLOCKED_CMD_PATTERNS:
        if rx.search(cmd):
            raise PermissionError(f"Command blocked by bridge safety policy: {rule_name}")

    if is_readonly:
        return parse_readonly_command_argv(cmd, eff_root or Path("."))
    if is_verify:
        _scan_verify_mode_commands(cmd)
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
        return (
            "Readonly jobs only allow shell-free git queries (git status/diff/log/show/rev-parse) "
            "and gh queries (gh pr view/diff/checks/list, gh issue view/list, gh run view/list)."
        )
    if "git push safety policy" in low and tool_name == "run_command":
        return (
            f"Only fast-forward pushes to non-protected feature branches are permitted ({GIT_PUSH_ISOLATION_HINT}); "
            "pushing to main/master, force-pushing, or deleting remote branches is blocked."
        )
    if "verify mode policy" in low and tool_name == "run_command":
        return (
            "Verify-mode jobs allow unit tests, typechecks, and read-only git/gh queries, "
            "but forbid write-state git and gh commands."
        )
    if tool_name == "submit_done" and ("commands are still running" in low or "active_sync=" in low):
        return "Wait for all running synchronous and background commands to exit before calling submit_done."
    if "mode=verify" in low and tool_name in ("write_file", "edit_file"):
        return "Verify-mode jobs forbid write_file and edit_file; run tests/checks via run_command and submit via submit_done(summary_md=...)."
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
        global_rules_file: Path | str | None = None,
        global_skills_dirs: list[Path | str] | tuple[Path | str, ...] | Path | str | None = None,
        excluded_skills: list[str] | tuple[str, ...] | str | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.secret_path = validate_secret_path(secret_path)
        self.server_name = server_name
        self.allowed_origins = (
            set(allowed_origins)
            if allowed_origins is not None
            else build_allowed_origins()
        )
        self.global_rules_file = _normalize_optional_path(global_rules_file)
        self.global_skills_dirs = _normalize_optional_paths(global_skills_dirs)
        self.excluded_skills = _normalize_skill_patterns(excluded_skills)
        self.started_at = time.time()
        self._call_lock = threading.Lock()
        self._job_state_lock = threading.Lock()
        # Consistent lock order: _active_cmds_pub_lock -> _async_cmds_lock -> rec.lock
        self._active_cmds_pub_lock = threading.Lock()
        self._async_cmds_lock = threading.Lock()
        self._sync_cmds_lock = self._async_cmds_lock
        self._async_cmds: dict[str, _AsyncCommandRecord] = {}
        self._active_sync_cmds_by_job: dict[str, int] = {}
        self._sync_cmds_by_job = self._active_sync_cmds_by_job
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
        for jid, cnt in self._active_sync_cmds_by_job.items():
            if cnt > 0:
                by_job[jid] = by_job.get(jid, 0) + cnt
        return by_job

    def _count_active_job_commands(self, job_id: str) -> tuple[int, int]:
        """Return `(active_sync_count, active_bg_count)` currently running for `job_id`."""
        with self._async_cmds_lock:
            sync_cnt = int(self._active_sync_cmds_by_job.get(job_id, 0) or 0)
            bg_cnt = sum(
                1 for rec in self._async_cmds.values() if rec.job_id == job_id and rec.running
            )
        return max(0, sync_cnt), max(0, bg_cnt)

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
        if _requires_external_output_dir(record) and record.get("root_dir") and record.get("output_dir"):
            validate_readonly_output_dir(record["root_dir"], record["output_dir"])
        if _is_verify_mode(record) and record.get("root_dir") and "baseline_dirty_files" not in record:
            root_p = Path(record["root_dir"])
            if root_p.is_dir():
                base_snap = inspect_git_worktree_dirty_full(root_p, secret_path=self.secret_path)
                if base_snap is not None:
                    record["baseline_dirty_files"] = base_snap[0]
                    record["baseline_dirty_fingerprints"] = base_snap[1]
                    head_sha = inspect_git_worktree_head_sha(root_p)
                    if head_sha is not None:
                        record["baseline_head_sha"] = head_sha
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

    def _resolve_skill_uri(self, raw_uri: str) -> tuple[Path | None, str]:
        """Resolve a read-only skill://<skill_dir>[/<rel_path>] URI safely against global_skills_dirs."""
        if not isinstance(raw_uri, str) or not raw_uri.lower().startswith(SKILL_URI_PREFIX):
            raise ValueError(f"Not a skill URI: {raw_uri!r}")
        rest = raw_uri[len(SKILL_URI_PREFIX) :]
        if not rest or "\x00" in rest or rest.startswith(("/", "\\")):
            raise PermissionError(f"Invalid skill URI blocked: {raw_uri}")

        if "/" in rest:
            skill_dir_name, rel_subpath = rest.split("/", 1)
        else:
            skill_dir_name, rel_subpath = rest, ""

        if not _is_valid_skill_name(skill_dir_name):
            raise PermissionError(f"Invalid skill name blocked: {raw_uri}")
        if not self.global_skills_dirs:
            raise PermissionError("Global skills directories are not configured")
        if _is_skill_excluded(skill_dir_name, self.excluded_skills):
            raise PermissionError(f"Access to excluded skill blocked: {skill_dir_name}")

        rel_path = rel_subpath if rel_subpath else "SKILL.md"
        _validate_raw_path_hygiene(rel_path)
        if rel_path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel_path):
            raise PermissionError(f"Absolute path in skill URI blocked: {raw_uri}")
        rel_parts = Path(rel_path).parts
        if any(part == ".." for part in rel_parts):
            raise PermissionError(f"Path traversal in skill URI blocked: {raw_uri}")
        if _has_sensitive_part_sequence(rel_parts):
            raise PermissionError(f"Access to sensitive path in skill URI blocked: {raw_uri}")

        skill_root: Path | None = None
        for base_dir in self.global_skills_dirs:
            if _is_link_or_junction(base_dir) or not base_dir.is_dir():
                continue
            cand_dir = base_dir / skill_dir_name
            if _is_link_or_junction(cand_dir):
                raise PermissionError(f"Symlink skill directory blocked: {skill_dir_name}")
            if not cand_dir.is_dir():
                continue
            cand_skill_md = cand_dir / "SKILL.md"
            if _is_link_or_junction(cand_skill_md):
                raise PermissionError(f"Symlink SKILL.md blocked: {skill_dir_name}")
            if not cand_skill_md.exists():
                # Skip non-skill subdirectories so they cannot be read via skill:// or shadow valid skills.
                continue
            skill_doc = _read_safe_rule_file(cand_skill_md, secret_path=self.secret_path)
            if skill_doc is None:
                raise PermissionError(f"Unsafe or unreadable SKILL.md blocked: {skill_dir_name}")
            parsed_name, _ = _parse_skill_frontmatter(skill_doc["content"])
            if parsed_name and _is_skill_excluded(parsed_name, self.excluded_skills):
                raise PermissionError(f"Access to excluded skill blocked: {parsed_name}")
            skill_root = cand_dir.resolve()
            break

        if skill_root is None:
            return None, f"{SKILL_URI_PREFIX}{skill_dir_name}/{rel_path}"

        raw_target = skill_root / rel_path
        if _is_link_or_junction(raw_target):
            raise PermissionError(f"Symlink target inside skill directory blocked: {raw_uri}")

        fp = resolve_safe_path(skill_root, rel_path)
        canonical_rel = fp.relative_to(skill_root).as_posix()
        return fp, f"{SKILL_URI_PREFIX}{skill_dir_name}/{canonical_rel}"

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
        verify_mode = _is_verify_mode(job)
        write_forbidden = readonly or verify_mode
        telemetry_extra: dict[str, Any] = {}

        if name == "claim_job":
            claim_updates: dict[str, Any] = {}
            if verify_mode and "baseline_dirty_files" not in job and root.is_dir():
                base_snap = inspect_git_worktree_dirty_full(root, secret_path=self.secret_path)
                if base_snap is not None:
                    claim_updates["baseline_dirty_files"] = base_snap[0]
                    claim_updates["baseline_dirty_fingerprints"] = base_snap[1]
                    head_sha = inspect_git_worktree_head_sha(root)
                    if head_sha is not None:
                        claim_updates["baseline_head_sha"] = head_sha
            cur_st = str(job.get("status") or "").lower()
            if cur_st in ("queued", "dispatched") or claim_updates:
                target_st = "running" if cur_st in ("queued", "dispatched") else (cur_st or "running")
                self._update_job_status(job_id, target_st, **claim_updates)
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
                "allow_git_push": bool(job.get("allow_git_push", False)) and not write_forbidden,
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

            has_rules_or_skills = False
            if self.global_rules_file is not None:
                gr = _read_safe_rule_file(self.global_rules_file, secret_path=self.secret_path)
                if gr is not None:
                    payload["global_rules"] = {
                        "scope_note": (
                            "你是隔离工作树执行工（非 Orca 主控）：看板开卡、跨岗发信与派工协调条款归上游主控；"
                            "你必须严格遵守下文中的事实优先、切斯特顿栅栏、看全抓根、防堆屎山、禁止静默自加限制、代码/测试质量与安全红线。"
                        ),
                        "content": gr["content"],
                        "truncated": gr["truncated"],
                    }
                    has_rules_or_skills = True

            project_rules = _scan_project_rules(root, secret_path=self.secret_path)
            if project_rules:
                payload["project_rules"] = project_rules
                has_rules_or_skills = True

            project_skills = _scan_project_skills(root, secret_path=self.secret_path)
            if project_skills:
                payload["project_skills"] = project_skills
                has_rules_or_skills = True

            global_skills = _scan_global_skills(
                self.global_skills_dirs, self.excluded_skills, secret_path=self.secret_path
            )
            if global_skills:
                payload["global_skills"] = global_skills
                has_rules_or_skills = True

            if has_rules_or_skills:
                guidance: dict[str, Any] = {
                    "usage_hint": (
                        "已直注的 global_rules 与 project_rules 必须立即遵守；"
                        "动手前先核对 project_skills（本项目专属优先）与 global_skills，"
                        '命中场景时直接用 read_files(items=[{"path": "skill://<技能名>/SKILL.md"}]) '
                        "按需只读全文及同技能目录内 references/... 附属文档。"
                    ),
                }
                if str(job.get("mode") or "coding").strip().lower() == "review":
                    review_gate_ref = next(
                        (
                            str(s["ref"])
                            for s in global_skills
                            if s.get("ref") == "skill://pr-review-gate/SKILL.md"
                            or str(s.get("name") or "").strip().lower() == "pr-review-gate"
                        ),
                        None,
                    )
                    if review_gate_ref:
                        guidance["required_skills"] = [review_gate_ref]
                payload["rules_and_skills_guidance"] = guidance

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
                            "line_numbers": bool(_parse_bool_arg(it, "line_numbers", line_numbers)),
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
                            "line_numbers": line_numbers,
                        }
                    )

            chunks: list[str] = []
            any_truncated = False
            skills_read: list[str] = []
            for spec in specs:
                rp = spec["path"]
                item_line_numbers = bool(spec.get("line_numbers", line_numbers))
                is_skill_uri = rp.strip().lower().startswith(SKILL_URI_PREFIX)
                if is_skill_uri:
                    fp_opt, canonical_skill_uri = self._resolve_skill_uri(rp.strip())
                    if fp_opt is None or not fp_opt.is_file():
                        chunks.append(f"=== {rp} (NOT FOUND) ===")
                        continue
                    fp = fp_opt
                    if canonical_skill_uri not in skills_read:
                        skills_read.append(canonical_skill_uri)
                else:
                    fp = resolve_safe_path(root, rp)
                    if not fp.is_file():
                        chunks.append(f"=== {rp} (NOT FOUND) ===")
                        continue
                try:
                    raw_txt = fp.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    if is_skill_uri:
                        raise PermissionError(
                            f"Failed to read skill file {rp}: {exc.strerror or type(exc).__name__}"
                        ) from None
                    raise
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
                            if item_line_numbers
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
                        if item_line_numbers
                        else "\n".join(sliced)
                    )
                    shown_end = min(e, total_lines)
                    header = f"=== {rp} (lines {s}-{shown_end} of {total_lines}) ==="
                else:
                    body = (
                        "\n".join(f"L{idx}: {ln}" for idx, ln in enumerate(lines, 1))
                        if item_line_numbers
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
            if skills_read:
                telemetry_extra["skills_read"] = skills_read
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
            if write_forbidden:
                reason = "is readonly" if readonly else "has mode=verify"
                raise PermissionError(f"Job {job_id} {reason}: write_file is forbidden")
            rel_path = args.get("path")
            if not isinstance(rel_path, str) or not rel_path.strip():
                raise ValueError("path must be a non-empty string")
            if rel_path.strip().lower().startswith(SKILL_URI_PREFIX):
                raise PermissionError(f"skill:// paths are strictly read-only: {rel_path}")
            content = args.get("content")
            if not isinstance(content, str):
                raise ValueError("content must be a string")
            fp = resolve_safe_path(root, rel_path)
            if fp == root:
                raise ValueError("path cannot point to root_dir itself")
            with job_lock(self.state_dir, job_id):
                fresh_job = self.load_job(job_id)
                active_attempt = self._enforce_job_fence(fresh_job, args)
                if _is_file_write_forbidden(fresh_job):
                    fresh_reason = (
                        "is readonly" if bool(fresh_job.get("readonly", False)) else "has mode=verify"
                    )
                    raise PermissionError(f"Job {job_id} {fresh_reason}: write_file is forbidden")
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
            if write_forbidden:
                reason = "is readonly" if readonly else "has mode=verify"
                raise PermissionError(f"Job {job_id} {reason}: edit_file is forbidden")
            rel_path = args.get("path")
            if not isinstance(rel_path, str) or not rel_path.strip():
                raise ValueError("path must be a non-empty string")
            if rel_path.strip().lower().startswith(SKILL_URI_PREFIX):
                raise PermissionError(f"skill:// paths are strictly read-only: {rel_path}")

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
                if _is_file_write_forbidden(fresh_job):
                    fresh_reason = (
                        "is readonly" if bool(fresh_job.get("readonly", False)) else "has mode=verify"
                    )
                    raise PermissionError(f"Job {job_id} {fresh_reason}: edit_file is forbidden")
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
                            self._active_sync_cmds_by_job[job_id] = (
                                self._active_sync_cmds_by_job.get(job_id, 0) + 1
                            )
                    try:
                        self._sync_active_cmds_snapshot()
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
                            cur_cnt = self._active_sync_cmds_by_job.get(job_id, 0) - 1
                            if cur_cnt <= 0:
                                self._active_sync_cmds_by_job.pop(job_id, None)
                            else:
                                self._active_sync_cmds_by_job[job_id] = cur_cnt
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

            verify_dirty_report: dict[str, Any] | None = None
            with job_lock(self.state_dir, job_id):
                fresh_job = self.load_job(job_id)
                active_attempt = self._enforce_job_fence(fresh_job, args)
                fresh_root = Path(fresh_job["root_dir"]).resolve()
                fresh_verify = _is_verify_mode(fresh_job)
                fresh_readonly = bool(fresh_job.get("readonly", False))
                output_dir = self._job_output_dir(fresh_job, job_id)
                if _requires_external_output_dir(fresh_job):
                    validate_readonly_output_dir(fresh_root, output_dir)

                active_sync_count, active_bg_count = self._count_active_job_commands(job_id)
                if active_sync_count > 0 or ((fresh_verify or fresh_readonly) and active_bg_count > 0):
                    raise PermissionError(
                        f"Job {job_id} cannot submit_done while commands are still running "
                        f"(active_sync={active_sync_count}, active_background={active_bg_count}); "
                        "wait for all running commands to exit before calling submit_done"
                    )
                if active_bg_count > 0:
                    # Writable coding/content jobs may leave background servers running (no kill tool in 8 MCP tools):
                    # reap and verify exit BEFORE reading summary_path or writing SUMMARY.md/DONE.json.
                    self._reap_job_commands(job_id, release_terminal=True)
                    active_sync_count, active_bg_count = self._count_active_job_commands(job_id)
                    if active_sync_count > 0 or active_bg_count > 0:
                        raise PermissionError(
                            f"Job {job_id} cannot submit_done while commands are still running "
                            f"(active_sync={active_sync_count}, active_background={active_bg_count}); "
                            "wait for all running commands to exit before calling submit_done"
                        )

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
                if fresh_verify:
                    verify_dirty_report = compute_verify_dirty_report(
                        fresh_root, fresh_job, secret_path=self.secret_path, max_files=20
                    )
                    if verify_dirty_report is not None:
                        done_payload.update(verify_dirty_report)
                        fresh_job.update(verify_dirty_report)
                    else:
                        for k_dirty in (
                            "git_dirty",
                            "git_dirty_files",
                            "newly_dirty_files",
                            "verify_clean",
                        ):
                            done_payload.pop(k_dirty, None)
                atomic_write_json(done_file, done_payload)

                finished_at = round(time.time(), 3)
                fresh_job["status"] = "done"
                fresh_job["finished_at"] = finished_at
                dispatched_at = fresh_job.get("dispatched_at")
                if isinstance(dispatched_at, (int, float)) and dispatched_at > 0:
                    fresh_job["done_sec"] = round(max(0.0, finished_at - float(dispatched_at)), 2)
                atomic_write_json(job_file_path(self.state_dir, job_id), fresh_job)

            self._reap_job_commands(job_id, release_terminal=True)
            try:
                notify_orca_job_terminal(
                    self.state_dir,
                    job_id,
                    async_dispatch=True,
                    secret_path=self.secret_path,
                )
            except Exception:
                pass
            telemetry_extra["truncated"] = False
            resp_payload: dict[str, Any] = {
                "ok": True,
                "job_id": job_id,
                "attempt": active_attempt,
                "done_sec": fresh_job.get("done_sec"),
                "output_dir": str(output_dir),
                "done_file": str(done_file),
                "summary_file": str(summary_file),
            }
            if verify_dirty_report is not None:
                resp_payload.update(verify_dirty_report)
            res = json.dumps(resp_payload, ensure_ascii=False)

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
        global_rules_file=cfg.get("global_rules_file"),
        global_skills_dirs=cfg.get("global_skills_dirs"),
        excluded_skills=cfg.get("excluded_skills"),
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
