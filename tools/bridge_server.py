#!/usr/bin/env python3
"""Local isolated StreamableHTTP MCP bridge for Gemini web workers.

Zero third-party dependencies (Python 3.11+ standard library only).
Reads runtime settings from an external config file (default:
~/.orca/gemini-web-worker/config.json, override via GWW_CONFIG).
"""

from __future__ import annotations

import argparse
import ctypes
import hmac
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping
from urllib.parse import urlparse

if os.name == "nt":
    import msvcrt
else:
    import fcntl

PROTOCOL_VERSION = "2025-11-25"
SERVER_VERSION = "1.1.0"

DEFAULT_CONFIG_PATH = Path.home() / ".orca" / "gemini-web-worker" / "config.json"
DEFAULT_BRIDGE_APP_NAME = "Orca Local Worktree Bridge"
DEFAULT_DC_APP_NAME = "Desktop Commander Remote Mcp"
DEFAULT_MAX_CHARS_PER_FILE = 60000
DEFAULT_MAX_MATCHES = 200
DEFAULT_COMMAND_TIMEOUT_SEC = 120

MIN_SECRET_TOKEN_LEN = 20
REQUEST_READ_TIMEOUT_SEC = 30.0
MAX_BODY_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_LINE_BYTES = 8 * 1024  # 8 KiB

SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SKIP_WALK_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv"})
BLOCKED_PATH_PARTS_LOWER = frozenset({
    ".ssh",
    ".aws",
    ".gnupg",
    "secrets",
})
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

TOOLS: list[dict[str, Any]] = [
    {
        "name": "claim_job",
        "description": (
            "Claim a registered job by job_id (and optional attempt) and retrieve its mode, "
            "readonly flag, active attempt, workspace root, task specification, and file list."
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
            "(skips .git, node_modules, __pycache__, .venv, and sensitive paths)."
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
            "Batch-read one or more UTF-8 text files strictly inside the job workspace, "
            "with optional 1-based line slicing and per-file character limit."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "paths": {"type": "array", "items": {"type": "string"}},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
                "max_chars_per_file": {
                    "type": "integer",
                    "default": DEFAULT_MAX_CHARS_PER_FILE,
                },
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id", "paths"],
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
        "description": "Regex search across text files strictly inside the job workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "pattern": {"type": "string"},
                "subdir": {"type": "string", "default": ""},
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
            "(no line limit; forbidden when job is readonly or terminal)."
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
            "Exact unique-match search and replace inside an existing file in the job workspace "
            "(forbidden when job is readonly or terminal)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "path": {"type": "string"},
                "old_text": {"type": "string"},
                "new_text": {"type": "string"},
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id", "path", "old_text", "new_text"],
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
            "Run a command with cwd set to the job workspace root. In readonly mode, only "
            "shell-free read-only git queries (status/diff/log/show/rev-parse) are permitted; "
            "in writable mode, sensitive host environment variables are stripped."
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
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id", "command"],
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
            "Complete the job by atomically writing SUMMARY.md first and DONE.json last "
            "to the job's dedicated external output_dir (allowed even when job is readonly)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "result": {"type": "object"},
                "summary_md": {"type": "string"},
                "attempt": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id", "result", "summary_md"],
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
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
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


def _is_sensitive_part(part: str) -> bool:
    low = part.lower()
    return low in BLOCKED_PATH_PARTS_LOWER or low.startswith(".env")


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
    """Resolve a path strictly confined to root_dir and rejecting sensitive components."""
    root_res = root.resolve()
    raw = "" if rel_path is None else str(rel_path).strip()
    if not raw or raw in (".", "./", ".\\"):
        return root_res

    p = Path(raw)
    for part in p.parts:
        if _is_sensitive_part(part):
            raise PermissionError(f"Access to sensitive path blocked: {rel_path}")

    candidate = p.resolve() if p.is_absolute() else (root_res / p).resolve()
    try:
        rel = candidate.relative_to(root_res)
    except ValueError as exc:
        raise PermissionError(f"Path escapes job root_dir: {rel_path}") from exc

    for part in rel.parts:
        if _is_sensitive_part(part):
            raise PermissionError(f"Access to sensitive path blocked: {rel_path}")

    return candidate


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    return hasattr(os.path, "isjunction") and os.path.isjunction(path)


def walk_safe_files(root: Path, base: Path | None = None) -> list[str]:
    """List safe relative POSIX file paths under base, relative to root (Python 3.11+ safe)."""
    root_res = root.resolve()
    target_res = (base or root_res).resolve()
    if not target_res.is_dir():
        return []
    try:
        target_res.relative_to(root_res)
    except ValueError:
        return []

    out: list[str] = []
    visited_dirs: set[Path] = {target_res}
    for dirpath, dirnames, filenames in os.walk(target_res, followlinks=False):
        cur_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_WALK_DIRS or _is_sensitive_part(d):
                continue
            dpath = cur_dir / d
            if _is_link_or_junction(dpath):
                continue
            try:
                resolved_dir = dpath.resolve()
                rel_dir = resolved_dir.relative_to(root_res)
            except (OSError, ValueError):
                continue
            if any(_is_sensitive_part(part) for part in rel_dir.parts):
                continue
            if resolved_dir in visited_dirs:
                continue
            visited_dirs.add(resolved_dir)
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            if _is_sensitive_part(fn):
                continue
            fpath = cur_dir / fn
            try:
                resolved = fpath.resolve()
                rel = resolved.relative_to(root_res)
            except (OSError, ValueError):
                continue
            if any(_is_sensitive_part(part) for part in rel.parts):
                continue
            logical_rel = fpath.relative_to(root_res).as_posix()
            out.append(logical_rel)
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
                or any(part == ".." or _is_sensitive_part(part) for part in Path(check_target).parts)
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


def _run_command_process(
    cmd: str | list[str],
    cwd: Path,
    timeout_sec: int,
    *,
    use_shell: bool,
) -> dict[str, Any]:
    """Execute command with stripped env and kill full process tree on timeout."""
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
    proc = subprocess.Popen(cmd, **popen_kwargs)
    if job_obj is not None and not job_obj.assign(proc):
        job_obj.close()
        job_obj = None
    try:
        stdout_str, stderr_str = proc.communicate(timeout=timeout_sec)
        if job_obj is not None:
            job_obj.close()
        return {
            "exit_code": int(proc.returncode or 0),
            "timed_out": False,
            "duration_ms": int((time.time() - t0) * 1000),
            "stdout": (stdout_str or "")[-20000:],
            "stderr": (stderr_str or "")[-10000:],
        }
    except subprocess.TimeoutExpired:
        exited, kill_err = terminate_process_tree(
            proc, job_obj=job_obj, force_immediately=True, kill_timeout=4.0
        )
        try:
            stdout_str, stderr_str = proc.communicate(timeout=2)
        except Exception:
            stdout_str, stderr_str = "", ""
        payload: dict[str, Any] = {
            "exit_code": -1,
            "timed_out": True,
            "tree_cleaned": exited,
            "duration_ms": int((time.time() - t0) * 1000),
            "stdout": (stdout_str or "")[-20000:],
            "stderr": (stderr_str or "")[-10000:],
        }
        if kill_err:
            payload["cleanup_error"] = kill_err
        return payload


def _is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            sample = handle.read(8192)
        return b"\x00" in sample
    except OSError:
        return True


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
        jobs_dir_path(self.state_dir).mkdir(parents=True, exist_ok=True)
        calls_dir_path(self.state_dir).mkdir(parents=True, exist_ok=True)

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
            raise PermissionError(
                f"Job {job_id} is in terminal state {status!r}; further tool calls are rejected"
            )
        active_attempt = int(job.get("active_attempt", job.get("attempt", 1)) or 1)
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

        if name == "claim_job":
            if str(job.get("status") or "").lower() in ("queued", "dispatched"):
                self._update_job_status(job_id, "running")
            files = walk_safe_files(root) if root.is_dir() else []
            payload = {
                "job_id": job_id,
                "attempt": active_attempt,
                "mode": job.get("mode", "coding"),
                "readonly": readonly,
                "root_dir": str(root),
                "task_prompt": job.get("task_prompt", ""),
                "files": files,
            }
            res = json.dumps(payload, ensure_ascii=False, indent=2)

        elif name == "list_files":
            sub = resolve_safe_path(root, args.get("subdir", ""))
            if not sub.is_dir():
                raise ValueError(f"Directory not found: {args.get('subdir', '')}")
            files = walk_safe_files(root, sub)
            res = json.dumps({"files": files}, ensure_ascii=False, indent=2)

        elif name == "read_files":
            paths = args.get("paths")
            if not isinstance(paths, list):
                raise ValueError("paths must be a list of file paths")
            start_line = args.get("start_line")
            end_line = args.get("end_line")
            if start_line is not None:
                start_line = int(start_line)
                if start_line < 1:
                    raise ValueError("start_line must be >= 1")
            if end_line is not None:
                end_line = int(end_line)
                if end_line < 1:
                    raise ValueError("end_line must be >= 1")
                if start_line is not None and end_line < start_line:
                    raise ValueError("end_line must be >= start_line")
            max_chars_raw = args.get("max_chars_per_file", DEFAULT_MAX_CHARS_PER_FILE)
            max_chars = (
                DEFAULT_MAX_CHARS_PER_FILE if max_chars_raw is None else int(max_chars_raw)
            )
            chunks: list[str] = []
            for rp in paths:
                fp = resolve_safe_path(root, str(rp))
                if not fp.is_file():
                    chunks.append(f"=== {rp} (NOT FOUND) ===")
                    continue
                txt = fp.read_text(encoding="utf-8", errors="replace")
                lines = txt.splitlines()
                total_lines = len(lines)
                if start_line is not None or end_line is not None:
                    s = start_line or 1
                    e = end_line if end_line is not None else total_lines
                    body = "\n".join(lines[s - 1 : e])
                    shown_end = min(e, total_lines)
                    header = f"=== {rp} (lines {s}-{shown_end} of {total_lines}) ==="
                else:
                    body = txt
                    header = f"=== {rp} ({total_lines} lines) ==="
                if max_chars > 0 and len(body) > max_chars:
                    orig_len = len(body)
                    body = (
                        body[:max_chars]
                        + f"\n... [TRUNCATED: showed {max_chars} of {orig_len} chars]"
                    )
                chunks.append(f"{header}\n{body}")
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
            max_matches_raw = args.get("max_matches", DEFAULT_MAX_MATCHES)
            max_matches = max(
                1, DEFAULT_MAX_MATCHES if max_matches_raw is None else int(max_matches_raw)
            )
            hits: list[str] = []
            for rel in walk_safe_files(root, sub):
                fp = root / rel
                if _is_binary_file(fp):
                    continue
                try:
                    content = fp.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for line_no, line in enumerate(content.splitlines(), 1):
                    if rx.search(line):
                        hits.append(f"{rel}:{line_no}: {line}")
                        if len(hits) >= max_matches:
                            break
                if len(hits) >= max_matches:
                    break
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
            atomic_write_text(fp, content)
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
            old_text = args.get("old_text")
            new_text = args.get("new_text")
            if not isinstance(old_text, str) or not old_text:
                raise ValueError("old_text must be a non-empty string")
            if not isinstance(new_text, str):
                raise ValueError("new_text must be a string")
            fp = resolve_safe_path(root, rel_path)
            if not fp.is_file():
                raise FileNotFoundError(f"File not found: {rel_path}")
            txt = fp.read_text(encoding="utf-8")
            count = txt.count(old_text)
            if count == 0:
                raise ValueError(f"old_text not found in {rel_path}")
            if count > 1:
                raise ValueError(
                    f"old_text matched {count} times in {rel_path}; provide more surrounding context"
                )
            updated = txt.replace(old_text, new_text, 1)
            atomic_write_text(fp, updated)
            res = json.dumps(
                {"ok": True, "path": rel_path, "lines": len(updated.splitlines())},
                ensure_ascii=False,
            )

        elif name == "run_command":
            cmd = str(args.get("command") or "")
            readonly_argv = validate_command(cmd, job, root=root)
            timeout_raw = args.get("timeout_sec", DEFAULT_COMMAND_TIMEOUT_SEC)
            timeout_sec = max(
                1, DEFAULT_COMMAND_TIMEOUT_SEC if timeout_raw is None else int(timeout_raw)
            )
            if readonly_argv is not None:
                payload = _run_command_process(readonly_argv, root, timeout_sec, use_shell=False)
            else:
                payload = _run_command_process(cmd, root, timeout_sec, use_shell=True)
            res = json.dumps(payload, ensure_ascii=False, indent=2)

        elif name == "submit_done":
            result_obj = args.get("result")
            if not isinstance(result_obj, dict):
                raise ValueError("result must be a JSON object")
            summary_md = args.get("summary_md")
            if not isinstance(summary_md, str):
                raise ValueError("summary_md must be a string")
            with job_lock(self.state_dir, job_id):
                fresh_job = self.load_job(job_id)
                active_attempt = self._enforce_job_fence(fresh_job, args)
                fresh_root = Path(fresh_job["root_dir"]).resolve()
                fresh_readonly = bool(fresh_job.get("readonly", False))
                output_dir = self._job_output_dir(fresh_job, job_id)
                if fresh_readonly:
                    validate_readonly_output_dir(fresh_root, output_dir)
                output_dir.mkdir(parents=True, exist_ok=True)
                summary_file = output_dir / "SUMMARY.md"
                done_file = output_dir / "DONE.json"

                # Publish SUMMARY.md atomically FIRST, then DONE.json LAST, then commit status=done.
                atomic_write_text(summary_file, summary_md)
                done_payload = dict(result_obj)
                done_payload["job_id"] = job_id
                done_payload["attempt"] = active_attempt
                done_payload.setdefault("status", "done")
                atomic_write_json(done_file, done_payload)

                fresh_job["status"] = "done"
                fresh_job["finished_at"] = round(time.time(), 3)
                atomic_write_json(job_file_path(self.state_dir, job_id), fresh_job)
            res = json.dumps(
                {
                    "ok": True,
                    "job_id": job_id,
                    "attempt": active_attempt,
                    "output_dir": str(output_dir),
                    "done_file": str(done_file),
                    "summary_file": str(summary_file),
                },
                ensure_ascii=False,
            )

        else:
            raise ValueError(f"Unknown tool: {name}")

        self.log_call(
            job_id,
            {
                "job_id": job_id,
                "attempt": active_attempt,
                "tool": name,
                "ms": int((time.time() - t0) * 1000),
                "ok": True,
            },
        )
        return res


class BridgeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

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
        super().setup()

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
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "gemini-web-worker-bridge",
                    "protocolVersion": PROTOCOL_VERSION,
                    "tools_count": len(TOOLS),
                    "uptime_sec": round(time.time() - self.server.service.started_at, 1),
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
                    self.server.service.log_call(
                        jid,
                        {"job_id": jid, "tool": tname, "ok": False, "error": str(exc)},
                    )
                    result = {
                        "content": [{"type": "text", "text": f"ERROR: {exc}"}],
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
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(exc)},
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
