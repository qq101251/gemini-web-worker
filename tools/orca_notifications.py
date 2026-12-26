#!/usr/bin/env python3
"""Durable terminal notification outbox and Orca CLI adapter for gemini-web-worker."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Mapping
import uuid

if os.name == "nt":
    import msvcrt
else:
    import fcntl

ORCA_NOTIFY_TIMEOUT_SEC = 15
ORCA_NOTIFY_TERMINAL_STATUSES = frozenset({"done", "failed", "timeout"})
ORCA_NOTIFY_SENDER_PREFIX = "orca:gemini-web-worker"
DEFAULT_RETRY_BASE_SEC = 5.0
DEFAULT_RETRY_CAP_SEC = 300.0
# Must outlast the worst-case single-event delivery: a bot/item attempt plus a session
# fallback attempt, each bounded by ORCA_NOTIFY_TIMEOUT_SEC, plus scheduling slack.
DEFAULT_LEASE_SEC = float(2 * ORCA_NOTIFY_TIMEOUT_SEC + 10)
DEFAULT_LOCK_TIMEOUT_SEC = 120.0
MAX_RECEIPT_CHARS = 4000
MAX_PAYLOAD_JOBS = 20
_UNSET = object()

_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_-])(?:token|access[_-]?token|refresh[_-]?token|secret|password|passwd|"
    r"api[_-]?key|apikey|authorization|auth|cookie|bearer|client[_-]?secret|"
    r"private[_-]?key|credential|credentials)(?:$|[_-])",
    re.IGNORECASE,
)
_REQUEST_ID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

_LOCK_GUARD = threading.Lock()
_IN_PROCESS_LOCKS: dict[str, threading.Lock] = {}
_DISPATCH_GUARD = threading.Lock()
_ACTIVE_DISPATCHES: set[threading.Thread] = set()


def _get_in_process_lock(key: str) -> threading.Lock:
    with _LOCK_GUARD:
        lock = _IN_PROCESS_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _IN_PROCESS_LOCKS[key] = lock
        return lock


def wait_for_pending_dispatches(timeout: float = 2.0) -> None:
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        with _DISPATCH_GUARD:
            active = list(_ACTIVE_DISPATCHES)
        if not active:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        active[0].join(timeout=remaining)


class _OutboxFileLock:
    def __init__(self, path: Path | str, *, timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC) -> None:
        self.path = Path(path)
        self.timeout_sec = max(0.05, float(timeout_sec))
        self.poll_sec = 0.02
        self._thread_lock = _get_in_process_lock(str(self.path.resolve()))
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

    def __enter__(self) -> _OutboxFileLock:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_sec
        while True:
            if self._thread_lock.acquire(blocking=False):
                self._thread_acquired = True
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for notification lock {self.path}")
            time.sleep(min(self.poll_sec, max(0.01, deadline - time.monotonic())))

        handle = None
        try:
            handle = open(self.path, "a+b")
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\x00")
                handle.flush()
            while True:
                if self._try_lock_handle(handle):
                    self._handle = handle
                    return self
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for OS notification lock {self.path}")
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

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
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


def _atomic_write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=f".tmp.{uuid.uuid4().hex[:8]}", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "nt":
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


def notifications_dir_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "notifications"


def _event_digest(event_key: str) -> str:
    return hashlib.sha256(str(event_key).encode("utf-8")).hexdigest()


def event_file_path(state_dir: Path | str, event_key: str) -> Path:
    return notifications_dir_path(state_dir) / f"{_event_digest(event_key)}.json"


def _event_lock_path(state_dir: Path | str, event_key: str) -> Path:
    return notifications_dir_path(state_dir) / "locks" / f"{_event_digest(event_key)}.lock"


def _safe_redact(text: str, redact_fn: Callable[[str], str] | None) -> str:
    raw = str(text)
    if redact_fn is None:
        return raw
    try:
        return str(redact_fn(raw))
    except Exception:
        return "[redaction_failed]"


def _redact_value(value: Any, redact_fn: Callable[[str], str] | None) -> Any:
    if redact_fn is None:
        return value
    if isinstance(value, str):
        return _safe_redact(value, redact_fn)[:1000]
    if isinstance(value, Mapping):
        return {str(k): _redact_value(v, redact_fn) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(v, redact_fn) for v in value]
    return value


def _is_sensitive_key(key: Any) -> bool:
    text = str(key)
    if _SENSITIVE_KEY_RE.search(text):
        return True
    compact = re.sub(r"[^a-z0-9]", "", text.lower())
    return compact in {
        "token",
        "accesstoken",
        "refreshtoken",
        "secret",
        "password",
        "passwd",
        "apikey",
        "authorization",
        "auth",
        "cookie",
        "bearer",
        "clientsecret",
        "privatekey",
        "credential",
        "credentials",
    }


def _redact_structured(value: Any, redact_fn: Callable[[str], str] | None) -> Any:
    """Recursively redact sensitive JSON keys and credential-looking string values."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, raw in value.items():
            key_text = str(key)
            if _is_sensitive_key(key_text):
                out[key_text] = "[redacted]"
            else:
                out[key_text] = _redact_structured(raw, redact_fn)
        return out
    if isinstance(value, (list, tuple)):
        return [_redact_structured(item, redact_fn) for item in value]
    if isinstance(value, str):
        return _safe_redact(value, redact_fn)[:1000]
    return value


def normalize_bot(raw: Any) -> str | None:
    if raw is None:
        return None
    value = str(raw).strip()
    if not value:
        return None
    if value.lower().startswith("bot:"):
        value = value[4:].strip()
    if not value or any(ch in value for ch in "\r\n\x00"):
        raise ValueError(f"Invalid Orca bot target: {raw!r}")
    return value


def normalize_item(raw: Any) -> int | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        raise ValueError(f"Invalid Orca item number: {raw!r}")
    value = str(raw).strip()
    if value.startswith("#"):
        value = value[1:].strip()
    if not value:
        return None
    if not re.fullmatch(r"\d+", value):
        raise ValueError(f"Invalid Orca item number: {raw!r}")
    return int(value)


def parse_target(
    raw: Mapping[str, Any] | None,
    *,
    session_normalizer: Callable[[Any], str] | None = None,
) -> dict[str, Any]:
    source = raw if isinstance(raw, Mapping) else {}
    session_raw = str(source.get("session_id") or "").strip()
    if session_raw.lower().startswith("orca_session_id:"):
        session_raw = session_raw.split(":", 1)[1].strip()
    session_id: str | None = None
    if session_raw:
        session_id = (
            str(session_normalizer(session_raw)) if session_normalizer is not None else session_raw
        )
    bot = normalize_bot(source.get("bot"))
    item = normalize_item(source.get("item"))
    use_bot = bot is not None and item is not None
    if not use_bot and not session_id:
        raise ValueError("Orca notification target requires session_id or bot + item")
    return {
        "bot": bot if use_bot else None,
        "item": item if use_bot else None,
        "session_id": session_id,
        "orca_cli": source.get("orca_cli"),
    }


def has_notify_target(raw: Any) -> bool:
    if not isinstance(raw, Mapping):
        return False
    try:
        parse_target(raw)
        return True
    except ValueError:
        return False


def is_legacy_sent(record: Mapping[str, Any] | None) -> bool:
    if not isinstance(record, Mapping) or not record.get("sent_at"):
        return False
    try:
        version = int(record.get("notification_version") or 0)
    except (TypeError, ValueError):
        version = 0
    return version < 2


def _attempt_of(record: Mapping[str, Any]) -> int:
    raw = record.get("active_attempt")
    if raw is None:
        raw = record.get("attempt")
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


def single_event_key(job_id: str, attempt: Any, status: str) -> str:
    try:
        attempt_int = int(attempt or 0)
    except (TypeError, ValueError):
        attempt_int = 0
    return f"single:{job_id}:{attempt_int}:{str(status or '').strip().lower()}"


def batch_event_key(batch_id: str, records: list[Mapping[str, Any]]) -> str:
    summary = [
        {
            "job_id": str(record.get("job_id") or ""),
            "status": str(record.get("status") or "").strip().lower(),
            "attempt": _attempt_of(record),
        }
        for record in records
    ]
    summary.sort(key=lambda item: (item["job_id"], item["status"], item["attempt"]))
    canonical = json.dumps(summary, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"batch:{batch_id}:{digest}"


def build_single_payload(
    job: Mapping[str, Any],
    *,
    item: int | None = None,
    redact_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "kind": "single",
        "job_id": str(job.get("job_id") or ""),
        "batch_id": None,
        "status": str(job.get("status") or "").strip().lower(),
        "attempt": _attempt_of(job),
        "output_dir": str(job.get("output_dir") or ""),
        "item": item,
    }
    return dict(_redact_value(payload, redact_fn))


def build_batch_payload(
    batch_id: str,
    job_records: list[Mapping[str, Any]],
    *,
    prep_failed: list[Mapping[str, Any]] | None = None,
    item: int | None = None,
    redact_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    records = list(job_records) + list(prep_failed or [])
    all_jobs = [
        {
            "job_id": str(record.get("job_id") or ""),
            "status": str(record.get("status") or "").strip().lower(),
            "attempt": _attempt_of(record),
            "output_dir": str(record.get("output_dir") or ""),
        }
        for record in records
    ]
    statuses = [entry["status"] for entry in all_jobs]
    if statuses and all(status == statuses[0] for status in statuses):
        aggregate_status = statuses[0]
    elif statuses:
        aggregate_status = "mixed"
    else:
        aggregate_status = "done"
    max_attempt = max((entry["attempt"] for entry in all_jobs), default=0)
    # Keep argv bounded on Windows: full detail stays in the body, payload carries a compact index.
    jobs = all_jobs[:MAX_PAYLOAD_JOBS]
    status_counts: dict[str, int] = {}
    for entry in all_jobs:
        status_counts[entry["status"]] = status_counts.get(entry["status"], 0) + 1
    payload: dict[str, Any] = {
        "kind": "batch",
        "batch_id": str(batch_id),
        "job_id": None,
        "status": aggregate_status,
        "attempt": max_attempt,
        "output_dir": all_jobs[0]["output_dir"] if all_jobs else "",
        "item": item,
        "jobs": jobs,
        "job_count": len(all_jobs),
        "status_counts": status_counts,
        "jobs_truncated": len(all_jobs) > len(jobs),
    }
    return dict(_redact_value(payload, redact_fn))


def create_event_data(
    event_key: str,
    *,
    kind: str,
    target: Mapping[str, Any],
    sender_tag: str,
    subject: str,
    body: str,
    payload: Mapping[str, Any],
    status: str,
    attempt: int,
    job_id: str | None = None,
    batch_id: str | None = None,
    output_dir: str = "",
    created_at: float | None = None,
) -> dict[str, Any]:
    now = round(time.time() if created_at is None else float(created_at), 3)
    return {
        "version": 1,
        "event_key": event_key,
        "kind": kind,
        "job_id": job_id,
        "batch_id": batch_id,
        "status": status,
        "attempt": int(attempt or 0),
        "output_dir": output_dir,
        "sender_tag": sender_tag,
        "target": dict(target),
        "subject": subject,
        "body": body,
        "payload": dict(payload),
        "created_at": now,
        "sent_at": None,
        "attempts": 0,
        "retry_count": 0,
        "last_error": None,
        "last_attempt_at": None,
        "next_attempt_at": now,
        "lease_owner": None,
        "lease_expires_at": None,
        "message_id": None,
        "receipt": None,
    }


def resolve_orca_executable(
    saved_cli: Any = None, *, allow_unresolved: bool = False
) -> str | None:
    candidates: list[str] = []
    if isinstance(saved_cli, str) and saved_cli.strip():
        candidates.append(saved_cli.strip())
    env_cmd = os.environ.get("ORCA_CLI_COMMAND", "").strip()
    if env_cmd:
        candidates.append(env_cmd)
    for cand in candidates:
        found = shutil.which(cand)
        if found:
            return found
        if os.path.isfile(cand):
            return cand
        if allow_unresolved:
            return cand
    which_orca = shutil.which("orca")
    if which_orca:
        return which_orca
    return None


def build_notify_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("ORCA_")}


def build_notify_command(
    orca_exe: str,
    *,
    sender_tag: str,
    subject: str,
    body: str,
    payload: Mapping[str, Any],
    target: Mapping[str, Any],
    retry_request_id: str | None = None,
) -> list[str]:
    parsed_target = parse_target(target)
    payload_json = json.dumps(dict(payload), ensure_ascii=False)
    cmd = [orca_exe, "orchestration", "send", "--to"]
    if parsed_target.get("bot") is not None and parsed_target.get("item") is not None:
        cmd.extend([f"bot:{parsed_target['bot']}", "--item", str(parsed_target["item"])])
    else:
        cmd.append(f"orca_session_id:{parsed_target['session_id']}")
    cmd.extend(
        [
            "--from",
            f"{ORCA_NOTIFY_SENDER_PREFIX}:{sender_tag}",
            "--type",
            "handoff",
            "--subject",
            subject,
            # Long batch bodies must not travel through argv (Windows 32k limit -> WinError 206).
            "--body-file",
            "-",
            "--payload",
            payload_json,
            "--json",
        ]
    )
    if retry_request_id:
        cmd.extend(["--retry-request", str(retry_request_id)])
    return cmd


def _parse_json_output(stdout: str) -> Any:
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        pass
    for line in reversed(text.splitlines()):
        candidate = line.strip()
        if candidate.startswith("{") or candidate.startswith("["):
            try:
                return json.loads(candidate)
            except (TypeError, ValueError):
                continue
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except (TypeError, ValueError):
            pass
    return None


def _extract_message_id(data: Any, *, depth: int = 0) -> str | None:
    if depth > 4 or not isinstance(data, Mapping):
        return None
    for key in ("message_id", "messageId"):
        val = data.get(key)
        if isinstance(val, (str, int)) and str(val).strip():
            return str(val).strip()
    for container_key in ("message", "result", "receipt", "data", "delivery"):
        nested = data.get(container_key)
        if isinstance(nested, Mapping):
            found = _extract_message_id(nested, depth=depth + 1)
            if found:
                return found
            val = nested.get("id")
            if isinstance(val, (str, int)) and str(val).strip():
                return str(val).strip()
    if depth == 0:
        val = data.get("id")
        if isinstance(val, (str, int)) and str(val).strip():
            return str(val).strip()
    return None


def _sanitize_receipt(
    data: Any, redact_fn: Callable[[str], str] | None
) -> Any:
    if data is None:
        return None
    sanitized = _redact_value(data, redact_fn)
    try:
        encoded = json.dumps(sanitized, ensure_ascii=False)
    except (TypeError, ValueError):
        return None
    if len(encoded) > MAX_RECEIPT_CHARS:
        return {"truncated": _safe_redact(encoded, redact_fn)[:MAX_RECEIPT_CHARS]}
    return sanitized


def _valid_request_id(value: Any) -> str | None:
    if isinstance(value, str):
        text = value.strip()
        if _REQUEST_ID_RE.fullmatch(text):
            return text
    return None


def _extract_request_id(data: Any) -> str | None:
    """Find only Orca's structured orchestrationRequestId in a JSON error/recovery object.

    Deliberately never scans arbitrary strings or session ids: a UUID that merely appears
    in stdout, a session handle, or an access_token must not become a --retry-request value.
    """
    if not isinstance(data, Mapping):
        return None
    data_map = data.get("data")
    data_id = _valid_request_id(data_map.get("orchestrationRequestId")) if isinstance(
        data_map, Mapping
    ) else None
    error = data.get("error")
    error_id: str | None = None
    recovery_id: str | None = None
    if isinstance(error, Mapping):
        nested_data = error.get("data")
        if isinstance(nested_data, Mapping):
            error_id = _valid_request_id(nested_data.get("orchestrationRequestId"))
        recovery = error.get("recovery")
        if isinstance(recovery, Mapping):
            recovery_id = _valid_request_id(recovery.get("orchestrationRequestId"))
    return error_id or recovery_id or data_id


def _failure(
    reason: str,
    error: Any,
    *,
    message_id: str | None = None,
    request_id: str | None = None,
    delivery_unknown: bool = False,
    error_code: str | None = None,
    request_target: Any = None,
) -> dict[str, Any]:
    return {
        "notified": False,
        "reason": reason,
        "notify_error": error,
        "message_id": message_id,
        "receipt": None,
        "request_id": request_id,
        "delivery_unknown": bool(delivery_unknown),
        "error_code": error_code,
        "fallback_used": False,
        "request_target": request_target,
    }


def _structured_error(data: Any) -> tuple[str | None, Any]:
    """Return (error_code, redacted error payload) from an Orca JSON response."""
    if not isinstance(data, Mapping):
        return None, data
    raw_error = data.get("error")
    if isinstance(raw_error, Mapping):
        code = raw_error.get("code")
        return (str(code) if code is not None else None), raw_error
    if raw_error is not None:
        return None, raw_error
    message = data.get("message")
    if message is not None:
        return None, message
    return None, data


def _error_text(error: Any) -> str:
    if isinstance(error, Mapping):
        for key in ("message", "error", "detail", "code"):
            val = error.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return json.dumps(error, ensure_ascii=False)
    return str(error)


_TARGET_MISSING_HINTS = (
    "no bot named",
    "no item",
    "item not found",
    "item does not exist",
    "unknown item",
    "bot not found",
    "unknown bot",
    "recipient not found",
)


def _is_target_missing(code: str | None, text: str) -> bool:
    """True only for an explicit bot/item target rejection, never for generic errors."""
    normalized_code = (code or "").strip().lower()
    if normalized_code in {
        "invalid_target",
        "target_not_found",
        "item_not_found",
        "bot_not_found",
        "unknown_item",
        "unknown_bot",
        "recipient_not_found",
    }:
        return True
    haystack = str(text or "").lower()
    return any(token in haystack for token in _TARGET_MISSING_HINTS)


_PERMANENT_CLOSED_SESSION_HINTS = (
    "has ended: its chat was closed",
    "its chat was closed",
)


def _is_permanent_undeliverable_error(code: str | None, text: str) -> bool:
    """True only when Orca explicitly rejects a closed/ended session and sent nothing."""
    _ = code
    haystack = (text or "").lower()
    return (
        "no message was sent" in haystack
        and any(token in haystack for token in _PERMANENT_CLOSED_SESSION_HINTS)
    )


def _target_key(target: Mapping[str, Any]) -> str | None:
    """Stable identity of the delivery target a request id belongs to."""
    bot = target.get("bot")
    item = target.get("item")
    session_id = target.get("session_id")
    if bot is not None and item is not None:
        return f"bot:{bot}:item:{item}"
    if session_id:
        return f"session:{session_id}"
    return None


def _target_snapshot(target: Mapping[str, Any]) -> dict[str, Any]:
    """Structured copy of a delivery target; never a lossy string."""
    out: dict[str, Any] = {}
    if target.get("bot") is not None:
        out["bot"] = target.get("bot")
    if target.get("item") is not None:
        out["item"] = target.get("item")
    if target.get("session_id"):
        out["session_id"] = target.get("session_id")
    if target.get("orca_cli"):
        out["orca_cli"] = target.get("orca_cli")
    return out


_REQUEST_NOT_REPLAYABLE_HINTS = (
    "request not found",
    "retry_not_replayable",
    "request missing",
)


def _success_result(
    data: Any,
    *,
    redact_fn: Callable[[str], str] | None,
    request_id: str | None = None,
) -> dict[str, Any] | None:
    """Return a success result only for an explicitly confirmed delivery; else None."""
    if not isinstance(data, Mapping):
        return None
    if data.get("ok") is not True:
        return None
    if data.get("error") is not None:
        return None
    raw_message_id = data.get("message_id", data.get("messageId"))
    if isinstance(raw_message_id, bool):
        return None
    if isinstance(raw_message_id, str) and raw_message_id.strip() == "":
        return None
    message_id = _extract_message_id(data)
    return {
        "notified": True,
        "reason": None,
        "notify_error": None,
        "message_id": message_id,
        "receipt": _sanitize_receipt(_redact_structured(data, redact_fn), redact_fn),
        "request_id": request_id or _extract_request_id(data),
        "delivery_unknown": False,
        "error_code": None,
        "fallback_used": False,
    }


def execute_notify_command(
    orca_exe: str,
    *,
    sender_tag: str,
    subject: str,
    body: str,
    payload: Mapping[str, Any],
    target: Mapping[str, Any],
    runner: Callable[..., Any] | None = None,
    redact_fn: Callable[[str], str] | None = None,
    retry_request_id: str | None = None,
) -> dict[str, Any]:
    try:
        cmd = build_notify_command(
            orca_exe,
            sender_tag=sender_tag,
            subject=subject,
            body=body,
            payload=payload,
            target=target,
            retry_request_id=retry_request_id,
        )
    except Exception as exc:
        return _failure("invalid_target", _safe_redact(str(exc), redact_fn)[:300])

    notify_env = build_notify_env()
    run_kwargs: dict[str, Any] = {"env": notify_env, "timeout": ORCA_NOTIFY_TIMEOUT_SEC}
    try:
        if runner is not None:
            proc = runner(cmd, **run_kwargs, input=body)
        else:
            kwargs: dict[str, Any] = {
                "capture_output": True,
                "text": True,
                "encoding": "utf-8",
                "errors": "replace",
                "input": body,
                "env": notify_env,
                "timeout": ORCA_NOTIFY_TIMEOUT_SEC,
            }
            if os.name == "nt":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.run(cmd, **kwargs)

        if isinstance(proc, Mapping):
            data = dict(proc)
            ok = _success_result(data, redact_fn=redact_fn, request_id=retry_request_id)
            if ok is not None:
                return ok
            code, err_payload = _structured_error(data)
            err = _safe_redact(
                _error_text(_redact_structured(err_payload, redact_fn)), redact_fn
            )[:300]
            return _failure(
                "send_failed",
                err,
                request_id=_extract_request_id(data) or retry_request_id,
                error_code=code,
            )

        rc = getattr(proc, "returncode", 0)
        stdout = getattr(proc, "stdout", "") or ""
        stderr = getattr(proc, "stderr", "") or ""
        parsed = _parse_json_output(str(stdout))
        if isinstance(parsed, Mapping):
            ok = _success_result(parsed, redact_fn=redact_fn, request_id=retry_request_id)
            if ok is not None and rc == 0:
                return ok
            if parsed.get("ok") is False or rc != 0:
                code, err_payload = _structured_error(parsed)
                if code is None and parsed.get("ok") is False:
                    code = str(parsed.get("code") or "") or None
                detail = _safe_redact(
                    _error_text(_redact_structured(err_payload, redact_fn)), redact_fn
                )[:300]
                if rc != 0:
                    detail = _safe_redact(
                        f"orca orchestration send exited rc={rc}: {detail}", redact_fn
                    )[:300]
                return _failure(
                    "send_failed",
                    detail,
                    request_id=_extract_request_id(parsed) or retry_request_id,
                    error_code=code,
                )
        if rc != 0:
            raw_out = f"{stderr} {stdout}".strip() or "no output"
            err = _safe_redact(
                f"orca orchestration send exited rc={rc}: {raw_out}", redact_fn
            )[:300]
            return _failure(
                "send_failed",
                err,
                request_id=retry_request_id,
            )
        # rc==0 but no provable success confirmation (empty/bad JSON/{}/no ok/no id).
        return _failure(
            "send_unconfirmed",
            "orca orchestration send returned no confirmed success JSON",
            request_id=retry_request_id,
        )
    except FileNotFoundError:
        return _failure("orca_cli_not_found", "orca_cli_not_found")
    except subprocess.TimeoutExpired as exc:
        out = getattr(exc, "stdout", "") or ""
        err_out = getattr(exc, "stderr", "") or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err_out, bytes):
            err_out = err_out.decode("utf-8", "replace")
        request_id = (
            _extract_request_id(_parse_json_output(str(out)))
            or _extract_request_id(_parse_json_output(str(err_out)))
            or retry_request_id
        )
        return _failure(
            "send_unknown",
            "orca_notify_timeout",
            request_id=request_id,
            delivery_unknown=request_id is None,
        )
    except Exception as exc:
        request_id = retry_request_id
        return _failure(
            "send_unknown",
            _safe_redact(str(exc), redact_fn)[:300],
            request_id=request_id,
            delivery_unknown=request_id is None,
        )


def _retry_backoff(retry_count: int) -> float:
    exponent = min(max(int(retry_count) - 1, 0), 20)
    return float(min(DEFAULT_RETRY_CAP_SEC, DEFAULT_RETRY_BASE_SEC * (2**exponent)))


def _as_non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float) and value.is_integer() and value >= 0:
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"\d+", value.strip()):
        return int(value.strip())
    return None


def _load_event(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("invalid notification event")
    corrupt_fields: list[str] = []
    for field in ("attempts", "retry_count"):
        parsed = _as_non_negative_int(data.get(field, 0))
        if parsed is None:
            corrupt_fields.append(field)
            data[field] = 0
        else:
            data[field] = parsed
    data.setdefault("last_error", None)
    next_at = data.get("next_attempt_at")
    if next_at is not None and not isinstance(next_at, (int, float)):
        corrupt_fields.append("next_attempt_at")
        next_at = data.get("created_at", 0.0)
    data["next_attempt_at"] = next_at if next_at is not None else data.get("created_at", 0.0)
    data.setdefault("lease_owner", None)
    data.setdefault("lease_expires_at", None)
    data.setdefault("message_id", None)
    data.setdefault("receipt", None)
    data.setdefault("request_id", None)
    data.setdefault("retry_request_id", None)
    data.setdefault("request_target", None)
    data.setdefault("active_target", None)
    legacy_target = data.pop("last_request_target", None)
    if data.get("request_target") is None and isinstance(legacy_target, str):
        if legacy_target.startswith("session:"):
            data["request_target"] = {"session_id": legacy_target[len("session:") :]}
        elif legacy_target.startswith("bot:") and ":item:" in legacy_target:
            head, item_part = legacy_target[len("bot:") :].split(":item:", 1)
            data["request_target"] = {
                "bot": head,
                "item": int(item_part) if item_part.isdigit() else item_part,
            }
    data.setdefault("delivery_unknown", False)
    data.setdefault("superseded", False)
    data.setdefault("undeliverable", False)
    data.setdefault("state", "pending")
    if corrupt_fields:
        data["corrupt_fields"] = corrupt_fields
        data["state"] = "corrupt"
        data["last_error"] = "corrupt_event_fields: " + ",".join(corrupt_fields)
    return data


def _claim_delivery(
    state_dir: Path | str,
    event_key: str,
    *,
    now_fn: Callable[[], float],
    respect_backoff: bool,
    lease_sec: float,
    lock_timeout_sec: float,
    current_event_key_fn: Callable[[Mapping[str, Any]], str | None] | None = None,
) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
    path = event_file_path(state_dir, event_key)
    try:
        with _OutboxFileLock(
            _event_lock_path(state_dir, event_key), timeout_sec=lock_timeout_sec
        ):
            event = _load_event(path)
            if event is None:
                return None, None, {
                    "notified": False,
                    "reason": "event_not_found",
                    "event_key": event_key,
                }
            if event.get("sent_at"):
                return event, None, {
                    "notified": False,
                    "reason": "already_sent",
                    "event_key": event_key,
                    "sent_at": event.get("sent_at"),
                    "message_id": event.get("message_id"),
                }
            if event.get("superseded"):
                return event, None, {
                    "notified": False,
                    "reason": "superseded",
                    "event_key": event_key,
                    "superseded_by": event.get("superseded_by"),
                }
            if event.get("undeliverable") or event.get("state") == "undeliverable":
                return event, None, {
                    "notified": False,
                    "reason": "undeliverable",
                    "event_key": event_key,
                    "last_error": event.get("last_error"),
                }
            if event.get("state") == "corrupt":
                event["lease_owner"] = None
                event["lease_expires_at"] = None
                _atomic_write_json(path, event)
                return event, None, {
                    "notified": False,
                    "reason": "corrupt_event",
                    "event_key": event_key,
                    "notify_error": event.get("last_error"),
                }
            if event.get("delivery_unknown"):
                return event, None, {
                    "notified": False,
                    "reason": "delivery_unknown",
                    "event_key": event_key,
                    "request_id": event.get("request_id"),
                }
            if current_event_key_fn is not None:
                try:
                    current_key = current_event_key_fn(event)
                except Exception:
                    current_key = None
                if current_key and current_key != event_key:
                    event["superseded"] = True
                    event["state"] = "superseded"
                    event["superseded_by"] = current_key
                    event["lease_owner"] = None
                    event["lease_expires_at"] = None
                    _atomic_write_json(path, event)
                    return event, None, {
                        "notified": False,
                        "reason": "superseded",
                        "event_key": event_key,
                        "superseded_by": current_key,
                    }
            now = float(now_fn())
            next_at = event.get("next_attempt_at")
            if respect_backoff and isinstance(next_at, (int, float)) and float(next_at) > now:
                return event, None, {
                    "notified": False,
                    "reason": "retry_scheduled",
                    "event_key": event_key,
                    "next_attempt_at": next_at,
                    "retry_count": int(event.get("retry_count") or 0),
                }
            lease_expires = event.get("lease_expires_at")
            if isinstance(lease_expires, (int, float)) and float(lease_expires) > now:
                return event, None, {
                    "notified": False,
                    "reason": "lease_active",
                    "event_key": event_key,
                    "lease_expires_at": lease_expires,
                    "lease_owner": event.get("lease_owner"),
                    "attempts": int(event.get("attempts") or 0),
                    "retry_count": int(event.get("retry_count") or 0),
                }
            owner = f"{os.getpid()}:{threading.get_ident()}:{uuid.uuid4().hex[:8]}"
            event["attempts"] = int(event.get("attempts") or 0) + 1
            event["last_attempt_at"] = round(now, 3)
            event["lease_owner"] = owner
            event["lease_expires_at"] = round(now + float(lease_sec), 3)
            _atomic_write_json(path, event)
            return event, owner, {}
    except TimeoutError:
        return None, None, {
            "notified": False,
            "reason": "lock_busy",
            "event_key": event_key,
        }


def _wait_for_concurrent_delivery(
    state_dir: Path | str,
    event_key: str,
    *,
    observed_owner: str | None,
    now_fn: Callable[[], float],
    lease_sec: float,
    lock_timeout_sec: float,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    deadline = time.monotonic() + max(1.0, min(float(lease_sec), 16.0))
    path = event_file_path(state_dir, event_key)
    while time.monotonic() < deadline:
        time.sleep(0.02)
        try:
            with _OutboxFileLock(
                _event_lock_path(state_dir, event_key), timeout_sec=lock_timeout_sec
            ):
                event = _load_event(path)
                if event is None:
                    return None, {
                        "notified": False,
                        "reason": "event_not_found",
                        "event_key": event_key,
                    }
                if event.get("sent_at"):
                    return event, {
                        "notified": False,
                        "reason": "already_sent",
                        "event_key": event_key,
                        "sent_at": event.get("sent_at"),
                        "message_id": event.get("message_id"),
                    }
                current_owner = event.get("lease_owner")
                if current_owner == observed_owner:
                    lease_expires = event.get("lease_expires_at")
                    if isinstance(lease_expires, (int, float)) and float(lease_expires) > float(
                        now_fn()
                    ):
                        continue
                    return event, None
                if event.get("last_error"):
                    return event, {
                        "notified": False,
                        "reason": "send_failed",
                        "notify_error": event.get("last_error"),
                        "event_key": event_key,
                        "sent_at": None,
                        "attempts": int(event.get("attempts") or 0),
                        "retry_count": int(event.get("retry_count") or 0),
                        "next_attempt_at": event.get("next_attempt_at"),
                    }
                return event, None
        except TimeoutError:
            continue
    return None, {
        "notified": False,
        "reason": "lease_active",
        "event_key": event_key,
    }


def _finalize_delivery(
    state_dir: Path | str,
    event_key: str,
    owner: str,
    cli_res: Mapping[str, Any],
    *,
    now_fn: Callable[[], float],
    lock_timeout_sec: float,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    path = event_file_path(state_dir, event_key)
    try:
        with _OutboxFileLock(
            _event_lock_path(state_dir, event_key), timeout_sec=lock_timeout_sec
        ):
            event = _load_event(path)
            if event is None:
                return None, {
                    "notified": False,
                    "reason": "event_not_found",
                    "event_key": event_key,
                }
            if event.get("sent_at"):
                if event.get("lease_owner") == owner:
                    event["lease_owner"] = None
                    event["lease_expires_at"] = None
                    _atomic_write_json(path, event)
                return event, {
                    "notified": False,
                    "reason": "already_sent",
                    "event_key": event_key,
                    "sent_at": event.get("sent_at"),
                    "message_id": event.get("message_id"),
                }
            finished = float(now_fn())

            def _bind_request(cli: Mapping[str, Any]) -> None:
                new_target = (
                    cli.get("request_target")
                    if isinstance(cli.get("request_target"), Mapping)
                    else None
                )
                new_rid = _valid_request_id(cli.get("request_id"))
                old_target = (
                    event.get("request_target")
                    if isinstance(event.get("request_target"), Mapping)
                    else None
                )
                if new_target is not None:
                    event["active_target"] = _target_snapshot(new_target)
                if new_rid:
                    event["request_id"] = new_rid
                    event["retry_request_id"] = new_rid
                    event["request_target"] = (
                        _target_snapshot(new_target) if new_target is not None else old_target
                    )
                elif new_target is not None and (
                    old_target is None
                    or _target_key(new_target) != _target_key(old_target)
                    or event.get("request_id") or event.get("retry_request_id")
                ):
                    # No fresh id for the (possibly switched) target: drop any old binding.
                    event["request_id"] = None
                    event["retry_request_id"] = None
                    event["request_target"] = None

            if cli_res.get("notified") is True:
                event["sent_at"] = round(finished, 3)
                event["message_id"] = cli_res.get("message_id")
                event["receipt"] = cli_res.get("receipt")
                _bind_request(cli_res)
                event["state"] = "sent"
                event["delivery_unknown"] = False
                if cli_res.get("fallback_used"):
                    event["fallback_used"] = True
                event["last_error"] = None
                event["next_attempt_at"] = None
                event["lease_owner"] = None
                event["lease_expires_at"] = None
                _atomic_write_json(path, event)
                res = dict(cli_res)
                res.update(
                    {
                        "event_key": event_key,
                        "sent_at": event["sent_at"],
                        "attempts": int(event.get("attempts") or 0),
                        "retry_count": int(event.get("retry_count") or 0),
                        "message_id": event.get("message_id"),
                        "receipt": event.get("receipt"),
                        "request_id": event.get("request_id"),
                        "fallback_used": bool(event.get("fallback_used")),
                    }
                )
                return event, res
            if event.get("lease_owner") != owner:
                return event, {
                    "notified": False,
                    "reason": "lease_lost",
                    "event_key": event_key,
                    "sent_at": None,
                    "retry_count": int(event.get("retry_count") or 0),
                }
            if cli_res.get("delivery_unknown"):
                event["delivery_unknown"] = True
                event["state"] = "delivery_unknown"
                event["last_error"] = str(
                    cli_res.get("notify_error") or "delivery_unknown"
                )[:300]
                _bind_request(cli_res)
                event["next_attempt_at"] = None
                event["lease_owner"] = None
                event["lease_expires_at"] = None
                _atomic_write_json(path, event)
                res = dict(cli_res)
                res.update(
                    {
                        "event_key": event_key,
                        "sent_at": None,
                        "attempts": int(event.get("attempts") or 0),
                        "retry_count": int(event.get("retry_count") or 0),
                        "delivery_unknown": True,
                    }
                )
                return event, res
            error_text = str(
                cli_res.get("notify_error") or cli_res.get("reason") or "send_failed"
            )[:300]
            if _is_permanent_undeliverable_error(
                str(cli_res.get("error_code") or ""), error_text
            ):
                event["undeliverable"] = True
                event["state"] = "undeliverable"
                event["last_error"] = error_text
                _bind_request(cli_res)
                event["next_attempt_at"] = None
                event["lease_owner"] = None
                event["lease_expires_at"] = None
                _atomic_write_json(path, event)
                res = dict(cli_res)
                res.update(
                    {
                        "event_key": event_key,
                        "sent_at": None,
                        "attempts": int(event.get("attempts") or 0),
                        "retry_count": int(event.get("retry_count") or 0),
                        "undeliverable": True,
                        "last_error": event["last_error"],
                    }
                )
                return event, res
            retry_count = int(event.get("retry_count") or 0) + 1
            event["retry_count"] = retry_count
            event["last_error"] = error_text
            _bind_request(cli_res)
            event["next_attempt_at"] = round(finished + _retry_backoff(retry_count), 3)
            event["lease_owner"] = None
            event["lease_expires_at"] = None
            _atomic_write_json(path, event)
            res = dict(cli_res)
            res.update(
                {
                    "event_key": event_key,
                    "sent_at": None,
                    "attempts": int(event.get("attempts") or 0),
                    "retry_count": retry_count,
                    "next_attempt_at": event["next_attempt_at"],
                    "last_error": event["last_error"],
                }
            )
            return event, res
    except TimeoutError:
        return None, {
            "notified": False,
            "reason": "lock_busy",
            "event_key": event_key,
        }


def _execute_claimed(
    event: Mapping[str, Any],
    event_key: str,
    *,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
    resolved_exe: Any,
) -> dict[str, Any]:
    original_target = event.get("target") if isinstance(event.get("target"), Mapping) else {}
    active_target = event.get("active_target")
    target = (
        dict(active_target)
        if isinstance(active_target, Mapping) and active_target
        else dict(original_target)
    )
    if not target.get("orca_cli") and original_target.get("orca_cli"):
        target["orca_cli"] = original_target.get("orca_cli")
    sender_tag = str(
        event.get("sender_tag") or event.get("batch_id") or event.get("job_id") or event_key
    )
    try:
        if resolved_exe is _UNSET:
            exe = resolve_orca_executable(
                target.get("orca_cli"), allow_unresolved=(runner is not None)
            )
        else:
            exe = resolved_exe
        if exe is None:
            return _failure("orca_cli_not_found", "orca_cli_not_found")
        target_key = _target_key(target)
        stored_rid = _valid_request_id(event.get("retry_request_id"))
        stored_target_obj = event.get("request_target")
        stored_target = (
            _target_key(stored_target_obj)
            if isinstance(stored_target_obj, Mapping)
            else None
        )
        retry_request_id = (
            stored_rid
            if stored_rid and (stored_target is None or stored_target == target_key)
            else None
        )
        res = execute_notify_command(
            str(exe),
            sender_tag=sender_tag,
            subject=str(event.get("subject") or ""),
            body=str(event.get("body") or ""),
            payload=event.get("payload") if isinstance(event.get("payload"), Mapping) else {},
            target=target,
            runner=runner,
            redact_fn=redact_fn,
            retry_request_id=retry_request_id,
        )
        res["request_target"] = _target_snapshot(target)
        error_text_lower = str(res.get("notify_error") or "").lower()
        if (
            res.get("notified") is not True
            and retry_request_id
            and any(token in error_text_lower for token in _REQUEST_NOT_REPLAYABLE_HINTS)
        ):
            res["delivery_unknown"] = True
            res["reason"] = "retry_request_not_replayable"
        if (
            res.get("notified") is not True
            and res.get("delivery_unknown") is not True
            and _is_target_missing(
                str(res.get("error_code") or ""), str(res.get("notify_error") or "")
            )
            and target.get("bot") is not None
            and (target.get("session_id") or original_target.get("session_id"))
        ):
            fallback_target = {
                "session_id": target.get("session_id") or original_target.get("session_id"),
                "orca_cli": target.get("orca_cli") or original_target.get("orca_cli"),
            }
            fallback_target_key = _target_key(fallback_target)
            fallback_retry_id = stored_rid if stored_rid and stored_target == fallback_target_key else None
            fallback = execute_notify_command(
                str(exe),
                sender_tag=sender_tag,
                subject=str(event.get("subject") or ""),
                body=str(event.get("body") or ""),
                payload=event.get("payload") if isinstance(event.get("payload"), Mapping) else {},
                target=fallback_target,
                runner=runner,
                redact_fn=redact_fn,
                # Reuse an id only when it belongs to the fallback session target itself.
                retry_request_id=fallback_retry_id,
            )
            fallback["request_target"] = _target_snapshot(fallback_target)
            if fallback.get("notified") is True:
                fallback["fallback_used"] = True
                fallback["fallback_from"] = "bot_item"
                return fallback
            fallback["fallback_used"] = False
            fallback["fallback_error"] = res.get("notify_error")
            return fallback
        return res
    except Exception as exc:
        return _failure(
            "send_unknown",
            _safe_redact(str(exc), redact_fn)[:300],
            request_id=None,
            delivery_unknown=True,
        )


def _deliver_with_lock(
    state_dir: Path | str,
    event_key: str,
    *,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
    now_fn: Callable[[], float],
    resolved_exe: Any = _UNSET,
    respect_backoff: bool = False,
    lease_sec: float = DEFAULT_LEASE_SEC,
    lock_timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC,
    wait_for_completion: bool = True,
    current_event_key_fn: Callable[[Mapping[str, Any]], str | None] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    overall_deadline = time.monotonic() + max(1.0, min(float(lease_sec) + 1.0, 17.0))
    while True:
        event, owner, res = _claim_delivery(
            state_dir,
            event_key,
            now_fn=now_fn,
            respect_backoff=respect_backoff,
            lease_sec=lease_sec,
            lock_timeout_sec=lock_timeout_sec,
            current_event_key_fn=current_event_key_fn,
        )
        if owner is not None and event is not None:
            break
        if res.get("reason") != "lease_active" or not wait_for_completion:
            return event, res
        waited_event, waited_res = _wait_for_concurrent_delivery(
            state_dir,
            event_key,
            observed_owner=res.get("lease_owner"),
            now_fn=now_fn,
            lease_sec=lease_sec,
            lock_timeout_sec=lock_timeout_sec,
        )
        if waited_res is not None:
            return waited_event, waited_res
        if time.monotonic() >= overall_deadline:
            return waited_event or event, {
                "notified": False,
                "reason": "lease_active",
                "event_key": event_key,
            }

    cli_res = _execute_claimed(
        event,
        event_key,
        runner=runner,
        redact_fn=redact_fn,
        resolved_exe=resolved_exe,
    )
    return _finalize_delivery(
        state_dir,
        event_key,
        owner,
        cli_res,
        now_fn=now_fn,
        lock_timeout_sec=lock_timeout_sec,
    )


def submit_event(
    state_dir: Path | str,
    event_key: str,
    event_data: Mapping[str, Any],
    *,
    runner: Callable[..., Any] | None = None,
    redact_fn: Callable[[str], str] | None = None,
    async_dispatch: bool = False,
    now_fn: Callable[[], float] = time.time,
    on_result: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
    resolved_exe: Any = _UNSET,
    respect_backoff: bool = False,
    lease_sec: float = DEFAULT_LEASE_SEC,
    lock_timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC,
    current_event_key_fn: Callable[[Mapping[str, Any]], str | None] | None = None,
) -> dict[str, Any]:
    path = event_file_path(state_dir, event_key)
    try:
        with _OutboxFileLock(
            _event_lock_path(state_dir, event_key), timeout_sec=lock_timeout_sec
        ):
            if path.is_file():
                existing = _load_event(path)
                if existing is None:
                    return {"notified": False, "reason": "invalid_event", "event_key": event_key}
                if existing.get("sent_at"):
                    return {
                        "notified": False,
                        "reason": "already_sent",
                        "event_key": event_key,
                        "sent_at": existing.get("sent_at"),
                        "message_id": existing.get("message_id"),
                    }
            else:
                fresh = dict(event_data)
                fresh["event_key"] = event_key
                fresh.setdefault("attempts", 0)
                fresh.setdefault("retry_count", 0)
                fresh.setdefault("last_error", None)
                fresh.setdefault("next_attempt_at", fresh.get("created_at", now_fn()))
                fresh.setdefault("lease_owner", None)
                fresh.setdefault("lease_expires_at", None)
                fresh.setdefault("message_id", None)
                fresh.setdefault("receipt", None)
                _atomic_write_json(path, fresh)
    except TimeoutError:
        return {"notified": False, "reason": "lock_busy", "event_key": event_key}
    except Exception as exc:
        return {
            "notified": False,
            "reason": "error",
            "notify_error": _safe_redact(str(exc), redact_fn)[:300],
            "event_key": event_key,
        }

    if async_dispatch:
        if resolved_exe is None and runner is None:
            event, res = _deliver_with_lock(
                state_dir,
                event_key,
                runner=runner,
                redact_fn=redact_fn,
                now_fn=now_fn,
                resolved_exe=resolved_exe,
                respect_backoff=respect_backoff,
                lease_sec=lease_sec,
                current_event_key_fn=current_event_key_fn,
            )
            if on_result is not None and event is not None and res.get("reason") not in (
                "already_sent",
                "retry_scheduled",
                "lease_active",
                "lock_busy",
            ):
                try:
                    on_result(event, res)
                except Exception:
                    pass
            return res

        def _background() -> None:
            try:
                event, res = _deliver_with_lock(
                    state_dir,
                    event_key,
                    runner=runner,
                    redact_fn=redact_fn,
                    now_fn=now_fn,
                    resolved_exe=resolved_exe,
                    respect_backoff=respect_backoff,
                    lease_sec=lease_sec,
                    current_event_key_fn=current_event_key_fn,
                )
                if on_result is not None and event is not None and res.get("reason") not in (
                    "already_sent",
                    "retry_scheduled",
                    "lease_active",
                    "lock_busy",
                ):
                    try:
                        on_result(event, res)
                    except Exception:
                        pass
            finally:
                with _DISPATCH_GUARD:
                    _ACTIVE_DISPATCHES.discard(threading.current_thread())

        thread = threading.Thread(target=_background, name="gww-orca-notify", daemon=True)
        with _DISPATCH_GUARD:
            _ACTIVE_DISPATCHES.add(thread)
        thread.start()
        return {
            "notified": True,
            "async": True,
            "event_key": event_key,
            "sent_at": None,
        }

    event, res = _deliver_with_lock(
        state_dir,
        event_key,
        runner=runner,
        redact_fn=redact_fn,
        now_fn=now_fn,
        resolved_exe=resolved_exe,
        respect_backoff=respect_backoff,
        lease_sec=lease_sec,
        current_event_key_fn=current_event_key_fn,
    )
    if on_result is not None and event is not None and res.get("reason") not in (
        "already_sent",
        "retry_scheduled",
        "lease_active",
        "lock_busy",
    ):
        try:
            on_result(event, res)
        except Exception:
            pass
    return res


_TERMINAL_CACHE_LOCK = threading.Lock()
# Maps normalized outbox dir -> {normalized file path: (st_mtime_ns, st_size, classification)}
# where classification is ("sent" | "undeliverable", None) or
# ("superseded" | "delivery_unknown", cached_result_dict).
_TERMINAL_EVENT_CACHE: dict[
    str, dict[str, tuple[int, int, tuple[str, dict[str, Any] | None]]]
] = {}


def _cache_path_key(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _stat_signature(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return None


def flush_pending_orca_notifications(
    state_dir: Path | str,
    *,
    runner: Callable[..., Any] | None = None,
    redact_fn: Callable[[str], str] | None = None,
    now_fn: Callable[[], float] = time.time,
    on_result: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
    lease_sec: float = DEFAULT_LEASE_SEC,
    lock_timeout_sec: float = 0.25,
    current_event_key_fn: Callable[[Mapping[str, Any]], str | None] | None = None,
) -> dict[str, Any]:
    outbox_dir = notifications_dir_path(state_dir)
    outbox_key = _cache_path_key(outbox_dir)
    if not outbox_dir.is_dir():
        with _TERMINAL_CACHE_LOCK:
            _TERMINAL_EVENT_CACHE.pop(outbox_key, None)
        return {"scanned": 0, "sent": 0, "failed": 0, "skipped": 0, "results": []}
    files = sorted(p for p in outbox_dir.glob("*.json") if p.is_file())
    with _TERMINAL_CACHE_LOCK:
        cached_snapshot = dict(_TERMINAL_EVENT_CACHE.get(outbox_key, ()))
    seen_keys: set[str] = set()
    cache_updates: dict[str, tuple[int, int, tuple[str, dict[str, Any] | None]]] = {}
    cache_evictions: set[str] = set()
    sent = 0
    failed = 0
    skipped = 0
    corrupt = 0
    unknown = 0
    superseded = 0
    results: list[dict[str, Any]] = []
    for path in files:
        file_key = _cache_path_key(path)
        seen_keys.add(file_key)
        sig_before = _stat_signature(path)
        if sig_before is None:
            cache_evictions.add(file_key)
            skipped += 1
            continue
        cached_entry = cached_snapshot.get(file_key)
        if (
            cached_entry is not None
            and cached_entry[0] == sig_before[0]
            and cached_entry[1] == sig_before[1]
        ):
            kind, cached_res = cached_entry[2]
            if kind in ("sent", "undeliverable"):
                skipped += 1
                continue
            if kind == "superseded" and cached_res is not None:
                superseded += 1
                results.append(dict(cached_res))
                continue
            if kind == "delivery_unknown" and cached_res is not None:
                unknown += 1
                results.append(dict(cached_res))
                continue
        if cached_entry is not None:
            cache_evictions.add(file_key)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not raw.get("event_key"):
                skipped += 1
                continue
        except (OSError, ValueError, json.JSONDecodeError):
            skipped += 1
            continue
        sig_after = _stat_signature(path)
        stable_sig = sig_before if sig_after == sig_before else None
        event_key = str(raw["event_key"])
        if raw.get("sent_at"):
            if stable_sig is not None:
                cache_updates[file_key] = (stable_sig[0], stable_sig[1], ("sent", None))
                cache_evictions.discard(file_key)
            skipped += 1
            continue
        if raw.get("undeliverable") or raw.get("state") == "undeliverable":
            if stable_sig is not None:
                cache_updates[file_key] = (
                    stable_sig[0],
                    stable_sig[1],
                    ("undeliverable", None),
                )
                cache_evictions.discard(file_key)
            skipped += 1
            continue
        try:
            event, res = _deliver_with_lock(
                state_dir,
                event_key,
                runner=runner,
                redact_fn=redact_fn,
                now_fn=now_fn,
                resolved_exe=_UNSET,
                respect_backoff=True,
                lease_sec=lease_sec,
                lock_timeout_sec=lock_timeout_sec,
                wait_for_completion=False,
                current_event_key_fn=current_event_key_fn,
            )
        except Exception as exc:
            # One bad event must never stall delivery of the rest.
            res = {
                "notified": False,
                "reason": "corrupt_event",
                "event_key": event_key,
                "notify_error": _safe_redact(str(exc), redact_fn)[:300],
            }
            event = None
        reason = res.get("reason")
        if reason == "corrupt_event":
            corrupt += 1
            results.append(res)
            continue
        if reason == "superseded":
            if (
                stable_sig is not None
                and _cache_path_key(event_file_path(state_dir, event_key)) == file_key
                and _stat_signature(path) == stable_sig
            ):
                cache_updates[file_key] = (
                    stable_sig[0],
                    stable_sig[1],
                    ("superseded", dict(res)),
                )
                cache_evictions.discard(file_key)
            superseded += 1
            results.append(res)
            continue
        if reason == "delivery_unknown":
            if (
                stable_sig is not None
                and _cache_path_key(event_file_path(state_dir, event_key)) == file_key
                and _stat_signature(path) == stable_sig
            ):
                cache_updates[file_key] = (
                    stable_sig[0],
                    stable_sig[1],
                    ("delivery_unknown", dict(res)),
                )
                cache_evictions.discard(file_key)
            unknown += 1
            results.append(res)
            continue
        if event is None or reason in (
            "already_sent",
            "undeliverable",
            "retry_scheduled",
            "lease_active",
            "lock_busy",
        ):
            skipped += 1
            continue
        if res.get("notified") is True:
            sent += 1
        else:
            failed += 1
        results.append(res)
        if on_result is not None:
            try:
                on_result(event, res)
            except Exception:
                pass
    with _TERMINAL_CACHE_LOCK:
        dir_cache = _TERMINAL_EVENT_CACHE.get(outbox_key)
        if dir_cache is None and cache_updates:
            dir_cache = {}
            _TERMINAL_EVENT_CACHE[outbox_key] = dir_cache
        if dir_cache is not None:
            for evicted in cache_evictions:
                dir_cache.pop(evicted, None)
            for existing_key in list(dir_cache):
                if existing_key not in seen_keys:
                    dir_cache.pop(existing_key, None)
            for updated_key, updated_entry in cache_updates.items():
                if updated_key in seen_keys:
                    dir_cache[updated_key] = updated_entry
            if not dir_cache:
                _TERMINAL_EVENT_CACHE.pop(outbox_key, None)
    return {
        "scanned": len(files),
        "sent": sent,
        "failed": failed,
        "skipped": skipped,
        "corrupt": corrupt,
        "delivery_unknown": unknown,
        "superseded": superseded,
        "results": results,
    }
