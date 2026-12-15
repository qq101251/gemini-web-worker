#!/usr/bin/env python3
"""Pre-dispatch Orca item binding and CLI response parsing for gemini-web-worker."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Mapping

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import orca_notifications  # noqa: E402

ORCA_ITEM_TIMEOUT_SEC = 15.0
ORCA_ITEM_START_PREFIX = "[web-worker] 已接单"
_MAX_ERROR_CHARS = 400
_DIGITS_RE = re.compile(r"\d+")

__all__ = [
    "ORCA_ITEM_TIMEOUT_SEC",
    "OrcaItemBindingError",
    "bind_item_for_dispatch",
    "cancel_auto_created_item",
]


class OrcaItemBindingError(RuntimeError):
    """Raised when an Orca item cannot be safely bound before dispatch."""


def _safe_redact(text: Any, redact_fn: Callable[[str], str] | None) -> str:
    raw = str(text)
    if redact_fn is None:
        return raw
    try:
        return str(redact_fn(raw))
    except Exception:
        return "[redaction_failed]"


def _redact_error(text: Any, redact_fn: Callable[[str], str] | None) -> str:
    raw = _safe_redact(text, redact_fn).strip()
    if len(raw) > _MAX_ERROR_CHARS:
        raw = raw[:_MAX_ERROR_CHARS] + "..."
    return raw


def _parse_item_spec(item_spec: Any) -> int | str | None:
    if item_spec is None:
        return None
    if isinstance(item_spec, bool):
        raise ValueError(f"Invalid Orca item_spec: {item_spec!r}; expected None, an item number, or 'auto'")
    if isinstance(item_spec, int):
        if item_spec > 0:
            return item_spec
        raise ValueError(f"Invalid Orca item_spec: {item_spec!r}; item number must be positive")
    if isinstance(item_spec, str):
        value = item_spec.strip()
        if value.lower() == "auto":
            return "auto"
        if _DIGITS_RE.fullmatch(value):
            number = int(value)
            if number > 0:
                return number
        raise ValueError(f"Invalid Orca item_spec: {item_spec!r}; expected None, an item number, or 'auto'")
    raise ValueError(f"Invalid Orca item_spec: {item_spec!r}; expected None, an item number, or 'auto'")


def _resolve_orca_exe(
    orca_exe: Any,
    *,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
) -> str:
    if isinstance(orca_exe, str) and orca_exe.strip():
        return orca_exe.strip()
    if orca_exe is not None and not isinstance(orca_exe, str):
        raise OrcaItemBindingError(
            _redact_error("Invalid orca_exe override; expected a non-empty string", redact_fn)
        )
    resolved = orca_notifications.resolve_orca_executable(allow_unresolved=(runner is not None))
    if isinstance(resolved, str) and resolved.strip():
        return resolved.strip()
    if runner is not None:
        return "orca"
    raise OrcaItemBindingError(
        _redact_error("Orca CLI executable not found; set ORCA_CLI_COMMAND or pass orca_exe", redact_fn)
    )


def _run_orca_json(
    op: str,
    cmd: list[str],
    *,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
    timeout: float,
) -> dict[str, Any]:
    env = dict(os.environ)
    try:
        if runner is not None:
            proc = runner(cmd, env=env, timeout=timeout)
        else:
            kwargs: dict[str, Any] = {
                "capture_output": True,
                "text": True,
                "encoding": "utf-8",
                "errors": "replace",
                "timeout": timeout,
                "env": env,
            }
            if os.name == "nt":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.run(cmd, **kwargs)
    except subprocess.TimeoutExpired:
        raise OrcaItemBindingError(
            _redact_error(f"orca bot item {op} timed out after {timeout:g}s", redact_fn)
        ) from None
    except FileNotFoundError:
        raise OrcaItemBindingError(
            _redact_error(f"Orca CLI executable not found: {cmd[0]}", redact_fn)
        ) from None
    except OrcaItemBindingError:
        raise
    except Exception as exc:
        raise OrcaItemBindingError(
            _redact_error(f"orca bot item {op} failed: {exc}", redact_fn)
        ) from None

    if isinstance(proc, Mapping):
        data = dict(proc)
        if data.get("ok") is False:
            raw_error = data.get("error") or data.get("message") or data
            raise OrcaItemBindingError(
                _redact_error(f"orca bot item {op} returned ok=false: {raw_error}", redact_fn)
            )
        return data

    rc = getattr(proc, "returncode", None)
    if rc is None or not hasattr(proc, "stdout"):
        raise OrcaItemBindingError(
            _redact_error(
                f"orca bot item {op} returned unsupported result type {type(proc).__name__}",
                redact_fn,
            )
        )
    stdout = str(getattr(proc, "stdout", "") or "")
    stderr = str(getattr(proc, "stderr", "") or "")
    if rc != 0:
        detail = f"{stderr}\n{stdout}".strip() or "no output"
        raise OrcaItemBindingError(
            _redact_error(f"orca bot item {op} failed (rc={rc}): {detail}", redact_fn)
        )
    text = stdout.strip()
    if not text:
        raise OrcaItemBindingError(
            _redact_error(f"orca bot item {op} returned empty JSON output", redact_fn)
        )
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise OrcaItemBindingError(
            _redact_error(
                f"orca bot item {op} returned invalid JSON: {text[:200]} ({exc})",
                redact_fn,
            )
        ) from None
    if not isinstance(parsed, Mapping):
        raise OrcaItemBindingError(
            _redact_error(
                f"orca bot item {op} returned non-object JSON: {type(parsed).__name__}",
                redact_fn,
            )
        )
    data = dict(parsed)
    if data.get("ok") is False:
        raw_error = data.get("error") or data.get("message") or data
        raise OrcaItemBindingError(
            _redact_error(f"orca bot item {op} returned ok=false: {raw_error}", redact_fn)
        )
    return data


def _require_ok(op: str, data: Mapping[str, Any], redact_fn: Callable[[str], str] | None) -> None:
    if data.get("ok") is True:
        return
    raw_error = data.get("error") or data.get("message") or data
    raise OrcaItemBindingError(
        _redact_error(f"orca bot item {op} did not confirm ok=true: {raw_error}", redact_fn)
    )


def _extract_result_item(
    data: Mapping[str, Any],
    *,
    op: str,
    redact_fn: Callable[[str], str] | None,
) -> Mapping[str, Any]:
    result = data.get("result")
    if not isinstance(result, Mapping):
        raise OrcaItemBindingError(
            _redact_error(f"Invalid orca bot item {op} response: missing result", redact_fn)
        )
    item = result.get("item")
    if not isinstance(item, Mapping):
        raise OrcaItemBindingError(
            _redact_error(f"Invalid orca bot item {op} response: missing result.item", redact_fn)
        )
    return item


def _parse_number(item: Mapping[str, Any], *, op: str, redact_fn: Callable[[str], str] | None) -> int:
    raw = item.get("number")
    if isinstance(raw, bool):
        number = None
    elif isinstance(raw, int):
        number = raw
    elif isinstance(raw, str) and _DIGITS_RE.fullmatch(raw.strip()):
        number = int(raw.strip())
    else:
        number = None
    if number is None or number <= 0:
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: missing or invalid result.item.number",
                redact_fn,
            )
        )
    return number


def _normalize_status(raw: Any) -> str:
    return str(raw).strip().lower().replace("_", "-")


def _parse_status(
    item: Mapping[str, Any],
    *,
    op: str,
    redact_fn: Callable[[str], str] | None,
) -> str:
    raw = item.get("status")
    if not isinstance(raw, str) or not raw.strip():
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: missing result.item.status",
                redact_fn,
            )
        )
    return _normalize_status(raw)


def _parse_version(
    item: Mapping[str, Any],
    *,
    op: str,
    redact_fn: Callable[[str], str] | None,
) -> int | None:
    if "version" not in item:
        return None
    raw = item.get("version")
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: invalid result.item.version",
                redact_fn,
            )
        )
    return raw


def _require_version(
    item: Mapping[str, Any],
    *,
    redact_fn: Callable[[str], str] | None,
) -> int:
    version = item.get("version")
    if version is None:
        raise OrcaItemBindingError(
            _redact_error(
                f"Orca item #{item.get('number')} has no version; refusing to change status "
                "without --expected-version",
                redact_fn,
            )
        )
    return int(version)


def _parse_owner_name(
    item: Mapping[str, Any],
    *,
    op: str,
    redact_fn: Callable[[str], str] | None,
) -> str:
    owner = item.get("owner")
    if not isinstance(owner, Mapping):
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: missing result.item.owner",
                redact_fn,
            )
        )
    name = owner.get("name")
    if not isinstance(name, str) or not name.strip():
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: missing result.item.owner.name",
                redact_fn,
            )
        )
    return name.strip()


def _parse_chat(
    item: Mapping[str, Any],
    *,
    op: str,
    redact_fn: Callable[[str], str] | None,
) -> tuple[str, str | None]:
    chat = item.get("chat")
    if not isinstance(chat, Mapping):
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: missing result.item.chat",
                redact_fn,
            )
        )
    chat_id = chat.get("id")
    if not isinstance(chat_id, str) or not chat_id.strip():
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: missing result.item.chat.id",
                redact_fn,
            )
        )
    if "title" not in chat:
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: missing result.item.chat.title",
                redact_fn,
            )
        )
    raw_title = chat.get("title")
    if raw_title is not None and not isinstance(raw_title, str):
        raise OrcaItemBindingError(
            _redact_error(
                f"Invalid orca bot item {op} response: invalid result.item.chat.title",
                redact_fn,
            )
        )
    chat_title = raw_title.strip() if isinstance(raw_title, str) else None
    return chat_id.strip(), chat_title


def _extract_show_item(
    data: Mapping[str, Any],
    *,
    redact_fn: Callable[[str], str] | None,
) -> dict[str, Any]:
    item = _extract_result_item(data, op="show", redact_fn=redact_fn)
    chat_id, chat_title = _parse_chat(item, op="show", redact_fn=redact_fn)
    return {
        "number": _parse_number(item, op="show", redact_fn=redact_fn),
        "status": _parse_status(item, op="show", redact_fn=redact_fn),
        "owner_name": _parse_owner_name(item, op="show", redact_fn=redact_fn),
        "chat_id": chat_id,
        "chat_title": chat_title,
        "version": _parse_version(item, op="show", redact_fn=redact_fn),
    }


def _extract_add_item(
    data: Mapping[str, Any],
    *,
    redact_fn: Callable[[str], str] | None,
) -> dict[str, Any]:
    item = _extract_result_item(data, op="add", redact_fn=redact_fn)
    number = _parse_number(item, op="add", redact_fn=redact_fn)
    owner_name: str | None = None
    owner = item.get("owner")
    if isinstance(owner, Mapping):
        name = owner.get("name")
        if isinstance(name, str) and name.strip():
            owner_name = name.strip()
    chat_id: str | None = None
    chat_title: str | None = None
    chat_complete = False
    chat = item.get("chat")
    if isinstance(chat, Mapping):
        cid = chat.get("id")
        if isinstance(cid, str) and cid.strip() and "title" in chat:
            raw_title = chat.get("title")
            if raw_title is None or isinstance(raw_title, str):
                chat_id = cid.strip()
                chat_title = raw_title.strip() if isinstance(raw_title, str) else None
                chat_complete = True
    raw_status = item.get("status")
    status = _normalize_status(raw_status) if isinstance(raw_status, str) and raw_status.strip() else None
    return {
        "number": number,
        "status": status,
        "owner_name": owner_name,
        "chat_id": chat_id,
        "chat_title": chat_title,
        "complete": bool(owner_name is not None and chat_complete),
    }


def _build_start_note(
    *,
    job_id: str | None,
    batch_id: str | None,
    mode: str | None,
    model: str | None,
    job_count: int | None,
    redact_fn: Callable[[str], str] | None,
) -> str:
    parts: list[str] = []
    batch_text = str(batch_id).strip() if batch_id is not None else ""
    job_text = str(job_id).strip() if job_id is not None else ""
    if batch_text:
        parts.append(f"batch_id={batch_text}")
        if job_count is not None and str(job_count).strip():
            parts.append(f"job_count={str(job_count).strip()}")
    elif job_text:
        parts.append(f"job_id={job_text}")
    if model is not None and str(model).strip():
        parts.append(f"model={str(model).strip()}")
    if mode is not None and str(mode).strip():
        parts.append(f"mode={str(mode).strip()}")
    text = ORCA_ITEM_START_PREFIX if not parts else f"{ORCA_ITEM_START_PREFIX} {' '.join(parts)}"
    return _safe_redact(text, redact_fn)


def _build_auto_description(
    *,
    job_id: str | None,
    batch_id: str | None,
    mode: str | None,
    model: str | None,
    worktree: str | None,
    output_dir: str | None,
    job_count: int | None,
    redact_fn: Callable[[str], str] | None,
) -> str:
    lines: list[str] = []
    fields = (
        ("job_id", job_id),
        ("batch_id", batch_id),
        ("job_count", job_count),
        ("model", model),
        ("mode", mode),
        ("worktree", worktree),
        ("output_dir", output_dir),
    )
    for key, value in fields:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            lines.append(f"{key}={text}")
    return _safe_redact("\n".join(lines), redact_fn)


_VERSION_CONFLICT_HINTS = (
    "expected-version",
    "expected_version",
    "version conflict",
    "version_conflict",
    "stale version",
    "stale_version",
    "conflict",
)


def _is_version_conflict(error: OrcaItemBindingError) -> bool:
    haystack = str(error).lower()
    # Our own fail-closed "no version" message mentions --expected-version but is not a conflict.
    if "has no version" in haystack or "invalid result.item.version" in haystack:
        return False
    return any(token in haystack for token in _VERSION_CONFLICT_HINTS)


def _show_item(
    exe: str,
    number: int,
    *,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
    timeout: float,
) -> dict[str, Any]:
    show_data = _run_orca_json(
        "show",
        [exe, "bot", "item", "show", str(number), "--json"],
        runner=runner,
        redact_fn=redact_fn,
        timeout=timeout,
    )
    return _extract_show_item(show_data, redact_fn=redact_fn)


def _comment_started(
    item: Mapping[str, Any],
    *,
    exe: str,
    note: str,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
    timeout: float,
) -> dict[str, Any]:
    item_number = int(item["number"])
    mutate_data = _run_orca_json(
        "comment",
        [
            exe,
            "bot",
            "item",
            "comment",
            str(item_number),
            "--text",
            note,
            "--json",
        ],
        runner=runner,
        redact_fn=redact_fn,
        timeout=timeout,
    )
    _require_ok("comment", mutate_data, redact_fn)
    return {
        "bot": item["owner_name"],
        "item": item_number,
        "chat_id": item["chat_id"],
        "chat_title": item["chat_title"],
        "status_after": item["status"],
        "created": False,
    }


def _set_in_progress(
    item: Mapping[str, Any],
    *,
    exe: str,
    note: str,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
    timeout: float,
) -> None:
    version = _require_version(item, redact_fn=redact_fn)
    mutate_data = _run_orca_json(
        "set",
        [
            exe,
            "bot",
            "item",
            "set",
            str(item["number"]),
            "--expected-version",
            str(version),
            "--status",
            "in-progress",
            "--comment",
            note,
            "--json",
        ],
        runner=runner,
        redact_fn=redact_fn,
        timeout=timeout,
    )
    _require_ok("set", mutate_data, redact_fn)


def _bind_existing_item(
    number: int,
    *,
    exe: str,
    note: str,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
    timeout: float,
) -> dict[str, Any]:
    item = _show_item(
        exe, number, runner=runner, redact_fn=redact_fn, timeout=timeout
    )
    item_number = item["number"]
    for attempt in range(2):
        status = item["status"]
        if status in ("done", "canceled"):
            raise OrcaItemBindingError(
                _redact_error(
                    f"Orca item #{item_number} is {status}; refusing to bind for dispatch",
                    redact_fn,
                )
            )
        if status in ("in-progress", "needs-you"):
            return _comment_started(
                item,
                exe=exe,
                note=note,
                runner=runner,
                redact_fn=redact_fn,
                timeout=timeout,
            )
        if status not in ("planned", "waiting"):
            raise OrcaItemBindingError(
                _redact_error(
                    f"Orca item #{item_number} has unsupported status {status!r}; refusing to bind",
                    redact_fn,
                )
            )
        try:
            _set_in_progress(
                item,
                exe=exe,
                note=note,
                runner=runner,
                redact_fn=redact_fn,
                timeout=timeout,
            )
        except OrcaItemBindingError as exc:
            if not _is_version_conflict(exc) or attempt >= 1:
                if _is_version_conflict(exc):
                    raise OrcaItemBindingError(
                        _redact_error(
                            f"Orca item #{item_number} was modified concurrently; "
                            "refusing to overwrite its status",
                            redact_fn,
                        )
                    ) from None
                raise
            # Re-read once after a conflict and re-decide from the fresh state.
            item = _show_item(
                exe, item_number, runner=runner, redact_fn=redact_fn, timeout=timeout
            )
            continue
        return {
            "bot": item["owner_name"],
            "item": item_number,
            "chat_id": item["chat_id"],
            "chat_title": item["chat_title"],
            "status_after": "in-progress",
            "created": False,
        }
    raise OrcaItemBindingError(
        _redact_error(
            f"Orca item #{item_number} was modified concurrently; refusing to overwrite its status",
            redact_fn,
        )
    )


def cancel_auto_created_item(
    item: Any,
    *,
    reason: str = "派发前校验失败，未启动任务",
    orca_exe: str | None = None,
    runner: Callable[..., Any] | None = None,
    redact_fn: Callable[[str], str] | None = None,
    timeout: float = ORCA_ITEM_TIMEOUT_SEC,
) -> bool:
    """Best-effort cancel a card this run auto-created; never raises or masks the caller error."""
    try:
        number = int(item)
        if number <= 0:
            return False
        exe = _resolve_orca_exe(orca_exe, runner=runner, redact_fn=redact_fn)
        _run_orca_json(
            "set",
            [
                exe,
                "bot",
                "item",
                "set",
                str(number),
                "--status",
                "canceled",
                "--reason",
                str(reason),
                "--json",
            ],
            runner=runner,
            redact_fn=redact_fn,
            timeout=float(timeout),
        )
        return True
    except Exception:
        return False


def _bind_auto_item(
    *,
    exe: str,
    runner: Callable[..., Any] | None,
    redact_fn: Callable[[str], str] | None,
    timeout: float,
    job_id: str | None,
    batch_id: str | None,
    mode: str | None,
    model: str | None,
    worktree: str | None,
    output_dir: str | None,
    job_count: int | None,
    title: str | None,
    description: str | None,
    done_means: str | None,
) -> dict[str, Any]:
    raw_title = str(title).strip() if title is not None else ""
    if not raw_title:
        batch_text = str(batch_id).strip() if batch_id is not None else ""
        job_text = str(job_id).strip() if job_id is not None else ""
        if batch_text:
            raw_title = f"[web-worker] {batch_text}"
        elif job_text:
            raw_title = f"[web-worker] {job_text}"
        else:
            raw_title = "[web-worker] 自动建卡"
    title_text = _safe_redact(raw_title, redact_fn)

    raw_description = str(description).strip() if description is not None else ""
    if raw_description:
        description_text = _safe_redact(raw_description, redact_fn)
    else:
        description_text = _build_auto_description(
            job_id=job_id,
            batch_id=batch_id,
            mode=mode,
            model=model,
            worktree=worktree,
            output_dir=output_dir,
            job_count=job_count,
            redact_fn=redact_fn,
        )

    done_means_text = str(done_means).strip() if done_means is not None else ""
    if done_means_text:
        done_means_text = _safe_redact(done_means_text, redact_fn)

    cmd = [exe, "bot", "item", "add", "--title", title_text]
    if description_text:
        cmd.extend(["--description", description_text])
    if done_means_text:
        cmd.extend(["--done-means", done_means_text])
    cmd.extend(["--status", "in-progress", "--json"])

    add_data = _run_orca_json(
        "add",
        cmd,
        runner=runner,
        redact_fn=redact_fn,
        timeout=timeout,
    )
    _require_ok("add", add_data, redact_fn)
    added = _extract_add_item(add_data, redact_fn=redact_fn)
    if added["complete"]:
        return {
            "bot": added["owner_name"],
            "item": added["number"],
            "chat_id": added["chat_id"],
            "chat_title": added["chat_title"],
            "status_after": added["status"] or "in-progress",
            "created": True,
        }

    show_data = _run_orca_json(
        "show",
        [exe, "bot", "item", "show", str(added["number"]), "--json"],
        runner=runner,
        redact_fn=redact_fn,
        timeout=timeout,
    )
    filled = _extract_show_item(show_data, redact_fn=redact_fn)
    return {
        "bot": filled["owner_name"],
        "item": filled["number"],
        "chat_id": filled["chat_id"],
        "chat_title": filled["chat_title"],
        "status_after": filled["status"] or "in-progress",
        "created": True,
    }


def bind_item_for_dispatch(
    item_spec: Any,
    *,
    job_id: str | None = None,
    batch_id: str | None = None,
    mode: str | None = None,
    model: str | None = None,
    worktree: str | None = None,
    output_dir: str | None = None,
    job_count: int | None = None,
    title: str | None = None,
    description: str | None = None,
    done_means: str | None = None,
    orca_exe: str | None = None,
    runner: Callable[..., Any] | None = None,
    redact_fn: Callable[[str], str] | None = None,
    timeout: float = ORCA_ITEM_TIMEOUT_SEC,
) -> dict[str, Any] | None:
    """Bind or create an Orca item immediately before dispatch; None disables binding."""
    try:
        parsed = _parse_item_spec(item_spec)
    except ValueError as exc:
        raise ValueError(_redact_error(str(exc), redact_fn)) from None
    if parsed is None:
        return None

    exe = _resolve_orca_exe(orca_exe, runner=runner, redact_fn=redact_fn)
    timeout_sec = float(timeout)
    if parsed == "auto":
        return _bind_auto_item(
            exe=exe,
            runner=runner,
            redact_fn=redact_fn,
            timeout=timeout_sec,
            job_id=job_id,
            batch_id=batch_id,
            mode=mode,
            model=model,
            worktree=worktree,
            output_dir=output_dir,
            job_count=job_count,
            title=title,
            description=description,
            done_means=done_means,
        )

    note = _build_start_note(
        job_id=job_id,
        batch_id=batch_id,
        mode=mode,
        model=model,
        job_count=job_count,
        redact_fn=redact_fn,
    )
    return _bind_existing_item(
        parsed,
        exe=exe,
        note=note,
        runner=runner,
        redact_fn=redact_fn,
        timeout=timeout_sec,
    )
