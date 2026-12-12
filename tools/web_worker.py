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
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Callable
import urllib.error
from urllib.parse import urlparse
import urllib.request
import uuid

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import bridge_server  # noqa: E402

CHAT_URL_RE = re.compile(r"/app/[A-Za-z0-9]{8,}")
REF_RE = re.compile(r"\[(?:[^\]]*?,\s*)?ref=(e\d+)\]")
VALID_MODES = ("coding", "review", "content")
VALID_MODELS = ("neon", "carbon")
VALID_BACKENDS = ("bridge", "dc")
ACTIVE_JOB_STATUSES = frozenset({"queued", "dispatched", "running"})
POLLABLE_JOB_STATUSES = frozenset({"queued", "dispatched", "running", "uncertain"})
TERMINAL_JOB_STATUSES = bridge_server.TERMINAL_JOB_STATUSES
OWNER_MARKER_NAME = ".gww-owner.json"

DEFAULT_TIMEOUT_SEC = 900
DEFAULT_RETRIES = 1
DEFAULT_WATCHDOG_SEC = 35
DEFAULT_POLL_SEC = 3.0
DEFAULT_LOCK_TIMEOUT_SEC = 120.0

OrcaRunner = Callable[..., dict[str, Any]]


def run_orca(
    args: list[str], stdin_text: str | None = None, timeout: int = 45
) -> dict[str, Any]:
    """Invoke the local `orca` CLI with explicit UTF-8 encoding."""
    orca_bin = shutil.which("orca") or "orca"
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


def find_ref(snapshot_text: str, pattern: str) -> str | None:
    """Find the first interactive accessibility ref matching regex `pattern`."""
    for line in (snapshot_text or "").splitlines():
        if re.search(pattern, line):
            match = REF_RE.search(line)
            if match:
                return "@" + match.group(1)
    return None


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


def count_bridge_calls(
    state_dir: Path | str,
    job_id: str,
    *,
    attempt: int | None = None,
    since_epoch: float | None = None,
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
                if attempt is not None:
                    rec_att = rec.get("attempt")
                    if rec_att is not None and int(rec_att) != int(attempt):
                        continue
                if since_epoch is not None:
                    ep = rec.get("epoch")
                    if ep is not None and float(ep) < since_epoch:
                        continue
                count += 1
    except OSError:
        return 0
    return count


def count_active_jobs_by_account(state_dir: Path | str) -> dict[int, int]:
    counts: dict[int, int] = defaultdict(int)
    for job in load_all_jobs(state_dir):
        status = str(job.get("status") or "").lower()
        if status not in POLLABLE_JOB_STATUSES:
            continue
        if read_verified_done(job) is not None:
            continue
        acc = job.get("account")
        if isinstance(acc, int) and not isinstance(acc, bool):
            counts[acc] += 1
    return dict(counts)


def select_account(
    state_dir: Path | str,
    accounts: list[int],
) -> int:
    """Select the least-loaded account from single on-disk job state (no concurrency cap)."""
    if not accounts:
        raise ValueError("No accounts configured")
    active = count_active_jobs_by_account(state_dir)
    return min(accounts, key=lambda acc: (active.get(acc, 0), accounts.index(acc)))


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
                "list_files/read_files/grep_files 及只读 git 查询（status/diff/log/show/rev-parse），"
            )
        elif mode == "content":
            work_clause = (
                "按 task_prompt 要求生成内容与产物（如需落盘用 write_file/edit_file），"
            )
        else:
            work_clause = (
                "用 list_files/read_files/grep_files 读文件，用 write_file/edit_file 修改，"
                "用 run_command 跑完所需检查与测试直至通过，"
            )
        prompt = (
            f"请调用 @{app_name} 的 claim_job(job_id=\"{job_id}\", attempt={attempt}) "
            f"读取任务规格与文件列表（所有工具调用均携带 attempt={attempt}）；"
            f"{work_clause}"
            f"完成后调用 submit_done(job_id=\"{job_id}\", attempt={attempt}, result={{...}}, summary_md=\"...\") 正式交卷。"
        )
        return _collapse_single_line(prompt)

    if backend == "dc":
        app_name = cfg.get("dc_app_name") or bridge_server.DEFAULT_DC_APP_NAME
        root_dir = str(job["root_dir"])
        if readonly:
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
    """Check whether Gemini web UI snapshot confirms Task (`任务`) mode is active."""
    if re.search(r'button "[^"]*(?:取消选择|移除|退出)[^"]*任务[^"]*"', snap):
        return True
    if re.search(
        r'button "任务"[^\n]*\[[^\]]*(?:pressed|selected|checked|active)',
        snap,
        re.IGNORECASE,
    ):
        return True
    if (
        clicked_task
        and find_ref(snap, r'button "任务"') is None
        and find_ref(snap, r'textbox "为 Gemini 输入提示"') is not None
    ):
        return True
    return False


def _is_model_selected(snap: str, want_label: str) -> bool:
    return (
        f"当前模式为“{want_label}”" in snap
        or f'当前模式为"{want_label}"' in snap
    )


def _dismiss_known_popups(
    runner: OrcaRunner, page_id: str, snap: str, sleep_fn: Callable[[float], None]
) -> bool:
    """Click known Gemini onboarding dialogs if present; return True if dismissed."""
    skip_ref = find_ref(snap, r'button "不关联内容应用，直接使用"')
    if skip_ref:
        runner(["click", "--page", page_id, "--element", skip_ref, "--json"])
        sleep_fn(0.6)
        return True
    cont_ref = find_ref(snap, r'button "继续"')
    if cont_ref and "将任务交给 Gemini" in snap:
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
    """Fast-path click sidebar `发起新对话`, falling back to `orca goto`."""
    try:
        snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        new_chat_ref = find_ref(snap, r'(?:link|button) "发起新对话"')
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
                if find_ref(snap_check, r'button "任务"') and cur != prev_chat_url:
                    return
    except Exception:
        pass
    runner(["goto", "--page", page_id, "--url", base_url, "--json"])


TASK_MODE_DOM_EXPR = (
    '[...document.querySelectorAll("button")].some('
    'b => /任务|Tasks?/i.test((b.innerText||"").trim()) && '
    'b.getAttribute("aria-pressed") === "true")'
)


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
    clicked_task: bool,
) -> bool:
    """Prefer real DOM aria-pressed check; fall back to snapshot check only when DOM returns None."""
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
    """Wait for `任务` button, click it, and strictly confirm Task mode activation."""
    task_ref = None
    snap = ""
    for _ in range(25):
        snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        if _dismiss_known_popups(runner, page_id, snap, sleep_fn):
            continue
        if _is_task_mode_confirmed(runner, page_id, snap, clicked_task=False):
            return snap
        task_ref = find_ref(snap, r'button "任务"')
        if task_ref:
            break
        sleep_fn(0.5)

    if not task_ref:
        raise RuntimeError(f"[{job_id}] missing 任务 button on page {page_id}")

    for attempt in range(3):
        runner(["click", "--page", page_id, "--element", task_ref, "--json"])
        sleep_fn(0.5)
        snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        if _dismiss_known_popups(runner, page_id, snap, sleep_fn):
            snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        if _is_task_mode_confirmed(runner, page_id, snap, clicked_task=True):
            return snap
        next_ref = find_ref(snap, r'button "任务"')
        if not next_ref:
            break
        task_ref = next_ref
        if attempt < 2:
            sleep_fn(0.5)

    raise RuntimeError(
        f"[{job_id}] failed to confirm 任务 mode activation on page {page_id}; aborting before send"
    )


def _ensure_model_selected(
    runner: OrcaRunner,
    page_id: str,
    job_id: str,
    snap: str,
    model: str,
    sleep_fn: Callable[[float], None],
) -> str:
    """Confirm target model (4 Neon / 4 Carbon) is active; abort before send on failure."""
    want_label = "Carbon" if str(model).lower() == "carbon" else "Neon"
    if _is_model_selected(snap, want_label):
        return snap

    mode_ref = find_ref(snap, r'button "打开模式选择器')
    if not mode_ref:
        raise RuntimeError(
            f"[{job_id}] missing model selector; cannot confirm model 4 {want_label} before send"
        )
    res = runner(["click", "--page", page_id, "--element", mode_ref, "--json"])
    lines = _effects_lines(res)
    mref = find_ref(lines, rf'menuitemradio "[^"]*4 {want_label}"') or find_ref(
        lines, rf'menuitemradio "[^"]*{want_label}"'
    )
    if not mref:
        snap2 = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
        mref = find_ref(snap2, rf'menuitemradio "[^"]*4 {want_label}"') or find_ref(
            snap2, rf'menuitemradio "[^"]*{want_label}"'
        )
    if not mref:
        raise RuntimeError(
            f"[{job_id}] target model option '4 {want_label}' not found; aborting before send"
        )
    runner(["click", "--page", page_id, "--element", mref, "--json"])
    sleep_fn(0.3)
    snap_after = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
    if not _is_model_selected(snap_after, want_label):
        raise RuntimeError(
            f"[{job_id}] model selector did not confirm 4 {want_label} after click; aborting before send"
        )
    return snap_after


def _verify_ready_before_send(
    runner: OrcaRunner,
    page_id: str,
    job_id: str,
    model: str,
) -> tuple[str, str]:
    """Verify Task mode active (real DOM aria-pressed preferred) + target model + textbox."""
    want_label = "Carbon" if str(model).lower() == "carbon" else "Neon"
    snap = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
    if not _is_task_mode_confirmed(runner, page_id, snap, clicked_task=True):
        raise RuntimeError(
            f"[{job_id}] pre-send verification failed: 任务 mode is no longer active; aborting before send"
        )
    if not _is_model_selected(snap, want_label):
        raise RuntimeError(
            f"[{job_id}] pre-send verification failed: target model 4 {want_label} is not selected on latest snapshot; aborting before send"
        )
    box_ref = find_ref(snap, r'textbox "为 Gemini 输入提示"')
    if not box_ref:
        raise RuntimeError(f"[{job_id}] missing prompt textbox on verified snapshot on page {page_id}")
    return snap, box_ref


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
) -> tuple[bool, dict[str, Any], int]:
    """Under shared per-job lock, verify state/deadline/activity and atomically bump attempt."""
    with bridge_server.job_lock(state_dir, job_id):
        latest = load_job_record(state_dir, job_id)
        cur_status = str(latest.get("status") or "").lower()
        if cur_status in TERMINAL_JOB_STATUSES:
            return False, latest, 0
        if read_verified_done(latest) is not None:
            latest["status"] = "done"
            latest.setdefault("finished_at", round(now_fn(), 3))
            save_job_record(state_dir, latest)
            return False, latest, 0

        now_pre = now_fn()
        eff_deadline = deadline_at if deadline_at is not None else latest.get("deadline_at")
        if (timeout_sec is not None and float(timeout_sec) <= 0) or (
            eff_deadline is not None and now_pre >= float(eff_deadline)
        ):
            latest["status"] = "timeout"
            latest["finished_at"] = round(now_pre, 3)
            save_job_record(state_dir, latest)
            return False, latest, 0

        cur_attempt = int(latest.get("active_attempt", latest.get("attempt", 0)) or 0)
        if expected_attempt is not None:
            if cur_attempt != int(expected_attempt):
                return False, latest, 0
            if max_retries is not None and cur_attempt > max(0, int(max_retries)):
                return False, latest, 0
            if str(latest.get("backend") or "bridge").lower() != "bridge":
                return False, latest, 0
            calls_now = count_bridge_calls(state_dir, job_id, attempt=cur_attempt)
            if calls_now > int(latest.get("baseline_calls", 0)):
                if cur_status != "running":
                    latest["status"] = "running"
                    save_job_record(state_dir, latest)
                return False, latest, 0

        next_attempt = cur_attempt + 1
        history = list(latest.get("history") or [])
        if latest.get("chat_url"):
            history.append(
                {
                    "attempt": cur_attempt,
                    "chat_url": latest.get("chat_url"),
                    "dispatched_at": latest.get("dispatched_at"),
                }
            )
        latest["active_attempt"] = next_attempt
        latest["attempt"] = next_attempt
        latest["attempts"] = next_attempt
        latest["account"] = account
        latest["history"] = history
        if eff_deadline is not None:
            latest["deadline_at"] = round(float(eff_deadline), 3)
        save_job_record(state_dir, latest)
        baseline_calls = count_bridge_calls(state_dir, job_id, attempt=next_attempt)
        return True, latest, baseline_calls


def fire_account_batch(
    account: int,
    jobs: list[dict[str, Any]],
    cfg: dict[str, Any],
    *,
    runner: OrcaRunner = run_orca,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
    lock_timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC,
    deadline_at: float | None = None,
    timeout_sec: float | None = None,
) -> list[dict[str, Any]]:
    """Dispatch all eligible jobs for one account via a single warm tab, then close it."""
    if not jobs:
        return []
    state_dir = Path(cfg["state_dir"])
    base_url = f"https://gemini.google.com/u/{account}/app?pli=1"
    results: list[dict[str, Any]] = []

    with AccountLock(state_dir, account, timeout_sec=lock_timeout_sec) as lock:
        # Reserve attempt under shared per-job lock BEFORE opening any browser tab.
        reserved: list[tuple[dict[str, Any], int]] = []
        for job in jobs:
            jid = job["job_id"]
            should_fire, record, baseline_calls = _reserve_job_attempt(
                state_dir,
                jid,
                account,
                now_fn=now_fn,
                deadline_at=deadline_at,
                timeout_sec=timeout_sec,
                expected_attempt=job.get("_retry_expected_attempt"),
                max_retries=job.get("_retry_max_retries"),
            )
            if should_fire:
                reserved.append((record, baseline_calls))
            else:
                results.append(record)

        if not reserved:
            return results

        tab = runner(["tab", "create", "--url", base_url, "--json"])
        page_id = tab["result"]["browserPageId"]
        prev_chat_url: str | None = None
        try:
            for idx, (latest, baseline_calls) in enumerate(reserved):
                lock.touch()
                jid = latest["job_id"]
                t0 = now_fn()
                eff_deadline = (
                    deadline_at if deadline_at is not None else latest.get("deadline_at")
                )

                if idx > 0:
                    _navigate_fresh_chat(runner, page_id, base_url, prev_chat_url, sleep_fn)

                try:
                    target_model = str(latest.get("model") or cfg.get("default_model") or "neon")
                    snap = _activate_task_mode(runner, page_id, jid, sleep_fn)
                    _ensure_model_selected(runner, page_id, jid, snap, target_model, sleep_fn)
                    # Single latest snapshot must simultaneously confirm Task mode + target model.
                    _, box_ref = _verify_ready_before_send(runner, page_id, jid, target_model)

                    dc_spec_file: Path | None = None
                    if str(latest.get("backend") or "bridge").lower() == "dc":
                        out_dir = Path(latest["output_dir"])
                        out_dir.mkdir(parents=True, exist_ok=True)
                        dc_spec_file = out_dir / "TASK_PROMPT.md"
                        bridge_server.atomic_write_text(
                            dc_spec_file, str(latest.get("task_prompt") or "") + "\n"
                        )

                    prompt = build_dispatch_prompt(latest, cfg, dc_task_spec_file=dc_spec_file)

                    fill_res = runner(
                        ["fill", "--page", page_id, "--element", box_ref, "--value-stdin", "--json"],
                        stdin_text=prompt,
                    )
                    lines = _effects_lines(fill_res)
                    send_ref = find_ref(lines, r'button "发送"')
                    if not send_ref:
                        snap_send = runner(["snapshot", "--page", page_id, "--interactive"])["text"]
                        send_ref = find_ref(snap_send, r'button "发送"')
                    if not send_ref:
                        raise RuntimeError(f"[{jid}] missing 发送 button on page {page_id}")
                except Exception as exc:
                    with bridge_server.job_lock(state_dir, jid):
                        cur_rec = load_job_record(state_dir, jid)
                        if str(cur_rec.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                            cur_rec["status"] = "failed"
                            cur_rec["error"] = str(exc)
                            cur_rec["finished_at"] = round(now_fn(), 3)
                            save_job_record(state_dir, cur_rec)
                    raise

                # Final pre-send deadline & terminal-state check right before clicking Send.
                now_before_send = now_fn()
                with bridge_server.job_lock(state_dir, jid):
                    cur_rec = load_job_record(state_dir, jid)
                    if str(cur_rec.get("status") or "").lower() in TERMINAL_JOB_STATUSES:
                        results.append(cur_rec)
                        continue
                    if (timeout_sec is not None and float(timeout_sec) <= 0) or (
                        eff_deadline is not None and now_before_send >= float(eff_deadline)
                    ):
                        cur_rec["status"] = "timeout"
                        cur_rec["finished_at"] = round(now_before_send, 3)
                        save_job_record(state_dir, cur_rec)
                        results.append(cur_rec)
                        continue

                runner(["click", "--page", page_id, "--element", send_ref, "--json"])

                chat_url: str | None = None
                for _ in range(30):
                    cur = str(
                        runner(["eval", "--page", page_id, "--expression", "location.href", "--json"])
                        .get("result", {})
                        .get("result", "")
                    )
                    if cur and CHAT_URL_RE.search(cur) and cur != prev_chat_url:
                        chat_url = cur
                        break
                    sleep_fn(0.4)

                now_sent = now_fn()
                fire_sec = round(max(0.0, now_sent - t0), 2)
                with bridge_server.job_lock(state_dir, jid):
                    updated = load_job_record(state_dir, jid)
                    cur_after = str(updated.get("status") or "").lower()
                    if cur_after not in TERMINAL_JOB_STATUSES:
                        if chat_url is not None:
                            updated["status"] = "dispatched"
                            updated["send_uncertain"] = False
                        else:
                            updated["status"] = "uncertain"
                            updated["send_uncertain"] = True
                    updated.update(
                        {
                            "account": account,
                            "chat_url": chat_url,
                            "fire_sec": fire_sec,
                            "dispatched_at": round(now_sent, 3),
                            "baseline_calls": baseline_calls,
                        }
                    )
                    save_job_record(state_dir, updated)
                prev_chat_url = chat_url or prev_chat_url
                results.append(updated)
        finally:
            try:
                runner(["tab", "close", "--page", page_id, "--json"])
            except Exception:
                pass

    return results


def dispatch_jobs(
    jobs: list[dict[str, Any]],
    cfg: dict[str, Any],
    *,
    runner: OrcaRunner = run_orca,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
    deadline_at: float | None = None,
    timeout_sec: float | None = None,
) -> list[dict[str, Any]]:
    """Dispatch jobs across accounts concurrently (one thread per distinct account)."""
    if not jobs:
        return []
    grouped: dict[int, list[dict[str, Any]]] = defaultdict(list)
    order_index = {job["job_id"]: idx for idx, job in enumerate(jobs)}
    for job in jobs:
        grouped[int(job["account"])].append(job)

    if len(grouped) == 1:
        acc, acc_jobs = next(iter(grouped.items()))
        dispatched = fire_account_batch(
            acc,
            acc_jobs,
            cfg,
            runner=runner,
            sleep_fn=sleep_fn,
            now_fn=now_fn,
            deadline_at=deadline_at,
            timeout_sec=timeout_sec,
        )
    else:
        dispatched = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(grouped)) as pool:
            futures = [
                pool.submit(
                    fire_account_batch,
                    acc,
                    acc_jobs,
                    cfg,
                    runner=runner,
                    sleep_fn=sleep_fn,
                    now_fn=now_fn,
                    deadline_at=deadline_at,
                    timeout_sec=timeout_sec,
                )
                for acc, acc_jobs in grouped.items()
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
    if status not in ACTIVE_JOB_STATUSES:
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


def wait_for_jobs(
    job_ids: list[str],
    cfg: dict[str, Any],
    *,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    retries: int = DEFAULT_RETRIES,
    watchdog_sec: float = DEFAULT_WATCHDOG_SEC,
    poll_sec: float = DEFAULT_POLL_SEC,
    runner: OrcaRunner = run_orca,
    dispatch_fn: Callable[..., list[dict[str, Any]]] = dispatch_jobs,
    now_fn: Callable[[], float] = time.time,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Poll jobs until verified DONE.json exists or timeout, with 35s bridge zero-call retry."""
    state_dir = Path(cfg["state_dir"])
    jobs_map: dict[str, dict[str, Any]] = {
        jid: load_job_record(state_dir, jid) for jid in job_ids
    }
    t_start = now_fn()
    deadline = t_start + float(timeout_sec)

    while True:
        now = now_fn()
        pending_ids: list[str] = []
        to_retry: list[dict[str, Any]] = []

        for jid in job_ids:
            job = load_job_record(state_dir, jid)
            jobs_map[jid] = job
            status = str(job.get("status") or "").lower()
            if status == "done":
                if read_verified_done(job) is None:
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
                continue
            if status in TERMINAL_JOB_STATUSES:
                continue

            verified_done = read_verified_done(job)
            if verified_done is not None:
                with bridge_server.job_lock(state_dir, jid):
                    cur = load_job_record(state_dir, jid)
                    if read_verified_done(cur) is not None:
                        cur["status"] = "done"
                        cur["finished_at"] = round(now, 3)
                        dispatched_at = float(cur.get("dispatched_at") or t_start)
                        cur["done_sec"] = round(max(0.0, now - dispatched_at), 2)
                        save_job_record(state_dir, cur)
                        jobs_map[jid] = cur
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

            if should_retry_zero_call(
                job,
                now=now,
                watchdog_sec=watchdog_sec,
                max_retries=retries,
                calls_count=calls_count,
                deadline_at=deadline,
            ):
                to_retry.append(
                    {
                        **job,
                        "_retry_expected_attempt": active_attempt,
                        "_retry_max_retries": retries,
                    }
                )

            pending_ids.append(jid)

        if to_retry and now < deadline and float(timeout_sec) > 0:
            retried = dispatch_fn(
                to_retry,
                cfg,
                runner=runner,
                sleep_fn=sleep_fn,
                now_fn=now_fn,
                deadline_at=deadline,
                timeout_sec=max(0.0, deadline - now),
            )
            for updated in retried:
                jobs_map[updated["job_id"]] = updated

        if not pending_ids:
            break

        if float(timeout_sec) <= 0 or now >= deadline:
            for jid in pending_ids:
                with bridge_server.job_lock(state_dir, jid):
                    job = load_job_record(state_dir, jid)
                    if str(job.get("status") or "").lower() not in TERMINAL_JOB_STATUSES:
                        if read_verified_done(job) is not None:
                            job["status"] = "done"
                        else:
                            job["status"] = "timeout"
                        job["finished_at"] = round(now, 3)
                        save_job_record(state_dir, job)
                        jobs_map[jid] = job
            break

        remaining = deadline - now
        sleep_fn(min(max(0.01, float(poll_sec)), max(0.01, remaining)))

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
    return {
        "ok": done_count == len(ordered_jobs),
        "total": len(ordered_jobs),
        "done_count": done_count,
        "failed_count": failed_count,
        "timeout_count": timeout_count,
        "uncertain_count": uncertain_count,
        "wall_sec": round(max(0.0, now_fn() - t_start), 2),
        "jobs": [_summarize_job(j, state_dir) for j in ordered_jobs],
    }


def _summarize_job(job: dict[str, Any], state_dir: Path | str) -> dict[str, Any]:
    jid = job["job_id"]
    done_file = done_file_for_job(job)
    summary_file = summary_file_for_job(job)
    verified = read_verified_done(job) is not None
    status = str(job.get("status") or "unknown")
    if status in POLLABLE_JOB_STATUSES and verified:
        status = "done"
    elif status == "done" and not verified:
        status = "failed"
    dispatched_at = job.get("dispatched_at")
    finished_at = job.get("finished_at")
    elapsed_sec = None
    if isinstance(dispatched_at, (int, float)) and dispatched_at > 0:
        end_t = float(finished_at) if isinstance(finished_at, (int, float)) else time.time()
        elapsed_sec = round(max(0.0, end_t - float(dispatched_at)), 2)

    return {
        "job_id": jid,
        "status": status,
        "send_uncertain": bool(job.get("send_uncertain", False)),
        "mode": job.get("mode"),
        "model": job.get("model"),
        "backend": job.get("backend"),
        "readonly": bool(job.get("readonly", False)),
        "account": job.get("account"),
        "root_dir": job.get("root_dir"),
        "output_dir": job.get("output_dir"),
        "done_file": str(done_file),
        "done_exists": verified,
        "summary_file": str(summary_file),
        "chat_url": job.get("chat_url"),
        "attempt": int(job.get("active_attempt", job.get("attempt", 0)) or 0),
        "attempts": int(job.get("attempts", 0)),
        "calls_count": count_bridge_calls(state_dir, jid),
        "elapsed_sec": elapsed_sec,
    }


def prepare_job_record(
    spec: dict[str, Any],
    cfg: dict[str, Any],
    *,
    default_model: str | None = None,
    default_backend: str | None = None,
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
        readonly = bool(spec["readonly"])
    else:
        readonly = mode == "review"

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

    # Validate readonly output boundary BEFORE creating output_dir.
    if readonly:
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
        account = select_account(state_dir, accounts)
    else:
        if isinstance(acc_raw, bool):
            raise ValueError(f"Job {job_id}: invalid account {acc_raw!r}")
        account = int(acc_raw)
        if account not in accounts:
            raise ValueError(
                f"Job {job_id}: account {account} is not configured or is disabled "
                f"(enabled accounts: {accounts})"
            )

    record = {
        "job_id": job_id,
        "mode": mode,
        "model": model,
        "backend": backend,
        "readonly": readonly,
        "allow_git_push": bool(spec.get("allow_git_push", False)),
        "allow_commands": bool(spec.get("allow_commands", True)),
        "account": account,
        "root_dir": str(root_dir),
        "output_dir": str(output_dir),
        "done_file": str(done_file),
        "summary_file": str(output_dir / "SUMMARY.md"),
        "task_prompt": task_prompt,
        "status": "queued",
        "created_at": round(time.time(), 3),
        "attempt": 0,
        "active_attempt": 0,
        "attempts": 0,
    }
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


def run_doctor(
    cfg: dict[str, Any],
    *,
    runner: OrcaRunner = run_orca,
    dc_checker: Callable[[], dict[str, Any]] = _check_dc_remote_process,
) -> dict[str, Any]:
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
    orca = _check_orca(runner=runner)
    dc_remote = dc_checker()

    keeper_path = Path(cfg["state_dir"]) / "keeper-status.json"
    keeper: dict[str, Any] = {"present": False}
    if keeper_path.is_file():
        try:
            keeper = {"present": True, "status": json.loads(keeper_path.read_text(encoding="utf-8"))}
        except (OSError, json.JSONDecodeError) as exc:
            keeper = {"present": True, "error": str(exc)}

    overall_ok = bool(config_ok and healthz["ok"] and public["ok"] and orca["ok"])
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


def _cmd_run(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    spec: dict[str, Any] = {
        "job_id": args.job_id,
        "mode": args.mode,
        "model": args.model,
        "worktree": args.worktree,
        "readonly": True if args.readonly else (True if args.mode == "review" else False),
        "task": args.task,
        "task_file": args.task_file,
        "account": args.account,
        "backend": args.backend,
        "output_dir": args.output_dir,
        "allow_git_push": bool(args.allow_git_push),
        "allow_commands": not bool(args.no_commands),
    }
    job = prepare_job_record(spec, cfg)
    deadline_at = None if args.async_mode else (time.time() + float(args.timeout))
    timeout_opt = None if args.async_mode else float(args.timeout)
    dispatched = dispatch_jobs(
        [job], cfg, deadline_at=deadline_at, timeout_sec=timeout_opt
    )
    if args.async_mode:
        state_dir = Path(cfg["state_dir"])
        summary = {
            "ok": True,
            "async": True,
            "jobs": [_summarize_job(j, state_dir) for j in dispatched],
        }
        j0 = summary["jobs"][0]
        _emit(
            summary,
            args.json,
            [
                f"{j0['status'].upper()} {j0['job_id']} account=u/{j0['account']} model={j0['model']} "
                f"backend={j0['backend']} chat={j0['chat_url']}",
                f"output_dir={j0['output_dir']}",
            ],
        )
        return 0

    remaining = max(0.0, (deadline_at - time.time())) if deadline_at is not None else float(args.timeout)
    result = wait_for_jobs(
        [job["job_id"]],
        cfg,
        timeout_sec=remaining,
        retries=args.retries,
        watchdog_sec=args.watchdog_sec,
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


def _cmd_batch(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    manifest_path = Path(args.jobs_file).expanduser()
    raw = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    items = raw["jobs"] if isinstance(raw, dict) and isinstance(raw.get("jobs"), list) else raw
    if not isinstance(items, list) or not items:
        raise ValueError(f"Batch manifest must be a non-empty list of jobs: {manifest_path}")

    prepared = [
        prepare_job_record(
            item,
            cfg,
            default_model=args.model,
            default_backend=args.backend,
        )
        for item in items
    ]
    deadline_at = None if args.async_mode else (time.time() + float(args.timeout))
    timeout_opt = None if args.async_mode else float(args.timeout)
    dispatched = dispatch_jobs(
        prepared, cfg, deadline_at=deadline_at, timeout_sec=timeout_opt
    )
    state_dir = Path(cfg["state_dir"])
    if args.async_mode:
        summary = {
            "ok": True,
            "async": True,
            "total": len(dispatched),
            "jobs": [_summarize_job(j, state_dir) for j in dispatched],
        }
        lines = [f"DISPATCHED {len(dispatched)} jobs (async):"] + [
            f"  - {j['job_id']} [{j['status']}] u/{j['account']} {j['model']} {j['backend']} {j['chat_url']}"
            for j in summary["jobs"]
        ]
        _emit(summary, args.json, lines)
        return 0

    remaining = max(0.0, (deadline_at - time.time())) if deadline_at is not None else float(args.timeout)
    result = wait_for_jobs(
        [j["job_id"] for j in dispatched],
        cfg,
        timeout_sec=remaining,
        retries=args.retries,
        watchdog_sec=args.watchdog_sec,
    )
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
    state_dir = Path(cfg["state_dir"])
    job_ids = _collect_wait_job_ids(args, state_dir)
    result = wait_for_jobs(
        job_ids,
        cfg,
        timeout_sec=args.timeout,
        retries=args.retries,
        watchdog_sec=args.watchdog_sec,
        poll_sec=args.poll_sec,
    )
    lines = [
        f"WAIT {result['done_count']}/{result['total']} done "
        f"(failed={result['failed_count']} timeout={result['timeout_count']} uncertain={result['uncertain_count']}) "
        f"in {result['wall_sec']}s"
    ] + [
        f"  - {j['job_id']} [{j['status']}] u/{j['account']} attempts={j['attempts']} calls={j['calls_count']}"
        for j in result["jobs"]
    ]
    _emit(result, args.json, lines)
    return 0 if result["ok"] else 1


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
        f"  orca         : {'OK' if c['orca']['ok'] else 'FAIL'} (tabs={c['orca'].get('open_tabs', c['orca'].get('error'))})",
        f"  dc_remote    : {'RUNNING' if c['dc_remote'].get('running') else 'STOPPED'} (fallback backend)",
    ]
    _emit(report, args.json, lines)
    return 0 if report["ok"] else 1


def build_arg_parser() -> argparse.ArgumentParser:
    common_cfg = argparse.ArgumentParser(add_help=False)
    common_cfg.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help="Path to external config.json (overrides GWW_CONFIG).",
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
    p_run.add_argument("--async", dest="async_mode", action="store_true", help="Return immediately after firing.")
    p_run.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SEC)
    p_run.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    p_run.add_argument("--watchdog-sec", type=int, default=DEFAULT_WATCHDOG_SEC)
    p_run.add_argument("--job-id", default=None, help="Optional custom job_id.")
    p_run.add_argument("--allow-git-push", action="store_true", help="Explicitly allow git push for this job.")
    p_run.add_argument("--no-commands", action="store_true", help="Disable run_command entirely for this job.")
    p_run.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_batch = sub.add_parser("batch", parents=[common_cfg], help="Dispatch a concurrent batch from manifest JSON.")
    p_batch.add_argument("--jobs-file", required=True, help="JSON file containing job list or {\"jobs\": [...]}.")
    p_batch.add_argument("--model", choices=VALID_MODELS, default=None)
    p_batch.add_argument("--backend", choices=VALID_BACKENDS, default=None)
    p_batch.add_argument("--async", dest="async_mode", action="store_true", help="Return immediately after firing.")
    p_batch.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SEC)
    p_batch.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    p_batch.add_argument("--watchdog-sec", type=int, default=DEFAULT_WATCHDOG_SEC)
    p_batch.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_wait = sub.add_parser("wait", parents=[common_cfg], help="Wait for async jobs with 35s bridge zero-call retry.")
    p_wait.add_argument("job_ids", nargs="*", help="Optional positional job IDs.")
    p_wait.add_argument("--job-id", action="append", default=[], help="Job ID(s) to wait on (repeatable or comma-separated).")
    p_wait.add_argument("--all-active", action="store_true", help="Wait for all currently active jobs.")
    p_wait.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SEC)
    p_wait.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    p_wait.add_argument("--watchdog-sec", type=int, default=DEFAULT_WATCHDOG_SEC)
    p_wait.add_argument("--poll-sec", type=float, default=DEFAULT_POLL_SEC)
    p_wait.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_status = sub.add_parser("status", parents=[common_cfg], help="Inspect registered jobs and telemetry.")
    p_status.add_argument("--job-id", action="append", default=[], help="Filter specific job_id (repeatable).")
    p_status.add_argument("--active-only", action="store_true", help="Show only unfinished active jobs.")
    p_status.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_doctor = sub.add_parser("doctor", parents=[common_cfg], help="Check bridge, public MCP ping, Orca, and DC fallback.")
    p_doctor.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    cfg = bridge_server.load_config(getattr(args, "config", None))

    if args.command == "run":
        return _cmd_run(args, cfg)
    if args.command == "batch":
        return _cmd_batch(args, cfg)
    if args.command == "wait":
        return _cmd_wait(args, cfg)
    if args.command == "status":
        return _cmd_status(args, cfg)
    if args.command == "doctor":
        return _cmd_doctor(args, cfg)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
