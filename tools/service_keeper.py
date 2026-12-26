#!/usr/bin/env python3
"""Lightweight resident supervisor for the local MCP bridge and reverse SSH tunnel.

Keeps `bridge_server.py` and (unless `--no-tunnel` is set) the reverse `ssh -R`
tunnel alive with overflow-safe exponential backoff reconnect, writes periodic
redacted status to `<state_dir>/keeper-status.json`, and terminates full child
process trees on shutdown (Win32 Job Object + taskkill fallback on Windows;
process-group kill on POSIX).

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable
import urllib.request

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import bridge_server  # noqa: E402
import cdp_driver  # noqa: E402
import web_worker  # noqa: E402
import orca_notifications  # noqa: E402

BRIDGE_SCRIPT = _HERE / "bridge_server.py"
DEFAULT_STATUS_INTERVAL_SEC = 10.0
DEFAULT_POLL_INTERVAL_SEC = 1.0
DEFAULT_BACKOFF_BASE_SEC = 2.0
DEFAULT_BACKOFF_CAP_SEC = 60.0
MAX_BACKOFF_EXPONENT = 20
HEALTHY_UPTIME_RESET_SEC = 30.0
DEFAULT_RESCUE_INTERVAL_SEC = 60.0
DEFAULT_RESCUE_IDLE_SEC = 180.0
DEFAULT_RESCUE_MAX_NUDGES = 3
DEFAULT_RESCUE_MAX_JOBS = 2
DEFAULT_RESCUE_LOCK_TIMEOUT_SEC = 2.0
DEFAULT_RESCUE_RENDER_TIMEOUT_SEC = 8.0
DEFAULT_NOTIFICATION_FLUSH_INTERVAL_SEC = 5.0
DEFAULT_ORPHAN_TAB_SWEEP_INTERVAL_SEC = 60.0
DEFAULT_STALE_REAP_SEC = 3600.0
DEFAULT_DEADLINE_REAP_GRACE_SEC = web_worker.DEFAULT_DEADLINE_REAP_GRACE_SEC
DEFAULT_BROWSER_PROBE_TIMEOUT_SEC = cdp_driver.DEFAULT_CDP_PROBE_TIMEOUT_SEC
DEFAULT_ADOPTED_PROBE_MISS_THRESHOLD = 3
DEFAULT_MANAGED_WEDGED_THRESHOLD = 10
DEFAULT_WS_REVERIFY_INTERVAL_SEC = 60.0
DEFAULT_SPAWN_PORT_VERIFY_GRACE_SEC = 30.0
DEFAULT_PROBE_REFRESH_INTERVAL_SEC = 10.0


def compute_backoff(
    consecutive_failures: int,
    *,
    base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
    cap_sec: float = DEFAULT_BACKOFF_CAP_SEC,
) -> float:
    """Compute overflow-safe exponential reconnect backoff capped at `cap_sec`."""
    failures = int(consecutive_failures)
    if failures <= 0:
        return 0.0
    exp = min(max(failures - 1, 0), MAX_BACKOFF_EXPONENT)
    delay = float(base_sec) * (2**exp)
    return float(min(delay, float(cap_sec)))


def build_bridge_command(
    cfg: dict[str, Any], *, python_executable: str | None = None
) -> list[str]:
    """Build bridge_server argv without ever placing secret_path on the command line."""
    bridge_server.validate_secret_path(cfg.get("secret_path", ""))
    exe = python_executable or sys.executable
    cmd = [
        exe,
        "-B",
        str(BRIDGE_SCRIPT),
        "--host",
        str(cfg["local_host"]),
        "--port",
        str(int(cfg["local_port"])),
        "--state-dir",
        str(cfg["state_dir"]),
    ]
    if cfg.get("config_exists") and cfg.get("config_path"):
        cmd.extend(["--config", str(cfg["config_path"])])
    return cmd


def build_tunnel_command(cfg: dict[str, Any]) -> list[str]:
    ssh_host = str(cfg.get("remote_ssh_host") or "").strip()
    if not ssh_host:
        raise ValueError(
            "remote_ssh_host is empty in config; set 'remote_ssh_host' or pass --no-tunnel"
        )
    local_port = int(cfg["local_port"])
    remote_port = int(cfg.get("remote_port", local_port))
    return [
        "ssh",
        "-N",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=20",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ExitOnForwardFailure=yes",
        "-R",
        f"127.0.0.1:{remote_port}:127.0.0.1:{local_port}",
        ssh_host,
    ]


def probe_local_healthz(host: str, port: int, timeout: float = 3.0) -> bool:
    url = f"http://{host}:{port}/healthz"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8"))
            return bool(data.get("ok"))
    except Exception:
        return False


class ManagedProcess:
    """Supervises one child process with overflow-safe backoff and full tree cleanup."""

    def __init__(
        self,
        name: str,
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        popen_fn: Callable[..., Any] = subprocess.Popen,
        now_fn: Callable[[], float] = time.time,
        backoff_base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
        backoff_cap_sec: float = DEFAULT_BACKOFF_CAP_SEC,
        healthy_reset_sec: float = HEALTHY_UPTIME_RESET_SEC,
    ) -> None:
        self.name = name
        self.cmd = list(cmd)
        self.env = dict(env) if env is not None else None
        self._popen = popen_fn
        self._now = now_fn
        self.backoff_base_sec = backoff_base_sec
        self.backoff_cap_sec = backoff_cap_sec
        self.healthy_reset_sec = healthy_reset_sec

        self.proc: Any = None
        self._proc_creation_time: int | None = None
        self._job_obj: bridge_server.WindowsJobObject | None = None
        self.started_at: float | None = None
        self.next_restart_at: float = 0.0
        self.consecutive_failures: int = 0
        self.restarts: int = 0
        self.last_exit_code: int | None = None
        self.last_error: str | None = None

    def is_running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _spawn(self) -> Any:
        if self._popen is subprocess.Popen:
            kwargs: dict[str, Any] = {}
            if self.env is not None:
                kwargs["env"] = self.env
            if os.name != "nt":
                kwargs["start_new_session"] = True
            proc = subprocess.Popen(self.cmd, **kwargs)
            if os.name == "nt":
                job_obj = bridge_server.WindowsJobObject()
                if job_obj.assign(proc):
                    self._job_obj = job_obj
                else:
                    job_obj.close()
            return proc
        return self._popen(self.cmd)

    def tick(self) -> None:
        now = self._now()
        if self.proc is not None:
            rc = self.proc.poll()
            if rc is None:
                return
            uptime = (now - self.started_at) if self.started_at else 0.0
            self.last_exit_code = int(rc)
            self.proc = None
            if self._job_obj is not None:
                self._job_obj.close()
                self._job_obj = None
            self.started_at = None
            if uptime >= self.healthy_reset_sec:
                self.consecutive_failures = 1
            else:
                self.consecutive_failures += 1
            delay = compute_backoff(
                self.consecutive_failures,
                base_sec=self.backoff_base_sec,
                cap_sec=self.backoff_cap_sec,
            )
            self.next_restart_at = now + delay
            sys.stderr.write(
                f"[keeper] {self.name} exited rc={rc} after {uptime:.1f}s; "
                f"restarting in {delay:.1f}s\n"
            )
            sys.stderr.flush()
            return

        if now < self.next_restart_at:
            return

        try:
            self.proc = self._spawn()
            self.started_at = now
            self.last_error = None
            if self.last_exit_code is not None or self.restarts > 0:
                self.restarts += 1
            sys.stderr.write(
                f"[keeper] started {self.name} pid={getattr(self.proc, 'pid', None)}\n"
            )
            sys.stderr.flush()
        except OSError as exc:
            self.proc = None
            if self._job_obj is not None:
                self._job_obj.close()
                self._job_obj = None
            self.started_at = None
            self.last_error = str(exc)
            self.consecutive_failures += 1
            delay = compute_backoff(
                self.consecutive_failures,
                base_sec=self.backoff_base_sec,
                cap_sec=self.backoff_cap_sec,
            )
            self.next_restart_at = now + delay
            sys.stderr.write(
                f"[keeper] failed to spawn {self.name}: {exc}; retrying in {delay:.1f}s\n"
            )
            sys.stderr.flush()

    def stop(self, timeout_sec: float = 5.0) -> bool:
        """Stop child process tree; retain handle & last_error if termination fails."""
        proc = self.proc
        if proc is None:
            if self._job_obj is not None:
                self._job_obj.close()
                self._job_obj = None
            return True

        job_obj = self._job_obj
        self._job_obj = None
        exited, err = bridge_server.terminate_process_tree(
            proc,
            job_obj=job_obj,
            graceful_timeout=timeout_sec,
            kill_timeout=3.0,
        )
        if exited:
            rc = proc.poll()
            if rc is not None:
                self.last_exit_code = int(rc)
            self.proc = None
            return True

        # Retain live process reference & record cleanup error rather than silently dropping it.
        if job_obj is not None and getattr(job_obj, "handle", None):
            self._job_obj = job_obj
        self.last_error = err or f"failed to terminate {self.name} pid={getattr(proc, 'pid', None)}"
        sys.stderr.write(f"[keeper] ERROR stopping {self.name}: {self.last_error}\n")
        sys.stderr.flush()
        return False

    def status_dict(self) -> dict[str, Any]:
        running = self.is_running()
        now = self._now()
        return {
            "name": self.name,
            "running": running,
            "pid": getattr(self.proc, "pid", None) if running else None,
            "uptime_sec": round(max(0.0, now - self.started_at), 1)
            if (running and self.started_at)
            else 0.0,
            "restarts": self.restarts,
            "consecutive_failures": self.consecutive_failures,
            "backoff_sec": round(max(0.0, self.next_restart_at - now), 1)
            if not running
            else 0.0,
            "last_exit_code": self.last_exit_code,
            "last_error": self.last_error,
        }


class ManagedAccountBrowser:
    """Supervises one per-account isolated Mode B Chrome instance in `cdp` mode.

    Safety invariants:
      - External `cdp_endpoints` are probe-only (never launched, pushed, or killed).
      - Active `login_acct_<N>.marker` prevents force-launch, Z-order push, and stop.
      - Already-live CDP ports are adopted without spawning duplicates and not killed on stop.
      - Only self-spawned local isolated Chrome instances are stopped on keeper shutdown.
    """

    def __init__(
        self,
        account: int,
        manager: cdp_driver.ChromeAccountManager,
        *,
        popen_fn: Callable[..., Any] = subprocess.Popen,
        probe_fn: Callable[[int], dict[str, Any]] | None = None,
        verify_ownership_fn: Callable[[int, dict[str, Any]], tuple[bool, int | None, str]] | None = None,
        listener_check_fn: Callable[[int], tuple[str, int | None, str]] | None = None,
        is_descendant_fn: Callable[[int, int], bool | None] | None = None,
        now_fn: Callable[[], float] = time.time,
        backoff_base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
        backoff_cap_sec: float = DEFAULT_BACKOFF_CAP_SEC,
        healthy_reset_sec: float = HEALTHY_UPTIME_RESET_SEC,
        probe_timeout_sec: float = DEFAULT_BROWSER_PROBE_TIMEOUT_SEC,
        adopted_miss_threshold: int = DEFAULT_ADOPTED_PROBE_MISS_THRESHOLD,
        managed_wedged_threshold: int = DEFAULT_MANAGED_WEDGED_THRESHOLD,
        ws_reverify_interval_sec: float = DEFAULT_WS_REVERIFY_INTERVAL_SEC,
        spawn_port_verify_grace_sec: float = DEFAULT_SPAWN_PORT_VERIFY_GRACE_SEC,
        probe_refresh_interval_sec: float = DEFAULT_PROBE_REFRESH_INTERVAL_SEC,
    ) -> None:
        self.account = int(account)
        self.name = f"chrome-acct-{self.account}"
        self.manager = manager
        self._popen = popen_fn
        self._probe_fn = probe_fn
        self._verify_ownership_fn = verify_ownership_fn
        self._listener_check_fn = listener_check_fn
        self._is_descendant_fn = is_descendant_fn
        self._now = now_fn
        self.backoff_base_sec = backoff_base_sec
        self.backoff_cap_sec = backoff_cap_sec
        self.healthy_reset_sec = healthy_reset_sec
        self.probe_timeout_sec = max(0.1, float(probe_timeout_sec))
        self.adopted_miss_threshold = max(1, int(adopted_miss_threshold))
        self.managed_wedged_threshold = max(1, int(managed_wedged_threshold))
        self.ws_reverify_interval_sec = max(0.0, float(ws_reverify_interval_sec))
        self.spawn_port_verify_grace_sec = max(0.0, float(spawn_port_verify_grace_sec))
        self.probe_refresh_interval_sec = max(0.0, float(probe_refresh_interval_sec))

        self.proc: Any = None
        self._proc_creation_time: int | None = None
        self._job_obj: bridge_server.WindowsJobObject | None = None
        self.started_at: float | None = None
        self.next_restart_at: float = 0.0
        self.consecutive_failures: int = 0
        self.restarts: int = 0
        self.last_exit_code: int | None = None
        self.last_error: str | None = None
        self.adopted: bool = False
        self._adopted_miss_count: int = 0
        self._managed_busy_misses: int = 0
        self._adopted_pid: int | None = None
        self._adopted_ws_url: str | None = None
        self._last_ws_verified_at: float | None = None
        self._last_spawn_port_check_at: float = 0.0
        self._last_probe_at: float | None = None
        self.last_probe: dict[str, Any] = {}
        self._zorder_pending: bool = False

    def _reset_adopted_state(self) -> None:
        self.adopted = False
        self._adopted_miss_count = 0
        self._managed_busy_misses = 0
        self._adopted_pid = None
        self._adopted_ws_url = None
        self._last_ws_verified_at = None

    def _is_descendant(self, child_pid: int, ancestor_pid: int) -> bool | None:
        if self._is_descendant_fn is not None:
            return self._is_descendant_fn(child_pid, ancestor_pid)
        return cdp_driver.is_pid_descendant_of(child_pid, ancestor_pid)

    def _check_port_listener(self) -> tuple[str, int | None, str] | None:
        if self._listener_check_fn is not None:
            return self._listener_check_fn(self.account)
        if self._probe_fn is None:
            return self.manager.check_local_port_listener(self.account)
        return None

    def _verify_adopted_ownership(
        self, probe: dict[str, Any], *, verify_ws: bool = True
    ) -> tuple[bool, int | None, str]:
        acc = self.account
        if self._verify_ownership_fn is not None:
            ok, pid, reason = self._verify_ownership_fn(acc, probe)
            return bool(ok), (int(pid) if isinstance(pid, int) and not isinstance(pid, bool) else None), str(reason or "ownership_mismatch")
        if self._probe_fn is None:
            ok, pid, reason = self.manager.verify_local_endpoint_ownership(
                acc, probe, verify_ws=verify_ws, timeout=self.probe_timeout_sec
            )
            return bool(ok), pid, str(reason or "ownership_mismatch")
        if probe.get("ownership_ok") is False:
            return False, None, str(probe.get("ownership_error") or "ownership_rejected")
        raw_pid = probe.get("pid")
        pid_val = int(raw_pid) if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) else None
        return True, pid_val, "verified"

    def _probe(self) -> dict[str, Any]:
        if self._probe_fn is not None:
            res = self._probe_fn(self.account)
        else:
            res = self.manager.probe_account(self.account, timeout=self.probe_timeout_sec)
        self.last_probe = dict(res) if isinstance(res, dict) else {"ok": False}
        self._last_probe_at = self._now()
        return self.last_probe

    def _probe_if_due(self, now: float) -> dict[str, Any] | None:
        if self._last_probe_at is not None:
            elapsed = now - self._last_probe_at
            if 0.0 <= elapsed < self.probe_refresh_interval_sec:
                return None
        return self._probe()

    def _maybe_reap_duplicate_shell_proc(self, now: float) -> bool:
        """Clean up a self-spawned duplicate shell if another verified managed Chrome owns the port."""
        acc = self.account
        proc = self.proc
        if proc is None or self.started_at is None:
            return False
        if (now - self.started_at) < self.spawn_port_verify_grace_sec:
            return False
        if cdp_driver.is_login_active(self.manager.state_dir, acc):
            return False
        # Skip pure mock processes unless an explicit listener_check_fn was injected for testing.
        if self._listener_check_fn is None and (
            self._probe_fn is not None or self._popen is not subprocess.Popen
        ):
            return False
        check_interval = min(10.0, max(1.0, self.spawn_port_verify_grace_sec))
        if self._last_spawn_port_check_at > 0.0 and (now - self._last_spawn_port_check_at) < check_interval:
            return False
        self._last_spawn_port_check_at = now

        listener_info = self._check_port_listener()
        if listener_info is None:
            return False
        l_state, l_pid, _l_reason = listener_info
        proc_pid = getattr(proc, "pid", None)
        if (
            l_state != "managed"
            or not isinstance(l_pid, int)
            or isinstance(l_pid, bool)
            or not isinstance(proc_pid, int)
            or isinstance(proc_pid, bool)
            or l_pid == proc_pid
        ):
            return False

        # Lineage check: NEVER terminate proc if listener l_pid is a descendant of proc_pid or unknown!
        desc = self._is_descendant(l_pid, proc_pid)
        if desc is not False:
            self.manager._clear_pid_record_if_pid(acc, proc_pid)
            self.proc = None
            self._proc_creation_time = None
            self._zorder_pending = False
            self.started_at = None
            self._last_spawn_port_check_at = 0.0
            if self._job_obj is not None:
                self._job_obj.close()
                self._job_obj = None
            self.consecutive_failures = 0
            self.next_restart_at = 0.0
            self.last_error = None
            sys.stderr.write(
                f"[keeper] detached launcher proc pid={proc_pid} because listener pid={l_pid} is descendant/unknown\n"
            )
            sys.stderr.flush()
            return True

        # Verify self.proc PID was not reused before terminating the independent duplicate shell.
        if self._proc_creation_time is not None and isinstance(proc, subprocess.Popen):
            cur_ct = cdp_driver.get_process_creation_time(proc_pid)
            if cur_ct is None or cur_ct != self._proc_creation_time:
                self.manager._clear_pid_record_if_pid(acc, proc_pid)
                self.proc = None
                self._proc_creation_time = None
                self._zorder_pending = False
                self.started_at = None
                self._last_spawn_port_check_at = 0.0
                if self._job_obj is not None:
                    self._job_obj.close()
                    self._job_obj = None
                return True

        acct_lock = web_worker.AccountLock(
            self.manager.state_dir, acc, timeout_sec=0.15, poll_sec=0.02
        )
        try:
            acct_lock.acquire()
        except TimeoutError:
            return False

        try:
            if cdp_driver.is_login_active(self.manager.state_dir, acc):
                return False
            recheck_listener = self._check_port_listener()
            if recheck_listener is None:
                return False
            rl_state, rl_pid, _rl_reason = recheck_listener
            if (
                rl_state != "managed"
                or not isinstance(rl_pid, int)
                or isinstance(rl_pid, bool)
                or rl_pid == proc_pid
            ):
                return False
            if rl_pid != l_pid and self._is_descendant(rl_pid, proc_pid) is not False:
                return False

            if self._job_obj is not None:
                self._job_obj.close()
                self._job_obj = None

            # Terminate ONLY the single duplicate shell process (never terminate_process_tree!).
            err: str | None = None
            try:
                if proc.poll() is None:
                    proc.terminate()
                    if proc.poll() is None and hasattr(proc, "wait"):
                        try:
                            proc.wait(timeout=3.0)
                        except subprocess.TimeoutExpired:
                            pass
                    if proc.poll() is None and hasattr(proc, "kill"):
                        proc.kill()
                        if hasattr(proc, "wait"):
                            try:
                                proc.wait(timeout=2.0)
                            except subprocess.TimeoutExpired:
                                pass
            except Exception as exc:
                err = str(exc)

            exited = proc.poll() is not None
            if exited:
                self.manager._clear_pid_record_if_pid(acc, proc_pid)
                rc = proc.poll()
                if rc is not None:
                    self.last_exit_code = int(rc)
                self.proc = None
                self._proc_creation_time = None
                self._zorder_pending = False
                self.started_at = None
                self._last_spawn_port_check_at = 0.0
                self.consecutive_failures = 0
                self.next_restart_at = 0.0
                self.last_error = None
                sys.stderr.write(
                    f"[keeper] cleaned duplicate shell {self.name} pid={proc_pid}; "
                    f"port {self.manager.account_port(acc)} is served by managed pid={rl_pid}\n"
                )
                sys.stderr.flush()
                return True

            raw_err = err or f"failed to clean duplicate shell {self.name} pid={proc_pid}"
            self.last_error = cdp_driver.redact_urls_in_text(
                raw_err, extra_urls=[self.manager.endpoint_url(acc)]
            )
            sys.stderr.write(f"[keeper] WARNING {self.name}: {self.last_error}\n")
            sys.stderr.flush()
            return False
        finally:
            acct_lock.release()

    def is_managed_running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def tick(self) -> None:
        now = self._now()
        acc = self.account

        # 1. External endpoint: probe-only, never manage lifecycle.
        if self.manager.is_external(acc):
            self._probe()
            return

        # 2. Check existing managed child process state.
        if self.proc is not None:
            rc = self.proc.poll()
            if rc is None:
                if self._maybe_reap_duplicate_shell_proc(now):
                    return
                if self._zorder_pending and not cdp_driver.is_login_active(self.manager.state_dir, acc):
                    pid = getattr(self.proc, "pid", None)
                    if self.manager.push_account_to_bottom(acc, pid=pid) > 0:
                        self._zorder_pending = False
                self._probe_if_due(now)
                return
            uptime = (now - self.started_at) if self.started_at else 0.0
            self.last_exit_code = int(rc)
            self.proc = None
            self._proc_creation_time = None
            self._zorder_pending = False
            self._last_spawn_port_check_at = 0.0
            if self._job_obj is not None:
                self._job_obj.close()
                self._job_obj = None
            self.started_at = None
            if uptime >= self.healthy_reset_sec:
                self.consecutive_failures = 1
            else:
                self.consecutive_failures += 1
            delay = compute_backoff(
                self.consecutive_failures,
                base_sec=self.backoff_base_sec,
                cap_sec=self.backoff_cap_sec,
            )
            self.next_restart_at = now + delay
            sys.stderr.write(
                f"[keeper] {self.name} exited rc={rc} after {uptime:.1f}s; "
                f"restarting in {delay:.1f}s\n"
            )
            sys.stderr.flush()
            return

        # 3. Respect active interactive login marker: never force-launch or push to bottom.
        if cdp_driver.is_login_active(self.manager.state_dir, acc):
            self._probe()
            return

        # 4. Lock-free read-only probe, ownership check, and local port listener check.
        #    Never hold AccountLock(acc) across 6-12s HTTP/WS probes!
        probe = self._probe()
        if probe.get("ok"):
            ws_url = str(probe.get("ws_url") or "")
            need_ws_verify = not (
                self.adopted
                and self._adopted_pid is not None
                and bool(ws_url)
                and self._adopted_ws_url == ws_url
                and self._last_ws_verified_at is not None
                and 0.0 <= (now - self._last_ws_verified_at) < self.ws_reverify_interval_sec
            )
            owned_ok, owned_pid, owned_reason = self._verify_adopted_ownership(
                probe, verify_ws=need_ws_verify
            )
            if owned_ok:
                self.adopted = True
                self._adopted_miss_count = 0
                self._managed_busy_misses = 0
                self.consecutive_failures = 0
                self.next_restart_at = 0.0
                self.last_error = None
                if owned_pid is not None:
                    self._adopted_pid = owned_pid
                if ws_url:
                    self._adopted_ws_url = ws_url
                if need_ws_verify:
                    self._last_ws_verified_at = now
                return
            # If periodic WS re-verify failed transiently while the exact same verified PID
            # is still listening on the port, keep adopted state and never spawn a duplicate.
            if (
                self.adopted
                and need_ws_verify
                and self._adopted_pid is not None
                and "CDP WS identity check failed" in owned_reason
            ):
                listener_info = self._check_port_listener()
                if (
                    listener_info is not None
                    and listener_info[0] == "managed"
                    and listener_info[1] == self._adopted_pid
                ):
                    # Apply a short cooldown so a busy Chrome is not hammered with 6s WS timeouts every tick.
                    ws_retry_cooldown = min(15.0, self.ws_reverify_interval_sec)
                    self._last_ws_verified_at = now - max(
                        0.0, self.ws_reverify_interval_sec - ws_retry_cooldown
                    )
                    self.last_error = cdp_driver.redact_urls_in_text(
                        f"Periodic WS re-verify timed out on port {self.manager.account_port(acc)} "
                        f"(managed pid={self._adopted_pid} still listening): {owned_reason}",
                        extra_urls=[self.manager.endpoint_url(acc)],
                    )
                    sys.stderr.write(f"[keeper] WARNING {self.name}: {self.last_error}\n")
                    sys.stderr.flush()
                    return
            self._reset_adopted_state()
            self.last_error = cdp_driver.redact_urls_in_text(
                f"Refused to adopt port {self.manager.account_port(acc)}: {owned_reason}",
                extra_urls=[self.manager.endpoint_url(acc)],
            )
            sys.stderr.write(f"[keeper] ERROR {self.name}: {self.last_error}\n")
            sys.stderr.flush()
            return

        # Probe failed: inspect local port listener BEFORE dropping adopted, terminating wedged, or spawning.
        listener_info = self._check_port_listener()
        if listener_info is not None:
            l_state, l_pid, l_reason = listener_info
            port_num = self.manager.account_port(acc)
            if l_state == "managed":
                self._managed_busy_misses += 1
                if self._managed_busy_misses < self.managed_wedged_threshold:
                    self.last_error = cdp_driver.redact_urls_in_text(
                        f"Port {port_num} managed chrome pid={l_pid} busy "
                        f"({self._managed_busy_misses}/{self.managed_wedged_threshold} consecutive probe failures); "
                        f"keeping existing instance without duplicate launch",
                        extra_urls=[self.manager.endpoint_url(acc)],
                    )
                    sys.stderr.write(f"[keeper] INFO {self.name}: {self.last_error}\n")
                    sys.stderr.flush()
                    return
                if cdp_driver.is_login_active(self.manager.state_dir, acc) or self.manager.is_external(acc):
                    return
                # Escalate: managed Chrome appears permanently wedged -> acquire short AccountLock and verify before terminating.
                wedged_lock = web_worker.AccountLock(
                    self.manager.state_dir, acc, timeout_sec=0.15, poll_sec=0.02
                )
                try:
                    wedged_lock.acquire()
                except TimeoutError:
                    return
                try:
                    if cdp_driver.is_login_active(self.manager.state_dir, acc) or self.manager.is_external(acc):
                        return
                    recheck = self._check_port_listener()
                    if (
                        recheck is None
                        or recheck[0] != "managed"
                        or not isinstance(recheck[1], int)
                        or isinstance(recheck[1], bool)
                        or recheck[1] <= 0
                    ):
                        return
                    target_pid = recheck[1]
                    misses = self._managed_busy_misses
                    ok_term, err_term = self.manager.terminate_verified_managed_pid(acc, target_pid)
                    if ok_term:
                        self._reset_adopted_state()
                        self.next_restart_at = 0.0
                        self.last_error = None
                        sys.stderr.write(
                            f"[keeper] terminated wedged managed chrome-acct-{acc} pid={target_pid} "
                            f"after {misses} consecutive probe timeouts\n"
                        )
                        sys.stderr.flush()
                    else:
                        raw_err = err_term or f"failed to terminate wedged managed pid={target_pid}"
                        self.last_error = cdp_driver.redact_urls_in_text(
                            raw_err, extra_urls=[self.manager.endpoint_url(acc)]
                        )
                        sys.stderr.write(f"[keeper] WARNING {self.name}: {self.last_error}\n")
                        sys.stderr.flush()
                finally:
                    wedged_lock.release()
                return
            if l_state == "foreign":
                self._reset_adopted_state()
                fmt_reason = (
                    l_reason
                    if "foreign_process_on_port_" in str(l_reason or "")
                    else f"foreign_process_on_port_{port_num}:{l_reason}"
                )
                self.last_error = cdp_driver.redact_urls_in_text(
                    f"Refused to launch on port {port_num}: {fmt_reason}",
                    extra_urls=[self.manager.endpoint_url(acc)],
                )
                sys.stderr.write(f"[keeper] ERROR {self.name}: {self.last_error}\n")
                sys.stderr.flush()
                return
            if l_state == "none":
                # Port has no listener -> Chrome process is confirmed dead; clear adopted immediately without waiting 3 rounds.
                self._reset_adopted_state()
        else:
            # No OS port listener check available (e.g., custom probe_fn without listener_check_fn):
            # tolerate transient blips using adopted_miss_threshold.
            if self.adopted:
                self._adopted_miss_count += 1
                if self._adopted_miss_count < self.adopted_miss_threshold:
                    self.last_error = (
                        f"Adopted chrome probe miss {self._adopted_miss_count}/{self.adopted_miss_threshold}; "
                        f"deferring relaunch"
                    )
                    return
                self._reset_adopted_state()

        if now < self.next_restart_at:
            return

        # 5. Acquire short AccountLock(acc) ONLY for the launch critical section with millisecond-only TOCTOU re-checks.
        acct_lock = web_worker.AccountLock(
            self.manager.state_dir, acc, timeout_sec=0.15, poll_sec=0.02
        )
        try:
            acct_lock.acquire()
        except TimeoutError:
            return

        try:
            if cdp_driver.is_login_active(self.manager.state_dir, acc):
                return
            recheck_listener = self._check_port_listener()
            if recheck_listener is not None:
                rl_state, rl_pid, rl_reason = recheck_listener
                port_num = self.manager.account_port(acc)
                if rl_state == "managed":
                    return
                if rl_state == "foreign":
                    self._reset_adopted_state()
                    fmt_reason = (
                        rl_reason
                        if "foreign_process_on_port_" in str(rl_reason or "")
                        else f"foreign_process_on_port_{port_num}:{rl_reason}"
                    )
                    self.last_error = cdp_driver.redact_urls_in_text(
                        f"Refused to launch on port {port_num}: {fmt_reason}",
                        extra_urls=[self.manager.endpoint_url(acc)],
                    )
                    sys.stderr.write(f"[keeper] ERROR {self.name}: {self.last_error}\n")
                    sys.stderr.flush()
                    return

            # Launch isolated Mode B Chrome without KILL_ON_JOB_CLOSE so keeper exit never kills
            # an active interactive login window; normal shutdown terminates via stop_account().
            try:
                launched = self.manager.launch_account(
                    acc,
                    visible_interactive=False,
                    start_url="about:blank",
                    wait_ready=False,
                    popen_fn=self._popen,
                    bind_job_object=False,
                )
                self.proc = launched.get("proc")
                self._proc_creation_time = launched.get("creation_time")
                self._job_obj = launched.get("job_obj")
                self.started_at = now
                self._last_spawn_port_check_at = 0.0
                self.last_error = None
                self._zorder_pending = True
                if self.last_exit_code is not None or self.restarts > 0:
                    self.restarts += 1
                sys.stderr.write(
                    f"[keeper] started {self.name} pid={getattr(self.proc, 'pid', None)} "
                    f"port={self.manager.account_port(acc)}\n"
                )
                sys.stderr.flush()
            except Exception as exc:
                self.proc = None
                self._proc_creation_time = None
                if self._job_obj is not None:
                    self._job_obj.close()
                    self._job_obj = None
                self.started_at = None
                self.last_error = cdp_driver.redact_urls_in_text(
                    str(exc), extra_urls=[self.manager.endpoint_url(acc)]
                )
                self.consecutive_failures += 1
                delay = compute_backoff(
                    self.consecutive_failures,
                    base_sec=self.backoff_base_sec,
                    cap_sec=self.backoff_cap_sec,
                )
                self.next_restart_at = now + delay
                sys.stderr.write(
                    f"[keeper] failed to spawn {self.name}: {self.last_error}; retrying in {delay:.1f}s\n"
                )
                sys.stderr.flush()
        finally:
            acct_lock.release()

    def stop(self, timeout_sec: float = 5.0) -> bool:
        """Stop ONLY self-spawned local Chrome (never touch external, adopted, exited, or login-active instances)."""
        acc = self.account
        if self.manager.is_external(acc):
            return True
        proc = self.proc
        if proc is None:
            if self._job_obj is not None:
                self._job_obj.close()
                self._job_obj = None
            return True
        # If the original self-spawned process already exited, NEVER call stop_account/Browser.close
        # on the port (another process may now own that port!).
        existing_rc = proc.poll()
        if existing_rc is not None:
            self.last_exit_code = int(existing_rc)
            self.proc = None
            self._proc_creation_time = None
            self._zorder_pending = False
            if self._job_obj is not None:
                self._job_obj.close()
                self._job_obj = None
            return True
        if cdp_driver.is_login_active(self.manager.state_dir, acc):
            # Detach cleanly without terminating an active interactive login Chrome window!
            self.proc = None
            self._proc_creation_time = None
            self._zorder_pending = False
            return True

        job_obj = self._job_obj
        proc_ct = self._proc_creation_time
        self._job_obj = None
        exited, err = self.manager.stop_account(
            acc,
            proc=proc,
            job_obj=job_obj,
            graceful_timeout=timeout_sec,
            force_login=False,
            expected_creation_time=proc_ct,
        )
        if exited:
            rc = proc.poll()
            if rc is not None:
                self.last_exit_code = int(rc)
            self.proc = None
            self._proc_creation_time = None
            self._zorder_pending = False
            return True
        if job_obj is not None and getattr(job_obj, "handle", None):
            self._job_obj = job_obj
        raw_err = err or f"failed to terminate {self.name} pid={getattr(proc, 'pid', None)}"
        self.last_error = cdp_driver.redact_urls_in_text(
            raw_err, extra_urls=[self.manager.endpoint_url(acc)]
        )
        sys.stderr.write(f"[keeper] ERROR stopping {self.name}: {self.last_error}\n")
        sys.stderr.flush()
        return False

    def status_dict(self, *, refresh_probe: bool = False) -> dict[str, Any]:
        acc = self.account
        now = self._now()
        external = self.manager.is_external(acc)
        login_active = cdp_driver.is_login_active(self.manager.state_dir, acc)
        if refresh_probe:
            self._probe_if_due(now)
        managed_running = self.is_managed_running()
        probe_ok = bool(self.last_probe.get("ok"))
        if external:
            mode = "external"
            running = probe_ok
        elif login_active:
            mode = "login_active"
            running = managed_running or probe_ok
        elif managed_running:
            mode = "managed"
            running = True
        elif self.adopted and probe_ok:
            mode = "adopted"
            running = True
        else:
            mode = "stopped"
            running = False

        raw_ep = self.manager.endpoint_url(acc)
        safe_ep = cdp_driver.sanitize_cdp_url(raw_ep)
        safe_err = (
            cdp_driver.redact_urls_in_text(self.last_error, extra_urls=[raw_ep])
            if self.last_error
            else None
        )
        return {
            "name": self.name,
            "account": acc,
            "mode": mode,
            "external": external,
            "managed": managed_running,
            "adopted": self.adopted and not managed_running and not external,
            "login_active": login_active,
            "endpoint": safe_ep,
            "port": None if external else self.manager.account_port(acc),
            "running": running,
            "cdp_ok": probe_ok,
            "browser_version": str(self.last_probe.get("browser_version") or ""),
            "open_tabs": int(self.last_probe.get("open_tabs") or 0),
            "pid": getattr(self.proc, "pid", None) if managed_running else None,
            "uptime_sec": round(max(0.0, now - self.started_at), 1)
            if (managed_running and self.started_at)
            else 0.0,
            "restarts": self.restarts,
            "consecutive_failures": self.consecutive_failures,
            "backoff_sec": round(max(0.0, self.next_restart_at - now), 1)
            if (not running and not external and not login_active)
            else 0.0,
            "last_exit_code": self.last_exit_code,
            "last_error": safe_err,
        }


def build_keeper_status(
    cfg: dict[str, Any],
    *,
    started_at: float,
    bridge_proc: ManagedProcess,
    tunnel_proc: ManagedProcess | None,
    no_tunnel: bool,
    healthz_ok: bool,
    state: str = "running",
    rescue_status: dict[str, Any] | None = None,
    browser_driver: str | None = None,
    browsers_status: dict[str, Any] | None = None,
    notification_status: dict[str, Any] | None = None,
    orphan_tabs_status: dict[str, Any] | None = None,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    now = now_fn()
    payload: dict[str, Any] = {
        "status": state,
        "pid": os.getpid(),
        "started_at": round(started_at, 3),
        "updated_at": round(now, 3),
        "updated_ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)),
        "no_tunnel": bool(no_tunnel),
        "local_host": cfg["local_host"],
        "local_port": int(cfg["local_port"]),
        "remote_port": int(cfg.get("remote_port", cfg["local_port"])),
        "remote_ssh_host": "" if no_tunnel else str(cfg.get("remote_ssh_host") or ""),
        "local_healthz_ok": bool(healthz_ok),
        "bridge": bridge_proc.status_dict(),
        "tunnel": tunnel_proc.status_dict()
        if tunnel_proc is not None
        else {"name": "tunnel", "enabled": False, "running": False},
    }
    if browser_driver == "cdp" or browsers_status is not None:
        payload["browser_driver"] = browser_driver or "cdp"
        payload["browsers"] = dict(browsers_status or {})
    if rescue_status is not None:
        payload["rescue"] = dict(rescue_status)
    if notification_status is not None:
        payload["notifications"] = dict(notification_status)
    if orphan_tabs_status is not None:
        payload["orphan_tabs"] = dict(orphan_tabs_status)
    return payload


def write_keeper_status(state_dir: Path | str, payload: dict[str, Any]) -> Path:
    status_path = Path(state_dir) / "keeper-status.json"
    bridge_server.atomic_write_json(status_path, payload)
    return status_path


def flush_pending_orca_notifications(
    state_dir: Path | str,
    *,
    cfg: dict[str, Any] | None = None,
    runner: Callable[..., Any] | None = None,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    secret_path = str((cfg or {}).get("secret_path") or "")

    def _redact(text: str) -> str:
        return bridge_server.redact_output_secrets(text, secret_path=secret_path)

    def _on_result(event: dict[str, Any], result: dict[str, Any]) -> None:
        bridge_server._mirror_orca_notification_result(
            state_dir,
            event,
            result,
            current_event_key_fn=bridge_server._make_current_event_key_fn(state_dir),
        )

    # Flush first so already-queued events deliver before recovery re-enqueues anything.
    res = orca_notifications.flush_pending_orca_notifications(
        state_dir,
        runner=runner,
        redact_fn=_redact,
        now_fn=now_fn,
        on_result=_on_result,
        current_event_key_fn=bridge_server._make_current_event_key_fn(state_dir),
    )
    try:
        recovery = bridge_server.recover_pending_orca_enqueues(
            state_dir,
            runner=runner,
            secret_path=secret_path,
            now_fn=now_fn,
        )
    except Exception:
        recovery = {"scanned": 0, "recovered": 0, "failed": 0, "skipped": 0}
    if isinstance(res, dict) and isinstance(recovery, dict):
        recovered = int(recovery.get("recovered", 0) or 0)
        res["recovered_enqueues"] = recovered
        res["sent"] = int(res.get("sent", 0) or 0) + recovered
    return res


def run_keeper(
    cfg: dict[str, Any],
    *,
    no_tunnel: bool = False,
    status_interval_sec: float = DEFAULT_STATUS_INTERVAL_SEC,
    poll_interval_sec: float = DEFAULT_POLL_INTERVAL_SEC,
    max_loops: int | None = None,
    enable_rescue: bool = True,
    rescue_interval_sec: float = DEFAULT_RESCUE_INTERVAL_SEC,
    rescue_idle_sec: float = DEFAULT_RESCUE_IDLE_SEC,
    rescue_max_nudges: int = DEFAULT_RESCUE_MAX_NUDGES,
    rescue_max_jobs: int | None = DEFAULT_RESCUE_MAX_JOBS,
    rescue_lock_timeout_sec: float = DEFAULT_RESCUE_LOCK_TIMEOUT_SEC,
    rescue_render_timeout_sec: float = DEFAULT_RESCUE_RENDER_TIMEOUT_SEC,
    notification_interval_sec: float = DEFAULT_NOTIFICATION_FLUSH_INTERVAL_SEC,
    notification_flush_fn: Callable[..., dict[str, Any]] | None = None,
    notification_runner: Callable[..., Any] | None = None,
    stale_reap_sec: float = DEFAULT_STALE_REAP_SEC,
    deadline_reap_grace_sec: float = DEFAULT_DEADLINE_REAP_GRACE_SEC,
    rescue_fn: Callable[..., dict[str, Any]] | None = None,
    popen_fn: Callable[..., Any] = subprocess.Popen,
    healthz_fn: Callable[[str, int], bool] = probe_local_healthz,
    probe_cdp_fn: Callable[[int], dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    orphan_tab_sweep_interval_sec: float = DEFAULT_ORPHAN_TAB_SWEEP_INTERVAL_SEC,
    orphan_tab_sweep_fn: Callable[..., dict[str, Any]] | None = None,
) -> int:
    # Validate secret_path up front so misconfigured instances fail closed immediately.
    secret_path = bridge_server.validate_secret_path(cfg.get("secret_path", ""))
    state_dir = Path(cfg["state_dir"])
    state_dir.mkdir(parents=True, exist_ok=True)
    browser_driver = cdp_driver.resolve_browser_driver(cfg)

    bridge_cmd = build_bridge_command(cfg)
    bridge_env = None
    if not cfg.get("config_exists"):
        bridge_env = dict(os.environ)
        bridge_env["GWW_SECRET_PATH"] = secret_path
    bridge_proc = ManagedProcess("bridge", bridge_cmd, env=bridge_env, popen_fn=popen_fn)

    tunnel_proc: ManagedProcess | None = None
    if not no_tunnel:
        tunnel_cmd = build_tunnel_command(cfg)
        tunnel_proc = ManagedProcess("tunnel", tunnel_cmd, popen_fn=popen_fn)

    browser_procs: list[ManagedAccountBrowser] = []
    if browser_driver == "cdp":
        cdp_mgr = cdp_driver.ChromeAccountManager(cfg)
        for acc in bridge_server.account_indices(cfg):
            browser_procs.append(
                ManagedAccountBrowser(
                    acc,
                    cdp_mgr,
                    popen_fn=popen_fn,
                    probe_fn=probe_cdp_fn,
                )
            )

    rescue_lock = threading.Lock()
    rescue_state: dict[str, Any] = {
        "enabled": bool(enable_rescue),
        "browser_driver": browser_driver,
        "interval_sec": float(rescue_interval_sec),
        "idle_sec": float(rescue_idle_sec),
        "max_jobs": rescue_max_jobs,
        "lock_timeout_sec": float(rescue_lock_timeout_sec),
        "scans": 0,
        "approved": 0,
        "nudged": 0,
        "reaped": 0,
        "skipped_ui_busy": 0,
        "last_scan_at": None,
        "last_error": None,
    }
    rescue_stop = threading.Event()
    rescue_thread: threading.Thread | None = None
    notification_state: dict[str, Any] = {
        "enabled": True,
        "interval_sec": float(notification_interval_sec),
        "scans": 0,
        "sent": 0,
        "failed": 0,
        "skipped": 0,
        "recovered_enqueues": 0,
        "corrupt": 0,
        "delivery_unknown": 0,
        "superseded": 0,
        "last_scan_at": None,
        "last_error": None,
    }
    last_notification_flush = 0.0
    orphan_tabs_state: dict[str, Any] = {
        "enabled": bool(browser_driver == "cdp" and float(orphan_tab_sweep_interval_sec) > 0),
        "interval_sec": float(orphan_tab_sweep_interval_sec),
        "scans": 0,
        "closed": 0,
        "failed": 0,
        "kept_safeguard": 0,
        "skipped_lock_busy": 0,
        "skipped_login_active": 0,
        "last_scan_at": None,
        "last_error": None,
    }

    def _rescue_patrol_loop() -> None:
        eff_rescue = rescue_fn or web_worker.rescue_jobs
        rescue_cfg = dict(cfg)
        rescue_cfg["browser_driver"] = browser_driver
        wait_interval = max(0.05, float(rescue_interval_sec))
        while not rescue_stop.wait(timeout=wait_interval):
            try:
                candidates = web_worker.find_rescue_candidates(
                    state_dir, idle_sec=rescue_idle_sec, respect_cooldown=True
                )
                uncertain_actions = web_worker.reap_expired_uncertain_jobs(
                    state_dir,
                    rescue_cfg,
                    idle_sec=rescue_idle_sec,
                    stale_reap_sec=stale_reap_sec,
                    deadline_reap_grace_sec=deadline_reap_grace_sec,
                )
                uncertain_reaped = sum(
                    1
                    for a in uncertain_actions
                    if isinstance(a, dict) and a.get("action") == "reaped_timeout"
                )
                with rescue_lock:
                    rescue_state["scans"] += 1
                    rescue_state["last_scan_at"] = round(time.time(), 3)
                    rescue_state["last_error"] = None
                    if uncertain_reaped:
                        rescue_state["reaped"] += uncertain_reaped
                if not candidates:
                    continue
                res = web_worker._call_with_supported_kwargs(
                    eff_rescue,
                    rescue_cfg,
                    job_ids=[c["job_id"] for c in candidates],
                    driver=browser_driver,
                    idle_sec=rescue_idle_sec,
                    max_nudges=rescue_max_nudges,
                    stale_reap_sec=stale_reap_sec,
                    deadline_reap_grace_sec=deadline_reap_grace_sec,
                    max_jobs=rescue_max_jobs,
                    lock_timeout_sec=rescue_lock_timeout_sec,
                    skip_on_lock_busy=True,
                    render_timeout_sec=rescue_render_timeout_sec,
                )
                if isinstance(res, dict):
                    skipped_busy = int(res.get("skipped_ui_busy", 0) or 0)
                    actions_list = (
                        res.get("actions") if isinstance(res.get("actions"), list) else []
                    )
                    if not skipped_busy and actions_list:
                        skipped_busy = sum(
                            1
                            for a in actions_list
                            if isinstance(a, dict) and a.get("action") == "skipped_ui_busy"
                        )
                    action_errors = [
                        f"{a.get('job_id')}: {a.get('error') or 'unknown error'}"
                        for a in actions_list
                        if isinstance(a, dict) and a.get("action") == "error"
                    ]
                    with rescue_lock:
                        rescue_state["approved"] += int(res.get("approved", 0) or 0)
                        rescue_state["nudged"] += int(res.get("nudged", 0) or 0)
                        rescue_state["reaped"] += int(res.get("reaped", 0) or 0)
                        rescue_state["skipped_ui_busy"] += skipped_busy
                        rescue_state["last_scan_at"] = round(time.time(), 3)
                        if action_errors:
                            rescue_state["last_error"] = cdp_driver.redact_urls_in_text(
                                "; ".join(action_errors)
                            )[:300]
            except Exception as exc:
                with rescue_lock:
                    rescue_state["last_error"] = cdp_driver.redact_urls_in_text(str(exc))

    if enable_rescue:
        rescue_thread = threading.Thread(
            target=_rescue_patrol_loop, name="gww-rescue-patrol", daemon=True
        )
        rescue_thread.start()

    stop_requested = False

    def _handle_stop(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    prev_sigbreak = signal.getsignal(signal.SIGBREAK) if hasattr(signal, "SIGBREAK") else None
    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _handle_stop)

    started_at = time.time()
    last_orphan_tab_sweep = started_at
    last_status_write = 0.0
    loops = 0
    exit_code = 0
    try:
        while not stop_requested:
            bridge_proc.tick()
            if tunnel_proc is not None:
                tunnel_proc.tick()
            for bproc in browser_procs:
                bproc.tick()

            now = time.time()
            if last_notification_flush == 0.0 or (
                now - last_notification_flush
            ) >= max(0.05, float(notification_interval_sec)):
                try:
                    eff_flush = notification_flush_fn or flush_pending_orca_notifications
                    flush_res = web_worker._call_with_supported_kwargs(
                        eff_flush,
                        state_dir,
                        cfg=cfg,
                        runner=notification_runner,
                    )
                    notification_state["scans"] += 1
                    notification_state["last_scan_at"] = round(time.time(), 3)
                    notification_state["last_error"] = None
                    if isinstance(flush_res, dict):
                        notification_state["sent"] += int(flush_res.get("sent", 0) or 0)
                        notification_state["failed"] += int(flush_res.get("failed", 0) or 0)
                        notification_state["recovered_enqueues"] += int(
                            flush_res.get("recovered_enqueues", 0) or 0
                        )
                        for _key in (
                            "skipped",
                            "corrupt",
                            "delivery_unknown",
                            "superseded",
                        ):
                            notification_state[_key] = int(
                                flush_res.get(_key, 0) or 0
                            )
                except Exception as exc:
                    notification_state["last_error"] = bridge_server.redact_output_secrets(
                        str(exc), secret_path=secret_path
                    )[:300]
                last_notification_flush = now
            sweep_interval = float(orphan_tab_sweep_interval_sec)
            if (
                browser_driver == "cdp"
                and sweep_interval > 0
                and (now - last_orphan_tab_sweep) >= sweep_interval
            ):
                try:
                    eff_sweep = orphan_tab_sweep_fn or web_worker.sweep_orphan_gemini_tabs
                    sweep_res = web_worker._call_with_supported_kwargs(eff_sweep, cfg)
                    orphan_tabs_state["scans"] += 1
                    orphan_tabs_state["last_scan_at"] = round(time.time(), 3)
                    orphan_tabs_state["last_error"] = None
                    if isinstance(sweep_res, dict):
                        orphan_tabs_state["closed"] += int(sweep_res.get("closed", 0) or 0)
                        orphan_tabs_state["failed"] += int(sweep_res.get("failed", 0) or 0)
                        orphan_tabs_state["kept_safeguard"] += int(
                            sweep_res.get("kept_safeguard", 0) or 0
                        )
                        orphan_tabs_state["skipped_lock_busy"] += int(
                            sweep_res.get("skipped_lock_busy", 0) or 0
                        )
                        orphan_tabs_state["skipped_login_active"] += int(
                            sweep_res.get("skipped_login_active", 0) or 0
                        )
                        sweep_errors = sweep_res.get("errors")
                        if sweep_errors:
                            orphan_tabs_state["last_error"] = cdp_driver.redact_urls_in_text(
                                "; ".join(str(item) for item in sweep_errors)
                            )[:300]
                except Exception as exc:
                    orphan_tabs_state["last_error"] = cdp_driver.redact_urls_in_text(str(exc))[:300]
                last_orphan_tab_sweep = now
            if (now - last_status_write) >= max(0.5, float(status_interval_sec)):
                healthy = healthz_fn(cfg["local_host"], int(cfg["local_port"]))
                with rescue_lock:
                    rescue_snap = dict(rescue_state)
                notification_snap = dict(notification_state)
                orphan_tabs_snap = dict(orphan_tabs_state)
                browsers_snap = (
                    {
                        str(bp.account): bp.status_dict(refresh_probe=True)
                        for bp in browser_procs
                    }
                    if browser_driver == "cdp"
                    else None
                )
                status = build_keeper_status(
                    cfg,
                    started_at=started_at,
                    bridge_proc=bridge_proc,
                    tunnel_proc=tunnel_proc,
                    no_tunnel=no_tunnel,
                    healthz_ok=healthy,
                    state="running",
                    rescue_status=rescue_snap,
                    notification_status=notification_snap,
                    orphan_tabs_status=orphan_tabs_snap,
                    browser_driver=browser_driver if browser_driver == "cdp" else None,
                    browsers_status=browsers_snap,
                )
                write_keeper_status(state_dir, status)
                last_status_write = now

            loops += 1
            if max_loops is not None and loops >= max_loops:
                break
            sleep_fn(max(0.05, float(poll_interval_sec)))
    finally:
        rescue_stop.set()
        if rescue_thread is not None:
            rescue_thread.join(timeout=2.0)
        stop_errors: list[str] = []
        browsers_stopped = True
        for bproc in browser_procs:
            if not bproc.stop():
                browsers_stopped = False
                stop_errors.append(bproc.last_error or f"{bproc.name} failed to stop")
        tunnel_stopped = tunnel_proc.stop() if tunnel_proc is not None else True
        bridge_stopped = bridge_proc.stop()
        if tunnel_proc is not None and not tunnel_stopped:
            stop_errors.append(tunnel_proc.last_error or "tunnel failed to stop")
        if not bridge_stopped:
            stop_errors.append(bridge_proc.last_error or "bridge failed to stop")
        all_stopped = browsers_stopped and tunnel_stopped and bridge_stopped
        if not all_stopped:
            exit_code = 1
        with rescue_lock:
            rescue_snap = dict(rescue_state)
        notification_snap = dict(notification_state)
        orphan_tabs_snap = dict(orphan_tabs_state)
        final_browsers_snap = (
            {
                str(bp.account): bp.status_dict(refresh_probe=False)
                for bp in browser_procs
            }
            if browser_driver == "cdp"
            else None
        )
        final_status = build_keeper_status(
            cfg,
            started_at=started_at,
            bridge_proc=bridge_proc,
            tunnel_proc=tunnel_proc,
            no_tunnel=no_tunnel,
            healthz_ok=False,
            state="stopped" if all_stopped else "stop_failed",
            rescue_status=rescue_snap,
            notification_status=notification_snap,
            orphan_tabs_status=orphan_tabs_snap,
            browser_driver=browser_driver if browser_driver == "cdp" else None,
            browsers_status=final_browsers_snap,
        )
        if stop_errors:
            final_status["stop_errors"] = stop_errors
        write_keeper_status(state_dir, final_status)
        signal.signal(signal.SIGINT, prev_sigint)
        if hasattr(signal, "SIGTERM") and prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        if hasattr(signal, "SIGBREAK") and prev_sigbreak is not None:
            signal.signal(signal.SIGBREAK, prev_sigbreak)

    return exit_code


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Keep local Gemini web-worker bridge, reverse SSH tunnel, and (in cdp mode) per-account Chrome alive."
    )
    parser.add_argument("--config", help="Path to external config.json (overrides GWW_CONFIG).")
    parser.add_argument(
        "--driver",
        choices=cdp_driver.VALID_BROWSER_DRIVERS,
        default=None,
        help="Browser driver override: 'orca' (default) or 'cdp' (per-account background Chrome).",
    )
    parser.add_argument(
        "--no-tunnel",
        action="store_true",
        help="Run only the local MCP bridge without launching the reverse SSH tunnel.",
    )
    parser.add_argument(
        "--no-rescue",
        action="store_true",
        help="Disable background lightweight idle-job rescue patrol.",
    )
    parser.add_argument(
        "--rescue-interval",
        type=float,
        default=DEFAULT_RESCUE_INTERVAL_SEC,
        help="Seconds between background rescue scans for idle running jobs (default: 60).",
    )
    parser.add_argument(
        "--rescue-idle-sec",
        type=float,
        default=DEFAULT_RESCUE_IDLE_SEC,
        help="Minimum idle seconds before inspecting a running job (default: 180).",
    )
    parser.add_argument(
        "--rescue-max-jobs",
        type=int,
        default=DEFAULT_RESCUE_MAX_JOBS,
        help="Maximum oldest idle jobs inspected per background patrol scan (default: 2).",
    )
    parser.add_argument(
        "--rescue-lock-timeout",
        type=float,
        default=DEFAULT_RESCUE_LOCK_TIMEOUT_SEC,
        help="Max seconds background rescue waits for UI/AccountLock before yielding (default: 2).",
    )
    parser.add_argument(
        "--status-interval",
        type=float,
        default=DEFAULT_STATUS_INTERVAL_SEC,
        help="Seconds between <state_dir>/keeper-status.json refreshes.",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL_SEC,
        help="Seconds between child health checks.",
    )
    parser.add_argument(
        "--orphan-tab-sweep-interval",
        type=float,
        default=DEFAULT_ORPHAN_TAB_SWEEP_INTERVAL_SEC,
        help="Seconds between ownerless Gemini tab sweeps in cdp mode (0 disables; default: 60).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = bridge_server.load_config(args.config)
    cdp_driver.enrich_config(cfg, driver_override=args.driver)
    return run_keeper(
        cfg,
        no_tunnel=args.no_tunnel,
        enable_rescue=not bool(args.no_rescue),
        rescue_interval_sec=args.rescue_interval,
        rescue_idle_sec=args.rescue_idle_sec,
        rescue_max_jobs=args.rescue_max_jobs,
        rescue_lock_timeout_sec=args.rescue_lock_timeout,
        status_interval_sec=args.status_interval,
        poll_interval_sec=args.poll_interval,
        orphan_tab_sweep_interval_sec=args.orphan_tab_sweep_interval,
    )


if __name__ == "__main__":
    raise SystemExit(main())
