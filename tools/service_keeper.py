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
import web_worker  # noqa: E402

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
DEFAULT_STALE_REAP_SEC = 3600.0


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
    if rescue_status is not None:
        payload["rescue"] = dict(rescue_status)
    return payload


def write_keeper_status(state_dir: Path | str, payload: dict[str, Any]) -> Path:
    status_path = Path(state_dir) / "keeper-status.json"
    bridge_server.atomic_write_json(status_path, payload)
    return status_path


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
    stale_reap_sec: float = DEFAULT_STALE_REAP_SEC,
    rescue_fn: Callable[..., dict[str, Any]] | None = None,
    popen_fn: Callable[..., Any] = subprocess.Popen,
    healthz_fn: Callable[[str, int], bool] = probe_local_healthz,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    # Validate secret_path up front so misconfigured instances fail closed immediately.
    secret_path = bridge_server.validate_secret_path(cfg.get("secret_path", ""))
    state_dir = Path(cfg["state_dir"])
    state_dir.mkdir(parents=True, exist_ok=True)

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

    rescue_lock = threading.Lock()
    rescue_state: dict[str, Any] = {
        "enabled": bool(enable_rescue),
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

    def _rescue_patrol_loop() -> None:
        eff_rescue = rescue_fn or web_worker.rescue_jobs
        wait_interval = max(0.05, float(rescue_interval_sec))
        while not rescue_stop.wait(timeout=wait_interval):
            try:
                candidates = web_worker.find_rescue_candidates(
                    state_dir, idle_sec=rescue_idle_sec, respect_cooldown=True
                )
                with rescue_lock:
                    rescue_state["scans"] += 1
                    rescue_state["last_scan_at"] = round(time.time(), 3)
                    rescue_state["last_error"] = None
                if not candidates:
                    continue
                res = web_worker._call_with_supported_kwargs(
                    eff_rescue,
                    cfg,
                    job_ids=[c["job_id"] for c in candidates],
                    idle_sec=rescue_idle_sec,
                    max_nudges=rescue_max_nudges,
                    stale_reap_sec=stale_reap_sec,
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
                            rescue_state["last_error"] = "; ".join(action_errors)[:300]
            except Exception as exc:
                with rescue_lock:
                    rescue_state["last_error"] = str(exc)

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
    last_status_write = 0.0
    loops = 0
    exit_code = 0
    try:
        while not stop_requested:
            bridge_proc.tick()
            if tunnel_proc is not None:
                tunnel_proc.tick()

            now = time.time()
            if (now - last_status_write) >= max(0.5, float(status_interval_sec)):
                healthy = healthz_fn(cfg["local_host"], int(cfg["local_port"]))
                with rescue_lock:
                    rescue_snap = dict(rescue_state)
                status = build_keeper_status(
                    cfg,
                    started_at=started_at,
                    bridge_proc=bridge_proc,
                    tunnel_proc=tunnel_proc,
                    no_tunnel=no_tunnel,
                    healthz_ok=healthy,
                    state="running",
                    rescue_status=rescue_snap,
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
        tunnel_stopped = tunnel_proc.stop() if tunnel_proc is not None else True
        bridge_stopped = bridge_proc.stop()
        stop_errors: list[str] = []
        if tunnel_proc is not None and not tunnel_stopped:
            stop_errors.append(tunnel_proc.last_error or "tunnel failed to stop")
        if not bridge_stopped:
            stop_errors.append(bridge_proc.last_error or "bridge failed to stop")
        all_stopped = tunnel_stopped and bridge_stopped
        if not all_stopped:
            exit_code = 1
        with rescue_lock:
            rescue_snap = dict(rescue_state)
        final_status = build_keeper_status(
            cfg,
            started_at=started_at,
            bridge_proc=bridge_proc,
            tunnel_proc=tunnel_proc,
            no_tunnel=no_tunnel,
            healthz_ok=False,
            state="stopped" if all_stopped else "stop_failed",
            rescue_status=rescue_snap,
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
        description="Keep local Gemini web-worker bridge and reverse SSH tunnel alive."
    )
    parser.add_argument("--config", help="Path to external config.json (overrides GWW_CONFIG).")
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
        help="Max seconds background rescue waits for BrowserUILock before yielding (default: 2).",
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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = bridge_server.load_config(args.config)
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
    )


if __name__ == "__main__":
    raise SystemExit(main())
