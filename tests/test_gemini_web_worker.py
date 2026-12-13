"""Unit and negative-regression tests for gemini-web-worker tools.

Runs 100% offline with zero third-party dependencies, no real browser, and no external network.
"""

from __future__ import annotations

import concurrent.futures
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOL_DIR = ROOT / "tools"
TEMP_ROOT = Path("D:/Temp") if (os.name == "nt" and Path("D:/Temp").is_dir()) else None

VALID_TEST_SECRET = "/mcp/k9x2m7p4q8r5t1v6w3y0z8a4b7c2d5e9"


def _load_module(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bridge_server = _load_module("bridge_server", TOOL_DIR / "bridge_server.py")
web_worker = _load_module("web_worker", TOOL_DIR / "web_worker.py")
service_keeper = _load_module("service_keeper", TOOL_DIR / "service_keeper.py")


def _raw_http_request(
    host: str, port: int, payload: bytes, *, shutdown_write: bool = False
) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(payload)
        if shutdown_write:
            sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    header_blob, _, body = raw.partition(b"\r\n\r\n")
    lines = header_blob.decode("iso-8859-1").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, body


def _encode_chunked(data: bytes, chunk_size: int = 19) -> bytes:
    out = bytearray()
    for i in range(0, len(data), chunk_size):
        piece = data[i : i + chunk_size]
        ext = b";ext=test" if i == 0 else b""
        out.extend(f"{len(piece):x}".encode("ascii") + ext + b"\r\n")
        out.extend(piece + b"\r\n")
    out.extend(b"0\r\n\r\n")
    return bytes(out)


class BridgeToolsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "worktree"
        self.output_dir = self.base / "output"
        self.work_dir.mkdir(parents=True)
        self.output_dir.mkdir(parents=True)
        self.service = bridge_server.BridgeService(self.state_dir, secret_path=VALID_TEST_SECRET)

        (self.work_dir / "src").mkdir()
        (self.work_dir / "src" / "app.py").write_text(
            "def add(a, b):\n    return a + b\n\n# TODO: check edge case\n",
            encoding="utf-8",
            newline="\n",
        )
        (self.work_dir / "README.md").write_text(
            "line1\nline2\nline3\nline4\n", encoding="utf-8", newline="\n"
        )
        (self.work_dir / "src" / "bin.dat").write_bytes(b"\x00\x01\x02TODO\x00")
        for skipped_dir in (".git", "node_modules", "__pycache__", ".venv"):
            d = self.work_dir / skipped_dir
            d.mkdir()
            (d / "ignored.txt").write_text("TODO ignored", encoding="utf-8")
        (self.work_dir / ".env").write_text("SECRET=1", encoding="utf-8")
        (self.work_dir / ".env.local").write_text("SECRET=2", encoding="utf-8")
        (self.work_dir / ".ssh").mkdir()
        (self.work_dir / ".ssh" / "id_rsa").write_text("PRIVATE", encoding="utf-8")
        (self.work_dir / "secrets").mkdir()
        (self.work_dir / "secrets" / "key.txt").write_text("PRIVATE", encoding="utf-8")

        self.job_id = "job_coding_01"
        self.service.register_job(
            {
                "job_id": self.job_id,
                "mode": "coding",
                "readonly": False,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.output_dir),
                "task_prompt": "Fix add() and submit done.",
            }
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_claim_job_and_list_files_skip_ignored_and_sensitive(self) -> None:
        claimed = json.loads(self.service.handle_tool("claim_job", {"job_id": self.job_id}))
        self.assertEqual(claimed["job_id"], self.job_id)
        self.assertEqual(claimed["attempt"], 1)
        self.assertEqual(claimed["mode"], "coding")
        self.assertFalse(claimed["readonly"])
        self.assertEqual(claimed["task_prompt"], "Fix add() and submit done.")
        self.assertEqual(claimed["files"], ["README.md", "src/app.py", "src/bin.dat"])
        self.assertEqual(self.service.load_job(self.job_id)["status"], "running")

        listed = json.loads(
            self.service.handle_tool("list_files", {"job_id": self.job_id, "subdir": "src"})
        )
        self.assertEqual(listed["files"], ["src/app.py", "src/bin.dat"])

        # Simulate Python 3.11 without os.path.isjunction: walk_safe_files still verifies resolve().relative_to()
        with patch.object(bridge_server, "_is_link_or_junction", return_value=False):
            self.assertEqual(
                bridge_server.walk_safe_files(self.work_dir),
                ["README.md", "src/app.py", "src/bin.dat"],
            )

        with self.assertRaises(ValueError):
            self.service.handle_tool("list_files", {"job_id": self.job_id, "subdir": "missing"})

    def test_read_files_batch_line_range_truncation_and_not_found(self) -> None:
        res = self.service.handle_tool(
            "read_files",
            {
                "job_id": self.job_id,
                "paths": ["README.md", "missing.txt"],
                "start_line": 2,
                "end_line": 3,
            },
        )
        self.assertIn("=== README.md (lines 2-3 of 4) ===", res)
        self.assertIn("line2\nline3", res)
        self.assertNotIn("line1", res)
        self.assertNotIn("line4", res)
        self.assertIn("=== missing.txt (NOT FOUND) ===", res)

        (self.work_dir / "big.txt").write_text("A" * 500, encoding="utf-8")
        trunc = self.service.handle_tool(
            "read_files",
            {"job_id": self.job_id, "paths": ["big.txt"], "max_chars_per_file": 100},
        )
        self.assertIn("TRUNCATED: showed 100 of 500 chars", trunc)

        with self.assertRaises(ValueError):
            self.service.handle_tool(
                "read_files",
                {"job_id": self.job_id, "paths": ["README.md"], "start_line": 4, "end_line": 2},
            )

    def test_grep_files_subdir_max_matches_binary_skip_and_no_matches(self) -> None:
        (self.work_dir / "src" / "multi.txt").write_text("TODO 1\nTODO 2\nTODO 3\n", encoding="utf-8")
        hits = self.service.handle_tool(
            "grep_files",
            {"job_id": self.job_id, "pattern": r"TODO", "subdir": "src", "max_matches": 2},
        )
        lines = hits.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all("bin.dat" not in line for line in lines))
        self.assertTrue(all("ignored.txt" not in line for line in lines))

        empty = self.service.handle_tool(
            "grep_files", {"job_id": self.job_id, "pattern": "NEVER_MATCHES_XYZ"}
        )
        self.assertEqual(empty, "(no matches)")

        with self.assertRaises(ValueError):
            self.service.handle_tool("grep_files", {"job_id": self.job_id, "pattern": "[unclosed"})

    def test_write_file_no_line_limit_and_edit_file_unique_match(self) -> None:
        long_text = "\n".join(f"row_{i}" for i in range(1, 301)) + "\n"
        wres = json.loads(
            self.service.handle_tool(
                "write_file",
                {"job_id": self.job_id, "path": "nested/deep/output.txt", "content": long_text},
            )
        )
        self.assertTrue(wres["ok"])
        self.assertEqual(wres["lines"], 300)
        self.assertEqual(
            (self.work_dir / "nested/deep/output.txt").read_text(encoding="utf-8"), long_text
        )

        eres = json.loads(
            self.service.handle_tool(
                "edit_file",
                {
                    "job_id": self.job_id,
                    "path": "src/app.py",
                    "old_text": "return a + b",
                    "new_text": "return int(a) + int(b)",
                },
            )
        )
        self.assertTrue(eres["ok"])
        self.assertIn(
            "return int(a) + int(b)", (self.work_dir / "src/app.py").read_text(encoding="utf-8")
        )

        with self.assertRaises(ValueError):
            self.service.handle_tool(
                "edit_file",
                {"job_id": self.job_id, "path": "src/app.py", "old_text": "not_here", "new_text": "x"},
            )

        (self.work_dir / "dup.txt").write_text("dup\ndup\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.service.handle_tool(
                "edit_file",
                {"job_id": self.job_id, "path": "dup.txt", "old_text": "dup", "new_text": "one"},
            )

    def test_run_command_env_stripping_timeout_tree_cleanup_and_submit_done_order(self) -> None:
        # Allowlist env filter strips secrets AND unlisted connection URLs while preserving runtime essentials
        injected = {
            "BITWARDEN_SESSION": "bw-secret-1",
            "BW_SESSION": "bw-secret-2",
            "GH_TOKEN": "gh-secret",
            "GITHUB_TOKEN": "github-secret",
            "OPENAI_API_KEY": "sk-openai",
            "ANTHROPIC_API_KEY": "sk-ant",
            "GEMINI_API_KEY": "gm-key",
            "GOOGLE_API_KEY": "gg-key",
            "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "SSH_AUTH_SOCK": "/tmp/agent.sock",
            "NPM_TOKEN": "npm-tok",
            "CUSTOM_DB_PASSWORD": "db-pw",
            "GWW_SECRET_PATH": VALID_TEST_SECRET,
            "DATABASE_URL": "postgres://user:pass@db.internal:5432/prod",
            "REDIS_URL": "redis://:redispass@cache.internal:6379/0",
            "UNLISTED_HOST_VAR": "should-not-leak",
            "PYTHONUTF8": "1",
            "NODE_OPTIONS": "--max-old-space-size=2048",
            "VIRTUAL_ENV": "/tmp/venv",
        }
        with patch.dict(os.environ, injected, clear=False):
            env_res = json.loads(
                self.service.handle_tool(
                    "run_command",
                    {
                        "job_id": self.job_id,
                        "command": f'"{sys.executable}" -B -c "import json, os; print(json.dumps(dict(os.environ)))"',
                    },
                )
            )
        self.assertEqual(env_res["exit_code"], 0)
        child_env = json.loads(env_res["stdout"])
        for forbidden_key in (
            "BITWARDEN_SESSION",
            "BW_SESSION",
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "SSH_AUTH_SOCK",
            "NPM_TOKEN",
            "CUSTOM_DB_PASSWORD",
            "GWW_SECRET_PATH",
            "DATABASE_URL",
            "REDIS_URL",
            "UNLISTED_HOST_VAR",
        ):
            self.assertNotIn(forbidden_key, child_env)
        self.assertEqual(child_env.get("PYTHONUTF8"), "1")
        self.assertEqual(child_env.get("NODE_OPTIONS"), "--max-old-space-size=2048")
        self.assertEqual(child_env.get("VIRTUAL_ENV"), "/tmp/venv")
        self.assertTrue("PATH" in child_env or "Path" in child_env)

        # Timeout cleans full process tree promptly (Win32 Job Object / POSIX killpg)
        timeout_res = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "command": f'"{sys.executable}" -B -c "import time; time.sleep(15)"',
                    "timeout_sec": 1,
                },
            )
        )
        self.assertTrue(timeout_res["timed_out"])
        self.assertTrue(timeout_res["tree_cleaned"])
        self.assertEqual(timeout_res["exit_code"], -1)

        # submit_done writes SUMMARY.md FIRST and DONE.json LAST, then locks job as terminal done
        write_order: list[str] = []
        orig_write_text = bridge_server.atomic_write_text

        def trace_write(path: Path, text: str) -> None:
            write_order.append(path.name)
            orig_write_text(path, text)

        with patch.object(bridge_server, "atomic_write_text", side_effect=trace_write):
            done_res = json.loads(
                self.service.handle_tool(
                    "submit_done",
                    {
                        "job_id": self.job_id,
                        "attempt": 1,
                        "result": {"ok": True, "fixed": 1},
                        "summary_md": "# Done\nAll tests passed.\n",
                    },
                )
            )
        self.assertTrue(done_res["ok"])
        self.assertEqual(write_order[:2], ["SUMMARY.md", "DONE.json"])

        done_data = json.loads((self.output_dir / "DONE.json").read_text(encoding="utf-8"))
        self.assertEqual(done_data["job_id"], self.job_id)
        self.assertEqual(done_data["attempt"], 1)
        self.assertEqual(done_data["status"], "done")
        self.assertTrue(done_data["ok"])
        self.assertFalse((self.work_dir / "DONE.json").exists())

        # Once terminal done, further writes/commands/submits are rejected
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "write_file", {"job_id": self.job_id, "path": "late.txt", "content": "x"}
            )
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "submit_done",
                {"job_id": self.job_id, "result": {"ok": True}, "summary_md": "dup"},
            )


class BridgeSecurityFencingAndReadonlyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "repo"
        self.outside_dir = self.base / "outside"
        self.output_dir = self.base / "outputs" / "ro_job"
        self.work_dir.mkdir(parents=True)
        self.outside_dir.mkdir(parents=True)
        (self.work_dir / "main.py").write_text("x = 1\n", encoding="utf-8")
        (self.outside_dir / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")

        self.service = bridge_server.BridgeService(self.state_dir, secret_path=VALID_TEST_SECRET)
        self.rw_job = "job_rw"
        self.ro_job = "job_ro"
        self.nocmd_job = "job_nocmd"
        self.push_job = "job_push"
        self.dc_job = "job_dc"

        self.service.register_job(
            {
                "job_id": self.rw_job,
                "mode": "coding",
                "readonly": False,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.base / "outputs" / "rw"),
            }
        )
        self.service.register_job(
            {
                "job_id": self.ro_job,
                "mode": "review",
                "readonly": True,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.output_dir),
            }
        )
        self.service.register_job(
            {
                "job_id": self.nocmd_job,
                "mode": "review",
                "readonly": True,
                "allow_commands": False,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.base / "outputs" / "nc"),
            }
        )
        self.service.register_job(
            {
                "job_id": self.push_job,
                "mode": "coding",
                "readonly": False,
                "allow_git_push": True,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.base / "outputs" / "push"),
            }
        )
        self.service.register_job(
            {
                "job_id": self.dc_job,
                "mode": "coding",
                "backend": "dc",
                "readonly": False,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.base / "outputs" / "dc"),
            }
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_secret_path_validation_and_cli_forbids_secret_flag(self) -> None:
        for bad_secret in (
            "",
            "/",
            "/mcp",
            "/mcp/",
            "/mcp/too-short-1234",
            "/mcp/<random-secret-token-1234567890>",
            "/mcp/placeholder-token-0123456789abcdef",
            "/mcp/changeme-0123456789abcdef0123",
            "/mcp/" + ("a" * 32),
        ):
            with self.assertRaises(ValueError, msg=f"Should reject secret_path={bad_secret!r}"):
                bridge_server.validate_secret_path(bad_secret)
            with self.assertRaises(ValueError):
                bridge_server.BridgeService(self.state_dir, secret_path=bad_secret)

        # CLI must NOT expose --secret-path so secret never lands in argv
        parser = bridge_server.build_arg_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["--secret-path", VALID_TEST_SECRET])

    def test_exclusive_job_registration_and_readonly_output_boundary(self) -> None:
        # Duplicate job_id must fail with FileExistsError (never overwrite)
        with self.assertRaises(FileExistsError):
            self.service.register_job(
                {
                    "job_id": self.rw_job,
                    "mode": "coding",
                    "root_dir": str(self.work_dir),
                    "output_dir": str(self.base / "outputs" / "dup"),
                }
            )

        # Readonly output_dir inside or equal to root_dir rejected at both registration and submit_done
        for bad_out in (self.work_dir, self.work_dir / "nested_out"):
            with self.assertRaises(PermissionError):
                bridge_server.validate_readonly_output_dir(self.work_dir, bad_out)
            with self.assertRaises(PermissionError):
                self.service.register_job(
                    {
                        "job_id": f"ro_bad_{bad_out.name}",
                        "mode": "review",
                        "readonly": True,
                        "root_dir": str(self.work_dir),
                        "output_dir": str(bad_out),
                    }
                )
            self.assertFalse((self.work_dir / "nested_out").exists())

        # Even if a job file on disk was tampered with to point output_dir inside root_dir, submit_done blocks it!
        tampered_path = bridge_server.job_file_path(self.state_dir, self.ro_job)
        rec = json.loads(tampered_path.read_text(encoding="utf-8"))
        rec["output_dir"] = str(self.work_dir / "evil_out")
        bridge_server.atomic_write_json(tampered_path, rec)
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "submit_done",
                {"job_id": self.ro_job, "result": {"ok": True}, "summary_md": "x"},
            )
        self.assertFalse((self.work_dir / "evil_out").exists())

    def test_terminal_status_backend_and_attempt_fencing(self) -> None:
        # Non-bridge job cannot invoke bridge tools
        with self.assertRaises(PermissionError):
            self.service.handle_tool("claim_job", {"job_id": self.dc_job})
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "write_file", {"job_id": self.dc_job, "path": "a.txt", "content": "hi"}
            )

        # Stale/mismatched attempt rejected on attempt=1
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "write_file",
                {"job_id": self.rw_job, "attempt": 2, "path": "a.txt", "content": "hi"},
            )

        # Bump active_attempt to 2 (simulating retry revoking attempt 1)
        jpath = bridge_server.job_file_path(self.state_dir, self.rw_job)
        rec = json.loads(jpath.read_text(encoding="utf-8"))
        rec["active_attempt"] = 2
        rec["attempt"] = 2
        bridge_server.atomic_write_json(jpath, rec)

        # Attempt 1 AND omitted attempt are both rejected!
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "write_file",
                {"job_id": self.rw_job, "attempt": 1, "path": "a.txt", "content": "stale"},
            )
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "write_file",
                {"job_id": self.rw_job, "path": "a.txt", "content": "omitted"},
            )
        # Attempt 2 succeeds!
        ok_res = json.loads(
            self.service.handle_tool(
                "write_file",
                {"job_id": self.rw_job, "attempt": 2, "path": "a.txt", "content": "fresh"},
            )
        )
        self.assertTrue(ok_res["ok"])

        # Terminal states (timeout, cancelled) reject all further tool calls
        for term_state in ("timeout", "cancelled"):
            rec["status"] = term_state
            bridge_server.atomic_write_json(jpath, rec)
            with self.assertRaises(PermissionError, msg=f"Should reject status={term_state}"):
                self.service.handle_tool(
                    "write_file",
                    {"job_id": self.rw_job, "attempt": 2, "path": "a.txt", "content": "late"},
                )

    def test_four_security_categories_hard_blocked(self) -> None:
        # 1. Path escape: .. traversal, absolute external path, cross-drive, symlink
        for bad_path in (
            "../outside/secret.txt",
            "sub/../../outside/secret.txt",
            str(self.outside_dir / "secret.txt"),
        ):
            with self.assertRaises(PermissionError, msg=f"Should block {bad_path}"):
                bridge_server.resolve_safe_path(self.work_dir, bad_path)

        cross_path = (
            "C:\\Windows\\System32\\drivers\\etc\\hosts" if os.name == "nt" else "/etc/passwd"
        )
        with self.assertRaises(PermissionError):
            bridge_server.resolve_safe_path(self.work_dir, cross_path)

        link_path = self.work_dir / "escape_link.txt"
        symlink_created = False
        try:
            os.symlink(self.outside_dir / "secret.txt", link_path)
            symlink_created = True
        except OSError:
            pass
        if symlink_created:
            with self.assertRaises(PermissionError):
                bridge_server.resolve_safe_path(self.work_dir, "escape_link.txt")
            self.assertNotIn("escape_link.txt", bridge_server.walk_safe_files(self.work_dir))

        # 2. Sensitive paths blocked (case-insensitive)
        for sensitive in (
            ".env",
            ".env.local",
            ".ENV.production",
            ".ssh/id_rsa",
            ".aws/credentials",
            ".gnupg/secring.gpg",
            "secrets/token.json",
            "sub/.aws/credentials",
            "sub/secrets/state.pem",
        ):
            with self.assertRaises(PermissionError, msg=f"Should block sensitive {sensitive}"):
                bridge_server.resolve_safe_path(self.work_dir, sensitive)

        # 3. Dangerous commands hard-blocked
        rw_rec = self.service.load_job(self.rw_job)
        for bad_cmd in (
            "git push origin main",
            "git -C . push --force",
            "format C:",
            "shutdown /s /t 0",
            "reg add HKCU\\Software\\Evil /v x /d y",
            "reg delete HKCU\\Software\\Evil",
            "rm -rf /",
            "Remove-Item -Recurse C:\\",
            "cat ~/.ssh/id_rsa",
            "type library.json",
            "echo bitwarden",
            "dir state.dpapi",
            "cat id_ed25519",
        ):
            with self.assertRaises(PermissionError, msg=f"Should block cmd: {bad_cmd}"):
                bridge_server.validate_command(bad_cmd, rw_rec)

        bridge_server.validate_command("git log -n 5 --format=%H", rw_rec)
        push_rec = self.service.load_job(self.push_job)
        bridge_server.validate_command("git push origin feature-branch", push_rec)

        # 4. job_id path traversal blocked
        for bad_jid in ("../evil", "a/b", "a\\b", "..", ""):
            with self.assertRaises(ValueError):
                bridge_server.validate_job_id(bad_jid)

    def test_readonly_forbids_host_shell_allows_only_shell_free_git_and_external_submit_done(self) -> None:
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "write_file", {"job_id": self.ro_job, "path": "hacked.txt", "content": "nope"}
            )
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "edit_file",
                {"job_id": self.ro_job, "path": "main.py", "old_text": "x = 1", "new_text": "x = 2"},
            )

        ro_rec = self.service.load_job(self.ro_job)
        # Arbitrary scripts, test runners, shell operators, git write/escape flags ALL blocked!
        for bad_ro_cmd in (
            "npm test",
            "npx tsc --noEmit",
            f'"{sys.executable}" -B -c "print(1)"',
            "echo hi > out.txt",
            "git status && echo pwned",
            "git status; whoami",
            "git log | cat",
            "git -c core.pager=evil log",
            "git -C .. status",
            "git --git-dir=/tmp status",
            "git diff --no-index /etc/passwd /dev/null",
            "git log --output=evil.txt",
            "git log -o evil.txt",
            "git diff --ext-diff",
            "git show HEAD:.env",
            "git show HEAD:../outside/secret.txt",
            "git commit -m evil",
            "git checkout -- main.py",
            "git reset --hard",
        ):
            with self.assertRaises(PermissionError, msg=f"Readonly must block: {bad_ro_cmd}"):
                bridge_server.validate_command(bad_ro_cmd, ro_rec, root=self.work_dir)

        # Initialize real git repo in work_dir, THEN dirty main.py so `git diff` produces real output!
        subprocess.run(["git", "init"], cwd=str(self.work_dir), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=str(self.work_dir), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(self.work_dir), check=True, capture_output=True)
        subprocess.run(["git", "add", "main.py"], cwd=str(self.work_dir), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(self.work_dir), check=True, capture_output=True)
        (self.work_dir / "main.py").write_text("x = 2\n", encoding="utf-8", newline="\n")

        diff_res = json.loads(
            self.service.handle_tool("run_command", {"job_id": self.ro_job, "command": "git diff"})
        )
        self.assertEqual(diff_res["exit_code"], 0, msg=f"Dirty git diff failed: {diff_res}")
        self.assertIn("-x = 1", diff_res["stdout"])
        self.assertIn("+x = 2", diff_res["stdout"])

        for ok_git_cmd in (
            "git status --short",
            "git log -n 1 --oneline",
            "git show HEAD:main.py",
            "git rev-parse HEAD",
        ):
            res = json.loads(
                self.service.handle_tool(
                    "run_command", {"job_id": self.ro_job, "command": ok_git_cmd}
                )
            )
            self.assertEqual(res["exit_code"], 0, msg=f"Failed {ok_git_cmd}: {res}")

        # allow_commands=False blocks even read-only git commands
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "run_command", {"job_id": self.nocmd_job, "command": "git status"}
            )

        # submit_done writes SUMMARY.md & DONE.json to external output_dir without touching work_dir
        done_res = json.loads(
            self.service.handle_tool(
                "submit_done",
                {
                    "job_id": self.ro_job,
                    "result": {"verdict": "approve", "issues": []},
                    "summary_md": "# Review\nClean.\n",
                },
            )
        )
        self.assertTrue(done_res["ok"])
        self.assertTrue((self.output_dir / "DONE.json").is_file())
        self.assertTrue((self.output_dir / "SUMMARY.md").is_file())
        self.assertFalse((self.work_dir / "DONE.json").exists())


class BridgeHTTPProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "work"
        self.out_dir = self.base / "out"
        self.work_dir.mkdir(parents=True)
        self.out_dir.mkdir(parents=True)
        (self.work_dir / "hello.txt").write_text("hello bridge\n", encoding="utf-8")

        self.secret_path = VALID_TEST_SECRET
        self.service = bridge_server.BridgeService(
            self.state_dir, secret_path=self.secret_path, server_name="Test Bridge"
        )
        self.service.register_job(
            {
                "job_id": "http_job_1",
                "mode": "coding",
                "readonly": False,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.out_dir),
                "task_prompt": "Inspect hello.txt",
            }
        )
        self.server = bridge_server.BridgeHTTPServer(
            ("127.0.0.1", 0),
            self.service,
            request_timeout=2.0,
            max_body_bytes=4096,
            max_line_bytes=256,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3.0)
        self._tmp.cleanup()

    def test_http_methods_origin_log_redaction_and_chunked_post(self) -> None:
        stderr_buf = io.StringIO()
        with patch.object(sys, "stderr", stderr_buf):
            # HEAD -> 200
            status, headers, _ = _raw_http_request(
                "127.0.0.1",
                self.port,
                f"HEAD {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("mcp-protocol-version"), "2025-11-25")

            # Disallowed Origin -> 403
            for bad_origin in (
                "https://evil.example",
                "null",
                "https://gemini.google.com.evil.example",
            ):
                st_o, _, _ = _raw_http_request(
                    "127.0.0.1",
                    self.port,
                    (
                        f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        f"Origin: {bad_origin}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    ).encode("ascii"),
                )
                self.assertEqual(st_o, 403, msg=f"Should block Origin={bad_origin}")

            # Allowed Origin (https://gemini.google.com) -> 200 on ping
            ping_body = json.dumps({"jsonrpc": "2.0", "id": "p1", "method": "ping"}).encode("utf-8")
            st_ok, _, body_ok = _raw_http_request(
                "127.0.0.1",
                self.port,
                (
                    f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"Origin: https://gemini.google.com\r\n"
                    f"Content-Length: {len(ping_body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                + ping_body,
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(json.loads(body_ok.decode("utf-8"))["result"], {})

            # GET /healthz -> 200 JSON
            status, _, body = _raw_http_request(
                "127.0.0.1",
                self.port,
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            self.assertEqual(status, 200)
            health = json.loads(body.decode("utf-8"))
            self.assertTrue(health["ok"])
            self.assertEqual(health["tools_count"], 8)

            # Other GET -> 405 Allow: POST
            status, headers, _ = _raw_http_request(
                "127.0.0.1",
                self.port,
                f"GET {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(status, 405)
            self.assertEqual(headers.get("allow"), "POST")

            # POST wrong path -> 404
            status, _, _ = _raw_http_request(
                "127.0.0.1",
                self.port,
                (
                    f"POST /mcp/wrong HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"Content-Length: {len(ping_body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                + ping_body,
            )
            self.assertEqual(status, 404)

            # POST notification (no id) -> 202
            notif_body = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
            status, _, _ = _raw_http_request(
                "127.0.0.1",
                self.port,
                (
                    f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"Content-Length: {len(notif_body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                + notif_body,
            )
            self.assertEqual(status, 202)

            # Valid chunked POST initialize + tools/list + tools/call
            def send_chunked_rpc(msg: dict) -> dict:
                raw_json = json.dumps(msg).encode("utf-8")
                chunked = _encode_chunked(raw_json, chunk_size=17)
                req = (
                    f"POST {self.secret_path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii") + chunked
                st, _, resp_body = _raw_http_request("127.0.0.1", self.port, req)
                self.assertEqual(st, 200)
                return json.loads(resp_body.decode("utf-8"))

            init_resp = send_chunked_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertEqual(init_resp["result"]["protocolVersion"], "2025-11-25")

            list_resp = send_chunked_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            self.assertEqual(len(list_resp["result"]["tools"]), 8)

            call_resp = send_chunked_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "claim_job", "arguments": {"job_id": "http_job_1", "attempt": 1}},
                }
            )
            self.assertFalse(call_resp["result"]["isError"])

            unk_resp = send_chunked_rpc({"jsonrpc": "2.0", "id": 4, "method": "no/such_method"})
            self.assertEqual(unk_resp["error"]["code"], -32601)

        # Verify secret_path token NEVER leaked into stderr logs!
        logs = stderr_buf.getvalue()
        self.assertIn("/mcp/[redacted]", logs)
        self.assertIn("/healthz", logs)
        self.assertNotIn("k9x2m7p4q8r5t1v6w3y0z8a4b7c2d5e9", logs)

    def test_http_framing_limits_short_read_and_incomplete_chunked_rejected(self) -> None:
        # 1. Fixed Content-Length exceeding max_body_bytes (4096) -> 413 + Connection: close
        st, hdrs, _ = _raw_http_request(
            "127.0.0.1",
            self.port,
            (
                f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Content-Length: 99999\r\n\r\n"
            ).encode("ascii"),
        )
        self.assertEqual(st, 413)
        self.assertEqual(hdrs.get("connection"), "close")

        # 2. Chunked body exceeding max_body_bytes (4096) -> 413 + Connection: close
        big_chunk = b"a" * 2500
        chunked_over = (
            f"{len(big_chunk):x}\r\n".encode("ascii")
            + big_chunk
            + b"\r\n"
            + f"{len(big_chunk):x}\r\n".encode("ascii")
            + big_chunk
            + b"\r\n0\r\n\r\n"
        )
        st2, hdrs2, _ = _raw_http_request(
            "127.0.0.1",
            self.port,
            (
                f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n"
            ).encode("ascii")
            + chunked_over,
        )
        self.assertEqual(st2, 413)
        self.assertEqual(hdrs2.get("connection"), "close")

        # 3. Oversized chunk header line (> max_line_bytes=256) -> 413 + Connection: close
        long_ext = b"1;" + (b"x" * 400) + b"\r\n"
        st3, hdrs3, _ = _raw_http_request(
            "127.0.0.1",
            self.port,
            (
                f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n"
            ).encode("ascii")
            + long_ext,
        )
        self.assertEqual(st3, 413)
        self.assertEqual(hdrs3.get("connection"), "close")

        # 4. Incomplete chunked body (valid JSON chunk, but MISSING final `0\r\n\r\n`) -> 400!
        valid_json = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        incomplete_chunked = f"{len(valid_json):x}\r\n".encode("ascii") + valid_json + b"\r\n"
        st4, hdrs4, _ = _raw_http_request(
            "127.0.0.1",
            self.port,
            (
                f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n"
            ).encode("ascii")
            + incomplete_chunked,
            shutdown_write=True,
        )
        self.assertEqual(st4, 400)
        self.assertEqual(hdrs4.get("connection"), "close")

        # 5. Fixed Content-Length short read (EOF before Content-Length bytes) -> 400!
        st5, hdrs5, _ = _raw_http_request(
            "127.0.0.1",
            self.port,
            (
                f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Content-Length: {len(valid_json) + 10}\r\n\r\n"
            ).encode("ascii")
            + valid_json,
            shutdown_write=True,
        )
        self.assertEqual(st5, 400)
        self.assertEqual(hdrs5.get("connection"), "close")

        # 6. Stalled body read hits request_timeout cleanly and closes connection
        fast_srv = bridge_server.BridgeHTTPServer(
            ("127.0.0.1", 0), self.service, request_timeout=0.25
        )
        fast_port = fast_srv.server_address[1]
        ft = threading.Thread(
            target=fast_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        ft.start()
        try:
            with socket.create_connection(("127.0.0.1", fast_port), timeout=2.0) as s:
                s.sendall(
                    (
                        f"POST {self.secret_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        f"Content-Length: 50\r\n\r\npartial"
                    ).encode("ascii")
                )
                s.settimeout(2.0)
                resp = s.recv(4096)
            self.assertIn(b"400", resp.splitlines()[0])
            self.assertIn(b"Connection: close", resp)
        finally:
            fast_srv.shutdown()
            fast_srv.server_close()
            ft.join(timeout=2.0)

    def test_concurrent_http_calls_isolated_per_job_files(self) -> None:
        self.service.register_job(
            {
                "job_id": "http_job_2",
                "mode": "review",
                "readonly": True,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.base / "out2"),
                "task_prompt": "Review hello.txt",
            }
        )

        def call_one(jid: str, idx: int) -> None:
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": "list_files", "arguments": {"job_id": jid, "attempt": 1}},
                }
            ).encode("utf-8")
            req = (
                f"POST {self.secret_path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + body
            st, _, resp_body = _raw_http_request("127.0.0.1", self.port, req)
            self.assertEqual(st, 200)
            parsed = json.loads(resp_body.decode("utf-8"))
            self.assertFalse(parsed["result"]["isError"])

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = [
                pool.submit(call_one, "http_job_1" if i % 2 == 0 else "http_job_2", i)
                for i in range(12)
            ]
            for fut in futs:
                fut.result()

        log1 = bridge_server.call_log_path(self.state_dir, "http_job_1").read_text(encoding="utf-8").splitlines()
        log2 = bridge_server.call_log_path(self.state_dir, "http_job_2").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(log1), 6)
        self.assertEqual(len(log2), 6)


class WebWorkerDispatchAndWatchdogTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "work"
        self.work_dir.mkdir(parents=True)
        self.cfg_path = self.base / "config.json"
        self.cfg_data = {
            "local_host": "127.0.0.1",
            "local_port": 18791,
            "remote_ssh_host": "example-host",
            "remote_port": 18791,
            "secret_path": VALID_TEST_SECRET,
            "public_url": f"https://example.invalid{VALID_TEST_SECRET}",
            "bridge_app_name": "Orca Local Worktree Bridge",
            "dc_app_name": "Desktop Commander Remote Mcp",
            "state_dir": str(self.state_dir),
            "default_backend": "bridge",
            "default_model": "neon",
            "accounts": [
                {"index": 1, "label": "acc1", "email": "one@example.invalid"},
                {"index": 2, "label": "acc2", "email": "two@example.invalid"},
                {"index": 3, "label": "acc3", "enabled": False},
            ],
        }
        self.cfg_path.write_text(json.dumps(self.cfg_data), encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_config_loading_and_explicit_account_validation(self) -> None:
        with patch.dict(os.environ, {"GWW_CONFIG": str(self.cfg_path)}, clear=False):
            cfg = bridge_server.load_config()
        self.assertTrue(cfg["config_exists"])
        self.assertEqual(cfg["secret_path"], VALID_TEST_SECRET)
        self.assertEqual(bridge_server.account_indices(cfg), [1, 2])  # disabled acc 3 excluded

        # Disabled or unknown explicit --account must fail fast
        for bad_acc in (3, 99):
            with self.assertRaises(ValueError):
                web_worker.prepare_job_record(
                    {"job_id": f"bad_acc_{bad_acc}", "mode": "content", "task": "hi", "account": bad_acc},
                    cfg,
                )

        # Missing config leaves secret_path empty (no silent fallback to /mcp)
        missing = self.base / "does-not-exist.json"
        cfg_default = bridge_server.load_config(missing)
        self.assertFalse(cfg_default["config_exists"])
        self.assertEqual(cfg_default["secret_path"], "")

    def test_batch_single_source_load_balancing_and_duplicate_or_existing_done_rejected(self) -> None:
        cfg = bridge_server.load_config(self.cfg_path)
        cfg["accounts"] = bridge_server.normalize_accounts([1, 2, 3])

        # Pre-seed 1 verified done job on account 2 (should NOT count toward active load)
        out_done = self.base / "out_done"
        out_done.mkdir()
        (out_done / "DONE.json").write_text(
            json.dumps({"job_id": "pre_done", "attempt": 1, "status": "done"}),
            encoding="utf-8",
        )
        bridge_server.create_job_record_exclusive(
            self.state_dir,
            {
                "job_id": "pre_done",
                "account": 2,
                "status": "dispatched",
                "attempt": 1,
                "active_attempt": 1,
                "backend": "bridge",
                "output_dir": str(out_done),
            },
        )

        # Real batch registration of 12 jobs via prepare_job_record (single on-disk counting source!)
        records = [
            web_worker.prepare_job_record(
                {"job_id": f"batch_{i:02d}", "mode": "content", "task": f"task {i}", "account": "auto"},
                cfg,
            )
            for i in range(12)
        ]
        counts = {1: 0, 2: 0, 3: 0}
        for r in records:
            counts[r["account"]] += 1
        self.assertEqual(counts, {1: 4, 2: 4, 3: 4})

        # Duplicate job_id rejected by prepare_job_record
        with self.assertRaises(FileExistsError):
            web_worker.prepare_job_record(
                {"job_id": "batch_00", "mode": "content", "task": "dup", "account": "auto"},
                cfg,
            )

        # Pre-existing DONE.json in output_dir rejected before dispatch
        pre_out = self.base / "pre_done_out"
        pre_out.mkdir()
        (pre_out / "DONE.json").write_text('{"stale": true}', encoding="utf-8")
        with self.assertRaises(FileExistsError):
            web_worker.prepare_job_record(
                {
                    "job_id": "stale_out_job",
                    "mode": "content",
                    "task": "hello",
                    "output_dir": str(pre_out),
                },
                cfg,
            )

        # Two distinct job_ids sharing the same empty output_dir rejected via .gww-owner.json (O_EXCL)
        shared_out = self.base / "shared_empty_out"
        shared_out.mkdir()
        web_worker.prepare_job_record(
            {"job_id": "owner_job_a", "mode": "content", "task": "a", "output_dir": str(shared_out)},
            cfg,
        )
        self.assertTrue((shared_out / ".gww-owner.json").is_file())
        with self.assertRaises(FileExistsError):
            web_worker.prepare_job_record(
                {"job_id": "owner_job_b", "mode": "content", "task": "b", "output_dir": str(shared_out)},
                cfg,
            )

        # Readonly job with output_dir inside worktree rejected BEFORE creating directory
        nested_out = self.work_dir / "should_not_exist"
        with self.assertRaises(PermissionError):
            web_worker.prepare_job_record(
                {
                    "job_id": "ro_bad_out",
                    "mode": "review",
                    "worktree": str(self.work_dir),
                    "output_dir": str(nested_out),
                    "task": "audit",
                },
                cfg,
            )
        self.assertFalse(nested_out.exists())

    def test_persistent_os_account_lock_mutual_exclusion(self) -> None:
        with web_worker.AccountLock(self.state_dir, 1, timeout_sec=1.0):
            # Different account acquires concurrently
            with web_worker.AccountLock(self.state_dir, 2, timeout_sec=1.0):
                pass
            # Same account in another thread blocks and times out cleanly
            err_box: list[BaseException] = []

            def contend() -> None:
                try:
                    with web_worker.AccountLock(self.state_dir, 1, timeout_sec=0.15, poll_sec=0.02):
                        pass
                except BaseException as exc:
                    err_box.append(exc)

            t = threading.Thread(target=contend)
            t.start()
            t.join(timeout=2.0)
            self.assertEqual(len(err_box), 1)
            self.assertIsInstance(err_box[0], TimeoutError)

        # After release, re-acquisition succeeds immediately
        with web_worker.AccountLock(self.state_dir, 1, timeout_sec=0.5):
            pass

    def test_dispatch_prompt_includes_attempt_and_single_line(self) -> None:
        cfg = bridge_server.load_config(self.cfg_path)
        job_bridge = {
            "job_id": "j_bridge_ro",
            "attempt": 2,
            "active_attempt": 2,
            "mode": "review",
            "backend": "bridge",
            "readonly": True,
            "root_dir": str(self.work_dir),
            "output_dir": str(self.base / "out_b"),
            "task_prompt": "Line 1\nLine 2 review",
        }
        p_bridge = web_worker.build_dispatch_prompt(job_bridge, cfg)
        self.assertNotIn("\n", p_bridge)
        self.assertIn('claim_job(job_id="j_bridge_ro", attempt=2)', p_bridge)
        self.assertIn('submit_done(job_id="j_bridge_ro", attempt=2', p_bridge)
        self.assertIn("readonly=true", p_bridge)

        job_dc = {
            "job_id": "j_dc_rw",
            "attempt": 1,
            "active_attempt": 1,
            "mode": "coding",
            "backend": "dc",
            "readonly": False,
            "root_dir": str(self.work_dir),
            "output_dir": str(self.base / "out_dc"),
            "task_prompt": "Fix bug\nRun tests",
        }
        spec_file = self.base / "out_dc" / "TASK_PROMPT.md"
        p_dc = web_worker.build_dispatch_prompt(job_dc, cfg, dc_task_spec_file=spec_file)
        self.assertNotIn("\n", p_dc)
        self.assertIn("@Desktop Commander Remote Mcp", p_dc)
        self.assertIn('"job_id":"j_dc_rw","attempt":1', p_dc)
        self.assertIn("SUMMARY.md", p_dc)
        self.assertIn("DONE.json", p_dc)

    def test_warm_tab_reuse_and_strict_pre_send_and_uncertain_guards(self) -> None:
        cfg = bridge_server.load_config(self.cfg_path)
        jobs = [
            web_worker.prepare_job_record(
                {
                    "job_id": f"warm_{i}",
                    "mode": "coding",
                    "model": "carbon" if i == 1 else "neon",
                    "worktree": str(self.work_dir),
                    "task": f"Task {i}",
                    "account": 1,
                    "backend": "bridge",
                },
                cfg,
            )
            for i in (1, 2, 3)
        ]

        state = {
            "tabs_created": 0,
            "tabs_closed": 0,
            "goto_calls": 0,
            "new_chat_clicks": 0,
            "task_clicks": 0,
            "mode_switches": 0,
            "job_idx": 0,
            "popup1": True,
            "popup2": True,
            "task_active": False,
            "task_click_miss_once": True,
            "current_model": "Neon",
            "url": "https://gemini.google.com/u/1/app?pli=1",
        }

        def fake_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                state["tabs_created"] += 1
                state["task_active"] = False
                state["url"] = "https://gemini.google.com/u/1/app?pli=1"
                return {"ok": True, "result": {"browserPageId": f"page_u1_{state['tabs_created']}"}}
            if cmd == "tab" and args[1] == "close":
                state["tabs_closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "goto":
                state["goto_calls"] += 1
                state["task_active"] = False
                state["url"] = "https://gemini.google.com/u/1/app?pli=1"
                return {"ok": True, "result": {}}
            if cmd == "eval":
                return {"ok": True, "result": {"result": state["url"]}}
            if cmd == "snapshot":
                lines = []
                if state["popup1"]:
                    lines.append('button "不关联内容应用，直接使用" [ref=e10]')
                elif state["popup2"] and state["task_clicks"] >= 1:
                    lines.append('heading "将任务交给 Gemini"')
                    lines.append('button "继续" [ref=e11]')
                else:
                    if state["job_idx"] == 1:
                        lines.append('link "发起新对话" [ref=e12]')
                    if state["task_active"]:
                        lines.append('button "取消选择 任务" [ref=e20]')
                    else:
                        lines.append('button "任务" [ref=e20]')
                    lines.append(
                        f'button "打开模式选择器，当前模式为“{state["current_model"]}”" [ref=e30]'
                    )
                    lines.append('textbox "为 Gemini 输入提示" [ref=e40]')
                return {"ok": True, "text": "\n".join(lines)}
            if cmd == "click":
                el = args[args.index("--element") + 1]
                if el == "@e10":
                    state["popup1"] = False
                    return {"ok": True, "result": {}}
                if el == "@e11":
                    state["popup2"] = False
                    return {"ok": True, "result": {}}
                if el == "@e12":
                    state["new_chat_clicks"] += 1
                    state["task_active"] = False
                    state["url"] = "https://gemini.google.com/u/1/app"
                    return {"ok": True, "result": {}}
                if el == "@e20":
                    state["task_clicks"] += 1
                    if state["task_click_miss_once"]:
                        state["task_click_miss_once"] = False
                    else:
                        state["task_active"] = True
                    return {"ok": True, "result": {}}
                if el == "@e30":
                    return {
                        "ok": True,
                        "result": {
                            "effects": {
                                "page": {
                                    "lines": [
                                        'menuitemradio "Gemini 4 Neon" [ref=e31]',
                                        'menuitemradio "Gemini 4 Carbon" [ref=e32]',
                                    ]
                                }
                            }
                        },
                    }
                if el == "@e31":
                    state["current_model"] = "Neon"
                    state["mode_switches"] += 1
                    return {"ok": True, "result": {}}
                if el == "@e32":
                    state["current_model"] = "Carbon"
                    state["mode_switches"] += 1
                    return {"ok": True, "result": {}}
                if el == "@e50":
                    state["job_idx"] += 1
                    state["url"] = f"https://gemini.google.com/u/1/app/chatid0000{state['job_idx']}"
                    return {"ok": True, "result": {}}
            if cmd == "fill":
                return {
                    "ok": True,
                    "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}},
                }
            raise AssertionError(f"Unexpected orca args: {args}")

        dispatched = web_worker.fire_account_batch(
            1, jobs, cfg, runner=fake_orca, sleep_fn=lambda _s: None
        )
        self.assertEqual(len(dispatched), 3)
        self.assertEqual(state["tabs_created"], 3)
        self.assertEqual(state["tabs_closed"], 3)
        self.assertEqual(state["task_clicks"], 4)
        self.assertEqual(state["mode_switches"], 2)

        # Negative test A: Task activation never confirms -> abort BEFORE fill/send!
        j_fail_task = web_worker.prepare_job_record(
            {"job_id": "fail_task_act", "mode": "content", "task": "x", "account": 1}, cfg
        )
        sent_or_filled = {"fill": 0, "closed": 0}

        def stuck_task_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_stuck"}}
            if args[0] == "tab" and args[1] == "close":
                sent_or_filled["closed"] += 1
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {
                    "ok": True,
                    "text": 'button "任务" [ref=e20]\nbutton "打开模式选择器，当前模式为“Neon”" [ref=e30]\ntextbox "为 Gemini 输入提示" [ref=e40]',
                }
            if args[0] == "click":
                return {"ok": True, "result": {}}
            if args[0] == "fill":
                sent_or_filled["fill"] += 1
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        with self.assertRaises(RuntimeError):
            web_worker.fire_account_batch(
                1, [j_fail_task], cfg, runner=stuck_task_orca, sleep_fn=lambda _s: None
            )
        self.assertEqual(sent_or_filled["fill"], 0)
        self.assertEqual(sent_or_filled["closed"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "fail_task_act")["status"], "failed")

        # Negative test B: Model switch fails to confirm Carbon -> abort BEFORE fill/send!
        j_fail_model = web_worker.prepare_job_record(
            {"job_id": "fail_model_sel", "mode": "content", "model": "carbon", "task": "x", "account": 1},
            cfg,
        )
        model_track = {"fill": 0, "closed": 0}

        def wrong_model_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_model"}}
            if args[0] == "tab" and args[1] == "close":
                model_track["closed"] += 1
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {
                    "ok": True,
                    "text": 'button "取消选择 任务" [ref=e20]\nbutton "打开模式选择器，当前模式为“Neon”" [ref=e30]\ntextbox "为 Gemini 输入提示" [ref=e40]',
                }
            if args[0] == "click":
                return {
                    "ok": True,
                    "result": {
                        "effects": {"page": {"lines": ['menuitemradio "Gemini 4 Carbon" [ref=e32]']}}
                    },
                }
            if args[0] == "fill":
                model_track["fill"] += 1
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        with self.assertRaises(RuntimeError):
            web_worker.fire_account_batch(
                1, [j_fail_model], cfg, runner=wrong_model_orca, sleep_fn=lambda _s: None
            )
        self.assertEqual(model_track["fill"], 0)
        self.assertEqual(model_track["closed"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "fail_model_sel")["status"], "failed")

        # Negative test C: Send clicked but URL never changes to /app/<id> -> status='uncertain', NO blind retry!
        j_unc = web_worker.prepare_job_record(
            {"job_id": "send_uncertain_01", "mode": "content", "task": "x", "account": 1}, cfg
        )

        def uncertain_send_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_unc"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {
                    "ok": True,
                    "text": 'button "取消选择 任务" [ref=e20]\nbutton "打开模式选择器，当前模式为“Neon”" [ref=e30]\ntextbox "为 Gemini 输入提示" [ref=e40]',
                }
            if args[0] == "fill":
                return {
                    "ok": True,
                    "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}},
                }
            if args[0] == "eval":
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            return {"ok": True, "result": {}}

        unc_out = web_worker.fire_account_batch(
            1, [j_unc], cfg, runner=uncertain_send_orca, sleep_fn=lambda _s: None
        )
        self.assertEqual(unc_out[0]["status"], "uncertain")
        self.assertTrue(unc_out[0]["send_uncertain"])
        self.assertFalse(
            web_worker.should_retry_zero_call(
                unc_out[0], now=time.time() + 100.0, watchdog_sec=35, max_retries=2, calls_count=0
            )
        )

        # Negative test D: timeout <= 0 or expired deadline inside lock MUST NOT open browser or dispatch!
        j_exp = web_worker.prepare_job_record(
            {"job_id": "expired_before_fire", "mode": "content", "task": "x", "account": 1}, cfg
        )
        opened = {"count": 0}

        def forbid_browser_orca(args: list[str], **_kw) -> dict:
            opened["count"] += 1
            raise AssertionError("Browser should never be opened for expired deadline!")

        exp_out = web_worker.fire_account_batch(
            1, [j_exp], cfg, runner=forbid_browser_orca, timeout_sec=0
        )
        self.assertEqual(opened["count"], 0)
        self.assertEqual(exp_out[0]["status"], "timeout")

        # Negative test E: Model switch drops 任务 mode on latest snapshot -> MUST abort BEFORE fill/send!
        j_drop = web_worker.prepare_job_record(
            {"job_id": "model_drops_task", "mode": "content", "model": "carbon", "task": "x", "account": 1},
            cfg,
        )
        drop_state = {"switched": False, "fill": 0, "send": 0, "closed": 0}

        def drop_task_on_switch_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_drop"}}
            if args[0] == "tab" and args[1] == "close":
                drop_state["closed"] += 1
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                if not drop_state["switched"]:
                    return {
                        "ok": True,
                        "text": 'button "取消选择 任务" [ref=e20]\nbutton "打开模式选择器，当前模式为“Neon”" [ref=e30]\ntextbox "为 Gemini 输入提示" [ref=e40]',
                    }
                # After switching to Carbon, 任务 reverted to unpressed button "任务"!
                return {
                    "ok": True,
                    "text": 'button "任务" [ref=e20]\nbutton "打开模式选择器，当前模式为“Carbon”" [ref=e30]\ntextbox "为 Gemini 输入提示" [ref=e40]',
                }
            if args[0] == "click":
                el = args[args.index("--element") + 1]
                if el == "@e30":
                    return {
                        "ok": True,
                        "result": {"effects": {"page": {"lines": ['menuitemradio "Gemini 4 Carbon" [ref=e32]']}}},
                    }
                if el == "@e32":
                    drop_state["switched"] = True
                    return {"ok": True, "result": {}}
                if el == "@e50":
                    drop_state["send"] += 1
                return {"ok": True, "result": {}}
            if args[0] == "fill":
                drop_state["fill"] += 1
                return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
            return {"ok": True, "result": {}}

        with self.assertRaises(RuntimeError):
            web_worker.fire_account_batch(
                1, [j_drop], cfg, runner=drop_task_on_switch_orca, sleep_fn=lambda _s: None
            )
        self.assertEqual(drop_state["fill"], 0)
        self.assertEqual(drop_state["send"], 0)
        self.assertEqual(drop_state["closed"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "model_drops_task")["status"], "failed")

        # Negative test F: Deadline passes right before clicking Send -> MUST NOT click Send!
        j_late = web_worker.prepare_job_record(
            {"job_id": "deadline_before_send", "mode": "content", "task": "x", "account": 1}, cfg
        )
        late_clock = {"t": 100.0}
        late_clicks = {"send": 0}

        def late_send_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_late"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {
                    "ok": True,
                    "text": 'button "取消选择 任务" [ref=e20]\nbutton "打开模式选择器，当前模式为“Neon”" [ref=e30]\ntextbox "为 Gemini 输入提示" [ref=e40]',
                }
            if args[0] == "fill":
                # Simulate slow UI pushing clock past deadline right before Send click!
                late_clock["t"] = 205.0
                return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
            if args[0] == "click" and args[args.index("--element") + 1] == "@e50":
                late_clicks["send"] += 1
            return {"ok": True, "result": {}}

        late_out = web_worker.fire_account_batch(
            1,
            [j_late],
            cfg,
            runner=late_send_orca,
            now_fn=lambda: late_clock["t"],
            sleep_fn=lambda _s: None,
            deadline_at=200.0,
        )
        self.assertEqual(late_clicks["send"], 0)
        self.assertEqual(late_out[0]["status"], "timeout")

    def test_watchdog_dc_no_blind_retry_verified_done_and_bridge_auto_retry(self) -> None:
        self.assertEqual(web_worker.DEFAULT_WATCHDOG_SEC, 35)

        # DC backend MUST NEVER blindly trigger 35s zero-call retry
        job_dc = {
            "status": "dispatched",
            "backend": "dc",
            "active_attempt": 1,
            "dispatched_at": 100.0,
        }
        self.assertFalse(
            web_worker.should_retry_zero_call(
                job_dc, now=300.0, watchdog_sec=35, max_retries=3, calls_count=0
            )
        )

        # Bridge backend triggers at 35s iff 0 calls and before deadline
        job_b = {
            "status": "dispatched",
            "backend": "bridge",
            "active_attempt": 1,
            "dispatched_at": 100.0,
            "baseline_calls": 0,
        }
        self.assertFalse(
            web_worker.should_retry_zero_call(
                job_b, now=134.0, watchdog_sec=35, max_retries=1, calls_count=0, deadline_at=500.0
            )
        )
        self.assertTrue(
            web_worker.should_retry_zero_call(
                job_b, now=135.0, watchdog_sec=35, max_retries=1, calls_count=0, deadline_at=500.0
            )
        )
        self.assertFalse(
            web_worker.should_retry_zero_call(
                job_b, now=501.0, watchdog_sec=35, max_retries=1, calls_count=0, deadline_at=500.0
            )
        )

        # Verified DONE.json guard: reject garbage 1-byte file, wrong job_id, and stale attempt!
        cfg = bridge_server.load_config(self.cfg_path)
        job = web_worker.prepare_job_record(
            {"job_id": "verify_done_job", "mode": "content", "task": "write", "account": 1, "backend": "bridge"},
            cfg,
        )
        job["status"] = "dispatched"
        job["attempt"] = 2
        job["active_attempt"] = 2
        job["attempts"] = 2
        job["dispatched_at"] = 1000.0
        web_worker.save_job_record(self.state_dir, job)

        done_file = Path(job["done_file"])
        done_file.write_text("x", encoding="utf-8")
        self.assertIsNone(web_worker.read_verified_done(job))

        done_file.write_text('{"job_id":"other_job","attempt":2}', encoding="utf-8")
        self.assertIsNone(web_worker.read_verified_done(job))

        done_file.write_text('{"job_id":"verify_done_job","attempt":1}', encoding="utf-8")
        self.assertIsNone(web_worker.read_verified_done(job))

        done_file.write_text('{"job_id":"verify_done_job","attempt":2,"status":"done"}', encoding="utf-8")
        self.assertIsNotNone(web_worker.read_verified_done(job))

        # wait_for_jobs MUST still verify DONE.json even when job.status == "done" (1-byte bad file fails!)
        j_bad_done = web_worker.prepare_job_record(
            {"job_id": "fake_done_status", "mode": "content", "task": "x", "account": 1, "backend": "bridge"},
            cfg,
        )
        j_bad_done["status"] = "done"
        j_bad_done["attempt"] = 1
        j_bad_done["active_attempt"] = 1
        web_worker.save_job_record(self.state_dir, j_bad_done)
        Path(j_bad_done["done_file"]).write_text("x", encoding="utf-8")
        bad_wait = web_worker.wait_for_jobs(["fake_done_status"], cfg, timeout_sec=10, poll_sec=0.05)
        self.assertFalse(bad_wait["ok"])
        self.assertEqual(bad_wait["done_count"], 0)
        self.assertEqual(bad_wait["failed_count"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "fake_done_status")["status"], "failed")

        # Shared per-job lock: retry reservation aborts if a bridge call arrived before lock acquisition
        j_race = web_worker.prepare_job_record(
            {"job_id": "retry_call_arrived", "mode": "content", "task": "x", "account": 1, "backend": "bridge"},
            cfg,
        )
        j_race["status"] = "dispatched"
        j_race["attempt"] = 1
        j_race["active_attempt"] = 1
        j_race["attempts"] = 1
        j_race["baseline_calls"] = 0
        web_worker.save_job_record(self.state_dir, j_race)
        call_file = bridge_server.call_log_path(self.state_dir, "retry_call_arrived")
        call_file.parent.mkdir(parents=True, exist_ok=True)
        call_file.write_text('{"job_id":"retry_call_arrived","attempt":1,"tool":"claim_job","ok":true}\n', encoding="utf-8")
        should_fire, rec_after, _ = web_worker._reserve_job_attempt(
            self.state_dir,
            "retry_call_arrived",
            1,
            now_fn=lambda: 2000.0,
            deadline_at=3000.0,
            timeout_sec=1000.0,
            expected_attempt=1,
            max_retries=1,
        )
        self.assertFalse(should_fire)
        self.assertEqual(rec_after["active_attempt"], 1)
        self.assertEqual(rec_after["status"], "running")

        # End-to-end wait_for_jobs auto-retry on 35s zero-call bridge job
        job_r = web_worker.prepare_job_record(
            {"job_id": "retry_job", "mode": "content", "task": "poem", "account": 1, "backend": "bridge"},
            cfg,
        )
        job_r["status"] = "dispatched"
        job_r["attempt"] = 1
        job_r["active_attempt"] = 1
        job_r["attempts"] = 1
        job_r["dispatched_at"] = 1000.0
        job_r["baseline_calls"] = 0
        web_worker.save_job_record(self.state_dir, job_r)

        clock = {"t": 1000.0}
        retried_calls = {"count": 0}

        def fake_now() -> float:
            return clock["t"]

        def fake_sleep(_sec: float) -> None:
            clock["t"] += 20.0

        def fake_redispatch(to_retry: list[dict], _cfg: dict, **_kw) -> list[dict]:
            retried_calls["count"] += 1
            updated = []
            for j in to_retry:
                j2 = dict(j)
                j2["attempt"] = 2
                j2["active_attempt"] = 2
                j2["attempts"] = 2
                j2["dispatched_at"] = clock["t"]
                web_worker.save_job_record(self.state_dir, j2)
                Path(j2["done_file"]).write_text(
                    json.dumps({"job_id": j2["job_id"], "attempt": 2, "status": "done"}),
                    encoding="utf-8",
                )
                updated.append(j2)
            return updated

        summary = web_worker.wait_for_jobs(
            ["retry_job"],
            cfg,
            timeout_sec=300,
            retries=1,
            watchdog_sec=35,
            poll_sec=3,
            dispatch_fn=fake_redispatch,
            now_fn=fake_now,
            sleep_fn=fake_sleep,
        )
        self.assertTrue(summary["ok"])
        self.assertEqual(retried_calls["count"], 1)
        self.assertEqual(summary["jobs"][0]["attempt"], 2)

    def test_doctor_uses_real_mcp_ping_and_excludes_self_probe_process(self) -> None:
        svc = bridge_server.BridgeService(self.state_dir, secret_path=VALID_TEST_SECRET)
        srv = bridge_server.BridgeHTTPServer(("127.0.0.1", 0), svc)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            cfg = bridge_server.load_config(self.cfg_path)
            cfg["local_port"] = port
            cfg["secret_path"] = VALID_TEST_SECRET
            cfg["public_url"] = f"http://127.0.0.1:{port}{VALID_TEST_SECRET}"

            report = web_worker.run_doctor(
                cfg,
                runner=lambda args, **_kw: {"ok": True, "result": {"tabs": []}},
                dc_checker=lambda: {"running": True, "pids": [4321]},
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["checks"]["public_url"]["method"], "POST ping")
            self.assertTrue(report["checks"]["public_url"]["ok"])
            self.assertNotIn("k9x2m7p4q8r5t1v6w3y0z8a4b7c2d5e9", json.dumps(report))

            # Wrong secret path in public_url MUST fail POST ping (even though HEAD returns 200!)
            cfg_wrong = {**cfg, "public_url": f"http://127.0.0.1:{port}/mcp/wrong-secret-path-000000000000"}
            bad_report = web_worker.run_doctor(
                cfg_wrong,
                runner=lambda args, **_kw: {"ok": True, "result": {"tabs": []}},
                dc_checker=lambda: {"running": False, "pids": []},
            )
            self.assertFalse(bad_report["ok"])
            self.assertFalse(bad_report["checks"]["public_url"]["ok"])
            self.assertEqual(bad_report["checks"]["public_url"]["status_code"], 404)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3.0)

        # DC process filter excludes self PID and Win32_Process/pgrep probe shells
        records = [
            {"pid": os.getpid(), "cmdline": "python desktop-commander"},
            {"pid": 5555, "cmdline": "powershell -Command Get-CimInstance Win32_Process desktop-commander"},
            {"pid": 6666, "cmdline": "pgrep -f desktop-commander"},
            {"pid": 7777, "cmdline": "node /opt/desktop-commander/dist/index.js"},
        ]
        self.assertEqual(
            web_worker._filter_dc_process_records(records, self_pid=os.getpid()),
            [7777],
        )

    def test_parallel_multi_account_dispatch_and_cli_subcommands(self) -> None:
        cfg = bridge_server.load_config(self.cfg_path)
        jobs = [
            web_worker.prepare_job_record(
                {"job_id": f"par_{acc}", "mode": "content", "task": "hello", "account": acc},
                cfg,
            )
            for acc in (1, 2)
        ]
        barrier = threading.Barrier(2, timeout=3.0)
        both_concurrent = {"ok": False}

        def fake_fire(acc: int, acc_jobs: list[dict], _cfg: dict, **_kw) -> list[dict]:
            barrier.wait()
            both_concurrent["ok"] = True
            return [
                {**j, "status": "dispatched", "chat_url": f"https://gemini.google.com/u/{acc}/app/abc12345"}
                for j in acc_jobs
            ]

        with patch.object(web_worker, "fire_account_batch", side_effect=fake_fire):
            out = web_worker.dispatch_jobs(jobs, cfg)
        self.assertTrue(both_concurrent["ok"])
        self.assertEqual([j["job_id"] for j in out], ["par_1", "par_2"])

        parser = web_worker.build_arg_parser()
        a_run = parser.parse_args(
            [
                "--config",
                str(self.cfg_path),
                "run",
                "--mode",
                "review",
                "--model",
                "carbon",
                "--worktree",
                str(self.work_dir),
                "--readonly",
                "--task",
                "Audit diff",
                "--account",
                "auto",
                "--backend",
                "bridge",
                "--async",
                "--json",
            ]
        )
        self.assertEqual(a_run.command, "run")
        self.assertTrue(a_run.async_mode)
        self.assertEqual(a_run.watchdog_sec, 35)
        self.assertEqual(parser.parse_args(["batch", "--jobs-file", "j.json", "--async"]).command, "batch")
        self.assertEqual(parser.parse_args(["wait", "--job-id", "a,b"]).command, "wait")
        self.assertEqual(parser.parse_args(["status", "--active-only"]).command, "status")
        self.assertEqual(parser.parse_args(["doctor", "--json"]).command, "doctor")

    def test_dom_aria_pressed_task_mode_positive_and_negative(self) -> None:
        cfg = bridge_server.load_config(self.cfg_path)

        # Positive case: real Gemini snapshot NEVER shows [pressed=true] (still plain `- button "任务" [ref=e84]`),
        # while DOM eval reports aria-pressed === "true" after clicking 任务 -> MUST proceed & dispatch!
        j_ok = web_worker.prepare_job_record(
            {"job_id": "dom_task_ok", "mode": "content", "model": "neon", "task": "hello", "account": 1},
            cfg,
        )
        ok_state = {"pressed": False, "url": "https://gemini.google.com/u/1/app?pli=1", "fills": 0, "sends": 0, "closed": 0}

        def real_gemini_ok_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_dom_ok"}}
            if cmd == "tab" and args[1] == "close":
                ok_state["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                return {
                    "ok": True,
                    "text": (
                        '- button "对话" [ref=e83]\n'
                        '- button "任务" [ref=e84]\n'
                        '- button "打开模式选择器，当前模式为“Neon”" [ref=e90]\n'
                        '- textbox "为 Gemini 输入提示" [ref=e91]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": ok_state["pressed"]}}
                return {"ok": True, "result": {"result": ok_state["url"]}}
            if cmd == "click":
                el = args[args.index("--element") + 1]
                if el == "@e84":
                    ok_state["pressed"] = True
                elif el == "@e99":
                    ok_state["sends"] += 1
                    ok_state["url"] = "https://gemini.google.com/u/1/app/realdom0001"
                return {"ok": True, "result": {}}
            if cmd == "fill":
                ok_state["fills"] += 1
                return {"ok": True, "result": {"effects": {"page": {"lines": ['- button "发送" [ref=e99]']}}}}
            raise AssertionError(f"Unexpected orca args: {args}")

        out = web_worker.fire_account_batch(
            1, [j_ok], cfg, runner=real_gemini_ok_orca, sleep_fn=lambda _s: None
        )
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["status"], "dispatched")
        self.assertEqual(out[0]["chat_url"], "https://gemini.google.com/u/1/app/realdom0001")
        self.assertEqual(ok_state["fills"], 1)
        self.assertEqual(ok_state["sends"], 1)
        self.assertEqual(ok_state["closed"], 1)

        # Negative case A: real Gemini snapshot + DOM eval stays false after clicking -> abort before fill/send!
        j_false = web_worker.prepare_job_record(
            {"job_id": "dom_task_false", "mode": "content", "model": "neon", "task": "hello", "account": 1},
            cfg,
        )
        false_state = {"fills": 0, "sends": 0, "closed": 0}

        def real_gemini_false_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_dom_false"}}
            if cmd == "tab" and args[1] == "close":
                false_state["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                return {
                    "ok": True,
                    "text": (
                        '- button "任务" [ref=e84]\n'
                        '- button "打开模式选择器，当前模式为“Neon”" [ref=e90]\n'
                        '- textbox "为 Gemini 输入提示" [ref=e91]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": False}}
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            if cmd == "fill":
                false_state["fills"] += 1
            if cmd == "click" and args[args.index("--element") + 1] == "@e99":
                false_state["sends"] += 1
            return {"ok": True, "result": {}}

        with self.assertRaises(RuntimeError):
            web_worker.fire_account_batch(
                1, [j_false], cfg, runner=real_gemini_false_orca, sleep_fn=lambda _s: None
            )
        self.assertEqual(false_state["fills"], 0)
        self.assertEqual(false_state["sends"], 0)
        self.assertEqual(false_state["closed"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "dom_task_false")["status"], "failed")

        # Negative case B: DOM explicitly returns false on _verify_ready_before_send -> overrides snapshot & aborts!
        j_drop = web_worker.prepare_job_record(
            {"job_id": "dom_presend_false", "mode": "content", "model": "neon", "task": "hello", "account": 1},
            cfg,
        )
        drop_state = {"eval_calls": 0, "fills": 0, "sends": 0, "closed": 0}

        def real_gemini_drop_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_dom_drop"}}
            if cmd == "tab" and args[1] == "close":
                drop_state["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                return {
                    "ok": True,
                    "text": (
                        '- button "取消选择 任务" [ref=e84]\n'
                        '- button "打开模式选择器，当前模式为“Neon”" [ref=e90]\n'
                        '- textbox "为 Gemini 输入提示" [ref=e91]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    drop_state["eval_calls"] += 1
                    # True during _activate_task_mode, False right before send in _verify_ready_before_send!
                    return {"ok": True, "result": {"result": drop_state["eval_calls"] == 1}}
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            if cmd == "fill":
                drop_state["fills"] += 1
            if cmd == "click" and args[args.index("--element") + 1] == "@e99":
                drop_state["sends"] += 1
            return {"ok": True, "result": {}}

        with self.assertRaises(RuntimeError):
            web_worker.fire_account_batch(
                1, [j_drop], cfg, runner=real_gemini_drop_orca, sleep_fn=lambda _s: None
            )
        self.assertEqual(drop_state["fills"], 0)
        self.assertEqual(drop_state["sends"], 0)
        self.assertEqual(drop_state["closed"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "dom_presend_false")["status"], "failed")

    def test_delayed_model_selector_render_polls_and_switches_to_target(self) -> None:
        cfg = bridge_server.load_config(self.cfg_path)
        self.assertEqual(
            web_worker.find_model_selector('- button "Open mode selector, current mode is Carbon" [ref=e77]'),
            "@e77",
        )
        self.assertTrue(
            web_worker._is_model_selected('- button "Open mode selector, current mode is Carbon" [ref=e77]', "Carbon")
        )
        self.assertFalse(
            web_worker._is_model_selected('- button "Open mode selector" [ref=e77]', "Carbon")
        )
        self.assertFalse(
            web_worker._is_model_selected(
                '- button "Open mode selector, current mode is Carbon, switch to Neon" [ref=e77]',
                "Neon",
            )
        )
        self.assertTrue(
            web_worker._is_model_selected(
                '- button "Open mode selector, current mode is Carbon, switch to Neon" [ref=e77]',
                "Carbon",
            )
        )

        j_ok = web_worker.prepare_job_record(
            {"job_id": "delayed_selector_ok", "mode": "content", "model": "neon", "task": "hello", "account": 1},
            cfg,
        )
        state = {
            "pressed": False,
            "post_task_snaps": 0,
            "switched": False,
            "after_switch_snaps": 0,
            "mode_switches": 0,
            "fills": 0,
            "sends": 0,
            "closed": 0,
            "url": "https://gemini.google.com/u/1/app?pli=1",
        }
        sleeps: list[float] = []

        def delayed_selector_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_delayed_ok"}}
            if cmd == "tab" and args[1] == "close":
                state["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                lines = [
                    '- button "对话" [ref=e83]',
                    '- button "任务" [ref=e84]',
                ]
                if state["switched"]:
                    state["after_switch_snaps"] += 1
                    # Simulate a 1-frame DOM transition during _verify_ready_before_send after dropdown close.
                    if state["after_switch_snaps"] != 2:
                        lines.append('- button "打开模式选择器，当前模式为“Neon”" [ref=e90]')
                elif state["pressed"]:
                    state["post_task_snaps"] += 1
                    # First 3 post-task snapshots lack mode selector; 4th frame renders Carbon!
                    if state["post_task_snaps"] >= 4:
                        lines.append('- button "打开模式选择器，当前模式为“Carbon”" [ref=e90]')
                lines.append('- textbox "为 Gemini 输入提示" [ref=e91]')
                return {"ok": True, "text": "\n".join(lines)}
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": state["pressed"]}}
                return {"ok": True, "result": {"result": state["url"]}}
            if cmd == "click":
                el = args[args.index("--element") + 1]
                if el == "@e84":
                    state["pressed"] = True
                    return {"ok": True, "result": {}}
                if el == "@e90":
                    return {
                        "ok": True,
                        "result": {
                            "effects": {
                                "page": {
                                    "lines": [
                                        '- menuitemradio "Gemini 4 Neon" [ref=e92]',
                                        '- menuitemradio "Gemini 4 Carbon" [ref=e93]',
                                    ]
                                }
                            }
                        },
                    }
                if el == "@e92":
                    state["switched"] = True
                    state["mode_switches"] += 1
                    return {"ok": True, "result": {}}
                if el == "@e99":
                    state["sends"] += 1
                    state["url"] = "https://gemini.google.com/u/1/app/delayedok01"
                    return {"ok": True, "result": {}}
            if cmd == "fill":
                state["fills"] += 1
                return {"ok": True, "result": {"effects": {"page": {"lines": ['- button "发送" [ref=e99]']}}}}
            raise AssertionError(f"Unexpected orca args: {args}")

        out = web_worker.fire_account_batch(
            1, [j_ok], cfg, runner=delayed_selector_orca, sleep_fn=sleeps.append
        )
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["status"], "dispatched")
        self.assertEqual(out[0]["chat_url"], "https://gemini.google.com/u/1/app/delayedok01")
        self.assertEqual(state["post_task_snaps"], 4)
        self.assertEqual(state["after_switch_snaps"], 3)
        self.assertEqual(state["mode_switches"], 1)
        self.assertEqual(state["fills"], 1)
        self.assertEqual(state["sends"], 1)
        self.assertEqual(state["closed"], 1)
        self.assertIn(0.5, sleeps)

    def test_missing_model_selector_exhausts_poll_and_fails_closed(self) -> None:
        cfg = bridge_server.load_config(self.cfg_path)
        j_missing = web_worker.prepare_job_record(
            {"job_id": "missing_selector_fail", "mode": "content", "model": "neon", "task": "hello", "account": 1},
            cfg,
        )
        state = {"pressed": False, "snaps": 0, "fills": 0, "sends": 0, "closed": 0}
        sleeps: list[float] = []

        def never_renders_selector_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_missing_sel"}}
            if cmd == "tab" and args[1] == "close":
                state["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                state["snaps"] += 1
                return {
                    "ok": True,
                    "text": (
                        '- button "对话" [ref=e83]\n'
                        '- button "任务" [ref=e84]\n'
                        '- textbox "为 Gemini 输入提示" [ref=e91]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": state["pressed"]}}
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            if cmd == "click":
                el = args[args.index("--element") + 1]
                if el == "@e84":
                    state["pressed"] = True
                elif el == "@e99":
                    state["sends"] += 1
                return {"ok": True, "result": {}}
            if cmd == "fill":
                state["fills"] += 1
                return {"ok": True, "result": {}}
            raise AssertionError(f"Unexpected orca args: {args}")

        with self.assertRaisesRegex(
            RuntimeError, r"missing model selector; cannot confirm model 4 Neon before send"
        ):
            web_worker.fire_account_batch(
                1, [j_missing], cfg, runner=never_renders_selector_orca, sleep_fn=sleeps.append
            )
        self.assertEqual(state["fills"], 0)
        self.assertEqual(state["sends"], 0)
        self.assertEqual(state["closed"], 1)
        # 1 sleep in _activate_task_mode + 16 bounded 0.5s polls (8.0s) in _ensure_model_selected
        self.assertEqual(sleeps.count(0.5), 17)
        rec = web_worker.load_job_record(self.state_dir, "missing_selector_fail")
        self.assertEqual(rec["status"], "failed")
        self.assertIn("missing model selector", rec["error"])

        # Pre-send verification also remains strictly fail-closed if selector shows wrong model after switch
        j_presend = web_worker.prepare_job_record(
            {"job_id": "presend_wrong_model", "mode": "content", "model": "neon", "task": "hello", "account": 1},
            cfg,
        )
        presend_state = {"calls": 0, "fills": 0, "sends": 0, "closed": 0}

        def presend_wrong_model_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_presend_bad"}}
            if cmd == "tab" and args[1] == "close":
                presend_state["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                presend_state["calls"] += 1
                # First snapshot (activate + ensure) looks like Neon; subsequent _verify_ready_before_send snapshots drop to Carbon!
                model_label = "Neon" if presend_state["calls"] <= 1 else "Carbon"
                return {
                    "ok": True,
                    "text": (
                        '- button "取消选择 任务" [ref=e84]\n'
                        f'- button "打开模式选择器，当前模式为“{model_label}”" [ref=e90]\n'
                        '- textbox "为 Gemini 输入提示" [ref=e91]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": True}}
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            if cmd == "fill":
                presend_state["fills"] += 1
            if cmd == "click" and args[args.index("--element") + 1] == "@e99":
                presend_state["sends"] += 1
            return {"ok": True, "result": {}}

        with self.assertRaisesRegex(
            RuntimeError, r"pre-send verification failed: target model 4 Neon is not selected"
        ):
            web_worker.fire_account_batch(
                1, [j_presend], cfg, runner=presend_wrong_model_orca, sleep_fn=lambda _s: None
            )
        self.assertEqual(presend_state["fills"], 0)
        self.assertEqual(presend_state["sends"], 0)
        self.assertEqual(presend_state["closed"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "presend_wrong_model")["status"], "failed")

    def test_presend_eval_error_without_task_button_fails_closed(self) -> None:
        self.assertFalse(
            web_worker.is_task_mode_active(
                '- button "打开模式选择器，当前模式为“Neon”" [ref=e90]\n- textbox "为 Gemini 输入提示" [ref=e91]',
                clicked_task=True,
            )
        )
        self.assertFalse(
            web_worker.is_task_mode_active('- button "任务" [pressed=false, ref=e84]', clicked_task=True)
        )

        cfg = bridge_server.load_config(self.cfg_path)
        j_eval_err = web_worker.prepare_job_record(
            {"job_id": "presend_eval_err_no_task_btn", "mode": "content", "model": "neon", "task": "hello", "account": 1},
            cfg,
        )
        state = {"pressed": False, "post_click_evals": 0, "fills": 0, "sends": 0, "closed": 0}

        def eval_error_missing_task_btn_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_eval_err"}}
            if cmd == "tab" and args[1] == "close":
                state["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                if state["post_click_evals"] == 0:
                    return {
                        "ok": True,
                        "text": (
                            '- button "任务" [ref=e84]\n'
                            '- button "打开模式选择器，当前模式为“Neon”" [ref=e90]\n'
                            '- textbox "为 Gemini 输入提示" [ref=e91]'
                        ),
                    }
                # In _verify_ready_before_send (and its retries): 任务 button is absent, only selector + textbox exist!
                return {
                    "ok": True,
                    "text": (
                        '- button "打开模式选择器，当前模式为“Neon”" [ref=e90]\n'
                        '- textbox "为 Gemini 输入提示" [ref=e91]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    if not state["pressed"]:
                        return {"ok": True, "result": {"result": False}}
                    state["post_click_evals"] += 1
                    # 1st post-click check (_activate_task_mode): DOM true;
                    # 2nd (_verify_ready_before_send frame 1): DOM false;
                    # 3rd+ (retries): eval throws error -> _query_dom_task_mode_active returns None!
                    if state["post_click_evals"] == 1:
                        return {"ok": True, "result": {"result": True}}
                    if state["post_click_evals"] == 2:
                        return {"ok": True, "result": {"result": False}}
                    raise RuntimeError("orca eval failed transiently")
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            if cmd == "click":
                el = args[args.index("--element") + 1]
                if el == "@e84":
                    state["pressed"] = True
                elif el == "@e99":
                    state["sends"] += 1
                return {"ok": True, "result": {}}
            if cmd == "fill":
                state["fills"] += 1
            return {"ok": True, "result": {}}

        with self.assertRaisesRegex(
            RuntimeError, r"pre-send verification failed: 任务 mode is no longer active"
        ):
            web_worker.fire_account_batch(
                1, [j_eval_err], cfg, runner=eval_error_missing_task_btn_orca, sleep_fn=lambda _s: None
            )
        self.assertGreaterEqual(state["post_click_evals"], 3)
        self.assertEqual(state["fills"], 0)
        self.assertEqual(state["sends"], 0)
        self.assertEqual(state["closed"], 1)
        self.assertEqual(
            web_worker.load_job_record(self.state_dir, "presend_eval_err_no_task_btn")["status"],
            "failed",
        )


class ServiceKeeperTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.cfg = {
            "config_path": str(self.base / "config.json"),
            "config_exists": True,
            "local_host": "127.0.0.1",
            "local_port": 18791,
            "remote_ssh_host": "your-ssh-host",
            "remote_port": 18791,
            "secret_path": VALID_TEST_SECRET,
            "public_url": f"https://example.invalid{VALID_TEST_SECRET}",
            "state_dir": str(self.state_dir),
            "accounts": [{"index": 1, "label": "u/1"}],
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_backoff_overflow_safe_and_no_secret_in_bridge_argv(self) -> None:
        delays = [service_keeper.compute_backoff(i) for i in range(1, 8)]
        self.assertEqual(delays, [2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0])
        # Large failure counts MUST NOT raise OverflowError!
        self.assertEqual(service_keeper.compute_backoff(1025), 60.0)
        self.assertEqual(service_keeper.compute_backoff(10**9), 60.0)

        # build_bridge_command NEVER places secret_path in argv, and rejects weak secrets
        bridge_cmd = service_keeper.build_bridge_command(self.cfg)
        self.assertNotIn("--secret-path", bridge_cmd)
        self.assertNotIn(VALID_TEST_SECRET, " ".join(bridge_cmd))

        with self.assertRaises(ValueError):
            service_keeper.build_bridge_command({**self.cfg, "secret_path": "/mcp"})

        cmd = service_keeper.build_tunnel_command(self.cfg)
        self.assertIn("BatchMode=yes", cmd)
        self.assertIn("127.0.0.1:18791:127.0.0.1:18791", cmd)

    def test_keeper_supervision_status_and_failed_stop_retains_handle(self) -> None:
        spawned: list[dict] = []

        class FakePopen:
            def __init__(self, cmd: list[str]) -> None:
                self.cmd = cmd
                self.pid = 10000 + len(spawned)
                self.returncode: int | None = None
                self.stopped = False
                spawned.append({"cmd": cmd, "proc": self})

            def poll(self) -> int | None:
                return self.returncode

            def terminate(self) -> None:
                self.stopped = True
                self.returncode = 0

            def wait(self, timeout: float | None = None) -> int:
                return 0 if self.returncode is None else self.returncode

            def kill(self) -> None:
                self.stopped = True
                self.returncode = -9

        def fake_stop_tree(proc, **_kw):
            proc.terminate()
            return True, None

        with patch.object(bridge_server, "terminate_process_tree", side_effect=fake_stop_tree):
            rc = service_keeper.run_keeper(
                self.cfg,
                no_tunnel=False,
                status_interval_sec=0.1,
                poll_interval_sec=0.05,
                max_loops=2,
                popen_fn=FakePopen,
                healthz_fn=lambda _h, _p: True,
                sleep_fn=lambda _s: None,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(spawned), 2)
        self.assertTrue(all(item["proc"].stopped for item in spawned))

        status_raw = (self.state_dir / "keeper-status.json").read_text(encoding="utf-8")
        self.assertNotIn("k9x2m7p4q8r5t1v6w3y0z8a4b7c2d5e9", status_raw)
        self.assertEqual(json.loads(status_raw)["status"], "stopped")

        # Negative test: when terminate_process_tree reports failure, ManagedProcess retains proc & last_error,
        # AND run_keeper returns non-zero (1) and records status='stop_failed' (NEVER 'stopped' / exit 0)!
        class StubbornProc:
            pid = 42424

            def poll(self):
                return None

        mp = service_keeper.ManagedProcess("bridge", ["python"], popen_fn=lambda _c: StubbornProc())
        mp.tick()
        self.assertIsNotNone(mp.proc)
        with patch.object(
            bridge_server, "terminate_process_tree", return_value=(False, "still alive")
        ):
            stopped = mp.stop(timeout_sec=0.1)
        self.assertFalse(stopped)
        self.assertIsNotNone(mp.proc)
        self.assertIn("still alive", mp.last_error or "")

        with patch.object(
            bridge_server, "terminate_process_tree", return_value=(False, "child refused to exit")
        ):
            fail_rc = service_keeper.run_keeper(
                {**self.cfg, "remote_ssh_host": ""},
                no_tunnel=True,
                status_interval_sec=0.1,
                poll_interval_sec=0.05,
                max_loops=1,
                popen_fn=lambda _c: StubbornProc(),
                healthz_fn=lambda _h, _p: True,
                sleep_fn=lambda _s: None,
            )
        self.assertEqual(fail_rc, 1)
        fail_status = json.loads((self.state_dir / "keeper-status.json").read_text(encoding="utf-8"))
        self.assertEqual(fail_status["status"], "stop_failed")
        self.assertTrue(fail_status["bridge"]["running"])
        self.assertEqual(fail_status["bridge"]["pid"], 42424)
        self.assertIn("child refused to exit", " ".join(fail_status.get("stop_errors") or []))

        # Windows without Job Object MUST run taskkill /F /T FIRST while parent PID is still alive (not proc.terminate first!)
        call_seq: list[str] = []

        class WinMockProc:
            pid = 51515
            returncode = None

            def poll(self):
                return self.returncode

            def terminate(self):
                call_seq.append("terminate")
                self.returncode = 0

            def kill(self):
                call_seq.append("kill")
                self.returncode = 1

            def wait(self, timeout=None):
                call_seq.append("wait")
                return 0

        def fake_taskkill(cmd, **_kw):
            call_seq.append(f"taskkill:{' '.join(cmd)}")
            win_proc.returncode = 1
            return subprocess.CompletedProcess(cmd, 0, "", "")

        win_proc = WinMockProc()
        with patch.object(bridge_server.os, "name", "nt"), patch.object(
            bridge_server.subprocess, "run", side_effect=fake_taskkill
        ):
            ok_kill, err_kill = bridge_server.terminate_process_tree(win_proc, job_obj=None)
        self.assertTrue(ok_kill)
        self.assertIsNone(err_kill)
        self.assertEqual(call_seq[0], "taskkill:taskkill /F /T /PID 51515")
        self.assertNotIn("terminate", call_seq)

        # --no-tunnel mode spawns only bridge_server and rejects missing secret_path
        spawned.clear()
        with patch.object(bridge_server, "terminate_process_tree", side_effect=fake_stop_tree):
            rc2 = service_keeper.run_keeper(
                {**self.cfg, "remote_ssh_host": ""},
                no_tunnel=True,
                status_interval_sec=0.1,
                poll_interval_sec=0.05,
                max_loops=1,
                popen_fn=FakePopen,
                healthz_fn=lambda _h, _p: True,
                sleep_fn=lambda _s: None,
            )
        self.assertEqual(rc2, 0)
        self.assertEqual(len(spawned), 1)
        self.assertIn("bridge_server.py", " ".join(spawned[0]["cmd"]))
        with self.assertRaises(ValueError):
            service_keeper.run_keeper({**self.cfg, "secret_path": ""}, no_tunnel=True)


class BridgeV2ResilienceSpeedTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "worktree"
        self.output_dir = self.base / "output"
        self.outside_dir = self.base / "outside"
        self.work_dir.mkdir(parents=True)
        self.output_dir.mkdir(parents=True)
        self.outside_dir.mkdir(parents=True)
        self.service = bridge_server.BridgeService(self.state_dir, secret_path=VALID_TEST_SECRET)
        self.job_id = "job_v2_01"
        self.service.register_job(
            {
                "job_id": self.job_id,
                "mode": "coding",
                "readonly": False,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.output_dir),
                "task_prompt": "Test v2 bridge upgrades.",
                "dispatched_at": time.time() - 12.5,
            }
        )

    def tearDown(self) -> None:
        self.service.shutdown()
        self._tmp.cleanup()

    def test_output_and_error_secret_redaction_preserves_sha256_and_code_vars(self) -> None:
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        git_sha = "0d513123e4dfdde7c8a3b5b8d128c331589bcc6f"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        fake_aiza = "AIzaSyD1234567890abcdefghijkLMNOPQR"
        fake_sk = "sk-proj-1234567890abcdefghijkLMNOPQR"
        fake_aws = "AKIA1234567890ABCDEF"
        fake_pem = (
            "-----BEGIN " + "RSA PRIVATE KEY-----\n"
            + "MIIEpAIBAAKCAQEA0123456789abcdef0123456789abcdef\n"
            + "-----END " + "RSA PRIVATE KEY-----"
        )
        sample = "\n".join(
            [
                f"sha256={sha256}",
                f"commit={git_sha}",
                "api_key = os.environ.get('API_KEY')",
                "Authorization: Bearer super_secret_jwt_token_value",
                "Authorization: Basic dXNlcjpwYXNzMTIz",
                "Set-Cookie: session_id=topsecretcookie123; HttpOnly",
                "Cookie: __Secure-1PSID=cookieval98765",
                "x-api-key: my_x_api_key_secret_val",
                f"gh={fake_gh}",
                f"google={fake_aiza}",
                f"openai={fake_sk}",
                f"aws={fake_aws}",
                "db=postgres://admin:superpass@db.internal:5432/app",
                "redis=redis://:redissecret@cache.internal:6379/0",
                fake_pem,
            ]
        )
        (self.work_dir / "leak.txt").write_text(sample, encoding="utf-8", newline="\n")

        read_out = self.service.handle_tool(
            "read_files", {"job_id": self.job_id, "paths": ["leak.txt"]}
        )
        self.assertIn(sha256, read_out)
        self.assertIn(git_sha, read_out)
        self.assertIn("api_key = os.environ.get('API_KEY')", read_out)
        for secret_val in (
            "super_secret_jwt_token_value",
            "dXNlcjpwYXNzMTIz",
            "topsecretcookie123",
            "cookieval98765",
            "my_x_api_key_secret_val",
            fake_gh,
            fake_aiza,
            fake_sk,
            fake_aws,
            "superpass",
            "redissecret",
            "MIIEpAIBAAKCAQEA",
        ):
            self.assertNotIn(secret_val, read_out, msg=f"Secret leaked in read_files: {secret_val}")

        grep_out = self.service.handle_tool(
            "grep_files", {"job_id": self.job_id, "pattern": "Bearer|gh=|sha256="}
        )
        self.assertIn(sha256, grep_out)
        self.assertNotIn("super_secret_jwt_token_value", grep_out)
        self.assertNotIn(fake_gh, grep_out)

        cmd_out = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "command": (
                        f'"{sys.executable}" -B -c '
                        f'"import sys; print(\'Authorization: Bearer cmd_secret_999999 {sha256}\'); '
                        f'print(\'{fake_aiza}\', file=sys.stderr)"'
                    ),
                },
            )
        )
        self.assertIn(sha256, cmd_out["stdout"])
        self.assertNotIn("cmd_secret_999999", cmd_out["stdout"])
        self.assertNotIn(fake_aiza, cmd_out["stderr"])

        # HTTP tools/call error redaction + HINT
        srv = bridge_server.BridgeHTTPServer(("127.0.0.1", 0), self.service)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "edit_file",
                        "arguments": {
                            "job_id": self.job_id,
                            "path": "leak.txt",
                            "old_text": f"missing_{fake_sk}",
                            "new_text": "x",
                        },
                    },
                }
            ).encode("utf-8")
            st, _, resp_body = _raw_http_request(
                "127.0.0.1",
                port,
                (
                    f"POST {VALID_TEST_SECRET} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                + body,
            )
            self.assertEqual(st, 200)
            rpc = json.loads(resp_body.decode("utf-8"))
            self.assertTrue(rpc["result"]["isError"])
            err_txt = rpc["result"]["content"][0]["text"]
            self.assertIn("HINT:", err_txt)
            self.assertNotIn(fake_sk, err_txt)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

    def test_sensitive_path_hardening_env_example_allowed_ads_trailing_hardlink_and_local_ports(self) -> None:
        # Safe .env templates MUST be allowed!
        for safe_name in (".env.example", ".env.sample", ".env.template"):
            (self.work_dir / safe_name).write_text("PORT=3000\n", encoding="utf-8")
            resolved = bridge_server.resolve_safe_path(self.work_dir, safe_name)
            self.assertEqual(resolved.name, safe_name)
        walked = bridge_server.walk_safe_files(self.work_dir)
        for safe_name in (".env.example", ".env.sample", ".env.template"):
            self.assertIn(safe_name, walked)

        # Newly hardened sensitive files MUST be blocked!
        for bad_rel in (
            "server.pem",
            "private.key",
            "cert.p12",
            "cert.pfx",
            "passwords.kdbx",
            "id_rsa",
            "id_rsa.pub",
            ".netrc",
            ".npmrc",
            ".git/config",
            ".git-credentials",
            "normal.txt:ads_stream",
            "sub/file.txt:Zone.Identifier",
            "trailing_dot.txt.",
            "trailing_space.txt ",
            "bad_dir /inside.txt",
        ):
            with self.assertRaises(PermissionError, msg=f"Should block path: {bad_rel!r}"):
                bridge_server.resolve_safe_path(self.work_dir, bad_rel)

        # Hard-linked file (st_nlink > 1) MUST be blocked!
        outside_secret = self.outside_dir / "real_secret.txt"
        outside_secret.write_text("OUTSIDE_SECRET", encoding="utf-8")
        hardlink_path = self.work_dir / "hardlinked.txt"
        linked = False
        try:
            os.link(outside_secret, hardlink_path)
            linked = True
        except OSError:
            pass
        if linked:
            with self.assertRaises(PermissionError):
                bridge_server.resolve_safe_path(self.work_dir, "hardlinked.txt")
            with self.assertRaises(PermissionError):
                self.service.handle_tool(
                    "read_files", {"job_id": self.job_id, "paths": ["hardlinked.txt"]}
                )

        # Local high-risk control ports MUST be blocked in validate_command!
        job = self.service.load_job(self.job_id)
        for bad_port_cmd in (
            "curl http://127.0.0.1:18791/healthz",
            "curl http://localhost:13427/status",
            "Invoke-WebRequest http://127.0.0.1:7890",
            "nc 127.0.0.1 7897",
            "curl http://localhost:3425/mcp",
        ):
            with self.assertRaises(PermissionError, msg=f"Should block port probe: {bad_port_cmd}"):
                bridge_server.validate_command(bad_port_cmd, job)
        # Normal dev port and non-network number remain allowed
        bridge_server.validate_command("curl http://127.0.0.1:8000/api", job)
        bridge_server.validate_command(f'"{sys.executable}" -B -c "print(18791)"', job)

    def test_keep_alive_idle_timeout_silent_and_early_healthz_disconnect(self) -> None:
        srv = bridge_server.BridgeHTTPServer(
            ("127.0.0.1", 0), self.service, request_timeout=0.2
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        stderr_buf = io.StringIO()
        try:
            with patch.object(sys, "stderr", stderr_buf):
                # 1. Keep-alive connection gets 200 then sits idle past request_timeout -> silent close!
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                    sock.sendall(
                        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
                    )
                    sock.settimeout(2.0)
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    hdr_blob, _, body_part = buf.partition(b"\r\n\r\n")
                    self.assertIn(b"200 OK", hdr_blob)
                    cl = 0
                    for hline in hdr_blob.decode("iso-8859-1").split("\r\n")[1:]:
                        if hline.lower().startswith("content-length:"):
                            cl = int(hline.split(":", 1)[1].strip())
                    while len(body_part) < cl:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        body_part += chunk
                    self.assertTrue(json.loads(body_part[:cl].decode("utf-8"))["ok"])
                    # Wait for server idle timeout to close cleanly without ERROR log
                    time.sleep(0.35)
                    tail = sock.recv(1024)
                    self.assertEqual(tail, b"")

                # 2. Early disconnect right after sending /healthz -> no traceback / ERROR
                s2 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                s2.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                s2.close()
                time.sleep(0.1)

                logs_silent = stderr_buf.getvalue()
                self.assertNotIn("Request timed out", logs_silent)
                self.assertNotIn("ERROR", logs_silent)

                # 3. Stalled body read STILL logs error and returns 400 + Connection: close
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s3:
                    s3.sendall(
                        (
                            f"POST {VALID_TEST_SECRET} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                            f"Content-Length: 50\r\n\r\npartial"
                        ).encode("ascii")
                    )
                    s3.settimeout(2.0)
                    resp3 = s3.recv(4096)
                self.assertIn(b"400", resp3.splitlines()[0])
                self.assertIn(b"Connection: close", resp3)
                self.assertIn("ERROR Request body error", stderr_buf.getvalue())
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

    def test_claim_job_skip_dirs_and_preview_cap_200(self) -> None:
        for skip_d in (
            "dist",
            "build",
            "target",
            ".next",
            ".turbo",
            "venv",
            ".pytest_cache",
            "coverage",
            ".mypy_cache",
        ):
            d = self.work_dir / skip_d
            d.mkdir(parents=True, exist_ok=True)
            (d / "noise.txt").write_text("skip me", encoding="utf-8")

        files_dir = self.work_dir / "many"
        files_dir.mkdir()
        for i in range(215):
            (files_dir / f"f_{i:03d}.txt").write_text(f"file {i}\n", encoding="utf-8")

        claimed = json.loads(self.service.handle_tool("claim_job", {"job_id": self.job_id}))
        self.assertEqual(len(claimed["files"]), 200)
        self.assertEqual(claimed["total_files"], 215)
        self.assertTrue(claimed["files_truncated"])
        self.assertIn("list_files", claimed["files_hint"])
        self.assertTrue(all("noise.txt" not in f for f in claimed["files"]))

        listed = json.loads(self.service.handle_tool("list_files", {"job_id": self.job_id}))
        self.assertEqual(len(listed["files"]), 215)

    def test_grep_files_rg_and_python_fallback_glob_and_output_mode(self) -> None:
        (self.work_dir / "a.py").write_text("def foo():\n    return 'MATCH_ME'\n", encoding="utf-8")
        (self.work_dir / "b.ts").write_text("const x = 'MATCH_ME';\n", encoding="utf-8")
        (self.work_dir / ".env").write_text("SECRET=MATCH_ME\n", encoding="utf-8")
        (self.work_dir / ".env.example").write_text("EXAMPLE=MATCH_ME\n", encoding="utf-8")
        (self.work_dir / "bad.pem").write_text("KEY=MATCH_ME\n", encoding="utf-8")

        for mode_label, patch_ctx in (
            ("rg_or_auto", patch.object(bridge_server, "DEFAULT_MAX_MATCHES", 200)),
            ("python_fallback", patch.object(bridge_server.shutil, "which", return_value=None)),
        ):
            with patch_ctx:
                res_all = self.service.handle_tool(
                    "grep_files", {"job_id": self.job_id, "pattern": "MATCH_ME"}
                )
                self.assertIn("a.py:2:", res_all, msg=mode_label)
                self.assertIn("b.ts:1:", res_all, msg=mode_label)
                self.assertIn(".env.example:1:", res_all, msg=mode_label)
                self.assertNotIn(".env:1:", res_all, msg=mode_label)
                self.assertNotIn("bad.pem", res_all, msg=mode_label)

                res_glob = self.service.handle_tool(
                    "grep_files", {"job_id": self.job_id, "pattern": "MATCH_ME", "glob": "*.py"}
                )
                self.assertIn("a.py:2:", res_glob, msg=mode_label)
                self.assertNotIn("b.ts", res_glob, msg=mode_label)

                res_files = self.service.handle_tool(
                    "grep_files",
                    {
                        "job_id": self.job_id,
                        "pattern": "MATCH_ME",
                        "output_mode": "files_with_matches",
                    },
                )
                files_list = res_files.splitlines()
                self.assertIn("a.py", files_list, msg=mode_label)
                self.assertIn("b.ts", files_list, msg=mode_label)
                self.assertNotIn(".env", files_list, msg=mode_label)

    def test_read_files_per_item_slices_line_numbers_symbol_outline_and_continuation(self) -> None:
        (self.work_dir / "mod.py").write_text(
            "class Calc:\n"
            "    def add(self, a, b):\n"
            "        return a + b\n"
            "\n"
            "    def mul(self, a, b):\n"
            "        return a * b\n"
            "\n"
            "def helper():\n"
            "    return 42\n",
            encoding="utf-8",
            newline="\n",
        )
        (self.work_dir / "doc.md").write_text(
            "# Intro\nhello\n## Details\nline_a\nline_b\n## End\nbye\n",
            encoding="utf-8",
            newline="\n",
        )

        # Per-item independent line ranges + line_numbers=True
        res_items = self.service.handle_tool(
            "read_files",
            {
                "job_id": self.job_id,
                "line_numbers": True,
                "items": [
                    {"path": "mod.py", "start_line": 8, "end_line": 9},
                    {"path": "doc.md", "start_line": 1, "end_line": 2},
                ],
            },
        )
        self.assertIn("L8: def helper():", res_items)
        self.assertIn("L9:     return 42", res_items)
        self.assertNotIn("def add", res_items)
        self.assertIn("L1: # Intro", res_items)
        self.assertIn("L2: hello", res_items)

        # Outline & symbol slicing
        res_outline = self.service.handle_tool(
            "read_files",
            {"job_id": self.job_id, "items": [{"path": "mod.py", "symbol": "__outline__"}]},
        )
        self.assertIn("class Calc:", res_outline)
        self.assertIn("def add(self, a, b):", res_outline)
        self.assertIn("def helper():", res_outline)

        res_sym = self.service.handle_tool(
            "read_files",
            {
                "job_id": self.job_id,
                "line_numbers": True,
                "items": [
                    {"path": "mod.py", "symbol": "Calc.mul"},
                    {"path": "doc.md", "symbol": "Details"},
                ],
            },
        )
        self.assertIn("L5:     def mul(self, a, b):", res_sym)
        self.assertIn("L6:         return a * b", res_sym)
        self.assertNotIn("def add", res_sym)
        self.assertIn("L3: ## Details", res_sym)
        self.assertIn("L5: line_b", res_sym)
        self.assertNotIn("## End", res_sym)

        # Truncation continuation metadata (has_more + next_start_line)
        (self.work_dir / "long.txt").write_text(
            "\n".join(f"row_{i:03d}_abcdefghij" for i in range(1, 51)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        res_trunc = self.service.handle_tool(
            "read_files",
            {"job_id": self.job_id, "paths": ["long.txt"], "max_chars_per_file": 120},
        )
        self.assertIn("has_more=true next_start_line=", res_trunc)

    def test_edit_file_atomic_batch_rollback_crlf_fuzzy_hint_and_concurrent_lock(self) -> None:
        # 1. CRLF preservation with LF old_text/new_text + batch edits + replace_all
        crlf_file = self.work_dir / "win.txt"
        crlf_file.write_bytes(b"alpha = 1\r\nbeta = 2\r\ntag = x\r\ntag = x\r\n")
        res = json.loads(
            self.service.handle_tool(
                "edit_file",
                {
                    "job_id": self.job_id,
                    "path": "win.txt",
                    "edits": [
                        {"old_text": "alpha = 1\nbeta = 2", "new_text": "alpha = 10\nbeta = 20"},
                        {"old_text": "tag = x", "new_text": "tag = y", "replace_all": True},
                    ],
                },
            )
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["edits_applied"], 2)
        self.assertEqual(res["replacements"], 3)
        self.assertEqual(res["eol"], "crlf")
        self.assertEqual(
            crlf_file.read_bytes(),
            b"alpha = 10\r\nbeta = 20\r\ntag = y\r\ntag = y\r\n",
        )

        # 2. All-or-nothing rollback + closest_match_hint on 2nd edit miss
        before_bytes = crlf_file.read_bytes()
        with self.assertRaises(ValueError) as ctx:
            self.service.handle_tool(
                "edit_file",
                {
                    "job_id": self.job_id,
                    "path": "win.txt",
                    "edits": [
                        {"old_text": "alpha = 10", "new_text": "alpha = 999"},
                        {"old_text": "beta = 2000", "new_text": "beta = 3000"},
                    ],
                },
            )
        self.assertIn("closest_match_hint: lines", str(ctx.exception))
        self.assertEqual(crlf_file.read_bytes(), before_bytes)

        # 3. Concurrent writes/edits to same file serialize cleanly under per-file mutex
        shared = self.work_dir / "shared.txt"
        shared.write_text("\n".join(f"slot_{i}=0" for i in range(10)) + "\n", encoding="utf-8")

        def mutate(idx: int) -> None:
            self.service.handle_tool(
                "edit_file",
                {
                    "job_id": self.job_id,
                    "path": "shared.txt",
                    "old_text": f"slot_{idx}=0",
                    "new_text": f"slot_{idx}=1",
                },
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            futs = [pool.submit(mutate, i) for i in range(10)]
            for fut in futs:
                fut.result()
        final_lines = shared.read_text(encoding="utf-8").splitlines()
        self.assertEqual(final_lines, [f"slot_{i}=1" for i in range(10)])

    def test_run_command_async_active_cmds_reap_sleep_block_clixml_compact_and_win206(self) -> None:
        # 1. Pure sleep commands blocked with wait_sec guidance
        for bad_sleep in (
            "sleep 10",
            "Start-Sleep -Seconds 5",
            "timeout /t 15 /nobreak",
            "ping -n 5 127.0.0.1 > nul",
        ):
            with self.assertRaises(ValueError, msg=f"Should block pure sleep: {bad_sleep}") as ctx:
                self.service.handle_tool(
                    "run_command", {"job_id": self.job_id, "command": bad_sleep}
                )
            self.assertIn("wait_sec", str(ctx.exception))

        # 2. CLIXML + ANSI + CR cleaning & >8KB compaction
        dirty = (
            "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"progress\">noise</S></Objs>\r\n"
            "\x1b[31mFAIL: boom\x1b[0m\r\nprogress 10%\rprogress 100%\r\n"
        )
        cleaned = bridge_server.clean_terminal_output(dirty)
        self.assertNotIn("CLIXML", cleaned)
        self.assertNotIn("<Objs", cleaned)
        self.assertNotIn("\x1b[", cleaned)
        self.assertIn("FAIL: boom", cleaned)
        self.assertIn("progress 100%", cleaned)
        self.assertNotIn("progress 10%", cleaned)

        verbose = "\n".join(
            [f"ok line {i}: " + ("x" * 90) for i in range(120)]
            + ["Traceback (most recent call last):", "AssertionError: expected 1 == 2"]
            + [f"tail line {i}: " + ("y" * 90) for i in range(30)]
        )
        compacted, was_comp = bridge_server.compact_command_output(verbose, threshold=4096)
        self.assertTrue(was_comp)
        self.assertLess(len(compacted), len(verbose))
        self.assertIn("AssertionError: expected 1 == 2", compacted)

        # 3. WinError 206 pre-check & catch
        with patch.object(bridge_server.os, "name", "nt"):
            with self.assertRaises(ValueError) as ctx206:
                bridge_server._validate_shell_cmd_length("echo " + ("a" * 7600))
            self.assertIn("write_file", str(ctx206.exception))
        fake_err = OSError("filename too long")
        fake_err.winerror = 206  # type: ignore[attr-defined]
        with patch.object(bridge_server.subprocess, "Popen", side_effect=fake_err):
            with self.assertRaises(ValueError) as ctx_pop:
                self.service.handle_tool(
                    "run_command", {"job_id": self.job_id, "command": "echo hi"}
                )
            self.assertIn("write_file", str(ctx_pop.exception))

        # 4. Async background=True + active-cmds.json + incremental wait_sec poll
        start_res = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "background": True,
                    "command": (
                        f'"{sys.executable}" -B -c '
                        '"import time, sys; print(\'chunk1\', flush=True); time.sleep(0.4); print(\'chunk2\', flush=True)"'
                    ),
                },
            )
        )
        self.assertTrue(start_res["running"])
        cmd_id = start_res["cmd_id"]
        active_snap = json.loads(
            bridge_server.active_cmds_path(self.state_dir).read_text(encoding="utf-8")
        )
        self.assertGreaterEqual(active_snap["by_job"].get(self.job_id, 0), 1)

        poll_res = json.loads(
            self.service.handle_tool(
                "run_command",
                {"job_id": self.job_id, "cmd_id": cmd_id, "wait_sec": 10},
            )
        )
        self.assertFalse(poll_res["running"])
        self.assertEqual(poll_res["exit_code"], 0)
        self.assertIn("chunk1", poll_res["stdout"])
        self.assertIn("chunk2", poll_res["stdout"])
        # Incremental offset poll returns empty delta
        poll2 = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "cmd_id": cmd_id,
                    "stdout_offset": poll_res["stdout_offset"],
                },
            )
        )
        self.assertEqual(poll2["stdout"], "")

        # 5. Long background command gets reaped automatically when submit_done finishes the job
        long_bg = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "background": True,
                    "command": f'"{sys.executable}" -B -c "import time; time.sleep(30)"',
                },
            )
        )
        self.assertTrue(long_bg["running"])
        long_rec = self.service._async_cmds[long_bg["cmd_id"]]
        done_res = json.loads(
            self.service.handle_tool(
                "submit_done",
                {
                    "job_id": self.job_id,
                    "attempt": 1,
                    "result": {"ok": True},
                    "summary_md": "Done and reaped.",
                },
            )
        )
        self.assertTrue(done_res["ok"])
        self.assertIsNotNone(done_res["done_sec"])
        self.assertGreaterEqual(done_res["done_sec"], 10.0)
        self.assertFalse(long_rec.running)
        self.assertEqual(long_rec.buffered_chars(), 0)
        self.assertNotIn(long_bg["cmd_id"], self.service._async_cmds)
        after_active = json.loads(
            bridge_server.active_cmds_path(self.state_dir).read_text(encoding="utf-8")
        )
        self.assertEqual(after_active["by_job"].get(self.job_id, 0), 0)

    def test_submit_done_summary_path_and_telemetry_fields(self) -> None:
        sha_report = "# Report\nsha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        (self.work_dir / "REPORT.md").write_text(sha_report, encoding="utf-8")

        # Negative: summary_path outside worktree/output_dir or sensitive is blocked
        (self.outside_dir / "evil.md").write_text("evil", encoding="utf-8")
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "submit_done",
                {
                    "job_id": self.job_id,
                    "result": {"ok": True},
                    "summary_path": str(self.outside_dir / "evil.md"),
                },
            )
        (self.work_dir / ".env").write_text("SECRET=1", encoding="utf-8")
        with self.assertRaises(PermissionError):
            self.service.handle_tool(
                "submit_done",
                {"job_id": self.job_id, "result": {"ok": True}, "summary_path": ".env"},
            )

        # Positive: summary_path inside worktree publishes SUMMARY.md & computes done_sec
        self.service.handle_tool(
            "run_command",
            {"job_id": self.job_id, "command": f'"{sys.executable}" -B -c "print(123)"'},
        )
        res = json.loads(
            self.service.handle_tool(
                "submit_done",
                {
                    "job_id": self.job_id,
                    "result": {"ok": True, "via": "summary_path"},
                    "summary_path": "REPORT.md",
                },
            )
        )
        self.assertTrue(res["ok"])
        self.assertIsInstance(res["done_sec"], float)
        self.assertEqual((self.output_dir / "SUMMARY.md").read_text(encoding="utf-8"), sha_report)
        saved_job = self.service.load_job(self.job_id)
        self.assertEqual(saved_job["done_sec"], res["done_sec"])

        # Telemetry log records out_chars, truncated, exit_code
        call_lines = [
            json.loads(line)
            for line in bridge_server.call_log_path(self.state_dir, self.job_id)
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        cmd_logs = [c for c in call_lines if c["tool"] == "run_command"]
        self.assertEqual(len(cmd_logs), 1)
        self.assertIn("out_chars", cmd_logs[0])
        self.assertIn("truncated", cmd_logs[0])
        self.assertEqual(cmd_logs[0]["exit_code"], 0)


class WebWorkerV2RescueAndAttachmentsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "work"
        self.work_dir.mkdir(parents=True)
        self.cfg_path = self.base / "config.json"
        self.cfg_data = {
            "local_host": "127.0.0.1",
            "local_port": 18791,
            "remote_ssh_host": "example-host",
            "remote_port": 18791,
            "secret_path": VALID_TEST_SECRET,
            "public_url": f"https://example.invalid{VALID_TEST_SECRET}",
            "bridge_app_name": "Orca Local Worktree Bridge",
            "dc_app_name": "Desktop Commander Remote Mcp",
            "state_dir": str(self.state_dir),
            "default_backend": "bridge",
            "default_model": "neon",
            "accounts": [1, 2],
        }
        self.cfg_path.write_text(json.dumps(self.cfg_data), encoding="utf-8")
        self.cfg = bridge_server.load_config(self.cfg_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_status_preserves_done_after_output_cleaned_and_exposes_telemetry(self) -> None:
        svc = bridge_server.BridgeService(self.state_dir, secret_path=VALID_TEST_SECRET)
        ext_out = self.base / "temp_ext_out"
        job = web_worker.prepare_job_record(
            {
                "job_id": "cleaned_done_job",
                "mode": "content",
                "task": "hello",
                "account": 1,
                "output_dir": str(ext_out),
            },
            self.cfg,
        )
        job["attempt"] = 1
        job["active_attempt"] = 1
        job["dispatched_at"] = time.time() - 5.0
        web_worker.save_job_record(self.state_dir, job)
        svc.handle_tool(
            "submit_done",
            {
                "job_id": "cleaned_done_job",
                "attempt": 1,
                "result": {"ok": True},
                "summary_md": "All done",
            },
        )
        # Caller deletes external temporary output directory after reading results!
        import shutil as _shutil

        _shutil.rmtree(ext_out)
        fresh = web_worker.load_job_record(self.state_dir, "cleaned_done_job")
        summary = web_worker._summarize_job(fresh, self.state_dir)
        self.assertEqual(summary["status"], "done")
        self.assertFalse(summary["done_exists"])
        self.assertTrue(summary["output_cleaned"])
        self.assertEqual(summary["last_tool"], "submit_done")
        self.assertIsNotNone(summary["last_call_epoch"])
        self.assertIsNotNone(summary["last_call_age_sec"])
        self.assertEqual(summary["active_cmds_count"], 0)
        self.assertIsNotNone(summary["done_sec"])

    def test_ensure_model_selected_polls_until_selector_renders(self) -> None:
        calls = {"snap": 0, "sleeps": 0}

        def delayed_orca(args: list[str], **_kw) -> dict:
            if args[0] == "snapshot":
                calls["snap"] += 1
                if calls["snap"] < 3:
                    return {
                        "ok": True,
                        "text": 'button "取消选择 任务" [ref=e20]\ntextbox "为 Gemini 输入提示" [ref=e40]',
                    }
                if calls["snap"] == 3:
                    return {
                        "ok": True,
                        "text": (
                            'button "取消选择 任务" [ref=e20]\n'
                            'button "打开模式选择器，当前模式为“Neon”" [ref=e30]\n'
                            'textbox "为 Gemini 输入提示" [ref=e40]'
                        ),
                    }
                return {
                    "ok": True,
                    "text": (
                        'button "取消选择 任务" [ref=e20]\n'
                        'button "打开模式选择器，当前模式为“Carbon”" [ref=e30]\n'
                        'textbox "为 Gemini 输入提示" [ref=e40]'
                    ),
                }
            if args[0] == "click":
                el = args[args.index("--element") + 1]
                if el == "@e30":
                    return {
                        "ok": True,
                        "result": {
                            "effects": {"page": {"lines": ['menuitemradio "Gemini 4 Carbon" [ref=e32]']}}
                        },
                    }
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        init_snap = 'button "取消选择 任务" [ref=e20]\ntextbox "为 Gemini 输入提示" [ref=e40]'
        out_snap = web_worker._ensure_model_selected(
            delayed_orca,
            "p_delay",
            "delay_job",
            init_snap,
            "carbon",
            lambda _s: calls.__setitem__("sleeps", calls["sleeps"] + 1),
        )
        self.assertIn("Carbon", out_snap)
        self.assertGreaterEqual(calls["snap"], 4)
        self.assertGreaterEqual(calls["sleeps"], 3)

    def test_fire_account_batch_isolates_error_recreates_tab_and_continues(self) -> None:
        jobs = [
            web_worker.prepare_job_record(
                {"job_id": f"iso_{i}", "mode": "content", "task": f"task {i}", "account": 1},
                self.cfg,
            )
            for i in (1, 2, 3)
        ]
        st = {"tabs_created": 0, "tabs_closed": 0, "fail_once": True, "sent": 0, "url": ""}

        def flaky_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                st["tabs_created"] += 1
                st["url"] = "https://gemini.google.com/u/1/app?pli=1"
                return {"ok": True, "result": {"browserPageId": f"p_{st['tabs_created']}"}}
            if cmd == "tab" and args[1] == "close":
                st["tabs_closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "goto":
                st["url"] = "https://gemini.google.com/u/1/app?pli=1"
                return {"ok": True, "result": {}}
            if cmd == "eval":
                return {"ok": True, "result": {"result": st["url"]}}
            if cmd == "snapshot":
                if st["fail_once"]:
                    st["fail_once"] = False
                    raise RuntimeError("Browser page p_1 was not found")
                return {
                    "ok": True,
                    "text": (
                        'button "取消选择 任务" [ref=e20]\n'
                        'button "打开模式选择器，当前模式为“Neon”" [ref=e30]\n'
                        'textbox "为 Gemini 输入提示" [ref=e40]'
                    ),
                }
            if cmd == "fill":
                return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
            if cmd == "click":
                el = args[args.index("--element") + 1]
                if el == "@e50":
                    st["sent"] += 1
                    st["url"] = f"https://gemini.google.com/u/1/app/isolated000{st['sent']}"
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        dispatched = web_worker.fire_account_batch(
            1, jobs, self.cfg, runner=flaky_orca, sleep_fn=lambda _s: None
        )
        by_id = {j["job_id"]: j for j in dispatched}
        self.assertEqual(by_id["iso_1"]["status"], "failed")
        self.assertIn("was not found", by_id["iso_1"]["error"])
        self.assertEqual(by_id["iso_2"]["status"], "dispatched")
        self.assertEqual(by_id["iso_3"]["status"], "dispatched")
        self.assertEqual(st["tabs_created"], 3)  # per-job fresh tab under global browser_ui.lock
        self.assertEqual(st["tabs_closed"], 3)

    def test_wait_any_returns_immediately_on_first_finished_job(self) -> None:
        j_fast = web_worker.prepare_job_record(
            {"job_id": "any_fast", "mode": "content", "task": "fast", "account": 1}, self.cfg
        )
        j_slow = web_worker.prepare_job_record(
            {"job_id": "any_slow", "mode": "content", "task": "slow", "account": 2}, self.cfg
        )
        for j in (j_fast, j_slow):
            j["status"] = "running"
            j["attempt"] = 1
            j["active_attempt"] = 1
            j["dispatched_at"] = 1000.0
            web_worker.save_job_record(self.state_dir, j)

        clock = {"t": 1000.0, "polls": 0}

        def step_sleep(_sec: float) -> None:
            clock["polls"] += 1
            clock["t"] += 2.0
            if clock["polls"] == 1:
                Path(j_fast["done_file"]).write_text(
                    json.dumps({"job_id": "any_fast", "attempt": 1, "status": "done"}),
                    encoding="utf-8",
                )

        res = web_worker.wait_for_jobs(
            ["any_fast", "any_slow"],
            self.cfg,
            timeout_sec=300,
            poll_sec=2,
            wait_any=True,
            auto_rescue=False,
            now_fn=lambda: clock["t"],
            sleep_fn=step_sleep,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["wait_any"])
        self.assertEqual(res["completed_ids"], ["any_fast"])
        self.assertEqual(res["done_count"], 1)
        by_id = {j["job_id"]: j for j in res["jobs"]}
        self.assertEqual(by_id["any_fast"]["status"], "done")
        self.assertEqual(by_id["any_slow"]["status"], "running")

    def test_rescue_4_branches_strict_approval_nudge_generating_reap_and_keeper_patrol(self) -> None:
        base_now = 10000.0

        def _seed_running_job(jid: str, *, last_call_age: float = 200.0, account: int = 1) -> dict:
            j = web_worker.prepare_job_record(
                {"job_id": jid, "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": account},
                self.cfg,
            )
            call_ts = base_now - last_call_age
            j["status"] = "running"
            j["attempt"] = 1
            j["active_attempt"] = 1
            j["attempts"] = 1
            j["created_at"] = call_ts - 20.0
            j["dispatched_at"] = call_ts - 10.0
            j["chat_url"] = f"https://gemini.google.com/u/{account}/app/chat{jid}"
            web_worker.save_job_record(self.state_dir, j)
            cpath = bridge_server.call_log_path(self.state_dir, jid)
            cpath.parent.mkdir(parents=True, exist_ok=True)
            cpath.write_text(
                json.dumps({"job_id": jid, "attempt": 1, "tool": "read_files", "epoch": call_ts}) + "\n",
                encoding="utf-8",
            )
            return j

        # Branch 1 POSITIVE: exact job_id + exact Attempt + whitelisted tool (Submit done) -> auto click 允许!
        j_b1 = _seed_running_job("r_approve_ok")
        b1_clicks: list[str] = []

        def approve_ok_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_b1"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                if b1_clicks:
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                return {"ok": True, "text": 'button "不允许" [ref=e60]\nbutton "允许" [ref=e61]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_b1["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    if b1_clicks:
                        return {
                            "ok": True,
                            "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                        }
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "button_count": 1,
                                    "ambiguous": False,
                                    "card_found": True,
                                    "card_text": (
                                        "要允许 Gemini 共享信息来完成任务吗？\n"
                                        "工具：Submit done\nAttempt: 1\nJob id: r_approve_ok\n"
                                        "请审核你认为可能敏感的操作和信息\n正在等待你输入"
                                    ),
                                    "button_selector": '[data-gww-approve-target="tok-ok-1"]',
                                }
                            )
                        },
                    }
                if "rate-limit-banner" in expr:
                    return {"ok": True, "result": {"result": ""}}
                if "response-streaming" in expr:
                    return {"ok": True, "result": {"result": False}}
                return {
                    "ok": True,
                    "result": {
                        "result": (
                            "要允许 Gemini 共享信息来完成任务吗？\n"
                            "工具：Submit done\nAttempt: 1\nJob id: r_approve_ok\n"
                            "请审核你认为可能敏感的操作和信息\n正在等待你输入"
                        )
                    },
                }
            if args[0] == "click":
                target = (
                    args[args.index("--selector") + 1]
                    if "--selector" in args
                    else args[args.index("--element") + 1]
                )
                b1_clicks.append(target)
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        res1 = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r_approve_ok"],
            idle_sec=90,
            runner=approve_ok_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res1["approved"], 1)
        self.assertEqual(b1_clicks, ['[data-gww-approve-target="tok-ok-1"]'])
        rec1 = web_worker.load_job_record(self.state_dir, "r_approve_ok")
        self.assertEqual(rec1["auto_approvals"], 1)
        self.assertEqual(rec1["last_rescue_at"], base_now)

        # Branch 1 NEGATIVE A (wrong job_id) & B (unknown tool) -> MUST NEVER click 允许!
        for jid, card_text in (
            (
                "r_wrong_jid",
                "要允许 Gemini 共享信息来完成任务吗？\n工具：Submit done\nAttempt: 1\nJob id: other_job_999\n请审核你认为可能敏感的操作和信息",
            ),
            (
                "r_bad_tool",
                "要允许 Gemini 共享信息来完成任务吗？\n工具：Delete all emails\nAttempt: 1\nJob id: r_bad_tool\n请审核你认为可能敏感的操作和信息",
            ),
        ):
            j_neg = _seed_running_job(jid)
            neg_clicks: list[str] = []

            def neg_orca(
                args: list[str],
                _txt: str = card_text,
                _cl: list[str] = neg_clicks,
                _url: str = j_neg["chat_url"],
                **_kw,
            ) -> dict:
                if args[0] == "tab" and args[1] == "create":
                    return {"ok": True, "result": {"browserPageId": "p_neg"}}
                if args[0] == "tab" and args[1] == "close":
                    return {"ok": True, "result": {}}
                if args[0] == "snapshot":
                    return {"ok": True, "text": 'button "允许" [ref=e61]'}
                if args[0] == "eval":
                    expr = args[args.index("--expression") + 1]
                    if expr == "location.href":
                        return {"ok": True, "result": {"result": _url}}
                    if "data-gww-approve-target" in expr:
                        return {
                            "ok": True,
                            "result": {
                                "result": json.dumps(
                                    {
                                        "button_count": 1,
                                        "ambiguous": False,
                                        "card_found": True,
                                        "card_text": _txt,
                                        "button_selector": '[data-gww-approve-target="tok-neg"]',
                                    }
                                )
                            },
                        }
                    if "rate-limit-banner" in expr:
                        return {"ok": True, "result": {"result": ""}}
                    if "response-streaming" in expr:
                        return {"ok": True, "result": {"result": False}}
                    return {"ok": True, "result": {"result": _txt}}
                if args[0] == "click":
                    _cl.append(args[-2])
                    return {"ok": True, "result": {}}
                return {"ok": True, "result": {}}

            r_neg = web_worker.rescue_jobs(
                self.cfg,
                job_ids=[jid],
                idle_sec=90,
                runner=neg_orca,
                sleep_fn=lambda _s: None,
                now_fn=lambda: base_now,
            )
            self.assertEqual(r_neg["approved"], 0, msg=jid)
            self.assertEqual(r_neg["blocked"], 1, msg=jid)
            self.assertEqual(neg_clicks, [], msg=f"MUST NOT click Allow for {jid}")

        # Branch 2: Stopped at 完成 without DONE.json -> auto nudge!
        j_nudge = _seed_running_job("r_nudge_me")
        nudged_text: list[str] = []

        def make_nudge_orca(chat_url: str) -> Any:
            def _orca(args: list[str], stdin_text: str | None = None, **_kw) -> dict:
                if args[0] == "tab" and args[1] == "create":
                    return {"ok": True, "result": {"browserPageId": "p_nudge"}}
                if args[0] == "tab" and args[1] == "close":
                    return {"ok": True, "result": {}}
                if args[0] == "snapshot":
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                if args[0] == "eval":
                    expr = args[args.index("--expression") + 1]
                    if expr == "location.href":
                        return {"ok": True, "result": {"result": chat_url}}
                    if "data-gww-approve-target" in expr:
                        return {
                            "ok": True,
                            "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                        }
                    if "rate-limit-banner" in expr:
                        return {"ok": True, "result": {"result": ""}}
                    if "response-streaming" in expr:
                        return {"ok": True, "result": {"result": False}}
                    return {"ok": True, "result": {"result": "步骤 1: 已完成文件读取\n完成"}}
                if args[0] == "fill":
                    nudged_text.append(stdin_text or "")
                    return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
                if args[0] == "click":
                    return {"ok": True, "result": {}}
                return {"ok": True, "result": {}}
            return _orca

        res2 = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r_nudge_me"],
            idle_sec=90,
            max_nudges=3,
            runner=make_nudge_orca(j_nudge["chat_url"]),
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res2["nudged"], 1)
        self.assertEqual(len(nudged_text), 1)
        self.assertIn("job_id=r_nudge_me", nudged_text[0])
        self.assertIn("submit_done", nudged_text[0])
        self.assertEqual(web_worker.load_job_record(self.state_dir, "r_nudge_me")["rescue_nudges"], 1)

        # Branch 3: Still generating -> no intervention
        j_think = _seed_running_job("r_thinking")

        def thinking_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_think"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'button "停止回答" [ref=e70]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_think["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                    }
                if "rate-limit-banner" in expr:
                    return {"ok": True, "result": {"result": ""}}
                if "response-streaming" in expr:
                    return {"ok": True, "result": {"result": True}}
                return {"ok": True, "result": {"result": "正在思考..."}}
            raise AssertionError(f"Should not interact while generating: {args}")

        res3 = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r_thinking"],
            idle_sec=90,
            runner=thinking_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res3["actions"][0]["action"], "still_generating")

        # Branch 4: Stale reap releases count_active_jobs_by_account!
        j_stale = _seed_running_job("r_stale_reap", last_call_age=4000.0, account=2)
        j_stale["rescue_nudges"] = 3
        web_worker.save_job_record(self.state_dir, j_stale)
        # Even before rescue runs, count_active_jobs_by_account ignores stale_reap_sec exceeded job
        self.assertEqual(
            web_worker.count_active_jobs_by_account(
                self.state_dir, stale_reap_sec=3600.0, now_fn=lambda: base_now
            ).get(2, 0),
            0,
        )
        res4 = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r_stale_reap"],
            idle_sec=90,
            max_nudges=3,
            stale_reap_sec=3600,
            runner=make_nudge_orca(j_stale["chat_url"]),
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res4["reaped"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "r_stale_reap")["status"], "timeout")

        # Branch 4a: Hard error / rate limit platform widget reaps immediately to timeout
        j_rl = _seed_running_job("r_rate_limit", last_call_age=120.0, account=2)

        def rate_limit_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_rl"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_rl["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                    }
                if "rate-limit-banner" in expr:
                    return {"ok": True, "result": {"result": "您已达到当前模型的使用上限，请稍后再试"}}
                if "response-streaming" in expr:
                    return {"ok": True, "result": {"result": False}}
                return {"ok": True, "result": {"result": "历史对话内容"}}
            return {"ok": True, "result": {}}

        res_rl = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r_rate_limit"],
            idle_sec=90,
            runner=rate_limit_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_rl["reaped"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "r_rate_limit")["status"], "timeout")

        # wait_for_jobs automatically invokes rescue_fn on idle running bridge job
        j_wait_r = _seed_running_job("r_wait_auto", last_call_age=120.0, account=1)
        wait_rescued: list[list[str]] = []

        def fake_wait_rescue(_cfg: dict, *, job_ids: list[str] | None = None, **_kw) -> dict:
            wait_rescued.append(list(job_ids or []))
            Path(j_wait_r["done_file"]).write_text(
                json.dumps({"job_id": "r_wait_auto", "attempt": 1, "status": "done"}),
                encoding="utf-8",
            )
            return {"ok": True, "approved": 1}

        w_clock = {"t": base_now}
        w_res = web_worker.wait_for_jobs(
            ["r_wait_auto"],
            self.cfg,
            timeout_sec=30,
            poll_sec=1,
            auto_rescue=True,
            rescue_idle_sec=90,
            rescue_fn=fake_wait_rescue,
            now_fn=lambda: w_clock["t"],
            sleep_fn=lambda s: w_clock.__setitem__("t", w_clock["t"] + s),
        )
        self.assertTrue(w_res["ok"])
        self.assertEqual(wait_rescued, [["r_wait_auto"]])

        # Active command in flight (live bridge_pid + fresh updated_at) -> rescue MUST skip without opening browser!
        _seed_running_job("r_active_cmd")
        bridge_server.atomic_write_json(
            bridge_server.active_cmds_path(self.state_dir),
            {
                "updated_at": base_now,
                "bridge_pid": os.getpid(),
                "pid": os.getpid(),
                "total_active": 1,
                "by_job": {"r_active_cmd": 1},
            },
        )

        def forbid_tab(args: list[str], **_kw) -> dict:
            raise AssertionError(f"Should NOT open browser when active command running: {args}")

        res_skip = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r_active_cmd"],
            idle_sec=90,
            runner=forbid_tab,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_skip["actions"][0]["action"], "skipped_active_commands")

        # service_keeper background rescue patrol triggers on idle job and respects --no-rescue
        bridge_server.atomic_write_json(
            bridge_server.active_cmds_path(self.state_dir),
            {"updated_at": time.time(), "pid": os.getpid(), "total_active": 0, "by_job": {}},
        )
        patrol_calls: list[list[str]] = []
        patrol_evt = threading.Event()

        def fake_patrol_rescue(_cfg: dict, *, job_ids: list[str] | None = None, **_kw) -> dict:
            patrol_calls.append(list(job_ids or []))
            patrol_evt.set()
            return {"ok": True, "approved": 1, "nudged": 0, "reaped": 0}

        class DummyProc:
            pid = 99991
            returncode = None
            def poll(self): return self.returncode
            def terminate(self): self.returncode = 0
            def wait(self, timeout=None): return 0

        with patch.object(
            bridge_server, "terminate_process_tree", side_effect=lambda p, **_kw: (p.terminate() or True, None)
        ):
            rc = service_keeper.run_keeper(
                {**self.cfg, "remote_ssh_host": ""},
                no_tunnel=True,
                enable_rescue=True,
                rescue_interval_sec=0.05,
                rescue_idle_sec=1.0,
                status_interval_sec=0.5,
                poll_interval_sec=0.05,
                max_loops=6,
                rescue_fn=fake_patrol_rescue,
                popen_fn=lambda _c: DummyProc(),
                healthz_fn=lambda _h, _p: True,
                sleep_fn=lambda s: time.sleep(min(s, 0.05)),
            )
        self.assertEqual(rc, 0)
        self.assertTrue(patrol_evt.is_set())
        self.assertTrue(any("r_active_cmd" in batch for batch in patrol_calls))
        k_status = json.loads((self.state_dir / "keeper-status.json").read_text(encoding="utf-8"))
        self.assertTrue(k_status["rescue"]["enabled"])
        self.assertGreaterEqual(k_status["rescue"]["approved"], 1)

        # --no-rescue disables patrol completely
        patrol_calls.clear()
        with patch.object(
            bridge_server, "terminate_process_tree", side_effect=lambda p, **_kw: (p.terminate() or True, None)
        ):
            service_keeper.run_keeper(
                {**self.cfg, "remote_ssh_host": ""},
                no_tunnel=True,
                enable_rescue=False,
                rescue_interval_sec=0.05,
                max_loops=3,
                rescue_fn=fake_patrol_rescue,
                popen_fn=lambda _c: DummyProc(),
                healthz_fn=lambda _h, _p: True,
                sleep_fn=lambda s: time.sleep(min(s, 0.05)),
            )
        self.assertEqual(patrol_calls, [])

    def test_attachments_routing_orca_cli_command_bilingual_ui_and_updated_prompt(self) -> None:
        img_file = self.base / "diagram.png"
        pdf_file = self.base / "exam.pdf"
        img_file.write_bytes(b"\x89PNG\r\n\x1a\nfake")
        pdf_file.write_bytes(b"%PDF-1.4\nfake")

        # Missing attachment fails fast before creating job record
        with self.assertRaises(FileNotFoundError):
            web_worker.prepare_job_record(
                {
                    "job_id": "missing_att",
                    "mode": "content",
                    "task": "check",
                    "attachments": [str(self.base / "nope.png")],
                },
                self.cfg,
            )

        # Manifest `files` alias works and dispatches uploads routed by extension BEFORE fill/send!
        j_att = web_worker.prepare_job_record(
            {
                "job_id": "att_job_en",
                "mode": "coding",
                "model": "carbon",
                "worktree": str(self.work_dir),
                "task": "Review attached diagram and PDF",
                "account": 1,
                "files": [str(img_file), str(pdf_file)],
            },
            self.cfg,
        )
        self.assertEqual(len(j_att["attachments"]), 2)

        # Updated prompt stays single-line and includes batch edit, async bg, summary_path & subagent guide
        prompt = web_worker.build_dispatch_prompt(j_att, self.cfg)
        self.assertNotIn("\n", prompt)
        self.assertIn("edit_file(edits=", prompt)
        self.assertIn("background=true", prompt)
        self.assertIn("summary_path", prompt)
        self.assertIn("子代理", prompt)

        # Test English UI + attachment upload selector routing!
        events: list[tuple[str, Any]] = []
        en_state = {"task_active": False, "model": "Neon", "url": "https://gemini.google.com/u/1/app?pli=1"}

        def en_attach_orca(args: list[str], stdin_text: str | None = None, timeout: int = 45) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_en"}}
            if cmd == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if cmd == "upload":
                sel = args[args.index("--selector") + 1]
                fls = args[args.index("--files") + 1]
                events.append(("upload", (sel, fls)))
                return {"ok": True, "result": {}}
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": en_state["task_active"]}}
                if "progressbar" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"busy": False, "mounted_count": 2, "ready": True})},
                    }
                return {"ok": True, "result": {"result": en_state["url"]}}
            if cmd == "snapshot":
                return {
                    "ok": True,
                    "text": (
                        'button "Tasks" [ref=e20]\n'
                        f'button "Open mode picker, current mode is {en_state["model"]}" [ref=e30]\n'
                        'textbox "Enter a prompt for Gemini" [ref=e40]'
                    ),
                }
            if cmd == "click":
                el = args[args.index("--element") + 1]
                if el == "@e20":
                    en_state["task_active"] = True
                elif el == "@e30":
                    return {
                        "ok": True,
                        "result": {"effects": {"page": {"lines": ['menuitemradio "Gemini 4 Carbon" [ref=e32]']}}},
                    }
                elif el == "@e32":
                    en_state["model"] = "Carbon"
                elif el == "@e50":
                    events.append(("send", True))
                    en_state["url"] = "https://gemini.google.com/u/1/app/enattach0001"
                return {"ok": True, "result": {}}
            if cmd == "fill":
                events.append(("fill", True))
                return {"ok": True, "result": {"effects": {"page": {"lines": ['button "Send" [ref=e50]']}}}}
            raise AssertionError(f"Unexpected orca args: {args}")

        out = web_worker.fire_account_batch(
            1, [j_att], self.cfg, runner=en_attach_orca, sleep_fn=lambda _s: None
        )
        self.assertEqual(out[0]["status"], "dispatched")
        upload_events = [payload for kind, payload in events if kind == "upload"]
        self.assertEqual(len(upload_events), 2)
        self.assertEqual(upload_events[0], (web_worker.MEDIA_UPLOAD_SELECTOR, str(img_file.resolve())))
        self.assertEqual(upload_events[1], (web_worker.DOC_UPLOAD_SELECTOR, str(pdf_file.resolve())))
        # Uploads MUST happen strictly BEFORE fill and send!
        kinds = [kind for kind, _ in events]
        self.assertEqual(kinds, ["upload", "upload", "fill", "send"])

        # ORCA_CLI_COMMAND priority
        with patch.dict(os.environ, {"ORCA_CLI_COMMAND": "custom-orca-cli"}, clear=False):
            with patch.object(web_worker.shutil, "which", return_value=None):
                self.assertEqual(web_worker.resolve_orca_command(), "custom-orca-cli")

        # CLI arg parsing for new flags (--attach, wait --any, --no-rescue, rescue, keeper --no-rescue)
        parser = web_worker.build_arg_parser()
        a_run = parser.parse_args(
            ["run", "--mode", "content", "--task", "hi", "--attach", "a.png", "--attach", "b.pdf", "--no-rescue"]
        )
        self.assertEqual(a_run.attach, ["a.png", "b.pdf"])
        self.assertTrue(a_run.no_rescue)
        a_wait = parser.parse_args(["wait", "--job-id", "j1,j2", "--any", "--no-rescue"])
        self.assertTrue(a_wait.any_mode)
        self.assertTrue(a_wait.no_rescue)
        a_rescue = parser.parse_args(
            ["rescue", "--all-active", "--idle-sec", "90", "--max-nudges", "3", "--stale-reap-sec", "3600", "--json"]
        )
        self.assertEqual(a_rescue.command, "rescue")
        self.assertTrue(a_rescue.all_active)
        k_args = service_keeper.build_arg_parser().parse_args(["--no-tunnel", "--no-rescue"])
        self.assertTrue(k_args.no_rescue)


class R1BlindReviewRegressionTests(unittest.TestCase):
    """Positive & negative regression suite covering bridge v2 security, attachments, and rescue."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "work"
        self.outside_dir = self.base / "outside"
        self.output_dir = self.base / "out"
        self.work_dir.mkdir(parents=True)
        self.outside_dir.mkdir(parents=True)
        self.cfg_path = self.base / "config.json"
        self.cfg_data = {
            "local_host": "127.0.0.1",
            "local_port": 18791,
            "remote_ssh_host": "example-host",
            "remote_port": 18791,
            "secret_path": VALID_TEST_SECRET,
            "public_url": f"https://example.invalid{VALID_TEST_SECRET}",
            "bridge_app_name": "Orca Local Worktree Bridge",
            "dc_app_name": "Desktop Commander Remote Mcp",
            "state_dir": str(self.state_dir),
            "default_backend": "bridge",
            "default_model": "neon",
            "accounts": [1, 2],
        }
        self.cfg_path.write_text(json.dumps(self.cfg_data), encoding="utf-8")
        self.cfg = bridge_server.load_config(self.cfg_path)
        self.service = bridge_server.BridgeService(self.state_dir, secret_path=VALID_TEST_SECRET)
        self.job_id = "r1_bridge_job"
        self.service.register_job(
            {
                "job_id": self.job_id,
                "mode": "coding",
                "model": "neon",
                "backend": "bridge",
                "readonly": False,
                "allow_git_push": False,
                "allow_commands": True,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.output_dir),
                "task_prompt": "Run R1 verification checks.",
                "dispatched_at": time.time() - 5.0,
            }
        )

    def tearDown(self) -> None:
        self.service.shutdown()
        self._tmp.cleanup()

    def _seed_running_web_job(
        self, jid: str, *, attempt: int = 1, base_now: float = 20000.0, last_call_age: float = 200.0
    ) -> dict[str, Any]:
        j = web_worker.prepare_job_record(
            {"job_id": jid, "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": 1},
            self.cfg,
        )
        call_ts = base_now - last_call_age
        j["status"] = "running"
        j["attempt"] = attempt
        j["active_attempt"] = attempt
        j["attempts"] = attempt
        j["created_at"] = call_ts - 20.0
        j["dispatched_at"] = call_ts - 10.0
        j["chat_url"] = f"https://gemini.google.com/u/1/app/r1chat{jid}"
        web_worker.save_job_record(self.state_dir, j)
        cpath = bridge_server.call_log_path(self.state_dir, jid)
        cpath.parent.mkdir(parents=True, exist_ok=True)
        cpath.write_text(
            json.dumps({"job_id": jid, "attempt": attempt, "tool": "read_files", "epoch": call_ts}) + "\n",
            encoding="utf-8",
        )
        return j

    # --- B1: Strict single active confirmation card (no history fallback, no ambiguity, exact attempt) ---
    def test_r1_b1_rescue_strict_single_card_blocks_history_ambiguous_and_wrong_attempt(self) -> None:
        base_now = 20000.0

        # Case 1: Historical body text has valid phrase + job_id + Attempt + Submit done,
        # but active confirmation card is MISSING (card_found=False) -> MUST NOT fall back to body text (0 clicks)!
        j_hist = self._seed_running_web_job("r1_b1_hist", attempt=1, base_now=base_now)
        hist_clicks: list[Any] = []
        hist_body = (
            "要允许 Gemini 共享信息来完成任务吗？\n工具：Submit done\nAttempt: 1\n"
            "Job id: r1_b1_hist\n请审核你认为可能敏感的操作和信息\n"
        )

        def hist_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_hist"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'button "允许" [ref=e61]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_hist["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"button_count": 1, "ambiguous": False, "card_found": False})},
                    }
                if "rate-limit-banner" in expr:
                    return {"ok": True, "result": {"result": ""}}
                if "response-streaming" in expr:
                    return {"ok": True, "result": {"result": False}}
                return {"ok": True, "result": {"result": hist_body}}
            if args[0] == "click":
                hist_clicks.append(args)
            return {"ok": True, "result": {}}

        r_hist = web_worker.rescue_jobs(
            self.cfg, job_ids=["r1_b1_hist"], idle_sec=90, runner=hist_orca,
            sleep_fn=lambda _s: None, now_fn=lambda: base_now,
        )
        self.assertEqual(r_hist["approved"], 0)
        self.assertEqual(r_hist["blocked"], 1)
        self.assertEqual(r_hist["actions"][0]["reason"], "approval_card_not_found")
        self.assertEqual(hist_clicks, [])

        # Case 2: Two visible Allow buttons (ambiguous) -> 0 clicks!
        j_dup = self._seed_running_web_job("r1_b1_dup", attempt=1, base_now=base_now)
        dup_clicks: list[Any] = []

        def dup_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_dup"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'button "允许" [ref=e61]\nbutton "允许" [ref=e62]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_dup["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"button_count": 2, "ambiguous": True, "card_found": False})},
                    }
                if "rate-limit-banner" in expr:
                    return {"ok": True, "result": {"result": ""}}
                return {"ok": True, "result": {"result": hist_body}}
            if args[0] == "click":
                dup_clicks.append(args)
            return {"ok": True, "result": {}}

        r_dup = web_worker.rescue_jobs(
            self.cfg, job_ids=["r1_b1_dup"], idle_sec=90, runner=dup_orca,
            sleep_fn=lambda _s: None, now_fn=lambda: base_now,
        )
        self.assertEqual(r_dup["approved"], 0)
        self.assertEqual(r_dup["blocked"], 1)
        self.assertEqual(r_dup["actions"][0]["reason"], "multiple_allow_buttons")
        self.assertEqual(dup_clicks, [])

        # Case 3: Stale attempt (card shows Attempt: 1 while active_attempt == 2) + prefix job_id collision -> 0 clicks!
        j_att = self._seed_running_web_job("r1_b1_att", attempt=2, base_now=base_now)
        bad_cards = [
            (
                "attempt_mismatch",
                "要允许 Gemini 共享信息来完成任务吗？\n工具：Submit done\nAttempt: 1\nJob id: r1_b1_att\n请审核你认为可能敏感的操作和信息",
            ),
            (
                "explicit_attempt_missing",
                "要允许 Gemini 共享信息来完成任务吗？\n工具：Submit done\nJob id: r1_b1_att\n请审核你认为可能敏感的操作和信息",
            ),
            (
                "job_id_mismatch",
                "要允许 Gemini 共享信息来完成任务吗？\n工具：Submit done\nAttempt: 2\nJob id: r1_b1_att_extra\n请审核你认为可能敏感的操作和信息",
            ),
            (
                "declared_tool_missing",
                "要允许 Gemini 共享信息来完成任务吗？\nAttempt: 2\nJob id: r1_b1_att\n请审核你认为可能敏感的操作和信息 submit_done",
            ),
        ]
        for expected_prefix, card_txt in bad_cards:
            clicks: list[Any] = []

            def bad_card_orca(args: list[str], _txt: str = card_txt, _cl: list = clicks, **_kw) -> dict:
                if args[0] == "tab" and args[1] == "create":
                    return {"ok": True, "result": {"browserPageId": "p_att"}}
                if args[0] == "tab" and args[1] == "close":
                    return {"ok": True, "result": {}}
                if args[0] == "snapshot":
                    return {"ok": True, "text": 'button "允许" [ref=e61]'}
                if args[0] == "eval":
                    expr = args[args.index("--expression") + 1]
                    if expr == "location.href":
                        return {"ok": True, "result": {"result": j_att["chat_url"]}}
                    if "data-gww-approve-target" in expr:
                        return {
                            "ok": True,
                            "result": {
                                "result": json.dumps(
                                    {
                                        "button_count": 1,
                                        "ambiguous": False,
                                        "card_found": True,
                                        "card_text": _txt,
                                        "button_selector": '[data-gww-approve-target="tok-bad"]',
                                    }
                                )
                            },
                        }
                    if "rate-limit-banner" in expr:
                        return {"ok": True, "result": {"result": ""}}
                    return {"ok": True, "result": {"result": _txt}}
                if args[0] == "click":
                    _cl.append(args)
                return {"ok": True, "result": {}}

            res = web_worker.rescue_jobs(
                self.cfg, job_ids=["r1_b1_att"], idle_sec=90, runner=bad_card_orca,
                sleep_fn=lambda _s: None, now_fn=lambda: base_now,
            )
            self.assertEqual(res["approved"], 0, msg=expected_prefix)
            self.assertEqual(res["blocked"], 1, msg=expected_prefix)
            self.assertTrue(
                str(res["actions"][0]["reason"]).startswith(expected_prefix),
                msg=f"Expected {expected_prefix}, got {res['actions'][0]['reason']}",
            )
            self.assertEqual(clicks, [], msg=expected_prefix)

        # Case 4: Pre-action recheck aborts Allow click if an active command starts right before click!
        j_race = self._seed_running_web_job("r1_b1_race", attempt=2, base_now=base_now)
        race_clicks: list[Any] = []
        valid_card = (
            "要允许 Gemini 共享信息来完成任务吗？\n工具：Submit done\nAttempt: 2\n"
            "Job id: r1_b1_race\n请审核你认为可能敏感的操作和信息"
        )

        def race_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_race"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'button "允许" [ref=e61]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_race["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    # Simulate a live active command starting right before Allow click!
                    bridge_server.atomic_write_json(
                        bridge_server.active_cmds_path(self.state_dir),
                        {
                            "updated_at": base_now,
                            "bridge_pid": os.getpid(),
                            "total_active": 1,
                            "by_job": {"r1_b1_race": 1},
                        },
                    )
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "button_count": 1,
                                    "ambiguous": False,
                                    "card_found": True,
                                    "card_text": valid_card,
                                    "button_selector": '[data-gww-approve-target="tok-race"]',
                                }
                            )
                        },
                    }
                if "rate-limit-banner" in expr:
                    return {"ok": True, "result": {"result": ""}}
                return {"ok": True, "result": {"result": valid_card}}
            if args[0] == "click":
                race_clicks.append(args)
            return {"ok": True, "result": {}}

        r_race = web_worker.rescue_jobs(
            self.cfg, job_ids=["r1_b1_race"], idle_sec=90, runner=race_orca,
            sleep_fn=lambda _s: None, now_fn=lambda: base_now,
        )
        self.assertEqual(r_race["approved"], 0)
        self.assertEqual(r_race["actions"][0]["action"], "skipped_active_commands")
        self.assertEqual(race_clicks, [])

    # --- B2: Safe nudge (empty/Thinking/wrong URL never nudged) + prose "rate limit" never reaped ---
    def test_r1_b2_rescue_safe_nudge_and_platform_error_widget_only(self) -> None:
        base_now = 21000.0

        def _run_case(
            jid: str,
            *,
            actual_url: str | None = None,
            body_text: str = "",
            platform_err: str = "",
            dom_generating: bool = False,
            snap_text: str = 'textbox "为 Gemini 输入提示" [ref=e40]',
        ) -> tuple[dict[str, Any], int]:
            j = self._seed_running_web_job(jid, attempt=1, base_now=base_now)
            eff_url = j["chat_url"] if actual_url is None else actual_url
            fills = {"n": 0}

            def _orca(args: list[str], **_kw) -> dict:
                if args[0] == "tab" and args[1] == "create":
                    return {"ok": True, "result": {"browserPageId": f"p_{jid}"}}
                if args[0] == "tab" and args[1] == "close":
                    return {"ok": True, "result": {}}
                if args[0] == "snapshot":
                    return {"ok": True, "text": snap_text}
                if args[0] == "eval":
                    expr = args[args.index("--expression") + 1]
                    if expr == "location.href":
                        return {"ok": True, "result": {"result": eff_url}}
                    if "data-gww-approve-target" in expr:
                        return {
                            "ok": True,
                            "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                        }
                    if "rate-limit-banner" in expr:
                        return {"ok": True, "result": {"result": platform_err}}
                    if "response-streaming" in expr:
                        return {"ok": True, "result": {"result": dom_generating}}
                    return {"ok": True, "result": {"result": body_text}}
                if args[0] == "fill":
                    fills["n"] += 1
                    return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
                return {"ok": True, "result": {}}

            res = web_worker.rescue_jobs(
                self.cfg, job_ids=[jid], idle_sec=90, render_timeout_sec=1.0,
                runner=_orca, sleep_fn=lambda _s: None, now_fn=lambda: base_now,
            )
            return res, fills["n"]

        # 1. Empty page with prompt box -> MUST NOT nudge!
        r_empty, f_empty = _run_case("r1_b2_empty", body_text="")
        self.assertEqual(r_empty["nudged"], 0)
        self.assertEqual(r_empty["actions"][0]["action"], "noop")
        self.assertEqual(r_empty["actions"][0]["reason"], "no_stopped_turn_evidence")
        self.assertEqual(f_empty, 0)

        # 2. Thinking... state with prompt box -> still_generating, MUST NOT nudge!
        r_think, f_think = _run_case("r1_b2_think", body_text="Analyzing files...\nThinking...")
        self.assertEqual(r_think["nudged"], 0)
        self.assertEqual(r_think["actions"][0]["action"], "still_generating")
        self.assertEqual(f_think, 0)

        # 3. DOM generating flag -> still_generating, MUST NOT nudge!
        r_busy, f_busy = _run_case("r1_b2_busy", body_text="步骤 1\n完成", dom_generating=True)
        self.assertEqual(r_busy["nudged"], 0)
        self.assertEqual(r_busy["actions"][0]["action"], "still_generating")
        self.assertEqual(f_busy, 0)

        # 4. Wrong location.href -> url_mismatch, MUST NOT nudge!
        r_url, f_url = _run_case(
            "r1_b2_url",
            actual_url="https://gemini.google.com/u/1/app/wrongchat999999",
            body_text="步骤 1\n完成",
        )
        self.assertEqual(r_url["nudged"], 0)
        self.assertEqual(r_url["actions"][0]["action"], "url_mismatch")
        self.assertEqual(f_url, 0)

        # 5. Prose discussing "rate limit" & "something went wrong" with NO platform error widget -> MUST NOT reap!
        r_prose, _ = _run_case(
            "r1_b2_prose",
            body_text="We added retry backoff when upstream returns rate limit or something went wrong in HTTP 429.",
            platform_err="",
        )
        self.assertEqual(r_prose["reaped"], 0)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "r1_b2_prose")["status"], "running")

        # 6. Genuine platform error widget -> reaped to timeout!
        r_err, _ = _run_case(
            "r1_b2_widget",
            body_text="Normal conversation history.",
            platform_err="You reached your rate limit for this model.",
        )
        self.assertEqual(r_err["reaped"], 1)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "r1_b2_widget")["status"], "timeout")

    # --- B4: Attachment security, fail-closed upload timeout, post-upload re-verify, dirty-tab isolation ---
    def test_r1_b4_attachment_security_upload_timeout_post_verify_and_dirty_tab_isolation(self) -> None:
        # 1. Sensitive files (.env, id_rsa, cert.pem) MUST be blocked!
        for bad_name in (".env", "id_rsa", "cert.pem"):
            bad_p = self.base / bad_name
            bad_p.write_text("SECRET=1\n", encoding="utf-8")
            with self.assertRaises(PermissionError, msg=f"Should block {bad_name}"):
                web_worker.prepare_job_record(
                    {"job_id": f"bad_att_{bad_name.replace('.', '_')}", "mode": "content", "task": "x", "attachments": [str(bad_p)]},
                    self.cfg,
                )
            with self.assertRaises(PermissionError, msg=f"_upload_attachments should block {bad_name}"):
                web_worker._upload_attachments(
                    lambda *_a, **_k: {"ok": True}, "p1", "j_bad", [str(bad_p)], lambda _s: None
                )

        # 2. Unreadable attachment MUST be blocked!
        ok_pdf = self.base / "A.pdf"
        ok_pdf.write_bytes(b"%PDF-1.4\nhello")
        with patch.object(Path, "open", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                web_worker.validate_attachment_file(ok_pdf, job_id="unreadable_att")

        # 3. Upload busy exhausting 20 polls MUST abort before fill/send!
        j_busy = web_worker.prepare_job_record(
            {"job_id": "b4_upload_busy", "mode": "content", "model": "neon", "task": "check", "account": 1, "attachments": [str(ok_pdf)]},
            self.cfg,
        )
        busy_st = {"polls": 0, "fills": 0, "sends": 0, "closed": 0}

        def busy_upload_orca(args: list[str], **_kw) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_busy"}}
            if cmd == "tab" and args[1] == "close":
                busy_st["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                return {
                    "ok": True,
                    "text": (
                        'button "取消选择 任务" [ref=e20]\n'
                        'button "打开模式选择器，当前模式为“Neon”" [ref=e30]\n'
                        'textbox "为 Gemini 输入提示" [ref=e40]'
                    ),
                }
            if cmd == "upload":
                return {"ok": True, "result": {}}
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": True}}
                if "progressbar" in expr:
                    busy_st["polls"] += 1
                    return {"ok": True, "result": {"result": json.dumps({"busy": True, "mounted_count": 0, "ready": False})}}
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            if cmd == "fill":
                busy_st["fills"] += 1
            if cmd == "click":
                busy_st["sends"] += 1
            return {"ok": True, "result": {}}

        with self.assertRaisesRegex(RuntimeError, r"attachment upload did not become ready after 20 polls"):
            web_worker.fire_account_batch(1, [j_busy], self.cfg, runner=busy_upload_orca, sleep_fn=lambda _s: None)
        self.assertEqual(busy_st["polls"], 20)
        self.assertEqual(busy_st["fills"], 0)
        self.assertEqual(busy_st["sends"], 0)
        self.assertEqual(busy_st["closed"], 1)

        # 4. Post-upload UI resets model/Task mode -> MUST re-verify and abort before send!
        j_reset = web_worker.prepare_job_record(
            {"job_id": "b4_post_reset", "mode": "content", "model": "carbon", "task": "check", "account": 1, "attachments": [str(ok_pdf)]},
            self.cfg,
        )
        reset_st = {"uploaded": False, "fills": 0, "sends": 0}

        def post_reset_orca(args: list[str], **_kw) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_reset"}}
            if cmd == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if cmd == "upload":
                reset_st["uploaded"] = True
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                # After upload, Gemini UI flipped back from Carbon to Neon!
                cur_model = "Neon" if reset_st["uploaded"] else "Carbon"
                return {
                    "ok": True,
                    "text": (
                        'button "取消选择 任务" [ref=e20]\n'
                        f'button "打开模式选择器，当前模式为“{cur_model}”" [ref=e30]\n'
                        'textbox "为 Gemini 输入提示" [ref=e40]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": True}}
                if "progressbar" in expr:
                    return {"ok": True, "result": {"result": json.dumps({"busy": False, "mounted_count": 1, "ready": True})}}
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            if cmd == "fill":
                reset_st["fills"] += 1
            if cmd == "click":
                reset_st["sends"] += 1
            return {"ok": True, "result": {}}

        with self.assertRaisesRegex(RuntimeError, r"target model 4 Carbon is not selected"):
            web_worker.fire_account_batch(1, [j_reset], self.cfg, runner=post_reset_orca, sleep_fn=lambda _s: None)
        self.assertEqual(reset_st["fills"], 0)
        self.assertEqual(reset_st["sends"], 0)

        # 5. Two-job batch: Job A uploads A.pdf then gets cancelled right before Send ->
        # dirty tab MUST close and Job B MUST open a brand-new clean tab (0 reuse of dirty tab)!
        j_a = web_worker.prepare_job_record(
            {"job_id": "b4_iso_a", "mode": "content", "model": "neon", "task": "job A", "account": 1, "attachments": [str(ok_pdf)]},
            self.cfg,
        )
        j_b = web_worker.prepare_job_record(
            {"job_id": "b4_iso_b", "mode": "content", "model": "neon", "task": "job B", "account": 1},
            self.cfg,
        )
        iso_st: dict[str, Any] = {
            "tabs_created": [],
            "tabs_closed": [],
            "upload_pages": [],
            "send_pages": [],
            "url_by_page": {},
        }

        def dirty_tab_orca(args: list[str], stdin_text: str | None = None, **_kw) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                pid = f"p_clean_{len(iso_st['tabs_created']) + 1}"
                iso_st["tabs_created"].append(pid)
                iso_st["url_by_page"][pid] = "https://gemini.google.com/u/1/app?pli=1"
                return {"ok": True, "result": {"browserPageId": pid}}
            if cmd == "tab" and args[1] == "close":
                iso_st["tabs_closed"].append(args[args.index("--page") + 1])
                return {"ok": True, "result": {}}
            if cmd == "upload":
                iso_st["upload_pages"].append(args[args.index("--page") + 1])
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                return {
                    "ok": True,
                    "text": (
                        'button "取消选择 任务" [ref=e20]\n'
                        'button "打开模式选择器，当前模式为“Neon”" [ref=e30]\n'
                        'textbox "为 Gemini 输入提示" [ref=e40]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                pid = args[args.index("--page") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": True}}
                if "progressbar" in expr:
                    return {"ok": True, "result": {"result": json.dumps({"busy": False, "mounted_count": 1, "ready": True})}}
                return {"ok": True, "result": {"result": iso_st["url_by_page"][pid]}}
            if cmd == "fill":
                # Simulate Job A being cancelled right after attachment upload + draft fill (before Send)!
                if stdin_text and "b4_iso_a" in stdin_text:
                    rec_a = web_worker.load_job_record(self.state_dir, "b4_iso_a")
                    rec_a["status"] = "cancelled"
                    web_worker.save_job_record(self.state_dir, rec_a)
                return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
            if cmd == "click":
                pid = args[args.index("--page") + 1]
                iso_st["send_pages"].append(pid)
                iso_st["url_by_page"][pid] = "https://gemini.google.com/u/1/app/cleanjobB001"
                return {"ok": True, "result": {}}
            raise AssertionError(f"Unexpected orca args: {args}")

        res_iso = web_worker.fire_account_batch(
            1, [j_a, j_b], self.cfg, runner=dirty_tab_orca, sleep_fn=lambda _s: None
        )
        by_id = {r["job_id"]: r for r in res_iso}
        self.assertEqual(by_id["b4_iso_a"]["status"], "cancelled")
        self.assertEqual(by_id["b4_iso_b"]["status"], "dispatched")
        self.assertEqual(iso_st["tabs_created"], ["p_clean_1", "p_clean_2"])
        self.assertEqual(iso_st["upload_pages"], ["p_clean_1"])
        self.assertEqual(iso_st["send_pages"], ["p_clean_2"])  # NEVER reused dirty p_clean_1!
        self.assertEqual(iso_st["tabs_closed"], ["p_clean_1", "p_clean_2"])

    # --- B5: JSON-quoted secrets, KV assignments, whole-file PEM redaction before grep, claim_job redaction ---
    def test_r1_b5_full_secret_redaction_json_kv_pem_grep_and_claim_job(self) -> None:
        sha256_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        sample_json = json.dumps(
            {
                "Authorization": "Bearer json_bearer_secret_987654",
                "Cookie": "session_id=json_cookie_secret_987654",
                "x-api-key": "json_xapikey_secret_987654",
                "api_key": "json_apikey_secret_987654",
                "sha256": sha256_hex,
            }
        )
        s_api = "plain_api_" + "secret_987654"
        s_qkey = "quoted_secret_" + "key_987654"
        s_dqtok = "double_quoted_" + "token_987654"
        sample_kv = (
            "API_" + "KEY=" + s_api + "\n"
            + "SECRET_" + "KEY='" + s_qkey + "'\n"
            + "TO" + "KEN=\"" + s_dqtok + "\"\n"
            + "api_key = os.environ.get('API_KEY')\n"
            + f"digest={sha256_hex}\n"
        )
        red_json = bridge_server.redact_output_secrets(sample_json)
        for leak in ("json_bearer_secret_987654", "json_cookie_secret_987654", "json_xapikey_secret_987654", "json_apikey_secret_987654"):
            self.assertNotIn(leak, red_json)
        self.assertIn(sha256_hex, red_json)

        red_kv = bridge_server.redact_output_secrets(sample_kv)
        for leak in (s_api, s_qkey, s_dqtok):
            self.assertNotIn(leak, red_kv)
        self.assertIn("api_key = os.environ.get('API_KEY')", red_kv)
        self.assertIn(sha256_hex, red_kv)

        # grep_files MUST redact whole-file PEM blocks BEFORE line-splitting/matching (both rg and Python fallback)!
        pem_interior = "MIIEowIBAAKCAQEASecretPemInteriorPayloadLine1234567890"
        pem_doc = self.work_dir / "notes.txt"
        pem_doc.write_text(
            "header line VISIBLE_OK\n"
            + "-----BEGIN " + "RSA PRIVATE KEY-----\n"
            + pem_interior + "\n"
            + "-----END " + "RSA PRIVATE KEY-----\n"
            + "footer line VISIBLE_OK\n",
            encoding="utf-8",
            newline="\n",
        )
        for mode_label, patch_ctx in (
            ("rg_or_auto", patch.object(bridge_server, "DEFAULT_MAX_MATCHES", 200)),
            ("python_fallback", patch.object(bridge_server.shutil, "which", return_value=None)),
        ):
            with patch_ctx:
                res_interior = self.service.handle_tool(
                    "grep_files", {"job_id": self.job_id, "pattern": "SecretPemInteriorPayload"}
                )
                self.assertNotIn(pem_interior, res_interior, msg=mode_label)
                self.assertEqual(res_interior, "(no matches)", msg=mode_label)

                res_files = self.service.handle_tool(
                    "grep_files",
                    {
                        "job_id": self.job_id,
                        "pattern": "SecretPemInteriorPayload",
                        "output_mode": "files_with_matches",
                    },
                )
                self.assertEqual(res_files, "(no matches)", msg=mode_label)

                res_ok = self.service.handle_tool(
                    "grep_files", {"job_id": self.job_id, "pattern": "VISIBLE_OK"}
                )
                self.assertIn("notes.txt:1:", res_ok, msg=mode_label)
                self.assertIn("notes.txt:5:", res_ok, msg=mode_label)

        # claim_job MUST redact secrets inside task_prompt while keeping SHA-256!
        claim_jid = "r1_b5_claim_redact"
        claim_secret = "prompt_secret_" + "val_987654"
        claim_bearer = "prompt_bearer_" + "987654"
        self.service.register_job(
            {
                "job_id": claim_jid,
                "mode": "coding",
                "root_dir": str(self.work_dir),
                "output_dir": str(self.base / "out_claim"),
                "task_prompt": (
                    f"Use API_{'KEY'}={claim_secret} and Authorization: Bearer {claim_bearer}; "
                    f"verify sha256={sha256_hex}"
                ),
            }
        )
        claimed = json.loads(self.service.handle_tool("claim_job", {"job_id": claim_jid}))
        self.assertNotIn(claim_secret, claimed["task_prompt"])
        self.assertNotIn(claim_bearer, claimed["task_prompt"])
        self.assertIn(sha256_hex, claimed["task_prompt"])

    # --- B6: Bounded background command memory buffer + immediate terminal release ---
    def test_r1_b6_async_cmd_bounded_buffer_and_terminal_memory_release(self) -> None:
        # Emit >1 MiB of stdout in background command and verify in-memory buffer stays <= 256 KiB.
        start = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "background": True,
                    "command": f'"{sys.executable}" -B -c "import sys; sys.stdout.write((\'A\' * 1024 + \'\\n\') * 1100); sys.stdout.flush()"',
                },
            )
        )
        cmd_id = start["cmd_id"]
        rec = self.service._async_cmds[cmd_id]
        # Wait for subprocess completion
        self.assertTrue(rec.done_event.wait(timeout=15.0))
        self.assertLessEqual(rec.buffered_chars(), bridge_server.ASYNC_CMD_MAX_BUFFER_CHARS)
        self.assertTrue(rec.buffer_truncated)
        self.assertGreater(rec.stdout_total_chars, 1_000_000)

        # Polling finished command drains delta AND immediately frees in-memory buffers!
        polled = json.loads(
            self.service.handle_tool(
                "run_command",
                {"job_id": self.job_id, "cmd_id": cmd_id, "wait_sec": 1, "compact": False},
            )
        )
        self.assertFalse(polled["running"])
        self.assertTrue(polled["buffer_truncated"])
        self.assertEqual(rec.buffered_chars(), 0)

        # TTL eviction removes stale terminal record from _async_cmds!
        self.service._cmd_ttl_sec = 0.0
        removed = self.service._prune_terminal_commands()
        self.assertGreaterEqual(removed, 1)
        self.assertNotIn(cmd_id, self.service._async_cmds)

    # --- B7: Serialized active-cmds.json publish + dead PID / stale timestamp rejection ---
    def test_r1_b7_active_cmds_serialized_publish_and_dead_pid_stale_snapshot(self) -> None:
        # 1. Concurrent publishes serialize cleanly with bridge_pid and valid JSON.
        def _pub(_i: int) -> None:
            self.service._sync_active_cmds_snapshot()

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(_pub, i) for i in range(24)]
            for fut in futs:
                fut.result()

        snap = json.loads(bridge_server.active_cmds_path(self.state_dir).read_text(encoding="utf-8"))
        self.assertEqual(snap["bridge_pid"], os.getpid())
        self.assertIsInstance(snap["updated_at"], float)

        # 2. Dead PID (using a real short-lived subprocess that already exited!) -> returns {}
        short = subprocess.Popen([sys.executable, "-B", "-c", "pass"])
        short.wait(timeout=10.0)
        dead_pid = short.pid
        self.assertFalse(web_worker._is_pid_alive(dead_pid))

        now_val = 50000.0
        bridge_server.atomic_write_json(
            bridge_server.active_cmds_path(self.state_dir),
            {"updated_at": now_val, "bridge_pid": dead_pid, "total_active": 2, "by_job": {"j_dead": 2}},
        )
        self.assertEqual(web_worker.read_active_commands_by_job(self.state_dir, now_fn=lambda: now_val), {})

        # 3. Live PID but expired timestamp -> returns {}
        bridge_server.atomic_write_json(
            bridge_server.active_cmds_path(self.state_dir),
            {"updated_at": now_val - 999.0, "bridge_pid": os.getpid(), "total_active": 1, "by_job": {"j_old": 1}},
        )
        self.assertEqual(
            web_worker.read_active_commands_by_job(self.state_dir, max_age_sec=300.0, now_fn=lambda: now_val),
            {},
        )

        # 4. Live PID + fresh timestamp -> returns actual active counts!
        bridge_server.atomic_write_json(
            bridge_server.active_cmds_path(self.state_dir),
            {"updated_at": now_val - 5.0, "bridge_pid": os.getpid(), "total_active": 1, "by_job": {"j_live": 1}},
        )
        self.assertEqual(
            web_worker.read_active_commands_by_job(self.state_dir, max_age_sec=300.0, now_fn=lambda: now_val),
            {"j_live": 1},
        )

    # --- B8: Watchdog reaps external terminal/superseded jobs + honest termination failure reporting ---
    def test_r1_b8_watchdog_reaps_external_terminal_and_honest_termination_failure(self) -> None:
        self.service._watchdog_interval_sec = 0.05

        # 1. Externally marking job status="timeout" causes watchdog to proactively reap background command!
        bg1 = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "background": True,
                    "command": f'"{sys.executable}" -B -c "import time; time.sleep(30)"',
                },
            )
        )
        rec1 = self.service._async_cmds[bg1["cmd_id"]]
        self.assertTrue(rec1.running)

        job_disk = self.service.load_job(self.job_id)
        job_disk["status"] = "timeout"
        bridge_server.atomic_write_json(bridge_server.job_file_path(self.state_dir, self.job_id), job_disk)

        self.assertTrue(rec1.done_event.wait(timeout=5.0))
        self.assertFalse(rec1.running)
        self.assertTrue(rec1.tree_cleaned)

        # 1b. Externally bumping active_attempt (1 -> 2) causes watchdog to reap stale attempt 1 command!
        j_att_id = "r1_b8_attempt_bump"
        self.service.register_job(
            {
                "job_id": j_att_id,
                "mode": "coding",
                "root_dir": str(self.work_dir),
                "output_dir": str(self.base / "out_b8_att"),
                "task_prompt": "test attempt bump",
            }
        )
        bg_att = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": j_att_id,
                    "background": True,
                    "command": f'"{sys.executable}" -B -c "import time; time.sleep(30)"',
                },
            )
        )
        rec_att = self.service._async_cmds[bg_att["cmd_id"]]
        self.assertTrue(rec_att.running)
        j_att_disk = self.service.load_job(j_att_id)
        j_att_disk["active_attempt"] = 2
        j_att_disk["attempt"] = 2
        bridge_server.atomic_write_json(bridge_server.job_file_path(self.state_dir, j_att_id), j_att_disk)
        self.assertTrue(rec_att.done_event.wait(timeout=5.0))
        self.assertFalse(rec_att.running)
        self.assertTrue(rec_att.tree_cleaned)

        # 2. Honest termination failure: when terminate_process_tree fails and proc still alive,
        # rec.running MUST remain True, proc retained, termination_failed=True, active count >= 1!
        j2_id = "r1_b8_fail_kill"
        self.service.register_job(
            {
                "job_id": j2_id,
                "mode": "coding",
                "root_dir": str(self.work_dir),
                "output_dir": str(self.base / "out_b8_2"),
                "task_prompt": "test kill failure",
            }
        )
        self.service._watchdog_interval_sec = 30.0
        bg2 = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": j2_id,
                    "background": True,
                    "command": f'"{sys.executable}" -B -c "import time; time.sleep(30)"',
                },
            )
        )
        rec2 = self.service._async_cmds[bg2["cmd_id"]]
        try:
            with patch.object(
                bridge_server, "terminate_process_tree", return_value=(False, "simulated access denied")
            ):
                reaped_cnt = self.service._reap_job_commands(j2_id)
            self.assertEqual(reaped_cnt, 0)
            self.assertTrue(rec2.running)
            self.assertIsNotNone(rec2.proc)
            self.assertTrue(rec2.termination_failed)
            self.assertIn("simulated access denied", rec2.cleanup_error or "")
            self.assertGreaterEqual(self.service.get_active_commands_summary()["by_job"].get(j2_id, 0), 1)
        finally:
            # Real cleanup so no orphan python process remains!
            self.service._reap_job_commands(j2_id, release_terminal=True)
            self.assertFalse(rec2.running)

    # --- B9: job_lock fence rejects late write_file / edit_file / bg run_command after submit_done ---
    def test_r1_b9_job_lock_prevents_late_write_edit_and_bg_cmd_after_submit_done(self) -> None:
        target = self.work_dir / "race.txt"
        target.write_text("initial=1\n", encoding="utf-8")

        # Hold job_lock to simulate submit_done winning the lock while late edit/write/bg_cmd wait on lock.
        errors: list[tuple[str, Exception]] = []
        started = threading.Event()

        def _late_edit() -> None:
            started.wait(timeout=3.0)
            try:
                self.service.handle_tool(
                    "edit_file",
                    {"job_id": self.job_id, "path": "race.txt", "old_text": "initial=1", "new_text": "late=2"},
                )
            except Exception as exc:
                errors.append(("edit_file", exc))

        def _late_write() -> None:
            started.wait(timeout=3.0)
            try:
                self.service.handle_tool(
                    "write_file",
                    {"job_id": self.job_id, "path": "late_new.txt", "content": "should not exist"},
                )
            except Exception as exc:
                errors.append(("write_file", exc))

        def _late_bg() -> None:
            started.wait(timeout=3.0)
            try:
                self.service.handle_tool(
                    "run_command",
                    {"job_id": self.job_id, "background": True, "command": f'"{sys.executable}" -B -c "print(1)"'},
                )
            except Exception as exc:
                errors.append(("run_command", exc))

        t1 = threading.Thread(target=_late_edit)
        t2 = threading.Thread(target=_late_write)
        t3 = threading.Thread(target=_late_bg)
        t1.start()
        t2.start()
        t3.start()

        with bridge_server.job_lock(self.state_dir, self.job_id):
            started.set()
            time.sleep(0.08)
            job_rec = self.service.load_job(self.job_id)
            job_rec["status"] = "done"
            job_rec["finished_at"] = round(time.time(), 3)
            bridge_server.atomic_write_json(bridge_server.job_file_path(self.state_dir, self.job_id), job_rec)

        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        t3.join(timeout=5.0)

        by_tool = {k: v for k, v in errors}
        self.assertIsInstance(by_tool.get("edit_file"), PermissionError)
        self.assertIsInstance(by_tool.get("write_file"), PermissionError)
        self.assertIsInstance(by_tool.get("run_command"), PermissionError)
        self.assertEqual(target.read_text(encoding="utf-8"), "initial=1\n")
        self.assertFalse((self.work_dir / "late_new.txt").exists())
        self.assertEqual(self.service.get_active_commands_summary()["total_active"], 0)

    # --- B10: status distinguishes cleaned external dir from existing corrupt/mismatched DONE.json ---
    def test_r1_b10_status_distinguishes_cleaned_output_from_corrupt_or_mismatched_done(self) -> None:
        # 1. Done + deleted output dir -> status="done", output_cleaned=True, done_valid=None
        out_clean = self.base / "b10_cleaned"
        j_clean = web_worker.prepare_job_record(
            {"job_id": "b10_cleaned", "mode": "content", "task": "ok", "account": 1, "output_dir": str(out_clean)},
            self.cfg,
        )
        j_clean["status"] = "done"
        j_clean["attempt"] = 1
        j_clean["active_attempt"] = 1
        web_worker.save_job_record(self.state_dir, j_clean)
        shutil.rmtree(out_clean)
        s_clean = web_worker._summarize_job(j_clean, self.state_dir)
        self.assertEqual(s_clean["status"], "done")
        self.assertTrue(s_clean["output_cleaned"])
        self.assertIsNone(s_clean["done_valid"])

        # 2. Done + existing corrupt JSON DONE.json -> status="failed", done_valid=False, output_cleaned=False
        out_corrupt = self.base / "b10_corrupt"
        j_corrupt = web_worker.prepare_job_record(
            {"job_id": "b10_corrupt", "mode": "content", "task": "ok", "account": 1, "output_dir": str(out_corrupt)},
            self.cfg,
        )
        j_corrupt["status"] = "done"
        j_corrupt["attempt"] = 1
        j_corrupt["active_attempt"] = 1
        web_worker.save_job_record(self.state_dir, j_corrupt)
        Path(j_corrupt["done_file"]).write_text("{corrupt json", encoding="utf-8")
        s_corrupt = web_worker._summarize_job(j_corrupt, self.state_dir)
        self.assertEqual(s_corrupt["status"], "failed")
        self.assertFalse(s_corrupt["done_valid"])
        self.assertFalse(s_corrupt["output_cleaned"])
        self.assertIn("invalid JSON", s_corrupt.get("error", ""))

        # 3. Done + existing DONE.json with wrong job_id / attempt -> status="failed", done_valid=False
        for case_name, payload in (
            ("wrong_jid", {"job_id": "someone_else", "attempt": 2, "status": "done"}),
            ("wrong_att", {"job_id": "b10_wrong_att", "attempt": 1, "status": "done"}),
        ):
            out_m = self.base / f"b10_{case_name}"
            j_m = web_worker.prepare_job_record(
                {"job_id": f"b10_{case_name}", "mode": "content", "task": "ok", "account": 1, "output_dir": str(out_m)},
                self.cfg,
            )
            j_m["status"] = "done"
            j_m["attempt"] = 2
            j_m["active_attempt"] = 2
            web_worker.save_job_record(self.state_dir, j_m)
            Path(j_m["done_file"]).write_text(json.dumps(payload), encoding="utf-8")
            s_m = web_worker._summarize_job(j_m, self.state_dir)
            self.assertEqual(s_m["status"], "failed", msg=case_name)
            self.assertFalse(s_m["done_valid"], msg=case_name)
            self.assertFalse(s_m["output_cleaned"], msg=case_name)
            self.assertTrue(bool(s_m.get("error")), msg=case_name)

    # --- A1-A5: All 5 Advisory tightenings ---
    def test_r1_advisories_a1_to_a5(self) -> None:
        # A1: Only exact {.env.example, .env.sample, .env.template} allowed; .env.prod.example blocked!
        for allowed_name in (".env.example", ".env.sample", ".env.template"):
            (self.work_dir / allowed_name).write_text("X=1\n", encoding="utf-8")
            self.assertEqual(bridge_server.resolve_safe_path(self.work_dir, allowed_name).name, allowed_name)
        for blocked_name in (".env.prod.example", ".env.local.template", ".env.staging.sample"):
            with self.assertRaises(PermissionError, msg=blocked_name):
                bridge_server.resolve_safe_path(self.work_dir, blocked_name)

        # A2: walk_safe_files & list_files exclude hard-linked regular files (st_nlink > 1)!
        outside_src = self.outside_dir / "a2_outside.txt"
        outside_src.write_text("secret", encoding="utf-8")
        hl = self.work_dir / "a2_hardlink.txt"
        linked = False
        try:
            os.link(outside_src, hl)
            linked = True
        except OSError:
            pass
        if linked:
            self.assertNotIn("a2_hardlink.txt", bridge_server.walk_safe_files(self.work_dir))
            listed = self.service.handle_tool("list_files", {"job_id": self.job_id})
            self.assertNotIn("a2_hardlink.txt", listed)

        # A3: String "false" strictly rejected for boolean tool arguments!
        (self.work_dir / "a3.txt").write_text("hello world\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.service.handle_tool(
                "run_command", {"job_id": self.job_id, "command": "echo hi", "background": "false"}
            )
        with self.assertRaises(ValueError):
            self.service.handle_tool(
                "run_command", {"job_id": self.job_id, "command": "echo hi", "compact": "false"}
            )
        with self.assertRaises(ValueError):
            self.service.handle_tool(
                "read_files", {"job_id": self.job_id, "paths": ["a3.txt"], "line_numbers": "false"}
            )
        with self.assertRaises(ValueError):
            self.service.handle_tool(
                "edit_file",
                {"job_id": self.job_id, "path": "a3.txt", "old_text": "hello", "new_text": "hi", "replace_all": "false"},
            )
        with self.assertRaises(ValueError):
            self.service.handle_tool(
                "edit_file",
                {
                    "job_id": self.job_id,
                    "path": "a3.txt",
                    "edits": [{"old_text": "hello", "new_text": "hi", "replace_all": "false"}],
                },
            )

        # A4: GET /healthz exposes ONLY aggregate active_cmds_total (no per-job IDs)!
        srv = bridge_server.BridgeHTTPServer(("127.0.0.1", 0), self.service, request_timeout=2.0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        try:
            with self.service._async_cmds_lock:
                self.service._sync_cmds_by_job[self.job_id] = 1
            st, _, body = _raw_http_request(
                "127.0.0.1", port, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            self.assertEqual(st, 200)
            hz = json.loads(body.decode("utf-8"))
            self.assertTrue(hz["ok"])
            self.assertEqual(hz["active_cmds_total"], 1)
            self.assertNotIn("active_commands_by_job", hz)
            self.assertNotIn(self.job_id, body.decode("utf-8"))
        finally:
            with self.service._async_cmds_lock:
                self.service._sync_cmds_by_job.clear()
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

        # A5: web-worker batch isolates invalid attachment in one item without aborting valid sibling jobs!
        bad_env = self.base / ".env"
        bad_env.write_text("SECRET=1\n", encoding="utf-8")
        batch_items = [
            {"job_id": "a5_bad_att", "mode": "content", "task": "bad", "account": 1, "attachments": [str(bad_env)]},
            {"job_id": "a5_good_job", "mode": "content", "task": "good", "account": 1},
        ]
        batch_url = {"u": "https://gemini.google.com/u/1/app?pli=1"}

        def batch_orca(args: list[str], **_kw) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_a5"}}
            if cmd == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                return {
                    "ok": True,
                    "text": (
                        'button "取消选择 任务" [ref=e20]\n'
                        'button "打开模式选择器，当前模式为“Neon”" [ref=e30]\n'
                        'textbox "为 Gemini 输入提示" [ref=e40]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": True}}
                return {"ok": True, "result": {"result": batch_url["u"]}}
            if cmd == "fill":
                return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
            if cmd == "click":
                batch_url["u"] = "https://gemini.google.com/u/1/app/a5goodjob001"
                return {"ok": True, "result": {}}
            raise AssertionError(f"Unexpected args: {args}")

        batch_res = web_worker.execute_batch_items(
            batch_items, self.cfg, async_mode=True, runner=batch_orca, sleep_fn=lambda _s: None
        )
        self.assertFalse(batch_res["ok"])
        self.assertEqual(batch_res["total"], 2)
        self.assertEqual(batch_res["failed_count"], 1)
        self.assertEqual([j["job_id"] for j in batch_res["jobs"]], ["a5_bad_att", "a5_good_job"])
        self.assertEqual(batch_res["jobs"][0]["status"], "failed")
        self.assertIn("sensitive attachment", batch_res["jobs"][0]["error"])
        self.assertEqual(batch_res["jobs"][1]["status"], "dispatched")
        self.assertEqual(batch_res["jobs"][1]["chat_url"], "https://gemini.google.com/u/1/app/a5goodjob001")

    def test_r1_browser_ui_lock_serializes_multi_account_dispatch_and_rescue_zero_overlap(self) -> None:
        # 1. Direct BrowserUILock mutual exclusion check + lock path check.
        with web_worker.BrowserUILock(self.state_dir, timeout_sec=1.0):
            self.assertTrue((self.state_dir / "locks" / "browser_ui.lock").is_file())
            with self.assertRaises(TimeoutError):
                with web_worker.BrowserUILock(self.state_dir, timeout_sec=0.1, poll_sec=0.02):
                    pass

        # 2. Multi-account concurrent dispatch (account=1 & account=2) + concurrent rescue:
        #    every browser UI window [tab create .. tab close] MUST be strictly serialized (overlap == 0)!
        jobs = [
            web_worker.prepare_job_record(
                {"job_id": f"ui_mux_a{acc}_{idx}", "mode": "content", "model": "carbon", "task": f"job {acc}-{idx}", "account": acc},
                self.cfg,
            )
            for acc in (1, 2)
            for idx in (1, 2)
        ]
        base_now = 30000.0
        j_rescue = self._seed_running_web_job("ui_mux_rescue", attempt=1, base_now=base_now)

        mu = threading.Lock()
        tracker: dict[str, Any] = {
            "in_ui": 0,
            "max_concurrent_ui": 0,
            "overlaps": 0,
            "tabs_opened": 0,
            "tabs_closed": 0,
            "open_pages": {},
            "url_by_page": {},
            "model_by_page": {},
            "seq": 0,
            "dispatch_started": threading.Event(),
        }

        def concurrent_orca(args: list[str], **_kw) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                url = args[args.index("--url") + 1]
                with mu:
                    tracker["in_ui"] += 1
                    tracker["tabs_opened"] += 1
                    if tracker["in_ui"] > tracker["max_concurrent_ui"]:
                        tracker["max_concurrent_ui"] = tracker["in_ui"]
                    if tracker["in_ui"] > 1:
                        tracker["overlaps"] += 1
                    tracker["seq"] += 1
                    pid = f"p_mux_{tracker['seq']}"
                    tracker["open_pages"][pid] = url
                    tracker["url_by_page"][pid] = url
                    tracker["model_by_page"][pid] = "Neon"
                    tracker["dispatch_started"].set()
                # Hold UI briefly to maximize race pressure if lock were missing!
                time.sleep(0.04)
                return {"ok": True, "result": {"browserPageId": pid}}

            if cmd == "tab" and args[1] == "close":
                pid = args[args.index("--page") + 1]
                with mu:
                    tracker["open_pages"].pop(pid, None)
                    tracker["tabs_closed"] += 1
                    tracker["in_ui"] -= 1
                return {"ok": True, "result": {}}

            pid = args[args.index("--page") + 1]
            with mu:
                cur_url = tracker["url_by_page"].get(pid, "")
                cur_model = tracker["model_by_page"].get(pid, "Neon")
            is_rescue_tab = j_rescue["chat_url"] in cur_url

            if cmd == "snapshot":
                if is_rescue_tab:
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                return {
                    "ok": True,
                    "text": (
                        'button "取消选择 任务" [ref=e20]\n'
                        f'button "打开模式选择器，当前模式为“{cur_model}”" [ref=e30]\n'
                        'textbox "为 Gemini 输入提示" [ref=e40]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": cur_url}}
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": True}}
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                    }
                if "rate-limit-banner" in expr:
                    return {"ok": True, "result": {"result": ""}}
                if "response-streaming" in expr:
                    return {"ok": True, "result": {"result": False}}
                if is_rescue_tab:
                    return {"ok": True, "result": {"result": "步骤 1: 已完成分析\n完成"}}
                return {"ok": True, "result": {"result": cur_url}}
            if cmd == "fill":
                return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
            if cmd == "click":
                el = args[args.index("--element") + 1]
                if el == "@e30":
                    return {
                        "ok": True,
                        "result": {"effects": {"page": {"lines": ['menuitemradio "Gemini 4 Carbon" [ref=e32]']}}},
                    }
                if el == "@e32":
                    with mu:
                        tracker["model_by_page"][pid] = "Carbon"
                    return {"ok": True, "result": {}}
                if el == "@e50" and not is_rescue_tab:
                    time.sleep(0.02)
                    with mu:
                        acc_seg = "/u/2/" if "/u/2/" in cur_url else "/u/1/"
                        tracker["url_by_page"][pid] = f"https://gemini.google.com{acc_seg}app/muxchat{pid}"
                    return {"ok": True, "result": {}}
                return {"ok": True, "result": {}}
            raise AssertionError(f"Unexpected orca args: {args}")

        rescue_holder: dict[str, Any] = {}

        def _run_rescue() -> None:
            tracker["dispatch_started"].wait(timeout=3.0)
            rescue_holder["res"] = web_worker.rescue_jobs(
                self.cfg,
                job_ids=["ui_mux_rescue"],
                idle_sec=90,
                runner=concurrent_orca,
                sleep_fn=lambda _s: None,
                now_fn=lambda: base_now,
            )

        t_rescue = threading.Thread(target=_run_rescue)
        t_rescue.start()
        dispatched = web_worker.dispatch_jobs(
            jobs, self.cfg, runner=concurrent_orca, sleep_fn=lambda _s: None
        )
        t_rescue.join(timeout=15.0)

        self.assertEqual(len(dispatched), 4)
        self.assertTrue(all(j["status"] == "dispatched" for j in dispatched), msg=dispatched)
        self.assertEqual(rescue_holder.get("res", {}).get("nudged"), 1)
        self.assertEqual(tracker["max_concurrent_ui"], 1)
        self.assertEqual(tracker["overlaps"], 0)
        self.assertEqual(tracker["tabs_opened"], 5)
        self.assertEqual(tracker["tabs_closed"], 5)
        self.assertEqual(tracker["in_ui"], 0)


class R2FinalBoundaryRegressionTests(unittest.TestCase):
    """Exact counterexample regression tests for rescue DOM boundaries, attachment mounts, and streaming redaction."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "work"
        self.output_dir = self.base / "out"
        self.work_dir.mkdir(parents=True)
        self.cfg_path = self.base / "config.json"
        self.cfg_data = {
            "local_host": "127.0.0.1",
            "local_port": 18791,
            "remote_ssh_host": "example-host",
            "remote_port": 18791,
            "secret_path": VALID_TEST_SECRET,
            "public_url": f"https://example.invalid{VALID_TEST_SECRET}",
            "bridge_app_name": "Orca Local Worktree Bridge",
            "dc_app_name": "Desktop Commander Remote Mcp",
            "state_dir": str(self.state_dir),
            "default_backend": "bridge",
            "default_model": "neon",
            "accounts": [1, 2],
        }
        self.cfg_path.write_text(json.dumps(self.cfg_data), encoding="utf-8")
        self.cfg = bridge_server.load_config(self.cfg_path)
        self.service = bridge_server.BridgeService(self.state_dir, secret_path=VALID_TEST_SECRET)
        self.job_id = "r2_bridge_job"
        self.service.register_job(
            {
                "job_id": self.job_id,
                "mode": "coding",
                "model": "neon",
                "backend": "bridge",
                "readonly": False,
                "allow_git_push": False,
                "allow_commands": True,
                "root_dir": str(self.work_dir),
                "output_dir": str(self.output_dir),
                "task_prompt": "Run R2 final boundary tests.",
                "dispatched_at": time.time() - 5.0,
            }
        )

    def tearDown(self) -> None:
        self.service.shutdown()
        self._tmp.cleanup()

    def _seed_running_job(self, jid: str, *, attempt: int = 1, base_now: float = 40000.0) -> dict[str, Any]:
        j = web_worker.prepare_job_record(
            {"job_id": jid, "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": 1},
            self.cfg,
        )
        call_ts = base_now - 200.0
        j["status"] = "running"
        j["attempt"] = attempt
        j["active_attempt"] = attempt
        j["attempts"] = attempt
        j["created_at"] = call_ts - 20.0
        j["dispatched_at"] = call_ts - 10.0
        j["chat_url"] = f"https://gemini.google.com/u/1/app/r2chat{jid}"
        web_worker.save_job_record(self.state_dir, j)
        cpath = bridge_server.call_log_path(self.state_dir, jid)
        cpath.parent.mkdir(parents=True, exist_ok=True)
        cpath.write_text(
            json.dumps({"job_id": jid, "attempt": attempt, "tool": "read_files", "epoch": call_ts}) + "\n",
            encoding="utf-8",
        )
        return j

    def _eval_js_in_node_dom(self, dom_spec: dict[str, Any], js_expr: str) -> Any:
        """Execute an actual exported JS DOM expression string via local Node.js against a lightweight DOM tree."""
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node is not installed on host")
        harness = r"""
const fs = require('fs');
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));

class El {
  constructor(spec, parent = null) {
    this.tagName = String(spec.tag || 'div').toUpperCase();
    this.className = String(spec.className || '');
    this.attrs = Object.assign({}, spec.attrs || {});
    this.disabled = Boolean(spec.disabled);
    this.rect = spec.rect || { width: 100, height: 32 };
    this.parentElement = parent;
    this._ownText = spec.text || '';
    this.children = (spec.children || []).map(c => new El(c, this));
  }
  get textContent() {
    const parts = [];
    if (this._ownText) parts.push(this._ownText);
    for (const c of this.children) {
      const ct = c.textContent;
      if (ct) parts.push(ct);
    }
    return parts.join('\n');
  }
  get innerText() { return this.textContent; }
  getAttribute(name) {
    if (name === 'class') return this.className;
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? String(this.attrs[name]) : null;
  }
  setAttribute(name, val) { this.attrs[name] = String(val); }
  removeAttribute(name) { delete this.attrs[name]; }
  getBoundingClientRect() { return this.rect; }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentElement;
    }
    return false;
  }
  _matchesSingle(sel) {
    sel = sel.trim();
    if (!sel) return false;
    // Support simple tag, .class, [attr], [attr="v"], [attr*="v"], and combinations like div.foo[role="bar"]
    let rest = sel;
    const tagM = rest.match(/^[a-zA-Z0-9-]+/);
    if (tagM) {
      if (this.tagName !== tagM[0].toUpperCase()) return false;
      rest = rest.slice(tagM[0].length);
    }
    const clsMatches = [...rest.matchAll(/\.([a-zA-Z0-9_-]+)/g)];
    const classes = this.className.split(/\s+/).filter(Boolean);
    for (const m of clsMatches) {
      if (!classes.includes(m[1])) return false;
    }
    rest = rest.replace(/\.[a-zA-Z0-9_-]+/g, '');
    const attrMatches = [...rest.matchAll(/\[([a-zA-Z0-9_-]+)(?:(\*?=)"([^"]*)")?\]/g)];
    for (const m of attrMatches) {
      const k = m[1], op = m[2], v = m[3];
      const actual = this.getAttribute(k);
      if (!op) {
        if (actual === null) return false;
      } else if (op === '=') {
        if (actual !== v) return false;
      } else if (op === '*=') {
        if (actual === null || !actual.includes(v)) return false;
      }
    }
    return true;
  }
  matches(selectorList) {
    return String(selectorList).split(',').some(s => this._matchesSingle(s));
  }
  closest(selectorList) {
    let cur = this;
    while (cur) {
      if (cur.matches(selectorList)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelectorAll(selectorList) {
    const out = [];
    const visit = (node) => {
      for (const c of node.children) {
        if (c.matches(selectorList)) out.push(c);
        visit(c);
      }
    };
    visit(this);
    return out;
  }
  querySelector(selectorList) {
    const all = this.querySelectorAll(selectorList);
    return all.length ? all[0] : null;
  }
}

const docEl = new El({ tag: 'html', children: [ { tag: 'body', children: payload.bodyChildren || [] } ] });
const bodyEl = docEl.children[0];
global.document = {
  documentElement: docEl,
  body: bodyEl,
  querySelectorAll: (s) => bodyEl.querySelectorAll(s),
  querySelector: (s) => bodyEl.querySelector(s),
};
global.window = {
  getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }),
};

const result = eval(payload.expr);
process.stdout.write(JSON.stringify({ result }));
"""
        proc = subprocess.run(
            [node_bin, "-e", harness],
            input=json.dumps({"bodyChildren": dom_spec["bodyChildren"], "expr": js_expr}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node eval failed: {proc.stderr}\n{proc.stdout}")
        out = json.loads(proc.stdout)["result"]
        return json.loads(out) if isinstance(out, str) else out

    # --- R2 B1: Real JS DOM ancestor boundary + strict single-tool match ---
    def test_r2_b1_dom_ancestor_boundary_and_strict_single_tool_via_node(self) -> None:
        hist_approval = (
            "要允许 Gemini 共享信息来完成任务吗？\n"
            "工具：Submit done\nAttempt: 1\nJob id: r2_b1_job\n"
            "请审核你认为可能敏感的操作和信息"
        )

        # Counterexample 1A: Sibling model-response turns (history text in turn 1, unrelated Allow button in turn 2)
        dom_sibling_turns = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "thread-wrapper",
                    "children": [
                        {"tag": "model-response", "text": hist_approval},
                        {
                            "tag": "model-response",
                            "children": [
                                {"tag": "div", "text": "是否允许继续访问外部插件？"},
                                {
                                    "tag": "div",
                                    "children": [
                                        {"tag": "button", "text": "不允许"},
                                        {"tag": "button", "text": "允许"},
                                    ],
                                },
                            ],
                        },
                    ],
                }
            ]
        }
        res_1a = self._eval_js_in_node_dom(dom_sibling_turns, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_1a["card_found"], msg=f"Must reject sibling model-response turns: {res_1a}")

        # Counterexample 1B: Plain <div> siblings (no model-response tags) sharing a parent <div>
        dom_plain_siblings = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "children": [
                        {"tag": "div", "text": hist_approval},
                        {
                            "tag": "div",
                            "children": [
                                {"tag": "div", "text": "允许网站发送桌面通知吗？"},
                                {
                                    "tag": "div",
                                    "children": [
                                        {"tag": "button", "text": "不允许"},
                                        {"tag": "button", "text": "允许"},
                                    ],
                                },
                            ],
                        },
                    ],
                }
            ]
        }
        res_1b = self._eval_js_in_node_dom(dom_plain_siblings, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_1b["card_found"], msg=f"Must reject plain-div sibling prompt: {res_1b}")

        # Counterexample 1C: Unrelated [role="dialog"] must never climb out to merge sibling history
        dom_unrelated_dialog = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "children": [
                        {"tag": "div", "text": hist_approval},
                        {
                            "tag": "div",
                            "attrs": {"role": "dialog"},
                            "children": [
                                {"tag": "div", "text": "允许打开外部链接吗？"},
                                {"tag": "button", "text": "允许"},
                            ],
                        },
                    ],
                }
            ]
        }
        res_1c = self._eval_js_in_node_dom(dom_unrelated_dialog, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_1c["card_found"], msg=f"Must reject unrelated dialog: {res_1c}")

        # Positive control: Genuine single confirmation card (.v2-body-content) -> card_found=True!
        dom_valid_card = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "conversation-container",
                    "children": [
                        {"tag": "model-response", "text": "第一轮正常对话内容"},
                        {
                            "tag": "model-response",
                            "children": [
                                {
                                    "tag": "div",
                                    "className": "v2-body-content",
                                    "children": [
                                        {"tag": "div", "text": hist_approval},
                                        {
                                            "tag": "div",
                                            "children": [
                                                {"tag": "span", "text": "正在等待你输入"},
                                                {"tag": "button", "text": "不允许"},
                                                {"tag": "button", "text": "允许"},
                                            ],
                                        },
                                    ],
                                }
                            ],
                        },
                    ],
                }
            ]
        }
        res_pos = self._eval_js_in_node_dom(dom_valid_card, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_pos["card_found"], msg=f"Valid single card must match: {res_pos}")
        self.assertEqual(res_pos["button_count"], 1)
        self.assertIn("data-gww-approve-target", res_pos["button_selector"])

        # Counterexample 2: Single card containing TWO distinct whitelisted bridge tools -> MUST reject!
        two_declared_card = (
            "要允许 Gemini 共享信息来完成任务吗？\n"
            "工具：Submit done\n工具：Run command\nAttempt: 1\nJob id: r2_b1_multi\n"
            "请审核你认为可能敏感的操作和信息"
        )
        ok_a, reason_a, tool_a = web_worker.verify_sensitive_approval_dialog(
            two_declared_card, "r2_b1_multi", expected_attempt=1
        )
        self.assertFalse(ok_a)
        self.assertTrue(reason_a.startswith("multiple_tools_in_card"), msg=reason_a)
        self.assertIsNone(tool_a)

        mixed_body_card = (
            "要允许 Gemini 共享信息来完成任务吗？\n"
            "工具：Submit done\nAttempt: 1\nJob id: r2_b1_multi\n"
            "Also invoking write_file in payload\n请审核你认为可能敏感的操作和信息"
        )
        ok_b, reason_b, tool_b = web_worker.verify_sensitive_approval_dialog(
            mixed_body_card, "r2_b1_multi", expected_attempt=1
        )
        self.assertFalse(ok_b)
        self.assertTrue(reason_b.startswith("multiple_tools_in_card"), msg=reason_b)
        self.assertIsNone(tool_b)

        # End-to-end rescue_jobs MUST return approval_blocked with 0 clicks for 2-tool card!
        base_now = 40000.0
        j_multi = self._seed_running_job("r2_b1_multi", attempt=1, base_now=base_now)
        clicks: list[Any] = []

        def multi_tool_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_multi"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'button "允许" [ref=e61]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_multi["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "button_count": 1,
                                    "ambiguous": False,
                                    "card_found": True,
                                    "card_text": two_declared_card,
                                    "button_selector": '[data-gww-approve-target="tok-multi"]',
                                }
                            )
                        },
                    }
                if "rate-limit-banner" in expr:
                    return {"ok": True, "result": {"result": ""}}
                return {"ok": True, "result": {"result": two_declared_card}}
            if args[0] == "click":
                clicks.append(args)
            return {"ok": True, "result": {}}

        r_multi = web_worker.rescue_jobs(
            self.cfg, job_ids=["r2_b1_multi"], idle_sec=90, runner=multi_tool_orca,
            sleep_fn=lambda _s: None, now_fn=lambda: base_now,
        )
        self.assertEqual(r_multi["approved"], 0)
        self.assertEqual(r_multi["blocked"], 1)
        self.assertEqual(r_multi["actions"][0]["action"], "approval_blocked")
        self.assertEqual(clicks, [])

    # --- R2 B2: Last-turn completion boundary + exact R2 counterexamples return noop & 0 sends ---
    def test_r2_b2_rescue_last_turn_state_blocks_pending_confirm_and_waiting_thinking(self) -> None:
        base_now = 41000.0

        # Real Node.js test on LAST_ASSISTANT_TURN_DOM_EXPR: extracts ONLY last turn, NOT previous turn's "完成"!
        dom_two_turns = {
            "bodyChildren": [
                {"tag": "model-response", "text": "上一轮\n完成"},
                {"tag": "model-response", "text": "本轮需要你确认范围后再执行"},
            ]
        }
        dom_turn = self._eval_js_in_node_dom(dom_two_turns, web_worker.LAST_ASSISTANT_TURN_DOM_EXPR)
        self.assertTrue(dom_turn["found"])
        self.assertEqual(dom_turn["turn_count"], 2)
        self.assertEqual(dom_turn["text"], "本轮需要你确认范围后再执行")

        # Exact R2 counterexamples (even WITHOUT semantic DOM turn containers, plain page_text fallback!)
        for jid, body_text in (
            ("r2_b2_ce1", "上一轮\n完成\n本轮需要你确认范围后再执行"),
            ("r2_b2_ce2", "上一轮\n完成\n正在等待你输入\n正在思考…"),
            ("r2_b2_ce3", "上一轮\n完成\n接下来你希望我先处理模块 A 还是模块 B？"),
        ):
            j = self._seed_running_job(jid, attempt=1, base_now=base_now)
            sent_or_filled = {"fill": 0, "click": 0}

            def ce_orca(
                args: list[str],
                _url: str = j["chat_url"],
                _body: str = body_text,
                _cnt: dict = sent_or_filled,
                **_kw,
            ) -> dict:
                if args[0] == "tab" and args[1] == "create":
                    return {"ok": True, "result": {"browserPageId": f"p_{jid}"}}
                if args[0] == "tab" and args[1] == "close":
                    return {"ok": True, "result": {}}
                if args[0] == "snapshot":
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                if args[0] == "eval":
                    expr = args[args.index("--expression") + 1]
                    if expr == "location.href":
                        return {"ok": True, "result": {"result": _url}}
                    if "data-gww-approve-target" in expr:
                        return {
                            "ok": True,
                            "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                        }
                    if "data-message-author-role" in expr:
                        return {
                            "ok": True,
                            "result": {"result": json.dumps({"found": False, "turn_count": 0, "busy": False, "text": ""})},
                        }
                    if "rate-limit-banner" in expr:
                        return {"ok": True, "result": {"result": ""}}
                    if "response-streaming" in expr:
                        return {"ok": True, "result": {"result": False}}
                    return {"ok": True, "result": {"result": _body}}
                if args[0] == "fill":
                    _cnt["fill"] += 1
                    return {"ok": True, "result": {"effects": {"page": {"lines": ['button "发送" [ref=e50]']}}}}
                if args[0] == "click":
                    _cnt["click"] += 1
                return {"ok": True, "result": {}}

            res = web_worker.rescue_jobs(
                self.cfg, job_ids=[jid], idle_sec=90, render_timeout_sec=1.0,
                runner=ce_orca, sleep_fn=lambda _s: None, now_fn=lambda: base_now,
            )
            self.assertEqual(res["nudged"], 0, msg=f"{jid}: {res}")
            self.assertEqual(res["actions"][0]["action"], "noop", msg=f"{jid}: {res}")
            self.assertEqual(sent_or_filled["fill"], 0, msg=jid)
            self.assertEqual(sent_or_filled["click"], 0, msg=jid)

    # --- R2 B4: Partial multi-group attachment mount (PNG ok, PDF fails: 1 < 2) aborts & closes tab ---
    def test_r2_b4_partial_multi_group_attachment_mount_fails_closed_and_closes_tab(self) -> None:
        png_file = self.base / "shot.png"
        pdf_file = self.base / "spec.pdf"
        png_file.write_bytes(b"\x89PNG\r\n\x1a\nfake")
        pdf_file.write_bytes(b"%PDF-1.4\nfake")

        j_partial = web_worker.prepare_job_record(
            {
                "job_id": "r2_b4_partial",
                "mode": "content",
                "model": "neon",
                "task": "check both",
                "account": 1,
                "attachments": [str(png_file), str(pdf_file)],
            },
            self.cfg,
        )
        st = {"uploads": [], "fills": 0, "sends": 0, "closed": 0}

        def partial_mount_orca(args: list[str], **_kw) -> dict:
            cmd = args[0]
            if cmd == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_partial"}}
            if cmd == "tab" and args[1] == "close":
                st["closed"] += 1
                return {"ok": True, "result": {}}
            if cmd == "upload":
                st["uploads"].append(args[args.index("--selector") + 1])
                return {"ok": True, "result": {}}
            if cmd == "snapshot":
                return {
                    "ok": True,
                    "text": (
                        'button "取消选择 任务" [ref=e20]\n'
                        'button "打开模式选择器，当前模式为“Neon”" [ref=e30]\n'
                        'textbox "为 Gemini 输入提示" [ref=e40]'
                    ),
                }
            if cmd == "eval":
                expr = args[args.index("--expression") + 1]
                if "aria-pressed" in expr:
                    return {"ok": True, "result": {"result": True}}
                if "progressbar" in expr:
                    # PNG succeeded (1 preview), PDF silently failed to mount (still 1 < 2, doc selector count=0)!
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "busy": False,
                                    "mounted_count": 1,
                                    "preview_count": 1,
                                    "input_files_count": 1,
                                    "selector_counts": {
                                        web_worker.MEDIA_UPLOAD_SELECTOR: 1,
                                        web_worker.DOC_UPLOAD_SELECTOR: 0,
                                    },
                                    "input_names": ["shot.png"],
                                    "preview_names": ["shot.png"],
                                    "ready": True,
                                }
                            )
                        },
                    }
                return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app?pli=1"}}
            if cmd == "fill":
                st["fills"] += 1
            if cmd == "click":
                st["sends"] += 1
            return {"ok": True, "result": {}}

        with self.assertRaisesRegex(RuntimeError, r"mounted_count=1 < expected_total=2"):
            web_worker.fire_account_batch(
                1, [j_partial], self.cfg, runner=partial_mount_orca, sleep_fn=lambda _s: None
            )
        self.assertEqual(st["uploads"], [web_worker.MEDIA_UPLOAD_SELECTOR, web_worker.DOC_UPLOAD_SELECTOR])
        self.assertEqual(st["closed"], 1)
        self.assertEqual(st["fills"], 0)
        self.assertEqual(st["sends"], 0)
        self.assertEqual(web_worker.load_job_record(self.state_dir, "r2_b4_partial")["status"], "failed")

    # --- R2 B5: Redact-before-truncate across 4096-byte chunks, rolling head cut & multi-chunk PEM ---
    def test_r2_b5_rolling_buffer_redacts_before_truncate_across_chunks_and_pem(self) -> None:
        secret_cross = "CROSS_CHUNK_SECRET_TOKEN_987654321"
        secret_roll = "HEAD_TRUNCATE_SECRET_TOKEN_1122334455"
        secret_singleline = "SINGLELINE_ROLL_SECRET_6677889900"
        pem_line_a = "MIIEowIBAAKCAQEASecretMultiChunkPemLineAlpha1234567890"
        pem_line_b = "MIIEowIBAAKCAQEASecretMultiChunkPemLineBeta0987654321"

        # 1. Stream with > 262,144 chars fed in exact 4096-char chunks via _AsyncCommandRecord + handle_tool poll:
        #    (a) Authorization: Bearer split right across a 4096-byte chunk boundary;
        #    (b) Authorization: Bearer positioned right at the 262,144 rolling head-truncation cut;
        #    (c) Multi-chunk PEM private key block spanning 3 x 4096-byte chunks.
        cmd_id = "cmd_r2_b5_roll"
        rec = bridge_server._AsyncCommandRecord(
            cmd_id=cmd_id,
            job_id=self.job_id,
            attempt=1,
            timeout_sec=60,
            secret_path=VALID_TEST_SECRET,
            max_buffer_chars=bridge_server.ASYNC_CMD_MAX_BUFFER_CHARS,
        )
        with self.service._async_cmds_lock:
            self.service._async_cmds[cmd_id] = rec

        # Build payload where:
        # (a) secret_cross is split right across byte 4096 boundary (with space before Authorization);
        # (b) secret_singleline sits on a >9KB newline-free line split across a 4096-byte chunk boundary;
        # (c) multi-chunk PEM private key block spans 3 x 4096-byte chunks with split BEGIN header;
        # (d) total size rolls past 262,144 chars.
        pad1 = ("L" * 60 + "\n") * 66  # 4026 chars
        rem_to_boundary = max(0, 4096 - len(pad1) - len(" Authorization: Bearer CROSS_CHUNK"))
        part_cross = pad1 + ("X" * rem_to_boundary) + f" Authorization: Bearer {secret_cross}\n"
        part_single = ("Z" * 4050) + f" Authorization: Bearer {secret_singleline} " + ("W" * 5000) + "\n"
        part_pem = (
            "BEFORE_PEM_VISIBLE\n"
            + "-----BEGIN " + "RSA PRIVATE KEY-----\n"
            + (pem_line_a + "\n") * 85
            + (pem_line_b + "\n") * 85
            + "-----END " + "RSA PRIVATE KEY-----\n"
            + "AFTER_PEM_VISIBLE\n"
        )
        tail_pad = ("T" * 79 + "\n") * 3200  # 256,000 chars

        full_stream = part_cross + part_single + part_pem + tail_pad
        # Feed strictly in 4096-char chunks (simulating _drain stream.read(4096))!
        for pos in range(0, len(full_stream), 4096):
            rec.append_stdout(full_stream[pos : pos + 4096])
        with rec.lock:
            rec._flush_streams_locked()
            rec.eof_drained = True
            rec.running = False
            rec.exit_code = 0
            rec.finished_at = time.time()

        # Also check directly inside rolling buffer BEFORE poll (verify internal buffer holds 0 plaintext!)
        with rec.lock:
            internal_text = rec._stdout._committed + rec._stdout._pending
        for leak in (
            secret_cross,
            "CROSS_CHUNK",
            "987654321",
            secret_roll,
            "1122334455",
            secret_singleline,
            "SINGLELINE_ROLL",
            "6677889900",
            pem_line_a,
            pem_line_b,
        ):
            self.assertNotIn(leak, internal_text, msg=f"Internal buffer leaked {leak}")

        # Verify cross-chunk & single-line secrets STAYING inside buffer are properly replaced with [REDACTED]!
        cmd_id_mid = "cmd_r2_b5_mid"
        rec_mid = bridge_server._AsyncCommandRecord(
            cmd_id=cmd_id_mid,
            job_id=self.job_id,
            attempt=1,
            timeout_sec=60,
            secret_path=VALID_TEST_SECRET,
            max_buffer_chars=bridge_server.ASYNC_CMD_MAX_BUFFER_CHARS,
        )
        with self.service._async_cmds_lock:
            self.service._async_cmds[cmd_id_mid] = rec_mid
        mid_stream = part_cross + part_single + "MID_END_OK\n"
        for pos in range(0, len(mid_stream), 4096):
            rec_mid.append_stdout(mid_stream[pos : pos + 4096])
        with rec_mid.lock:
            rec_mid._flush_streams_locked()
            rec_mid.eof_drained = True
            rec_mid.running = False
            rec_mid.exit_code = 0
            rec_mid.finished_at = time.time()
        polled_mid = json.loads(
            self.service.handle_tool(
                "run_command", {"job_id": self.job_id, "cmd_id": cmd_id_mid, "compact": False}
            )
        )
        self.assertIn("MID_END_OK", polled_mid["stdout"])
        self.assertIn("[REDACTED]", polled_mid["stdout"])
        for leak in (secret_cross, "CROSS_CHUNK", "987654321", secret_singleline, "SINGLELINE_ROLL", "6677889900"):
            self.assertNotIn(leak, polled_mid["stdout"], msg=f"Mid poll leaked {leak}")

        # Now place a second test where secret_roll lands EXACTLY inside the retained 256 KiB tail at the cut edge:
        cmd_id2 = "cmd_r2_b5_edge"
        rec2 = bridge_server._AsyncCommandRecord(
            cmd_id=cmd_id2,
            job_id=self.job_id,
            attempt=1,
            timeout_sec=60,
            secret_path=VALID_TEST_SECRET,
            max_buffer_chars=bridge_server.ASYNC_CMD_MAX_BUFFER_CHARS,
        )
        with self.service._async_cmds_lock:
            self.service._async_cmds[cmd_id2] = rec2
        # Total length AFTER redacting secret_roll (33 chars) + 262,160 + 15 = 262,208 > 262,144
        # so rolling head truncation slices right past the "Authorization: Bearer " prefix!
        edge_stream = (
            f"Authorization: Bearer {secret_roll}\n"
            + ("P" * 79 + "\n") * 3277  # 262,160 chars
            + "TAIL_MARKER_OK\n"
        )
        for pos in range(0, len(edge_stream), 4096):
            rec2.append_stdout(edge_stream[pos : pos + 4096])
        with rec2.lock:
            rec2._flush_streams_locked()
            rec2.eof_drained = True
            rec2.running = False
            rec2.exit_code = 0
            rec2.finished_at = time.time()

        polled1 = json.loads(
            self.service.handle_tool(
                "run_command", {"job_id": self.job_id, "cmd_id": cmd_id, "compact": False}
            )
        )
        polled2 = json.loads(
            self.service.handle_tool(
                "run_command", {"job_id": self.job_id, "cmd_id": cmd_id2, "compact": False}
            )
        )
        self.assertTrue(polled1["buffer_truncated"])
        self.assertTrue(polled2["buffer_truncated"])
        self.assertIn("TAIL_MARKER_OK", polled2["stdout"])
        for out_txt in (polled1["stdout"], polled2["stdout"]):
            for leak in (
                secret_cross,
                "987654321",
                secret_roll,
                "1122334455",
                secret_singleline,
                "6677889900",
                pem_line_a,
                pem_line_b,
            ):
                self.assertNotIn(leak, out_txt, msg=f"Poll output leaked {leak}")

        # Verify multi-chunk PEM output retains [REDACTED_PRIVATE_KEY] and visible markers after it
        cmd_id3 = "cmd_r2_b5_pem"
        rec3 = bridge_server._AsyncCommandRecord(
            cmd_id=cmd_id3,
            job_id=self.job_id,
            attempt=1,
            timeout_sec=60,
            secret_path=VALID_TEST_SECRET,
            max_buffer_chars=bridge_server.ASYNC_CMD_MAX_BUFFER_CHARS,
        )
        with self.service._async_cmds_lock:
            self.service._async_cmds[cmd_id3] = rec3
        for pos in range(0, len(part_pem), 4096):
            rec3.append_stdout(part_pem[pos : pos + 4096])
        with rec3.lock:
            rec3._flush_streams_locked()
            rec3.eof_drained = True
            rec3.running = False
            rec3.exit_code = 0
            rec3.finished_at = time.time()
        polled3 = json.loads(
            self.service.handle_tool(
                "run_command", {"job_id": self.job_id, "cmd_id": cmd_id3, "compact": False}
            )
        )
        self.assertIn("BEFORE_PEM_VISIBLE", polled3["stdout"])
        self.assertIn("[REDACTED_PRIVATE_KEY]", polled3["stdout"])
        self.assertIn("AFTER_PEM_VISIBLE", polled3["stdout"])
        self.assertNotIn(pem_line_a, polled3["stdout"])
        self.assertNotIn(pem_line_b, polled3["stdout"])

    # --- R2 B6: Atomic single-lock poll (0 dropped last line) + watchdog uncollected TTL eviction ---
    def test_r2_b6_atomic_poll_no_last_line_drop_and_watchdog_uncollected_ttl_eviction(self) -> None:
        # Part 1: Process emits FIRST_LINE, waits for gate file, emits LAST_LINE_MUST_NOT_DROP & exits.
        # Hammer concurrent poll right across exit boundary -> MUST receive BOTH lines, 0 drops, then release!
        gate = self.work_dir / "release_gate.txt"
        worker_py = self.work_dir / "_b6_worker.py"
        worker_py.write_text(
            "import pathlib, time\n"
            "print('FIRST_LINE_OK', flush=True)\n"
            f"g = pathlib.Path({str(gate)!r})\n"
            "while not g.exists():\n"
            "    time.sleep(0.01)\n"
            "print('LAST_LINE_MUST_NOT_DROP', flush=True)\n",
            encoding="utf-8",
            newline="\n",
        )
        started = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "background": True,
                    "command": f'"{sys.executable}" -B "{worker_py}"',
                },
            )
        )
        cmd_id = started["cmd_id"]
        rec = self.service._async_cmds[cmd_id]

        # Wait until FIRST_LINE_OK arrives while process is still running.
        collected = ""
        offset = 0
        deadline = time.time() + 10.0
        while "FIRST_LINE_OK" not in collected and time.time() < deadline:
            p = json.loads(
                self.service.handle_tool(
                    "run_command",
                    {"job_id": self.job_id, "cmd_id": cmd_id, "stdout_offset": offset, "wait_sec": 0, "compact": False},
                )
            )
            collected += p["stdout"]
            offset = p["stdout_offset"]
            self.assertTrue(p["running"])
            time.sleep(0.01)
        self.assertIn("FIRST_LINE_OK", collected)

        # Verify eof_drained guard: even if running were flipped before eof_drained=True, poll stays running=True!
        with rec.lock:
            saved_running = rec.running
            rec.running = False
            rec.eof_drained = False
        try:
            mid = json.loads(
                self.service.handle_tool(
                    "run_command",
                    {"job_id": self.job_id, "cmd_id": cmd_id, "stdout_offset": offset, "wait_sec": 0, "compact": False},
                )
            )
            self.assertTrue(mid["running"])
        finally:
            with rec.lock:
                rec.running = saved_running

        # Release gate so process prints LAST_LINE_MUST_NOT_DROP and exits while we poll aggressively!
        gate.write_text("go", encoding="utf-8")
        final_seen = False
        deadline2 = time.time() + 10.0
        while time.time() < deadline2:
            p = json.loads(
                self.service.handle_tool(
                    "run_command",
                    {"job_id": self.job_id, "cmd_id": cmd_id, "stdout_offset": offset, "wait_sec": 0, "compact": False},
                )
            )
            collected += p["stdout"]
            offset = p["stdout_offset"]
            if not p["running"]:
                final_seen = True
                break
            time.sleep(0.005)

        self.assertTrue(final_seen)
        self.assertIn("FIRST_LINE_OK", collected)
        self.assertIn("LAST_LINE_MUST_NOT_DROP", collected)
        self.assertEqual(rec.buffered_chars(), 0)

        # Part 2: Uncollected finished command with ZERO subsequent tool calls MUST be auto-evicted by watchdog!
        self.service._prune_terminal_commands(force=True)
        self.service._cmd_ttl_sec = 0.2
        self.service._watchdog_interval_sec = 0.05
        bg_uncollected = json.loads(
            self.service.handle_tool(
                "run_command",
                {
                    "job_id": self.job_id,
                    "background": True,
                    "command": f'"{sys.executable}" -B -c "print(\'uncollected_payload_\' + \'x\' * 2000)"',
                },
            )
        )
        unc_id = bg_uncollected["cmd_id"]
        unc_rec = self.service._async_cmds[unc_id]
        self.assertTrue(unc_rec.done_event.wait(timeout=10.0))
        # Do NOT poll or call ANY tool! Background watchdog alone must evict unc_id after 0.2s TTL!
        evict_deadline = time.time() + 5.0
        while time.time() < evict_deadline:
            with self.service._async_cmds_lock:
                if unc_id not in self.service._async_cmds:
                    break
            time.sleep(0.05)

        with self.service._async_cmds_lock:
            self.assertNotIn(unc_id, self.service._async_cmds)
            self.assertEqual(len(self.service._async_cmds), 0)
        self.assertEqual(unc_rec.buffered_chars(), 0)
        # Watchdog exits cleanly once both active_running and uncollected_finished are empty!
        exit_deadline = time.time() + 2.0
        while time.time() < exit_deadline:
            with self.service._async_cmds_lock:
                wt = self.service._watchdog_thread
            if wt is None or not wt.is_alive():
                break
            time.sleep(0.02)
        with self.service._async_cmds_lock:
            self.assertIsNone(self.service._watchdog_thread)


class HotfixConcurrencyAttachRegressionTests(unittest.TestCase):
    """Regression suite for live-production concurrency, attachment, UI lock yield, merged DOM eval, model prefix, and Card B tool re-authorization hotfixes."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.work_dir = self.base / "work"
        self.work_dir.mkdir(parents=True)
        self.cfg_path = self.base / "config.json"
        self.cfg_data = {
            "local_host": "127.0.0.1",
            "local_port": 18791,
            "remote_ssh_host": "example-host",
            "remote_port": 18791,
            "secret_path": VALID_TEST_SECRET,
            "public_url": f"https://example.invalid{VALID_TEST_SECRET}",
            "bridge_app_name": "Orca Local Worktree Bridge",
            "dc_app_name": "Desktop Commander Remote Mcp",
            "state_dir": str(self.state_dir),
            "default_backend": "bridge",
            "default_model": "neon",
            "accounts": [1, 2],
        }
        self.cfg_path.write_text(json.dumps(self.cfg_data), encoding="utf-8")
        self.cfg = bridge_server.load_config(self.cfg_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _seed_idle_job(
        self,
        jid: str,
        *,
        idle_age: float,
        base_now: float = 50000.0,
        account: int = 1,
        last_check_age: float | None = None,
    ) -> dict[str, Any]:
        j = web_worker.prepare_job_record(
            {"job_id": jid, "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": account},
            self.cfg,
        )
        call_ts = base_now - idle_age
        j["status"] = "running"
        j["attempt"] = 1
        j["active_attempt"] = 1
        j["attempts"] = 1
        j["created_at"] = call_ts - 20.0
        j["dispatched_at"] = call_ts - 10.0
        j["chat_url"] = f"https://gemini.google.com/u/{account}/app/hf{jid}"
        if last_check_age is not None:
            j["last_rescue_check_at"] = base_now - last_check_age
        web_worker.save_job_record(self.state_dir, j)
        cpath = bridge_server.call_log_path(self.state_dir, jid)
        cpath.parent.mkdir(parents=True, exist_ok=True)
        cpath.write_text(
            json.dumps({"job_id": jid, "attempt": 1, "tool": "read_files", "epoch": call_ts}) + "\n",
            encoding="utf-8",
        )
        return j

    def _eval_dom_in_node(self, dom_spec: dict[str, Any], js_expr: str) -> Any:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node is not installed on host")
        harness = r"""
const fs = require('fs');
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));

class El {
  constructor(spec, parent = null) {
    this.tagName = String(spec.tag || 'div').toUpperCase();
    this.className = String(spec.className || '');
    this.attrs = Object.assign({}, spec.attrs || {});
    this.disabled = Boolean(spec.disabled);
    this.rect = spec.rect || { width: 100, height: 32 };
    this.style = Object.assign({ display: 'block', visibility: 'visible', opacity: '1' }, spec.style || {});
    this.files = Array.isArray(spec.files) ? spec.files : null;
    this.parentElement = parent;
    this._ownText = spec.text || '';
    this.children = (spec.children || []).map(c => new El(c, this));
  }
  get textContent() {
    const parts = [];
    if (this._ownText) parts.push(this._ownText);
    for (const c of this.children) {
      const ct = c.textContent;
      if (ct) parts.push(ct);
    }
    return parts.join('\n');
  }
  get innerText() { return this.textContent; }
  getAttribute(name) {
    if (name === 'class') return this.className;
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? String(this.attrs[name]) : null;
  }
  setAttribute(name, val) { this.attrs[name] = String(val); }
  removeAttribute(name) { delete this.attrs[name]; }
  getBoundingClientRect() { return this.rect; }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentElement;
    }
    return false;
  }
  _root() {
    let cur = this;
    while (cur.parentElement) cur = cur.parentElement;
    return cur;
  }
  compareDocumentPosition(other) {
    if (!other || this === other) return 0;
    if (this.contains(other)) return 16 | 4; // CONTAINED_BY | FOLLOWING
    if (other.contains(this)) return 8 | 2;  // CONTAINS | PRECEDING
    const root = this._root();
    if (other._root() !== root) return 1; // DISCONNECTED
    const order = [];
    const walk = (n) => {
      order.push(n);
      for (const c of n.children) walk(c);
    };
    walk(root);
    const ia = order.indexOf(this);
    const ib = order.indexOf(other);
    if (ia === -1 || ib === -1) return 1;
    return ib > ia ? 4 : 2;
  }
  _matchesSingle(sel) {
    sel = sel.trim();
    if (!sel) return false;
    if (sel === '*') return true;
    let rest = sel;
    const tagM = rest.match(/^[a-zA-Z0-9-]+/);
    if (tagM) {
      if (this.tagName !== tagM[0].toUpperCase()) return false;
      rest = rest.slice(tagM[0].length);
    }
    const clsMatches = [...rest.matchAll(/\.([a-zA-Z0-9_-]+)/g)];
    const classes = this.className.split(/\s+/).filter(Boolean);
    for (const m of clsMatches) {
      if (!classes.includes(m[1])) return false;
    }
    rest = rest.replace(/\.[a-zA-Z0-9_-]+/g, '');
    const attrMatches = [...rest.matchAll(/\[([a-zA-Z0-9_-]+)(?:([*^]?=)"([^"]*)")?\]/g)];
    for (const m of attrMatches) {
      const k = m[1], op = m[2], v = m[3];
      const actual = this.getAttribute(k);
      if (!op) {
        if (actual === null) return false;
      } else if (op === '=') {
        if (actual !== v) return false;
      } else if (op === '*=') {
        if (actual === null || !actual.includes(v)) return false;
      } else if (op === '^=') {
        if (actual === null || !actual.startsWith(v)) return false;
      }
    }
    return true;
  }
  matches(selectorList) {
    return String(selectorList).split(',').some(s => this._matchesSingle(s));
  }
  closest(selectorList) {
    let cur = this;
    while (cur) {
      if (cur.matches(selectorList)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelectorAll(selectorList) {
    const out = [];
    const visit = (node) => {
      for (const c of node.children) {
        if (c.matches(selectorList)) out.push(c);
        visit(c);
      }
    };
    visit(this);
    return out;
  }
  querySelector(selectorList) {
    const all = this.querySelectorAll(selectorList);
    return all.length ? all[0] : null;
  }
}

const docEl = new El({ tag: 'html', children: [ { tag: 'body', children: payload.bodyChildren || [] } ] });
const bodyEl = docEl.children[0];
global.document = {
  documentElement: docEl,
  body: bodyEl,
  querySelectorAll: (s) => bodyEl.querySelectorAll(s),
  querySelector: (s) => bodyEl.querySelector(s),
};
global.window = {
  getComputedStyle: (el) => (el && el.style) ? el.style : { display: 'block', visibility: 'visible', opacity: '1' },
};

const result = eval(payload.expr);
process.stdout.write(JSON.stringify({ result }));
"""
        proc = subprocess.run(
            [node_bin, "-e", harness],
            input=json.dumps({"bodyChildren": dom_spec["bodyChildren"], "expr": js_expr}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node eval failed: {proc.stderr}\n{proc.stdout}")
        out = json.loads(proc.stdout)["result"]
        return json.loads(out) if isinstance(out, str) else out

    # --- Fix 1: UPLOAD_READY_DOM_EXPR ignores 0x0 / sidebar spinner and detects real upload progress ---
    def test_hotfix1_upload_ready_dom_expr_via_node(self) -> None:
        mounted_uploader = {
            "tag": "uploader",
            "children": [
                {"tag": "uploader-file-preview", "text": "spec.pdf"},
                {
                    "tag": "input",
                    "className": "hidden-file-input",
                    "attrs": {"type": "file", "accept": ".pdf,.txt"},
                    "files": [{"name": "spec.pdf"}],
                },
            ],
        }

        # Case A (production 100% repro): 0x0 sidebar MAT-PROGRESS-SPINNER + 1 mounted attachment -> ready=True!
        dom_sidebar_hidden = {
            "bodyChildren": [
                {
                    "tag": "bard-sidenav",
                    "className": "sidenav-container",
                    "children": [
                        {
                            "tag": "mat-progress-spinner",
                            "attrs": {
                                "role": "progressbar",
                                "aria-label": "正在加载 Gem 和近期对话",
                            },
                            "rect": {"width": 0, "height": 0},
                        }
                    ],
                },
                mounted_uploader,
            ]
        }
        res_a = self._eval_dom_in_node(dom_sidebar_hidden, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertFalse(res_a["busy"], msg=f"0x0 sidebar spinner must not set busy: {res_a}")
        self.assertEqual(res_a["mounted_count"], 1)
        self.assertTrue(res_a["ready"], msg=f"Mounted attachment should be ready: {res_a}")

        # Case B: Even an expanded/visible 24x24 sidebar spinner must be excluded!
        dom_sidebar_visible = {
            "bodyChildren": [
                {
                    "tag": "bard-sidenav",
                    "className": "side-navigation",
                    "children": [
                        {
                            "tag": "mat-progress-spinner",
                            "attrs": {
                                "role": "progressbar",
                                "aria-label": "正在加载 Gem 和近期对话",
                            },
                            "rect": {"width": 24, "height": 24},
                        }
                    ],
                },
                mounted_uploader,
            ]
        }
        res_b = self._eval_dom_in_node(dom_sidebar_visible, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertFalse(res_b["busy"], msg=f"Visible sidebar spinner must be excluded: {res_b}")
        self.assertTrue(res_b["ready"])

        # Case C: Invisible (opacity: 0 / display: none) spinner inside uploader -> busy=False, ready=True
        dom_hidden_in_uploader = {
            "bodyChildren": [
                {
                    "tag": "uploader",
                    "children": [
                        {
                            "tag": "mat-progress-spinner",
                            "attrs": {"role": "progressbar"},
                            "rect": {"width": 24, "height": 24},
                            "style": {"display": "block", "visibility": "visible", "opacity": "0"},
                        },
                        {"tag": "uploader-file-preview", "text": "spec.pdf"},
                    ],
                }
            ]
        }
        res_c = self._eval_dom_in_node(dom_hidden_in_uploader, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertFalse(res_c["busy"])
        self.assertTrue(res_c["ready"])

        # Case D: Visible 24x24 progress bar inside upload area wrapped by Angular Material bard-sidenav-container/content -> busy=True!
        dom_active_upload = {
            "bodyChildren": [
                {
                    "tag": "bard-sidenav-container",
                    "className": "bard-sidenav-container mat-drawer-container",
                    "children": [
                        {
                            "tag": "bard-sidenav",
                            "className": "sidenav",
                            "children": [
                                {
                                    "tag": "mat-progress-spinner",
                                    "attrs": {"role": "progressbar", "aria-label": "正在加载 Gem 和近期对话"},
                                    "rect": {"width": 0, "height": 0},
                                }
                            ],
                        },
                        {
                            "tag": "bard-sidenav-content",
                            "className": "mat-sidenav-content",
                            "children": [
                                {
                                    "tag": "div",
                                    "className": "input-area-container",
                                    "children": [
                                        {
                                            "tag": "uploader",
                                            "children": [
                                                {
                                                    "tag": "mat-progress-spinner",
                                                    "attrs": {"role": "progressbar"},
                                                    "rect": {"width": 24, "height": 24},
                                                },
                                                {"tag": "uploader-file-preview", "text": "spec.pdf"},
                                            ],
                                        }
                                    ],
                                }
                            ],
                        },
                    ],
                }
            ]
        }
        res_d = self._eval_dom_in_node(dom_active_upload, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertTrue(res_d["busy"], msg=f"Visible uploader 24x24 spinner inside sidenav-content must set busy: {res_d}")
        self.assertFalse(res_d["ready"])

        # Case E: Visible 24x24 progress bar outside uploadCtxSel with explicit upload semantics -> busy=True
        dom_semantic_upload = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "overlay-portal",
                    "children": [
                        {
                            "tag": "mat-progress-bar",
                            "attrs": {"role": "progressbar", "aria-label": "正在上传附件"},
                            "rect": {"width": 120, "height": 4},
                        }
                    ],
                },
                mounted_uploader,
            ]
        }
        res_e = self._eval_dom_in_node(dom_semantic_upload, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertTrue(res_e["busy"])
        self.assertFalse(res_e["ready"])

        # Case F: Unrelated visible 24x24 spinner outside upload area with no upload semantics -> busy=False
        dom_unrelated_spinner = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "other-widget",
                    "children": [
                        {
                            "tag": "mat-progress-spinner",
                            "attrs": {"role": "progressbar", "aria-label": "Loading suggestions"},
                            "rect": {"width": 24, "height": 24},
                        }
                    ],
                },
                mounted_uploader,
            ]
        }
        res_f = self._eval_dom_in_node(dom_unrelated_spinner, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertFalse(res_f["busy"])
        self.assertTrue(res_f["ready"])

    # --- Fix 2: BridgeHTTPServer request_queue_size >= 128 ---
    def test_hotfix2_bridge_http_server_request_queue_size_at_least_128(self) -> None:
        self.assertGreaterEqual(bridge_server.BridgeHTTPServer.request_queue_size, 128)
        self.assertTrue(bridge_server.BridgeHTTPServer.allow_reuse_address)
        self.assertTrue(bridge_server.BridgeHTTPServer.daemon_threads)
        svc = bridge_server.BridgeService(self.state_dir, secret_path=VALID_TEST_SECRET)
        srv = bridge_server.BridgeHTTPServer(("127.0.0.1", 0), svc)
        try:
            self.assertGreaterEqual(srv.request_queue_size, 128)
        finally:
            srv.server_close()
            svc.shutdown()

    # --- Fix 3: rescue_jobs yields on busy BrowserUILock, caps max_jobs oldest-first, keeper & wait yield ---
    def test_hotfix3_rescue_lock_yield_max_jobs_cooldown_keeper_and_wait(self) -> None:
        base_now = 50000.0
        for idx, age in enumerate((180.0, 700.0, 350.0, 950.0, 260.0), start=1):
            self._seed_idle_job(f"hf3_j{idx}", idle_age=age, base_now=base_now, account=(1 if idx % 2 else 2))

        # 3a: BrowserUILock held by real dispatch -> skip_on_lock_busy=True yields in <0.5s & aborts rest!
        def forbid_orca(args: list[str], **_kw) -> dict:
            raise AssertionError(f"Must NOT invoke orca when yielding on busy UI lock: {args}")

        yield_holder: dict[str, Any] = {}
        with web_worker.BrowserUILock(self.state_dir, timeout_sec=1.0):
            t0 = time.monotonic()

            def _call_rescue() -> None:
                yield_holder["res"] = web_worker.rescue_jobs(
                    self.cfg,
                    idle_sec=120.0,
                    lock_timeout_sec=0.1,
                    skip_on_lock_busy=True,
                    runner=forbid_orca,
                    sleep_fn=lambda _s: None,
                    now_fn=lambda: base_now,
                )

            th = threading.Thread(target=_call_rescue)
            th.start()
            th.join(timeout=2.0)
            elapsed = time.monotonic() - t0

        self.assertLess(elapsed, 0.5, msg=f"Yielding rescue took too long: {elapsed:.3f}s")
        yres = yield_holder["res"]
        self.assertTrue(yres["ok"])
        self.assertEqual(yres["skipped_ui_busy"], 1)
        self.assertEqual(len(yres["actions"]), 1)
        self.assertEqual(yres["actions"][0]["action"], "skipped_ui_busy")
        self.assertEqual(yres["actions"][0]["status"], "running")
        self.assertEqual(yres["actions"][0]["job_id"], "hf3_j4")  # oldest idle (950s) tried first, then aborted!

        # 3b: max_jobs=2 inspects strictly the 2 oldest idle jobs out of 5 (hf3_j4=950s, hf3_j2=700s)!
        inspected_urls: list[str] = []

        def track_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                url = args[args.index("--url") + 1]
                inspected_urls.append(url)
                return {"ok": True, "result": {"browserPageId": f"p_{len(inspected_urls)}"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'button "停止回答" [ref=e70]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": inspected_urls[-1]}}
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                    }
                return {
                    "ok": True,
                    "result": {
                        "result": json.dumps(
                            {"page_text": "正在思考...", "platform_err_text": "", "dom_generating": True}
                        )
                    },
                }
            return {"ok": True, "result": {}}

        mres = web_worker.rescue_jobs(
            self.cfg,
            idle_sec=120.0,
            max_jobs=2,
            runner=track_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual([a["job_id"] for a in mres["actions"]], ["hf3_j4", "hf3_j2"])
        self.assertEqual(len(inspected_urls), 2)

        # 3c: find_rescue_candidates cooldown = min(120.0, max(15.0, idle_sec * 0.6))
        self._seed_idle_job("hf3_cool", idle_age=300.0, base_now=base_now, last_check_age=50.0)
        cands_50 = web_worker.find_rescue_candidates(
            self.state_dir, job_ids=["hf3_cool"], idle_sec=180.0, respect_cooldown=True, now_fn=lambda: base_now
        )
        self.assertEqual(cands_50, [])  # 50s < 108s cooldown
        cands_109 = web_worker.find_rescue_candidates(
            self.state_dir,
            job_ids=["hf3_cool"],
            idle_sec=180.0,
            respect_cooldown=True,
            now_fn=lambda: base_now + 59.0,
        )
        self.assertEqual([c["job_id"] for c in cands_109], ["hf3_cool"])  # 109s >= 108s

        # 3d: service_keeper defaults & background patrol passes yielding kwargs and increments scans/skipped_ui_busy
        self.assertEqual(service_keeper.DEFAULT_RESCUE_IDLE_SEC, 180.0)
        self.assertEqual(service_keeper.DEFAULT_RESCUE_INTERVAL_SEC, 60.0)
        self.assertEqual(service_keeper.DEFAULT_RESCUE_MAX_JOBS, 2)
        self.assertEqual(service_keeper.DEFAULT_RESCUE_LOCK_TIMEOUT_SEC, 2.0)

        # Ensure an idle job exists relative to wall-clock time.time() for keeper patrol
        wall_now = time.time()
        self._seed_idle_job("hf3_keeper_job", idle_age=400.0, base_now=wall_now)
        captured_kw: list[dict[str, Any]] = []
        patrol_evt = threading.Event()

        def spy_keeper_rescue(_cfg: dict, **kw: Any) -> dict:
            captured_kw.append(dict(kw))
            patrol_evt.set()
            return {
                "ok": True,
                "approved": 0,
                "nudged": 0,
                "reaped": 0,
                "skipped_ui_busy": 1,
                "actions": [{"job_id": "hf3_keeper_job", "action": "skipped_ui_busy", "status": "running"}],
            }

        class DummyProc:
            pid = 98881
            returncode = None
            def poll(self): return self.returncode
            def terminate(self): self.returncode = 0
            def wait(self, timeout=None): return 0

        with patch.object(
            bridge_server, "terminate_process_tree", side_effect=lambda p, **_kw: (p.terminate() or True, None)
        ):
            rc = service_keeper.run_keeper(
                {**self.cfg, "remote_ssh_host": ""},
                no_tunnel=True,
                enable_rescue=True,
                rescue_interval_sec=0.05,
                rescue_idle_sec=180.0,
                status_interval_sec=0.5,
                poll_interval_sec=0.05,
                max_loops=6,
                rescue_fn=spy_keeper_rescue,
                popen_fn=lambda _c: DummyProc(),
                healthz_fn=lambda _h, _p: True,
                sleep_fn=lambda s: time.sleep(min(s, 0.05)),
            )
        self.assertEqual(rc, 0)
        self.assertTrue(patrol_evt.is_set())
        self.assertEqual(captured_kw[0]["max_jobs"], 2)
        self.assertEqual(captured_kw[0]["lock_timeout_sec"], 2.0)
        self.assertTrue(captured_kw[0]["skip_on_lock_busy"])
        self.assertEqual(captured_kw[0]["render_timeout_sec"], 8.0)
        k_st = json.loads((self.state_dir / "keeper-status.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(k_st["rescue"]["scans"], 1)
        self.assertGreaterEqual(k_st["rescue"]["skipped_ui_busy"], 1)
        self.assertIsNone(k_st["rescue"]["last_error"])

        # Live keeper patrol with real web_worker.rescue_jobs while BrowserUILock is held -> yields cleanly & scans advance!
        with web_worker.BrowserUILock(self.state_dir, timeout_sec=1.0), patch.object(
            bridge_server, "terminate_process_tree", side_effect=lambda p, **_kw: (p.terminate() or True, None)
        ):
            rc_live = service_keeper.run_keeper(
                {**self.cfg, "remote_ssh_host": ""},
                no_tunnel=True,
                enable_rescue=True,
                rescue_interval_sec=0.05,
                rescue_idle_sec=180.0,
                rescue_lock_timeout_sec=0.08,
                status_interval_sec=0.5,
                poll_interval_sec=0.05,
                max_loops=6,
                popen_fn=lambda _c: DummyProc(),
                healthz_fn=lambda _h, _p: True,
                sleep_fn=lambda s: time.sleep(min(s, 0.05)),
            )
        self.assertEqual(rc_live, 0)
        k_live = json.loads((self.state_dir / "keeper-status.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(k_live["rescue"]["scans"], 1)
        self.assertGreaterEqual(k_live["rescue"]["skipped_ui_busy"], 1)
        self.assertIsNone(k_live["rescue"]["last_error"])

        # 3e: wait_for_jobs passes yielding kwargs to **kw spy AND stays compatible with narrow-signature stubs!
        j_w1 = self._seed_idle_job("hf3_wait_spy", idle_age=150.0, base_now=base_now)
        wait_spy_kw: list[dict[str, Any]] = []

        def spy_wait_rescue(_cfg: dict, **kw: Any) -> dict:
            wait_spy_kw.append(dict(kw))
            Path(j_w1["done_file"]).write_text(
                json.dumps({"job_id": "hf3_wait_spy", "attempt": 1, "status": "done"}), encoding="utf-8"
            )
            return {"ok": True}

        w_clk = {"t": base_now}
        w_res = web_worker.wait_for_jobs(
            ["hf3_wait_spy"],
            self.cfg,
            timeout_sec=30,
            poll_sec=1,
            auto_rescue=True,
            rescue_fn=spy_wait_rescue,
            now_fn=lambda: w_clk["t"],
            sleep_fn=lambda s: w_clk.__setitem__("t", w_clk["t"] + s),
        )
        self.assertTrue(w_res["ok"])
        self.assertEqual(len(wait_spy_kw), 1)
        self.assertEqual(wait_spy_kw[0]["max_jobs"], 2)
        self.assertEqual(wait_spy_kw[0]["lock_timeout_sec"], 3.0)
        self.assertTrue(wait_spy_kw[0]["skip_on_lock_busy"])

        j_w2 = self._seed_idle_job("hf3_wait_narrow", idle_age=150.0, base_now=base_now)
        narrow_seen: list[list[str]] = []

        def narrow_stub(_cfg: dict, *, job_ids: list[str] | None = None) -> dict:
            narrow_seen.append(list(job_ids or []))
            Path(j_w2["done_file"]).write_text(
                json.dumps({"job_id": "hf3_wait_narrow", "attempt": 1, "status": "done"}), encoding="utf-8"
            )
            return {"ok": True}

        w_clk2 = {"t": base_now}
        w_res2 = web_worker.wait_for_jobs(
            ["hf3_wait_narrow"],
            self.cfg,
            timeout_sec=30,
            poll_sec=1,
            auto_rescue=True,
            rescue_fn=narrow_stub,
            now_fn=lambda: w_clk2["t"],
            sleep_fn=lambda s: w_clk2.__setitem__("t", w_clk2["t"] + s),
        )
        self.assertTrue(w_res2["ok"])
        self.assertEqual(narrow_seen, [["hf3_wait_narrow"]])

    # --- Fix 4: RESCUE_POLL_STATE_DOM_EXPR single-eval consolidation & 8.0s render timeout ---
    def test_hotfix4_merged_rescue_poll_state_eval_and_timeout(self) -> None:
        self.assertEqual(web_worker.DEFAULT_RESCUE_RENDER_TIMEOUT_SEC, 8.0)
        self.assertTrue(web_worker.PAGE_BODY_TEXT_DOM_EXPR)
        self.assertTrue(web_worker.PLATFORM_ERROR_DOM_EXPR)
        self.assertTrue(web_worker.GENERATING_STATE_DOM_EXPR)

        # Node.js verification of RESCUE_POLL_STATE_DOM_EXPR: ignores 0x0 sidebar spinner, catches real error & thinking!
        dom_idle_with_sidebar = {
            "bodyChildren": [
                {
                    "tag": "bard-sidenav",
                    "children": [
                        {
                            "tag": "mat-progress-spinner",
                            "attrs": {"role": "progressbar", "aria-label": "正在加载 Gem 和近期对话"},
                            "rect": {"width": 0, "height": 0},
                        }
                    ],
                },
                {"tag": "div", "className": "rate-limit-banner", "text": "You reached your rate limit", "rect": {"width": 300, "height": 40}},
                {"tag": "model-response", "text": "步骤 1\n完成"},
            ]
        }
        polled_a = self._eval_dom_in_node(dom_idle_with_sidebar, web_worker.RESCUE_POLL_STATE_DOM_EXPR)
        self.assertIn("完成", polled_a["page_text"])
        self.assertIn("rate limit", polled_a["platform_err_text"])
        self.assertFalse(polled_a["dom_generating"])

        dom_thinking = {
            "bodyChildren": [
                {
                    "tag": "bard-sidenav-container",
                    "className": "bard-sidenav-container",
                    "children": [
                        {
                            "tag": "bard-sidenav-content",
                            "className": "mat-sidenav-content",
                            "children": [
                                {
                                    "tag": "div",
                                    "className": "chat-history",
                                    "children": [
                                        {"tag": "div", "className": "thinking-spinner", "rect": {"width": 20, "height": 20}},
                                        {"tag": "model-response", "text": "正在思考..."},
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        polled_b = self._eval_dom_in_node(dom_thinking, web_worker.RESCUE_POLL_STATE_DOM_EXPR)
        self.assertTrue(polled_b["dom_generating"])

        # Python eval call count check: combined JSON eliminates separate PAGE_BODY / PLATFORM_ERROR / GENERATING calls!
        base_now = 51000.0
        j_rl = self._seed_idle_job("hf4_merged_rl", idle_age=200.0, base_now=base_now)
        eval_exprs: list[str] = []

        def merged_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_hf4"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                eval_exprs.append(expr)
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_rl["chat_url"]}}
                if expr == web_worker.RESCUE_POLL_STATE_DOM_EXPR:
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "page_text": "历史对话内容",
                                    "platform_err_text": "您已达到当前模型的使用上限",
                                    "dom_generating": False,
                                }
                            )
                        },
                    }
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                    }
                if "data-message-author-role" in expr:
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"found": False, "turn_count": 0, "busy": False, "text": ""})},
                    }
                raise AssertionError(f"Legacy single-purpose eval should NOT be called when combined JSON succeeded: {expr[:80]}")
            return {"ok": True, "result": {}}

        res_m = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["hf4_merged_rl"],
            idle_sec=90.0,
            runner=merged_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_m["reaped"], 1)
        self.assertEqual(eval_exprs.count(web_worker.RESCUE_POLL_STATE_DOM_EXPR), 1)
        self.assertNotIn(web_worker.PAGE_BODY_TEXT_DOM_EXPR, eval_exprs)
        self.assertNotIn(web_worker.PLATFORM_ERROR_DOM_EXPR, eval_exprs)
        self.assertNotIn(web_worker.GENERATING_STATE_DOM_EXPR, eval_exprs)

    # --- Fix 5: _is_model_selected Chinese Gemini/4 prefix & _find_model_option variants ---
    def test_hotfix5_chinese_gemini_prefix_model_selector_and_dropdown_options(self) -> None:
        # Exact live u/2 snapshot variants
        for snap_line, want in (
            ('button "打开模式选择器，当前模式为“Gemini Neon”" [ref=e3]', "Neon"),
            ('button "打开模式选择器，当前模式为“Gemini Carbon”" [ref=e3]', "Carbon"),
            ('button "打开模式选择器，当前模式为“Gemini 4 Neon”" [ref=e3]', "Neon"),
            ('button "打开模式选择器，当前模式为“Gemini 4 Carbon”" [ref=e3]', "Carbon"),
            ('button "打开模式选择器，当前模式为“4 Neon”" [ref=e3]', "Neon"),
            ('button "打开模式选择器，当前模式为“4 Carbon”" [ref=e3]', "Carbon"),
            ('button "打开模式选择器，当前模式为“Neon”" [ref=e3]', "Neon"),
            ('button "打开模式选择器，当前模式为“Carbon”" [ref=e3]', "Carbon"),
            ('button "打开模式选择器，当前模式为"Gemini Neon"" [ref=e3]', "Neon"),
            ('button "打开模式选择器，当前模式为「Gemini Carbon」" [ref=e3]', "Carbon"),
            ("button '打开模式选择器，当前模式为「Gemini Carbon」' [ref=e3]", "Carbon"),
            ('button "Open mode selector, current mode is Gemini Neon" [ref=e77]', "Neon"),
            ('button "Open mode selector, current mode is Gemini 4 Carbon" [ref=e77]', "Carbon"),
        ):
            self.assertTrue(
                web_worker._is_model_selected(snap_line, want),
                msg=f"Should detect {want} selected in: {snap_line}",
            )

        # Strict current-mode-only guard: never match trailing "切换为 Gemini Neon" or English "switch to Neon"!
        zh_switch = 'button "打开模式选择器，当前模式为“Gemini Carbon”，切换为 Gemini Neon" [ref=e3]'
        self.assertFalse(web_worker._is_model_selected(zh_switch, "Neon"))
        self.assertTrue(web_worker._is_model_selected(zh_switch, "Carbon"))

        en_switch = 'button "Open mode selector, current mode is Carbon, switch to Neon" [ref=e77]'
        self.assertFalse(web_worker._is_model_selected(en_switch, "Neon"))
        self.assertTrue(web_worker._is_model_selected(en_switch, "Carbon"))

        self.assertFalse(
            web_worker._is_model_selected('button "打开模式选择器，当前模式为“Gemini Carbon”" [ref=e3]', "Neon")
        )
        self.assertFalse(
            web_worker._is_model_selected('button "打开模式选择器，当前模式为“Gemini NeonPro”" [ref=e3]', "Neon")
        )

        # Dropdown menuitemradio matching for Gemini Neon / Gemini Carbon / 4 Neon / Neon / descriptions
        self.assertEqual(web_worker._find_model_option('- menuitemradio "Gemini Neon" [ref=e11]', "Neon"), "@e11")
        self.assertEqual(web_worker._find_model_option('- menuitemradio "Gemini Carbon" [ref=e12]', "Carbon"), "@e12")
        self.assertEqual(web_worker._find_model_option('- menuitemradio "4 Neon" [ref=e13]', "Neon"), "@e13")
        self.assertEqual(web_worker._find_model_option('- menuitemradio "Neon" [ref=e14]', "Neon"), "@e14")
        self.assertEqual(
            web_worker._find_model_option('- menuitemradio "Gemini Neon 快速回答日常问题" [ref=e15]', "Neon"),
            "@e15",
        )
        mixed_menu = (
            '- menuitemradio "Gemini Carbon 深度推理，区别于 Neon" [ref=e16]\n'
            '- menuitemradio "Gemini Neon 快速响应" [ref=e17]'
        )
        self.assertEqual(web_worker._find_model_option(mixed_menu, "Neon"), "@e17")
        self.assertEqual(web_worker._find_model_option(mixed_menu, "Carbon"), "@e16")

        # End-to-end _ensure_model_selected returns immediately with 0 clicks when "Gemini Neon" is already active!
        clicks: list[Any] = []

        def no_click_orca(args: list[str], **_kw) -> dict:
            clicks.append(args)
            raise AssertionError(f"Should not click selector when Gemini Neon is already selected: {args}")

        live_snap = 'button "打开模式选择器，当前模式为“Gemini Neon”" [ref=e3]'
        out_snap = web_worker._ensure_model_selected(
            no_click_orca, "p_u2", "hf5_job", live_snap, "neon", lambda _s: None
        )
        self.assertEqual(out_snap, live_snap)
        self.assertEqual(clicks, [])

    # --- Fix 6: Card B bridge tool-permission re-auth ([始终允许]/[允许一次]) with strict connector + tool guards ---
    def test_hotfix6_tool_permission_card_always_allow_and_strict_guards(self) -> None:
        # 6a. Exact live screenshot DOM inside model-response (sibling user-query mentions claim_job!) -> approves 始终允许!
        dom_live_card_b = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "conversation-container",
                    "children": [
                        {
                            "tag": "user-query",
                            "text": '请调用 @Orca Local Worktree Bridge 的 claim_job(job_id="hf6_ok", attempt=1)',
                        },
                        {
                            "tag": "model-response",
                            "children": [
                                {
                                    "tag": "div",
                                    "className": "permission-card",
                                    "children": [
                                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                                        {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？ ∨"},
                                        {"tag": "div", "text": "选择允许 Gemini 在此应用上执行操作，无需再询问。查看权限"},
                                        {
                                            "tag": "div",
                                            "children": [
                                                {"tag": "button", "text": "不允许"},
                                                {"tag": "button", "text": "允许一次"},
                                                {"tag": "button", "text": "始终允许"},
                                            ],
                                        },
                                    ],
                                }
                            ],
                        },
                    ],
                }
            ]
        }
        res_pos = self._eval_dom_in_node(dom_live_card_b, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_pos["card_found"], msg=f"Live Card B must be detected: {res_pos}")
        self.assertEqual(res_pos["card_kind"], "tool_permission")
        self.assertEqual(res_pos["button_label"], "始终允许")
        self.assertEqual(res_pos["tool"], "run_command")
        self.assertFalse(res_pos["ambiguous"])
        self.assertEqual(res_pos["button_count"], 1)
        self.assertIn("data-gww-approve-target", res_pos["button_selector"])

        # Nested plain-div layout (header sibling above body, no explicitCardSel class) + Allow once fallback + EN Always allow
        dom_plain_nested = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {
                            "tag": "div",
                            "children": [
                                {"tag": "div", "text": "要允许 Gemini 使用“read files”吗？"},
                                {
                                    "tag": "div",
                                    "children": [
                                        {"tag": "button", "text": "不允许"},
                                        {"tag": "button", "text": "允许一次"},
                                    ],
                                },
                            ],
                        },
                    ],
                }
            ]
        }
        res_once = self._eval_dom_in_node(dom_plain_nested, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_once["card_found"], msg=res_once)
        self.assertEqual(res_once["card_kind"], "tool_permission")
        self.assertEqual(res_once["button_label"], "允许一次")
        self.assertEqual(res_once["tool"], "read_files")

        dom_en = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "confirmation-card",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {"tag": "div", "text": 'Allow Gemini to use "edit file"?'},
                        {"tag": "div", "text": "Choose to allow Gemini to perform actions in this app without asking again."},
                        {"tag": "button", "text": "Deny"},
                        {"tag": "button", "text": "Allow once"},
                        {"tag": "button", "text": "Always allow"},
                    ],
                }
            ]
        }
        res_en = self._eval_dom_in_node(dom_en, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_en["card_found"], msg=res_en)
        self.assertEqual(res_en["card_kind"], "tool_permission")
        self.assertEqual(res_en["button_label"], "Always allow")
        self.assertEqual(res_en["tool"], "edit_file")

        # 6b. Negative 1: Foreign connector (GitHub / Gmail) even next to a sibling turn mentioning our bridge -> BLOCKED!
        for foreign_app in ("GitHub", "Gmail"):
            dom_foreign = {
                "bodyChildren": [
                    {
                        "tag": "div",
                        "children": [
                            {"tag": "div", "text": "请调用 @Orca Local Worktree Bridge 的 claim_job"},
                            {
                                "tag": "div",
                                "children": [
                                    {"tag": "div", "text": foreign_app},
                                    {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？"},
                                    {
                                        "tag": "div",
                                        "children": [
                                            {"tag": "button", "text": "不允许"},
                                            {"tag": "button", "text": "允许一次"},
                                            {"tag": "button", "text": "始终允许"},
                                        ],
                                    },
                                ],
                            },
                        ],
                    }
                ]
            }
            res_f = self._eval_dom_in_node(dom_foreign, web_worker.APPROVAL_CARD_DOM_EXPR)
            self.assertFalse(res_f["card_found"], msg=f"{foreign_app} must be rejected: {res_f}")
            self.assertEqual(res_f.get("reject_reason"), "connector_mismatch", msg=res_f)

            ok_py, rsn_py, tool_py = web_worker.verify_tool_permission_dialog(
                f"{foreign_app}\n要允许 Gemini 使用“run command”吗？\n选择允许 Gemini 在此应用上执行操作"
            )
            self.assertFalse(ok_py, msg=foreign_app)
            self.assertEqual(rsn_py, "connector_mismatch")
            self.assertIsNone(tool_py)

        # 6c. Negative 2: Non-whitelisted tool (delete_database) or multiple tools -> BLOCKED in BOTH JS & Python!
        dom_bad_tool = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "permission-card",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {"tag": "div", "text": "要允许 Gemini 使用“delete_database”吗？"},
                        {"tag": "button", "text": "不允许"},
                        {"tag": "button", "text": "始终允许"},
                    ],
                }
            ]
        }
        res_bt = self._eval_dom_in_node(dom_bad_tool, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_bt["card_found"], msg=res_bt)
        self.assertTrue(str(res_bt.get("reject_reason", "")).startswith("tool_not_whitelisted"), msg=res_bt)

        ok_bt, rsn_bt, _ = web_worker.verify_tool_permission_dialog(
            "Orca Local Worktree Bridge\n要允许 Gemini 使用“delete_database”吗？\n(run command)"
        )
        self.assertFalse(ok_bt)
        self.assertTrue(rsn_bt.startswith("tool_not_whitelisted"), msg=rsn_bt)

        dom_two_tools = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "permission-card",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {"tag": "div", "text": "要允许 Gemini 使用“run command”和“write file”吗？"},
                        {"tag": "button", "text": "不允许"},
                        {"tag": "button", "text": "始终允许"},
                    ],
                }
            ]
        }
        res_tt = self._eval_dom_in_node(dom_two_tools, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_tt["card_found"], msg=res_tt)
        self.assertEqual(res_tt.get("reject_reason"), "invalid_tool_question_format", msg=res_tt)

        ok_tt, rsn_tt, _ = web_worker.verify_tool_permission_dialog(
            "Orca Local Worktree Bridge\n要允许 Gemini 使用“run command”和“write file”吗？"
        )
        self.assertFalse(ok_tt)
        self.assertEqual(rsn_tt, "invalid_tool_question_format", msg=rsn_tt)

        # 6d. Negative 3: Mixed Card A + Card B OR split [允许一次]/[始终允许] across two cards -> ambiguous!
        dom_mixed_ab = {
            "bodyChildren": [
                {"tag": "div", "className": "permission-card", "children": [{"tag": "button", "text": "允许"}]},
                {"tag": "div", "className": "permission-card", "children": [{"tag": "button", "text": "始终允许"}]},
            ]
        }
        res_mix = self._eval_dom_in_node(dom_mixed_ab, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_mix["ambiguous"], msg=res_mix)
        self.assertFalse(res_mix["card_found"])

        dom_split_b = {
            "bodyChildren": [
                {"tag": "div", "className": "permission-card", "children": [{"tag": "button", "text": "允许一次"}]},
                {
                    "tag": "div",
                    "className": "permission-card",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？"},
                        {"tag": "button", "text": "始终允许"},
                    ],
                },
            ]
        }
        res_split = self._eval_dom_in_node(dom_split_b, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_split["ambiguous"], msg=res_split)
        self.assertFalse(res_split["card_found"])

        # 6e. End-to-end rescue_jobs: positive Card B clicks 始终允许 & logs auto_approved_tool_permission:run_command;
        #     negative Card B (GitHub / delete_database / two tools) returns approval_blocked with 0 clicks!
        base_now = 52000.0
        j_ok = self._seed_idle_job("hf6_ok", idle_age=200.0, base_now=base_now)
        ok_clicks: list[str] = []

        def ok_card_b_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_hf6_ok"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                if ok_clicks:
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                return {
                    "ok": True,
                    "text": (
                        '- button "不允许" [ref=e60]\n'
                        '- button "允许一次" [ref=e61]\n'
                        '- button "始终允许" [ref=e62]'
                    ),
                }
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_ok["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    if ok_clicks:
                        return {
                            "ok": True,
                            "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})},
                        }
                    return {"ok": True, "result": {"result": json.dumps(res_pos)}}
                return {
                    "ok": True,
                    "result": {
                        "result": json.dumps(
                            {"page_text": res_pos["card_text"], "platform_err_text": "", "dom_generating": False}
                        )
                    },
                }
            if args[0] == "click":
                ok_clicks.append(args[args.index("--selector") + 1])
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        r_ok = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["hf6_ok"],
            idle_sec=90.0,
            runner=ok_card_b_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(r_ok["approved"], 1, msg=r_ok)
        self.assertEqual(r_ok["actions"][0]["card_kind"], "tool_permission")
        self.assertEqual(r_ok["actions"][0]["tool"], "run_command")
        self.assertTrue(r_ok["actions"][0]["dialog_cleared"])
        self.assertEqual(ok_clicks, [res_pos["button_selector"]])
        rec_ok = web_worker.load_job_record(self.state_dir, "hf6_ok")
        self.assertEqual(rec_ok["last_rescue_reason"], "auto_approved_tool_permission:run_command")
        self.assertEqual(rec_ok["auto_approvals"], 1)

        # End-to-end negative cases (both JS-rejected AND even if a stub forged card_found=True -> Python blocks too!)
        for neg_jid, dom_resp, exp_reason_prefix in (
            (
                "hf6_neg_gh_js",
                {"button_count": 1, "ambiguous": False, "card_found": False, "card_kind": "tool_permission", "reject_reason": "connector_mismatch"},
                "connector_mismatch",
            ),
            (
                "hf6_neg_gmail_py",
                {
                    "button_count": 1,
                    "ambiguous": False,
                    "card_found": True,
                    "card_kind": "tool_permission",
                    "card_text": "Gmail\n要允许 Gemini 使用“run command”吗？\n选择允许 Gemini 在此应用上执行操作",
                    "button_selector": '[data-gww-approve-target="forged"]',
                },
                "connector_mismatch",
            ),
            (
                "hf6_neg_badtool_py",
                {
                    "button_count": 1,
                    "ambiguous": False,
                    "card_found": True,
                    "card_kind": "tool_permission",
                    "card_text": "Orca Local Worktree Bridge\n要允许 Gemini 使用“delete_database”吗？",
                    "button_selector": '[data-gww-approve-target="forged2"]',
                },
                "tool_not_whitelisted",
            ),
            (
                "hf6_neg_twotools_py",
                {
                    "button_count": 1,
                    "ambiguous": False,
                    "card_found": True,
                    "card_kind": "tool_permission",
                    "card_text": "Orca Local Worktree Bridge\n要允许 Gemini 使用“run command”吗？\n顺便说明：也涉及 write file",
                    "button_selector": '[data-gww-approve-target="forged3"]',
                },
                "multiple_tools_in_card",
            ),
        ):
            j_neg = self._seed_idle_job(neg_jid, idle_age=200.0, base_now=base_now)
            neg_clicks: list[Any] = []

            def neg_card_b_orca(
                args: list[str],
                _url: str = j_neg["chat_url"],
                _resp: dict = dom_resp,
                _cl: list = neg_clicks,
                **_kw,
            ) -> dict:
                if args[0] == "tab" and args[1] == "create":
                    return {"ok": True, "result": {"browserPageId": f"p_{neg_jid}"}}
                if args[0] == "tab" and args[1] == "close":
                    return {"ok": True, "result": {}}
                if args[0] == "snapshot":
                    return {
                        "ok": True,
                        "text": '- button "不允许" [ref=e60]\n- button "允许一次" [ref=e61]\n- button "始终允许" [ref=e62]',
                    }
                if args[0] == "eval":
                    expr = args[args.index("--expression") + 1]
                    if expr == "location.href":
                        return {"ok": True, "result": {"result": _url}}
                    if "data-gww-approve-target" in expr:
                        return {"ok": True, "result": {"result": json.dumps(_resp)}}
                    return {
                        "ok": True,
                        "result": {"result": json.dumps({"page_text": "", "platform_err_text": "", "dom_generating": False})},
                    }
                if args[0] == "click":
                    _cl.append(args)
                return {"ok": True, "result": {}}

            r_neg = web_worker.rescue_jobs(
                self.cfg,
                job_ids=[neg_jid],
                idle_sec=90.0,
                runner=neg_card_b_orca,
                sleep_fn=lambda _s: None,
                now_fn=lambda: base_now,
            )
            self.assertEqual(r_neg["approved"], 0, msg=f"{neg_jid}: {r_neg}")
            self.assertEqual(r_neg["blocked"], 1, msg=f"{neg_jid}: {r_neg}")
            self.assertEqual(r_neg["actions"][0]["action"], "approval_blocked", msg=neg_jid)
            self.assertTrue(
                str(r_neg["actions"][0]["reason"]).startswith(exp_reason_prefix),
                msg=f"{neg_jid}: expected {exp_reason_prefix}, got {r_neg['actions'][0]['reason']}",
            )
            self.assertEqual(neg_clicks, [], msg=f"MUST NOT click for {neg_jid}")

    # --- R1 B1: Card B requires exact standalone first non-empty line connector title ---
    def test_r1_b1_card_b_exact_first_line_connector_title(self) -> None:
        base_now = 53000.0
        for case_name, first_line, extra_body in (
            ("staging_suffix", "Orca Local Worktree Bridge - Staging", ""),
            ("github_with_bridge_in_body", "GitHub", "说明：此操作关联 Orca Local Worktree Bridge 同步"),
            ("prefixed_title", "External Orca Local Worktree Bridge", ""),
        ):
            dom_bad = {
                "bodyChildren": [
                    {
                        "tag": "div",
                        "className": "permission-card",
                        "children": [
                            {"tag": "div", "text": first_line},
                            {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？ ∨"},
                            {"tag": "div", "text": extra_body or "选择允许 Gemini 在此应用上执行操作，无需再询问。"},
                            {"tag": "button", "text": "不允许"},
                            {"tag": "button", "text": "允许一次"},
                            {"tag": "button", "text": "始终允许"},
                        ],
                    }
                ]
            }
            res_js = self._eval_dom_in_node(dom_bad, web_worker.APPROVAL_CARD_DOM_EXPR)
            self.assertFalse(res_js["card_found"], msg=f"{case_name} JS must reject: {res_js}")
            self.assertEqual(res_js.get("reject_reason"), "connector_mismatch", msg=f"{case_name}: {res_js}")

            card_txt = "\n".join(
                p
                for p in (
                    first_line,
                    "要允许 Gemini 使用“run command”吗？ ∨",
                    extra_body or "选择允许 Gemini 在此应用上执行操作，无需再询问。",
                )
                if p
            )
            ok_py, rsn_py, tool_py = web_worker.verify_tool_permission_dialog(card_txt)
            self.assertFalse(ok_py, msg=f"{case_name} Python must reject")
            self.assertEqual(rsn_py, "connector_mismatch", msg=case_name)
            self.assertIsNone(tool_py)

            # End-to-end rescue_jobs blocks even if DOM stub forged card_found=True
            jid = f"r1b1_{case_name}"
            j = self._seed_idle_job(jid, idle_age=200.0, base_now=base_now)
            clicks: list[Any] = []

            def forged_orca(args: list[str], _url: str = j["chat_url"], _txt: str = card_txt, _cl: list = clicks, **_kw) -> dict:
                if args[0] == "tab" and args[1] == "create":
                    return {"ok": True, "result": {"browserPageId": f"p_{jid}"}}
                if args[0] == "tab" and args[1] == "close":
                    return {"ok": True, "result": {}}
                if args[0] == "snapshot":
                    return {"ok": True, "text": '- button "不允许" [ref=e1]\n- button "始终允许" [ref=e2]'}
                if args[0] == "eval":
                    expr = args[args.index("--expression") + 1]
                    if expr == "location.href":
                        return {"ok": True, "result": {"result": _url}}
                    if "data-gww-approve-target" in expr:
                        return {
                            "ok": True,
                            "result": {
                                "result": json.dumps(
                                    {
                                        "button_count": 1,
                                        "ambiguous": False,
                                        "card_found": True,
                                        "card_kind": "tool_permission",
                                        "card_text": _txt,
                                        "button_selector": '[data-gww-approve-target="b1"]',
                                    }
                                )
                            },
                        }
                    return {"ok": True, "result": {"result": json.dumps({"page_text": "", "platform_err_text": "", "dom_generating": False})}}
                if args[0] == "click":
                    _cl.append(args)
                return {"ok": True, "result": {}}

            out = web_worker.rescue_jobs(
                self.cfg,
                job_ids=[jid],
                idle_sec=90.0,
                runner=forged_orca,
                sleep_fn=lambda _s: None,
                now_fn=lambda: base_now,
            )
            self.assertEqual(out["approved"], 0, msg=case_name)
            self.assertEqual(out["blocked"], 1, msg=case_name)
            self.assertEqual(out["actions"][0]["reason"], "connector_mismatch", msg=case_name)
            self.assertEqual(clicks, [], msg=case_name)

        # Positive control: exact standalone first non-empty line passes
        ok_pos, rsn_pos, tool_pos = web_worker.verify_tool_permission_dialog(
            "\n  Orca Local Worktree Bridge  \n要允许 Gemini 使用“run command”吗？ ∨\n选择允许 Gemini 在此应用上执行操作"
        )
        self.assertTrue(ok_pos, msg=rsn_pos)
        self.assertEqual(tool_pos, "run_command")

    # --- R1 B2: Prevent cross-turn card splicing and stale historical turn approvals ---
    def test_r1_b2_card_b_cross_turn_splice_and_stale_turn_guard(self) -> None:
        # Counterexample 2A: outer div contains historical <model-response> with bridge name + untitled <article> with question & 3 buttons
        dom_2a = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "children": [
                        {"tag": "model-response", "text": "Orca Local Worktree Bridge"},
                        {
                            "tag": "article",
                            "children": [
                                {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？"},
                                {
                                    "tag": "div",
                                    "children": [
                                        {"tag": "button", "text": "不允许"},
                                        {"tag": "button", "text": "允许一次"},
                                        {"tag": "button", "text": "始终允许"},
                                    ],
                                },
                            ],
                        },
                    ],
                }
            ]
        }
        res_2a = self._eval_dom_in_node(dom_2a, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_2a["card_found"], msg=f"Counterexample 2A must be rejected: {res_2a}")

        # Counterexample 2B: outer div contains <model-response> mentioning bridge + <article> with GitHub & question + sibling <div> with 3 buttons
        dom_2b = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "children": [
                        {"tag": "model-response", "text": "刚才调用了 Orca Local Worktree Bridge"},
                        {
                            "tag": "article",
                            "children": [
                                {"tag": "div", "text": "GitHub"},
                                {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？"},
                            ],
                        },
                        {
                            "tag": "div",
                            "children": [
                                {"tag": "button", "text": "不允许"},
                                {"tag": "button", "text": "允许一次"},
                                {"tag": "button", "text": "始终允许"},
                            ],
                        },
                    ],
                }
            ]
        }
        res_2b = self._eval_dom_in_node(dom_2b, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_2b["card_found"], msg=f"Counterexample 2B must be rejected: {res_2b}")

        # Counterexample 2B-bis: explicit card wrapper around <article> + sibling buttons must also be rejected
        dom_2b_explicit = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "permission-card",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {"tag": "article", "text": "要允许 Gemini 使用“run command”吗？"},
                        {"tag": "button", "text": "不允许"},
                        {"tag": "button", "text": "始终允许"},
                    ],
                }
            ]
        }
        res_2b_exp = self._eval_dom_in_node(dom_2b_explicit, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_2b_exp["card_found"], msg=f"Explicit wrapper with sibling article must be rejected: {res_2b_exp}")

        # Counterexample 2B-ter: <model-response> prose "Orca Local Worktree Bridge" above untitled child div must not be promoted as card header
        dom_2b_parent_turn = {
            "bodyChildren": [
                {
                    "tag": "model-response",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {
                            "tag": "div",
                            "children": [
                                {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？"},
                                {
                                    "tag": "div",
                                    "children": [
                                        {"tag": "button", "text": "不允许"},
                                        {"tag": "button", "text": "允许一次"},
                                        {"tag": "button", "text": "始终允许"},
                                    ],
                                },
                            ],
                        },
                    ],
                }
            ]
        }
        res_2b_pt = self._eval_dom_in_node(dom_2b_parent_turn, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_2b_pt["card_found"], msg=f"Must not steal model-response sibling as card header: {res_2b_pt}")

        # Counterexample 2C: complete valid Card B in Turn 1 followed by newer Turn 2 (<user-query> + <model-response>) -> stale_card!
        valid_card_b = {
            "tag": "div",
            "className": "permission-card",
            "children": [
                {"tag": "div", "text": "Orca Local Worktree Bridge"},
                {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？ ∨"},
                {"tag": "div", "text": "选择允许 Gemini 在此应用上执行操作，无需再询问。"},
                {"tag": "button", "text": "不允许"},
                {"tag": "button", "text": "允许一次"},
                {"tag": "button", "text": "始终允许"},
            ],
        }
        dom_2c_stale = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "conversation-container",
                    "children": [
                        {"tag": "user-query", "text": "Turn 1 prompt"},
                        {"tag": "model-response", "children": [valid_card_b]},
                        {"tag": "user-query", "text": "Turn 2 follow-up"},
                        {"tag": "model-response", "text": "Turn 2 response"},
                    ],
                }
            ]
        }
        res_2c = self._eval_dom_in_node(dom_2c_stale, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_2c["card_found"], msg=f"Stale Card B must be rejected: {res_2c}")
        self.assertTrue(res_2c.get("stale_card"), msg=res_2c)
        self.assertEqual(res_2c.get("reject_reason"), "stale_card", msg=res_2c)

        # Counterexample 2C-bis: stale Card A in Turn 1 followed by newer <user-query> -> stale_card!
        dom_2c_stale_a = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "conversation-container",
                    "children": [
                        {"tag": "user-query", "text": "Turn 1"},
                        {
                            "tag": "model-response",
                            "children": [
                                {
                                    "tag": "div",
                                    "className": "confirmation-card",
                                    "children": [
                                        {
                                            "tag": "div",
                                            "text": (
                                                "请审核你认为可能敏感的操作和信息\n"
                                                "要允许 Gemini 共享信息来完成任务吗？\n"
                                                "Orca Local Worktree Bridge\nread files\nJob id: j1\nAttempt: 1"
                                            ),
                                        },
                                        {"tag": "button", "text": "拒绝"},
                                        {"tag": "button", "text": "允许"},
                                    ],
                                }
                            ],
                        },
                        {"tag": "user-query", "text": "Turn 2 newer"},
                    ],
                }
            ]
        }
        res_2c_a = self._eval_dom_in_node(dom_2c_stale_a, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_2c_a["card_found"], msg=f"Stale Card A must be rejected: {res_2c_a}")
        self.assertTrue(res_2c_a.get("stale_card"), msg=res_2c_a)

        # Counterexample 2C-ter (R2 B2): two article[data-turn-id] turns where Card B is in the older turn -> stale_card!
        dom_2c_data_turn_stale = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "conversation-container",
                    "children": [
                        {"tag": "article", "attrs": {"data-turn-id": "turn-1"}, "children": [valid_card_b]},
                        {"tag": "article", "attrs": {"data-turn-id": "turn-2"}, "text": "Newer turn reply"},
                    ],
                }
            ]
        }
        res_2c_dt = self._eval_dom_in_node(dom_2c_data_turn_stale, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_2c_dt["card_found"], msg=f"Stale article[data-turn-id] card must be rejected: {res_2c_dt}")
        self.assertTrue(res_2c_dt.get("stale_card"), msg=res_2c_dt)
        self.assertEqual(res_2c_dt.get("reject_reason"), "stale_card", msg=res_2c_dt)

        dom_2c_data_turn_latest = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "conversation-container",
                    "children": [
                        {"tag": "article", "attrs": {"data-turn-id": "turn-1"}, "text": "Older turn"},
                        {"tag": "article", "attrs": {"data-turn-id": "turn-2"}, "children": [valid_card_b]},
                    ],
                }
            ]
        }
        res_2c_dt_ok = self._eval_dom_in_node(dom_2c_data_turn_latest, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_2c_dt_ok["card_found"], msg=f"Latest article[data-turn-id] card must pass: {res_2c_dt_ok}")

        # Positive control: valid Card B inside the LAST <model-response> (after Turn 1) -> card_found=True!
        dom_2c_latest = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "conversation-container",
                    "children": [
                        {"tag": "user-query", "text": "Turn 1"},
                        {"tag": "model-response", "text": "Turn 1 reply"},
                        {"tag": "user-query", "text": "Turn 2"},
                        {"tag": "model-response", "children": [valid_card_b]},
                    ],
                }
            ]
        }
        res_2c_ok = self._eval_dom_in_node(dom_2c_latest, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_2c_ok["card_found"], msg=f"Latest-turn Card B must pass: {res_2c_ok}")
        self.assertEqual(res_2c_ok["card_kind"], "tool_permission")
        self.assertEqual(res_2c_ok["tool"], "run_command")

        # End-to-end rescue_jobs refuses stale_card with 0 clicks
        base_now = 53100.0
        j_stale = self._seed_idle_job("r1b2_stale", idle_age=200.0, base_now=base_now)
        stale_clicks: list[Any] = []

        def stale_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_stale"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": '- button "不允许" [ref=e1]\n- button "始终允许" [ref=e2]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_stale["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    return {"ok": True, "result": {"result": json.dumps(res_2c)}}
                return {"ok": True, "result": {"result": json.dumps({"page_text": "", "platform_err_text": "", "dom_generating": False})}}
            if args[0] == "click":
                stale_clicks.append(args)
            return {"ok": True, "result": {}}

        out_stale = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r1b2_stale"],
            idle_sec=90.0,
            runner=stale_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(out_stale["approved"], 0)
        self.assertEqual(out_stale["blocked"], 1)
        self.assertEqual(out_stale["actions"][0]["reason"], "stale_card")
        self.assertEqual(stale_clicks, [])

    # --- R1 B3: Strict single-tool question template & forbid Card A -> Card B downgrade ---
    def test_r1_b3_card_b_strict_single_tool_question_and_no_card_a_downgrade(self) -> None:
        # 3a. Compound ZH & EN questions with second tool ("和" / "and") -> rejected in BOTH JS and Python
        for label, q_line in (
            ("zh_compound", "要允许 Gemini 使用“run command”和“delete_database”吗？"),
            ("en_compound", 'Allow Gemini to use "run command" and "delete_database"?'),
        ):
            dom_comp = {
                "bodyChildren": [
                    {
                        "tag": "div",
                        "className": "permission-card",
                        "children": [
                            {"tag": "div", "text": "Orca Local Worktree Bridge"},
                            {"tag": "div", "text": q_line},
                            {"tag": "button", "text": "不允许"},
                            {"tag": "button", "text": "始终允许"},
                        ],
                    }
                ]
            }
            res_js = self._eval_dom_in_node(dom_comp, web_worker.APPROVAL_CARD_DOM_EXPR)
            self.assertFalse(res_js["card_found"], msg=f"{label} JS must reject: {res_js}")
            self.assertEqual(res_js.get("reject_reason"), "invalid_tool_question_format", msg=f"{label}: {res_js}")

            ok_py, rsn_py, tool_py = web_worker.verify_tool_permission_dialog(
                f"Orca Local Worktree Bridge\n{q_line}"
            )
            self.assertFalse(ok_py, msg=label)
            self.assertEqual(rsn_py, "invalid_tool_question_format", msg=label)
            self.assertIsNone(tool_py)

        # 3b. Valid single question + extra quoted non-whitelisted tool OR extra whitelisted tool in body -> rejected!
        dom_extra_quoted = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "permission-card",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？"},
                        {"tag": "div", "text": "附带调用“delete_database”"},
                        {"tag": "button", "text": "不允许"},
                        {"tag": "button", "text": "始终允许"},
                    ],
                }
            ]
        }
        res_eq = self._eval_dom_in_node(dom_extra_quoted, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_eq["card_found"], msg=res_eq)
        self.assertTrue(str(res_eq.get("reject_reason", "")).startswith("tool_not_whitelisted"), msg=res_eq)

        ok_eq, rsn_eq, _ = web_worker.verify_tool_permission_dialog(
            "Orca Local Worktree Bridge\n要允许 Gemini 使用“run command”吗？\n附带调用“delete_database”"
        )
        self.assertFalse(ok_eq)
        self.assertTrue(rsn_eq.startswith("tool_not_whitelisted"), msg=rsn_eq)

        dom_extra_wl = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "permission-card",
                    "children": [
                        {"tag": "div", "text": "Orca Local Worktree Bridge"},
                        {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？"},
                        {"tag": "div", "text": "后续也会使用 write file"},
                        {"tag": "button", "text": "不允许"},
                        {"tag": "button", "text": "始终允许"},
                    ],
                }
            ]
        }
        res_ew = self._eval_dom_in_node(dom_extra_wl, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_ew["card_found"], msg=res_ew)
        self.assertTrue(str(res_ew.get("reject_reason", "")).startswith("multiple_tools_in_card"), msg=res_ew)

        # 3c. Card A -> Card B anti-downgrade: sensitive review wording + wrong Job id/Attempt inside a Card B -> BLOCKED!
        mixed_text = (
            "Orca Local Worktree Bridge\n"
            "要允许 Gemini 使用“run command”吗？\n"
            "请审核你认为可能敏感的操作和信息\n"
            "Job id: wrong_other_job\n"
            "Attempt: 99"
        )
        dom_downgrade = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "permission-card",
                    "children": [
                        {"tag": "div", "text": mixed_text},
                        {"tag": "button", "text": "不允许"},
                        {"tag": "button", "text": "允许一次"},
                        {"tag": "button", "text": "始终允许"},
                    ],
                }
            ]
        }
        res_dg = self._eval_dom_in_node(dom_downgrade, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertFalse(res_dg["card_found"], msg=f"Must forbid A->B downgrade in JS: {res_dg}")
        self.assertEqual(res_dg.get("reject_reason"), "card_a_markers_in_tool_permission", msg=res_dg)

        ok_dg, rsn_dg, tool_dg = web_worker.verify_tool_permission_dialog(mixed_text)
        self.assertFalse(ok_dg)
        self.assertEqual(rsn_dg, "card_a_markers_in_tool_permission")
        self.assertIsNone(tool_dg)

        # Even only Job id / Attempt field without sensitive phrase must be blocked in Card B
        ok_id, rsn_id, _ = web_worker.verify_tool_permission_dialog(
            "Orca Local Worktree Bridge\n要允许 Gemini 使用“run command”吗？\nJob id: other_job"
        )
        self.assertFalse(ok_id)
        self.assertEqual(rsn_id, "card_a_markers_in_tool_permission")

        # End-to-end rescue_jobs refuses even a forged card_found=True Card B carrying Card A markers
        base_now = 53200.0
        j_dg = self._seed_idle_job("r1b3_dg", idle_age=200.0, base_now=base_now)
        dg_clicks: list[Any] = []

        def dg_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_dg"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": '- button "不允许" [ref=e1]\n- button "始终允许" [ref=e2]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_dg["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "button_count": 1,
                                    "ambiguous": False,
                                    "card_found": True,
                                    "card_kind": "tool_permission",
                                    "card_text": mixed_text,
                                    "button_selector": '[data-gww-approve-target="dg"]',
                                }
                            )
                        },
                    }
                return {"ok": True, "result": {"result": json.dumps({"page_text": "", "platform_err_text": "", "dom_generating": False})}}
            if args[0] == "click":
                dg_clicks.append(args)
            return {"ok": True, "result": {}}

        out_dg = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r1b3_dg"],
            idle_sec=90.0,
            runner=dg_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(out_dg["approved"], 0)
        self.assertEqual(out_dg["blocked"], 1)
        self.assertEqual(out_dg["actions"][0]["reason"], "card_a_markers_in_tool_permission")
        self.assertEqual(dg_clicks, [])

    # --- R1 B4: Fair rotation prevents max_jobs starvation & errored jobs write cooldown ---
    def test_r1_b4_fair_rotation_prevents_starvation_and_error_cooldown(self) -> None:
        clk = {"t": 54000.0}
        # 4a. 5 idle jobs: first 4 are approval_blocked, 5th is valid Card B; max_jobs=2 must reach & approve #5 within 3 rounds!
        ages = (900.0, 800.0, 700.0, 600.0, 500.0)
        jobs = [self._seed_idle_job(f"r1b4_j{i}", idle_age=age, base_now=clk["t"]) for i, age in enumerate(ages, start=1)]
        url_to_jid = {j["chat_url"]: j["job_id"] for j in jobs}
        page_to_jid: dict[str, str] = {}
        approved_clicks: list[str] = []

        valid_card_text = (
            "Orca Local Worktree Bridge\n"
            "要允许 Gemini 使用“run command”吗？ ∨\n"
            "选择允许 Gemini 在此应用上执行操作，无需再询问。"
        )

        def patrol_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                url = args[args.index("--url") + 1]
                pid = f"p_{len(page_to_jid) + 1}"
                page_to_jid[pid] = url_to_jid[url]
                return {"ok": True, "result": {"browserPageId": pid}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            pid = args[args.index("--page") + 1] if "--page" in args else ""
            jid = page_to_jid.get(pid, "")
            if args[0] == "snapshot":
                if jid == "r1b4_j5" and "r1b4_j5" in approved_clicks:
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                return {"ok": True, "text": '- button "不允许" [ref=e1]\n- button "始终允许" [ref=e2]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": next(u for u, k in url_to_jid.items() if k == jid)}}
                if "data-gww-approve-target" in expr:
                    if jid == "r1b4_j5":
                        if "r1b4_j5" in approved_clicks:
                            return {"ok": True, "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})}}
                        return {
                            "ok": True,
                            "result": {
                                "result": json.dumps(
                                    {
                                        "button_count": 1,
                                        "ambiguous": False,
                                        "card_found": True,
                                        "card_kind": "tool_permission",
                                        "card_text": valid_card_text,
                                        "button_selector": '[data-gww-approve-target="j5"]',
                                    }
                                )
                            },
                        }
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "button_count": 1,
                                    "ambiguous": False,
                                    "card_found": False,
                                    "card_kind": "tool_permission",
                                    "reject_reason": "connector_mismatch",
                                }
                            )
                        },
                    }
                return {"ok": True, "result": {"result": json.dumps({"page_text": "", "platform_err_text": "", "dom_generating": False})}}
            if args[0] == "click":
                approved_clicks.append(jid)
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        # Simulate keeper's exact flow (find_rescue_candidates(..., respect_cooldown=True) -> rescue_jobs(..., max_jobs=2))
        seen_rounds: list[list[str]] = []
        j5_approved_round = None
        for rd in range(1, 5):
            cands = web_worker.find_rescue_candidates(
                self.state_dir, idle_sec=180.0, respect_cooldown=True, now_fn=lambda: clk["t"]
            )
            res = web_worker.rescue_jobs(
                self.cfg,
                job_ids=[c["job_id"] for c in cands],
                idle_sec=180.0,
                max_jobs=2,
                runner=patrol_orca,
                sleep_fn=lambda _s: None,
                now_fn=lambda: clk["t"],
            )
            seen_rounds.append([a["job_id"] for a in res["actions"]])
            if any(a["job_id"] == "r1b4_j5" and a["action"] == "approved" for a in res["actions"]):
                j5_approved_round = rd
                break
            clk["t"] += 60.0

        self.assertEqual(j5_approved_round, 3, msg=f"j5 must be reached and approved on round 3, rounds={seen_rounds}")
        self.assertEqual(seen_rounds[0], ["r1b4_j1", "r1b4_j2"])
        self.assertEqual(seen_rounds[1], ["r1b4_j3", "r1b4_j4"])
        self.assertEqual(seen_rounds[2][0], "r1b4_j5")
        self.assertEqual(approved_clicks, ["r1b4_j5"])

        # 4b. Jobs 1 & 2 throw tab-create error -> must write last_rescue_check_at & rotate to job 3 on next round!
        err_clk = {"t": 55000.0}
        err_dir = Path(self._tmp.name) / "state_b4_err"
        err_dir.mkdir(parents=True, exist_ok=True)
        err_cfg = {**self.cfg, "state_dir": str(err_dir)}
        e_jobs: list[dict[str, Any]] = []
        for idx, age in enumerate((900.0, 800.0, 700.0), start=1):
            ej = web_worker.prepare_job_record(
                {"job_id": f"r1b4_e{idx}", "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": 1},
                err_cfg,
            )
            call_ts = err_clk["t"] - age
            ej["status"] = "running"
            ej["attempt"] = 1
            ej["active_attempt"] = 1
            ej["created_at"] = call_ts - 20.0
            ej["dispatched_at"] = call_ts - 10.0
            ej["chat_url"] = f"https://gemini.google.com/u/1/app/err{idx}"
            web_worker.save_job_record(err_dir, ej)
            cp = bridge_server.call_log_path(err_dir, ej["job_id"])
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(
                json.dumps({"job_id": ej["job_id"], "attempt": 1, "tool": "read_files", "epoch": call_ts}) + "\n",
                encoding="utf-8",
            )
            e_jobs.append(ej)

        e3_clicks: list[str] = []

        def err_then_ok_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                url = args[args.index("--url") + 1]
                if url.endswith("err1") or url.endswith("err2"):
                    raise RuntimeError("orca tab create timeout")
                return {"ok": True, "result": {"browserPageId": "p_e3"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                if e3_clicks:
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                return {"ok": True, "text": '- button "不允许" [ref=e1]\n- button "始终允许" [ref=e2]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": "https://gemini.google.com/u/1/app/err3"}}
                if "data-gww-approve-target" in expr:
                    if e3_clicks:
                        return {"ok": True, "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})}}
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "button_count": 1,
                                    "ambiguous": False,
                                    "card_found": True,
                                    "card_kind": "tool_permission",
                                    "card_text": valid_card_text,
                                    "button_selector": '[data-gww-approve-target="e3"]',
                                }
                            )
                        },
                    }
                return {"ok": True, "result": {"result": json.dumps({"page_text": "", "platform_err_text": "", "dom_generating": False})}}
            if args[0] == "click":
                e3_clicks.append("e3")
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        r_err1 = web_worker.rescue_jobs(
            err_cfg,
            idle_sec=180.0,
            max_jobs=2,
            runner=err_then_ok_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: err_clk["t"],
        )
        self.assertEqual([a["job_id"] for a in r_err1["actions"]], ["r1b4_e1", "r1b4_e2"])
        self.assertTrue(all(a["action"] == "error" for a in r_err1["actions"]))
        rec_e1 = web_worker.load_job_record(err_dir, "r1b4_e1")
        self.assertEqual(rec_e1["last_rescue_check_at"], round(err_clk["t"], 3))
        self.assertTrue(str(rec_e1.get("last_rescue_reason", "")).startswith("error:orca tab create timeout"))

        # Round 2 immediately rotates to never-checked r1b4_e3 instead of starving on r1b4_e1/e2!
        err_clk["t"] += 60.0
        r_err2 = web_worker.rescue_jobs(
            err_cfg,
            idle_sec=180.0,
            max_jobs=2,
            runner=err_then_ok_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: err_clk["t"],
        )
        self.assertEqual(r_err2["actions"][0]["job_id"], "r1b4_e3")
        self.assertEqual(r_err2["actions"][0]["action"], "approved")
        self.assertEqual(e3_clicks, ["e3"])

        # 4c. skipped_ui_busy MUST NOT write last_rescue_check_at cooldown!
        busy_dir = Path(self._tmp.name) / "state_b4_busy"
        busy_dir.mkdir(parents=True, exist_ok=True)
        busy_cfg = {**self.cfg, "state_dir": str(busy_dir)}
        jb = web_worker.prepare_job_record(
            {"job_id": "r1b4_busy", "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": 1},
            busy_cfg,
        )
        jb["status"] = "running"
        jb["attempt"] = 1
        jb["active_attempt"] = 1
        jb["dispatched_at"] = 54000.0
        jb["chat_url"] = "https://gemini.google.com/u/1/app/busy1"
        web_worker.save_job_record(busy_dir, jb)
        with web_worker.BrowserUILock(busy_dir, timeout_sec=1.0):
            holder: dict[str, Any] = {}
            th = threading.Thread(
                target=lambda: holder.__setitem__(
                    "r",
                    web_worker.rescue_jobs(
                        busy_cfg,
                        idle_sec=120.0,
                        lock_timeout_sec=0.08,
                        skip_on_lock_busy=True,
                        now_fn=lambda: 55000.0,
                        sleep_fn=lambda _s: None,
                    ),
                )
            )
            th.start()
            th.join(timeout=2.0)
        self.assertEqual(holder["r"]["actions"][0]["action"], "skipped_ui_busy")
        self.assertIsNone(web_worker.load_job_record(busy_dir, "r1b4_busy").get("last_rescue_check_at"))

        # 4d. service_keeper records per-job action="error" summary into rescue.last_error!
        wall_now = time.time()
        kp_dir = Path(self._tmp.name) / "state_b4_keeper"
        kp_dir.mkdir(parents=True, exist_ok=True)
        kp_cfg = {**self.cfg, "state_dir": str(kp_dir), "remote_ssh_host": ""}
        jk = web_worker.prepare_job_record(
            {"job_id": "r1b4_kp_err", "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": 1},
            kp_cfg,
        )
        jk["status"] = "running"
        jk["attempt"] = 1
        jk["active_attempt"] = 1
        jk["dispatched_at"] = wall_now - 400.0
        jk["chat_url"] = "https://gemini.google.com/u/1/app/kperr"
        web_worker.save_job_record(kp_dir, jk)

        class DummyProcErr:
            pid = 98882
            returncode = None
            def poll(self): return self.returncode
            def terminate(self): self.returncode = 0
            def wait(self, timeout=None): return 0

        with patch.object(
            bridge_server, "terminate_process_tree", side_effect=lambda p, **_kw: (p.terminate() or True, None)
        ):
            rc_k = service_keeper.run_keeper(
                kp_cfg,
                no_tunnel=True,
                enable_rescue=True,
                rescue_interval_sec=0.05,
                rescue_idle_sec=180.0,
                status_interval_sec=0.5,
                poll_interval_sec=0.05,
                max_loops=6,
                rescue_fn=lambda _c, **_kw: {
                    "ok": True,
                    "approved": 0,
                    "nudged": 0,
                    "reaped": 0,
                    "actions": [{"job_id": "r1b4_kp_err", "action": "error", "error": "tab create failed"}],
                },
                popen_fn=lambda _c: DummyProcErr(),
                healthz_fn=lambda _h, _p: True,
                sleep_fn=lambda s: time.sleep(min(s, 0.05)),
            )
        self.assertEqual(rc_k, 0)
        kp_st = json.loads((kp_dir / "keeper-status.json").read_text(encoding="utf-8"))
        self.assertIn("r1b4_kp_err: tab create failed", str(kp_st["rescue"]["last_error"]))

        # 4e. wait_for_jobs orders to_rescue_ids by fair rotation (never-checked before older previously checked)
        w_base = 56000.0
        j_old_checked = self._seed_idle_job("r1b4_w_old", idle_age=900.0, base_now=w_base, last_check_age=150.0)
        j_new_unseen = self._seed_idle_job("r1b4_w_new", idle_age=300.0, base_now=w_base, last_check_age=None)
        captured_wait_order: list[list[str]] = []

        def spy_wait_order(_cfg: dict, *, job_ids: list[str] | None = None, **_kw: Any) -> dict:
            captured_wait_order.append(list(job_ids or []))
            for rec in (j_old_checked, j_new_unseen):
                Path(rec["done_file"]).write_text(
                    json.dumps({"job_id": rec["job_id"], "attempt": 1, "status": "done"}), encoding="utf-8"
                )
            return {"ok": True}

        w_clk = {"t": w_base}
        w_out = web_worker.wait_for_jobs(
            ["r1b4_w_old", "r1b4_w_new"],
            self.cfg,
            timeout_sec=30,
            poll_sec=1,
            auto_rescue=True,
            rescue_idle_sec=120.0,
            rescue_fn=spy_wait_order,
            now_fn=lambda: w_clk["t"],
            sleep_fn=lambda s: w_clk.__setitem__("t", w_clk["t"] + s),
        )
        self.assertTrue(w_out["ok"])
        self.assertEqual(captured_wait_order, [["r1b4_w_new", "r1b4_w_old"]])

    # --- R1 B5: _is_model_selected strictly scoped to MODEL_SELECTOR_PATTERN button line ---
    def test_r1_b5_is_model_selected_scoped_strictly_to_selector_button_line(self) -> None:
        zh_snap = (
            '- link "历史对话：当前模式为“Gemini Neon”" [ref=e5]\n'
            '- text "用户提到 当前模式为“Gemini Neon”"\n'
            '- button "打开模式选择器，当前模式为“Gemini Carbon”" [ref=e30]'
        )
        self.assertFalse(web_worker._is_model_selected(zh_snap, "Neon"))
        self.assertTrue(web_worker._is_model_selected(zh_snap, "Carbon"))

        en_snap = (
            '- link "Open mode selector, current mode is Gemini Neon" [ref=e5]\n'
            '- button "Open mode selector, current mode is Gemini Carbon" [ref=e30]'
        )
        self.assertFalse(web_worker._is_model_selected(en_snap, "Neon"))
        self.assertTrue(web_worker._is_model_selected(en_snap, "Carbon"))

        # Even trailing noise after [ref=e30] on the same line must not spoof selection (both double & single quotes)
        same_line_noise = (
            '- button "打开模式选择器，当前模式为“Gemini Carbon”" [ref=e30] link "当前模式为“Gemini Neon”" [ref=e31]'
        )
        self.assertFalse(web_worker._is_model_selected(same_line_noise, "Neon"))
        self.assertTrue(web_worker._is_model_selected(same_line_noise, "Carbon"))

        single_quote_snap = (
            "- link '历史对话：当前模式为“Gemini Neon”' [ref=e5]\n"
            "- button '打开模式选择器，当前模式为「Gemini Carbon」' [ref=e30] link '当前模式为“Gemini Neon”' [ref=e31]"
        )
        self.assertEqual(web_worker.find_model_selector(single_quote_snap), "@e30")
        self.assertFalse(web_worker._is_model_selected(single_quote_snap, "Neon"))
        self.assertTrue(web_worker._is_model_selected(single_quote_snap, "Carbon"))

    # --- R1 A1: _find_model_option matches option title prefix only, rejects prose mentions ---
    def test_r1_a1_find_model_option_rejects_description_mention(self) -> None:
        self.assertIsNone(
            web_worker._find_model_option('- menuitemradio "Gemini Carbon 深度推理，区别于 Neon" [ref=e16]', "Neon")
        )
        self.assertIsNone(
            web_worker._find_model_option('- menuitem "Carbon (unlike Neon)" [ref=e17]', "Neon")
        )
        self.assertIsNone(
            web_worker._find_model_option('- option "Gemini NeonPro" [ref=e18]', "Neon")
        )
        self.assertEqual(
            web_worker._find_model_option('- option "Gemini Neon" [ref=e19]', "Neon"),
            "@e19",
        )
        self.assertEqual(
            web_worker._find_model_option('- menuitem "4 Carbon 深度思考" [ref=e20]', "Carbon"),
            "@e20",
        )

    # --- R1 A2: CLI --skip-on-lock-busy defaults lock timeout to 2.0s (not 600s) ---
    def test_r1_a2_cli_rescue_skip_on_lock_busy_defaults_short_lock_timeout(self) -> None:
        parser = web_worker.build_arg_parser()
        seen_calls: list[dict[str, Any]] = []

        def fake_rescue(cfg: dict, **kw: Any) -> dict:
            seen_calls.append(dict(kw))
            return {
                "ok": True,
                "checked": 0,
                "approved": 0,
                "blocked": 0,
                "nudged": 0,
                "reaped": 0,
                "skipped_ui_busy": 0,
                "actions": [],
            }

        with patch.object(web_worker, "rescue_jobs", side_effect=fake_rescue):
            args_yield = parser.parse_args(["rescue", "--all-active", "--skip-on-lock-busy"])
            rc1 = web_worker._cmd_rescue(args_yield, self.cfg)
            self.assertEqual(rc1, 0)

            args_default = parser.parse_args(["rescue", "--all-active"])
            rc2 = web_worker._cmd_rescue(args_default, self.cfg)
            self.assertEqual(rc2, 0)

            args_override = parser.parse_args(["rescue", "--all-active", "--skip-on-lock-busy", "--lock-timeout", "5"])
            rc3 = web_worker._cmd_rescue(args_override, self.cfg)
            self.assertEqual(rc3, 0)

        self.assertEqual(seen_calls[0]["lock_timeout_sec"], web_worker.DEFAULT_RESCUE_YIELD_LOCK_TIMEOUT_SEC)
        self.assertEqual(seen_calls[0]["lock_timeout_sec"], 2.0)
        self.assertTrue(seen_calls[0]["skip_on_lock_busy"])
        self.assertEqual(seen_calls[1]["lock_timeout_sec"], web_worker.DEFAULT_BROWSER_UI_LOCK_TIMEOUT_SEC)
        self.assertFalse(seen_calls[1]["skip_on_lock_busy"])
        self.assertEqual(seen_calls[2]["lock_timeout_sec"], 5.0)
        self.assertTrue(seen_calls[2]["skip_on_lock_busy"])

        # Direct rescue_jobs(..., skip_on_lock_busy=True) without explicit lock_timeout_sec also resolves to 2.0s!
        j_a2 = self._seed_idle_job("r1a2_direct", idle_age=200.0, base_now=57000.0)
        seen_lock_timeouts: list[float] = []

        class RecordingLock:
            def __init__(self, _sd, *, timeout_sec: float = 0.0) -> None:
                seen_lock_timeouts.append(float(timeout_sec))

            def acquire(self) -> None:
                raise TimeoutError("Timed out acquiring browser_ui.lock")

            def release(self) -> None:
                pass

        with patch.object(web_worker, "BrowserUILock", RecordingLock):
            res_a2 = web_worker.rescue_jobs(
                self.cfg,
                job_ids=[j_a2["job_id"]],
                idle_sec=90.0,
                skip_on_lock_busy=True,
                now_fn=lambda: 57000.0,
                sleep_fn=lambda _s: None,
            )
        self.assertEqual(seen_lock_timeouts, [2.0])
        self.assertEqual(res_a2["skipped_ui_busy"], 1)

    # --- R1 A3: dispatched (0-call) bridge jobs get approval-dialog-only rescue (never nudged/reaped) ---
    def test_r1_a3_dispatched_zero_call_job_approval_only_rescue(self) -> None:
        base_now = 58000.0

        def _seed_dispatched(jid: str, *, idle_age: float, chat_url: str | None) -> dict[str, Any]:
            j = web_worker.prepare_job_record(
                {"job_id": jid, "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": 1},
                self.cfg,
            )
            j["status"] = "dispatched"
            j["attempt"] = 1
            j["active_attempt"] = 1
            j["attempts"] = 1
            j["created_at"] = base_now - idle_age - 5.0
            j["dispatched_at"] = base_now - idle_age
            if chat_url is not None:
                j["chat_url"] = chat_url
            web_worker.save_job_record(self.state_dir, j)
            return j

        j_ok = _seed_dispatched("r1a3_ok", idle_age=200.0, chat_url="https://gemini.google.com/u/1/app/a3ok12345678")
        _seed_dispatched("r1a3_nourl", idle_age=200.0, chat_url="")
        _seed_dispatched("r1a3_homeurl", idle_age=200.0, chat_url="https://gemini.google.com/u/1/app")
        j_noop = _seed_dispatched("r1a3_noop", idle_age=5000.0, chat_url="https://gemini.google.com/u/1/app/a3noop123456")

        # find_rescue_candidates includes dispatched jobs with valid chat_url & 0 calls, excludes missing/home chat_url
        cands = web_worker.find_rescue_candidates(
            self.state_dir,
            job_ids=["r1a3_ok", "r1a3_nourl", "r1a3_homeurl", "r1a3_noop"],
            idle_sec=120.0,
            now_fn=lambda: base_now,
        )
        self.assertEqual({c["job_id"] for c in cands}, {"r1a3_ok", "r1a3_noop"})

        # Case 1: Card B for claim_job on dispatched job -> approves [始终允许] to unblock first claim_job!
        claim_card_text = (
            "Orca Local Worktree Bridge\n"
            "要允许 Gemini 使用“claim job”吗？ ∨\n"
            "选择允许 Gemini 在此应用上执行操作，无需再询问。"
        )
        a3_clicks: list[str] = []

        def approve_dispatched_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_a3_ok"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                if a3_clicks:
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                return {"ok": True, "text": '- button "不允许" [ref=e1]\n- button "允许一次" [ref=e2]\n- button "始终允许" [ref=e3]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_ok["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    if a3_clicks:
                        return {"ok": True, "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})}}
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "button_count": 1,
                                    "ambiguous": False,
                                    "card_found": True,
                                    "card_kind": "tool_permission",
                                    "card_text": claim_card_text,
                                    "button_selector": '[data-gww-approve-target="a3claim"]',
                                }
                            )
                        },
                    }
                return {"ok": True, "result": {"result": json.dumps({"page_text": claim_card_text, "platform_err_text": "", "dom_generating": False})}}
            if args[0] == "click":
                a3_clicks.append(args[args.index("--selector") + 1])
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        res_a3_ok = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r1a3_ok"],
            idle_sec=120.0,
            runner=approve_dispatched_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_a3_ok["approved"], 1, msg=res_a3_ok)
        self.assertEqual(res_a3_ok["actions"][0]["card_kind"], "tool_permission")
        self.assertEqual(res_a3_ok["actions"][0]["tool"], "claim_job")
        self.assertEqual(res_a3_ok["actions"][0]["status"], "dispatched")
        self.assertEqual(a3_clicks, ['[data-gww-approve-target="a3claim"]'])
        rec_a3_ok = web_worker.load_job_record(self.state_dir, "r1a3_ok")
        self.assertEqual(rec_a3_ok["last_rescue_reason"], "auto_approved_tool_permission:claim_job")

        # Case 2: No approval dialog on dispatched job (even with "完成" + rate-limit banner + idle > stale_reap_sec) -> noop!
        noop_actions: list[str] = []

        def noop_dispatched_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_a3_noop"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]\nbutton "发送" [ref=e41]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j_noop["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    return {"ok": True, "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})}}
                return {
                    "ok": True,
                    "result": {
                        "result": json.dumps(
                            {
                                "page_text": "步骤 1\n完成",
                                "platform_err_text": "You reached your rate limit",
                                "dom_generating": False,
                            }
                        )
                    },
                }
            if args[0] in ("fill", "click"):
                noop_actions.append(args[0])
            return {"ok": True, "result": {}}

        res_a3_noop = web_worker.rescue_jobs(
            self.cfg,
            job_ids=["r1a3_noop"],
            idle_sec=120.0,
            stale_reap_sec=600.0,
            runner=noop_dispatched_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_a3_noop["approved"], 0)
        self.assertEqual(res_a3_noop["nudged"], 0)
        self.assertEqual(res_a3_noop["reaped"], 0)
        self.assertEqual(res_a3_noop["actions"][0]["action"], "noop")
        self.assertEqual(res_a3_noop["actions"][0]["reason"], "dispatched_no_approval_dialog")
        self.assertEqual(res_a3_noop["actions"][0]["status"], "dispatched")
        self.assertEqual(noop_actions, [])
        self.assertEqual(web_worker.load_job_record(self.state_dir, "r1a3_noop")["status"], "dispatched")

        # Case 3: Retried attempt-2 dispatched job must measure idle_age from dispatched_at, NOT stale attempt-1 call log!
        j_retry = _seed_dispatched("r1a3_retry", idle_age=10.0, chat_url="https://gemini.google.com/u/1/app/a3retry12345")
        j_retry["attempt"] = 2
        j_retry["active_attempt"] = 2
        web_worker.save_job_record(self.state_dir, j_retry)
        cp_r = bridge_server.call_log_path(self.state_dir, "r1a3_retry")
        cp_r.parent.mkdir(parents=True, exist_ok=True)
        cp_r.write_text(
            json.dumps({"job_id": "r1a3_retry", "attempt": 1, "tool": "claim_job", "epoch": base_now - 1000.0}) + "\n",
            encoding="utf-8",
        )
        idle_retry, _ = web_worker._job_idle_age_sec(j_retry, self.state_dir, now=base_now)
        self.assertAlmostEqual(idle_retry, 10.0, places=2)
        self.assertEqual(
            web_worker.find_rescue_candidates(
                self.state_dir, job_ids=["r1a3_retry"], idle_sec=120.0, now_fn=lambda: base_now
            ),
            [],
        )

    # --- R2 B4: Missing chat_url jobs must be excluded BEFORE max_jobs=2 cap in rescue_jobs & wait_for_jobs ---
    def test_r2_b4_missing_chat_url_does_not_starve_max_jobs_quota(self) -> None:
        base_now = 59000.0
        r2_dir = Path(self._tmp.name) / "state_r2_b4"
        r2_dir.mkdir(parents=True, exist_ok=True)
        r2_cfg = {**self.cfg, "state_dir": str(r2_dir)}

        def _seed_r2(jid: str, *, idle_age: float, chat_url: str | None) -> dict[str, Any]:
            j = web_worker.prepare_job_record(
                {"job_id": jid, "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": 1},
                r2_cfg,
            )
            call_ts = base_now - idle_age
            j["status"] = "running"
            j["attempt"] = 1
            j["active_attempt"] = 1
            j["attempts"] = 1
            j["created_at"] = call_ts - 20.0
            j["dispatched_at"] = call_ts - 10.0
            j["chat_url"] = chat_url
            web_worker.save_job_record(r2_dir, j)
            cp = bridge_server.call_log_path(r2_dir, jid)
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(
                json.dumps({"job_id": jid, "attempt": 1, "tool": "read_files", "epoch": call_ts}) + "\n",
                encoding="utf-8",
            )
            return j

        # Two older running jobs missing chat_url + 3rd younger job with valid chat_url & Card B
        _seed_r2("r2b4_nourl_1", idle_age=950.0, chat_url=None)
        _seed_r2("r2b4_nourl_2", idle_age=900.0, chat_url="   ")
        j3 = _seed_r2("r2b4_valid_3", idle_age=400.0, chat_url="https://gemini.google.com/u/1/app/r2b4valid003")

        # 1) wait_for_jobs excludes no-URL jobs BEFORE passing to_rescue_ids
        wait_seen: list[list[str]] = []

        def spy_wait(_cfg: dict, *, job_ids: list[str] | None = None, **_kw: Any) -> dict:
            wait_seen.append(list(job_ids or []))
            for jid in ("r2b4_nourl_1", "r2b4_nourl_2", "r2b4_valid_3"):
                rec = web_worker.load_job_record(r2_dir, jid)
                Path(rec["done_file"]).write_text(
                    json.dumps({"job_id": jid, "attempt": 1, "status": "done"}), encoding="utf-8"
                )
            return {"ok": True}

        w_clk = {"t": base_now}
        w_res = web_worker.wait_for_jobs(
            ["r2b4_nourl_1", "r2b4_nourl_2", "r2b4_valid_3"],
            r2_cfg,
            timeout_sec=30,
            poll_sec=1,
            auto_rescue=True,
            rescue_idle_sec=120.0,
            rescue_fn=spy_wait,
            now_fn=lambda: w_clk["t"],
            sleep_fn=lambda s: w_clk.__setitem__("t", w_clk["t"] + s),
        )
        self.assertTrue(w_res["ok"])
        self.assertEqual(wait_seen, [["r2b4_valid_3"]])

        # Reset jobs to running (remove DONE.json) and test rescue_jobs(..., max_jobs=2) reaches & approves j3 on Round 1!
        for jid in ("r2b4_nourl_1", "r2b4_nourl_2", "r2b4_valid_3"):
            rec = web_worker.load_job_record(r2_dir, jid)
            Path(rec["done_file"]).unlink(missing_ok=True)
            rec["status"] = "running"
            rec.pop("finished_at", None)
            web_worker.save_job_record(r2_dir, rec)

        valid_card_text = (
            "Orca Local Worktree Bridge\n"
            "要允许 Gemini 使用“run command”吗？ ∨\n"
            "选择允许 Gemini 在此应用上执行操作，无需再询问。"
        )
        r2_clicks: list[str] = []

        def approve_j3_orca(args: list[str], **_kw) -> dict:
            if args[0] == "tab" and args[1] == "create":
                return {"ok": True, "result": {"browserPageId": "p_r2b4_3"}}
            if args[0] == "tab" and args[1] == "close":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                if r2_clicks:
                    return {"ok": True, "text": 'textbox "为 Gemini 输入提示" [ref=e40]'}
                return {"ok": True, "text": '- button "不允许" [ref=e1]\n- button "始终允许" [ref=e2]'}
            if args[0] == "eval":
                expr = args[args.index("--expression") + 1]
                if expr == "location.href":
                    return {"ok": True, "result": {"result": j3["chat_url"]}}
                if "data-gww-approve-target" in expr:
                    if r2_clicks:
                        return {"ok": True, "result": {"result": json.dumps({"button_count": 0, "ambiguous": False, "card_found": False})}}
                    return {
                        "ok": True,
                        "result": {
                            "result": json.dumps(
                                {
                                    "button_count": 1,
                                    "ambiguous": False,
                                    "card_found": True,
                                    "card_kind": "tool_permission",
                                    "card_text": valid_card_text,
                                    "button_selector": '[data-gww-approve-target="r2b4_3"]',
                                }
                            )
                        },
                    }
                return {"ok": True, "result": {"result": json.dumps({"page_text": valid_card_text, "platform_err_text": "", "dom_generating": False})}}
            if args[0] == "click":
                r2_clicks.append(args[args.index("--selector") + 1])
                return {"ok": True, "result": {}}
            return {"ok": True, "result": {}}

        # Round 1 with max_jobs=2 (explicit job_ids AND all-active) must immediately reach & approve r2b4_valid_3!
        res_explicit = web_worker.rescue_jobs(
            r2_cfg,
            job_ids=["r2b4_nourl_1", "r2b4_nourl_2", "r2b4_valid_3"],
            idle_sec=120.0,
            max_jobs=2,
            runner=approve_j3_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_explicit["approved"], 1, msg=res_explicit)
        self.assertEqual(r2_clicks, ['[data-gww-approve-target="r2b4_3"]'])
        self.assertTrue(
            any(a["job_id"] == "r2b4_valid_3" and a["action"] == "approved" for a in res_explicit["actions"]),
            msg=res_explicit,
        )

        # Also verify job_ids=None (all-active scan) does NOT let the 2 older no-URL jobs burn max_jobs=2!
        r2_clicks.clear()
        j3_rec = web_worker.load_job_record(r2_dir, "r2b4_valid_3")
        j3_rec.pop("last_rescue_check_at", None)
        j3_rec.pop("last_rescue_at", None)
        web_worker.save_job_record(r2_dir, j3_rec)
        res_all = web_worker.rescue_jobs(
            r2_cfg,
            job_ids=None,
            idle_sec=120.0,
            max_jobs=2,
            runner=approve_j3_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_all["approved"], 1, msg=res_all)
        self.assertEqual([a["job_id"] for a in res_all["actions"]], ["r2b4_valid_3"])

    # --- R2 A3: _reserve_job_attempt atomically sets status="queued" & chat_url=None to prevent stale-attempt approval ---
    def test_r2_a3_reserve_attempt_clears_chat_url_and_blocks_stale_attempt_rescue(self) -> None:
        base_now = 59500.0
        a3_dir = Path(self._tmp.name) / "state_r2_a3"
        a3_dir.mkdir(parents=True, exist_ok=True)
        a3_cfg = {**self.cfg, "state_dir": str(a3_dir)}
        old_url = "https://gemini.google.com/u/1/app/oldatt000001"
        j = web_worker.prepare_job_record(
            {"job_id": "r2a3_retry_gap", "mode": "coding", "worktree": str(self.work_dir), "task": "x", "account": 1},
            a3_cfg,
        )
        j["status"] = "dispatched"
        j["attempt"] = 1
        j["active_attempt"] = 1
        j["attempts"] = 1
        j["baseline_calls"] = 0
        j["dispatched_at"] = base_now - 250.0
        j["chat_url"] = old_url
        web_worker.save_job_record(a3_dir, j)

        should_fire, reserved, _base = web_worker._reserve_job_attempt(
            a3_dir,
            "r2a3_retry_gap",
            1,
            now_fn=lambda: base_now,
            deadline_at=base_now + 1000.0,
            timeout_sec=1000.0,
            expected_attempt=1,
            max_retries=2,
        )
        self.assertTrue(should_fire)
        self.assertEqual(reserved["active_attempt"], 2)
        self.assertEqual(reserved["attempt"], 2)
        self.assertEqual(reserved["status"], "queued")
        self.assertIsNone(reserved["chat_url"])
        self.assertEqual(len(reserved["history"]), 1)
        self.assertEqual(reserved["history"][0]["attempt"], 1)
        self.assertEqual(reserved["history"][0]["chat_url"], old_url)

        # Persisted record on disk matches atomically
        on_disk = web_worker.load_job_record(a3_dir, "r2a3_retry_gap")
        self.assertEqual(on_disk["status"], "queued")
        self.assertIsNone(on_disk["chat_url"])

        # Keeper / rescue_jobs during the attempt-switch gap MUST NOT open old_url or approve anything!
        self.assertEqual(
            web_worker.find_rescue_candidates(a3_dir, idle_sec=120.0, now_fn=lambda: base_now),
            [],
        )

        def forbid_orca(args: list[str], **_kw) -> dict:
            raise AssertionError(f"Keeper must NOT touch reserved queued retry job: {args}")

        res_gap = web_worker.rescue_jobs(
            a3_cfg,
            job_ids=None,
            idle_sec=120.0,
            runner=forbid_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_gap["approved"], 0)
        self.assertEqual(res_gap["checked"], 0)

        res_gap_explicit = web_worker.rescue_jobs(
            a3_cfg,
            job_ids=["r2a3_retry_gap"],
            idle_sec=120.0,
            runner=forbid_orca,
            sleep_fn=lambda _s: None,
            now_fn=lambda: base_now,
        )
        self.assertEqual(res_gap_explicit["approved"], 0)
        self.assertEqual(res_gap_explicit["actions"][0]["action"], "skipped_not_running")
        self.assertEqual(res_gap_explicit["actions"][0]["status"], "queued")

    # --- Live DOM Hotfix 1: Card B 8-layer real DOM climbs past pure style wrappers to text-container title ---
    def test_hotfix_card_b_real_8_layer_dom_climb_and_strict_rejects(self) -> None:
        def _build_real_8_layer_card(
            title: str | None,
            *,
            body_prefix: str = "",
            extra_wrappers: int = 0,
            sibling_turn_before_v2: str | None = None,
            sibling_turn_before_body_text: str | None = None,
            banner_top_title: str | None = None,
            suffix_title: str | None = None,
        ) -> dict[str, Any]:
            # lvl0..lvl3: BUTTON -> GEM-BUTTON -> DIV.button-group -> DIV.button-row
            btn_row = {
                "tag": "div",
                "className": "button-row",
                "children": [
                    {
                        "tag": "div",
                        "className": "button-group",
                        "children": [
                            {"tag": "gem-button", "children": [{"tag": "button", "text": "不允许"}]},
                            {"tag": "gem-button", "children": [{"tag": "button", "text": "允许一次"}]},
                            {"tag": "gem-button", "children": [{"tag": "button", "text": "始终允许"}]},
                        ],
                    }
                ],
            }
            # lvl4: DIV.v2-body-content (matched by explicitCardSel)
            v2_children: list[dict[str, Any]] = []
            if body_prefix:
                v2_children.append({"tag": "div", "text": body_prefix})
            v2_children.extend(
                [
                    {"tag": "div", "text": "要允许 Gemini 使用“run command”吗？"},
                    {"tag": "div", "text": "选择允许 Gemini 在此应用上执行操作，无需再询问。查看权限"},
                    btn_row,
                ]
            )
            lvl4 = {"tag": "div", "className": "v2-body-content", "children": v2_children}

            # lvl5: DIV.body-text.gds-body-m (pure style wrapper with identical text to lvl4)
            lvl5_children: list[dict[str, Any]] = []
            if sibling_turn_before_v2 is not None:
                lvl5_children.append({"tag": "model-response", "text": sibling_turn_before_v2})
            lvl5_children.append(lvl4)
            inner_node: dict[str, Any] = {
                "tag": "div",
                "className": "body-text gds-body-m",
                "children": lvl5_children,
            }
            for idx in range(extra_wrappers):
                inner_node = {
                    "tag": "div",
                    "className": f"pure-wrapper-{idx}",
                    "children": [inner_node],
                }

            # lvl6: DIV.text-container (holds standalone connector title above body-text)
            lvl6_children: list[dict[str, Any]] = []
            if title is not None:
                lvl6_children.append({"tag": "div", "text": title})
            if sibling_turn_before_body_text is not None:
                lvl6_children.append({"tag": "model-response", "text": sibling_turn_before_body_text})
            lvl6_children.append(inner_node)
            if suffix_title is not None:
                lvl6_children.append({"tag": "div", "text": suffix_title})
            lvl6 = {"tag": "div", "className": "text-container", "children": lvl6_children}

            # lvl7: DIV.banner-top
            lvl7_children: list[dict[str, Any]] = []
            if banner_top_title is not None:
                lvl7_children.append({"tag": "div", "text": banner_top_title})
            lvl7_children.append(lvl6)
            return {"tag": "div", "className": "banner-top", "children": lvl7_children}

        # Positive 1: Exact 8-layer live DOM -> passes both JS & Python!
        dom_live_8 = {"bodyChildren": [_build_real_8_layer_card("Orca Local Worktree Bridge")]}
        res_pos = self._eval_dom_in_node(dom_live_8, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_pos["card_found"], msg=f"8-layer live Card B must pass: {res_pos}")
        self.assertEqual(res_pos["card_kind"], "tool_permission")
        self.assertEqual(res_pos["button_label"], "始终允许")
        self.assertEqual(res_pos["tool"], "run_command")
        self.assertFalse(res_pos["ambiguous"])
        self.assertEqual(res_pos["button_count"], 1)
        self.assertEqual(
            web_worker.verify_tool_permission_dialog(res_pos["card_text"]),
            (True, "verified_tool_permission", "run_command"),
        )

        # Positive 2: Same 8-layer DOM inside realistic .conversation-container > user-query + model-response
        dom_in_turn = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "conversation-container",
                    "children": [
                        {"tag": "user-query", "text": '请调用 @Orca Local Worktree Bridge 的 claim_job(job_id="j1", attempt=1)'},
                        {"tag": "model-response", "children": [_build_real_8_layer_card("Orca Local Worktree Bridge")]},
                    ],
                }
            ]
        }
        res_turn = self._eval_dom_in_node(dom_in_turn, web_worker.APPROVAL_CARD_DOM_EXPR)
        self.assertTrue(res_turn["card_found"], msg=f"8-layer Card B inside model-response must pass: {res_turn}")
        self.assertEqual(res_turn["card_kind"], "tool_permission")
        self.assertEqual(res_turn["button_label"], "始终允许")
        self.assertEqual(
            web_worker.verify_tool_permission_dialog(res_turn["card_text"]),
            (True, "verified_tool_permission", "run_command"),
        )

        # Depth boundary: 2 empty style wrappers before title (total 3 ancestor hops) passes; 3 empty wrappers (4 hops) stops & rejects
        res_depth3 = self._eval_dom_in_node(
            {"bodyChildren": [_build_real_8_layer_card("Orca Local Worktree Bridge", extra_wrappers=1)]},
            web_worker.APPROVAL_CARD_DOM_EXPR,
        )
        self.assertTrue(res_depth3["card_found"], msg=f"3-hop climb must pass: {res_depth3}")
        res_depth4 = self._eval_dom_in_node(
            {"bodyChildren": [_build_real_8_layer_card("Orca Local Worktree Bridge", extra_wrappers=2)]},
            web_worker.APPROVAL_CARD_DOM_EXPR,
        )
        self.assertFalse(res_depth4["card_found"], msg=f"4-hop climb must stop & reject: {res_depth4}")
        self.assertEqual(res_depth4.get("reject_reason"), "connector_mismatch")

        # Negative 1 & 2: Foreign connector ("GitHub") or suffixed title ("Orca Local Worktree Bridge - Staging")
        # Even if an outer banner-top somehow carried our bridge name, climb must break immediately at lvl6!
        for bad_title in ("GitHub", "Orca Local Worktree Bridge - Staging"):
            dom_bad_title = {
                "bodyChildren": [
                    _build_real_8_layer_card(bad_title, banner_top_title="Orca Local Worktree Bridge")
                ]
            }
            res_bad = self._eval_dom_in_node(dom_bad_title, web_worker.APPROVAL_CARD_DOM_EXPR)
            self.assertFalse(res_bad["card_found"], msg=f"{bad_title!r} must be rejected: {res_bad}")
            self.assertEqual(res_bad.get("reject_reason"), "connector_mismatch", msg=res_bad)

        # Negative 3: Sibling <model-response> containing bridge full name inserted right before DIV.v2-body-content
        # (both inside DIV.body-text and inside DIV.text-container before DIV.body-text) -> strictly rejected!
        for case_name, dom_sib in (
            (
                "sibling_model_response_before_v2",
                {"bodyChildren": [_build_real_8_layer_card(None, sibling_turn_before_v2="Orca Local Worktree Bridge")]},
            ),
            (
                "sibling_model_response_before_body_text",
                {"bodyChildren": [_build_real_8_layer_card(None, sibling_turn_before_body_text="Orca Local Worktree Bridge")]},
            ),
            (
                "sibling_model_response_even_with_title",
                {
                    "bodyChildren": [
                        _build_real_8_layer_card(
                            "Orca Local Worktree Bridge",
                            sibling_turn_before_v2="Orca Local Worktree Bridge",
                        )
                    ]
                },
            ),
        ):
            res_sib = self._eval_dom_in_node(dom_sib, web_worker.APPROVAL_CARD_DOM_EXPR)
            self.assertFalse(res_sib["card_found"], msg=f"{case_name} must be rejected: {res_sib}")
            self.assertEqual(res_sib.get("reject_reason"), "connector_mismatch", msg=f"{case_name}: {res_sib}")

        # Negative 4: Bridge title placed AFTER body (suffix) or non-empty preTxt inside v2-body-content -> rejected!
        res_suffix = self._eval_dom_in_node(
            {"bodyChildren": [_build_real_8_layer_card(None, suffix_title="Orca Local Worktree Bridge")]},
            web_worker.APPROVAL_CARD_DOM_EXPR,
        )
        self.assertFalse(res_suffix["card_found"], msg=f"Suffix title must be rejected: {res_suffix}")
        self.assertEqual(res_suffix.get("reject_reason"), "connector_mismatch")

        res_pre = self._eval_dom_in_node(
            {
                "bodyChildren": [
                    _build_real_8_layer_card("Orca Local Worktree Bridge", body_prefix="GitHub")
                ]
            },
            web_worker.APPROVAL_CARD_DOM_EXPR,
        )
        self.assertFalse(res_pre["card_found"], msg=f"Non-empty preTxt must not climb: {res_pre}")
        self.assertEqual(res_pre.get("reject_reason"), "connector_mismatch")

    # --- Live DOM Hotfix 2: Cleared input.files after Gemini Angular renders image thumbnail preview chips ---
    def test_hotfix_upload_ready_accepts_cleared_input_when_preview_chips_complete(self) -> None:
        # Positive 1: Exact gww-v2-live-smoke-20261213c payload (Angular cleared input.value="" after thumbnail mount)
        live_payload = {
            "result": {
                "result": json.dumps(
                    {
                        "busy": False,
                        "mounted_count": 1,
                        "preview_count": 1,
                        "input_files_count": 0,
                        "selector_counts": {
                            web_worker.MEDIA_UPLOAD_SELECTOR: 0,
                            web_worker.DOC_UPLOAD_SELECTOR: 0,
                        },
                        "input_names": [],
                        "preview_names": [],
                        "ready": True,
                    }
                )
            }
        }
        ready, busy, mounted, detail = web_worker._parse_upload_ready_eval(
            live_payload,
            expected_total=1,
            expected_names=["shot.png"],
            group_selector=web_worker.MEDIA_UPLOAD_SELECTOR,
            expected_group_count=1,
            expected_group_names=["shot.png"],
        )
        self.assertTrue(ready, msg=f"Cleared input with preview_count=1 >= expected_total=1 must be ready: {detail}")
        self.assertFalse(busy)
        self.assertEqual(mounted, 1)
        self.assertEqual(detail, "ready")

        # Positive 2: End-to-end Node DOM (0x0 sidebar spinner + empty-text thumbnail chip + cleared file input) -> ready=True
        dom_cleared_img = {
            "bodyChildren": [
                {
                    "tag": "bard-sidenav",
                    "children": [
                        {
                            "tag": "mat-progress-spinner",
                            "attrs": {"role": "progressbar", "aria-label": "正在加载 Gem 和近期对话"},
                            "rect": {"width": 0, "height": 0},
                        }
                    ],
                },
                {
                    "tag": "uploader",
                    "children": [
                        {
                            "tag": "uploader-file-preview",
                            "children": [
                                {"tag": "img", "attrs": {"src": "blob:https://gemini.google.com/thumb-1"}},
                            ],
                        },
                        {
                            "tag": "input",
                            "className": "hidden-file-input",
                            "attrs": {"type": "file", "accept": "image/*"},
                            "files": [],
                        },
                    ],
                },
            ]
        }
        dom_out = self._eval_dom_in_node(dom_cleared_img, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertFalse(dom_out["busy"])
        self.assertEqual(dom_out["preview_count"], 1)
        self.assertEqual(dom_out["input_files_count"], 0)
        self.assertEqual(dom_out["selector_counts"][web_worker.MEDIA_UPLOAD_SELECTOR], 0)
        self.assertEqual(dom_out["preview_names"], [])
        self.assertEqual(dom_out["input_names"], [])
        ready2, busy2, mounted2, detail2 = web_worker._parse_upload_ready_eval(
            {"result": {"result": json.dumps(dom_out)}},
            expected_total=1,
            expected_names=["shot.png"],
            group_selector=web_worker.MEDIA_UPLOAD_SELECTOR,
            expected_group_count=1,
            expected_group_names=["shot.png"],
        )
        self.assertTrue(ready2, msg=detail2)
        self.assertFalse(busy2)
        self.assertEqual(mounted2, 1)

        # Negative: Stale input_files_count inflates mounted=2 while preview_count=1 < expected_total=2 & DOC count=0 -> STILL blocked!
        stale_input_payload = {
            "result": {
                "result": json.dumps(
                    {
                        "busy": False,
                        "mounted_count": 2,
                        "preview_count": 1,
                        "input_files_count": 2,
                        "selector_counts": {
                            web_worker.MEDIA_UPLOAD_SELECTOR: 2,
                            web_worker.DOC_UPLOAD_SELECTOR: 0,
                        },
                        "input_names": [],
                        "preview_names": [],
                        "ready": True,
                    }
                )
            }
        }
        ready_neg, busy_neg, mounted_neg, detail_neg = web_worker._parse_upload_ready_eval(
            stale_input_payload,
            expected_total=2,
            group_selector=web_worker.DOC_UPLOAD_SELECTOR,
            expected_group_count=1,
        )
        self.assertFalse(ready_neg, msg="Must still reject when preview_count < expected_total and group count=0")
        self.assertFalse(busy_neg)
        self.assertEqual(mounted_neg, 2)
        self.assertIn("count=0 < expected=1", detail_neg)

    # --- Live DOM Hotfix 3: _find_model_option localized prefix + competing-model exclusion & dropdown 3-poll retry ---
    def test_hotfix_model_option_chinese_prefix_and_dropdown_short_poll(self) -> None:
        # Positive: Chinese/descriptive prefixes before 4 Carbon / Gemini Carbon / Neon match cleanly
        self.assertEqual(
            web_worker._find_model_option('- menuitemradio "思考 4 Carbon 深度推理" [ref=e21]', "Carbon"),
            "@e21",
        )
        self.assertEqual(
            web_worker._find_model_option('- menuitemradio "深度推理 Gemini Carbon" [ref=e22]', "Carbon"),
            "@e22",
        )
        self.assertEqual(
            web_worker._find_model_option('- menuitemradio "高级 4 Carbon 适合复杂任务" [ref=e23]', "Carbon"),
            "@e23",
        )
        self.assertEqual(
            web_worker._find_model_option('- menuitemradio "快速 Gemini Neon 日常问答" [ref=e24]', "Neon"),
            "@e24",
        )
        # Stage 1 direct title prefix retains priority over Stage 2 prefixed fallback
        prio_menu = (
            '- menuitemradio "深度推理 Gemini Carbon" [ref=e22]\n'
            '- menuitemradio "4 Carbon" [ref=e29]'
        )
        self.assertEqual(web_worker._find_model_option(prio_menu, "Carbon"), "@e29")

        # Negative: R1 A1 counterexamples mentioning competing model or compound identifiers stay strictly rejected!
        self.assertIsNone(
            web_worker._find_model_option('- menuitemradio "Gemini Carbon 深度推理，区别于 Neon" [ref=e16]', "Neon")
        )
        self.assertIsNone(
            web_worker._find_model_option('- menuitem "Carbon (unlike Neon)" [ref=e17]', "Neon")
        )
        self.assertIsNone(
            web_worker._find_model_option('- menuitemradio "思考 4 Carbon，区别于 Neon" [ref=e25]', "Neon")
        )
        self.assertIsNone(
            web_worker._find_model_option('- option "Gemini NeonPro" [ref=e18]', "Neon")
        )
        self.assertIsNone(
            web_worker._find_model_option('- menuitemradio "SuperCarbon" [ref=e26]', "Carbon")
        )

        # Dropdown async render: option appears on 3rd 0.4s short poll -> succeeds and selects @e32
        ok_state = {"snaps": 0, "selected": False, "clicks": []}
        ok_sleeps: list[float] = []

        def delayed_dropdown_orca(args: list[str], **_kw) -> dict:
            if args[0] == "click":
                el = args[args.index("--element") + 1]
                ok_state["clicks"].append(el)
                if el == "@e32":
                    ok_state["selected"] = True
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                ok_state["snaps"] += 1
                if ok_state["selected"]:
                    return {"ok": True, "text": '- button "打开模式选择器，当前模式为“Gemini Carbon”" [ref=e30]'}
                # Snapshots 1 (immediate), 2 (poll 1), 3 (poll 2) have no menu yet; snapshot 4 (poll 3) renders it!
                if ok_state["snaps"] < 4:
                    return {"ok": True, "text": '- button "打开模式选择器，当前模式为“Gemini Neon”" [ref=e30]'}
                return {
                    "ok": True,
                    "text": (
                        '- button "打开模式选择器，当前模式为“Gemini Neon”" [ref=e30]\n'
                        '- menuitemradio "快速 Gemini Neon" [ref=e31]\n'
                        '- menuitemradio "思考 4 Carbon 深度推理" [ref=e32]'
                    ),
                }
            return {"ok": True, "result": {}}

        init_snap = '- button "打开模式选择器，当前模式为“Gemini Neon”" [ref=e30]'
        out_snap = web_worker._ensure_model_selected(
            delayed_dropdown_orca, "p_dd_ok", "dd_ok_job", init_snap, "carbon", ok_sleeps.append
        )
        self.assertIn("Gemini Carbon", out_snap)
        self.assertEqual(ok_state["clicks"], ["@e30", "@e32"])
        self.assertEqual(ok_sleeps.count(0.4), 3)

        # Exhausted dropdown poll: never renders target option across 3 x 0.4s polls -> fails closed!
        fail_sleeps: list[float] = []

        def missing_dropdown_orca(args: list[str], **_kw) -> dict:
            if args[0] == "click":
                return {"ok": True, "result": {}}
            if args[0] == "snapshot":
                return {"ok": True, "text": '- button "打开模式选择器，当前模式为“Gemini Neon”" [ref=e30]'}
            return {"ok": True, "result": {}}

        with self.assertRaisesRegex(RuntimeError, r"target model option '4 Carbon' not found"):
            web_worker._ensure_model_selected(
                missing_dropdown_orca, "p_dd_fail", "dd_fail_job", init_snap, "carbon", fail_sleeps.append
            )
        self.assertEqual(fail_sleeps.count(0.4), 3)

    # --- R1 Blocking: Task-mode button[aria-label="移除 任务"][aria-pressed="true"] must NEVER spoof preview_count ---
    def test_r1_blocking_task_mode_remove_button_does_not_spoof_upload_preview_count(self) -> None:
        # Negative 1: Active task-mode toggle button + empty uploader + empty input.files -> preview_count=0, ready=False!
        dom_empty_with_task_btn = {
            "bodyChildren": [
                {
                    "tag": "div",
                    "className": "input-area-container",
                    "children": [
                        {
                            "tag": "button",
                            "attrs": {"aria-label": "移除 任务", "aria-pressed": "true"},
                            "text": "任务",
                        },
                        {
                            "tag": "button",
                            "attrs": {"aria-label": "移除 Canvas"},
                            "text": "Canvas",
                        },
                        {
                            "tag": "button",
                            "attrs": {"aria-label": "Remove Tasks", "aria-pressed": "true"},
                            "text": "Tasks",
                        },
                        {
                            "tag": "uploader",
                            "children": [
                                {
                                    "tag": "input",
                                    "className": "hidden-file-input",
                                    "attrs": {"type": "file", "accept": "image/*"},
                                    "files": [],
                                }
                            ],
                        },
                    ],
                }
            ]
        }
        dom_empty = self._eval_dom_in_node(dom_empty_with_task_btn, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertEqual(dom_empty["preview_count"], 0, msg=f"Task toggle must not inflate preview_count: {dom_empty}")
        self.assertEqual(dom_empty["mounted_count"], 0, msg=dom_empty)
        self.assertFalse(dom_empty["ready"], msg=dom_empty)
        ready0, busy0, mounted0, detail0 = web_worker._parse_upload_ready_eval(
            {"result": {"result": json.dumps(dom_empty)}},
            expected_total=1,
            expected_names=["shot.png"],
            group_selector=web_worker.MEDIA_UPLOAD_SELECTOR,
            expected_group_count=1,
            expected_group_names=["shot.png"],
        )
        self.assertFalse(ready0, msg=detail0)
        self.assertFalse(busy0)
        self.assertEqual(mounted0, 0)
        self.assertIn("mounted_count=0 < expected_total=1", detail0)

        # Negative 2: Even if the task toggle button lived inside <uploader>, rmTaskRe & aria-pressed="true" still exclude it!
        dom_task_inside_uploader = {
            "bodyChildren": [
                {
                    "tag": "uploader",
                    "children": [
                        {
                            "tag": "button",
                            "attrs": {"aria-label": "移除 任务", "aria-pressed": "true"},
                            "text": "任务",
                        },
                        {
                            "tag": "input",
                            "className": "hidden-file-input",
                            "attrs": {"type": "file", "accept": "image/*"},
                            "files": [],
                        },
                    ],
                }
            ]
        }
        dom_in_up = self._eval_dom_in_node(dom_task_inside_uploader, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertEqual(dom_in_up["preview_count"], 0, msg=dom_in_up)
        self.assertEqual(dom_in_up["mounted_count"], 0, msg=dom_in_up)

        # Positive: Task toggle present + real anonymous thumbnail (uploader-file-preview / blob img) + cleared input -> ready=True!
        for case_name, preview_node in (
            (
                "uploader_file_preview_thumb",
                {
                    "tag": "uploader-file-preview",
                    "children": [
                        {"tag": "img", "attrs": {"src": "blob:https://gemini.google.com/thumb-ok"}},
                        {"tag": "button", "attrs": {"aria-label": "移除文件"}},
                    ],
                },
            ),
            (
                "bare_blob_img",
                {"tag": "img", "attrs": {"src": "blob:https://gemini.google.com/thumb-bare"}},
            ),
            (
                "explicit_remove_image_btn",
                {"tag": "button", "attrs": {"aria-label": "移除图片"}},
            ),
        ):
            dom_real_thumb = {
                "bodyChildren": [
                    {
                        "tag": "button",
                        "attrs": {"aria-label": "移除 任务", "aria-pressed": "true"},
                        "text": "任务",
                    },
                    {
                        "tag": "uploader",
                        "children": [
                            preview_node,
                            {
                                "tag": "input",
                                "className": "hidden-file-input",
                                "attrs": {"type": "file", "accept": "image/*"},
                                "files": [],
                            },
                        ],
                    },
                ]
            }
            out_pos = self._eval_dom_in_node(dom_real_thumb, web_worker.UPLOAD_READY_DOM_EXPR)
            self.assertEqual(out_pos["preview_count"], 1, msg=f"{case_name}: {out_pos}")
            self.assertEqual(out_pos["mounted_count"], 1, msg=f"{case_name}: {out_pos}")
            r_ok, b_ok, m_ok, d_ok = web_worker._parse_upload_ready_eval(
                {"result": {"result": json.dumps(out_pos)}},
                expected_total=1,
                expected_names=["shot.png"],
                group_selector=web_worker.MEDIA_UPLOAD_SELECTOR,
                expected_group_count=1,
                expected_group_names=["shot.png"],
            )
            self.assertTrue(r_ok, msg=f"{case_name} must be ready: {d_ok}")
            self.assertFalse(b_ok)
            self.assertEqual(m_ok, 1)

    # --- R1 Advisory: Anonymous PNG thumbnail + named PDF dual preview (preview_count=2, preview_names=["doc.pdf"]) ---
    def test_r1_advisory_anonymous_image_plus_named_pdf_dual_preview_ready(self) -> None:
        # Positive 1: Direct payload (preview_count=2, preview_names=["doc.pdf"], input_names=[]) -> ready=True!
        dual_payload = {
            "result": {
                "result": json.dumps(
                    {
                        "busy": False,
                        "mounted_count": 2,
                        "preview_count": 2,
                        "input_files_count": 0,
                        "selector_counts": {
                            web_worker.MEDIA_UPLOAD_SELECTOR: 0,
                            web_worker.DOC_UPLOAD_SELECTOR: 0,
                        },
                        "input_names": [],
                        "preview_names": ["doc.pdf"],
                        "ready": True,
                    }
                )
            }
        }
        ready, busy, mounted, detail = web_worker._parse_upload_ready_eval(
            dual_payload,
            expected_total=2,
            expected_names=["shot.png", "doc.pdf"],
            group_selector=web_worker.DOC_UPLOAD_SELECTOR,
            expected_group_count=1,
            expected_group_names=["doc.pdf"],
        )
        self.assertTrue(ready, msg=f"Anonymous PNG + named PDF dual preview must be ready: {detail}")
        self.assertFalse(busy)
        self.assertEqual(mounted, 2)
        self.assertEqual(detail, "ready")

        # Positive 2: End-to-end Node DOM (task toggle + anonymous PNG chip + named PDF chip + cleared inputs) -> ready=True!
        dom_dual = {
            "bodyChildren": [
                {
                    "tag": "button",
                    "attrs": {"aria-label": "移除 任务", "aria-pressed": "true"},
                    "text": "任务",
                },
                {
                    "tag": "uploader",
                    "children": [
                        {
                            "tag": "uploader-file-preview",
                            "children": [{"tag": "img", "attrs": {"src": "blob:https://gemini.google.com/img-1"}}],
                        },
                        {"tag": "uploader-file-preview", "text": "doc.pdf"},
                        {
                            "tag": "input",
                            "className": "hidden-file-input",
                            "attrs": {"type": "file", "accept": "image/*"},
                            "files": [],
                        },
                        {
                            "tag": "input",
                            "className": "hidden-file-input",
                            "attrs": {"type": "file", "accept": ".pdf,.txt"},
                            "files": [],
                        },
                    ],
                },
            ]
        }
        dom_dual_out = self._eval_dom_in_node(dom_dual, web_worker.UPLOAD_READY_DOM_EXPR)
        self.assertEqual(dom_dual_out["preview_count"], 2, msg=dom_dual_out)
        self.assertEqual(dom_dual_out["preview_names"], ["doc.pdf"], msg=dom_dual_out)
        self.assertEqual(dom_dual_out["input_names"], [], msg=dom_dual_out)
        ready_dom, busy_dom, mounted_dom, detail_dom = web_worker._parse_upload_ready_eval(
            {"result": {"result": json.dumps(dom_dual_out)}},
            expected_total=2,
            expected_names=["shot.png", "doc.pdf"],
        )
        self.assertTrue(ready_dom, msg=detail_dom)
        self.assertFalse(busy_dom)
        self.assertEqual(mounted_dom, 2)

        # Negative 1: Non-media PDF filename mismatch is STILL strictly rejected!
        wrong_pdf_payload = {
            "result": {
                "result": json.dumps(
                    {
                        "busy": False,
                        "mounted_count": 2,
                        "preview_count": 2,
                        "input_files_count": 0,
                        "selector_counts": {web_worker.MEDIA_UPLOAD_SELECTOR: 0, web_worker.DOC_UPLOAD_SELECTOR: 0},
                        "input_names": [],
                        "preview_names": ["other.pdf"],
                        "ready": True,
                    }
                )
            }
        }
        r_wp, _, _, d_wp = web_worker._parse_upload_ready_eval(
            wrong_pdf_payload,
            expected_total=2,
            expected_names=["shot.png", "doc.pdf"],
        )
        self.assertFalse(r_wp, msg="Wrong PDF filename must still be rejected")
        self.assertIn("missing_mounted_files=['doc.pdf']", d_wp)

        # Negative 2: When input_names is non-empty, original full expected_names check stays enforced!
        nonempty_in_payload = {
            "result": {
                "result": json.dumps(
                    {
                        "busy": False,
                        "mounted_count": 2,
                        "preview_count": 2,
                        "input_files_count": 1,
                        "selector_counts": {web_worker.MEDIA_UPLOAD_SELECTOR: 0, web_worker.DOC_UPLOAD_SELECTOR: 1},
                        "input_names": ["doc.pdf"],
                        "preview_names": ["doc.pdf"],
                        "ready": True,
                    }
                )
            }
        }
        r_in, _, _, d_in = web_worker._parse_upload_ready_eval(
            nonempty_in_payload,
            expected_total=2,
            expected_names=["shot.png", "doc.pdf"],
        )
        self.assertFalse(r_in, msg="Non-empty input_names must keep full expected_names enforcement")
        self.assertIn("missing_mounted_files=['shot.png']", d_in)

    # --- R2 Tightening 1: Named wrong media preview consumes slot (anon_preview_slots=0 < 1) -> rejected ---
    def test_r2_named_wrong_media_preview_has_zero_anon_slots_and_is_rejected(self) -> None:
        wrong_media_payload = {
            "result": {
                "result": json.dumps(
                    {
                        "busy": False,
                        "mounted_count": 1,
                        "preview_count": 1,
                        "input_files_count": 0,
                        "selector_counts": {
                            web_worker.MEDIA_UPLOAD_SELECTOR: 0,
                            web_worker.DOC_UPLOAD_SELECTOR: 0,
                        },
                        "input_names": [],
                        "preview_names": ["other.png"],
                        "ready": True,
                    }
                )
            }
        }
        ready, busy, mounted, detail = web_worker._parse_upload_ready_eval(
            wrong_media_payload,
            expected_total=1,
            expected_names=["shot.png"],
            group_selector=web_worker.MEDIA_UPLOAD_SELECTOR,
            expected_group_count=1,
            expected_group_names=["shot.png"],
        )
        self.assertFalse(ready, msg=f"preview_names=['other.png'] leaves 0 anon slots and must reject shot.png: {detail}")
        self.assertFalse(busy)
        self.assertEqual(mounted, 1)
        self.assertIn("missing_mounted_files=['shot.png']", detail)

        # Two expected images with 2 previews where 1 is named "other.png" -> only 1 anon slot < 2 missing media -> rejected!
        two_media_payload = {
            "result": {
                "result": json.dumps(
                    {
                        "busy": False,
                        "mounted_count": 2,
                        "preview_count": 2,
                        "input_files_count": 0,
                        "selector_counts": {
                            web_worker.MEDIA_UPLOAD_SELECTOR: 0,
                            web_worker.DOC_UPLOAD_SELECTOR: 0,
                        },
                        "input_names": [],
                        "preview_names": ["other.png"],
                        "ready": True,
                    }
                )
            }
        }
        r2, _, _, d2 = web_worker._parse_upload_ready_eval(
            two_media_payload,
            expected_total=2,
            expected_names=["a.png", "b.png"],
        )
        self.assertFalse(r2, msg=f"1 anon slot cannot satisfy 2 missing images: {d2}")
        self.assertIn("missing_mounted_files=", d2)

    # --- R2 Tightening 2: Expected shot.png + doc.pdf with 2 anonymous previews & doc_input_cnt=0 -> rejected ---
    def test_r2_expected_media_plus_pdf_with_all_anonymous_previews_and_zero_doc_input_rejected(self) -> None:
        all_anon_payload = {
            "result": {
                "result": json.dumps(
                    {
                        "busy": False,
                        "mounted_count": 2,
                        "preview_count": 2,
                        "input_files_count": 0,
                        "selector_counts": {
                            web_worker.MEDIA_UPLOAD_SELECTOR: 0,
                            web_worker.DOC_UPLOAD_SELECTOR: 0,
                        },
                        "input_names": [],
                        "preview_names": [],
                        "ready": True,
                    }
                )
            }
        }
        # Rejected during per-group DOC check AND during final full-batch confirmation (group_selector=None)
        for grp_sel, grp_cnt, grp_names in (
            (web_worker.DOC_UPLOAD_SELECTOR, 1, ["doc.pdf"]),
            (None, 0, None),
        ):
            ready, busy, mounted, detail = web_worker._parse_upload_ready_eval(
                all_anon_payload,
                expected_total=2,
                expected_names=["shot.png", "doc.pdf"],
                group_selector=grp_sel,
                expected_group_count=grp_cnt,
                expected_group_names=grp_names,
            )
            self.assertFalse(ready, msg=f"Missing doc.pdf with doc_input_cnt=0 must reject (grp={grp_sel}): {detail}")
            self.assertFalse(busy)
            self.assertEqual(mounted, 2)
            self.assertIn("missing_mounted_files=['doc.pdf']", detail)


if __name__ == "__main__":
    unittest.main()
