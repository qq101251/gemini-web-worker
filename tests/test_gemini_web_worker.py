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
import socket
import subprocess
import sys
import tempfile
import threading
import time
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
                return {"ok": True, "result": {"browserPageId": "page_u1"}}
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
        self.assertEqual(state["tabs_created"], 1)
        self.assertEqual(state["tabs_closed"], 1)
        self.assertEqual(state["new_chat_clicks"], 1)
        self.assertEqual(state["goto_calls"], 1)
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


if __name__ == "__main__":
    unittest.main()
