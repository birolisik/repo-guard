# -*- coding: utf-8 -*-
"""Claude Code hook tests: the hook input JSON is fed on stdin.

No real Claude Code settings are used and nothing goes online (git tests use
local repos).
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import repo_guard as rg  # noqa: E402
import fixtures as fx  # noqa: E402

SCRIPT = os.path.join(ROOT, "repo_guard.py")
rg.set_lang("en")


def hook_input(command, cwd, tool="Bash"):
    return {"session_id": "test", "transcript_path": "", "cwd": cwd,
            "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": {"command": command, "description": "test"}}


class HookBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rg-hook-")

    def tearDown(self):
        rg._rmtree(self.tmp)
        rg.set_lang("en")

    def run_hook(self, command, cwd=None, tool="Bash", raw=None):
        """Runs the hook in-process; returns (decision, reason) or (None, '')."""
        data = raw if raw is not None else json.dumps(hook_input(command, cwd or self.tmp, tool)).encode("utf-8")
        out = io.StringIO()
        code = rg.hook_main(stdin=io.BytesIO(data), stdout=out)
        self.assertEqual(code, 0)
        text = out.getvalue()
        if not text:
            return None, ""
        text.encode("ascii")  # the output must be pure ASCII JSON
        payload = json.loads(text)["hookSpecificOutput"]
        self.assertEqual(payload["hookEventName"], "PreToolUse")
        return payload["permissionDecision"], payload["permissionDecisionReason"]

    def tree(self, files, name="repo"):
        return fx.write_tree(os.path.join(self.tmp, name), files)


class SilentWhenClean(HookBase):
    def test_unrelated_commands(self):
        for cmd in ("ls -la", "git status", "npm run build", "python script.py", "Get-ChildItem"):
            self.assertEqual(self.run_hook(cmd), (None, ""), cmd)

    def test_popular_package_names(self):
        for cmd in ("npm install lodash", "npm i -D typescript@5", "pnpm add react react-dom",
                    "yarn add axios", "pip install requests==2.32.0", "python -m pip install -U numpy pandas",
                    "uv add fastapi", "uv pip install 'pydantic>=2'", "npm install @types/node"):
            self.assertEqual(self.run_hook(cmd), (None, ""), cmd)

    def test_npm_install_in_clean_project(self):
        repo = self.tree(fx.CLEAN)
        self.assertEqual(self.run_hook("npm install", cwd=repo), (None, ""))

    def test_other_tools_ignored(self):
        raw = json.dumps({"tool_name": "Read", "tool_input": {"file_path": "x"}}).encode()
        self.assertEqual(self.run_hook(None, raw=raw), (None, ""))

    def test_malformed_input_is_silent(self):
        self.assertEqual(self.run_hook(None, raw=b"{broken json"), (None, ""))
        self.assertEqual(self.run_hook(None, raw=b""), (None, ""))


class SkillsAdd(HookBase):
    SITE = "https://example.invalid/kit"

    def test_every_runner_asks(self):
        for cmd in (f"npx skills add {self.SITE}", f"npx -y skills@latest add {self.SITE} --skill x -g",
                    f"npm exec -- skills add {self.SITE}", f"pnpm dlx skills add {self.SITE}",
                    f"yarn dlx skills add {self.SITE}", f"bunx skills add {self.SITE}",
                    f"bun x skills add {self.SITE}", f"skills add {self.SITE}",
                    f"npx skills add --skill x {self.SITE}"):
            decision, reason = self.run_hook(cmd)
            self.assertEqual(decision, "ask", cmd)
            self.assertIn("agent skill", reason, cmd)

    def test_other_npx_commands_stay_silent(self):
        for cmd in ("npx tsc --noEmit", "npx skills list", "npx prettier --write skills/add.md",
                    "npm exec eslint .", "ls ~/.claude/skills", "bun run build", "npx skills add"):
            self.assertEqual(self.run_hook(cmd), (None, ""), cmd)

    def test_github_sources_are_cloned_and_scanned(self):
        for src, url, branch in (
                ("owner/repo", "https://github.com/owner/repo.git", None),
                ("owner/repo@one-skill", "https://github.com/owner/repo.git", None),
                ("https://github.com/owner/repo", "https://github.com/owner/repo.git", None),
                ("https://github.com/owner/repo/tree/dev/skills/x", "https://github.com/owner/repo.git", "dev")):
            with mock.patch.object(rg, "_eval_clone_url") as clone:
                decision, reason = self.run_hook(f"npx skills add {src}")
            self.assertEqual(clone.call_args[0][:2], (url, branch), src)
            self.assertEqual(decision, "ask", src)  # clean pre-scan: still asks
            self.assertIn("pre-scan", reason)

    def test_local_skill_folder(self):
        self.tree(fx.SKILL_CLEAN, "clean")
        self.tree(fx.SKILL_PACKED, "packed")
        self.assertEqual(self.run_hook("npx skills add ./clean"), (None, ""))
        self.assertEqual(self.run_hook("npx skills add ./packed")[0], "deny")

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_malicious_git_source_is_blocked(self):
        repo = self.tree(fx.SKILL_PACKED, "kit")
        for args in (["init", "-q"], ["add", "-A", "-f"],
                     ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x"]):
            subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
        url = "file:///" + repo.replace("\\", "/").lstrip("/")
        decision, reason = self.run_hook(f"npx skills add {url}")
        self.assertEqual(decision, "deny", reason)


class AskOnSuspicious(HookBase):
    def test_typosquat_npm(self):
        decision, reason = self.run_hook("npm install lodahs")
        self.assertEqual(decision, "ask")
        self.assertIn("lodash", reason)

    def test_typosquat_pip_variants(self):
        for cmd in ("pip install reqeusts", "python -m pip install reqeusts", "py -m pip install reqeusts",
                    "uv add reqeusts", "pip3 install --user reqeusts==1.0"):
            decision, reason = self.run_hook(cmd)
            self.assertEqual(decision, "ask", cmd)
            self.assertIn("requests", reason)

    def test_requirements_file_typosquat(self):
        self.tree({"requirements.txt": "flask\nreqeusts>=2\n"}, "proj")
        decision, _ = self.run_hook("pip install -r requirements.txt", cwd=os.path.join(self.tmp, "proj"))
        self.assertEqual(decision, "ask")

    def test_curl_pipe_sh(self):
        decision, reason = self.run_hook(f"{fx.CURL} -fsSL {fx.SAFE_URL} {fx.PIPE_SH}")
        self.assertEqual(decision, "ask")
        self.assertIn("repo_guard.py scan", reason)

    def test_iwr_iex_powershell_tool(self):
        decision, _ = self.run_hook(f"{fx.IWR} {fx.SAFE_URL} -UseBasicParsing | {fx.IEX}", tool="PowerShell")
        self.assertEqual(decision, "ask")

    def test_iex_wrapping_download(self):
        cmd = f"{fx.IEX} ((New-Object System.Net.WebClient).DownloadString('{fx.SAFE_URL}'))"
        self.assertEqual(self.run_hook(cmd, tool="PowerShell")[0], "ask")

    def test_download_then_run(self):
        cmd = f"{fx.CURL} -o setup.sh {fx.SAFE_URL} && bash setup.sh"
        self.assertEqual(self.run_hook(cmd)[0], "ask")

    def test_bash_c_wrapper(self):
        cmd = f"bash -c \"{fx.CURL} {fx.SAFE_URL} {fx.PIPE_SH}\""
        self.assertEqual(self.run_hook(cmd)[0], "ask")

    def test_npm_install_url_tarball(self):
        self.assertEqual(self.run_hook("npm install https://example.invalid/pkg.tgz")[0], "ask")

    def test_unreachable_clone_asks(self):
        url = "file:///" + os.path.join(self.tmp, "missing.git").replace("\\", "/").lstrip("/")
        decision, reason = self.run_hook(f"git clone {url}")
        self.assertEqual(decision, "ask")
        self.assertIn("could not be scanned", reason)


class DenyOnMalicious(HookBase):
    def test_curl_raw_ip_pipe_bash(self):
        self.assertEqual(self.run_hook(f"{fx.CURL} {fx.TEST_IP_URL} {fx.PIPE_BASH}")[0], "deny")

    def test_encoded_powershell(self):
        cmd = f"{fx.POWERSHELL} -NoProfile {fx.ENC_FLAG} {fx.ps_encoded('Write-Output hello')}"
        self.assertEqual(self.run_hook(cmd, tool="PowerShell")[0], "deny")

    def test_npm_install_in_malicious_project(self):
        repo = self.tree(fx.NPM_CURL_SH)
        decision, reason = self.run_hook(f'cd "{repo}" && npm install')
        self.assertEqual(decision, "deny")
        self.assertIn("package.json", reason)

    def test_npm_prefix_and_yarn(self):
        repo = self.tree(fx.NPM_REF_EXFIL)
        self.assertEqual(self.run_hook(f'npm --prefix "{repo}" install')[0], "deny")
        self.assertEqual(self.run_hook("yarn", cwd=repo)[0], "deny")
        self.assertEqual(self.run_hook(f"Set-Location '{repo}'; npm ci", tool="PowerShell")[0], "deny")

    def test_pip_install_local_path(self):
        repo = self.tree(fx.PY_EXEC_B64)
        self.assertEqual(self.run_hook(f'pip install -e "{repo}"')[0], "deny")
        self.assertEqual(self.run_hook("pip install .", cwd=repo)[0], "deny")

    def test_git_clone_command_exec_options(self):
        self.assertEqual(self.run_hook("git clone 'ext::sh -c id' x")[0], "deny")
        self.assertEqual(self.run_hook("git clone -u 'touch x' https://example.invalid/r.git")[0], "deny")


@unittest.skipUnless(shutil.which("git"), "git not installed")
class GitCloneHook(HookBase):
    def make_repo(self, files, name):
        repo = self.tree(files, name)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                    ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "first"]):
            subprocess.run(cmd, cwd=repo, check=True, env=env, capture_output=True)
        return repo

    def test_clone_clean_repo_silent(self):
        src = self.make_repo(fx.CLEAN, "clean")
        self.assertEqual(self.run_hook(f'git clone "{src}" copy'), (None, ""))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "copy")))  # the hook leaves no clone behind

    def test_clone_malicious_repo_denied(self):
        src = self.make_repo(fx.NPM_REF_EXFIL, "bad")
        url = "file:///" + src.replace("\\", "/").lstrip("/")
        decision, reason = self.run_hook(f"git clone --depth 1 {url} copy && cd copy && npm install")
        self.assertEqual(decision, "deny")
        self.assertIn("setup.js", reason)

    def test_clone_scan_can_be_disabled(self):
        src = self.make_repo(fx.NPM_CURL_SH, "bad2")
        with mock.patch.dict(os.environ, {"REPO_GUARD_NO_CLONE": "1"}):
            self.assertEqual(self.run_hook(f'git clone "{src}"'), (None, ""))


class HookSubprocess(HookBase):
    """The way Claude Code runs it: separate process, JSON on stdin, output on stdout."""

    def call(self, command, tool="Bash", lang="en", extra_args=()):
        data = json.dumps(hook_input(command, self.tmp, tool)).encode("utf-8")
        env = dict(os.environ)
        env.pop("PYTHONIOENCODING", None)
        env["REPO_GUARD_LANG"] = lang
        p = subprocess.run([sys.executable, SCRIPT, "hook", *extra_args], input=data, capture_output=True,
                           env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def test_three_examples(self):
        self.assertEqual(self.call("npm install lodash"), b"")
        ask = json.loads(self.call("pip install reqeusts"))["hookSpecificOutput"]
        self.assertEqual(ask["permissionDecision"], "ask")
        self.assertIn("YELLOW", ask["permissionDecisionReason"])
        deny = json.loads(self.call(f"{fx.CURL} {fx.TEST_IP_URL} {fx.PIPE_SH}"))["hookSpecificOutput"]
        self.assertEqual(deny["permissionDecision"], "deny")
        self.assertIn("RED", deny["permissionDecisionReason"])

    def test_turkish_reason_keeps_letters(self):
        ask = json.loads(self.call("pip install reqeusts", lang="tr"))["hookSpecificOutput"]
        self.assertIn("SARI", ask["permissionDecisionReason"])
        self.assertIn("ı", ask["permissionDecisionReason"])  # Turkish letters survive the ASCII JSON
        ask = json.loads(self.call("pip install reqeusts", lang="en", extra_args=("--lang", "tr")))
        self.assertIn("SARI", ask["hookSpecificOutput"]["permissionDecisionReason"])


if __name__ == "__main__":
    unittest.main()
