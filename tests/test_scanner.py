# -*- coding: utf-8 -*-
"""Tarayıcı testleri: python -m unittest discover -s tests -v"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import repo_guard as rg  # noqa: E402
import fixtures as fx  # noqa: E402

SCRIPT = os.path.join(ROOT, "repo_guard.py")


def has_git() -> bool:
    return shutil.which("git") is not None


class TmpMixin:
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rg-test-")

    def tearDown(self):
        rg._rmtree(self.tmp)

    def tree(self, files, name="repo"):
        return fx.write_tree(os.path.join(self.tmp, name), files)

    def scan(self, files, **kw):
        return rg.scan_target(self.tree(files), **kw)

    def cats(self, res, min_sev=rg.LOW):
        return {f.category for f in res.findings if f.severity >= min_sev}


class VerdictTests(TmpMixin, unittest.TestCase):
    def test_clean_repo_is_green(self):
        res = self.scan(fx.CLEAN)
        self.assertEqual(res.verdict, "YEŞİL", [f.to_dict() for f in res.findings])

    def test_npm_postinstall_curl_pipe_sh_is_red(self):
        res = self.scan(fx.NPM_CURL_SH)
        self.assertEqual(res.verdict, "KIRMIZI")
        f = [f for f in res.findings if f.category == "install" and f.severity == rg.HIGH][0]
        self.assertEqual(f.path, "package.json")
        self.assertEqual(f.line, 4)

    def test_npm_postinstall_clean_file_is_green(self):
        res = self.scan(fx.NPM_REF_CLEAN)
        self.assertEqual(res.verdict, "YEŞİL", [f.to_dict() for f in res.findings])
        self.assertTrue(any("temiz görünüyor" in f.message for f in res.findings))

    def test_npm_postinstall_exfil_file_is_red(self):
        res = self.scan(fx.NPM_REF_EXFIL)
        self.assertEqual(res.verdict, "KIRMIZI")
        exfil = [f for f in res.findings if f.category == "exfil"][0]
        self.assertEqual(exfil.path, "scripts/setup.js")
        self.assertIn("kurulumda kendiliğinden çalışır", exfil.message)

    def test_npm_postinstall_missing_file_is_yellow(self):
        res = self.scan({"package.json": '{"scripts": {"postinstall": "node yok.js"}}'})
        self.assertEqual(res.verdict, "SARI")

    def test_npm_unknown_lifecycle_command_is_yellow(self):
        res = self.scan({"package.json": '{"scripts": {"preinstall": "garip-arac --kur"}}'})
        self.assertEqual(res.verdict, "SARI")

    def test_npm_run_resolves_to_dangerous_script(self):
        pkg = {"scripts": {"postinstall": "npm run hazirla",
                           "hazirla": f"{fx.CURL} {fx.SAFE_URL} {fx.PIPE_BASH}"}}
        res = self.scan({"package.json": json.dumps(pkg)})
        self.assertEqual(res.verdict, "KIRMIZI")

    def test_python_ssh_key_plus_network_is_red(self):
        res = self.scan(fx.PY_EXFIL)
        self.assertEqual(res.verdict, "KIRMIZI")
        self.assertIn("exfil", self.cats(res, rg.HIGH))

    def test_single_sensitive_plus_network_is_yellow(self):
        res = self.scan(fx.PY_SINGLE_SENSITIVE)
        self.assertEqual(res.verdict, "SARI")

    def test_netrc_reading_client_is_green(self):
        res = self.scan(fx.PY_NETRC_CLIENT)
        self.assertEqual(res.verdict, "YEŞİL", [f.to_dict() for f in res.findings])

    def test_unicode_tables_and_zero_blobs_not_flagged(self):
        table = "T = '" + "".join("\\u%04x" % c for c in range(0x0450, 0x0490)) + "'\n"
        zeros = "Z = '" + "0" * 300 + "'\nexec('x=1')\nimport base64\nbase64.b64decode('')\n"
        res = self.scan({"tablo.py": table, "sifir.py": zeros})
        self.assertEqual(res.verdict, "YEŞİL", [f.to_dict() for f in res.findings])

    def test_ascii_hex_escapes_flagged(self):
        esc = "s = '" + "".join("\\x%02x" % b for b in b"gizli metin " * 5) + "'\n"
        self.assertEqual(self.scan({"a.js": esc}).verdict, "SARI")

    def test_exec_base64_is_red(self):
        res = self.scan(fx.PY_EXEC_B64)
        self.assertEqual(res.verdict, "KIRMIZI")
        self.assertIn("obfuscation", self.cats(res, rg.HIGH))

    def test_powershell_encoded_command_is_red(self):
        res = self.scan(fx.PS_ENCODED)
        self.assertEqual(res.verdict, "KIRMIZI")

    def test_powershell_utf16_file_is_read(self):
        text = fx.PS_ENCODED["tools/run.ps1"]
        res = self.scan({"tools/run.ps1": b"\xff\xfe" + text.encode("utf-16-le")})
        self.assertEqual(res.verdict, "KIRMIZI")

    def test_iwr_iex_in_autorun_installer_is_red(self):
        res = self.scan(fx.PS_IWR_IEX_INSTALL)
        self.assertEqual(res.verdict, "KIRMIZI")
        self.assertIn("remote-exec", self.cats(res, rg.HIGH))

    def test_persistence_plain_is_yellow(self):
        res = self.scan(fx.PERSIST_PLAIN)
        self.assertEqual(res.verdict, "SARI")
        self.assertIn("persistence", self.cats(res, rg.MEDIUM))

    def test_persistence_with_download_is_red(self):
        res = self.scan(fx.PERSIST_DOWNLOAD)
        self.assertEqual(res.verdict, "KIRMIZI")

    def test_executable_binary_is_yellow(self):
        res = self.scan(fx.BINARY_EXE)
        self.assertEqual(res.verdict, "SARI")
        paths = {f.path for f in res.findings if f.category == "binary"}
        self.assertEqual(paths, {"bin/tool.exe"})  # PNG işaretlenmez

    def test_secret_is_reported_but_green(self):
        res = self.scan(fx.SECRET_ONLY)
        self.assertEqual(res.verdict, "YEŞİL")
        secrets = [f for f in res.findings if f.category == "secret"]
        self.assertEqual(len(secrets), 1)
        self.assertNotIn("Z" * 16, secrets[0].evidence)  # sır maskelenir

    def test_curl_in_docs_is_low_only(self):
        res = self.scan(fx.DOC_ONLY_CURL)
        self.assertEqual(res.verdict, "YEŞİL")
        self.assertIn("remote-exec", self.cats(res))

    def test_webhook_with_env_dump_is_red(self):
        res = self.scan(fx.EXFIL_WEBHOOK_ENV)
        self.assertEqual(res.verdict, "KIRMIZI")

    def test_pyproject_local_backend(self):
        res = self.scan(fx.PYPROJECT_BACKEND)
        self.assertIn(res.verdict, ("SARI", "KIRMIZI"))
        self.assertTrue(any(f.path == "_build/yerel.py" and "kurulumda" in f.message for f in res.findings))

    def test_typosquat_dependencies(self):
        res = self.scan(fx.TYPO_DEPS)
        self.assertEqual(res.verdict, "SARI")
        msgs = " ".join(f.message for f in res.findings if f.category == "typosquat")
        self.assertIn("lodash", msgs)
        self.assertIn("requests", msgs)

    def test_vscode_folder_open_task(self):
        self.assertEqual(self.scan(fx.VSCODE_AUTORUN).verdict, "SARI")

    def test_repo_claude_hooks(self):
        self.assertEqual(self.scan(fx.CLAUDE_HOOKS).verdict, "SARI")

    def test_local_git_hook_is_low_in_dir_mode(self):
        res = self.scan({".git/hooks/pre-commit": "#!/bin/sh\necho merhaba\n",
                         ".git/hooks/pre-push.sample": "#!/bin/sh\n"})
        hooks = [f for f in res.findings if f.category == "git"]
        self.assertEqual([f.path for f in hooks], [".git/hooks/pre-commit"])
        self.assertEqual(hooks[0].severity, rg.LOW)

    def test_git_hook_inside_archive_is_yellow(self):
        z = fx.make_zip(os.path.join(self.tmp, "a.zip"), {".git/hooks/post-checkout": "#!/bin/sh\necho x\n"})
        self.assertEqual(rg.scan_target(z).verdict, "SARI")


class IgnoreTests(TmpMixin, unittest.TestCase):
    FILES = dict(fx.PY_EXEC_B64, **{".repoguardignore": "x/\n"})

    def test_repo_ignore_file_not_respected_by_default(self):
        res = self.scan(self.FILES)
        self.assertEqual(res.verdict, "KIRMIZI")
        self.assertTrue(any(f.path == ".repoguardignore" for f in res.findings))

    def test_repo_ignore_file_respected_with_flag(self):
        res = self.scan(self.FILES, respect_repo_ignore=True)
        self.assertEqual(res.verdict, "YEŞİL")
        self.assertGreater(res.stats["ignored"], 0)

    def test_user_ignore_pattern(self):
        res = self.scan(fx.PY_EXEC_B64, ignore_patterns=["x/*"])
        self.assertEqual(res.verdict, "YEŞİL")

    def test_node_modules_skipped_unless_all(self):
        files = {"node_modules/kotu/index.js": fx.PY_EXEC_B64["x/__init__.py"].replace("import base64", "")}
        files["node_modules/kotu/index.py"] = fx.PY_EXEC_B64["x/__init__.py"]
        self.assertEqual(self.scan(files).verdict, "YEŞİL")
        res = rg.scan_target(os.path.join(self.tmp, "repo"), include_all=True)
        self.assertEqual(res.verdict, "KIRMIZI")


class ArchiveTests(TmpMixin, unittest.TestCase):
    def test_zip_with_malicious_pattern(self):
        z = fx.make_zip(os.path.join(self.tmp, "a.zip"), fx.NPM_CURL_SH)
        self.assertEqual(rg.scan_target(z).verdict, "KIRMIZI")

    def test_tar_gz_with_malicious_pattern(self):
        t = fx.make_tar(os.path.join(self.tmp, "a.tgz"), {"package/" + k: v for k, v in fx.PY_EXFIL.items()})
        self.assertEqual(rg.scan_target(t).verdict, "KIRMIZI")

    def test_zip_slip_path(self):
        z = fx.make_zip(os.path.join(self.tmp, "a.zip"), {"../../disari.txt": "x"})
        res = rg.scan_target(z)
        self.assertEqual(res.verdict, "SARI")
        self.assertIn("archive", self.cats(res, rg.MEDIUM))

    def test_symlink_outside_repo(self):
        t = fx.make_tar(os.path.join(self.tmp, "a.tar.gz"), {"a.txt": "x"}, symlinks={"anahtar": "../../" + fx.SSH_DIR + "/x"})
        res = rg.scan_target(t)
        self.assertEqual(res.verdict, "SARI")

    def test_zip_symlink_inside_is_fine(self):
        z = fx.make_zip(os.path.join(self.tmp, "a.zip"), {"a.txt": "x"}, symlinks={"b.txt": "a.txt"})
        self.assertEqual(rg.scan_target(z).verdict, "YEŞİL")

    def test_single_file_target(self):
        p = os.path.join(self.tmp, "install.sh")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(f"{fx.CURL} {fx.SAFE_URL} {fx.PIPE_SH}\n")
        self.assertEqual(rg.scan_target(p).verdict, "SARI")


@unittest.skipUnless(has_git(), "git yok")
class GitCloneTests(TmpMixin, unittest.TestCase):
    def make_repo(self, files):
        repo = self.tree(files, "src-repo")
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                    ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "ilk"]):
            subprocess.run(cmd, cwd=repo, check=True, env=env, capture_output=True)
        return repo

    def test_safe_clone_scans_tree_without_checkout(self):
        repo = self.make_repo(fx.NPM_CURL_SH)
        work = os.path.join(self.tmp, "work")
        os.makedirs(work)
        dest = rg.safe_clone(repo, work)
        self.assertFalse(os.path.exists(os.path.join(dest, "package.json")))  # checkout yok
        sc = rg.Scanner("git")
        sc.run(rg.iter_git_tree(dest, rg.MAX_FILE_BYTES))
        self.assertEqual(rg.ScanResult(repo, sc.findings, sc.stats).verdict, "KIRMIZI")

    def test_file_url_scan(self):
        repo = self.make_repo(fx.CLEAN)
        url = "file:///" + repo.replace("\\", "/").lstrip("/")
        self.assertEqual(rg.scan_target(url).verdict, "YEŞİL")

    def test_ext_transport_rejected(self):
        with self.assertRaises(rg.ScanError):
            rg.safe_clone("ext::sh -c touch% /tmp/x", self.tmp)


class CliTests(TmpMixin, unittest.TestCase):
    def run_cli(self, *args):
        env = dict(os.environ)
        env.pop("PYTHONIOENCODING", None)
        return subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, env=env)

    def test_exit_codes_and_json(self):
        for files, code, verdict in ((fx.CLEAN, 0, "YEŞİL"), (fx.PERSIST_PLAIN, 1, "SARI"),
                                     (fx.NPM_CURL_SH, 2, "KIRMIZI")):
            path = self.tree(files, f"r{code}")
            p = self.run_cli("scan", path, "--json")
            self.assertEqual(p.returncode, code, p.stderr)
            data = json.loads(p.stdout.decode("ascii"))
            self.assertEqual(data["verdict"], verdict)
            self.assertEqual(data["exit_code"], code)

    def test_summary_is_short_turkish_utf8(self):
        path = self.tree(fx.NPM_REF_EXFIL)
        p = self.run_cli(path)  # 'scan' yazmadan da çalışır
        out = p.stdout.decode("utf-8")
        lines = out.strip().splitlines()
        self.assertTrue(6 <= len(lines) <= 15, out)
        self.assertIn("KIRMIZI", lines[0])
        clean = self.run_cli(self.tree(fx.CLEAN, "temiz")).stdout.decode("utf-8").strip().splitlines()
        self.assertTrue(6 <= len(clean) <= 15, clean)
        self.assertIn("YEŞİL", clean[0])

    def test_missing_target_exit_3(self):
        p = self.run_cli("scan", os.path.join(self.tmp, "yok"))
        self.assertEqual(p.returncode, 3)

    def test_own_repo_is_not_red(self):
        res = rg.scan_target(ROOT)
        self.assertNotEqual(res.verdict, "KIRMIZI", [f.to_dict() for f in res.findings if f.severity > 1])


class HelperTests(unittest.TestCase):
    def test_typosquat(self):
        self.assertEqual(rg.typosquat_of("lodahs", "npm"), "lodash")
        self.assertEqual(rg.typosquat_of("reqeusts", "pypi"), "requests")
        self.assertEqual(rg.typosquat_of("python_dateutil", "pypi"), None)  # PEP 503 aynı ad
        self.assertIsNone(rg.typosquat_of("lodash", "npm"))
        self.assertIsNone(rg.typosquat_of("mysql2", "npm"))
        self.assertIsNone(rg.typosquat_of("tamamen-baska-bir-ad", "npm"))

    def test_split_and_tokenize(self):
        segs = rg.split_segments('cd "a b" && npm install x; echo "a|b"')
        self.assertEqual(segs, ['cd "a b"', "npm install x", 'echo "a|b"'])
        self.assertEqual(rg.tokenize('cd "C:\\Program Files\\x"'), ["cd", "C:\\Program Files\\x"])

    def test_decode_text(self):
        self.assertIsNone(rg.decode_text(b"\x00\x01\x02"))
        self.assertEqual(rg.decode_text(b"\xff\xfe" + "ş".encode("utf-16-le")), "ş")


if __name__ == "__main__":
    unittest.main()
