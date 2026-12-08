# -*- coding: utf-8 -*-
"""The claude.ai skill zip must match the files it is built from."""
import os
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SKILL_DIR = os.path.join(ROOT, "skill")
ZIP_PATH = os.path.join(SKILL_DIR, "repo-guard-skill.zip")
sys.path.insert(0, SKILL_DIR)

import build_skill  # noqa: E402


class SkillZip(unittest.TestCase):
    def test_zip_is_up_to_date(self):
        self.assertTrue(os.path.exists(ZIP_PATH), "run: python skill/build_skill.py")
        with zipfile.ZipFile(ZIP_PATH) as zf:
            names = sorted(zf.namelist())
            self.assertEqual(names, sorted(f"repo-guard/{n}" for n in build_skill.MEMBERS))
            for name, src in build_skill.MEMBERS.items():
                with open(src, "rb") as f:
                    self.assertEqual(zf.read(f"repo-guard/{name}"), f.read(),
                                     f"{name} is stale; run: python skill/build_skill.py")

    def test_skill_frontmatter(self):
        with open(os.path.join(SKILL_DIR, "SKILL.md"), encoding="utf-8") as f:
            text = f.read()
        m = re.match(r"---\nname: (.+)\ndescription: (.+)\n---\n", text)
        self.assertIsNotNone(m, "SKILL.md needs name and description frontmatter")
        self.assertEqual(m.group(1), "repo-guard")
        self.assertLessEqual(len(m.group(2)), 1024)

    def test_bundled_scanner_runs_from_zip(self):
        """Unpacked like claude.ai does, the bundled scanner works on its own."""
        with tempfile.TemporaryDirectory(prefix="rg-skill-") as tmp:
            with zipfile.ZipFile(ZIP_PATH) as zf:
                zf.extractall(tmp)
            script = os.path.join(tmp, "repo-guard", "repo_guard.py")
            env = dict(os.environ, REPO_GUARD_LANG="en")
            p = subprocess.run([sys.executable, script, "check-cmd", "pip install reqeusts"],
                               capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("requests", p.stdout)


if __name__ == "__main__":
    unittest.main()
