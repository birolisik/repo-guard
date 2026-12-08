"""Builds skill/repo-guard-skill.zip, the claude.ai chat skill.

The zip holds one folder, repo-guard/, with SKILL.md, repo_guard.py and LICENSE
copied from this repo. Run it after changing any of them:

    python skill/build_skill.py

tests/test_skill.py fails if the committed zip is out of date.
"""
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ZIP_PATH = os.path.join(HERE, "repo-guard-skill.zip")
FOLDER = "repo-guard"

# name inside the zip folder -> source path in the repo
MEMBERS = {
    "SKILL.md": os.path.join(HERE, "SKILL.md"),
    "repo_guard.py": os.path.join(ROOT, "repo_guard.py"),
    "LICENSE": os.path.join(ROOT, "LICENSE"),
}


def build(path: str = ZIP_PATH) -> str:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, src in MEMBERS.items():
            with open(src, "rb") as f:
                data = f.read()
            # fixed timestamp so a rebuild without changes gives the same content
            info = zipfile.ZipInfo(f"{FOLDER}/{name}", date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)
    return path


if __name__ == "__main__":
    print(build())
    sys.exit(0)
