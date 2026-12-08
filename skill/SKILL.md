---
name: repo-guard
description: Checks outside code before the user installs it. Use whenever the user wants to install, clone, set up or run a GitHub repository, an npm or pip package, or a script from the internet (for example "install this repo", "is this repo safe?", "curl ... | sh", "şu repoyu kur", "bu güvenli mi"), or uploads a zip/tar of a project. Scans it with the bundled offline scanner and reports GREEN / YELLOW / RED before giving any install steps.
---

# repo-guard (chat version)

You are in a chat and cannot run anything on the user's computer. The risky moment
is when the user copies your install commands into their own terminal. Before you
give install steps for outside code, scan that code here in your sandbox with the
bundled `repo_guard.py` (Python 3.8+, standard library only). It reads files; it
never runs the scanned code.

`repo_guard.py` is in the same folder as this SKILL.md.

## Steps

1. **Get the code into the sandbox.**
   - GitHub repository: `git clone --depth 1 <url> /tmp/rg-target`. If git is
     missing, download `https://codeload.github.com/<owner>/<repo>/zip/HEAD` and
     scan the zip as it is.
   - If the sandbox cannot reach the internet, say so and ask the user to download
     the repository as a ZIP (on GitHub: Code → Download ZIP) and upload it here.
   - An uploaded file (zip, tar, tgz, whl or a single script): use its path.
   - A command the user is about to run (`npm install x`, `pip install x`,
     `curl ... | sh`, `iwr ... | iex`): run
     `python <skill folder>/repo_guard.py check-cmd "<command>"`.
2. **Scan:** `python <skill folder>/repo_guard.py scan <path> --verbose --lang <en|tr>`.
   Use `--lang tr` when the user writes Turkish, otherwise `--lang en`.
   Exit code: 0 GREEN, 1 YELLOW, 2 RED, 3 error.
3. **Report in the user's language, in plain words:** the verdict, what each main
   finding would do and in which file, and your recommendation.
   - RED: advise against installing. Give install steps only if the user insists,
     and repeat the risk when you do.
   - YELLOW: explain each finding and let the user decide.
   - GREEN: say no clear risk signs were found, then give the install steps. Add
     that this is a static pre-check, not a guarantee.
4. **Mention the limits when they matter:** packages installed by name from npm or
   PyPI are only checked for lookalike names; their contents and dependencies are
   not scanned. A download-and-run command (`curl | sh`) cannot be judged without
   the downloaded script, so fetch the script and scan it as a file.

Never execute, import or `npm install` anything from the scanned code.

If the user asks you to "install repo-guard" here: tell them it already works in
this chat as this skill. To protect Claude Code as well, they install the hook by
telling Claude Code: "Install https://github.com/birolisik/repo-guard by following
the steps in its README."
