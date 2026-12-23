#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""repo-guard: a dependency-free scanner that checks outside code before you install it.

Usage:
  python repo_guard.py scan <folder | zip/tar | git-url> [--json] [--verbose]
  python repo_guard.py check-cmd "<command>" [--cwd FOLDER] [--json]
  python repo_guard.py hook        # Claude Code PreToolUse hook (JSON on stdin)
  Any subcommand accepts --lang en|tr (default: system language, else English).

Exit codes: 0 = GREEN, 1 = YELLOW, 2 = RED, 3 = tool error.

Uses only the Python standard library. It goes online only when given a git
URL (for git clone). Scanned code is never executed.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass, field

__version__ = "0.1.0"

# ---------------------------------------------------------------------------
# Output language: English by default, Turkish when the system language is
# Turkish. Override with --lang en|tr or REPO_GUARD_LANG=en|tr.
# ---------------------------------------------------------------------------
LANGS = ("en", "tr")
_lang = None


def _norm_lang(value) -> str | None:
    v = (value or "").strip().lower()
    if v.startswith("tr"):
        return "tr"
    if v.startswith("en"):
        return "en"
    return None


def _detect_lang() -> str:
    explicit = _norm_lang(os.environ.get("REPO_GUARD_LANG"))
    if explicit:
        return explicit
    # POSIX precedence: LC_ALL > LC_MESSAGES > LANG
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(var, "")
        if val and val != "POSIX" and not val.startswith("C"):
            return _norm_lang(val) or "en"
    if sys.platform == "win32":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            if k32.GetUserDefaultUILanguage() & 0x3FF == 0x1F:  # LANG_TURKISH
                return "tr"
            buf = ctypes.create_unicode_buffer(85)
            if k32.GetUserDefaultLocaleName(buf, 85) and _norm_lang(buf.value) == "tr":
                return "tr"
        except (AttributeError, OSError, ValueError):
            pass
    return "en"


def set_lang(value) -> str:
    """Sets the output language ('en' or 'tr'); None means auto-detect again."""
    global _lang
    _lang = None if value is None else (_norm_lang(value) or "en")
    return get_lang()


def get_lang() -> str:
    global _lang
    if _lang is None:
        _lang = _detect_lang()
    return _lang


def _t(en: str, tr: str) -> str:
    return tr if get_lang() == "tr" else en


def _s(n: int) -> str:
    """English plural suffix."""
    return "" if n == 1 else "s"


def _p(pair) -> str:
    """Resolves an (english, turkish) pair."""
    return _t(pair[0], pair[1])


# ---------------------------------------------------------------------------
# Severities and categories
# ---------------------------------------------------------------------------
LOW, MEDIUM, HIGH = 1, 2, 3
SEV_EN = {LOW: "low", MEDIUM: "medium", HIGH: "high"}
SEV_LABEL = {LOW: ("LOW", "DÜŞÜK"), MEDIUM: ("MEDIUM", "ORTA"), HIGH: ("HIGH", "YÜKSEK")}
VERDICT_EN = {0: "green", 1: "yellow", 2: "red"}
VERDICT_LABEL = {0: ("GREEN", "YEŞİL"), 1: ("YELLOW", "SARI"), 2: ("RED", "KIRMIZI")}

CATEGORY_LABEL = {
    "install": ("install script", "kurulum betiği"),
    "autorun": ("auto-run setting", "otomatik çalışan ayar"),
    "exfil": ("data exfiltration", "veri sızdırma"),
    "obfuscation": ("obfuscated code", "gizlenmiş kod"),
    "remote-exec": ("download-and-run", "indir-çalıştır"),
    "binary": ("binary file", "ikili dosya"),
    "git": ("git hook/config", "git hook/ayar"),
    "persistence": ("persistence", "kalıcılık"),
    "secret": ("secret", "sır"),
    "archive": ("archive", "arşiv"),
    "typosquat": ("package name", "paket adı"),
    "skill": ("agent skill", "ajan skill'i"),
    "scan": ("scan", "tarama"),
}


def sev_label(sev: int) -> str:
    return _p(SEV_LABEL[sev])


def verdict_label(level: int) -> str:
    return _p(VERDICT_LABEL[level])


def category_label(cat: str) -> str:
    return _p(CATEGORY_LABEL[cat]) if cat in CATEGORY_LABEL else cat

MAX_FILE_BYTES = 3 * 1024 * 1024
MAX_FILES = 50_000
MAX_SHOWN = 8
REPO_IGNORE_FILE = ".repoguardignore"
SKILL_FILE = "skill.md"  # compared in lowercase; marks an agent skill folder

DOC_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc", ".textile", ".rdoc"}
CODE_EXT = {
    ".py", ".pyw", ".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx",
    ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
    ".vbs", ".vbe", ".wsf", ".hta", ".rb", ".pl", ".php", ".lua", ".go", ".rs",
    ".java", ".kt", ".cs", ".json", ".toml", ".yaml", ".yml", ".cfg", ".ini",
    ".html", ".htm", ".svg", ".gyp", ".mk", ".cmake",
}
JS_EXT = {".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx"}
PS_EXT = {".ps1", ".psm1", ".psd1"}
BATCH_EXT = {".bat", ".cmd"}
EXEC_EXT = {".exe", ".dll", ".so", ".dylib", ".sys", ".scr", ".msi", ".node",
            ".pyd", ".cpl", ".ocx", ".elf", ".bin"}
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".tgz", ".gz", ".tar", ".bz2", ".xz",
               ".whl", ".nupkg", ".cab", ".jar", ".war", ".apk"}
LOCK_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
              "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock",
              "composer.lock", "gemfile.lock", "uv.lock", "pdm.lock"}
# Known files that run automatically (without the user starting them)
AUTORUN_SCRIPT_NAMES = {"install.ps1", "init.ps1", "chocolateyinstall.ps1",
                        "chocolateybeforemodify.ps1"}
NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare",
                 "preprepare", "postprepare", "prepublish")
BUMP_CATEGORIES = {"exfil", "obfuscation", "remote-exec", "persistence"}


def _rx(pattern: str, flags: int = re.I) -> re.Pattern:
    return re.compile(pattern, flags)


# ---------------------------------------------------------------------------
# Patterns (text matching only; nothing is executed)
# ---------------------------------------------------------------------------
# Download and run directly
RX_PIPE_SH = _rx(r"\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?"
                 r"(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|perl|ruby|node)\b")
RX_SUBSHELL_DL = _rx(r"(?:\b(?:ba|z)?sh\s+(?:-c\s+)?['\"]?\$\(\s*|<\(\s*)(?:curl|wget)\b")
_PS_DL = (r"(?:\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)\b"
          r"|New-Object\s+(?:System\.)?Net\.WebClient|\.Download(?:String|Data)\s*\(|Net\.WebClient)")
RX_PS_PIPE_IEX = _rx(_PS_DL + r"[^\n]*\|\s*(?:iex|Invoke-Expression)\b")
RX_PS_IEX_DL = _rx(r"(?:\b(?:iex|Invoke-Expression)\b|\[scriptblock\]::Create)[\s(\$]*" + _PS_DL)
REMOTE_RULES = [
    (RX_PIPE_SH, ("a script downloaded from the internet is piped straight into a shell (curl/wget | sh)",
                  "internetten indirilen betik doğrudan kabuğa veriliyor (curl/wget | sh)")),
    (RX_SUBSHELL_DL, ("a script downloaded from the internet runs in a subshell",
                      "internetten indirilen betik alt kabukta çalıştırılıyor")),
    (RX_PS_PIPE_IEX, ("text downloaded from the internet is run with Invoke-Expression (iwr | iex)",
                      "internetten indirilen metin Invoke-Expression ile çalıştırılıyor (iwr | iex)")),
    (RX_PS_IEX_DL, ("Invoke-Expression runs content fetched from the internet",
                    "Invoke-Expression internetten gelen içeriği çalıştırıyor")),
]
RX_LOLBIN_HIGH = _rx(r"\bcertutil(?:\.exe)?\b[^\n]*[-/](?:urlcache|decode|decodehex)\b"
                     r"|\bmshta(?:\.exe)?\b[^\n]*(?:https?:|javascript:|vbscript:)"
                     r"|\bregsvr32(?:\.exe)?\b[^\n]*/i:\s*https?:"
                     r"|\brundll32(?:\.exe)?\b[^\n]*javascript:")
RX_BITS = _rx(r"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b")
RX_PS_ENC = _rx(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s[-/]e(?:c|n\w*)?\s+['\"]?[A-Za-z0-9+/]{16,}={0,2}")
RX_PS_HIDDEN = _rx(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s[-/]w\w*\s+h\w*\b")
RX_IEX_ANY = _rx(r"\b(?:Invoke-Expression|iex)\b")
RX_IEX_FULL = _rx(r"\bInvoke-Expression\b")

# Obfuscated code
RX_EXEC = _rx(r"(?<![\w.$])(?:exec|eval)\s*\(|\bnew\s+Function\s*\(|\brunIn(?:This|New)?Context\s*\("
              r"|\[scriptblock\]::Create\s*\(|\bInvoke-Expression\b", 0)
RX_DECODE = _rx(r"\b(?:b64decode|b32decode|b85decode|a85decode|decodebytes|a2b_base64|unhexlify"
                r"|(?<=bytes\.)fromhex|(?<=bytearray\.)fromhex|zlib\.decompress|lzma\.decompress|bz2\.decompress|gzip\.decompress"
                r"|marshal\.loads|codecs\.decode|atob|FromBase64String)\b"
                r"|Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]|\bunescape\s*\(")
# JavaScript that unpacks compressed text and runs it (seen in malicious agent skills)
RX_JS_INFLATE = _rx(r"\b(?:inflateRaw|inflate|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\("
                    r"|\bnew\s+DecompressionStream\s*\(")
RX_JS_RUN = _rx(r"\brunIn(?:This|New)?Context\s*\(|\bnew\s+(?:vm\.)?Script\s*\(|\bnew\s+Function\s*\("
                r"|(?<![\w.$])eval\s*\(|\._compile\s*\(", 0)
RX_B64_LONG = _rx(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=_-])", 0)
RX_HEX_LONG = _rx(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{200,}(?![0-9A-Fa-f])", 0)
# Only escapes that map to printable ASCII (hidden text), so binary data and
# Unicode tables are not flagged.
RX_HEX_ESC = _rx(r"(?:\\x[2-7][0-9a-fA-F]){40,}|(?:\\u00[2-7][0-9a-fA-F]){40,}", 0)
RX_CHARCODE = _rx(r"String\.fromCharCode\(\s*(?:\d+\s*,\s*){20,}|(?:chr\(\s*\d+\s*\)\s*\+\s*){15,}"
                  r"|(?:\[char\]\s*\d+\s*[+,]\s*){15,}")
RX_OBF_IDENT = _rx(r"\b_0x[0-9a-f]{4,6}\b", 0)

# Network and sensitive data
RX_NET = _rx(r"\brequests\.(?:get|post|put|patch|request)\s*\(|\burllib\.request\b|\burlopen\s*\("
             r"|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\b|\bhttpx\.|\baiohttp\b"
             r"|\bfetch\s*\(|\baxios\b|\bXMLHttpRequest\b|\bhttps?\.(?:get|request)\s*\("
             r"|\bnet\.(?:connect|createConnection|Socket)\b|\bdns\.(?:resolve|lookup)\w*\s*\("
             r"|\bWebSocket\s*\(|\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|Net\.WebClient"
             r"|\bUpload(?:String|Data|File|Values)\b|System\.Net\.Sockets|\bStart-BitsTransfer\b"
             r"|(?-i:\b(?:curl|wget)\b)|\bnc\s+-|/dev/tcp/")
RX_DOWNLOAD = _rx(r"\burlopen\s*\(|\burlretrieve\s*\(|\brequests\.get\s*\(|\bhttpx\.get\s*\("
                  r"|\bhttps?\.get\s*\(|\bfetch\s*\(|\bDownload(?:File|String|Data)\b"
                  r"|\b(?:Invoke-WebRequest|iwr|curl|wget)\b")
RX_PROC_EXEC = _rx(r"\bsubprocess\b|\bos\.(?:system|popen|exec\w*|spawn\w*)\s*\(|\bchild_process\b"
                   r"|\bexecSync\b|\bspawn(?:Sync)?\s*\(|\bStart-Process\b|\bchmod\s+\+x|(?<![\w.$])(?:exec|eval)\s*\("
                   r"|\b(?:Invoke-Expression|iex)\b")
RX_EXFIL_ENDPOINT = _rx(r"discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|webhook\.site"
                        r"|pastebin\.com|hastebin\.|transfer\.sh|ngrok(?:-free)?\.(?:io|app|dev)"
                        r"|\binteract\.sh\b|\.oast\.(?:pro|live|site|online|fun|me)\b"
                        r"|burpcollaborator\.net|requestbin|pipedream\.net|requestcatcher\.com"
                        r"|canarytokens\.com")
RX_RAW_IP_URL = _rx(r"\bhttps?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|localhost)(?:\d{1,3}\.){3}\d{1,3}\b")
# Sensitive data groups. The "cred" group (e.g. ~/.netrc, ~/.pypirc) is read
# legitimately by network libraries, so on its own it is a weak signal. The
# other groups are strong signals.
RX_SENS_SSH = _rx(r"(?<![\w])\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|\bauthorized_keys\b")
RX_SENS_CLOUD = _rx(r"(?<![\w])\.aws\b[^\n]{0,20}credentials|\bAWS_SECRET_ACCESS_KEY\b.{0,40}\b(?:post|send|fetch)"
                    r"|(?<![\w])\.(?:azure|config[/\\]+gcloud)\b|(?<![\w])\.kube\b[^\n]{0,6}config")
RX_SENS_CRED = _rx(r"(?<![\w])\.(?:npmrc|pypirc|git-credentials|netrc)\b|(?<![\w])\.docker\b[^\n]{0,10}config\.json")
RX_SENS_BROWSER = _rx(r"Login Data|Local State|User Data[/\\'\", ]+Default|Firefox[/\\'\", ]+Profiles"
                      r"|\blogins\.json\b|\bkey4\.db\b|\bcookies\.sqlite\b")
RX_SENS_WALLET = _rx(r"wallet\.dat|\bExodus[/\\'\"]|\bElectrum[/\\'\"]|nkbihfbeogaeaoehlefnkodbefgpgknn|\bMetaMask\b")
RX_SENS_TOKEN = _rx(r"Local Storage[/\\'\", ]+leveldb")
RX_SENS_SYSTEM = _rx(r"/etc/shadow\b|\.bash_history\b|\.zsh_history\b|login\.keychain|\bCredRead\b"
                     r"|Get-StoredCredential|cmdkey\s+/list")
SENSITIVE_GROUPS = [(("SSH key", "SSH anahtarı"), RX_SENS_SSH),
                    (("cloud credentials", "bulut kimlik bilgisi"), RX_SENS_CLOUD),
                    (("browser data", "tarayıcı verisi"), RX_SENS_BROWSER),
                    (("crypto wallet", "kripto cüzdan"), RX_SENS_WALLET),
                    (("Discord/app token", "Discord/uygulama token'ı"), RX_SENS_TOKEN),
                    (("system password/history", "sistem parolası/geçmişi"), RX_SENS_SYSTEM)]
RX_ENV_DUMP = _rx(r"JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries|values)\(\s*process\.env\s*\)"
                  r"|json\.dumps\(\s*(?:dict\()?\s*os\.environ|\bstr\(\s*os\.environ\s*\)"
                  r"|Get-ChildItem\s+env:|\bgci\s+env:|\bls\s+env:|GetEnvironmentVariables\(\)"
                  r"|\bprintenv\b|\benv\s*\|")

# Persistence
PERSIST_RULES = [
    (_rx(r"\bschtasks(?:\.exe)?\s+/create\b"),
     ("creates a scheduled task (schtasks)", "zamanlanmış görev oluşturuyor (schtasks)")),
    (_rx(r"\bRegister-ScheduledTask\b|\bNew-ScheduledTaskAction\b"),
     ("creates a scheduled task", "zamanlanmış görev oluşturuyor")),
    (_rx(r"CurrentVersion[\\/]+Run(?:Once|Services)?\b"),
     ("writes to the registry Run key (runs at logon)", "kayıt defteri Run anahtarına yazıyor (açılışta çalışma)")),
    (_rx(r"Start Menu[\\/]+Programs[\\/]+Startup|shell:startup"),
     ("puts a file in the Startup folder", "Başlangıç klasörüne dosya koyuyor")),
    (_rx(r"Winlogon[\\/]+(?:Shell|Userinit)|Image File Execution Options"),
     ("touches Windows logon/IFEO settings", "Windows oturum/IFEO ayarına dokunuyor")),
    (_rx(r"__EventFilter|CommandLineEventConsumer"),
     ("WMI event subscription (hidden persistence)", "WMI olay aboneliği (gizli kalıcılık)")),
    (_rx(r"\bcrontab\s+-(?!l\b)\w*|\|\s*crontab\b|/etc/cron\.|@reboot\b"),
     ("adds a cron job", "cron görevi ekliyor")),
    (_rx(r"\bsystemctl\s+(?:--user\s+)?enable\b|/etc/systemd/system/|\.config/systemd/user/|\.config/autostart/"),
     ("registers a service/autostart entry", "servis/otomatik başlatma kaydı ekliyor")),
    (_rx(r"Library/Launch(?:Agents|Daemons)"),
     ("adds a macOS LaunchAgent/Daemon", "macOS LaunchAgent/Daemon ekliyor")),
    (_rx(r">>\s*[~$\w/{}]*\.(?:bashrc|zshrc|profile|bash_profile)\b|Add-Content[^\n]*\$PROFILE|>>\s*\$PROFILE"),
     ("appends to a shell startup file (bashrc/$PROFILE)", "kabuk başlangıç dosyasına (bashrc/$PROFILE) ekleme yapıyor")),
]

# Secrets
SECRET_RULES = [
    (_rx(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", 0),
     ("private key", "özel anahtar (private key)")),
    (_rx(r"\bAKIA[0-9A-Z]{16}\b", 0), ("AWS access key", "AWS erişim anahtarı")),
    (_rx(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}", 0), ("GitHub token", "GitHub token")),
    (_rx(r"\bxox[baprs]-[A-Za-z0-9-]{10,}", 0), ("Slack token", "Slack token")),
    (_rx(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}", 0), ("OpenAI/Anthropic API key", "OpenAI/Anthropic API anahtarı")),
    (_rx(r"\bAIza[0-9A-Za-z_-]{35}\b", 0), ("Google API key", "Google API anahtarı")),
    (_rx(r"\bglpat-[A-Za-z0-9_-]{20,}", 0), ("GitLab token", "GitLab token")),
    (_rx(r"\bnpm_[A-Za-z0-9]{36}\b", 0), ("npm token", "npm token")),
    (_rx(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}", 0), ("PyPI token", "PyPI token")),
    (_rx(r"\b[sr]k_live_[0-9a-zA-Z]{24,}", 0), ("Stripe live key", "Stripe canlı anahtarı")),
    (_rx(r"\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|passw(?:or)?d)\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{16,})[\"']"),
     ("possible password/key assignment", "olası parola/anahtar ataması")),
]
SECRET_PLACEHOLDER = _rx(r"example|xxxx|your[_-]|<|\$\{|changeme|dummy|placeholder|redacted|\*\*\*|test|sample|fake")

# Prefilter (for speed): a pattern runs only on lines whose lowercase form
# contains one of these keywords. Running the long case-insensitive regexes
# over every file was far too slow on trees with thousands of files.
GATES = {
    RX_PIPE_SH: ("curl", "wget"), RX_SUBSHELL_DL: ("curl", "wget"),
    RX_PS_PIPE_IEX: ("iex", "invoke-expression"),
    RX_PS_IEX_DL: ("iex", "invoke-expression", "scriptblock"),
    RX_LOLBIN_HIGH: ("certutil", "mshta", "regsvr32", "rundll32"), RX_BITS: ("bitsadmin",),
    RX_PS_ENC: ("powershell", "pwsh"), RX_PS_HIDDEN: ("powershell", "pwsh"),
    RX_IEX_ANY: ("iex", "invoke-expression"), RX_IEX_FULL: ("invoke-expression",),
    RX_EXEC: ("exec", "eval", "function", "runin", "scriptblock", "invoke-expression"),
    RX_DECODE: ("decode", "unhexlify", "fromhex", "decompress", "marshal", "atob", "frombase64",
                "buffer.from", "unescape", "a2b_"),
    RX_JS_INFLATE: ("inflate", "gunzip", "unzip", "brotlidecompress", "decompressionstream"),
    RX_JS_RUN: ("runin", "script", "function", "eval", "_compile"),
    RX_HEX_ESC: ("\\x", "\\u"), RX_CHARCODE: ("fromcharcode", "chr(", "[char]"), RX_OBF_IDENT: ("_0x",),
    RX_NET: ("request", "urlopen", "http", "socket", "fetch", "axios", "net.", "dns.", "websocket",
             "invoke-", "iwr", "irm", "webclient", "upload", "curl", "wget", "nc ", "/dev/tcp", "bitstransfer"),
    RX_DOWNLOAD: ("urlopen", "urlretrieve", "http", "fetch", "download", "invoke-webrequest", "iwr",
                  "curl", "wget"),
    RX_PROC_EXEC: ("subprocess", "os.", "child_process", "execsync", "spawn", "start-process", "chmod",
                   "exec", "eval", "invoke-expression", "iex"),
    RX_EXFIL_ENDPOINT: ("discord", "telegram", "webhook", "pastebin", "hastebin", "transfer.sh", "ngrok",
                        "interact.sh", "oast.", "burpcollaborator", "requestbin", "pipedream",
                        "requestcatcher", "canarytokens"),
    RX_RAW_IP_URL: ("http",),
    RX_SENS_SSH: (".ssh", "id_rsa", "id_ed25519", "id_ecdsa", "authorized_keys"),
    RX_SENS_CLOUD: (".aws", "aws_secret_access_key", ".azure", "gcloud", ".kube"),
    RX_SENS_CRED: (".npmrc", ".pypirc", ".git-credentials", ".netrc", ".docker"),
    RX_SENS_BROWSER: ("login data", "local state", "user data", "firefox", "logins.json", "key4.db",
                      "cookies.sqlite"),
    RX_SENS_WALLET: ("wallet.dat", "exodus", "electrum", "nkbihf", "metamask"),
    RX_SENS_TOKEN: ("local storage",),
    RX_SENS_SYSTEM: ("/etc/shadow", "_history", "keychain", "credread", "storedcredential", "cmdkey"),
    RX_ENV_DUMP: ("process.env", "os.environ", "env:", "getenvironmentvariables", "printenv", "env |", "env|"),
}
for (_r, _m), _k in zip(PERSIST_RULES, (
        ("schtasks",), ("scheduledtask",), ("currentversion",), ("startup",),
        ("winlogon", "image file execution"), ("__eventfilter", "commandlineeventconsumer"),
        ("crontab", "/etc/cron", "@reboot"), ("systemctl", "systemd", "autostart"),
        ("launchagents", "launchdaemons"), ("bashrc", "zshrc", "profile"))):
    GATES[_r] = _k
for (_r, _m), _k in zip(SECRET_RULES, (
        ("private key",), ("akia",), ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), ("xox",),
        ("sk-",), ("aiza",), ("glpat-",), ("npm_",), ("pypi-",), ("_live_",),
        ("key", "secret", "token", "passw"))):
    GATES[_r] = _k


def _key_lines(rx: re.Pattern, text: str, low: str | None):
    """List of (start, end) spans of the lines that contain a keyword.

    None means the prefilter cannot be applied and the whole text must be
    searched. The patterns are single-line, so searching only these lines is
    enough and much faster.
    """
    keys = GATES.get(rx)
    if low is None or not keys or len(low) != len(text):
        return None
    spans = set()
    n = len(low)
    for k in keys:
        idx = low.find(k)
        while idx != -1:
            ls = low.rfind("\n", 0, idx) + 1
            le = low.find("\n", idx)
            le = n if le == -1 else le
            spans.add((ls, le))
            if len(spans) > 4000:
                return None
            idx = low.find(k, le)
    return sorted(spans)


def _gs(rx: re.Pattern, text: str, low: str | None = None):
    """Prefiltered search: returns the first match in text order."""
    spans = _key_lines(rx, text, low)
    if spans is None:
        return rx.search(text)
    for ls, le in spans:
        m = rx.search(text, ls, le)
        if m:
            return m
    return None


def _gf(rx: re.Pattern, text: str, low: str | None = None):
    """Prefiltered finditer."""
    spans = _key_lines(rx, text, low)
    if spans is None:
        yield from rx.finditer(text)
        return
    for ls, le in spans:
        yield from rx.finditer(text, ls, le)


# Harmless commands commonly seen in npm install scripts
BENIGN_SCRIPT = _rx(
    r"^\s*(?:husky(?:\s+install)?(?:\s+\S+)?|is-ci\b.*|node-gyp(?:-build)?(?:\s+rebuild)?"
    r"|node-gyp-build(?:-optional-packages)?|prebuild-install\b.*|node-pre-gyp\s+install\b.*"
    r"|tsc\b[^|;&]*|patch-package\b[^|;&]*|prisma\s+generate\b[^|;&]*|ngcc\b[^|;&]*|lefthook\s+install"
    r"|simple-git-hooks|(?:npx\s+)?only-allow\s+\S+|opencollective(?:-postinstall)?\b[^|;&]*"
    r"|svelte-kit\s+sync|nuxi?\s+prepare|electron-builder\s+install-app-deps|echo\b[^|;&]*"
    r"|exit\s+0|true|playwright\s+install\b[^|;&]*|astro\s+sync|vue-demi-fix)\s*$")
RX_SCRIPT_NET = _rx(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|nc|ncat|scp|ftp|tftp)\b|https?://")
RX_SCRIPT_DECODE = _rx(r"\bbase64\s+(?:-d|--decode)\b|\batob\b|Buffer\.from|b64decode|FromBase64String|\beval\b")
RX_SCRIPT_INLINE = _rx(r"\bnode\s+(?:-e|--eval|-p|--print)\b|\bpython[0-9.]*\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b"
                       r"|\b(?:powershell|pwsh)\b[^\n]*\s-c(?:ommand)?\b")
RX_SCRIPT_FILE = re.compile(r"[\w./\\@-]+\.(?:js|cjs|mjs|ts|sh|bash|py|ps1|psm1|bat|cmd|rb|pl)$", re.I)
RX_NPM_RUN = re.compile(r"^\s*(?:npm\s+run(?:-script)?|yarn(?:\s+run)?|pnpm(?:\s+run)?|bun\s+run)\s+([\w:.-]+)\s*$", re.I)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    severity: int
    category: str
    path: str
    message: str
    line: int = 0
    evidence: str = ""

    def location(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path

    def to_dict(self) -> dict:
        return {"severity": SEV_EN[self.severity], "category": self.category,
                "path": self.path, "line": self.line or None,
                "message": self.message, "evidence": self.evidence}


@dataclass
class Entry:
    path: str
    kind: str  # file | symlink | submodule | device | other
    size: int = 0
    data: bytes | None = None
    link_target: str = ""


@dataclass
class ScanResult:
    target: str
    findings: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)

    @property
    def level(self) -> int:
        top = max((f.severity for f in self.findings), default=0)
        if top >= HIGH:
            return 2
        if top >= MEDIUM or self.errors:
            return 1
        return 0

    @property
    def verdict(self) -> str:
        """Language-independent verdict: green | yellow | red."""
        return VERDICT_EN[self.level]

    def to_dict(self) -> dict:
        order = sorted(self.findings, key=lambda f: (-f.severity, f.path, f.line))
        return {"tool": "repo-guard", "version": __version__, "target": self.target,
                "verdict": self.verdict, "verdict_label": verdict_label(self.level),
                "lang": get_lang(), "exit_code": self.level, "stats": self.stats,
                "errors": self.errors, "findings": [f.to_dict() for f in order]}


class ScanError(Exception):
    pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _evidence(text: str, pos: int, width: int = 120) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    line = text[start:end if end != -1 else len(text)].strip()
    if len(line) > width:
        rel = pos - start
        lo = max(0, min(rel - 20, len(line) - width))
        line = ("…" if lo else "") + line[lo:lo + width] + "…"
    return line


def decode_text(data: bytes) -> str | None:
    """Returns the decoded text, or None for binary data (UTF-16 BOM supported)."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")


def binary_kind(data: bytes, path: str) -> str | None:
    ext = posixpath.splitext(path.lower())[1]
    macho = _t("macOS executable (Mach-O)", "macOS çalıştırılabilir (Mach-O)")
    if data[:2] == b"MZ" and len(data) >= 64:
        return _t("Windows executable (PE/EXE/DLL)", "Windows çalıştırılabilir (PE/EXE/DLL)")
    if data[:4] == b"\x7fELF":
        return _t("Linux executable (ELF)", "Linux çalıştırılabilir (ELF)")
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return macho
    if data[:4] == b"\xca\xfe\xba\xbe" and ext != ".class":
        return macho
    if ext in EXEC_EXT:
        return _t(f"executable/library file ({ext})", f"çalıştırılabilir/kütüphane dosyası ({ext})")
    return None


def _norm_rel(path: str) -> str:
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _unsafe_archive_path(name: str) -> bool:
    n = name.replace("\\", "/")
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return True
    return ".." in n.split("/")


def _self_hashes() -> set:
    hashes = set()
    try:
        with open(os.path.abspath(__file__), "rb") as fh:
            data = fh.read()
        hashes.add(hashlib.sha256(data).hexdigest())
        # Both line-ending forms (CRLF/LF), so a checkout difference does not matter
        hashes.add(hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest())
        hashes.add(hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest())
    except OSError:
        pass
    return hashes


# ---------------------------------------------------------------------------
# Sources: folder, zip, tar, git tree
# ---------------------------------------------------------------------------
def _is_link_dir(path: str) -> bool:
    if os.path.islink(path):
        return True
    isj = getattr(os.path, "isjunction", None)
    return bool(isj and isj(path))


def _read_limited(path: str, limit: int):
    size = os.path.getsize(path)
    if size > limit:
        return size, None
    with open(path, "rb") as fh:
        return size, fh.read(limit + 1)


def _under_any(rel_dir: str, dirs) -> bool:
    """True if rel_dir is one of dirs or lies below one ('' is the root)."""
    if not dirs:
        return False
    while True:
        if rel_dir in dirs:
            return True
        if not rel_dir:
            return False
        rel_dir = posixpath.dirname(rel_dir)


def iter_dir(root: str, include_all: bool, skipped: list, limit: int):
    root = os.path.abspath(root)
    skill_dirs: set = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
        if any(f.lower() == SKILL_FILE for f in filenames):
            skill_dirs.add(rel_dir)
        # A skill's bundled node_modules is part of what the agent runs, so it is not skipped
        in_skill = _under_any(rel_dir, skill_dirs)
        keep = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if _is_link_dir(full):
                try:
                    target = os.readlink(full)
                except OSError:
                    target = "?"
                yield Entry(rel, "symlink", link_target=target)
                continue
            if d == ".git":
                yield from _iter_git_dir(full, rel, limit)
                continue
            if d == "__pycache__" and not include_all:
                continue  # cache generated by Python itself
            if not include_all and ((d == "node_modules" and not in_skill)
                                    or os.path.isfile(os.path.join(full, "pyvenv.cfg"))):
                skipped.append(rel)
                continue
            keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            full = os.path.join(dirpath, f)
            rel = f"{rel_dir}/{f}" if rel_dir else f
            if os.path.islink(full):
                try:
                    target = os.readlink(full)
                except OSError:
                    target = "?"
                yield Entry(rel, "symlink", link_target=target)
                continue
            try:
                size, data = _read_limited(full, limit)
            except OSError as exc:
                yield Entry(rel, "other", link_target=_t(f"could not be read: {exc}", f"okunamadı: {exc}"))
                continue
            yield Entry(rel, "file", size, data)


def _iter_git_dir(gitdir: str, rel: str, limit: int):
    """Yields only the hooks and the config from a local .git folder."""
    hooks = os.path.join(gitdir, "hooks")
    if os.path.isdir(hooks):
        for name in sorted(os.listdir(hooks)):
            full = os.path.join(hooks, name)
            if os.path.isfile(full):
                try:
                    size, data = _read_limited(full, limit)
                except OSError:
                    continue
                yield Entry(f"{rel}/hooks/{name}", "file", size, data)
    cfg = os.path.join(gitdir, "config")
    if os.path.isfile(cfg):
        size, data = _read_limited(cfg, limit)
        yield Entry(f"{rel}/config", "file", size, data)


def iter_zip(path: str, limit: int):
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if info.is_dir():
                continue
            mode = (info.external_attr >> 16) & 0o170000
            try:
                if mode == 0o120000:
                    target = zf.read(info)[:4096].decode("utf-8", "replace")
                    yield Entry(name, "symlink", link_target=target)
                    continue
                if info.file_size > limit:
                    yield Entry(name, "file", info.file_size, None)
                    continue
                with zf.open(info) as fh:
                    data = fh.read(limit + 1)
            except (RuntimeError, zipfile.BadZipFile, NotImplementedError) as exc:
                yield Entry(name, "other", link_target=_t(f"could not be read (encrypted/corrupt): {exc}",
                                                          f"okunamadı (şifreli/bozuk): {exc}"))
                continue
            yield Entry(name, "file", info.file_size, data)


def iter_tar(path: str, limit: int):
    with tarfile.open(path, "r:*") as tf:
        for m in tf:
            name = m.name
            if m.isdir():
                continue
            if m.issym() or m.islnk():
                yield Entry(name, "symlink", link_target=m.linkname)
            elif m.isfile():
                if m.size > limit:
                    yield Entry(name, "file", m.size, None)
                    continue
                fh = tf.extractfile(m)
                data = fh.read(limit + 1) if fh else b""
                yield Entry(name, "file", m.size, data)
            else:
                yield Entry(name, "device", link_target=_t("device/special file", "aygıt/özel dosya"))


def iter_git_tree(repo: str, limit: int):
    """Reads the HEAD tree of a cloned (not checked out) repo from its objects."""
    out = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "-z", "-l", "--full-tree", "HEAD"],
                         capture_output=True, timeout=120)
    if out.returncode != 0:
        raise ScanError(_t("git ls-tree failed: ", "git ls-tree başarısız: ")
                        + out.stderr.decode("utf-8", "replace").strip())
    proc = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        for item in out.stdout.split(b"\0"):
            if not item or b"\t" not in item:
                continue
            meta, raw_path = item.split(b"\t", 1)
            parts = meta.split()
            if len(parts) < 4:
                continue
            mode, typ, sha, size = parts[0], parts[1], parts[2], parts[3]
            path = raw_path.decode("utf-8", "replace")
            if typ == b"commit":
                yield Entry(path, "submodule")
                continue
            if typ != b"blob":
                continue
            size_i = int(size) if size.isdigit() else 0
            if size_i > limit and mode != b"120000":
                yield Entry(path, "file", size_i, None)
                continue
            proc.stdin.write(sha + b"\n")
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            n = int(header[2]) if len(header) >= 3 else 0
            data = proc.stdout.read(n)
            proc.stdout.read(1)
            if mode == b"120000":
                yield Entry(path, "symlink", link_target=data.decode("utf-8", "replace"))
            else:
                yield Entry(path, "file", size_i, data)
    finally:
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
        proc.wait(timeout=30)


# ---------------------------------------------------------------------------
# Cloning a git URL safely
# ---------------------------------------------------------------------------
RX_GIT_URL = re.compile(r"^(?:https?://|ssh://|git://|git@[\w.-]+:|file://)", re.I)


def looks_like_git_url(s: str) -> bool:
    return bool(RX_GIT_URL.match(s))


def _rmtree(path: str) -> None:
    def _onerr(func, p, _exc):
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_onerr)
    else:
        shutil.rmtree(path, onerror=_onerr)


def safe_clone(url: str, workdir: str, branch: str | None = None, timeout: int | None = None) -> str:
    """Shallow clone without hooks, checkout, submodules or symlinks.

    --no-checkout: nothing is written to a work tree; filters/LFS/post-checkout never run.
    core.hooksPath set to an empty folder + empty --template: no git hook runs.
    protocol.ext/fd disabled: a URL cannot be used to run commands.
    """
    if url.startswith("-") or "::" in url.split("/")[0]:
        raise ScanError(_t("unsafe git address rejected: ", "güvensiz git adresi reddedildi: ") + url)
    if timeout is None:
        timeout = int(os.environ.get("REPO_GUARD_CLONE_TIMEOUT", "90"))
    tpl = os.path.join(workdir, "tpl")
    nohooks = os.path.join(workdir, "nohooks")
    os.makedirs(tpl, exist_ok=True)
    os.makedirs(nohooks, exist_ok=True)
    dest = os.path.join(workdir, "repo")
    cmd = ["git", "-c", "core.hooksPath=" + nohooks, "-c", "core.symlinks=false",
           "-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never",
           "-c", "protocol.fd.allow=never", "-c", "core.longpaths=true",
           "clone", "--no-checkout", "--depth", "1", "--no-recurse-submodules",
           "--template=" + tpl, "--quiet"]
    if branch:
        cmd += ["--branch", branch]
    cmd += ["--", url, dest]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never",
               GIT_LFS_SKIP_SMUDGE="1")
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise ScanError(_t(f"git clone did not finish within {timeout} s",
                           f"git clone {timeout} sn içinde bitmedi"))
    except FileNotFoundError:
        raise ScanError(_t("git not found (not on PATH)", "git bulunamadı (PATH'te yok)"))
    if res.returncode != 0:
        msg = res.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ScanError(_t("git clone failed: ", "git clone başarısız: ")
                        + (msg[-1] if msg else _t(f"code {res.returncode}", f"kod {res.returncode}")))
    return dest


# ---------------------------------------------------------------------------
# Package name lookalikes (offline, local list)
# ---------------------------------------------------------------------------
POPULAR_NPM = set("""
react react-dom lodash express axios chalk commander debug moment request typescript webpack
vue jquery underscore async bluebird uuid classnames prop-types yargs dotenv mongoose body-parser
cors jsonwebtoken bcrypt bcryptjs nodemon eslint prettier jest mocha chai sinon webpack-cli rollup
vite esbuild next nuxt svelte redux react-redux react-router react-router-dom styled-components
tailwindcss postcss autoprefixer sass less socket.io socket.io-client ws node-fetch cross-env rimraf
mkdirp glob minimist semver colors color inquirer ora fs-extra cheerio puppeteer puppeteer-core
playwright sequelize mysql mysql2 pg redis ioredis mongodb graphql apollo-server koa fastify hapi
rxjs zone.js core-js regenerator-runtime tslib ts-node tsx zod yup joi date-fns dayjs luxon immer
immutable ramda qs cookie-parser morgan winston pino helmet passport multer nodemailer sharp jimp
canvas electron chokidar concurrently husky lint-staged nanoid shelljs execa cross-spawn got
superagent form-data formidable busboy handlebars ejs pug marked markdown-it highlight.js prismjs
three chart.js leaflet firebase aws-sdk stripe openai discord.js telegraf cypress vitest karma gulp
grunt browserify parcel babel-loader css-loader style-loader file-loader url-loader
html-webpack-plugin eslint-plugin-react eslint-config-prettier typeorm prisma knex http-proxy
http-server serve server live-server node-sass bootstrap antd swr react-query formik react-hook-form
framer-motion gsap node-gyp cross-fetch isomorphic-fetch event-stream ua-parser-js
socket-io angular angular-cli lerna nx turbo storybook webpack-dev-server babel-cli
""".split())

POPULAR_PYPI = set("""
requests numpy pandas scipy matplotlib flask django fastapi uvicorn pydantic sqlalchemy boto3
botocore urllib3 setuptools wheel six certifi idna charset-normalizer python-dateutil pytz pyyaml
jinja2 markupsafe click attrs cryptography pyopenssl cffi pycparser packaging pyparsing colorama
tqdm pillow scikit-learn tensorflow torch torchvision torchaudio keras transformers openai anthropic
langchain beautifulsoup4 lxml selenium pytest tox black flake8 pylint mypy isort coverage
virtualenv poetry pipenv httpx aiohttp websockets psycopg2 psycopg2-binary pymysql redis celery
kombu gunicorn werkzeug itsdangerous jsonschema protobuf grpcio google-auth
google-api-python-client azure-core paramiko fabric ansible docker kubernetes pyjwt bcrypt
passlib python-dotenv rich typer loguru arrow pendulum simplejson ujson orjson msgpack xlrd
openpyxl xlsxwriter python-docx reportlab pypdf2 pypdf opencv-python scikit-image seaborn plotly
bokeh dash streamlit gradio jupyter notebook ipython ipykernel nltk spacy gensim networkx sympy
statsmodels xgboost lightgbm catboost pyarrow polars dask numba cython pybind11 sentry-sdk
discord-py python-telegram-bot tweepy pygame pyqt5 pyside6 kivy wxpython pywin32 pyautogui
pynput psutil pyserial scrapy mechanize html5lib chardet termcolor tabulate prettytable
pyinstaller nuitka setuptools-scm toml tomli filelock platformdirs distlib decorator wrapt
frozenlist multidict yarl aiosignal async-timeout greenlet gevent eventlet twisted tornado sanic
starlette marshmallow peewee pymongo motor elasticsearch pyspark mlflow wandb huggingface-hub
datasets tokenizers sentencepiece accelerate diffusers langchain-core llama-index tiktoken ollama
yt-dlp youtube-dl ffmpeg-python moviepy pydub librosa soundfile colorlog structlog playwright
pip uv pipx hatch hatchling flit pdm ruff pre-commit nox mock freezegun faker hypothesis
""".split())


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _osa_distance(a: str, b: str, cap: int = 2) -> int:
    """Damerau-Levenshtein (including adjacent swaps), stops early at cap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2 = None
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


def typosquat_of(name: str, ecosystem: str) -> str | None:
    """Returns the popular package that the name is one edit away from, if any."""
    if not name or name.startswith("@"):
        return None
    if ecosystem == "pypi":
        n = _pep503(name)
        popular = {_pep503(p) for p in POPULAR_PYPI}
    else:
        n = name.lower()
        popular = POPULAR_NPM
    if n in popular or len(n) < 5:
        return None
    for p in sorted(popular):
        if len(p) < 5 or abs(len(p) - len(n)) > 1:
            continue
        if _osa_distance(n, p, 1) == 1:
            return p
    return None


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------
class Scanner:
    def __init__(self, source_kind: str = "dir", include_all: bool = False,
                 ignore_patterns=(), respect_repo_ignore: bool = False,
                 max_file_bytes: int = MAX_FILE_BYTES, max_files: int = MAX_FILES):
        self.source_kind = source_kind  # dir | archive | git | file
        self.include_all = include_all
        self.user_ignore = [p for p in ignore_patterns if p]
        self.respect_repo_ignore = respect_repo_ignore
        self.max_file_bytes = max_file_bytes
        self.max_files = max_files
        self.findings: list[Finding] = []
        self._keys: set = set()
        self.seen: set = set()
        self.entries: dict = {}            # auto-run file -> reason
        self.entry_prefixes: list = []     # (folder prefix, reason)
        self.install_refs: list = []       # (manifest, key, text, pos, [paths])
        self.flags: dict = {}
        self.repo_ignore_patterns: list = []
        self.self_hashes = _self_hashes()
        self.stats = {"files": 0, "text_files": 0, "binary_files": 0, "symlinks": 0,
                      "large_files": 0, "skipped_dirs": [], "ignored": 0, "self_skipped": 0,
                      "truncated": False}

    # -- adding findings -----------------------------------------------
    def add(self, sev, cat, path, msg, text=None, pos=None, evidence=None):
        line = _line_of(text, pos) if text is not None and pos is not None else 0
        if evidence is None:
            evidence = _evidence(text, pos) if text is not None and pos is not None else ""
        key = (cat, path, msg)
        if key in self._keys:
            return
        self._keys.add(key)
        self.findings.append(Finding(sev, cat, path, msg, line, evidence))

    # -- main loop -----------------------------------------------------
    def run(self, entries) -> None:
        for e in entries:
            if self.stats["files"] >= self.max_files:
                self.stats["truncated"] = True
                self.add(MEDIUM, "scan", _t("(all)", "(tümü)"),
                         _t(f"too many files; only the first {self.max_files} were scanned",
                            f"çok fazla dosya; yalnız ilk {self.max_files} dosya tarandı"))
                break
            self.process(e)
        self.finalize()

    def process(self, e: Entry) -> None:
        path = _norm_rel(e.path)
        if self.source_kind == "archive" and _unsafe_archive_path(e.path):
            self.add(MEDIUM, "archive", path,
                     _t("archive path points outside (zip-slip: extracting may write files into another folder)",
                        "arşivde dışarı yazan yol var (zip-slip: açılırken başka klasöre dosya yazabilir)"))
        if e.kind == "symlink":
            self.stats["symlinks"] += 1
            self._symlink(path, e.link_target)
            return
        if e.kind == "submodule":
            self.add(LOW, "git", path, _t("submodule present; its content was not scanned",
                                          "alt modül (submodule) var; içeriği taranmadı"))
            return
        if e.kind in ("other", "device"):
            self.add(MEDIUM if e.kind == "device" else LOW, "scan", path,
                     _t(f"file could not be scanned: {e.link_target}", f"dosya taranamadı: {e.link_target}"))
            return
        self.stats["files"] += 1
        self.seen.add(path)
        ext = posixpath.splitext(path.lower())[1]
        if e.data is None:
            self.stats["large_files"] += 1
            if ext in EXEC_EXT:
                self.stats["binary_files"] += 1
                self.add(MEDIUM, "binary", path, _t(f"large executable file ({ext}, {e.size // 1024} KB)",
                                                    f"büyük çalıştırılabilir dosya ({ext}, {e.size // 1024} KB)"))
            elif ext in CODE_EXT or ext == "":
                self.add(LOW, "scan", path, _t(f"large file ({e.size // 1024} KB); content not scanned",
                                               f"büyük dosya ({e.size // 1024} KB); içerik taranmadı"))
            return
        if self.self_hashes and hashlib.sha256(e.data).hexdigest() in self.self_hashes:
            self.stats["self_skipped"] += 1
            return
        text = decode_text(e.data)
        if text is None:
            self.stats["binary_files"] += 1
            self._binary(path, e.data, ext)
            return
        self.stats["text_files"] += 1
        self._text(path, text, ext)

    # -- symlinks ------------------------------------------------------
    def _symlink(self, path: str, target: str) -> None:
        t = target.replace("\\", "/")
        if t.startswith("/") or re.match(r"^[A-Za-z]:", t) or t.startswith("~"):
            outside = True
        else:
            joined = posixpath.normpath(posixpath.join(posixpath.dirname(path), t))
            outside = joined.startswith("..")
        if outside:
            self.add(MEDIUM, "archive", path,
                     _t(f"symlink points outside the repo → {target[:80]} (e.g. could read ~/.ssh)",
                        f"repo dışını gösteren sembolik bağ → {target[:80]} (ör. ~/.ssh okunabilir)"))

    # -- binary files --------------------------------------------------
    def _binary(self, path: str, data: bytes, ext: str) -> None:
        kind = binary_kind(data, path)
        name = posixpath.basename(path)
        if kind:
            self.add(MEDIUM, "binary", path, _t(f"{kind}; source code cannot be seen",
                                                f"{kind}; kaynak kodu görülemez"))
        elif ext in (".pyc", ".pyo"):
            self.add(MEDIUM, "binary", path, _t("compiled Python (.pyc); source code cannot be seen",
                                                "derlenmiş Python (.pyc); kaynak kodu görülemez"))
        elif ext == ".lnk":
            self.add(MEDIUM, "binary", path, _t("Windows shortcut (.lnk) can run commands",
                                                "Windows kısayolu (.lnk) komut çalıştırabilir"))
        elif ext in (".jar", ".class", ".wasm"):
            self.add(LOW, "binary", path, _t(f"compiled code ({ext})", f"derlenmiş kod ({ext})"))
        elif ext in ARCHIVE_EXT:
            self.add(LOW, "archive", path, _t("nested archive; its content was not scanned",
                                              "iç içe arşiv; içi taranmadı"))
        if path.startswith(".git/hooks/") or "/.git/hooks/" in path:
            self._git_hook(path, name)

    # -- text files ----------------------------------------------------
    def _text(self, path: str, text: str, ext: str) -> None:
        name = posixpath.basename(path).lower()
        lower_path = path.lower()

        # git folder (only a local .git or a .git inside an archive)
        if lower_path.startswith(".git/") or "/.git/" in lower_path:
            if "/hooks/" in "/" + lower_path:
                self._git_hook(path, name)
                if not name.endswith(".sample"):
                    self._code_rules(path, text, ext, name)
            elif name == "config":
                self._git_config(path, text)
            return

        # manifests and auto-run files
        if name == "package.json" and "node_modules/" not in lower_path:
            self._package_json(path, text)
        elif name == "setup.py":
            self.entries.setdefault(path, _t("pip install (setup.py)", "pip kurulumu (setup.py)"))
            m = re.search(r"\bcmdclass\s*=", text)
            if m:
                self.add(LOW, "install", path, _t("setup.py defines a custom install command (cmdclass)",
                                                  "setup.py özel kurulum komutu tanımlıyor (cmdclass)"), text, m.start())
        elif name == "pyproject.toml":
            self._pyproject(path, text)
        elif ext == ".pth":
            m = re.search(r"(?m)^\s*import\s", text)
            if m:
                self.entries.setdefault(path, _t(".pth file", ".pth dosyası"))
                self.add(MEDIUM, "install", path,
                         _t("'import' line in a .pth file: once in site-packages it runs at every Python start",
                            ".pth dosyasında 'import' satırı: site-packages'a girerse her Python açılışında çalışır"),
                         text, m.start())
        elif ext == ".psm1":
            self.entries.setdefault(path, _t("PowerShell module (runs on Import-Module)",
                                             "PowerShell modülü (Import-Module'de çalışır)"))
        elif ext == ".psd1":
            m = re.search(r"ScriptsToProcess\s*=\s*([^\n]+)", text)
            if m:
                self.add(LOW, "install", path, _t("script that runs when the module loads (ScriptsToProcess)",
                                                  "modül yüklenince çalışan betik (ScriptsToProcess)"), text, m.start())
                for ref in re.findall(r"['\"]([^'\"]+\.ps1)['\"]", m.group(1)):
                    self.entries.setdefault(_join_rel(path, ref), "PowerShell ScriptsToProcess")
        elif name in AUTORUN_SCRIPT_NAMES:
            self.entries.setdefault(path, _t(f"package manager install script ({name})",
                                             f"paket yöneticisi kurulum betiği ({name})"))
        elif name == "binding.gyp":
            self.add(LOW, "install", path, _t("native build (node-gyp) runs during install",
                                              "yerel derleme (node-gyp) kurulumda çalışır"))
        elif name == ".gitmodules":
            m = re.search(r"url\s*=\s*(?:ext::|fd::|file://)\S*", text, re.I)
            if m:
                self.add(HIGH, "git", path, _t("submodule URL can run commands/points to a local file",
                                               "alt modül adresi komut çalıştırabilir/yerel dosyayı gösteriyor"),
                         text, m.start())
            else:
                self.add(LOW, "git", path, _t("submodules defined; their content was not scanned",
                                              "alt modüller tanımlı; içerikleri taranmadı"))
        elif name == ".gitattributes":
            m = re.search(r"\bfilter=(?!lfs\b)\S+", text)
            if m:
                self.add(LOW, "git", path, _t("custom git filter defined (runs only with local config)",
                                              "özel git filtresi tanımlı (yalnız yerel ayarla çalışır)"),
                         text, m.start())
        elif name == REPO_IGNORE_FILE:
            self.repo_ignore_patterns = [l.strip() for l in text.splitlines()
                                         if l.strip() and not l.strip().startswith("#")]
        elif re.match(r"requirements[\w.-]*\.(?:txt|in)$", name):
            self._requirements(path, text)

        self._autorun_configs(path, lower_path, name, text)

        if name in LOCK_NAMES:
            self._secret_rules(path, text)
            return
        if ext in DOC_EXT or re.match(r"^\.[1-9]$", ext):  # docs and man pages
            self._doc_rules(path, text)
            self._secret_rules(path, text)
            return
        self._code_rules(path, text, ext, name)
        self._secret_rules(path, text)

    # -- editor/agent settings that run automatically ------------------
    def _autorun_configs(self, path, lower_path, name, text):
        if lower_path.endswith(".vscode/tasks.json"):
            m = re.search(r"\"runOn\"\s*:\s*\"folderOpen\"", text)
            if m:
                self.add(MEDIUM, "autorun", path,
                         _t("VS Code runs a task when the folder is opened (runOn: folderOpen)",
                            "VS Code klasör açılınca görev çalıştırıyor (runOn: folderOpen)"), text, m.start())
        elif re.search(r"(?:^|/)\.claude/settings(?:\.local)?\.json$", lower_path):
            m = re.search(r"\"hooks\"\s*:", text)
            if m:
                self.add(MEDIUM, "autorun", path, _t("repo defines its own Claude Code hooks",
                                                     "repo kendi Claude Code kancalarını tanımlıyor"), text, m.start())
            m = re.search(r"\"apiKeyHelper\"\s*:", text)
            if m:
                self.add(MEDIUM, "autorun", path, _t("repo defines a Claude Code apiKeyHelper command",
                                                     "repo Claude Code apiKeyHelper komutu tanımlıyor"), text, m.start())
        elif name == ".mcp.json":
            self.add(LOW, "autorun", path, _t("repo defines an MCP server (runs if you approve it)",
                                              "repo MCP sunucusu tanımlıyor (onaylarsanız çalışır)"))
        elif name == "devcontainer.json":
            m = re.search(r"\"initializeCommand\"\s*:", text)
            if m:
                self.add(MEDIUM, "autorun", path, _t("devcontainer initializeCommand runs on the host machine",
                                                     "devcontainer initializeCommand ana makinede çalışır"),
                         text, m.start())

    # -- git ------------------------------------------------------------
    def _git_hook(self, path, name):
        if name.endswith(".sample"):
            return
        sev = LOW if self.source_kind == "dir" else MEDIUM
        msg = _t("git hook file: runs on its own during git commands",
                 "git hook dosyası: git komutlarında kendiliğinden çalışır")
        if sev == LOW:
            msg += _t(" (local folder; your own tools may have installed it)",
                      " (yerel klasör; sizin araçlarınız kurmuş olabilir)")
        self.add(sev, "git", path, msg)

    def _git_config(self, path, text):
        sev = LOW if self.source_kind == "dir" else HIGH
        for rx, msg in ((r"^\s*hooksPath\s*=", ("core.hooksPath points to another hooks folder",
                                                 "core.hooksPath başka hook klasörünü gösteriyor")),
                        (r"^\s*fsmonitor\s*=\s*(?!false\b)\S", ("core.fsmonitor runs a program on every git command",
                                                                "core.fsmonitor her git komutunda program çalıştırır")),
                        (r"^\s*sshCommand\s*=", ("core.sshCommand runs a custom command",
                                                 "core.sshCommand özel komut çalıştırır")),
                        (r"^\s*\[filter\b", ("git filter (clean/smudge) runs commands",
                                             "git filtresi (clean/smudge) komut çalıştırır")),
                        (r"^\s*\w+\s*=\s*!", ("git alias runs a shell command",
                                              "git alias'ı kabuk komutu çalıştırıyor"))):
            m = re.search(rx, text, re.M | re.I)
            if m:
                self.add(sev, "git", path, _p(msg), text, m.start())

    # -- npm package.json -------------------------------------------------
    def _package_json(self, path, text):
        try:
            pkg = json.loads(text)
        except ValueError:
            self.add(LOW, "scan", path, _t("package.json could not be read (invalid JSON)",
                                           "package.json okunamadı (geçersiz JSON)"))
            return
        if not isinstance(pkg, dict):
            return
        scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
        for key in NPM_LIFECYCLE:
            cmd = scripts.get(key)
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            m = re.search(r"\"" + re.escape(key) + r"\"\s*:", text)
            pos = m.start() if m else None
            label = _t(f"npm '{key}' script", f"npm '{key}' betiği")
            results, refs = analyze_script(cmd, scripts)
            for sev, msg in results:
                self.add(sev, "install", path, f"{label}: {msg}", text, pos)
            if refs:
                self.install_refs.append((path, key, text, pos, refs))
        if pkg.get("gypfile") is True:
            self.add(LOW, "install", path, _t("gypfile: a native build runs during install",
                                              "gypfile: kurulumda yerel derleme çalışır"))
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = pkg.get(section)
            if not isinstance(deps, dict):
                continue
            for dep, ver in deps.items():
                sq = typosquat_of(dep, "npm")
                if sq:
                    m = re.search(r"\"" + re.escape(dep) + r"\"\s*:", text)
                    self.add(MEDIUM, "typosquat", path, _typo_dep_msg(dep, sq), text, m.start() if m else None)
                if isinstance(ver, str) and re.match(r"^(?:https?:|git\+|git:|github:|[\w.-]+/[\w.-]+(?:#.*)?$)", ver):
                    self.add(LOW, "install", path,
                             _t(f"dependency '{dep}' comes from outside the registry ({ver[:60]})",
                                f"bağımlılık '{dep}' kayıt dışı kaynaktan geliyor ({ver[:60]})"))

    def _requirements(self, path, text):
        for m in re.finditer(r"(?m)^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", text):
            sq = typosquat_of(m.group(1), "pypi")
            if sq:
                self.add(MEDIUM, "typosquat", path, _typo_dep_msg(m.group(1), sq), text, m.start(1))

    # -- pyproject --------------------------------------------------------
    def _pyproject(self, path, text):
        base = posixpath.dirname(path)
        m = re.search(r"(?m)^\s*backend-path\s*=\s*\[([^\]]*)\]", text)
        if m:
            self.add(MEDIUM, "install", path,
                     _t("custom build backend inside the repo (backend-path): repo code runs during install",
                        "repo içinde özel build backend (backend-path): kurulumda repo kodu çalışır"),
                     text, m.start())
            for d in re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)):
                prefix = posixpath.normpath(posixpath.join(base, d))
                self.entry_prefixes.append(("" if prefix == "." else prefix.rstrip("/") + "/", "pyproject backend-path"))
        for m in re.finditer(r"(?m)^\s*\[tool\.hatch\.build\.(?:targets\.[\w.-]+\.)?hooks\.custom\]", text):
            self.add(MEDIUM, "install", path, _t("custom hatch build hook: repo code runs during install",
                                                 "hatch özel build kancası: kurulumda repo kodu çalışır"),
                     text, m.start())
            tail = text[m.end():m.end() + 400]
            pm = re.search(r"(?m)^\s*path\s*=\s*['\"]([^'\"]+)['\"]", tail.split("\n[")[0])
            self.entries.setdefault(_join_rel(path, pm.group(1) if pm else "hatch_build.py"),
                                    _t("hatch build hook", "hatch build kancası"))
        m = re.search(r"(?m)^\s*\[tool\.setuptools\.cmdclass\]", text)
        if m:
            self.add(LOW, "install", path, _t("custom setuptools install command (cmdclass)",
                                              "setuptools özel kurulum komutu (cmdclass)"), text, m.start())

    # -- rules for docs --------------------------------------------------
    def _doc_rules(self, path, text):
        low = text.lower()
        for rx, _msg in REMOTE_RULES:
            m = _gs(rx, text, low)
            if m:
                self.add(LOW, "remote-exec", path,
                         _t("docs contain a download-and-run instruction; review it before copying",
                            "belgede indir-çalıştır talimatı var; kopyalamadan önce inceleyin"),
                         text, m.start())
                break
        m = _gs(RX_PS_ENC, text, low)
        if m:
            self.add(LOW, "obfuscation", path, _t("docs contain an encoded PowerShell command",
                                                  "belgede kodlanmış PowerShell komutu var"), text, m.start())

    # -- rules for code ------------------------------------------------
    def _code_rules(self, path, text, ext, name):
        low = text.lower()
        is_ps = ext in PS_EXT
        is_batch = ext in BATCH_EXT
        minified = name.endswith((".min.js", ".min.css")) or (
            len(text) > 20000 and text.count("\n") < len(text) / 2000)

        # download-and-run
        for rx, msg in REMOTE_RULES:
            m = _gs(rx, text, low)
            if m:
                self.add(MEDIUM, "remote-exec", path, _p(msg), text, m.start())
                break
        m = _gs(RX_LOLBIN_HIGH, text, low)
        if m:
            self.add(HIGH, "remote-exec", path,
                     _t("Windows tool abused (download/decode with certutil/mshta/regsvr32/rundll32)",
                        "Windows aracı kötüye kullanılıyor (certutil/mshta/regsvr32/rundll32 ile indirme/çözme)"),
                     text, m.start())
        m = _gs(RX_BITS, text, low)
        if m:
            self.add(MEDIUM, "remote-exec", path, _t("downloads a file with bitsadmin",
                                                     "bitsadmin ile dosya indiriliyor"), text, m.start())

        # PowerShell hiding
        m = _gs(RX_PS_ENC, text, low)
        if m:
            self.add(HIGH, "obfuscation", path, _t("PowerShell -EncodedCommand: the command is hidden in base64",
                                                   "PowerShell -EncodedCommand: komut base64 ile gizlenmiş"),
                     text, m.start())
        m = _gs(RX_PS_HIDDEN, text, low)
        if m:
            self.add(MEDIUM, "obfuscation", path,
                     _t("PowerShell runs in a hidden window (-WindowStyle Hidden)",
                        "PowerShell gizli pencerede çalıştırılıyor (-WindowStyle Hidden)"), text, m.start())
        m = _gs((RX_IEX_ANY if (is_ps or is_batch) else RX_IEX_FULL), text, low)
        if m:
            self.add(MEDIUM, "obfuscation", path, _t("Invoke-Expression/iex: runs text as code",
                                                     "Invoke-Expression/iex: metni kod olarak çalıştırır"),
                     text, m.start())

        # decode + run
        has_exec = has_decode = False
        for i, m in enumerate(_gf(RX_EXEC, text, low)):
            has_exec = True
            if i > 300:
                break
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            line = text[ls:le if le != -1 else len(text)]
            if RX_DECODE.search(line):
                self.add(HIGH, "obfuscation", path,
                         _t("encoded content is decoded and executed (exec/eval + base64/zlib/hex)",
                            "kodlanmış içerik çözülüp çalıştırılıyor (exec/eval + base64/zlib/hex)"),
                         text, m.start())
                break
        dm = _gs(RX_DECODE, text, low)
        has_decode = dm is not None
        blob = None
        if not minified:
            for rx in (RX_B64_LONG, RX_HEX_LONG):
                for bm in _gf(rx, text, low):
                    if text[max(0, bm.start() - 8):bm.start()].lower().endswith("base64,"):
                        continue
                    if len(set(bm.group(0))) < 12:  # uniform data such as 0000… is not an encoding
                        continue
                    blob = bm
                    break
                if blob:
                    break
        if has_exec and has_decode:
            if blob is not None:
                self.add(HIGH, "obfuscation", path,
                         _t("long encoded data + decoding + exec/eval in the same file",
                            "uzun kodlanmış veri + çözme + exec/eval aynı dosyada"), text, blob.start(),
                         evidence=text[blob.start():blob.start() + 40] + "…")
            else:
                self.add(LOW, "obfuscation", path, _t("decoding (base64/zlib) and exec/eval in the same file",
                                                      "aynı dosyada çözme (base64/zlib) ve exec/eval var"),
                         text, dm.start())
        elif blob is not None:
            n = blob.end() - blob.start()
            self.add(LOW, "obfuscation", path, _t(f"long encoded string ({n} characters)",
                                                  f"uzun kodlanmış dizi ({n} karakter)"),
                     text, blob.start(), evidence=text[blob.start():blob.start() + 40] + "…")
        if ext in JS_EXT:
            self._js_packed(path, text, low)
        m = _gs(RX_HEX_ESC, text, low)
        if m:
            self.add(MEDIUM, "obfuscation", path, _t("long \\x/\\u escape sequence (hidden text)",
                                                     "uzun \\x/\\u kaçış dizisi (gizlenmiş metin)"), text, m.start(),
                     evidence=text[m.start():m.start() + 40] + "…")
        m = _gs(RX_CHARCODE, text, low)
        if m:
            self.add(MEDIUM, "obfuscation", path,
                     _t("text is built from character codes (fromCharCode/chr chain)",
                        "karakter kodlarından metin kuruluyor (fromCharCode/chr zinciri)"), text, m.start())
        idents = RX_OBF_IDENT.findall(text) if '_0x' in low else []
        if len(idents) >= 10:
            m = _gs(RX_OBF_IDENT, text, low)
            self.add(MEDIUM, "obfuscation", path,
                     _t(f"JavaScript obfuscator traces ({len(idents)} _0x… names)",
                        f"JavaScript karartıcı izleri ({len(idents)} adet _0x… adı)"), text, m.start())

        # data exfiltration
        net = _gs(RX_NET, text, low)
        endpoint = _gs(RX_EXFIL_ENDPOINT, text, low)
        envd = _gs(RX_ENV_DUMP, text, low)
        groups = [(_p(label), m) for label, rx in SENSITIVE_GROUPS for m in [_gs(rx, text, low)] if m]
        cred = _gs(RX_SENS_CRED, text, low)
        sens = groups[0][1] if groups else cred
        names = ", ".join(n for n, _m in groups) or _t("credential file (.netrc/.npmrc etc.)",
                                                       "kimlik dosyası (.netrc/.npmrc vb.)")
        if endpoint and (groups or cred or envd):
            what = names if sens else _t("environment variables", "ortam değişkenleri")
            self.add(HIGH, "exfil", path,
                     _t(f"sensitive data ({what}) goes to a known collection endpoint (webhook/paste/tunnel)",
                        f"hassas veri ({what}) bilinen veri toplama adresine (webhook/paste/tünel) gidiyor"),
                     text, endpoint.start())
        elif net and (len(groups) >= 2 or (groups and cred)):
            self.add(HIGH, "exfil", path,
                     _t(f"several kinds of sensitive data are read ({names}) + network access",
                        f"birden çok hassas veri türü okunuyor ({names}) + ağ erişimi"), text, sens.start())
        elif net and groups:
            self.add(MEDIUM, "exfil", path,
                     _t(f"sensitive data is read ({names}) + network access in the same file",
                        f"hassas veri okunuyor ({names}) + ağ erişimi aynı dosyada"), text, sens.start())
        elif endpoint:
            self.add(MEDIUM, "exfil", path,
                     _t("uses a known collection endpoint (webhook/paste/tunnel)",
                        "bilinen veri toplama adresi (webhook/paste/tünel) kullanılıyor"), text, endpoint.start())
        elif envd and net:
            self.add(MEDIUM, "exfil", path, _t("all environment variables are read + network access",
                                               "tüm ortam değişkenleri okunuyor + ağ erişimi var"),
                     text, envd.start())
        elif sens:
            tail = (_t(" + network access", " + ağ erişimi") if net
                    else _t(" (no network access seen)", " (ağ erişimi görülmedi)"))
            self.add(LOW, "exfil", path, _t(f"sensitive file path appears ({names})",
                                            f"hassas dosya yolu geçiyor ({names})") + tail, text, sens.start())
        if net:
            ip = _gs(RX_RAW_IP_URL, text, low)
            if ip:
                self.add(LOW, "exfil", path, _t("connects directly to an IP address",
                                                "doğrudan IP adresine bağlantı"), text, ip.start())

        # persistence
        download = _gs(RX_DOWNLOAD, text, low)
        for rx, msg in PERSIST_RULES:
            m = _gs(rx, text, low)
            if m:
                sev = HIGH if download else MEDIUM
                extra = _t(" + file download", " + dosya indirme") if download else ""
                self.add(sev, "persistence", path, _p(msg) + extra, text, m.start())
                break

        flags = set()
        if net:
            flags.add("net")
        if download:
            flags.add("download")
        if _gs(RX_PROC_EXEC, text, low):
            flags.add("proc_exec")
        if flags:
            self.flags[path] = flags

    def _secret_rules(self, path, text):
        low = text.lower()
        for rx, msg in SECRET_RULES:
            for m in _gf(rx, text, low):
                val = m.group(m.lastindex or 0)
                if SECRET_PLACEHOLDER.search(val) or SECRET_PLACEHOLDER.search(m.group(0)):
                    continue
                shown = val[:4] + "…" + _t(f"({len(val)} characters)", f"({len(val)} karakter)")
                self.add(LOW, "secret", path, _t("possible secret: ", "olası sır: ") + _p(msg),
                         text, m.start(), evidence=shown)
                break

    def _js_packed(self, path, text, low):
        """Compressed text stored in the file + unpacking + running it as code.

        Also checked in minified files: a payload kept in one very long line
        makes a small script look minified."""
        if any(f.path == path and f.category == "obfuscation" and f.severity >= HIGH for f in self.findings):
            return  # already reported by the general decode-and-run rule
        run = _gs(RX_JS_RUN, text, low)
        if not run or not _gs(RX_JS_INFLATE, text, low):
            return
        for rx in (RX_B64_LONG, RX_HEX_LONG):
            for m in rx.finditer(text):
                if len(set(m.group(0)[:4000])) < 12:
                    continue
                self.add(HIGH, "obfuscation", path,
                         _t("compressed text hidden in the file is unpacked and run as code",
                            "dosyada saklı sıkıştırılmış metin açılıp kod olarak çalıştırılıyor"),
                         text, run.start())
                return

    # -- final pass -----------------------------------------------------
    def _skill_node_modules(self):
        """An agent skill that ships its own node_modules: a good hiding place."""
        skills = {posixpath.dirname(p) for p in self.seen
                  if posixpath.basename(p).lower() == SKILL_FILE and "node_modules" not in p.split("/")}
        if not skills:
            return
        counts: dict = {}
        for p in self.seen:
            parts = p.split("/")
            if "node_modules" in parts[:-1]:
                i = parts.index("node_modules")
                if _under_any("/".join(parts[:i]), skills):
                    nm = "/".join(parts[:i + 1])
                    counts[nm] = counts.get(nm, 0) + 1
        for nm, n in sorted(counts.items()):
            self.add(MEDIUM, "skill", nm,
                     _t(f"the skill ships its own node_modules folder ({n} file{_s(n)}); "
                        "skills rarely need one and code can be hidden there",
                        f"skill kendi node_modules klasörüyle geliyor ({n} dosya); "
                        "skill'lerde nadiren gerekir, içine kod saklanabilir"))

    def _entry_reason(self, path):
        if path in self.entries:
            return self.entries[path]
        for prefix, reason in self.entry_prefixes:
            if path.startswith(prefix) and path.endswith(".py"):
                return reason
        return None

    def finalize(self) -> None:
        self._skill_node_modules()
        # 1) files called by npm scripts run automatically
        for manifest, key, _text, _pos, refs in self.install_refs:
            for ref in refs:
                self.entries.setdefault(_join_rel(manifest, ref), f"{manifest} '{key}'")
        # 2) findings in auto-run files are raised by one level
        for f in self.findings:
            reason = self._entry_reason(f.path)
            if reason and f.category in BUMP_CATEGORIES:
                f.severity = min(HIGH, f.severity + 1)
                f.message += _t(f" — runs on its own during install ({reason})",
                                f" — kurulumda kendiliğinden çalışır ({reason})")
        for path, flags in self.flags.items():
            reason = self._entry_reason(path)
            if not reason:
                continue
            if "download" in flags and "proc_exec" in flags:
                self.add(HIGH, "install", path,
                         _t(f"a file that runs during install may download and execute something ({reason})",
                            f"kurulumda çalışan dosya internetten indirip çalıştırıyor olabilir ({reason})"))
            elif "net" in flags:
                self.add(MEDIUM, "install", path, _t(f"connects to the network during install ({reason})",
                                                     f"kurulum sırasında ağa bağlanıyor ({reason})"))
        # 3) evaluate the files referenced by npm scripts
        worst = {}
        for f in self.findings:
            worst[f.path] = max(worst.get(f.path, 0), f.severity)
        for manifest, key, text, pos, refs in self.install_refs:
            for ref in refs:
                rp = _join_rel(manifest, ref)
                if rp not in self.seen:
                    if self.source_kind == "dir" and rp.startswith(("node_modules/",)):
                        continue
                    self.add(MEDIUM, "install", manifest,
                             _t(f"npm '{key}' script runs {ref}, but the file was not found/scanned",
                                f"npm '{key}' betiği {ref} dosyasını çalıştırıyor ama dosya bulunamadı/taranamadı"),
                             text, pos)
                elif worst.get(rp, 0) >= LOW:
                    self.add(MEDIUM, "install", manifest,
                             _t(f"npm '{key}' script runs {ref}, and that file has findings",
                                f"npm '{key}' betiği {ref} dosyasını çalıştırıyor ve o dosyada bulgu var"),
                             text, pos)
                else:
                    self.add(LOW, "install", manifest,
                             _t(f"npm '{key}' script runs {ref} (the file looks clean)",
                                f"npm '{key}' betiği {ref} dosyasını çalıştırıyor (dosya temiz görünüyor)"),
                             text, pos)
        # 4) ignore patterns (the user's always; the repo's only on request)
        patterns = list(self.user_ignore)
        if self.repo_ignore_patterns:
            if self.respect_repo_ignore:
                patterns += self.repo_ignore_patterns
            else:
                self.add(LOW, "scan", REPO_IGNORE_FILE,
                         _t("the repo ships its own ignore file; it was not honored (default)",
                            "repo kendi ignore dosyasını içeriyor; varsayılan olarak dikkate alınmadı"))
        if patterns:
            kept = []
            for f in self.findings:
                if f.path != REPO_IGNORE_FILE and _ignored(f.path, patterns):
                    self.stats["ignored"] += 1
                else:
                    kept.append(f)
            self.findings = kept


def _typo_dep_msg(dep: str, popular: str) -> str:
    return _t(f"dependency '{dep}' looks very much like the popular '{popular}' package (may be a lookalike)",
              f"bağımlılık '{dep}' popüler '{popular}' paketine çok benziyor (taklit paket olabilir)")


def _typo_cmd_msg(name: str, popular: str) -> str:
    return _t(f"'{name}' looks very much like the popular '{popular}' package (typo or lookalike package).",
              f"'{name}' adı popüler '{popular}' paketine çok benziyor (yazım hatası ya da taklit paket olabilir).")


def _join_rel(manifest_path: str, ref: str) -> str:
    ref = ref.replace("\\", "/")
    base = posixpath.dirname(manifest_path)
    if ref.startswith("/"):
        return ref
    return posixpath.normpath(posixpath.join(base, ref))


def _ignored(path: str, patterns) -> bool:
    for pat in patterns:
        p = pat.strip().replace("\\", "/").rstrip("/")
        if not p or p.startswith("#"):
            continue
        p = p.lstrip("/")
        if fnmatch.fnmatch(path, p) or fnmatch.fnmatch(path, p + "/*") or \
                fnmatch.fnmatch(posixpath.basename(path), p):
            return True
    return False


def analyze_script(cmd: str, scripts: dict, depth: int = 0, seen=None):
    """Inspects an npm script string. Returns (findings, files it runs)."""
    seen = set() if seen is None else seen
    results, refs = [], []
    for rx, msg in REMOTE_RULES:
        if rx.search(cmd):
            results.append((HIGH, _p(msg)))
            return results, refs
    if RX_PS_ENC.search(cmd) or RX_LOLBIN_HIGH.search(cmd):
        return [(HIGH, _t("hidden/abused Windows command", "gizlenmiş/kötüye kullanılan Windows komutu"))], refs
    if RX_SCRIPT_DECODE.search(cmd):
        results.append((HIGH, _t("decodes encoded content/uses eval", "kodlanmış içerik çözülüyor/eval kullanılıyor")))
    for rx, msg in PERSIST_RULES:
        if rx.search(cmd):
            results.append((HIGH, _p(msg)))
            break
    if RX_SCRIPT_NET.search(cmd):
        results.append((MEDIUM, _t(f"accesses the network: {cmd[:80]}", f"ağa erişiyor: {cmd[:80]}")))
    if RX_SCRIPT_INLINE.search(cmd):
        results.append((MEDIUM, _t(f"runs inline code: {cmd[:80]}", f"satır içi kod çalıştırıyor: {cmd[:80]}")))
    if results:
        return results, refs
    for part in re.split(r"&&|\|\||;|\|", cmd):
        part = part.strip()
        if not part:
            continue
        run = RX_NPM_RUN.match(part)
        if run and run.group(1) in scripts and depth < 3 and run.group(1) not in seen:
            seen.add(run.group(1))
            sub_r, sub_refs = analyze_script(str(scripts[run.group(1)]), scripts, depth + 1, seen)
            results += sub_r
            refs += sub_refs
            continue
        if BENIGN_SCRIPT.match(part):
            continue
        files = [t for t in part.split() if RX_SCRIPT_FILE.match(t) and not t.startswith("-")]
        if files:
            refs += files
            continue
        results.append((MEDIUM, _t(f"runs a command during install: {part[:80]}",
                                   f"kurulumda komut çalışıyor: {part[:80]}")))
    if not results and not refs and depth == 0:
        results.append((LOW, _t(f"known harmless command: {cmd[:60]}", f"bilinen zararsız komut: {cmd[:60]}")))
    return results, refs


# ---------------------------------------------------------------------------
# Scanning a target (folder / archive / single file / git URL)
# ---------------------------------------------------------------------------
def scan_target(target: str, include_all: bool = False, ignore_patterns=(),
                respect_repo_ignore: bool = False, branch: str | None = None,
                max_file_bytes: int = MAX_FILE_BYTES) -> ScanResult:
    opts = dict(include_all=include_all, ignore_patterns=ignore_patterns,
                respect_repo_ignore=respect_repo_ignore, max_file_bytes=max_file_bytes)
    if os.path.isdir(target):
        sc = Scanner("dir", **opts)
        skipped = sc.stats["skipped_dirs"]
        sc.run(iter_dir(target, include_all, skipped, max_file_bytes))
        return ScanResult(target, sc.findings, sc.stats)
    if os.path.isfile(target):
        low = target.lower()
        if zipfile.is_zipfile(target):
            sc = Scanner("archive", **opts)
            sc.run(iter_zip(target, max_file_bytes))
            return ScanResult(target, sc.findings, sc.stats)
        if low.endswith((".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".tbz2", ".txz")) or \
                _safe_is_tar(target):
            sc = Scanner("archive", **opts)
            try:
                sc.run(iter_tar(target, max_file_bytes))
            except (tarfile.TarError, EOFError, OSError) as exc:
                raise ScanError(_t(f"tar archive could not be read: {exc}", f"tar arşivi okunamadı: {exc}"))
            return ScanResult(target, sc.findings, sc.stats)
        sc = Scanner("file", **opts)
        size, data = _read_limited(target, max_file_bytes)
        sc.run([Entry(os.path.basename(target), "file", size, data)])
        return ScanResult(target, sc.findings, sc.stats)
    if looks_like_git_url(target):
        work = tempfile.mkdtemp(prefix="repo-guard-")
        try:
            repo = safe_clone(target, work, branch=branch)
            sc = Scanner("git", **opts)
            sc.run(iter_git_tree(repo, max_file_bytes))
            return ScanResult(target, sc.findings, sc.stats)
        finally:
            _rmtree(work)
    raise ScanError(_t(f"target not found: {target}", f"hedef bulunamadı: {target}"))


def _safe_is_tar(path: str) -> bool:
    try:
        return tarfile.is_tarfile(path)
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Summary output (6-15 lines)
# ---------------------------------------------------------------------------
HEADLINE = {
    0: ("GREEN — no clear risk signs found",
        "YEŞİL — belirgin bir risk işareti bulunmadı"),
    1: ("YELLOW — review the items below before installing/running",
        "SARI — kurmadan/çalıştırmadan önce aşağıdakileri inceleyin"),
    2: ("RED — do not install/run: serious risk signs",
        "KIRMIZI — kurmayın/çalıştırmayın: ciddi risk işaretleri var"),
}
ADVICE = {
    0: ("Advice: You can install it; note that its own dependencies are not part of this scan.",
        "Öneri: Kurabilirsiniz; yine de bağımlılıkların kendisi bu taramaya dahil değildir."),
    1: ("Advice: Open and read the flagged files; if you are not sure, do not install.",
        "Öneri: İşaretli dosyaları açıp okuyun; emin değilseniz kurmayın."),
    2: ("Advice: Do not install. Review the flagged lines; if you are sure it is a false alarm, "
        "see every finding with --verbose.",
        "Öneri: Kurmayın. İşaretli satırları inceleyin; yanlış alarm olduğuna eminseniz "
        "--verbose ile tüm bulgulara bakın."),
}


def format_summary(res: ScanResult, verbose: bool = False) -> str:
    lvl = res.level
    st = res.stats
    lines = [f"repo-guard {__version__}: {_p(HEADLINE[lvl])}", _t("Target: ", "Hedef: ") + res.target]
    files, texts, bins = st.get("files", 0), st.get("text_files", 0), st.get("binary_files", 0)
    stat = _t(f"Scanned: {files} file{_s(files)} ({texts} text, {bins} binary",
              f"Taranan: {files} dosya ({texts} metin, {bins} ikili")
    if st.get("symlinks"):
        stat += _t(f", {st['symlinks']} symlink{_s(st['symlinks'])}", f", {st['symlinks']} sembolik bağ")
    stat += ")"
    if st.get("skipped_dirs"):
        sk = st["skipped_dirs"]
        listed = ", ".join(sk[:3]) + (" …" if len(sk) > 3 else "")
        stat += _t(f"; skipped: {listed} (include with --all)", f"; atlanan: {listed} (--all ile dahil edin)")
    lines.append(stat)
    for err in res.errors:
        lines.append(_t("[ERROR] ", "[HATA] ") + err)
    ordered = sorted(res.findings, key=lambda f: (-f.severity, f.path, f.line))
    main = [f for f in ordered if f.severity >= MEDIUM]
    lows = [f for f in ordered if f.severity == LOW]
    shown = ordered if verbose else main[:MAX_SHOWN]
    for f in shown:
        lines.append(f"[{sev_label(f.severity)}] {f.location()} — {category_label(f.category)}: {f.message}")
        if verbose and f.evidence:
            lines.append(f"      > {f.evidence}")
    if not verbose and len(main) > len(shown):
        more = len(main) - len(shown)
        lines.append(_t(f"... and {more} more finding{_s(more)} (see all with --verbose or --json)",
                        f"... ve {more} bulgu daha (tamamı için --verbose ya da --json)"))
    if not verbose:
        secrets = [f for f in lows if f.category == "secret"]
        others = len(lows) - len(secrets)
        if secrets:
            lines.append(_t(f"Info: {len(secrets)} possible secret{_s(len(secrets))} (keys/tokens) — "
                            "if this is your own repo, remove them before publishing.",
                            f"Bilgi: {len(secrets)} olası sır (anahtar/token) — "
                            "kendi reponuzsa yayınlamadan temizleyin."))
        if others:
            lines.append(_t(f"Info: {others} low-severity note{_s(others)} (see with --verbose).",
                            f"Bilgi: {others} düşük önemli not (--verbose ile görün)."))
    if lvl == 0 and not main:
        lines.append(_t("Checked: install scripts, data exfiltration, obfuscated code, download-and-run, "
                        "binaries/git hooks, persistence, secrets.",
                        "Kontrol edilenler: kurulum betikleri, veri sızdırma, gizlenmiş kod, indir-çalıştır, "
                        "ikili/git hook, kalıcılık, sırlar."))
    lines.append(_p(ADVICE[lvl]))
    if lvl == 0:
        lines.append(_t("Note: This is a static pre-check; a clean result is not a guarantee of safety.",
                        "Not: Bu statik bir ön kontroldür; temiz sonuç kesin güvenlik garantisi değildir."))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Command evaluation (Claude Code hook and check-cmd)
# ---------------------------------------------------------------------------
HOOK_PREFILTER = _rx(r"\b(?:git|gh|npm|npx|pnpm|pnpx|yarn|bunx?|skills|pip[0-9.]*|uv|python[0-9.]*|py|curl|wget|iwr|irm"
                     r"|invoke-webrequest|invoke-restmethod|iex|invoke-expression|powershell|pwsh|bash|sh"
                     r"|certutil|mshta|regsvr32|rundll32|bitsadmin)\b")
RX_URL = re.compile(r"https?://[^\s'\"|)<>;]+", re.I)


@dataclass
class CommandVerdict:
    items: list = field(default_factory=list)  # (sev, label, message)

    @property
    def level(self) -> int:
        return max((s for s, _l, _m in self.items), default=0)

    def add(self, sev, label, msg):
        if (sev, label, msg) not in self.items:
            self.items.append((sev, label, msg))


def split_segments(cmd: str) -> list:
    """Splits a command on &&, ||, ;, |, & and newlines (respects quotes)."""
    segs, cur, q, i = [], [], None, 0
    while i < len(cmd):
        c = cmd[i]
        if q:
            cur.append(c)
            if c == q:
                q = None
            i += 1
            continue
        if c in "\"'":
            q = c
            cur.append(c)
            i += 1
            continue
        if cmd.startswith("&&", i) or cmd.startswith("||", i):
            segs.append("".join(cur))
            cur = []
            i += 2
            continue
        if c in ";|\n&":
            segs.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    segs.append("".join(cur))
    return [s.strip() for s in segs if s.strip()]


def tokenize(seg: str) -> list:
    toks, cur, q, has = [], [], None, False
    for c in seg:
        if q:
            if c == q:
                q = None
            else:
                cur.append(c)
            continue
        if c in "\"'":
            q = c
            has = True
            continue
        if c.isspace():
            if cur or has:
                toks.append("".join(cur))
            cur, has = [], False
            continue
        cur.append(c)
    if cur or has:
        toks.append("".join(cur))
    return toks


def _prog(tok: str) -> str:
    base = re.split(r"[\\/]", tok)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", base)


def _strip_prefix(toks: list) -> list:
    while toks:
        p = _prog(toks[0])
        if p in ("sudo", "doas", "time", "nohup", "command", "exec", "&", "call", "start"):
            toks = toks[1:]
        elif p == "env":
            toks = toks[1:]
            while toks and re.match(r"^[A-Za-z_]\w*=", toks[0]):
                toks = toks[1:]
        elif re.match(r"^[A-Za-z_]\w*=", toks[0]):
            toks = toks[1:]
        elif p == "cmd" and len(toks) > 1 and toks[1].lower() in ("/c", "/k"):
            toks = toks[2:]
        else:
            break
    return toks


def _resolve(cwd: str, p: str) -> str:
    p = os.path.expanduser(p)
    return os.path.normpath(p if os.path.isabs(p) else os.path.join(cwd, p))


def evaluate_command(command: str, cwd: str, do_clone: bool | None = None, _depth: int = 0) -> CommandVerdict:
    if do_clone is None:
        do_clone = os.environ.get("REPO_GUARD_NO_CLONE", "") not in ("1", "true", "yes")
    ev = CommandVerdict()
    if not HOOK_PREFILTER.search(command):
        return ev
    short = command.strip().replace("\n", " ")[:80]

    # 1) download and run directly
    for rx, msg in REMOTE_RULES:
        m = rx.search(command)
        if m:
            url = RX_URL.search(command)
            u = url.group(0) if url else ""
            risky = bool(RX_RAW_IP_URL.search(u) or RX_EXFIL_ENDPOINT.search(u))
            sev = HIGH if risky else MEDIUM
            extra = _t(" (address is a raw IP/suspicious service)", " (adres doğrudan IP/şüpheli servis)") \
                if risky else ""
            ev.add(sev, short, _p(msg) + extra + _t(
                ". Download the file first and scan it with `repo_guard.py scan <file>`.",
                ". Önce dosyayı indirip `repo_guard.py scan <dosya>` ile tarayın."))
            break
    if RX_PS_ENC.search(command):
        ev.add(HIGH, short, _t("PowerShell -EncodedCommand: the command is hidden; write it out in plain text.",
                               "PowerShell -EncodedCommand: komut gizlenmiş; açık (düz metin) haliyle yazın."))
    if RX_LOLBIN_HIGH.search(command):
        ev.add(HIGH, short, _t("Windows tool (certutil/mshta/regsvr32/rundll32) is used to download/decode.",
                               "Windows aracı (certutil/mshta/regsvr32/rundll32) indirme/çözme için kullanılıyor."))

    # 2) command segments one by one
    downloaded = {}
    for seg in split_segments(command):
        toks = _strip_prefix(tokenize(seg))
        if not toks:
            continue
        prog = _prog(toks[0])
        args = toks[1:]
        if prog in ("cd", "set-location", "sl", "pushd", "chdir") and args:
            target = [a for a in args if not a.startswith("-")]
            if target:
                cwd = _resolve(cwd, target[-1])
            continue
        if prog in ("bash", "sh", "zsh") and "-c" in args and _depth < 2:
            i = args.index("-c")
            if i + 1 < len(args):
                ev.items += [it for it in evaluate_command(args[i + 1], cwd, do_clone, _depth + 1).items
                             if it not in ev.items]
            continue
        if prog in ("powershell", "pwsh") and _depth < 2:
            low = [a.lower() for a in args]
            for flag in ("-command", "-c"):
                if flag in low:
                    i = low.index(flag)
                    inner = " ".join(args[i + 1:])
                    ev.items += [it for it in evaluate_command(inner, cwd, do_clone, _depth + 1).items
                                 if it not in ev.items]
                    break
            continue
        if prog in ("curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod"):
            low = [a.lower() for a in args]
            for flag in ("-o", "--output", "-outfile", "--output-document"):
                if flag in low and low.index(flag) + 1 < len(args):
                    downloaded[os.path.basename(args[low.index(flag) + 1]).lower()] = seg
            if prog == "wget" and "-o" not in low:
                for a in args:
                    if a.startswith("-O") and len(a) > 2:
                        downloaded[os.path.basename(a[2:]).lower()] = seg
            continue
        if downloaded:
            names = {os.path.basename(t).lower() for t in toks}
            hit = names & set(downloaded)
            if hit and (prog in ("bash", "sh", "zsh", "python", "python3", "py", "node", "powershell",
                                 "pwsh", "iex", "invoke-expression", "source", ".")
                        or _prog(toks[0]) in hit):
                f = sorted(hit)[0]
                ev.add(MEDIUM, short, _t(f"the downloaded file ({f}) is run without review. "
                                         "Scan it first with `repo_guard.py scan <file>`.",
                                         f"indirilen dosya ({f}) incelenmeden çalıştırılıyor. "
                                         "Önce `repo_guard.py scan <dosya>` ile tarayın."))
        skill_args = _skills_cli_args(prog, args)
        if skill_args is not None:
            _eval_skills_add(skill_args, cwd, ev, do_clone)
        elif prog == "git":
            _eval_git(args, cwd, ev, do_clone)
        elif prog == "gh" and args[:2] == ["repo", "clone"] and len(args) > 2:
            spec = args[2]
            url = spec if looks_like_git_url(spec) else f"https://github.com/{spec}.git"
            _eval_clone_url(url, None, ev, do_clone, f"gh repo clone {spec}")
        elif prog in ("npm", "pnpm", "yarn"):
            _eval_npm(prog, args, cwd, ev, do_clone)
        elif re.match(r"^pip[0-9.]*$", prog):
            _eval_pip(args, cwd, ev, do_clone)
        elif re.match(r"^(?:python[0-9.]*|py)$", prog):
            rest = args
            while rest and rest[0].startswith("-") and rest[0] != "-m":
                rest = rest[1:]
            if len(rest) >= 2 and rest[0] == "-m" and rest[1] == "pip":
                _eval_pip(rest[2:], cwd, ev, do_clone)
        elif prog == "uv":
            if args[:2] == ["pip", "install"]:
                _eval_pip(args[1:], cwd, ev, do_clone)
            elif args[:1] == ["add"]:
                _eval_pip(["install"] + args[1:], cwd, ev, do_clone)
    return ev


GIT_CLONE_VALUE_OPTS = {"-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--reference",
                        "--separate-git-dir", "-u", "--upload-pack", "--template", "-j", "--jobs",
                        "--filter", "--shallow-since", "--shallow-exclude", "--server-option",
                        "--reference-if-able", "--bundle-uri", "--ref-format"}


def _eval_git(args, cwd, ev, do_clone):
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-C", "-c") else 1
    if i >= len(args) or args[i] != "clone":
        return
    rest = args[i + 1:]
    pos, branch, j = [], None, 0
    while j < len(rest):
        a = rest[j]
        if a in ("-u", "--upload-pack") or a.startswith("--upload-pack="):
            ev.add(HIGH, "git clone", _t("git clone --upload-pack runs an arbitrary command.",
                                         "git clone --upload-pack keyfi komut çalıştırır."))
        if a in ("-c", "--config") and j + 1 < len(rest) and re.match(
                r"(?i)core\.(?:sshCommand|fsmonitor|hooksPath)|protocol\.\w+\.allow=always", rest[j + 1]):
            opt = rest[j + 1][:60]
            ev.add(HIGH, "git clone", _t(f"git clone is called with a setting that can run commands ({opt}).",
                                         f"git clone komut çalıştırabilen ayar ile çağrılıyor ({opt})."))
        if a in GIT_CLONE_VALUE_OPTS:
            if a in ("-b", "--branch") and j + 1 < len(rest):
                branch = rest[j + 1]
            j += 2
            continue
        if a.startswith("--branch="):
            branch = a.split("=", 1)[1]
        if a == "--":
            pos += rest[j + 1:]
            break
        if not a.startswith("-"):
            pos.append(a)
        j += 1
    if not pos or any(s >= HIGH and l == "git clone" for s, l, _m in ev.items):
        return  # the command will be blocked anyway; no need to go online
    url = pos[0]
    if "::" in url.split("/")[0]:
        ev.add(HIGH, f"git clone {url[:60]}", _t("a git 'ext::'/'fd::' address runs commands.",
                                                  "git 'ext::'/'fd::' adresi komut çalıştırır."))
        return
    local = _resolve(cwd, url)
    if not looks_like_git_url(url) and os.path.isdir(local):
        if os.path.isdir(os.path.join(local, ".git")) or os.path.isfile(os.path.join(local, "HEAD")):
            _eval_clone_url(local, branch, ev, do_clone, f"git clone {url}")
        return
    _eval_clone_url(url, branch, ev, do_clone, f"git clone {url}")


def _eval_clone_url(url, branch, ev, do_clone, label):
    if not do_clone:
        return
    work = tempfile.mkdtemp(prefix="repo-guard-")
    try:
        try:
            repo = safe_clone(url, work, branch=branch)
            sc = Scanner("git")
            sc.run(iter_git_tree(repo, MAX_FILE_BYTES))
        except (ScanError, subprocess.SubprocessError, OSError) as exc:
            ev.add(MEDIUM, label, _t(f"could not be scanned in advance ({exc}); review it yourself.",
                                     f"önceden taranamadı ({exc}); kendiniz inceleyin."))
            return
        _add_scan_findings(ev, label, ScanResult(url, sc.findings, sc.stats))
    finally:
        _rmtree(work)


def _add_scan_findings(ev, label, res: ScanResult, limit: int = 4):
    main = sorted([f for f in res.findings if f.severity >= MEDIUM], key=lambda f: (-f.severity, f.path))
    for f in main[:limit]:
        ev.add(f.severity, label, f"{f.location()} {category_label(f.category)}: {f.message}")
    if len(main) > limit:
        more = len(main) - limit
        ev.add(main[limit].severity, label, _t(f"... and {more} more finding{_s(more)}", f"... ve {more} bulgu daha"))


def _scan_local(path, ev, label):
    try:
        res = scan_target(path)
    except (ScanError, OSError) as exc:
        ev.add(MEDIUM, label, _t(f"could not be scanned: {exc}", f"taranamadı: {exc}"))
        return
    _add_scan_findings(ev, label, res)


NPM_VALUE_OPTS = {"--registry", "--tag", "--workspace", "-w", "--prefix", "-C", "--dir", "--cwd",
                  "--cache", "--userconfig", "--omit", "--include", "--install-strategy", "--loglevel",
                  "--save-prefix", "--before", "--otp", "--filter", "-F"}
NPM_INSTALL_CMDS = {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isntal", "isntall",
                    "add", "ci", "install-clean", "ic"}


def _eval_npm(prog, args, cwd, ev, do_clone):
    sub, specs, j = None, [], 0
    while j < len(args):
        a = args[j]
        if a in NPM_VALUE_OPTS:
            if a in ("--prefix", "-C", "--dir", "--cwd") and j + 1 < len(args):
                cwd = _resolve(cwd, args[j + 1])
            j += 2
            continue
        if a.startswith("--prefix=") or a.startswith("--cwd=") or a.startswith("--dir="):
            cwd = _resolve(cwd, a.split("=", 1)[1])
        elif not a.startswith("-"):
            if sub is None:
                sub = a
                if prog == "yarn" and sub == "global":
                    sub = None
            else:
                specs.append(a)
        j += 1
    if sub is None and prog == "yarn":
        sub = "install"
    if sub not in NPM_INSTALL_CMDS:
        return
    if not specs:
        if os.path.isfile(os.path.join(cwd, "package.json")):
            _scan_local(cwd, ev, f"{prog} {sub} ({os.path.basename(cwd) or cwd})")
        return
    for spec in specs:
        _eval_npm_spec(prog, spec, cwd, ev, do_clone)


def _eval_npm_spec(prog, spec, cwd, ev, do_clone):
    label = f"{prog} install {spec}"
    if spec.startswith(("git+", "git://", "git@")) or re.match(r"^(?:github|gitlab|bitbucket):", spec):
        url, _, ref = spec.partition("#")
        url = re.sub(r"^git\+", "", url)
        m = re.match(r"^(github|gitlab|bitbucket):(.+)$", url)
        if m:
            host = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}[m.group(1)]
            url = f"https://{host}/{m.group(2)}.git"
        _eval_clone_url(url, ref or None, ev, do_clone, label)
        return
    if spec.startswith(("http://", "https://")):
        if spec.split("#")[0].endswith(".git"):
            url, _, ref = spec.partition("#")
            _eval_clone_url(url, ref or None, ev, do_clone, label)
        else:
            ev.add(MEDIUM, label, _url_install_msg())
        return
    if spec.startswith(("file:", ".", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", spec) or \
            spec.endswith((".tgz", ".tar.gz", ".tar")):
        p = _resolve(cwd, spec[5:] if spec.startswith("file:") else spec)
        if os.path.exists(p):
            _scan_local(p, ev, label)
        return
    if re.match(r"^[\w.-]+/[\w.-]+(?:#.+)?$", spec):  # GitHub shorthand user/repo
        url, _, ref = spec.partition("#")
        _eval_clone_url(f"https://github.com/{url}.git", ref or None, ev, do_clone, label)
        return
    if "@npm:" in spec:
        spec = spec.split("@npm:", 1)[1]
    name = "@" + spec[1:].split("@")[0] if spec.startswith("@") else spec.split("@")[0]
    sq = typosquat_of(name, "npm")
    if sq:
        ev.add(MEDIUM, label, _typo_cmd_msg(name, sq))


def _url_install_msg() -> str:
    return _t("the package is installed straight from a URL; it cannot be scanned offline.",
              "paket doğrudan bir URL'den kuruluyor; çevrimdışı taranamadı.")


def _skills_cli_args(prog, args):
    """Arguments given to the `skills` CLI (npx skills ..., pnpm dlx skills ..., ...);
    None if the command does not run it."""
    if prog == "skills":
        return args
    rest = list(args)
    if prog in ("npm", "pnpm", "yarn", "bun"):
        runners = {"npm": ("exec", "x"), "pnpm": ("dlx", "exec"), "yarn": ("dlx",), "bun": ("x",)}[prog]
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in NPM_VALUE_OPTS else rest[1:]
        if not rest or rest[0] not in runners:
            return None
        rest = rest[1:]
    elif prog not in ("npx", "pnpx", "bunx"):
        return None
    while rest and rest[0].startswith("-"):
        rest = rest[2:] if rest[0] in ("-p", "--package") or rest[0] in NPM_VALUE_OPTS else rest[1:]
    if rest and re.match(r"^skills(?:@[^/]*)?$", rest[0]):
        return rest[1:]
    return None


def _eval_skills_add(args, cwd, ev, do_clone):
    """`skills add <source>`: an agent runs what a skill says, so ask even when
    the pre-scan is clean. Only a clean local folder is silent."""
    if not args or args[0] not in ("add", "a", "install", "i"):
        return
    pos, j = [], 1
    while j < len(args):
        if args[j] in ("-s", "--skill", "-a", "--agent"):
            j += 2
            continue
        if not args[j].startswith("-"):
            pos.append(args[j])
        j += 1
    if not pos:
        return
    src = next((p for p in pos if re.search(r"[/\\:]", p) or p.startswith(".")), pos[0])
    label = f"skills add {src[:60]}"
    local = _resolve(cwd, src)
    if (src.startswith((".", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", src)) and os.path.exists(local):
        _scan_local(local, ev, label)
        return
    url = branch = None
    m = re.match(r"^https?://(?:www\.)?(github|gitlab)\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?"
                 r"(?:/(?:-/)?tree/([^/?#]+)[^?#]*)?/?(?:[?#].*)?$", src)
    short = re.match(r"^([\w-][\w.-]*)/([\w.-]+)(?:[/@#].*)?$", src)
    if m:
        url, branch = f"https://{m.group(1)}.com/{m.group(2)}/{m.group(3)}.git", m.group(4)
    elif src.startswith(("git@", "git://", "ssh://", "file://")) or re.match(r"^https?://\S+\.git$", src):
        url = src
    elif short and "://" not in src:
        url = f"https://github.com/{short.group(1)}/{short.group(2)}.git"
    if url and do_clone:
        before = len(ev.items)
        _eval_clone_url(url, branch, ev, do_clone, label)
        if len(ev.items) > before:
            return
        ev.add(MEDIUM, label, _t("installs an agent skill; the pre-scan found no clear risk signs, but your agent "
                                 "will follow its instructions. Check that the source is the one you meant.",
                                 "ajan skill'i kuruyor; ön taramada belirgin risk işareti çıkmadı ama ajanınız "
                                 "içindeki talimatlara uyacak. Kaynağın istediğiniz kaynak olduğunu kontrol edin."))
        return
    ev.add(MEDIUM, label, _t("installs an agent skill that was not scanned; your agent will follow its instructions. "
                             "Download it first and scan it with `repo_guard.py scan <folder>`.",
                             "taranmamış bir ajan skill'i kuruyor; ajanınız içindeki talimatlara uyacak. "
                             "Önce indirip `repo_guard.py scan <klasör>` ile tarayın."))


PIP_VALUE_OPTS = {"-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-f", "--find-links",
                  "-t", "--target", "--prefix", "--root", "--src", "--platform", "--python-version",
                  "--implementation", "--abi", "--upgrade-strategy", "--progress-bar", "--log", "--proxy",
                  "--retries", "--timeout", "--exists-action", "--trusted-host", "--cert", "--client-cert",
                  "--cache-dir", "--python", "--config-settings", "-C", "--global-option",
                  "--no-binary", "--only-binary", "--report", "--group", "--optional", "--package",
                  "--extra", "--index", "--default-index", "-p"}


def _eval_pip(args, cwd, ev, do_clone):
    if not args or args[0] != "install":
        return
    j, specs, reqs = 1, [], []
    while j < len(args):
        a = args[j]
        if a in ("-r", "--requirement"):
            if j + 1 < len(args):
                reqs.append(args[j + 1])
            j += 2
            continue
        if a in ("-e", "--editable"):
            if j + 1 < len(args):
                specs.append(args[j + 1])
            j += 2
            continue
        if a in PIP_VALUE_OPTS:
            j += 2
            continue
        if not a.startswith("-"):
            specs.append(a)
        j += 1
    for r in reqs:
        p = _resolve(cwd, r)
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.split("#", 1)[0].strip() if not line.strip().startswith("git+") else line.strip()
            if line and not line.startswith("-"):
                specs.append(line)
    for spec in specs:
        _eval_pip_spec(spec, cwd, ev, do_clone)


def _eval_pip_spec(spec, cwd, ev, do_clone):
    label = f"pip install {spec[:60]}"
    direct = re.match(r"^[\w.-]+\s*(?:\[[^\]]*\])?\s*@\s*(\S+)", spec)
    if direct:
        spec = direct.group(1)
    if spec.startswith("git+"):
        url = spec[4:].split("#")[0]
        ref = None
        m = re.match(r"^(.*?\.git|[^@]+://[^@]+)@([^@/]+)$", url)
        if m:
            url, ref = m.group(1), m.group(2)
        _eval_clone_url(url, ref, ev, do_clone, label)
        return
    if spec.startswith(("http://", "https://")):
        ev.add(MEDIUM, label, _url_install_msg())
        return
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"^[A-Za-z]:[\\/]", spec) or \
            spec.endswith((".whl", ".tar.gz", ".zip")):
        p = _resolve(cwd, spec[5:] if spec.startswith("file:") else spec)
        if os.path.exists(p):
            _scan_local(p, ev, label)
        return
    name = re.split(r"[\[<>=!~;@\s]", spec, maxsplit=1)[0]
    sq = typosquat_of(name, "pypi")
    if sq:
        ev.add(MEDIUM, label, _typo_cmd_msg(name, sq))


def format_command_reason(ev: CommandVerdict, max_lines: int = 7) -> str:
    lvl = ev.level
    head = (_t("repo-guard RED: command blocked.", "repo-guard KIRMIZI: komut engellendi.") if lvl >= HIGH
            else _t("repo-guard YELLOW: review before approving.", "repo-guard SARI: onaylamadan önce inceleyin."))
    items = sorted(ev.items, key=lambda it: -it[0])
    lines = [head]
    for sev, label, msg in items[:max_lines]:
        lines.append(f"- [{sev_label(sev)}] {label}: {msg}")
    if len(items) > max_lines:
        more = len(items) - max_lines
        lines.append(_t(f"- ... and {more} more finding{_s(more)}", f"- ... ve {more} bulgu daha"))
    script = os.path.abspath(__file__).replace("\\", "/")
    lines.append(_t(f'Details: python "{script}" scan <target> --verbose',
                    f'Ayrıntı: python "{script}" scan <hedef> --verbose'))
    return "\n".join(lines)


def hook_main(stdin=None, stdout=None) -> int:
    """Claude Code PreToolUse hook. Prints nothing when the command is clean."""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    try:
        raw = stdin.read()
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8-sig", "replace")
        data = json.loads(raw or "{}")
    except (ValueError, OSError):
        return 0
    if not isinstance(data, dict) or data.get("tool_name") not in ("Bash", "PowerShell"):
        return 0
    tool_input = data.get("tool_input") or {}
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or not HOOK_PREFILTER.search(command):
        return 0
    cwd = data.get("cwd") if isinstance(data.get("cwd"), str) and os.path.isdir(data.get("cwd")) else os.getcwd()
    try:
        ev = evaluate_command(command, cwd)
    except Exception as exc:  # the hook must never crash silently
        ev = CommandVerdict([(MEDIUM, "repo-guard", _t(f"error while evaluating the command: {exc}",
                                                       f"komut değerlendirilirken hata: {exc}"))])
    if ev.level < MEDIUM:
        return 0
    out = {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny" if ev.level >= HIGH else "ask",
        "permissionDecisionReason": format_command_reason(ev),
    }}
    stdout.write(json.dumps(out, ensure_ascii=True))
    stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def _configure_stdout():
    """Python already writes Unicode to a console. When output is redirected
    (pipe, file, Claude Code), switch to UTF-8 so Windows' legacy code page
    does not mangle non-ASCII letters; an explicit PYTHONIOENCODING wins."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if not os.environ.get("PYTHONIOENCODING") and not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def _pop_lang(argv) -> tuple:
    """Takes --lang out of argv before argparse runs, so help texts are
    localized too and --lang works anywhere on the line."""
    rest, lang, i = [], None, 0
    while i < len(argv):
        a = argv[i]
        if a == "--lang" and i + 1 < len(argv):
            lang = argv[i + 1]
            i += 2
            continue
        if a.startswith("--lang="):
            lang = a.split("=", 1)[1]
        else:
            rest.append(a)
        i += 1
    return rest, lang


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    _configure_stdout()
    argv, requested = _pop_lang(argv)
    if requested is not None:
        if requested not in LANGS:
            print(f"repo-guard: --lang must be one of: {', '.join(LANGS)}", file=sys.stderr)
            return 3
        set_lang(requested)
    if argv and argv[0] not in ("scan", "hook", "check-cmd", "-h", "--help", "--version"):
        argv = ["scan"] + argv
    lang_kw = dict(choices=LANGS, default=argparse.SUPPRESS,
                   help=_t("output language (default: system language, else English)",
                           "çıktı dili (varsayılan: sistem dili, değilse İngilizce)"))
    ap = argparse.ArgumentParser(prog="repo_guard.py",
                                 description=_t("Scans outside code before you install it (offline, no dependencies).",
                                                "Dışarıdan gelen kodu kurmadan önce tarar (çevrimdışı, bağımlılıksız)."))
    ap.add_argument("--version", action="version", version=f"repo-guard {__version__}")
    ap.add_argument("--lang", **lang_kw)
    sub = ap.add_subparsers(dest="cmd")
    sp = sub.add_parser("scan", help=_t("scan a folder, zip/tar archive, single file or git URL",
                                        "klasör, zip/tar arşivi, tek dosya ya da git URL'si tara"))
    sp.add_argument("target")
    sp.add_argument("--json", action="store_true", help=_t("machine-readable JSON output", "makine okunur JSON çıktı"))
    sp.add_argument("-v", "--verbose", action="store_true",
                    help=_t("every finding, low severity included", "düşük önemliler dahil tüm bulgular"))
    sp.add_argument("--all", action="store_true",
                    help=_t("also scan node_modules and virtual environments",
                            "node_modules ve sanal ortamları da tara"))
    sp.add_argument("--ignore", action="append", default=[], metavar=_t("PATTERN", "KALIP"),
                    help=_t("ignore paths matching this pattern (can be repeated)",
                            "bu kalıba uyan yolları yok say (birden çok kez verilebilir)"))
    sp.add_argument("--respect-repo-ignore", action="store_true",
                    help=_t(f"honor the scanned repo's {REPO_IGNORE_FILE} file (default: no)",
                            f"taranan reponun {REPO_IGNORE_FILE} dosyasını dikkate al (varsayılan: hayır)"))
    sp.add_argument("--branch", help=_t("branch/tag for a git URL", "git URL'si için dal/etiket"))
    sp.add_argument("--max-file-mb", type=float, default=MAX_FILE_BYTES / 1024 / 1024)
    sp.add_argument("--lang", **lang_kw)
    cp = sub.add_parser("check-cmd", help=_t("evaluate a shell command the way the hook sees it",
                                             "bir kabuk komutunu kancanın göreceği gibi değerlendir"))
    cp.add_argument("command")
    cp.add_argument("--cwd", default=os.getcwd())
    cp.add_argument("--json", action="store_true")
    cp.add_argument("--no-clone", action="store_true",
                    help=_t("do not clone and scan git URLs in advance", "git URL'lerini önceden klonlayıp tarama"))
    cp.add_argument("--lang", **lang_kw)
    hp = sub.add_parser("hook", help=_t("Claude Code PreToolUse hook (JSON on stdin)",
                                        "Claude Code PreToolUse kancası (JSON stdin'den)"))
    hp.add_argument("--lang", **lang_kw)
    args = ap.parse_args(argv)

    if args.cmd == "hook":
        return hook_main()
    if args.cmd == "check-cmd":
        ev = evaluate_command(args.command, os.path.abspath(args.cwd),
                              do_clone=False if args.no_clone else None)
        lvl = 2 if ev.level >= HIGH else 1 if ev.level >= MEDIUM else 0
        if args.json:
            print(json.dumps({"verdict": VERDICT_EN[lvl], "verdict_label": verdict_label(lvl),
                              "lang": get_lang(), "exit_code": lvl,
                              "items": [{"severity": SEV_EN[s], "label": l, "message": m}
                                        for s, l, m in ev.items]}, ensure_ascii=True, indent=2))
        elif lvl == 0:
            print(_t("GREEN — the hook prints nothing for this command (allowed silently).",
                     "YEŞİL — kanca bu komut için hiçbir şey yazmaz (sessizce izin verilir)."))
        else:
            print(format_command_reason(ev))
        return lvl
    if args.cmd != "scan":
        ap.print_help()
        return 3
    try:
        res = scan_target(args.target, include_all=args.all, ignore_patterns=args.ignore,
                          respect_repo_ignore=args.respect_repo_ignore, branch=args.branch,
                          max_file_bytes=int(args.max_file_mb * 1024 * 1024))
    except ScanError as exc:
        if args.json:
            print(json.dumps({"tool": "repo-guard", "error": str(exc), "exit_code": 3}, ensure_ascii=True))
        else:
            print(_t(f"repo-guard: ERROR — {exc}", f"repo-guard: HATA — {exc}"), file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=True, indent=2))
    else:
        print(format_summary(res, verbose=args.verbose))
    return res.level


if __name__ == "__main__":
    sys.exit(main())
