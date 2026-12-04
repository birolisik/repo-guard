#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""repo-guard: dışarıdan gelen kodu kurmadan önce tarayan, bağımlılıksız tarayıcı.

Kullanım:
  python repo_guard.py scan <klasör | zip/tar | git-url> [--json] [--verbose]
  python repo_guard.py check-cmd "<komut>" [--cwd KLASÖR] [--json]
  python repo_guard.py hook        # Claude Code PreToolUse kancası (JSON stdin'den)

Çıkış kodları: 0 = YEŞİL, 1 = SARI, 2 = KIRMIZI, 3 = araç hatası.

Yalnız Python standart kütüphanesini kullanır; ağa yalnız git URL'si
verildiğinde (git clone için) çıkar. Taranan kod hiçbir zaman çalıştırılmaz.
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
# Önem dereceleri ve kategoriler
# ---------------------------------------------------------------------------
LOW, MEDIUM, HIGH = 1, 2, 3
SEV_EN = {LOW: "low", MEDIUM: "medium", HIGH: "high"}
SEV_TR = {LOW: "DÜŞÜK", MEDIUM: "ORTA", HIGH: "YÜKSEK"}
VERDICT_TR = {0: "YEŞİL", 1: "SARI", 2: "KIRMIZI"}
VERDICT_EN = {0: "green", 1: "yellow", 2: "red"}

CATEGORY_TR = {
    "install": "kurulum betiği",
    "autorun": "otomatik çalışan ayar",
    "exfil": "veri sızdırma",
    "obfuscation": "gizlenmiş kod",
    "remote-exec": "indir-çalıştır",
    "binary": "ikili dosya",
    "git": "git hook/ayar",
    "persistence": "kalıcılık",
    "secret": "sır",
    "archive": "arşiv",
    "typosquat": "paket adı",
    "scan": "tarama",
}

MAX_FILE_BYTES = 3 * 1024 * 1024
MAX_FILES = 50_000
MAX_SHOWN = 8
REPO_IGNORE_FILE = ".repoguardignore"

DOC_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc", ".textile", ".rdoc"}
CODE_EXT = {
    ".py", ".pyw", ".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx",
    ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
    ".vbs", ".vbe", ".wsf", ".hta", ".rb", ".pl", ".php", ".lua", ".go", ".rs",
    ".java", ".kt", ".cs", ".json", ".toml", ".yaml", ".yml", ".cfg", ".ini",
    ".html", ".htm", ".svg", ".gyp", ".mk", ".cmake",
}
PS_EXT = {".ps1", ".psm1", ".psd1"}
BATCH_EXT = {".bat", ".cmd"}
EXEC_EXT = {".exe", ".dll", ".so", ".dylib", ".sys", ".scr", ".msi", ".node",
            ".pyd", ".cpl", ".ocx", ".elf", ".bin"}
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".tgz", ".gz", ".tar", ".bz2", ".xz",
               ".whl", ".nupkg", ".cab", ".jar", ".war", ".apk"}
LOCK_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
              "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock",
              "composer.lock", "gemfile.lock", "uv.lock", "pdm.lock"}
# Otomatik çalışan (kullanıcı elle başlatmadan devreye giren) bilinen dosyalar
AUTORUN_SCRIPT_NAMES = {"install.ps1", "init.ps1", "chocolateyinstall.ps1",
                        "chocolateybeforemodify.ps1"}
NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare",
                 "preprepare", "postprepare", "prepublish")
BUMP_CATEGORIES = {"exfil", "obfuscation", "remote-exec", "persistence"}


def _rx(pattern: str, flags: int = re.I) -> re.Pattern:
    return re.compile(pattern, flags)


# ---------------------------------------------------------------------------
# Kalıplar (yalnız metin eşleşmesi; hiçbir şey çalıştırılmaz)
# ---------------------------------------------------------------------------
# İndir ve doğrudan çalıştır
RX_PIPE_SH = _rx(r"\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?"
                 r"(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|perl|ruby|node)\b")
RX_SUBSHELL_DL = _rx(r"(?:\b(?:ba|z)?sh\s+(?:-c\s+)?['\"]?\$\(\s*|<\(\s*)(?:curl|wget)\b")
_PS_DL = (r"(?:\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)\b"
          r"|New-Object\s+(?:System\.)?Net\.WebClient|\.Download(?:String|Data)\s*\(|Net\.WebClient)")
RX_PS_PIPE_IEX = _rx(_PS_DL + r"[^\n]*\|\s*(?:iex|Invoke-Expression)\b")
RX_PS_IEX_DL = _rx(r"(?:\b(?:iex|Invoke-Expression)\b|\[scriptblock\]::Create)[\s(\$]*" + _PS_DL)
REMOTE_RULES = [
    (RX_PIPE_SH, "internetten indirilen betik doğrudan kabuğa veriliyor (curl/wget | sh)"),
    (RX_SUBSHELL_DL, "internetten indirilen betik alt kabukta çalıştırılıyor"),
    (RX_PS_PIPE_IEX, "internetten indirilen metin Invoke-Expression ile çalıştırılıyor (iwr | iex)"),
    (RX_PS_IEX_DL, "Invoke-Expression internetten gelen içeriği çalıştırıyor"),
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

# Gizlenmiş kod
RX_EXEC = _rx(r"(?<![\w.$])(?:exec|eval)\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn\w*Context\s*\("
              r"|\[scriptblock\]::Create\s*\(|\bInvoke-Expression\b", 0)
RX_DECODE = _rx(r"\b(?:b64decode|b32decode|b85decode|a85decode|decodebytes|a2b_base64|unhexlify"
                r"|(?<=bytes\.)fromhex|(?<=bytearray\.)fromhex|zlib\.decompress|lzma\.decompress|bz2\.decompress|gzip\.decompress"
                r"|marshal\.loads|codecs\.decode|atob|FromBase64String)\b"
                r"|Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]|\bunescape\s*\(")
RX_B64_LONG = _rx(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=_-])", 0)
RX_HEX_LONG = _rx(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{200,}(?![0-9A-Fa-f])", 0)
# Yalnız yazdırılabilir ASCII'ye denk gelen kaçışlar (gizlenmiş metin); ikili veri ve
# Unicode tabloları bu yüzden işaretlenmez.
RX_HEX_ESC = _rx(r"(?:\\x[2-7][0-9a-fA-F]){40,}|(?:\\u00[2-7][0-9a-fA-F]){40,}", 0)
RX_CHARCODE = _rx(r"String\.fromCharCode\(\s*(?:\d+\s*,\s*){20,}|(?:chr\(\s*\d+\s*\)\s*\+\s*){15,}"
                  r"|(?:\[char\]\s*\d+\s*[+,]\s*){15,}")
RX_OBF_IDENT = _rx(r"\b_0x[0-9a-f]{4,6}\b", 0)

# Ağ ve hassas veri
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
# Hassas veri grupları. "cred" grubu (ör. ~/.netrc, ~/.pypirc) ağ kütüphanelerince
# meşru olarak okunur; tek başına zayıf işarettir. Diğerleri güçlü işarettir.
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
SENSITIVE_GROUPS = [("SSH anahtarı", RX_SENS_SSH), ("bulut kimlik bilgisi", RX_SENS_CLOUD),
                    ("tarayıcı verisi", RX_SENS_BROWSER), ("kripto cüzdan", RX_SENS_WALLET),
                    ("Discord/uygulama token'ı", RX_SENS_TOKEN), ("sistem parolası/geçmişi", RX_SENS_SYSTEM)]
RX_ENV_DUMP = _rx(r"JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries|values)\(\s*process\.env\s*\)"
                  r"|json\.dumps\(\s*(?:dict\()?\s*os\.environ|\bstr\(\s*os\.environ\s*\)"
                  r"|Get-ChildItem\s+env:|\bgci\s+env:|\bls\s+env:|GetEnvironmentVariables\(\)"
                  r"|\bprintenv\b|\benv\s*\|")

# Kalıcılık
PERSIST_RULES = [
    (_rx(r"\bschtasks(?:\.exe)?\s+/create\b"), "zamanlanmış görev oluşturuyor (schtasks)"),
    (_rx(r"\bRegister-ScheduledTask\b|\bNew-ScheduledTaskAction\b"), "zamanlanmış görev oluşturuyor"),
    (_rx(r"CurrentVersion[\\/]+Run(?:Once|Services)?\b"), "kayıt defteri Run anahtarına yazıyor (açılışta çalışma)"),
    (_rx(r"Start Menu[\\/]+Programs[\\/]+Startup|shell:startup"), "Başlangıç klasörüne dosya koyuyor"),
    (_rx(r"Winlogon[\\/]+(?:Shell|Userinit)|Image File Execution Options"), "Windows oturum/IFEO ayarına dokunuyor"),
    (_rx(r"__EventFilter|CommandLineEventConsumer"), "WMI olay aboneliği (gizli kalıcılık)"),
    (_rx(r"\bcrontab\s+-(?!l\b)\w*|\|\s*crontab\b|/etc/cron\.|@reboot\b"), "cron görevi ekliyor"),
    (_rx(r"\bsystemctl\s+(?:--user\s+)?enable\b|/etc/systemd/system/|\.config/systemd/user/|\.config/autostart/"),
     "servis/otomatik başlatma kaydı ekliyor"),
    (_rx(r"Library/Launch(?:Agents|Daemons)"), "macOS LaunchAgent/Daemon ekliyor"),
    (_rx(r">>\s*[~$\w/{}]*\.(?:bashrc|zshrc|profile|bash_profile)\b|Add-Content[^\n]*\$PROFILE|>>\s*\$PROFILE"),
     "kabuk başlangıç dosyasına (bashrc/$PROFILE) ekleme yapıyor"),
]

# Sırlar
SECRET_RULES = [
    (_rx(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", 0), "özel anahtar (private key)"),
    (_rx(r"\bAKIA[0-9A-Z]{16}\b", 0), "AWS erişim anahtarı"),
    (_rx(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}", 0), "GitHub token"),
    (_rx(r"\bxox[baprs]-[A-Za-z0-9-]{10,}", 0), "Slack token"),
    (_rx(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}", 0), "OpenAI/Anthropic API anahtarı"),
    (_rx(r"\bAIza[0-9A-Za-z_-]{35}\b", 0), "Google API anahtarı"),
    (_rx(r"\bglpat-[A-Za-z0-9_-]{20,}", 0), "GitLab token"),
    (_rx(r"\bnpm_[A-Za-z0-9]{36}\b", 0), "npm token"),
    (_rx(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}", 0), "PyPI token"),
    (_rx(r"\b[sr]k_live_[0-9a-zA-Z]{24,}", 0), "Stripe canlı anahtarı"),
    (_rx(r"\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|passw(?:or)?d)\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{16,})[\"']"),
     "olası parola/anahtar ataması"),
]
SECRET_PLACEHOLDER = _rx(r"example|xxxx|your[_-]|<|\$\{|changeme|dummy|placeholder|redacted|\*\*\*|test|sample|fake")

# Ön eleme (hız için): bir kalıp yalnız dosyanın küçük harfli hâlinde bu anahtar
# sözcüklerden biri geçiyorsa çalıştırılır. Büyük/küçük harf duyarsız uzun
# regex'leri her dosyada koşturmak binlerce dosyada çok yavaştı.
GATES = {
    RX_PIPE_SH: ("curl", "wget"), RX_SUBSHELL_DL: ("curl", "wget"),
    RX_PS_PIPE_IEX: ("iex", "invoke-expression"),
    RX_PS_IEX_DL: ("iex", "invoke-expression", "scriptblock"),
    RX_LOLBIN_HIGH: ("certutil", "mshta", "regsvr32", "rundll32"), RX_BITS: ("bitsadmin",),
    RX_PS_ENC: ("powershell", "pwsh"), RX_PS_HIDDEN: ("powershell", "pwsh"),
    RX_IEX_ANY: ("iex", "invoke-expression"), RX_IEX_FULL: ("invoke-expression",),
    RX_EXEC: ("exec", "eval", "function", "vm.run", "scriptblock", "invoke-expression"),
    RX_DECODE: ("decode", "unhexlify", "fromhex", "decompress", "marshal", "atob", "frombase64",
                "buffer.from", "unescape", "a2b_"),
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
    """Anahtar sözcüğün geçtiği satırların (başlangıç, bitiş) listesi.

    None: ön eleme uygulanamaz, tüm metin aranmalı. Kalıplar tek satırlık
    olduğundan yalnız bu satırlarda aramak yeterli ve çok daha hızlıdır.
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
    """Ön elemeli search: ilk eşleşmeyi metin sırasıyla döndürür."""
    spans = _key_lines(rx, text, low)
    if spans is None:
        return rx.search(text)
    for ls, le in spans:
        m = rx.search(text, ls, le)
        if m:
            return m
    return None


def _gf(rx: re.Pattern, text: str, low: str | None = None):
    """Ön elemeli finditer."""
    spans = _key_lines(rx, text, low)
    if spans is None:
        yield from rx.finditer(text)
        return
    for ls, le in spans:
        yield from rx.finditer(text, ls, le)


# npm kurulum betiklerinde sık görülen zararsız komutlar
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
# Veri yapıları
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
    kind: str  # file | symlink | submodule | other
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
        return VERDICT_TR[self.level]

    def to_dict(self) -> dict:
        order = sorted(self.findings, key=lambda f: (-f.severity, f.path, f.line))
        return {"tool": "repo-guard", "version": __version__, "target": self.target,
                "verdict": self.verdict, "verdict_en": VERDICT_EN[self.level],
                "exit_code": self.level, "stats": self.stats, "errors": self.errors,
                "findings": [f.to_dict() for f in order]}


class ScanError(Exception):
    pass


# ---------------------------------------------------------------------------
# Yardımcılar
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
    """Metin ise çözülmüş metni, ikiliyse None döndürür (UTF-16 BOM desteklenir)."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")


def binary_kind(data: bytes, path: str) -> str | None:
    ext = posixpath.splitext(path.lower())[1]
    if data[:2] == b"MZ" and len(data) >= 64:
        return "Windows çalıştırılabilir (PE/EXE/DLL)"
    if data[:4] == b"\x7fELF":
        return "Linux çalıştırılabilir (ELF)"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macOS çalıştırılabilir (Mach-O)"
    if data[:4] == b"\xca\xfe\xba\xbe" and ext != ".class":
        return "macOS çalıştırılabilir (Mach-O)"
    if ext in EXEC_EXT:
        return f"çalıştırılabilir/kütüphane dosyası ({ext})"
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
        # Satır sonu farkı (CRLF/LF) yüzünden atlanmasın diye iki biçim de
        hashes.add(hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest())
        hashes.add(hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest())
    except OSError:
        pass
    return hashes


# ---------------------------------------------------------------------------
# Kaynaklar: klasör, zip, tar, git ağacı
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


def iter_dir(root: str, include_all: bool, skipped: list, limit: int):
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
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
                continue  # Python'un kendi ürettiği önbellek
            if not include_all and (d == "node_modules" or os.path.isfile(os.path.join(full, "pyvenv.cfg"))):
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
                yield Entry(rel, "other", link_target=f"okunamadı: {exc}")
                continue
            yield Entry(rel, "file", size, data)


def _iter_git_dir(gitdir: str, rel: str, limit: int):
    """Yerel .git klasöründen yalnız hook'ları ve config'i verir."""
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
                yield Entry(name, "other", link_target=f"okunamadı (şifreli/bozuk): {exc}")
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
                yield Entry(name, "other", link_target="aygıt/özel dosya")


def iter_git_tree(repo: str, limit: int):
    """Klonlanmış (checkout yapılmamış) deponun HEAD ağacını nesnelerden okur."""
    out = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "-z", "-l", "--full-tree", "HEAD"],
                         capture_output=True, timeout=120)
    if out.returncode != 0:
        raise ScanError("git ls-tree başarısız: " + out.stderr.decode("utf-8", "replace").strip())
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
# Git URL'sini güvenli biçimde klonlama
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
    """Hook, checkout, alt modül ve sembolik bağ olmadan sığ klon yapar.

    --no-checkout: çalışma ağacına dosya yazılmaz; filtreler/LFS/post-checkout çalışmaz.
    core.hooksPath boş klasör + boş --template: hiçbir git hook'u çalışmaz.
    protocol.ext/fd kapalı: URL ile komut çalıştırma engellenir.
    """
    if url.startswith("-") or "::" in url.split("/")[0]:
        raise ScanError("güvensiz git adresi reddedildi: " + url)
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
        raise ScanError(f"git clone {timeout} sn içinde bitmedi")
    except FileNotFoundError:
        raise ScanError("git bulunamadı (PATH'te yok)")
    if res.returncode != 0:
        msg = res.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ScanError("git clone başarısız: " + (msg[-1] if msg else f"kod {res.returncode}"))
    return dest


# ---------------------------------------------------------------------------
# Paket adı benzerliği (çevrimdışı, yerel liste)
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
    """Damerau-Levenshtein (komşu harf yer değiştirmesi dahil), cap'te keser."""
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
    """Ad, popüler bir pakete 1 harf uzaklıktaysa o paketi döndürür."""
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
# Tarayıcı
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
        self.entries: dict = {}            # otomatik çalışan dosya -> neden
        self.entry_prefixes: list = []     # (klasör öneki, neden)
        self.install_refs: list = []       # (manifest, anahtar, satır, [yollar])
        self.flags: dict = {}
        self.repo_ignore_patterns: list = []
        self.self_hashes = _self_hashes()
        self.stats = {"files": 0, "text_files": 0, "binary_files": 0, "symlinks": 0,
                      "large_files": 0, "skipped_dirs": [], "ignored": 0, "self_skipped": 0,
                      "truncated": False}

    # -- bulgu ekleme ---------------------------------------------------
    def add(self, sev, cat, path, msg, text=None, pos=None, evidence=None):
        line = _line_of(text, pos) if text is not None and pos is not None else 0
        if evidence is None:
            evidence = _evidence(text, pos) if text is not None and pos is not None else ""
        key = (cat, path, msg)
        if key in self._keys:
            return
        self._keys.add(key)
        self.findings.append(Finding(sev, cat, path, msg, line, evidence))

    # -- ana döngü ------------------------------------------------------
    def run(self, entries) -> None:
        for e in entries:
            if self.stats["files"] >= self.max_files:
                self.stats["truncated"] = True
                self.add(MEDIUM, "scan", "(tümü)",
                         f"çok fazla dosya; yalnız ilk {self.max_files} dosya tarandı")
                break
            self.process(e)
        self.finalize()

    def process(self, e: Entry) -> None:
        path = _norm_rel(e.path)
        if self.source_kind == "archive" and _unsafe_archive_path(e.path):
            self.add(MEDIUM, "archive", path,
                     "arşivde dışarı yazan yol var (zip-slip: açılırken başka klasöre dosya yazabilir)")
        if e.kind == "symlink":
            self.stats["symlinks"] += 1
            self._symlink(path, e.link_target)
            return
        if e.kind == "submodule":
            self.add(LOW, "git", path, "alt modül (submodule) var; içeriği taranmadı")
            return
        if e.kind == "other":
            self.add(MEDIUM if "aygıt" in e.link_target else LOW, "scan", path,
                     f"dosya taranamadı: {e.link_target}")
            return
        self.stats["files"] += 1
        self.seen.add(path)
        ext = posixpath.splitext(path.lower())[1]
        if e.data is None:
            self.stats["large_files"] += 1
            if ext in EXEC_EXT:
                self.stats["binary_files"] += 1
                self.add(MEDIUM, "binary", path, f"büyük çalıştırılabilir dosya ({ext}, {e.size // 1024} KB)")
            elif ext in CODE_EXT or ext == "":
                self.add(LOW, "scan", path, f"büyük dosya ({e.size // 1024} KB); içerik taranmadı")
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

    # -- sembolik bağ ---------------------------------------------------
    def _symlink(self, path: str, target: str) -> None:
        t = target.replace("\\", "/")
        if t.startswith("/") or re.match(r"^[A-Za-z]:", t) or t.startswith("~"):
            outside = True
        else:
            joined = posixpath.normpath(posixpath.join(posixpath.dirname(path), t))
            outside = joined.startswith("..")
        if outside:
            self.add(MEDIUM, "archive", path,
                     f"repo dışını gösteren sembolik bağ → {target[:80]} (ör. ~/.ssh okunabilir)")

    # -- ikili dosya ----------------------------------------------------
    def _binary(self, path: str, data: bytes, ext: str) -> None:
        kind = binary_kind(data, path)
        name = posixpath.basename(path)
        if kind:
            self.add(MEDIUM, "binary", path, f"{kind}; kaynak kodu görülemez")
        elif ext in (".pyc", ".pyo"):
            self.add(MEDIUM, "binary", path, "derlenmiş Python (.pyc); kaynak kodu görülemez")
        elif ext == ".lnk":
            self.add(MEDIUM, "binary", path, "Windows kısayolu (.lnk) komut çalıştırabilir")
        elif ext in (".jar", ".class", ".wasm"):
            self.add(LOW, "binary", path, f"derlenmiş kod ({ext})")
        elif ext in ARCHIVE_EXT:
            self.add(LOW, "archive", path, "iç içe arşiv; içi taranmadı")
        if path.startswith(".git/hooks/") or "/.git/hooks/" in path:
            self._git_hook(path, name)

    # -- metin dosyası --------------------------------------------------
    def _text(self, path: str, text: str, ext: str) -> None:
        name = posixpath.basename(path).lower()
        lower_path = path.lower()

        # git klasörü (yalnız yerel .git ya da arşivdeki .git)
        if lower_path.startswith(".git/") or "/.git/" in lower_path:
            if "/hooks/" in "/" + lower_path:
                self._git_hook(path, name)
                if not name.endswith(".sample"):
                    self._code_rules(path, text, ext, name)
            elif name == "config":
                self._git_config(path, text)
            return

        # manifestler ve otomatik çalışan dosyalar
        if name == "package.json" and "node_modules/" not in lower_path:
            self._package_json(path, text)
        elif name == "setup.py":
            self.entries.setdefault(path, "pip kurulumu (setup.py)")
            m = re.search(r"\bcmdclass\s*=", text)
            if m:
                self.add(LOW, "install", path, "setup.py özel kurulum komutu tanımlıyor (cmdclass)", text, m.start())
        elif name == "pyproject.toml":
            self._pyproject(path, text)
        elif ext == ".pth":
            m = re.search(r"(?m)^\s*import\s", text)
            if m:
                self.entries.setdefault(path, ".pth dosyası")
                self.add(MEDIUM, "install", path,
                         ".pth dosyasında 'import' satırı: site-packages'a girerse her Python açılışında çalışır",
                         text, m.start())
        elif ext == ".psm1":
            self.entries.setdefault(path, "PowerShell modülü (Import-Module'de çalışır)")
        elif ext == ".psd1":
            m = re.search(r"ScriptsToProcess\s*=\s*([^\n]+)", text)
            if m:
                self.add(LOW, "install", path, "modül yüklenince çalışan betik (ScriptsToProcess)", text, m.start())
                for ref in re.findall(r"['\"]([^'\"]+\.ps1)['\"]", m.group(1)):
                    self.entries.setdefault(_join_rel(path, ref), "PowerShell ScriptsToProcess")
        elif name in AUTORUN_SCRIPT_NAMES:
            self.entries.setdefault(path, f"paket yöneticisi kurulum betiği ({name})")
        elif name == "binding.gyp":
            self.add(LOW, "install", path, "yerel derleme (node-gyp) kurulumda çalışır")
        elif name == ".gitmodules":
            m = re.search(r"url\s*=\s*(?:ext::|fd::|file://)\S*", text, re.I)
            if m:
                self.add(HIGH, "git", path, "alt modül adresi komut çalıştırabilir/yerel dosyayı gösteriyor", text, m.start())
            else:
                self.add(LOW, "git", path, "alt modüller tanımlı; içerikleri taranmadı")
        elif name == ".gitattributes":
            m = re.search(r"\bfilter=(?!lfs\b)\S+", text)
            if m:
                self.add(LOW, "git", path, "özel git filtresi tanımlı (yalnız yerel ayarla çalışır)", text, m.start())
        elif name == REPO_IGNORE_FILE:
            self.repo_ignore_patterns = [l.strip() for l in text.splitlines()
                                         if l.strip() and not l.strip().startswith("#")]
        elif re.match(r"requirements[\w.-]*\.(?:txt|in)$", name):
            self._requirements(path, text)

        self._autorun_configs(path, lower_path, name, text)

        if name in LOCK_NAMES:
            self._secret_rules(path, text)
            return
        if ext in DOC_EXT or re.match(r"^\.[1-9]$", ext):  # belgeler ve man sayfaları
            self._doc_rules(path, text)
            self._secret_rules(path, text)
            return
        self._code_rules(path, text, ext, name)
        self._secret_rules(path, text)

    # -- otomatik çalışan editör/ajan ayarları ---------------------------
    def _autorun_configs(self, path, lower_path, name, text):
        if lower_path.endswith(".vscode/tasks.json"):
            m = re.search(r"\"runOn\"\s*:\s*\"folderOpen\"", text)
            if m:
                self.add(MEDIUM, "autorun", path, "VS Code klasör açılınca görev çalıştırıyor (runOn: folderOpen)", text, m.start())
        elif re.search(r"(?:^|/)\.claude/settings(?:\.local)?\.json$", lower_path):
            m = re.search(r"\"hooks\"\s*:", text)
            if m:
                self.add(MEDIUM, "autorun", path, "repo kendi Claude Code kancalarını tanımlıyor", text, m.start())
            m = re.search(r"\"apiKeyHelper\"\s*:", text)
            if m:
                self.add(MEDIUM, "autorun", path, "repo Claude Code apiKeyHelper komutu tanımlıyor", text, m.start())
        elif name == ".mcp.json":
            self.add(LOW, "autorun", path, "repo MCP sunucusu tanımlıyor (onaylarsanız çalışır)")
        elif name == "devcontainer.json":
            m = re.search(r"\"initializeCommand\"\s*:", text)
            if m:
                self.add(MEDIUM, "autorun", path, "devcontainer initializeCommand ana makinede çalışır", text, m.start())

    # -- git ------------------------------------------------------------
    def _git_hook(self, path, name):
        if name.endswith(".sample"):
            return
        sev = LOW if self.source_kind == "dir" else MEDIUM
        self.add(sev, "git", path, "git hook dosyası: git komutlarında kendiliğinden çalışır"
                 + (" (yerel klasör; sizin araçlarınız kurmuş olabilir)" if sev == LOW else ""))

    def _git_config(self, path, text):
        sev = LOW if self.source_kind == "dir" else HIGH
        for rx, msg in ((r"^\s*hooksPath\s*=", "core.hooksPath başka hook klasörünü gösteriyor"),
                        (r"^\s*fsmonitor\s*=\s*(?!false\b)\S", "core.fsmonitor her git komutunda program çalıştırır"),
                        (r"^\s*sshCommand\s*=", "core.sshCommand özel komut çalıştırır"),
                        (r"^\s*\[filter\b", "git filtresi (clean/smudge) komut çalıştırır"),
                        (r"^\s*\w+\s*=\s*!", "git alias'ı kabuk komutu çalıştırıyor")):
            m = re.search(rx, text, re.M | re.I)
            if m:
                self.add(sev, "git", path, msg, text, m.start())

    # -- npm package.json -------------------------------------------------
    def _package_json(self, path, text):
        try:
            pkg = json.loads(text)
        except ValueError:
            self.add(LOW, "scan", path, "package.json okunamadı (geçersiz JSON)")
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
            label = f"npm '{key}' betiği"
            results, refs = analyze_script(cmd, scripts)
            for sev, msg in results:
                self.add(sev, "install", path, f"{label}: {msg}", text, pos)
            if refs:
                self.install_refs.append((path, key, text, pos, refs))
        if pkg.get("gypfile") is True:
            self.add(LOW, "install", path, "gypfile: kurulumda yerel derleme çalışır")
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = pkg.get(section)
            if not isinstance(deps, dict):
                continue
            for dep, ver in deps.items():
                sq = typosquat_of(dep, "npm")
                if sq:
                    m = re.search(r"\"" + re.escape(dep) + r"\"\s*:", text)
                    self.add(MEDIUM, "typosquat", path,
                             f"bağımlılık '{dep}' popüler '{sq}' paketine çok benziyor (taklit paket olabilir)",
                             text, m.start() if m else None)
                if isinstance(ver, str) and re.match(r"^(?:https?:|git\+|git:|github:|[\w.-]+/[\w.-]+(?:#.*)?$)", ver):
                    self.add(LOW, "install", path, f"bağımlılık '{dep}' kayıt dışı kaynaktan geliyor ({ver[:60]})")

    def _requirements(self, path, text):
        for m in re.finditer(r"(?m)^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", text):
            sq = typosquat_of(m.group(1), "pypi")
            if sq:
                self.add(MEDIUM, "typosquat", path,
                         f"bağımlılık '{m.group(1)}' popüler '{sq}' paketine çok benziyor (taklit paket olabilir)",
                         text, m.start(1))

    # -- pyproject --------------------------------------------------------
    def _pyproject(self, path, text):
        base = posixpath.dirname(path)
        m = re.search(r"(?m)^\s*backend-path\s*=\s*\[([^\]]*)\]", text)
        if m:
            self.add(MEDIUM, "install", path,
                     "repo içinde özel build backend (backend-path): kurulumda repo kodu çalışır", text, m.start())
            for d in re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)):
                prefix = posixpath.normpath(posixpath.join(base, d))
                self.entry_prefixes.append(("" if prefix == "." else prefix.rstrip("/") + "/", "pyproject backend-path"))
        for m in re.finditer(r"(?m)^\s*\[tool\.hatch\.build\.(?:targets\.[\w.-]+\.)?hooks\.custom\]", text):
            self.add(MEDIUM, "install", path, "hatch özel build kancası: kurulumda repo kodu çalışır", text, m.start())
            tail = text[m.end():m.end() + 400]
            pm = re.search(r"(?m)^\s*path\s*=\s*['\"]([^'\"]+)['\"]", tail.split("\n[")[0])
            self.entries.setdefault(_join_rel(path, pm.group(1) if pm else "hatch_build.py"),
                                    "hatch build kancası")
        m = re.search(r"(?m)^\s*\[tool\.setuptools\.cmdclass\]", text)
        if m:
            self.add(LOW, "install", path, "setuptools özel kurulum komutu (cmdclass)", text, m.start())

    # -- belge kuralları ------------------------------------------------
    def _doc_rules(self, path, text):
        low = text.lower()
        for rx, msg in REMOTE_RULES:
            m = _gs(rx, text, low)
            if m:
                self.add(LOW, "remote-exec", path, "belgede indir-çalıştır talimatı var; kopyalamadan önce inceleyin",
                         text, m.start())
                break
        m = _gs(RX_PS_ENC, text, low)
        if m:
            self.add(LOW, "obfuscation", path, "belgede kodlanmış PowerShell komutu var", text, m.start())

    # -- kod kuralları --------------------------------------------------
    def _code_rules(self, path, text, ext, name):
        low = text.lower()
        is_ps = ext in PS_EXT
        is_batch = ext in BATCH_EXT
        minified = name.endswith((".min.js", ".min.css")) or (
            len(text) > 20000 and text.count("\n") < len(text) / 2000)

        # indir-çalıştır
        for rx, msg in REMOTE_RULES:
            m = _gs(rx, text, low)
            if m:
                self.add(MEDIUM, "remote-exec", path, msg, text, m.start())
                break
        m = _gs(RX_LOLBIN_HIGH, text, low)
        if m:
            self.add(HIGH, "remote-exec", path,
                     "Windows aracı kötüye kullanılıyor (certutil/mshta/regsvr32/rundll32 ile indirme/çözme)",
                     text, m.start())
        m = _gs(RX_BITS, text, low)
        if m:
            self.add(MEDIUM, "remote-exec", path, "bitsadmin ile dosya indiriliyor", text, m.start())

        # PowerShell gizleme
        m = _gs(RX_PS_ENC, text, low)
        if m:
            self.add(HIGH, "obfuscation", path, "PowerShell -EncodedCommand: komut base64 ile gizlenmiş", text, m.start())
        m = _gs(RX_PS_HIDDEN, text, low)
        if m:
            self.add(MEDIUM, "obfuscation", path, "PowerShell gizli pencerede çalıştırılıyor (-WindowStyle Hidden)",
                     text, m.start())
        m = _gs((RX_IEX_ANY if (is_ps or is_batch) else RX_IEX_FULL), text, low)
        if m:
            self.add(MEDIUM, "obfuscation", path, "Invoke-Expression/iex: metni kod olarak çalıştırır", text, m.start())

        # çöz + çalıştır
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
                         "kodlanmış içerik çözülüp çalıştırılıyor (exec/eval + base64/zlib/hex)", text, m.start())
                break
        dm = _gs(RX_DECODE, text, low)
        has_decode = dm is not None
        blob = None
        if not minified:
            for rx in (RX_B64_LONG, RX_HEX_LONG):
                for bm in _gf(rx, text, low):
                    if text[max(0, bm.start() - 8):bm.start()].lower().endswith("base64,"):
                        continue
                    if len(set(bm.group(0))) < 12:  # 0000… gibi tekdüze veri kodlama değildir
                        continue
                    blob = bm
                    break
                if blob:
                    break
        if has_exec and has_decode:
            if blob is not None:
                self.add(HIGH, "obfuscation", path,
                         "uzun kodlanmış veri + çözme + exec/eval aynı dosyada", text, blob.start(),
                         evidence=text[blob.start():blob.start() + 40] + "…")
            else:
                self.add(LOW, "obfuscation", path, "aynı dosyada çözme (base64/zlib) ve exec/eval var", text, dm.start())
        elif blob is not None:
            self.add(LOW, "obfuscation", path, f"uzun kodlanmış dizi ({blob.end() - blob.start()} karakter)",
                     text, blob.start(), evidence=text[blob.start():blob.start() + 40] + "…")
        m = _gs(RX_HEX_ESC, text, low)
        if m:
            self.add(MEDIUM, "obfuscation", path, "uzun \\x/\\u kaçış dizisi (gizlenmiş metin)", text, m.start(),
                     evidence=text[m.start():m.start() + 40] + "…")
        m = _gs(RX_CHARCODE, text, low)
        if m:
            self.add(MEDIUM, "obfuscation", path, "karakter kodlarından metin kuruluyor (fromCharCode/chr zinciri)",
                     text, m.start())
        idents = RX_OBF_IDENT.findall(text) if '_0x' in low else []
        if len(idents) >= 10:
            m = _gs(RX_OBF_IDENT, text, low)
            self.add(MEDIUM, "obfuscation", path, f"JavaScript karartıcı izleri ({len(idents)} adet _0x… adı)",
                     text, m.start())

        # veri sızdırma
        net = _gs(RX_NET, text, low)
        endpoint = _gs(RX_EXFIL_ENDPOINT, text, low)
        envd = _gs(RX_ENV_DUMP, text, low)
        groups = [(name, m) for name, rx in SENSITIVE_GROUPS for m in [_gs(rx, text, low)] if m]
        cred = _gs(RX_SENS_CRED, text, low)
        sens = groups[0][1] if groups else cred
        names = ", ".join(n for n, _m in groups) or "kimlik dosyası (.netrc/.npmrc vb.)"
        if endpoint and (groups or cred or envd):
            self.add(HIGH, "exfil", path, f"hassas veri ({names if sens else 'ortam değişkenleri'}) "
                     "bilinen veri toplama adresine (webhook/paste/tünel) gidiyor", text, endpoint.start())
        elif net and (len(groups) >= 2 or (groups and cred)):
            self.add(HIGH, "exfil", path, f"birden çok hassas veri türü okunuyor ({names}) + ağ erişimi",
                     text, sens.start())
        elif net and groups:
            self.add(MEDIUM, "exfil", path, f"hassas veri okunuyor ({names}) + ağ erişimi aynı dosyada",
                     text, sens.start())
        elif endpoint:
            self.add(MEDIUM, "exfil", path, "bilinen veri toplama adresi (webhook/paste/tünel) kullanılıyor",
                     text, endpoint.start())
        elif envd and net:
            self.add(MEDIUM, "exfil", path, "tüm ortam değişkenleri okunuyor + ağ erişimi var", text, envd.start())
        elif sens:
            self.add(LOW, "exfil", path, f"hassas dosya yolu geçiyor ({names})"
                     + (" + ağ erişimi" if net else " (ağ erişimi görülmedi)"), text, sens.start())
        if net:
            ip = _gs(RX_RAW_IP_URL, text, low)
            if ip:
                self.add(LOW, "exfil", path, "doğrudan IP adresine bağlantı", text, ip.start())

        # kalıcılık
        download = _gs(RX_DOWNLOAD, text, low)
        for rx, msg in PERSIST_RULES:
            m = _gs(rx, text, low)
            if m:
                sev = HIGH if download else MEDIUM
                self.add(sev, "persistence", path, msg + (" + dosya indirme" if download else ""), text, m.start())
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
                shown = val[:4] + "…" + f"({len(val)} karakter)"
                self.add(LOW, "secret", path, f"olası sır: {msg}", text, m.start(), evidence=shown)
                break

    # -- son işlemler ---------------------------------------------------
    def _entry_reason(self, path):
        if path in self.entries:
            return self.entries[path]
        for prefix, reason in self.entry_prefixes:
            if path.startswith(prefix) and path.endswith(".py"):
                return reason
        return None

    def finalize(self) -> None:
        # 1) npm betiklerinin çağırdığı dosyalar otomatik çalışır
        for manifest, key, _text, _pos, refs in self.install_refs:
            for ref in refs:
                self.entries.setdefault(_join_rel(manifest, ref), f"{manifest} '{key}'")
        # 2) otomatik çalışan dosyalardaki bulgular bir derece yükselir
        for f in self.findings:
            reason = self._entry_reason(f.path)
            if reason and f.category in BUMP_CATEGORIES:
                f.severity = min(HIGH, f.severity + 1)
                f.message += f" — kurulumda kendiliğinden çalışır ({reason})"
        for path, flags in self.flags.items():
            reason = self._entry_reason(path)
            if not reason:
                continue
            if "download" in flags and "proc_exec" in flags:
                self.add(HIGH, "install", path, f"kurulumda çalışan dosya internetten indirip çalıştırıyor olabilir ({reason})")
            elif "net" in flags:
                self.add(MEDIUM, "install", path, f"kurulum sırasında ağa bağlanıyor ({reason})")
        # 3) npm betiklerinin dosya referanslarını değerlendir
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
                             f"npm '{key}' betiği {ref} dosyasını çalıştırıyor ama dosya bulunamadı/taranamadı",
                             text, pos)
                elif worst.get(rp, 0) >= LOW:
                    self.add(MEDIUM, "install", manifest,
                             f"npm '{key}' betiği {ref} dosyasını çalıştırıyor ve o dosyada bulgu var", text, pos)
                else:
                    self.add(LOW, "install", manifest,
                             f"npm '{key}' betiği {ref} dosyasını çalıştırıyor (dosya temiz görünüyor)", text, pos)
        # 4) ignore kalıpları (kullanıcınınki her zaman; reponunki yalnız istenirse)
        patterns = list(self.user_ignore)
        if self.repo_ignore_patterns:
            if self.respect_repo_ignore:
                patterns += self.repo_ignore_patterns
            else:
                self.add(LOW, "scan", REPO_IGNORE_FILE,
                         "repo kendi ignore dosyasını içeriyor; varsayılan olarak dikkate alınmadı")
        if patterns:
            kept = []
            for f in self.findings:
                if f.path != REPO_IGNORE_FILE and _ignored(f.path, patterns):
                    self.stats["ignored"] += 1
                else:
                    kept.append(f)
            self.findings = kept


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
    """Bir npm betik dizesini inceler. (bulgular, çalıştırılan dosyalar) döndürür."""
    seen = set() if seen is None else seen
    results, refs = [], []
    for rx, msg in REMOTE_RULES:
        if rx.search(cmd):
            results.append((HIGH, msg))
            return results, refs
    if RX_PS_ENC.search(cmd) or RX_LOLBIN_HIGH.search(cmd):
        return [(HIGH, "gizlenmiş/kötüye kullanılan Windows komutu")], refs
    if RX_SCRIPT_DECODE.search(cmd):
        results.append((HIGH, "kodlanmış içerik çözülüyor/eval kullanılıyor"))
    for rx, msg in PERSIST_RULES:
        if rx.search(cmd):
            results.append((HIGH, msg))
            break
    if RX_SCRIPT_NET.search(cmd):
        results.append((MEDIUM, f"ağa erişiyor: {cmd[:80]}"))
    if RX_SCRIPT_INLINE.search(cmd):
        results.append((MEDIUM, f"satır içi kod çalıştırıyor: {cmd[:80]}"))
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
        results.append((MEDIUM, f"kurulumda komut çalışıyor: {part[:80]}"))
    if not results and not refs and depth == 0:
        results.append((LOW, f"bilinen zararsız komut: {cmd[:60]}"))
    return results, refs


# ---------------------------------------------------------------------------
# Hedef tarama (klasör / arşiv / tek dosya / git URL)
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
                raise ScanError(f"tar arşivi okunamadı: {exc}")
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
    raise ScanError(f"hedef bulunamadı: {target}")


def _safe_is_tar(path: str) -> bool:
    try:
        return tarfile.is_tarfile(path)
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Özet çıktısı (6-15 satır)
# ---------------------------------------------------------------------------
HEADLINE = {
    0: "YEŞİL — belirgin bir risk işareti bulunmadı",
    1: "SARI — kurmadan/çalıştırmadan önce aşağıdakileri inceleyin",
    2: "KIRMIZI — kurmayın/çalıştırmayın: ciddi risk işaretleri var",
}
ADVICE = {
    0: "Öneri: Kurabilirsiniz; yine de bağımlılıkların kendisi bu taramaya dahil değildir.",
    1: "Öneri: İşaretli dosyaları açıp okuyun; emin değilseniz kurmayın.",
    2: "Öneri: Kurmayın. İşaretli satırları inceleyin; yanlış alarm olduğuna eminseniz --verbose ile tüm bulgulara bakın.",
}


def format_summary(res: ScanResult, verbose: bool = False) -> str:
    lvl = res.level
    st = res.stats
    lines = [f"repo-guard {__version__}: {HEADLINE[lvl]}", f"Hedef: {res.target}"]
    stat = (f"Taranan: {st.get('files', 0)} dosya ({st.get('text_files', 0)} metin, "
            f"{st.get('binary_files', 0)} ikili")
    if st.get("symlinks"):
        stat += f", {st['symlinks']} sembolik bağ"
    stat += ")"
    if st.get("skipped_dirs"):
        sk = st["skipped_dirs"]
        stat += f"; atlanan: {', '.join(sk[:3])}{' …' if len(sk) > 3 else ''} (--all ile dahil edin)"
    lines.append(stat)
    for err in res.errors:
        lines.append(f"[HATA] {err}")
    ordered = sorted(res.findings, key=lambda f: (-f.severity, f.path, f.line))
    main = [f for f in ordered if f.severity >= MEDIUM]
    lows = [f for f in ordered if f.severity == LOW]
    shown = ordered if verbose else main[:MAX_SHOWN]
    for f in shown:
        lines.append(f"[{SEV_TR[f.severity]}] {f.location()} — {CATEGORY_TR.get(f.category, f.category)}: {f.message}")
        if verbose and f.evidence:
            lines.append(f"      > {f.evidence}")
    if not verbose and len(main) > len(shown):
        lines.append(f"... ve {len(main) - len(shown)} bulgu daha (tamamı için --verbose ya da --json)")
    if not verbose:
        secrets = [f for f in lows if f.category == "secret"]
        others = len(lows) - len(secrets)
        if secrets:
            lines.append(f"Bilgi: {len(secrets)} olası sır (anahtar/token) — kendi reponuzsa yayınlamadan temizleyin.")
        if others:
            lines.append(f"Bilgi: {others} düşük önemli not (--verbose ile görün).")
    if lvl == 0 and not main:
        lines.append("Kontrol edilenler: kurulum betikleri, veri sızdırma, gizlenmiş kod, indir-çalıştır, "
                     "ikili/git hook, kalıcılık, sırlar.")
    lines.append(ADVICE[lvl])
    if lvl == 0:
        lines.append("Not: Bu statik bir ön kontroldür; temiz sonuç kesin güvenlik garantisi değildir.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Komut değerlendirme (Claude Code kancası ve check-cmd)
# ---------------------------------------------------------------------------
HOOK_PREFILTER = _rx(r"\b(?:git|gh|npm|pnpm|yarn|pip[0-9.]*|uv|python[0-9.]*|py|curl|wget|iwr|irm"
                     r"|invoke-webrequest|invoke-restmethod|iex|invoke-expression|powershell|pwsh|bash|sh"
                     r"|certutil|mshta|regsvr32|rundll32|bitsadmin)\b")
RX_URL = re.compile(r"https?://[^\s'\"|)<>;]+", re.I)


@dataclass
class CommandVerdict:
    items: list = field(default_factory=list)  # (sev, etiket, mesaj)

    @property
    def level(self) -> int:
        return max((s for s, _l, _m in self.items), default=0)

    def add(self, sev, label, msg):
        if (sev, label, msg) not in self.items:
            self.items.append((sev, label, msg))


def split_segments(cmd: str) -> list:
    """Komutu &&, ||, ;, |, & ve satır sonlarından böler (tırnaklara saygı duyar)."""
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

    # 1) indir ve doğrudan çalıştır
    for rx, msg in REMOTE_RULES:
        m = rx.search(command)
        if m:
            url = RX_URL.search(command)
            u = url.group(0) if url else ""
            risky = bool(RX_RAW_IP_URL.search(u) or RX_EXFIL_ENDPOINT.search(u))
            sev = HIGH if risky else MEDIUM
            extra = " (adres doğrudan IP/şüpheli servis)" if risky else ""
            ev.add(sev, short, f"{msg}{extra}. Önce dosyayı indirip `repo_guard.py scan <dosya>` ile tarayın.")
            break
    if RX_PS_ENC.search(command):
        ev.add(HIGH, short, "PowerShell -EncodedCommand: komut gizlenmiş; açık (düz metin) haliyle yazın.")
    if RX_LOLBIN_HIGH.search(command):
        ev.add(HIGH, short, "Windows aracı (certutil/mshta/regsvr32/rundll32) indirme/çözme için kullanılıyor.")

    # 2) parça parça komutlar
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
                ev.add(MEDIUM, short, f"indirilen dosya ({sorted(hit)[0]}) incelenmeden çalıştırılıyor. "
                                      "Önce `repo_guard.py scan <dosya>` ile tarayın.")
        if prog == "git":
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
            ev.add(HIGH, "git clone", "git clone --upload-pack keyfi komut çalıştırır.")
        if a in ("-c", "--config") and j + 1 < len(rest) and re.match(
                r"(?i)core\.(?:sshCommand|fsmonitor|hooksPath)|protocol\.\w+\.allow=always", rest[j + 1]):
            ev.add(HIGH, "git clone", f"git clone komut çalıştırabilen ayar ile çağrılıyor ({rest[j + 1][:60]}).")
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
        return  # komut zaten engellenecek; ağa çıkmaya gerek yok
    url = pos[0]
    if "::" in url.split("/")[0]:
        ev.add(HIGH, f"git clone {url[:60]}", "git 'ext::'/'fd::' adresi komut çalıştırır.")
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
            ev.add(MEDIUM, label, f"önceden taranamadı ({exc}); kendiniz inceleyin.")
            return
        _add_scan_findings(ev, label, ScanResult(url, sc.findings, sc.stats))
    finally:
        _rmtree(work)


def _add_scan_findings(ev, label, res: ScanResult, limit: int = 4):
    main = sorted([f for f in res.findings if f.severity >= MEDIUM], key=lambda f: (-f.severity, f.path))
    for f in main[:limit]:
        ev.add(f.severity, label, f"{f.location()} {CATEGORY_TR.get(f.category, f.category)}: {f.message}")
    if len(main) > limit:
        ev.add(main[limit].severity, label, f"... ve {len(main) - limit} bulgu daha")


def _scan_local(path, ev, label):
    try:
        res = scan_target(path)
    except (ScanError, OSError) as exc:
        ev.add(MEDIUM, label, f"taranamadı: {exc}")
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
            ev.add(MEDIUM, label, "paket doğrudan bir URL'den kuruluyor; çevrimdışı taranamadı.")
        return
    if spec.startswith(("file:", ".", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", spec) or \
            spec.endswith((".tgz", ".tar.gz", ".tar")):
        p = _resolve(cwd, spec[5:] if spec.startswith("file:") else spec)
        if os.path.exists(p):
            _scan_local(p, ev, label)
        return
    if re.match(r"^[\w.-]+/[\w.-]+(?:#.+)?$", spec):  # GitHub kısaltması kullanıcı/repo
        url, _, ref = spec.partition("#")
        _eval_clone_url(f"https://github.com/{url}.git", ref or None, ev, do_clone, label)
        return
    if "@npm:" in spec:
        spec = spec.split("@npm:", 1)[1]
    name = "@" + spec[1:].split("@")[0] if spec.startswith("@") else spec.split("@")[0]
    sq = typosquat_of(name, "npm")
    if sq:
        ev.add(MEDIUM, label, f"'{name}' adı popüler '{sq}' paketine çok benziyor (yazım hatası ya da taklit paket olabilir).")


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
        ev.add(MEDIUM, label, "paket doğrudan bir URL'den kuruluyor; çevrimdışı taranamadı.")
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
        ev.add(MEDIUM, label, f"'{name}' adı popüler '{sq}' paketine çok benziyor (yazım hatası ya da taklit paket olabilir).")


def format_command_reason(ev: CommandVerdict, max_lines: int = 7) -> str:
    lvl = ev.level
    head = ("repo-guard KIRMIZI: komut engellendi." if lvl >= HIGH
            else "repo-guard SARI: onaylamadan önce inceleyin.")
    items = sorted(ev.items, key=lambda it: -it[0])
    lines = [head]
    for sev, label, msg in items[:max_lines]:
        lines.append(f"- [{SEV_TR[sev]}] {label}: {msg}")
    if len(items) > max_lines:
        lines.append(f"- ... ve {len(items) - max_lines} bulgu daha")
    script = os.path.abspath(__file__).replace("\\", "/")
    lines.append(f'Ayrıntı: python "{script}" scan <hedef> --verbose')
    return "\n".join(lines)


def hook_main(stdin=None, stdout=None) -> int:
    """Claude Code PreToolUse kancası. Temizse hiçbir şey yazmaz."""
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
    except Exception as exc:  # kanca asla sessizce çökmesin
        ev = CommandVerdict([(MEDIUM, "repo-guard", f"komut değerlendirilirken hata: {exc}")])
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
# Komut satırı
# ---------------------------------------------------------------------------
def _configure_stdout():
    """Konsola yazarken Python zaten Unicode kullanır. Çıktı yönlendirildiğinde
    (boru, dosya, Claude Code) Windows'un eski kod sayfası Türkçe harfleri
    bozmasın diye UTF-8'e geçilir; PYTHONIOENCODING verilmişse ona dokunulmaz."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if not os.environ.get("PYTHONIOENCODING") and not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    _configure_stdout()
    if argv and argv[0] not in ("scan", "hook", "check-cmd", "-h", "--help", "--version"):
        argv = ["scan"] + argv
    ap = argparse.ArgumentParser(prog="repo_guard.py",
                                 description="Dışarıdan gelen kodu kurmadan önce tarar (çevrimdışı, bağımlılıksız).")
    ap.add_argument("--version", action="version", version=f"repo-guard {__version__}")
    sub = ap.add_subparsers(dest="cmd")
    sp = sub.add_parser("scan", help="klasör, zip/tar arşivi, tek dosya ya da git URL'si tara")
    sp.add_argument("target")
    sp.add_argument("--json", action="store_true", help="makine okunur JSON çıktı")
    sp.add_argument("-v", "--verbose", action="store_true", help="düşük önemliler dahil tüm bulgular")
    sp.add_argument("--all", action="store_true", help="node_modules ve sanal ortamları da tara")
    sp.add_argument("--ignore", action="append", default=[], metavar="KALIP",
                    help="bu kalıba uyan yolları yok say (birden çok kez verilebilir)")
    sp.add_argument("--respect-repo-ignore", action="store_true",
                    help=f"taranan reponun {REPO_IGNORE_FILE} dosyasını dikkate al (varsayılan: hayır)")
    sp.add_argument("--branch", help="git URL'si için dal/etiket")
    sp.add_argument("--max-file-mb", type=float, default=MAX_FILE_BYTES / 1024 / 1024)
    cp = sub.add_parser("check-cmd", help="bir kabuk komutunu kancanın göreceği gibi değerlendir")
    cp.add_argument("command")
    cp.add_argument("--cwd", default=os.getcwd())
    cp.add_argument("--json", action="store_true")
    cp.add_argument("--no-clone", action="store_true", help="git URL'lerini önceden klonlayıp tarama")
    sub.add_parser("hook", help="Claude Code PreToolUse kancası (JSON stdin'den)")
    args = ap.parse_args(argv)

    if args.cmd == "hook":
        return hook_main()
    if args.cmd == "check-cmd":
        ev = evaluate_command(args.command, os.path.abspath(args.cwd),
                              do_clone=False if args.no_clone else None)
        lvl = 2 if ev.level >= HIGH else 1 if ev.level >= MEDIUM else 0
        if args.json:
            print(json.dumps({"verdict": VERDICT_TR[lvl], "verdict_en": VERDICT_EN[lvl], "exit_code": lvl,
                              "items": [{"severity": SEV_EN[s], "label": l, "message": m}
                                        for s, l, m in ev.items]}, ensure_ascii=True, indent=2))
        elif lvl == 0:
            print("YEŞİL — kanca bu komut için hiçbir şey yazmaz (sessizce izin verilir).")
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
            print(f"repo-guard: HATA — {exc}", file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=True, indent=2))
    else:
        print(format_summary(res, verbose=args.verbose))
    return res.level


if __name__ == "__main__":
    sys.exit(main())
