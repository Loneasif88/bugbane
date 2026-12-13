#!/usr/bin/env python3
"""
Bugbane - static security & bug scanner.  Python 3.9+, no third-party packages.

Scans a project folder (Python, JavaScript/TypeScript, Java/JSP, PHP, HTML,
XML, YAML, properties, Dockerfiles, .env ...) for security holes and bugs, then
reports what is wrong and how to fix it.

    bugbane <path>                         # console report
    bugbane <path> --html report.html      # + visual HTML report
    bugbane <path> --json report.json      # + machine readable
    bugbane <path> --fail-on high          # exit 1 for CI pipelines
    bugbane <path> --no-history            # skip git-history scan
    bugbane <path> --exclude tests docs    # skip folders

Suppress a deliberate finding by adding   bugbane:ignore   to that line.
Only scan code you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import ast
import html
import json
import math
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "1.0.0"
IGNORE = "bugbane:ignore"
SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
PENALTY = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 3, "LOW": 1, "INFO": 0}

CHECKLIST = ["Updates", "Clean up", "Files", "Database", "Passwords", "Git",
             "API Keys", ".env", "Admin", "Login", "Own Data", "Forms", "XSS",
             "Rate Limit", "Endpoints", "CORS", "Headers", "Debug mode"]
EXTRA = ["Injection", "Crypto", "Infra", "Code Quality"]

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", "target",
             "build", "dist", ".idea", ".vscode", ".gradle", ".mvn", "vendor", ".next",
             ".tox", "site-packages", "bower_components", ".svn", "coverage", ".pytest_cache"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
              "poetry.lock", "pipfile.lock", "go.sum", "cargo.lock", "gemfile.lock"}
MAX_BYTES = 1_500_000

LANG = {".py": "py", ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js",
        ".cjs": "js", ".vue": "js", ".java": "java", ".jsp": "java", ".kt": "java",
        ".php": "php", ".html": "html", ".htm": "html", ".xhtml": "html", ".ftl": "html",
        ".xml": "xml", ".yml": "yaml", ".yaml": "yaml", ".properties": "props",
        ".ini": "props", ".cfg": "props", ".conf": "props", ".toml": "props",
        ".json": "json", ".sh": "sh", ".bash": "sh", ".gradle": "gradle", ".txt": "txt",
        ".rb": "rb", ".go": "go", ".cs": "cs", ".rs": "rs", ".swift": "other",
        ".scala": "other", ".c": "other", ".cpp": "other", ".h": "other", ".tf": "tf",
        ".tfvars": "tf", ".sql": "sql", ".erb": "html", ".cshtml": "html", ".razor": "html",
        ".config": "xml"}
CODE = {"py", "js", "java", "php", "sh", "env", "go", "rb", "cs", "rs", "tf", "sql", "other", "gradle"}
LANG_NAMES = {"py": "Python", "js": "JavaScript/TS", "java": "Java/Kotlin/JSP", "php": "PHP", "html": "HTML/templates",
              "xml": "XML", "yaml": "YAML", "props": "Config", "json": "JSON", "sh": "Shell", "docker": "Docker",
              "env": ".env", "go": "Go", "rb": "Ruby", "cs": "C#", "rs": "Rust", "tf": "Terraform", "sql": "SQL",
              "gradle": "Gradle", "txt": "Text", "other": "Other"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg", ".woff", ".woff2", ".ttf", ".eot",
              ".otf", ".mp3", ".mp4", ".mov", ".avi", ".pdf", ".class", ".jar", ".war", ".exe", ".dll", ".so",
              ".dylib", ".o", ".a", ".pyc", ".bin", ".dat", ".iso", ".psd", ".lock"}

TEST_RE = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|cypress)/|(^|/)test_[^/]*$|\.(test|spec)\.[a-z]+$|Test\.java$", re.I)
NOISE_PATH = re.compile(r"(locale|i18n|lang|translations?|messages|fixtures?|mocks?|testdata)", re.I)

SENSITIVE_FILE_RE = re.compile(
    r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|\.htpasswd|\.pgpass|\.git-credentials|"
    r"credentials\.json|service[-_]account[\w\-]*\.json|secrets?\.ya?ml|wp-config\.php|"
    r"[^/]+\.(pem|key|p12|pfx|jks|keystore|kdbx|ovpn))$", re.I)
JUNK_FILE_RE = re.compile(r"(\.(bak|orig|old|swp|swo|tmp|rej|log)|~)$|(^|/)(\.DS_Store|Thumbs\.db)$", re.I)
ARCHIVE_RE = re.compile(r"\.(zip|tar|tgz|gz|rar|7z)$", re.I)
DBFILE_RE = re.compile(r"\.(sqlite3?|db|mdb|dump)$", re.I)


# --------------------------------------------------------------------------- model
@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    title: str
    file: str
    line: int
    snippet: str
    advice: str


@dataclass
class Rule:
    id: str
    cat: str
    sev: str
    title: str
    rx: "re.Pattern"
    langs: frozenset
    advice: str
    multiline: bool = False
    skip_tests: bool = False
    skip_if: "re.Pattern | None" = None


def R(id, cat, sev, title, pattern, langs, advice, flags=0, multiline=False,
      skip_tests=False, skip_if=None):
    return Rule(id, cat, sev, title, re.compile(pattern, flags | (re.S if multiline else 0)),
                frozenset(langs), advice, multiline, skip_tests,
                re.compile(skip_if, re.I) if skip_if else None)


I = re.I
RULES = [
    # ------------------------------------------------------------ Database
    R("DB001", "Database", "HIGH", "SQL built with string concatenation/formatting (SQL injection)",
      r"""\.(execute|executemany|raw|read_sql|read_sql_query|text|exec_driver_sql)\(\s*(f["']|["'][^"']*["']\s*(%|\+)|[^)"']*\.format\()""",
      {"py"}, "Use parameterised queries: cursor.execute('SELECT * FROM t WHERE id = %s', (id,))."),
    R("DB002", "Database", "HIGH", "SQL built with string concatenation/template (SQL injection)",
      r"""\.(query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*(`[^`]*\$\{|["'][^"']*["']\s*\+)""",
      {"js"}, "Use placeholders: db.query('SELECT * FROM t WHERE id = ?', [id])."),
    R("DB003", "Database", "HIGH", "SQL built with string concatenation (SQL injection)",
      r"""\.(executeQuery|executeUpdate|execute|createQuery|createNativeQuery|prepareStatement|queryForList|queryForObject|update)\(\s*"[^"]*"\s*\+""",
      {"java"}, "Use PreparedStatement / named parameters (:id) instead of '+' concatenation."),
    R("DB004", "Database", "CRITICAL", "User input placed directly inside SQL (SQL injection)",
      r"""(mysqli_query|->query|mysql_query|->exec)\(.*\$_(GET|POST|REQUEST|COOKIE)|["'](SELECT|INSERT|UPDATE|DELETE)\b[^"']*\$_(GET|POST|REQUEST|COOKIE)""",
      {"php"}, "Use PDO prepared statements with bound parameters.", I),
    R("DB005", "Database", "CRITICAL", "Database connection string contains a password",
      r"""(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis|amqp|mssql)://[^:\s/"']+:[^@\s"']{3,}@""",
      {"*"}, "Move credentials to environment variables / a secret manager and rotate this password.",
      skip_if=r"://[^:@/\s]+:(\$|\{|<|%|x{3,}|\*{3,}|password@|pass@|changeme)"),
    R("DB006", "Database", "HIGH", "Default / empty database password",
      r"""(jdbc\.password|spring\.datasource\.password|DB_PASSWORD|DATABASE_PASSWORD|MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD)\s*[=:]\s*["']?(root|admin|password|123456|postgres|mysql|)["']?\s*$""",
      {"props", "yaml", "env"}, "Use a long random password stored outside the repository.", I),

    # ------------------------------------------------------------ Injection
    R("INJ001", "Injection", "HIGH", "OS command execution (command injection risk)",
      r"""\bos\.(system|popen)\(|subprocess\.\w+\([^)]*shell\s*=\s*True""",
      {"py"}, "Use subprocess.run([...list...]) without shell=True and never pass user input."),
    R("INJ002", "Injection", "HIGH", "OS command execution (command injection risk)",
      r"""\b(execSync|execFileSync)\(|\bexec\(\s*(`[^`]*\$\{|["'][^"']*["']\s*\+)""",
      {"js"}, "Use execFile/spawn with an argument array and validate all input."),
    R("INJ003", "Injection", "HIGH", "eval() / dynamic code execution",
      r"""\beval\(|new\s+Function\(|setTimeout\(\s*["'`]""",
      {"js"}, "Avoid eval; parse data with JSON.parse and use real functions."),
    R("INJ004", "Injection", "HIGH", "Dangerous PHP function (code/command execution)",
      r"""(?<![\w>:$])(eval|system|shell_exec|passthru|popen|proc_open|exec)\s*\(""",
      {"php"}, "Remove it, or whitelist exact commands and escape arguments with escapeshellarg()."),
    R("INJ005", "Injection", "MEDIUM", "Runtime command execution",
      r"""Runtime\.getRuntime\(\)\.exec\(|new\s+ProcessBuilder\(""",
      {"java"}, "Never include user input in commands; validate against a strict whitelist."),
    R("INJ006", "Injection", "HIGH", "Unsafe deserialization (can lead to remote code execution)",
      r"""\bpickle\.loads?\(|\bmarshal\.loads?\(|\byaml\.load\((?![^)]*Loader\s*=\s*(yaml\.)?(Safe|CSafe))""",
      {"py"}, "Use json, or yaml.safe_load; never unpickle data from users."),
    R("INJ007", "Injection", "HIGH", "Unsafe deserialization (can lead to remote code execution)",
      r"""new\s+ObjectInputStream\(|enableDefaultTyping|XMLDecoder|unserialize\(|node-serialize""",
      {"java", "php", "js"}, "Use JSON with a strict schema; never deserialize untrusted objects."),
    R("INJ008", "Endpoints", "MEDIUM", "Possible SSRF (server fetches a URL supplied by the user)",
      r"""requests\.\w+\(\s*request\.(args|form|json|GET|POST|values|data)|urlopen\(\s*request\.|(axios(\.\w+)?|fetch|got|http\.get|https\.get)\(\s*req\.(query|body|params)""",
      {"py", "js"}, "Whitelist allowed hosts and block internal IP ranges before fetching."),
    R("INJ009", "Endpoints", "MEDIUM", "Possible open redirect",
      r"""redirect\(\s*request\.(args|GET|POST|form)|redirect\(\s*req\.(query|body|params)|header\(\s*["']Location:\s*["']?\s*\.?\s*\$_(GET|POST)|sendRedirect\(\s*request\.getParameter""",
      {"py", "js", "php", "java"}, "Only redirect to relative paths or a whitelist of known URLs.", I),

    # ------------------------------------------------------------ XSS
    R("XSS001", "XSS", "HIGH", "Raw HTML injected into the page (XSS)",
      r"""\.innerHTML\s*\+?=|\.outerHTML\s*=|document\.write(ln)?\(|insertAdjacentHTML\(|\$\([^)]*\)\.html\(\s*[A-Za-z_]""",
      {"js", "html"}, "Use textContent, or sanitise with DOMPurify before inserting HTML."),
    R("XSS002", "XSS", "HIGH", "Framework output escaping disabled",
      r"""dangerouslySetInnerHTML|v-html\s*=|\[innerHTML\]|bypassSecurityTrust(Html|Script|Url)""",
      {"js", "html"}, "Render as text; if HTML is unavoidable, sanitise it on the server first."),
    R("XSS003", "XSS", "MEDIUM", "Template escaping disabled / template built from strings",
      r"""\|\s*safe\b|mark_safe\(|\bMarkup\(|\{%\s*autoescape\s+off|render_template_string\(""",
      {"py", "html"}, "Keep autoescape on; never pass user text to render_template_string."),
    R("XSS004", "XSS", "HIGH", "Unescaped output (XSS)",
      r"""th:utext|escapeXml\s*=\s*["']false["']|<%=\s*request\.getParameter|out\.print(ln)?\(\s*request\.getParameter""",
      {"java", "html"}, "Use th:text / <c:out> (escaped) instead of unescaped output."),
    R("XSS005", "XSS", "HIGH", "User input echoed straight into the page (XSS)",
      r"""\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE)""",
      {"php"}, "Wrap output in htmlspecialchars($x, ENT_QUOTES, 'UTF-8')."),
    R("XSS006", "XSS", "LOW", "External script loaded without Subresource Integrity",
      r"""<script[^>]+src\s*=\s*["']https?://(?!localhost)[^"']+["'](?![^>]*integrity)""",
      {"html"}, "Add integrity=\"sha384-...\" crossorigin=\"anonymous\" or self-host the file.", I),

    # ------------------------------------------------------------ Forms
    R("FRM001", "Forms", "HIGH", "Form submits over plain HTTP",
      r"""<form\b[^>]*action\s*=\s*["']http://""", {"html", "java"},
      "Submit to https:// only.", I),
    R("FRM002", "Forms", "MEDIUM", "CSRF protection disabled",
      r"""csrf\([^)]*disable|csrf\(\)\s*\.\s*disable|@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False""",
      {"py", "java", "props"}, "Keep CSRF protection on for any cookie-authenticated form or endpoint."),

    # ------------------------------------------------------------ Debug mode
    R("DBG001", "Debug mode", "HIGH", "Debug mode enabled",
      r"""\bapp\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True|FLASK_DEBUG\s*=\s*(1|true)|FLASK_ENV\s*=\s*development""",
      {"py", "env", "props"}, "Turn debug off in production; it exposes stack traces and sometimes a remote console."),
    R("DBG002", "Debug mode", "HIGH", "Debug / verbose error output enabled",
      r"""^\s*(app\.debug|APP_DEBUG|debug)\s*[=:]\s*(true|1|on)\b|display_errors["']?\s*[=,]\s*["']?(On|1|true)|server\.error\.include-stacktrace\s*[=:]\s*always|NODE_ENV\s*[=:]\s*["']?development""",
      {"env", "props", "yaml", "php", "js"}, "Disable verbose errors in production and log them privately.", I),
    R("DBG003", "Debug mode", "HIGH", "Struts dev mode / dangerous Struts setting enabled",
      r"""struts\.devMode["']?\s*(value\s*=\s*["']true|[=:]\s*true)|struts\.enable\.DynamicMethodInvocation["']?[^>\n]*true|struts\.ognl\.allowStaticMethodAccess["']?[^>\n]*true""",
      {"xml", "props"}, "Set devMode=false and disable dynamic method invocation / static method access."),
    R("DBG004", "Debug mode", "MEDIUM", "Actuator / H2 console / admin tooling exposed",
      r"""management\.endpoints\.web\.exposure\.include\s*[=:]\s*["']?\*|include:\s*["']?\*["']?\s*$|management\.security\.enabled\s*=\s*false|spring\.h2\.console\.enabled\s*=\s*true|web-allow-others\s*=\s*true""",
      {"props", "yaml", "env"}, "Expose only /health, and put the rest behind authentication.", I),

    # ------------------------------------------------------------ CORS
    R("COR001", "CORS", "HIGH", "CORS allows every origin",
      r"""Access-Control-Allow-Origin["']?\s*[:,=)]\s*["']?\*|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|origin\s*:\s*(true|["']\*["'])|allow_origins\s*=\s*\[\s*["']\*["']|allowedOrigins?\(\s*"\*"|@CrossOrigin(\(\s*\))?\s*$|@CrossOrigin\([^)]*origins\s*=\s*\{?\s*"\*"|\bcors\(\s*\)|CORS\(\s*app\s*\)|origins\s*=\s*["']\*["']|allowedOriginPatterns\(\s*"\*"|header\(\s*["']Access-Control-Allow-Origin:\s*\*""",
      {"py", "js", "java", "php", "props", "yaml"},
      "List the exact origins you trust. Wildcard + credentials lets any website act as your user."),

    # ------------------------------------------------------------ Endpoints / transport
    R("END001", "Endpoints", "MEDIUM", "Django ALLOWED_HOSTS accepts any host",
      r"""ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']""", {"py"}, "Set ALLOWED_HOSTS to your real domain names."),
    R("END002", "Endpoints", "LOW", "Plain http:// URL (traffic is not encrypted)",
      r"""["']http://(?!localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|www\.w3\.org|schemas\.|java\.sun\.com|maven\.apache\.org|example\.|\$\{|\{)[A-Za-z0-9.\-]+""",
      {"py", "js", "java", "php"}, "Use https:// for every external call."),
    R("END003", "Endpoints", "LOW", "Server listens on all network interfaces (0.0.0.0)",
      r"""host\s*=\s*["']0\.0\.0\.0["']|listen\(\s*\d+\s*,\s*["']0\.0\.0\.0["']|server\.address\s*[=:]\s*0\.0\.0\.0""",
      {"py", "js", "props", "yaml"}, "Bind to 127.0.0.1 behind a reverse proxy unless it must be public."),
    R("CRY004", "Endpoints", "HIGH", "TLS certificate verification disabled",
      r"""verify\s*=\s*False|_create_unverified_context|CERT_NONE|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|InsecureSkipVerify\s*:\s*true|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllCerts|trustAllCerts|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|setHostnameVerifier\([^)]*->\s*true""",
      CODE, "Never disable certificate checks; install the proper CA certificate instead."),

    # ------------------------------------------------------------ Headers
    R("HDR001", "Headers", "MEDIUM", "Security header disabled or weakened",
      r"""frameOptions\(\)\.disable\(\)|frameOptions\(\s*\w+\s*->\s*\w+\.disable\(\)|headers\(\)\.disable\(\)|X-Frame-Options["']?\s*[:=,]\s*["']?(ALLOWALL|ALLOW-FROM)|Content-Security-Policy[^\n]*'unsafe-(inline|eval)'""",
      {"java", "py", "js", "php", "props", "yaml"}, "Keep X-Frame-Options and a strict Content-Security-Policy enabled.", I),

    # ------------------------------------------------------------ Login
    R("LGN001", "Login", "HIGH", "JWT signature not verified / 'none' algorithm allowed",
      r"""verify_signature["']?\s*[:=]\s*False|jwt\.decode\([^)]*verify\s*=\s*False|algorithms?\s*[:=]\s*\[?\s*["']none["']""",
      {"py", "js", "java", "php"}, "Always verify the signature and pin the algorithm list."),
    R("LGN002", "Login", "MEDIUM", "jwt.decode() does not verify the signature",
      r"""\bjwt\.decode\(""", {"js"}, "Use jwt.verify(token, secret, { algorithms: ['HS256'] })."),
    R("LGN003", "Login", "HIGH", "Session cookie flags weakened (Secure / HttpOnly)",
      r"""SESSION_COOKIE_(SECURE|HTTPONLY)\s*=\s*False|CSRF_COOKIE_SECURE\s*=\s*False|httpOnly\s*:\s*false|\bsecure\s*:\s*false|setHttpOnly\(\s*false\s*\)|setSecure\(\s*false\s*\)|session\.cookie_httponly\s*=\s*(0|Off)|cookie\.(http-only|secure)\s*[=:]\s*false""",
      {"py", "js", "java", "php", "props", "yaml", "env"},
      "Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies."),
    R("LGN004", "Login", "HIGH", "Passwords stored/compared in plain text",
      r"""NoOpPasswordEncoder""", {"java"}, "Use BCryptPasswordEncoder / Argon2."),
    R("LGN005", "Login", "MEDIUM", "Possible plain-text password comparison",
      r"""\bif\b.*\bpassword\w*\s*(==|===)\s*(?!\s*(None|null|undefined|""|''|false|true|0\b))(?!\s*\w*confirm)[\w.\[\]'"()]+""",
      {"py", "js", "php"}, "Store a salted hash (bcrypt/argon2) and compare with the library's verify function.", I),
    R("LGN006", "Login", "HIGH", "Every request is allowed without authentication",
      r"""anyRequest\(\)\s*\.\s*permitAll\(\)|(requestMatchers|antMatchers)\(\s*"/\*\*"\s*\)\s*\.\s*permitAll""",
      {"java"}, "Require authentication by default and open only specific public URLs."),

    # ------------------------------------------------------------ Admin
    R("ADM001", "Admin", "LOW", "Admin site at the default /admin/ URL",
      r"""path\(\s*["']admin/["']\s*,\s*admin\.site\.urls""", {"py"},
      "Move it to an unguessable path and restrict by IP/VPN + 2FA."),
    R("ADM002", "Admin", "HIGH", "Database admin tool referenced / exposed",
      r"""/phpmyadmin|/adminer\b|/pgadmin\b""", {"php", "js", "py", "java", "yaml", "props"},
      "Never expose DB admin tools publicly."),

    # ------------------------------------------------------------ Files
    R("FIL001", "Files", "HIGH", "User input used in a file path (path traversal)",
      r"""\b(open|send_file|send_from_directory|Path)\(\s*[^)]*request\.(args|form|GET|POST|json|values|files)|os\.path\.join\([^)]*request\.""",
      {"py"}, "Reject '..' and absolute paths; resolve and check the path stays inside an allowed folder."),
    R("FIL002", "Files", "HIGH", "User input used in a file path (path traversal)",
      r"""fs\.\w+\(\s*[^)]*req\.(params|query|body)|(sendFile|download|createReadStream)\(\s*[^)]*req\.(params|query|body)""",
      {"js"}, "Use path.basename() and verify the resolved path starts with your base folder."),
    R("FIL003", "Files", "HIGH", "User input used in a file path (path traversal)",
      r"""new\s+File\(\s*[^)]*(getParameter|@PathVariable)|Paths\.get\(\s*[^)]*getParameter|new\s+FileInputStream\(\s*[^)]*getParameter""",
      {"java"}, "Normalise the path and make sure it stays under the permitted directory."),
    R("FIL004", "Files", "CRITICAL", "User input used in include/file function (LFI/RFI)",
      r"""(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)|(file_get_contents|fopen|readfile|unlink)\(\s*\$_(GET|POST|REQUEST)""",
      {"php"}, "Map ids to fixed filenames; never pass raw input to include/fopen/unlink."),
    R("FIL005", "Files", "MEDIUM", "File upload handled by client-supplied name / without visible limits",
      r"""\.save\(\s*[^)]*\.filename|getOriginalFilename\(\)|move_uploaded_file\(|multer\(\s*\{\s*dest|multer\(\s*\)|\.mv\(""",
      {"py", "java", "php", "js"}, "Generate your own filename, check extension + MIME + size, store outside the web root."),
    R("FIL006", "Files", "HIGH", "Archive extraction without path check (zip-slip)",
      r"""\.extractall\(|getNextEntry\(\)""", {"py", "java"},
      "Verify each member's resolved path stays inside the target folder."),
    R("FIL007", "Files", "MEDIUM", "World-writable permissions (777)",
      r"""chmod\s+(-R\s+)?0?777|os\.chmod\([^)]*0o?777|chmod\([^)]*0?777|setWritable\(\s*true\s*,\s*false""",
      CODE | {"docker"}, "Use the least permissions needed (e.g. 640 / 750)."),

    # ------------------------------------------------------------ Crypto
    R("CRY001", "Crypto", "MEDIUM", "Weak hash (MD5 / SHA-1)",
      r"""hashlib\.(md5|sha1)\(|\bmd5\(|Crypto\.Hash\.(MD5|SHA1)|createHash\(\s*["'](md5|sha1)["']\)|MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"|DigestUtils\.(md5|sha1)|\bsha1\(""",
      {"py", "js", "java", "php"}, "Use SHA-256+ for integrity and bcrypt/argon2 for passwords."),
    R("CRY002", "Crypto", "MEDIUM", "Insecure cipher or mode (DES / RC4 / ECB)",
      r"""\bDES\b|\bRC4\b|AES/ECB|MODE_ECB|createCipher\(""",
      {"py", "js", "java", "php"}, "Use AES-GCM or ChaCha20-Poly1305 via a vetted library."),
    R("CRY003", "Crypto", "MEDIUM", "Predictable random number used for a security value",
      r"""(token|secret|password|passwd|otp|nonce|session|salt|reset)\w*.*(\brandom\.(random|randint|choice|choices|randrange)\(|Math\.random\(\)|new\s+Random\()""",
      {"py", "js", "java"}, "Use secrets.token_urlsafe(), crypto.randomBytes() or SecureRandom.", I),

    # ------------------------------------------------------------ .env
    R("ENV001", ".env", "HIGH", "Secret exposed to the browser through a public env prefix",
      r"""(NEXT_PUBLIC|REACT_APP|VITE|NUXT_PUBLIC)_\w*(SECRET|PASSWORD|PRIVATE|TOKEN)\w*""",
      {"env", "js", "yaml", "props"}, "Anything with these prefixes ships to every visitor. Keep secrets server-side.", I),
    R("ENV002", ".env", "MEDIUM", "Secret has a hard-coded fallback value",
      r"""(environ\.get|getenv)\(\s*["']\w*(SECRET|KEY|PASSWORD|TOKEN)\w*["']\s*,\s*["'][^"']+["']\)|process\.env\.\w*(SECRET|KEY|PASSWORD|TOKEN)\w*\s*(\|\||\?\?)\s*["'][^"']+["']""",
      {"py", "js"}, "Fail at start-up if the variable is missing rather than falling back to a known value.", I),

    # ------------------------------------------------------------ Clean up
    R("CLN001", "Clean up", "LOW", "Leftover debug output",
      r"""\bconsole\.(log|debug|trace)\(|\bdebugger\s*;""", {"js"},
      "Remove debug logging before shipping.", skip_tests=True),
    R("CLN002", "Clean up", "LOW", "Leftover debug output (stack trace / println)",
      r"""\.printStackTrace\(\)|System\.(out|err)\.print""", {"java"},
      "Use a logger; don't print stack traces.", skip_tests=True),
    R("CLN003", "Clean up", "LOW", "Leftover debug output (var_dump/print_r/phpinfo)",
      r"""\b(var_dump|print_r|phpinfo)\s*\(""", {"php"},
      "Remove before deploying (phpinfo leaks server details).", skip_tests=True),
    R("CLN004", "Clean up", "INFO", "TODO / FIXME / HACK marker",
      r"""\b(TODO|FIXME|HACK|XXX)\b""", {"py", "js", "java", "php", "sh"},
      "Resolve or track it in an issue.", skip_tests=True),
    R("CLN005", "Clean up", "LOW", "Commented-out code",
      r"""^\s*(//|#)\s*(if|for|while|return|import|def|class|public|private|function|var|let|const)\b.*[;{:)]\s*$""",
      {"py", "js", "java", "php"}, "Delete dead code - version control remembers it.", skip_tests=True),

    # ------------------------------------------------------------ Code quality
    R("BUG001", "Code Quality", "MEDIUM", "Empty catch block silently swallows errors",
      r"""catch\s*(\([^)]*\))?\s*\{\s*\}""", {"js", "java", "php"},
      "At least log the error or handle it.", multiline=True),
    R("BUG002", "Code Quality", "MEDIUM", "Strings compared with == / != (compares references)",
      r"""\w\s*[!=]=\s*"[^"]*"|"[^"]*"\s*[!=]=\s*\w""", {"java"}, "Use .equals()."),
    R("BUG003", "Code Quality", "LOW", "parseInt without radix",
      r"""\bparseInt\([^,()]*\)""", {"js"}, "Use parseInt(value, 10)."),

    # ------------------------------------------------------------ Infra
    R("INF001", "Infra", "LOW", "Unpinned base image (:latest or no tag)",
      r"""^\s*FROM\s+[^\s:@]+(:latest)?\s*(AS\s+\w+)?\s*$|image:\s*\S+:latest\b""",
      {"docker", "yaml"}, "Pin an exact version or digest for reproducible, auditable builds.", I),
    R("INF002", "Infra", "HIGH", "Privileged container / dangerous Kubernetes setting",
      r"""privileged\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|allowPrivilegeEscalation\s*:\s*true|runAsNonRoot\s*:\s*false|runAsUser\s*:\s*0\b""",
      {"yaml"}, "Drop privileges: runAsNonRoot: true, allowPrivilegeEscalation: false, no host namespaces."),
    R("INF003", "Infra", "MEDIUM", "Remote script piped into a shell / ADD from URL",
      r"""^\s*ADD\s+https?://|curl[^|\n]*\|\s*(sudo\s+)?(ba)?sh|wget[^|\n]*\|\s*(sudo\s+)?(ba)?sh""",
      {"docker", "sh"}, "Download, verify the checksum/signature, then run."),
    R("INF004", "Infra", "HIGH", "Secret/key file copied into the image",
      r"""^\s*(COPY|ADD)\s+.*(\.env|id_rsa|\.pem|\.key|credentials)""", {"docker"},
      "Use build secrets or runtime secrets; add the file to .dockerignore.", I),

    # ---------------------------------------------- Go / Ruby / C# / Rust / Terraform / SQL
    R("LNG001", "Injection", "HIGH", "Command execution built from input",
      r"""exec\.Command(Context)?\(\s*"(sh|bash|cmd)"|%x[\(\{\[]|`[^`\n]*#\{|Process\.Start\(|\bsystem\(\s*["'][^"']*#\{""",
      {"go", "rb", "cs"}, "Pass arguments as a list and validate input against a whitelist."),
    R("LNG002", "Database", "HIGH", "SQL built from strings (SQL injection)",
      r"""\.(Query|QueryRow|Exec|QueryContext|ExecContext)\(\s*(fmt\.Sprintf\(|"[^"]*"\s*\+)|(find_by_sql|where|execute|select_all)\(\s*["'][^"']*#\{|new\s+(Sql|MySql|Npgsql)Command\(\s*("[^"]*"\s*\+|\$")|(FromSqlRaw|ExecuteSqlRaw)\(\s*\$""",
      {"go", "rb", "cs"}, "Use bound parameters / prepared statements."),
    R("LNG003", "XSS", "HIGH", "Output escaping bypassed",
      r"""\.html_safe|\braw\(|<%==|template\.HTML\(|Html\.Raw\(|\[ValidateInput\(\s*false\s*\)\]""",
      {"go", "rb", "cs", "html"}, "Let the framework escape output; sanitise HTML if it must be raw."),
    R("LNG004", "Injection", "HIGH", "Unsafe deserialization",
      r"""Marshal\.load\(|YAML\.load\(|BinaryFormatter|TypeNameHandling\.(All|Auto|Objects)""",
      {"rb", "cs"}, "Use JSON / safe loaders and never deserialize untrusted data."),
    R("LNG005", "CORS", "HIGH", "CORS allows every origin",
      r"""AllowAnyOrigin\(\)|WithOrigins\(\s*"\*"|AllowedOrigins:\s*\[\]string\{"\*"\}""",
      {"cs", "go"}, "List exact trusted origins."),
    R("LNG006", "Forms", "MEDIUM", "CSRF / mass-assignment protection disabled",
      r"""skip_before_action\s+:verify_authenticity_token|params\.permit!|\[IgnoreAntiforgeryToken\]""",
      {"rb", "cs"}, "Keep CSRF checks on and whitelist permitted fields."),
    R("LNG007", "Crypto", "MEDIUM", "Weak hash / cipher mode",
      r"""md5\.(New|Sum)\(|sha1\.(New|Sum)\(|MD5\.Create\(|SHA1\.Create\(|MD5CryptoServiceProvider|CipherMode\.ECB""",
      {"go", "cs"}, "Use SHA-256+, bcrypt/argon2 for passwords, AES-GCM for encryption."),
    R("LNG008", "Debug mode", "HIGH", "Debug / developer error pages enabled",
      r"""UseDeveloperExceptionPage\(\)|<compilation[^>]*debug\s*=\s*"true|customErrors\s+mode\s*=\s*"Off|consider_all_requests_local\s*=\s*true""",
      {"cs", "xml", "rb"}, "Disable in production."),
    R("LNG009", "Infra", "HIGH", "Risky cloud / IAM configuration",
      r"""cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0|acl\s*=\s*"public-read|publicly_accessible\s*=\s*true|(storage_)?encrypted\s*=\s*false|["']?[Aa]ctions?["']?\s*[:=]\s*\[?\s*["']\*["']""",
      {"tf", "json", "yaml"}, "Restrict CIDRs, keep buckets private, encrypt storage, avoid wildcard IAM actions."),
    R("LNG010", "Database", "HIGH", "Password or blanket privileges inside SQL script",
      r"""IDENTIFIED\s+BY\s+['"][^'"]+['"]|GRANT\s+ALL\s+PRIVILEGES""", {"sql"},
      "Do not commit credentials; grant least privilege.", I),
    R("LNG011", "Code Quality", "LOW", "Rust: unwrap() panics / unsafe block needs review",
      r"""\.unwrap\(\)|unsafe\s*\{""", {"rs"}, "Handle errors with ? / match; justify each unsafe block.", skip_tests=True),
    R("LNG012", "Files", "HIGH", "User input used in a file path (path traversal)",
      r"""(os\.Open|ioutil\.ReadFile|os\.ReadFile|http\.ServeFile)\(.*(r\.URL|r\.FormValue|mux\.Vars|c\.Param|c\.Query)|(File\.(read|open)|send_file)\(.*params""",
      {"go", "rb"}, "Clean the path and verify it stays inside an allowed directory."),
]

_RULES_BY_LANG: dict = {}


def rules_for(lang: str):
    if lang not in _RULES_BY_LANG:
        _RULES_BY_LANG[lang] = [r for r in RULES if "*" in r.langs or lang in r.langs]
    return _RULES_BY_LANG[lang]


# --------------------------------------------------------------------------- secrets
SECRET_PATTERNS = [
    ("AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "CRITICAL"),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY"), "CRITICAL"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "CRITICAL"),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"), "CRITICAL"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "HIGH"),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{16,}\b"), "CRITICAL"),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "CRITICAL"),
    ("AI provider API key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,}\b"), "CRITICAL"),
    ("SendGrid key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"), "CRITICAL"),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "MEDIUM"),
]
KEYWORDS = r"(?:api[_\-]?key|apikey|secret|passw(?:or)?d|passwd|pwd|token|auth[_\-]?key|private[_\-]?key|access[_\-]?key|client[_\-]?secret|credential)"
GEN_Q = re.compile(r"""(?i)["']?([\w.\-]*""" + KEYWORDS + r"""[\w.\-]*)["']?\s*(?::=|[:=])\s*["']([^"'\s]{4,})["']""")
GEN_BARE = re.compile(r"""(?i)^\s*(?:export\s+|ENV\s+|ARG\s+)?([\w.\-]*""" + KEYWORDS + r"""[\w.\-]*)\s*[:=]\s*([^\s"'#]{4,})\s*(?:#.*)?$""")
PLACEHOLDER_STARTS = ("$", "{{", "<", "%(", "${", "process.env", "os.environ", "os.getenv", "getenv",
                      "env(", "system.getenv", "config", "settings", "self.", "this.", "args.",
                      "req.", "request.", "params", "input(", "new ", "none", "null", "undefined")
PLACEHOLDER_WORDS = re.compile(
    r"^(your[\w\-]*|my[_\-]?(secret|password|key|token)\w*|example\w*|sample\w*|dummy\w*|placeholder\w*|"
    r"redacted|hidden|secret|token|api[_\-]?key|test|testing|foo|bar|true|false|[x*•.\-_]{4,})$", re.I)
COMMON_WEAK = {"password", "admin", "root", "123456", "12345678", "1234", "12345", "qwerty", "letmein",
               "changeme", "secret", "test", "guest", "default", "passw0rd", "admin123", "welcome", "pass", "toor"}


def shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def redact(line: str, value: str) -> str:
    masked = value[:3] + "*" * 6 if len(value) > 3 else "***"
    return line.replace(value, masked).strip()[:160]


def judge_secret(key: str, val: str):
    k, v = key.lower(), val.strip()
    vl = v.lower()
    if not v or vl.startswith(PLACEHOLDER_STARTS):
        return None
    is_pw = "pass" in k or "pwd" in k
    if " " in v:
        return None
    if is_pw and vl in COMMON_WEAK:
        return ("Passwords", "HIGH", "Weak or default password hard-coded")
    if PLACEHOLDER_WORDS.match(vl):
        return None
    if re.fullmatch(r"[a-z]+(?:[_\-.][a-z]+)+", v):
        return None
    if re.search(r"(?:_|-|\.)(url|uri|path|name|header|field|label|type|file|env|var|id|prefix)$", k) and not re.search(r"\d", v):
        return None
    if is_pw:
        if len(v) >= 4 and shannon(v) >= 1.5:
            return ("Passwords", "HIGH", "Hard-coded password")
        return None
    if len(v) >= 8 and shannon(v) >= 2.8:
        return ("API Keys", "HIGH", "Hard-coded secret / token / API key")
    return None


# --------------------------------------------------------------------------- signals
SIGNALS = {
    "web": re.compile(r"(from|import)\s+(flask|fastapi|django|aiohttp|bottle|tornado)\b|require\(\s*['\"](express|koa|fastify|@hapi/hapi)['\"]\s*\)|from\s+['\"](express|fastify|koa)['\"]|@(RestController|Controller|SpringBootApplication)\b|org\.springframework\.web|javax\.servlet|jakarta\.servlet|com\.opensymphony\.xwork2|\$_(GET|POST|REQUEST)\b|\"net/http\"|gin-gonic/gin|labstack/echo|ActionController|Sinatra::Base|Microsoft\.AspNetCore|\[ApiController\]"),
    "ratelimit": re.compile(r"flask[_\-]limiter|slowapi|django[_\-]ratelimit|express-rate-limit|rate-limiter-flexible|rate_?limit|bucket4j|resilience4j|RateLimiter|throttl|limit_req|fastapi-limiter|x/time/rate|tollbooth|ulule/limiter|Rack::Attack|AddRateLimiter", re.I),
    "headers": re.compile(r"helmet|flask[_\-]talisman|talisman|secure[_\-]headers|SecurityMiddleware|Content-Security-Policy|X-Frame-Options|Strict-Transport-Security|X-Content-Type-Options|SecurityHeaders|UseHsts|NWebsec|rack-protection|unrolled/secure", re.I),
    "validation": re.compile(r"\bjoi\b|\bzod\b|express-validator|\byup\b|celebrate|class-validator|\bajv\b|wtforms|marshmallow|pydantic|cerberus|@Valid\b|@Validated\b|jakarta\.validation|javax\.validation|django\.forms|ModelForm|serializers\.|validate\(\)|ValidationAware|validation\.xml|struts\.xml.*validat|go-playground/validator|ActiveModel|DataAnnotations|FluentValidation", re.I),
    "login": re.compile(r"""["'/](login|signin|sign-in|authenticate)\b|def\s+login\b|function\s+login\b|loginUser|doLogin|public\s+\w+\s+login\(""", re.I),
    "hashing": re.compile(r"bcrypt|argon2|scrypt|pbkdf2|PasswordEncoder|werkzeug\.security|make_password|passlib|password_hash\(|crypto\.pbkdf2|SCryptPasswordEncoder|x/crypto/bcrypt|has_secure_password|Rfc2898DeriveBytes|PasswordHasher", re.I),
    "java_admin_rule": re.compile(r"(antMatchers|requestMatchers|mvcMatchers)\(\s*\"/admin[^)]*\)\s*\.\s*(hasRole|hasAuthority|authenticated|hasAnyRole)", re.I),
    "csrf_lib": re.compile(r"csrf|xsrf", re.I),
}
AUTH_PY = re.compile(r"login_required|jwt_required|require\w*|permission|Depends\(|auth|current_user|is_admin|admin_required|staff_member_required|user_passes_test|roles?_required|verify", re.I)
JAVA_PROTECT = re.compile(r"@PreAuthorize|@Secured|@RolesAllowed|hasRole|hasAuthority|SecurityContextHolder|@AuthenticationPrincipal")
OWNER_PY = re.compile(r"request\.user|current_user|g\.user|owner|user_id|user=|session\[", re.I)
OWNER_JS = re.compile(r"req\.user|req\.session|userId|ownerId|req\.auth|getUser|user\._id|res\.locals\.user", re.I)
OWNER_JAVA = re.compile(r"getPrincipal|Authentication|@PreAuthorize|SecurityContextHolder|Principal|getUsername|@AuthenticationPrincipal")


# --------------------------------------------------------------------------- vulnerable dependency list (small, built in)
VULN = {
    "pypi": {
        "pyyaml": ("5.4", "CVE-2020-14343 arbitrary code execution via yaml.load"),
        "jinja2": ("2.11.3", "CVE-2020-28493 regex DoS"),
        "requests": ("2.31.0", "CVE-2023-32681 Proxy-Authorization header leak"),
        "pillow": ("10.0.1", "CVE-2023-4863 libwebp heap overflow"),
        "urllib3": ("1.26.18", "CVE-2023-45803 request body leak on redirect"),
        "flask": ("2.2.5", "CVE-2023-30861 session cookie disclosure behind caches"),
        "werkzeug": ("2.2.3", "CVE-2023-25577 multipart DoS"),
    },
    "npm": {
        "lodash": ("4.17.21", "CVE-2021-23337 command injection"),
        "minimist": ("1.2.6", "CVE-2021-44906 prototype pollution"),
        "axios": ("0.21.2", "CVE-2021-3749 regex DoS"),
        "node-fetch": ("2.6.7", "CVE-2022-0235 header leak on redirect"),
        "jsonwebtoken": ("9.0.0", "CVE-2022-23529 insecure key handling"),
        "moment": ("2.29.4", "CVE-2022-31129 regex DoS"),
        "ejs": ("3.1.7", "CVE-2022-29078 remote code execution"),
        "handlebars": ("4.7.7", "CVE-2021-23369 remote code execution"),
    },
    "maven": {
        "log4j-core": ("2.17.1", "Log4Shell CVE-2021-44228 and follow-ups"),
        "spring-core": ("5.3.18", "Spring4Shell CVE-2022-22965"),
        "spring-beans": ("5.3.18", "Spring4Shell CVE-2022-22965"),
        "snakeyaml": ("2.0", "CVE-2022-1471 remote code execution"),
        "commons-text": ("1.10.0", "Text4Shell CVE-2022-42889"),
        "struts2-core": ("2.5.33", "multiple critical RCE CVEs (e.g. CVE-2023-50164)"),
        "xstream": ("1.4.20", "multiple remote code execution CVEs"),
    },
}


def vtuple(v: str):
    nums = re.findall(r"\d+", v)
    return tuple(int(n) for n in nums[:4]) or (0,)


def older(have: str, fixed: str) -> bool:
    a, b = vtuple(have), vtuple(fixed)
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) < b + (0,) * (n - len(b))


# --------------------------------------------------------------------------- context
class Ctx:
    def __init__(self):
        self.findings: list = []
        self.seen: set = set()
        self.signals: dict = {}
        self.env_files: list = []
        self.sensitive_files: list = []
        self.deferred_java_admin: list = []
        self.files = 0
        self.lines = 0
        self.skipped_big = 0
        self.langs = Counter()
        self.has_lockfile = {"npm": False}
        self.package_json_dirs: list = []

    def add(self, rule, sev, cat, title, file, line, snippet, advice):
        key = (rule, file, line, title)
        if key in self.seen:
            return
        self.seen.add(key)
        self.findings.append(Finding(rule, sev, cat, title, file, line, snippet, advice))


# --------------------------------------------------------------------------- python AST checks
def dotted(n) -> str:
    parts = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    if isinstance(n, ast.Name):
        parts.append(n.id)
        return ".".join(reversed(parts))
    return ""


class PyChecker(ast.NodeVisitor):
    def __init__(self, add, is_test):
        self.add = add
        self.is_test = is_test

    def generic_visit(self, node):
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(node, field, None)
            if isinstance(stmts, list) and stmts and isinstance(stmts[0], ast.stmt):
                for a, b in zip(stmts, stmts[1:]):
                    if isinstance(a, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                        self.add("PY005", "MEDIUM", "Code Quality",
                                 "Unreachable code after return/raise/continue/break", b.lineno,
                                 advice="Delete the dead code or fix the control flow - it never runs.")
                        break
        super().generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.type is None:
            self.add("PY001", "MEDIUM", "Code Quality", "Bare 'except:' hides every error (even Ctrl-C)",
                     node.lineno, advice="Catch specific exceptions and log them.")
        elif (len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
              and dotted(node.type) in ("Exception", "BaseException")):
            self.add("PY002", "MEDIUM", "Code Quality", "Exception swallowed silently (except Exception: pass)",
                     node.lineno, advice="Log the error or handle it explicitly.")
        self.generic_visit(node)

    def _func(self, node):
        defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        for d in defaults:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)) or (
                    isinstance(d, ast.Call) and dotted(d.func) in ("list", "dict", "set")):
                self.add("PY003", "MEDIUM", "Code Quality",
                         "Mutable default argument (shared between calls)", node.lineno,
                         advice="Use None as the default and create the list/dict inside the function.")
        cx = 1
        for n in ast.walk(node):
            if isinstance(n, (ast.If, ast.For, ast.While, ast.AsyncFor, ast.ExceptHandler, ast.IfExp,
                              ast.comprehension, ast.Assert)):
                cx += 1
            elif isinstance(n, ast.BoolOp):
                cx += len(n.values) - 1
        if cx > 15:
            self.add("PY004", "LOW", "Code Quality",
                     f"Function '{node.name}' is very complex (cyclomatic complexity {cx})", node.lineno,
                     advice="Split it into smaller functions - complex code hides bugs.")
        self.generic_visit(node)

    visit_FunctionDef = _func
    visit_AsyncFunctionDef = _func

    def visit_Compare(self, node):
        for op, comp in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(comp, ast.Constant) \
                    and isinstance(comp.value, (str, bytes, int, float)) and not isinstance(comp.value, bool):
                self.add("PY006", "MEDIUM", "Code Quality", "'is' used to compare with a literal (use ==)",
                         node.lineno, advice="'is' checks identity, not equality; results are unreliable.")
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) and comp.value is None:
                self.add("PY007", "LOW", "Code Quality", "Comparison to None with ==/!= (use 'is None')",
                         node.lineno, advice="Write 'x is None' / 'x is not None'.")
        self.generic_visit(node)

    def visit_Dict(self, node):
        seen = set()
        for k in node.keys:
            if isinstance(k, ast.Constant):
                if k.value in seen:
                    self.add("PY008", "MEDIUM", "Code Quality",
                             f"Duplicate dictionary key {k.value!r} (earlier value is lost)", k.lineno,
                             advice="Remove or rename the duplicate key.")
                seen.add(k.value)
        self.generic_visit(node)

    def visit_BinOp(self, node):
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and isinstance(node.right, ast.Constant) \
                and node.right.value == 0 and not isinstance(node.right.value, bool):
            self.add("PY009", "HIGH", "Code Quality", "Division by zero", node.lineno,
                     advice="This always raises ZeroDivisionError.")
        self.generic_visit(node)

    def visit_Assert(self, node):
        if not self.is_test:
            self.add("PY011", "LOW", "Code Quality", "assert used in application code (removed with python -O)",
                     node.lineno, advice="Raise a real exception for validation or security checks.")
        self.generic_visit(node)

    def visit_Call(self, node):
        name = dotted(node.func)
        kws = {k.arg for k in node.keywords if k.arg}
        if name in ("eval", "exec") and node.args and not isinstance(node.args[0], ast.Constant):
            self.add("PY020", "HIGH", "Injection", f"{name}() on dynamic input (code injection)", node.lineno,
                     advice="Remove eval/exec; use ast.literal_eval or explicit dispatch.")
        if name == "tempfile.mktemp":
            self.add("PY021", "MEDIUM", "Files", "tempfile.mktemp() is race-prone (insecure temp file)",
                     node.lineno, advice="Use tempfile.mkstemp() or NamedTemporaryFile().")
        if name.split(".")[-1] == "Environment" and "jinja2" in name or name == "Environment":
            ae = [k for k in node.keywords if k.arg == "autoescape"]
            if not ae or (isinstance(ae[0].value, ast.Constant) and ae[0].value.value is False):
                self.add("PY022", "XSS" if False else "MEDIUM", "XSS",
                         "Jinja2 Environment without autoescape (XSS)", node.lineno,
                         advice="Pass autoescape=select_autoescape() or True.")
        parts = name.split(".")
        if parts[0] == "requests" and len(parts) == 2 and parts[1] in (
                "get", "post", "put", "delete", "patch", "head", "request") and "timeout" not in kws:
            self.add("PY023", "LOW", "Code Quality", "HTTP request without timeout (can hang forever)",
                     node.lineno, advice="Pass timeout=10 (or similar).")
        self.generic_visit(node)


def py_unused_imports(tree, rel, add):
    if rel.endswith("__init__.py"):
        return
    imported = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imported[(a.asname or a.name.split(".")[0])] = node.lineno
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for a in node.names:
                if a.name != "*":
                    imported[a.asname or a.name] = node.lineno
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            used |= {c.value for c in ast.walk(node.value) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    for name, ln in imported.items():
        if name not in used:
            add("PY010", "LOW", "Clean up", f"Unused import '{name}'", ln,
                advice="Remove unused imports (smaller attack surface, faster start-up).")


# --------------------------------------------------------------------------- per-file scanning
def scan_text(ctx: Ctx, rel: str, lang: str, content: str):
    lines = content.splitlines()
    ctx.lines += len(lines)
    is_test = bool(TEST_RE.search(rel))
    noise = bool(NOISE_PATH.search(rel))

    def add(rule, sev, cat, title, line, snippet="", advice=""):
        text = lines[line - 1] if 0 < line <= len(lines) else ""
        if IGNORE in text:
            return
        if not snippet:
            snippet = text.strip()[:160]
        if is_test and rule == "KEY002":
            sev = "LOW"
        ctx.add(rule, sev, cat, title, rel, line, snippet, advice)

    # regex rules
    for rule in rules_for(lang):
        if rule.skip_tests and is_test:
            continue
        if rule.multiline:
            for m in rule.rx.finditer(content):
                add(rule.id, rule.sev, rule.cat, rule.title, content.count("\n", 0, m.start()) + 1, advice=rule.advice)
            continue
        for i, line in enumerate(lines, 1):
            if len(line) > 1500:
                continue
            if rule.rx.search(line) and not (rule.skip_if and rule.skip_if.search(line)):
                add(rule.id, rule.sev, rule.cat, rule.title, i, advice=rule.advice)

    # secrets
    for i, line in enumerate(lines, 1):
        if len(line) > 2000 or IGNORE in line:
            continue
        hit = False
        for name, rx, sev in SECRET_PATTERNS:
            m = rx.search(line)
            if m:
                add("KEY001", sev, "API Keys", f"{name} found in source", i, redact(line, m.group(0)),
                    "Revoke/rotate it NOW, then load it from an environment variable or secret manager.")
                hit = True
        if hit or noise:
            continue
        matches = list(GEN_Q.finditer(line))
        if lang in ("env", "props", "yaml", "txt", "docker", "sh") and not matches:
            m = GEN_BARE.match(line)
            matches = [m] if m else []
        for m in matches:
            if any(f.file == rel and f.line == i and f.category == "Database" for f in ctx.findings):
                continue  # already reported as a database credential issue
            verdict = judge_secret(m.group(1), m.group(2))
            if verdict:
                cat, sev, title = verdict
                add("KEY002", sev, cat, title, i, redact(line, m.group(2)),
                    "Move it to an environment variable / secret manager and rotate the value.")

    # python AST
    if lang == "py":
        try:
            tree = ast.parse(content)
        except SyntaxError as e:
            add("PY000", "HIGH", "Code Quality", f"Syntax error: {e.msg}", e.lineno or 1,
                advice="The file cannot run. (If it is Python 2 code it needs porting.)")
            tree = None
        except Exception:
            tree = None
        if tree is not None:
            PyChecker(add, is_test).visit(tree)
            if not is_test:
                py_unused_imports(tree, rel, add)

    file_checks(ctx, rel, lang, content, lines, is_test, add)

    for name, rx in SIGNALS.items():
        if name not in ctx.signals and lang not in ("json", "txt") and rx.search(content):
            ctx.signals[name] = rel
        elif name not in ctx.signals and lang in ("json", "txt") and name in ("web", "ratelimit", "headers", "validation") and rx.search(content):
            ctx.signals[name] = rel


def file_checks(ctx, rel, lang, content, lines, is_test, add):
    # --- HTML forms without CSRF token
    if lang == "html":
        for m in re.finditer(r"<form\b[^>]*\bmethod\s*=\s*[\"']post[\"'][^>]*>(.*?)</form>", content, re.I | re.S):
            if not re.search(r"csrf|_token|authenticity|xsrf|th:action|\{%\s*csrf|@csrf|\$\{_csrf", m.group(0), re.I):
                add("FRM003", "MEDIUM", "Forms", "POST form without a CSRF token",
                    content.count("\n", 0, m.start()) + 1,
                    advice="Add a per-session CSRF token (hidden field) and verify it on the server.")

    # --- Dockerfile runs as root
    if lang == "docker" and not re.search(r"^\s*USER\s+(?!root\b)\S+", content, re.M | re.I):
        add("INF005", "MEDIUM", "Infra", "Container runs as root (no USER instruction)", 1,
            "(no non-root USER found)", "Add a non-root user: RUN adduser ... && USER app")

    # --- k8s plain-text secret in env
    if lang == "yaml" and re.search(r"^kind:", content, re.M):
        for i in range(len(lines) - 1):
            if re.match(r"^\s*-?\s*name:\s*[\"']?\w*(PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE)\w*[\"']?\s*$", lines[i], re.I) \
                    and re.match(r"^\s*value:\s*[\"']?[^\s\"'$]+", lines[i + 1]):
                add("INF006", "HIGH", "Infra", "Secret stored as plain text in a manifest", i + 1,
                    advice="Use valueFrom: secretKeyRef (and encrypt Secrets at rest / use an external secret store).")

    # --- admin routes without visible auth
    if lang == "py":
        for i, l in enumerate(lines):
            if re.search(r"""@\w+(\.\w+)*\.(route|get|post|put|delete|patch|api_route)\(\s*f?["'][^"']*admin""", l, re.I):
                window = "\n".join(lines[max(0, i - 4):i + 6])
                if not AUTH_PY.search(window):
                    add("ADM003", "HIGH", "Admin", "Admin route with no visible authentication/authorisation", i + 1,
                        advice="Require login AND an admin role on every admin endpoint.")
    elif lang == "js":
        rx = re.compile(r"""\.(get|post|put|delete|patch|all|use)\(\s*["'`][^"'`]*admin[^"'`]*["'`]\s*,\s*(async\s*)?(\(|function|\w+\s*=>)""", re.I)
        for i, l in enumerate(lines):
            if rx.search(l):
                add("ADM003", "HIGH", "Admin", "Admin route registered without auth middleware", i + 1,
                    advice="Put an authentication + role-check middleware before the handler.")
    elif lang == "java":
        if not JAVA_PROTECT.search(content):
            for i, l in enumerate(lines):
                if re.search(r"""@(Get|Post|Put|Delete|Patch|Request)Mapping\([^)]*admin""", l, re.I):
                    ctx.deferred_java_admin.append((rel, i + 1, l.strip()[:160]))
    elif lang == "php":
        if re.search(r"admin", rel, re.I) and not re.search(r"session_start|\$_SESSION|is_admin|auth|login", content, re.I):
            add("ADM003", "HIGH", "Admin", "Admin page with no visible authentication check", 1,
                "(no session/auth check found)", "Check the session and the admin role at the top of every admin page.")

    # --- insecure direct object reference hints
    if not is_test:
        if lang == "js" and not OWNER_JS.search(content):
            for i, l in enumerate(lines, 1):
                if re.search(r"(findById|findByPk|findOneAndUpdate|findByIdAndUpdate|findByIdAndDelete|findOne|findUnique)\(.*req\.(params|query|body)", l):
                    add("OWN001", "MEDIUM", "Own Data", "Record loaded by id from the request with no owner check (IDOR)", i,
                        advice="Filter by the logged-in user too: { _id: id, owner: req.user.id }.")
        elif lang == "py" and not OWNER_PY.search(content):
            for i, l in enumerate(lines, 1):
                if re.search(r"(get_object_or_404|objects\.get|filter_by|query\.get)\(.*(request\.(args|GET|POST|form|json|data)|\bpk\b|kwargs\[)", l):
                    add("OWN001", "MEDIUM", "Own Data", "Record loaded by id from the request with no owner check (IDOR)", i,
                        advice="Filter by request.user as well so users can only see their own rows.")
        elif lang == "java" and re.search(r"@RestController|@Controller", content) and not OWNER_JAVA.search(content):
            for i, l in enumerate(lines, 1):
                if re.search(r"\.(findById|getById|getOne|deleteById)\(\s*(id|\w*Id|\w+\.get\w*Id\(\))\s*\)", l):
                    add("OWN001", "MEDIUM", "Own Data", "Record loaded by id with no owner check (IDOR)", i,
                        advice="Check the record belongs to the authenticated user (@PreAuthorize / ownership filter).")


# --------------------------------------------------------------------------- dependency checks
def dep_findings(ctx, rel, name, content):
    low = name.lower()

    def flag(eco, pkg, ver, exact=True):
        entry = VULN.get(eco, {}).get(pkg.lower())
        if entry and older(ver, entry[0]):
            sev = "HIGH" if exact else "MEDIUM"
            ctx.add("UPD001", sev, "Updates", f"{pkg} {ver} is older than {entry[0]}: {entry[1]}", rel, 0,
                    f"{pkg} {ver}", f"Upgrade {pkg} to {entry[0]} or newer, then run a full audit tool "
                                    f"(pip-audit / npm audit / OWASP dependency-check).")

    if re.match(r"requirements.*\.txt$", low):
        for i, raw in enumerate(content.splitlines(), 1):
            line = raw.split("#")[0].strip()
            if not line or line.startswith(("-", "git+", "http")):
                continue
            m = re.match(r"([A-Za-z0-9_.\-]+)\s*(\[[^\]]*\])?\s*(==|>=|~=|<=|>|<|!=)?\s*([\w.]+)?", line)
            if not m:
                continue
            pkg, op, ver = m.group(1), m.group(3), m.group(4)
            if not op:
                ctx.add("UPD002", "LOW", "Updates", f"'{pkg}' is not version-pinned", rel, i, line,
                        "Pin exact versions (pkg==1.2.3) and refresh them regularly.")
            elif ver:
                flag("pypi", pkg, ver, exact=(op in ("==", "~=")))
    elif low == "package.json":
        try:
            data = json.loads(content)
        except Exception:
            ctx.add("PKG000", "MEDIUM", "Code Quality", "package.json is not valid JSON", rel, 1, "", "Fix the JSON syntax.")
            return
        ctx.package_json_dirs.append(os.path.dirname(rel))
        for section in ("dependencies", "devDependencies"):
            for pkg, spec in (data.get(section) or {}).items():
                if not isinstance(spec, str):
                    continue
                if spec.strip() in ("*", "latest", "") or spec.startswith(("http", "git")):
                    ctx.add("UPD003", "MEDIUM", "Updates", f"'{pkg}' uses an unpinned source ({spec or 'empty'})", rel, 0,
                            f"{pkg}: {spec}", "Use a semver range from the registry and commit a lockfile.")
                else:
                    v = re.sub(r"^[^\d]*", "", spec)
                    if v:
                        flag("npm", pkg, v, exact=not spec.startswith(("^", "~", ">")))
    elif low == "pom.xml":
        props = dict(re.findall(r"<([\w.\-]+)>\s*([\d][\w.\-]*)\s*</\1>", content))
        for m in re.finditer(r"<artifactId>\s*([\w.\-]+)\s*</artifactId>\s*<version>\s*([^<\s]+)\s*</version>", content):
            pkg, ver = m.group(1), m.group(2)
            pm = re.fullmatch(r"\$\{([^}]+)\}", ver)
            if pm:
                ver = props.get(pm.group(1), "")
            if ver:
                flag("maven", pkg, ver)
    elif low.endswith(".gradle"):
        for m in re.finditer(r"""["'][\w.\-]+:([\w.\-]+):([\d][\w.\-]*)["']""", content):
            flag("maven", m.group(1), m.group(2))


# --------------------------------------------------------------------------- git checks
def git_checks(ctx: Ctx, root: Path, history: bool, report_no_git: bool = True):
    if not (root / ".git").exists():
        if report_no_git:
            ctx.add("GIT001", "LOW", "Git", "Project is not under Git version control", "(project)", 0, "",
                    "Use git so changes are tracked - and add a .gitignore before the first commit.")
        for rel in ctx.env_files:
            ctx.add("ENV003", "LOW", ".env", "Environment file present - make sure it never gets published", rel, 0, "",
                    "Add it to .gitignore and keep a .env.example with fake values instead.")
        for rel in ctx.sensitive_files:
            ctx.add("FIL008", "MEDIUM", "Files", "Key/credential file inside the project folder", rel, 0, "",
                    "Keep private keys and credentials outside the source tree.")
        return

    def git(*args, timeout=30):
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                              errors="replace", timeout=timeout)

    try:
        tracked = set(git("ls-files").stdout.splitlines())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        ctx.add("GIT002", "INFO", "Git", "git executable not available - Git checks skipped", "(project)", 0, "", "")
        return

    if not (root / ".gitignore").exists():
        ctx.add("GIT003", "MEDIUM", "Git", "No .gitignore file", "(project)", 0, "",
                "Add a .gitignore (node_modules, build output, .env, keys, IDE files ...).")

    def ignored(rel):
        try:
            return git("check-ignore", "-q", "--", rel).returncode == 0
        except Exception:
            return False

    for rel in ctx.env_files:
        if rel in tracked:
            ctx.add("ENV004", "CRITICAL", ".env", "Environment file is committed to Git", rel, 0, "",
                    "git rm --cached it, add to .gitignore, rotate every secret in it, and purge history.")
        elif not ignored(rel):
            ctx.add("ENV005", "HIGH", ".env", "Environment file is not in .gitignore", rel, 0, "",
                    "Add it to .gitignore before the next 'git add .'.")
    for rel in ctx.sensitive_files:
        if rel in tracked:
            ctx.add("FIL009", "CRITICAL", "Files", "Private key/credential file is committed to Git", rel, 0, "",
                    "Remove from history (git filter-repo/BFG) and rotate the credential.")
        elif not ignored(rel):
            ctx.add("FIL008", "HIGH", "Files", "Key/credential file is not git-ignored", rel, 0, "",
                    "Move it out of the repo or add it to .gitignore.")

    if not history:
        return
    # ---- scan history for secrets (added lines only)
    cmd = ["git", "-C", str(root), "log", "--all", "-p", "-U0", "--no-color", "--max-count=300"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    except Exception:
        return
    commit, cur, started, n, found = "", "", time.time(), 0, set()
    try:
        for raw in proc.stdout:
            n += 1
            if n > 3_000_000 or time.time() - started > 60 or len(found) >= 40:
                break
            if raw.startswith("commit "):
                commit = raw.split()[1][:8]
            elif raw.startswith("+++ b/"):
                cur = raw[6:].strip()
            elif raw.startswith("+") and not raw.startswith("+++") and len(raw) < 2000:
                if re.search(r"(lock|\.min\.|\.map)", cur):
                    continue
                for pname, rx, sev in SECRET_PATTERNS:
                    if sev == "MEDIUM":
                        continue
                    m = rx.search(raw)
                    if m and (pname, cur, m.group(0)[:12]) not in found:
                        found.add((pname, cur, m.group(0)[:12]))
                        ctx.add("GIT004", "CRITICAL", "Git", f"{pname} found in Git history (commit {commit})", cur, 0,
                                m.group(0)[:4] + "******",
                                "Deleting the file is not enough: rotate the secret, then rewrite history "
                                "(git filter-repo / BFG) and force-push.")
    finally:
        proc.kill()


# --------------------------------------------------------------------------- project-level checks
def project_checks(ctx: Ctx, root: Path):
    sig = ctx.signals
    skipped = set()
    if "web" in sig:
        if "ratelimit" not in sig:
            ctx.add("RTL001", "MEDIUM", "Rate Limit", "No rate limiting detected in a web application", "(project)", 0, "",
                    "Add per-IP/user limits (esp. on login, password reset, OTP and search) against brute force & DoS.")
        if "headers" not in sig:
            ctx.add("HDR002", "MEDIUM", "Headers", "No security-header configuration detected", "(project)", 0, "",
                    "Send CSP, X-Frame-Options/frame-ancestors, X-Content-Type-Options, HSTS and Referrer-Policy "
                    "(helmet / flask-talisman / Spring headers() / web server config).")
        if "validation" not in sig:
            ctx.add("FRM004", "MEDIUM", "Forms", "No input-validation library/annotations detected", "(project)", 0, "",
                    "Validate and sanitise every field server-side (Bean Validation, Joi/Zod, WTForms/pydantic ...).")
    else:
        skipped |= {"Rate Limit", "Headers"}
    if "login" in sig and "hashing" not in sig:
        ctx.add("LGN007", "HIGH", "Login", "Login code found but no password-hashing library detected", sig["login"], 0, "",
                "Hash passwords with bcrypt / argon2 / scrypt (never plain text, MD5 or SHA-1).")
    if "java_admin_rule" not in sig:
        for rel, ln, snip in ctx.deferred_java_admin:
            ctx.add("ADM003", "HIGH", "Admin", "Admin endpoint with no visible role check", rel, ln, snip,
                    "Add @PreAuthorize(\"hasRole('ADMIN')\") or a URL rule in the security config.")
    for d in ctx.package_json_dirs:
        names = [os.path.join(d, "package-lock.json"), os.path.join(d, "yarn.lock"), os.path.join(d, "pnpm-lock.yaml")]
        if not any((root / n).exists() for n in names) and root.is_dir():
            ctx.add("UPD004", "LOW", "Updates", "No lockfile next to package.json", os.path.join(d, "package.json"), 0, "",
                    "Commit package-lock.json so installs are reproducible and auditable.")
    return skipped


# --------------------------------------------------------------------------- driver
def classify(name: str):
    low = name.lower()
    if low.startswith(".env") or low.endswith(".env"):
        return "env"
    if low.startswith("dockerfile") or low.endswith(".dockerfile"):
        return "docker"
    return LANG.get(os.path.splitext(low)[1])


def iter_files(root: Path, excludes):
    if root.is_file():
        yield root, root.name
        return
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS and d not in excludes and not d.endswith(".egg-info")]
        for fn in fns:
            p = Path(dp) / fn
            yield p, p.relative_to(root).as_posix()


def scan(target: str, excludes=(), history=True, progress=None, report_no_git=True):
    root = Path(target).resolve()
    t0 = time.time()
    ctx = Ctx()
    entries = list(iter_files(root, set(excludes)))
    for idx, (path, rel) in enumerate(entries):
        if progress and idx % 20 == 0:
            progress(idx, len(entries), rel)
        name = path.name
        low = name.lower()
        # name-based checks
        if low.startswith(".env") and not re.search(r"\.(example|sample|template|dist)$", low):
            ctx.env_files.append(rel)
        if SENSITIVE_FILE_RE.search(rel) and not low.endswith(".pub"):
            ctx.sensitive_files.append(rel)
        if JUNK_FILE_RE.search(rel):
            ctx.add("CLN010", "LOW", "Clean up", "Leftover backup/temp/log file in the project", rel, 0, "",
                    "Delete it and add the pattern to .gitignore - backups often leak source or data.")
        if ARCHIVE_RE.search(rel):
            ctx.add("CLN011", "LOW", "Clean up", "Archive file inside the source tree", rel, 0, "",
                    "Remove it; archives may contain old code, data or secrets.")
        if DBFILE_RE.search(rel):
            ctx.add("DB007", "HIGH", "Database", "Database file inside the project (may hold real data)", rel, 0, "",
                    "Keep databases out of the repo; seed with fake data instead.")
        if low in SKIP_FILES or low.endswith((".min.js", ".min.css", ".map")):
            continue
        lang = classify(name)
        if not lang:
            if os.path.splitext(low)[1] in BINARY_EXT:
                continue
            lang = "other"  # unknown type: still scanned for secrets & generic rules
        try:
            size = path.stat().st_size
            if size > MAX_BYTES:
                ctx.skipped_big += 1
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:4096]:
            continue
        content = raw.decode("utf-8", errors="replace")
        ctx.files += 1
        ctx.langs[lang] += 1
        scan_text(ctx, rel, lang, content)
        dep_findings(ctx, rel, name, content)

    git_root = root if root.is_dir() else root.parent
    if progress:
        progress(len(entries), len(entries), "git & dependency checks")
    git_checks(ctx, git_root, history, report_no_git)
    skipped = project_checks(ctx, git_root) or set()
    elapsed = time.time() - t0
    return ctx, skipped, elapsed, str(root)


def summarize(ctx: Ctx, skipped):
    f = sorted(ctx.findings, key=lambda x: (-SEV[x.severity], x.category, x.file, x.line))
    counts = Counter(x.severity for x in f)
    score = max(0, 100 - sum(PENALTY[x.severity] for x in f))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 45 else "F"
    by_cat = defaultdict(list)
    for x in f:
        by_cat[x.category].append(x)
    status = {}
    for c in CHECKLIST + EXTRA:
        items = [x for x in by_cat.get(c, []) if x.severity != "INFO"]
        if c in skipped:
            status[c] = ("skip", 0)
        elif any(SEV[x.severity] >= 3 for x in items):
            status[c] = ("fail", len(items))
        elif items:
            status[c] = ("warn", len(items))
        else:
            status[c] = ("pass", 0)
    return f, counts, score, grade, status


# --------------------------------------------------------------------------- reporting
def use_color():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def print_console(ctx, skipped, elapsed, root, min_sev, show_info):
    f, counts, score, grade, status = summarize(ctx, skipped)
    col = use_color()
    C = {"CRITICAL": "\033[1;97;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[33m", "LOW": "\033[36m",
         "INFO": "\033[90m", "ok": "\033[32m", "dim": "\033[90m", "b": "\033[1m", "r": "\033[0m"}

    def c(k, s):
        return f"{C[k]}{s}{C['r']}" if col else s

    print(c("b", f"\nBugbane {VERSION}") + f"  -  {root}")
    print(c("dim", f"Scanned {ctx.files} files / {ctx.lines:,} lines in {elapsed:.1f}s"
            + (f"  ({ctx.skipped_big} oversized files skipped)" if ctx.skipped_big else "")))
    print("\n" + c("b", "SECURITY CHECKLIST"))
    icon = {"pass": ("[OK]", "ok"), "warn": ("[!!]", "MEDIUM"), "fail": ("[XX]", "HIGH"), "skip": ("[--]", "dim")}
    rows = CHECKLIST + [e for e in EXTRA if status[e][0] != "pass"]
    for i in range(0, len(rows), 3):
        cells = []
        for name in rows[i:i + 3]:
            st, n = status[name]
            tag, k = icon[st]
            label = f"{name}" + (f" ({n})" if n else "")
            cells.append(c(k, tag) + " " + label.ljust(18))
        print("  " + "  ".join(cells))
    thresh = SEV["INFO"] if show_info else SEV[min_sev]
    shown = [x for x in f if SEV[x.severity] >= thresh]
    print()
    cur = None
    for x in shown:
        if x.severity != cur:
            cur = x.severity
            print(c(cur, f"\n== {cur} ({counts[cur]}) ==") if col else f"\n== {cur} ({counts[cur]}) ==")
        loc = x.file + (f":{x.line}" if x.line else "")
        print(f" {c(x.severity, '[' + x.rule + ']')} {c('b', x.title)}\n     {loc}")
        if x.snippet:
            print(c("dim", f"     > {x.snippet}"))
        if x.advice:
            print(f"     fix: {x.advice}")
    print("\n" + "-" * 64)
    summary = "  ".join(f"{k}: {counts.get(k, 0)}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    print(summary)
    print(c("b", f"Security score: {score}/100  (grade {grade})"))
    if skipped:
        print(c("dim", "Skipped (no web framework detected): " + ", ".join(sorted(skipped))))
    print(c("dim", "Static analysis cannot prove code is bug-free: pair it with tests, code review, "
            "dependency audits (pip-audit / npm audit / OWASP Dependency-Check) and a pen-test.\n"))
    return counts


def write_json(path, ctx, skipped, elapsed, root):
    f, counts, score, grade, status = summarize(ctx, skipped)
    data = {"tool": "Bugbane", "version": VERSION, "target": root, "files": ctx.files, "lines": ctx.lines,
            "seconds": round(elapsed, 2), "score": score, "grade": grade, "counts": dict(counts),
            "checklist": {k: v[0] for k, v in status.items()}, "findings": [asdict(x) for x in f]}
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


HTML_TMPL = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Bugbane report</title>
<style>
:root{--bg:#f1efe9;--ink:#111;--card:#fff;--line:#d9d6cc;--lime:#c6f432;--muted:#666}
@media(prefers-color-scheme:dark){:root{--bg:#121212;--ink:#eee;--card:#1b1b1b;--line:#333;--muted:#999}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
.wrap{max-width:1000px;margin:0 auto;padding:24px 16px 64px}
h1{margin:0;font-size:26px;letter-spacing:-.02em}.sub{color:var(--muted);margin:4px 0 20px;word-break:break-all}
.top{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-bottom:20px}
.score{background:#0d0d0d;color:var(--lime);border-radius:16px;padding:14px 22px;text-align:center}
.score b{font-size:40px;display:block;line-height:1}.score span{font-size:12px;letter-spacing:.08em;color:#ddd}
.counts{display:flex;gap:8px;flex-wrap:wrap}.pill{border-radius:999px;padding:4px 12px;font-weight:700;font-size:12px;color:#fff}
.CRITICAL{background:#b00020}.HIGH{background:#e5484d}.MEDIUM{background:#d98a00}.LOW{background:#0a7ea4}.INFO{background:#777}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin-bottom:26px}
.tile{background:#0d0d0d;color:#fff;border-radius:14px;padding:14px;display:flex;flex-direction:column;gap:8px;min-height:84px;border:2px solid #0d0d0d}
.tile .n{font-weight:800;font-size:13px;letter-spacing:.04em;text-transform:uppercase}
.tile .s{align-self:flex-end;width:26px;height:26px;border-radius:50%;display:grid;place-items:center;font-weight:900;color:#0d0d0d}
.pass .s{background:var(--lime)}.warn .s{background:#ffc247}.fail{border-color:#e5484d}.fail .s{background:#e5484d;color:#fff}.skip{opacity:.5}.skip .s{background:#777;color:#fff}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 14px}
.bar button,.bar input{font:inherit;border:1px solid var(--line);background:var(--card);color:var(--ink);padding:6px 12px;border-radius:999px;cursor:pointer}
.bar button.on{background:#0d0d0d;color:var(--lime);border-color:#0d0d0d}.bar input{flex:1;min-width:160px;cursor:text}
.f{background:var(--card);border:1px solid var(--line);border-left:6px solid #777;border-radius:10px;padding:12px 14px;margin-bottom:10px}
.f.CRITICAL{border-left-color:#b00020}.f.HIGH{border-left-color:#e5484d}.f.MEDIUM{border-left-color:#d98a00}.f.LOW{border-left-color:#0a7ea4}
.f h3{margin:0 0 4px;font-size:15px}.meta{color:var(--muted);font-size:12.5px;word-break:break-all}
pre{margin:8px 0;padding:8px 10px;background:#0d0d0d;color:#d6f27a;border-radius:8px;overflow-x:auto;font-size:12.5px}
.fix{font-size:14px}.tag{font-size:11px;font-weight:700;color:#fff;border-radius:6px;padding:1px 7px;margin-right:6px}
.foot{color:var(--muted);font-size:12.5px;margin-top:28px}
</style></head><body><div class="wrap">
<h1>Bugbane report</h1><div class="sub">__TARGET__ &middot; __FILES__ files, __LINES__ lines &middot; __WHEN__</div>
<div class="top"><div class="score"><b>__SCORE__</b><span>SCORE &middot; GRADE __GRADE__</span></div><div class="counts">__COUNTS__</div></div>
<div class="grid">__TILES__</div>
<div class="bar" id="bar">__BUTTONS__<input id="q" placeholder="Search file, rule, text..."></div>
<div id="list">__FINDINGS__</div>
<p class="foot">Static analysis cannot prove software is bug-free. Combine Bugbane with unit tests, code review,
dependency audits (pip-audit, npm audit, OWASP Dependency-Check) and professional penetration testing.</p>
</div><script>
const btns=[...document.querySelectorAll('#bar button')],items=[...document.querySelectorAll('.f')],q=document.getElementById('q');
let sev='ALL';function apply(){const t=q.value.toLowerCase();items.forEach(e=>{e.style.display=((sev==='ALL'||e.dataset.sev===sev)&&e.textContent.toLowerCase().includes(t))?'':'none'})}
btns.forEach(b=>b.onclick=()=>{sev=b.dataset.s;btns.forEach(x=>x.classList.toggle('on',x===b));apply()});q.oninput=apply;
</script></body></html>"""


def write_html(path, ctx, skipped, elapsed, root):
    f, counts, score, grade, status = summarize(ctx, skipped)
    e = html.escape
    counts_html = "".join(f'<span class="pill {k}">{k} {counts.get(k, 0)}</span>'
                          for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    sym = {"pass": "&#10003;", "warn": "!", "fail": "&#10005;", "skip": "&ndash;"}
    tiles = "".join(
        f'<div class="tile {status[c][0]}"><span class="n">{e(c)}{(" (" + str(status[c][1]) + ")") if status[c][1] else ""}</span>'
        f'<span class="s">{sym[status[c][0]]}</span></div>'
        for c in CHECKLIST + [x for x in EXTRA if status[x][0] != "pass"])
    buttons = '<button class="on" data-s="ALL">All</button>' + "".join(
        f'<button data-s="{k}">{k.title()}</button>' for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    items = []
    for x in f:
        loc = x.file + (f":{x.line}" if x.line else "")
        items.append(
            f'<div class="f {x.severity}" data-sev="{x.severity}"><h3><span class="tag {x.severity}">{x.severity}</span>{e(x.title)}</h3>'
            f'<div class="meta">{e(loc)} &middot; {e(x.category)} &middot; {e(x.rule)}</div>'
            + (f"<pre>{e(x.snippet)}</pre>" if x.snippet else "")
            + (f'<div class="fix"><b>Fix:</b> {e(x.advice)}</div>' if x.advice else "") + "</div>")
    if not items:
        items = ['<div class="f"><h3>No findings - nice work.</h3></div>']
    out = (HTML_TMPL.replace("__TARGET__", e(root)).replace("__FILES__", str(ctx.files))
           .replace("__LINES__", f"{ctx.lines:,}").replace("__WHEN__", time.strftime("%Y-%m-%d %H:%M"))
           .replace("__SCORE__", str(score)).replace("__GRADE__", grade).replace("__COUNTS__", counts_html)
           .replace("__TILES__", tiles).replace("__BUTTONS__", buttons).replace("__FINDINGS__", "".join(items)))
    Path(path).write_text(out, encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bugbane", description="Bugbane - static security & bug scanner")
    ap.add_argument("path", help="project folder (or single file) to scan")
    ap.add_argument("--html", metavar="FILE", help="write an HTML report")
    ap.add_argument("--json", metavar="FILE", help="write a JSON report")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high",
                    help="exit with code 1 if findings at/above this severity exist (default: high)")
    ap.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"], default="low",
                    help="lowest severity to print in the console (default: low)")
    ap.add_argument("--show-info", action="store_true", help="also print INFO items (TODO markers ...)")
    ap.add_argument("--no-history", action="store_true", help="do not scan Git history for leaked secrets")
    ap.add_argument("--exclude", nargs="*", default=[], metavar="DIR", help="folder names to skip")
    ap.add_argument("--version", action="version", version=f"Bugbane {VERSION}")
    a = ap.parse_args(argv)
    if not Path(a.path).exists():
        ap.error(f"path not found: {a.path}")
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ctx, skipped, elapsed, root = scan(a.path, a.exclude, history=not a.no_history)
    counts = print_console(ctx, skipped, elapsed, root, a.min_severity.upper(), a.show_info)
    if a.json:
        write_json(a.json, ctx, skipped, elapsed, root)
        print(f"JSON report: {a.json}")
    if a.html:
        write_html(a.html, ctx, skipped, elapsed, root)
        print(f"HTML report: {a.html}")
    if a.fail_on != "none":
        limit = SEV[a.fail_on.upper()]
        if any(SEV[k] >= limit and n for k, n in counts.items()):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
