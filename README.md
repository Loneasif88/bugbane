<p align="center">
  <img src="assets/banner.svg" alt="Bugbane - find the bugs, close the holes, before attackers do" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Loneasif88/bugbane/actions/workflows/ci.yml"><img src="https://github.com/Loneasif88/bugbane/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/dependencies-zero-c6f432" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/runs-100%25%20local-0b0b0c" alt="Runs locally">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <img src="https://img.shields.io/badge/PRs-welcome-brightgreen" alt="PRs welcome">
</p>

<p align="center">
  <b>Bugbane</b> is a zero-dependency security and bug scanner with a slick local web UI.<br>
  Drop in a ZIP, a folder, a Git URL, a Dockerfile or pasted code - get a scored report of what's broken and how to fix it.
</p>

---

## Why Bugbane?

- **Zero dependencies.** Pure Python standard library. No installs, no accounts, no cloud.
- **100% local.** Your code never leaves your machine. The web UI binds to `127.0.0.1` only.
- **Any language.** Deep rules for Python, JS/TS, Java/Kotlin/JSP, PHP, Go, Ruby, C#, Rust, Terraform, SQL, Docker and Kubernetes - and every other text file is still scanned for leaked secrets.
- **Any way in.** ZIP/tar archives, folders, single files, Git repo URLs, pasted snippets, local paths.
- **Beyond grep.** Python is parsed with the AST (dead code, mutable defaults, division by zero...), Git **history** is searched for secrets you "deleted", and dependencies are checked for known-vulnerable versions.
- **CI-ready.** Exit codes, JSON/HTML reports and a pre-commit hook.

<p align="center">
  <img src="assets/demo.svg" alt="Bugbane terminal output" width="860">
</p>

## Quick start

```bash
git clone https://github.com/Loneasif88/bugbane.git
cd bugbane

python -m bugbane.web          # opens the web UI at http://127.0.0.1:8765
python -m bugbane .            # or scan from the command line
```

Or install it as a command:

```bash
pip install git+https://github.com/Loneasif88/bugbane.git

bugbane path/to/project --html report.html     # CLI scan + HTML report
bugbane-web                                    # web UI
```

Windows: double-click `run_web.bat`, or drag a project folder onto `scan_folder.bat`.

## Web UI

| Tab | Accepts |
|---|---|
| **ZIP / Archive** | `.zip` `.tar` `.tar.gz` `.tgz` `.tar.bz2` `.tar.xz` `.jar` `.war` `.whl` |
| **Folder & Files** | Drag a folder, or pick files: `Dockerfile`, `docker-compose.yml`, `.env`, source files... |
| **Git Repo URL** | GitHub, GitLab, Bitbucket, Codeberg - `owner/repo`, full URL, or a `/tree/branch/folder` link. Optional token for private repos. |
| **Paste Code** | Any snippet; language is auto-detected |
| **Local Path** | Scan a folder in place |

You get a score and grade, a clickable checklist, a language breakdown, a searchable list of findings with
fixes, one-click **"Copy AI fix prompt"**, and downloadable **HTML / JSON** reports.

<!-- Add a screenshot of the web UI:  docs/screenshot-ui.png  then uncomment
<p align="center"><img src="docs/screenshot-ui.png" alt="Bugbane web UI" width="860"></p>
-->

## What it checks

| Area | Examples |
|---|---|
| **Updates** | Known-vulnerable versions (Log4Shell, Spring4Shell, Struts2, PyYAML, lodash...), unpinned dependencies, missing lockfiles |
| **Clean up** | Debug prints, TODO/FIXME, commented-out code, unused imports, backup/archive files in the repo |
| **Files** | Path traversal, unsafe uploads, zip-slip, LFI/RFI, `chmod 777`, key files in the source tree |
| **Database** | SQL injection (concatenation / f-strings / templates), passwords in connection strings, DB files in repo |
| **Passwords** | Hard-coded and default passwords |
| **Git** | Secrets in **commit history**, missing `.gitignore` |
| **API Keys** | AWS, GitHub, Stripe, Google, Slack, AI-provider keys, private keys, high-entropy secrets |
| **.env** | Committed or un-ignored `.env`, secrets leaking through `NEXT_PUBLIC_` / `REACT_APP_`, hard-coded fallbacks |
| **Admin** | Admin routes without auth, exposed Actuator / H2 console / phpMyAdmin |
| **Login** | Missing password hashing, JWT `none`/unverified, weak cookie flags, `permitAll()` everywhere |
| **Own Data** | IDOR - records loaded by id with no owner check |
| **Forms** | Missing CSRF tokens, disabled CSRF, no input-validation library |
| **XSS** | `innerHTML`, `v-html`, `dangerouslySetInnerHTML`, `|safe`, `th:utext`, unescaped PHP echo |
| **Rate Limit** | Web apps with no throttling (brute-force / DoS risk) |
| **Endpoints** | SSRF, open redirects, disabled TLS verification, wildcard hosts, plain HTTP |
| **CORS** | Wildcard origins and permissive defaults |
| **Headers** | Missing CSP / HSTS / X-Frame-Options, weakened headers |
| **Debug mode** | Flask/Django/Struts `devMode`, verbose errors, developer pages |
| **+ Injection, Crypto, Infra, Code Quality** | Command injection, unsafe deserialization, MD5/SHA-1/ECB, root containers, privileged pods, risky Terraform, empty `catch`, bare `except`... |

## Command line

```text
bugbane <path> [options]

  --html FILE         write an HTML report
  --json FILE         write a JSON report
  --fail-on LEVEL     exit 1 at/above critical|high|medium|low|none   (default: high)
  --min-severity L    lowest severity to print                         (default: low)
  --no-history        skip the Git-history secret scan
  --exclude DIR ...   folder names to skip
  --show-info         also print INFO items (TODO markers...)
```

Silence a finding you've reviewed by adding `bugbane:ignore` to that line.

### Use it in CI (GitHub Actions)

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install git+https://github.com/Loneasif88/bugbane.git
- run: bugbane . --fail-on high --html bugbane-report.html
- uses: actions/upload-artifact@v4
  if: always()
  with: { name: bugbane-report, path: bugbane-report.html }
```

### Use it as a pre-commit hook

```yaml
repos:
  - repo: https://github.com/Loneasif88/bugbane
    rev: v1.0.0
    hooks: [{ id: bugbane }]
```

## How it works

```text
bugbane/
  scanner.py   rule engine (regex rules + Python AST + project-level signals), Git & dependency checks, reports, CLI
  web.py       stdlib HTTP server: safe archive extraction, Git clone, background scan jobs, JSON API
  ui/index.html  the single-page interface (edit + refresh, no build step)
```

The web server only listens on localhost, requires a custom header on every request (blocking cross-site calls),
checks the `Host` header, rejects `../` paths and symlinks in archives, caps archive/zip-bomb sizes, runs `git clone`
with hooks disabled, and deletes everything after the scan. See [SECURITY.md](SECURITY.md).

## Honest limitations

Bugbane is **static analysis**: it matches known risky patterns, so it can miss logic flaws and will occasionally
flag safe code. The built-in vulnerable-dependency list is small - pair it with `pip-audit`, `npm audit` or
OWASP Dependency-Check. It does not replace tests, code review or a penetration test. Scan only code you own or are
authorised to test.

## Roadmap

- [ ] SARIF output for GitHub Code Scanning
- [ ] `.bugbane.toml` config + baseline file (ignore existing findings)
- [ ] OSV.dev-powered dependency database (opt-in, online)
- [ ] Docker image scanning
- [ ] More language rules (Swift, Dart, Scala, C/C++)
- [ ] VS Code extension
- [ ] Light theme + scan history in the UI

## Contributing

Rules are one-liners - the easiest way to contribute. See [CONTRIBUTING.md](CONTRIBUTING.md).
The folder [`examples/vulnerable_demo`](examples/vulnerable_demo) is intentionally insecure (all keys are fake) and
doubles as the test fixture.

## License

[MIT](LICENSE) - free for personal and commercial use.

<p align="center"><sub>If Bugbane saved you from a bad day, a star helps others find it.</sub></p>
