#!/usr/bin/env python3
"""
Bugbane Web - a local web interface for Bugbane.

    python -m bugbane.web                 # opens http://127.0.0.1:8765
    python -m bugbane.web --port 9000 --max-mb 500 --allow-host git.mycompany.com

Accepts: ZIP / tar / tar.gz / tar.bz2 / tar.xz (also .jar/.war/.whl), a folder or
individual files (Dockerfile, docker-compose.yml, .env ...), a Git repo URL
(GitHub, GitLab, Bitbucket, Codeberg), pasted code, or a local path.
Binds to localhost only by default; uploads are scanned in a temp folder and deleted.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request
import webbrowser
import zipfile
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import scanner as bugbane  # noqa: E402

CFG = {"allow_local": True, "max_upload": 250 << 20, "hosts": {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}}
MAX_UNPACKED, MAX_FILES, MAX_JSON = 600 << 20, 40000, 2 << 20
SEM = threading.Semaphore(2)
JOBS: dict = {}
JLOCK = threading.Lock()
LANG_FILES = {"python": "snippet.py", "javascript": "snippet.js", "typescript": "snippet.ts", "java": "Snippet.java",
              "kotlin": "Snippet.kt", "php": "snippet.php", "go": "snippet.go", "ruby": "snippet.rb", "csharp": "Snippet.cs",
              "rust": "snippet.rs", "html": "snippet.html", "yaml": "snippet.yaml", "json": "snippet.json", "env": ".env",
              "sql": "snippet.sql", "shell": "snippet.sh", "terraform": "snippet.tf", "dockerfile": "Dockerfile",
              "xml": "snippet.xml", "properties": "application.properties"}


UI_FILE = Path(__file__).resolve().parent / "ui" / "index.html"


def ui_page() -> str:
    """Read the UI on every request, so edits to ui/index.html show up on browser refresh (no restart)."""
    return UI_FILE.read_text(encoding="utf-8")


class ScanError(Exception):
    pass


class Job:
    def __init__(self, label):
        self.id = secrets.token_urlsafe(9)
        self.label, self.status, self.stage, self.pct = label, "queued", "Queued", 0
        self.error = self.result = self.ctx = None
        self.skipped, self.elapsed, self.created = set(), 0.0, time.time()
        self.done = self.total = 0


def new_job(label):
    j = Job(label)
    with JLOCK:
        for k in [k for k, v in JOBS.items() if time.time() - v.created > 3600]:
            JOBS.pop(k, None)
        JOBS[j.id] = j
    return j


# ----------------------------------------------------------------- safe materialisation
def safe_rel(name):
    parts = [p for p in name.replace("\\", "/").lstrip("/").split("/") if p not in ("", ".")]
    if not parts or ".." in parts or re.match(r"^[A-Za-z]:", parts[0]) or len("/".join(parts)) > 300:
        return None
    return "/".join(parts)


def skip_member(rel, keep_git):
    for p in rel.split("/")[:-1]:
        if p == ".git":
            if not keep_git:
                return True
        elif p in bugbane.SKIP_DIRS or p.endswith(".egg-info"):
            return True
    return False


class Budget:
    def __init__(self):
        self.total = self.count = 0


def write_stream(src, target: Path, budget: Budget, limit: int, size=None):
    """Copy at most `limit` bytes; returns False (and removes the file) if it exceeds the limit."""
    target.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with open(target, "wb") as out:
        while size is None or written < size:
            chunk = src.read(65536 if size is None else min(65536, size - written))
            if not chunk:
                break
            written += len(chunk)
            budget.total += len(chunk)
            if budget.total > MAX_UNPACKED:
                raise ScanError("The archive expands to more than %d MB (possible zip bomb)." % (MAX_UNPACKED >> 20))
            if written > limit:
                out.close()
                target.unlink()
                return False
            out.write(chunk)
    return True


def file_limit(rel):
    return (200 << 20) if ".git" in rel.split("/") else bugbane.MAX_BYTES


def extract_archive(path: Path, dest: Path, keep_git: bool):
    head = path.read_bytes()[:8] if path.stat().st_size else b""
    if head.startswith((b"7z\xbc\xaf", b"Rar!")):
        raise ScanError("7z/RAR archives are not supported - please re-pack the project as .zip or .tar.gz.")
    b = Budget()
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir() or ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    continue
                rel = safe_rel(info.filename)
                if not rel or skip_member(rel, keep_git) or info.file_size > file_limit(rel):
                    continue
                b.count += 1
                if b.count > MAX_FILES:
                    raise ScanError("Too many files in the archive (limit %d)." % MAX_FILES)
                with z.open(info) as src:
                    write_stream(src, dest / rel, b, file_limit(rel))
    elif tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as t:
            for m in t:
                if not m.isfile():
                    continue
                rel = safe_rel(m.name)
                if not rel or skip_member(rel, keep_git) or m.size > file_limit(rel):
                    continue
                b.count += 1
                if b.count > MAX_FILES:
                    raise ScanError("Too many files in the archive (limit %d)." % MAX_FILES)
                src = t.extractfile(m)
                if src:
                    write_stream(src, dest / rel, b, file_limit(rel))
    else:
        raise ScanError("Unsupported archive. Use .zip, .tar, .tar.gz, .tar.bz2 or .tar.xz.")


def read_bundle(path: Path, dest: Path):
    b = Budget()
    with open(path, "rb") as f:
        n = struct.unpack(">I", f.read(4))[0]
        if n > 8 << 20:
            raise ScanError("Bad upload manifest.")
        manifest = json.loads(f.read(n))
        if not isinstance(manifest, list) or len(manifest) > MAX_FILES:
            raise ScanError("Too many files selected (limit %d)." % MAX_FILES)
        for ent in manifest:
            size, rel = int(ent["size"]), safe_rel(str(ent["path"]))
            if not rel or skip_member(rel, False) or size > bugbane.MAX_BYTES:
                f.seek(size, 1)
                continue
            write_stream(f, dest / rel, b, bugbane.MAX_BYTES, size)


def descend(root: Path) -> Path:
    items = [p for p in root.iterdir()]
    return descend(items[0]) if len(items) == 1 and items[0].is_dir() and items[0].name != ".git" else root


def detect_filename(code: str) -> str:
    c = code.lstrip()
    if re.match(r"(?im)^FROM\s+\S+", c):
        return "Dockerfile"
    for rx, name in [(r"<\?php", "snippet.php"), (r"package\s+main\b", "snippet.go"), (r"(?m)^(apiVersion|services):", "snippet.yaml"),
                     (r"(?m)^\s*(public\s+)?(class|interface)\s+\w+|import\s+java\.|@RestController", "Snippet.java"),
                     (r"(?m)^\s*(def |import \w+|from \w+ import)", "snippet.py"), (r"<(html|form|div|script)\b", "snippet.html"),
                     (r"(?im)^\s*(select|insert|update|create|grant)\s", "snippet.sql"), (r"(?m)^#!/bin/(ba)?sh", "snippet.sh"),
                     (r"\b(const|let|var|require\(|function|=>)", "snippet.js"), (r"(?m)^[A-Z_]+=", ".env")]:
        if re.search(rx, c):
            return name
    return "snippet.txt"


def parse_repo(url: str):
    url = url.strip()
    if re.fullmatch(r"[\w.\-]+/[\w.\-]+", url):
        url = "https://github.com/" + url
    if "://" not in url:
        url = "https://" + url
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or (u.hostname or "").lower() not in CFG["hosts"]:
        raise ScanError("Only https repositories on: " + ", ".join(sorted(CFG["hosts"])) + " (use --allow-host to add more).")
    path, branch, sub = u.path.strip("/"), "", ""
    m = re.match(r"(.+?)/(?:-/)?(?:tree|blob)/([^/]+)(?:/(.*))?$", path)
    if m:
        path, branch, sub = m.group(1), m.group(2), m.group(3) or ""
    path = re.sub(r"\.git$", "", path)
    if not re.fullmatch(r"[\w.\-]+(/[\w.\-]+)+", path):
        raise ScanError("That doesn't look like a repository URL (expected host/owner/repo).")
    return u.hostname.lower(), path, branch, sub


def fetch_repo(job, dest: Path, url, branch, token, history):
    host, path, br, sub = parse_repo(url)
    branch = (branch or br).strip()
    if branch and not re.fullmatch(r"[\w./\-]{1,100}", branch):
        raise ScanError("Invalid branch name.")
    user = {"github.com": "x-access-token", "gitlab.com": "oauth2", "bitbucket.org": "x-token-auth"}.get(host, "git")
    auth = f"{urllib.parse.quote(user)}:{urllib.parse.quote(token, safe='')}@" if token else ""
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", "-c", "core.symlinks=false", "clone",
           "--depth", "200" if history else "1", "--single-branch", "--no-tags"]
    if branch:
        cmd += ["--branch", branch]
    cmd += [f"https://{auth}{host}/{path}.git", str(dest)]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    job.stage, job.pct = f"Cloning {host}/{path}", 8
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env, errors="replace")
    except FileNotFoundError:
        return fetch_zip_fallback(job, dest, host, path, branch)
    except subprocess.TimeoutExpired:
        raise ScanError("Cloning timed out after 3 minutes (repository too large or network too slow).")
    if r.returncode != 0:
        err = (r.stderr or "").replace(token, "***") if token else (r.stderr or "")
        if re.search(r"not found|Authentication|could not read|403|404", err, re.I):
            raise ScanError("Repository not found, or it is private - add an access token for private repos.")
        raise ScanError("git clone failed: " + err.strip().splitlines()[-1][:200] if err.strip() else "git clone failed.")
    root = dest / sub if sub else dest
    if not root.resolve().is_relative_to(dest.resolve()) if hasattr(Path, "is_relative_to") else False:
        raise ScanError("Invalid sub-path.")
    if not root.is_dir():
        raise ScanError("Sub-folder '%s' does not exist in the repository." % sub)
    return root, f"{host}/{path}" + (f"@{branch}" if branch else "")


def fetch_zip_fallback(job, dest, host, path, branch):
    if host != "github.com":
        raise ScanError("git is not installed on this machine - install git to scan non-GitHub repositories.")
    job.stage = "git not found - downloading GitHub archive"
    tmp = dest.parent / (dest.name + ".zip")
    req = urllib.request.Request(f"https://github.com/{path}/archive/{branch or 'HEAD'}.zip", headers={"User-Agent": "Bugbane"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as out:
            n = 0
            while chunk := resp.read(65536):
                n += len(chunk)
                if n > CFG["max_upload"]:
                    raise ScanError("Repository archive is too large.")
                out.write(chunk)
    except ScanError:
        raise
    except Exception:
        raise ScanError("Could not download the repository (not found, private, or no network).")
    extract_archive(tmp, dest, False)
    tmp.unlink()
    return descend(dest), f"{host}/{path}"


# ----------------------------------------------------------------- job runner
def build_result(job, ctx, skipped):
    f, counts, score, grade, status = bugbane.summarize(ctx, skipped)
    order = bugbane.CHECKLIST + [e for e in bugbane.EXTRA if status[e][0] != "pass"]
    return {"score": score, "grade": grade, "counts": dict(counts), "files": ctx.files, "lines": ctx.lines,
            "seconds": round(job.elapsed, 1), "label": job.label, "truncated": len(f) > 4000,
            "checklist": [{"name": c, "status": status[c][0], "count": status[c][1]} for c in order],
            "langs": [{"name": bugbane.LANG_NAMES.get(k, k), "files": v} for k, v in ctx.langs.most_common(8)],
            "findings": [asdict(x) for x in f[:4000]]}


def worker(job, loader, history):
    work = None
    try:
        job.status, job.stage, job.pct = "running", "Waiting for a free scanner", 1
        with SEM:
            work = Path(tempfile.mkdtemp(prefix="bugbane_"))
            job.stage, job.pct = "Preparing source", 5
            root, label, report_no_git = loader(job, work)
            job.label = label or job.label

            def cb(done, total, rel):
                job.done, job.total = done, total
                job.pct = 20 + int(70 * done / max(total, 1))
                job.stage = "Scanning " + rel[-60:]

            ctx, skipped, job.elapsed, _ = bugbane.scan(str(root), history=history, progress=cb, report_no_git=report_no_git)
            job.ctx, job.skipped = ctx, skipped
            job.stage, job.pct = "Building report", 97
            job.result = build_result(job, ctx, skipped)
            job.status, job.pct, job.stage = "done", 100, "Done"
    except ScanError as e:
        job.status, job.error = "error", str(e)
    except Exception:
        traceback.print_exc()
        job.status, job.error = "error", "Unexpected error while scanning (see the server console)."
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)


def loader_archive(upload: Path, name, history):
    def load(job, work):
        try:
            job.stage, job.pct = "Extracting archive", 10
            extract_archive(upload, work, keep_git=history)
        finally:
            upload.unlink(missing_ok=True)
        return descend(work), name, False
    return load


def loader_bundle(upload: Path):
    def load(job, work):
        try:
            job.stage, job.pct = "Unpacking files", 10
            read_bundle(upload, work)
        except (ValueError, KeyError, struct.error):
            raise ScanError("Corrupted upload.")
        finally:
            upload.unlink(missing_ok=True)
        if not any(work.rglob("*")):
            raise ScanError("No scannable files were found (build folders like node_modules are skipped).")
        return descend(work), "Uploaded files", False
    return load


def loader_git(url, branch, token, history):
    def load(job, work):
        root, label = fetch_repo(job, work / "repo", url, branch, token, history)
        return root, label, True
    return load


def loader_paste(language, code):
    def load(job, work):
        name = LANG_FILES.get(language) or detect_filename(code)
        (work / name).write_text(code, encoding="utf-8")
        return work, f"Pasted code ({name})", False
    return load


def loader_local(path):
    def load(job, work):
        p = Path(path).expanduser().resolve()
        if not p.exists():
            raise ScanError("Path not found on this machine: " + str(p))
        return p, str(p), True
    return load


# ----------------------------------------------------------------- HTTP
class H(BaseHTTPRequestHandler):
    server_version = "BugbaneWeb"

    def log_message(self, fmt, *a):
        pass

    def send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(body)), "X-Content-Type-Options": "nosniff",
                     "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def host_ok(self):
        if CFG.get("remote"):
            return True
        h = self.headers.get("Host", "").lower()
        h = h[1:h.index("]")] if h.startswith("[") else h.split(":")[0]
        return h in ("localhost", "127.0.0.1", "::1")

    def do_GET(self):
        if not self.host_ok():
            return self.send(403, {"error": "bad host"})
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            nonce = secrets.token_urlsafe(12)
            csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; img-src data:; "
                   "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            return self.send(200, ui_page().replace("__NONCE__", nonce).replace("__VERSION__", bugbane.VERSION),
                             "text/html; charset=utf-8", {"Content-Security-Policy": csp})
        if path == "/api/config":
            return self.send(200, {"allow_local": CFG["allow_local"], "max_mb": CFG["max_upload"] >> 20})
        m = re.fullmatch(r"/api/job/([\w\-]+)", path)
        if m:
            j = JOBS.get(m.group(1))
            if not j:
                return self.send(404, {"error": "Unknown job (expired?)"})
            out = {"status": j.status, "stage": j.stage, "pct": j.pct, "done": j.done, "total": j.total, "error": j.error}
            if j.status == "done":
                out["result"] = j.result
            return self.send(200, out)
        m = re.fullmatch(r"/api/report/([\w\-]+)\.(html|json)", path)
        if m and JOBS.get(m.group(1)) and JOBS[m.group(1)].status == "done":
            j, kind = JOBS[m.group(1)], m.group(2)
            tmp = Path(tempfile.mkstemp(suffix="." + kind)[1])
            try:
                (bugbane.write_html if kind == "html" else bugbane.write_json)(str(tmp), j.ctx, j.skipped, j.elapsed, j.label)
                data = tmp.read_bytes()
            finally:
                tmp.unlink(missing_ok=True)
            ct = "text/html; charset=utf-8" if kind == "html" else "application/json"
            return self.send(200, data, ct, {"Content-Disposition": f'attachment; filename="bugbane-report.{kind}"'})
        self.send(404, {"error": "not found"})

    def do_POST(self):
        if not self.host_ok() or self.headers.get("X-Bugbane") != "1":
            return self.send(403, {"error": "Forbidden"})
        origin = self.headers.get("Origin")
        if origin and urllib.parse.urlparse(origin).netloc != self.headers.get("Host"):
            return self.send(403, {"error": "Cross-origin request blocked"})
        u = urllib.parse.urlparse(self.path)
        if u.path != "/api/scan":
            return self.send(404, {"error": "not found"})
        qs = urllib.parse.parse_qs(u.query)
        mode, history = qs.get("mode", [""])[0], qs.get("history", ["1"])[0] == "1"
        length = int(self.headers.get("Content-Length") or 0)
        try:
            if mode in ("archive", "bundle"):
                if length <= 0 or length > CFG["max_upload"]:
                    return self.send(413, {"error": "Upload is empty or larger than %d MB." % (CFG["max_upload"] >> 20)})
                fd, tmp = tempfile.mkstemp(prefix="bugbane_up_")
                with os.fdopen(fd, "wb") as out:
                    left = length
                    while left:
                        chunk = self.rfile.read(min(1 << 20, left))
                        if not chunk:
                            break
                        out.write(chunk)
                        left -= len(chunk)
                name = urllib.parse.unquote(self.headers.get("X-Filename", "archive"))[:120]
                loader = loader_archive(Path(tmp), name, history) if mode == "archive" else loader_bundle(Path(tmp))
                label = name if mode == "archive" else "Uploaded files"
            else:
                if length > MAX_JSON:
                    return self.send(413, {"error": "Too large."})
                body = json.loads(self.rfile.read(length) or b"{}")
                if mode == "git":
                    parse_repo(str(body.get("url", "")))
                    loader = loader_git(str(body["url"]), str(body.get("branch", "")), str(body.get("token", "")), history)
                    label = "Git repository"
                elif mode == "paste":
                    if not str(body.get("code", "")).strip():
                        raise ScanError("Nothing to scan - paste some code first.")
                    loader, label = loader_paste(str(body.get("language", "auto")), str(body["code"])), "Pasted code"
                elif mode == "local" and CFG["allow_local"]:
                    loader, label = loader_local(str(body.get("path", ""))), "Local path"
                else:
                    raise ScanError("Unsupported scan mode.")
        except ScanError as e:
            return self.send(400, {"error": str(e)})
        except (ValueError, KeyError):
            return self.send(400, {"error": "Bad request."})
        job = new_job(label)
        threading.Thread(target=worker, args=(job, loader, history), daemon=True).start()
        self.send(202, {"job": job.id})


def main():
    ap = argparse.ArgumentParser(prog="bugbane-web", description="Bugbane Web UI")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--max-mb", type=int, default=250, help="max upload size in MB")
    ap.add_argument("--allow-host", action="append", default=[], help="extra git host to allow (repeatable)")
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    CFG["max_upload"] = a.max_mb << 20
    CFG["hosts"] |= {h.lower() for h in a.allow_host}
    if a.host not in ("127.0.0.1", "localhost", "::1"):
        CFG["remote"], CFG["allow_local"] = True, False
        print("WARNING: bound to a non-local address - anyone who can reach this port can use the scanner. Local-path mode disabled.")
    srv = None
    for port in range(a.port, a.port + 10):
        try:
            srv = ThreadingHTTPServer((a.host, port), H)
            break
        except OSError:
            continue
    if not srv:
        sys.exit("No free port found.")
    srv.daemon_threads = True
    url = f"http://{a.host if a.host != '0.0.0.0' else '127.0.0.1'}:{srv.server_address[1]}"
    print(f"Bugbane Web running at {url}  (Ctrl+C to stop)")
    if not a.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
