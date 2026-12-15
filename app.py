#!/usr/bin/env python3
"""
Maroon Threat Ops // Toolkit  —  self-hosted, internal-use pentest tool reference.

Zero third-party dependencies (Python 3.8+ standard library only).
Serves index.html and a tiny JSON API for team-added tools, stored in SQLite.

Config via environment variables:
  MTO_HOST          bind address     (default 127.0.0.1  -> this machine only)
  MTO_PORT          port             (default 9400)
  MTO_ADMIN_TOKEN   token required to DELETE/moderate tools (unset -> deletes disabled)
  MTO_DB            sqlite file path (default ./toolkit.db)

Run:
  python3 app.py
  open http://127.0.0.1:9400
"""
import os
import re
import io
import json
import zipfile
import sqlite3
import secrets
import threading
import datetime
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(BASE, "index.html")
DB_PATH = os.environ.get("MTO_DB", os.path.join(BASE, "toolkit.db"))
HOST = os.environ.get("MTO_HOST", "127.0.0.1")
PORT = int(os.environ.get("MTO_PORT", "9400"))
ADMIN_TOKEN = os.environ.get("MTO_ADMIN_TOKEN", "")

CATS = {"osint", "easm", "recon"}
CLS = {"TP", "FP", "NV", "INFO"}
SEV = {"C", "H", "M", "L"}
MAX_FIELD = 6000
MAX_ITEMS = 40
MAX_TOOLS = 5000
_lock = threading.Lock()


def _db():
    con = sqlite3.connect(DB_PATH)
    con.execute(
        "CREATE TABLE IF NOT EXISTS tools "
        "(id TEXT PRIMARY KEY, data TEXT NOT NULL, author TEXT, created_at TEXT)"
    )
    return con


def _s(x, n=MAX_FIELD):
    return ("" if x is None else str(x))[:n]


def clean_tool(raw):
    """Validate + bound a submitted tool. Raises ValueError on bad input."""
    if not isinstance(raw, dict):
        raise ValueError("body must be a JSON object")
    name = _s(raw.get("name"), 160).strip()
    tag = _s(raw.get("tag"), 300).strip()
    what = _s(raw.get("what"), 4000).strip()
    if not (name and tag and what):
        raise ValueError("name, tag and what are required")
    cat = raw.get("cat") if raw.get("cat") in CATS else "osint"

    def arr(v):
        return v if isinstance(v, list) else []

    links = [
        [_s(l[0], 200), _s(l[1], 500)]
        for l in arr(raw.get("links"))
        if isinstance(l, (list, tuple)) and len(l) >= 2
    ][:10]
    check = [_s(c, 600) for c in arr(raw.get("check"))][:MAX_ITEMS]
    findings = []
    for r in arr(raw.get("findings"))[:MAX_ITEMS]:
        if isinstance(r, (list, tuple)) and len(r) >= 1:
            cls = r[1] if len(r) > 1 and r[1] in CLS else "NV"
            findings.append([
                _s(r[0], 600),
                cls,
                _s(r[2] if len(r) > 2 else "", 600),
                _s(r[3] if len(r) > 3 else "", 600),
            ])
    ex = raw.get("ex") if isinstance(raw.get("ex"), dict) else {}
    tool = {
        "name": name,
        "cat": cat,
        "sub": _s(raw.get("sub") or "Team addition", 120),
        "tag": tag,
        "what": what,
        "links": links,
        "install": _s(raw.get("install")),
        "usage": _s(raw.get("usage")),
        "check": check,
        "findings": findings,
        "validate": _s(raw.get("validate")),
        "ex": {
            "t": _s(ex.get("t") or name, 300),
            "a": _s(ex.get("a"), 300),
            "e": _s(ex.get("e"), 2000),
            "i": _s(ex.get("i"), 1000),
            "s": ex.get("s") if ex.get("s") in SEV else "M",
            "r": _s(ex.get("r"), 1000),
        },
    }
    rf = raw.get("refs") if isinstance(raw.get("refs"), dict) else {}
    tool["refs"] = {
        "read": [[_s(x[0], 120), _s(x[1], 500)]
                 for x in arr(rf.get("read"))
                 if isinstance(x, (list, tuple)) and len(x) >= 1][:10],
        "cwe": [_s(c, 80) for c in arr(rf.get("cwe"))][:20],
        "cve": [_s(c, 40) for c in arr(rf.get("cve"))][:20],
    }
    d = rf.get("doc")
    if isinstance(d, (list, tuple)) and len(d) >= 2 and _s(d[1], 500).startswith("http"):
        tool["refs"]["doc"] = [_s(d[0], 120) or "Official docs", _s(d[1], 500)]

    def clean_stage(st):
        if not isinstance(st, dict):
            return None
        k = st.get("k") if st.get("k") in ("seed", "src", "proc", "filter", "out") else "proc"
        g = st.get("g")
        if isinstance(g, list):
            gg = [_s(x, 60) for x in g][:5]
            return {"k": k, "g": gg} if gg else None
        n = _s(st.get("n"), 60)
        return {"k": k, "n": n} if n else None

    tool["flow"] = [s for s in (clean_stage(x) for x in arr(raw.get("flow"))[:6]) if s]
    tool["aiDrafted"] = bool(raw.get("aiDrafted"))
    tool["overrideOf"] = _s(raw.get("overrideOf"), 64)
    author = _s(raw.get("author"), 80).strip() or "Team member"
    return tool, author


_LANGMAP = {".py": "Python", ".go": "Go", ".rs": "Rust", ".js": "JavaScript",
            ".ts": "TypeScript", ".rb": "Ruby", ".sh": "Shell", ".c": "C",
            ".cc": "C++", ".cpp": "C++", ".java": "Java", ".php": "PHP"}


def _readme_title(md):
    for line in md.splitlines():
        m = re.match(r"#\s+(.+)", line.strip())
        if m:
            return m.group(1).strip()
    return ""


def _readme_desc(md):
    para = []
    for line in md.splitlines():
        s = line.strip()
        if not s:
            if para:
                break
            continue
        if s.startswith("#") or s.startswith("![") or s.startswith("[![") or s.startswith("<"):
            if para:
                break
            continue
        if re.match(r"^[`|>*=-]{3,}", s):
            continue
        para.append(s)
        if len(" ".join(para)) > 320:
            break
    text = " ".join(para)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"[`*_#]", "", text)
    return text.strip()[:600]


def _readme_usage(md):
    blocks = re.findall(r"```[a-zA-Z0-9]*\n(.*?)```", md, re.S)
    for b in blocks:
        low = b.lower()
        if any(k in low for k in ("python", "./", "http", " -h", "--", "run", "usage", "example")):
            return b.strip()[:800]
    return blocks[0].strip()[:800] if blocks else ""


def _guess_install(md, topfiles, lang):
    steps = []
    low = md.lower()
    tl = set(f.lower() for f in topfiles)
    if "requirements.txt" in tl:
        steps.append("pip install -r requirements.txt")
    if "setup.py" in tl or "pyproject.toml" in tl:
        steps.append("pip install .")
    if "package.json" in tl:
        steps.append("npm install")
    if "go.mod" in tl:
        steps.append("go build ./...")
    if "cargo.toml" in tl:
        steps.append("cargo build --release")
    if "gemfile" in tl:
        steps.append("bundle install")
    if not steps:
        if any(k in low for k in ("pure standard library", "no pip install", "no dependencies", "no requirements", "no compiled dependencies")):
            steps.append("# No dependencies — pure standard library")
        elif lang == "Python":
            steps.append("# Python; check the README for exact dependencies")
    return "\n".join(steps)


def analyze_repo_zip(data):
    """Read a GitHub repo ZIP in memory and return factual, pre-fill fields only.
    Never executes anything; only reads text from the README and the file list."""
    zf = zipfile.ZipFile(io.BytesIO(data))
    names = [n for n in zf.namelist() if not n.startswith("__MACOSX")]
    if len(names) > 6000:
        raise ValueError("archive has too many entries")
    roots = set(n.split("/")[0] for n in names if n)
    root = list(roots)[0] if len(roots) == 1 else ""

    def rel(n):
        return n[len(root) + 1:] if root and n.startswith(root + "/") else n

    files = [rel(n) for n in names if not n.endswith("/")]
    topfiles = sorted(set(f for f in files if "/" not in f and f))

    readme = ""
    cands = [n for n in names if not n.endswith("/") and rel(n).lower().startswith("readme")]
    cands.sort(key=lambda n: len(rel(n)))
    if cands:
        try:
            readme = zf.read(cands[0]).decode("utf-8", "replace")
        except Exception:
            readme = ""

    exts = {}
    for f in files:
        e = os.path.splitext(f)[1].lower()
        if e in _LANGMAP:
            exts[e] = exts.get(e, 0) + 1
    lang = ""
    best = 0
    for e, c in exts.items():
        if c > best:
            best = c
            lang = _LANGMAP[e]

    name = root or _readme_title(readme) or ""
    name = re.sub(r"[-_](main|master)$", "", name).strip()
    desc = _readme_desc(readme)
    return {
        "name": name,
        "sub": (lang + " tool" if lang else ""),
        "what": desc,
        "install": _guess_install(readme, topfiles, lang),
        "usage": _readme_usage(readme),
        "lang": lang,
        "files": topfiles[:40],
        "hasReadme": bool(readme),
        "readme": readme[:8000],
    }


# ---- Optional AI drafting of the security sections (opt-in, provider-agnostic) ----
AI_KEY = os.environ.get("MTO_AI_KEY", "")
AI_PROVIDER = os.environ.get("MTO_AI_PROVIDER", "anthropic").lower()
AI_MODEL = os.environ.get("MTO_AI_MODEL", "")
AI_TIMEOUT = 60


def _ai_model():
    if AI_MODEL:
        return AI_MODEL
    return "gpt-4o-mini" if AI_PROVIDER == "openai" else "claude-3-5-sonnet-latest"


def _ai_call(prompt):
    model = _ai_model()
    if AI_PROVIDER == "openai":
        url = "https://api.openai.com/v1/chat/completions"
        body = json.dumps({
            "model": model, "temperature": 0.2,
            "messages": [{"role": "user", "content": prompt}],
        }).encode("utf-8")
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + AI_KEY}
    else:
        url = "https://api.anthropic.com/v1/messages"
        body = json.dumps({
            "model": model, "max_tokens": 2000,
            "messages": [{"role": "user", "content": prompt}],
        }).encode("utf-8")
        headers = {"Content-Type": "application/json", "x-api-key": AI_KEY,
                   "anthropic-version": "2023-06-01"}
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=AI_TIMEOUT) as r:
        data = json.loads(r.read().decode("utf-8"))
    if AI_PROVIDER == "openai":
        return data["choices"][0]["message"]["content"]
    return data["content"][0]["text"]


def _ai_prompt(ctx):
    return (
        "You are a senior penetration tester writing ONE entry for an internal pentesting toolkit used "
        "by junior testers. From the tool information below, draft ONLY the security-judgment sections "
        "of its reference card.\n"
        "Rules: base everything on what the tool actually is; do NOT invent commands, flags, or "
        "capabilities it does not have; when unsure, write 'verify'. Every finding is a HYPOTHETICAL "
        "illustration, never a claim of a real vulnerability. Be concise and practical.\n\n"
        "Tool name: " + str(ctx.get("name", "")) + "\n"
        "Category: " + str(ctx.get("cat", "")) + "\n"
        "Language: " + str(ctx.get("lang", "")) + "\n"
        "What it does: " + str(ctx.get("what", "")) + "\n"
        "README (may be truncated):\n" + str(ctx.get("readme", ""))[:8000] + "\n\n"
        "Return STRICT JSON only (no markdown, no text outside the JSON) with exactly these keys:\n"
        '{"tag":"one-line tagline <=90 chars",'
        '"flow":"a short how-it-works pipeline of 3-5 stages joined by > . Each stage is 1-4 words. To show parallel items in one stage, separate them with commas and NO parentheses, e.g. domain > crt.sh, bing, dns > resolve > live subdomains",'
        '"check":["3-6 short bullets: what to look for in THIS tool\'s output"],'
        '"findings":[["observation/result","TP|FP|NV|INFO","why it is that class","how to validate"]],'
        '"validate":"2-4 sentences on how to manually validate this tool\'s results",'
        '"example":{"t":"hypothetical finding title","a":"affected asset example","e":"evidence example","i":"impact","s":"C|H|M|L","r":"remediation"},'
        '"cwe":["relevant CWE weakness numbers as digits only, e.g. 200, 16 — include only ones that clearly apply, or an empty list"]}'
        "\nProvide 3-4 rows in findings. Use only TP, FP, NV, or INFO in the class field. "
        "The flow must describe how THIS tool works, not a generic pipeline."
    )


def ai_draft(ctx):
    text = _ai_call(_ai_prompt(ctx))
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise ValueError("model did not return JSON")
    d = json.loads(m.group(0))

    def arr(x):
        return x if isinstance(x, list) else []

    def s(x, n):
        return str(x if x is not None else "")[:n]

    findings = []
    for r in arr(d.get("findings")):
        if isinstance(r, list) and r:
            cls = s(r[1], 8).upper() if len(r) > 1 else "NV"
            if cls not in ("TP", "FP", "NV", "INFO"):
                cls = "NV"
            findings.append([s(r[0], 160), cls, s(r[2], 220) if len(r) > 2 else "",
                             s(r[3], 220) if len(r) > 3 else ""])
    draft = {
        "tag": s(d.get("tag"), 120),
        "check": [s(x, 220) for x in arr(d.get("check"))][:8],
        "findings": findings[:6],
        "validate": s(d.get("validate"), 900),
    }
    flow = s(d.get("flow"), 240).replace("\n", " ").replace("(", "").replace(")", "").strip()
    if ">" in flow:
        draft["flow"] = flow
    cwe = [re.sub(r"[^0-9]", "", str(x)) for x in arr(d.get("cwe"))]
    cwe = [c for c in cwe if c][:6]
    if cwe:
        draft["cwe"] = cwe
    ex = d.get("example")
    if isinstance(ex, dict):
        sev = s(ex.get("s", "M"), 1).upper()
        draft["example"] = {
            "t": s(ex.get("t"), 160), "a": s(ex.get("a"), 220), "e": s(ex.get("e"), 320),
            "i": s(ex.get("i"), 220), "s": sev if sev in ("C", "H", "M", "L") else "M",
            "r": s(ex.get("r"), 220),
        }
    return draft


class Handler(BaseHTTPRequestHandler):
    server_version = "MaroonThreatOps/1.0"

    def _send(self, code, body=b"", ctype="application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode("utf-8"))

    _STATIC_CT = {
        ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".map": "application/json; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".txt": "text/plain; charset=utf-8",
        ".wasm": "application/wasm",
    }

    def _serve_static(self, path):
        # only vendored assets under ./vendor/ ; no path traversal
        rel = path.lstrip("/")
        full = os.path.normpath(os.path.join(BASE, rel))
        if not (full == os.path.join(BASE, "vendor") or full.startswith(os.path.join(BASE, "vendor") + os.sep)) or not os.path.isfile(full):
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        ext = os.path.splitext(full)[1].lower()
        ctype = self._STATIC_CT.get(ext, "application/octet-stream")
        try:
            with open(full, "rb") as fh:
                body = fh.read()
        except OSError:
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        self._send(200, body, ctype)

    def log_message(self, fmt, *args):
        pass  # keep the console clean

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            try:
                with open(INDEX, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except FileNotFoundError:
                self._send(500, b"index.html not found next to app.py", "text/plain")
            return
        if path.startswith("/vendor/"):
            self._serve_static(path)
            return
        if path == "/api/ai-status":
            self._json(200, {"available": bool(AI_KEY), "provider": AI_PROVIDER if AI_KEY else ""})
            return
        if path == "/api/tools":
            con = _db()
            try:
                rows = con.execute(
                    "SELECT id,data,author,created_at FROM tools ORDER BY created_at"
                ).fetchall()
            finally:
                con.close()
            out = []
            for id_, data_, author, created in rows:
                try:
                    t = json.loads(data_)
                except Exception:
                    continue
                t["id"] = id_
                t["author"] = author or ""
                t["createdAt"] = created
                out.append(t)
            self._json(200, out)
            return
        self._send(404, b"not found", "text/plain")

    def _analyze_zip(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 5 * 1024 * 1024:
            self._json(400, {"error": "empty body, or ZIP larger than 5 MB"})
            return
        data = self.rfile.read(length)
        if not zipfile.is_zipfile(io.BytesIO(data)):
            self._json(400, {"error": "that file is not a valid ZIP archive"})
            return
        try:
            fields = analyze_repo_zip(data)
        except Exception as e:
            self._json(400, {"error": "could not read the ZIP: " + str(e)})
            return
        self._json(200, fields)

    def _ai_draft_ep(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 200000:
            self._json(400, {"error": "empty or oversized request"})
            return
        try:
            ctx = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._json(400, {"error": "invalid JSON"})
            return
        if not AI_KEY:
            self._json(200, {"available": False})
            return
        try:
            draft = ai_draft(ctx if isinstance(ctx, dict) else {})
        except urllib.error.HTTPError as e:
            self._json(200, {"available": True, "error": "AI API returned " + str(e.code)})
            return
        except Exception as e:
            self._json(200, {"available": True, "error": str(e)[:200]})
            return
        self._json(200, {"available": True, "draft": draft})

    def do_POST(self):
        if self.path == "/api/analyze-zip":
            self._analyze_zip()
            return
        if self.path == "/api/ai-draft":
            self._ai_draft_ep()
            return
        if self.path != "/api/tools":
            self._send(404, b"not found", "text/plain")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 65536:
            self._json(400, {"error": "empty body or body too large"})
            return
        raw = self.rfile.read(length)
        try:
            tool, author = clean_tool(json.loads(raw.decode("utf-8")))
        except Exception as e:
            self._json(400, {"error": str(e)})
            return
        tid = secrets.token_hex(8)
        created = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with _lock:
            con = _db()
            try:
                n = con.execute("SELECT COUNT(*) FROM tools").fetchone()[0]
                if n >= MAX_TOOLS:
                    self._json(409, {"error": "tool limit reached"})
                    return
                con.execute(
                    "INSERT INTO tools (id,data,author,created_at) VALUES (?,?,?,?)",
                    (tid, json.dumps(tool), author, created),
                )
                con.commit()
            finally:
                con.close()
        self._json(201, {"id": tid})

    def do_PUT(self):
        m = re.match(r"^/api/tools/([A-Za-z0-9_-]+)$", self.path)
        if not m:
            self._send(404, b"not found", "text/plain")
            return
        tid = m.group(1)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 65536:
            self._json(400, {"error": "empty body or body too large"})
            return
        raw = self.rfile.read(length)
        try:
            tool, author = clean_tool(json.loads(raw.decode("utf-8")))
        except Exception as e:
            self._json(400, {"error": str(e)})
            return
        with _lock:
            con = _db()
            try:
                cur = con.execute(
                    "UPDATE tools SET data=?, author=? WHERE id=?",
                    (json.dumps(tool), author, tid),
                )
                con.commit()
            finally:
                con.close()
        if cur.rowcount == 0:
            self._json(404, {"error": "no such tool"})
            return
        self._json(200, {"ok": True, "id": tid})

    def do_DELETE(self):
        m = re.match(r"^/api/tools/([A-Za-z0-9_-]+)$", self.path)
        if not m:
            self._send(404, b"not found", "text/plain")
            return
        token = self.headers.get("X-Admin-Token", "")
        if not ADMIN_TOKEN or not secrets.compare_digest(token, ADMIN_TOKEN):
            self._json(403, {"error": "valid admin token required"})
            return
        with _lock:
            con = _db()
            try:
                con.execute("DELETE FROM tools WHERE id=?", (m.group(1),))
                con.commit()
            finally:
                con.close()
        self._send(204)


def main():
    con = _db()
    con.close()
    line = "=" * 64
    print(line)
    print("  Maroon Threat Ops // Toolkit  —  internal server")
    print(line)
    print("  URL:        http://%s:%d" % (HOST, PORT))
    if HOST in ("127.0.0.1", "localhost"):
        print("  Access:     THIS MACHINE ONLY.")
        print("              Set MTO_HOST=0.0.0.0 to serve your LAN/VPN (put it behind")
        print("              a reverse proxy + auth, or keep it on a trusted network).")
    else:
        print("  Access:     reachable on your network — keep it behind a reverse")
        print("              proxy with auth, or on a VPN / trusted VLAN, team-only.")
    print("  Moderation: " + (
        "admin token SET (removals enabled)"
        if ADMIN_TOKEN else
        "NO admin token — removals DISABLED (set MTO_ADMIN_TOKEN)"
    ))
    print("  Database:   %s" % DB_PATH)
    print(line)
    print("  Ctrl+C to stop.")
    try:
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.")


if __name__ == "__main__":
    main()
