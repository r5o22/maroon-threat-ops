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
import json
import sqlite3
import secrets
import threading
import datetime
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
    author = _s(raw.get("author"), 80).strip() or "Team member"
    return tool, author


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

    def do_POST(self):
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
