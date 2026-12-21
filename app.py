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
import time
import hmac
import base64
import hashlib
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(BASE, "index.html")
DB_PATH = os.environ.get("MTO_DB", os.path.join(BASE, "toolkit.db"))
HOST = os.environ.get("MTO_HOST", "127.0.0.1")
PORT = int(os.environ.get("MTO_PORT", "9400"))
ADMIN_TOKEN = os.environ.get("MTO_ADMIN_TOKEN", "")
# Optional shared-password login. Unset/empty -> no login required (open on your network).
ACCESS_PASSWORD = os.environ.get("MTO_ACCESS_PASSWORD", "")
_SESS_KEY = hashlib.sha256(("mto-sess-v1:" + ACCESS_PASSWORD).encode("utf-8")).digest()
SESS_TTL = 30 * 86400
# Evidence attachments on findings (stored on disk in the data volume)
ATTACH_DIR = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "attachments")
MAX_ATTACH = 6 * 1024 * 1024  # 6 MB per file
ATTACH_MIME = {"image/png": "png", "image/jpeg": "jpg", "image/gif": "gif",
               "image/webp": "webp", "application/pdf": "pdf", "text/plain": "txt"}

CATS = {"osint", "easm", "recon", "intel", "fingerprint", "mobile",
        "webapp", "exploit", "creds", "cloud", "ext"}
CLS = {"TP", "FP", "NV", "INFO"}
SEV = {"C", "H", "M", "L"}
MAX_FIELD = 6000
MAX_ITEMS = 40
MAX_TOOLS = 5000
# Engagement workspace
EST = {"scoping", "testing", "reporting", "done"}  # engagement status
FSEV = {"C", "H", "M", "L", "INFO"}                # finding severity
FVERD = {"TP", "FP", "NV"}                          # finding verdict
FREVIEW = {"draft", "needs-review", "approved", "returned"}  # mentor review (P6)
OFMT = {"host-list", "url-list", "port-scan", "http-probe", "vuln-scan",
        "banner-osint", "secrets", "generic", "none"}        # output-format tag (P5)
NOTE_KINDS = {"discovery", "learned", "question", "rationale", "help"}  # learning notes (P4)
MAX_ENG = 2000
MAX_FINDINGS = 20000
MAX_NOTES = 20000
_lock = threading.Lock()


def _db():
    con = sqlite3.connect(DB_PATH)
    con.execute(
        "CREATE TABLE IF NOT EXISTS tools "
        "(id TEXT PRIMARY KEY, data TEXT NOT NULL, author TEXT, created_at TEXT)"
    )
    con.execute(
        "CREATE TABLE IF NOT EXISTS engagements "
        "(id TEXT PRIMARY KEY, name TEXT, client TEXT, scope TEXT, plan TEXT, "
        " status TEXT, author TEXT, created_at TEXT, updated_at TEXT)"
    )
    con.execute(
        "CREATE TABLE IF NOT EXISTS findings "
        "(id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, data TEXT NOT NULL, "
        " author TEXT, created_at TEXT)"
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_find_eng ON findings(engagement_id)")
    con.execute(
        "CREATE TABLE IF NOT EXISTS attachments "
        "(id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, filename TEXT, "
        " mime TEXT, size INTEGER, author TEXT, created_at TEXT)"
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_att_find ON attachments(finding_id)")
    con.execute(
        "CREATE TABLE IF NOT EXISTS notes "
        "(id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, phase TEXT, tool TEXT, "
        " kind TEXT, body TEXT, author TEXT, created_at TEXT)"
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_notes_eng ON notes(engagement_id)")
    return con


def _s(x, n=MAX_FIELD):
    return ("" if x is None else str(x))[:n]


def _slist(x, maxn=20, lim=300):
    """Bound a list of short strings (drops empties). Returns [] for non-lists."""
    if not isinstance(x, list):
        return []
    out = []
    for v in x[:maxn]:
        s = _s(v, lim)
        if s:
            out.append(s)
    return out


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
    ofmt = raw.get("ofmt") if raw.get("ofmt") in OFMT else ""   # P5: output-format family hint
    tool = {
        "name": name,
        "cat": cat,
        "sub": _s(raw.get("sub") or "Team addition", 120),
        "tag": tag,
        "ofmt": ofmt,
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
    if AI_PROVIDER == "openai":
        return "gpt-4o-mini"
    if AI_PROVIDER in ("gemini", "google"):
        return "gemini-2.0-flash"
    return "claude-3-5-sonnet-latest"


def _ai_call(prompt):
    model = _ai_model()
    if AI_PROVIDER == "openai":
        url = "https://api.openai.com/v1/chat/completions"
        body = json.dumps({
            "model": model, "temperature": 0.2,
            "messages": [{"role": "user", "content": prompt}],
        }).encode("utf-8")
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + AI_KEY}
    elif AI_PROVIDER in ("gemini", "google"):
        url = ("https://generativelanguage.googleapis.com/v1beta/models/"
               + model + ":generateContent")
        body = json.dumps({
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 2000},
        }).encode("utf-8")
        headers = {"Content-Type": "application/json", "x-goog-api-key": AI_KEY}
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
    if AI_PROVIDER in ("gemini", "google"):
        return data["candidates"][0]["content"]["parts"][0]["text"]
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


# ---- Engagement workspace: validation + id generation -------------------------

def _next_eng_id(con):
    """ENG-YYYY-NNN, sequential within the current year. Caller must hold _lock."""
    year = datetime.datetime.now(datetime.timezone.utc).year
    prefix = "ENG-%d-" % year
    rows = con.execute("SELECT id FROM engagements WHERE id LIKE ?", (prefix + "%",)).fetchall()
    maxn = 0
    for (eid,) in rows:
        try:
            maxn = max(maxn, int(eid.rsplit("-", 1)[1]))
        except (ValueError, IndexError):
            pass
    return "%s%03d" % (prefix, maxn + 1)


def clean_scope(raw):
    """Bound an engagement scope object. Credentials are never stored."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for k, v in raw.items():
        key = _s(k, 60)
        if key.lower() in ("password", "passwd", "secret", "credential", "credentials", "token"):
            continue
        if isinstance(v, list):
            out[key] = [_s(x, 300) for x in v][:50]
        elif isinstance(v, (dict,)):
            out[key] = {_s(kk, 60): _s(vv, 500) for kk, vv in list(v.items())[:40]}
        else:
            out[key] = _s(v, 2000)
    return out


def clean_plan(raw):
    """Bound a testing-plan checklist: a list of {tool, phase, status, notes}."""
    if not isinstance(raw, list):
        return []
    out = []
    for it in raw[:300]:
        if not isinstance(it, dict):
            continue
        st = it.get("status") if it.get("status") in ("todo", "doing", "done", "skip") else "todo"
        item = {
            "tool": _s(it.get("tool"), 160),
            "phase": _s(it.get("phase"), 80),
            "phaseKey": _s(it.get("phaseKey"), 40),   # P1: lets the Workspace re-derive teaching
            "toolId": _s(it.get("toolId"), 80),       # P1: links the step to its Toolkit card
            "status": st,
            "notes": _s(it.get("notes"), 1000),
        }
        # Phase B (additive, optional): persist the full field-guide for a methodology step as
        # STRUCTURED data so the Workspace can restore every field independently. All optional; old
        # plan items simply omit it -> backward compatible. A short 'notes' summary is kept too, but
        # the structured guide (not notes) is the source of truth for the ten fields.
        g = it.get("guide")
        if isinstance(g, dict):
            def _auth_obj(a):
                a = a if isinstance(a, dict) else {}
                return {
                    "roeAuth": _s(a.get("roeAuth"), 400),
                    "roeCond": _s(a.get("roeCond"), 400),
                    "safeguard": _s(a.get("safeguard"), 400),
                    "execReady": _s(a.get("execReady"), 400),
                    "clarify": _s(a.get("clarify"), 400),
                }
            gg = {
                "objective": _s(g.get("objective"), 400),
                "why": _s(g.get("why"), 400),
                "checks": _slist(g.get("checks"), 16, 240),
                "identify": _slist(g.get("identify"), 16, 320),
                "validate": _slist(g.get("validate"), 16, 320),
                "exploit": _slist(g.get("exploit"), 16, 320),
                "tools": _slist(g.get("tools"), 24, 60),
                "toolClasses": _slist(g.get("toolClasses"), 24, 20),
                "expected": _s(g.get("expected"), 400),
                "evidence": _slist(g.get("evidence"), 16, 320),
                "next": _s(g.get("next"), 300),
                "owasp": _s(g.get("owasp"), 60),
                "authState": _s(g.get("authState"), 20),
                "exploitAuthState": _s(g.get("exploitAuthState"), 20),
                "auth": _auth_obj(g.get("auth")),
            }
            # F-05: persist the FULL technique-level authorization object when present
            if isinstance(g.get("exploitAuth"), dict):
                ea = g["exploitAuth"]
                gg["exploitAuth"] = dict(_auth_obj(ea), state=_s(ea.get("state"), 20))
            # keep only non-empty keys so stored records stay compact
            item["guide"] = {k: v for k, v in gg.items() if v not in ("", [], {}) or k in ("auth",)}
        out.append(item)
    return out


def derive_stage(stored, plan):
    """Engagement stage is computed from real progress, not set by hand.
    'done' is the one deliberate human state (the engagement was closed); every
    other stored value is ignored and the stage follows the testing plan."""
    if stored == "done":
        return "done"
    if not plan:
        return "scoping"
    open_items = any((it.get("status") in ("todo", "doing")) for it in plan)
    return "testing" if open_items else "reporting"


def clean_engagement(raw):
    if not isinstance(raw, dict):
        raise ValueError("body must be a JSON object")
    name = _s(raw.get("name"), 160).strip()
    if not name:
        raise ValueError("name is required")
    status = raw.get("status") if raw.get("status") in EST else "scoping"
    return {
        "name": name,
        "client": _s(raw.get("client"), 160).strip(),
        "status": status,
        "scope": clean_scope(raw.get("scope")),
        "plan": clean_plan(raw.get("plan")),
    }


def clean_finding(raw):
    if not isinstance(raw, dict):
        raise ValueError("body must be a JSON object")
    title = _s(raw.get("title"), 300).strip()
    if not title:
        raise ValueError("title is required")
    sev = raw.get("severity") if raw.get("severity") in FSEV else "M"
    verdict = raw.get("verdict") if raw.get("verdict") in FVERD else "NV"
    review = raw.get("reviewStatus") if raw.get("reviewStatus") in FREVIEW else "draft"
    return {
        "title": title,
        "source": _s(raw.get("source"), 160),
        "severity": sev,
        "verdict": verdict,
        "affected": _s(raw.get("affected"), 300),
        "evidence": _s(raw.get("evidence"), 3000),
        "notes": _s(raw.get("notes"), 2000),
        "phase": _s(raw.get("phase"), 80),            # P2: engagement phase this came from
        "tool": _s(raw.get("tool"), 160),             # P2: tool that produced it
        "reviewStatus": review,                        # P6: draft/needs-review/approved/returned
        "reviewComment": _s(raw.get("reviewComment"), 2000),
        "reviewedBy": _s(raw.get("reviewedBy"), 80),
        "reviewedAt": _s(raw.get("reviewedAt"), 40),
    }


_SECRET_RE = re.compile(
    r'(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|bearer|authorization|aws_?secret)\b\s*[:=]\s*\S+')


def _strip_secrets(s):
    """Redact obvious credentials from free text — notes must never store secrets."""
    s = _SECRET_RE.sub(lambda m: m.group(1) + ": [redacted]", s)
    s = re.sub(r'AKIA[0-9A-Z]{16}', '[redacted-aws-key]', s)
    s = re.sub(r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----',
               '[redacted-private-key]', s)
    return s


def clean_note(raw):
    if not isinstance(raw, dict):
        raise ValueError("body must be a JSON object")
    body = _s(raw.get("body"), 4000).strip()
    if not body:
        raise ValueError("note body is required")
    body = _strip_secrets(body)
    kind = raw.get("kind") if raw.get("kind") in NOTE_KINDS else "discovery"
    return {
        "phase": _s(raw.get("phase"), 80),
        "tool": _s(raw.get("tool"), 160),
        "kind": kind,
        "body": body,
        "author": _s(raw.get("author"), 80).strip() or "Team member",
    }


# ---- Optional shared-password login (stateless HMAC-signed session cookie) -----

def _sess_make():
    exp = str(int(time.time()) + SESS_TTL)
    sig = hmac.new(_SESS_KEY, exp.encode("utf-8"), hashlib.sha256).hexdigest()
    return exp + "." + sig


def _sess_valid(cookie):
    if not cookie or "." not in cookie:
        return False
    exp, sig = cookie.rsplit(".", 1)
    try:
        if int(exp) < int(time.time()):
            return False
    except ValueError:
        return False
    good = hmac.new(_SESS_KEY, exp.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, good)


def _login_page():
    return (
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>Maroon Threat Ops - Sign in</title><style>"
        "html,body{height:100%;margin:0;background:#0b0b0f;color:#ece6ea;"
        "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif}"
        ".wrap{min-height:100%;display:flex;align-items:center;justify-content:center}"
        ".card{background:#17121a;border:1px solid #2f1f28;border-radius:14px;padding:30px;width:320px;box-shadow:0 10px 40px rgba(0,0,0,.45)}"
        ".brand{font-size:16px;font-weight:700;margin-bottom:2px}.dot{color:#c62845}"
        ".sub{color:#a2949c;font-size:12.5px;margin:6px 0 18px}"
        "label{display:block;font-size:12px;color:#a2949c;margin-bottom:6px}"
        "input{width:100%;box-sizing:border-box;background:#120d12;border:1px solid #432b36;border-radius:9px;color:#ece6ea;padding:10px 12px;font-size:14px;outline:none}"
        "input:focus{border-color:#c62845}"
        "button{width:100%;margin-top:14px;background:#c62845;color:#2a0710;border:none;border-radius:9px;padding:11px;font-size:14px;font-weight:700;cursor:pointer}"
        ".err{color:#ff8a9a;font-size:12.5px;margin-top:10px;min-height:16px}</style></head>"
        "<body><div class=\"wrap\"><form class=\"card\" id=\"f\">"
        "<div class=\"brand\">Maroon Threat Ops <span class=\"dot\">//</span> "
        "<span style=\"color:#a2949c;font-weight:400\">Toolkit</span></div>"
        "<div class=\"sub\">Internal access - enter the team password to continue.</div>"
        "<label>Password</label>"
        "<input id=\"p\" type=\"password\" autofocus autocomplete=\"current-password\">"
        "<button type=\"submit\">Sign in</button><div class=\"err\" id=\"e\"></div></form>"
        "<script>var f=document.getElementById('f');"
        "f.addEventListener('submit',function(ev){ev.preventDefault();"
        "var p=document.getElementById('p').value;var e=document.getElementById('e');e.textContent='';"
        "fetch('api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:p})})"
        ".then(function(r){return r.json().then(function(d){return {ok:r.ok,d:d};});})"
        ".then(function(x){if(x.ok){location.reload();}else{e.textContent=(x.d&&x.d.error)||'Sign-in failed.';}})"
        ".catch(function(){e.textContent='Could not reach the server.';});});</script>"
        "</div></body></html>"
    )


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

    def _read_json(self, cap=100000):
        """Return (obj, None) or (None, error_message)."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > cap:
            return None, "empty body or body too large"
        try:
            return json.loads(self.rfile.read(length).decode("utf-8")), None
        except Exception:
            return None, "invalid JSON"

    # ---- shared-password login ----
    def _get_cookie(self, name):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith(name + "="):
                return part[len(name) + 1:]
        return ""

    def _authed(self):
        if not ACCESS_PASSWORD:
            return True
        return _sess_valid(self._get_cookie("mto_session"))

    def _gate(self):
        """True if the request may proceed; otherwise writes a response and returns False."""
        if self._authed():
            return True
        path = self.path.split("?", 1)[0]
        if self.command == "POST" and path == "/api/login":
            return True
        if self.command == "GET" and path in ("/", "/index.html", "/api/logout"):
            self._send(200, _login_page().encode("utf-8"), "text/html; charset=utf-8")
            return False
        self._json(401, {"error": "authentication required"})
        return False

    def _login(self):
        body, err = self._read_json(4096)
        pw = str(body.get("password", "")) if isinstance(body, dict) else ""
        if ACCESS_PASSWORD and hmac.compare_digest(pw, ACCESS_PASSWORD):
            payload = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Set-Cookie", "mto_session=" + _sess_make()
                             + "; HttpOnly; SameSite=Lax; Path=/; Max-Age=" + str(SESS_TTL))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)
        else:
            self._json(401, {"error": "Incorrect password."})

    def _logout(self):
        page = _login_page().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Set-Cookie", "mto_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
        self.end_headers()
        self.wfile.write(page)

    # ---- engagement workspace endpoints ----
    def _eng_row(self, row, findings_count=None):
        eid, name, client, scope, plan, status, author, created, updated = row
        try:
            scope = json.loads(scope) if scope else {}
        except Exception:
            scope = {}
        try:
            plan = json.loads(plan) if plan else []
        except Exception:
            plan = []
        o = {"id": eid, "name": name or "", "client": client or "",
             "status": derive_stage(status, plan), "scope": scope, "plan": plan,
             "author": author or "", "createdAt": created, "updatedAt": updated}
        if findings_count is not None:
            o["findingsCount"] = findings_count
        return o

    def _eng_list(self):
        con = _db()
        try:
            rows = con.execute(
                "SELECT id,name,client,scope,plan,status,author,created_at,updated_at "
                "FROM engagements ORDER BY created_at DESC"
            ).fetchall()
            counts = dict(con.execute(
                "SELECT engagement_id,COUNT(*) FROM findings GROUP BY engagement_id"
            ).fetchall())
        finally:
            con.close()
        out = [self._eng_row(r, counts.get(r[0], 0)) for r in rows]
        self._json(200, out)

    def _eng_get(self, eid):
        con = _db()
        try:
            row = con.execute(
                "SELECT id,name,client,scope,plan,status,author,created_at,updated_at "
                "FROM engagements WHERE id=?", (eid,)
            ).fetchone()
            frows = con.execute(
                "SELECT id,data,author,created_at FROM findings "
                "WHERE engagement_id=? ORDER BY created_at", (eid,)
            ).fetchall()
            arows = con.execute(
                "SELECT a.id,a.finding_id,a.filename,a.mime,a.size FROM attachments a "
                "JOIN findings f ON a.finding_id=f.id WHERE f.engagement_id=? "
                "ORDER BY a.created_at", (eid,)
            ).fetchall()
            nrows = con.execute(
                "SELECT id,phase,tool,kind,body,author,created_at FROM notes "
                "WHERE engagement_id=? ORDER BY created_at", (eid,)
            ).fetchall()
        finally:
            con.close()
        if not row:
            self._json(404, {"error": "no such engagement"})
            return
        att = {}
        for aid, afid, afn, amime, asize in arows:
            att.setdefault(afid, []).append(
                {"id": aid, "filename": afn or "", "mime": amime or "", "size": asize or 0})
        obj = self._eng_row(row)
        findings = []
        for fid, data_, fauthor, fcreated in frows:
            try:
                f = json.loads(data_)
            except Exception:
                continue
            f["id"] = fid
            f["author"] = fauthor or ""
            f["createdAt"] = fcreated
            f["attachments"] = att.get(fid, [])
            findings.append(f)
        obj["findings"] = findings
        obj["notes"] = [
            {"id": r[0], "phase": r[1] or "", "tool": r[2] or "", "kind": r[3] or "",
             "body": r[4] or "", "author": r[5] or "", "createdAt": r[6]}
            for r in nrows
        ]
        self._json(200, obj)

    def _eng_create(self):
        body, err = self._read_json()
        if err:
            self._json(400, {"error": err})
            return
        try:
            eng = clean_engagement(body)
        except Exception as e:
            self._json(400, {"error": str(e)})
            return
        author = _s((body or {}).get("author"), 80).strip() or "Team member"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with _lock:
            con = _db()
            try:
                if con.execute("SELECT COUNT(*) FROM engagements").fetchone()[0] >= MAX_ENG:
                    self._json(409, {"error": "engagement limit reached"})
                    return
                eid = _next_eng_id(con)
                con.execute(
                    "INSERT INTO engagements (id,name,client,scope,plan,status,author,created_at,updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (eid, eng["name"], eng["client"], json.dumps(eng["scope"]),
                     json.dumps(eng["plan"]), eng["status"], author, now, now),
                )
                con.commit()
            finally:
                con.close()
        self._json(201, {"id": eid})

    def _eng_update(self, eid):
        body, err = self._read_json()
        if err:
            self._json(400, {"error": err})
            return
        try:
            eng = clean_engagement(body)
        except Exception as e:
            self._json(400, {"error": str(e)})
            return
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with _lock:
            con = _db()
            try:
                cur = con.execute(
                    "UPDATE engagements SET name=?,client=?,scope=?,plan=?,status=?,updated_at=? WHERE id=?",
                    (eng["name"], eng["client"], json.dumps(eng["scope"]),
                     json.dumps(eng["plan"]), eng["status"], now, eid),
                )
                con.commit()
            finally:
                con.close()
        if cur.rowcount == 0:
            self._json(404, {"error": "no such engagement"})
            return
        self._json(200, {"ok": True, "id": eid})

    def _eng_delete(self, eid):
        with _lock:
            con = _db()
            try:
                aids = [r[0] for r in con.execute(
                    "SELECT a.id FROM attachments a JOIN findings f ON a.finding_id=f.id "
                    "WHERE f.engagement_id=?", (eid,)).fetchall()]
                con.execute("DELETE FROM attachments WHERE finding_id IN "
                            "(SELECT id FROM findings WHERE engagement_id=?)", (eid,))
                con.execute("DELETE FROM notes WHERE engagement_id=?", (eid,))
                con.execute("DELETE FROM findings WHERE engagement_id=?", (eid,))
                con.execute("DELETE FROM engagements WHERE id=?", (eid,))
                con.commit()
            finally:
                con.close()
        for aid in aids:
            self._rm_attach_file(aid)
        self._send(204)

    def _finding_add(self, eid):
        body, err = self._read_json()
        if err:
            self._json(400, {"error": err})
            return
        try:
            finding = clean_finding(body)
        except Exception as e:
            self._json(400, {"error": str(e)})
            return
        author = _s((body or {}).get("author"), 80).strip() or "Team member"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with _lock:
            con = _db()
            try:
                if not con.execute("SELECT 1 FROM engagements WHERE id=?", (eid,)).fetchone():
                    self._json(404, {"error": "no such engagement"})
                    return
                if con.execute("SELECT COUNT(*) FROM findings").fetchone()[0] >= MAX_FINDINGS:
                    self._json(409, {"error": "findings limit reached"})
                    return
                fid = secrets.token_hex(8)
                con.execute(
                    "INSERT INTO findings (id,engagement_id,data,author,created_at) VALUES (?,?,?,?,?)",
                    (fid, eid, json.dumps(finding), author, now),
                )
                con.commit()
            finally:
                con.close()
        self._json(201, {"id": fid})

    def _finding_update(self, fid):
        body, err = self._read_json()
        if err:
            self._json(400, {"error": err})
            return
        try:
            finding = clean_finding(body)
        except Exception as e:
            self._json(400, {"error": str(e)})
            return
        with _lock:
            con = _db()
            try:
                cur = con.execute(
                    "UPDATE findings SET data=? WHERE id=?", (json.dumps(finding), fid)
                )
                con.commit()
            finally:
                con.close()
        if cur.rowcount == 0:
            self._json(404, {"error": "no such finding"})
            return
        self._json(200, {"ok": True, "id": fid})

    def _finding_delete(self, fid):
        with _lock:
            con = _db()
            try:
                arows = con.execute("SELECT id FROM attachments WHERE finding_id=?", (fid,)).fetchall()
                con.execute("DELETE FROM attachments WHERE finding_id=?", (fid,))
                con.execute("DELETE FROM findings WHERE id=?", (fid,))
                con.commit()
            finally:
                con.close()
        for (aid,) in arows:
            self._rm_attach_file(aid)
        self._send(204)

    # ---- evidence attachments ----
    def _attach_path(self, aid):
        return os.path.join(ATTACH_DIR, aid)

    def _rm_attach_file(self, aid):
        try:
            p = self._attach_path(aid)
            if os.path.isfile(p):
                os.remove(p)
        except Exception:
            pass

    def _attach_add(self, fid):
        body, err = self._read_json(MAX_ATTACH * 2)
        if err:
            self._json(400, {"error": err}); return
        if not isinstance(body, dict):
            self._json(400, {"error": "invalid body"}); return
        mime = _s(body.get("mime"), 80).strip().lower()
        if mime not in ATTACH_MIME:
            self._json(400, {"error": "unsupported file type"}); return
        filename = _s(body.get("filename"), 160).strip() or ("evidence." + ATTACH_MIME[mime])
        filename = re.sub(r"[^A-Za-z0-9 ._()\-]", "_", filename)[:160]
        data_ = body.get("data") or ""
        if data_[:5] == "data:" and "," in data_:
            data_ = data_.split(",", 1)[1]
        try:
            raw = base64.b64decode(data_, validate=False)
        except Exception:
            self._json(400, {"error": "invalid file data"}); return
        if not raw or len(raw) > MAX_ATTACH:
            self._json(400, {"error": "file missing or too large (max 6 MB)"}); return
        author = _s(body.get("author"), 80).strip() or "Team member"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with _lock:
            con = _db()
            try:
                if not con.execute("SELECT 1 FROM findings WHERE id=?", (fid,)).fetchone():
                    self._json(404, {"error": "no such finding"}); return
                aid = secrets.token_hex(8)
                try:
                    os.makedirs(ATTACH_DIR, exist_ok=True)
                    with open(self._attach_path(aid), "wb") as fh:
                        fh.write(raw)
                except Exception:
                    self._json(500, {"error": "could not store file"}); return
                con.execute(
                    "INSERT INTO attachments (id,finding_id,filename,mime,size,author,created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (aid, fid, filename, mime, len(raw), author, now))
                con.commit()
            finally:
                con.close()
        self._json(201, {"id": aid, "filename": filename, "mime": mime, "size": len(raw)})

    def _attach_get(self, aid):
        con = _db()
        try:
            row = con.execute("SELECT mime FROM attachments WHERE id=?", (aid,)).fetchone()
        finally:
            con.close()
        p = self._attach_path(aid)
        if not row or not os.path.isfile(p):
            self._send(404, b"not found", "text/plain"); return
        try:
            with open(p, "rb") as fh:
                blob = fh.read()
        except Exception:
            self._send(404, b"not found", "text/plain"); return
        self._send(200, blob, row[0] or "application/octet-stream")

    def _attach_delete(self, aid):
        with _lock:
            con = _db()
            try:
                con.execute("DELETE FROM attachments WHERE id=?", (aid,))
                con.commit()
            finally:
                con.close()
        self._rm_attach_file(aid)
        self._send(204)

    # ---- learning notes (P4) ----
    def _note_add(self, eid):
        body, err = self._read_json()
        if err:
            self._json(400, {"error": err}); return
        try:
            note = clean_note(body)
        except ValueError as e:
            self._json(400, {"error": str(e)}); return
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        nid = secrets.token_hex(8)
        with _lock:
            con = _db()
            try:
                if not con.execute("SELECT 1 FROM engagements WHERE id=?", (eid,)).fetchone():
                    self._json(404, {"error": "no such engagement"}); return
                if con.execute("SELECT COUNT(*) FROM notes").fetchone()[0] >= MAX_NOTES:
                    self._json(507, {"error": "note store full"}); return
                con.execute(
                    "INSERT INTO notes (id,engagement_id,phase,tool,kind,body,author,created_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (nid, eid, note["phase"], note["tool"], note["kind"], note["body"],
                     note["author"], now))
                con.commit()
            finally:
                con.close()
        note["id"] = nid; note["createdAt"] = now
        self._json(201, note)

    def _note_delete(self, nid):
        with _lock:
            con = _db()
            try:
                con.execute("DELETE FROM notes WHERE id=?", (nid,))
                con.commit()
            finally:
                con.close()
        self._send(204)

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
        if not self._gate():
            return
        path = self.path.split("?", 1)[0]
        if path == "/api/logout":
            self._logout()
            return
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
        if path == "/api/engagements":
            self._eng_list()
            return
        m = re.match(r"^/api/engagements/(ENG-[0-9]{4}-[0-9]+)$", path)
        if m:
            self._eng_get(m.group(1))
            return
        ma = re.match(r"^/api/attachments/([a-f0-9]+)$", path)
        if ma:
            self._attach_get(ma.group(1))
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
        if not self._gate():
            return
        if self.path == "/api/login":
            self._login()
            return
        if self.path == "/api/analyze-zip":
            self._analyze_zip()
            return
        if self.path == "/api/ai-draft":
            self._ai_draft_ep()
            return
        if self.path == "/api/engagements":
            self._eng_create()
            return
        mfa = re.match(r"^/api/engagements/(ENG-[0-9]{4}-[0-9]+)/findings$", self.path)
        if mfa:
            self._finding_add(mfa.group(1))
            return
        maa = re.match(r"^/api/findings/([a-f0-9]+)/attachments$", self.path)
        if maa:
            self._attach_add(maa.group(1))
            return
        mna = re.match(r"^/api/engagements/(ENG-[0-9]{4}-[0-9]+)/notes$", self.path)
        if mna:
            self._note_add(mna.group(1))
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
        if not self._gate():
            return
        me = re.match(r"^/api/engagements/(ENG-[0-9]{4}-[0-9]+)$", self.path)
        if me:
            self._eng_update(me.group(1))
            return
        mf = re.match(r"^/api/findings/([a-f0-9]+)$", self.path)
        if mf:
            self._finding_update(mf.group(1))
            return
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
        if not self._gate():
            return
        me = re.match(r"^/api/engagements/(ENG-[0-9]{4}-[0-9]+)$", self.path)
        if me:
            self._eng_delete(me.group(1))
            return
        mf = re.match(r"^/api/findings/([a-f0-9]+)$", self.path)
        if mf:
            self._finding_delete(mf.group(1))
            return
        ma = re.match(r"^/api/attachments/([a-f0-9]+)$", self.path)
        if ma:
            self._attach_delete(ma.group(1))
            return
        mn = re.match(r"^/api/notes/([a-f0-9]+)$", self.path)
        if mn:
            self._note_delete(mn.group(1))
            return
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
    print("  Login:      " + (
        "shared password SET (sign-in required)"
        if ACCESS_PASSWORD else
        "OPEN — no login (set MTO_ACCESS_PASSWORD to require one)"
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
