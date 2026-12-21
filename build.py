#!/usr/bin/env python3
"""Rebuild index.html from the two source files in src/.
   index.html = src/threat-hunt-toolkit.html (head, up to the DB marker) + src/_tail.js
   Run from the repo root:  python3 build.py
"""
import os
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src", "threat-hunt-toolkit.html")
TAIL = os.path.join(HERE, "src", "_tail.js")

src = open(SRC, encoding="utf-8").read()
# add the optional "Your name" field after the tool-name field
anchor = '<div class="frow"><label><b>*</b> Tool name</label><input id="f_name" type="text" placeholder="e.g. nuclei"></div>'
assert src.count(anchor) == 1, "name-field anchor count=%d" % src.count(anchor)
src = src.replace(anchor, anchor + '\n    <div class="frow"><label>Your name (optional)</label><input id="f_author" type="text" placeholder="e.g. Alex"></div>')
# swap the claude.ai DB layer for the self-hosted API layer (_tail.js)
marker = "/* ---------- shared database: team-added tools ---------- */"
assert marker in src, "db marker not found"
out = src.split(marker)[0] + open(TAIL, encoding="utf-8").read()
open(os.path.join(HERE, "index.html"), "w", encoding="utf-8").write(out)
print("index.html rebuilt: %d bytes" % len(out))
