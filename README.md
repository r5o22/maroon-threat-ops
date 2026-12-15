# Maroon Threat Ops // Toolkit

**Version `v0.9.0`** · See [`docs/ROADMAP.md`](docs/ROADMAP.md) for the plan. Three modes, switched from the header:

- **Toolkit** — the 46-tool reference (what/why, install, usage, finding classification, validation, references).
- **Engagement Scoper** — paste the client's **VAPT Request Form / ROE**, or **upload it as a file**
  (PDF / CSV / TSV / TXT / Markdown, 5 MB max — PDFs are read locally via a vendored, offline pdf.js).
  It extracts the scope fields (tab-separated spreadsheet rows, Markdown tables, the generated
  authorization PDF, and `Field: value` lines all parse), lets you review and correct them,
  then produces a **scope-authorization analysis** (authorized / not-authorized / prohibited / needs-clarification /
  N-A), a **shunning** operational-restriction notice, and a **scoped, phase-ordered testing plan** — one primary
  tool per phase (with swappable alternatives), each with *why / objective / order / authorization note / Toolkit
  link* and a per-tool status (Not Started / In Progress / Completed / Skipped / Blocked). It recommends and plans
  only — it never runs anything, never expands an authorized target, and never treats missing info as permission.
- **Output Analyzer** — paste raw tool output for **any** tool in the library (the picker lists all of them
  and updates as the team adds more). Nmap / Nuclei / FFUF / Gobuster / Katana get dedicated structured
  parsers; every other tool gets a **generic indicator analysis** (secrets, severities, URLs, ports, hosts).
  Either way you get items flagged for a closer look (why it matters, how to validate, false-positive checks,
  evidence to collect), a **heuristic FP-likelihood hint** per row (Prioritise / Validate / Likely noise),
  and **manual TP / FP / NV marking** you can export to CSV or Markdown. Parsing is entirely in-browser.

**Adding a tool is now a short 4-field form** — Category, Repo/URL, Upload ZIP, What it does. Click
**Analyze & auto-fill** and the rest is filled for you to review before saving:
- **Factual fields** (name, install, usage, language) come from the repo README via Python's stdlib
  `zipfile` — nothing is executed, and credentials are never captured.
- **Security sections** (what to check, finding classification, manual validation, example finding) are
  **AI-drafted** when an API key is configured, grounded in the README. They land in an editable review
  panel with an **"AI-drafted — verify"** banner, and the saved tool carries an **"AI-drafted · verify"**
  badge so nobody mistakes it for the hand-curated 46. **You review and edit before saving.** With no AI
  key, the security sections are simply left blank for you to complete.

### Optional: enable AI drafting
Set an API key as a server environment variable (the key never touches the browser — the call runs from
`app.py`):
- `MTO_AI_KEY` — your API key (blank = AI off, factual-only).
- `MTO_AI_PROVIDER` — `anthropic` (default) or `openai`.
- `MTO_AI_MODEL` — optional model override.

In Docker, set `MTO_AI_KEY` in `docker-compose.yml` and `docker compose up --build`.

Human validation is always the final call — the app never labels anything a confirmed vulnerability.

A self-hosted, **internal-use** reference of OSINT / reconnaissance / penetration-testing
tools for an authorized security team. Browse 46 built-in tools (what they do, install,
usage, what to check, how to classify a finding, manual validation, a sample finding),
search and filter them, copy commands, and let teammates **add their own tools** through a
built-in form — all stored on your own server.

> For authorized security work only. All built-in sample findings are hypothetical
> illustrations, not real vulnerabilities.

## Requirements

- **Python 3.8+** (standard library only — no `pip install`, no internet required)

## Run it

```bash
cd maroon-threat-ops
python3 app.py
```

Open <http://127.0.0.1:9400>.

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `MTO_HOST` | `127.0.0.1` | Bind address. `127.0.0.1` = this machine only. `0.0.0.0` = reachable on your network. |
| `MTO_PORT` | `9400` | Port to listen on. |
| `MTO_ADMIN_TOKEN` | *(unset)* | Token required to remove/moderate tools. If unset, deletes are disabled. |
| `MTO_DB` | `./toolkit.db` | SQLite file for team-added tools. |

Share on your LAN/VPN with moderation enabled:

```bash
MTO_HOST=0.0.0.0 MTO_PORT=9400 MTO_ADMIN_TOKEN='choose-a-long-random-string' python3 app.py
```

## Using it

- **Add a tool** — click **+ Add tool**, fill the form, save. It appears for everyone
  immediately, in the same card format, tagged *Team-added*.
- **Remove a tool (moderation)** — click **Admin**, paste your `MTO_ADMIN_TOKEN`, then use
  the **remove** button that appears on team-added cards. Without the token, nobody can delete.
- **Search / filter** — the search box and category chips (including *Team-added*) filter live.
- **Copy** — every command block has a copy button.

## Making it team-accessible (internal only)

This app has **no built-in login** — it assumes a trusted internal network. To expose it to
your team safely, do one of:

- Run it on an internal server reachable over your **VPN** or a **trusted VLAN**, or
- Put it **behind a reverse proxy** (nginx / Caddy / Traefik) that adds authentication
  (SSO / oauth2-proxy / basic auth) and TLS, then point your own domain
  (e.g. `toolkit.yourteam.internal`) at it.

Example nginx front:

```nginx
server {
  server_name toolkit.yourteam.internal;
  location / {
    proxy_pass http://127.0.0.1:9400;
    proxy_set_header Host $host;
    # add auth_basic or auth_request here for team-only access
  }
}
```

**Do not** expose it directly to the public internet without authentication in front of it.

## Run it as a service (optional, systemd)

```ini
# /etc/systemd/system/maroon-toolkit.service
[Unit]
Description=Maroon Threat Ops Toolkit
After=network.target

[Service]
WorkingDirectory=/opt/maroon-threat-ops
Environment=MTO_HOST=0.0.0.0
Environment=MTO_ADMIN_TOKEN=change-me-to-a-long-random-string
ExecStart=/usr/bin/python3 /opt/maroon-threat-ops/app.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo cp -r maroon-threat-ops /opt/
sudo systemctl enable --now maroon-toolkit
```

## Files

- `app.py` — the server (stdlib HTTP + SQLite JSON API).
- `index.html` — the single-page UI (46 built-in tools + the Add-tool form).
- `toolkit.db` — created on first run; holds team-added tools. **Back this up.**
- `README.md`, `LICENSE`.

## Data & privacy

Team-added tools live only in `toolkit.db` on your server; nothing is sent anywhere else.
Don't store secrets (API keys, passwords) in tool entries — entries are visible to everyone
who can reach the page.

## License

MIT — see `LICENSE`. Use, modify and share within your team freely.
