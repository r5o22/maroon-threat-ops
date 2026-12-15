# Maroon Threat Ops // Toolkit — Roadmap

**Current version:** `v0.9.0`
**Status:** Active, internal use only (self-hosted on team infrastructure)
**Last updated:** 2026-12-14

> **Scope note (per the latest direction):** the near-term objective is to make this genuinely useful
> during real manual VAPT engagements for junior testers. Priorities: improve the existing 46 tools
> and their documentation, and build **Output Analysis** (Nmap, Nuclei, FFUF, Gobuster, Katana) —
> *not* adding more tools for their own sake. **Blue Team / SOC features are deferred** to a separate
> future expansion and are intentionally not being built now. Human validation remains the final call
> on every finding.

This document is the single source of truth for where the toolkit is going. It folds in the
Red Team + Blue Team/SOC expansion and the shared references knowledge base agreed for the
project. Blue Team features are **planned for later phases** — the architecture is being shaped
now so they drop in without a rebuild.

---

## 1. Product vision

A **pentesting knowledge base and junior-analyst assistant** for the team:

- A documented, consistent reference for every tool the team uses (install → usage → what to
  check → finding classification → manual validation → example → references).
- A place teammates can **add new tools** that render automatically in the same format.
- Over time, an assistant that helps a junior analyst go from raw tool output to a
  **validated, well-classified finding** — without inventing capabilities or skipping validation.

**Non-goal (by design):** this is not an attack platform. See §6 Security principles.

---

## 2. Guiding principles

1. **Enhance, never rebuild.** Preserve working features. Changes are incremental.
2. **Accuracy over volume.** Prefer official documentation and source repositories. Never invent
   commands, parameters, or capabilities. Distinguish verified facts from community examples.
3. **Discovery ≠ exploitation.** Every example finding is hypothetical until manually validated.
4. **Knowledge first.** Prioritize documentation, analysis, and manual-testing assistance over any
   form of automated scanning or exploitation.
5. **Self-contained & self-hosted.** Zero third-party runtime dependencies (Python stdlib + SQLite),
   deployable with Docker on the team's own machine.

---

## 3. Architecture

### 3.1 Current (v0.2.0)

```
Browser (single-file SPA, vanilla HTML/CSS/JS)
   │  fetch()
   ▼
app.py  — Python stdlib ThreadingHTTPServer
   │
   ▼
SQLite (toolkit.db)  — team-added tools only
```

- **Built-in 46 tools** are embedded in `index.html` (the `TOOLS`, `REFS`, `FLOWS` maps).
- **Team-added tools** live in SQLite and are served from `GET /api/tools`.
- **Admin-token-as-reviewer:** deletes require `X-Admin-Token`; adds are open to the team.
- Rendering is fully **data-driven** — any new tool renders in the 8-section format automatically.

### 3.2 Planned — Phase 2: JSON files served by the backend (approved)

> **Impact note (read before implementing).** This is the one "major architectural change" on the
> roadmap. What changes and why it is low-risk:
>
> - **What moves:** the built-in tool data (currently inline in `index.html`) moves into
>   versioned JSON files under `data/` (e.g. `data/tools.redteam.json`,
>   `data/kb/*.json`), served by `app.py`. Team-added tools stay in SQLite.
> - **What the user sees:** nothing — same UI, same format, same URLs. The frontend fetches
>   built-ins the same way it already fetches team tools.
> - **Why do it:** editable, diff-able, reviewable content; enables the KB and Blue Team data sets
>   without growing a single HTML file; lets content be updated without touching application code.
> - **Risk / mitigation:** the renderer and API are unchanged; migration is a one-time export of the
>   existing inline maps to JSON, verified by a byte-for-byte render comparison before cutover. The
>   inline data is kept as a fallback until the JSON path is confirmed in deployment.
>
> This phase will be delivered on its own, after the documentation-link quick win, with its own ZIP.

### 3.3 Content domains (shared KB woven through all of them)

```
┌─────────────────────────────────────────────────────────────┐
│  RED TEAM                 BLUE TEAM / SOC         SHARED KB   │
│  (live, expanding)        (planned, later)        (cross-cut) │
│                                                               │
│  • OSINT & intel          • Alert triage          • CWE        │
│  • Recon & enumeration    • Log analysis          • CVE        │
│  • Attack-surface mgmt    • Threat hunting        • OWASP Top10 │
│  • VAPT tooling           • SIEM queries          • MITRE ATT&CK│
│  • Manual testing         • Incident response                  │
│  • Vuln validation        • Detection engineering              │
│  • Reporting              • IOC investigation                  │
│                           • SOC playbooks                      │
└─────────────────────────────────────────────────────────────┘
```

- **Category tags** already support arbitrary categories (`osint`, `easm`, `recon`, …). Blue Team
  content will be added as its own categories/sections (e.g. `soc`, `hunt`, `dfir`) so Red and Blue
  content coexist without a rebuild.
- **Shared KB** (CWE/CVE today; OWASP + MITRE ATT&CK next) is referenced *per tool* and will also
  become browsable in its own right.

---

## 4. Phased delivery

Each phase ends with: tests run, app verified, Docker verified, GitHub updated, and a **complete,
versioned, independently-deployable ZIP** delivered separately (see §7).

| Phase | Focus | State |
|------|-------|-------|
| **1** | Repo assessment + prioritized plan; this roadmap; **official documentation links for all 46 tools**; per-tool docs field for team-added tools | **Done → v0.2.0** |
| **2** | JSON-files-served-by-backend migration (see §3.2 impact note); deeper per-tool fields (why use it, technical how-it-works, advanced commands, parameter explanations, expected output, how to interpret, common mistakes, limitations, next steps) + OWASP + MITRE ATT&CK references | Planned |
| **3** | **Output Analyzer** — paste tool output (Nmap, Nuclei, FFUF, Gobuster, Katana), get a structured, classified reading with flagged leads + validation/FP/evidence guidance. *Parse only — no execution; all client-side.* | **Done → v0.3.0** |
| **3.5** | **Output Analyzer triage** (per-row heuristic FP-likelihood + manual TP/FP/NV marking + CSV/Markdown export) **and the Engagement Scoper** (ROE → scoped, phase-ordered toolset; recommend/plan only) | **Done → v0.4.0** |
| **4** | Deepen the existing 46 tools' docs: why use it, parameter-by-parameter explanations, expected output, how to interpret, common mistakes, limitations, evidence tips, professional write-up guidance + OWASP + MITRE ATT&CK references | Next |
| **5** | Methodology workflows (recon → enum → validation → reporting), Vulnerability KB, finding templates + lightweight approval workflow | Planned |
| **6** | Dashboard, multi-page navigation, upgraded search, in-app tool comparison | Planned |
| **7** | *(Deferred — separate future expansion)* Blue Team / SOC module | Deferred |

> Phase 2 (JSON-files-served-by-backend) is **deprioritized** behind the practical, user-facing work
> above — it's infrastructure, not capability. It will be revisited only if/when the inline data
> becomes hard to maintain. Preserving the working app takes precedence.

Phases are **independent and incremental**. Nothing ships "all at once."

---

## 5. Data model (per tool)

Rendered in a fixed 8-section format, plus references:

1. What it does
2. How it works (animated attack-pattern diagram)
3. Where to get it
4. Install
5. Usage
6. What to check in results
7. Is it a finding? (TP / FP / Needs-Validation / Informational)
8. Manual validation
9. Example finding *(hypothetical)*
10. **References** — Official docs • further reading • CWE • CVE *(OWASP + ATT&CK in Phase 2)*

---

## 6. Security principles (binding)

These constraints govern every future phase:

- **No feature may automatically attack public targets.**
- Any future execution or scanning capability must have: explicit user authorization; scope
  restrictions; target validation; safe execution limits; audit logging; and a clear confirmation
  step before any potentially intrusive operation.
- For now, **prioritize knowledge management, documentation, analysis, and manual-testing
  assistance over automated exploitation.**
- Never invent commands, parameters, or tool capabilities. Prefer official documentation and GitHub
  repositories. Verify installation instructions. Clearly flag outdated/deprecated tools. Include
  source links for technical claims. Keep verified information distinct from community examples.
- **Do not present theoretical examples as confirmed real-world findings.** All example findings are
  hypothetical; discovery is not exploitation.
- **Secrets never ship.** No credentials, API keys, or admin tokens in the repo or in any ZIP.
  `MTO_ADMIN_TOKEN` is supplied at runtime via environment only.

---

## 7. Release & delivery process

- **Versioning:** semantic-ish `vMAJOR.MINOR.PATCH`. A phase bumps MINOR; fixes bump PATCH.
- **After each phase:**
  1. Run tests; verify the app runs; verify Docker deployment.
  2. Update the GitHub repository (`r5o22/maroon-threat-ops`).
  3. Produce a **complete** ZIP of the whole project (not just changed files), independently
     deployable, named e.g. `maroon-threat-ops-v0.2.0.zip`.
  4. Exclude `.git`, virtual environments, caches, `data/`, `*.db`, and any secrets.
  5. Deliver the ZIP separately from the GitHub update.

---

## 8. Changelog

### v0.9.0 — 2026-12-15 — Added tools match the full 46-tool format (diagram + CWE)
- The AI draft now also generates the **"How it works" flow diagram** and relevant **CWE** references, so
  an auto-added tool renders in the *same* 8-section format as the built-in 46 (what → how-it-works diagram
  → where/install/usage → what-to-check → finding classification → validation → example → references).
- The drafted flow is a short `stage > stage > stage` pipeline grounded in what the tool does; parentheses
  are stripped and parallel items use commas, so the diagram renders cleanly. CVEs are still left blank
  (never invented) for a human to add. Everything stays in the review panel under the "AI-drafted — verify"
  banner. Without an AI key, the flow field is left for the person to fill, as before.
- Verified: `ai_draft` returns a sanitized `flow` + `cwe`; a flow string renders a "How it works" SVG on a
  team-added card; JS + app.py compile; zero page errors.

### v0.8.2 — 2026-12-15 — Delete feedback is now an unmissable popup
- The "token rejected" / error feedback moved from a small header status line to a **dialog** (`alert`),
  so it can't be missed. The rejected-token message spells out the fix: the token must match the server's
  `MTO_ADMIN_TOKEN`, which must be set (not blank) in `docker-compose.yml`, followed by `docker compose up --build`.

### v0.8.1 — 2026-12-15 — Removals ask for the token at delete time (no Admin mode)
- **Removed the persistent "Admin mode" toggle.** It was confusing and the common failure was a stored
  token that didn't match the server's `MTO_ADMIN_TOKEN`, so deletes were silently rejected.
- **Delete now prompts for the admin token on click.** The remove button shows on team-added tools (and
  "revert" on edited built-ins); clicking it asks for the server admin token and sends it with that one
  request. A rejected token (or a server with no `MTO_ADMIN_TOKEN` set) now returns a clear message:
  *"Token rejected — or removals aren't enabled on the server (set MTO_ADMIN_TOKEN and restart)."*
- Verified: the Admin button is gone; a wrong token is rejected and the tool stays; the correct token
  removes it; zero page errors.

### v0.8.0 — 2026-12-15 — Edit mode for every tool
- **Every tool now has an "edit" button** — team-added tools *and* the built-in 46.
- **Team-added tools** edit in place via a new `PUT /api/tools/<id>` (open, like adding); the record is
  updated, not duplicated.
- **Built-in tools** are edited through a saved **overlay**: the first edit creates a record flagged
  `overrideOf: <built-in id>`; later edits update that same record. At render time overlays are merged
  onto the built-ins (keeping their id/anchor and category) and shown with an **"Edited"** badge. The
  original 46 stay in the code untouched, so an **admin can "revert"** simply by removing the overlay
  (the delete button reads "revert" on edited built-ins and stays admin-gated).
- The Add-tool dialog doubles as the editor: clicking edit opens it pre-filled (title "Edit <tool>"),
  jumps straight to the editable panel, and "Save changes" writes back. AI-drafted state is preserved.
- Verified: JS + `app.py` compile; editing a built-in creates one overlay and re-editing updates it
  (no duplicate); the "Edited" badge and new content render; `PUT` returns 200/404 correctly; and
  revert/delete remains 403 without the admin token, 204 with it. Zero page errors.

### v0.7.0 — 2026-12-15 — Short Add-tool form + AI-drafted security sections (reviewed before save)
- **Add-tool is now a short 4-field form:** Category, Repo/URL, Upload ZIP, What it does. "Analyze &
  auto-fill" pulls the factual fields from the repo and drafts the rest, then reveals an editable review
  panel; the full detailed fields only appear there (or via "fill in manually").
- **AI-drafted security sections (hybrid, opt-in, reviewed):** facts (install/usage/language) still come
  deterministically from the ZIP README; the security-judgment sections (tagline, what to check, finding
  classification, manual validation, example finding) are drafted by an LLM **grounded in the README**.
  - New backend endpoints: `GET /api/ai-status` and `POST /api/ai-draft`. The draft call runs from
    `app.py` via stdlib `urllib` (no new dependency); the API key lives only as a server env var
    (`MTO_AI_KEY`), never in the browser. Provider-agnostic: `MTO_AI_PROVIDER` = `anthropic` (default) or
    `openai`; `MTO_AI_MODEL` overrides the model. `/api/analyze-zip` now also returns the README text.
  - **Review gate + honest labelling:** the AI output is never auto-saved. It lands in the review panel
    behind an **"⚠ AI-drafted — not verified"** banner; the person edits and saves; and the stored tool
    gets an **"AI-drafted · verify"** badge so it's visually distinct from the hand-curated 46. The prompt
    forbids inventing commands/capabilities and frames all findings as hypothetical.
  - **Graceful fallback:** no `MTO_AI_KEY` → facts fill and the security sections are left for a human,
    with a clear "AI drafting isn't set up" note. Upstream/API errors are reported, not swallowed.
- Verified: JS + `app.py` compile; AI-draft JSON parsing/sanitization (bad class→NV, bad severity→M);
  `ai-status`/`ai-draft`/`analyze-zip` endpoints (no-key fallback, and a live call path confirmed by a
  real 401 from the provider with a bad key); and a headless run of the short form → auto-fill → review
  reveal with facts populated — zero page errors.

### v0.6.1 — 2026-12-15 — Quick-add: clear errors when the backend is missing
- The GitHub-ZIP quick-add now fails **loudly and specifically** instead of quietly: if the page is
  opened as a `file://` it says to use the server; if the server returns 404 for `/api/analyze-zip`
  (an older `app.py` that predates the endpoint, or Docker restarted instead of rebuilt) it says to
  update `app.py` and `docker compose up --build`; and a non-JSON response is reported plainly.
  (The extractor itself was already correct — verified against the real DedDNS README structure.)

### v0.6.0 — 2026-12-15 — Analyzer for all tools, GitHub-ZIP quick-add, logo, left nav
- **Output Analyzer now covers every tool, present and future.** The tool picker is populated from the
  whole library (built-in + team-added) and refreshes automatically when tools are added. Nmap / Nuclei /
  FFUF / Gobuster / Katana keep their dedicated structured parsers; **every other tool gets a generic
  indicator analysis** — it scans output for secrets/credentials, severity & CVE keywords, URLs and
  parameters, open ports, and hosts/IPs/emails, then runs the same flag / heuristic-verdict / TP-FP-NV /
  export flow. Auto-detect falls back to the generic analyzer instead of erroring.
- **Quick-add a tool from a GitHub repo ZIP.** The Add-tool dialog has a "Quick-start from a GitHub repo"
  block: paste the repo URL (optional) and upload the repo ZIP; a new backend endpoint
  `POST /api/analyze-zip` reads it with Python's standard-library `zipfile` (5 MB cap, valid-ZIP checked,
  entry-count bounded) and returns factual pre-fill fields — name, description, install (detected from
  requirements.txt / package.json / go.mod / Cargo.toml / "pure standard library" etc.), usage (first
  README code block), and language. The security fields (what to check, TP/FP classification, manual
  validation) are left for a human — **the app never fabricates them**, nothing is executed, and no
  credentials are captured.
- **Logo.** A maroon shield-and-crosshair SVG mark in the header, plus a matching favicon.
- **Left-side category navigation.** On the Toolkit page the category filters moved from top chips to a
  collapsible left sidebar (All / OSINT & Intel / Attack Surface / Recon & Enum / Team-added), larger and
  colour-coded; the sidebar hides in Scoper/Analyzer and collapses to horizontal chips on narrow screens.
- Verified: JS syntax; generic analyzer on sample output; `/api/analyze-zip` on a synthetic DedDNS repo
  (name/desc/install/usage/language correct) plus oversize and non-ZIP guards; headless render of the
  Toolkit (logo + sidebar), the 47-entry analyzer picker, the generic-analysis path, and the quick-add
  prefill — all with zero page errors.

### v0.5.1 — 2026-12-15 — Scoper intake: real form formats + file upload
- **Tab-separated spreadsheet rows now parse.** The VAPT Request Form exported from the sheet is a
  headerless, tab-separated values row with a leading timestamp — the previous parser couldn't map it.
  Added a positional parser keyed to the form's exact column order (timestamp auto-detected and dropped).
- **The generated authorization PDF now parses.** Added the PDF's field labels (`Client Name`,
  `Target Application`, `Target URL`, `IP Address/Range`, `Allowed Attack Vectors`, `Contains PII`,
  `Target Environment`, `Hosted on | Hosted By`, `Security Application Deployed`, backup dates, …) and
  handling for two fields joined on one line with `|`.
- **File upload (5 MB max).** Upload the ROE as **PDF / CSV / TSV / TXT / Markdown**; the fields are
  extracted the same way. PDF text is read **locally in the browser** via a vendored, offline copy of
  Mozilla's pdf.js (`vendor/pdfjs/`, served by `app.py`; no network, no CDN). Oversized or unreadable
  files are reported, not silently dropped.
- **Credential safety:** the parser never keeps or displays Username/Password from the form or PDF — it
  records only that test credentials were *provided*. The Acknowledgement/authorization/signature block
  is ignored.
- One new vendored dependency: `pdfjs-dist` (legacy UMD build) for client-side PDF text extraction —
  single-purpose, no framework, works fully offline. The Dockerfile copies `vendor/` into the image.
- Verified: extraction on the real tab-separated paste and on the actual DOH–FHIR PDF (end-to-end via the
  server, pdf.js loaded from the vendored copy, zero page errors); no password captured; `app.py` serves
  `/vendor/*` with a path-traversal guard.

### v0.5.0 — 2026-12-14 — Engagement-intelligence upgrade, Phase 1 (Scoper)
This is the first phase of the larger "Engagement Intelligence & Output Analyzer Integration" upgrade.
Phase 1 reworks the Engagement Scoper around the real VAPT Request Form; the Engagement Workspace,
backend persistence, and Analyzer↔Workspace integration are the next phases.
- **Structured VAPT Request Form / ROE intake:** paste the form (Markdown table / spreadsheet row /
  `Field: value`), and the Scoper extracts the real column fields — Client Name, Website Name/URL/IP,
  Description, PII, Environment, Visibility, Complexity, Hosted on, Security app, Coded/Hosted/Maintained by,
  Type of Testing, Allowed activities, Shunning, backup dates, Test Credentials/Status. Handles hyperlinks,
  N/A, TBD, blanks, and multiline values. Extracted values are shown for **review and correction**; the
  original paste is preserved and credentials/passwords are never shown or stored in the plan.
- **Scope-authorization analysis:** classifies each element as Authorized / Not authorized / Explicitly
  prohibited / Needs clarification / N-A. Enforces the key rules: a listed domain does **not** authorize its
  subdomains (needs clarification), a listed IP does **not** authorize its subnet (not authorized), cloud
  hosting does **not** authorize the provider's infrastructure (not authorized), un-ticked activities are
  not authorized, and **missing information is never read as permission**.
- **Shunning special case:** if enabled, a prominent operational-restriction notice (stop if blocked, notify
  the lead, do not bypass with another IP, get approval to resume).
- **Generated testing plan** answering the five questions: engagement overview; what to test; a **smallest
  practical toolset** (one primary tool per phase, with alternatives) in testing-sequence order, each with
  why / objective / authorization note / Toolkit deep-link and a per-tool status
  (Not Started / In Progress / Completed / Skipped / Blocked — skipped/blocked never silently "completed");
  aggressive tools held for explicit authorization with reasons; and which result types need manual validation.
- Recommends and plans only — no execution. Existing Toolkit, Output Analyzer, database, and Docker unchanged.
- Verified: JS syntax; extraction on synthetic VAPT rows (table + key:value, hyperlinks, N/A); full plan
  render with zero page errors; concise set = one primary per phase; server serves the page and `/api/tools`.

**Assumptions logged:** started with Phase 1 (Scoper, frontend, non-breaking) and kept current styling
(maroon rebrand deferred to a later pass). The real DOH–FHIR example values were not retained across the
earlier session boundary, so extraction was tuned to the supplied column names and validated on synthetic rows.

### v0.4.0 — 2026-12-14
- **Output Analyzer — TP/FP triage:**
  - Each parsed row gets a **heuristic hint** — *Prioritise / Validate / Likely noise* — derived from
    known patterns (Nuclei info/version/tech-detect = noise; FFUF/Gobuster soft-404 size clusters and
    3xx = noise, unique 2xx = prioritise; Nmap risky open ports = prioritise; Katana sensitive files =
    prioritise). It is explicitly a hint, **not** a verdict.
  - Each row has **manual TP / FP / NV buttons** — the tester's own classification — with live counts.
  - **Export** the triaged table to **CSV** (download) or **Markdown** (clipboard).
- **Engagement Scoper (new mode):**
  - Paste the **Rules of Engagement** → auto-detects permitted intensity (passive / active / aggressive),
    in-scope target types, and candidate in-scope domains/IPs, and applies them to the controls; **and/or**
    set the options directly. The tester confirms before building.
  - Produces a **scoped, phase-ordered toolset** (OSINT → subdomain enum → DNS → port scan → HTTP probe →
    screenshots → crawl → content discovery → cloud), each tool tagged passive/active/aggressive and
    clickable through to its full card.
  - Tools that exceed the permitted activity are **held back with a reason** (e.g. brute-force/fuzzing
    excluded under "active scanning"), keeping juniors inside scope.
  - **Recommends and plans only — it never runs any tool.**
- All 46 tools tagged with engagement metadata (intrusiveness / target type / phase); no new tools added.
- Existing Toolkit UI, branding, database, and Docker deployment unchanged.
- Verified: JS syntax; scoper filter + ROE detection + triage verdicts against samples; headless render
  of all three modes with zero page errors; server serves the page and `/api/tools`.

### v0.3.0 — 2026-12-14
- Added the **Output Analyzer** (new header toggle: *Toolkit | Output Analyzer*). Paste raw output
  from **Nmap, Nuclei, FFUF, Gobuster, or Katana** (auto-detected, or pick the tool) and get:
  - a parsed table with each row tagged by interest level;
  - a **"Flagged for a closer look"** list — for each lead: *why it matters*, *how to validate it*,
    a *false-positive check*, and *what evidence to collect*;
  - built-in sample output per tool for instant trial.
- All parsing is **client-side** — pasted scan output never leaves the browser (no server, no storage).
- Human validation is reinforced as final throughout (banners top and bottom; nothing is labelled a
  confirmed vulnerability).
- No new directory tools added; existing UI, branding, database, and Docker deployment unchanged.
- Verified: JS syntax; all five parsers + auto-detect against realistic samples; server still serves
  the page and `/api/tools`; headless render of both Toolkit and Analyzer views.

### v0.2.0 — 2026-12-14
- Added **official documentation links** to all 46 built-in tools (ProjectDiscovery docs, Nmap book,
  ExifTool, Maltego, Censys, Shodan, RustScan wiki, feroxbuster docs, OWASP Amass user guide, and
  verified project repositories/wikis for the rest).
- Team-added tools can now carry an **Official documentation** link (new form field, sanitized on
  the client and validated server-side).
- Added `docs/ROADMAP.md` with the Red Team + Blue Team/SOC + shared-KB architecture and phased plan.
- Verified: JS syntax, `app.py` compile, and a full API round-trip (add → read-back of
  tag/doc/CWE/flow → token-gated delete).

### v0.1.0 — baseline
- 46 built-in tools across OSINT & Intel, Attack Surface, and Recon & Enumeration.
- Animated "How it works" attack-pattern diagrams per tool.
- Color-coded top category tabs; sidebar removed.
- Per-tool CWE/CVE references.
- "Add tool" workflow (team submissions via SQLite), admin-token-gated deletes.
- Self-hosted: Python stdlib server + SQLite + Docker/compose. Private history — no chat/comment UI.
