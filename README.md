# bug-bounty-toolkit

The organizer companion for bug hunters: **scope tracking, recon
checklist, vulnerability report builder, and per-program notes** —
in one small Python CLI.

This tool does not scan or exploit anything. It keeps your workflow
organized while the recon suite does the probing:

- **recon-subdomains** — subdomain enumeration
- **web-checker** — live host / tech checks
- **port-scanner** — port scanning
- **dir-fuzzer** — directory & file discovery
- **param-finder** — parameter discovery

Pure Python standard library. Data lives in
`~/.bug-bounty-toolkit/data.json` (override with `--data-dir`).

## ⚠️ Responsible disclosure

Only test assets that are **in scope** for a program you participate
in, follow that program's rules (rate limits, safe harbor, no DoS,
no social engineering unless explicitly allowed), and report findings
through the program's official channel. When in doubt, ask the
program first.

## Workflow example

```bash
# 1. Record the program and its scope
python3 toolkit.py program add acme \
  --scope example.com,api.example.com \
  --out-of-scope blog.example.com \
  --platform hackerone

python3 toolkit.py program list
python3 toolkit.py program show acme

# 2. Get your recon/testing checklist (print or save as markdown)
python3 toolkit.py checklist acme
python3 toolkit.py checklist acme --md     # -> checklist-acme.md

# 3. Take notes as you hunt
python3 toolkit.py note add acme "api.example.com runs nginx, /api/v1 looks juicy"
python3 toolkit.py note list acme

# 4. Found something? Generate a professional report draft
python3 toolkit.py report new --program acme \
  --title "IDOR in invoice download" --severity high --type IDOR
# -> reports/acme-idor-in-invoice-download.md (fill in the TODOs)

python3 toolkit.py report list
```

## Commands

| Command | What it does |
| --- | --- |
| `program add <name> --scope a,b --out-of-scope c --platform hackerone` | Record a program + scope |
| `program list` / `program show <name>` | List / inspect programs |
| `checklist <program> [--md]` | Recon & testing checklist with checkboxes |
| `report new --program P --title T --severity S --type TYPE [--asset A]` | Markdown report draft in `./reports/` |
| `report list` | List generated reports |
| `note add <program> "text"` / `note list <program>` | Timestamped notes per program |

Severities: `critical`, `high`, `medium`, `low`, `info`.
The checklist covers scope/rules, recon, content discovery, auth,
IDOR/access control, injection, business logic, and reporting —
with the companion recon tools noted where they fit.

## Honest limits

- Workflow tooling only: no scanning, no exploitation, no automation
  against targets. The checklist is a memory aid, not a guarantee of
  coverage.
- Scope is whatever you type in — the tool cannot verify a program's
  real rules. Always re-read the official program page.
- Report drafts are templates with TODOs; impact and reproduction
  steps still need your own careful write-up.

## Tests

```bash
python3 -m unittest -v
```

## 🇮🇩 Bahasa Indonesia

Toolkit pengorganisasi buat bug hunter: catat program & scope,
checklist recon/testing, pembuat draft laporan kerentanan, dan
catatan per program. Tools ini tidak melakukan scanning/eksploitasi —
itu tugas repo pendampingnya (recon-subdomains, web-checker,
port-scanner, dir-fuzzer, param-finder). **Hanya uji aset yang
masuk scope** dan ikuti aturan programnya; laporkan temuan lewat
jalur resmi program.

## Requirements

Python 3.10+, standard library only.

## License

MIT — see [LICENSE](LICENSE).
