#!/usr/bin/env python3
"""bug-bounty-toolkit — the organizer companion for bug hunters.

Scope tracking, recon/testing checklists, vulnerability report
builder, and per-program notes. Pure workflow tooling: this tool
does not scan or exploit anything. Pair it with the recon suite
(recon-subdomains, web-checker, port-scanner, dir-fuzzer,
param-finder) and only ever test assets that are in scope.

Data lives in ~/.bug-bounty-toolkit/data.json (override with
--data-dir or the BBT_DATA_DIR environment variable).

Examples:
    python3 toolkit.py program add acme --scope example.com,api.example.com \\
        --out-of-scope blog.example.com --platform hackerone
    python3 toolkit.py program list
    python3 toolkit.py checklist acme --md
    python3 toolkit.py report new --program acme \\
        --title "IDOR in invoice download" --severity high --type IDOR
    python3 toolkit.py note add acme "api.example.com runs nginx 1.24"
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "info")

DEFAULT_DATA_DIR = Path.home() / ".bug-bounty-toolkit"

CHECKLIST_SECTIONS: list[tuple[str, list[str]]] = [
    ("Scope & Rules", [
        "Re-read program policy, scope, and out-of-scope list",
        "Confirm testing is allowed on these assets (no prod DoS, no social engineering)",
        "Note rate limits, required headers, and safe-harbor terms",
    ]),
    ("Recon", [
        "Subdomain enumeration (recon-subdomains)",
        "Resolve live hosts and check HTTP status/tech (web-checker)",
        "Port scan in-scope hosts (port-scanner)",
        "Technology fingerprinting (framework, CMS, WAF, CDN)",
        "Screenshot / archive interesting endpoints",
        "Check JS files for endpoints, keys, and comments",
        "Check robots.txt, sitemap.xml, .well-known/",
    ]),
    ("Content Discovery", [
        "Directory/file fuzzing on in-scope hosts (dir-fuzzer)",
        "Parameter discovery on key endpoints (param-finder)",
        "Look for backup files, .git, .env, admin panels (report, don't abuse)",
        "API discovery: /api, /graphql, swagger/openapi docs",
    ]),
    ("Authentication & Session", [
        "Login/logout, session fixation, cookie flags (HttpOnly, Secure, SameSite)",
        "Password reset flow (token entropy, expiry, host header)",
        "MFA bypass / missing MFA on sensitive actions",
        "Account enumeration on login/register/reset",
        "OAuth/SSO redirect and state handling",
    ]),
    ("Authorization (IDOR / Access Control)", [
        "Swap IDs in URLs/APIs between two test accounts (IDOR)",
        "Horizontal and vertical privilege escalation checks",
        "Direct access to admin endpoints as low-priv user",
        "Mass assignment on profile/settings update",
    ]),
    ("Injection & Input Handling", [
        "Reflected/stored XSS in search, comments, profile fields",
        "SQL/NoSQL injection probes on parameters (safe payloads only)",
        "SSRF on URL-fetch features (webhooks, import, preview)",
        "Path traversal / LFI on file parameters",
        "Open redirect on next/return/url parameters",
        "SSTI, command injection where input reaches templates/shell",
    ]),
    ("Business Logic", [
        "Price/quantity tampering, coupon reuse, race conditions",
        "Workflow bypass (skip payment/verification steps)",
        "Rate limiting on OTP, login, and sensitive endpoints",
    ]),
    ("Reporting", [
        "Reproduce cleanly with minimal steps and screenshots",
        "Write impact in business terms, not just technical",
        "Generate report draft: toolkit.py report new ...",
        "Double-check the asset is in scope before submitting",
    ]),
]


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------

def data_dir(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    env = os.environ.get("BBT_DATA_DIR")
    return Path(env).expanduser() if env else DEFAULT_DATA_DIR


def load_data(directory: str | Path | None = None) -> dict:
    path = data_dir(directory) / "data.json"
    if not path.exists():
        return {"programs": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"programs": {}}
    data.setdefault("programs", {})
    return data


def save_data(data: dict, directory: str | Path | None = None) -> Path:
    folder = data_dir(directory)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "data.json"
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


# --------------------------------------------------------------------------
# Programs
# --------------------------------------------------------------------------

def add_program(data: dict, name: str, scope: list[str],
                out_of_scope: list[str], platform: str = "") -> dict:
    program = {
        "name": name,
        "scope": scope,
        "out_of_scope": out_of_scope,
        "platform": platform,
        "notes": [],
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    data["programs"][name] = program
    return program


def get_program(data: dict, name: str) -> dict:
    try:
        return data["programs"][name]
    except KeyError:
        raise ValueError(f"Unknown program: {name}. "
                         f"Known: {', '.join(sorted(data['programs'])) or '(none)'}") from None


def render_program(program: dict) -> str:
    lines = [f"Program: {program['name']}"]
    if program.get("platform"):
        lines.append(f"Platform: {program['platform']}")
    lines.append("In scope:")
    lines += [f"  - {item}" for item in program["scope"]] or ["  (none recorded)"]
    lines.append("Out of scope:")
    lines += [f"  - {item}" for item in program["out_of_scope"]] or ["  (none recorded)"]
    lines.append(f"Notes: {len(program.get('notes', []))}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Checklist
# --------------------------------------------------------------------------

def render_checklist(program: dict) -> str:
    lines = [f"# Recon & Testing Checklist — {program['name']}", ""]
    if program.get("platform"):
        lines.append(f"Platform: {program['platform']}")
    if program["scope"]:
        lines.append("In scope: " + ", ".join(program["scope"]))
    if program["out_of_scope"]:
        lines.append("Out of scope: " + ", ".join(program["out_of_scope"]))
    lines.append("")
    for section, items in CHECKLIST_SECTIONS:
        lines.append(f"## {section}")
        lines += [f"- [ ] {item}" for item in items]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "report"


def render_report(program: dict, title: str, severity: str,
                  vuln_type: str, asset: str = "") -> str:
    severity = severity.lower()
    if severity not in SEVERITIES:
        raise ValueError(f"Severity must be one of: {', '.join(SEVERITIES)}")
    asset = asset or (program["scope"][0] if program["scope"] else "TODO: affected asset")
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return f"""# {title}

| Field | Value |
| --- | --- |
| Program | {program['name']} |
| Platform | {program.get('platform') or 'TODO'} |
| Severity | {severity.capitalize()} |
| Type | {vuln_type} |
| Affected asset | {asset} |
| Date | {date} |

## Summary

TODO: One or two sentences — what the vulnerability is and where.

## Affected Asset

`{asset}`

TODO: Exact URL/endpoint and parameter involved.

## Steps to Reproduce

1. TODO: First step (account/role used, if any).
2. TODO: Request/action that triggers the issue.
3. TODO: Observed result proving the vulnerability.

## Proof of Concept

TODO: Paste the minimal request/response, screenshot, or video link.
Keep it harmless — prove access/impact without exfiltrating real data.

```http
GET /TODO HTTP/1.1
Host: {asset}
```

## Impact

TODO: What an attacker can do with this, in business terms
(data exposed, accounts affected, actions possible).

## Remediation

TODO: Suggested fix (e.g. enforce server-side authorization checks
on every object access, validate/encode input, apply rate limits).

## References

- TODO: CWE / OWASP reference for {vuln_type}
"""


def create_report(program: dict, title: str, severity: str, vuln_type: str,
                  reports_dir: str | Path = "reports", asset: str = "") -> Path:
    folder = Path(reports_dir)
    folder.mkdir(parents=True, exist_ok=True)
    filename = f"{slugify(program['name'])}-{slugify(title)}.md"
    path = folder / filename
    counter = 2
    while path.exists():
        path = folder / f"{slugify(program['name'])}-{slugify(title)}-{counter}.md"
        counter += 1
    path.write_text(render_report(program, title, severity, vuln_type, asset),
                    encoding="utf-8")
    return path


def list_reports(reports_dir: str | Path = "reports") -> list[Path]:
    folder = Path(reports_dir)
    if not folder.exists():
        return []
    return sorted(folder.glob("*.md"))


# --------------------------------------------------------------------------
# Notes
# --------------------------------------------------------------------------

def add_note(data: dict, program_name: str, text: str) -> dict:
    program = get_program(data, program_name)
    note = {"text": text,
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    program.setdefault("notes", []).append(note)
    return note


def render_notes(program: dict) -> str:
    notes = program.get("notes", [])
    if not notes:
        return f"No notes for {program['name']} yet."
    return "\n".join(f"[{n['created']}] {n['text']}" for n in notes)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def cmd_program_add(args) -> int:
    data = load_data(args.data_dir)
    program = add_program(data, args.name, split_csv(args.scope),
                          split_csv(args.out_of_scope), args.platform or "")
    save_data(data, args.data_dir)
    print(render_program(program))
    return 0


def cmd_program_list(args) -> int:
    data = load_data(args.data_dir)
    if not data["programs"]:
        print("No programs yet. Add one: toolkit.py program add <name> --scope ...")
        return 0
    for name in sorted(data["programs"]):
        program = data["programs"][name]
        platform = f" ({program['platform']})" if program.get("platform") else ""
        print(f"{name}{platform} — scope: {', '.join(program['scope']) or '-'}")
    return 0


def cmd_program_show(args) -> int:
    data = load_data(args.data_dir)
    print(render_program(get_program(data, args.name)))
    return 0


def cmd_checklist(args) -> int:
    data = load_data(args.data_dir)
    program = get_program(data, args.program)
    text = render_checklist(program)
    if args.md:
        path = Path(f"checklist-{slugify(program['name'])}.md")
        path.write_text(text, encoding="utf-8")
        print(f"Checklist saved to {path}")
    else:
        print(text, end="")
    return 0


def cmd_report_new(args) -> int:
    data = load_data(args.data_dir)
    program = get_program(data, args.program)
    path = create_report(program, args.title, args.severity, args.type,
                         reports_dir=args.reports_dir, asset=args.asset or "")
    print(f"Report draft created: {path}")
    print("Fill in the TODO sections, then submit via the program platform.")
    return 0


def cmd_report_list(args) -> int:
    reports = list_reports(args.reports_dir)
    if not reports:
        print(f"No reports in {args.reports_dir}/ yet.")
        return 0
    for path in reports:
        print(path)
    return 0


def cmd_note_add(args) -> int:
    data = load_data(args.data_dir)
    note = add_note(data, args.program, args.text)
    save_data(data, args.data_dir)
    print(f"[{note['created']}] {note['text']}")
    return 0


def cmd_note_list(args) -> int:
    data = load_data(args.data_dir)
    print(render_notes(get_program(data, args.program)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bug-bounty-toolkit",
        description="Organizer companion for bug hunters: scope, "
                    "checklists, reports, notes. No scanning/exploitation.")
    parser.add_argument("--data-dir",
                        help="data folder (default ~/.bug-bounty-toolkit)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_program = sub.add_parser("program", help="manage bug bounty programs")
    program_sub = p_program.add_subparsers(dest="program_command", required=True)
    p = program_sub.add_parser("add", help="add/update a program")
    p.add_argument("name")
    p.add_argument("--scope", help="comma-separated in-scope assets")
    p.add_argument("--out-of-scope", help="comma-separated out-of-scope assets")
    p.add_argument("--platform", help="e.g. hackerone, bugcrowd, intigriti")
    p.set_defaults(func=cmd_program_add)
    program_sub.add_parser("list", help="list programs").set_defaults(
        func=cmd_program_list)
    p = program_sub.add_parser("show", help="show one program")
    p.add_argument("name")
    p.set_defaults(func=cmd_program_show)

    p = sub.add_parser("checklist", help="recon/testing checklist for a program")
    p.add_argument("program")
    p.add_argument("--md", action="store_true", help="save as markdown file")
    p.set_defaults(func=cmd_checklist)

    p_report = sub.add_parser("report", help="vulnerability report builder")
    report_sub = p_report.add_subparsers(dest="report_command", required=True)
    p = report_sub.add_parser("new", help="generate a report draft")
    p.add_argument("--program", required=True)
    p.add_argument("--title", required=True)
    p.add_argument("--severity", required=True, choices=SEVERITIES)
    p.add_argument("--type", required=True, help="e.g. IDOR, XSS, SSRF")
    p.add_argument("--asset", help="affected asset (default: first scope item)")
    p.add_argument("--reports-dir", default="reports")
    p.set_defaults(func=cmd_report_new)
    p = report_sub.add_parser("list", help="list generated reports")
    p.add_argument("--reports-dir", default="reports")
    p.set_defaults(func=cmd_report_list)

    p_note = sub.add_parser("note", help="per-program notes")
    note_sub = p_note.add_subparsers(dest="note_command", required=True)
    p = note_sub.add_parser("add", help="add a note")
    p.add_argument("program")
    p.add_argument("text")
    p.set_defaults(func=cmd_note_add)
    p = note_sub.add_parser("list", help="list notes")
    p.add_argument("program")
    p.set_defaults(func=cmd_note_list)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
