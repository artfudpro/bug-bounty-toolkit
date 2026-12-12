"""Tests for toolkit. Uses temp data dirs; no network.
Run: python3 -m unittest -v
"""

import tempfile
import unittest
from pathlib import Path

import toolkit as tk


class ProgramTests(unittest.TestCase):
    def test_add_list_show_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = tk.load_data(tmp)
            self.assertEqual(data["programs"], {})
            tk.add_program(data, "acme", ["example.com", "api.example.com"],
                           ["blog.example.com"], "hackerone")
            tk.save_data(data, tmp)

            reloaded = tk.load_data(tmp)
            self.assertIn("acme", reloaded["programs"])
            program = tk.get_program(reloaded, "acme")
            self.assertEqual(program["scope"], ["example.com", "api.example.com"])
            self.assertEqual(program["out_of_scope"], ["blog.example.com"])
            self.assertEqual(program["platform"], "hackerone")

            rendered = tk.render_program(program)
            self.assertIn("example.com", rendered)
            self.assertIn("blog.example.com", rendered)
            self.assertIn("hackerone", rendered)

    def test_unknown_program_raises(self):
        with self.assertRaises(ValueError):
            tk.get_program({"programs": {}}, "nope")

    def test_split_csv(self):
        self.assertEqual(tk.split_csv("a.com, b.com,,c.com"),
                         ["a.com", "b.com", "c.com"])
        self.assertEqual(tk.split_csv(None), [])
        self.assertEqual(tk.split_csv(""), [])


class ChecklistTests(unittest.TestCase):
    def setUp(self):
        data = {"programs": {}}
        self.program = tk.add_program(data, "acme", ["example.com"],
                                      ["blog.example.com"], "hackerone")

    def test_checklist_contains_key_sections(self):
        text = tk.render_checklist(self.program)
        for section in ("Scope & Rules", "Recon", "Content Discovery",
                        "Authentication", "IDOR", "Injection",
                        "Business Logic", "Reporting"):
            self.assertIn(section, text)
        self.assertIn("- [ ]", text)  # checkboxes
        self.assertIn("example.com", text)
        self.assertIn("blog.example.com", text)

    def test_checklist_mentions_companion_tools(self):
        text = tk.render_checklist(self.program)
        for tool in ("recon-subdomains", "web-checker", "port-scanner",
                     "dir-fuzzer", "param-finder"):
            self.assertIn(tool, text)


class ReportTests(unittest.TestCase):
    def setUp(self):
        data = {"programs": {}}
        self.program = tk.add_program(data, "acme", ["api.example.com"],
                                      [], "hackerone")

    def test_render_report_sections(self):
        text = tk.render_report(self.program, "IDOR in invoice download",
                                "high", "IDOR")
        self.assertIn("# IDOR in invoice download", text)
        self.assertIn("High", text)
        self.assertIn("IDOR", text)
        self.assertIn("api.example.com", text)
        for section in ("## Summary", "## Affected Asset",
                        "## Steps to Reproduce", "## Proof of Concept",
                        "## Impact", "## Remediation", "## References"):
            self.assertIn(section, text)

    def test_render_report_rejects_bad_severity(self):
        with self.assertRaises(ValueError):
            tk.render_report(self.program, "X", "catastrophic", "IDOR")

    def test_create_and_list_report_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports_dir = Path(tmp) / "reports"
            path = tk.create_report(self.program, "IDOR in invoice download",
                                    "high", "IDOR", reports_dir=reports_dir)
            self.assertTrue(path.exists())
            self.assertEqual(path.name, "acme-idor-in-invoice-download.md")
            content = path.read_text(encoding="utf-8")
            self.assertIn("Steps to Reproduce", content)

            # Second report with same title gets a suffix, no overwrite.
            path2 = tk.create_report(self.program, "IDOR in invoice download",
                                     "high", "IDOR", reports_dir=reports_dir)
            self.assertNotEqual(path, path2)
            self.assertEqual(len(tk.list_reports(reports_dir)), 2)

    def test_list_reports_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(tk.list_reports(Path(tmp) / "nope"), [])

    def test_slugify(self):
        self.assertEqual(tk.slugify("IDOR in Invoice #42!"),
                         "idor-in-invoice-42")
        self.assertEqual(tk.slugify("!!!"), "report")


class NoteTests(unittest.TestCase):
    def test_notes_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = tk.load_data(tmp)
            tk.add_program(data, "acme", ["example.com"], [])
            tk.add_note(data, "acme", "api.example.com runs nginx")
            tk.add_note(data, "acme", "check /api/v1/users/{id}")
            tk.save_data(data, tmp)

            reloaded = tk.load_data(tmp)
            program = tk.get_program(reloaded, "acme")
            self.assertEqual(len(program["notes"]), 2)
            rendered = tk.render_notes(program)
            self.assertIn("nginx", rendered)
            self.assertIn("/api/v1/users/{id}", rendered)

    def test_notes_empty(self):
        data = {"programs": {}}
        program = tk.add_program(data, "acme", [], [])
        self.assertIn("No notes", tk.render_notes(program))


class CliTests(unittest.TestCase):
    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = str(Path(tmp) / "data")
            reports_dir = str(Path(tmp) / "reports")
            self.assertEqual(tk.main([
                "--data-dir", data_dir, "program", "add", "acme",
                "--scope", "example.com,api.example.com",
                "--out-of-scope", "blog.example.com",
                "--platform", "hackerone"]), 0)
            self.assertEqual(tk.main(["--data-dir", data_dir,
                                      "program", "list"]), 0)
            self.assertEqual(tk.main(["--data-dir", data_dir,
                                      "program", "show", "acme"]), 0)
            self.assertEqual(tk.main(["--data-dir", data_dir,
                                      "checklist", "acme"]), 0)
            self.assertEqual(tk.main([
                "--data-dir", data_dir, "report", "new",
                "--program", "acme", "--title", "Stored XSS in comments",
                "--severity", "medium", "--type", "XSS",
                "--reports-dir", reports_dir]), 0)
            self.assertEqual(tk.main(["report", "list",
                                      "--reports-dir", reports_dir]), 0)
            self.assertEqual(tk.main(["--data-dir", data_dir, "note", "add",
                                      "acme", "first recon done"]), 0)
            self.assertEqual(tk.main(["--data-dir", data_dir, "note", "list",
                                      "acme"]), 0)
            # Unknown program -> clean error code, no traceback.
            self.assertEqual(tk.main(["--data-dir", data_dir,
                                      "program", "show", "ghost"]), 1)


if __name__ == "__main__":
    unittest.main()
