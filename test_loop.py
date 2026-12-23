"""
Hermaguard Loop Closure — Test Suite

Proves the suppression loop is actually closed end-to-end:
hermaguard-compile-rules emits YAML → hermaguard-prescan loads it →
matching findings are suppressed. No placebo assertions.
"""

import importlib
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _load_module(name, relpath):
    spec = importlib.util.spec_from_file_location(name, ROOT / relpath)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load {relpath}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


PRES = _load_module("hermaguard_prescan", "tools/hermaguard-prescan/hermaguard-prescan.py")


class TestRuleParsing(unittest.TestCase):
    def test_parses_compile_rules_output_format(self):
        # Exact format hermaguard-compile-rules writes (json.dumps pattern)
        text = (
            "# Hermaguard Suppression Rules\n"
            "- rule_id: HG-SUPPRESS-001\n"
            '  pattern: "loose equality on status check"\n'
            "  agent: edge_case\n"
            "  dismissals: 3\n"
            "\n"
            "- rule_id: HG-SUPPRESS-002\n"
            '  pattern: "harmless getattr default"\n'
            "  agent: adversarial\n"
            "  dismissals: 4\n"
        )
        rules = PRES._parse_rules_text(text)
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0]["pattern"], "loose equality on status check")
        self.assertEqual(rules[1]["dismissals"], 4)

    def test_parses_pure_json_array(self):
        rules = PRES._parse_rules_text(json.dumps([
            {"rule_id": "R1", "pattern": "pat", "agent": "a", "dismissals": 3},
        ]))
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["pattern"], "pat")

    def test_empty_file_no_rules(self):
        self.assertEqual(PRES._parse_rules_text("# only comments\n"), [])

    def test_missing_file_returns_no_rules(self):
        with tempfile.TemporaryDirectory() as d:
            rules, src = PRES.load_suppression_rules(os.path.join(d, "nope.yaml"))
            self.assertEqual(rules, [])
            self.assertIsNone(src)

    def test_explicit_path_loaded(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "rules.yaml")
            Path(p).write_text('- rule_id: R1\n  pattern: "x"\n  agent: a\n  dismissals: 3\n')
            rules, src = PRES.load_suppression_rules(p)
            self.assertEqual(len(rules), 1)
            self.assertEqual(src, p)


class TestSuppressionApplication(unittest.TestCase):
    def _f(self, msg, rule_id="B101", file="src/app.py"):
        return {"tool": "bandit", "rule_id": rule_id, "severity": "LOW",
                "file": file, "line": 1, "message": msg, "category": "security"}

    def test_matching_pattern_suppressed(self):
        rules = [{"pattern": "assert used in production", "file_scope": ""}]
        kept, sup = PRES.apply_suppression_rules(
            [self._f("B101: assert used in production code")], rules)
        self.assertEqual(len(sup), 1)
        self.assertEqual(kept, [])

    def test_non_matching_kept(self):
        rules = [{"pattern": "something else entirely", "file_scope": ""}]
        kept, sup = PRES.apply_suppression_rules(
            [self._f("assert used in production code")], rules)
        self.assertEqual(len(kept), 1)
        self.assertEqual(sup, [])

    def test_file_scope_restricts(self):
        rules = [{"pattern": "assert", "file_scope": "src/tests_helper.py"}]
        kept, sup = PRES.apply_suppression_rules(
            [self._f("assert used", file="src/app.py")], rules)
        self.assertEqual(len(kept), 1)  # different file — not suppressed
        rules2 = [{"pattern": "assert", "file_scope": "src/app.py"}]
        kept2, sup2 = PRES.apply_suppression_rules(
            [self._f("assert used", file="src/app.py")], rules2)
        self.assertEqual(len(sup2), 1)

    def test_no_rules_passthrough(self):
        findings = [self._f("anything")]
        kept, sup = PRES.apply_suppression_rules(findings, [])
        self.assertEqual(kept, findings)
        self.assertEqual(sup, [])


class TestEndToEndLoop(unittest.TestCase):
    """compile-rules DB → YAML → prescan applies it. The whole point."""

    def test_full_loop(self):
        CR = _load_module("hermaguard_compile_rules", "tools/hermaguard-compile-rules/hermaguard-compile-rules.py")

        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "feedback.db")
            # Build a feedback DB with one pattern dismissed 3x
            conn = sqlite3.connect(db)
            conn.executescript("""
                CREATE TABLE findings (
                    finding_id TEXT PRIMARY KEY,
                    run_id TEXT,
                    severity TEXT,
                    source_agent TEXT,
                    file_path TEXT,
                    trigger_condition TEXT,
                    status TEXT,
                    triage_note TEXT,
                    ts TEXT
                );
            """)
            for i in range(3):
                conn.execute(
                    "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
                    (f"F{i}", f"run{i}", "LOW", "edge-case-hunter", "src/app.py",
                     "assert used in production", "dismissed-false-positive", "", "2026-01-01"))
            conn.commit()
            conn.close()

            with unittest.mock.patch.dict(os.environ, {"HERMAGUARD_FEEDBACK_DB": db}):
                # compile-rules reads env at import time — reload with the env set
                spec2 = importlib.util.spec_from_file_location(
                    "cr2", ROOT / "tools/hermaguard-compile-rules/hermaguard-compile-rules.py")
                if spec2 is None or spec2.loader is None:
                    raise ImportError("could not load compile-rules")
                cr2 = importlib.util.module_from_spec(spec2)
                sys.modules["cr2"] = cr2
                spec2.loader.exec_module(cr2)
                rules = cr2.compile_rules(min_dismissals=3)

            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0]["pattern"], "assert used in production")

            # Write the YAML exactly as compile-rules main() writes it
            yaml_path = os.path.join(d, "hermaguard-rules.yaml")
            with open(yaml_path, "w") as f:
                f.write("# auto\n")
                for r in rules:
                    f.write(f"- rule_id: {r['rule_id']}\n")
                    f.write(f"  pattern: {json.dumps(r['pattern'])}\n")
                    f.write(f"  agent: {r['agent']}\n")
                    f.write(f"  dismissals: {r['dismissals']}\n\n")

            # Prescan side: load and apply
            loaded, src = PRES.load_suppression_rules(yaml_path)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(src, yaml_path)

            findings = [
                {"tool": "bandit", "rule_id": "B101", "severity": "LOW",
                 "file": "src/app.py", "line": 10,
                 "message": "Assert used in production guard", "category": "security"},
                {"tool": "bandit", "rule_id": "B608", "severity": "HIGH",
                 "file": "src/db.py", "line": 20,
                 "message": "hardcoded_sql_expressions", "category": "security"},
            ]
            kept, suppressed = PRES.apply_suppression_rules(findings, loaded)
            self.assertEqual(len(kept), 1)
            self.assertEqual(len(suppressed), 1)
            self.assertEqual(kept[0]["rule_id"], "B608")  # the real finding survives
            self.assertEqual(suppressed[0]["rule_id"], "B101")  # the noise is gone


class TestRulesStayInTheirFile(unittest.TestCase):
    MESSAGE = "assert used in production"

    def kept_files(self, rules, files):
        findings = [{"file": f, "message": self.MESSAGE, "rule_id": "B101"} for f in files]
        return [f["file"] for f in PRES.apply_suppression_rules(findings, rules)[0]]

    def test_path_scope_does_not_cover_other_files_with_the_same_name(self):
        rules = [{"pattern": "assert", "file_scope": "src/app.py"}]
        files = ["src/app.py", "./src/app.py", "/ci/repo/src/app.py", "lib/app.py", "othersrc/app.py",
                 "src/app.pyi"]
        self.assertEqual(self.kept_files(rules, files), ["lib/app.py", "othersrc/app.py", "src/app.pyi"])

    def test_bare_name_and_directory_scopes_still_work(self):
        files = ["tests/a.py", "src/tests/b.py", "src/a.py", "mytests/c.py"]
        self.assertEqual(self.kept_files([{"pattern": "assert", "file_scope": "tests/"}], files),
                         ["src/a.py", "mytests/c.py"])
        self.assertEqual(self.kept_files([{"pattern": "assert", "file_scope": "a.py"}], files),
                         ["src/tests/b.py", "mytests/c.py"])

    def scan(self, text, rules=None):
        """The real pre-scan on a.py, with one scanner standing in for bandit."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.py")
            Path(path).write_text(text)
            lines = text.split("\n")
            at = next(n for n, line in enumerate(lines, 1) if "run(" in line)
            end = next(n for n in range(at, len(lines) + 1) if ")" in lines[n - 1])
            found = [{"tool": "bandit", "rule_id": "B602", "severity": "HIGH", "file": path, "line": at,
                      "start_line": at, "end_line": end, "message": self.MESSAGE, "category": "security"}]
            rules_path = os.path.join(d, "rules.yaml")
            if rules:
                Path(rules_path).write_text(rules)
            with mock.patch.object(PRES, "find_tool", return_value="/x"), \
                    mock.patch.object(PRES, "run_tool", side_effect=lambda *a, **k: (None, [dict(f) for f in found])):
                return PRES.run_prescan([path], restrict_tools=["bandit"], rules_path=rules_path if rules else os.devnull)

    def test_a_dismissal_ends_when_the_code_changes(self):
        code = "x = 1\nrun(\n    'ls',\n)\n"
        sha = self.scan(code)["findings"][0]["code_sha"]
        self.assertRegex(sha, r"^[0-9a-f]{16}$")
        rule = f'- rule_id: R1\n  pattern: "assert"\n  file_scope: "a.py"\n  code_sha: "{sha}"\n'
        for label, text, hidden in (("same code", code, 1), ("moved down the file", "\n\ny = 2\n" + code, 1),
                                    ("only re-indented", "if x:\n    run(\n        'ls',\n    )\n", 1),
                                    ("an argument changed", code.replace("'ls'", "input()"), 0),
                                    ("an argument added", code.replace("'ls',", "'ls',\n    user,"), 0)):
            with self.subTest(label):
                stats = self.scan(text, rule)["stats"]
                self.assertEqual((stats["suppressed_findings"], stats["total_findings"]), (hidden, 1 - hidden))

    def test_indentation_inside_a_string_is_part_of_the_code(self):
        code = "run(\"\"\"\nif allowed:\n    log = 1\n    privileged = 1\n\"\"\")\n"
        shas = [self.scan(t)["findings"][0]["code_sha"] for t in (code, code.replace("    privileged", "privileged"))]
        self.assertNotEqual(*shas)

    def test_ruff_findings_cover_the_whole_statement(self):
        record = {"code": "B905", "filename": "a.py", "message": "m", "location": {"row": 2, "column": 1},
                  "end_location": {"row": 5, "column": 2}}
        found = PRES._parse_ruff(json.dumps([record, dict(record, end_location=None)]))
        self.assertEqual([(f["line"], f["end_line"]) for f in found], [(2, 5), (2, 2)])

    def test_a_rule_without_a_fingerprint_still_applies_and_is_counted(self):
        out = self.scan("run('ls')\n", '- rule_id: R1\n  pattern: "assert"\n  file_scope: "a.py"\n')["stats"]
        self.assertEqual((out["suppressed_findings"], out["suppression_rules_without_code"]), (1, 1))

    def test_dismissing_to_compiled_rule_to_scan_keeps_the_fingerprint(self):
        code = "run('ls')\n"
        sha = self.scan(code)["findings"][0]["code_sha"]
        with tempfile.TemporaryDirectory() as d:
            db, out = os.path.join(d, "fb.db"), os.path.join(d, "rules.yaml")
            with mock.patch.dict(os.environ, {"HERMAGUARD_FEEDBACK_DB": db}):
                server = _load_module("fb_code", "mcp/hermaguard-feedback/server.py")
                compiler = _load_module("cr_code", "tools/hermaguard-compile-rules/hermaguard-compile-rules.py")
            conn = server.get_db()
            for run, sent in (("r1", sha), ("r2", sha), ("r3", "0" * 16), ("r4", sha)):
                server.tool_record_findings(conn, {"run_id": run, "findings_json": json.dumps({"findings": [
                    {"id": "F1", "severity": "HIGH", "source_agent": "prescan", "file": "a.py", "line_range": "1",
                     "trigger_condition": self.MESSAGE, "code_sha": sent}]})})
                server.tool_accept_finding(conn, {"finding_id": "F1", "run_id": run, "action": "dismissed-false-positive"})
                # two dismissals of this code and one of other code are not three of this code
                self.assertEqual(len(server.tool_get_suppression_rules(conn)), int(run == "r4"), run)
            self.assertEqual(server.tool_get_suppression_rules(conn)[0]["code_sha"], sha)
            conn.close()
            with mock.patch.object(sys, "argv", ["compile", "--output", out]):
                compiler.main()
            text = Path(out).read_text()
        self.assertEqual(self.scan(code, text)["stats"]["suppressed_findings"], 1)
        self.assertEqual(self.scan("run(input())\n", text)["stats"]["suppressed_findings"], 0)

    def test_recording_changed_code_again_drops_the_dismissal(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"HERMAGUARD_FEEDBACK_DB": os.path.join(d, "fb.db")}):
                server = _load_module("fb_again", "mcp/hermaguard-feedback/server.py")
            conn = server.get_db()
            for sent, status in (("a" * 16, "open"), ("a" * 16, "dismissed-false-positive"), ("b" * 16, "open")):
                server.tool_record_findings(conn, {"run_id": "r1", "findings_json": json.dumps({"findings": [
                    {"id": "F1", "file": "a.py", "trigger_condition": "t", "code_sha": sent}]})})
                self.assertEqual(conn.execute("SELECT status FROM findings").fetchone()[0], status)
                server.tool_accept_finding(conn, {"finding_id": "F1", "action": "dismissed-false-positive"})
            conn.close()

    def test_databases_from_before_fingerprints_still_work(self):
        with tempfile.TemporaryDirectory() as d:
            db, out = os.path.join(d, "fb.db"), os.path.join(d, "rules.yaml")
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE findings (finding_id TEXT PRIMARY KEY, run_id TEXT, source_agent TEXT, "
                         "file_path TEXT, trigger_condition TEXT, status TEXT)")
            for i in range(3):
                conn.execute("INSERT INTO findings VALUES (?,?,?,?,?,?)",
                             (f"F{i}", f"r{i}", "prescan", "a.py", self.MESSAGE, "dismissed-false-positive"))
            conn.commit()
            conn.close()
            with mock.patch.dict(os.environ, {"HERMAGUARD_FEEDBACK_DB": db}):
                compiler = _load_module("cr_old", "tools/hermaguard-compile-rules/hermaguard-compile-rules.py")
            with mock.patch.object(sys, "argv", ["compile", "--output", out]):
                compiler.main()
            self.assertEqual([r.get("code_sha") for r in PRES.load_suppression_rules(out)[0]], [None])

    def test_compiled_rules_keep_the_file_they_were_dismissed_in(self):
        with tempfile.TemporaryDirectory() as d:
            db, out = os.path.join(d, "fb.db"), os.path.join(d, "rules.yaml")
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE findings (finding_id TEXT PRIMARY KEY, run_id TEXT, source_agent TEXT, "
                         "file_path TEXT, trigger_condition TEXT, status TEXT)")
            rows = [("src/app.py", self.MESSAGE)] * 3 + [(f"{x}.py", "spread thin") for x in "abc"]
            for i, (path, trigger) in enumerate(rows):
                conn.execute("INSERT INTO findings VALUES (?,?,?,?,?,?)",
                             (f"F{i}", f"run{i}", "edge-case-hunter", path, trigger, "dismissed-false-positive"))
            conn.commit()
            conn.close()
            with mock.patch.dict(os.environ, {"HERMAGUARD_FEEDBACK_DB": db}):
                compiler = _load_module("cr_scope",
                                        "tools/hermaguard-compile-rules/hermaguard-compile-rules.py")
            with mock.patch.object(sys, "argv", ["compile", "--output", out]):
                compiler.main()
            rules, _ = PRES.load_suppression_rules(out)
        self.assertEqual([(r["pattern"], r.get("file_scope")) for r in rules], [(self.MESSAGE, "src/app.py")])


if __name__ == "__main__":
    unittest.main()
