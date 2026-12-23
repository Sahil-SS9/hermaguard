"""End-to-end tests for the Action's result states (C1).

Each case builds a clean consumer repo, copies the Action tree to a separate
location (as GitHub does with a pinned download), then runs the Action's real
`run:` blocks in bash in order: select -> pre-scan -> report -> enforce.
Linters are stubs placed first on PATH, so results are deterministic.

Hosted GitHub Actions is NOT exercised here: outputs, the step summary and the
PR comment body are collected locally.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_action import ACTION_DIR, ACTION_YML, ROOT, SCANNER, parse_steps

STEPS = {s["name"]: s for s in parse_steps(ACTION_YML.read_text())}

RUFF_STUB = "#!/bin/sh\necho '[]'\nexit 0\n"
# bandit stub: prints the JSON found in $HG_STUB_BANDIT_JSON, or an empty result.
BANDIT_STUB = ('#!/bin/sh\nif [ -n "$HG_STUB_BANDIT_JSON" ]; then cat "$HG_STUB_BANDIT_JSON"; '
               'else echo \'{"results": []}\'; fi\nexit 0\n')

SCANNER_MODES = ("real", "absent", "no_report", "garbage", "fixed")

# bandit stand-in that behaves like bandit about `# nosec`: a line with
# os.system( is reported unless it carries the marker and the caller did not
# pass --ignore-nosec.
NOSEC_BANDIT_STUB = """#!/usr/bin/env python3
import json, sys
strict = "--ignore-nosec" in sys.argv
files = [a for a in sys.argv[1:] if a.endswith(".py")]
results = []
for name in files:
    for number, line in enumerate(open(name), 1):
        if "os.system(" in line and (strict or "# nosec" not in line):
            results.append({"test_id": "B605", "issue_severity": "HIGH", "filename": "./" + name,
                            "line_number": number, "issue_text": "shell injection"})
print(json.dumps({"results": results}))
"""


# bandit stand-in for calls spread over several lines: reports the first line and
# the range, and is silenced by a marker on any line of the call, as bandit is.
MULTILINE_BANDIT_STUB = """#!/usr/bin/env python3
import ast, json, sys
strict = "--ignore-nosec" in sys.argv
results = []
for name in [a for a in sys.argv[1:] if a.endswith(".py")]:
    text = open(name).read()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "system":
            span = list(range(node.lineno, node.end_lineno + 1))
            if strict or not any("# nosec" in text.splitlines()[n - 1] for n in span):
                results.append({"test_id": "B605", "issue_severity": "HIGH", "filename": "./" + name,
                                "line_number": span[0], "line_range": span, "issue_text": "shell injection"})
print(json.dumps({"results": results}))
"""


# ruff stand-in that, like ruff, obeys a config file in the checkout unless the
# caller passes --isolated.
CONFIG_RUFF_STUB = """#!/usr/bin/env python3
import json, os, sys
ignored = "--isolated" not in sys.argv and any(
    os.path.exists(c) and "per-file-ignores" in open(c).read() for c in ("ruff.toml", "pyproject.toml"))
results = []
if not ignored:
    for name in [a for a in sys.argv[1:] if a.endswith(".py")]:
        for number, line in enumerate(open(name), 1):
            if "os.system(" in line:
                results.append({"code": "S605", "filename": os.path.abspath(name),
                                "location": {"row": number}, "message": "shell injection"})
print(json.dumps(results))
"""


# the same, but any settings file may hold the ignores, as with ruff's `extend`
EXTEND_RUFF_STUB = CONFIG_RUFF_STUB.replace(
    'for c in ("ruff.toml", "pyproject.toml")', 'for c in os.listdir(".") if os.path.isfile(c) and not c.endswith(".py")')
assert EXTEND_RUFF_STUB != CONFIG_RUFF_STUB


def load_action():
    spec = importlib.util.spec_from_file_location("hg_action_markers", ACTION_DIR / "hg_action.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def tool_on_system(name):
    return any(os.path.isfile(f"{d}/{name}") for d in ("/usr/bin", "/usr/local/bin"))


class Result:
    def __init__(self):
        self.sent = []
        self.comment = ""
        self.summary = ""
        self.state = None
        self.exit_code = -1
        self.enforce_text = ""
        self.scan_ran = False
        self.decision = {}


class ActionHarness(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hg-e2e-"))
        self.repo = self.tmp / "consumer"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        (self.repo / "seed.txt").write_text("seed\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "seed")
        self.base = self.git("rev-parse", "HEAD").strip()
        self.stubs = self.tmp / "stubs"
        self.stubs.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, check=True,
                              capture_output=True, text=True).stdout

    def make_stub(self, name, body):
        path = self.stubs / name
        path.write_text(body)
        path.chmod(0o755)

    def build_action_tree(self, scanner_mode, fixed_report=None):
        tree = self.tmp / "action_dl"
        shutil.rmtree(tree, ignore_errors=True)
        (tree / "integrations" / "github-action").mkdir(parents=True)
        (tree / "tools" / "hermaguard-prescan").mkdir(parents=True)
        for name in ("action.yml", "hg_action.py"):
            shutil.copy(ACTION_DIR / name, tree / "integrations" / "github-action" / name)
        target = tree / "tools" / "hermaguard-prescan" / "hermaguard-prescan.py"
        if scanner_mode == "real":
            shutil.copy(SCANNER, target)
        elif scanner_mode == "no_report":
            target.write_text("import sys\nsys.exit(0)\n")
        elif scanner_mode == "garbage":
            target.write_text(
                "import sys\nout = sys.argv[sys.argv.index('--output') + 1]\n"
                "open(out, 'w').write('{not json')\nsys.exit(0)\n")
        elif scanner_mode == "fixed":
            target.write_text(
                "import sys, json\nout = sys.argv[sys.argv.index('--output') + 1]\n"
                f"open(out, 'w').write({json.dumps(json.dumps(fixed_report))})\nsys.exit(0)\n")
        elif scanner_mode == "first_pass_only":
            report = {"findings": [], "files": [{"path": "a.py", "status": "examined", "examined_by": ["ruff"]}],
                      "stats": {"state": "complete", "tools_run": ["ruff"], "tools_skipped": [],
                                "files_examined": 1}}
            target.write_text(
                "import sys\nif '--ignore-inline-suppressions' in sys.argv: sys.exit(0)\n"
                "out = sys.argv[sys.argv.index('--output') + 1]\n"
                f"open(out, 'w').write({json.dumps(json.dumps(report))})\n")
        # "absent": leave the scanner out entirely
        return tree / "integrations" / "github-action"

    def run_case(self, changed, *, scanner_mode="real", tools=("ruff", "bandit"),
                 block_on="HIGH", max_files="50", skip="*.test.*,*.spec.*,*.md,*.json,*.yaml",
                 prescan_enabled="true", push_event=False, bandit_json=None,
                 fixed_report=None, extra_env=None, bandit_stub=BANDIT_STUB, ruff_stub=RUFF_STUB,
                 base_moves_on=None):
        self.base = self.git("rev-parse", "HEAD").strip()
        shutil.rmtree(self.tmp / "runner_temp", ignore_errors=True)
        for name, content in changed.items():
            target = self.repo / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")
        head = self.git("rev-parse", "HEAD").strip()
        if base_moves_on:
            # what actions/checkout gives a pull_request: the change merged into a newer base
            self.git("checkout", "-q", "--detach", self.base)
            for name, content in base_moves_on.items():
                (self.repo / name).write_text(content)
            self.git("add", "-A")
            self.git("commit", "-q", "-m", "base moves on")
            self.base = self.git("rev-parse", "HEAD").strip()
            self.git("merge", "-q", "--no-ff", "-m", "merge", head)

        for t in tools:
            self.make_stub(t, ruff_stub if t == "ruff" else bandit_stub)
        action_dir = self.build_action_tree(scanner_mode, fixed_report)
        runner_temp = self.tmp / "runner_temp"
        runner_temp.mkdir(exist_ok=True)
        out_file, summary_file = self.tmp / "gh_output", self.tmp / "gh_summary"
        out_file.write_text("")
        summary_file.write_text("")
        home = self.tmp / "home"
        home.mkdir(exist_ok=True)
        env = {
            "PATH": f"{self.stubs}:/usr/bin:/bin", "HOME": str(home),
            "RUNNER_TEMP": str(runner_temp), "GITHUB_OUTPUT": str(out_file),
            "GITHUB_STEP_SUMMARY": str(summary_file), "GITHUB_ACTION_PATH": str(action_dir),
            "BASE_SHA": "" if push_event else self.base, "HEAD_SHA": "" if push_event else head,
            "PUSH_BEFORE": self.base if push_event else "", "PUSH_AFTER": head if push_event else "",
            "SKIP_PATTERNS": skip, "MAX_FILES": max_files, "BLOCK_ON": block_on,
            "PRESCAN_ENABLED": prescan_enabled,
        }
        if bandit_json is not None:
            bj = self.tmp / "bandit.json"
            bj.write_text(json.dumps(bandit_json))
            env["HG_STUB_BANDIT_JSON"] = str(bj)
        env.update(extra_env or {})

        def sh(step_name):
            return subprocess.run(["bash", "-c", STEPS[step_name]["run"]], cwd=self.repo,
                                  env=env, capture_output=True, text=True)

        res = Result()
        sel = sh("Select changed files")
        self.assertEqual(sel.returncode, 0, sel.stderr)
        outputs = dict(line.split("=", 1) for line in out_file.read_text().splitlines())
        if outputs["scan_count"] != "0" and prescan_enabled == "true":
            res.scan_ran = True
            scan = sh("Run HermaGuard Pre-Scan")
            self.assertEqual(scan.returncode, 0, "scan step must never hide-fail the job: " + scan.stderr)
        rep = sh("Summarise result and decide")
        self.assertEqual(rep.returncode, 0, rep.stderr)
        enf = sh("Enforce decision")
        hg = runner_temp / "hermaguard"
        files_list = hg / "files.list"
        raw = files_list.read_bytes() if files_list.exists() else b""
        res.sent = [n.decode() for n in raw.split(b"\0") if n]
        res.comment = (hg / "comment.md").read_text()
        res.summary = summary_file.read_text()
        res.decision = json.loads((hg / "decision.json").read_text())
        res.state, res.exit_code = res.decision["state"], enf.returncode
        res.enforce_text = enf.stdout
        # the comment and the exit status must always agree
        self.assertEqual(res.decision["exit_code"], res.exit_code)
        self.assertIn(res.decision["decision"], res.comment)
        return res


class ResultStates(ActionHarness):
    VULN = "import os\nos.system(input())\n"

    def bandit_high(self, filename):
        return {"results": [{"test_id": "B605", "issue_severity": "HIGH", "filename": filename,
                             "line_number": 2, "issue_text": "shell injection"}]}

    def test_complete_with_finding_above_threshold_fails(self):
        r = self.run_case({"a.py": self.VULN, "b.py": "x = 1\n"}, block_on="HIGH",
                          bandit_json=self.bandit_high("a.py"))
        self.assertEqual(sorted(r.sent), ["a.py", "b.py"])
        self.assertEqual((r.state, r.exit_code), ("complete", 1))
        self.assertIn("shell injection", r.comment)
        self.assertIn("BLOCKING", r.comment)

    def test_complete_critical_threshold_with_critical_finding_fails(self):
        files = ["a.py", "b.py"]
        report = {"findings": [{"tool": "x", "rule_id": "R", "severity": "CRITICAL", "file": "a.py",
                                "line": 1, "message": "boom", "category": "security"}],
                  "files": [{"path": p, "status": "examined", "examined_by": ["x"]} for p in files],
                  "stats": {"state": "complete", "tools_run": ["x"], "tools_skipped": [],
                            "scan_complete": True, "files_examined": 2}}
        r = self.run_case({"a.py": "x = 1\n", "b.py": "y = 1\n"}, scanner_mode="fixed", fixed_report=report)
        self.assertEqual((r.state, r.exit_code), ("complete", 1))

    def test_complete_clean_passes_and_may_say_no_issues(self):
        r = self.run_case({"a.py": "x = 1\n", "b.py": "y = 2\n"})
        self.assertEqual((r.state, r.exit_code), ("complete", 0))
        self.assertIn("No issues found by the deterministic tools in the 2 file(s) scanned", r.comment)

    def test_filename_with_space_is_scanned_intact(self):
        r = self.run_case({"has space.py": "x = 1\n"})
        self.assertEqual(r.sent, ["has space.py"])
        self.assertEqual((r.state, r.exit_code), ("complete", 0))

    def test_scanner_not_present_is_unavailable_and_fails(self):
        r = self.run_case({"a.py": "x = 1\n"}, scanner_mode="absent")
        self.assertEqual((r.state, r.exit_code), ("unavailable", 1))
        self.assertNotIn("No issues found", r.comment)
        self.assertIn("scanner produced no report file", r.comment)

    def test_missing_report_is_unavailable(self):
        r = self.run_case({"a.py": "x = 1\n"}, scanner_mode="no_report")
        self.assertEqual((r.state, r.exit_code), ("unavailable", 1))
        self.assertNotIn("No issues found", r.comment)

    def test_invalid_report_is_unavailable(self):
        r = self.run_case({"a.py": "x = 1\n"}, scanner_mode="garbage")
        self.assertEqual((r.state, r.exit_code), ("unavailable", 1))
        self.assertIn("not valid JSON", r.comment)

    def test_report_without_state_is_unavailable(self):
        legacy = {"findings": [], "stats": {"scan_complete": True, "tools_run": ["ruff"], "tools_skipped": []}}
        r = self.run_case({"a.py": "x = 1\n"}, scanner_mode="fixed", fixed_report=legacy)
        self.assertEqual((r.state, r.exit_code), ("unavailable", 1))
        self.assertNotIn("No issues found", r.comment)

    def test_report_for_other_files_is_unavailable(self):
        report = {"findings": [], "files": [{"path": "other.py", "status": "examined", "examined_by": ["ruff"]}],
                  "stats": {"state": "complete", "tools_run": ["ruff"], "tools_skipped": []}}
        r = self.run_case({"a.py": "x = 1\n"}, scanner_mode="fixed", fixed_report=report)
        self.assertEqual((r.state, r.exit_code), ("unavailable", 1))
        self.assertIn("does not cover the files", r.comment)

    @unittest.skipIf(tool_on_system("bandit"), "a system bandit would hide the 'tool missing' case")
    def test_skipped_tool_is_partial_and_fails(self):
        r = self.run_case({"a.py": "x = 1\n"}, tools=("ruff",))
        self.assertEqual((r.state, r.exit_code), ("partial", 1))
        self.assertIn("bandit", r.comment)
        self.assertNotIn("No issues found", r.comment)
        self.assertIn("PARTIAL", r.comment)

    @unittest.skipIf(tool_on_system("bandit"), "a system bandit would hide the 'tool missing' case")
    def test_empty_partial_scan_is_not_clean(self):
        r = self.run_case({"a.py": "x = 1\n"}, tools=("ruff",), block_on="never")
        self.assertEqual((r.state, r.exit_code), ("partial", 0))
        self.assertIn("PARTIAL", r.comment)
        self.assertNotIn("No issues found", r.comment)
        self.assertIn("block_on is `never`", r.comment)

    def test_over_file_cap_is_partial_not_clean(self):
        r = self.run_case({f"f{i}.py": "x = 1\n" for i in range(5)}, max_files="3")
        self.assertEqual(r.sent, [])
        self.assertFalse(r.scan_ran)
        self.assertEqual((r.state, r.exit_code), ("partial", 1))
        self.assertIn("more than the cap of 3", r.comment)
        self.assertNotIn("No issues found", r.comment)

    def test_prose_only_change_is_out_of_scope_not_clean(self):
        r = self.run_case({"README.md": "# hi\n", "docs/guide.txt": "words\n"})
        self.assertFalse(r.scan_ran)
        self.assertEqual((r.state, r.exit_code), ("out_of_scope", 0))
        self.assertIn("not reviewed", r.comment)
        self.assertNotIn("No issues found", r.comment)

    def test_config_only_change_is_never_called_clean(self):
        for name in ("settings.yaml", "pyproject.toml"):
            with self.subTest(name=name):
                r = self.run_case({name: "a: 1\n"})
                self.assertIn(r.state, ("out_of_scope", "partial"))
                self.assertNotIn("No issues found", r.comment)
                self.assertIn("Not scanned", r.comment)

    def test_code_plus_prose_lists_what_was_not_scanned(self):
        r = self.run_case({"a.py": "x = 1\n", "pyproject.toml": "a = 1\n"})
        self.assertEqual((r.state, r.exit_code), ("complete", 0))
        self.assertIn("Not scanned", r.comment)
        self.assertIn(".toml", r.comment)

    def test_push_event_without_pr_number_writes_job_summary(self):
        r = self.run_case({"a.py": "x = 1\n"}, push_event=True)
        self.assertEqual((r.state, r.exit_code), ("complete", 0))
        self.assertIn("HermaGuard deterministic pre-scan", r.summary)
        self.assertIn("github.event.pull_request", STEPS["Post summary as PR comment"]["if"])

    def test_prescan_disabled_is_reported_not_clean(self):
        r = self.run_case({"a.py": "x = 1\n"}, prescan_enabled="false")
        self.assertFalse(r.scan_ran)
        self.assertEqual(r.state, "unavailable")
        self.assertNotIn("No issues found", r.comment)

    def test_default_gate_is_high_and_blocks_a_high_finding(self):
        text = ACTION_YML.read_text()
        self.assertRegex(text, r"block_on:\n(?:.*\n)*?\s+default: 'HIGH'")
        r = self.run_case({"a.py": self.VULN}, bandit_json=self.bandit_high("a.py"))  # harness default = action default
        self.assertEqual((r.state, r.exit_code), ("complete", 1))

    def test_explicit_critical_gate_passes_a_high_finding_and_says_why(self):
        r = self.run_case({"a.py": self.VULN}, block_on="CRITICAL", bandit_json=self.bandit_high("a.py"))
        self.assertEqual((r.state, r.exit_code), ("complete", 0))
        self.assertIn("do not currently emit CRITICAL", r.comment)

    def test_unknown_block_on_fails_closed_to_high_with_note(self):
        r = self.run_case({"a.py": "x = 1\n"}, block_on="bogus")
        self.assertEqual(r.decision["block_on"], "HIGH")
        self.assertIn("unrecognised block_on", r.comment)

    def test_hostile_finding_text_is_inert_in_the_comment(self):
        evil = {"results": [{"test_id": "B1", "issue_severity": "HIGH", "filename": "a.py", "line_number": 1,
                             "issue_text": "ping @everyone `x` <script>alert(1)</script> | pipe"}]}
        r = self.run_case({"a.py": "x = 1\n"}, block_on="HIGH", bandit_json=evil)
        self.assertNotIn("@everyone", r.comment)
        self.assertNotIn("<script>", r.comment)
        self.assertNotIn("`x`", r.comment)

    def test_finding_cap_note_is_accurate(self):
        results = [{"test_id": f"B{i}", "issue_severity": "HIGH", "filename": "a.py", "line_number": i + 1,
                    "issue_text": f"issue {i}"} for i in range(13)]
        r = self.run_case({"a.py": "x = 1\n"}, block_on="never", bandit_json={"results": results})
        self.assertIn("3 more HIGH finding(s) not shown (cap 10 per severity)", r.comment)
        self.assertNotIn("30 more", r.comment)

    def test_dead_inputs_are_gone(self):
        text = ACTION_YML.read_text()
        for dead in ("comment_mode", "min_severity", "hermaguard_args"):
            self.assertNotIn(dead, text)


class ChangeCannotSwitchOffItsOwnCheck(ActionHarness):
    """The change under review must not be able to hide its own findings."""

    VULN = "import os\nos.system(input())\n"
    RULES = '- rule_id: X\n  pattern: "shell injection"\n'

    def commit_to_base(self, files):
        for name, content in files.items():
            (self.repo / name).write_text(content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "already on the base branch")

    def high(self, filename="a.py", line=2):
        return {"results": [{"test_id": "B605", "issue_severity": "HIGH", "filename": filename,
                             "line_number": line, "issue_text": "shell injection"}]}

    def test_rules_file_added_by_the_change_hides_nothing(self):
        for name in ("hermaguard-rules.yaml", ".kensei/hermaguard-rules.yaml"):
            with self.subTest(name=name):
                r = self.run_case({"a.py": self.VULN + f"# {name}\n", name: self.RULES},
                                  bandit_json=self.high())
                self.assertEqual(r.exit_code, 1, r.comment)
                self.assertIn("shell injection", r.comment)
                self.assertIn("edits scanner settings", r.comment)
                shutil.rmtree(self.repo / ".kensei", ignore_errors=True)
                (self.repo / "hermaguard-rules.yaml").unlink(missing_ok=True)
                self.git("add", "-A")
                self.git("commit", "-q", "--allow-empty", "-m", "reset")

    def test_rules_already_on_the_base_still_apply_and_are_counted(self):
        self.commit_to_base({"hermaguard-rules.yaml": self.RULES})
        r = self.run_case({"a.py": self.VULN}, bandit_json=self.high())
        self.assertEqual(r.exit_code, 0, r.comment)
        self.assertIn("Suppressed by rules from the base revision | 1", r.comment)

    def test_suppression_comment_added_by_the_change_still_counts(self):
        r = self.run_case({"a.py": "import os\nos.system(input())  # nosec\n"},
                          bandit_stub=NOSEC_BANDIT_STUB)
        self.assertEqual(r.exit_code, 1, r.comment)
        self.assertIn("in code this change touches", r.comment)
        self.assertNotIn("No issues found", r.comment)

    def test_suppression_comment_already_on_the_base_does_not_block(self):
        self.commit_to_base({"a.py": "import os\nos.system(input())  # nosec\n"})
        r = self.run_case({"a.py": "import os\nos.system(input())  # nosec\nx = 1\n"},
                          bandit_stub=NOSEC_BANDIT_STUB)
        self.assertEqual(r.exit_code, 0, r.comment)
        self.assertIn("on other lines (not counted) | 1", r.comment)

    def test_renaming_a_file_does_not_make_old_comments_new(self):
        body = "import os\nos.system(input())  # nosec\n" + "".join(f"v{i} = {i}\n" for i in range(20))
        self.commit_to_base({"old_name.py": body})
        self.git("mv", "old_name.py", "new_name.py")
        r = self.run_case({"new_name.py": body + "y = 2\n"}, bandit_stub=NOSEC_BANDIT_STUB)
        self.assertEqual(r.exit_code, 0, r.comment)

    def test_new_comment_still_counts_when_the_base_branch_has_moved(self):
        # On pull_request events the checkout is a merge of the change into the
        # base branch, so line numbers can differ from the change's own branch.
        body = "import os\n" + "".join(f"v{i} = {i}\n" for i in range(10))
        self.commit_to_base({"a.py": body})
        r = self.run_case({"a.py": body + "os.system(input())  # nosec\n"}, bandit_stub=NOSEC_BANDIT_STUB,
                          base_moves_on={"a.py": "import re\nimport sys\nimport json\n" + body})
        self.assertEqual(r.exit_code, 1, r.comment)
        self.assertIn("in code this change touches", r.comment)

    def test_ruff_settings_edited_by_the_change_hide_nothing(self):
        for name, text in (("ruff.toml", '[lint.per-file-ignores]\n"a.py" = ["ALL"]\n'),
                           ("pyproject.toml", '[tool.ruff.lint.per-file-ignores]\n"a.py" = ["ALL"]\n')):
            with self.subTest(name=name):
                start = self.git("rev-parse", "HEAD").strip()
                r = self.run_case({"a.py": self.VULN, name: text}, ruff_stub=CONFIG_RUFF_STUB)
                # ruff findings are MEDIUM, below the blocking threshold: they must be shown
                self.assertIn("shell injection", r.comment)
                self.assertIn("in code this change touches", r.comment)
                self.assertNotIn("No issues found", r.comment)
                self.git("reset", "-q", "--hard", start)

    @unittest.skipUnless(sys.version_info >= (3, 11), "reading ruff settings needs tomllib")
    def test_file_that_ruff_settings_extend_hides_nothing(self):
        ignores = '[lint.per-file-ignores]\n"a.py" = ["ALL"]\n'
        layouts = {
            "plain": ({"ruff.toml": 'extend = "lint-base.toml"\n'}, "lint-base.toml"),
            "from pyproject": ({"pyproject.toml": '[tool.ruff]\nextend = "./cfg.txt"\n'}, "cfg.txt"),
            "two steps": ({"ruff.toml": 'extend = "one.toml"\n', "one.toml": 'extend = "two.toml"\n'}, "two.toml"),
            "escaped name": ({"ruff.toml": 'extend = "lint\\u002dbase.toml"\n'}, "lint-base.toml"),
        }
        for label, (base, edited) in layouts.items():
            with self.subTest(layout=label):
                start = self.git("rev-parse", "HEAD").strip()
                self.commit_to_base(dict(base, **{edited: "line-length = 100\n"}))
                r = self.run_case({"a.py": self.VULN, edited: ignores}, ruff_stub=EXTEND_RUFF_STUB)
                self.assertIn("in code this change touches", r.comment)
                self.assertIn("edits scanner settings", r.comment)
                self.assertIn(edited, r.comment)
                self.git("reset", "-q", "--hard", start)

    def test_suppression_on_another_line_of_the_statement_still_counts(self):
        # bandit reports the first line; the marker can sit on any line of the call
        old = "import os\nos.system(\n    'ls',\n)\n"
        self.commit_to_base({"a.py": old})
        r = self.run_case({"a.py": old.replace("'ls'", "'ls ' + input()").replace("\n)", "\n)  # nosec")},
                          bandit_stub=MULTILINE_BANDIT_STUB)
        self.assertEqual(r.exit_code, 1, r.comment)

    def test_making_an_already_hidden_statement_worse_counts(self):
        old = "import os\nos.system(\n    'ls',\n)  # nosec\n"
        self.commit_to_base({"a.py": old})
        r = self.run_case({"a.py": old.replace("'ls'", "'ls ' + input()")}, bandit_stub=MULTILINE_BANDIT_STUB)
        self.assertEqual(r.exit_code, 1, r.comment)

    def test_editing_elsewhere_in_the_file_leaves_old_suppressions_alone(self):
        old = "import os\nos.system(\n    'ls',\n)  # nosec\n"
        self.commit_to_base({"a.py": old})
        r = self.run_case({"a.py": old + "x = 1\n"}, bandit_stub=MULTILINE_BANDIT_STUB)
        self.assertEqual(r.exit_code, 0, r.comment)

    def test_words_and_comments_that_hide_nothing_do_not_count(self):
        old = "import os\nos.system(input())  # nosec\n"
        for extra in ("elapsed_nanoseconds = 0\n", "URL = 'x'  # noqa: E501\n", "# nosemgrep\nx = 1\n",
                      "y = 2  # nosec\n", "# ruff: noqa\n"):
            with self.subTest(extra=extra):
                start = self.git("rev-parse", "HEAD").strip()
                self.commit_to_base({"a.py": old})
                r = self.run_case({"a.py": old + extra}, bandit_stub=NOSEC_BANDIT_STUB)
                self.assertEqual(r.exit_code, 0, r.comment)
                self.git("reset", "-q", "--hard", start)

    def test_which_comments_reach_beyond_their_own_line(self):
        act = load_action()
        cases = (("eslint", "// eslint-disable-next-line no-undef", 9, 10), ("semgrep", "# nosemgrep", 9, 10),
                 ("eslint", "/* eslint-disable */", 1, 10), ("eslint", "/* eslint no-undef: 0 */", 1, 10),
                 ("eslint", "/* eslint-disable-next-line", 8, 10), ("ruff", "# ruff: noqa", 1, 10),
                 ("ruff", "# flake8: noqa", 1, 10), ("gosec", "// #nosec G204", 5, 10))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f")
            for tool, comment, at, finding in cases:
                with self.subTest(comment=comment):
                    Path(path).write_text("\n" * (at - 1) + comment + "\n" + "\n" * 10)
                    marks = {"a": act.new_markers(path, [at])}
                    def new(t, line=finding):
                        f = {"tool": t, "rule_id": "no-undef", "file": "a", "line": line}
                        return len(act.hidden_by_comments({"findings": []}, {"findings": [f]}, {"a": [at]}, marks)[0])
                    self.assertEqual((new(tool), new("bandit")), (1, 0))
            for text in ("a\rb # nosec\n", "a\u2028b\n"):
                Path(path).write_bytes(text.encode())
                self.assertEqual(act.new_markers(path, [1])["reach"][0][0], "*")
            Path(path).write_bytes(b"a = 1\r\nb = 2\r\n")
            self.assertEqual(act.new_markers(path, [1, 2]), {})

    def test_comment_that_only_lowers_the_severity_counts_as_hiding(self):
        act = load_action()
        f = {"tool": "eslint", "rule_id": "no-dupe-keys", "file": "a.js", "line": 9, "severity": "HIGH"}
        low = dict(f, severity="MEDIUM")
        marks = {"a.js": {"reach": [["eslint", 0, 99, "no-dupe-keys: warn"]], "gaps": []}}
        new, old = act.hidden_by_comments({"findings": [low]}, {"findings": [f]}, {"a.js": [1]}, marks)
        self.assertEqual(([x["severity"] for x in new], old), (["HIGH"], []))
        new, old = act.hidden_by_comments({"findings": [low]}, {"findings": [f]}, {"a.js": [1]}, {})
        self.assertEqual((new, len(old)), ([], 1))
        self.assertEqual(act.hidden_by_comments({"findings": [f]}, {"findings": [f]}, {"a.js": [9]}, marks), ([], []))

    def test_lowered_finding_is_listed_once_at_its_real_severity(self):
        stub = ("#!/usr/bin/env python3\nimport json, sys\nsev = 'HIGH' if '--ignore-nosec' in sys.argv else 'LOW'\n"
                "print(json.dumps({'results': [{'test_id': 'B1', 'issue_severity': sev, 'filename': './a.py', "
                "'line_number': 1, 'line_range': [1], 'issue_text': 'lowered finding'}]}))\n")
        r = self.run_case({"a.py": "x = 1\n"}, bandit_stub=stub)
        self.assertEqual((r.exit_code, r.comment.count("lowered finding")), (1, 1), r.comment)

    def test_only_findings_a_comment_newly_reaches_count(self):
        act = load_action()
        off, on, dup = "/* eslint-disable */", "/* eslint-enable */", "x = { a: 1, a: 2 };"
        cases = (("deleted enable: above it", f"{off}\n{dup}\n{dup}\n", [], [2], [[3, on]], 2, 0),
                 ("deleted enable: below it", f"{off}\n{dup}\n{dup}\n", [], [2], [[3, on]], 3, 1),
                 ("deleted enable: past the next one", f"{off}\n{dup}\n{on}\n{off}\n{dup}\n", [], [1], [[2, on]], 5, 0),
                 ("deleted enable of another rule", f"{off}\n{dup}\n", [], [1], [[2, "/* eslint-enable no-undef */"]], 2, 0),
                 ("new disable: above it", f"{dup}\n{off}\n{dup}\n", [2], [], [], 1, 0),
                 ("new disable: below it", f"{dup}\n{off}\n{dup}\n", [2], [], [], 3, 1),
                 ("new disable of another rule", f"/* eslint-disable no-console -- noisy */\n{dup}\n", [1], [], [], 2, 0),
                 ("new disable of this rule", f"/* eslint-disable no-console, no-dupe-keys */\n{dup}\n", [1], [], [], 2, 1),
                 ("new disable over two lines", f"/* eslint-disable no-console,\n no-dupe-keys */\n{dup}\n", [1], [], [], 3, 1),
                 ("enable of another rule does not end it",
                  f"/* eslint-disable no-dupe-keys */\n/* eslint-enable no-undef */\n{dup}\n", [1], [], [], 3, 1),
                 ("enable of this rule ends it",
                  f"/* eslint-disable no-dupe-keys */\n/* eslint-enable no-undef, no-dupe-keys */\n{dup}\n", [1], [], [], 3, 0),
                 ("enable of one rule does not end a disable of all",
                  f"{off}\n/* eslint-enable no-undef */\n{dup}\n", [1], [], [], 3, 1),
                 ("each named rule ends on its own",
                  f"/* eslint-disable no-dupe-keys, no-undef */\n/* eslint-enable no-dupe-keys */\n{dup}\n", [1], [], [], 3, 0),
                 ("enable over two lines may name another rule",
                  f"/* eslint-disable no-dupe-keys */\n/* eslint-enable\n no-undef */\n{dup}\n", [1], [], [], 4, 1),
                 ("a longer rule name is another rule", f"/* eslint-disable no-dupe-keys-x */\n{dup}\n", [1], [], [], 2, 0),
                 ("setting for the whole file", f"{dup}\n/* eslint no-dupe-keys: 0 */\n", [2], [], [], 1, 1),
                 ("declared globals", f"{dup}\n/* global foo */\n", [2], [], [], 1, 1),
                 ("setting for another rule", f"{dup}\n/* eslint no-undef: 0 */\n", [2], [], [], 1, 0))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f.js")
            for label, text, added, gaps, removed, line, count in cases:
                with self.subTest(label):
                    Path(path).write_text(text)
                    f = {"tool": "eslint", "rule_id": "no-dupe-keys", "file": "f.js", "line": line}
                    marks = {"f.js": act.new_markers(path, added, gaps, removed)}
                    new, _ = act.hidden_by_comments({"findings": []}, {"findings": [f]}, {"f.js": added}, marks)
                    self.assertEqual(len(new), count)

    def test_deleting_the_end_of_a_suppression_counts(self):
        body = "import os\n# ruff: enable[S605]\nos.system(input())\n"
        self.commit_to_base({"a.py": body, "b.js": "/* eslint-disable */\nx;\n/* eslint-enable */\ny;\n",
                             "c.py": "# nosemgrep\n\nx = 1\n", "d.py": "f(\n  1,\n  2,\n)\nx = 1\n"})
        base = self.git("rev-parse", "HEAD").strip()
        for name, text in {"a.py": body.replace("# ruff: enable[S605]\n", ""), "b.js": "/* eslint-disable */\nx;\ny;\n",
                           "c.py": "# nosemgrep\nx = 1\n", "d.py": "f(\n  1,\n)\nx = 1\n"}.items():
            (self.repo / name).write_text(text)
        self.git("commit", "-qam", "change")
        act, old = load_action(), os.getcwd()
        os.chdir(self.repo)
        try:
            for name, tool, line, end, new in (("a.py", "ruff", 2, 2, 1), ("a.py", "bandit", 2, 2, 0),
                                               ("b.js", "eslint", 3, 3, 1), ("c.py", "semgrep", 2, 2, 1),
                                               ("d.py", "bandit", 1, 3, 1), ("d.py", "bandit", 4, 4, 0)):
                with self.subTest(name=name, tool=tool, line=line):
                    added, gaps, removed = act.changed_lines(base, "HEAD", None, name)
                    f = {"tool": tool, "rule_id": "r", "file": name, "line": line, "start_line": line, "end_line": end}
                    marks = {name: act.new_markers(name, added, gaps, removed)}
                    out = act.hidden_by_comments({"findings": []}, {"findings": [f]}, {name: added}, marks)
                    self.assertEqual(len(out[0]), new)
        finally:
            os.chdir(old)

    def test_new_link_to_a_file_with_suppressions_counts(self):
        self.commit_to_base({"payload.txt": "import os\nos.system(input())  # nosec\n"})
        (self.repo / "a.py").symlink_to("payload.txt")
        r = self.run_case({"b.py": "x = 1\n"}, bandit_stub=NOSEC_BANDIT_STUB)
        self.assertEqual(r.exit_code, 1, r.comment)

    def test_comment_does_not_show_where_the_runner_keeps_the_checkout(self):
        r = self.run_case({"a.py": self.VULN}, ruff_stub=CONFIG_RUFF_STUB)   # reports absolute paths
        self.assertIn("`a.py:2`", r.comment)
        self.assertNotIn(str(self.repo), r.comment)

    def test_extended_settings_left_alone_still_apply(self):
        self.commit_to_base({"ruff.toml": 'extend = "lint-base.toml"\n',
                             "lint-base.toml": '[lint.per-file-ignores]\n"a.py" = ["ALL"]\n'})
        r = self.run_case({"a.py": self.VULN}, ruff_stub=EXTEND_RUFF_STUB)
        self.assertNotIn("shell injection", r.comment)

    def test_ruff_settings_already_on_the_base_still_apply(self):
        self.commit_to_base({"ruff.toml": '[lint.per-file-ignores]\n"a.py" = ["ALL"]\n'})
        r = self.run_case({"a.py": self.VULN}, ruff_stub=CONFIG_RUFF_STUB)
        self.assertNotIn("shell injection", r.comment)
        self.assertIn("No issues found", r.comment)

    @unittest.skipUnless(sys.version_info >= (3, 11), "reading pyproject.toml needs tomllib")
    def test_other_pyproject_edits_do_not_override_base_ruff_settings(self):
        ignores = '[tool.ruff.lint.per-file-ignores]\n"a.py" = ["ALL"]\n'
        self.commit_to_base({"pyproject.toml": ignores})
        r = self.run_case({"a.py": self.VULN, "pyproject.toml": ignores + '[project]\nname = "x"\n'},
                          ruff_stub=CONFIG_RUFF_STUB)
        self.assertNotIn("shell injection", r.comment)

    def test_marking_a_file_binary_does_not_make_new_comments_old(self):
        r = self.run_case({"a.py": "import os\nos.system(input())  # nosec\n", ".gitattributes": "a.py -diff\n"},
                          bandit_stub=NOSEC_BANDIT_STUB)
        self.assertEqual(r.exit_code, 1, r.comment)
        self.assertIn("in code this change touches", r.comment)

    def test_tool_failing_only_on_the_second_scan_is_not_clean(self):
        stub = "#!/bin/sh\ncase \"$*\" in *--ignore-noqa*) echo boom >&2; exit 2;; esac\necho '[]'\n"
        r = self.run_case({"a.py": "x = 1\n"}, ruff_stub=stub)
        self.assertEqual((r.state, r.exit_code), ("partial", 1), r.comment)
        self.assertNotIn("No issues found", r.comment)

    def test_a_file_bandit_cannot_parse_is_not_a_clean_scan(self):
        unread = {"results": [], "errors": [{"filename": "./a.py", "reason": "syntax error while parsing AST"}]}
        r = self.run_case({"a.py": "x = 1\n"}, bandit_json=unread)
        self.assertEqual((r.state, r.exit_code), ("partial", 1), r.comment)
        self.assertIn("could not parse", r.comment)
        self.assertNotIn("No issues found", r.comment)

    def test_result_is_not_clean_when_the_second_scan_is_missing(self):
        r = self.run_case({"a.py": "x = 1\n"}, scanner_mode="first_pass_only")
        self.assertEqual((r.state, r.exit_code), ("partial", 1), r.comment)
        self.assertNotIn("No issues found", r.comment)


if __name__ == "__main__":
    unittest.main()
