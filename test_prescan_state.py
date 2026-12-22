"""Scanner result-state tests (C1): per-file records and the four states."""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent
SCANNER = ROOT / "tools" / "hermaguard-prescan" / "hermaguard-prescan.py"


def load():
    spec = importlib.util.spec_from_file_location("prescan_state", SCANNER)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["prescan_state"] = mod
    spec.loader.exec_module(mod)
    return mod


class DeriveState(unittest.TestCase):
    mod = load()

    def call(self, **kw):
        base = dict(requested=2, in_scope=2, examined_in_scope=2, missing=0, tools_skipped=[])
        base.update(kw)
        return self.mod.derive_state(**base)

    def test_table(self):
        self.assertEqual(self.call(), "complete")
        self.assertEqual(self.call(requested=0, in_scope=0, examined_in_scope=0), "out_of_scope")
        self.assertEqual(self.call(in_scope=0, examined_in_scope=0), "out_of_scope")
        self.assertEqual(self.call(in_scope=0, examined_in_scope=0, missing=1), "unavailable")
        self.assertEqual(self.call(examined_in_scope=0), "unavailable")
        self.assertEqual(self.call(tools_skipped=["bandit"]), "partial")
        self.assertEqual(self.call(missing=1), "partial")
        self.assertEqual(self.call(examined_in_scope=1), "partial")


class RunPrescanStates(unittest.TestCase):
    mod = load()

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)

    def mk(self, name, text="x = 1\n"):
        path = os.path.join(self.d.name, name)
        Path(path).write_text(text)
        return path

    def run_with(self, files, *, installed=("ruff", "bandit"), restrict=None, run_err=None):
        ok = mock.Mock(returncode=0, stdout="[]", stderr="")

        def fake_find(name):
            return f"/stub/{name}" if name in installed else None

        def fake_run_tool(tool, fl, tmp):
            if run_err and tool["name"] in run_err:
                return run_err[tool["name"]], []
            return None, []

        with mock.patch.object(self.mod, "find_tool", side_effect=fake_find), \
             mock.patch.object(self.mod, "run_tool", side_effect=fake_run_tool) as rt:
            out = self.mod.run_prescan(files, restrict)
        return out, rt

    def test_complete_has_per_file_records(self):
        a, b = self.mk("a.py"), self.mk("b.py")
        out, _ = self.run_with([a, b])
        st = out["stats"]
        self.assertEqual(st["state"], "complete")
        self.assertTrue(st["scan_complete"])
        self.assertEqual(st["files_examined"], 2)
        self.assertEqual({r["path"]: r["examined_by"] for r in out["files"]},
                         {a: ["bandit", "ruff"], b: ["bandit", "ruff"]})

    def test_missing_file_is_recorded_and_makes_scan_partial(self):
        a = self.mk("a.py")
        ghost = os.path.join(self.d.name, "ghost.py")
        out, _ = self.run_with([a, ghost])
        rec = {r["path"]: r for r in out["files"]}
        self.assertEqual(rec[ghost]["status"], "missing")
        self.assertEqual(out["stats"]["state"], "partial")
        self.assertFalse(out["stats"]["scan_complete"])
        self.assertEqual(out["stats"]["files_missing"], 1)

    def test_space_separated_string_is_one_missing_file_never_a_clean_scan(self):
        # What the old Action sent. It must no longer read as "scanned, nothing found".
        self.mk("a.py"), self.mk("b.py")
        out, _ = self.run_with(["a.py b.py"])
        self.assertEqual(out["stats"]["state"], "unavailable")
        self.assertEqual(out["files"][0]["status"], "missing")

    def test_only_missing_files_is_unavailable(self):
        out, _ = self.run_with([os.path.join(self.d.name, "nope.py")])
        self.assertEqual(out["stats"]["state"], "unavailable")

    def test_readme_only_is_out_of_scope(self):
        out, rt = self.run_with([self.mk("README.md")])
        self.assertEqual(out["stats"]["state"], "out_of_scope")
        self.assertEqual(out["files"][0]["status"], "unsupported")
        self.assertFalse(out["stats"]["scan_complete"])

    def test_unsupported_file_next_to_python_is_reported_not_hidden(self):
        a, rb = self.mk("a.py"), self.mk("tool.rb", "puts 1\n")
        out, _ = self.run_with([a, rb])
        rec = {r["path"]: r for r in out["files"]}
        self.assertEqual(rec[rb]["status"], "unsupported")
        self.assertIn("no tool configured for .rb", rec[rb]["reason"])
        self.assertEqual(out["stats"]["files_unsupported"], 1)
        self.assertEqual(out["stats"]["state"], "complete")  # the in-scope file was fully examined

    def test_tool_missing_is_partial_with_reason(self):
        a = self.mk("a.py")
        out, _ = self.run_with([a], installed=("ruff",))
        self.assertEqual(out["stats"]["state"], "partial")
        self.assertIn("bandit", out["stats"]["tools_skipped"])
        self.assertEqual(out["files"][0]["examined_by"], ["ruff"])

    def test_no_tools_at_all_is_unavailable(self):
        a = self.mk("a.py")
        out, _ = self.run_with([a], installed=())
        self.assertEqual(out["stats"]["state"], "unavailable")
        self.assertEqual(out["files"][0]["status"], "not_examined")
        self.assertIn("not installed", out["files"][0]["reason"])

    def test_tool_error_is_partial(self):
        a = self.mk("a.py")
        out, _ = self.run_with([a], run_err={"bandit": "bandit timed out"})
        self.assertEqual(out["stats"]["state"], "partial")
        self.assertTrue(any("bandit timed out" in s for s in out["stats"]["tools_skipped"]))

    def test_restrict_excludes_other_languages_as_unsupported(self):
        go = self.mk("m.go", "package m\n")
        out, _ = self.run_with([go], restrict=["bandit", "ruff"])
        self.assertEqual(out["stats"]["state"], "out_of_scope")
        self.assertIn("excluded by --tools", out["files"][0]["reason"])

    def test_every_extension_group_gets_its_tool(self):
        # Regression: eslint is configured for .ts, .tsx and .js. Deduping by tool
        # name used to run it for the first group only, silently skipping the rest.
        ts, tsx, js = self.mk("a.ts"), self.mk("b.tsx"), self.mk("c.js")
        out, rt = self.run_with([ts, tsx, js], installed=("eslint", "semgrep"))
        examined = {r["path"]: r["examined_by"] for r in out["files"]}
        for path in (ts, tsx, js):
            self.assertIn("eslint", examined[path], path)
        ran = [(c.args[0]["name"], tuple(sorted(os.path.basename(f) for f in c.args[1])))
               for c in rt.call_args_list]
        self.assertIn(("eslint", ("a.ts",)), ran)
        self.assertIn(("eslint", ("b.tsx",)), ran)
        self.assertIn(("eslint", ("c.js",)), ran)

    def test_tools_flag_is_honoured_for_generic_semgrep(self):
        a = self.mk("a.py")
        out, rt = self.run_with([a], installed=("ruff", "semgrep"), restrict=["ruff"])
        self.assertNotIn("semgrep", [c.args[0]["name"] for c in rt.call_args_list])
        self.assertEqual(out["stats"]["state"], "complete")

    def test_cli_exit_codes_unchanged_and_state_written(self):
        a = self.mk("a.py")
        out_path = os.path.join(self.d.name, "o.json")
        argv = ["hermaguard-prescan", "--files", a, "--output", out_path]
        with mock.patch.object(self.mod, "find_tool", return_value=None), \
             mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as raised:
            self.mod.main()
        self.assertEqual(raised.exception.code, 1)
        data = json.loads(Path(out_path).read_text())
        self.assertEqual(data["stats"]["state"], "unavailable")
        self.assertFalse(data["stats"]["scan_complete"])

    def test_empty_list_cli_writes_out_of_scope(self):
        out_path = os.path.join(self.d.name, "o.json")
        argv = ["hermaguard-prescan", "--files", "", "--output", out_path]
        with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit):
            self.mod.main()
        data = json.loads(Path(out_path).read_text())
        self.assertEqual(data["stats"]["state"], "out_of_scope")
        self.assertEqual(data["files"], [])


class UnreadableOutput(unittest.TestCase):
    """A tool that exits cleanly without reading a file has not cleared it."""

    mod = load()

    def run_tool(self, name, stdout, returncode=0, stderr=""):
        tool = {"name": name, "parse": f"_parse_{name}", "build_cmd": lambda files, tmp: [name, *files]}
        done = subprocess.CompletedProcess([name], returncode, stdout, stderr)
        with mock.patch.object(self.mod, "find_tool", return_value="/bin/true"), \
                mock.patch.object(self.mod.subprocess, "run", return_value=done):
            return self.mod.run_tool(tool, ["a.x"], "/tmp")

    def test_output_that_is_not_json_is_an_error(self):
        for name in ("bandit", "semgrep", "gosec", "eslint", "ruff"):
            for text in ("Traceback: boom", "{", "3"):
                with self.subTest(tool=name, text=text):
                    self.assertTrue(self.run_tool(name, text)[0])

    def test_empty_output_is_an_error_except_for_quiet_gosec(self):
        for name in ("bandit", "semgrep", "eslint"):
            with self.subTest(tool=name):
                self.assertTrue(self.run_tool(name, "")[0])
        self.assertIsNone(self.run_tool("gosec", "")[0])

    def test_files_the_tool_could_not_read_are_named_and_findings_kept(self):
        hit = {"check_id": "r", "path": "b.ts", "start": {"line": 1}, "extra": {"severity": "ERROR"}}
        err, found = self.run_tool("semgrep", json.dumps(
            {"results": [hit], "errors": [{"level": "warn", "type": ["PartialParsing", []], "path": "a.ts"}]}))
        self.assertIn("a.ts", err)
        self.assertEqual(len(found), 1)
        err, _ = self.run_tool("gosec", json.dumps(
            {"Issues": [], "Golang errors": {"/w/a.go": [{"line": 1, "error": "expected"}]}}))
        self.assertIn("a.go", err)
        err, _ = self.run_tool("eslint", json.dumps(
            [{"filePath": "/w/a.js", "messages": [{"fatal": True, "severity": 2, "message": "Parsing error"}]}]))
        self.assertIn("a.js", err)

    def test_files_a_tool_left_out_are_unread(self):
        for name, text in (("bandit", '{"results": [], "errors": [], "metrics": {"_totals": {}}}'),
                           ("semgrep", '{"results": [], "errors": [], "paths": {"scanned": ["other.x"]}}'),
                           ("eslint", "[]"),
                           ("eslint", '[{"filePath": "a.x", "messages": [{"message": "File ignored because of x"}]}]')):
            with self.subTest(tool=name, text=text):
                err, _ = self.run_tool(name, text)
                self.assertIn("a.x", err or "")
        for name, text in (("bandit", '{"results": [], "errors": [], "metrics": {"././a.x": {}, "_totals": {}}}'),
                           ("semgrep", '{"results": [], "errors": [], "paths": {"scanned": ["a.x"]}}')):
            with self.subTest(tool=name, text=text):
                self.assertEqual(self.run_tool(name, text), (None, []))

    def test_file_ruff_could_not_lint_is_unread(self):
        err, _ = self.run_tool("ruff", "[]", stderr="warning: Failed to lint a.x: stream did not contain valid UTF-8\n")
        self.assertIn("a.x", err or "")

    def test_bandit_is_told_not_to_exclude_folders(self):
        cmd = self.mod.LANGUAGE_TOOLS[".py"][0]["build_cmd"](["CVS/a.py"], "/tmp")
        self.assertEqual(cmd[cmd.index("--exclude") + 1], "")

    def test_findings_survive_when_the_fallback_semgrep_scan_is_incomplete(self):
        hit = {"tool": "semgrep", "rule_id": "r", "severity": "HIGH", "file": "a.go", "line": 1, "message": "m"}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.go")
            Path(path).write_text("package a\n")
            with mock.patch.object(self.mod, "find_tool", side_effect=lambda n: "/x" if n == "semgrep" else None), \
                    mock.patch.object(self.mod, "run_tool", return_value=("semgrep could not parse b.go", [hit])):
                out = self.mod.run_prescan([path])
        self.assertEqual([f["message"] for f in out["findings"]], ["m"])
        self.assertNotEqual(out["stats"]["state"], "complete")

    def test_clean_output_is_still_clean(self):
        for name, text in (("bandit", '{"results": [], "errors": []}'), ("semgrep", '{"results": [], "errors": []}'),
                           ("gosec", '{"Issues": [], "Golang errors": {}}'), ("gosec", '{"Issues": null}'),
                           ("eslint", '[{"filePath": "a.x", "messages": []}]'), ("ruff", "[]")):
            with self.subTest(tool=name, text=text):
                self.assertEqual(self.run_tool(name, text), (None, []))


def eslint_with_parser():
    """The real ESLint, when it and the TypeScript parser are installed together."""
    path = os.environ.get("HERMAGUARD_TEST_ESLINT") or shutil.which("eslint")
    home = Path(os.path.realpath(path)).parents[2] if path else None
    return path if home and (home / "@typescript-eslint" / "parser").is_dir() else None


class RealEslint(unittest.TestCase):
    """The config was once one that current ESLint could not load, and every test used a stand-in."""

    mod = load()

    def scan(self, name, text, **mode):
        with tempfile.TemporaryDirectory() as d:
            old = os.getcwd()
            os.chdir(d)
            try:
                Path(name).parent.mkdir(parents=True, exist_ok=True)
                Path(name).write_text(text)
                find = lambda n: eslint_with_parser() if n == "eslint" else None
                with mock.patch.object(self.mod, "find_tool", side_effect=find):
                    out = self.mod.run_prescan([name], restrict_tools=["eslint"], **mode)
            finally:
                os.chdir(old)
        return out["stats"]["state"], [(f["rule_id"], f["severity"], f["line"]) for f in out["findings"]]

    @unittest.skipUnless(eslint_with_parser(), "needs eslint and @typescript-eslint/parser")
    def test_ordinary_files_scan_clean(self):
        for name, text in (("a.js", "import fs from 'fs';\nconsole.log(fs, process.env.A, document.title);\n"),
                           ("b.js", "const fs = require('fs');\nmodule.exports = { fs };\n"),
                           ("c.js", "export const App = () => <div>{window.name}</div>;\n"),
                           ("d.ts", "export interface A { x: number }\nexport const f = (a: A): string => String(a.x);\n"),
                           ("e.tsx", "export const App = (p: { n: string }) => <b>{p.n}</b>;\n"),
                           (".github/scripts/f.js", "export default 1;\n"),
                           ("g.js", "// eslint-disable-next-line react-hooks/exhaustive-deps\nexport default 1;\n")):
            with self.subTest(name=name):
                self.assertEqual(self.scan(name, text), ("complete", []))

    @unittest.skipUnless(eslint_with_parser(), "needs eslint and @typescript-eslint/parser")
    def test_faults_are_found_and_broken_files_are_not_clean(self):
        for name in ("a.js", "a.ts", "a.tsx"):
            with self.subTest(name=name):
                self.assertEqual(self.scan(name, "export const a = {\n  x: 1,\n  x: 2 };\n"),
                                 ("complete", [("no-dupe-keys", "HIGH", 3)]))
                self.assertNotEqual(self.scan(name, "const = {{;\n")[0], "complete")
        hidden = "// eslint-disable-next-line no-dupe-keys\nexport const a = { x: 1, x: 2 };\n"
        self.assertEqual(self.scan("a.js", hidden), ("complete", []))
        self.assertEqual(self.scan("a.js", hidden, strict=True), ("complete", [("no-dupe-keys", "HIGH", 2)]))

    def test_config_goes_in_a_private_folder(self):
        folders = []
        def fake(tool, files, tmpdir, **mode):
            folders.append((tmpdir, os.stat(tmpdir).st_mode & 0o077))
            return None, []
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.js")
            Path(path).write_text("1;\n")
            with mock.patch.object(self.mod, "find_tool", return_value="/x"), \
                    mock.patch.object(self.mod, "run_tool", side_effect=fake):
                self.mod.run_prescan([path])
        self.assertTrue(folders)
        for folder, others in folders:
            self.assertNotEqual(folder, tempfile.gettempdir())
            self.assertEqual(others, 0)
            self.assertFalse(os.path.exists(folder))


if __name__ == "__main__":
    unittest.main()
