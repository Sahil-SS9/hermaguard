"""hermaguard-proof on real repositories and real test runners."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "tools/hermaguard-proof/hermaguard-proof.py"
spec = importlib.util.spec_from_file_location("hermaguard_proof", SCRIPT)
PROOF = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PROOF)

OLD = "def charge(amount):\n    return -amount\n"
NEW = "def charge(amount):\n    return amount\n"
HEAD = "import unittest\nfrom pay import charge\nclass T(unittest.TestCase):\n"
GOOD = HEAD + "    def test_sign(self):\n        self.assertEqual(charge(5), 5)\n"
WEAK = HEAD + "    def test_type(self):\n        self.assertIsInstance(charge(5), int)\n"
SKIP = HEAD + "    @unittest.skip('later')\n    def test_sign(self):\n        self.assertEqual(charge(5), 5)\n"
COMMAND = ["python3", "-m", "unittest", "tests/test_pay.py"]


class Proof(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name, "repo")
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *args):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        return subprocess.run(["git", "-c", "commit.gpgsign=false", *args], cwd=self.repo, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            path = self.repo / name
            if text is None:
                path.unlink()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def prove(self, change, command=COMMAND, before=None, **options):
        base = self.commit(before or {"pay.py": OLD})
        return PROOF.prove(str(self.repo), base, self.commit(change), command, timeout=60, **options)

    def test_a_test_that_catches_the_fault_is_proven(self):
        out = self.prove({"pay.py": NEW, "tests/test_pay.py": GOOD})
        self.assertEqual((out["verdict"], out["old"]["tests_ran"], out["test_files"]), ("PROVEN", 1, ["tests/test_pay.py"]), out)

    def test_a_test_that_passes_either_way_is_not(self):
        self.assertEqual(self.prove({"pay.py": NEW, "tests/test_pay.py": WEAK})["verdict"], "NOT_PROVEN")

    def test_a_test_that_fails_on_the_new_code(self):
        self.assertEqual(self.prove({"tests/test_pay.py": GOOD})["verdict"], "FAILS")

    def test_tests_that_never_ran_prove_nothing(self):
        self.assertEqual(self.prove({"pay.py": NEW, "tests/test_pay.py": SKIP})["verdict"], "DID_NOT_RUN")
        self.assertEqual(self.prove({"tests/test_pay.py": GOOD}, ["no-such-program"])["verdict"], "DID_NOT_RUN")

    def test_a_change_without_tests(self):
        out = self.prove({"pay.py": NEW})
        self.assertEqual((out["verdict"], "old" in out), ("NO_TESTS", False))

    def test_an_edited_test_replaces_the_old_one_and_deletions_are_named(self):
        before = {"pay.py": OLD, "tests/test_pay.py": WEAK, "tests/test_gone.py": WEAK}
        out = self.prove({"pay.py": NEW, "tests/test_pay.py": GOOD, "tests/test_gone.py": None}, before=before)
        self.assertEqual((out["verdict"], out["deleted_test_files"]), ("PROVEN", ["tests/test_gone.py"]))

    def test_the_repository_is_left_alone(self):
        self.prove({"pay.py": NEW, "tests/test_pay.py": GOOD})
        self.assertEqual((self.git("status", "--short"), self.git("worktree", "list").count("\n")), ("", 0))

    def test_a_link_among_the_tests_is_not_written_through(self):
        outside = Path(self.tmp.name, "outside.py")
        outside.write_text("keep\n")
        (self.repo / "tests").mkdir()
        (self.repo / "tests/test_pay.py").symlink_to(outside)
        base = self.commit({"pay.py": OLD})
        (self.repo / "tests/test_pay.py").unlink()
        PROOF.prove(str(self.repo), base, self.commit({"pay.py": NEW, "tests/test_pay.py": GOOD}), COMMAND)
        self.assertEqual(outside.read_text(), "keep\n")

    def test_the_change_cannot_reach_files_outside(self):
        if PROOF.isolation(self.tmp.name, self.tmp.name, ())[0] is None:
            if os.environ.get("HERMAGUARD_TEST_ISOLATION"):
                self.fail("this run must test isolation")
            self.skipTest("bubblewrap cannot run here")
        secret = Path(self.tmp.name, "secret")
        secret.write_text("hunter2")
        test = HEAD + f"    def test_read(self):\n        self.assertEqual(open({str(secret)!r}).read(), 'hunter2')\n"
        out = self.prove({"pay.py": NEW, "tests/test_pay.py": test})
        self.assertEqual((out["verdict"], out["isolated"]), ("FAILS", True))
        self.assertIn("FileNotFoundError", out["new"]["output"])

    def test_files_marked_for_export_are_the_same_in_both_runs(self):
        test = HEAD + "    def test_mark(self):\n        self.assertEqual(open('tests/mark.txt').read(), '$Format:%H$')\n"
        files = {"tests/mark.txt": "$Format:%H$", "tests/test_pay.py": test,
                 ".gitattributes": "tests/mark.txt export-subst\ntests/test_pay.py export-ignore\n"}
        self.assertEqual(self.prove(files)["verdict"], "NOT_PROVEN")

    def test_nothing_from_the_repository_runs_outside_the_isolation(self):
        mark = Path(self.tmp.name, "ran")
        self.git("config", "filter.x.smudge", f"touch {mark}; cat")
        self.git("config", "filter.x.clean", "cat")
        out = self.prove({"pay.py": NEW, "tests/test_pay.py": GOOD, ".gitattributes": "*.py filter=x\n"})
        self.assertEqual((out["verdict"], mark.exists()), ("PROVEN", False))

    def test_modes_links_and_odd_names_survive(self):
        test = HEAD + ("    def test_tree(self):\n        import os\n        self.assertTrue(os.access('run.sh', os.X_OK))\n"
                       "        self.assertEqual(os.readlink('link'), 'pay.py')\n        self.assertEqual(open('b\\u00e9 c.txt', 'rb').read(), b'a\\r\\n')\n")
        (self.repo / "run.sh").write_text("#!/bin/sh\n")
        (self.repo / "run.sh").chmod(0o755)
        (self.repo / "link").symlink_to("pay.py")
        (self.repo / "b\u00e9 c.txt").write_bytes(b"a\r\n")
        self.assertEqual(self.prove({"tests/test_pay.py": test})["verdict"], "NOT_PROVEN")

    def test_a_linked_folder_is_replaced_not_followed(self):
        outside = Path(self.tmp.name, "host")
        outside.mkdir()
        (outside / "test_pay.py").write_text("keep\n")
        (self.repo / "tests").symlink_to(outside)
        base = self.commit({"pay.py": OLD})
        (self.repo / "tests").unlink()
        out = PROOF.prove(str(self.repo), base, self.commit({"pay.py": NEW, "tests/test_pay.py": GOOD}), COMMAND)
        self.assertEqual((out["verdict"], (outside / "test_pay.py").read_text()), ("PROVEN", "keep\n"))

    def test_the_old_run_leaves_nothing_for_the_new_one(self):
        test = HEAD + ("    def test_first_run(self):\n        import os, glob\n        mark = os.path.expanduser('~/mark')\n"
                       "        self.assertFalse(os.path.exists(mark) or glob.glob('../new*'))\n        open(mark, 'w').close()\n"
                       "        self.assertEqual(charge(5), 5)\n")
        self.assertEqual(self.prove({"pay.py": NEW, "tests/test_pay.py": test})["verdict"], "PROVEN")

    def test_a_command_the_old_code_does_not_have_is_not_proof(self):
        run = "#!/bin/sh\npython3 -m unittest tests/test_pay.py\n"
        base = self.commit({"pay.py": NEW})
        (self.repo / "run.sh").write_text(run)
        (self.repo / "run.sh").chmod(0o755)
        out = PROOF.prove(str(self.repo), base, self.commit({"tests/test_pay.py": WEAK}), ["./run.sh"])
        self.assertEqual(out["verdict"], "DID_NOT_RUN", out)

    @unittest.skipUnless(os.name == "posix", "process groups")
    def test_a_timeout_stops_what_the_tests_started(self):
        token = f"hg-proof-{os.getpid()}"
        test = HEAD + ("    def test_hang(self):\n        import subprocess, sys, time\n"
                       f"        subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)', {token!r}])\n        time.sleep(60)\n")
        base = self.commit({"pay.py": OLD})
        head = self.commit({"pay.py": NEW, "tests/test_pay.py": test})
        with mock.patch.object(PROOF.shutil, "which", return_value=None):
            out = PROOF.prove(str(self.repo), base, head, COMMAND, timeout=3)
        self.assertEqual((out["verdict"], out["new"]["exit_code"]), ("FAILS", None))
        listed = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True).stdout
        self.assertNotIn(token, listed)

    def test_required_isolation_runs_nothing_without_it(self):
        with mock.patch.object(PROOF.shutil, "which", return_value=None):
            out = self.prove({"pay.py": NEW, "tests/test_pay.py": GOOD}, require_isolation=True)
        self.assertEqual((out["verdict"], "old" in out), ("DID_NOT_RUN", False))

    def test_revision_that_looks_like_an_option(self):
        self.commit({"pay.py": OLD})
        with self.assertRaises(ValueError):
            PROOF.prove(str(self.repo), "--output=x", "HEAD", COMMAND)

    def test_command_line(self):
        base = self.commit({"pay.py": OLD})
        for text, code in ((GOOD, 0), (WEAK, 1)):
            self.commit({"pay.py": NEW, "tests/test_pay.py": text})
            done = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(self.repo), "--base", base, "--", *COMMAND],
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        self.assertEqual(subprocess.run([sys.executable, str(SCRIPT), "--base", base], capture_output=True).returncode, 2)


class CountingTests(unittest.TestCase):
    def test_counts_for_common_runners(self):
        for text, ran in (("3 passed, 1 failed in 0.2s", 4), ("collected 0 items\n\nno tests ran in 0.01s", 0), ("2 skipped in 0.1s", 0),
                          ("Ran 5 tests in 0.1s\n\nOK (skipped=2)", 3), ("ok  \tm/a\t0.01s [no tests to run]", 0),
                          ("=== RUN   TestA\n--- PASS: TestA (0.00s)\n=== RUN   TestB\n--- SKIP: TestB (0.00s)", 1),
                          ("ok  \tm/a\t0.012s", None), ("test result: ok. 4 passed; 0 failed", 4), ("anything else", None)):
            with self.subTest(text=text):
                self.assertEqual(PROOF.count_ran(text), ran)

    def test_paths_that_leave_the_folder_are_refused(self):
        for name, windows, safe in (("a/b.py", True, True), ("..\\..\\victim.txt", True, False), ("C:x", True, False),
                                    ("a/.. /b", True, False), ("a/../b", False, False), (".git/hooks/x", False, False),
                                    ("a//b", False, False), ("odd\\name", False, True), ("..a/b..", False, True),
                                    ("a/.../ ", False, True)):
            with self.subTest(name=name, windows=windows):
                self.assertEqual(PROOF.safe_name(name, windows), safe)

    def test_which_files_are_tests(self):
        for name, is_test in (("tests/a.py", True), ("test_a.py", True), ("pkg/a_test.go", True), ("src/a.test.ts", True),
                              ("src/a.spec.js", True), ("conftest.py", True), ("src/PayTest.java", True), ("src/latest.py", False),
                              ("contest.py", False), ("src/pay.py", False), ("docs/testing.md", False)):
            with self.subTest(name=name):
                self.assertEqual(bool(PROOF.TEST_FILE.search(name)), is_test)


if __name__ == "__main__":
    unittest.main()
