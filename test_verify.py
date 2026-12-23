"""
Hermaguard Verify — Test Suite

Runs REAL PoCs in the REAL sandbox. No mocks of the verdict logic:
every test executes actual subprocesses and asserts on actual evidence.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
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


V = _load_module("hermaguard_verify", "tools/hermaguard-verify/hermaguard-verify.py")


def _write(tmpdir, name, content):
    p = Path(tmpdir) / name
    p.write_text(content)
    return str(p)


class TestRealPoCRuns(unittest.TestCase):
    """Each test writes a genuine PoC + target and runs the real sandbox."""

    def test_verified_on_demonstrated_crash(self):
        # Target has the classic null-deref bug (bug 003 from the corpus)
        with tempfile.TemporaryDirectory() as d:
            target = _write(d, "app.py",
                'def get_user_email(cur, user_id):\n    row = cur.fetchone()\n    return row[0]\n')
            # Real PoC: a stub cursor that returns None, like a missing row
            poc = _write(d, "poc.py",
                "import app\n"
                "class Cur:\n"
                "    def fetchone(self):\n"
                "        return None\n"
                "app.get_user_email(Cur(), 123)\n")
            ev = V.run_poc(poc, target, expect_fail=True, expect_output="TypeError")
            self.assertEqual(ev["verdict"], "VERIFIED", ev)
            self.assertIn("TypeError", ev["stderr"] + ev["stdout"])

    def test_refuted_when_no_bug(self):
        # Fixed target: no bug, PoC runs clean -> REFUTED (likely false positive)
        with tempfile.TemporaryDirectory() as d:
            target = _write(d, "app.py",
                'def get_user_email(cur, user_id):\n    row = cur.fetchone()\n'
                '    return None if row is None else row[0]\n')
            poc = _write(d, "poc.py",
                "import app\n"
                "class Cur:\n"
                "    def fetchone(self):\n"
                "        return None\n"
                "assert app.get_user_email(Cur(), 123) is None\n"
                "print('no crash — code handles the null case')\n")
            ev = V.run_poc(poc, target, expect_fail=True)
            self.assertEqual(ev["verdict"], "REFUTED")
            self.assertEqual(ev["exit_code"], 0)

    def test_unverified_on_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "while True: pass\n")
            ev = V.run_poc(poc, None, expect_fail=True, timeout=5)
            self.assertEqual(ev["verdict"], "UNVERIFIED")
            self.assertTrue(ev["timed_out"])

    def test_unverified_when_clean_run_no_expectation(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "print('hello')\n")
            ev = V.run_poc(poc, None, expect_fail=False, expect_output=None)
            self.assertEqual(ev["verdict"], "UNVERIFIED")  # proves nothing

    def test_non_posix_fallback_no_crash(self):
        # Windows has no resource module and no preexec_fn support — the
        # sandbox must degrade to timeout-only, not crash.
        saved_posix, saved_res = V._POSIX, V._HAS_RESOURCE
        V._POSIX, V._HAS_RESOURCE = False, False
        try:
            with tempfile.TemporaryDirectory() as d:
                poc = _write(d, "poc.py", "print('hello')\n")
                ev = V.run_poc(poc, None, expect_fail=False, expect_output=None)
                self.assertEqual(ev["verdict"], "UNVERIFIED")
                self.assertFalse(ev["sandbox"]["rlimits_applied"])
            with tempfile.TemporaryDirectory() as d:
                poc = _write(d, "poc.py", "while True: pass\n")
                ev = V.run_poc(poc, None, expect_fail=True, timeout=3)
                self.assertEqual(ev["verdict"], "UNVERIFIED")
                self.assertTrue(ev["timed_out"])
        finally:
            V._POSIX, V._HAS_RESOURCE = saved_posix, saved_res

    def test_race_condition_verified_by_real_concurrency(self):
        # The hard class CWE-362: double-spend only manifests under actual
        # concurrency. The PoC spawns threads against the buggy code.
        with tempfile.TemporaryDirectory() as d:
            target = _write(d, "app.py",
                "class Account:\n"
                "    def __init__(self, balance):\n"
                "        self.balance = balance\n"
                "def withdraw(acct, amount):\n"
                "    if acct.balance >= amount:          # check\n"
                "        acct.balance -= amount          # act (non-atomic)\n"
                "        return True\n"
                "    return False\n")
            poc = _write(d, "poc.py",
                "import app, threading\n"
                "acct = app.Account(100)\n"
                "results = []\n"
                "def try_take():\n"
                "    results.append(app.withdraw(acct, 100))\n"
                "ts = [threading.Thread(target=try_take) for _ in range(8)]\n"
                "[t.start() for t in ts]\n"
                "[t.join() for t in ts]\n"
                "if sum(results) > 1:\n"
                "    print('DOUBLE-SPEND: %d withdrawals succeeded from balance 100' % sum(results))\n"
                "    import sys; sys.exit(3)\n"
                "print('no race observed this run')\n")
            ev = V.run_poc(poc, target, expect_fail=True, expect_output="DOUBLE-SPEND")
            # GIL makes the race probabilistic; with 8 threads on a
            # check-then-act it fires reliably, but we accept either a
            # VERIFIED race or an honest UNVERIFIED/REFUTED — never a crash.
            self.assertIn(ev["verdict"], ("VERIFIED", "REFUTED", "UNVERIFIED"))
            self.assertIsNotNone(ev["exit_code"])

    def test_sandbox_no_env_leakage(self):
        # The PoC must NOT see any parent environment variables.
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py",
                "import os\n"
                "leaked = [k for k in os.environ if not k.startswith(('PATH', 'LC_', 'LANG'))]\n"
                "print('LEAKED:', leaked)\n")
            ev = V.run_poc(poc, None, expect_fail=False, expect_output=None)
            self.assertNotIn("HERMES", ev["stdout"])
            self.assertNotIn("SECRET", ev["stdout"])
            # env={} means essentially nothing is present:
            self.assertNotIn("HOME", ev["stdout"])

    def test_output_truncated(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "print('x' * 100_000)\n")
            ev = V.run_poc(poc, None, expect_fail=False, expect_output=None)
            self.assertLessEqual(len(ev["stdout"]), V.MAX_OUTPUT_BYTES + 100)


class TestVerdictHonesty(unittest.TestCase):
    """A verdict must say what the run showed, and nothing more."""

    CRASH = "raise RuntimeError('unrelated crash before the signal')\n"

    def test_crash_before_the_signal_is_unverified_not_refuted(self):
        # The PoC died before it could show anything. That is not evidence the
        # finding is false, so it must not be labelled "likely false positive".
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", self.CRASH)
            ev = V.run_poc(poc, None, expect_output="DOUBLE-SPEND")
            self.assertEqual(ev["verdict"], "UNVERIFIED", ev)
            self.assertEqual(ev["exit_code"], 1)
            self.assertIn("before", ev["signal"])

    def test_clean_run_without_the_signal_is_still_refuted(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "print('ran to the end, nothing went wrong')\n")
            ev = V.run_poc(poc, None, expect_output="DOUBLE-SPEND")
            self.assertEqual(ev["verdict"], "REFUTED", ev)
            self.assertEqual(ev["exit_code"], 0)

    def test_signal_seen_is_verified(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "print('DOUBLE-SPEND: 2 withdrawals')\n")
            ev = V.run_poc(poc, None, expect_output="DOUBLE-SPEND")
            self.assertEqual(ev["verdict"], "VERIFIED", ev)

    # --expect-fail together with --expect-output means BOTH must happen.

    def test_both_expected_and_only_a_crash_is_not_verified(self):
        # An unrelated crash satisfies "exited non-zero". It must not be
        # accepted as proof when the fault's own output never appeared.
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", self.CRASH)
            ev = V.run_poc(poc, None, expect_fail=True, expect_output="DOUBLE-SPEND")
            self.assertEqual(ev["verdict"], "UNVERIFIED", ev)

    def test_both_expected_and_both_seen_is_verified(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "import sys\nprint('DOUBLE-SPEND: 2 withdrawals')\nsys.exit(3)\n")
            ev = V.run_poc(poc, None, expect_fail=True, expect_output="DOUBLE-SPEND")
            self.assertEqual(ev["verdict"], "VERIFIED", ev)
            self.assertIn("non-zero exit (3)", ev["signal"])
            self.assertIn("output matched", ev["signal"])

    def test_both_expected_and_output_seen_but_clean_exit_is_unverified(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "print('DOUBLE-SPEND: 2 withdrawals')\n")
            ev = V.run_poc(poc, None, expect_fail=True, expect_output="DOUBLE-SPEND")
            self.assertEqual(ev["verdict"], "UNVERIFIED", ev)
            self.assertEqual(ev["exit_code"], 0)

    def test_both_expected_and_neither_seen_is_refuted(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "print('ran to the end, nothing went wrong')\n")
            ev = V.run_poc(poc, None, expect_fail=True, expect_output="DOUBLE-SPEND")
            self.assertEqual(ev["verdict"], "REFUTED", ev)


@unittest.skipUnless(V._POSIX and V._HAS_RESOURCE, "process limits are POSIX-only")
class TestSandboxProcessLimit(unittest.TestCase):
    """RLIMIT_NPROC counts every task of the USER, not just the PoC's.

    A fixed cap below what the account already runs makes every PoC that
    starts a thread or a process die at once, and the verifier then called
    a real race "likely false positive". The cap must sit above the
    account's current task count and still contain a fork bomb.
    """

    def setUp(self):
        # Make the account busy for real, on any machine: 24 idle threads in
        # this process count against the same per-user limit as the PoC.
        self._stop = threading.Event()
        self._busy = [threading.Thread(target=self._stop.wait, daemon=True) for _ in range(24)]
        for t in self._busy:
            t.start()

    def tearDown(self):
        self._stop.set()
        for t in self._busy:
            t.join()

    def test_poc_that_starts_a_thread_runs_on_a_busy_account(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py",
                "import threading\n"
                "t = threading.Thread(target=lambda: None)\n"
                "t.start(); t.join()\n"
                "print('THREAD-RAN')\n")
            ev = V.run_poc(poc, None, expect_output="THREAD-RAN")
            self.assertEqual(ev["verdict"], "VERIFIED", ev)

    def test_poc_that_starts_a_process_runs_on_a_busy_account(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py",
                "import subprocess, sys\n"
                "subprocess.run([sys.executable, '-I', '-c', 'pass'], check=True)\n"
                "print('CHILD-RAN')\n")
            ev = V.run_poc(poc, None, expect_output="CHILD-RAN")
            self.assertEqual(ev["verdict"], "VERIFIED", ev)

    def test_fork_bomb_is_still_contained(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py",
                "import os, time\n"
                "made = 0\n"
                "try:\n"
                "    for _ in range(600):\n"
                "        if os.fork() == 0:\n"
                "            time.sleep(2)\n"
                "            os._exit(0)\n"
                "        made += 1\n"
                "    print('NO-LIMIT made=%d' % made)\n"
                "except OSError:\n"
                "    print('FORK-LIMIT-HIT made=%d' % made)\n")
            ev = V.run_poc(poc, None, expect_output="FORK-LIMIT-HIT")
            self.assertEqual(ev["verdict"], "VERIFIED", ev)
            made = int(ev["stdout"].split("made=")[1].split()[0])
            self.assertGreater(made, 0)     # a PoC may start processes...
            self.assertLess(made, 600)      # ...but cannot take the machine down

    def test_poc_runs_when_the_kernel_counts_more_tasks_than_proc_lists(self):
        # A desktop session can be charged for tasks that /proc does not list.
        # A cap of "listed + headroom" is then already exceeded, so every PoC
        # that starts a thread or process fails and reads as UNVERIFIED.
        listed = V._user_task_count()
        if listed is None:
            self.skipTest("tasks cannot be counted on this platform")
        saved = V._user_task_count
        V._user_task_count = lambda: listed - 200
        try:
            with tempfile.TemporaryDirectory() as d:
                poc = _write(d, "poc.py",
                    "import threading\n"
                    "t = threading.Thread(target=lambda: None)\n"
                    "t.start(); t.join()\n"
                    "print('THREAD-RAN')\n")
                ev = V.run_poc(poc, None, expect_output="THREAD-RAN")
            self.assertEqual(ev["verdict"], "VERIFIED", ev)
            self.assertIsNotNone(ev["sandbox"]["rlimits"]["nproc"], "a cap must still apply")
        finally:
            V._user_task_count = saved

    def test_poc_survives_the_account_getting_busier_before_it_starts(self):
        # Seen on a desktop: the task count rose by 200 within 0.2 seconds.
        if V._user_task_count() is None:
            self.skipTest("tasks cannot be counted on this platform")
        stop, extra, real = threading.Event(), [], V._can_start_a_process

        def then_get_busy(cap):
            started = real(cap)
            if started and not extra:
                extra.extend(threading.Thread(target=stop.wait, daemon=True) for _ in range(150))
                for thread in extra:
                    thread.start()
            return started

        V._can_start_a_process = then_get_busy
        try:
            with tempfile.TemporaryDirectory() as d:
                poc = _write(d, "poc.py",
                    "import threading\n"
                    "t = threading.Thread(target=lambda: None)\n"
                    "t.start(); t.join()\n"
                    "print('THREAD-RAN')\n")
                ev = V.run_poc(poc, None, expect_output="THREAD-RAN")
            self.assertEqual(ev["verdict"], "VERIFIED", ev)
        finally:
            V._can_start_a_process = real
            stop.set()
            for thread in extra:
                thread.join()

    def test_evidence_reports_the_limit_actually_applied(self):
        with tempfile.TemporaryDirectory() as d:
            poc = _write(d, "poc.py", "print('hello')\n")
            ev = V.run_poc(poc, None)
            limits = ev["sandbox"]["rlimits"]
            self.assertEqual(limits["nproc_headroom"], V.LIMIT_NPROC_HEADROOM)
            # 24 busy threads plus this process's main thread are already running
            self.assertGreaterEqual(limits["nproc"], 25 + V.LIMIT_NPROC_HEADROOM)

    def test_no_process_limit_when_tasks_cannot_be_counted(self):
        # No /proc (macOS, some containers): a guessed cap would be wrong in
        # one direction or the other, so none is set and the record says so.
        saved = V._PROC
        V._PROC = "/nonexistent-proc-for-test"
        try:
            self.assertIsNone(V._user_task_count())
            with tempfile.TemporaryDirectory() as d:
                poc = _write(d, "poc.py",
                    "import threading\n"
                    "t = threading.Thread(target=lambda: None)\n"
                    "t.start(); t.join()\n"
                    "print('THREAD-RAN')\n")
                ev = V.run_poc(poc, None, expect_output="THREAD-RAN")
                self.assertEqual(ev["verdict"], "VERIFIED", ev)
                self.assertIsNone(ev["sandbox"]["rlimits"]["nproc"])
        finally:
            V._PROC = saved


class TestPolicyEnforcement(unittest.TestCase):
    def test_hard_class_without_verification_violates(self):
        report = {"findings": [
            {"id": "HG-1", "classes": ["CWE-362"], "severity": "HIGH"},
        ]}
        r = V.check_report_policy(report)
        self.assertFalse(r["ok"])
        self.assertEqual(r["violations"][0]["verification_verdict"], "MISSING")

    def test_hard_class_with_verified_passes(self):
        report = {"findings": [
            {"id": "HG-1", "classes": ["CWE-362"], "severity": "HIGH",
             "verification": {"verdict": "VERIFIED", "signal": "DOUBLE-SPEND observed"}},
        ]}
        r = V.check_report_policy(report)
        self.assertTrue(r["ok"])

    def test_soft_class_exempt(self):
        report = {"findings": [
            {"id": "HG-2", "classes": ["CWE-89"], "severity": "CRITICAL"},  # sqli: not forced
        ]}
        r = V.check_report_policy(report)
        self.assertTrue(r["ok"])
        self.assertEqual(r["hard_class_findings"], 0)

    def test_unverified_still_violates(self):
        report = {"findings": [
            {"id": "HG-1", "classes": ["HG-ASYNC"], "verification": {"verdict": "UNVERIFIED"}},
        ]}
        r = V.check_report_policy(report)
        self.assertFalse(r["ok"])

    def test_cli_check_report(self):
        with tempfile.TemporaryDirectory() as d:
            rp = Path(d) / "report.json"
            rp.write_text(json.dumps({"findings": [
                {"id": "HG-1", "classes": ["HG-PARTIAL-WRITE"]}]}))
            tool = str(ROOT / "tools/hermaguard-verify/hermaguard-verify.py")
            r = subprocess.run([sys.executable, tool, "--check-report", str(rp)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("HG-PARTIAL-WRITE", r.stdout)
            self.assertIn("HG-1", r.stdout)


class TestTargetMustRun(unittest.TestCase):
    """A verdict says something about the code only if the code ran."""

    APP = ("def safe():\n"
           "    return 1\n"
           "\n"
           "def get_email(row):\n"
           "    return row[0]\n")

    def run_poc(self, poc_text, target_text=None, name="app.py", **kwargs):
        with tempfile.TemporaryDirectory() as d:
            target = _write(d, name, self.APP if target_text is None else target_text)
            poc = _write(d, "poc.py", poc_text)
            control = kwargs.pop("control", None)
            if control is not None:
                kwargs["control_path"] = _write(d, "control_copy", control)
            return V.run_poc(poc, target, **kwargs)

    def test_invented_error_is_not_verified(self):
        ev = self.run_poc("raise TypeError('invented')\n", expect_output="TypeError", expect_fail=True)
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)
        self.assertEqual(ev["target_exercised"], "no")

    def test_importing_the_file_is_not_running_the_cited_function(self):
        ev = self.run_poc("import app\napp.safe()\nraise TypeError('invented')\n",
                          expect_output="TypeError", line=5)
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)

    def test_running_the_cited_function_is_verified(self):
        ev = self.run_poc("import app\napp.get_email(None)\n", expect_output="TypeError", line=5)
        self.assertEqual((ev["verdict"], ev["target_exercised"]), ("VERIFIED", "executed"), ev)

    def test_cited_function_run_on_another_thread_counts(self):
        ev = self.run_poc("import threading, app\n"
                          "t = threading.Thread(target=lambda: app.get_email(None))\n"
                          "t.start(); t.join()\n", expect_output="TypeError", line=4)
        self.assertEqual(ev["verdict"], "VERIFIED", ev)

    def test_a_process_that_never_started_does_not_count(self):
        # app.py is not executable, so the launch itself fails
        ev = self.run_poc("import subprocess\nsubprocess.run(['./app.py'])\n", expect_fail=True)
        self.assertEqual((ev["verdict"], ev["target_exercised"]), ("UNVERIFIED", "no"), ev)

    def test_a_process_that_only_reads_the_target_does_not_count(self):
        launches = ("['cat', 'app.py']", "['grep', 'row', 'app.py']", "['/bin/sh', '-c', 'cat app.py']",
                    "'cat app.py', shell=True", "[sys.executable, '-m', 'py_compile', 'app.py']",
                    "[sys.executable, '-c', 'print(1)', 'app.py']", "['/bin/sh', '-n', 'app.py']",
                    "[sys.executable, 'other.py', 'app.py']", "['cat', 'myapp.py']")
        for launch in launches:
            with self.subTest(launch=launch):
                ev = self.run_poc("import subprocess, sys\n"
                                  "open('other.py', 'w').write('x = 1'); open('myapp.py', 'w').write('x = 1')\n"
                                  f"subprocess.run({launch}, capture_output=True)\nprint('TypeError')\n",
                                  expect_output="TypeError", line=5)
                self.assertEqual((ev["verdict"], ev["target_exercised"]), ("UNVERIFIED", "no"), ev)

    def test_ways_of_running_the_target_count(self):
        launches = ("[sys.executable, 'app.py']", "[sys.executable, '-u', '-W', 'ignore', './app.py', 'arg']",
                    "[sys.executable, '-m', 'app']", "['/usr/bin/env', 'A=1', sys.executable, 'app.py']",
                    "f'cd . && {sys.executable} app.py | cat', shell=True",
                    "['/bin/sh', '-c', f'{sys.executable} app.py']", "[sys.executable, '-c', 'import app']",
                    "[sys.executable, 'app.py'], env={'A': '1'}")
        for launch in launches:
            with self.subTest(launch=launch):
                ev = self.run_poc("import subprocess, sys\n"
                                  f"r = subprocess.run({launch}, capture_output=True, text=True)\nprint(r.stdout, r.stderr)\n",
                                  target_text="print('BUG')\n", expect_output="BUG")
                self.assertEqual((ev["verdict"], ev["target_exercised"]), ("VERIFIED", "executed"), ev)

    def test_every_multiprocessing_start_method_is_seen(self):
        import multiprocessing
        for method in multiprocessing.get_all_start_methods():
            with self.subTest(method=method):
                ev = self.run_poc("import multiprocessing, app\n"
                                  f"c = multiprocessing.get_context('{method}')\n"
                                  "p = c.Process(target=app.shout); p.start(); p.join()\n",
                                  target_text="def shout():\n    print('BUG', flush=True)\n", expect_output="BUG", line=2)
                self.assertEqual((ev["verdict"], ev["target_exercised"]), ("VERIFIED", "executed"), ev)

    def test_starting_a_file_that_is_not_the_target_proves_nothing(self):
        # src/app.py does not exist in the sandbox: Python fails to open it
        launch = "import subprocess, sys\nr = subprocess.run([sys.executable, 'src/app.py'], capture_output=True)\n"
        ev = self.run_poc(launch + "r.check_returncode()\n", expect_fail=True)
        self.assertEqual((ev["verdict"], ev["target_exercised"]), ("UNVERIFIED", "no"), ev)
        ev = self.run_poc(launch + "print(b'TypeError' in r.stderr)\n", expect_output="TypeError")
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)

    def test_running_the_file_without_the_cited_function_proves_nothing(self):
        ev = self.run_poc("import subprocess, sys\nsubprocess.run([sys.executable, 'app.py'])\nprint('TypeError')\n",
                          expect_output="TypeError", line=5)
        self.assertEqual((ev["verdict"], ev["target_exercised"]), ("UNVERIFIED", "no"), ev)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_a_launch_alone_neither_verifies_nor_refutes(self):
        run = "import subprocess\nr = subprocess.run(['/bin/sh', 't.sh'], capture_output=True, text=True)\n"
        for text, tail, expected in (("exit 3\n", "r.check_returncode()\n", {"expect_fail": True}),
                                     ("exit 3\n", "r.check_returncode()\n", {}),
                                     ("true\n", "print('fine')\n", {"expect_output": "BUG"}),
                                     ("true\n", "", {"expect_fail": True})):
            with self.subTest(text=text, expected=expected):
                ev = self.run_poc(run + tail, target_text=text, name="t.sh", **expected)
                self.assertEqual((ev["verdict"], ev["target_exercised"]), ("UNVERIFIED", "subprocess"), ev)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_which_shell_commands_start_the_target(self):
        for command, started in (("sh t.sh", True), ("sh -e ./t.sh arg", True), (". ./t.sh", True),
                                 ("true\nsh t.sh", True), ("true; sh t.sh | cat", True), ("sh t.sh > out.txt", True),
                                 ("wc -l < t.sh", False), ("sh -n t.sh", False), ("sh -en t.sh", False),
                                 ("perl -wc t.sh", False), ("ruby -wc t.sh", False), ("false && sh t.sh", False),
                                 ("true || sh t.sh", False), ("sh other/t.sh", False), ("cat t.sh; true", False)):
            with self.subTest(command=command):
                ev = self.run_poc(f"import subprocess\nsubprocess.run({command!r}, shell=True)\nprint('BUG')\n",
                                  target_text="true\n", name="t.sh", expect_output="BUG")
                self.assertEqual(ev["target_exercised"], "subprocess" if started else "no", ev)

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_node_is_not_killed_by_the_sandbox(self):
        node = os.path.realpath(shutil.which("node"))
        home = [os.path.dirname(os.path.dirname(node))]
        ev = self.run_poc(f"import subprocess\nprint(subprocess.run([{node!r}, 'a.js'], capture_output=True, text=True))\n",
                          target_text="console.log('BU' + 'G')\n", name="a.js", expect_output="BUG",
                          allow_read=home)
        self.assertEqual(ev["verdict"], "VERIFIED", ev)

    def test_signal_after_a_long_log_is_seen(self):
        ev = self.run_poc("import app\nfor i in range(3000): print('attempt', i)\napp.safe()\nprint('BUG')\nprint('x' * 9000)\n",
                          expect_output="BUG", line=2)
        self.assertEqual(ev["verdict"], "VERIFIED", ev)
        self.assertLess(len(ev["stdout"]), 6000)

    def test_a_comment_between_methods_does_not_make_an_import_enough(self):
        app = "class Account:\n    balance = 0\n\n    # withdraw has a race\n    def withdraw(self, n):\n        self.balance -= n\n"
        ev = self.run_poc("import app\nprint('fine')\n", target_text=app, expect_output="OVERDRAFT", line=4)
        self.assertEqual((ev["verdict"], ev["target_exercised"]), ("UNVERIFIED", "no"), ev)

    AVERAGE = ("def average(items):\n    if not items:\n        return 0\n    total = sum(items)\n"
               "    return total / (len(items) - 1)\n")

    def test_refuted_needs_the_cited_line_to_run_without_an_error(self):
        quiet = "import subprocess, sys\nsubprocess.run([sys.executable, '-c', 'import app; app.average([1])'], capture_output=True)\n"
        for label, poc, verdict in (
                ("returns before the line", "import app\napp.average([])\n", "UNVERIFIED"),
                ("fails before the line", "import app\ntry:\n    app.average('ab')\nexcept TypeError:\n    pass\n", "UNVERIFIED"),
                ("hides the very error", "import app\ntry:\n    app.average([1])\nexcept Exception:\n    pass\n", "UNVERIFIED"),
                ("ignores a child's failure", quiet, "UNVERIFIED"),
                ("error after a clean call", "import app\napp.average([1, 2])\ntry:\n    app.average([1])\nexcept Exception:\n    pass\n", "UNVERIFIED"),
                ("runs the line cleanly", "import app\napp.average([1, 2, 3])\n", "REFUTED")):
            with self.subTest(label):
                ev = self.run_poc(poc, target_text=self.AVERAGE, expect_fail=True, expect_output="ZeroDivisionError", line=5)
                self.assertEqual(ev["verdict"], verdict, ev)

    def test_errors_handled_inside_the_function_can_still_be_refuted(self):
        app = ("def parse(text):\n    try:\n        return int(text)\n    except ValueError:\n        return None\n"
               "def each(items):\n    for item in iter(items):\n        yield item\n"
               "def tidy(text):\n    try:\n        int(text)\n    except ValueError:\n        pass\n    finally:\n        text = ''\n")
        for call, line in (("app.parse('x')", 3), ("list(app.each([1, 2]))", 8), ("app.tidy('x')", 11)):
            with self.subTest(call):
                ev = self.run_poc(f"import app\n{call}\n", target_text=app, expect_fail=True, line=line)
                self.assertEqual(ev["verdict"], "REFUTED", ev)

    def test_error_passing_through_a_finally_is_not_refuted(self):
        app = "def f(x):\n    try:\n        return 1 / x\n    finally:\n        x = None\n"
        ev = self.run_poc("import app\ntry:\n    app.f(0)\nexcept ZeroDivisionError:\n    pass\n", target_text=app,
                          expect_fail=True, line=3)
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)

    def test_async_code_and_delegating_generators_run_normally(self):
        app = ("import asyncio\nasync def inner():\n    await asyncio.sleep(0)\n    return 42\n"
               "async def outer():\n    return await inner()\n"
               "def part():\n    yield 1\n    return 2\ndef whole():\n    x = yield from part()\n    return x\n")
        for poc, line in (("import app, asyncio\nassert asyncio.run(app.outer()) == 42\n", 6),
                          ("import app\nassert list(app.whole()) == [1]\n", 11)):
            with self.subTest(line=line):
                ev = self.run_poc(poc, target_text=app, expect_fail=True, line=line)
                self.assertEqual((ev["verdict"], ev["exit_code"]), ("REFUTED", 0), ev)

    def test_a_failure_in_the_watcher_is_never_evidence(self):
        broken = V._WATCH.replace("        def follow(frame, event, arg):\n",
                                  "        def follow(frame, event, arg):\n            raise RuntimeError('watcher bug')\n")
        self.assertNotEqual(broken, V._WATCH)
        with mock.patch.object(V, "_WATCH", broken):
            ev = self.run_poc("import app\napp.safe()\n", expect_fail=True, line=2)
            invented = self.run_poc("import app\napp.safe()\nraise TypeError('invented')\n", expect_output="TypeError", line=5)
        self.assertEqual((ev["verdict"], ev["exit_code"]), ("UNVERIFIED", 0), ev)
        self.assertEqual((invented["verdict"], invented["target_exercised"]), ("UNVERIFIED", "no"), invented)

    def test_running_out_of_items_is_an_error_too(self):
        app = ("def first(items):\n    return next(iter(items))\n"
               "class Items:\n    def __iter__(self):\n        return self\n    def __next__(self):\n        raise StopIteration\n")
        hidden = "import app\ntry:\n    app.first([])\nexcept StopIteration:\n    pass\n"
        for label, poc, line, verdict in (("escapes the function", hidden, 2, "UNVERIFIED"),
                                          ("how an iterator ends", "import app\nlist(app.Items())\n", 7, "REFUTED")):
            with self.subTest(label):
                ev = self.run_poc(poc, target_text=app, expect_fail=True, line=line)
                self.assertEqual(ev["verdict"], verdict, ev)

    def test_control_that_breaks_for_another_reason_proves_nothing(self):
        app = "def limit(cfg):\n    return cfg['limit']\n"
        poc = "import app\ntry:\n    app.limit({})\nexcept Exception as e:\n    print(type(e).__name__)\n"
        for label, control, verdict in (
                ("typo in the fix", "def limit(cfg):\n    return cgf.get('limit')\n", "UNVERIFIED"),
                ("typo re-raised", "def limit(cfg):\n    try:\n        return cgf.get('limit')\n    except NameError:\n        raise\n", "UNVERIFIED"),
                ("returns a default", "def limit(cfg):\n    return cfg.get('limit')\n", "VERIFIED"),
                ("rejects bad input", "def limit(cfg):\n    if 'limit' not in cfg:\n        raise ValueError('no limit')\n    return cfg['limit']\n", "VERIFIED")):
            with self.subTest(label):
                ev = self.run_poc(poc, target_text=app, expect_output="KeyError", line=2, control=control)
                self.assertEqual(ev["verdict"], verdict, ev)

    def test_python_script_without_an_extension(self):
        run = "import subprocess, sys\nr = subprocess.run([sys.executable, 'deploy'], capture_output=True, text=True)\nprint(r.stderr)\n"
        for text, seen in (("#!/usr/bin/env python3\nraise ZeroDivisionError('boom')\n", "executed"),
                           ("raise ZeroDivisionError('boom')\n", "subprocess")):
            with self.subTest(text=text):
                ev = self.run_poc(run, target_text=text, name="deploy", expect_output="ZeroDivisionError")
                self.assertEqual((ev["verdict"], ev["target_exercised"]), ("VERIFIED", seen), ev)

    def test_faking_file_access_does_not_break_the_check(self):
        app = "import os\ndef save(fd):\n    os.write(fd, b'x')\n    return True\n"
        poc = ("import app\nfrom unittest import mock\n"
               "with mock.patch('os.write', side_effect=OSError('disk full')), mock.patch('os.open', side_effect=OSError('x')):\n"
               "    app.save(1)\n")
        ev = self.run_poc(poc, target_text=app, expect_output="disk full", line=3)
        self.assertEqual((ev["verdict"], ev["target_exercised"]), ("VERIFIED", "executed"), ev)

    def test_watching_a_busy_function_stays_fast(self):
        ev = self.run_poc("import app\nfor i in range(200000): app.step(i)\n", target_text="def step(n):\n    n += 1\n    return n\n",
                          expect_fail=True, line=2)
        self.assertEqual(ev["verdict"], "REFUTED", ev)

    def test_control_for_a_fault_in_module_level_code(self):
        app = "import json\nLIMIT = json.loads('{}')['limit']\n\ndef unused():\n    return LIMIT\n"
        ev = self.run_poc("import app\n", target_text=app, expect_output="KeyError", line=2,
                          control=app.replace("['limit']", ".get('limit')"))
        self.assertEqual((ev["verdict"], ev["control_verdict"]), ("VERIFIED", "REFUTED"), ev)

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_compiling_is_not_running_but_the_built_program_is(self):
        build = ("import subprocess\nsubprocess.run(['cc', 't.c', '-o', 'prog'], check=True, "
                 "env={'PATH': '/usr/bin:/bin'})\n")
        source = '#include <stdio.h>\nint main(void) { puts("BUG"); return 0; }\n'
        ev = self.run_poc(build + "print('BUG')\n", target_text=source, name="t.c", expect_output="BUG")
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)
        ev = self.run_poc(build + "print(subprocess.run(['./prog'], capture_output=True, text=True).stdout)\n",
                          target_text=source, name="t.c", expect_output="BUG")
        self.assertEqual((ev["verdict"], ev["target_exercised"]), ("VERIFIED", "subprocess"), ev)

    def test_crash_in_a_thread_is_not_called_a_false_positive(self):
        app = ("import threading\n"
               "def work():\n    raise OSError('disk')\n"
               "def start():\n    t = threading.Thread(target=work); t.start(); t.join()\n")
        for expected in ({}, {"expect_output": "something else"}):
            with self.subTest(expected=expected):
                ev = self.run_poc("import app\napp.start()\n", target_text=app, expect_fail=True, **expected)
                self.assertEqual(ev["verdict"], "UNVERIFIED", ev)
                self.assertIn("traceback", ev["signal"])

    def test_os_system_counts_only_when_it_runs_the_target(self):
        for command, verdict in (("{sys.executable} app.py", "VERIFIED"), ("cat app.py", "UNVERIFIED"),
                                 ("./no-such-dir/app.py", "UNVERIFIED")):
            with self.subTest(command=command):
                ev = self.run_poc(f"import os, sys\nos.system(f'{command}')\nprint('BUG')\n",
                                  target_text="print('BUG')\n", expect_output="BUG")
                self.assertEqual(ev["verdict"], verdict, ev)

    def test_a_poc_reusing_module_names_does_not_blind_the_check(self):
        ev = self.run_poc("import app\nos = sys = threading = None\napp.get_email(None)\n",
                          expect_output="TypeError", line=5)
        self.assertEqual(ev["verdict"], "VERIFIED", ev)

    def test_cited_line_sent_as_text_is_still_honoured(self):
        ev = self.run_poc("import app\napp.safe()\nraise TypeError('invented')\n",
                          expect_output="TypeError", line="5")
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)

    def test_a_poc_that_never_touches_the_code_refutes_nothing(self):
        ev = self.run_poc("print('all fine')\n", expect_fail=True)
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)

    def test_target_run_as_its_own_process_counts(self):
        ev = self.run_poc("import subprocess, sys\n"
                          "sys.exit(subprocess.run([sys.executable, 'app.py']).returncode)\n",
                          target_text="raise SystemExit('boom')\n", expect_output="boom", expect_fail=True)
        self.assertEqual((ev["verdict"], ev["target_exercised"]), ("VERIFIED", "executed"), ev)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_reading_a_non_python_target_is_not_running_it(self):
        ev = self.run_poc("print('BUG' if 'rm' in open('t.sh').read() else 'ok')\n",
                          target_text="echo BUG; rm -f nothing\n", name="t.sh", expect_output="BUG")
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_running_a_non_python_target_counts(self):
        ev = self.run_poc("import subprocess\n"
                          "print(subprocess.run(['/bin/sh', 't.sh'], capture_output=True, text=True).stdout)\n",
                          target_text="echo BUG\n", name="t.sh", expect_output="BUG")
        self.assertEqual(ev["verdict"], "VERIFIED", ev)

    def test_signal_that_also_appears_on_the_control_is_not_verified(self):
        poc = "import app\napp.get_email([1])\nraise TypeError('always')\n"
        ev = self.run_poc(poc, expect_output="TypeError", control=self.APP)
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)
        self.assertEqual(ev["control_verdict"], "VERIFIED")

    def test_signal_absent_on_the_control_stays_verified(self):
        fixed = self.APP.replace("return row[0]", "return row[0] if row else ''")
        ev = self.run_poc("import app\napp.get_email(None)\n", expect_output="TypeError", control=fixed)
        self.assertEqual((ev["verdict"], ev["control_verdict"]), ("VERIFIED", "REFUTED"), ev)

    def test_gate_rejects_a_record_that_does_not_show_the_code_ran(self):
        with tempfile.TemporaryDirectory() as d:
            target = _write(d, "app.py", self.APP)
            poc = _write(d, "poc.py", "raise TypeError('invented')\n")
            finding = {"id": "HG-9", "classes": ["CWE-362"], "file": "app.py"}
            old_style = {"verdict": "VERIFIED", "signal": "output matched /TypeError/", "exit_code": 1}
            record = V.build_record(finding, old_style, poc_path=poc, target_path="app.py",
                                    revision="r1", expect_output="TypeError")
            (Path(d) / "rec.json").write_text(json.dumps(record))
            report = {"report_version": 2, "revision": "r1", "findings": [dict(
                finding, verification={"verdict": "VERIFIED", "record": "rec.json",
                                       "record_sha256": record["record_sha256"]})]}
            result = V.check_report_policy(report, evidence_dir=d)
        self.assertFalse(result["ok"], result)
        self.assertIn("target code ran", result["violations"][0]["detail"])


class TestFindingsCannotSkipTheGate(unittest.TestCase):
    """A finding is only checked by class, so a missing class must not be a way out."""

    def check(self, *findings, **report):
        body = {"report_version": 2, "revision": "r1", "findings": list(findings)}
        body.update(report)
        return V.check_report_policy(body)

    def test_finding_without_a_usable_class_fails(self):
        for classes in (None, [], "CWE-362", ["race"], [""], [362], ["CWE-79", "race"]):
            with self.subTest(classes=classes):
                r = self.check({"id": "HG-1", "severity": "HIGH", "classes": classes})
                self.assertFalse(r["ok"], r)
                self.assertEqual(r["violations"][0]["status"], "unclassified")

    def test_finding_with_a_class_outside_the_hard_ones_passes(self):
        for name in ("CWE-79", "HG-STATE", "CWE-1333"):
            with self.subTest(name=name):
                self.assertTrue(self.check({"id": "HG-1", "classes": [name]})["ok"])

    def test_malformed_findings_fail(self):
        self.assertFalse(self.check("not an object")["ok"])
        self.assertFalse(self.check(findings=None)["ok"])
        self.assertFalse(self.check(findings={"HG-1": {}})["ok"])

    def test_no_findings_is_still_a_valid_report(self):
        self.assertTrue(self.check()["ok"])


class TestIsolation(unittest.TestCase):
    """A PoC imports the code under review, so it must not reach the reviewer's files or network."""

    def run_poc(self, text, **kwargs):
        with tempfile.TemporaryDirectory() as d:
            return V.run_poc(_write(d, "poc.py", text), None, **kwargs)

    def needs_isolation(self):
        if V._isolation("/tmp")[0] is None:
            if os.environ.get("HERMAGUARD_TEST_ISOLATION"):
                self.fail("this run must test isolation: " + V._isolation("/tmp")[1])
            self.skipTest("bubblewrap cannot run here")

    def test_files_outside_the_sandbox_cannot_be_read(self):
        self.needs_isolation()
        for folder in (os.path.expanduser("~"), tempfile.gettempdir(), str(ROOT)):
            with self.subTest(folder=folder), tempfile.NamedTemporaryFile("w", dir=folder) as secret:
                secret.write("hunter2")
                secret.flush()
                ev = self.run_poc(f"print(open({secret.name!r}).read())\n", expect_output="hunter2")
                self.assertEqual(ev["verdict"], "UNVERIFIED", ev)
                self.assertIn("FileNotFoundError", ev["stderr"])

    def test_nothing_outside_the_sandbox_can_be_written(self):
        self.needs_isolation()
        with tempfile.TemporaryDirectory() as d:
            ev = self.run_poc(f"import os\nos.makedirs({d!r}, exist_ok=True)\nopen({d!r} + '/x', 'w').write('x')\n"
                              "open('/usr/hg-test', 'w')\n", expect_output="Read-only file system")
            self.assertEqual((ev["verdict"], os.listdir(d)), ("VERIFIED", []), ev)

    def test_the_network_cannot_be_reached_but_localhost_works_inside(self):
        self.needs_isolation()
        import socket
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            ev = self.run_poc(f"import socket\nsocket.create_connection(('127.0.0.1', {port}), 3)\n",
                              expect_output="ConnectionRefusedError")
        self.assertEqual(ev["verdict"], "VERIFIED", ev)
        ev = self.run_poc("import socket\ns = socket.create_server(('127.0.0.1', 0))\n"
                          "socket.create_connection(s.getsockname(), 3)\nprint('connected')\n", expect_output="connected")
        self.assertEqual(ev["verdict"], "VERIFIED", ev)

    def test_the_record_says_whether_it_was_isolated(self):
        with mock.patch.object(V.shutil, "which", return_value=None):
            ev = self.run_poc("print('ran')\n", expect_output="ran")
        self.assertEqual((ev["verdict"], ev["sandbox"]["isolated"]), ("VERIFIED", False), ev)
        self.assertIn("bubblewrap", ev["sandbox"]["isolation"])
        self.needs_isolation()
        self.assertTrue(self.run_poc("print('ran')\n")["sandbox"]["isolated"])

    def test_required_isolation_runs_nothing_without_it(self):
        with tempfile.TemporaryDirectory() as d:
            mark = os.path.join(d, "ran")
            with mock.patch.object(V.shutil, "which", return_value=None):
                ev = self.run_poc(f"open({mark!r}, 'w')\nraise SystemExit(1)\n", expect_fail=True, require_isolation=True)
            self.assertEqual((ev["verdict"], os.path.exists(mark)), ("UNVERIFIED", False), ev)
            self.assertIn("not run", ev["reason"])

    def test_a_folder_can_be_opened_for_reading(self):
        self.needs_isolation()
        with tempfile.TemporaryDirectory() as d:
            _write(d, "lib.txt", "shared")
            text = f"print(open({d!r} + '/lib.txt').read())\nopen({d!r} + '/new', 'w')\n"
            ev = self.run_poc(text, expect_output="(?s)shared.*Read-only", allow_read=[d])
            self.assertEqual((ev["verdict"], os.listdir(d)), ("VERIFIED", ["lib.txt"]), ev)
            self.assertEqual(ev["sandbox"]["allow_read"], [os.path.realpath(d)])

    def test_a_sandbox_that_cannot_start_is_not_a_failing_poc(self):
        self.needs_isolation()
        ev = self.run_poc("print('fine')\n", expect_fail=True, allow_read=["/no/such/folder"], require_isolation=True)
        self.assertEqual(ev["verdict"], "UNVERIFIED", ev)

    def test_python_reached_through_links_in_a_venv(self):
        self.needs_isolation()
        import venv
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as d:
            link = os.path.join(d, "launchers", "python3")
            os.mkdir(os.path.dirname(link))
            real = Path(os.path.realpath(sys.executable))
            os.symlink(real.parent.parent, os.path.join(d, "current"))        # a linked folder on the way
            os.symlink(os.path.join("..", "current", real.parent.name, real.name), link)
            venv.create(os.path.join(d, "env"), symlinks=True, with_pip=False)
            python = os.path.join(d, "env", "bin", "python")
            os.unlink(python)
            os.symlink(link, python)
            poc = _write(d, "poc.py", "import sys\nprint('venv' if sys.prefix != sys.base_prefix else 'lost')\n")
            for launcher in (python, link):
                with self.subTest(launcher=launcher):
                    done = subprocess.run([launcher, V.__file__, "--poc", poc, "--expect-output", "venv|lost",
                                           "--require-isolation"], capture_output=True, text=True)
                    self.assertIn("verdict: VERIFIED", done.stdout, done.stderr)
                    self.assertIn("stdout: " + ("venv" if launcher == python else "lost"), done.stdout)

    def test_files_kept_beside_python_are_hidden(self):
        self.needs_isolation()
        import venv
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as d:
            env = os.path.join(d, "env")             # like ~/.local, which holds more than Python
            venv.create(env, symlinks=True, with_pip=False)
            os.makedirs(os.path.join(env, "share"))
            private = _write(os.path.join(env, "share"), "notes.txt", "hunter2")
            poc = _write(d, "poc.py", f"import ssl, json, multiprocessing\nprint('ready')\nprint(open({private!r}).read())\n")
            done = subprocess.run([os.path.join(env, "bin", "python"), V.__file__, "--poc", poc, "--require-isolation",
                                   "--expect-output", "(?s)ready.*FileNotFoundError"], capture_output=True, text=True)
            self.assertIn("verdict: VERIFIED", done.stdout, done.stderr)
            self.assertNotIn("hunter2", done.stdout)

    def test_a_folder_opened_through_a_link_keeps_its_name(self):
        self.needs_isolation()
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "real", "bin"))
            _write(os.path.join(d, "real", "bin"), "tool.txt", "shared")
            link = os.path.join(d, "compiler")
            os.symlink("real", link)
            for opened in (link, os.path.join(link, "bin")):
                with self.subTest(opened=opened):
                    ev = self.run_poc(f"print(open({link!r} + '/bin/tool.txt').read())\n", expect_output="shared",
                                      allow_read=[opened])
                    self.assertEqual(ev["verdict"], "VERIFIED", ev)

    def test_processes_left_behind_are_stopped(self):
        self.needs_isolation()
        token = f"hg-left-{os.getpid()}"
        self.run_poc("import subprocess, sys\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)', "
                     f"{token!r}], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n")
        alive = [p for p in Path("/proc").glob("[0-9]*/cmdline") if token.encode() in _read(p)]
        self.assertEqual(alive, [])


def _read(path):
    try:
        return path.read_bytes()
    except OSError:
        return b""


if __name__ == "__main__":
    unittest.main()
