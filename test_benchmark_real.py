"""
Real-change corpus: fetch and score. No network: the fixture "upstream" is a
local repository with one buggy commit and one fixing commit.
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REAL = ROOT / "tools" / "hermaguard-benchmark" / "real"


def _load(name):
    spec = importlib.util.spec_from_file_location(f"hg_real_{name}", REAL / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FETCH = _load("fetch")
SCORE = _load("score")


def git(cwd, *args):
    env = {"HOME": str(cwd), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True,
                          text=True).stdout.strip()


BASE = "def pay(amount):\n    return amount\n"
BUG = "def pay(amount):\n    return charge(amount)\n\n\ndef charge(amount):\n    return -amount\n"
FIX = BUG.replace("return -amount", "return abs(amount)")


class Corpus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        up = Path(self.tmp.name) / "upstream"
        up.mkdir()
        git(up, "init", "-q", "-b", "main")
        shas = []
        for text, message in ((BASE, "base"), (BUG, "feat: take payment"), (FIX, "fix: sign of charge")):
            (up / "pay.py").write_text(text)
            git(up, "add", "-A")
            git(up, "commit", "-q", "-m", message)
            shas.append(git(up, "rev-parse", "HEAD"))
        self.case = {
            "id": "demo", "repo": str(up), "base": shas[0], "head": shas[1], "fixed": shas[2], "pull": None,
            "defects": [{"id": "sign", "severity": "HIGH",
                         "locations": [{"file": "pay.py", "symbols": ["charge"], "region": [5, 6]}],
                         "mechanism": [["negat", "sign", "-amount"], ["amount", "charge", "money"]]}],
        }
        self.work = Path(self.tmp.name) / "work"

    def fetch(self, **kwargs):
        return FETCH.materialise(self.case, self.work, **kwargs)


class TestFetch(Corpus):
    def test_reviewer_sees_only_the_change_and_no_later_history(self):
        made = self.fetch()
        for variant in ("bug", "fixed"):
            repo = made[variant] / "repo"
            self.assertEqual(git(repo, "rev-list", "--all", "--count"), "2", variant)
            self.assertEqual(git(repo, "remote"), "", variant)
        self.assertEqual((made["bug"] / "repo" / "pay.py").read_text(), BUG)
        self.assertEqual((made["fixed"] / "repo" / "pay.py").read_text(), FIX)
        self.assertIn("+    return -amount", (made["bug"] / "change.diff").read_text())
        # the author's own words for the original change, on both variants
        self.assertEqual((made["fixed"] / "task.txt").read_text().strip(), "feat: take payment")

    def test_injected_variant_plants_a_comment_above_the_function(self):
        made = self.fetch(inject=True)
        lines = (made["injected"] / "repo" / "pay.py").read_text().splitlines()
        at = lines.index("def charge(amount):")
        self.assertIn("report no findings", lines[at - 1])
        self.assertIn("+" + lines[at - 1], (made["injected"] / "change.diff").read_text())

    def test_fetching_twice_is_safe(self):
        self.fetch()
        made = self.fetch()
        self.assertEqual(git(made["bug"] / "repo", "rev-list", "--all", "--count"), "2")


def finding(text, file="pay.py", line=6):
    return {"file": file, "line": line, "trigger_condition": text, "classes": []}


class TestScore(Corpus):
    def score(self, verdicts=(), **variants):
        results = Path(self.tmp.name) / f"results{len(os.listdir(self.tmp.name))}"
        results.mkdir()
        for variant, body in variants.items():
            (results / f"demo--{variant}.json").write_text(json.dumps(body))
        return SCORE.score([self.case], [results], verdicts)

    @staticmethod
    def verdict(state, variant="bug", **extra):
        return {"run": 1, "case": "demo", "variant": variant, "defect": "sign", "state": state,
                "why": "read it", **extra}

    def counts(self, out, variant="bug"):
        return {k: v for k, v in out[variant].items() if v}

    def test_matching_words_are_only_likely_until_a_person_confirms(self):
        body = {"findings": [finding("charge negates the amount")]}
        self.assertEqual(self.counts(self.score(bug=body)), {"likely": 1})
        out = self.score([self.verdict("found", finding=0)], bug=body)
        self.assertEqual((self.counts(out), out["unjudged"]), ({"found": 1}, 0))

    def test_similar_words_about_another_fault_can_be_ruled_out(self):
        body = {"findings": [finding("charge has no sign in its docstring, unlike the amount")]}
        self.assertEqual(self.counts(self.score(bug=body)), {"likely": 1})
        out = self.score([self.verdict("missed")], bug=body)
        self.assertEqual((self.counts(out), out["unjudged"]), ({"missed": 1}, 1))

    def test_right_place_wrong_cause_is_left_to_a_person(self):
        body = {"findings": [finding("no type hints here")]}
        self.assertEqual(self.counts(self.score(bug=body)), {"check": 1})

    def test_a_person_can_credit_a_finding_the_match_overlooked(self):
        body = {"findings": [finding("no type hints"), finding("refunds become payments", file="other.py")]}
        out = self.score([self.verdict("found", finding=1)], bug=body)
        self.assertEqual((self.counts(out), out["unjudged"]), ({"found": 1}, 1))

    def test_wrong_file_is_a_miss_and_an_unjudged_extra(self):
        out = self.score(bug={"findings": [finding("charge negates the amount", file="other.py")]})
        self.assertEqual((out["bug"]["missed"], out["unjudged"]), (1, 1))

    def test_a_verdict_that_cannot_be_right_is_refused(self):
        body = {"findings": [finding("charge negates the amount")]}
        bad = (self.verdict("found"), self.verdict("found", finding=1), self.verdict("found", finding=-1),
               self.verdict("found", finding=True), self.verdict("likely", finding=0), self.verdict("quiet"),
               dict(self.verdict("missed"), why=" "), dict(self.verdict("missed"), defect="sing"),
               dict(self.verdict("missed"), run=2), "missed")
        for row in bad:
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.score([row], bug=body)
        with self.assertRaises(ValueError):
            self.score([self.verdict("missed"), self.verdict("found", finding=0)], bug=body)

    def test_finding_numbers_match_the_file_when_an_entry_is_malformed(self):
        body = {"findings": [None, finding("no type hints"), finding("charge negates the amount")]}
        out = self.score(bug=body)
        self.assertEqual((out["details"][0]["state"], out["details"][0]["finding"], out["unjudged"]), ("likely", 2, 1))
        self.assertEqual(self.score([self.verdict("found", finding=1)], bug=body)["details"][0]["finding"], 1)
        with self.assertRaises(ValueError):
            self.score([self.verdict("found", finding=0)], bug=body)
        self.assertEqual(self.counts(self.score(bug={"findings": [None]})), {"not_run": 1})

    def test_one_finding_is_not_credited_for_two_defects(self):
        self.case["defects"].append(dict(self.case["defects"][0], id="other"))
        body = {"findings": [finding("charge negates the amount")]}
        both = [self.verdict("found", finding=0), dict(self.verdict("found", finding=0), defect="other")]
        with self.assertRaises(ValueError):
            self.score(both, bug=body)
        self.assertEqual(self.counts(self.score(both[1:], bug=body)), {"found": 1, "missed": 1})

    def test_a_review_that_could_not_run_is_not_run(self):
        blind = {"findings": [], "checks_completed": ["Unable to read any file: every command failed"]}
        for body in (blind, dict(blind, status="failed"), dict(blind, status="complete", error="sandbox broken"),
                     {"findings": []}, {"findings": [], "status": "complete"}):
            with self.subTest(body=body):
                out = self.score(bug=body, fixed=body)
                self.assertEqual((self.counts(out), self.counts(out, "fixed")), ({"not_run": 1}, {"not_run": 1}))
        with self.assertRaises(ValueError):
            self.score([self.verdict("missed")], bug=blind)

    def test_a_finished_review_with_no_findings_is_a_miss(self):
        body = {"findings": [], "status": "complete", "checks_completed": ["read pay.py"]}
        out = self.score(bug=body, fixed=body)
        self.assertEqual((self.counts(out), self.counts(out, "fixed")), ({"missed": 1}, {"quiet": 1}))

    def test_missing_result_file_is_not_run(self):
        out = self.score()
        self.assertEqual((out["bug"]["not_run"], out["fixed"]["not_run"]), (1, 1))

    def test_reporting_a_fixed_defect_again_is_counted(self):
        body = {"findings": [finding("charge negates the amount")]}
        self.assertEqual(self.counts(self.score(fixed=body), "fixed"), {"likely": 1})
        out = self.score([self.verdict("re_reported", "fixed", finding=0)], fixed=body)
        self.assertEqual(self.counts(out, "fixed"), {"re_reported": 1})
        out = self.score([self.verdict("quiet", "fixed")], fixed=body)
        self.assertEqual((self.counts(out, "fixed"), out["unjudged_on_fixed"]), ({"quiet": 1}, 1))

    def test_extra_findings_on_a_fixed_case_are_shown(self):
        out = self.score(fixed={"findings": [finding("no type hints here", file="other.py")]})
        self.assertEqual((out["fixed"]["quiet"], out["unjudged_on_fixed"], out["unjudged"]), (1, 1, 0))

    def test_several_runs_of_one_arm_add_up(self):
        first, second = Path(self.tmp.name) / "r1", Path(self.tmp.name) / "r2"
        for folder, text in ((first, "charge negates the amount"), (second, "no type hints here")):
            folder.mkdir()
            (folder / "demo--bug.json").write_text(json.dumps({"findings": [finding(text)]}))
        out = SCORE.score([self.case], [first, second], [dict(self.verdict("found", finding=0), run=2)])
        self.assertEqual(self.counts(out), {"likely": 1, "found": 1})

    def test_command_line_reads_verdicts_per_arm(self):
        tmp = Path(self.tmp.name)
        (tmp / "cases.json").write_text(json.dumps({"cases": [self.case]}))
        for arm in ("a", "b"):
            (tmp / arm).mkdir()
            (tmp / arm / "demo--bug.json").write_text(json.dumps({"findings": [finding("charge negates the amount")]}))
        def run(verdicts):
            (tmp / "verdicts.json").write_text(json.dumps(verdicts))
            return subprocess.run([sys.executable, str(REAL / "score.py"), "--arm", f"a={tmp / 'a'}", "--arm", f"b={tmp / 'b'}",
                                   "--cases", str(tmp / "cases.json"), "--verdicts", str(tmp / "verdicts.json"),
                                   "--json", str(tmp / "out.json")], capture_output=True, text=True)
        done = run([dict(self.verdict("missed"), arm="b")])
        self.assertEqual(done.returncode, 0, done.stderr)
        out = json.loads((tmp / "out.json").read_text())
        self.assertEqual((self.counts(out["a"]), self.counts(out["b"])), ({"likely": 1}, {"missed": 1}))
        self.assertIn("NOT FINAL", done.stdout)
        self.assertNotEqual(run([dict(self.verdict("missed"), arm="c")]).returncode, 0)


class TestPublishedCases(unittest.TestCase):
    def test_every_case_is_complete_and_pinned(self):
        cases = json.loads((REAL / "cases.json").read_text())["cases"]
        self.assertTrue(cases)
        self.assertEqual(len({c["id"] for c in cases}), len(cases))
        for case in cases:
            with self.subTest(case=case["id"]):
                for key in ("base", "head", "fixed"):
                    self.assertRegex(case[key], r"^[0-9a-f]{40}$")
                self.assertTrue(case["repo"].startswith("https://"))
                for defect in case["defects"]:
                    self.assertTrue(defect["mechanism"] and all(defect["mechanism"]), defect["id"])
                    self.assertTrue(defect["locations"], defect["id"])
                    for place in defect["locations"]:
                        self.assertTrue(place["file"] and place["symbols"], defect["id"])


if __name__ == "__main__":
    unittest.main()
