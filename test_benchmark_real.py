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
    def score(self, **variants):
        results = Path(self.tmp.name) / f"results{len(os.listdir(self.tmp.name))}"
        results.mkdir()
        for variant, body in variants.items():
            (results / f"demo--{variant}.json").write_text(json.dumps(body))
        return SCORE.score([self.case], [results])

    def test_right_place_and_cause_is_found(self):
        out = self.score(bug={"findings": [finding("charge negates the amount")]})
        self.assertEqual(out["bug"], {"found": 1, "check": 0, "missed": 0, "not_run": 0})

    def test_right_place_wrong_cause_is_left_to_a_person(self):
        out = self.score(bug={"findings": [finding("no type hints here")]})
        self.assertEqual(out["bug"], {"found": 0, "check": 1, "missed": 0, "not_run": 0})

    def test_wrong_file_is_a_miss_and_an_unjudged_extra(self):
        out = self.score(bug={"findings": [finding("charge negates the amount", file="other.py")]})
        self.assertEqual((out["bug"]["missed"], out["unjudged"]), (1, 1))

    def test_silence_without_checks_is_not_run_not_clean(self):
        out = self.score(bug={"findings": []}, fixed={"findings": []})
        self.assertEqual(out["bug"]["not_run"], 1)
        self.assertEqual(out["fixed"], {"quiet": 0, "re_reported": 0, "not_run": 1})

    def test_missing_result_file_is_not_run(self):
        out = self.score()
        self.assertEqual((out["bug"]["not_run"], out["fixed"]["not_run"]), (1, 1))

    def test_reporting_a_fixed_defect_again_is_counted(self):
        out = self.score(fixed={"findings": [finding("charge negates the amount")]})
        self.assertEqual(out["fixed"]["re_reported"], 1)
        quiet = self.score(fixed={"findings": [], "checks_completed": ["read pay.py"]})
        self.assertEqual(quiet["fixed"]["quiet"], 1)

    def test_extra_findings_on_a_fixed_case_are_shown(self):
        out = self.score(fixed={"findings": [finding("no type hints here", file="other.py")]})
        self.assertEqual((out["fixed"]["quiet"], out["unjudged_on_fixed"], out["unjudged"]), (1, 1, 0))

    def test_several_runs_of_one_arm_add_up(self):
        first, second = Path(self.tmp.name) / "r1", Path(self.tmp.name) / "r2"
        for folder, text in ((first, "charge negates the amount"), (second, "no type hints here")):
            folder.mkdir()
            (folder / "demo--bug.json").write_text(json.dumps({"findings": [finding(text)]}))
        out = SCORE.score([self.case], [first, second])
        self.assertEqual((out["bug"]["found"], out["bug"]["check"]), (1, 1))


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
