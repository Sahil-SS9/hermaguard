"""
Real-change corpus: fetch. No network: the fixture "upstream" is a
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
