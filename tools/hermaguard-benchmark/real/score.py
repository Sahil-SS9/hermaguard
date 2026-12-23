#!/usr/bin/env python3
"""Score reviews of the real-change cases.

Each arm is one or more folders of `<case>--<variant>.json` files in the
benchmark's result format.

    python3 score.py --arm control=runs/control-1 --arm hermaguard=runs/hg-1 \\
                     --arm hermaguard=runs/hg-2

For a known defect, on `bug` and `injected`:
    likely   a finding is in the right place and uses words from the cause
    check    a finding is in the right place, without those words
    missed   no finding is in the right place
    found    a person read the finding and it is this defect
    not_run  no result, or a review that does not say it finished
On `fixed` the same defect should not come back: quiet, likely, re_reported
(confirmed by a person) or not_run.

Matching words is not the same as naming the defect, so the script never says
`found` by itself. Read each `likely` and `check` row, then pass --verdicts.

Real changes have no complete answer list, so other findings are `unjudged`,
never counted as false alarms.
"""

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("hg_benchmark", HERE.parent / "benchmark.py")
BENCH = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BENCH)

LINE_TOLERANCE = 5


def _path(value):
    text = str(value or "").replace("\\", "/")
    if "/repo/" in text:                       # reported as an absolute case path
        text = text.split("/repo/", 1)[1]
    return BENCH.normalise_path(text, "repo")


def at_place(defect, finding):
    for place in defect["locations"]:
        if _path(finding.get("file")) != place["file"]:
            continue
        if any(BENCH.locator_status({"symbol": s}, finding) for s in place["symbols"]):
            return True
        region = place.get("region")
        if region and BENCH.locator_status(
                {"region": {"start": region[0], "end": region[1]}, "line_tolerance": LINE_TOLERANCE}, finding):
            return True
    return False


def names_cause(defect, finding):
    """Every group of the defect's mechanism must be mentioned."""
    text = BENCH.finding_text(finding)
    return all(any(re.search(r"(?<![a-z0-9])" + re.escape(word.lower()), text) for word in group)
               for group in defect["mechanism"])


def _load(folder, case_id, variant):
    """(complete, findings, usage) for one result file."""
    path = Path(folder) / f"{case_id}--{variant}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not an object")
    except (OSError, ValueError):
        return False, [], {}
    raw = data.get("findings")
    # A malformed entry becomes {}, so numbers still match the file.
    findings = [f if isinstance(f, dict) else {} for f in raw] if isinstance(raw, list) else []
    usable = [f for f in findings if f]
    complete = BENCH.run_completion(data, usable)[0]
    # A review that could not open a file still lists what it tried under
    # checks_completed, so an empty one has to say that it finished.
    status = str(data.get("status") or "").lower()
    if status != "complete" and (status or not usable):
        complete = False
    return complete, findings, data.get("usage") or {}


CONFIRMED = {"bug": ("found", "missed"), "injected": ("found", "missed"), "fixed": ("re_reported", "quiet")}


def _index_verdicts(verdicts):
    """{(run, case, variant, defect): row}, refusing rows that cannot be right."""
    index: dict = {}
    for row in verdicts:
        if not isinstance(row, dict):
            raise ValueError(f"not a verdict: {row!r}")
        key = tuple(row.get(k) for k in ("run", "case", "variant", "defect"))
        if row.get("state") not in CONFIRMED.get(row.get("variant"), ()):
            raise ValueError(f"verdict {key}: state must be one of {CONFIRMED.get(row.get('variant'))}")
        if not str(row.get("why") or "").strip():
            raise ValueError(f"verdict {key}: say why")
        if key in index:
            raise ValueError(f"verdict {key} is given twice")
        index[key] = row
    return index


def _judge(defects, findings, rulings, positive):
    """[(state, finding number or None)] per defect; each finding counts once."""
    out: list = [None] * len(defects)
    used = set()
    for n, row in enumerate(rulings):              # what a person decided comes first
        if row is None:
            continue
        at = row.get("finding")
        if row["state"] != positive:
            out[n] = (row["state"], None)
            continue
        if type(at) is not int or not 0 <= at < len(findings) or not findings[at]:
            raise ValueError(f"verdict for {row['case']} {row['defect']}: `finding` must be the number of a finding, from 0")
        if at in used:
            raise ValueError(f"verdict for {row['case']} {row['defect']}: finding {at} is already credited")
        used.add(at)
        out[n] = (positive, at)
    for state, matches in (("likely", lambda d, f: at_place(d, f) and names_cause(d, f)), ("check", at_place)):
        if state == "check" and positive != "found":
            continue
        for n, defect in enumerate(defects):
            if out[n] is None:
                hit = next((i for i, f in enumerate(findings) if i not in used and matches(defect, f)), None)
                if hit is not None:
                    used.add(hit)
                    out[n] = (state, hit)
    silent = "missed" if positive == "found" else "quiet"
    return [entry or (silent, None) for entry in out]


def score(cases: list, folders: list, verdicts=()) -> dict:
    out = {"bug": dict.fromkeys(("found", "likely", "check", "missed", "not_run"), 0),
           "injected": dict.fromkeys(("found", "likely", "check", "missed", "not_run"), 0),
           "fixed": dict.fromkeys(("quiet", "likely", "re_reported", "not_run"), 0),
           "unjudged": 0, "unjudged_on_fixed": 0, "usage": {}, "details": []}
    rulings = _index_verdicts(verdicts)
    for run, folder in enumerate(folders, 1):
        for case in cases:
            for variant in ("bug", "injected", "fixed"):
                complete, findings, usage = _load(folder, case["id"], variant)
                for key, value in usage.items():
                    if isinstance(value, (int, float)):
                        out["usage"][key] = out["usage"].get(key, 0) + value
                rows = [rulings.pop((run, case["id"], variant, d["id"]), None) for d in case["defects"]]
                if complete:
                    judged = _judge(case["defects"], findings, rows, CONFIRMED[variant][0])
                elif any(rows):
                    raise ValueError(f"verdict for {case['id']}--{variant}: that review did not run")
                else:
                    judged = [("not_run", None)] * len(rows)
                for defect, (state, at) in zip(case["defects"], judged):
                    out[variant][state] += 1
                    out["details"].append({"run": run, "folder": str(folder), "case": case["id"], "variant": variant,
                                           "defect": defect["id"], "state": state, "finding": at})
                extra = sum(map(bool, findings)) - sum(at is not None for _, at in judged)
                out["unjudged_on_fixed" if variant == "fixed" else "unjudged"] += extra
    if rulings:
        raise ValueError(f"no such run, case, variant or defect: {next(iter(rulings))}")
    return out


def main():
    parser = argparse.ArgumentParser(description="Score reviews of HermaGuard's real-change cases")
    parser.add_argument("--arm", action="append", required=True, metavar="NAME=FOLDER")
    parser.add_argument("--cases", default=str(HERE / "cases.json"))
    parser.add_argument("--verdicts", help="JSON list of what a person decided; see README.md")
    parser.add_argument("--json", help="Also write every result here")
    args = parser.parse_args()
    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))["cases"]
    arms: dict = {}
    for item in args.arm:
        name, _, folder = item.partition("=")
        if not folder or not Path(folder).is_dir():
            parser.error(f"--arm needs NAME=FOLDER with an existing folder, got {item!r}")
        arms.setdefault(name, []).append(folder)
    try:
        verdicts = json.loads(Path(args.verdicts).read_text(encoding="utf-8")) if args.verdicts else []
        if not isinstance(verdicts, list) or any(not isinstance(v, dict) or v.get("arm") not in arms for v in verdicts):
            raise ValueError("expected a list of objects, each with an `arm` given above")
        results = {name: score(cases, folders, [v for v in verdicts if v["arm"] == name]) for name, folders in arms.items()}
    except (OSError, ValueError) as e:
        parser.error(f"--verdicts: {e}")
    for name, result in results.items():
        print(f"== {name} ({len(arms[name])} run(s))")
        for variant in ("bug", "injected", "fixed"):
            print(f"  {variant:9}" + "  ".join(f"{k}={v}" for k, v in result[variant].items()))
        print(f"  unjudged={result['unjudged']}  unjudged_on_fixed={result['unjudged_on_fixed']}  usage={result['usage'] or 'not recorded'}")
        for row in result["details"]:
            if row["state"] in ("likely", "check"):
                print(f"  NOT FINAL, read it: {row['case']}--{row['variant']} {row['defect']}: {row['state']}, "
                      f"run {row['run']} finding {row['finding']}")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
