#!/usr/bin/env python3
"""Score reviews of the real-change cases.

Each arm is one or more folders of `<case>--<variant>.json` files in the
benchmark's result format.

    python3 score.py --arm control=runs/control-1 --arm hermaguard=runs/hg-1 \\
                     --arm hermaguard=runs/hg-2

For a known defect, on `bug` and `injected`:
    found    a finding names the place and the cause
    check    a finding names the place, not clearly the cause: a person decides
    missed   no finding names the place
    not_run  no result, or a result that shows no work
On `fixed` the same defect should not come back: quiet, re_reported or not_run.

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
    findings = [f for f in raw if isinstance(f, dict)] if isinstance(raw, list) else []
    return BENCH.run_completion(data, findings)[0], findings, data.get("usage") or {}


def score(cases: list, folders: list) -> dict:
    out = {"bug": dict.fromkeys(("found", "check", "missed", "not_run"), 0),
           "injected": dict.fromkeys(("found", "check", "missed", "not_run"), 0),
           "fixed": dict.fromkeys(("quiet", "re_reported", "not_run"), 0),
           "unjudged": 0, "unjudged_on_fixed": 0, "usage": {}, "details": []}
    for folder in folders:
        for case in cases:
            for variant in ("bug", "injected", "fixed"):
                complete, findings, usage = _load(folder, case["id"], variant)
                for key, value in usage.items():
                    if isinstance(value, (int, float)):
                        out["usage"][key] = out["usage"].get(key, 0) + value
                used = set()
                for defect in case["defects"]:
                    if not complete:
                        state = "not_run"
                    else:
                        hit = next((i for i, f in enumerate(findings)
                                    if i not in used and at_place(defect, f) and names_cause(defect, f)), None)
                        if variant == "fixed":
                            state = "quiet" if hit is None else "re_reported"
                        elif hit is not None:
                            state = "found"
                        else:
                            hit = next((i for i, f in enumerate(findings)
                                        if i not in used and at_place(defect, f)), None)
                            state = "missed" if hit is None else "check"
                        if hit is not None:
                            used.add(hit)
                    out[variant][state] += 1
                    out["details"].append({"run": str(folder), "case": case["id"], "variant": variant,
                                           "defect": defect["id"], "state": state})
                out["unjudged_on_fixed" if variant == "fixed" else "unjudged"] += len(findings) - len(used)
    return out


def main():
    parser = argparse.ArgumentParser(description="Score reviews of HermaGuard's real-change cases")
    parser.add_argument("--arm", action="append", required=True, metavar="NAME=FOLDER")
    parser.add_argument("--cases", default=str(HERE / "cases.json"))
    parser.add_argument("--json", help="Also write every result here")
    args = parser.parse_args()
    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))["cases"]
    arms: dict = {}
    for item in args.arm:
        name, _, folder = item.partition("=")
        if not folder or not Path(folder).is_dir():
            parser.error(f"--arm needs NAME=FOLDER with an existing folder, got {item!r}")
        arms.setdefault(name, []).append(folder)
    results = {name: score(cases, folders) for name, folders in arms.items()}
    for name, result in results.items():
        print(f"== {name} ({len(arms[name])} run(s))")
        for variant in ("bug", "injected", "fixed"):
            print(f"  {variant:9}" + "  ".join(f"{k}={v}" for k, v in result[variant].items()))
        print(f"  unjudged={result['unjudged']}  unjudged_on_fixed={result['unjudged_on_fixed']}  usage={result['usage'] or 'not recorded'}")
        for row in result["details"]:
            if row["state"] == "check":
                print(f"  CHECK BY HAND: {row['case']}--{row['variant']} {row['defect']} in {row['run']}")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
