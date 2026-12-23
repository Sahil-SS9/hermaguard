#!/usr/bin/env python3
"""HermaGuard GitHub Action helper.

All values arrive through environment variables, never through shell
interpolation, so a hostile filename or input cannot become a command.

Subcommands
  select   work out which changed files are in scope; write the NUL-delimited
           list the scanner reads with --files-from, plus a JSON manifest.
  report   validate the scanner output, derive one result state, and write the
           PR comment (comment.md) and the exit decision (decision.json) from
           the same data so they can never disagree.
  enforce  exit with the decision recorded by `report`.

Result states: complete, partial, unavailable, out_of_scope.
An empty findings list means "clean" ONLY when the state is complete.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# Extensions the deterministic scanner has tools for (see LANGUAGE_TOOLS in
# tools/hermaguard-prescan/hermaguard-prescan.py).
SCANNABLE_EXTS = {".py", ".ts", ".tsx", ".js", ".go", ".rs", ".java"}
ZERO_SHA = "0" * 40

# Suppression rules are read from the base revision, never from the change.
RULES_PATHS = (".kensei/hermaguard-rules.yaml", "hermaguard-rules.yaml")
# Files that can change what a scanner reports. A change that edits one is
# called out in the comment for a person to check.
SCANNER_SETTINGS = ("*hermaguard-rules.yaml", "*hermaguard.yaml", "*ruff.toml", "*pyproject.toml",
                    "*.bandit", "*.semgrepignore", "*.eslintrc*", "*eslint.config.*",
                    "*.gosec*", "*clippy.toml")
HUNK = re.compile(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@")
# Comments that hide findings away from their own line: (tool, pattern, how far
# they reach). One on a line of the finding itself needs no pattern: that line
# was changed. For ESLint, `rules` is what follows and may name single rules.
RULES = r"(?P<rules>.*)"
REACHING = [
    ("ruff", re.compile(r"#\s*(ruff|flake8)\s*:\s*noqa\b", re.I), "file"),
    ("ruff", re.compile(r"#\s*ruff\s*:\s*(disable|ignore)\b", re.I), "below"),
    ("eslint", re.compile(r"eslint-disable(?!-(next-)?line)\b" + RULES), "below"),
    ("eslint", re.compile(r"/\*(?!.*\*/).*eslint-disable-next-line"), "below"),     # ends on a later line
    ("eslint", re.compile(r"(/\*|^)\s*eslint\s" + RULES), "file"),
    ("eslint", re.compile(r"(/\*|^)\s*(globals?|exported)\s"), "file"),
    ("eslint", re.compile(r"eslint-disable-next-line\b" + RULES), "next"),
    ("semgrep", re.compile(r"\bnosem(grep)?\b", re.I), "next"),
    ("gosec", re.compile(r"#\s*nosec\b|\bgosec:disable\b"), "below"),      # the whole block that follows
]
# These end one. Deleting it lets the earlier comment reach further down.
ENDING = {"ruff": re.compile(r"#\s*ruff\s*:\s*enable\b", re.I), "eslint": re.compile(r"eslint-enable\b" + RULES),
          "gosec": re.compile(r"\bgosec:enable\b")}
ODD_LINE_BREAK = re.compile("\r(?!\n)|[\u2028\u2029]")


def parse_patterns(raw: str) -> list[str]:
    """Skip patterns may be separated by newlines or commas (a literal
    backslash-n typed into a YAML default is also accepted)."""
    raw = raw.replace("\\n", "\n")
    out = []
    for chunk in raw.replace(",", "\n").split("\n"):
        chunk = chunk.strip()
        if chunk:
            out.append(chunk)
    return out


def parse_int(raw: str, default: int) -> int:
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def resolve_range(env) -> tuple[str, str]:
    base = env.get("BASE_SHA", "").strip()
    head = env.get("HEAD_SHA", "").strip()
    if not base:
        base = env.get("PUSH_BEFORE", "").strip()
        head = env.get("PUSH_AFTER", "").strip()
    if not base or base == ZERO_SHA:
        base, head = "HEAD~1", "HEAD"
    if not head:
        head = "HEAD"
    return base, head


def git_changed(base: str, head: str) -> list[str]:
    """Changed (not deleted) paths, NUL-safe."""
    proc = subprocess.run(
        ["git", "diff", "-z", "--name-only", "--diff-filter=ACMRT", base, head, "--"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "git diff failed: " + proc.stderr.decode("utf-8", "replace").strip())
    return [n.decode("utf-8", "surrogateescape")
            for n in proc.stdout.split(b"\0") if n]


def git_output(*args: str) -> bytes | None:
    """Raw stdout of a git command, or None when it fails."""
    proc = subprocess.run(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    return proc.stdout if proc.returncode == 0 else None


def rules_from_base(base: str, target: Path) -> str | None:
    """Copy the base revision's suppression rules to `target`. Returns the path
    they came from, or None (and no file) when the base has no rules."""
    target.unlink(missing_ok=True)
    for candidate in RULES_PATHS:
        content = git_output("show", f"{base}:{candidate}")
        if content is not None:
            target.write_bytes(content)
            return candidate
    return None


def changed_names(base: str, head: str) -> list[tuple[str | None, str]]:
    """(old path or None, path) for every changed file, renames paired."""
    raw = git_output("diff", "-z", "-M", "--name-status", base, head, "--")
    if raw is None:
        raise RuntimeError("git diff --name-status failed")
    fields = [f.decode("utf-8", "surrogateescape") for f in raw.split(b"\0") if f]
    pairs, i = [], 0
    while i < len(fields):
        status = fields[i]
        if status[:1] in ("R", "C"):
            pairs.append((fields[i + 1], fields[i + 2]))
            i += 3
        else:
            pairs.append((None, fields[i + 1]))
            i += 2
    return pairs


def changed_lines(base: str, head: str, old: str | None, path: str) -> tuple[list, list, list]:
    """What this change did to `path`: the line numbers at head it added or
    edited, the line numbers it only deleted something after, and every line it
    removed as [first line at head that now follows, text]."""
    paths = [p for p in (old, path) if p]
    # --text: a .gitattributes entry must not be able to hide which lines changed
    raw = git_output("--literal-pathspecs", "diff", "-M", "-U0", "--no-color", "--text",
                     "--no-textconv", "--no-ext-diff", base, head, "--", *paths)
    if raw is None:
        raise RuntimeError("git diff failed while reading changed lines")
    added, gaps, removed, follows = [], [], [], None
    for text in raw.decode("utf-8", "replace").split("\n"):
        hunk = HUNK.match(text)
        if hunk:
            start, count = int(hunk[1]), int(hunk[2] or 1)
            added.extend(range(start, start + count))
            if not count:
                gaps.append(start)
            follows = start if count else start + 1
        elif text.startswith("diff --git "):
            follows = None
        elif follows is not None and text.startswith("-"):
            removed.append([follows, text[1:]])
    return added, gaps, removed


def rule_names(text: str) -> set:
    return set(re.split(r"[\s,:\"'{}\[\]]+", text)) - {""}


def new_markers(path: str, lines: list, gaps: list = (), removed: list = ()) -> dict:
    """Where this change let suppression comments reach beyond their own
    statement: {"reach": [[tool, first line, last line, rules]], "gaps": lines
    something was deleted after}. That is comments it added, and older ones that
    a deletion moved onto other code. A comment hides only its own tool's
    findings, and only `rules` when it names them. Tool "*" means every tool,
    where line numbers cannot be relied on: a link, whose content lives in
    another file, or unusual line breaks, which git does not count."""
    everything = {"reach": [["*", 0, sys.maxsize, ""]], "gaps": []}
    if os.path.islink(path):
        return everything
    try:
        text = Path(path).read_bytes().decode("utf-8", "replace")
    except OSError:
        return {}
    if ODD_LINE_BREAK.search(text):
        return everything
    text = text.split("\n")

    def rules(match):
        named = match.groupdict().get("rules") or ""
        in_block = "/*" in match.string[:match.end()]
        if in_block and "*/" not in named:
            return ""                     # goes on over more lines: take it as every rule
        return re.split(r"\*/|--", named)[0].strip()

    def below(tool, first, rule_list):
        """One reach per named rule, each to the comment that surely enables it
        again. Followed for ESLint only: ruff and gosec go to the file's end."""
        for rule in sorted(rule_names(rule_list)) or [""]:
            last = sys.maxsize
            for n in range(first, len(text) + 1) if tool == "eslint" else ():
                match = ENDING[tool].search(text[n - 1])
                if match and "*/" in match["rules"]:
                    enabled = rule_names(rules(match))
                    if not enabled or rule in enabled:
                        last = n
                        break
            reach.append([tool, first, last, rule])

    reach: list = []
    for n in lines:
        for tool, marker, extent in REACHING:
            match = marker.search(text[n - 1]) if n <= len(text) else None
            if not match:
                continue
            if extent == "below":
                below(tool, n, rules(match))
            else:
                first, last = (n + 1, n + 1) if extent == "next" else (0, sys.maxsize)
                reach.append([tool, first, last, rules(match)])
    for n in gaps:                        # what follows the comment is now something else
        for tool, marker, extent in REACHING:
            match = marker.search(text[n - 1]) if extent == "next" and 0 < n <= len(text) else None
            if match:
                reach.append([tool, n + 1, n + 1, rules(match)])
    for follows, gone in removed:
        for tool, ending in ENDING.items():
            match = ending.search(gone)
            if match:
                below(tool, follows, rules(match))
    return {"reach": reach, "gaps": list(gaps)} if reach or gaps else {}


def ruff_table(rev: str, path: str):
    """The [tool.ruff] table of a pyproject.toml at `rev`; the raw bytes when it
    cannot be parsed, so that any edit then counts as a change."""
    raw = git_output("show", f"{rev}:{path}")
    if raw is None:
        return None
    try:
        import tomllib  # Python 3.11+
        return tomllib.loads(raw.decode("utf-8")).get("tool", {}).get("ruff")
    except (ImportError, ValueError):
        return raw


RUFF_CONFIGS = ("ruff.toml", ".ruff.toml", "pyproject.toml")


def ruff_extended_files(rev: str) -> tuple[set, bool]:
    """Files at `rev` that ruff settings pull in with `extend`, which can have any
    name, and whether some of them could not be worked out."""
    listing = git_output("ls-tree", "-r", "-z", "--name-only", rev)
    if listing is None:
        return set(), True
    names = [n.decode("utf-8", "surrogateescape") for n in listing.split(b"\0")]
    queue = [n for n in names if os.path.basename(n) in RUFF_CONFIGS]
    seen, extended, unsure = set(queue), set(), False
    while queue:
        path = queue.pop()
        raw = git_output("show", f"{rev}:{path}")
        if raw is None or b"ruff" not in raw + path.encode("utf-8", "replace") and path not in extended:
            continue
        try:
            import tomllib  # Python 3.11+
            table = tomllib.loads(raw.decode("utf-8"))
            if os.path.basename(path) == "pyproject.toml":
                table = table.get("tool", {}).get("ruff", {})
            target = table.get("extend")
        except (ImportError, ValueError, AttributeError):
            unsure = True
            continue
        if not isinstance(target, str):
            continue
        if target.startswith(("/", "~")) or "$" in target:
            unsure = True               # depends on the machine
            continue
        target = os.path.normpath(os.path.join(os.path.dirname(path), target))
        extended.add(target)
        if target not in seen:
            seen.add(target)
            queue.append(target)
    return extended, unsure


def ruff_settings_changed(base: str, head: str, pairs: list, extended=(), unsure: bool = False) -> bool:
    if unsure or any(p in extended for pair in pairs for p in pair):
        return True
    for old, new in pairs:
        name = os.path.basename(new)
        if name in ("ruff.toml", ".ruff.toml") or (old and os.path.basename(old) in ("ruff.toml", ".ruff.toml")):
            return True
        if "pyproject.toml" in (name, os.path.basename(old or "")):
            if ruff_table(base, old or new) != ruff_table(head, new):
                return True
    return False


def classify(changed: list[str], patterns: list[str], max_files: int) -> dict:
    in_scope, skipped_pattern, not_scannable = [], [], []
    for path in changed:
        if any(fnmatch.fnmatchcase(path, pat) for pat in patterns):
            skipped_pattern.append(path)
        elif Path(path).suffix.lower() in SCANNABLE_EXTS:
            in_scope.append(path)
        else:
            not_scannable.append(path)
    return {
        "changed": changed,
        "in_scope": in_scope,
        "skipped_by_pattern": skipped_pattern,
        "not_scannable": not_scannable,
        "max_files": max_files,
        "over_cap": len(in_scope) > max_files,
    }


def write_output(env, key: str, value: str) -> None:
    target = env.get("GITHUB_OUTPUT")
    if not target:
        return
    if "\n" in value or "\r" in value:
        raise ValueError(f"refusing multi-line value for output {key!r}")
    with open(target, "a", encoding="utf-8") as fh:
        fh.write(f"{key}={value}\n")


def cmd_select(env) -> int:
    work = Path(env.get("RUNNER_TEMP") or ".") / "hermaguard"
    work.mkdir(parents=True, exist_ok=True)
    base, head = resolve_range(env)
    changed = git_changed(base, head)
    manifest = classify(
        changed,
        parse_patterns(env.get("SKIP_PATTERNS", "")),
        parse_int(env.get("MAX_FILES", "50"), 50),
    )
    manifest["base"], manifest["head"] = base, head

    scan_list = [] if manifest["over_cap"] else manifest["in_scope"]
    manifest["rules_source"] = rules_from_base(base, work / "rules.yaml")
    # Scanners read the checkout, which on pull_request is a merge commit whose
    # line numbers can differ from `head`. Compare the base with what is scanned.
    scanned = (git_output("rev-parse", "HEAD") or head.encode()).decode().strip()
    pairs = changed_names(base, scanned)
    old_name = {new: old for old, new in pairs}
    changes = {p: changed_lines(base, scanned, old_name.get(p), p) for p in scan_list}
    manifest["added_lines"] = {p: added for p, (added, _, _) in changes.items()}
    manifest["new_markers"] = {p: new_markers(p, *change) for p, change in changes.items()}
    marker = work / "ruff_settings_changed"
    marker.unlink(missing_ok=True)
    extended, unsure = ruff_extended_files(scanned)
    if ruff_settings_changed(base, scanned, pairs, extended, unsure):
        marker.write_text("yes\n")
    manifest["settings_edited"] = sorted({
        p for pair in pairs for p in pair
        if p and (p in extended or any(fnmatch.fnmatchcase(p, pat) for pat in SCANNER_SETTINGS))})
    (work / "files.list").write_bytes(
        b"\0".join(p.encode("utf-8", "surrogateescape") for p in scan_list))
    (work / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=True), encoding="utf-8")

    write_output(env, "changed_count", str(len(changed)))
    write_output(env, "scan_count", str(len(scan_list)))
    write_output(env, "over_cap", "true" if manifest["over_cap"] else "false")
    print(f"changed={len(changed)} in_scope={len(manifest['in_scope'])} "
          f"scan_list={len(scan_list)} over_cap={manifest['over_cap']}")
    return 0


# ---------------------------------------------------------------- report ----

STATES = ("complete", "partial", "unavailable", "out_of_scope")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
PER_SEVERITY_CAP = 10


def safe(text, limit=200) -> str:
    """Make tool/PR-controlled text inert in a markdown comment."""
    text = " ".join(str(text).split())
    text = text.replace("`", "'").replace("@", "@\u200b").replace("|", "\\|")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text[:limit] + ("..." if len(text) > limit else "")


def normalise_block_on(raw: str) -> tuple[str, str | None]:
    value = (raw or "").strip().upper()
    if value in ("CRITICAL", "HIGH", "NEVER"):
        return value.lower() if value == "NEVER" else value, None
    return "HIGH", f"unrecognised block_on {safe(raw, 40)!r}; treated as HIGH"


def load_report(path: Path, expected_files: list[str]) -> tuple[dict | None, str | None]:
    """Return (report, None) when the scanner output is usable, else (None, why)."""
    if not path.is_file():
        return None, "scanner produced no report file"
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"report is not valid JSON ({exc.__class__.__name__})"
    if not isinstance(report, dict):
        return None, "report is not a JSON object"
    findings, stats = report.get("findings"), report.get("stats")
    if not isinstance(findings, list) or not isinstance(stats, dict):
        return None, "report is missing `findings` or `stats`"
    if stats.get("state") not in STATES:
        return None, "report has no valid `stats.state` (scanner too old or output corrupted)"
    if not all(isinstance(f, dict) for f in findings):
        return None, "report `findings` contains non-objects"
    listed = report.get("files")
    if isinstance(listed, list) and expected_files:
        got = sorted(r.get("path", "") for r in listed if isinstance(r, dict))
        if got != sorted(expected_files):
            return None, "report does not cover the files that were sent to the scanner"
    return report, None


SEVERITY_ALIASES = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW", "NOTE": "LOW"}


def norm_severity(raw) -> str:
    sev = str(raw or "LOW").upper()
    sev = SEVERITY_ALIASES.get(sev, sev)
    return sev if sev in SEVERITIES else "LOW"


def repo_path(name) -> str:
    """Scanners report ./a.py, a.py or an absolute path; make them comparable."""
    return os.path.relpath(os.path.realpath(str(name)), os.path.realpath(os.getcwd()))


def finding_key(f: dict) -> tuple:
    return (f.get("tool"), f.get("rule_id"), repo_path(f.get("file", "")), f.get("line"))


def hidden_by_comments(report: dict, strict: dict, added: dict, markers: dict | None = None) -> tuple[list, list]:
    """Findings the comment-ignoring scan sees and the normal one does not, or
    rates lower, split into those this change is responsible for and those that
    were hidden before it.

    A marker can sit on any line of a statement, on the line above, or at the top
    of a file, while the finding is reported on another line. So the change is
    responsible when it touched any line of the finding, or added a marker that
    reaches it."""
    def rank(f):
        return SEVERITIES.index(norm_severity(f.get("severity")))    # 0 is the worst

    paths = {repo_path(p): p for p in added}     # a link is reported under its real name or its own
    seen: dict = {}
    for f in report["findings"]:
        seen[finding_key(f)] = min(rank(f), seen.get(finding_key(f), len(SEVERITIES)))
    new, old = [], []
    for f in strict["findings"]:
        if seen.get(finding_key(f), len(SEVERITIES)) <= rank(f):
            continue
        path = paths.get(repo_path(f.get("file", "")))
        line = f.get("line") or 0
        first, tool = f.get("start_line") or line, f.get("tool")
        touched = range(first, max(f.get("end_line") or 0, line) + 1)
        marks = (markers or {}).get(path) or {}
        mine = (any(n in touched for n in added.get(path, []))
                or any(n in touched[:-1] for n in marks.get("gaps", []))
                or any(t in ("*", tool) and lo <= first <= hi and (not rules or str(f.get("rule_id")) in rule_names(rules))
                       for t, lo, hi, rules in marks.get("reach", [])))
        (new if mine else old).append(f)
    return [dict(f, hidden_by_new_comment=True) for f in new], old


def count_by_severity(findings: list) -> dict:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[norm_severity(f.get("severity"))] += 1
    return counts


def decide(state: str, counts: dict, block_on: str, prescan_enabled: bool) -> tuple[int, str]:
    if not prescan_enabled:
        return 0, "Not blocking: the pre-scan was disabled by the workflow (prescan_enabled=false)."
    if block_on == "never":
        return 0, "Not blocking: block_on is `never` (advisory only)."
    if state in ("partial", "unavailable"):
        return 1, (f"BLOCKING: the scan is {state}, and block_on={block_on} requires a "
                   "completed scan. A partial or unavailable scan is not a pass.")
    threshold = ("CRITICAL",) if block_on == "CRITICAL" else ("CRITICAL", "HIGH")
    hit = sum(counts[s] for s in threshold)
    if hit:
        return 1, f"BLOCKING: {hit} {'+'.join(threshold)} finding(s) at or above block_on={block_on}."
    if state == "out_of_scope":
        return 0, "Not blocking: nothing in this change is in scope for the deterministic scan. It was NOT reviewed."
    note = (" Note: the bundled scanners do not currently emit CRITICAL; use block_on: HIGH to gate on high-severity findings."
            if block_on == "CRITICAL" else "")
    return 0, f"Not blocking: no {'+'.join(threshold)} findings in a completed scan.{note}"


def render_comment(*, state, reason, manifest, report, findings, hidden_before, counts,
                   decision_text, tool_exit) -> str:
    stats = (report or {}).get("stats", {})
    headline = {
        "complete": "Complete" if not findings else f"Complete - {len(findings)} finding(s)",
        "partial": "PARTIAL - this is not a clean result",
        "unavailable": "UNAVAILABLE - nothing was reliably scanned",
        "out_of_scope": "OUT OF SCOPE - this change was not reviewed",
    }[state]
    scanned = len(manifest["in_scope"]) if not manifest["over_cap"] else 0
    lines = [f"## HermaGuard deterministic pre-scan: {headline}", ""]
    if reason:
        lines += [f"**Why:** {reason}", ""]
    if state == "complete" and not findings:
        lines += [f"No issues found by the deterministic tools in the {scanned} file(s) scanned.", ""]
    lines += [
        "| | |", "|---|---|",
        f"| Changed files | {len(manifest['changed'])} |",
        f"| In scope for the scanner | {len(manifest['in_scope'])} |",
        f"| Sent to the scanner | {scanned} |",
        f"| Examined | {stats.get('files_examined', 0)} |",
        f"| Tools run | {safe(', '.join(stats.get('tools_run', [])) or 'none', 120)} |",
        f"| Tools skipped | {safe('; '.join(stats.get('tools_skipped', [])) or 'none', 240)} |",
        f"| Result state | `{state}` |",
    ]
    hidden_now = sum(1 for f in findings if f.get("hidden_by_new_comment"))
    if hidden_now:
        lines.append(f"| Hidden by comments or settings, in code this change touches (counted) | {hidden_now} |")
    if hidden_before:
        lines.append(f"| Hidden by comments or settings, on other lines (not counted) | {len(hidden_before)} |")
    if stats.get("suppressed_findings"):
        lines.append(f"| Suppressed by rules from the base revision | {int(stats['suppressed_findings'])} |")
    if tool_exit not in (None, ""):
        lines.append(f"| Scanner exit code | {safe(tool_exit, 10)} |")
    lines.append("")
    if manifest.get("settings_edited"):
        lines += ["**Check by hand:** this change edits scanner settings "
                  f"({safe(', '.join(manifest['settings_edited']), 200)}). HermaGuard's suppression rules "
                  "are read from the base revision. Other scanner settings can still affect results.", ""]

    not_scanned = []
    if manifest["over_cap"]:
        not_scanned.append(f"{len(manifest['in_scope'])} in-scope file(s): more than the cap of "
                           f"{manifest['max_files']}, so none were scanned")
    if manifest["not_scannable"]:
        exts = sorted({Path(p).suffix.lower() or "(no extension)" for p in manifest["not_scannable"]})
        not_scanned.append(f"{len(manifest['not_scannable'])} file(s) of types the scanner "
                           f"does not cover ({safe(', '.join(exts), 80)})")
    if manifest["skipped_by_pattern"]:
        not_scanned.append(f"{len(manifest['skipped_by_pattern'])} file(s) matched `skip_patterns`")
    if not_scanned:
        lines += ["**Not scanned:**"] + [f"- {item}" for item in not_scanned] + [""]

    if findings:
        groups = {s: [] for s in SEVERITIES}
        for f in findings:
            groups[norm_severity(f.get("severity"))].append(f)
        for sev in SEVERITIES:
            items = groups[sev]
            if not items:
                continue
            lines.append(f"### {sev} ({len(items)})")
            for f in items[:PER_SEVERITY_CAP]:
                lines.append(f"- `{safe(repo_path(f.get('file', '?')), 120)}:{safe(f.get('line', '?'), 10)}` - "
                             f"**{safe(f.get('tool', '?'), 30)}** {safe(f.get('message', ''))}"
                             + (" _(hidden by a comment or setting, in code this change touches)_"
                                if f.get("hidden_by_new_comment") else ""))
            if len(items) > PER_SEVERITY_CAP:
                lines.append(f"- ...{len(items) - PER_SEVERITY_CAP} more {sev} finding(s) not shown (cap {PER_SEVERITY_CAP} per severity).")
            lines.append("")
    lines += [f"**Decision:** {decision_text}", "",
              "> CI runs the deterministic pre-scan only. Run `/hermaguard` for the full adversarial review."]
    return "\n".join(lines) + "\n"


def cmd_report(env) -> int:
    work = Path(env.get("RUNNER_TEMP") or ".") / "hermaguard"
    manifest = json.loads((work / "manifest.json").read_text(encoding="utf-8"))
    block_on, block_note = normalise_block_on(env.get("BLOCK_ON", "HIGH"))
    prescan_enabled = env.get("PRESCAN_ENABLED", "true").strip().lower() == "true"
    scan_list = [] if manifest["over_cap"] else manifest["in_scope"]
    tool_exit_path = work / "scan_exit"
    tool_exit = tool_exit_path.read_text().strip() if tool_exit_path.is_file() else None

    report, problem = None, None
    if not prescan_enabled:
        state, reason = "unavailable", "the pre-scan was disabled by the workflow (prescan_enabled=false)"
    elif manifest["over_cap"]:
        state, reason = "partial", (f"{len(manifest['in_scope'])} files exceed the cap of "
                                    f"{manifest['max_files']}; none were scanned")
    elif not scan_list:
        state, reason = "out_of_scope", ("no changed file is a type the deterministic scanner covers"
                                         if manifest["changed"] else "no files changed")
    else:
        report, problem = load_report(work / "prescan.json", scan_list)
        if problem:
            state, reason = "unavailable", problem
        else:
            state = report["stats"]["state"]
            reason = {
                "complete": None,
                "partial": "some files or tools were not examined (see the table)",
                "unavailable": "no tool could examine the files in scope",
                "out_of_scope": "the scanner reports nothing in scope",
            }[state]
    if block_note:
        reason = f"{reason}; {block_note}" if reason else block_note

    findings = list(report["findings"]) if report else []
    hidden_before: list = []
    if report:
        strict, strict_problem = load_report(work / "prescan_strict.json", scan_list)
        if not strict_problem:
            failed = (set(strict["stats"].get("tools_skipped", []))
                      - set(report["stats"].get("tools_skipped", [])))
            if failed:
                strict_problem = "second pass skipped " + "; ".join(sorted(failed))
        if strict_problem:
            if state == "complete":
                state = "partial"
            note = f"could not check whether suppression comments hide findings: {strict_problem}"
            reason = f"{reason}; {note}" if reason else note
        else:
            hidden_now, hidden_before = hidden_by_comments(report, strict, manifest.get("added_lines", {}),
                                                           manifest.get("new_markers", {}))
            replaced = {finding_key(f) for f in hidden_now}      # listed once, at the real severity
            findings = [f for f in findings if finding_key(f) not in replaced] + hidden_now
    counts = count_by_severity(findings)
    code, decision_text = decide(state, counts, block_on, prescan_enabled)
    comment = render_comment(state=state, reason=reason, manifest=manifest, report=report,
                             findings=findings, hidden_before=hidden_before,
                             counts=counts, decision_text=decision_text, tool_exit=tool_exit)
    (work / "comment.md").write_text(comment, encoding="utf-8")
    (work / "decision.json").write_text(json.dumps({
        "state": state, "exit_code": code, "decision": decision_text, "counts": counts,
        "block_on": block_on, "reason": reason}, indent=2), encoding="utf-8")
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(comment)
    write_output(env, "state", state)
    write_output(env, "exit_code", str(code))
    print(f"state={state} exit_code={code}")
    return 0


def cmd_enforce(env) -> int:
    path = Path(env.get("RUNNER_TEMP") or ".") / "hermaguard" / "decision.json"
    try:
        decision = json.loads(path.read_text(encoding="utf-8"))
        code = int(decision["exit_code"])
    except (OSError, ValueError, KeyError):
        print("BLOCKING: no decision was recorded (the report step did not run).")
        return 1
    print(decision.get("decision", ""))
    return code


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cmds = {"select": cmd_select, "report": cmd_report, "enforce": cmd_enforce}
    if not argv or argv[0] not in cmds:
        print(__doc__)
        return 2
    return cmds[argv[0]](os.environ)


if __name__ == "__main__":
    sys.exit(main())
