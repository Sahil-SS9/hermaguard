#!/usr/bin/env python3
"""
Hermaguard Sweep — is the same rule enforced everywhere it applies?

A review looks at a change. Often the change adds a rule (a refusal, a cap, a
check) in ONE code path while another path that writes the same data still
lacks it; those sibling sites are what reviews miss most.

This tool reads a diff and produces CANDIDATES for the reviewer to check:
  1. Rule lines: added guard-like statements (if/raise/return ... error/assert).
  2. What the change is about ("anchors"): identifiers the added lines mention
     that occur elsewhere in the repository too.
  3. Sibling sites: functions elsewhere that touch an anchor AND write
     something (SQL write, Create/Insert/Update/Save/Set/..., i.e. a place a
     rule could be missing), but contain none of the rule's own tokens.

It is deliberately deterministic and stdlib-only. Candidates are suspicion,
never findings: the reviewer opens each one and decides.

Usage:
    hermaguard-sweep.py --repo . --base main --head HEAD [--json out.json]
    hermaguard-sweep.py --repo . --base main --head HEAD --print-top 40

Exit: 0 analysis ran (even with 0 candidates); 2 on input/usage error.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

VERSION = "0.1.0"

SOURCE_EXTS = (".go", ".py", ".pyi", ".ts", ".tsx", ".js", ".jsx", ".rs", ".java", ".kt")
STOP = set("""if else elif for while return raise assert err error errors nil none true false and or not
the a an is are was were be been being of to in on at by with from as into that this these those it its
if err != nil len cap new make func def class import from module const var type struct interface map
string int int64 int32 uint64 uint32 bool byte rune float64 float32 any interface{} context error
if err := ; == != <= >= && || ! + - * / % ( ) { } [ ] , . : = < > | & ~ ^ ! ? @ # $ """.split())
SINK_WORDS = re.compile(r"(?i)\b(INSERT|UPDATE|DELETE|UPSERT|MERGE|REPLACE)\b|\b(Create|Insert|Upsert|Update|Save|Add|Set|"
                        r"Mint|Put|Write|Exec|Provision|Assign|Grant|Store|Register)[A-Z_(]?")
GUARD_PATTERNS = [
    re.compile(r"^\s*if\b.*[{:]?\s*$"),               # if cond (any language)
    re.compile(r"^\s*(elif|unless)\b"),
    re.compile(r"^\s*(raise|panic|assert)\b"),
    re.compile(r"^\s*return\b.*\b(Err|err|error|Error|invalid|Invalid|refus|Refus|denied|Denied|too |cap|Cap|limit|Limit)"),
    re.compile(r"\b(Refus|refus|Err[A-Z]|fmt\.Errorf|errors\.New|return error)"),
    re.compile(r"^\s*if\s+err\s*(:=|!=|==)"),
]
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
STRING = re.compile(r'"([^"\\]{4,120})"|`([^`]{4,120})`|\'([^\'\\]{4,120})\'')


def _run_git(repo, *args, binary=False):
    done = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=repo, capture_output=True)
    if done.returncode:
        raise ValueError(f"git {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return done.stdout if binary else done.stdout.decode("utf-8", "replace")


def parse_diff(text):
    """{path: [added line numbers]} and {path: [added text]} from a unified diff."""
    added, added_text, path, new_line = {}, {}, None, 0
    for line in text.splitlines():
        if line.startswith("+++ "):
            name = line[4:].strip().strip('"')
            path = None if name == "/dev/null" else name[2:] if name.startswith("b/") else name
            if path:
                added.setdefault(path, [])
                added_text.setdefault(path, [])
            continue
        m = re.match(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
        if m:
            new_line = int(m[1])
            continue
        if path is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            added[path].append(new_line)
            added_text[path].append(line[1:])
            new_line += 1
        elif not line.startswith("-"):
            new_line += 1
    return added, added_text


def _words(text):
    return [w for w in IDENT.findall(text) if w not in STOP and len(w) >= 3]


BUILTINS = {"len", "cap", "make", "append", "copy", "str", "int", "abs", "sum", "min", "max", "range", "print",
            "isinstance", "getattr", "hasattr", "setattr", "bool", "list", "dict", "set", "type", "func", "case",
            "return", "raise", "assert", "elif", "if", "else", "and", "or", "not", "in", "is", "for", "while"}
# A line is code, not prose, when it does not start a comment and is not mostly words.
COMMENT_START = ("//", "#", "/*", "*", "<!--")


def is_comment(text):
    return text.lstrip().startswith(COMMENT_START)


def is_guard_line(text):
    """A line that could carry a rule: an if/switch test, a raise/assert, a return of an error."""
    t = text.strip()
    if is_comment(t) or len(t) > 400:
        return False
    if re.match(r"^(if|elif|unless|assert|raise|panic|switch)\b", t):
        return True
    if re.match(r"^(case\b|elif\b)", t) and (":" in t or "{" in t):
        return True
    if re.match(r"^return\b", t) and re.search(r"\b(Err|err|error|Error|refus|Refus|invalid|Invalid|nil)\b", t):
        return True
    return False


def _classify(text):
    """(subjects, rule_words) in one code line.

    Subjects: identifiers the rule is checked on (arguments, operands).
    Rule words: what marks the rule itself - names being called, CamelCase names
    and constants, literal words. `if store.TagOverCap(tags)` -> subject tags,
    rule word TagOverCap.
    """
    subjects, rules = set(), set()
    for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", text):
        w, at = m.group(0), m.start()
        before, after = text[:at].rstrip()[-1:], text[m.end():].lstrip()[:1]
        if w in STOP or w.lower() in STOP or w.lower() in BUILTINS:
            continue
        if after == "(" and before != ".":        # a function call, not a field
            rules.add(w)
        elif w[:1].isupper():                      # CamelCase / CONSTANT
            rules.add(w)
        elif len(w) >= 2:
            subjects.add(w)
    for m in STRING.finditer(text):
        lit = next(g for g in m.groups() if g)
        for w in IDENT.findall(lit):
            if len(w) >= 4 and w not in STOP and w.lower() not in STOP:
                rules.add(w)
    return subjects, rules


TEST_PATH = re.compile(r"(^|/)(tests?|__tests__)/|(^|/)test_[^/]*$|_test\.\w+$|Tests?\.\w+$")


def guard_tokens(added_text):
    """(guard tokens, guard lines): what marks the rule, and the lines that carry it.

    Test files are left out: they carry most of the diff and none of the rule."""
    subjects, rule_words, lines = set(), set(), []
    for path, rows in added_text.items():
        if TEST_PATH.search(path) or not path.endswith(SOURCE_EXTS):
            continue
        for text in rows:
            if is_guard_line(text):
                subj, rules = _classify(text)
                rule_words |= rules
                subjects |= subj
                lines.append(text.strip())
    return rule_words - subjects, lines


def subject_tokens(added_text):
    """The data the change is about: identifiers from its added guard lines and code."""
    subs = set()
    for path, rows in added_text.items():
        if TEST_PATH.search(path) or not path.endswith(SOURCE_EXTS):
            continue
        for text in rows:
            if is_comment(text) or len(text.strip()) > 400:
                continue
            subj, rules = _classify(text)
            subs |= subj
            # a field the rule is checked on (APIBase, TenantID) is data, not a rule word
            for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", text):
                w = m.group(0)
                if (w[:1].isupper() and not w.isupper() and not is_guard_call(text, w)
                        and w not in STOP and len(w) >= 4 and re.search(r"[a-z]", w)):
                    subs.add(w)
    return subs


def is_guard_call(text, word):
    return bool(re.search(r"(?<![A-Za-z0-9_])" + re.escape(word) + r"\s*\(", text))


def stems(names):
    """Stem an identifier to match its relatives: tags -> tag, TenantID -> tenantid."""
    out = set()
    for n in names:
        low = n.lower()
        stem = low[:-1] if low.endswith("s") and len(low) > 3 else low
        out.add(re.escape(stem))
    return sorted(out)


def function_blocks(path, text):
    """[(name, start_line, end_line, body_text)] for Go and Python files."""
    rows = text.splitlines()
    out = []
    if path.endswith(".go"):
        i = 0
        while i < len(rows):
            m = re.match(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(", rows[i])
            if m:
                j = i + 1
                while j < len(rows) and rows[j] != "}":
                    j += 1
                out.append((m[1], i + 1, j + 1, "\n".join(rows[i:j + 1])))
                i = j + 1
            else:
                i += 1
    elif path.endswith(".py"):
        i = 0
        while i < len(rows):
            m = re.match(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", rows[i])
            if m:
                indent = len(m[1])
                j = i + 1
                while j < len(rows):
                    r = rows[j]
                    if r.strip() and (len(r) - len(r.lstrip())) <= indent and not r.lstrip().startswith(("#", ")", "]", "}")):
                        break
                    j += 1
                out.append((m[2], i + 1, j, "\n".join(rows[i:j])))
                i = j
            else:
                i += 1
    return out


def file_mentions(repo, names):
    """{name: number of source files mentioning it}, via git grep."""
    out = {}
    for name in names:
        done = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "grep", "-l", "-w", "-F", name, "--", "*.go", "*.py",
                               "*.ts", "*.js", "*.rs", "*.java", "*.kt"], cwd=repo, capture_output=True, text=True)
        out[name] = len([x for x in done.stdout.splitlines() if x])
    return out


def analyse(repo, base, head, max_candidates=40, include_tests=False):
    base_sha = _run_git(repo, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
    head_sha = _run_git(repo, "rev-parse", "--verify", "--end-of-options", f"{head}^{{commit}}").strip()
    diff = _run_git(repo, "diff", "-U0", "--no-color", "--text", base_sha, head_sha)
    added, added_text = parse_diff(diff)
    g_tokens, g_line_texts = guard_tokens(added_text)
    g_lines = [(p, t) for p, rows in added_text.items() for t in rows if is_guard_line(t)]
    changed_files = sorted(added)
    changed_text = {p: "\n".join(added_text[p]) for p in changed_files}

    # Anchors: the data the change is about, as named in its added lines, that
    # also occurs somewhere in the repository (the changed files included).
    mentions = subject_tokens(added_text) - g_tokens
    guard_subjects = set()
    for path, rows in added_text.items():
        if TEST_PATH.search(path) or not path.endswith(SOURCE_EXTS):
            continue
        for text in rows:
            if is_guard_line(text):
                subj, rules = _classify(text)
                guard_subjects |= subj - rules
                for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", text):
                    w = m.group(0)
                    if w[:1].isupper() and not w.isupper() and len(w) >= 4 and re.search(r"[a-z]", w) \
                            and not is_guard_call(text, w) and w not in STOP:
                        guard_subjects.add(w)
    if guard_subjects - g_tokens:
        mentions = (guard_subjects - g_tokens) | {m for m in mentions if m in guard_subjects}
    counts = file_mentions(repo, sorted(mentions)[:200])
    anchors = sorted((m for m, n in counts.items() if 1 <= n), key=lambda m: (counts[m], m))[:80]
    import math
    anchor_res = []
    for a in anchors:
        stem = a[:-1] if a.lower().endswith("s") and len(a) > 3 else a
        weight = 1.0 / (1.0 + math.log2(counts[a] + 1))     # rarer data is the sharper clue
        anchor_res.append((a, weight, re.compile(r"(?i)(?<![A-Za-z0-9_])" + re.escape(stem) + r"s?(?![A-Za-z0-9_])")))

    # Index every source file's functions once.
    sources = []
    listed = _run_git(repo, "ls-files", "-z", *[f"*{e}" for e in SOURCE_EXTS]).split("\0")
    for name in listed:
        if not name:
            continue
        try:
            text = Path(repo, name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        sources.append((name, text))

    changed_spans = {}
    for p in changed_files:
        changed_spans[p] = (min(added[p]), max(added[p])) if added[p] else (0, 0)

    candidates, seen = [], set()
    for name, text in sources:
        if not include_tests and re.search(r"(^|/)(tests?|__tests__)/|(^|/)test_[^/]*$|_test\.\w+$|Tests?\.\w+$", name):
            continue
        for fn, start, end, body in function_blocks(name, text):
            matched = [(a, w) for a, w, rx in anchor_res if rx.search(body)]
            hits = sorted(a for a, _ in matched)
            if not hits:
                continue
            if not SINK_WORDS.search(body) and not SINK_WORDS.search(fn):
                continue
            if any(re.search(r"(?<![A-Za-z0-9_])" + re.escape(g) + r"(?![A-Za-z0-9_])", body) for g in g_tokens):
                continue
            key = (name, fn, start)
            if key in seen:
                continue
            seen.add(key)
            score = round(sum(w for _, w in matched), 2)
            candidates.append({"file": name, "line": start, "function": fn, "score": score, "anchors": hits[:8],
                               "in_changed_file": name in changed_text,
                               "in_changed_function": name in changed_spans and changed_spans[name][0] <= start <= changed_spans[name][1]})

    # changed-file siblings that still show up rank first only when their function was NOT the changed one
    candidates.sort(key=lambda c: (-c["score"], c["file"], c["line"]))
    top = candidates[:max_candidates]
    return {
        "tool": "hermaguard-sweep", "version": VERSION, "base": base_sha, "head": head_sha,
        "changed_files": changed_files,
        "guard_lines": [{"file": p, "text": t} for p, t in g_lines],
        "guard_tokens": sorted(g_tokens)[:80],
        "anchors": anchors[:80],
        "candidates": top,
        "stats": {"changed_files": len(changed_files), "guard_lines": len(g_lines), "anchors": len(anchors),
                  "candidates_total": len(candidates), "candidates_shown": len(top)},
    }


def main():
    p = argparse.ArgumentParser(description="Find sibling code paths that lack a rule the change adds")
    p.add_argument("--repo", default=".")
    p.add_argument("--base", required=True, help="revision before the change")
    p.add_argument("--head", default="HEAD")
    p.add_argument("--json", help="write the full result here")
    p.add_argument("--print-top", type=int, default=20, metavar="N", help="how many candidates to print")
    p.add_argument("--max", type=int, default=40, metavar="N", help="most candidates kept in the JSON")
    p.add_argument("--include-tests", action="store_true", help="also report test files as candidates")
    p.add_argument("--version", action="version", version=VERSION)
    args = p.parse_args()
    try:
        out = analyse(args.repo, args.base, args.head, args.max, args.include_tests)
    except ValueError as e:
        p.error(str(e))
    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2), encoding="utf-8")
    s = out["stats"]
    print(f"sweep: {s['changed_files']} changed files, {s['guard_lines']} guard lines, {s['anchors']} anchors, "
          f"{s['candidates_total']} candidate sites")
    for c in out["candidates"][:args.print_top]:
        where = " (changed file)" if c["in_changed_file"] else ""
        print(f"  {c['file']}:{c['line']} {c['function']}  [{', '.join(c['anchors'][:4])}]{where}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
