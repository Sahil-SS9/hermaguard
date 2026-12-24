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
import math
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
    and constants. Literal words are left out: `raise ValueError('tenant')`
    marks the rule with ValueError, not with the word tenant.
    `if store.TagOverCap(tags)` -> subject tags, rule word TagOverCap.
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
    return subjects, rules


TEST_PATH = re.compile(r"(^|/)(tests?|__tests__)/|(^|/)test_[^/]*$|_test\.\w+$|Tests?\.\w+$")


def guard_rules(added_text):
    """[(path, text, anchors, rule_words)] per guard line in source files.

    Anchors: identifiers passed to calls on the line (TagOverCap(tags)); a guard
    with no call (if x > 10, if tenant.blocked) uses its own identifiers.
    Rule words: what the line calls or compares against - called functions,
    CamelCase names, constants, literal words - minus its own anchors. Kept
    per line so one rule's words never excuse a missing other rule.
    """
    out = []
    for path, rows in added_text.items():
        if TEST_PATH.search(path) or not path.endswith(SOURCE_EXTS):
            continue
        last_idx, last_row = None, -10
        for k, text in enumerate(rows):
            if not is_guard_line(text):
                continue
            stripped = text.strip()
            consequent = stripped.startswith(("raise ", "return ", "panic("))   # an assert is its own check
            if consequent and last_idx is not None and k - last_row <= 3:
                # the raise/return carries the words of the guard line just above it
                pth, t0, a0, r0, c0 = out[last_idx]
                _sub, r1 = _classify(text)
                out[last_idx] = (pth, t0, a0, r0 | r1, c0)
                last_row = k
                continue
            anchors = set()
            for m in re.finditer(r"([A-Za-z_][\w.]*)\s*\(([^()]*)\)", text):
                for arg in m.group(2).split(","):
                    arg = re.sub(r"\"[^\"]*\"|'[^']*'|`[^`]*`", " ", arg)   # literal text is not an anchor
                    for w in re.findall(r"[A-Za-z_]\w*", arg):
                        w = w.split(".")[-1]
                        if len(w) >= 3 and w not in STOP and w.lower() not in BUILTINS:
                            anchors.add(w)
            subj, rules = _classify(text)
            from_call = bool(anchors)
            if not anchors:
                anchors = {w for w in subj if len(w) >= 3}
                for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", text):
                    w = m.group(0)
                    after = text[m.end():].lstrip()[:1]
                    if w[:1].isupper() and not w.isupper() and len(w) >= 4 and re.search(r"[a-z]", w) \
                            and after != "(" and w not in STOP:
                        anchors.add(w)
            out.append((path, stripped, anchors, rules - anchors, from_call))
            last_idx, last_row = len(out) - 1, k
    return out


def _code_line(row):
    """The row with string literals and // comments blanked, for brace counting."""
    out, i, quote = [], 0, None
    while i < len(row):
        ch = row[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'`":
            # in Rust ' is a lifetime after & or <, not the start of a string
            if ch == "'" and row[:i].rstrip()[-1:] in ("&", "<"):
                out.append(ch)
                i += 1
                continue
            quote = ch
            i += 1
            continue
        if row.startswith("//", i):
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _braced_end(rows, i):
    """Line index of the brace that closes the block opened on rows[i]."""
    depth, seen = 0, False
    for j in range(i, len(rows)):
        for ch in _code_line(rows[j]):
            if ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
        if seen and depth <= 0:
            return j
    return len(rows) - 1


def function_blocks(path, text):
    """[(name, start_line, end_line, body_text)] for Go, Python, Rust and JS/TS files."""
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
    elif path.endswith(".rs"):
        i = 0
        while i < len(rows):
            m = re.match(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)", rows[i])
            if m and "{" in "".join(rows[i:i + 3]):
                j = _braced_end(rows, i)
                out.append((m[1], i + 1, j + 1, "\n".join(rows[i:j + 1])))
                i = j + 1
            else:
                i += 1
    elif path.endswith((".js", ".jsx", ".ts", ".tsx")):
        i = 0
        while i < len(rows):
            m = re.match(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(", rows[i])
            if not m:
                m = re.match(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{", rows[i])
            if m:
                j = _braced_end(rows, i)
                out.append((m[1], i + 1, j + 1, "\n".join(rows[i:j + 1])))
                i = j + 1
            else:
                i += 1
    return out


def _norm(text):
    return text.replace("_", "").lower()


def _anchor_rx(anchor):
    stem = _norm(anchor)
    if stem.endswith("s") and len(stem) > 3:
        stem = stem[:-1]
    return re.compile(r"(?<![a-z0-9])" + re.escape(stem) + r"s?(?![a-z0-9])")



SQL_LITERAL = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'|`[^`]*`')
SQL_WRITE = re.compile(r"\b(INSERT|UPDATE|DELETE|UPSERT|REPLACE)\b", re.I)


def is_write_of(body, anchor):
    """The function writes the anchor: in a SQL write, or by assigning it."""
    rx = _anchor_rx(anchor)
    for m in SQL_LITERAL.finditer(body):
        lit = m.group(0)
        if SQL_WRITE.search(lit) and rx.search(_norm(lit)):
            return True
    if re.search(r"(?i)(?<![A-Za-z0-9_])" + re.escape(anchor) + r"\s*[:=]", body):
        return True
    # a write-like helper called with the anchor as an argument: insertApiKeyTx(..., tenantID, ...)
    return bool(re.search(r"(?i)\b(insert|create|upsert|update|save|mint|provision|write|put|add|set|store|assign|grant|register|remove)\w*\("
                          r"[^)]{0,300}?(?<![A-Za-z0-9_])" + re.escape(anchor) + r"(?![A-Za-z0-9_])", body))


def read_at(repo, rev, paths):
    """{path: text} for paths as they are at rev - never the working tree."""
    out = {}
    if not paths:
        return out
    request = "".join(f"{rev}:{p}\n" for p in paths).encode()
    done = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "cat-file", "--batch"], cwd=repo,
                          input=request, capture_output=True)
    data, pos = done.stdout, 0
    for path in paths:
        nl = data.index(b"\n", pos)
        header = data[pos:nl].decode("utf-8", "replace")
        pos = nl + 1
        parts = header.split()
        if len(parts) < 3 or parts[1] == "missing":
            continue
        size = int(parts[2])
        out[path] = data[pos:pos + size].decode("utf-8", "replace")
        pos += size + 1
    return out


def analyse(repo, base, head, max_candidates=40, include_tests=False):
    base_sha = _run_git(repo, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
    head_sha = _run_git(repo, "rev-parse", "--verify", "--end-of-options", f"{head}^{{commit}}").strip()
    diff = _run_git(repo, "diff", "-U0", "--no-color", "--text", base_sha, head_sha)
    added, added_text = parse_diff(diff)
    gr = guard_rules(added_text)
    g_lines = [(p, t) for p, t, _a, _r, _c in gr]
    changed_files = sorted(added)

    # Anchors: the data the guard calls are given (tags, TenantID); each anchor
    # carries only the rule words of the guard lines that name it. A fallback
    # anchor (a guard with no call) counts for half, being weaker evidence.
    anchor_counts, anchor_rules, anchor_weight = {}, {}, {}
    for _p, _t, anchors_here, rules_here, from_call in gr:
        for a in anchors_here:
            anchor_counts[a] = anchor_counts.get(a, 0) + 1
            anchor_rules.setdefault(a, set()).update(rules_here)
            anchor_weight[a] = max(anchor_weight.get(a, 0.0), 1.0 if from_call else 0.5)
    g_tokens = set().union(*anchor_rules.values()) if anchor_rules else set()
    anchors = sorted(anchor_counts, key=lambda a: (-anchor_counts[a] * anchor_weight.get(a, 0.5), a))[:40]

    # cat-file --batch separates requests by newline, so a filename with one is skipped
    names = [n for n in _run_git(repo, "ls-tree", "-r", "--name-only", "-z", head_sha).split("\0")
             if n.endswith(SOURCE_EXTS) and "\n" not in n and "\r" not in n]
    blobs = read_at(repo, head_sha, names)
    sources = [(n, blobs[n]) for n in names if n in blobs]

    funcs = []
    for name, text in sources:
        if not include_tests and TEST_PATH.search(name):
            continue
        for fn, start, end, body in function_blocks(name, text):
            funcs.append((name, fn, start, body, _norm(body)))

    ff = {a: sum(1 for *_x, bn in funcs if _anchor_rx(a).search(bn)) for a in anchors}
    anchors = [a for a in anchors if 0 < ff[a] <= 400]
    anchor_res = [(a, _anchor_rx(a), ff[a]) for a in anchors]

    changed_spans = {p: (min(added[p]), max(added[p])) if added[p] else (0, 0) for p in changed_files}

    candidates, seen = [], set()
    for name, fn, start, body, bn in funcs:
        matched = [(a, n, rx) for a, rx, n in anchor_res if rx.search(bn)]
        if not matched:
            continue
        if not SINK_WORDS.search(body) and not SINK_WORDS.search(fn):
            continue
        unmet = [(a, n) for a, n, _rx in matched
                 if not anchor_rules.get(a)      # a guard with no named rule word cannot be satisfied by name
                 or not any(re.search(r"(?<![A-Za-z0-9_])" + re.escape(g) + r"(?![A-Za-z0-9_])", body)
                            for g in anchor_rules[a])]
        if not unmet:
            continue
        key = (name, fn, start)
        if key in seen:
            continue
        seen.add(key)
        written = [a for a, _n, _rx in matched if is_write_of(body, a)]
        score = round(sum((2.5 if a in written else 1.0) * anchor_weight.get(a, 0.5) / math.sqrt(n + 1)
                          for a, n, _rx in matched), 2)
        candidates.append({"file": name, "line": start, "function": fn, "score": score,
                           "anchors": sorted(a for a, _n, _rx in matched)[:8],
                           "unmet": sorted(a for a, _n in unmet)[:8], "written": written[:8],
                           "in_changed_file": name in changed_spans,
                           "in_changed_function": name in changed_spans and changed_spans[name][0] <= start <= changed_spans[name][1]})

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
