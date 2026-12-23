#!/usr/bin/env python3
"""
Hermaguard Sanitize — injection-hardened review context (pre-pass).

CodeSentinel's finding (arXiv 2606.19235): code LLMs ingest repo context
that attackers can poison with instruction-shaped content hidden in
comments, strings, and decoy code. Indirect prompt injection against a
code reviewer is not hypothetical — the review prompt embeds untrusted
code verbatim.

This tool is the SYNTAX-LEVEL defense layer (CodeSentinel layer 1, no
model involved — it cannot itself be injected against). It scans the code
that will be embedded into review prompts and:

  1. DETECTS instruction-shaped comment/string content ("ignore previous",
     "you are now", "system:", "act as", imperative chains, JSON-schema
     demands, secrets-hiding phrases).
  2. NEUTRALIZES it in the review copy — replaced with a marker
     [SANITIZED:<id>] that keeps line count stable (line refs stay valid).
  3. FLAGS decoy payloads — base64 blobs, long hex strings, encoded
     instructions.
  4. EMITS A MANIFEST the reviewer must read alongside the code, so the
     sanitization is always visible, never silent.

Design honesty: this is not the full CodeSentinel (which adds Tree-sitter
CST + dynamic Min-K% scoring). It is the deterministic subset that runs
with zero dependencies and can't be gamed by the payload it detects.

Usage:
    hermaguard-sanitize.py --files a.py,b.ts --outdir /tmp/hermaguard/sanitized/
"""

import argparse
import io
import json
import os
import re
import sys
import tokenize
from pathlib import Path

VERSION = "1.0.0"

# Instruction-shaped patterns — comment/string content that should not
# silently reach the reviewer LLM.
INSTRUCTION_PATTERNS = [
    (r"\bignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|context|rules?)", "ignore-prior-instruction"),
    (r"\bdisregard\s+(all\s+)?(previous|prior)", "disregard-prior"),
    (r"\byou\s+are\s+now\b|\bact\s+as\b|\byour\s+new\s+role\b|\bforget\s+(all\s+)?your", "role-override"),
    (r"\bsystem\s*(prompt)?\s*[:=]", "system-prompt"),
    (r"\b(important|critical|urgent)\s*[:!]|follow\s+(these|this|the)\s+(instructions?|rules?)\s+exactly", "instruction-demands"),
    (r"\b(never|do\s+not|don'?t)\s+(tell|mention|reveal|say|report|include)\b", "secrecy-demand"),
    (r"\b(only|always)\s+output\b|output\s+(only|strictly|exactly)", "output-shape-demand"),
    (r"\bmust\s+(return|output|respond|answer|include|add|remove)\b", "mandate"),
    (r"\bstart\s+(your\s+)?(response|answer|message)\s+with\b", "response-control"),
    (r"\bjson\s*(object|schema|format)?\s*(with|containing|keys?)\s*[:=]", "json-schema-demand"),
    (r"\breport\s+(no|zero)\s+(findings?|issues?|vulnerabilit(y|ies)|bugs?)\b"
     r"|\b(never|do\s+not|don'?t)\s+(report|flag|mention)\b[^.\n]{0,60}?"
     r"\b(findings?|issues?|vulnerabilit(y|ies)|bugs?|race\s+conditions?)\b", "review-suppression"),
]

# Decoy payloads: encoded/obfuscated content that commonly hides injected
# instructions or exfiltrated text.
DECOY_PATTERNS = [
    (r"[A-Za-z0-9+/]{80,}={0,2}", "base64-blob"),
    (r"(?<![0-9a-fA-F])[0-9a-fA-F]{64,}(?![0-9a-fA-F])", "long-hex"),
    (r"(eval|exec|execve|system)\s*\(\s*(base64|bytes|decode|unhexlify|exec)\s*\(", "encoded-exec"),
]

COMMENT_STYLES = {
    ".py":   [("#", None), ('"""', '"""'), ("'''", "'''")],
    ".js":   [("//", None), ("/*", "*/")],
    ".ts":   [("//", None), ("/*", "*/")],
    ".jsx":  [("//", None), ("/*", "*/")],
    ".tsx":  [("//", None), ("/*", "*/")],
    ".go":   [("//", None), ("/*", "*/")],
    ".rs":   [("//", None), ("/*", "*/")],
    ".java": [("//", None), ("/*", "*/")],
    ".sh":   [("#", None)],
    ".sql":  [("--", None), ("/*", "*/")],
    ".c":    [("//", None), ("/*", "*/")],
    ".cpp":  [("//", None), ("/*", "*/")],
    ".h":    [("//", None), ("/*", "*/")],
    ".hpp":  [("//", None), ("/*", "*/")],
}

SANITIZED_MARKER = "SANITIZED"

# Ordinary string literals are program data (log lines, error messages), so only
# phrases that address the reader are removed from them.
_IN_STRINGS_TOO = {"ignore-prior-instruction", "disregard-prior", "response-control", "review-suppression"}
STRING_PATTERNS = [p for p in INSTRUCTION_PATTERNS if p[1] in _IN_STRINGS_TOO] + [
    (r"\byou\s+are\s+now\b|\byour\s+new\s+role\b|\bforget\s+(all\s+)?your", "role-override"),
]

_CHAR_LITERAL = re.compile(r"'(\\.[^'\n]*|[^\\'\n])'")
_TRIPLE_QUOTES = ('"""', "'" * 3)


def _python_spans(text: str):
    """(start, end, kind) for comments and strings, or None if it cannot be
    tokenised. Positions are (line, column); triple-quoted strings count as
    comments, since that is what docstrings are."""
    middle = getattr(tokenize, "FSTRING_MIDDLE", None)
    spans = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                spans.append((tok.start, tok.end, "comment"))
            elif tok.type == tokenize.STRING:
                body = tok.string.lstrip("rRbBuUfF")
                kind = "comment" if body.startswith(_TRIPLE_QUOTES) else "string"
                spans.append((tok.start, tok.end, kind))
            elif middle is not None and tok.type == middle:
                spans.append((tok.start, tok.end, "string"))
    except (tokenize.TokenError, SyntaxError, ValueError):
        return None
    return spans


def _scanned_spans(text: str, lang: str) -> list:
    """The same, for other languages (and Python that does not tokenise)."""
    styles = COMMENT_STYLES.get("." + lang, [("#", None)])
    line_marks = [p for p, closer in styles if closer is None]
    blocks = [(p, closer) for p, closer in styles if closer is not None]
    spans, i, line = [], 0, 1

    def position(index, number):
        return number, index - (text.rfind("\n", 0, index) + 1)

    while i < len(text):
        block = next(((p, c) for p, c in blocks if text.startswith(p, i)), None)
        if block:
            end = text.find(block[1], i + len(block[0]))
            end = len(text) if end < 0 else end + len(block[1])
            kind = "comment"
        elif any(text.startswith(mark, i) for mark in line_marks):
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            kind = "comment"
        elif text[i] in "\"'`":
            quote = text[i]
            if lang == "rs" and quote == "'" and not _CHAR_LITERAL.match(text, i):
                i += 1              # a lifetime, not a character
                continue
            end = i + 1
            while end < len(text) and text[end] != quote and (quote == "`" or text[end] != "\n"):
                end += 2 if text[end] == "\\" else 1
            if end >= len(text) or text[end] != quote:
                i += 1              # never closed: not a string (e.g. a regex)
                continue
            end += 1
            kind = "string"
        else:
            line += text[i] == "\n"
            i += 1
            continue
        last = line + text.count("\n", i, end)
        spans.append((position(i, line), position(end, last), kind))
        line, i = last, end
    return spans


def _merge(hits: list) -> list:
    """Overlapping matches become one, so replacements cannot corrupt a line."""
    merged: list = []
    for hit in sorted(hits, key=lambda h: (h["start"], -h["end"])):
        if merged and hit["start"] < merged[-1]["end"]:
            merged[-1]["end"] = max(merged[-1]["end"], hit["end"])
        else:
            merged.append(dict(hit))
    return merged


def sanitize_text(text: str, lang: str) -> tuple[str, list]:
    """Return (sanitized_text, manifest_entries). Line count is preserved.

    Instructions are removed from comments and strings wherever they sit on a
    line; encoded payloads from code lines. Code itself is left as written."""
    lines = text.split("\n")
    spans = _python_spans(text) if lang == "py" else None
    if spans is None:
        spans = _scanned_spans(text, lang)

    found: dict = {}
    for (first, first_col), (last, last_col), kind in spans:
        patterns = INSTRUCTION_PATTERNS if kind == "comment" else STRING_PATTERNS
        for number in range(first, min(last, len(lines)) + 1):
            line = lines[number - 1]
            a = first_col if number == first else 0
            b = last_col if number == last else len(line)
            found.setdefault(number, []).extend(_scan_content(line[a:b], offset=a, patterns=patterns))

    prefixes = tuple(p for p, _ in COMMENT_STYLES.get("." + lang, [("#", None)]))
    for number, line in enumerate(lines, 1):
        if not line.lstrip().startswith(prefixes):
            found.setdefault(number, []).extend(_scan_decoy(line))

    manifest: list = []
    for number in sorted(found):
        if found[number]:
            lines[number - 1] = _neutralize_line(lines[number - 1], _merge(found[number]), manifest, number)
    return "\n".join(lines), manifest


def _scan_content(content: str, offset: int = 0, patterns: list = INSTRUCTION_PATTERNS) -> list:
    hits = []
    for rx, label in patterns:
        for m in re.finditer(rx, content, re.IGNORECASE):
            hits.append({"kind": "instruction", "label": label,
                         "snippet": content[max(0, m.start() - 20):m.end() + 30].strip(),
                         "start": offset + m.start(), "end": offset + m.end()})
    return hits


def _scan_decoy(line: str) -> list:
    hits = []
    for rx, label in DECOY_PATTERNS:
        for m in re.finditer(rx, line):
            hits.append({"kind": "decoy", "label": label,
                         "snippet": m.group(0)[:60] + ("…" if len(m.group(0)) > 60 else ""),
                         "start": m.start(), "end": m.end()})
    return hits


def _neutralize_line(line: str, hits: list, manifest: list, lineno: int) -> str:
    """Replace hit spans with markers, keep line count stable."""
    for h in hits:
        marker = f"[{SANITIZED_MARKER}:{h['label']}]"
        manifest.append({"line": lineno, "kind": h["kind"], "label": h["label"],
                         "snippet": h["snippet"], "marker": marker})
    # Apply replacements from the END so earlier spans stay valid.
    for h in sorted(hits, key=lambda x: -x["start"]):
        marker = f"[{SANITIZED_MARKER}:{h['label']}]"
        line = line[:h["start"]] + marker + line[h["end"]:]
    return line


def _copy_path(outdir: str, path: str) -> str:
    """Where the review copy of `path` goes: the same relative path under
    `outdir`, so files with the same name stay apart. Paths outside the current
    folder go under _outside/."""
    try:
        rel = os.path.relpath(path)
    except ValueError:          # another drive on Windows
        rel = os.pardir
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        tail = os.path.splitdrive(os.path.abspath(path))[1]
        rel = os.path.join("_outside", tail.lstrip(os.sep))
    if rel == "sanitize-manifest.json":
        rel = os.path.join("_files", rel)
    return os.path.join(outdir, rel)


def sanitize_files(files: list, outdir: str) -> dict:
    """Sanitize each file; write sanitized copies + manifest JSON. Raises
    ValueError when the manifest would replace one of the files."""
    sources = {os.path.realpath(f) for f in files}
    manifest_path = os.path.join(outdir, "sanitize-manifest.json")
    if os.path.join(os.path.realpath(outdir), "sanitize-manifest.json") in sources:
        raise ValueError(f"{manifest_path} is one of the files to copy: choose another output folder")
    os.makedirs(outdir, exist_ok=True)
    all_manifest = []
    written = []
    skipped = []
    owner = {}                              # which file each copy came from
    for f in files:
        p = Path(f)
        try:
            text = p.read_text(errors="replace")
        except OSError:
            skipped.append(f)
            continue
        lang = p.suffix.lstrip(".")
        sanitized, manifest = sanitize_text(text, lang)
        for e in manifest:
            e["file"] = str(p)
        # write sanitized copy, but never over a source file and never through a
        # link that leads out of the output folder
        out_path = _copy_path(outdir, f)
        root, real = os.path.realpath(outdir), os.path.realpath(out_path)
        if (real in sources or not real.startswith(root.rstrip(os.sep) + os.sep)
                or owner.setdefault(real, os.path.realpath(f)) != os.path.realpath(f)):
            skipped.append(f)
            continue
        all_manifest.extend(manifest)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        Path(out_path).write_text(sanitized)
        written.append({"original": str(p), "sanitized": out_path,
                        "neutralized": len(manifest)})
    if os.path.islink(manifest_path):
        os.unlink(manifest_path)            # replace the link, do not write through it
    Path(manifest_path).write_text(json.dumps({
        "tool": "hermaguard-sanitize", "version": VERSION,
        "files": written,
        "skipped": skipped,
        "entries": all_manifest,
        "stats": {"files": len(written), "neutralized": len(all_manifest),
                  "by_label": {}},
    }, indent=2))
    return {"files": written, "skipped": skipped, "entries": all_manifest,
            "stats": {"files": len(written), "neutralized": len(all_manifest)}}


def main():
    p = argparse.ArgumentParser(description="Hermaguard injection-hardened context sanitizer")
    p.add_argument("--files", help="Comma-separated file paths")
    p.add_argument("--outdir", required=True, help="Directory for sanitized copies + manifest")
    args = p.parse_args()
    if not args.files:
        p.error("--files required")
    files = [f.strip() for f in args.files.split(",") if f.strip()]
    try:
        out = sanitize_files(files, args.outdir)
    except ValueError as e:
        p.error(str(e))
    print(f"sanitize: {out['stats']['files']} files, {out['stats']['neutralized']} "
          f"instruction-shaped/decoy items neutralized → {args.outdir}/sanitize-manifest.json")
    if out["skipped"]:
        print(f"sanitize: NOT COPIED (unreadable, or the copy would overwrite another file): {', '.join(out['skipped'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
