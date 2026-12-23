#!/usr/bin/env python3
"""
Hermaguard Pre-Scan — Deterministic static analysis layer.
Runs language-appropriate linters on changed files, normalises output,
feeds structured findings to the LLM review agents.

Usage:
    hermaguard-prescan --files "src/a.py,src/b.ts" --output prescan.json
    hermaguard-prescan --diff "$(git diff --name-only)" --output prescan.json
    hermaguard-prescan --files "src/*.go" --tools bandit,ruff --output /tmp/prescan.json

Output: JSON written to --output path, stdout prints summary stats.
Exit code 0 even when findings found (findings are informational).
Exit code 1 when no scanner completed.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

VERSION = "1.1.0"

# Language detection: extension → list of (tool, command builder)
LANGUAGE_TOOLS = {
    ".py": [
        {
            "name": "bandit",
            "install_hint": "pip install bandit",
            "build_cmd": lambda files, tmpdir: [
                # bandit otherwise skips any path containing CVS, .tox and the
                # like, without a word
                "bandit", "-f", "json", "-q", "--exclude", "", *files
            ],
            "parse": "_parse_bandit",
        },
        {
            "name": "ruff",
            "install_hint": "pip install ruff",
            "build_cmd": lambda files, tmpdir: [
                "ruff", "check", "--no-cache", "--output-format", "json", "--select",
                "B,PLC,PLW,S,A,SIM,C4,PT", *files
            ],
            "parse": "_parse_ruff",
        },
    ],
    ".ts": [
        {
            "name": "eslint",
            "install_hint": "npm install -g eslint @typescript-eslint/parser typescript@5",
            "build_cmd": lambda files, tmpdir: _make_eslint_cmd(files, tmpdir, ".ts"),
            "parse": "_parse_eslint",
        },
        {
            "name": "semgrep",
            "install_hint": "pip install semgrep",
            "build_cmd": lambda files, tmpdir: [
                "semgrep", "--config", "p/typescript", "--config", "p/secrets",
                "--json", "--quiet", *files
            ],
            "parse": "_parse_semgrep",
        },
    ],
    ".tsx": [
        {
            "name": "eslint",
            "install_hint": "npm install -g eslint @typescript-eslint/parser typescript@5",
            "build_cmd": lambda files, tmpdir: _make_eslint_cmd(files, tmpdir, ".tsx"),
            "parse": "_parse_eslint",
        },
    ],
    ".js": [
        {
            "name": "eslint",
            "install_hint": "npm install -g eslint",
            "build_cmd": lambda files, tmpdir: _make_eslint_cmd(files, tmpdir, ".js"),
            "parse": "_parse_eslint",
        },
    ],
    ".go": [
        {
            "name": "gosec",
            "install_hint": "go install github.com/securego/gosec/v2/cmd/gosec@latest",
            # takes packages, not files: see _run_gosec
            "build_cmd": lambda dirs, tmpdir: ["gosec", "-fmt", "json", "-tests", *dirs],
            "parse": "_parse_gosec",
        },
    ],
    ".rs": [
        {
            "name": "clippy",
            "program": "cargo-clippy",
            "builds": True,               # so it runs only with --allow-build
            "install_hint": "rustup component add clippy",
            "build_cmd": lambda files, tmpdir: [
                "cargo-clippy", "clippy", "--message-format", "json", "--all-targets", "--",
                "-W", "clippy::all", "--cap-lints", "warn"     # a crate that denies warnings is still read to the end
            ],
            "parse": "_parse_cargo",
        },
    ],
    ".java": [
        {
            "name": "semgrep",
            "install_hint": "pip install semgrep",
            "build_cmd": lambda files, tmpdir: [
                "semgrep", "--config", "p/java", "--config", "p/secrets",
                "--json", "--quiet", *files
            ],
            "parse": "_parse_semgrep",
        },
    ],
}

# Generic: semgrep runs on all languages as fallback
GENERIC_TOOLS = [
    {
        "name": "semgrep",
        "install_hint": "pip install semgrep",
        "build_cmd": lambda files, tmpdir: [
            "semgrep", "--config", "p/secrets", "--config", "p/owasp-top-ten",
            "--json", "--quiet", *files
        ],
        "parse": "_parse_semgrep",
    },
]


# Works in ESLint 8.57, 9 and 10. Only near-certain faults are errors (HIGH, so
# they can block a pull request); the rest depend on the project and are warnings.
ESLINT_CONFIG = """\
import { createRequire } from "node:module";
const parserHome = %(home)s, typescript = %(typescript)s;
const globals = {};
for (const name of Object.getOwnPropertyNames(globalThis)) globals[name] = "readonly";
for (const name of ["require", "module", "exports", "__dirname", "__filename", "window", "document",
  "location", "history", "localStorage", "sessionStorage", "alert", "confirm", "requestAnimationFrame",
  "cancelAnimationFrame", "getComputedStyle", "HTMLElement", "Element", "Node", "XMLHttpRequest", "FileReader",
  "Image", "IntersectionObserver", "MutationObserver", "ResizeObserver", "self", "describe", "it", "test",
  "expect", "beforeEach", "afterEach", "beforeAll", "afterAll", "jest"]) globals[name] = "writable";
const languageOptions = { ecmaVersion: "latest", sourceType: "module", globals,
  parserOptions: { ecmaFeatures: { jsx: true } } };
if (typescript) languageOptions.parser = createRequire(parserHome)("@typescript-eslint/parser");
export default [{
  files: ["**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}"],   // "**/*" alone does not select TypeScript
  languageOptions,
  linterOptions: { reportUnusedDisableDirectives: "off" },
  rules: {
    "no-dupe-keys": "error", "no-unsafe-finally": "error", "no-unsafe-negation": "error",
    "no-unsafe-optional-chaining": "error",
    "no-undef": typescript ? "off" : "warn", "no-unused-vars": typescript ? "off" : "warn",
    "no-empty": "warn", "no-constant-condition": "warn", "no-prototype-builtins": "warn",
    "require-atomic-updates": "warn",
  },
}];
"""


def _make_eslint_cmd(files, tmpdir, ext):
    """Write an ESLint config into tmpdir (which must be private: ESLint runs it)
    and return the command. The parser is looked up next to ESLint itself, since a
    global install is not visible from another folder."""
    cfg_path = os.path.join(tmpdir, f"eslint-{ext.lstrip('.')}.config.mjs")
    home = os.path.realpath(find_tool("eslint") or cfg_path)
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write(ESLINT_CONFIG % {"home": json.dumps(home), "typescript": json.dumps(ext in (".ts", ".tsx"))})
    return [
        "eslint", "-c", cfg_path, "-f", "json", "--no-error-on-unmatched-pattern", *files
    ]


# ── Parsers (tool → normalised {tool, rule_id, severity, file, line, message, category}) ──

def _parse_bandit(output: str) -> list:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    findings = []
    for r in data.get("results", []):
        sev = {"MEDIUM": "MEDIUM", "HIGH": "HIGH"}.get(r.get("issue_severity", "").upper(), "LOW")
        findings.append({
            "tool": "bandit",
            "rule_id": r.get("test_id", ""),
            "severity": sev,
            "file": r.get("filename", ""),
            "line": r.get("line_number", 0),
            "end_line": max(r.get("line_range") or [r.get("line_number", 0)]),
            "start_line": min(r.get("line_range") or [r.get("line_number", 0)]),
            "message": r.get("issue_text", ""),
            "category": "security",
        })
    return findings


def _normalise_ruff_finding(record: object) -> dict | None:
    """Convert one Ruff diagnostic, ignoring malformed sibling entries."""
    if not isinstance(record, dict):
        return None
    rule_id = str(record.get("code") or "")
    if not rule_id:
        return None
    # Ruff's flake8-bandit family is S followed by digits. Do not classify
    # unrelated S-prefixed families such as SIM (flake8-simplify) as security.
    is_security = bool(re.match(r"^S\d", rule_id))
    location = record.get("location")
    line = location.get("row", 0) if isinstance(location, dict) else 0
    end = record.get("end_location")
    return {
        "tool": "ruff",
        "rule_id": rule_id,
        # Ruff's JSON "severity" is a diagnostic level, not a risk score:
        # normal lint violations are commonly labelled "error". Avoid
        # inflating every quality finding while elevating security rules.
        "severity": "MEDIUM" if is_security else "LOW",
        "file": record.get("filename", ""),
        "line": line,
        "end_line": max(end.get("row") or 0, line) if isinstance(end, dict) else line,
        "message": record.get("message", ""),
        "category": "security" if is_security else "quality",
    }


def _parse_ruff(output: str) -> list:
    """Parse current Ruff JSON arrays and legacy newline-delimited JSON."""
    text = output.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        records = []
        invalid_lines = 0
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                invalid_lines += 1
                continue
            records.extend(item if isinstance(item, list) else [item])
        if invalid_lines and not records:
            raise ValueError("invalid Ruff JSON output")
    else:
        if isinstance(data, list):
            records = data
        elif isinstance(data, dict):
            records = [data]
        else:
            raise TypeError("invalid Ruff JSON shape")

    findings = []
    for record in records:
        finding = _normalise_ruff_finding(record)
        if finding is not None:
            findings.append(finding)
    return findings


def _parse_eslint(output: str) -> list:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    findings = []
    for file_entry in data:
        fname = file_entry.get("filePath", "")
        for msg in file_entry.get("messages", []):
            if re.fullmatch(r"Definition for rule .* (was )?not found\.?", msg.get("message", "")):
                continue                  # a comment names a plugin's rule, which this config does not load
            sev_map = {2: "HIGH", 1: "MEDIUM", 0: "LOW"}
            sev = sev_map.get(msg.get("severity", 0), "LOW")
            findings.append({
                "tool": "eslint",
                "rule_id": msg.get("ruleId", "") or "N/A",
                "severity": sev,
                "file": fname,
                "line": msg.get("line", 0),
                "end_line": msg.get("endLine") or msg.get("line", 0),
                "message": msg.get("message", ""),
                "category": "quality",
            })
    return findings


def _parse_semgrep(output: str) -> list:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    findings = []
    for r in data.get("results", []):
        sev = r.get("extra", {}).get("severity", "WARNING").upper()
        sev_norm = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(sev, "LOW")
        findings.append({
            "tool": "semgrep",
            "rule_id": r.get("check_id", ""),
            "severity": sev_norm,
            "file": r.get("path", ""),
            "line": r.get("start", {}).get("line", 0),
            "end_line": r.get("end", {}).get("line", 0),
            "message": r.get("extra", {}).get("message", ""),
            "category": "security" if "owasp" in r.get("check_id", "").lower() else "quality",
        })
    return findings


def _parse_gosec(output: str) -> list:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    findings = []
    # a statement over several lines is reported as "9-12"
    def lines(issue):
        first, _, last = str(issue.get("line") or 0).partition("-")
        return int(first), int(last or first)
    for issue in (data.get("Issues") or []) if isinstance(data, dict) else (data if isinstance(data, list) else []):
        findings.append({
            "tool": "gosec",
            "rule_id": issue.get("rule_id", ""),
            "severity": issue.get("severity", "MEDIUM").upper(),
            "file": issue.get("file", ""),
            "line": lines(issue)[0],
            "end_line": lines(issue)[1],
            "message": issue.get("details", ""),
            "category": "security",
        })
    return findings


def _parse_cargo(output: str) -> list:
    """Clippy's own lints from cargo's messages. Compiler errors are left to the
    exit status: they mean the crate was not read, not that it has a finding."""
    findings = []
    for line in output.strip().split("\n"):
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict) or msg.get("reason") != "compiler-message":
            continue
        m = msg.get("message") or {}
        rule = (m.get("code") or {}).get("code") or ""
        spans = m.get("spans") or []
        if not rule.startswith("clippy::") or not spans:
            continue
        at = next((s for s in spans if s.get("is_primary")), spans[0])
        findings.append({
            "tool": "clippy",
            "rule_id": rule,
            "severity": "LOW",            # advice: -W keeps it going past its own errors
            "file": at.get("file_name", ""),
            "line": at.get("line_start", 0),
            "end_line": at.get("line_end") or at.get("line_start", 0),
            "message": m.get("message", ""),
            "category": "quality",
        })
    return findings


PARSER_MAP = {
    "bandit": _parse_bandit,
    "ruff": _parse_ruff,
    "eslint": _parse_eslint,
    "semgrep": _parse_semgrep,
    "gosec": _parse_gosec,
    "clippy": _parse_cargo,
}


def find_tool(name: str) -> str | None:
    """Return path to tool if it's on PATH, else None.

    Uses shutil.which so the lookup works on Windows as well as POSIX
    (the old `which` subprocess was POSIX-only despite the cross-platform claim).
    """
    found = shutil.which(name)
    if found:
        return found
    # Fall back to common install locations not always on a minimal PATH.
    for path in [f"/usr/local/bin/{name}", f"/usr/bin/{name}", os.path.expanduser(f"~/.local/bin/{name}")]:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def read_files_from(path: str) -> list:
    """Read a file list from PATH. NUL-delimited when the file contains a NUL
    byte (git diff -z), otherwise newline-delimited. Names are returned
    exactly as written: no comma splitting, no trimming of inner whitespace."""
    with open(path, "rb") as fh:
        data = fh.read()
    sep = b"\0" if b"\0" in data else b"\n"
    names = [n.decode("utf-8", "surrogateescape") for n in data.split(sep)]
    return [n for n in names if n]


def split_files(files_arg: str) -> list:
    """Split comma- or newline-separated file paths."""
    # Try comma-separated first, then newline-separated (from git diff --name-only)
    if "," in files_arg:
        return [f.strip() for f in files_arg.split(",") if f.strip()]
    return [f for f in files_arg.strip().split("\n") if f.strip()]


def group_by_extension(files: list, restrict_tools: list | None = None) -> dict:
    """Group files by extension, mapping to available tools.
    Returns {ext: {"files": [...], "tools": [...]}}
    """
    groups = {}
    for f in files:
        ext = Path(f).suffix.lower()
        if not ext:
            continue
        if ext not in groups:
            groups[ext] = {"files": [], "tools": LANGUAGE_TOOLS.get(ext, [])}
        groups[ext]["files"].append(f)

    # Filter tools if --tools flag was passed
    if restrict_tools:
        for ext_data in groups.values():
            ext_data["tools"] = [t for t in ext_data["tools"] if t["name"] in restrict_tools]

    return groups


def _safe_tool_files(files: list) -> list:
    """Keep relative filenames beginning with '-' from becoming CLI options."""
    return [f"./{path}" if path.startswith("-") and not os.path.isabs(path) else path
            for path in files]


# Flags that make each tool report findings a source comment asked it to skip.
STRICT_FLAGS = {
    "bandit": ["--ignore-nosec"],
    "ruff": ["--ignore-noqa"],
    "semgrep": ["--disable-nosem"],
    "eslint": ["--no-inline-config"],
    "gosec": ["-nosec"],
}


# Flags that make a tool ignore the settings files found in the checkout.
ISOLATE_FLAGS = {"ruff": ["--isolated"]}


# Tools whose whole output is one JSON document, and its type.
JSON_OUTPUT = {"bandit": dict, "semgrep": dict, "gosec": dict, "eslint": list}


def _unread(tool: str, output: str, stderr: str = "", files: list = ()) -> str | None:
    """Why a cleanly finished run did not read everything, or None. These tools
    exit normally after skipping a file or part of one, which is not a clean
    result for it."""
    def name_list(names):
        return ", ".join(sorted({os.path.basename(str(n)) for n in names})[:5])

    if tool == "ruff":
        failed = re.findall(r"Failed to lint (.+?):", stderr)
        return f"could not lint {name_list(failed)}" if failed else None
    if tool not in JSON_OUTPUT:
        return None
    try:
        data = json.loads(output)
    except ValueError:
        return "gave output that is not JSON"
    if not isinstance(data, JSON_OUTPUT[tool]):
        return "gave output in an unexpected form"
    looked_at = None                      # the files the tool says it opened
    if tool == "bandit":
        names = [e.get("filename") for e in data.get("errors") or []]
        looked_at = data.get("metrics")
    elif tool == "semgrep":
        names = [e.get("path") or e.get("type") for e in data.get("errors") or []]
        looked_at = (data.get("paths") or {}).get("scanned")
    elif tool == "gosec":
        names = list(data.get("Golang errors") or {})
        if not names and (data.get("Stats") or {}).get("files") == 0:
            return "read no files"
    else:
        names = [f.get("filePath") for f in data if any(m.get("fatal") for m in f.get("messages", []))]
        looked_at = [f.get("filePath", "") for f in data
                     if not any(str(m.get("message", "")).startswith("File ignored") for m in f.get("messages", []))]
    if names:
        return "could not parse " + name_list(names)
    if looked_at is not None:
        seen = {os.path.realpath(p) for p in looked_at}
        missed = [f for f in files if os.path.realpath(f) not in seen]
        if missed:
            return "left out " + name_list(missed)
    return None


def _root_with(name: str, folder: str) -> str | None:
    """The nearest folder at or above `folder` that holds a file called `name`."""
    while not os.path.isfile(os.path.join(folder, name)):
        if os.path.dirname(folder) == folder:
            return None
        folder = os.path.dirname(folder)
    return folder


class LeftOut(str):
    """An error about some files only: the tool did read the others."""
    files: frozenset = frozenset()


def _go_files_left_out(dirs: list, root: str, wanted) -> set:
    """Which wanted files Go does not take as part of their package on this
    system: build tags, or a name that starts with "_" or ".". gosec skips them
    without a word."""
    kinds = ("GoFiles", "CgoFiles", "TestGoFiles", "XTestGoFiles")
    try:
        listed = subprocess.run(["go", "list", "-e", "-json=" + ",".join(("Dir", *kinds)), *dirs], cwd=root,
                                capture_output=True, text=True, timeout=120).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return set()                      # gosec needs go as well, and says so itself
    folders, taken, decoder = set(), set(), json.JSONDecoder()
    while listed:
        try:
            package, used = decoder.raw_decode(listed)
        except ValueError:
            break
        listed = listed[used:].lstrip()
        if isinstance(package, dict) and package.get("Dir"):
            folder = os.path.realpath(package["Dir"])
            folders.add(folder)
            taken.update(os.path.join(folder, name) for kind in kinds for name in package.get(kind) or [])
    return {real for real in wanted if os.path.dirname(real) in folders and real not in taken}


def _run_gosec(tool_def: dict, files: list, tmpdir: str, strict: bool) -> tuple[str | None, list]:
    """gosec reads whole packages, from inside their module. Run it once per
    module and keep what it says about the files asked for."""
    modules: dict = {}
    for f in files:
        real = os.path.realpath(f)
        folder = os.path.dirname(real)
        modules.setdefault(_root_with("go.mod", folder) or folder, {}).setdefault(real, []).append(f)
    problems, findings, unread, unbuilt = [], [], set(), []
    for root, wanted in modules.items():
        dirs = sorted({"./" + os.path.relpath(os.path.dirname(real), root) for real in wanted})
        one = dict(tool_def, build_cmd=lambda _files, tmp, dirs=dirs: tool_def["build_cmd"](
            [*(STRICT_FLAGS["gosec"] if strict else []), *dirs], tmp))
        err, found = _run_command(one, list(wanted), tmpdir, cwd=root)
        if err:
            problems.append(err)
            unread.update(name for names in wanted.values() for name in names)
        else:
            for real in _go_files_left_out(dirs, root, wanted):
                unbuilt.append(os.path.basename(real))
                unread.update(wanted[real])
        for f in found:
            for name in wanted.get(os.path.realpath(os.path.join(root, f["file"])), []):
                findings.append(dict(f, file=name))
    if unbuilt:
        more = f" and {len(unbuilt) - 5} more" if len(unbuilt) > 5 else ""
        problems.append(f"gosec left out {', '.join(sorted(unbuilt)[:5])}{more}: Go does not build them here")
    if not problems:
        return None, findings
    err = LeftOut("; ".join(problems))
    err.files = frozenset(unread)
    return err, findings


def _run_clippy(tool_def: dict, files: list) -> tuple[str | None, list]:
    """clippy reads a whole crate. Run it once per crate and keep what it says
    about the files asked for."""
    crates: dict = {}
    problems, findings, unread = [], [], set()
    for f in files:
        real = os.path.realpath(f)
        root = _root_with("Cargo.toml", os.path.dirname(real))
        if root:
            crates.setdefault(root, {}).setdefault(real, []).append(f)
        else:
            problems.append(f"clippy found no Cargo.toml for {os.path.basename(f)}")
            unread.add(f)
    for root, wanted in crates.items():
        try:
            done = subprocess.run([find_tool("cargo-clippy"), *tool_def["build_cmd"]([], "")[1:]], cwd=root,
                                  capture_output=True, text=True, timeout=600)
            place = subprocess.run(["cargo", "locate-project", "--workspace", "--message-format", "plain"], cwd=root,
                                   capture_output=True, text=True, timeout=60).stdout.strip()
        except (OSError, subprocess.TimeoutExpired) as e:
            problems.append(f"clippy failed: {e.__class__.__name__}")
            unread.update(name for names in wanted.values() for name in names)
            continue
        found = _parse_cargo(done.stdout)
        # Lints are capped at a warning, so any failure means something was not read.
        if done.returncode:
            why = (done.stderr.strip().splitlines() or ["no message"])[-1][:200]
            problems.append(f"clippy did not get through the crate in {os.path.relpath(root)} ({why})")
            unread.update(name for names in wanted.values() for name in names)
        top = os.path.dirname(place) or root          # paths are relative to the workspace
        for f in found:
            for name in wanted.get(os.path.realpath(os.path.join(top, f["file"])), []):
                findings.append(dict(f, file=name))
    if not problems:
        return None, findings
    err = LeftOut("; ".join(problems))
    err.files = frozenset(unread)
    return err, findings


def run_tool(tool_def: dict, files: list, tmpdir: str, strict: bool = False,
             isolate: bool = False) -> tuple[str | None, list]:
    """Run a single tool. Returns (None, [findings]) on success or (error_msg, []) on failure."""
    if tool_def["name"] == "gosec" and files:
        return _run_gosec(tool_def, files, tmpdir, strict)
    if tool_def["name"] == "clippy" and files:
        return _run_clippy(tool_def, files)
    return _run_command(tool_def, files, tmpdir, strict, isolate)


def _run_command(tool_def: dict, files: list, tmpdir: str, strict: bool = False,
                 isolate: bool = False, cwd: str | None = None) -> tuple[str | None, list]:
    if not files:
        return f"no files for {tool_def['name']}", []

    tool_path = find_tool(tool_def["name"])
    if not tool_path:
        return f"{tool_def['name']} not installed ({tool_def.get('install_hint', '')})", []

    safe_files = _safe_tool_files(files)
    cmd = tool_def["build_cmd"](safe_files, tmpdir)
    if not cmd:
        return f"{tool_def['name']} produced an empty command", []
    cmd[0] = tool_path
    extra = (STRICT_FLAGS.get(tool_def["name"], []) if strict else []) + \
            (ISOLATE_FLAGS.get(tool_def["name"], []) if isolate else [])
    if extra:
        # the file list is last on every command these flags apply to
        cmd[-len(safe_files):-len(safe_files)] = extra
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120, cwd=cwd,
                                env=dict(os.environ, ESLINT_USE_FLAT_CONFIG="true"))  # ESLint 8 needs telling
    except subprocess.TimeoutExpired:
        return f"{tool_def['name']} timed out", []
    except FileNotFoundError:
        return f"{tool_def['name']} command not found", []

    if result.returncode != 0 and not result.stdout.strip():
        return f"{tool_def['name']} failed: {result.stderr[:200]}", []

    parser_name = tool_def["parse"]
    # PARSER_MAP is keyed by TOOL NAME ("bandit", "ruff"), while tool_def
    # stores the parse function name ("_parse_bandit"). Look up by the tool
    # name first (the map's actual key), falling back to the function name.
    # Without this, every lookup returns None and ALL findings are silently
    # dropped by the lambda fallback — the prescan reported zero findings
    # from every tool.
    parser = PARSER_MAP.get(tool_def["name"]) or PARSER_MAP.get(parser_name)
    if parser is None:
        return f"{tool_def['name']} no parser registered ({parser_name})", []
    try:
        unread = _unread(tool_def["name"], result.stdout, result.stderr, files)
        findings = parser(result.stdout.strip())
    except Exception as e:
        return f"{tool_def['name']} parse error: {e}", []

    if unread:
        # keep what was found in the files it did read
        return f"{tool_def['name']} {unread}", findings
    return None, findings


# ── Suppression rules (compiled from dismissed findings via hermaguard-compile-rules) ──

DEFAULT_RULES_PATHS = [
    ".kensei/hermaguard-rules.yaml",
    "hermaguard-rules.yaml",
]


def load_suppression_rules(path: str | None = None) -> tuple[list, str | None]:
    """Load compiled suppression rules. Returns (rules, source_path_or_None).

    Accepts the exact format hermaguard-compile-rules writes: a JSON-superset
    YAML list of dicts with keys rule_id/pattern/agent/dismissals. Parsing is
    stdlib-only via json per-document; a fallback regex extractor handles
    hand-edited files. Missing file = no rules, never an error.
    """
    candidates = [path] if path else DEFAULT_RULES_PATHS
    for cand in candidates:
        if not cand:
            continue
        try:
            if not os.path.isfile(cand):
                continue
            with open(cand) as f:
                text = f.read()
        except OSError:
            continue
        rules = _parse_rules_text(text)
        if rules:
            return rules, cand
        return [], cand  # file exists but empty of rules
    return [], None


def _parse_rules_text(text: str) -> list:
    """Parse the compile-rules YAML subset with stdlib only."""
    rules = []
    current = {}
    # Try whole-document JSON first (valid when the file is a pure JSON array)
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict) and r.get("pattern")]
    except json.JSONDecodeError:
        pass
    # Line-oriented parse of the known key set
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#") or not s.startswith("- ") and not s[:1].isalpha():
            # allow "- rule_id:" item starts and "  key: value" continuations
            if not s.startswith("- ") and not (current and s and ":" in s and not s.startswith("-")):
                continue
        m = re.match(r"^-\s*(rule_id|pattern|agent|dismissals|file_scope|code_sha):\s*(.*)$", s)
        if m:
            if current:
                rules.append(current)
            current = {m.group(1): _coerce_scalar(m.group(2))}
            continue
        m = re.match(r"^(rule_id|pattern|agent|dismissals|file_scope|code_sha):\s*(.*)$", s)
        if m and current is not None:
            key = m.group(1)
            val = _coerce_scalar(m.group(2))
            if key == "rule_id" and current:
                rules.append(current)
                current = {}
            current[key] = val
            continue
    if current:
        rules.append(current)
    return [r for r in rules if r.get("pattern")]


def _coerce_scalar(v: str):
    v = v.strip()
    if v.startswith('"') and v.endswith('"') and len(v) >= 2:
        try:
            return json.loads(v)
        except json.JSONDecodeError:
            return v[1:-1]
    if v.startswith("'") and v.endswith("'") and len(v) >= 2:
        return v[1:-1]
    if v.isdigit():
        return int(v)
    return v


def _in_scope(path: str, scope: str) -> bool:
    """A scope is a file path, a bare file name or a directory. Scanners report
    paths relative or absolute, so match whole path segments from either end."""
    path = "/" + path.replace("\\", "/").removeprefix("./").lstrip("/")
    scope = scope.replace("\\", "/").removeprefix("./").strip("/")
    if not scope:
        return True
    return (path.endswith("/" + scope)            # the file, or a bare name
            or f"/{scope}/" in path)              # a directory


def add_code_sha(findings: list) -> None:
    """Fingerprint the lines each finding covers, so a dismissal can be tied to
    that code. Where it is and how deep it is nested do not count. Any other
    change of whitespace does, because inside a string it can matter."""
    texts: dict = {}
    for f in findings:
        path = f.get("file", "")
        if path not in texts:
            try:
                texts[path] = Path(path).read_text(encoding="utf-8", errors="replace").split("\n")
            except OSError:
                texts[path] = []
        line = f.get("line") or 0
        first, last = f.get("start_line") or line, max(f.get("end_line") or 0, line)
        code = textwrap.dedent("\n".join(texts[path][first - 1:last])) if first > 0 else ""
        f["code_sha"] = hashlib.sha256(code.encode()).hexdigest()[:16] if code.strip() else ""


def apply_suppression_rules(findings: list, rules: list) -> tuple[list, list]:
    """Filter findings against compiled suppression rules.

    A finding is suppressed when ALL of:
      - rule.pattern (case-insensitive substring) appears in the finding's
        message, AND
      - rule.file_scope is empty, or names the finding's file or a directory
        holding it (see _in_scope), AND
      - rule.code_sha is empty, or the flagged code is still what was dismissed.
    Suppressed findings are dropped from the output and listed in stats.
    Returns (kept_findings, suppressed_findings).
    """
    if not rules:
        return findings, []
    kept, suppressed = [], []
    for f in findings:
        hay = f"{f.get('message', '')} {f.get('rule_id', '')}".lower()
        fname = f.get("file", "")
        dropped = False
        for r in rules:
            pat = str(r.get("pattern", "")).lower()
            if not pat:
                continue
            scope = str(r.get("file_scope", "") or "")
            code = str(r.get("code_sha", "") or "")
            if pat in hay and _in_scope(fname, scope) and code in ("", f.get("code_sha")):
                dropped = True
                break
        if dropped:
            suppressed.append(f)
        else:
            kept.append(f)
    return kept, suppressed


STATES = ("complete", "partial", "unavailable", "out_of_scope")


def derive_state(*, requested: int, in_scope: int, examined_in_scope: int,
                 missing: int, tools_skipped: list) -> str:
    """The single source of truth for how trustworthy a scan result is.

    complete     every in-scope file was examined and no tool was skipped
    partial      something was examined, but a file or tool was not
    unavailable  files were in scope but nothing could be examined
    out_of_scope nothing requested is something the scanner has a tool for
    """
    if requested == 0 or (in_scope == 0 and missing == 0):
        return "out_of_scope"
    if in_scope == 0 or examined_in_scope == 0:
        return "unavailable"
    if tools_skipped or missing or examined_in_scope < in_scope:
        return "partial"
    return "complete"


def run_prescan(files: list, restrict_tools: list | None = None,
                rules_path: str | None = None, check_exists: bool = True,
                strict: bool = False, isolate: bool = False, allow_build: bool = False) -> dict:
    """Main entry point. Run all applicable tools on given files.

    Returns the output dict. `stats.state` says how far the result can be
    trusted; an empty `findings` list is only a clean result when
    `stats.state == "complete"`.
    """
    records = {f: {"path": f, "status": "pending", "examined_by": [], "reason": None}
               for f in files}
    present = []
    for f, rec in records.items():
        if check_exists and not os.path.isfile(f):
            rec["status"], rec["reason"] = "missing", "file not found"
        else:
            present.append(f)

    groups = group_by_extension(present, restrict_tools)
    grouped = {f for g in groups.values() for f in g["files"]}
    for f in present:
        if f not in grouped:
            records[f]["status"] = "unsupported"
            records[f]["reason"] = "no file extension, so no tool can be chosen"
    in_scope = set()
    for ext, g in groups.items():
        if g["tools"]:
            in_scope.update(g["files"])
        else:
            why = "excluded by --tools" if restrict_tools and LANGUAGE_TOOLS.get(ext) \
                else f"no tool configured for {ext}"
            for f in g["files"]:
                records[f]["status"], records[f]["reason"] = "unsupported", why

    all_findings = []
    tools_run: list = []
    tools_skipped: list = []
    tools_off: list = []
    failures: dict = {}

    def note_run(name):
        if name not in tools_run:
            tools_run.append(name)

    def note_skipped(entry):
        if entry not in tools_skipped:
            tools_skipped.append(entry)

    mode = {name: True for name, on in (("strict", strict), ("isolate", isolate)) if on}

    # Language tools, one run per (tool, extension) so no group is dropped.
    for ext, g in groups.items():
        for tool in g["tools"]:
            if tool.get("builds") and not allow_build:
                off = f"{tool['name']} is off: it builds the code, which can run anything in it (--allow-build)"
                tools_off.append(off)
                for f in g["files"]:
                    failures.setdefault(f, []).append(off)
                continue
            path = find_tool(tool.get("program", tool["name"]))
            if not path:
                note_skipped(tool["name"])
                for f in g["files"]:
                    failures.setdefault(f, []).append(f"{tool['name']} not installed")
                continue
            with tempfile.TemporaryDirectory(prefix="hermaguard-prescan-") as scratch:
                err, findings = run_tool(tool, g["files"], scratch, **mode)
            if err:
                note_skipped(f"{tool['name']} ({err})")
                unread = err.files if isinstance(err, LeftOut) else g["files"]
                for f in unread:
                    failures.setdefault(f, []).append(str(err))
                if set(unread) >= set(g["files"]):
                    all_findings.extend(findings)
                    continue
            else:
                unread = ()
            note_run(tool["name"])
            all_findings.extend(findings)
            for f in g["files"]:
                if f in unread:
                    continue
                if tool["name"] not in records[f]["examined_by"]:
                    records[f]["examined_by"].append(tool["name"])

    # Opportunistic generic semgrep over any file semgrep has not yet examined.
    generic_allowed = restrict_tools is None or "semgrep" in restrict_tools
    pending = [f for f in present if f in grouped and "semgrep" not in records[f]["examined_by"]]
    if generic_allowed and pending and find_tool("semgrep"):
        with tempfile.TemporaryDirectory(prefix="hermaguard-prescan-") as scratch:
            err, findings = run_tool(GENERIC_TOOLS[0], pending, scratch, **mode)
        if err:
            note_skipped(f"semgrep-generic ({err})")
            for f in pending:
                failures.setdefault(f, []).append(err)
            all_findings.extend(findings)
        else:
            note_run("semgrep")
            all_findings.extend(findings)
            for f in pending:
                records[f]["examined_by"].append("semgrep")

    for f in present:
        rec = records[f]
        if rec["examined_by"]:
            rec["status"], rec["reason"] = "examined", None
        elif rec["status"] == "pending":
            rec["status"] = "not_examined"
            rec["reason"] = "; ".join(failures.get(f, [])) or "no tool ran on this file"

    # Deduplicate: same (file, line, tool, rule_id) = same finding
    seen = set()
    deduped = []
    for f in all_findings:
        key = (f["file"], f["line"], f["tool"], f["rule_id"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    # Apply compiled suppression rules (hermaguard-compile-rules output)
    rules, rules_source = load_suppression_rules(rules_path)
    add_code_sha(deduped)
    kept, suppressed = apply_suppression_rules(deduped, rules)

    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in kept:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

    missing = [f for f, r in records.items() if r["status"] == "missing"]
    examined_in_scope = sum(1 for f in in_scope if records[f]["status"] == "examined")
    state = derive_state(requested=len(files), in_scope=len(in_scope),
                         examined_in_scope=examined_in_scope, missing=len(missing),
                         tools_skipped=tools_skipped)

    return {
        "findings": kept,
        "files": list(records.values()),
        "stats": {
            "state": state,
            "tools_run": tools_run,
            "tools_skipped": tools_skipped,
            "tools_off": tools_off,
            # Legacy flag kept for old readers: true only for a complete scan.
            "scan_complete": state == "complete",
            "total_findings": len(kept),
            "by_severity": by_sev,
            "files_scanned": len(files),
            "files_in_scope": len(in_scope),
            "files_examined": sum(1 for r in records.values() if r["status"] == "examined"),
            "files_unsupported": sum(1 for r in records.values() if r["status"] == "unsupported"),
            "files_missing": len(missing),
            "suppression_rules_applied": len(rules),
            "suppression_rules_source": rules_source,
            # These hide a warning even after its code changes.
            "suppression_rules_without_code": sum(not r.get("code_sha") for r in rules),
            "suppressed_findings": len(suppressed),
            "hermaguard_prescan_version": VERSION,
        },
    }


def main():
    parser = argparse.ArgumentParser(
        description="Hermaguard Pre-Scan — deterministic static analysis before LLM review"
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--files",
        help="Comma-separated or newline-separated list of file paths to scan"
    )
    src.add_argument(
        "--diff",
        help="Newline-separated file list, e.g. \"$(git diff --name-only)\". Alias for --files."
    )
    src.add_argument(
        "--files-from", dest="files_from", metavar="PATH",
        help="Read the file list from PATH (NUL- or newline-delimited). Names are used "
             "exactly as written, so spaces, commas and shell metacharacters are safe."
    )
    parser.add_argument(
        "--output", required=True,
        help="Path to write JSON output (e.g., /tmp/hermaguard/prescan-abc123.json)"
    )
    parser.add_argument(
        "--tools",
        help="Comma-separated list of tools to restrict to (e.g., 'bandit,ruff'). Default: auto-detect from file extensions."
    )
    parser.add_argument(
        "--rules",
        help="Path to compiled suppression rules (hermaguard-compile-rules output). Default: .kensei/hermaguard-rules.yaml or hermaguard-rules.yaml in cwd."
    )
    parser.add_argument(
        "--ignore-inline-suppressions", action="store_true",
        help="Report findings that source comments (nosec, noqa, nosemgrep, eslint-disable) ask tools to skip."
    )
    parser.add_argument(
        "--ignore-repo-settings", action="store_true",
        help="Run ruff without the checkout's ruff settings."
    )
    parser.add_argument(
        "--allow-build", action="store_true",
        help="Also run clippy on Rust files. It builds the crate, and a build script or macro in it can run "
             "anything as you: use it only on code you trust, or on a machine you can throw away."
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}"
    )
    args = parser.parse_args()

    if args.files_from is not None:
        files = read_files_from(args.files_from)
    else:
        files_arg = args.files if args.files is not None else (args.diff or "")
        files = split_files(files_arg)
    if not files:
        output = {
            "findings": [],
            "files": [],
            "stats": {
                "state": "out_of_scope",
                "tools_run": [],
                "tools_skipped": [],
                "scan_complete": False,
                "total_findings": 0,
                "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "files_scanned": 0,
                "hermaguard_prescan_version": VERSION,
            },
        }
    else:
        restrict = [t.strip() for t in args.tools.split(",")] if args.tools else None
        output = run_prescan(files, restrict, rules_path=args.rules,
                             strict=args.ignore_inline_suppressions,
                             isolate=args.ignore_repo_settings,
                             allow_build=args.allow_build)

    # Write output
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(output, f, indent=2)

    # Summary to stdout
    stats = output["stats"]
    print(f"Pre-scan complete: {stats['total_findings']} findings from {stats['files_scanned']} files")
    print(f"  Tools run: {', '.join(stats['tools_run']) if stats['tools_run'] else 'none'}")
    if stats["tools_skipped"]:
        print(f"  Tools skipped: {', '.join(stats['tools_skipped'])}")
    for off in stats.get("tools_off", []):
        print(f"  Tool off: {off}")
    print(f"  State: {stats['state']}")
    print(f"  Scan complete: {'yes' if stats['scan_complete'] else 'no'}")
    sevs = []
    for s, c in stats["by_severity"].items():
        if c > 0:
            sevs.append(f"{s}: {c}")
    if sevs:
        print(f"  By severity: {', '.join(sevs)}")
    print(f"  Output: {args.output}")

    sys.exit(0 if stats["tools_run"] else 1)


if __name__ == "__main__":
    main()
