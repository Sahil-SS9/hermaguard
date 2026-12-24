#!/usr/bin/env python3
"""hermaguard-proof: do the tests in a change prove it?

A test added with a fix should fail on the old code. This puts the changed test
files on top of the old code, runs the test command there and on the new code,
and compares. Stdlib only; needs git.

    hermaguard-proof --repo . --base main --head HEAD -- python3 -m pytest tests/test_pay.py

Verdicts:
    PROVEN       passes on the new code, fails on the old code
    NOT_PROVEN   passes on both: the tests would not notice the fault coming back
    FAILS        fails on the new code
    DID_NOT_RUN  no test ran on one of them (skipped, not collected, command missing)
    NO_TESTS     the change contains no test file
Only PROVEN exits 0. Read the old-code output it prints: a test can also fail
there because a new function is missing, which says less than a wrong answer.

This RUNS the code under review. On Linux with bubblewrap it has no network and
sees only the system, the two copies and --allow-read folders; elsewhere it can
do whatever you can. --require-isolation refuses to run without it.
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

VERSION = "1.0.0"
TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|testdata|spec|fixtures)/|(^|/)test_[^/]*$|(^|/)conftest\.py$"
                       r"|[._-](test|spec|tests)\.[A-Za-z]+$|Tests?\.(java|kt|cs)$")
# What common runners print, and how to read a count of tests that really ran.
RAN = [(re.compile(r"(\d+) (?:passed|failed)\b"), "pytest, jest, vitest"),
       (re.compile(r"^Ran (\d+) tests? in", re.M), "unittest"),
       (re.compile(r"^test result: \w+\. (\d+) passed", re.M), "cargo"),
       (re.compile(r"^# pass (\d+)", re.M), "node")]
SKIPPED = re.compile(r"skipped[=:]\s*(\d+)")
OUTPUT_LIMIT = 4000


def git(repo, *args, binary=False):
    done = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=repo, capture_output=True)
    if done.returncode:
        raise ValueError(f"git {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return done.stdout if binary else done.stdout.decode("utf-8", "replace")


def test_files(repo, base, head, extra=()):
    """(present at head, deleted) among the changed files that are tests."""
    names = git(repo, "diff", "--no-renames", "--name-status", "-z", base, head).split("\0")
    kept, deleted = [], []
    for status, name in zip(names[::2], names[1::2]):
        if TEST_FILE.search(name) or name in extra:
            (deleted if status == "D" else kept).append(name)
    return kept, deleted


def safe_name(name, windows=os.name == "nt"):
    """Whether a path from a git tree stays inside the folder it is written to."""
    parts = name.split("/")
    if windows and (re.search(r'[\\:]', name)          # separators and drives there
                    or any(part.rstrip(". ") == "" for part in parts)):
        return False
    return not any(part in ("", ".", "..") or part.lower() == ".git" for part in parts)


def export(repo, revision, into):
    """Write one revision's files exactly as committed. Not `git archive`, which
    leaves out or rewrites some, and not a checkout, which can run filters named
    by the repository's settings outside the isolation."""
    entries = []
    for row in git(repo, "ls-tree", "-r", "-z", "--full-tree", revision, binary=True).split(b"\0"):
        if row:
            meta, name = row.split(b"\t", 1)
            mode, kind, sha = meta.split(b" ")
            name = os.fsdecode(name)
            if not safe_name(name):
                raise ValueError(f"refusing the path {name!r}")
            if kind == b"blob":            # a submodule has no content here
                entries.append((mode, sha, os.path.join(into, name)))
    entries.sort(key=lambda e: e[0] == b"120000")      # links last, so no file is written through one
    os.mkdir(into)
    with subprocess.Popen(["git", "cat-file", "--batch"], cwd=repo, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as reader:
        for mode, sha, path in entries:                # one at a time: a repository can be larger than memory
            reader.stdin.write(sha + b"\n")
            reader.stdin.flush()
            header = reader.stdout.readline().split(b" ")
            if len(header) != 3:
                raise ValueError(f"git cannot read {path}")
            left = int(header[2])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if mode == b"120000":
                os.symlink(os.fsdecode(reader.stdout.read(left)), path)
            else:
                with open(path, "wb") as fh:
                    while left:
                        piece = reader.stdout.read(min(left, 1 << 20))
                        if not piece:
                            raise ValueError(f"git stopped while reading {path}")
                        fh.write(piece)
                        left -= len(piece)
                os.chmod(path, 0o755 if mode == b"100755" else 0o644)
            reader.stdout.read(1)
        reader.stdin.close()


def overlay(source, names, folder):
    """Copy the named files from one tree into another, never through a link."""
    for name in names:
        new, at = Path(source, name), Path(folder)
        if not (new.is_symlink() or new.is_file()):
            continue                       # a submodule has no content here
        for part in Path(name).parts[:-1]:
            at = at / part
            if at.is_symlink() or at.is_file():     # a folder in the new code, so it replaces this
                at.unlink()
            at.mkdir(exist_ok=True)
        target = at / Path(name).name
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        elif target.is_symlink() or target.exists():
            target.unlink()
        shutil.copy2(new, target, follow_symlinks=False)


def stop_group(proc):
    """Stop the run and everything it started."""
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        elif proc.poll() is None:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
    except OSError:
        pass
    proc.wait()
    for stream in (proc.stdout, proc.stderr):
        stream.close()


def isolation(work, folder, allow_read):
    """(command prefix, description); the prefix is None where bubblewrap cannot run."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return None, "none: bubblewrap (bwrap) is not installed"
    box = [bwrap, "--unshare-all", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
           "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/etc", "/etc"]
    for top in ("/bin", "/sbin", "/lib", "/lib64"):
        if os.path.islink(top):
            box += ["--symlink", os.readlink(top), top]
        elif os.path.isdir(top):
            box += ["--ro-bind", top, top]
    for path in sorted({os.path.realpath(p) for p in allow_read}):
        box += ["--ro-bind", path, path]
    box += ["--bind", work, work, "--chdir", folder, "--"]
    trial = subprocess.run([*box, "true"], capture_output=True, text=True)
    if trial.returncode:
        return None, "none: bubblewrap did not start (" + (trial.stderr.strip().splitlines() or ["no message"])[-1][:200] + ")"
    return box, "bubblewrap: no network, and no files but the system, the copies and --allow-read"


def count_ran(text):
    """How many tests ran, or None when the runner is not one we can read."""
    if re.search(r"no tests? (ran|to run|found|collected)|collected 0 items|\[no test files\]", text, re.I) \
            and not re.search(r"^ok\s+\S+\s+[\d.]+s$|[1-9]\d* passed", text, re.M):
        return 0
    if re.search(r"^--- (PASS|FAIL)|^=== RUN", text, re.M):         # go test -v
        return len(re.findall(r"^\s*--- (?:PASS|FAIL)", text, re.M))
    for pattern, _ in RAN:
        found = pattern.findall(text)
        if found:
            ran = sum(map(int, found))
            if "unittest" in _:
                ran -= sum(map(int, SKIPPED.findall(text)))
            return ran
    return 0 if re.search(r"\b\d+ skipped\b", text) else None


def run(box, folder, home, command, timeout):
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": home, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
           **{k: v for k, v in os.environ.items() if k in ("GOMODCACHE", "GOFLAGS", "GOPROXY", "GOTOOLCHAIN", "CARGO_HOME",
                                                           "RUSTUP_HOME", "NODE_PATH", "VIRTUAL_ENV")}}
    try:
        # its own process group, so that a timeout also stops what it started
        proc = subprocess.Popen([*(box or []), *command], cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=os.name == "posix")
    except OSError as e:
        return {"exit_code": 127, "tests_ran": None, "output": f"could not start: {e}"}
    try:
        out, err = proc.communicate(timeout=timeout)
        code, text = proc.returncode, out + err
        if box and code and err.startswith("bwrap: execvp "):
            code = 127                     # the program is not there
    except subprocess.TimeoutExpired:
        code, text = None, "timed out"
    finally:
        stop_group(proc)
    return {"exit_code": code, "tests_ran": count_ran(text), "output": text[-OUTPUT_LIMIT:]}


def judge(old, new):
    if new["exit_code"] == 127 or new["tests_ran"] == 0:
        return "DID_NOT_RUN", "no test ran on the new code"
    if new["exit_code"] != 0:
        return "FAILS", "the tests do not pass on the new code"
    if old["exit_code"] == 127 or old["tests_ran"] == 0:
        return "DID_NOT_RUN", "no test ran on the old code, so there is nothing to compare"
    if old["exit_code"] == 0:
        return "NOT_PROVEN", "the same tests pass on the old code, so they would not notice the fault coming back"
    if old["exit_code"] is None:
        return "NOT_PROVEN", "the old code timed out, which does not show what the tests check"
    return "PROVEN", "the tests fail on the old code and pass on the new code"


def prove(repo, base, head, command, timeout=600, allow_read=(), require_isolation=False, extra=()):
    base, head = (git(repo, "rev-parse", "--verify", "--end-of-options", f"{r}^{{commit}}").strip() for r in (base, head))
    kept, deleted = test_files(repo, base, head, extra)
    out = {"tool": "hermaguard-proof", "version": VERSION, "base": base, "head": head, "command": command,
           "test_files": kept, "deleted_test_files": deleted}
    if not kept:
        return {**out, "verdict": "NO_TESTS", "reason": "the change adds or edits no test file"}
    results = {}
    # One after the other, each in a folder of its own: what the old code leaves
    # behind must not reach the new code's run.
    for name, revision in (("old", base), ("new", head)):
        with tempfile.TemporaryDirectory(prefix="hermaguard-proof-") as work:
            work = os.path.realpath(work)
            folder, home = os.path.join(work, "code"), os.path.join(work, "home")
            export(repo, revision, folder)
            os.mkdir(home)
            if name == "old":
                with tempfile.TemporaryDirectory(prefix="hermaguard-proof-") as other:
                    source = os.path.join(other, "code")
                    export(repo, head, source)
                    overlay(source, kept, folder)
            box, how = isolation(work, folder, allow_read)
            out["isolated"], out["isolation"] = box is not None, how
            if box is None and require_isolation:
                return {**out, "verdict": "DID_NOT_RUN", "reason": f"not run: isolation was required ({how})"}
            results[name] = run(box, folder, home, command, timeout)
    verdict, reason = judge(results["old"], results["new"])
    return {**out, "verdict": verdict, "reason": reason, **results}


def main():
    argv = sys.argv[1:]
    command = argv[argv.index("--") + 1:] if "--" in argv else []
    p = argparse.ArgumentParser(description="Check that the tests in a change fail without it",
                                usage="%(prog)s --base REV [options] -- TEST COMMAND")
    p.add_argument("--repo", default=".")
    p.add_argument("--base", required=True, help="Revision before the change")
    p.add_argument("--head", default="HEAD", help="Revision with the change (default HEAD; uncommitted work is not seen)")
    p.add_argument("--test-file", action="append", default=[], help="Changed file to treat as a test (repeatable)")
    p.add_argument("--allow-read", action="append", default=[], metavar="DIR", help="Folder the tests may read (repeatable)")
    p.add_argument("--require-isolation", action="store_true", help="Do not run without bubblewrap")
    p.add_argument("--timeout", type=int, default=600, help="Seconds per run")
    p.add_argument("--json", help="Write the record here")
    p.add_argument("--version", action="version", version=VERSION)
    args = p.parse_args(argv[:argv.index("--")] if "--" in argv else argv)
    if not command:
        p.error("give the test command after --")
    for folder in args.allow_read:
        if not os.path.isdir(folder):
            p.error(f"--allow-read needs an existing folder, got {folder!r}")
    try:
        out = prove(args.repo, args.base, args.head, command, args.timeout, args.allow_read,
                    args.require_isolation, args.test_file)
    except ValueError as e:
        p.error(str(e))
    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"verdict: {out['verdict']}\n  {out['reason']}")
    print(f"  test files: {', '.join(out['test_files']) or 'none'}")
    if out["deleted_test_files"]:
        print(f"  DELETED test files: {', '.join(out['deleted_test_files'])}")
    if out.get("isolated") is False:
        print(f"  NOT ISOLATED: {out['isolation']}")
    for name in ("old", "new"):
        if name in out:
            r = out[name]
            print(f"  {name} code: exit {r['exit_code']}, tests run: {'unknown' if r['tests_ran'] is None else r['tests_ran']}")
    if "old" in out and out["verdict"] != "NOT_PROVEN":
        print("  --- end of the old code's output\n" + out["old"]["output"][-1200:])
    return 0 if out["verdict"] == "PROVEN" else 1


if __name__ == "__main__":
    sys.exit(main())
