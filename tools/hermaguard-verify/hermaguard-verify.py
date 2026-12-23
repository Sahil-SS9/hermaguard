#!/usr/bin/env python3
"""
Hermaguard Verify — the evidence layer.

Runs a finding's PoC in a hardened subprocess sandbox and emits a verdict
from EXECUTION EVIDENCE, never from model self-report (the Vera principle:
judge outcomes from environment state, not model claims).

Division of labour:
  - The review agent WRITES the PoC (a small script that exercises the
    buggy code and exposes the failure).
  - This tool RUNS it deterministically and judges the result.

Verdicts:
  VERIFIED    PoC ran to its terminal condition, every expected signal was
              observed (non-zero exit and/or the output regex; with both
              flags, both) and, when a target is given, the target code ran.
  REFUTED     The target code ran, the PoC finished cleanly and the expected
              signal was absent. The finding is likely a false positive.
  UNVERIFIED  PoC could not run (timeout, crash-before-signal, missing file),
              never ran the target code, or the signal also appears on the
              --control copy. Honest label — never silently upgraded.

"The target code ran" means, for a Python target, that the function holding the
finding's "line" was entered (any function when no line is given; the module
when it has none), in the PoC or in any Python it started. Start Python without
-I or -E, or the check cannot see it. For other languages only the launch of
the file, or of a program compiled from it, can be seen. A launch is weaker
evidence: it gives VERIFIED only together with --expect-output, and never
REFUTED. A Python target is REFUTED only when the cited line itself ran and no
error left the function. Reading, checking or compiling the file is not running
it. This catches honest mistakes; it cannot stop a PoC written to fake it.

Sandbox hardening (stdlib only, per-run):
  - cwd: throwaway temp dir
  - env: only a standard PATH and this tool's own PYTHONPATH (no credentials,
    no HOME)
  - rlimits: CPU 10s, file size 1MB, address space 512MB (Python targets only:
    other runtimes reserve more than that at start), and a process cap of
    256 above what the account already runs (the kernel counts every task of
    the user, so a fixed small cap would stop any PoC that starts a thread)
  - isolation, on Linux with bubblewrap: no network, no other processes, and no
    files but the system's programs, Python and the throwaway dir. Elsewhere the
    PoC can read whatever you can and use the network; the record says which.
    --require-isolation refuses to run without it, and --allow-read DIR opens a
    folder the PoC needs, such as a compiler installed in your home
  - own process group; killed hard on timeout
  - stdout/stderr captured and truncated to 4KB each in the report

Usage:
    hermaguard-verify.py --poc poc.py --target src/app.py
        --finding '{"id":"HG-1","classes":["CWE-476"],"file":"src/app.py"}'
        --revision <commit> [--expect-fail] [--expect-output 'TypeError']
        [--control fixed/app.py] [--json record.json]
        Writes a verification RECORD bound by content hash to the finding id,
        the reviewed revision, the target path and its content digest, the PoC
        digest and the expected result. Stored output is redacted first.

    hermaguard-verify.py --check-report report.json [--evidence-dir DIR]
                         [--repo-root DIR] [--rerun] [--require-evidence]
        Enforce the forced-verification policy: a finding in a hard class
        (CWE-362, HG-ASYNC, HG-PARTIAL-WRITE, CWE-416 by default) counts as
        VERIFIED only if it references a verifier record that exists, is
        unaltered, and matches the finding, revision, target and result. A
        typed-in "VERIFIED" label is not evidence. Unadmitted findings stay in
        the report as UNVERIFIED (or REFUTED); the gate fails. Exit 1 on
        violations. Reports without report_version are LEGACY: read as before,
        labelled "evidence not checked", never certified.

        --rerun re-executes the recorded PoC (opt-in: it runs code) and
        requires the same verdict. Add --require-isolation to refuse to run it
        without bubblewrap. Records carry a content hash, not a signature: this stops
        copied, stale and edited records, not a forger who can rewrite a
        record AND its hash on the same machine.

Exit codes: 0 = verdict produced & policy satisfied; 1 = policy
violations (check-report) or usage error; 2 = PoC could not run at all.
"""

import argparse
import ast
import glob
import hashlib
import json
import posixpath
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time
from pathlib import Path

VERSION = "1.2.0"

# Report format version; keep in step with hermaguard-coverage.py (tested).
REPORT_VERSION = 2
RECORD_VERSION = 2

try:
    import resource  # Unix-only; guarded for Windows/macOS portability
    _HAS_RESOURCE = True
except ImportError:
    resource = None
    _HAS_RESOURCE = False

_POSIX = os.name == "posix"

VERIFIED = "VERIFIED"
REFUTED = "REFUTED"
UNVERIFIED = "UNVERIFIED"

# Classes where LLM judgement is empirically weakest (calibration research:
# self-evaluation degrades most on hard/deferred-effect tasks). Findings in
# these classes may not be reported as confirmed without a passing PoC.
FORCED_VERIFICATION_CLASSES = [
    "CWE-362",        # race / TOCTOU — timing-dependent, easy to hand-wave
    "HG-ASYNC",       # async rejection gaps — control flow is hard to trace
    "HG-PARTIAL-WRITE",  # non-atomic updates — failure needs mid-sequence crash
    "CWE-416",        # use-after-free — lifetime reasoning
]

# A class id the gate can recognise: a CWE number or one of HermaGuard's own.
_CLASS_ID = re.compile(r"CWE-\d+|HG-[A-Z]+(-[A-Z]+)*")

MAX_OUTPUT_BYTES = 4096
LIMIT_CPU_SECONDS = 10
LIMIT_AS_BYTES = 512 * 1024 * 1024
SANDBOX_PATH = "/usr/local/bin:/usr/bin:/bin"  # compilers need one to find their own parts
LIMIT_FSIZE_BYTES = 1024 * 1024
# RLIMIT_NPROC counts every task (process or thread) of the USER, not of the
# PoC. The cap is therefore the account's current task count plus this much.
# A desktop account's count can rise by 200 within a fraction of a second, so
# the spare room has to be larger than that. A fork bomb stays contained.
LIMIT_NPROC_HEADROOM = 256
# How far above the /proc count to look for the kernel's real count.
_NPROC_UNLISTED_STEPS = (0, 16, 64, 128, 256, 512, 1024, 2048, 4096)
_PROC = "/proc"


def _truncate(s: str) -> str:
    return s if len(s) <= MAX_OUTPUT_BYTES else s[:MAX_OUTPUT_BYTES] + f"\n…[truncated, {len(s)} bytes total]"


def _user_task_count():
    """Tasks (processes and threads) the current user already runs, or None
    when they cannot be counted (no /proc: macOS, some containers)."""
    try:
        uid = os.getuid()
        names = os.listdir(_PROC)
    except (AttributeError, OSError):
        return None
    total = 0
    for name in names:
        if not name.isdigit():
            continue
        try:
            if os.stat(f"{_PROC}/{name}").st_uid != uid:
                continue
            with open(f"{_PROC}/{name}/status", encoding="ascii", errors="replace") as fh:
                for line in fh:
                    if line.startswith("Threads:"):
                        total += int(line.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            continue        # the process ended while we were reading it
    return total or None


def _can_start_a_process(cap: int) -> bool:
    """True when a fresh process limited to `cap` tasks can still fork once."""
    probe = "import os\npid = os.fork()\nif pid == 0: os._exit(0)\nos.waitpid(pid, 0)"
    try:
        return subprocess.run(
            [sys.executable, "-I", "-S", "-c", probe], env={}, capture_output=True, timeout=10,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NPROC, (cap, cap)),
        ).returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _nproc_limit():
    """The process cap to apply, or None for no cap. A cap that cannot be
    placed above the account's own load is not applied: guessing would either
    stop honest PoCs or contain nothing.

    /proc can list fewer tasks than the kernel charges to the user, so the
    listed count is only a starting point: raise it until a process really can
    start, then add the headroom."""
    if not (_HAS_RESOURCE and _POSIX):
        return None
    running = _user_task_count()
    if running is None:
        return None
    hard = resource.getrlimit(resource.RLIMIT_NPROC)[1]
    for unlisted in _NPROC_UNLISTED_STEPS:
        floor = running + unlisted
        if hard != resource.RLIM_INFINITY and floor > hard:
            break
        if _can_start_a_process(floor):
            limit = floor + LIMIT_NPROC_HEADROOM
            return limit if hard == resource.RLIM_INFINITY else min(limit, hard)
    return None


def _sandbox_limits(nproc_limit=None, cap_memory=True):
    """preexec_fn: apply rlimits in the child before exec. No-op when the
    resource module is unavailable (Windows) — timeout is the backstop."""
    if not _HAS_RESOURCE:
        return
    resource.setrlimit(resource.RLIMIT_CPU, (LIMIT_CPU_SECONDS, LIMIT_CPU_SECONDS))
    if cap_memory:
        resource.setrlimit(resource.RLIMIT_AS, (LIMIT_AS_BYTES, LIMIT_AS_BYTES))
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT_FSIZE_BYTES, LIMIT_FSIZE_BYTES))
    if nproc_limit is not None:
        resource.setrlimit(resource.RLIMIT_NPROC, (nproc_limit, nproc_limit))


def _links_on(path):
    """[(link, target)] for every file or folder link met on the way to path."""
    found, here, rest = [], "/", path.split("/")
    while rest and len(found) < 40:              # the kernel's own limit
        name = rest.pop(0)
        if name == "..":
            here = os.path.dirname(here)
        elif name not in ("", "."):
            step = os.path.join(here, name)
            if os.path.islink(step):
                target = os.readlink(step)
                found.append((step, target))
                here, rest = "/" if target.startswith("/") else here, target.split("/") + rest
            else:
                here = step
    return found


def _under(path, folders):
    return any((path + "/").startswith(folder.rstrip("/") + "/") for folder in folders)


def _python_files():
    """What this Python needs to run. Not its whole install folder: for one kept
    in ~/.local that would open everything else kept there."""
    paths = sysconfig.get_paths()
    wanted = [sys.executable, getattr(sys, "_base_executable", None), os.path.join(sys.prefix, "pyvenv.cfg"),
              *(paths.get(k) for k in ("stdlib", "platstdlib", "purelib", "platlib")),
              *glob.glob(os.path.join(glob.escape(sys.base_prefix), "lib", "*.so*"))]
    return [p for p in wanted if p and os.path.exists(p)]


def _isolation(tmpdir, allow_read=()):
    """(command prefix, description). The prefix is None where bubblewrap cannot
    run. Inside it a PoC sees the system's programs, this Python, its own folder
    and `allow_read`: no other files, no network and no other processes."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return None, "none: bubblewrap (bwrap) is not installed"
    box = [bwrap, "--unshare-user", "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts",
           "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr"]
    for top in ("/bin", "/sbin", "/lib", "/lib64"):
        if os.path.islink(top):
            box += ["--symlink", os.readlink(top), top]
        elif os.path.isdir(top):
            box += ["--ro-bind", top, top]
    for name in ("ld.so.cache", "ld.so.conf", "ld.so.conf.d", "alternatives", "localtime", "passwd", "group",
                 "nsswitch.conf", "hosts"):
        box += ["--ro-bind-try", f"/etc/{name}", f"/etc/{name}"]
    shown, links = ["/usr", "/bin", "/sbin", "/lib", "/lib64"], {}
    # Each path is opened where it really is, and the links that lead to it are
    # recreated, so it can still be reached by the name it was given.
    for path in sorted({os.path.abspath(p) for p in [*_python_files(), *allow_read]}, key=lambda p: (len(os.path.realpath(p)), p)):
        links.update(_links_on(path))
        real = os.path.realpath(path)
        if not _under(real, shown):
            box += ["--ro-bind", real, real]
            shown.append(real)
    for link, target in links.items():
        if not _under(link, shown):
            box += ["--symlink", target, link]
    # last, so nothing above can cover it
    box += ["--bind", tmpdir, tmpdir, "--chdir", tmpdir, "--"]
    try:
        # With the real arguments: a sandbox that cannot start must not look
        # like a PoC that failed.
        trial = subprocess.run([*box, sys.executable, "-S", "-c", ""], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"none: bubblewrap did not start ({e.__class__.__name__})"
    if trial.returncode:
        return None, "none: bubblewrap did not start (" + (trial.stderr.strip().splitlines() or ["no message"])[-1][:200] + ")"
    return box, "bubblewrap: no network, and only system programs, Python and its own folder are visible"


# Runs inside the sandbox as `sitecustomize`, so it loads in the PoC's Python and
# in every Python the PoC starts, and leaves a note when the target runs. A
# Python target is traced. Any other file can only be seen being launched.
_WATCH = """
def _launches(args, target, cwd, built, depth=0):
    # True when this command starts the target. Printing, searching, checking or
    # compiling it is not starting it. built collects what a compiler made from
    # it, because starting that does count.
    import os, re, shlex
    base = os.path.basename
    def real(path):
        return os.path.realpath(os.path.join(cwd, path))
    if isinstance(args, (str, bytes)):
        lexer = shlex.shlex(os.fsdecode(args).replace(chr(10), " ; "), posix=True, punctuation_chars=True)
        lexer.whitespace_split, lexer.commenters = True, ""
        commands, command, certain, redirect = [], [], True, False
        for token in lexer:
            if token.strip("();<>|&"):
                if not redirect:
                    command.append(token)
                redirect = False
                continue
            redirect = "<" in token or ">" in token
            if not redirect:
                if certain:
                    commands.append(command)
                command = []
                if token != "|":           # after && or || it may never start
                    certain = token not in ("&&", "||")
        if certain:
            commands.append(command)
        return any([_launches(c, target, cwd, built, depth) for c in commands if c])
    parts = [os.fsdecode(p) for p in args]
    while parts and (base(parts[0]) in ("env", "nohup", "nice", "timeout", "stdbuf", "setsid", "exec", "npx")
                     or "=" in parts[0].split("/")[0]):
        parts = parts[1:]
        while parts and (parts[0].startswith("-") or re.fullmatch("[0-9.]+[smhd]?", parts[0])):
            parts = parts[1:]
    if not parts:
        return False
    program, rest, stem = base(parts[0]), parts[1:], os.path.splitext(base(target))[0]
    if "/" in parts[0] and real(parts[0]) in [target] + built:
        return os.path.isfile(real(parts[0]))
    if program in ("source", "."):
        return bool(rest) and real(rest[0]) == target
    if re.fullmatch("(gcc|cc|clang|g[+][+]|c[+][+]|clang[+][+])(-[0-9.]+)?|rustc|tsc|go", program) and (
            rest[:1] != ["run"] and any(real(p) == target for p in rest)):
        made = [rest[i + 1] for i, p in enumerate(rest[:-1]) if p == "-o"] or [
            {"rustc": stem, "go": stem, "tsc": stem + ".js"}.get(program, "a.out")]
        built.extend(real(p) for p in made)
        return False
    shell = re.fullmatch("(ba|da|z|k|a)?sh", program)
    if not shell and not re.fullmatch("(python|pypy)[0-9.]*|node|deno|bun|ruby|perl|php|lua[0-9.]*|Rscript|java|go|tsx|ts-node", program):
        return False
    if program in ("go", "deno", "bun"):
        if rest[:1] != ["run"]:
            return False
        rest = rest[1:]
    while rest and rest[0].startswith("-") and rest[0] != "-":
        flag = rest[0]
        letters = "" if flag.startswith(("--", "-M", "-I")) else flag[1:]
        if shell and "c" in letters:
            return depth < 3 and len(rest) > 1 and _launches(rest[1], target, cwd, built, depth + 1)
        if (shell and "n" in letters) or (program in ("perl", "ruby") and "c" in letters) or (
                program == "php" and flag == "-l") or (program == "node" and flag in ("-c", "--check")):
            return False                   # syntax check only
        if program.startswith(("python", "pypy")):
            if flag in ("-c", "-m"):
                return False
        elif not shell and flag in ("-e", "-E", "--eval", "-p", "-r"):
            return False
        rest = rest[2:] if flag in ("-o", "-cp", "-classpath", "-W", "-X") else rest[1:]
    if not rest:
        return False
    if program == "java" and rest[0] == stem:
        return target.endswith(".java")
    return real(rest[0]) in [target] + built

def _watch(target, traced, lines, in_function, cited, marker, folder):
    import os, subprocess, sys, threading  # local, so the PoC cannot rebind them
    opened, write, close, realpath = os.open, os.write, os.close, os.path.realpath
    wanted, seen = None if lines is None else frozenset(lines), set()
    def note(kind):
        if kind not in seen:
            seen.add(kind)
            fd = opened(marker, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            write(fd, (kind + chr(10)).encode())
            close(fd)
    started = subprocess.Popen.__init__
    if traced:
        # Notes "executed" when the cited function runs, "reached" when the cited
        # line does, "raised" when an exception leaves that function, and "broke"
        # when that exception was not one the target raises on purpose.
        from opcode import opname
        known, relevant, failing = {}, {}, {}
        def is_target(name):
            if name not in known:
                try:
                    known[name] = not name.startswith("<") and realpath(name) == target
                except Exception:          # the PoC may be faking file access
                    return False
            return known[name]
        def matters(code):
            if code not in relevant:
                relevant[code] = wanted is None or (
                    (not in_function or bool(code.co_flags & 1)) and any(n in wanted for _, _, n in code.co_lines()))
            return relevant[code]
        def on_purpose(tb):                # a raise statement in the target, not a bare re-raise
            if tb is None:                 # await or yield from finishing normally
                return False
            while tb.tb_next is not None:
                tb = tb.tb_next
            code, at = tb.tb_frame.f_code, tb.tb_lasti
            return is_target(code.co_filename) and opname[code.co_code[at]] == "RAISE_VARARGS" and code.co_code[at + 1] > 0
        def trace(frame, event, arg):
            # An error in here would surface inside the target and look like its
            # fault. Swallow it, and leave notes that rule out REFUTED.
            try:
                return follow(frame, event, arg)
            except Exception:
                try:
                    note("raised")
                    note("broke")
                except Exception:
                    pass
                return trace
        def follow(frame, event, arg):
            if event == "call":
                if len(seen) == 4 or not is_target(frame.f_code.co_filename) or not matters(frame.f_code):
                    return None
                if wanted is None:
                    note("executed")
            elif event == "line":
                if wanted is None or frame.f_lineno in wanted:
                    note("executed")
                    if cited is None or frame.f_lineno in cited:
                        note("reached")
                if "reached" in seen:
                    frame.f_trace_lines = False    # only exceptions matter now
            elif event == "exception":
                # these two are how an iterator says it is finished
                ends = frame.f_code.co_name in ("__next__", "__anext__") and issubclass(
                    arg[0], (StopIteration, StopAsyncIteration))
                if not ends and not issubclass(arg[0], GeneratorExit):
                    failing[id(frame)] = on_purpose(arg[2])
            elif event == "return" and id(frame) in failing:
                deliberate = failing.pop(id(frame))
                # a normal exit ends on a return or yield instruction
                if arg is None and not opname[frame.f_code.co_code[frame.f_lasti]].startswith(("RETURN", "YIELD")):
                    note("raised")
                    if not deliberate:
                        note("broke")
            return trace
        def launch(self, args, *more, **options):
            env = options.get("env")
            if env is not None:            # keep this file loaded in a Python started with its own env
                options["env"] = dict(env, PYTHONPATH=os.pathsep.join(
                    p for p in (env.get("PYTHONPATH"), folder) if p))
            started(self, args, *more, **options)
        subprocess.Popen.__init__ = launch
        threading.settrace(trace)
        sys.settrace(trace)
        return
    built, system = [], os.system
    def look(args, cwd):
        try:
            if _launches(args, target, os.path.realpath(cwd or "."), built):
                note("subprocess")
        except Exception:
            pass                           # cannot tell: not counted
    def launch(self, args, *more, **options):
        started(self, args, *more, **options)  # raises when it cannot start
        look(args, options.get("cwd"))
    def shell_out(command):
        status = system(command)
        if status >> 8 not in (126, 127):
            look(command, None)
        return status
    subprocess.Popen.__init__, os.system = launch, shell_out
"""


def _is_python(path: str) -> bool:
    if path.endswith(".py"):
        return True
    try:
        with open(path, "rb") as fh:
            first = fh.readline(200)
    except OSError:
        return False
    return first.startswith(b"#!") and b"python" in first


def _exact_lines(target_path: str, line) -> list | None:
    """The lines of the one statement at `line` (for a compound statement, its
    header), or None when that line holds nothing that shows up as running."""
    try:
        tree, line = ast.parse(Path(target_path).read_bytes()), int(line)
    except (OSError, SyntaxError, ValueError, TypeError):
        return None
    holding = [n for n in ast.walk(tree) if isinstance(n, ast.stmt) and n.lineno <= line <= n.end_lineno]
    if not holding:
        return None
    s = min(holding, key=lambda n: n.end_lineno - n.lineno)
    silent = isinstance(s, (ast.Global, ast.Nonlocal)) or (
        isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
    if silent or isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return None
    inner = [n.lineno for n in ast.walk(s) if isinstance(n, ast.stmt) and n is not s]
    end = max(s.lineno, min(inner) - 1) if inner else s.end_lineno
    return list(range(s.lineno, end + 1)) if line <= end else None


def _cited_lines(target_path: str, line) -> tuple:
    """(lines whose execution shows the cited code ran, whether they must run
    inside a function). (None, False) means any execution of the file counts."""
    try:
        tree = ast.parse(Path(target_path).read_bytes())
    except (OSError, SyntaxError, ValueError):
        return None, False
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]

    def body(f):
        return range(f.body[0].lineno, f.end_lineno + 1)

    def span(n):
        return n.end_lineno - n.lineno

    if isinstance(line, str) and line.strip().isdigit():
        line = int(line)
    if isinstance(line, int):
        holding = [f for f in functions if f.lineno <= line <= f.end_lineno]
        if holding:
            return sorted(body(min(holding, key=span))), True
        statements = [n for n in ast.walk(tree)
                      if isinstance(n, ast.stmt) and not isinstance(n, ast.ClassDef)
                      and n.lineno <= line <= n.end_lineno]
        if statements:
            s = min(statements, key=span)
            return list(range(s.lineno, s.end_lineno + 1)), False
    lines = sorted({n for f in functions for n in body(f)})
    return (lines, True) if lines else (None, False)


def run_poc(poc_path: str, target_path: str | None, expect_fail: bool = False,
            expect_output: str | None = None, timeout: int = 30,
            line: int | None = None, control_path: str | None = None, *,
            allow_read=(), require_isolation: bool = False) -> dict:
    """Run the PoC in the sandbox and return the evidence dict. With a control
    (a fixed or base copy of the target) a VERIFIED signal must not appear on it."""
    how = dict(allow_read=allow_read, require_isolation=require_isolation)
    evidence = _run_once(poc_path, target_path, expect_fail, expect_output, timeout, line, **how)
    clean = evidence.pop("clean", False)
    if control_path and target_path and evidence["verdict"] == VERIFIED:
        # Lines move between versions, so the control only has to run some
        # function, or just be loaded when the finding is in module-level code.
        any_code = not _cited_lines(target_path, line)[1]
        with tempfile.TemporaryDirectory(prefix="hermaguard-control-") as d:
            copy = shutil.copy(control_path, os.path.join(d, os.path.basename(target_path)))
            control = _run_once(poc_path, copy, expect_fail, expect_output, timeout, None, any_code, **how)
        clean = control.pop("clean", False)
        evidence["control_verdict"] = REFUTED if clean else control["verdict"]
        if not clean:
            evidence["verdict"] = UNVERIFIED
            evidence["signal"] = ("the control copy did not run cleanly without the signal "
                                  f"(it gave {control['verdict']}) — nothing proven")
    return evidence


def _run_once(poc_path, target_path, expect_fail, expect_output, timeout, line, any_code=False, *,
              allow_read=(), require_isolation=False) -> dict:
    tmpdir = os.path.realpath(tempfile.mkdtemp(prefix="hermaguard-verify-"))
    nproc_limit = _nproc_limit()
    try:
        box, isolation = _isolation(tmpdir, allow_read)
        shielded = {"isolated": box is not None, "isolation": isolation,
                    "allow_read": [os.path.realpath(p) for p in allow_read]}
        if box is None and require_isolation:
            return {"verdict": UNVERIFIED, "reason": f"PoC not run: isolation was required ({isolation})",
                    "signal": "the PoC was not run", "target_exercised": "no" if target_path else None,
                    "exit_code": None, "stdout": "", "stderr": "", "duration_ms": 0, "timed_out": False,
                    "sandbox": shielded}
        # Stage the PoC and the target into the sandbox cwd. The PoC imports
        # the target by its basename — self-contained, no repo access needed.
        staged_poc = os.path.join(tmpdir, "poc.py")
        shutil.copy(poc_path, staged_poc)
        env, marker = {"PATH": SANDBOX_PATH}, os.path.join(tmpdir, ".hg-target-ran")
        # node, ASan and the like reserve far more address space than they use,
        # so a cap would kill them before the target runs.
        python = bool(target_path) and _is_python(target_path)
        cap_memory = not target_path or python
        if target_path:
            staged = shutil.copy(target_path, os.path.join(tmpdir, os.path.basename(target_path)))
            lines, in_function = (None, False) if any_code or not python else _cited_lines(staged, line)
            cited = _exact_lines(staged, line) if python else None
            folder = os.path.join(tmpdir, ".hg-watch")
            os.mkdir(folder)
            Path(folder, "sitecustomize.py").write_text(
                f"{_WATCH}\n_watch({os.path.realpath(staged)!r}, {python!r}, {lines!r}, {in_function!r}, {cited!r}, "
                f"{marker!r}, {folder!r})\n",
                encoding="utf-8")
            env["PYTHONPATH"] = folder

        start = time.monotonic()
        try:
            # The environment is built here, not inherited, and -s keeps out user
            # site-packages. Pass the sandbox dir explicitly so `import app`
            # resolves to the STAGED copy, never the repo original.
            cmd = [*(box or []), sys.executable, "-s", "-c",
                   f"import sys; sys.path.insert(0, {tmpdir!r}); exec(open({staged_poc!r}).read())"]
            kwargs = dict(cwd=tmpdir, env=env, capture_output=True, text=True, errors="replace", timeout=timeout)
            if _POSIX:
                # preexec_fn/start_new_session are POSIX-only; on Windows the
                # wall-clock timeout remains the isolation backstop.
                kwargs["preexec_fn"] = lambda: _sandbox_limits(nproc_limit, cap_memory)
                kwargs["start_new_session"] = True
            proc = subprocess.run(cmd, **kwargs)
            duration_ms = int((time.monotonic() - start) * 1000)
            exit_code = proc.returncode
            # judged in full below; only the stored copy is cut
            combined = f"{proc.stdout}\n{proc.stderr}"
            stdout = _truncate(proc.stdout)
            stderr = _truncate(proc.stderr)
            timed_out = False
        except subprocess.TimeoutExpired as e:
            duration_ms = int((time.monotonic() - start) * 1000)
            exit_code, combined = None, ""
            stdout = _truncate((e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or ""))
            stderr = _truncate((e.stderr or b"").decode() if isinstance(e.stderr, bytes) else (e.stderr or ""))
            timed_out = True

        exercised, notes = None, []
        if target_path:
            try:
                notes = Path(marker).read_text().split()
            except OSError:
                notes = []
            exercised = next((n for n in ("executed", "subprocess") if n in notes), "no")

        evidence = {
            "target_exercised": exercised,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "duration_ms": duration_ms,
            "timed_out": timed_out,
            "sandbox": {
                **shielded,
                "env": "PATH only, plus this tool's PYTHONPATH when a target is given",
                "cwd": "throwaway tmpdir",
                "rlimits_applied": _HAS_RESOURCE and _POSIX,
                "rlimits": {"cpu_s": LIMIT_CPU_SECONDS,
                            "as_mb": LIMIT_AS_BYTES // (1024 * 1024) if cap_memory else None,
                            "fsize_mb": LIMIT_FSIZE_BYTES // (1024 * 1024),
                            # the cap actually set (None = not applied), and how it was derived
                            "nproc": nproc_limit, "nproc_headroom": LIMIT_NPROC_HEADROOM},
                "isolated_python": True,  # no user site-packages, no inherited environment
            },
        }

        if timed_out:
            evidence["verdict"] = UNVERIFIED
            evidence["reason"] = f"PoC exceeded {timeout}s wall-clock limit and was killed"
            return evidence

        # ---- Deterministic verdict from execution evidence ----
        failed = exit_code != 0
        matched = bool(expect_output) and re.search(expect_output, combined) is not None
        signal_observed = []
        if expect_fail and failed:
            signal_observed.append(f"non-zero exit ({exit_code})")
        if matched:
            signal_observed.append(f"output matched /{expect_output}/")

        if expect_fail or expect_output:
            # Every expectation given must be met. With both, a crash alone is
            # not proof: any unrelated failure also exits non-zero.
            if (failed or not expect_fail) and (matched or not expect_output):
                evidence["verdict"] = VERIFIED
                evidence["signal"] = "; ".join(signal_observed)
            elif expect_output and not matched and failed:
                # Died without showing the expected output. That is a PoC that
                # did not get to make its point, not evidence the finding is false.
                evidence["verdict"] = UNVERIFIED
                evidence["signal"] = (f"PoC exited {exit_code} before producing the expected output — "
                                      "it may have failed for another reason; nothing proven")
            elif matched:
                evidence["verdict"] = UNVERIFIED
                evidence["signal"] = ("expected output seen, but the PoC exited cleanly and was expected to fail — "
                                      "nothing proven")
            elif "Traceback (most recent call last)" in combined:
                # e.g. a thread died and the main program still exited cleanly
                evidence["verdict"] = UNVERIFIED
                evidence["signal"] = ("the PoC exited cleanly but printed a traceback — read it: name the error "
                                      "with --expect-output, or make the PoC fail on it")
            else:
                evidence["verdict"] = REFUTED
                evidence["signal"] = "expected signal NOT observed — likely false positive"
        else:
            # No expectation given: any non-zero exit still counts as a
            # demonstrated failure; a clean run proves nothing, so UNVERIFIED.
            if exit_code != 0:
                evidence["verdict"] = VERIFIED
                evidence["signal"] = f"non-zero exit ({exit_code})"
            else:
                evidence["verdict"] = UNVERIFIED
                evidence["signal"] = "clean run with no expectation specified — nothing proven"
        if exercised == "no" and evidence["verdict"] != UNVERIFIED:
            evidence["signal"] = ("the target code was not seen to run, so nothing about it is proven — import and "
                                  "call it, or start the file in a command of its own")
            evidence["verdict"] = UNVERIFIED
        elif exercised == "subprocess" and not (evidence["verdict"] == VERIFIED and matched):
            # Only a launch was seen: a program can also fail, or end quietly,
            # before it reaches the cited code.
            if evidence["verdict"] != UNVERIFIED:
                evidence["signal"] = ("the file was started, but nothing shows the cited code ran — name what the "
                                      "fault prints with --expect-output")
            evidence["verdict"] = UNVERIFIED
        elif exercised == "executed" and evidence["verdict"] == REFUTED and (
                "raised" in notes or "reached" not in notes):
            evidence["verdict"] = UNVERIFIED
            evidence["signal"] = ("expected signal not observed, but an error left the cited code — check whether the "
                                  "PoC hid it" if "raised" in notes else
                                  "the cited line itself never ran, so this says nothing about it")
        # A fixed copy may reject bad input with a raise of its own (a common
        # fix), but an accidental error means it broke in another way.
        evidence["clean"] = (not failed and not matched and exercised != "no" and "broke" not in notes
                             and "Traceback (most recent call last)" not in combined)
        return evidence
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Records: bind a verdict to the finding, revision, target and result
# ---------------------------------------------------------------------------

_REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)\b(\s*[=:]\s*)(\S+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer [REDACTED]"),
]


def redact(text):
    """Strip obvious secrets from captured output before it is stored."""
    if not isinstance(text, str):
        return text
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return text


def _norm_path(path):
    text = str(path or "").strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return posixpath.normpath(text) if text else ""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path) -> str:
    with open(path, "rb") as fh:
        return sha256_bytes(fh.read())


def record_digest(record: dict) -> str:
    """Hash of the record's canonical JSON, excluding the hash field itself."""
    body = {k: v for k, v in record.items() if k != "record_sha256"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256_bytes(canon.encode("utf-8"))


def build_record(finding: dict, evidence: dict, *, poc_path, target_path=None, revision=None,
                 symbol=None, expect_fail=False, expect_output=None, control_path=None) -> dict:
    """Assemble the bindable record for one PoC run (redacted, then hashed)."""
    evidence = dict(evidence)
    for key in ("stdout", "stderr"):
        evidence[key] = redact(evidence.get(key, ""))
    binding = {
        "finding_id": finding.get("id"),
        "classes": sorted(finding.get("classes") or []),
        "revision": revision,
        "target": {
            "path": _norm_path(target_path) if target_path else None,
            "sha256": sha256_file(target_path) if target_path and os.path.isfile(target_path) else None,
            "symbol": symbol,
        },
        "poc_path": os.path.basename(poc_path) if poc_path else None,
        "poc_sha256": sha256_file(poc_path) if poc_path and os.path.isfile(poc_path) else None,
        "expected": {"expect_fail": bool(expect_fail), "expect_output": expect_output},
        "control_sha256": sha256_file(control_path) if control_path and os.path.isfile(control_path) else None,
    }
    record = {
        "tool": "hermaguard-verify",
        "version": VERSION,
        "record_version": RECORD_VERSION,
        "finding": finding,
        "binding": binding,
        "verification": evidence,
    }
    record["record_sha256"] = record_digest(record)
    return record


def _resolve_inside(base, rel):
    if base is None or not isinstance(rel, str) or not rel or Path(rel).is_absolute():
        return None
    base = Path(base).resolve()
    target = (base / rel).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        return None
    return target


# Admission statuses (why a verified claim was NOT admitted)
ABSENT, STALE, MISMATCHED, ALTERED = "absent", "stale", "mismatched", "altered"
REFUTED_S, CONTRADICTORY, UNVERIFIED_S, INVALID = "refuted", "contradictory", "unverified", "invalid"


def admit_finding(finding: dict, report: dict, *, evidence_dir=None, repo_root=None,
                  rerun: bool = False, **how) -> tuple:
    """Decide whether this finding's VERIFIED claim is backed by a verifier record.

    Returns (admitted: bool, status: str, detail: str). `status` is "admitted"
    or one of absent / invalid / altered / mismatched / stale / refuted /
    contradictory / unverified.
    """
    ref = finding.get("verification") or {}
    rel, claimed_hash = ref.get("record"), ref.get("record_sha256")
    if not rel or not claimed_hash:
        return False, ABSENT, "no verifier record reference (a bare label is not evidence)"
    path = _resolve_inside(evidence_dir, rel)
    if path is None or not path.is_file():
        return False, ABSENT, f"record {rel!r} not found inside the evidence directory"
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, INVALID, "record is not valid JSON"
    if not isinstance(record, dict) or record.get("record_version") != RECORD_VERSION \
            or not isinstance(record.get("binding"), dict) or not isinstance(record.get("verification"), dict):
        return False, INVALID, "record is not a version-2 hermaguard-verify record"

    actual = record_digest(record)
    if actual != record.get("record_sha256") or actual != claimed_hash:
        return False, ALTERED, "record content does not match its recorded hash (edited, or a different record)"

    binding = record["binding"]
    verification = record["verification"]
    if binding.get("finding_id") != finding.get("id"):
        return False, MISMATCHED, f"record is for finding {binding.get('finding_id')!r}, not {finding.get('id')!r}"
    forced_hit = set(finding.get("classes") or []) & set(binding.get("classes") or [])
    if not forced_hit:
        return False, MISMATCHED, "record's classes do not include any class the finding claims"
    target = binding.get("target") or {}
    if _norm_path(finding.get("file")) != _norm_path(target.get("path")) or not target.get("path"):
        return False, MISMATCHED, (f"record targets {target.get('path')!r}, "
                                    f"finding is in {finding.get('file')!r}")
    if finding.get("symbol") and target.get("symbol") and finding["symbol"] != target["symbol"]:
        return False, MISMATCHED, "record targets a different symbol"
    if not binding.get("revision"):
        return False, STALE, "record names no revision"
    if binding["revision"] != report.get("revision"):
        return False, STALE, (f"record is for revision {binding['revision']!r}, "
                              f"the report reviews {report.get('revision')!r}")
    if repo_root is not None and target.get("sha256"):
        current = _resolve_inside(repo_root, target["path"])
        if current is None or not current.is_file() or sha256_file(current) != target["sha256"]:
            return False, STALE, "target file content has changed since the record was made"

    verdict = verification.get("verdict")
    if verdict == REFUTED:
        return False, REFUTED_S, "the verifier REFUTED this finding; it cannot be presented as confirmed"
    if verdict != VERIFIED:
        return False, UNVERIFIED_S, f"record verdict is {verdict!r}"
    if verification.get("target_exercised") not in ("executed", "subprocess"):
        return False, UNVERIFIED_S, "record does not show the target code ran (re-run the PoC with this version)"
    if (ref.get("verdict") not in (None, VERIFIED)):
        return False, MISMATCHED, "the finding's own label disagrees with the record"
    expected = binding.get("expected") or {}
    exit_code = verification.get("exit_code")
    if expected.get("expect_fail") and exit_code in (0, None):
        return False, CONTRADICTORY, "VERIFIED, but the PoC was expected to fail and exited cleanly"
    if expected.get("expect_output") and "output matched" not in str(verification.get("signal") or ""):
        return False, CONTRADICTORY, "VERIFIED, but the expected output was never observed"
    if not str(verification.get("signal") or "").strip():
        return False, CONTRADICTORY, "VERIFIED with no observed signal"

    if rerun:
        poc = _resolve_inside(evidence_dir, binding.get("poc_path") or "")
        tgt = _resolve_inside(repo_root, target["path"]) if repo_root is not None else None
        if poc is None or not poc.is_file() or sha256_file(poc) != binding.get("poc_sha256"):
            return False, ABSENT, "rerun requested but the recorded PoC is missing or altered"
        if tgt is None or not tgt.is_file():
            return False, ABSENT, "rerun requested but the target file is not available under --repo-root"
        again = run_poc(str(poc), str(tgt), bool(expected.get("expect_fail")), expected.get("expect_output"),
                        line=(record.get("finding") or {}).get("line"), **how)
        if again.get("verdict") != VERIFIED:
            why = f" ({again['reason']})" if again.get("reason") else ""
            return False, CONTRADICTORY, f"re-running the PoC gave {again.get('verdict')}, not VERIFIED{why}"
    return True, "admitted", "verifier record matches the finding, revision, target and result"


def check_report_policy(report: dict, forced_classes: list | None = None, *, evidence_dir=None,
                        repo_root=None, rerun: bool = False, require_evidence: bool = False, **how) -> dict:
    """Enforce forced verification for hard classes. Returns the policy result.

    v2 reports (report_version 2): a hard-class finding is admitted as VERIFIED
    only through `admit_finding`. Every other hard-class finding keeps its place
    in the report as UNVERIFIED (or REFUTED) and the gate fails.

    Legacy reports (no report_version) keep the old label-only check, are marked
    `legacy` / `evidence_checked: False`, and are never certified: their VERIFIED
    labels were not compared with any record.
    """
    forced = set(forced_classes if forced_classes is not None else FORCED_VERIFICATION_CLASSES)
    version = report.get("report_version")
    legacy = version is None
    errors = []
    if not legacy and version != REPORT_VERSION:
        errors.append(f"unsupported report_version {version!r}")
    if legacy and require_evidence:
        errors.append("legacy report: VERIFIED labels are not checked against records, and this gate requires it")
    violations, findings_out = [], []
    checked = 0
    reported = report.get("findings", [])
    if not isinstance(reported, list):
        errors.append("`findings` must be a list")
        reported = []
    for i, f in enumerate(reported):
        if not isinstance(f, dict):
            if not legacy:
                errors.append(f"findings[{i}] is not an object")
            continue
        named = f.get("classes")
        named = named if isinstance(named, list) else []
        classes = {c for c in named if isinstance(c, str)}
        # The gate picks findings by class, so one without a class it can
        # recognise would otherwise skip the check in silence.
        if not legacy and not (named and all(isinstance(c, str) and _CLASS_ID.fullmatch(c) for c in named)):
            violations.append({
                "finding_id": f.get("id", "?"), "classes": sorted(classes),
                "verification_verdict": (f.get("verification") or {}).get("verdict", "MISSING"),
                "required": "a class id", "status": "unclassified",
                "detail": "`classes` must list class ids such as CWE-89 or HG-ASYNC",
                "effective_verdict": UNVERIFIED,
            })
            continue
        if not classes & forced:
            continue
        checked += 1
        v = (f.get("verification") or {})
        if legacy:
            admitted, status, detail = v.get("verdict") == VERIFIED, ("legacy" if v.get("verdict") == VERIFIED else ABSENT), \
                ("label only - not checked against a record" if v.get("verdict") == VERIFIED else "no VERIFIED label")
        else:
            admitted, status, detail = admit_finding(f, report, evidence_dir=evidence_dir,
                                                     repo_root=repo_root, rerun=rerun, **how)
        effective = VERIFIED if admitted else (REFUTED if status == REFUTED_S else UNVERIFIED)
        findings_out.append({"finding_id": f.get("id", "?"), "admitted": admitted, "status": status,
                             "detail": detail, "effective_verdict": effective})
        if not admitted:
            violations.append({
                "finding_id": f.get("id", "?"),
                "classes": sorted(classes & forced),
                "verification_verdict": v.get("verdict", "MISSING"),
                "required": VERIFIED,
                "status": status,
                "detail": detail,
                "effective_verdict": effective,
            })
    return {
        "ok": not violations and not errors,
        "issuable": not errors,
        "legacy": legacy,
        "evidence_checked": not legacy,
        "errors": errors,
        "hard_class_findings": checked,
        "violations": violations,
        "findings": findings_out,
        "policy": (
            "Findings in hard classes "
            f"({', '.join(sorted(forced))}) count as VERIFIED only when they reference a "
            "hermaguard-verify record that matches the finding, revision, target and result. "
            "Otherwise they stay in the report as UNVERIFIED and the gate fails."
        ),
    }


def main():
    p = argparse.ArgumentParser(description="Hermaguard PoC verification runner")
    p.add_argument("--poc", help="Path to the PoC script (Python)")
    p.add_argument("--target", help="Path to the target source file the PoC exercises")
    p.add_argument("--finding", help="Finding JSON (echoed into the output for traceability)")
    p.add_argument("--expect-fail", action="store_true",
                   help="PoC is expected to exit non-zero. Alone, ANY non-zero exit counts, "
                        "including an unrelated crash; add --expect-output to require the fault's own text")
    p.add_argument("--expect-output", help="Regex the PoC output must match (e.g. 'TypeError'). "
                                           "With --expect-fail, both must happen")
    p.add_argument("--control", help="Fixed or base copy of the target; the signal must not appear on it")
    p.add_argument("--require-isolation", action="store_true",
                   help="Do not run a PoC unless bubblewrap can hide your files and the network from it")
    p.add_argument("--allow-read", action="append", default=[], metavar="DIR",
                   help="Folder an isolated PoC may read (repeatable)")
    p.add_argument("--timeout", type=int, default=30, help="Wall-clock kill limit (s)")
    p.add_argument("--json", dest="json_out", help="Write the evidence JSON to this path")
    p.add_argument("--check-report", help="Report JSON to enforce forced-verification policy on")
    p.add_argument("--revision", help="Commit or content digest the finding was reviewed at (recorded in the record)")
    p.add_argument("--symbol", help="Optional symbol the PoC targets (recorded in the record)")
    p.add_argument("--evidence-dir", help="Directory holding the verifier records (default: the report's directory)")
    p.add_argument("--repo-root", help="Repository root, to check the target's content digest and for --rerun")
    p.add_argument("--rerun", action="store_true",
                   help="Re-execute recorded PoCs and require the same verdict (runs code; see --help header)")
    p.add_argument("--require-evidence", action="store_true", help="Fail legacy (version-less) reports")
    args = p.parse_args()
    for folder in args.allow_read:
        if not os.path.isdir(folder):
            p.error(f"--allow-read needs an existing folder, got {folder!r}")
    how = dict(allow_read=args.allow_read, require_isolation=args.require_isolation)

    if args.check_report:
        report = json.loads(Path(args.check_report).read_text())
        evidence_dir = args.evidence_dir or str(Path(args.check_report).resolve().parent)
        result = check_report_policy(report, evidence_dir=evidence_dir, repo_root=args.repo_root,
                                     rerun=args.rerun, require_evidence=args.require_evidence, **how)
        print(f"policy {'PASS' if result['ok'] else 'FAIL'}: "
              f"{result['hard_class_findings']} hard-class findings checked, "
              f"{len(result['violations'])} violations")
        if result["legacy"]:
            print("LEGACY report: VERIFIED labels were NOT checked against verifier records")
        for e in result["errors"]:
            print(f"  error: {e}")
        for v in result["violations"]:
            print(f"  violation: {v['finding_id']} ({', '.join(v['classes']) or 'no class'}) is "
                  f"{v['effective_verdict']} [{v['status']}]: {v['detail']}")
        return 0 if result["ok"] else 1

    if not args.poc:
        p.error("--poc or --check-report required")

    finding = json.loads(args.finding) if args.finding else {}
    evidence = run_poc(args.poc, args.target, args.expect_fail, args.expect_output, args.timeout,
                       line=finding.get("line"), control_path=args.control, **how)
    out = build_record(finding, evidence, poc_path=args.poc, target_path=args.target,
                       revision=args.revision, symbol=args.symbol, expect_fail=args.expect_fail,
                       expect_output=args.expect_output, control_path=args.control)
    evidence = out["verification"]
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(out, indent=2))

    v = evidence["verdict"]
    print(f"verdict: {v}")
    print(f"  signal: {evidence.get('signal', '')}")
    if not evidence["sandbox"]["isolated"]:
        print(f"  NOT ISOLATED: {evidence['sandbox']['isolation']}. "
              + (evidence.get("reason") or "The PoC could read your files and use the network."))
    print(f"  exit={evidence['exit_code']}  duration={evidence['duration_ms']}ms  timed_out={evidence['timed_out']}")
    if evidence.get("stdout"):
        print(f"  stdout: {evidence['stdout'][:200]}")
    if evidence.get("stderr"):
        print(f"  stderr: {evidence['stderr'][:200]}")
    if args.json_out:
        print(f"  evidence: {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
