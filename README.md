# HermaGuard v2.0.0

Adversarial bug-hunting code review for AI agents. Deterministic pre-scan + 3 parallel subagents attack your code changes from different angles, then a consolidator merges and triages the findings. Read-only — finds problems, doesn't touch your code.

```
                   ┌──────────────────────────────┐
                   │   Phase 0: Deterministic      │
                   │   Pre-Scan (semgrep, bandit,  │
                   │   eslint, gosec, ruff)        │
                   └──────────┬───────────────────┘
                              │ prescan context
                   ┌──────────▼───────────────────┐
                   │   HermaGuard                  │
                   │   (Orchestrator)              │
                   └──────────┬───────────────────┘
                              │
         ┌────────────────────┼────────────────────┐
         ▼                    ▼                    ▼
  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
  │ Edge Case    │    │ Adversarial  │    │ Blast Radius │
  │ Hunter       │    │ Reviewer     │    │ + Integration│
  │ (diff only)  │    │ (full files) │    │ (call graph) │
  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘
         │                   │                   │
         └───────────────────┼───────────────────┘
                             ▼
                     ┌──────────────┐
                     │ Consolidator │
                     │ Merge +      │
                     │ Triage +     │
                     │ Report (MD + │
                     │ JSON)        │
                     └──────────────┘
```

## What's new in v2.1.0

v2.1 adds the **accountability layer** — the review can no longer claim things without proving them:

- **Coverage checklist:** every report accounts for all 32 bug classes (MITRE 2024 CWE Top 25 + races, async gaps, partial writes). Each class gets exactly one status — finding, clean, or N/A-with-reason. Gaps fail the check.
- **Verified findings:** agents write a proof-of-concept; `hermaguard-verify` runs it in a hardened sandbox (empty env, rlimits, kill-on-timeout) and verdicts VERIFIED / REFUTED / UNVERIFIED from execution output — never model self-report. The code under test must actually run for a verdict to count. Hard classes (races, async, partial writes) cannot ship without VERIFIED evidence. On Linux with bubblewrap the PoC cannot see your files or the network; elsewhere it can, and the record says so (`--require-isolation` refuses to run it).
- **Regression gate:** benchmark corpus grown 5 → 25 bugs covering every claimed class. Scoring is deterministic class-matching — no keyword fuzz, no gamed scores.
- **L0–L6 harm grader:** deterministic action-graded severity per finding (taxonomy from arXiv:2607.07474).
- **Closed learning loop:** dismiss the same false positive in three runs for one file → compiled suppression rule for that file → prescan applies it until the flagged code changes. Suppression is always visible in stats.
- **Research pre-passes:** locate (SHERLOC-style fault localization, arXiv:2606.24820), role-patterns (agent-specific SAST rules, CLAWAUDIT lesson), sanitize (CodeSentinel-style prompt-injection defense, arXiv:2606.19235).
- **Trajectory audit:** `hermaguard-trajectory` scans a skill-creation trajectory for approval-gate bypasses, outputs produced without a required verification step, and deprecated tool invocations. Configurable policy, structured findings with rule ID, severity, evidence and remediation. A clean trajectory produces zero findings.
- **CI on itself, pip packaging** with 10 console scripts, and 160 tests across 8 suites.

See [docs/architecture.html](docs/architecture.html) for the full pipeline diagram, and [CHANGELOG.md](CHANGELOG.md) for details.

## What's new in v2.0.0

- **Deterministic pre-scan layer:** Runs semgrep, bandit, eslint, gosec, and ruff on your diff BEFORE the LLM agents. Catches SQL injection, unsafe deserialisation, hardcoded secrets, and other patterns that language scanners find. Agents then investigate exploitability instead of guessing from scratch.
- **JSON output mode:** `--json` flag writes structured machine-readable findings alongside the markdown report. Enables CI integration, dashboards, and precision tracking.
- **Batch agent dispatch:** the 3 agents run in parallel via your harness's subagent mechanism (Hermes: one batched `delegate_task`; Claude Code: parallel subagent spawn; Codex/others: concurrent delegation). Fewer round-trips, less hallucination surface. Harness-agnostic by design.
- **Feedback MCP server:** Track which findings get fixed vs dismissed. Query agent precision (computed over triaged findings only) over time. Auto-generate suppression rules for repeatedly false-positive patterns.
- **Benchmark suite (score-only):** Seeded corpus of bugs with ground truth; scores any harness's `--json` output for precision/recall/F1/severity accuracy and writes an HTML report. It does NOT run HermaGuard itself (it's a skill, not a binary) — your harness produces the report, the benchmark scores it.
- **GitHub Action:** Runs the deterministic pre-scan and posts findings as PR comments; optionally blocks merge on CRITICAL. The LLM review is interactive and is not run inside CI (the action is honest about this).
- **Suppression rules:** Dismiss the same warning in the same file in three runs → it becomes a rule, for that file, that future runs skip.
- **AGENTS.md linter:** A regex keyword/structure heuristic inspired by (not derived from) the Instructions-as-Code criteria. A high score is necessary, not sufficient.

## What it does

- **Agent 1 (Edge Case Hunter):** Exhaustive path tracer. Walks every branching path and boundary condition in the diff — null/empty, off-by-one, type coercion, async gaps, race conditions. Reports only unhandled paths.
- **Agent 2 (Adversarial Reviewer):** Investigates exploitability of pre-scan findings and hunts additional vulnerabilities. 9 attack surfaces: auth, data integrity, race conditions, rollback safety, schema drift, error handling, observability, input validation, return value integrity.
- **Agent 3 (Blast Radius + Integration):** Traces every caller and callee. Maps config coupling, migration safety, API contract changes. Answers: "what else breaks if this ships?"
- **Consolidator:** Merges, de-duplicates, triages by risk tier (CRITICAL/HIGH/MEDIUM/LOW), writes structured markdown + JSON report.

## Project structure

```
hermaguard/
├── SKILL.md                          # The skill (Hermes/Claude/Codex/any harness)
├── README.md                         # This file
├── CHANGELOG.md                      # Release history
├── LICENSE                           # MIT
├── pyproject.toml                    # pip install . → 10 console scripts
├── docs/
│   └── architecture.html             # Pipeline architecture diagram
├── test_tools.py                     # Main tool tests (full suite: 160 across 8 files)
├── tools/
│   ├── hermaguard-prescan/           # Deterministic pre-scan CLI (+ suppression rules)
│   ├── hermaguard-coverage/          # Coverage checklist (32 bug classes)
│   ├── hermaguard-verify/            # PoC sandbox runner (VERIFIED/REFUTED/UNVERIFIED)
│   ├── hermaguard-proof/             # Do the new tests fail on the old code?
│   ├── hermaguard-sweep/            # Same rule, other places? (prototype)
│   ├── hermaguard-locate/            # SHERLOC-style fault localization
│   ├── hermaguard-role-patterns/     # Agent-specific SAST rules
│   ├── hermaguard-sanitize/          # Prompt-injection sanitizer
│   ├── hermaguard-grader/            # L0–L6 harm grader
│   ├── hermaguard-trajectory/        # Approval/verification bypass audit
│   ├── hermaguard-benchmark/         # Score-only benchmark (25-bug corpus)
│   ├── hermaguard-compile-rules/     # TRACE-style rule compiler
│   └── agentsmd-linter/              # Instruction file scorer
├── integrations/
│   └── github-action/                # GitHub Action (pre-scan in CI)
├── mcp/
│   └── hermaguard-feedback/          # Feedback MCP server
└── data/                             # Runtime data (gitignored)
```

## Quick start

**Install (recommended):**

```bash
pip install .
# → hermaguard-coverage, hermaguard-locate, hermaguard-role-patterns,
#   hermaguard-sanitize, hermaguard-verify, hermaguard-grader,
#   hermaguard-prescan, hermaguard-compile-rules, hermaguard-benchmark,
#   hermaguard-trajectory
```

**Or run from source:** drop `SKILL.md` into your agent's skills directory. On Hermes Agent:

```bash
cp SKILL.md ~/.hermes/skills/software-development/hermaguard/SKILL.md
```

Install the pre-scan tool for deterministic analysis:

```bash
chmod +x tools/hermaguard-prescan/hermaguard-prescan.py
sudo ln -sf $(pwd)/tools/hermaguard-prescan/hermaguard-prescan.py /usr/local/bin/hermaguard-prescan
```

Then trigger it:

```
/hermaguard
/hermaguard --json          # with structured JSON output
/hermaguard --quick         # single-pass (fastest)
/hermaguard --no-prescan    # skip deterministic layer
```

Supported flags: `--focus edge` (Edge Case Hunter only), `--file path/to/file.ts` (scope to one file), `--since HEAD~3` (scope to recent commits), `--json` (write JSON report), `--no-prescan` (skip static analysis).

Also works with Claude Code, Codex CLI, or any agent framework with subagent capabilities.

## Run tests

```bash
python3 -m unittest test_tools.py test_coverage.py test_loop.py \
  test_verify.py test_research.py test_mcp.py test_packaging.py \
  test_trajectory.py -v
# 160 tests across 8 suites. Every test imports the module and calls real
# functions — delete a tool and its tests error rather than pass.
```

## Benchmark

Score-only: your harness emits a `--json` report per case, this scores it against a seeded corpus's ground truth. It does not run the skill itself.

```bash
python3 tools/hermaguard-benchmark/benchmark.py \
  --bugs tools/hermaguard-benchmark/bugs --results tools/hermaguard-benchmark/results
```

The default scorer (version 3) requires the right class in the right file *and* place (exact repo-relative path plus a symbol or line region), so a correct class in a different `app.py` earns nothing. The corpus has 25 defect cases plus an `extended/` set of clean lookalikes, repaired twins and multi-file cases, so a reviewer that flags everything is penalised. Results report defects found / missed, clean code wrongly accused and incomplete runs separately; an empty or interrupted run is incomplete, never a clean result. Older scorers stay available with `--scorer-version`. Details: `tools/hermaguard-benchmark/README.md`.

## Integration with CI

The Action lives in a subdirectory, so reference it by path and pin it to a full commit SHA you have reviewed (there is no floating `v2` tag, and a SHA cannot be moved under you):

```yaml
# .github/workflows/hermaguard.yml
name: HermaGuard
on:
  pull_request:          # NOT pull_request_target - see the warning below
permissions:
  contents: read
  pull-requests: write   # only needed to post the summary comment
jobs:
  prescan:
    runs-on: ubuntu-latest
    steps:
      - uses: Sahil-SS9/hermaguard/integrations/github-action@<full-commit-sha>
        with:
          block_on: HIGH  # HIGH (default), CRITICAL or never
```

Replace `<full-commit-sha>` with the 40-character commit you reviewed.

**Do not run this on `pull_request_target`.** That trigger gives code from a fork access to your secrets and a write token. Plain `pull_request` runs fork code with a read-only token, which is what a scanner needs.

The check reports one of four states: `complete`, `partial`, `unavailable` or `out_of_scope`. "No issues found" appears only for `complete`. With `block_on: HIGH` (the default) or `CRITICAL`, a partial or unavailable scan fails the check, and a change with nothing the scanner covers passes but is labelled "not reviewed". The bundled scanners report `HIGH`/`MEDIUM`/`LOW` and none currently reports `CRITICAL`, which is why the default is `HIGH`: `block_on: CRITICAL` cannot fail on a scanner finding.

**Settings inside the change do not silence the check.** Suppression rules are read from the base branch, so a rules file added by a pull request has no effect until it is merged. A second pass ignores `# nosec`, `# noqa`, `nosemgrep` and `eslint-disable`: a hidden finding still counts if the pull request changed any line of it or added a comment that reaches it, and older ones are shown as a number. If the pull request edits ruff's settings, that pass ignores them too. Other scanner settings can still affect results, so the comment names any that changed. On `pull_request`, GitHub runs the workflow file as the pull request has it, so a change can still edit or remove the job itself: protect `.github/` with a ruleset or CODEOWNERS review.

CI runs the deterministic pre-scan only. The full adversarial review is interactive (`/hermaguard`); the Action never calls an LLM.

## Why it exists

Existing code review tools fall into two camps: security scanners (narrow to auth/crypto, miss logic bugs) and general review tools (mix bug hunting with style checks, diluting focus). HermaGuard is the first skill where ALL agents are purely adversarial — every subagent is trying to break the code, not validate it. With v2.0.0, it adds a deterministic floor (static analysis) underneath the LLM ceiling, closing the gap on both false positives and missed bugs.

Built by synthesising 8 implementations: Trail of Bits `differential-review`, BMAD `edge-case-hunter` and `adversarial-general`, BMAD `bmad-code-review`, dementev-dev `adversarial-review`, Anthropic `claude-code-security-review`, Anthropic Claude Code Review Plugin, and the adversarial prompt pattern from r/ClaudeAI.

v2.0.0 extensions based on findings from TRACE (runtime enforcement), HyperTool (composite calls), OrchRM (orchestration reward modeling), Agents-K1 (knowledge graphs), Agentic PR Rejection (failure mode analysis), Instructions-as-Code (instruction file effectiveness), and RAH (harness recursion measurement).

## Related

- **Benchmark and GitHub Action:** in-repo under `tools/hermaguard-benchmark/` and `integrations/github-action/` (not separate repos).
- **Author:** Sahil Saghir ([@Sahil-SS9](https://github.com/Sahil-SS9))
- **License:** MIT

## Contributors

- [dream-hermes-agent](https://github.com/dream-hermes-agent) — identified the prescan parser-dispatch defect and contributed the original Ruff JSON-array fix in [PR #2](https://github.com/Sahil-SS9/hermaguard/pull/2).

## Contributing

Open an issue or PR. Bug reports with reproduction steps appreciated. Feature ideas for additional agents (e.g., performance regression hunter, accessibility auditor) welcome. Run `python3 -m pytest test_tools.py -q` before submitting PRs.
