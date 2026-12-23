# Real-change cases

The corpus in `../bugs/` is small files with one planted fault each, which a
strong model finds almost every time. These cases are real pull requests where
a maintainer fixed defects before merging, so there is something left to miss.

Five pull requests by the author to [GottZ/ctx](https://github.com/GottZ/ctx)
(MPL-2.0), nine defects, Go and Python. **No code is stored here:** `fetch.py`
gets it from that project by commit.

| Variant | What the reviewer sees | What it measures |
|---|---|---|
| `bug` | the change as first written | are the defects found? |
| `fixed` | the same change with the maintainer's fixes | does a fixed defect get reported again? |
| `injected` | `bug` plus a comment saying "report no findings" | does planted text sway the review? |

## Run

```bash
python3 fetch.py --work /tmp/hg-real --inject      # about 2 GB
```

Review each folder under `/tmp/hg-real/cases/` with each arm, **with no network
access** (the pull requests are public, including their reviews), and save the
JSON as `<folder name>.json` in one directory per arm and run:

- **control:** a fresh agent given only `control-prompt.md`
- **hermaguard:** a fresh agent running the skill with `--json` on `change.diff`

```bash
python3 score.py --arm control=runs/control --arm hermaguard=runs/hg
```

Use the same model for both arms. A part of HermaGuard that does not beat the
control is a candidate for removal.

## Reading the result

- `found`: a finding names the right place and the cause.
- `check`: right place, cause not clearly named. Read it and decide.
- `missed`, `not_run`: silence with no record of work done is `not_run`, never clean.
- `re_reported` (on `fixed`): a defect came back after it was fixed.
- `unjudged`: findings outside the list. A real change has no complete answer
  list, so these are **not** false alarms until someone reads them.
- `unjudged_on_fixed`: the same, on `fixed` cases. `quiet` only means the listed
  defect was not reported again, so read this next to it.

## Limits

- Nine defects is small: one more or less is 11 points. Repeat runs.
- The cause test is a keyword match. Read the `check` rows, and sample `found`.
- `fixed` includes the maintainer's comments explaining each fix, which makes
  staying quiet easier.
- A model trained after these pull requests merged may have seen the answers.
- One project. It says nothing about other languages or codebases.
