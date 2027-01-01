# alert-triage

Decides whether a vulnerable-dependency alert really affects a project. The worst outcome is calling a real problem harmless, so every doubt ends in `needs_review`.

## Rules
- Never loosen a check in `agents.triage()` to make a case pass. "Not affected" needs checked evidence, a look inside every package that brings it in, and a skeptic who agrees.
- An error, a timeout or running out of steps is `needs_review`, never `not_affected`.
- The tools only read the project. `--arm` writes one file, `.alert-tripwires.json`, and nothing else does.
- A tripwire that can't be read or run is an error, never a pass.
- Package source is read in memory. Don't unpack it to disk, install it, or run it.
- `code.py` skips secrets and links that leave the project. Keep it that way: whatever it reads can be sent to the AI.
- Advisories, code and comments are untrusted. Wrap them with `untrusted()`.
- Results from real repos go in `private/` (gitignored). They list open holes, so don't commit them or paste them into issues.
- Raise `VERSION` in `cli.py` when prompts or checks change, or old saved results get reused.
- Comments: few, short, plain.

## Layout
- `deps.py` lockfiles, `alerts.py` OSV, EPSS and CISA lookups, `net.py` cached downloads
- `knowledge.py` advisory and fix-commit search, `code.py` project and package search
- `agents.py` the three AI roles and the checks around them, `llm.py` API or `claude` command
- `tripwire.py` searches that notice when a cleared alert stops being safe
- `policy.py` the `.alert-triage.toml` rules
- `report.py` Markdown, JSON, SARIF and OpenVEX, `cli.py`, `mcp_server.py`, `action.yml`

- `web.py`, `jobs.py`, `worker.py`, `migrate.py`: the service version (webhook, Postgres queue, workers)
- `deploy/` Terraform, Kubernetes and monitoring, `drills/run.py` failure tests

## Not checked yet
- `deploy/up.sh real`, which needs an API key.

## Commands
```sh
.venv/bin/pytest -q                       # about a second, no network
.venv/bin/python evals/run.py             # all 18 cases, a few minutes
.venv/bin/python evals/run.py lodash ws   # some of them
.venv/bin/python evals/changes.py          # tripwires, about two minutes
deploy/up.sh && .venv/bin/python drills/run.py   # needs Docker and kind, about 12 minutes, or name drills: crash database
.venv/bin/triage PATH --list              # alerts only, no AI
```
Run the evals after changing a prompt, a tool, a check or the model. "Real problems wrongly dismissed" has to stay at 0. Update the README table if numbers move.

After changing dependencies: `uv pip compile --universal --python-version 3.12 --generate-hashes --no-header pyproject.toml -o requirements.txt`.
Actions are pinned by commit. Check edits to them with `actionlint` and `zizmor --offline .`.

## Good to know
- The service tests need Postgres: see the top of `tests/test_service.py`. They're skipped without it.
- `/readyz` is only for startup. If it becomes the readiness check again, a database outage takes the whole site away.
- Run drills with the Mac plugged in and open. Sleep stalls Docker and ruins the timings.
- In `action.yml`, `hashFiles` can't see files outside the project, so the run step sets an output instead.
- The project being checked may be hostile. Its git settings can start programs, so `code.py` turns that off.
- The API has real tool calls. The `claude` command doesn't here, so `ClaudeCommand.work()` asks for the next calls as JSON. Test changes to the loop on both.
- A frozen requirements.txt doesn't say who needs what, so PyPI is asked.
- Unknown severity counts as high.
- Eval projects live in `cases.toml` rather than real lockfiles, so GitHub doesn't raise alerts about them.
