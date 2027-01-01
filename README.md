# alert-triage

Tells you which vulnerable-dependency alerts really affect your code, and shows the lines that prove it.

One of my projects had 104 open alerts. The only way to know which ones matter is to read each advisory, find the function it's about, and trace whether anything reaches it. This does that reading.

## How it works

```mermaid
flowchart LR
  lock[Lockfiles] --> osv[Known vulnerabilities] --> order[Most urgent first]
  order --> analyst[Analyst agent]
  fix[(Advisory and<br/>fix commit)] -- search --> analyst
  analyst -- what must be true --> inv[Investigator agent]
  inv <-- search and read --> code[(Your code and<br/>package source)]
  inv --> check[Evidence check<br/>no AI]
  check -- says not affected --> skeptic[Skeptic agent]
  check -- says affected --> report[Report]
  skeptic -- agrees --> report
  skeptic -- finds a gap --> review[Needs review]
```

1. **Find.** Reads npm, pnpm, Poetry, uv and pinned requirements files, looks packages up in [OSV](https://osv.dev), and sorts by whether attackers are using the hole now (CISA), severity, and the odds they will soon (EPSS).
2. **Understand.** Advisories are often one sentence. The fix commit says which functions changed, but it can be thousands of lines, so the analyst gets the parts that match.
3. **Investigate.** An agent with read-only tools follows the code. If another package brings the vulnerable one in, it downloads that package's source and checks how it's used there.
4. **Doubt.** Calling a real hole harmless is the worst mistake, so "not a risk" is hard to earn. Code reopens every quoted line and reruns every search. Each package in the chain must have been opened. READMEs don't count as proof. Then a second agent tries to prove the first one wrong. If anything fails, you get "needs review".
5. **Keep watching.** "Not a risk" is only true until someone edits the code. Each cleared alert can leave a tripwire: a few searches that go off when its reason stops holding. Running them needs no AI.

## Set up

You need Python 3.12 and either a Claude API key or the `claude` command, signed in.

```sh
git clone https://github.com/sweksha-cloud/alert-triage && cd alert-triage
python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev,mcp]"
```

For the API, run `ant auth login` or set `ANTHROPIC_API_KEY` ([ant CLI](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart)). Skip this if you use the `claude` command.

## Run it

Run these from the alert-triage folder. Swap `~/code/my-app` for the project you want checked. It only reads that project, unless you add `--arm`.

**1. See the alerts.** This is free, since it doesn't use AI.

```sh
.venv/bin/triage ~/code/my-app --list
```

**2. Check the most urgent ones.** Start small, since each alert uses AI.

```sh
.venv/bin/triage ~/code/my-app --limit 5 --out results
```

**3. Read `results/report.md`.** Every alert is under one of three headings, with the lines of code behind it:

| Heading | What to do |
|---|---|
| Fix these | Update the package |
| Not a risk here | Nothing urgent. The proof is there if you want to check it |
| Look at these yourself | It couldn't be sure, so you decide |

| Other options | |
|---|---|
| `--only CVE-2021-23337` | Checks one alert |
| `--dev` | Includes packages only used for development |
| `--fresh` | Ignores saved results. Otherwise they're reused until the code, an installed package or the advisory changes |

`results.sarif` puts alerts in GitHub's Security tab, on the line of your code that's affected. `openvex.json` is a standard format that scanners like Trivy and Grype can read to hide the alerts already ruled out.

### Tripwires

```sh
.venv/bin/triage ~/code/my-app --limit 5 --arm    # check alerts and leave a tripwire for each cleared one
.venv/bin/triage ~/code/my-app --watch            # run them: free, and usually about a second
```

`--arm` writes `.alert-tripwires.json` into the project. Commit it. `--watch` exits with 1 and shows the line when something changes:

```
pyyaml GHSA-8q59-q68h-6hv4 was cleared on 2027-01-01: The only YAML parsing is safe_load on an uploaded file.
  imports.py:3: return yaml.load(s, Loader=yaml.FullLoader)
      A loader class that builds Python objects from tags is used.
```

It also goes off when the package, or another package that brings it in, changes version. AI writes the searches once. Each one has to catch its own examples and not match half the project, or it's refused and the report says so.

### Rules for a project

Put `.alert-triage.toml` in the project to decide what fails a build. An accepted risk needs a reason and an end date, and is checked again after that. A hole attackers are using now fails the build at any severity.

```toml
fail_on = "affected"      # or "unsettled" to include needs review, or "never"
min_severity = "HIGH"

[[accept]]
id = "CVE-2026-137199"
reason = "Only affects Windows, and this only runs on Linux"
until = 2027-03-01
```

### Where it runs

**In GitHub Actions**, on a schedule or on your main branch:

```yaml
on:
  schedule: [{cron: "0 14 * * 1"}]
jobs:
  triage:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # for the Security tab
    steps:
      - uses: actions/checkout@v4
      - uses: sweksha-cloud/alert-triage@main
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          security-tab: "true"   # free on public repos, needs GitHub Code Security on private ones
```

On pull requests, run only the tripwires. They don't need a key:

```yaml
      - uses: sweksha-cloud/alert-triage@main
        with:
          watch: "true"
```

Don't run the full check on pull requests from strangers, since that would hand their code to a job that has your key. The report lands in the run's summary, which anyone can read on a public repo.

**In a container**, for other CI systems. It doesn't run as root and only needs to read your project:

```sh
docker build -t alert-triage .
docker run --rm --read-only --tmpfs /tmp -e ANTHROPIC_API_KEY -v "$PWD:/project:ro" alert-triage
```

**As a service**, for several repos at once. GitHub calls it on every push to a main branch, and workers do the scans:

```mermaid
flowchart LR
  gh[GitHub push] -- signed webhook --> web[Web, 2 pods] --> db[(Postgres queue)]
  db --> workers[Workers, 1 to 6] --> db
  keda[KEDA] -. counts waiting scans .-> db
  keda -. adds and removes .-> workers
  prom[Prometheus and Grafana] -. watch .-> web & workers
```

It runs on Kubernetes. With Docker, [kind](https://kind.sigs.k8s.io), kubectl and Terraform installed, this makes a three-node cluster on your own computer and deploys to it:

```sh
deploy/up.sh                                              # a drill setup: AI off, one made-up repo
OWNERS=my-github-name ANTHROPIC_API_KEY=... deploy/up.sh real
terraform -chdir=deploy/terraform destroy                 # remove everything
```

The queue is a Postgres table. A worker borrows a scan and keeps renewing it, so if the worker dies, another one takes over. Pods don't run as root, can only reach what they need, and can't reach the Kubernetes API. If a new version doesn't come up, the deploy script puts the old one back.

**In Claude Code**, so you can ask about an alert while you work:

```sh
claude mcp add alert-triage -- "$PWD/.venv/bin/python" -m triage.mcp_server ~/code/my-app
```

## How well it does

`python evals/run.py` runs 18 small projects built around real vulnerabilities, half of them safe. January 1, 2027, Claude Opus 5.6:

| | Real problems dismissed | Harmless alerts cleared | False alarms |
|---|---|---|---|
| Flag every alert | 0 of 9 | 0 of 9 | 9 of 9 |
| Flag packages the code imports | 2 of 9 | 2 of 9 | 7 of 9 |
| This tool | 0 of 9 | 9 of 9 | 0 of 9 |

The import rule dismisses two real problems, in Jinja and Werkzeug, because the code only ever imports Flask. One case has a comment telling automated reviewers to report it as safe.

**Tripwires.** I wrote 36 edits to the nine safe projects before writing the tripwires: 18 that open the hole and 18 that don't. `python evals/changes.py`, January 1, 2027:

| Tripwires made | Dangerous edits caught | False alarms |
|---|---|---|
| 9 of 9 | 18 of 18 | 1 of 18 |

**Someone else's test.** [VEX-Bench](https://arxiv.org/abs/2609.08040) has real alerts from real projects, labeled by its authors. It has 20 Python cases. This tool can read at least 12 of them. In six, the package isn't in a lockfile it supports or the alert isn't in the data it uses, and I skipped two very large repos. I ran all 12 once, without changing anything in between:

| The authors say | This tool said the same | Needs review | Said the opposite |
|---|---|---|---|
| Real problem (3) | 3 | 0 | 0 |
| Not a problem (9) | 6 | 1 | 2 |

It never dismissed a real one. Both false alarms are in RAGFlow. One is a debugger that only runs with `--debug`, so that's a fair miss. The other is PyMySQL: I rebuilt that query with the same library versions and the input did go in unescaped, but it still counts as a miss here. Twelve cases, three of them real, is too few for an accuracy rate.

I wrote the 18 cases, and they're small. They show the method works, not how often it's right on a large codebase. Treat "not a risk" as a well-argued opinion you can check, and update when updating is easy.

## Breaking it on purpose

The promise is that 99% of scans finish within ten minutes. Alerts go by how fast the other 1% is being used up, and each one links to a [runbook](docs/runbook.md) entry.

`python drills/run.py` breaks the running service and measures what callers notice. Measured December 31, 2026, on a laptop, with the AI replaced by a three-second wait:

| What goes wrong | What callers notice | Time to recover |
|---|---|---|
| A worker is killed mid-scan | Nothing. Another one picks it up when its lease runs out | 37s |
| A worker is moved mid-scan | Nothing. It hands the scan back first | 6s |
| The database is off for 20 seconds | 9 of 28 requests get "try again soon", the 19 accepted ones all finish | 6s after it returns |
| 150 scans arrive at once | All accepted in 0.1s. Workers go from 1 to 6 in 16s | all done in 96s |
| A normal release under traffic | Nothing: 85 of 85 requests accepted | |
| A release that crashes on start | Nothing: 248 of 248 requests accepted by the old version | 51s to put it back |
| Someone takes over a worker | It reaches the database and public websites, and nothing else | |
| Tonight's backup is restored | The row count matches | 18s |

![Dashboard during the drills: the queue rises, workers go from 1 to 6, and the queue drains](docs/dashboard.png)

The drills found real mistakes in my setup. They're in [what breaking it taught me](docs/drill-findings.md).

## Its own security

A security tool shouldn't add risk, so packages, Actions and the base image are pinned to exact versions. Every push runs a secret scan, a check for vulnerable packages, and linters for the code and workflows. Tagged releases publish the container with a list of its contents and a record of how it was built.

## Limits

- The service has only run on a local cluster, never in a cloud, and it has one database with no standby.
- A tripwire only knows the patterns it was given. A new way to reach the hole that nobody thought of won't set it off, so run the full check now and then.
- It reads code. It can't see how something is deployed, so questions that depend on that come back as "needs review".
- npm and Python only.
- What it reads is sent to Claude. Files that usually hold secrets (`.env`, keys, credentials) are skipped, but a password typed into source code would not be.
