# Your first hunt

This walkthrough runs a complete, safe hunt end to end:
scope → discover → hunt → validate → report. It assumes SHIKARI is
[installed](install.md) and `shikari doctor` runs.

> **Authorisation first.** Test only systems you own or are explicitly
> authorised to test — a bug-bounty program whose scope includes the
> target, a signed engagement, your own app, or a lab. Everything below
> uses `example.com` as a placeholder for *your* authorised target.

## Option A: practise on localhost first (recommended)

SHIKARI ships a seeded localhost-only practice target ("twin") so you can
learn the flow with zero risk to anyone:

```bash
shikari twin setup     # writes a twin run dir: 127.0.0.1-only scope, seeded sessions
shikari twin serve     # starts the twin on 127.0.0.1 (foreground; Ctrl-C stops)
```

Then run the hunt flow below against the twin's scope. Expect candidates,
some confirmed patterns (the twin is seeded with bugs on purpose),
needs-review items and rejections — that spread is exactly what a real
report looks like, and learning to read it here is the point:
[understanding-reports.md](understanding-reports.md).

## Option B: your authorised target

### 1. Declare scope

```bash
shikari init --target example.com
```

Edit `config/scope.yaml` before anything active runs:

- **In scope:** the hosts/paths your authorisation actually covers.
- **Out of scope:** anything the program excludes — keep this honest.
- **Rate limit:** copy it from the program rules. Program rules always
  win over any tool default.

SHIKARI refuses out-of-scope requests rather than sending them.

### 2. Discover the surface

```bash
shikari discover --scope config/scope.yaml
```

Subdomain enumeration, endpoint and parameter discovery, JavaScript bundle
mining — the attack surface the hunters will work on. External catalog
tools join in if installed ([tools.md](tools.md)); missing tools are named
as skipped with reasons, never silently zero.

### 3. Hunt in safe mode

```bash
shikari hunt --modules bugclasses,psw --safe
```

`--safe` is the normal way to hunt. Hunters emit **candidates with
evidence**, not verdicts. Anything payload-sending or exploitation-class
stays off unless you explicitly approve that arm for that run
(`--approve …`); approval is per run and is never remembered into a silent
default. Destructive tests are always off — no flag turns them on.

Useful variations (see `shikari hunt --help` for all flags):

```bash
shikari hunt --safe                      # default module set
shikari resume --safe                    # continue an interrupted hunt from checkpoints
```

### 4. Validate before you claim

```bash
shikari validate
```

Candidates are re-confirmed with benign controls. Only what survives
becomes a confirmed finding; the rest lands in needs-review or rejected,
with reasons. This step is what keeps false positives out of your reports
and your signal intact with triagers.

### 5. Generate the report bundle

```bash
shikari report --format md,html,sarif
```

You get Markdown/HTML/SARIF reports, per-tool output (argv, exit code,
duration, stdout excerpt), and a journal accounting for everything that
ran, was skipped, or was blocked — with reasons. Read it with
[understanding-reports.md](understanding-reports.md) open the first time.

### 6. Before you file anything

- A **candidate is not a finding**, and a confirmed finding is not a
  guaranteed bounty. Severity and payout are the program's call.
- Reproduce the issue yourself, manually, once — per-endpoint, with your
  own test accounts only.
- Report only impact you actually proved. Never include another person's
  data; mask anything incidental to the minimum proof the program needs.
- File through the program's own channel, inside its rules.

## Adding depth, in order of value

1. **Your own test accounts** (`shikari auth`) — authenticated surface is
   usually where the real bugs are; two accounts unlock IDOR/BOLA replay.
2. **Core external tools** — `shikari tools install …` ([tools.md](tools.md)).
3. **Payload lists** — `shikari payloads fetch --yes`, then payload arms
   still need per-run `--approve` ([payloads.md](payloads.md)).
4. **API keys** (`shikari keys list`) — optional identities for recon
   services; missing keys degrade with named reasons, not failures.
5. **AI advisor** — optional and currently off; when enabled it advises
   only, never overrides scope or approvals.

## Stuck?

`shikari doctor` first — every warning carries its fix line. Then
[troubleshooting.md](troubleshooting.md) and [faq.md](faq.md).
