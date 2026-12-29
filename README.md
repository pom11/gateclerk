# gateclerk

A Python 3.12 command-line tool and long-running site agent that reads attendance
records off Hikvision access-control terminals (ISAPI over HTTP, site LAN only) and
forwards them to the sinks you configure.

## What it is

- **A reader, per entrance.** A "site" is one entrance with one terminal. A worker puts
  a hand under a tap, the terminal reads the badge or face, and gateclerk reads *that
  record* off the terminal — the site LAN only.
- **A forwarder, per your config.** Sinks: an HTTPS ingest, a CSV file, a JSONL file, or
  an external `mnotify` alert route. Nothing leaves the machine unless you declare a sink.
- **A local store.** Every record lands in a per-site SQLite file first; delivery is
  retried from that queue.
- **Honest about its release state:** no git tag, no GitHub release, no published
  Homebrew tap exists. `pyproject` and `__init__` say `0.1.0`, but `0.1.0` was never
  published. What you install today is a checkout.
- **Tested:** the full offline suite runs on every push to `main` and on every PR, behind an
  85% coverage gate, with the timezone module held to its own 95% gate. No test contacts a
  device or a network.

## What this is not

- **Not a door controller.** It never unlocks doors, and nothing reads or writes a device
  unless you ask. Two groups can write to a terminal, both opt-in:
  - `gateclerk migrate` — in its own words: *`probe`, `export` and `diff` are read-only;
    `apply` performs writes only with `--apply`; `undo` removes only what a journal proved
    this run added; `clean` reports what a TTL purge would remove and deletes only with
    `--apply`.* Note `undo` has no `--apply`: its gate is the journal, so it writes as soon
    as a refused journal is re-proved.
  - `gateclerk users import` — writes cards to a terminal only with `--apply`, and `--apply`
    additionally requires `--expect-serial` set to the serial the dry run printed.

  Everything else in the tool is read-only against a device.
- **Not a cloud service.** No vendor cloud, no default endpoints. Data stays in the
  per-site SQLite file and goes only to the sinks the operator declares.
- **Not a released package.** No `brew install`, no PyPI release. All install paths
  below run from a checkout.
- **Not type-stubbed.** No `py.typed`.

## What you need

| Requirement | Note |
|---|---|
| Python 3.12+ | `requires-python` is `>=3.12`; CI provisions 3.12 |
| One Hikvision terminal per site | ISAPI over HTTP, reachable from the host on the site LAN |
| A terminal username + password | never stored in `sites.toml` — see Configure |
| Optional: a sink | HTTPS ingest URL, or a writable local path, or `mnotify` for alerts |

## Install

All of these run from a checkout of this repository.

```bash
uv sync                      # development checkout
pip install .                # runtime install (or: uv pip install .)
pip install .[fast]          # optional extras: .[fast] (orjson) / .[excel] (openpyxl)
pipx install .               # isolated CLI install
```

`dev` is a dependency *group*, not an extra — `uv sync` installs it; `pip install .[dev]`
does not exist. Run the suite with `uv run --frozen pytest -q`.

Building artifacts yourself (no published tap yet — the release workflow exists but
needs a tag):

```bash
python scripts/build_dist.py [--version X.Y.Z] [--dist-dir DIR] [--tap-dir tap-checkout]
```

This builds a deterministic source tarball and per-target `.pyz` apps into `dist/`, plus
`SHA256SUMS`, and renders the Homebrew formula from
`packaging/Formula/gateclerk.rb.tmpl` against the tap checkout if you pass one.

## Try it now (no device)

```bash
gateclerk demo demo
```

The whole pipeline runs against a local loopback fake device with a throwaway database:
poll, normalize, store, drain to sinks, print what landed. Use it as the install smoke
test before touching real hardware.

## Configure

One TOML file, one `[[site]]` block per entrance.

```toml
[[site]]
name = "gate-a"
host = "192.0.2.10"            # hostname or IP only — no scheme, no path
iana_tz = "Europe/Bucharest"   # required for the agent; the CLI only warns

[[site.sink]]
name = "ingest"
type = "https"
url = "https://ingest.example.com/punches"
token_env = "GATECLERK_INGEST_TOKEN"
```

**Where the file is read from — this trips people up.** Without `--config`, a command reads
`./sites.toml` in your current directory. `gateclerk init` writes `~/gateclerk/sites.toml`,
and `service install` points the unit at that same path — but nothing searches for it. So a
site set up with `init` is invisible to a one-off command run from elsewhere: pass
`--config ~/gateclerk/sites.toml` (or keep a `sites.toml` in the directory you work from).

Rules enforced at load: unknown keys are refused; a `password =` in `sites.toml` is
refused; a `push_target` together with any `[[site.sink]]` is refused. Editing
`sites.toml` does **not** hot-reload a running agent — restart the unit. *Why refuse a
password in the config: `sites.toml` gets copied into tickets, backups, and handoffs, so
it holds usernames only.*

### `[[site]]` keys

Keys accepted on `[[site]]` — anything else is refused at load.

| Key | Default | Read by | Meaning |
|---|---|---|---|
| `name`* | — | both | Site identifier; must be non-empty and unique across blocks |
| `host`* | — | both | Terminal hostname or IP (no scheme, no path) |
| `port` | `80` | both | ISAPI port |
| `timeout_s` | `30.0` | agent, `doctor` | Per-request timeout. The CLI read commands (`events`, `device`, `users`) use a fixed 30 s regardless — this key does not tune them |
| `page_delay_ms` | `100` | both | Delay between ISAPI pages during reads |
| `keychain_service` | `gateclerk-hikvision` | both | Platform-store service name for this terminal's password |
| `isapi_user` | `admin` | both | Terminal username (usernames belong here; passwords never do) |
| `iana_tz` | none | both | Site timezone. The agent refuses to run without it; CLI commands fall back to `Europe/Bucharest` with a warning |
| `device_tz` | none | both | Zone the device's wall clock actually reads in; warns on >120 s skew |
| `cadence_s` | `300` | agent | Poll interval |
| `overlap_s` | `300` | agent | Window overlap between ticks (heals crash/clock gaps) |
| `db_path` | none → `./gateclerk-<site>.sqlite3` | agent | Store location: absolute paths kept; a directory or bare name is placed under the state root; a per-site subdir is preferred if one exists ([docs/DECISION-STATE-ROOT-DB-PATH.md](docs/DECISION-STATE-ROOT-DB-PATH.md)) |
| `db_warn_bytes` | `2147483648` (2 GiB) | agent | Store size watermark warning |
| `push_target` | none | agent | Legacy single push target; the pusher is off unless set; only `stub://` and `https://` accepted |
| `device_code` | none | agent | Device identifier carried on the lines pushed to an https ingest |
| `push_dead_letter_after_s` | `86400` | agent | Push tuning: continuous-failure window before rows dead-letter |

\* required.

### Sink keys (`[[site.sink]]`)

| Type | Keys | Notes |
|---|---|---|
| `https` | `url` (required), `token_env`, `token_keychain`, `headers`, `accepts_roster` | POSTs to the ingest; token by reference only |
| `csv` | `path` (required), `rotation`, `accepts_roster` | `rotation`: `"daily"` or `"monthly"` |
| `jsonl` | `path` (required), `rotation`, `accepts_roster` | same rotation values |
| `mnotify` | `to` (required), `timeout_s` | External alert route, not an event sink; at most one per site |

The sink name `legacy` is reserved — it names the implicit target a site gets from
`push_target`, so a sink may not claim it. `sink` is itself one of the accepted `[[site]]`
keys (the block header), which is why the table above lists 16 of the 17.

### Credentials

Resolution order: **flag > environment > macOS Keychain > `0600` file**. Environment names:
per-host `GATECLERK_<NORMALISED-HOST>_USER` / `_PASSWORD`, and the shared rungs
`GATECLERK_USER`, `GATECLERK_PASSWORD`, `GATECLERK_CREDENTIALS_FILE` (default
`~/.config/gateclerk/credentials.json`).

Two ways to put a value where this ladder can find it. `gateclerk creds set <ref> --file -`
is the writer for the 0600 file backend — the backend a Linux host uses, non-interactive,
`--file -` reads the value from stdin so it never sits in shell history, and a file with loose
permissions is refused rather than augmented. The Keychain rung is written by macOS itself
(`security add-generic-password`); when the agent needs a token that is not there, its refusal
prints the exact command. Either way, `creds explain` shows which rung a site resolves from
and `creds test` proves the value reaches the terminal.

An `https` sink's bearer token determines the site server-side, so it is resolved per site with
no global fallback. It has exactly one home, and the sink names it: `token_env` (an environment
variable) or `token_keychain` (a Keychain service, account = site). It is never a literal in
`sites.toml`, and a missing one is a refusal loud enough to name the command above.

### Where state lives

The per-site state directory depends on where you are: Linux as root
`/var/lib/gateclerk/<site>`; Linux as a user `$XDG_STATE_HOME/gateclerk/<site>`, defaulting
to `~/.local/state/gateclerk/<site>`; macOS `~/Library/Application Support/gateclerk/<site>`.
`service install` picks one and prints it. Its own override is `service install --state-dir`;
store-facing verbs such as `status`, `export` and `agent` take `--state-root`, and no service
verb accepts that name — each group's `--help` lists its own.
A one-off CLI command with neither flag uses the current directory.

Agent-written files there: `gateclerk-<site>.sqlite3` (durable queue + checkpoint), a
`park/` directory, `health/agent.json` (heartbeat; its `status` field is `ok` or
`degraded`), `agent.pid`, `push-ledger.jsonl`, and `gateclerk-<site>.lock` — one agent
process per site is enforced, and a second one refuses to start.

Exports have no fixed filename: `export scans` and `export non-punches` write where you say
with `-o <path>`, and they refuse to print to an interactive terminal without one. *Why:
scans are personal data, and a stray `export scans` into a shared shell's scrollback is a
leak nobody intended.*

Rough edge: `export scans` wants the **per-site** state dir as `--state-root` — it does
not descend into `<site>/` the way the agent's own path resolution does.

## Run it

CLI one-offs (each talks to the terminal directly, or to local state):

```bash
gateclerk init                                  # writes $HOME/gateclerk/sites.toml
gateclerk device info --host 192.0.2.10
gateclerk status --site gate-a --config sites.toml
gateclerk doctor --site gate-a --config sites.toml
```

The agent as a service — full runbook in
[`deploy/README.md`](deploy/README.md) (systemd unit, env file, container notes,
export-before-delete); exact options in `gateclerk service install --help`:

```bash
gateclerk agent run --site gate-a --config sites.toml    # foreground
gateclerk service install --site gate-a                  # then load per deploy/README.md
gateclerk service logs --site gate-a
```

**First run is not a backfill.** The first tick reads back only `cadence + overlap` (300 +
300 s by default), so a fresh install starts with about 10 minutes of history and anything
older is simply missed. There is no first-run import. To recover an earlier window, read it
off the device yourself — `gateclerk events --site <site> --since <ts> --until <ts>` prints
or exports those records, but note that it does not enter the agent's queue or reach its
sinks; delivering that window is then your step, not the tool's.

On a terminal `401`, gateclerk opens its auth circuit and parks the device after a
single failed attempt (exit `3`). *Why so fast: a mistyped password can trip the
terminal's lockout counter and lock human admins out at the door.* Fix the credential,
run `gateclerk creds test`, then `gateclerk agent ack --site gate-a`.

## Commands

Every verb below is what the CLI exposes — nothing else. Flags most commands share:
`--host`/`--port`/`--user`/`--timeout`, `--site`, `--config`, `-o table|json|jsonl`.
They are not universal — `--state-root` belongs to the store-facing verbs (`status`,
`export`, `agent`) and not to the device-facing ones or to `service`, and `migrate clean` takes
only `--bundles-root`/`--older-than`/`--apply`/`-o`. When in doubt: `<verb> --help`.

| Group | Verbs | Notes |
|---|---|---|
| (root) | `--version`, `init`, `events`, `status`, `doctor` | `init` is the guided first-site setup |
| `demo` | `demo`, `device serve`, `device urls` | offline loopback loop and its fake-device helpers |
| `device` | `info`, `time`, `capabilities` | read-only device probes |
| `users` | `list`, `template`, `import` | `list -o table` shows `employee_no`, `name`, `valid`. `-o json`/`-o jsonl` emit the whole record — `user_type`, `valid_from`, `valid_to`, `valid_enabled`, `encrypted_person_data`, and the device's verbatim `raw`. `import` can write to the terminal (see above) |
| `creds` | `test`, `set`, `get`, `remove`, `explain` | manage the credential rungs; run `test` after a 401 park |
| `sink` | `list`, `add`, `remove`, `test` | manage `[[site.sink]]` entries |
| `export` | `config`, `scans`, `non-punches` | here `-o` means format-or-path, unlike other commands |
| `service` | `install`, `uninstall`, `logs` | see deploy/README.md |
| `agent` | `run`, `ack`, `deadletter list|remove|replay`, `probe list` | the long-running loop and its interventions |
| `migrate` | `probe`, `export`, `diff`, `apply`, `undo`, `clean` | enrollment migration; `apply` and `clean` need `--apply`, `undo` is gated by its journal, not a flag |

## Output & PII

`-o table` is the human default; `-o json` and `-o jsonl` are machine-readable, **not
PII-free** — `events -o jsonl` prints worker names and employee numbers. Attendance
records are personal data: they live in your local SQLite store and travel only to
declared sinks. Only `export scans --redact` strips the identity fields.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 2 | Usage / config / credential problem |
| 3 | Terminal `401` — circuit opened, device parked; a human runs `gateclerk creds test` |
| 4 | Device / protocol: unreachable, timeout, bad payload |
| 5 | Runaway paging (>10,000 pages) |
| 6 | Push lane: dead-letter rows, or sink TLS/probe failure — returned by `status` (dead-letter rows present) and by `doctor` (its push probe) |

`1` is normally a crash — but four commands return `1` deliberately, so a wrapper must not
read it as one: `migrate diff` and `migrate apply` (dry run) mean "changes pending",
`migrate apply` after a write means "the run stopped part-way", and `migrate undo` and
`users import` use it the same way. Canonical:
[docs/CLI-CONVENTIONS.md](docs/CLI-CONVENTIONS.md) — note that its exit-code table says
`1` is never returned, which is out of date against the above.

## Retention, update, removal

- **Update:** reinstall from the new checkout, then restart the unit (no hot-reload).
- **Export before you delete** (`deploy/README.md`, step 8): `export scans` preserves
  undelivered punches; `db_warn_bytes` only warns — nothing ever auto-prunes the store.
- **Uninstall:** `gateclerk service uninstall --site <site>`. It removes the unit file
  itself, so follow what it prints: run the unload first (`launchctl bootout` /
  `systemctl --user disable --now`), re-run the command to remove the file, then
  `daemon-reload`.
  What stays on disk is the state directory named above (`/var/lib/gateclerk/<site>` as
  root on Linux, `~/.local/state/gateclerk/<site>` as a user,
  `~/Library/Application Support/gateclerk/<site>` on macOS) — delete it only after the
  export.
- A removed database file and a wiped Keychain entry are both unrecoverable. *Why
  insist on the export: the SQLite store is the only copy of anything that never
  reached a sink.*

## Links

- [`deploy/README.md`](deploy/README.md) — deployment runbook: systemd unit, env file, container notes, export-before-delete
- [docs/CLI-CONVENTIONS.md](docs/CLI-CONVENTIONS.md) — verb vocabulary and exit-code contract
- [docs/DECISION-STATE-ROOT-DB-PATH.md](docs/DECISION-STATE-ROOT-DB-PATH.md) — state-root / `db_path` resolution
- [docs/DOCTOR-REAL-DEVICE.md](docs/DOCTOR-REAL-DEVICE.md) — `doctor` against real hardware
- [docs/EXPORT-COLUMNS.md](docs/EXPORT-COLUMNS.md) — export column specification
- [docs/PUBLIC-RELEASE-AUDIT.md](docs/PUBLIC-RELEASE-AUDIT.md) — public-release audit
- [docs/USERS-IMPORT.md](docs/USERS-IMPORT.md) (+ [docs/users-import-template.xlsx](docs/users-import-template.xlsx)) — enrollment template and import
- [`examples/sites.toml`](examples/sites.toml) — a full worked config; alongside it
  `sample_scans.csv` / `sample_scans.jsonl` (export shapes), `sample_roster_line.json`
  (what one roster line looks like on the wire) and `mock_receiver.py` (a local ingest to
  point an `https` sink at while testing)
