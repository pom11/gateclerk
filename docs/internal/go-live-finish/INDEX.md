# Go-live finish — gateclerk card index

Directory: `docs/internal/go-live-finish/`
Board: `gateclerk`   Integration branch: `INTEGRATION_BRANCH`   PR target for every worker card: `INTEGRATION_BRANCH` (never `main`/`master`).
Plan: private plan location outside this repository, rev 4, section 4.3 — the path is carried in the board cards and deliberately not written here.
Audit: `docs/internal/AUDIT-2026-11-13.md`.

## Conventions

This tree is export-ready: `tests/test_public_audit.py` sweeps every tracked file at
`HEAD` for the pre-cutover product/tenant spellings, so the identifiers below are named
by placeholder and their literal spellings live **outside** this repository. The
in-tree program name is `go-live finish` (this directory was renamed from a
legacy-derived spelling).

| Placeholder | Means | Where the literal spelling lives |
|---|---|---|
| `INTEGRATION_BRANCH` | this program's integration branch — the PR target of every worker card | the `HANDOFF` section of each worker card on the `gateclerk` board |
| `<RECEIVER>_…` | the Cloud Run ingest receiver (another repository) and its legacy-prefixed constant / env-var names | the private plan and the card that cites them |
| tenant sandbox | the ERP sandbox cited by the Sandbox baseline note below | the private plan |

A worker must never introduce a literal pre-cutover spelling into a tracked file — not
in code, comments, docstrings, fixtures, evidence logs or commit messages. When a card
depends on one, it stays in the card body and the change describes it without
spelling it.

## Cards

| ID | Title | Wave | Depends on | Gated | Status |
|---|---|---|---|---|---|
| GC-P01 | Queue only granted punch candidates with a known code | 1 | — | no | OK |
| GC-P02 | Fingerprint write schema ships with the package | 1 | — | no | OK |
| GC-P03 | Refresh the device UTC offset periodically (DST) | 1 | — | no | OK |
| GC-P04 | Clock-skew alert and metric wired into the agent | 1 | GC-P03 | no | OK |
| GC-P05 | Hourly roster push carries card numbers | 1 | GC-P04 | no | OK |
| GC-P06 | Doctor checks the `token-ref` name the sink checker emits | 1 | — | no | OK |
| GC-P07 | Sink token resolved lazily through the credential provider | 1 | — | no | OK |
| GC-P08 | Token refresh on 401/403; permanent 4xx not retried for 24 h | 1 | GC-P07 | no | OK |
| GC-P09 | Correct the stale env-var comment in `agent_push.py` | 1 | GC-P08 | no | OK |
| GC-P10 | One poller per site: non-blocking advisory lock | 1 | GC-P01 | no | OK |
| GC-P11 | Write `agent.pid` and `status/device-probe.json` | 1 | GC-P10, GC-P06 | no | OK |
| GC-P12 | `export config` keeps `mnotify` sinks and valid sink keys | 1 | — | no | OK |
| GC-P13 | Self-contained `.pyz` release artifact | 1 | — | no | OK |
| GC-P14 | Container: all sites in the image; healthcheck fails when all parked | 1 | — | no | RETIRED |
| GC-P15 | Detect a serial reset after a quiet period | 1 | GC-P05 | no | OK |
| GC-P16 | (split into GC-P16a/b/c) | 1 | — | no | SPLIT |
| GC-P16a | Prune already-pushed events from the local store | 1 | GC-P11 | no | OK (child) |
| GC-P16b | Mask card numbers in the Excel import results CSV | 1 | GC-P16a | no | OK (child) |
| GC-P16c | TTL cleanup for enrollment bundles and run journals | 1 | GC-P16b | no | OK (child) |
| GC-P17 | Linux container: agent against the demo device, push to a local sink | 2 (G3) | GC-P01, GC-P02, GC-P03, GC-P04, GC-P05, GC-P06, GC-P07, GC-P08, GC-P09, GC-P10, GC-P11, GC-P12, GC-P13, GC-P14, GC-P15, GC-P16a, GC-P16b, GC-P16c | no | RETIRED |
| GC-P18 | Bench terminal: real `doctor` and one read-only poll cycle | 2 (G3) | — | operator-session | UNRECORDED |
| GC-P19 | Production install per site and enrollment import | 2 (G3/operator) | GC-P17, GC-P18, GC-P21 | operator | UNRECORDED |
| GC-P20 | Read-only report: pushed events that were not granted punches | 1 | GC-P16a, GC-P12 | no | OK |
| GC-P21 | Alerts proven on the demo device: push failure, offline, clock skew | 2 (G3) | GC-P04, GC-P08 | no | OK |
| MN-P01 | Linux secret backend (file / env) for container alerts | 1 | — | no | DISCARD |

`GC-P16` is split because it carried three independent changes (event pruning, results-CSV
masking, bundle TTL). The three subcards are separate cards; no two cards were merged.

### What a Status cell claims

This column is a certification, not a status report: a reader who can run nothing should
still be able to open what the row points at. Each token therefore means one thing, and
`tests/test_doc_citations.py` holds the line on the last two rows of this legend.

| Token | Means |
|---|---|
| `OK` | proven by something in this tree — shipped code with its test, or a committed record |
| `OK (child)` | the same, for a card that exists only because a parent was split |
| `SPLIT` | no work of its own; the substance is in its subcards |
| `DISCARD` | dropped by decision, recorded so nobody re-proposes it |
| `RETIRED` | met once, then the surface it certified was deleted from this tree — see below |
| `UNRECORDED` | the proof is an operator's run, and no record of it was ever committed here |

`UNRECORDED` does not say the run was skipped — it says nothing in this tree lets a reader
tell either way. It is also the only token a card can leave without a decision being made
about the work: the way back to `OK` is the record the card itself names, committed under
`docs/internal/go-live-finish/evidence/` with placeholders for anything private. That is the
shape of the one record this directory does hold, and it is why the two rows carrying the new
token name a missing deliverable rather than a disputed one.

### Retired — the container path

`RETIRED` is neither `OK` nor `DISCARD`: the card was met, then the surface it certified was
deleted from this repository, so the card can no longer be re-run, verified or falsified
here. At `1b976ce` ("remove the container files and scrub local paths before the public
flip") the tree lost the whole container surface — the image build file, the compose file,
the container guide, the container healthcheck, the two card tests for them, and GC-P17's
evidence log, all at once. What remains of that surface is the directory that holds the
launchd plist, the systemd unit, the env example and the README.

So the two container-proven rows above read `RETIRED`, not `OK`:

- **GC-P14** certified the image build file and the container healthcheck. Those files are
  gone; nothing in this tree can now be checked against them, and GC-15 (in the Coverage
  table) has no in-tree carrier any more.
- **GC-P17** is the G3 container proof. Its log was deleted in the same commit, so the
  green cell was certifying a run this repository can no longer reproduce.

GC-P18 and GC-P21 no longer name GC-P17 on their BOARD line: that edge only chained a live
card to a deleted surface, so it is dropped, and each card's VERIFY now names what the card
really needs. GC-P19's header still names GC-P17, which holds a live card behind a deleted
surface — that edge is the one left open here, and it closes the same way. What each of the
three now carries is its own evidence, never GC-P17's: a row that stands on a retired parent
stands on nothing inherited. GC-P21's own record is committed, so it keeps `OK`. The other
two lost `OK` for a separate reason that has nothing to do with the container, and the
adjudication under the file table below carries it. That same reading applies to the G3 row
in the Coverage table: G3's container arm has no covering gate, and a future card that wants
it needs a shape that exists in this tree to prove against.

A worker whose card cites either card, or anything container-shaped, stops and asks rather
than reconstructing the deleted files.

No gateclerk card is `GATED: sandbox`: none of them touches BC. The sandbox ruling applies
to the BC/app boards. If a gateclerk card is ever re-aimed at the sandbox, it must first do
a read-only GET of the installed version and confirm the `28.0.2.N` RC it needs is there.

## Existing files each card modifies

Use this table to compute lanes. Cards that modify the same existing file **must not run in
parallel**; the `Depends on` column above is the enforced order.

| ID | Existing files the card modifies |
|---|---|
| GC-P01 | `src/gateclerk/agent_cli.py` |
| GC-P02 | `src/gateclerk/migrate_fingerprints.py` |
| GC-P03 | `src/gateclerk/agent_loop.py` |
| GC-P04 | `src/gateclerk/agent_loop.py`, `src/gateclerk/agent_cli.py` |
| GC-P05 | `src/gateclerk/agent_loop.py` |
| GC-P06 | `src/gateclerk/doctor_cli.py` |
| GC-P07 | `src/gateclerk/agent_push.py`, `src/gateclerk/sink_writers.py` |
| GC-P08 | `src/gateclerk/agent_push.py` |
| GC-P09 | `src/gateclerk/agent_push.py` |
| GC-P10 | `src/gateclerk/agent_cli.py` |
| GC-P11 | `src/gateclerk/agent_cli.py`, `src/gateclerk/doctor_cli.py` |
| GC-P12 | `src/gateclerk/export_cli.py` |
| GC-P13 | `scripts/build_dist.py`, `scripts/smoke_artifact.py` |
| GC-P14 | none in this tree — the two files it modified were removed at 1b976ce (see Retired) |
| GC-P15 | `src/gateclerk/agent_loop.py` |
| GC-P16a | `src/gateclerk/agent_cli.py`, `src/gateclerk/agent_store.py` |
| GC-P16b | `src/gateclerk/users_import.py` |
| GC-P16c | `src/gateclerk/migrate_bundle.py`, `src/gateclerk/migrate_cmds.py` |
| GC-P17 | none in this tree — its evidence log was removed at 1b976ce (see Retired) |
| GC-P18 | none committed — the bench log the card's step 5 asks for was never added to this tree (see the adjudication below) |
| GC-P19 | none committed — the card asks for one record per site and none has ever landed (see the adjudication below) |
| GC-P20 | `src/gateclerk/export_cli.py`, `src/gateclerk/export_cmds.py` |
| GC-P21 | new test + evidence file only |
| MN-P01 | none (DISCARD) |

**Adjudication of the two operator rows.** Both rows read `UNRECORDED`, and the reason is in
the two cards themselves: each names its record as a file inside this repository — a bench log
for GC-P18, one file per site for GC-P19 — and each carries an unchecked acceptance item that
reads "evidence is committed with placeholders only". So the record was planned to land here,
in the shape the alerts card did land it: one log in the evidence directory, private parts
replaced by placeholders, with a test that reads it. Nothing of the kind ever landed. The
all-ref history of that directory has exactly two additions in it, the alerts log and
GC-P17's deleted container log, which is what a row that names an in-tree record has to be
measured against.

The other reading — that an operator record for these two cards legitimately lives outside
this repository — was weighed and refused, on one ground: it has to say where. Nothing in this
tree, this directory or this program's own conventions has ever seen such a place, and the
standing rule for a citation here is that it names a location its reader can actually open. A
row whose `OK` rests on a document nobody reading the repository can reach is that rule
broken at a distance, with no commit to point at. So the rows say what is absent instead.

`UNRECORDED` is reversible and needs no decision about the work: commit the redacted record
under the evidence directory, named for the card, and the row returns to `OK` on its own
evidence. It is not reversible by editing this table — the guard that enforces it reads each
card's own `GATED:` line, not this row's gate cell.

Lanes implied by the files:

- `agent_loop.py`: GC-P03 → GC-P04 → GC-P05 → GC-P15.
- `agent_cli.py`: GC-P01 → GC-P10 → GC-P11 → GC-P16a.
- `agent_push.py`: GC-P07 → GC-P08 → GC-P09.
- `doctor_cli.py`: GC-P06 → GC-P11.
- `export_cli.py`: GC-P12 → GC-P20.
- `users_import.py`: GC-P16b only; it still follows GC-P16a in the board order.
- `migrate_bundle.py` / `migrate_cmds.py`: GC-P16c only.

## Gate commands and baseline (run in this worktree, 2026-11-13)

| Command | Baseline result |
|---|---|
| `uv run --frozen pytest -q` | `2645 passed, 5 skipped, 1 deselected in 75.44s` |
| `uv run --frozen ruff check src/gateclerk` | `All checks passed!` |
| `uv run --frozen ruff check scripts` | `All checks passed!` |
| `uv run --frozen python -c "import gateclerk; print(gateclerk.__version__)"` | `0.1.0` |
| `PYTHONPATH="$HOME/dev/micro-notify/src" MICRO_NOTIFY_SECRETS=file MICRO_NOTIFY_SECRETS_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mn.XXXXXX")" python3 - <<'PY' …` | `backend: file`, `present: present`, `roundtrip: True` |

Every worker card uses the repo's full gate:

```bash
uv run --frozen pytest -q
uv run --frozen ruff check src/gateclerk
```

Two cards in the card table were never unit gates: the container proof in GC-P17 and the
bench proof in GC-P18 are G3 evidence runs. GC-P17 has no command to run any more — the
container surface was retired, and the Retired section above says what that means; a card
that names it as a precondition inherits an unrunnable step, not a green one. GC-P18 still
has its steps, but they need a bench terminal: run them on a host wired to one and stop with
`LEFT: bench terminal unavailable` rather than invent a log. The row moves on the log itself,
so until that file is in the tree it stays `UNRECORDED` — a `LEFT:` is a report, and a report
is not what this column certifies.

**Sandbox baseline (measured 12:30 today):** the tenant sandbox (named in the private plan) runs `28.0.2.203` and all
seven headless suites pass there (setup 5, scan 6, schedule 8, calc 16, recalc 4, lock 9,
api 22 = 70 arms, 0 failed). No gateclerk card runs those suites or talks to BC; this fact
is for the BC/app boards and for GC-P19's operator record. If any gateclerk card is later
pointed at the sandbox, it must first do a read-only GET of the installed version and
compare it to the RC the card needs.

## Coverage

### Findings from the gateclerk audit

| Finding | Card | Note |
|---|---|---|
| GC-01 | GC-P01, GC-P20 | GC-P01 filters the queue; GC-P20 gives the operator the repair list. The ingest-side guard is APP-P19 (other repo). |
| GC-02 | GC-P02 | Embedded key tuple; no runtime `tests/` read. |
| GC-03 | GC-P03 | 15-minute refresh of the claimed offset. |
| GC-04 | GC-P05 | `CardInfo/Search` join; card-number rule pinned. |
| GC-05 | GC-P06 | `token-ref` singular. |
| GC-06 | GC-P07 | Lazy sink token through `resolve_ingest_token`. |
| GC-07 | GC-P08 | Token dropped on 401/403; 400/422 dead-letter immediately. The batching half is **not in the plan** (see below). |
| GC-08 | GC-P09 | Audit correction: not a defect; comment only. |
| GC-09 | GC-P04 | `observe_skew` wired to alert and health. |
| GC-10 | GC-P13 | Vendored runtime packages + isolated smoke. |
| GC-11 | GC-P10 | `flock` per site, exit 2 on a second poller. |
| GC-12 | GC-P11 | pidfile and probe-cache writers. |
| GC-13 | GC-P12 | `mnotify` and the four valid sink keys. |
| GC-14 | GC-P16a, GC-P16b, GC-P16c | Events, results CSV, bundles/journals. The ledger compaction half is **not in the plan**. |
| GC-15 | GC-P14 (RETIRED) | `site-c` state dir; all-parked healthcheck. Both files it certified were removed at 1b976ce, so the finding has no in-tree carrier. |
| GC-16 | GC-P15 | Cold-window reset probe. The audit's line numbers are stale; the defect is in `tick()`, not `_walk()`. |

### E rows owned by this board

| E row | Card | Note |
|---|---|---|
| E02 — see unlinked device users | GC-P05 | The roster carries the card number the unlinked view needs. |
| E03 — link one device user | GC-P05 | The BC dialog is BC-P06; the agent supplies `cardNo`. |
| E04 — link the same person on all devices | GC-P05 | Link-all is APP-P04/BC-P26; the roster is the agent input. |
| E05/E06 — review list and month grid | GC-P20 | Read-only diagnostic support; the screens are app/BC cards. |
| E22 — denied/unknown scan creates no punch | GC-P01, GC-P20 | Queue filter plus repair report. |
| G3 — agent, real | GC-P17 (RETIRED), GC-P18 (UNRECORDED), GC-P21 | Container demo, bench read-only cycle, alerts. The container arm is retired and the bench record was never committed, so the only G3 proof a reader of this tree can open is the alerts log. No gate covers a container-shaped deployment any more. |
| G3/operator install | GC-P19 (UNRECORDED) | Production install and enrollment, operator only. No per-site record has ever been committed, so this row is a procedure this tree can document and not a proof it can certify. Its container install step lost its files at 1b976ce; the systemd path is the one this tree can still document. |

## NOT IN PLAN

Findings met while verifying the cards that the plan does not assign a card to. No cards
were invented for them.

1. **GC-07's batching half.** `agent_push.drain` still sends one HTTP POST per queue row;
   the plan's GC-P08 names only token refresh and permanent-4xx handling. The audit's
   suggestion to batch multi-line JSONL is not covered. Decided 2026-11-14 (card
   t_f8754643) that it stays unbuilt, and why: the receiver answers a multi-line body with
   ONE status for the whole body and no per-line verdict, so a batched send would hand the
   whole pass — up to 200 rows — the failure of one unregistered terminal, which the
   first-failure `400`/`422` rule then dead-letters. Evidence and the prerequisite (a
   per-line verdict in the receiver's `200`) are in
   `docs/internal/AUDIT-2026-11-13.md` section 5, `GC-07`.
2. **GC-14's `push-ledger.jsonl` growth.** GC-P16a prunes `events`, but the append-only
   ledger is not compacted or replaced by a SQLite marker. The plan's retention card names
   the event store, results CSV and bundle TTL, not the ledger.
3. **GC-08's receiver env prefix.** The actual receiver uses its own legacy-prefixed
   ingest vars (`<RECEIVER>_INGEST_TOKEN_<SITE>` /
   `<RECEIVER>_SITES`; literal pre-cutover spellings are in the board cards); the agent uses
   `GATECLERK_INGEST_TOKEN_<SITE>`. The plan says this is
   not a defect (separate processes, separate secret stores); GC-P09 fixes only the stale
   comment.
4. **Audit GC-01's `is_punch_candidate` SQL column.** There is no such column in `events`;
   the suggestion cannot be applied literally. GC-P01 uses the stored classification
   fields (`major`, `outcome`, `unknown_code`, `employee_no`, `verify_mode`) and pins them
   against `classify_event`.
5. **`docs/internal/PROD-GO-LIVE.md` duplicated `[Service]` line.** The credential drop-in
   example shows `[Service]` twice (around lines 118-120). It is a documentation defect,
   not a plan card; GC-P19 tells the operator to read the section, not to copy the block
   blindly.
6. **The stale site list in the retired container guide.** The container guide documented
   image directories for `site-a` and `site-b` only, while GC-P14 moved the build-time
   default to three sites; nothing in the plan updated that prose. The guide and every
   other file in that group were then deleted at 1b976ce, so the defect is unfixable and
   only the lesson stands: a card that changes a default has to change the prose that
   states it in the same commit.
7. **GC-13's audit wording.** The audit calls the allowlist `_SINK_SCALAR_KEYS`; the real
   name in this worktree is `ALLOWED_SINK_KEYS` (`export_cli.py:174`). GC-P12 uses the real
   name.
