# Decision Note & Spec: `--state-root` Resolution

## Decision: Option (c) — `--state-root` resolves to whatever `agent run` uses for the site

**Named choice**: **Option (c)** ("whatever `agent run` would use for this site, resolved by the same code path" in `agent_cli.resolve_db_path`, preferring a per-site subdirectory `<state_root>/<site.name>` when the flat layout is not already there).

> **This note is the decision plus the spec that shipped.** The function named in §1 below
> is the shipped resolver, not a to-do; the code excerpt at the bottom is quoted from
> `agent_cli.resolve_db_path` itself. Citations here name SYMBOLS, not line numbers —
> line anchors in a decision note rot the first time anyone edits the file they point at,
> and a reader who trustingly opens one lands in an unrelated function.

### Why Option (c) over (a) and (b)
- `service_cli.default_state_dir` renders `<base>/<site>` and sets both `--state-root` and `WorkingDirectory` to that per-site directory in the systemd unit (`service_cli.render_unit`) and the launchd one (`service_cli.plist_payload`).
- When `agent run` executes inside the unit, `agent_cli.resolve_db_path(site, state_root)` joins `site.db_path_resolved` (`./gateclerk-<site>.sqlite3`, `config.SiteConfig.db_path_resolved`) onto `state_root` — that is Option (b).
- But when an operator runs `gateclerk doctor --state-root ~/gateclerk --site site-a` — passing the PARENT root that holds one directory per site, as `service install` lays it out — a two-arm resolver checks `<state_root>/gateclerk-site-a.sqlite3` instead of `<state_root>/site-a/gateclerk-site-a.sqlite3`, and `doctor_cli._check_db_section` reports `"no store yet"` on a healthy, running agent.
- Pure **(a)** (always appending `<site>` to `--state-root`) would break the unit files that already pass `--state-root <base>/<site>`, doubling the path to `<base>/<site>/<site>/`.
- Pure **(b)** forces operators to pass `--state-root <root>/<site>` even on multi-site commands (`doctor` and `status` without `--site`), where one `--state-root` parent must resolve each site's store.
- **Option (c)** unifies both, and it has THREE conditions, not two. `agent_cli.resolve_db_path` descends into `<state_root>/<site.name>` only when ALL of:
  1. `root.name != site.name` — the root is not already named for the site (no double descent);
  2. `per_site.is_dir()` — that per-site directory is actually there;
  3. `not (root / db_path).exists()` — the FLAT store is not already there.

  Condition 3 is the one an operator most often guesses backwards, and it is the reason the
  resolver is also the writer: `agent run` uses this same function, so a flat-layout site
  that happens to have a stale `<root>/<site>/` directory beside it must keep writing its
  flat store rather than silently open an empty one. Otherwise it is the same store. Because
  `agent_cli.resolve_state_root` returns `Path(resolve_db_path(site, state_root)).parent`,
  all state artifacts (`park/`, `health/agent.json`, `push-ledger.jsonl`) resolve to the
  exact same directory.

### Consistency Across `ack`, `deadletter`, `sink`, `status` and `export`
1. **`agent run`, `agent ack`, `agent deadletter list|remove|replay|probe`, and `sink list|remove`**:
   all call `agent_cli.resolve_db_path(site, state_root)` / `agent_cli.resolve_state_root(site, state_root)` (`agent_cmds.py`, `sink_cmds.py`), so changing the resolver once keeps every reader aligned with the writer and needs no caller edits. What happens when the resolved path is NOT there, though, is not one law — it is three deliberate shapes, and an operator who assumes the refuse law everywhere will trust a typo'd `--state-root` to fail loudly on a surface that instead answers "nothing there":
   - **`agent run`** is the writer and CREATES the store. `agent_cli.build_site_agent` makes the state dir when missing: `Restart=always` means "starts on a fresh box" is a normal case, and sqlite cannot create a file in a directory that is not there.
   - **`agent ack` and `agent deadletter list|remove|replay|probe`** — the five readers in `agent_cmds.py` — check the path before opening it and exit 2 (`CONFIG_ERROR_EXIT`) with "no store at …" rather than fabricating an empty store to read answers from.
   - **`sink list|remove`** treat a missing store as data, not an error: `sink_cmds._sink_store` returns no connection and the listing says "no backlog yet", because `sink list` is also the command an operator runs before the first tick.
2. **`gateclerk status`**: `status_cli.collect_site_status` derives `db_path` and `state_dir` through the same two functions, so `status`, `health/agent.json`, `agent.pid` and `status/device-probe.json` all come from the same per-site directory.
3. **`gateclerk export scans`**: `export_cli` resolves its scan store through `agent_cli.resolve_db_path` too — the one export that preserves undelivered punches before an uninstall has to find the store the unit wrote, on the layout the unit was rendered with.

---

## What shipped

### 1. The resolver

`agent_cli.resolve_db_path` — quoted from the module, conditions in code order:

```python
db_path = Path(site.db_path_resolved)
if state_root is not None and not db_path.is_absolute():
    root = Path(state_root)
    per_site = root / site.name
    if root.name != site.name and per_site.is_dir() and not (root / db_path).exists():
        root = per_site
    return str(root / db_path)
return str(db_path)
```

An absolute `db_path` ignores `--state-root` by design: it names the file.

### 2. Who delegates

`resolve_state_root` (`agent_cli.py`), `doctor_cli._check_db_section`,
`status_cli.collect_site_status`, `agent_cmds.py` and `sink_cmds.py` all go through
`resolve_db_path`, so no caller re-derives a path — which is the whole point of Option (c).

### 3. Where it is pinned

- `tests/test_cli_doctor.py::test_doctor_resolves_per_site_store_under_service_install_layout`
  — the per-site layout, from the parent root: the `db` row passes, no `"no store yet"`.
- `tests/test_cli_doctor.py::test_flat_store_wins_over_existing_per_site_dir` — condition 3:
  a flat store beside a stale per-site directory keeps being the store.
- `tests/test_cli_doctor.py::test_state_root_named_for_the_site_does_not_double_descend` —
  condition 1.
- `tests/test_export_scans.py::test_resolve_scan_store_path_descends_the_per_site_dir_of_a_service_install_layout`
  — `export scans` on the layout `service install` renders.
- `tests/test_p2_07b_agent_cli.py::test_state_root_relocates_the_store_park_and_health_together`.
