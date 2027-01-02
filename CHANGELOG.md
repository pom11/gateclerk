# Changelog

All notable changes to `gateclerk` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Release
tags are `vX.Y.Z` and every release builds a deterministic source tarball,
target zipapps (`macos-arm64`, `linux-x86_64`, `linux-arm64`), and `SHA256SUMS`
via `scripts/build_dist.py` and verifies them with `scripts/smoke_artifact.py`.

## [0.1.2] - 2027-01-02

### Fixed

- A `[[site]]` block's `timeout_s` now sets the read commands' default: `device`, `users` and `events` resolve the timeout as `--timeout` flag > `timeout_s` > 30 s.
- `export config` refuses the site and sink keys the loader and the sink registry refuse, instead of projecting them; the three fictional site columns (`enabled`, `state_dir`, `serial`) are gone, and with them `export config --state-root`.
- A refused `[[site]]` block names the file it was read from.
- The Homebrew formula pins its dependency closure exactly as `uv.lock` resolves it, and a guard test refuses any drift between the two.
- Runbook, example config files and go-live rows no longer point at the deleted container files or certify retired gates.

## [0.1.1] - 2026-12-31

### Fixed

- `gateclerk export scans` reads the store that the agent of that site really uses.
- An explicit `--port` is honoured together with `--site`; without it the port of the site stays.
- A store written by a newer version stops with a clear message (exit code 2).
- `gateclerk deadletter list` and `remove` refuse a store that does not exist, they no longer create an empty one.

## [0.1.0] - 2026-12-30

First release under the `gateclerk` name (MIT license). This section lists what
`gateclerk 0.1.0` does today, verified against the shipped CLI surface; the
release files are the source tarball, the three per-platform zipapps and
`SHA256SUMS`, built and smoke-verified exactly as the header above describes.

### Added

- **Read-only device reads.** `gateclerk device info|time|capabilities`,
  `gateclerk users list`, and paged `gateclerk events --since … --until …` over
  ISAPI/HTTP on the site LAN only, with site-timezone wall-clock resolution,
  DST fold/gap flags, and a `401` auth circuit that parks a device rather than
  burn its lockout counter (`agent run` exits `3` until a human runs
  `gateclerk agent ack`).
- **Credential ladder.** `gateclerk creds test|set|get|remove|explain` —
  CLI flag > `GATECLERK_*` env > macOS Keychain (`gateclerk-hikvision`) >
  `0600` `~/.config/gateclerk/credentials.json`, platform-symmetric; a
  `password =` in `sites.toml` is refused at load.
- **Crash-safe SQLite site agent.** `gateclerk agent run` — per-site store
  written first, per-sink delivery queues, exponential retry backoff,
  24 h dead-lettering with `agent deadletter list|remove|replay`, and
  `agent probe list`. `SIGTERM`/`SIGINT` end the loop once, cleanly, exit `0`.
  A device that refuses `CardInfo/Search` no longer withholds the roster.
- **Named delivery sinks.** `gateclerk sink list|add|remove|test`: `https`
  ingest (bearer token by reference, resolved per site), rotating `csv` and
  `jsonl` files, and the `mnotify` card-alert route (desk display by card
  number, over a local socket).
- **Guided setup and an offline walkthrough.** `gateclerk init` probes through
  credential references and writes the first `sites.toml` atomically;
  `gateclerk demo demo` runs the whole poll → store → drain-to-sinks loop
  against a loopback fake device with synthetic data — the install smoke test
  that needs no hardware (`gateclerk demo device serve|urls` for the fake
  device alone).
- **Health and self-check.** `gateclerk status` (cached, one screen, instant)
  and `gateclerk doctor` (live read-only probes: config, credential
  references by name, device reachability and clock skew, sink TLS and
  writability, store integrity, runtime).
- **Exports.** `gateclerk export config|scans|non-punches`; personal-data
  aware — `export scans` refuses an interactive terminal without an `-o`
  path, and `--redact` drops `employee_no`, `cardNo` and `name` (the device's
  own spellings too).
- **Gated writes, only where declared.** `gateclerk users template|import`
  writes cards to a terminal only with `--apply` plus `--expect-serial` set to
  the serial the dry run printed; `gateclerk migrate`
  (`probe|export|diff|apply|undo|clean`) moves enrollments between terminals
  with the same discipline — `apply`/`clean` need `--apply`, `undo` is gated
  by its journal, not a flag.
- **Service units.** `gateclerk service install|uninstall|logs` renders the
  launchd (macOS) or systemd (Linux) unit for one site, prints the load
  command, and never loads, starts or stops anything itself.
- **Multi-OS release packaging.** `scripts/build_dist.py` builds the
  deterministic source tarball, the self-contained zipapps
  (`macos-arm64`, `linux-x86_64`, `linux-arm64` — every runtime dependency
  vendored, a bare Python 3.12+ the only host requirement) and `SHA256SUMS`;
  `scripts/smoke_artifact.py` verifies digests before executing anything and
  proves an artifact only on its own platform; `.github/workflows/release.yml`
  runs that build+smoke matrix per platform without ever publishing;
  `packaging/Formula/gateclerk.rb.tmpl` renders the Homebrew formula.
- **Offline proof as a release property.** The full suite runs with no device
  and no network on every push and PR, behind an 85% coverage gate with the
  timezone module held to 95%.
