"""Clean stop: SIGTERM/SIGINT end the loop, the cleanup runs once, the exit is 0.

The unit file (`deploy/gateclerk-agent@.service`) has always promised it — "SIGTERM is the
loop's cue to close the client and the db", `TimeoutStopSec=30` — while nothing in `src/`
installed a handler, so `systemctl stop` silenced-killed the loop on its own schedule:
no journald line, no pidfile removal (a stale `agent.pid` is `gateclerk status` reading a
reused pid as "running"), an accepted page cut mid-POST.

The two headline tests here are deliberately NOT in-process: they spawn a real child
process running the real CLI entry, wait for the real pidfile, send a real signal with
`os.kill`, and judge the exit code, the stderr line, the child's own JSON report and the
pidfile — the same five facts an operator with `systemctl stop` and `journalctl` has.

The device seam: the site aims at 127.0.0.1:1 (connect-refused — instant, offline, no
socket to any real terminal). `tick()` absorbs device failures; a refused tick is a failed
tick, not a stopped loop. That absorption is itself part of what the run proves: the
process reaches tick 2's sleep instead of dying on tick 1.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

import gateclerk.agent_cli as agent_cli

SITE = "stop-site"
CHILD = Path(__file__).parent / "_clean_stop_child.py"
PASSWORD_ENV = "GATECLERK_127_0_0_1_PASSWORD"


def _launch(tmp_path: Path) -> subprocess.Popen[str]:
    config = tmp_path / "sites.toml"
    config.write_text(
        "[[site]]\n"
        f'name = "{SITE}"\n'
        'host = "127.0.0.1"\n'
        "port = 1\n"  # connect-refused: instant, offline, cannot reach a real terminal
        'iana_tz = "Europe/Bucharest"\n'
        'db_path = "gateclerk-stop-site.sqlite3"\n',
        encoding="utf-8",
    )
    state_root = tmp_path / "state"
    state_root.mkdir()
    env = os.environ.copy()
    env[PASSWORD_ENV] = "child-not-a-secret"
    return subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            str(CHILD),
            "agent",
            "run",
            "--site",
            SITE,
            "--config",
            str(config),
            "--state-root",
            str(state_root),
            "-o",
            "json",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )


def _stop_and_collect(tmp_path: Path, proc: subprocess.Popen[str], sig: signal.Signals):
    """Wait for the loop to be genuinely up, signal it, and hold every deadline."""
    pidfile = tmp_path / "state" / agent_cli.AGENT_PIDFILE_NAME
    deadline = time.monotonic() + 20.0
    while not pidfile.exists():
        if proc.poll() is not None or time.monotonic() > deadline:
            pytest.fail(
                f"child never reached its pidfile (rc={proc.returncode}); "
                f"stderr:\n{proc.stderr.read()}"
            )
        time.sleep(0.05)
    assert pidfile.read_text(encoding="utf-8").strip() == str(proc.pid)
    # Let the first tick land (a refused tick is absorbed and fast) so the signal is
    # aimed at the between-ticks sleep — the `systemctl stop` case the unit comment names.
    time.sleep(0.7)
    os.kill(proc.pid, sig)

    # The unit's own budget is 30 s; a quarter of it is generous for a refused-transport
    # loop and short enough that a hang cannot pass as a pass.
    try:
        stdout, stderr = proc.communicate(timeout=15.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        pytest.fail(f"child ignored {sig.name} within 15 s (systemd would SIGKILL at 30)")
    return proc.returncode, stdout, stderr, pidfile


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT], ids=["SIGTERM", "SIGINT"])
def test_real_process_real_signal_stops_clean(tmp_path, sig):
    rc, stdout, stderr, pidfile = _stop_and_collect(tmp_path, _launch(tmp_path), sig)

    assert "Traceback" not in stderr, stderr
    assert f"agent stopping site={SITE} after 1 tick(s): {sig.name} received" in stderr

    payload = json.loads(stdout)
    assert payload["stopped"] == sig.name
    assert payload["ticks"] == 1

    # Cleanup ran once, and ran BEFORE the exit: the pidfile `gateclerk status` reads is
    # gone, so no later pid reuse can read as a live agent.
    assert not pidfile.exists()
    assert rc == 0


# --- the seams the subprocess cannot isolate ---------------------------------------------


def test_default_sleep_checks_the_stop_flag_between_slices(monkeypatch):
    """PEP 475 law: a flag-only handler does NOT shorten a plain `time.sleep`, so the
    default sleep must slice. One long sleep would sit out the unit's TimeoutStopSec=30
    and take SIGKILL for its trouble — the very death this fix exists to avoid.
    """
    seen: list[float] = []

    class _Ns:
        _stop_signal = None
        ticks = 0

        def _monotonic(self) -> float:
            _Ns.ticks += 1
            return 0.2 * _Ns.ticks  # time always advances between slices

    ns = _Ns()

    def fake_sleep(secs: float) -> None:
        seen.append(secs)
        if len(seen) == 3:
            ns._stop_signal = "SIGTERM"

    monkeypatch.setattr(time, "sleep", fake_sleep)

    agent_cli.SiteAgent._stoppable_sleep(ns, 300.0)

    assert len(seen) == 3  # three slices, then the flag check ends it — not 1200 of them
    assert all(s <= agent_cli._STOP_SLEEP_SLICE_S for s in seen)


def test_first_signal_wins_and_later_ones_are_harmless():
    agent = object.__new__(agent_cli.SiteAgent)  # the flag trio needs no wiring
    agent._stop_signal = None
    agent.request_stop(signal.SIGINT)
    agent.request_stop(signal.SIGTERM)  # double Ctrl-C then systemd: keep the first NAME
    assert agent._stop_signal == "SIGINT"


def test_unwired_signal_name_is_never_empty():
    agent = object.__new__(agent_cli.SiteAgent)
    agent._stop_signal = None
    agent.request_stop()  # direct operator-embedded call: no signum, still a name
    assert agent._stop_signal == "STOP"


def test_report_carries_no_stopped_key_unless_a_signal_stopped_it():
    """The table columns derive from `as_dict()` key order — an ordinary run's shape is
    user-visible and must not grow a column because signal support exists."""
    report = agent_cli.SiteRunReport(site="s", db_path="d", ticks=1)
    assert "stopped" not in report.as_dict()
    stopped = agent_cli.SiteRunReport(site="s", db_path="d", ticks=1, stopped_by_signal="SIGTERM")
    assert stopped.as_dict()["stopped"] == "SIGTERM"
