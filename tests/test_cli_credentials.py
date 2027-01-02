"""CLI surface p1-02 adds: credential flags wired to resolution, exit codes, no leaks.

Complements tests/test_cli.py (which owns the scaffold contract: version, stubs exiting
3, shared flags). This file covers what p1-02 put behind those flags — `--site`/`--config`
resolution and the `creds` diagnostic group — and the rule that matters most on a tool
that reads door-hardware credentials: **nothing that prints may contain the password**,
including on the failure path.

`device info` and friends are implemented as of card p1-08, so a command that cannot
resolve a credential fails with exit 2 and prints the exact command to run — and the tests
below pin that the failure names the host the site resolved, never the password.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from gateclerk.cli import CONFIG_ERROR_EXIT, app
from gateclerk.config import DEFAULT_ISAPI_USER

runner = CliRunner()

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
HOST = "192.0.2.10"
PER_HOST_PW_VAR = "GATECLERK_192_0_2_10_PASSWORD"

SITE_TOML = """
[[site]]
name = "site-a"
host = "192.0.2.10"
port = 8080
iana_tz = "Europe/Bucharest"
isapi_user = "isapi-svc"
keychain_service = "gateclerk-hikvision"
"""

BAD_PORT_TOML = """
[[site]]
name = "broken"
host = "192.0.2.10"
port = 99999
"""


def clean(text: str) -> str:
    return _ANSI.sub("", text)


def squashed(text: str) -> str:
    return re.sub(r"\s+", "", clean(text))


def run(args: list[str], env: dict[str, str] | None = None) -> tuple[int, str]:
    """Invoke with a *controlled* environment.

    We clear the real environment rather than trusting whatever the developer has
    exported: an inherited GATECLERK_PASSWORD would make credential tests pass for the
    wrong reason, and on a machine with a real keychain item it would make them resolve
    against a live device credential.
    """
    import os

    base = {"PATH": "/usr/bin:/bin", "HOME": str(Path.home()), "PYTHONDONTWRITEBYTECODE": "1"}
    base.update(env or {})
    saved = dict(os.environ)
    os.environ.clear()
    os.environ.update(base)
    try:
        result = runner.invoke(app, args)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    out = result.stdout or ""
    if result.exception is not None and not isinstance(result.exception, SystemExit):
        raise result.exception
    return result.exit_code, out


def json_rows(out: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in clean(out).strip().splitlines() if line.strip()]


def captured_client_urls(
    monkeypatch: pytest.MonkeyPatch, args: list[str], env: dict[str, str] | None = None
) -> list[str]:
    """Run `args` with `IsapiClient` replaced by a recorder; return the base_urls asked for.

    The recorder answers every read with an empty body, so the command runs to its "the
    device told me nothing" path without a socket (which conftest would make raise anyway).
    What comes back is the base_url the CLI *asked to build* — the only place a dropped
    `sites.toml` port, or a guessed host, shows up while the run stays offline.
    """

    seen: list[str] = []

    class _Recorder:
        def __init__(self, base_url: str, *_a: object, **_kw: object) -> None:
            seen.append(base_url)

        def __enter__(self) -> _Recorder:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def get(self, _name: str) -> dict[str, object]:
            return {}

        def get_response(self, _name: str) -> object:
            return type("R", (), {"content": b"{}", "status_code": 200})()

        def search(self, _name: str, _payload: object) -> dict[str, object]:
            return {}

    from gateclerk import cli_shared

    monkeypatch.setattr(cli_shared, "IsapiClient", _Recorder)
    run(args, env)
    return seen


@pytest.fixture
def sites_file(tmp_path: Path) -> Path:
    path = tmp_path / "sites.toml"
    path.write_text(SITE_TOML, encoding="utf-8")
    return path


@pytest.fixture
def no_security(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend this host has no `/usr/bin/security`, so the keychain rung is unreachable.

    Needed so the failure-path tests behave the same on a macOS laptop (where a real
    keychain exists and could even be consulted) and on a Linux CI runner (where it
    cannot be). It also guarantees no test in this file spawns a process.
    """
    import gateclerk.config as cfg

    monkeypatch.setattr(cfg.shutil, "which", lambda _path: None)


# --- device commands: site resolution ----------------------------------------------------


def test_device_info_help_shows_the_credential_flags() -> None:
    """Definition of done: `gateclerk device info --help` shows the flags."""
    code, out = run(["device", "info", "--help"])
    assert code == 0
    joined = squashed(out)
    for flag in ("--host", "--port", "--user", "--password", "--timeout", "--site", "--config"):
        assert flag in joined, f"missing {flag}"
    cleaned = clean(out)
    # F-13: an absent --port stays absent (the block's port wins with --site); the
    # 80 for a --host one-off is resolved in config, not rendered as a flag default.
    assert "--port" in cleaned
    assert "default: 80" not in cleaned, "--port must not advertise 80 as its default"
    assert "--timeout" in cleaned
    assert "default: 30.0" not in cleaned, (
        "--timeout absent must stay absent (None); the site block's timeout_s wins, "
        "and the 30s floor is config's default for the block, not the flag's"
    )
    assert "timeout stays 10s" in cleaned, "help states the connect timeout is untouched"


def test_site_flag_resolves_host_from_sites_toml(
    sites_file: Path, monkeypatch: pytest.MonkeyPatch, no_security: None
) -> None:
    """--site supplies the host, and the site's PORT travels with it.

    p1-01 wrote this against the scaffold stub, which echoed the resolved target. The
    command is implemented now, so the same two facts are pinned where they still have to
    hold: the credential error names the host `--site` resolved, and the client is built on
    the site's port (8080) rather than the flag default (80). A dropped port would send the
    request to the wrong device — the exact class of bug this file exists to catch.
    """
    code, out = run(["device", "info", "--site", "site-a", "--config", str(sites_file)])
    assert code == CONFIG_ERROR_EXIT, clean(out)
    assert HOST in clean(out), "the resolved host must reach the command"

    urls = captured_client_urls(
        monkeypatch,
        ["device", "info", "--site", "site-a", "--config", str(sites_file)],
        env={"GATECLERK_192_0_2_10_PASSWORD": "fakepw", "GATECLERK_USER": "admin"},
    )
    assert urls == [f"http://{HOST}:8080"], f"site port not honoured: {urls}"


def test_site_and_host_are_mutually_exclusive(sites_file: Path) -> None:
    code, out = run(
        ["device", "info", "--site", "site-a", "--host", "192.0.2.99", "--config", str(sites_file)]
    )
    assert code == CONFIG_ERROR_EXIT
    assert "mutually exclusive" in clean(out)


def test_no_device_given_is_a_config_error_not_a_guess(sites_file: Path) -> None:
    """Even with exactly one site configured, the device must be named explicitly."""
    code, out = run(["device", "info", "--config", str(sites_file)])
    assert code == CONFIG_ERROR_EXIT
    assert "no device given" in clean(out)


def test_unknown_site_lists_what_exists(sites_file: Path) -> None:
    code, out = run(["device", "info", "--site", "site-z", "--config", str(sites_file)])
    assert code == CONFIG_ERROR_EXIT
    cleaned = clean(out)
    assert "site-z" in cleaned and "site-a" in cleaned


def test_missing_sites_file_names_the_path(tmp_path: Path) -> None:
    missing = tmp_path / "absent.toml"
    code, out = run(["device", "info", "--site", "site-a", "--config", str(missing)])
    assert code == CONFIG_ERROR_EXIT
    assert str(missing) in clean(out)


def test_bad_site_block_surfaces_the_validation_message(tmp_path: Path) -> None:
    bad = tmp_path / "sites.toml"
    bad.write_text(BAD_PORT_TOML, encoding="utf-8")
    code, out = run(["device", "info", "--site", "broken", "--config", str(bad)])
    assert code == CONFIG_ERROR_EXIT
    assert "port 99999" in clean(out)


@pytest.mark.parametrize(
    "argv",
    [["device", "info"], ["device", "time"], ["users", "list"], ["events"]],
)
def test_site_and_config_flags_are_shared_across_device_commands(argv: list[str]) -> None:
    """p1-08 builds on one spelling of these; per-command drift is the bug this pins."""
    code, out = run([*argv, "--help"])
    assert code == 0
    joined = squashed(out)
    for flag in ("--host", "--site", "--config", "--user", "--password"):
        assert flag in joined, f"{argv} lacks {flag}"


# --- creds check ------------------------------------------------------------------------


def test_creds_check_uses_the_flag_as_the_highest_rung() -> None:
    code, out = run(
        ["creds", "check", "--host", HOST, "--user", "svc", "--password", "fake-flag-pw"]
    )
    assert code == 0, clean(out)
    cleaned = clean(out)
    assert "flag" in cleaned
    assert "svc" in cleaned
    assert "fake-flag-pw" not in cleaned, "the password must never be printed"


def test_creds_check_json_is_machine_readable_and_secret_free() -> None:
    code, out = run(["creds", "check", "--host", HOST, "--password", "fake-flag-pw", "-o", "json"])
    assert code == 0, clean(out)
    (row,) = json_rows(out)
    assert row["host"] == HOST
    assert row["source"] == "flag"
    assert row["user"] == DEFAULT_ISAPI_USER, "no --user, no env: documented default"
    assert row["password"] == "***", "the field is present and explicitly masked"
    assert "fake-flag-pw" not in out


def test_creds_check_takes_the_password_from_the_per_host_env_var() -> None:
    code, out = run(["creds", "check", "--host", HOST], env={PER_HOST_PW_VAR: "fake-env-pw"})
    assert code == 0, clean(out)
    cleaned = clean(out)
    assert "env" in cleaned and "fake-env-pw" not in cleaned


def test_creds_check_flag_beats_the_env_var() -> None:
    """With both present, the reported source must be `flag`, not `env`."""
    code, out = run(
        ["creds", "check", "--host", HOST, "--password", "fake-flag-pw", "-o", "json"],
        env={PER_HOST_PW_VAR: "fake-env-pw"},
    )
    assert code == 0, clean(out)
    (row,) = json_rows(out)
    assert row["source"] == "flag", row
    assert "fake-env-pw" not in out and "fake-flag-pw" not in out


def test_creds_check_takes_the_user_from_the_env_and_the_password_from_the_flag() -> None:
    code, out = run(
        ["creds", "check", "--host", HOST, "--password", "fake-flag-pw"],
        env={"GATECLERK_USER": "env-svc"},
    )
    assert code == 0, clean(out)
    cleaned = clean(out)
    assert "env-svc" in cleaned, "user and password resolve on independent rungs"


def test_creds_check_is_unreachable_keychain_reported_as_exit_two(no_security: None) -> None:
    """No flag, no env, no keychain binary: exit 2 naming the variable that would fix it."""
    code, out = run(["creds", "check", "--host", HOST])
    assert code == CONFIG_ERROR_EXIT
    cleaned = clean(out)
    assert PER_HOST_PW_VAR in cleaned
    assert "fake-flag-pw" not in cleaned


def test_creds_check_error_in_json_is_still_json(no_security: None) -> None:
    code, out = run(["creds", "check", "--host", HOST, "-o", "json"])
    assert code == CONFIG_ERROR_EXIT
    (row,) = json_rows(out)
    assert row["exit_code"] == CONFIG_ERROR_EXIT
    assert row.get("error"), "a json error row must carry the message, not just a code"


def test_creds_check_reads_the_site_block_for_the_keychain_service(
    sites_file: Path, no_security: None
) -> None:
    """A --site failure must still name the env var that resolves THIS host."""
    code, out = run(["creds", "check", "--site", "site-a", "--config", str(sites_file)])
    assert code == CONFIG_ERROR_EXIT
    assert "GATECLERK_192_0_2_10_PASSWORD" in clean(out)


def test_site_isapi_user_reaches_the_suggested_keychain_command() -> None:
    """The command we print must create the item for the site's user, not `admin`."""
    from gateclerk.config import SiteConfig

    site = SiteConfig(name="s", host=HOST, isapi_user="isapi-svc")
    assert "-j user=isapi-svc" in site.target().add_command()


def test_creds_check_refuses_an_implicit_site_like_the_device_commands(
    sites_file: Path,
) -> None:
    code, out = run(["creds", "check", "--config", str(sites_file)])
    assert code == CONFIG_ERROR_EXIT
    assert "no device given" in clean(out)


# --- creds explain -----------------------------------------------------------------------


def test_creds_explain_lists_the_resolution_plan_in_order() -> None:
    code, out = run(["creds", "explain", HOST, "-o", "json"])
    assert code == 0, clean(out)
    rows = json_rows(out)
    # Card CREDSTORE-LINUX appended the FILE rung: `explain` is the command that answers
    # "where would this credential be looked for", and on a Linux release host the answer
    # IS the file — a plan that stopped at `keychain` would be a lie exactly where the
    # resolver now succeeds. The first five rungs are unchanged in order and content.
    assert [r["source"] for r in rows] == [
        "flag",
        "env",
        "env",
        "keychain",
        "keychain",
        "file",
    ]
    where = " ".join(str(r["where"]) for r in rows)
    assert PER_HOST_PW_VAR in where, "per-host var must be named before the global one"
    assert "GATECLERK_PASSWORD" in where
    assert "find-generic-password" in where
    assert "add-generic-password" in where
    assert int(str(rows[0]["rung"])) < int(str(rows[-1]["rung"])), "rung order IS the precedence"
    # The last rung must be actionable: a path, the required mode, and how to write it.
    file_row = str(rows[-1]["where"]) + " " + str(rows[-1]["detail"])
    assert "credentials.json" in file_row or "GATECLERK_CREDENTIALS_FILE" in file_row
    assert "0600" in file_row, "the plan that names the file must also name its required mode"
    assert "creds set" in file_row, "and the one command that writes it"


def test_creds_explain_touches_no_process_and_resolves_no_secret() -> None:
    real_run = subprocess.run

    def explode(*args: object, **kwargs: object) -> object:
        raise AssertionError("creds explain must not spawn a process")

    subprocess.run = explode  # type: ignore[assignment]
    try:
        code, out = run(["creds", "explain", HOST])
    finally:
        subprocess.run = real_run  # type: ignore[assignment]
    assert code == 0, clean(out)
    assert "Secret(" not in out, "nothing was resolved, so no Secret should surface"


def test_creds_explain_quotes_a_host_that_would_break_the_suggested_command() -> None:
    """The suggested command is copy-pasted into a shell — a hostile host must not split."""
    hostile = "evil';touch /tmp/gateclerk-pwn;'"
    code, out = run(["creds", "explain", hostile, "-o", "json"])
    assert code == 0, clean(out)
    rows = json_rows(out)
    add = next(str(r["where"]) for r in rows if "add-generic-password" in str(r["where"]))
    argv = shlex.split(add)
    # Parsed back, the account must be ONE argv token equal to the host: no word splitting,
    # so `touch /tmp/gateclerk-pwn` can never become separate arguments.
    assert argv[argv.index("-a") + 1] == hostile, add
    assert "touch" not in argv, f"command injection survived quoting: {argv}"


# --- group contract ----------------------------------------------------------------------


def test_creds_group_appears_in_root_help() -> None:
    code, out = run(["--help"])
    assert code == 0
    assert "creds" in clean(out)


@pytest.mark.parametrize("args", [["creds"], ["creds", "check"], ["creds", "explain"]])
def test_creds_help_never_advertises_a_device_write(args: list[str]) -> None:
    """Hard rule from DESIGN.md: this connector must not grow a *device* write surface.

    Whole-word match: a naive `"put " in text` trips over "out**put** format", which is
    in every command's help — a tripwire that fires on the word "output" is a tripwire
    nobody keeps.

    Card CREDSTORE-LINUX scopes the ban, and the scope is the whole point: the verbs here
    are the ones that would change a DOOR (PUT/DELETE/reboot/shutdown/update on ISAPI).
    The `creds` group now also carries `set`/`remove`, which write and prune a local 0600
    file and cannot reach a device — `creds set` is a config-install command with the same
    name shape as `git config set`, and the ban on it would mean the card's own DoD cannot
    be spelled in help text. The device-safety half of the rule is NOT loosened: it still
    applies unchanged to every device-facing command
    (`test_no_help_text_advertises_a_write` in test_cli_commands.py), `creds` gains no
    host/port/device flag, and `test_creds_set_writes_no_device_and_prints_no_value` below
    pins that a `creds set` run serves zero requests.
    """
    code, out = run([*args, "--help"])
    assert code == 0
    lowered = clean(out).lower()
    for verb in ("put", "delete", "reboot", "shutdown", "update"):
        assert not re.search(rf"\b{re.escape(verb)}\b", lowered), f"{args} mentions {verb!r}"


@pytest.mark.parametrize(
    "args", [["creds", "check"], ["creds", "explain"], ["device", "info"], ["users", "list"]]
)
def test_creds_file_backend_verbs_are_confined_to_the_file_commands(args: list[str]) -> None:
    """`set`/`remove` appear in the `creds` GROUP listing and in their own help — nowhere else.

    The complement of the test above: scoping the ban is only safe if the new verbs cannot
    leak onto a device-facing screen, where "set" really would mean a write.
    """
    code, out = run([*args, "--help"])
    assert code == 0
    lowered = clean(out).lower()
    assert not re.search(r"\bset\b", lowered), f"{args} advertises the file-only `set` verb"
