"""The production runbook may only name deploy paths this tree actually has.

Why this test exists. The container deploy surface was deleted at ``1b976ce`` —
the image build file, the compose file, the container guide and the container
healthcheck all went in that one commit — but the operator-facing runbook kept
telling an operator to start, exec into and tail those containers against a
compose file that was no longer in the tree. A runbook command that references a
deleted manifest is worse than a missing section: it reads as verified
(``verified against the merged file`` was literally one of its labels) and a
reader has no way to check it.

Scope, and why it is just this one file. A tree-wide "every cited ``deploy/``
path exists" assertion was measured first and rejected: to pass it would need
exemptions on day one — the audit record cites the deleted files with line
numbers *as history* (rewriting it would be rewriting the audit), the existing
citation guard names one of them in its own docstring as the rationale for a
rule, and the retired card specs keep their bodies as the record under a
RETIRED banner. A guard that needs a waiver list on day one polices nothing.
The runbook is the one document whose citations are *instructions*: a path it
names must exist today, no historical licence. So the assertion is scoped
tightly and carries ZERO exemptions — no foreign-repo window, no waiver set.
That also means the proximity-exemption hazard proven on the sibling guard
(an attribution word near a citation wrongly clearing it) cannot exist here.

The second assertion covers the other half of the same lie. A deleted manifest
is only half of what made those blocks runnable; the commands themselves were
the runnable half, so no container command form may survive in this file at
all, with or without a path beside it.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

RUNBOOK = REPO_ROOT / "docs" / "internal" / "PROD-GO-LIVE.md"

# ``@`` is in the character class for the same reason the sibling guard keeps it:
# ``deploy/gateclerk-agent@.service`` is a real cited unit name. Unlike the
# sibling's file-form pattern this one demands no extension — the image build
# file has none, and an extension-gated pattern would have been blind to
# exactly the class of citation that rotted here.
CITED_DEPLOY_RE = re.compile(r"\bdeploy/(?P<tail>[A-Za-z0-9_.@\-]+)")

# A sentence-final period is prose, not part of the path.
_TRAILING_DOT_RE = re.compile(r"\.+$")

# The runbook is dense with systemd and launchd commands that must stay; the
# forbidden shape is specifically a docker verb about to act on something.
# Lowercase only, on purpose: the two sentences that legitimately discuss the
# platform ("Alpine in a Docker container") name it as a platform, not a command.
CONTAINER_COMMAND_RE = re.compile(
    r"\bdocker\s+(?:compose|build|run|exec|inspect|ps|up|down|start|stop|restart|logs|rm|rmi)\b"
)


def _runbook_text() -> str:
    return RUNBOOK.read_text(encoding="utf-8")


def _deploy_citations(text: str) -> list[tuple[int, str]]:
    """Every concrete ``deploy/`` path cited by the runbook, as (lineno, path)."""
    found: list[tuple[int, str]] = []
    for match in CITED_DEPLOY_RE.finditer(text):
        token = _TRAILING_DOT_RE.sub("", match["tail"])
        if not token:
            continue
        lineno = text.count("\n", 0, match.start()) + 1
        found.append((lineno, f"deploy/{token}"))
    return found


def test_runbook_names_only_existing_deploy_paths() -> None:
    """No command or citation in the runbook may name a ``deploy/`` file that is gone.

    The liveness floor is the blindness control: the pattern reading zero
    citations is indistinguishable from a clean runbook unless the count is
    asserted, and a runbook that stopped citing ``deploy/`` at all would be a
    runbook that stopped being this runbook.
    """
    dead: list[str] = []
    checked = 0
    for lineno, cited in _deploy_citations(_runbook_text()):
        checked += 1
        if not (REPO_ROOT / cited).is_file():
            dead.append(f"line {lineno}: {cited}")
    assert checked >= 10, (
        f"the runbook yielded only {checked} deploy/ citation(s); the citation "
        "pattern drifted and this test is reading nothing"
    )
    assert not dead, f"runbook cites deploy path(s) that do not exist: {dead}"


def test_runbook_carries_no_container_commands() -> None:
    """No runnable container command survives in the operator runbook.

    The deleted manifest made those blocks point at nothing; the commands are
    what would have *run* if an operator pasted them anywhere a runtime still
    existed. Both halves of the lie are policed: the path (assertion above) and
    the verb (here).
    """
    hits = [
        f"line {lineno}: {line.strip()}"
        for lineno, line in enumerate(_runbook_text().splitlines(), start=1)
        if CONTAINER_COMMAND_RE.search(line)
    ]
    assert not hits, f"runbook carries runnable container command(s): {hits}"
