"""Doc-citation integrity (card t_2fcf27ad).

Every citation of a file in this repository's ``docs/`` tree, from anywhere in the tracked
tree, must name a path that exists.

Why this test exists. PR #104 de-identified the card docs and moved them under
``docs/internal/``, and the citations did not move with them. Measured at the merge that
followed: 190 citations across 92 files still named the pre-move path — 50 of them the
probe record, the rest the design/spec/reference docs that moved in the same commit. Every
reader (or later agent) who followed "see the probe record" hit a file that is not there.
That is the same quiet doc lie the GC-P09/GC-P12 follow-ups fixed, and no code test can
see it, because the claim sits in a comment.

The convention, decided on the card before the sweep:

    a citation states a location its reader can actually open.

  * an in-repo citation names the tracked path, or the bare filename (which greps to
    exactly one file). A path that does not exist is never acceptable — that is the
    assertion below;
  * a runtime-visible string names no path at all, because the shipped artefact has no
    ``docs/`` directory to resolve one against: ``deploy/Dockerfile`` sends only
    ``pyproject.toml``, ``README.md`` and ``src`` into the image ("the test suite, docs and
    .git are not sent into the image") and ``pyproject.toml`` ships
    ``packages = ["src/gateclerk"]``. Those surfaces name the record in prose instead.
    That is the second assertion;
  * a citation to another repository's documentation is out of scope — this suite cannot
    vouch for a tree it does not own, and rewriting such a mention to a gateclerk path
    would be a different kind of lie. ``docs/SERVICE-INTEGRATION.md`` and
    ``docs/DELEGATED-SETUP.md`` are micro-notify's, which is why they read as dead here
    and are not.

Scope of the first assertion, so it cannot invent failures:

  * ``docs/`` only. A citation to ``tests/…`` names an artefact that may legitimately not
    exist yet — the go-live card specs list the test file each card must add — so it is
    not a claim about the current tree.
  * a token carrying a glob or placeholder (``*``, ``<…>``, ``$…``, ``{…}``) is a sketch
    of a future file, not a pointer to an existing one.
"""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

_EXTENSIONS = (
    "md",
    "py",
    "txt",
    "json",
    "toml",
    "yaml",
    "yml",
    "cfg",
    "ini",
    "sh",
    "sql",
    "csv",
    "xlsx",
    "plist",
    "service",
)

# ``@`` is in the character class because ``deploy/gateclerk-agent@.service`` is a real
# cited unit name.
CITED_DOC_RE = re.compile(
    r"\bdocs/(?P<tail>[A-Za-z0-9_.\-/@]+?\.(?:" + "|".join(_EXTENSIONS) + r"))"
)

# A ``path:168-169`` suffix is part of the citation, not part of the filename.
_LINE_SUFFIX_RE = re.compile(r":\d+(?:[-,]\d+)*$")

# The same citation in DIRECTORY form — a trailing slash and no extension. The regex
# above cannot see it (it demands an extension), which is how the research-brief
# directory (``docs/<old-name>/``) survived its own move under ``docs/internal/``:
# nothing in the suite was looking at that shape. So the shape gets its own assertion
# below — and note the placeholder spelling: a literal dead path in THIS file would be
# caught by the guard it defines, which is the proof the guard reads its own file.
CITED_DOC_DIR_RE = re.compile(r"\bdocs/(?P<tail>[A-Za-z0-9_.\-/@]+/)")

# Sketch markers: a token carrying one is a plan for a file, not a pointer to one.
_SKETCH_CHARS = frozenset("*<>${}")

# The go-live board's certification tables. Both are keyed by a card id and both claim the
# tree already has what they name, so both are in the third assertion's scope.
_GO_LIVE_CARDS = "docs/internal/go-live-finish"
_GO_LIVE_INDEX = f"{_GO_LIVE_CARDS}/INDEX.md"
_CARD_ROW_RE = re.compile(r"^\|\s*(?:GC-P\w+|MN-P\w+)\s*\|")
_BACKTICK_RE = re.compile(r"`([^`\s]+)`")

# The prefixes a repository path can start with here. A runtime-relative name such as
# `status/device-probe.json` is an artefact the agent writes under its own state root and is
# deliberately not matched; a bare name without a slash cannot be a path.
_INDEX_PATH_PREFIXES = ("src/", "scripts/", "docs/", "tests/", "deploy/", "packaging/")

# The go-live card table is the only table whose header runs from `ID` to `Status`, and it is
# the only table whose rows certify a card. The card-id row pattern above cannot tell it apart
# from the file table below it, which is keyed by the same ids, so the table read by the
# operator-row rule is anchored on its header instead — which is itself a control: rename a
# column and that rule says so rather than reading nothing and passing.
_CARD_TABLE_HEADER_RE = re.compile(r"^\|\s*ID\s*\|\s*Title\s*\|.*\|\s*Status\s*\|\s*$")
_CARD_ID_RE = re.compile(r"^(?:GC-P\w+|MN-P\w+)$")

# A card declares its own gate on its BOARD line. Read there and not from the index row,
# because the index row is the surface these rules police.
_GATED_LINE_RE = re.compile(r"^BOARD:.*\bGATED:\s*(?P<gate>[A-Za-z0-9_-]+)", re.MULTILINE)

_EVIDENCE_REL = f"{_GO_LIVE_CARDS}/evidence"
_EVIDENCE_DIR = REPO_ROOT / _EVIDENCE_REL

# Repositories whose documentation this repo legitimately cites. Matched
# case-insensitively in the text surrounding the citation, because the attribution often
# sits on the wrapped line above it. The window is measured, not guessed: across all 13
# such citations the nearest attribution word sits 43 characters away (12 of them within
# 7), so 60 covers the prose with margin while still refusing to exempt a dead citation
# that merely happens to live near the word.
_FOREIGN_REPOS = ("micro-notify", "micro_notify", "micronotify")
_ATTRIBUTION_WINDOW = 60


def _tracked_files() -> list[Path]:
    git_bin = shutil.which("git") or "/usr/bin/git"
    out = subprocess.check_output(  # noqa: S603
        [git_bin, "ls-files", "-z"], cwd=REPO_ROOT, text=True
    ).split("\0")
    return [REPO_ROOT / rel for rel in out if rel and (REPO_ROOT / rel).is_file()]


def _attributed_to_foreign_repo(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - _ATTRIBUTION_WINDOW) : end + _ATTRIBUTION_WINDOW].lower()
    return any(repo in window for repo in _FOREIGN_REPOS)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        # A tracked binary (docs/users-import-template.xlsx) carries no citations, and the
        # public audit makes the same call.
        return ""


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _live_doc_citations(text: str) -> list[tuple[int, str]]:
    """Citations of a ``docs/`` file that claim this tree owns it, as (lineno, path)."""
    found: list[tuple[int, str]] = []
    for match in CITED_DOC_RE.finditer(text):
        raw = f"docs/{match['tail']}"
        if _SKETCH_CHARS & set(raw):
            continue
        if _attributed_to_foreign_repo(text, match.start(), match.end()):
            continue
        found.append((_line_of(text, match.start()), _LINE_SUFFIX_RE.sub("", raw)))
    return found


def test_every_cited_doc_path_exists() -> None:
    """No tracked file may cite a ``docs/`` path that is not in the tree.

    A doc move is a rename *plus* a sweep; this is what makes the sweep non-optional and
    is the whole point of the card.
    """
    dead: list[str] = []
    for path in _tracked_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        for lineno, cited in _live_doc_citations(_read(path)):
            if not (REPO_ROOT / cited).is_file():
                dead.append(f"{rel}:{lineno}: {cited}")
    assert not dead, f"cited doc path(s) do not exist ({len(dead)}): {dead[:30]}"


def _live_doc_directories(text: str) -> list[tuple[int, str]]:
    """Citations of a ``docs/`` DIRECTORY, as (lineno, path-with-trailing-slash)."""
    found: list[tuple[int, str]] = []
    for match in CITED_DOC_DIR_RE.finditer(text):
        raw = f"docs/{match['tail']}"
        if _SKETCH_CHARS & set(raw):
            continue
        if _attributed_to_foreign_repo(text, match.start(), match.end()):
            continue
        found.append((_line_of(text, match.start()), raw))
    return found


def test_every_cited_doc_directory_exists() -> None:
    """A directory citation is a citation: it must name a directory that is there.

    The file-form assertion above needs an extension and so cannot see a directory
    citation (``docs/<name>/``). That blind spot is how the research-brief directory
    stayed cited from the design entry point at its pre-move path, long after it had
    moved under ``docs/internal/``.
    """
    dead: list[str] = []
    for path in _tracked_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        for lineno, cited in _live_doc_directories(_read(path)):
            if not (REPO_ROOT / cited).is_dir():
                dead.append(f"{rel}:{lineno}: {cited}")
    assert not dead, f"cited doc directory(ies) do not exist ({len(dead)}): {dead[:30]}"


def test_decision_notes_name_symbols_not_line_numbers() -> None:
    """A decision note outlives the code it cites; a line number does not.

    The `--state-root` decision note carried eight ``path.py:NNN`` anchors and every one of
    them had drifted — a reader following ``agent_cli.py:1048`` landed in an unrelated
    function, and the rule it stated described the two-arm resolver while the shipped one
    has three conditions. So: no line-number anchor in a decision note, and the state-root
    note in particular must state all three conditions of the resolver it documents.
    """
    anchors: list[str] = []
    for note in sorted((REPO_ROOT / "docs").glob("DECISION-*.md")):
        for lineno, line in enumerate(_read(note).splitlines(), start=1):
            if re.search(r"\.py:\d+", line):
                anchors.append(f"{note.relative_to(REPO_ROOT)}:{lineno}")
    assert not anchors, f"line-number anchor(s) in a decision note: {anchors}"

    state_root_note = (REPO_ROOT / "docs" / "DECISION-STATE-ROOT-DB-PATH.md").read_text(
        encoding="utf-8"
    )
    assert "(root / db_path).exists()" in state_root_note, (
        "the state-root note lost the third condition: a flat store wins over a stale "
        "per-site directory, and an operator who reads only the note guesses it backwards"
    )
    assert "no backlog yet" in state_root_note, (
        "the state-root note lost the sink carve-out: `sink list|remove` report no rows "
        "when the store is absent, they do not exit 2"
    )
    assert "build_site_agent" in state_root_note, (
        "the state-root note lost the writer carve-out: `agent run` creates the store "
        "by design, so the refuse law cannot cover the whole roster"
    )
    assert "Each of those commands" not in state_root_note, (
        "the whole-roster refuse law is back: it was false for 3 of the 8 commands it "
        "named, and it teaches an operator to trust a typo'd --state-root to refuse "
        "loudly on a surface that answers 'nothing there'"
    )


def test_the_probe_records_sit_where_the_citations_say_they_do() -> None:
    """Pin the two probe records, so moving one is a deliberate act, not a surprise.

    These are the files the sweep re-points: 190 citations were naming them at a path
    that had not existed since PR #104.
    """
    assert (REPO_ROOT / "docs" / "internal" / "OBSERVED.md").is_file()
    assert (REPO_ROOT / "docs" / "internal" / "OBSERVED-site-B.md").is_file()


def test_the_go_live_index_names_no_deleted_file() -> None:
    """A certification table may not name a file this tree no longer has.

    The go-live index certifies each card with a row, and the row's last column is read as
    "done" by every later card that names it as a parent. Two of those rows still named the
    image build file, the container healthcheck and an evidence log that one later commit
    deleted together, and the two assertions above cannot see it: a bare filename is out of
    their scope by design, because a card spec may legitimately name the artefact it is
    going to add. A *certification* carries no such licence — it claims the tree already has
    the file — so the certification surface gets its own rule, scoped to the tables that
    carry the claim rather than to one extension, and a table is exactly the shape a
    placeholder cannot hide in: the guard's own prose is not a table.
    """
    rows = [
        (lineno, line)
        for lineno, line in enumerate(_read(REPO_ROOT / _GO_LIVE_INDEX).splitlines(), start=1)
        if _CARD_ROW_RE.match(line)
    ]
    assert rows, "the go-live index no longer has the card rows this guard reads"

    unreachable: list[str] = []
    checked = 0
    for lineno, line in rows:
        for token in _BACKTICK_RE.findall(line):
            if "/" not in token or not token.startswith(_INDEX_PATH_PREFIXES):
                continue
            if _SKETCH_CHARS & set(token):
                continue
            checked += 1
            if not (REPO_ROOT / token).exists():
                unreachable.append(f"line {lineno}: {token}")
    # A table that stops matching is the way this guard goes quietly blind.
    assert checked >= 10, f"only {checked} path(s) read — the table shape drifted"
    assert not unreachable, (
        f"go-live index certifies a path that is not in the tree "
        f"({len(unreachable)}): {unreachable}"
    )


def _card_table_rows() -> list[tuple[int, str, str, str]]:
    """(lineno, card id, gate cell, status cell) for each row of the go-live card table.

    Anchored on the header rather than on the card-id row shape, because the file table
    further down the same page is keyed by the same ids and has different columns. A row of
    any other width is a table that has drifted, and is reported as one.
    """
    lines = _read(REPO_ROOT / _GO_LIVE_INDEX).splitlines()
    header = next(
        (i for i, line in enumerate(lines, start=1) if _CARD_TABLE_HEADER_RE.match(line)), 0
    )
    assert header, "the go-live card table lost the `ID … Status` header this rule anchors on"

    rows: list[tuple[int, str, str, str]] = []
    for lineno in range(header + 1, len(lines) + 1):
        line = lines[lineno - 1]
        if not line.startswith("|"):
            break
        if set(line) <= set("|- "):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        assert len(cells) == 6, (
            f"card-table row at line {lineno} has {len(cells)} cells, not 6 — "
            "a pipe in a title, or the table gained a column"
        )
        assert _CARD_ID_RE.match(cells[0]), (
            f"card-table row at line {lineno} is not keyed by a card id: `{cells[0]}`"
        )
        rows.append((lineno, cells[0], cells[4], cells[5]))
    return rows


def _declared_gate(card_file: Path) -> str:
    """The gate a card declares about itself, read from the card file.

    Read there and not from the index row on purpose: the index row is the surface the rule
    below polices, so a row that relabelled its own gate would be granting itself the
    exemption the rule exists to withhold.
    """
    match = _GATED_LINE_RE.search(_read(card_file))
    assert match, f"{card_file.name} carries no GATED: value on its BOARD line"
    return match["gate"]


def test_an_operator_row_is_not_ok_without_its_record() -> None:
    """`OK` means proven in this tree, and an operator proof has one carrier here.

    Two go-live cards are run by a person, on a machine this repository cannot reach: the
    bench session and the per-site production install. Both cards name a redacted record
    committed under the evidence directory, and both carry an unchecked acceptance item
    saying it must be committed — so the record was planned to land in this tree, and neither
    ever did. Their rows read `UNRECORDED`, and this rule is what keeps that token from
    quietly becoming `OK` again: a status cell may not claim a proof the tree does not hold,
    and the gate is read from the card file so the table cannot buy its own exemption.
    """
    records = sorted(path.name for path in _EVIDENCE_DIR.iterdir())
    assert records, "the go-live evidence directory is empty — this rule has nothing to match"

    rows = _card_table_rows()
    # Three ways this goes quietly blind, each needing its own control: the table stops
    # matching (25 rows read at this head), the card files behind it stop being readable (24
    # of them, the 25th being the split parent), or no row is operator-gated any more (2 are).
    assert len(rows) >= 20, f"only {len(rows)} card row(s) read — the table shape drifted"

    drift: list[str] = []
    unproven: list[str] = []
    gates_read = 0
    operator_rows = 0
    for lineno, card_id, gate_cell, status in rows:
        card_file = REPO_ROOT / _GO_LIVE_CARDS / f"{card_id}.md"
        if not card_file.is_file():
            # One row has no card of its own: the split parent, which exists only to record
            # that the work lives in its subcards, so it declares no gate.
            assert status == "SPLIT", (
                f"line {lineno}: {card_id} has no card file and is not `SPLIT` — "
                "this rule would be reading a gate out of nothing"
            )
            continue
        gates_read += 1
        declared = _declared_gate(card_file)
        if gate_cell != declared:
            drift.append(
                f"line {lineno}: {card_id} — the table says `{gate_cell}`, "
                f"the card says `{declared}`"
            )
            continue
        if "operator" not in declared:
            continue
        operator_rows += 1
        if status.startswith("OK") and not any(name.startswith(f"{card_id}-") for name in records):
            unproven.append(
                f"line {lineno}: {card_id} is `{declared}`-gated and reads `{status}`, "
                f"but no {card_id}-* record is in {_EVIDENCE_REL}/"
            )

    assert not drift, f"index gate cell disagrees with the card ({len(drift)}): {drift}"
    assert gates_read >= 20, (
        f"only {gates_read} card file(s) read — the card files or the table shape drifted "
        "and this rule is now reading nothing"
    )
    assert operator_rows >= 2, (
        f"only {operator_rows} operator-gated row(s) read — the gate pattern drifted "
        "and this rule is now reading nothing"
    )
    assert not unproven, (
        f"operator-gated row(s) certified without a record ({len(unproven)}): {unproven}"
    )


def _runtime_string_literals(source: str) -> list[tuple[int, str]]:
    """Every ``str`` literal in *source* that is not a docstring, with its line number.

    Docstrings are the developer-facing surface (read in the repository, where ``docs/``
    exists) and are allowed to cite a path. A docstring is recognised as the leading
    ``Expr(Constant(str))`` of a module, class or function body — the same rule ``ast``
    uses for ``get_docstring``.
    """
    tree = ast.parse(source)
    docstring_lines: frozenset[int] = frozenset()
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body
        ):
            head = node.body[0]
            if (
                isinstance(head, ast.Expr)
                and isinstance(head.value, ast.Constant)
                and isinstance(head.value.value, str)
            ):
                docstring_lines = docstring_lines | frozenset(
                    range(head.value.lineno, (head.value.end_lineno or head.value.lineno) + 1)
                )
    literals: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.lineno in docstring_lines:
                continue
            literals.append((node.lineno, node.value))
    return literals


def test_runtime_visible_strings_name_no_doc_path() -> None:
    """Nothing the shipped artefact can print may cite a repository path.

    Help text, exception messages and CLI output are read by whoever runs the wheel or the
    container, and neither has a ``docs/`` directory (``deploy/Dockerfile`` copies only
    ``pyproject.toml``, ``README.md`` and ``src``; the wheel ships ``src/gateclerk``). A
    path in that surface is a dead end by construction, so those strings name the record
    in prose — "the device probe record" — and the real path lives in the comment above
    them, where a reader who has the repository will find it.
    """
    offenders: list[str] = []
    for path in sorted((REPO_ROOT / "src" / "gateclerk").rglob("*.py")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        for lineno, literal in _runtime_string_literals(_read(path)):
            match = CITED_DOC_RE.search(literal)
            if match and not _attributed_to_foreign_repo(literal, match.start(), match.end()):
                offenders.append(f"{rel}:{lineno}: {_LINE_SUFFIX_RE.sub('', match.group(0))}")
    assert not offenders, (
        f"runtime-visible string(s) cite a repository doc path ({len(offenders)}): {offenders[:20]}"
    )
