"""ROADMAP must not understate what is in the tree.

Why this exists: the E1 (enrollment migration) items stayed `- [ ]` after the whole
subsystem merged — the bundle/export, probe, diff engine, write foundation, cards phase,
faces phase and the CLI wiring all ship as `src/gateclerk/migrate_*.py` with a
`tests/test_e1_*.py` each. A roadmap that reads "not built" is not a cosmetic problem
here: the next release note, and anyone deciding whether a write path is safe to point at
a production door, reads this file.

The rule is one-directional on purpose. Ticking a box is cheap and this test only bites
when the code is already in the tree — deleting a module is how you legitimately reopen
an item.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "gateclerk"

#: The module each E1 item ships in. Not a guess: each one is imported by the
#: `tests/test_e1_*.py` suite named after it.
E1_SHIPPED_IN = {
    "E1-01": "migrate_export.py",
    "E1-02": "migrate_diff.py",
    "E1-03": "migrate_probe.py",
    "E1-04": "migrate_write.py",
    "E1-05": "migrate_write_cards.py",
    "E1-06": "migrate_faces.py",
    "E1-07": "migrate_cmds.py",
}


def _unchecked_roadmap_items() -> set[str]:
    text = (ROOT / "ROADMAP.md").read_text(encoding="utf-8")
    return set(re.findall(r"- \[ \] (E1-\d+)", text))


def test_roadmap_ticks_every_e1_item_whose_code_is_in_the_tree() -> None:
    stale = sorted(
        item
        for item in _unchecked_roadmap_items()
        if item in E1_SHIPPED_IN and (SRC / E1_SHIPPED_IN[item]).is_file()
    )
    assert not stale, (
        f"ROADMAP still lists {stale} as unbuilt while their modules ship under "
        f"src/gateclerk/ — tick the box or delete the module"
    )


def test_the_map_covers_every_e1_item_the_roadmap_lists() -> None:
    """A new E1-nn item is a deliberate act: add its module here, or the map rots."""
    text = (ROOT / "ROADMAP.md").read_text(encoding="utf-8")
    listed = set(re.findall(r"(?:- \[[ x]\] )?(E1-\d+)", text))
    unknown = sorted(item for item in listed if item not in E1_SHIPPED_IN)
    assert not unknown, f"E1 item(s) with no entry in E1_SHIPPED_IN: {unknown}"
