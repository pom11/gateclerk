"""Public repository: no AI-assistant names in any tracked file.

The names are assembled from fragments so this file never carries them.
Write "the reviewer" instead. CI also checks each PR's title, body and
commit messages (.github/workflows/ci.yml, "AI-name guard" step).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
AI_NAME_RE = re.compile("cl" + "aude", re.IGNORECASE)


def test_tracked_tree_has_no_ai_assistant_names() -> None:
    git_bin = shutil.which("git") or "/usr/bin/git"
    files = subprocess.check_output(  # noqa: S603
        [git_bin, "ls-files"], cwd=REPO_ROOT, text=True
    ).splitlines()
    hits = [f"{rel} (file name)" for rel in files if AI_NAME_RE.search(rel)]
    for rel in files:
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        lines = text.splitlines()
        hits += [f"{rel}:{n}" for n, line in enumerate(lines, 1) if AI_NAME_RE.search(line)]
    message = "AI-assistant name in a public repo (write 'the reviewer'):\n"
    assert not hits, message + "\n".join(hits)
