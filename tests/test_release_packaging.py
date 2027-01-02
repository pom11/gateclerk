"""Tests for `scripts/build_dist.py`, `scripts/smoke_artifact.py`, and Homebrew formula
(cards t_f9254c12 RELEASE-PACKAGING & t_6be29819 SMOKE-BUILD).
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str):
    path = REPO_ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _repo_version() -> str:
    """The release number as the repo states it today — read, never pasted.

    Two test literals once pinned the 0.1.0 era: every future `version = ` bump had
    to edit the tests too, or CI called the bump itself a failure. Parity between
    `pyproject.toml` and `gateclerk.__version__` is `build_dist.verify_version_parity`'s
    own job (it raises); a test may only pin a SHAPE against this.
    """
    import tomllib

    with (REPO_ROOT / "pyproject.toml").open("rb") as fh:
        return tomllib.load(fh)["project"]["version"]


def test_version_single_source_and_build_dist_creates_artifacts_and_formula(
    tmp_path: Path,
) -> None:
    build_dist = _load_script("build_dist.py")
    ver = build_dist.verify_version_parity(REPO_ROOT)
    # Shape + read-from-pyproject, never a pasted literal: a `version = ` bump stays
    # green here (that is the point) while the parity check above still refuses a
    # pyproject/`__version__` mismatch.
    assert re.fullmatch(r"\d+\.\d+\.\d+", ver), ver
    assert ver == _repo_version()

    dist_dir = tmp_path / "dist"
    tap_dir = tmp_path / "tap"
    built = build_dist.build_all(repo_dir=REPO_ROOT, dist_dir=dist_dir, tap_dir=tap_dir)

    assert built["tarball"].is_file()
    assert built["sha256sums"].is_file()
    assert built["formula"].is_file()
    assert (tap_dir / "Formula" / "gateclerk.rb").is_file()

    formula_text = built["formula"].read_text(encoding="utf-8")
    assert "class Gateclerk < Formula" in formula_text
    assert f'version "{ver}"' in formula_text
    assert "{{" not in formula_text

    # Deterministic rebuild produces identical SHA256SUMS
    dist_dir_2 = tmp_path / "dist2"
    built_2 = build_dist.build_all(repo_dir=REPO_ROOT, dist_dir=dist_dir_2)
    assert built["sha256sums"].read_text() == built_2["sha256sums"].read_text()


def test_smoke_artifact_verifies_sha256sums_and_runs_end_to_end(tmp_path: Path) -> None:
    build_dist = _load_script("build_dist.py")
    smoke_mod = _load_script("smoke_artifact.py")

    dist_dir = tmp_path / "dist"
    built = build_dist.build_all(repo_dir=REPO_ROOT, dist_dir=dist_dir)
    verified = smoke_mod.verify_sha256sums(dist_dir)
    assert len(verified) == 4  # tarball + 3 OS zipapps

    target = smoke_mod.detect_host_target()
    report = smoke_mod.smoke_artifact(built[target])
    assert report["version"] == f"gateclerk {_repo_version()}"
    assert report["demo_ok"] is True
    assert report["status_verdict"] in ("ok", "warn")

    # Tampering with an artifact must fail verify_sha256sums before execution
    built[target].write_bytes(built[target].read_bytes() + b"\n# tampered\n")
    with pytest.raises(RuntimeError, match="SHA256 mismatch"):
        smoke_mod.verify_sha256sums(dist_dir)


def test_host_target_assertion_refuses_cross_platform_smoke(monkeypatch, tmp_path) -> None:
    """A portable `.pyz` runs anywhere, so CI must refuse to prove a target on the wrong host."""
    smoke_mod = _load_script("smoke_artifact.py")

    monkeypatch.setattr(smoke_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(smoke_mod.platform, "machine", lambda: "x86_64")
    assert smoke_mod.detect_host_target() == "linux-x86_64"
    # Matching pairing is a no-op that reports the host.
    assert smoke_mod.assert_host_matches_target("linux-x86_64") == "linux-x86_64"

    # The old CI shape: linux-arm64 smoked from the x86_64 runner. Must be a hard error.
    with pytest.raises(RuntimeError, match="refusing to cross-smoke"):
        smoke_mod.assert_host_matches_target("linux-arm64")

    monkeypatch.setattr(smoke_mod.platform, "system", lambda: "Darwin")
    assert smoke_mod.detect_host_target() == "macos-arm64"
    with pytest.raises(RuntimeError, match="refusing to cross-smoke"):
        smoke_mod.assert_host_matches_target("linux-x86_64")


def test_main_refuses_mismatched_target_before_executing(monkeypatch, tmp_path) -> None:
    """`--expect-host-target` failure must happen before the artifact is executed."""
    smoke_mod = _load_script("smoke_artifact.py")
    build_dist = _load_script("build_dist.py")
    dist_dir = tmp_path / "dist"
    build_dist.build_all(repo_dir=REPO_ROOT, dist_dir=dist_dir)

    monkeypatch.setattr(smoke_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(smoke_mod.platform, "machine", lambda: "x86_64")

    def _boom(*args, **kwargs):  # pragma: no cover - must never run
        raise AssertionError("artifact executed despite host/target mismatch")

    monkeypatch.setattr(smoke_mod, "smoke_artifact", _boom)

    with pytest.raises(RuntimeError, match="refusing to cross-smoke"):
        smoke_mod.main(
            [
                "--dist-dir",
                str(dist_dir),
                "--target",
                "linux-arm64",
                "--expect-host-target",
                "linux-arm64",
            ]
        )


def test_print_checks_emits_sha256sum_verdict_lines(tmp_path, capsys) -> None:
    build_dist = _load_script("build_dist.py")
    smoke_mod = _load_script("smoke_artifact.py")

    dist_dir = tmp_path / "dist"
    build_dist.build_all(repo_dir=REPO_ROOT, dist_dir=dist_dir)
    verified = smoke_mod.verify_sha256sums(dist_dir)

    smoke_mod.print_sha256_check_lines(dist_dir, verified)
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 4
    digests = {}
    for line in lines:
        digest, name_verdict = line.split("  ", 1)
        name, _, verdict = name_verdict.rpartition(": ")
        assert verdict == "OK", line
        assert len(digest) == 64, line
        digests[name] = digest
    assert digests[f"gateclerk-{_repo_version()}-linux-arm64.pyz"] == smoke_mod.sha256_of(
        dist_dir / f"gateclerk-{_repo_version()}-linux-arm64.pyz"
    )


def _guard_base_workflow() -> str:
    return (
        "name: release\non:\n  workflow_dispatch:\npermissions:\n  contents: read\n"
        "jobs:\n  x:\n    steps:\n      - run: uv run python scripts/build_dist.py "
        "--dist-dir dist\n"
    )


def test_release_workflow_guard_rejects_publishing_steps(tmp_path) -> None:
    """The workflow's own guard step must go red if a publishing step is ever added."""
    guard = _load_script("ci_proof_guard.py")
    workflow = tmp_path / "release.yml"

    workflow.write_text(_guard_base_workflow(), encoding="utf-8")
    assert guard.check_workflow(workflow) == []

    cases = (
        ("gh release creat", "      - run: gh release create v1.0.0 dist/*\n"),
        ("upload-release-asset", "      - uses: actions/upload-release-asset@v1\n"),
        ("release-action", "      - uses: ncipollo/release-action@v1\n"),
        ("create-release", "      - uses: softprops/create-release@v1\n"),
        ("push --tags", "      - run: git push --tags\n"),
        ("--tap-dir", "      - run: python scripts/build_dist.py --tap-dir ../homebrew-tap\n"),
    )
    for fragment, payload in cases:
        # Fresh base each iteration: a violation must be attributable to THIS payload.
        workflow.write_text(_guard_base_workflow() + payload, encoding="utf-8")
        violations = guard.check_workflow(workflow)
        assert violations, f"guard missed {fragment!r}"
        assert any(fragment in v for v in violations), f"{fragment}: {violations}"


def test_release_workflow_guard_rejects_write_permissions(tmp_path) -> None:
    guard = _load_script("ci_proof_guard.py")
    workflow = tmp_path / "release.yml"
    workflow.write_text(
        "name: release\non:\n  workflow_dispatch:\npermissions:\n  contents: write\n"
        "jobs:\n  x:\n    steps:\n      - run: echo build\n",
        encoding="utf-8",
    )
    violations = guard.check_workflow(workflow)
    assert any("write permission" in v for v in violations)


def test_shipped_release_workflow_satisfies_its_own_guard() -> None:
    """The committed workflow must pass the guard it runs as a step (self-consistency)."""
    guard = _load_script("ci_proof_guard.py")
    workflow = REPO_ROOT / ".github" / "workflows" / "release.yml"
    assert guard.check_workflow(workflow) == []


def test_shipped_release_workflow_proves_every_target_on_its_own_runner() -> None:
    """Each build_dist TARGET must appear in the matrix with a distinct runner, and the
    matrix must pair it to the runner via --expect-host-target (no cross-smoking)."""
    build_dist = _load_script("build_dist.py")
    text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    runners: dict[str, list[str]] = {}
    for block in re.findall(r"- os: (\S+)\s*\n\s*target: (\S+)", text):
        runners.setdefault(block[1], []).append(block[0])
    assert set(runners) == set(build_dist.TARGETS), (
        f"matrix targets {sorted(runners)} != build_dist TARGETS {sorted(build_dist.TARGETS)}"
    )
    for target, os_list in runners.items():
        assert len(os_list) == 1, f"{target} mapped to more than one runner: {os_list}"

    assert text.count("--expect-host-target") >= 1, "matrix does not pin runner<->target"
    assert "actions/upload-artifact@v4" in text
    assert "name: dist-${{ matrix.target }}" in text


# ---------------------------------------------------------------------------
# audit F-07: the formula template's dependency closure is derived from uv.lock,
# and nothing may silently drift from it. `brew install` pip-installs exactly
# these `resource` blocks into the venv before installing the gateclerk tarball,
# so any pin that differs from the lock CI installed is a dependency set no CI
# has ever verified. These guards re-derive the closure from the lock itself.
# ---------------------------------------------------------------------------

FORMULA_TEMPLATE = REPO_ROOT / "packaging" / "Formula" / "gateclerk.rb.tmpl"
UV_LOCK = REPO_ROOT / "uv.lock"

#: Names the template may pin although the lock carries no sdist for them
#: (wheel-only packages have no source tarball to reproduce here). The lock as
#: it stands has no such package; the consistency tests below refuse an
#: allowlist entry that no longer earns its place, so it can never rot into a
#: way to hide a pin that drifted.
WHEEL_ONLY_PINS: frozenset[str] = frozenset()


def _parse_lock_deps(block: str) -> list[str]:
    """Dependency names of one lock block; markers (`python_full_version …`) are ignored.

    The formula builds one venv for macOS/Linux users, so a platform- or
    version-marked dependency is still a real dependency of the closure and is
    kept. Entries like `{ name = "x", extra = "y" }` are excluded — uv resolves
    those only when the extra is requested, and the formula requests none.
    """
    marker = block.find("dependencies = [")
    if marker == -1:
        return []
    return [
        m.group(1)
        for m in re.finditer(r'\{ name = "([^"]+)"([^}]*)\}', block[marker:].split("]")[0])
        if "extra" not in m.group(2)
    ]


def _lock_packages() -> dict[str, dict[str, object]]:
    """Every `[[package]]` in uv.lock: version, sdist url/hash (or None), deps."""
    text = UV_LOCK.read_text(encoding="utf-8")
    packages: dict[str, dict[str, object]] = {}
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'name = "([^"]+)"', block)
        version = re.search(r'version = "([^"]+)"', block)
        assert name and version, f"unparseable lock block: {block[:60]!r}"
        sdist = re.search(r'sdist = \{ url = "([^"]+)", hash = "sha256:([0-9a-f]{64})"', block)
        packages[name.group(1)] = {
            "version": version.group(1),
            "url": sdist.group(1) if sdist else None,
            "sha256": sdist.group(2) if sdist else None,
            "deps": _parse_lock_deps(block),
        }
    assert packages, "uv.lock parsed to zero packages"
    return packages


def _runtime_closure(packages: dict[str, dict[str, object]]) -> set[str]:
    """Names reachable from `[project].dependencies` through the lock graph."""
    import tomllib

    with (REPO_ROOT / "pyproject.toml").open("rb") as fh:
        roots = tomllib.load(fh)["project"]["dependencies"]
    queue = [
        re.split(r"[<>=!~;\[]", req)[0].strip().lower() for req in roots
    ]  # PEP 508 requirement -> lock name
    for name in queue:
        assert name in packages, f"pyproject dependency {name!r} is absent from uv.lock"
    closure: set[str] = set()
    while queue:
        name = queue.pop()
        if name in closure or name not in packages:
            continue
        closure.add(name)
        queue.extend(packages[name]["deps"])  # type: ignore[arg-type]
    return closure


def _split_sdist_file(url: str) -> tuple[str, str]:
    """Split a lock sdist url's tail into (file stem, version).

    PEP 625 shapes the file as `{normalized_name}-{version}.tar.gz`; the last
    dash separates the version, so a prefix match pins name and version at once.
    """
    tail = url.rsplit("/", 1)[-1].removesuffix(".tar.gz")
    stem, _, version = tail.rpartition("-")
    assert stem and version, f"unexpected sdist file name: {tail}"
    return stem, version


def _formula_resources(template: Path = FORMULA_TEMPLATE) -> dict[str, dict[str, str]]:
    """Template resources -> {expected_file, version, url, sha256}.

    Name + version + sha256 come out of the block exactly as `brew` sees them;
    `expected_file` is the PEP 625 stem the lock demands for this name, so a
    copy-pasted tarball from a neighbouring package fails at the name too.
    """
    text = template.read_text(encoding="utf-8")
    found: dict[str, dict[str, str]] = {}
    for match in re.finditer(
        r'resource "([^"]+)" do\n'
        r'\s+url "(https://files\.pythonhosted\.org/packages/[^"]+\.tar\.gz)"\n'
        r'\s+sha256 "([0-9a-f]{64})"\n'
        r"\s+end",
        text,
    ):
        name, url, sha256 = match.groups()
        assert name not in found, f"duplicate resource block for {name!r}"
        _stem, version = _split_sdist_file(url)  # the stem is pinned via expected_file vs lock
        found[name] = {
            # PEP 625: the sdist file is named after the *normalized* name —
            # runs of -_. collapse to a single underscore, lowercased.
            "expected_file": re.sub(r"[-_.]+", "_", name).lower(),
            "version": version,
            "url": url,
            "sha256": sha256,
        }
    assert found, "no resource blocks parsed out of the formula template"
    # Coverage self-check: every declared block must have been consumed. The
    # set-diff arms cannot see an unread phantom — it never enters `resources`
    # — so a block this parser cannot read is an unwatched pin, not a red.
    decls = re.findall(r'resource "([^"]+)" do', text)
    assert len(decls) == len(found), (
        f"{len(decls)} resource blocks declared but only {len(found)} parsed "
        f"{sorted(set(decls) - set(found))} — a block this parser cannot read "
        "is a pin no guard is watching"
    )
    return found


def _drifted_names(
    resources: dict[str, dict[str, str]],
    packages: dict[str, dict[str, object]],
    closure: set[str],
) -> list[str]:
    """Names whose template pin disagrees with the lock, across every dimension."""
    drifted: list[str] = []

    def drift(name: str, why: str) -> None:
        message = f"{name}: {why}"
        print(message)
        drifted.append(name)

    for name in sorted(closure - set(resources)):
        drift(name, "locked runtime dependency missing from the template")
    for name in sorted(set(resources) - closure):
        drift(name, "template pins a package that is not in the locked runtime closure")
    for name, pinned in sorted(resources.items()):
        if name not in packages or name not in closure:
            continue  # already named above
        entry_url, entry_sha = packages[name]["url"], packages[name]["sha256"]
        if entry_url is None:
            if name not in WHEEL_ONLY_PINS:
                drift(
                    name,
                    "lock has no sdist for this pin and it is not in WHEEL_ONLY_PINS "
                    "(this reader parses only uv's inline sdist table — an array-shaped "
                    "sdist in the lock also reads as none, so check the lock's shape "
                    "before believing this arm)",
                )
            continue
        lock_stem, lock_version = _split_sdist_file(entry_url)
        if pinned["expected_file"] != lock_stem:
            drift(name, f"pinned tarball is {pinned['expected_file']}-*, lock wants {lock_stem}-*")
        elif pinned["version"] != lock_version:
            drift(
                name,
                f"template pins {pinned['version']}, uv.lock resolves {lock_version}",
            )
        elif pinned["url"] != entry_url:
            drift(name, "url path does not match the lock's sdist url verbatim")
        elif pinned["sha256"] != entry_sha:
            drift(name, "sha256 does not match the lock's sdist hash")
    return drifted


def test_formula_template_resources_match_uv_lock() -> None:
    """audit F-07: every resource pin is exactly the lock's sdist, name, version and hash."""
    packages = _lock_packages()
    drifted = _drifted_names(_formula_resources(), packages, _runtime_closure(packages))
    assert not drifted, f"formula drifted from uv.lock: {drifted}"


def test_wheel_only_allowlist_stays_minimally_earned() -> None:
    """An allowlist entry is only fair while the lock really lacks that package's sdist."""
    packages = _lock_packages()
    stale = sorted(
        name for name in WHEEL_ONLY_PINS if packages.get(name, {}).get("url") is not None
    )
    assert not stale, f"uv.lock now carries sdists for {stale} — drop them from WHEEL_ONLY_PINS"


def test_formula_lock_guard_attributes_each_drift(tmp_path) -> None:
    """The guard must bite per name — proof: revert one pin at a time, expect only it named.

    Each mutant edits exactly one resource block of a template copy; `_drifted_names`
    must name exactly that package. This is the guard's own teeth, so a future edit
    that blunts the comparison cannot leave the suite green.
    """
    original = FORMULA_TEMPLATE.read_text(encoding="utf-8")
    packages = _lock_packages()
    closure = _runtime_closure(packages)

    def mutant_file(text: str) -> Path:
        path = tmp_path / "gateclerk.rb.tmpl"
        path.write_text(text, encoding="utf-8")
        return path

    def drifted_if(text: str) -> list[str]:
        return _drifted_names(_formula_resources(mutant_file(text)), packages, closure)

    # Control: the shipped template is clean.
    assert drifted_if(original) == []

    # Mutant 1: an old version returns (the typer 0.15.1 shape from audit F-07).
    typer_line = re.search(
        r'(resource "typer" do\n\s+url "https://files\.pythonhosted\.org/packages/)[^"]+(typer-)[^"]*(")',
        original,
    )
    assert typer_line
    mutant = original.replace(
        typer_line.group(0),
        typer_line.group(1)
        + "x" * 64
        + "/"
        + typer_line.group(2)
        + "0.15.1.tar.gz"
        + typer_line.group(3),
        1,
    )
    assert drifted_if(mutant) == ["typer"]

    # Mutant 2: a flipped hex digit in one sha256.
    first_sha = re.search(r'(sha256 ")([0-9a-f])([0-9a-f]{63})"', original)
    assert first_sha
    flipped = "0" if first_sha.group(2) != "0" else "1"
    mutant = original.replace(
        first_sha.group(0), first_sha.group(1) + flipped + first_sha.group(3) + '"', 1
    )
    assert drifted_if(mutant) == ["annotated-doc"]

    # Mutant 3: a pin for a package the lock no longer resolves (the phantom click).
    mutant = original.replace(
        '  resource "anyio" do\n',
        '  resource "click" do\n'
        '    url "https://files.pythonhosted.org/packages/96/d3/'
        'f04c7bfcf5c1862a2a5b845c6b2b360488cf47af55dfa79c98f6a6bf98b5/click-8.1.7.tar.gz"\n'
        '    sha256 "ca9853ad459e787e2192211578cc907e7594e294c7ccc834310722b41b9ca6de"\n'
        "  end\n\n"
        '  resource "anyio" do\n',
        1,
    )
    assert drifted_if(mutant) == ["click"]

    # Mutant 4: a locked dependency silently dropped from the template.
    mutant = re.sub(r'\n  resource "h11" do\n(?:.*\n)*?  end\n', "\n", original, count=1)
    assert drifted_if(mutant) == ["h11"]

    # Mutant 5: a resource block this parser cannot read — here a closure member
    # re-pointed at its wheel. Unread blocks never enter `resources`, so no
    # comparison arm can see them; only the parse's own coverage check can, and
    # it must refuse by name. This is the phantom-click escape shape.
    wheel_mutant = re.sub(
        r'(resource "httpx" do\n\s+url ")([^"]+\.tar\.gz)(")',
        lambda m: m.group(1) + m.group(2).replace(".tar.gz", "-py3-none-any.whl") + m.group(3),
        original,
        count=1,
    )
    assert wheel_mutant != original, "no httpx sdist url found to swap for a wheel"
    with pytest.raises(
        AssertionError, match=r"15 resource blocks declared but only 14 parsed \['httpx'\]"
    ):
        _formula_resources(mutant_file(wheel_mutant))
