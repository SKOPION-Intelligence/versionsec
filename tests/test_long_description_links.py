"""The README is also the PyPI long description.

PyPI renders it on its own domain, so a relative link like ``[x](MIGRATION.md)``
resolves to ``https://pypi.org/project/versionsec/MIGRATION.md`` and 404s. GitHub
hides the problem because relative links work there. This locks the README to
absolute canonical URLs so the defect cannot come back silently.

No network access: the check is purely structural.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
BRIDGE_README = ROOT / "packaging" / "forgeguard-bridge" / "README.md"
CANONICAL_BLOB = "https://github.com/SKOPION-Intelligence/versionsec/blob/main/"

# [label](target), ignoring image embeds, which are badges and already absolute.
_LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)]+)\)")
_PORTABLE_SCHEMES = ("https://", "http://", "mailto:", "#")


def _readme_targets(path: Path = README) -> list[str]:
    return _LINK.findall(path.read_text(encoding="utf-8"))


def test_long_description_is_the_readme() -> None:
    """If this ever stops being true the rest of the module guards the wrong file."""
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert config["project"]["readme"] == "README.md"
    bridge_cfg = tomllib.loads(
        (ROOT / "packaging" / "forgeguard-bridge" / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )
    assert bridge_cfg["project"]["readme"] == "README.md"


@pytest.mark.parametrize("doc_path", [README, BRIDGE_README], ids=["main", "bridge"])
def test_no_relative_links_in_long_description(doc_path: Path) -> None:
    relative = [
        t for t in _readme_targets(doc_path) if not t.startswith(_PORTABLE_SCHEMES)
    ]
    assert relative == [], (
        f"These {doc_path.name} links are relative and 404 on pypi.org, which renders the "
        f"same text as the long description: {relative}. Use {CANONICAL_BLOB}<path>."
    )


@pytest.mark.parametrize("doc_path", [README, BRIDGE_README], ids=["main", "bridge"])
def test_repository_documents_use_the_canonical_blob_url(doc_path: Path) -> None:
    """An absolute link to the wrong host is portable but still wrong."""
    repo_docs = [
        t
        for t in _readme_targets(doc_path)
        if t.startswith("https://github.com/SKOPION-Intelligence/versionsec/")
        and t.endswith((".md", "/LICENSE"))
    ]
    assert repo_docs, f"expected {doc_path} to link at least one repository document"
    bad = [t for t in repo_docs if not t.startswith(CANONICAL_BLOB)]
    assert bad == [], f"repository documents must be linked via {CANONICAL_BLOB}: {bad}"


@pytest.mark.parametrize("name", ["MIGRATION.md", "LICENSE", "AUTHORIZED_USE.md"])
def test_key_documents_stay_linked(name: str) -> None:
    """Guard the specific documents a new user is sent to from PyPI."""
    assert f"{CANONICAL_BLOB}{name}" in README.read_text(encoding="utf-8")


@pytest.mark.parametrize("doc_path", [README, BRIDGE_README], ids=["main", "bridge"])
def test_every_linked_repository_document_exists(doc_path: Path) -> None:
    """An absolute link is no good if it points at a file that was renamed away."""
    missing = []
    for target in _readme_targets(doc_path):
        if not target.startswith(CANONICAL_BLOB):
            continue
        relative = target[len(CANONICAL_BLOB) :].split("#", 1)[0]
        if not (ROOT / relative).exists():
            missing.append(relative)
    assert missing == [], (
        f"{doc_path} links to repository paths that do not exist: {missing}"
    )
