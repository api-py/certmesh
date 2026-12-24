"""Documentation that contradicts the code fails the build."""

from __future__ import annotations

import ast
import re
import runpy
from pathlib import Path

import pytest

from certmesh.config import ENV_KEYS, SECRET_NAMES

ROOT = Path(__file__).parents[2]
PAGES = sorted(
    [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), *(ROOT / "deploy").rglob("*.md")]
)
README = (ROOT / "README.md").read_text()


@pytest.mark.parametrize("script", ["generate_docs.py", "generate_diagrams.py"])
def test_generated_files_are_current(script: str):
    for path, content in runpy.run_path(str(ROOT / "scripts" / script))["files"]().items():
        assert path.read_text() == content, f"run scripts/{script}"


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_links_lead_somewhere(page: Path):
    for target in re.findall(r"\]\(([^)#]+)[^)]*\)", page.read_text()):
        if "://" not in target:
            assert (page.parent / target).exists(), target


def test_every_promise_has_its_test():
    rfc = (ROOT / "docs/rfc/0001-reliability-and-resilience.md").read_text()
    named = set(re.findall(r"`(test_\w+)`", README + rfc))
    existing = {
        node.name
        for path in (ROOT / "tests").rglob("test_*.py")
        for node in ast.walk(ast.parse(path.read_text()))
        if isinstance(node, ast.FunctionDef)
    }
    assert len(named) > 20
    assert named <= existing


def test_variables_in_examples_exist():
    known = {*ENV_KEYS, *SECRET_NAMES, "CM_CONFIG_FILE"}
    for path in (ROOT / "README.md", ROOT / ".env.example"):
        assert set(re.findall(r"\bCM_[A-Z_]+[A-Z]\b", path.read_text())) <= known, path.name
