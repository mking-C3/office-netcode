"""Shared fixtures. Tests that break the inventory work on a copy in tmp_path."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from netcode.inventory import Inventory, load_inventory

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def repo() -> Path:
    return REPO


@pytest.fixture(scope="session")
def inv() -> Inventory:
    return load_inventory(REPO)


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    """A writable copy of the repo pieces netcode reads and writes."""
    for name in ("inventory", "templates", "rendered"):
        src = REPO / name
        if src.exists():
            shutil.copytree(src, tmp_path / name)
    return tmp_path


def edit_yaml(path: Path, change) -> None:
    """Load a YAML file, let `change` mutate the data, and write it back."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
