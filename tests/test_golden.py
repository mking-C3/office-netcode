"""Golden files: the committed output in rendered/ matches what the inventory renders today,
and the diff command catches drift."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from netcode.cli import app
from netcode.inventory import load_inventory
from netcode.render import diff_matrix, diff_site

runner = CliRunner()


@pytest.mark.parametrize("site", ["HQ-01", "BRANCH-02"])
def test_golden_files_match(inv, site):
    for result in diff_site(inv, site):
        assert result.diff == "", f"{result.path} is stale. Run 'netcode render --all'.\n{result.diff}"


def test_matrix_json_matches(inv):
    result = diff_matrix(inv)
    assert result.diff == "", f"rendered/zones.json is stale. Run 'netcode render --all'.\n{result.diff}"


def test_diff_detects_an_inventory_change(workspace):
    path = workspace / "inventory/sites/HQ-01.yaml"
    path.write_text(
        path.read_text(encoding="utf-8").replace("10.10.40.200", "10.10.40.210"),
        encoding="utf-8",
    )
    changed = [r for r in diff_site(load_inventory(workspace), "HQ-01") if r.diff]
    assert [r.path for r in changed] == ["rendered/HQ-01/fortigate.conf"]
    assert "-                set end-ip 10.10.40.200" in changed[0].diff
    assert "+                set end-ip 10.10.40.210" in changed[0].diff


def test_diff_cli_exit_codes(workspace):
    ok = runner.invoke(app, ["diff", "--all", "--root", str(workspace)])
    assert ok.exit_code == 0, ok.output

    golden = workspace / "rendered/BRANCH-02/fortigate.conf"
    golden.write_text(golden.read_text(encoding="utf-8") + "# hand edit\n", encoding="utf-8")
    bad = runner.invoke(app, ["diff", "--site", "BRANCH-02", "--root", str(workspace), "--markdown"])
    assert bad.exit_code == 1
    assert "### `rendered/BRANCH-02/fortigate.conf`" in bad.output
    assert "-# hand edit" in bad.output
