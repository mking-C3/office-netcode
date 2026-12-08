"""Command line behavior: exit codes and messages a person or CI job relies on."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from netcode.cli import app
from tests.conftest import edit_yaml

runner = CliRunner()


def test_validate_ok(repo):
    result = runner.invoke(app, ["validate", "--root", str(repo)])
    assert result.exit_code == 0, result.output
    assert "OK: 10 zones" in result.output


def test_validate_reports_file_and_problem(workspace):
    def change(d):
        d["vlans"][0]["zone"] = "lobby"

    edit_yaml(workspace / "inventory/sites/HQ-01.yaml", change)
    result = runner.invoke(app, ["validate", "--root", str(workspace)])
    assert result.exit_code == 1
    assert "inventory/sites/HQ-01.yaml: VLAN CORP: unknown zone 'lobby'" in result.output


def test_validate_reports_design_rule_breaks(workspace):
    def change(d):
        d["rules"].append(
            {
                "from": "guest",
                "to": "mtr",
                "action": "allow",
                "services": ["HTTPS"],
                "rationale": "Visitors cast to the room display.",
            }
        )

    edit_yaml(workspace / "inventory/zones.yaml", change)
    result = runner.invoke(app, ["validate", "--root", str(workspace)])
    assert result.exit_code == 1
    assert "guest may only reach the internet" in result.output


def test_render_to_stdout(repo):
    result = runner.invoke(app, ["render", "--site", "HQ-01", "--root", str(repo), "--stdout"])
    assert result.exit_code == 0
    assert 'set hostname "HQ-01-FGT-01"' in result.output
    assert "config switch-controller managed-switch" in result.output


def test_render_writes_files(repo, tmp_path):
    result = runner.invoke(app, ["render", "--all", "--root", str(repo), "--out", str(tmp_path)])
    assert result.exit_code == 0, result.output
    for site in ("HQ-01", "BRANCH-02"):
        assert (tmp_path / site / "fortigate.conf").is_file()
        assert (tmp_path / site / "fortiswitch.conf").is_file()
    assert json.loads((tmp_path / "zones.json").read_text(encoding="utf-8"))["zones"]


def test_unknown_site(repo):
    result = runner.invoke(app, ["render", "--site", "HQ-99", "--root", str(repo), "--stdout"])
    assert result.exit_code == 2
    assert "unknown site 'HQ-99'" in result.output


def test_site_or_all_is_required(repo):
    result = runner.invoke(app, ["diff", "--root", str(repo)])
    assert result.exit_code == 2


def test_export_matrix(repo, tmp_path):
    out = tmp_path / "zones.json"
    result = runner.invoke(app, ["export-matrix", "--root", str(repo), "--out", str(out)])
    assert result.exit_code == 0
    assert out.read_text(encoding="utf-8") == (repo / "rendered/zones.json").read_text(encoding="utf-8")


def test_export_vars_matches_rendered_policy(repo, tmp_path):
    out = tmp_path / "HQ-01.json"
    result = runner.invoke(app, ["export-vars", "--site", "HQ-01", "--root", str(repo), "--out", str(out)])
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text(encoding="utf-8"))
    rendered = (repo / "rendered/HQ-01/fortigate.conf").read_text(encoding="utf-8")
    for policy in data["fgt_policies"]:
        assert f'    edit {policy["policyid"]}\n        set name "{policy["name"]}"' in rendered
    assert all("secret" not in r for r in data["fgt_radius_servers"])
    assert data["fsw_security_policies"][0]["mac_auth_bypass"] == "enable"
