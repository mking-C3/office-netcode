"""Schema validation: the real inventory loads, and broken inputs fail with clear messages."""

from __future__ import annotations

import pytest

from netcode.inventory import InventoryError, load_inventory
from tests.conftest import edit_yaml


def problems_after(workspace, relpath, change) -> str:
    edit_yaml(workspace / relpath, change)
    with pytest.raises(InventoryError) as exc:
        load_inventory(workspace)
    return "\n".join(exc.value.problems)


def test_real_inventory_loads(inv):
    assert set(inv.sites) == {"HQ-01", "BRANCH-02"}
    assert len(inv.policy.zones) == 10


def test_every_site_vlan_maps_to_a_known_zone(inv):
    zone_ids = {z.id for z in inv.policy.zones}
    for site in inv.sites.values():
        assert {v.zone for v in site.vlans} <= zone_ids


def test_duplicate_vlan_id(workspace):
    def change(d):
        d["vlans"][1]["id"] = d["vlans"][0]["id"]

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "inventory/sites/HQ-01.yaml" in msg
    assert "duplicate VLAN ids" in msg


def test_public_address_on_a_vlan_is_rejected(workspace):
    def change(d):
        d["vlans"][0]["subnet"] = "8.8.8.0/24"
        d["vlans"][0]["dhcp"] = {"start": "8.8.8.100", "end": "8.8.8.200"}

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "RFC 1918" in msg


def test_wan_must_use_documentation_range(workspace):
    def change(d):
        d["fortigate"]["wan"]["address"] = "100.64.0.2/30"
        d["fortigate"]["wan"]["gateway"] = "100.64.0.1"

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "RFC 5737" in msg


def test_dhcp_range_cannot_include_gateway(workspace):
    def change(d):
        d["vlans"][0]["dhcp"]["start"] = "10.10.10.1"

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "includes the gateway" in msg


def test_dhcp_range_outside_subnet(workspace):
    def change(d):
        d["vlans"][0]["dhcp"]["end"] = "10.10.11.20"

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "outside 10.10.10.0/24" in msg


def test_overlapping_subnets(workspace):
    def change(d):
        d["vlans"][1]["subnet"] = "10.10.10.0/25"
        d["vlans"][1]["dhcp"] = {"start": "10.10.10.10", "end": "10.10.10.20"}

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "overlap" in msg


def test_unknown_zone_on_vlan(workspace):
    def change(d):
        d["vlans"][0]["zone"] = "lobby"

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "unknown zone 'lobby'" in msg


def test_unknown_port_profile(workspace):
    def change(d):
        d["switches"][0]["ports"][0]["profile"] = "trunk-everything"

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "unknown port profile 'trunk-everything'" in msg


def test_overlapping_switch_ports(workspace):
    def change(d):
        d["switches"][0]["ports"][1]["range"] = "port20-port30"

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "port20" in msg


def test_profile_needs_its_vlan_at_the_site(workspace):
    def change(d):
        d["switches"][0]["ports"][0]["range"] = "port1-port21"
        d["switches"][0]["ports"].append({"range": "port22", "profile": "dante"})

    msg = problems_after(workspace, "inventory/sites/BRANCH-02.yaml", change)
    assert "needs VLAN DANTE" in msg


def test_site_name_must_match_file(workspace):
    def change(d):
        d["site"] = "HQ-99"

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "must match the file name" in msg


def test_unknown_field_is_rejected(workspace):
    def change(d):
        d["vlans"][0]["colour"] = "blue"

    msg = problems_after(workspace, "inventory/sites/HQ-01.yaml", change)
    assert "colour" in msg


def test_allow_rule_without_services(workspace):
    def change(d):
        d["rules"][0].pop("services")

    msg = problems_after(workspace, "inventory/zones.yaml", change)
    assert "must list the services" in msg


def test_rule_without_rationale(workspace):
    def change(d):
        d["rules"][0]["rationale"] = ""

    msg = problems_after(workspace, "inventory/zones.yaml", change)
    assert "rationale" in msg


def test_all_service_is_rejected(workspace):
    def change(d):
        d["rules"][0]["services"] = ["ALL"]

    msg = problems_after(workspace, "inventory/zones.yaml", change)
    assert "ALL service is not allowed" in msg


def test_rule_with_unknown_service(workspace):
    def change(d):
        d["rules"][0]["services"] = ["TELNET"]

    msg = problems_after(workspace, "inventory/zones.yaml", change)
    assert "unknown service 'TELNET'" in msg


def test_inbound_internet_allow_is_rejected(workspace):
    def change(d):
        d["rules"].append(
            {
                "from": "internet",
                "to": "security",
                "action": "allow",
                "services": ["HTTPS"],
                "rationale": "Remote camera viewing from anywhere.",
            }
        )

    msg = problems_after(workspace, "inventory/zones.yaml", change)
    assert "no inbound allow rules from the internet" in msg


def test_two_rules_for_one_pair(workspace):
    def change(d):
        d["rules"].append(dict(d["rules"][0]))

    msg = problems_after(workspace, "inventory/zones.yaml", change)
    assert "only one rule per zone pair" in msg


def test_bad_port_spec(workspace):
    def change(d):
        d["services"][-1]["ports"] = "88883"

    msg = problems_after(workspace, "inventory/zones.yaml", change)
    assert "out of bounds" in msg
