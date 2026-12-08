"""Rendering: the generated FortiOS CLI contains what the design promises."""

from __future__ import annotations

import json
import re

import pytest

from netcode.render import render_matrix, render_site


@pytest.fixture(scope="module")
def hq(inv):
    return render_site(inv, "HQ-01")


@pytest.fixture(scope="module")
def branch(inv):
    return render_site(inv, "BRANCH-02")


def block(text: str, header: str) -> str:
    """Return one 'config ... end' block, matched by its first line."""
    start = text.index(header)
    depth = 0
    for m in re.finditer(r"^\s*(config |end$)", text[start:], re.M):
        depth += 1 if m.group(1).startswith("config") else -1
        if depth == 0:
            return text[start : start + m.end()]
    raise AssertionError(f"unterminated block {header}")


def edits(config_block: str) -> list[str]:
    return re.findall(r'^ {4}edit "?([^"\n]+)"?$', config_block, re.M)


def test_rendering_is_deterministic(inv, hq):
    assert render_site(inv, "HQ-01") == hq


def test_config_blocks_balance(hq, branch):
    for text in list(hq.values()) + list(branch.values()):
        opens = len(re.findall(r"^\s*config ", text, re.M))
        ends = len(re.findall(r"^\s*end$", text, re.M))
        assert opens == ends
        assert len(re.findall(r"^\s*edit ", text, re.M)) == len(re.findall(r"^\s*next$", text, re.M))


def test_one_vlan_interface_per_inventory_vlan(inv, hq):
    site = inv.site("HQ-01")
    for v in site.vlans:
        assert f'edit "{v.name}"' in hq["fortigate.conf"]
        assert f"set vlanid {v.id}" in hq["fortigate.conf"]


def test_only_management_vlan_allows_admin_access(hq):
    interfaces = block(hq["fortigate.conf"], "config system interface")
    for name, body in re.findall(r'edit "([A-Z]+)"\n(.*?)\n    next', interfaces, re.S):
        if name == "MGMT":
            assert "set allowaccess ping https ssh snmp" in body
        else:
            assert "https" not in body and "ssh" not in body, name


def test_zones_have_intrazone_setting(hq):
    zones = block(hq["fortigate.conf"], "config system zone")
    assert 'edit "Z-GUEST"\n        set description "Guest"\n        set intrazone deny' in zones
    assert 'edit "Z-DANTE"\n        set description "Dante Audio"\n        set intrazone allow' in zones


def test_policies_come_from_the_matrix(inv, hq):
    policies = block(hq["fortigate.conf"], "config firewall policy")
    assert len(edits(policies)) == len(inv.policy.rules)
    assert re.search(r'set name "GUEST-to-CORPORATE"\n(.*\n)*?\s+set action deny', policies)


def test_every_policy_logs_and_carries_its_rationale(hq):
    policies = block(hq["fortigate.conf"], "config firewall policy")
    bodies = re.findall(r"edit \d+\n(.*?)\n    next", policies, re.S)
    assert bodies
    for body in bodies:
        assert "set logtraffic all" in body
        assert re.search(r'set comments "[^"]{10,}"', body)


def test_no_accept_policy_uses_all_services(hq, branch):
    for text in (hq["fortigate.conf"], branch["fortigate.conf"]):
        policies = block(text, "config firewall policy")
        for body in re.findall(r"edit \d+\n(.*?)\n    next", policies, re.S):
            if "set action accept" in body:
                assert 'set service "ALL"' not in body


def test_nat_only_toward_the_internet(hq):
    policies = block(hq["fortigate.conf"], "config firewall policy")
    for body in re.findall(r"edit \d+\n(.*?)\n    next", policies, re.S):
        if "set nat enable" in body:
            assert 'set dstintf "Z-INTERNET"' in body


def test_dst_host_rule_targets_one_address(hq):
    policies = block(hq["fortigate.conf"], "config firewall policy")
    assert re.search(r'set name "CORPORATE-to-SECURITY"\n(.*\n)*?\s+set dstaddr "H-VMS"', policies)
    assert 'edit "H-VMS"\n        set subnet 10.10.60.10 255.255.255.255' in hq["fortigate.conf"]


def test_branch_skips_rules_for_missing_zones_and_hosts(branch):
    text = branch["fortigate.conf"]
    assert "Z-DANTE" not in text
    assert "Z-BUILDING" not in text
    assert "# Skipped 1020 CORPORATE-to-SECURITY: host VMS is not defined at BRANCH-02" in text


def test_dhcp_scope_per_vlan(inv, hq):
    dhcp = block(hq["fortigate.conf"], "config system dhcp server")
    assert len(edits(dhcp)) == len(inv.site("HQ-01").vlans)
    assert "set lease-time 3600" in dhcp  # guest uses a short lease


def test_radius_secret_is_never_rendered(hq):
    radius = block(hq["fortigate.conf"], "config user radius")
    assert 'set secret "<set at deploy from RADIUS_SECRET_HQ01>"' in radius


def test_8021x_with_mab_and_dynamic_vlan(hq):
    sp = block(hq["fortiswitch.conf"], "config switch-controller security-policy 802-1X")
    for line in (
        'set user-group "G-NAC"',
        "set mac-auth-bypass enable",
        "set framevid-apply enable",
        'set auth-fail-vlan-id "GUEST"',
    ):
        assert line in sp


def test_igmp_querier_on_dante_vlan_only(hq, branch):
    assert "set switch-controller-igmp-snooping-querier enable" in hq["fortiswitch.conf"]
    assert "set switch-controller-igmp-snooping-querier-addr 10.10.30.1" in hq["fortiswitch.conf"]
    assert "No multicast VLANs at this site." in branch["fortiswitch.conf"]


def test_qos_marks_dante_ef_and_video_af41(hq):
    qos = block(hq["fortiswitch.conf"], "config switch-controller qos ip-dscp-map")
    assert 'edit "dante-ef"\n                set cos-queue 5\n                set diffserv "EF"' in qos
    assert 'edit "video-af41"\n                set cos-queue 4\n                set diffserv "AF41"' in qos
    assert 'set diffserv "CS7"' in qos


def test_edge_ports_cannot_claim_audio_priority(hq):
    qos = block(hq["fortiswitch.conf"], "config switch-controller qos ip-dscp-map")
    edge = qos[qos.index('edit "DSCP-EDGE"') :]
    assert '"EF"' not in edge and '"CS7"' not in edge


def test_dante_ports_are_static_and_trusted(hq):
    sw = block(hq["fortiswitch.conf"], "config switch-controller managed-switch")
    port = re.search(r'edit "port25"\n(.*?)\n            next', sw, re.S).group(1)
    assert 'set vlan "DANTE"' in port
    assert 'set qos-policy "QOS-AV"' in port
    assert "port-security-policy" not in port


def test_every_switch_port_in_inventory_is_rendered(inv, hq):
    sw = block(hq["fortiswitch.conf"], "config switch-controller managed-switch")
    expected = sum(len(a.numbers) for s in inv.site("HQ-01").switches for a in s.ports)
    assert len(re.findall(r'^ {12}edit "port\d+"$', sw, re.M)) == expected


def test_matrix_json_shape(inv):
    data = json.loads(render_matrix(inv))
    n = len(inv.policy.zones)
    assert len(data["zones"]) == n
    assert len(data["cells"]) == n and all(len(r) == n for r in data["cells"])
    corp, internet = 0, [z["id"] for z in data["zones"]].index("internet")
    assert data["cells"][corp][internet]["action"] == "allow"
    assert "HTTPS (TCP 443)" in data["cells"][corp][internet]["services"]
