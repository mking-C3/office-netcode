"""Policy matrix design rules, checked against the real zones.yaml."""

from __future__ import annotations

from netcode.policy import DEFAULT_DENY, lint, matrix, site_rules
from netcode.schema import PolicyFile

INTERNAL_EXCEPT = {"internet"}


def test_lint_is_clean(inv):
    assert lint(inv.policy) == []


def test_matrix_is_square_and_complete(inv):
    m = matrix(inv.policy)
    n = len(inv.policy.zones)
    assert len(m) == n
    assert all(len(row) == n for row in m)


def test_no_any_any_rules(inv):
    for rule in inv.policy.rules:
        if rule.action == "allow":
            assert rule.services, f"{rule.src} -> {rule.dst} allows every service"
            assert "ALL" not in rule.services


def test_every_rule_has_a_rationale(inv):
    for rule in inv.policy.rules:
        assert len(rule.rationale.strip()) >= 10, f"{rule.src} -> {rule.dst}"
    for zone in inv.policy.zones:
        assert len(zone.intrazone_rationale.strip()) >= 10, zone.id


def test_every_matrix_cell_explains_itself(inv):
    for row in matrix(inv.policy):
        for c in row:
            assert c.rationale.strip()
            assert c.action in {"allow", "deny"}


def test_guest_cannot_reach_any_internal_zone(inv):
    for c in matrix(inv.policy)[[z.id for z in inv.policy.zones].index("guest")]:
        if c.dst in INTERNAL_EXCEPT:
            continue
        assert c.action == "deny", f"guest -> {c.dst} is allowed"


def test_guest_reaches_only_web_on_the_internet(inv):
    rule = next(r for r in inv.policy.rules if r.src == "guest" and r.dst == "internet")
    assert set(rule.services) <= {"HTTP", "HTTPS"}


def test_agentless_zones_never_start_connections_to_corporate(inv):
    agentless = {z.id for z in inv.policy.zones if not z.agent}
    for rule in inv.policy.rules:
        if rule.src in agentless and rule.dst == "corporate":
            assert rule.action == "deny"


def test_nothing_inbound_from_the_internet(inv):
    for row in matrix(inv.policy):
        for c in row:
            if c.src == "internet":
                assert c.action == "deny"


def test_dante_audio_never_leaves_its_zone(inv):
    for rule in inv.policy.rules:
        if rule.src == "dante":
            assert rule.action == "deny"


def test_unlisted_pairs_fall_back_to_default_deny(inv):
    m = matrix(inv.policy)
    ids = [z.id for z in inv.policy.zones]
    c = m[ids.index("building")][ids.index("corporate")]
    assert c.kind == "default"
    assert c.action == "deny"
    assert c.rationale == DEFAULT_DENY


def test_lint_catches_guest_to_internal(inv):
    data = inv.policy.model_dump(mode="json", by_alias=True)
    data["rules"].append(
        {
            "from": "guest",
            "to": "iot",
            "action": "allow",
            "services": ["IPP"],
            "rationale": "Visitors want to print.",
        }
    )
    problems = lint(PolicyFile.model_validate(data))
    assert any("guest may only reach the internet" in p for p in problems)


def test_lint_catches_agentless_to_corporate(inv):
    data = inv.policy.model_dump(mode="json", by_alias=True)
    data["rules"] = [r for r in data["rules"] if not (r["from"] == "iot" and r["to"] == "corporate")]
    data["rules"].append(
        {
            "from": "iot",
            "to": "corporate",
            "action": "allow",
            "services": ["HTTPS"],
            "rationale": "Signage pulls content from a laptop.",
        }
    )
    problems = lint(PolicyFile.model_validate(data))
    assert any("may not start connections to corporate" in p for p in problems)


def test_lint_catches_guest_intrazone_allow(inv):
    data = inv.policy.model_dump(mode="json", by_alias=True)
    for z in data["zones"]:
        if z["id"] == "guest":
            z["intrazone"] = "allow"
    problems = lint(PolicyFile.model_validate(data))
    assert any("zone guest" in p for p in problems)


def test_site_rules_only_include_zones_at_the_site(inv):
    branch = inv.site("BRANCH-02")
    present = branch.zones_present()
    for sr in site_rules(inv.policy, branch):
        assert sr.rule.src in present and sr.rule.dst in present
    assert not any(sr.rule.dst == "dante" for sr in site_rules(inv.policy, branch))


def test_policy_ids_match_across_sites(inv):
    hq = {(s.rule.src, s.rule.dst): s.policy_id for s in site_rules(inv.policy, inv.site("HQ-01"))}
    br = {(s.rule.src, s.rule.dst): s.policy_id for s in site_rules(inv.policy, inv.site("BRANCH-02"))}
    for pair, pid in br.items():
        assert hq[pair] == pid


def test_rule_with_missing_host_is_skipped_not_widened(inv):
    branch = inv.site("BRANCH-02")
    sr = next(s for s in site_rules(inv.policy, branch) if s.rule.dst_host == "VMS")
    assert sr.skipped_reason is not None
