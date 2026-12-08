"""Policy matrix logic: build the full zone-by-zone matrix, lint it, and pick
the rules that apply at one site."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from netcode.schema import PolicyFile, Rule, Site

DEFAULT_DENY = "No rule for this pair, so the FortiGate implicit deny applies and is logged."


@dataclass(frozen=True)
class Cell:
    src: str
    dst: str
    action: Literal["allow", "deny"]
    services: tuple[str, ...]
    rationale: str
    kind: Literal["rule", "intrazone", "default"]
    dst_host: str | None = None


def find_rule(policy: PolicyFile, src: str, dst: str) -> Rule | None:
    return next((r for r in policy.rules if r.src == src and r.dst == dst), None)


def cell(policy: PolicyFile, src: str, dst: str) -> Cell:
    if src == dst:
        zone = next(z for z in policy.zones if z.id == src)
        return Cell(src, dst, zone.intrazone, (), zone.intrazone_rationale, "intrazone")
    rule = find_rule(policy, src, dst)
    if rule is None:
        return Cell(src, dst, "deny", (), DEFAULT_DENY, "default")
    return Cell(src, dst, rule.action, rule.services, rule.rationale, "rule", rule.dst_host)


def matrix(policy: PolicyFile) -> list[list[Cell]]:
    """Rows are sources, columns are destinations, both in zones.yaml order."""
    ids = [z.id for z in policy.zones]
    return [[cell(policy, s, d) for d in ids] for s in ids]


INTERNAL = {"internet"}


def lint(policy: PolicyFile) -> list[str]:
    """Design rules the schema cannot express on its own. Returns problems found."""
    problems: list[str] = []
    agentless = {z.id for z in policy.zones if not z.agent}
    for rule in policy.rules:
        pair = f"{rule.src} -> {rule.dst}"
        if not rule.rationale.strip():
            problems.append(f"rule {pair}: rationale is blank")
        if rule.action != "allow":
            continue
        if not rule.services or "ALL" in rule.services:
            problems.append(f"rule {pair}: allow rules must name specific services")
        if rule.src == "guest" and rule.dst not in INTERNAL:
            problems.append(f"rule {pair}: guest may only reach the internet")
        if rule.src in agentless and rule.dst == "corporate":
            problems.append(f"rule {pair}: zones without an agent may not start connections to corporate")
        if rule.src == "internet":
            problems.append(f"rule {pair}: no inbound allow rules from the internet")
    guest = next((z for z in policy.zones if z.id == "guest"), None)
    if guest is not None and guest.intrazone != "deny":
        problems.append("zone guest: intrazone must be deny so guests cannot reach each other")
    return problems


@dataclass(frozen=True)
class SiteRule:
    rule: Rule
    policy_id: int
    skipped_reason: str | None = None


def site_rules(policy: PolicyFile, site: Site) -> list[SiteRule]:
    """Rules whose zones both exist at the site, with stable policy IDs.

    IDs come from the rule's position in zones.yaml, so adding a site never
    renumbers another site's policies.
    """
    present = site.zones_present()
    out: list[SiteRule] = []
    for index, rule in enumerate(policy.rules):
        if rule.src not in present or rule.dst not in present:
            continue
        policy_id = 1000 + index * 10
        reason = None
        if rule.dst_host and rule.dst_host not in site.hosts:
            reason = f"host {rule.dst_host} is not defined at {site.site}"
        out.append(SiteRule(rule, policy_id, reason))
    return out
