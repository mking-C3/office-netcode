"""Load and cross-check the inventory.

Pydantic validates each file on its own. This module adds the checks that need
more than one file, and turns every failure into a line that names the file.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TypeVar

import yaml
from pydantic import BaseModel, ValidationError

from netcode.schema import PolicyFile, PortProfile, ProfilesFile, Service, Site, Zone

M = TypeVar("M", bound=BaseModel)


class InventoryError(Exception):
    """Raised with every problem found, so one run shows them all."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("\n".join(problems))


@dataclass(frozen=True)
class Inventory:
    root: Path
    policy: PolicyFile
    profiles: ProfilesFile
    sites: dict[str, Site] = field(default_factory=dict)

    def zone(self, zone_id: str) -> Zone:
        return next(z for z in self.policy.zones if z.id == zone_id)

    def service(self, name: str) -> Service:
        return next(s for s in self.policy.services if s.name == name)

    def profile(self, name: str) -> PortProfile:
        return next(p for p in self.profiles.profiles if p.name == name)

    def site(self, name: str) -> Site:
        if name not in self.sites:
            known = ", ".join(sorted(self.sites)) or "none"
            raise InventoryError([f"unknown site '{name}' (known sites: {known})"])
        return self.sites[name]


def _rel(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _format(label: str, exc: ValidationError) -> list[str]:
    lines = []
    errors = exc.errors()
    for err in errors:
        # When an item in a list fails, pydantic also reports the list as too short.
        # That second message only adds noise, so drop it when a real error exists.
        if err["type"] == "too_short" and "after validation" in err["msg"] and len(errors) > 1:
            continue
        loc = ".".join(str(p) for p in err["loc"])
        msg = err["msg"].removeprefix("Value error, ")
        lines.append(f"{label}: {loc}: {msg}" if loc else f"{label}: {msg}")
    return lines


def _parse(root: Path, path: Path, model: type[M], problems: list[str]) -> M | None:
    label = _rel(root, path)
    if not path.is_file():
        problems.append(f"{label}: file not found")
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        problems.append(f"{label}: YAML syntax error: {exc}")
        return None
    if not isinstance(data, dict):
        problems.append(f"{label}: expected a mapping at the top level")
        return None
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        problems.extend(_format(label, exc))
        return None


def _cross_check(
    label: str, site: Site, policy: PolicyFile, profiles: ProfilesFile, problems: list[str]
) -> None:
    zone_ids = {z.id for z in policy.zones}
    profile_names = {p.name: p for p in profiles.profiles}

    for vlan in site.vlans:
        if vlan.zone not in zone_ids:
            problems.append(f"{label}: VLAN {vlan.name}: unknown zone '{vlan.zone}'")
        if vlan.zone == "internet":
            problems.append(f"{label}: VLAN {vlan.name}: the internet zone is the WAN, not a VLAN")

    for switch in site.switches:
        for assignment in switch.ports:
            profile = profile_names.get(assignment.profile)
            if profile is None:
                problems.append(
                    f"{label}: switch {switch.name} {assignment.range}: "
                    f"unknown port profile '{assignment.profile}'"
                )
            elif site.vlan(profile.native_vlan) is None:
                problems.append(
                    f"{label}: switch {switch.name} {assignment.range}: profile "
                    f"'{profile.name}' needs VLAN {profile.native_vlan}, which this site lacks"
                )

    present = site.zones_present()
    for rule in policy.rules:
        if rule.dst_host and rule.src in present and rule.dst in present:
            addr = site.hosts.get(rule.dst_host)
            if addr is None:
                continue  # rendered as a skipped rule with a comment
            dst_vlans = [v for v in site.vlans if v.zone == rule.dst]
            if not any(addr in v.subnet for v in dst_vlans):
                problems.append(
                    f"{label}: host {rule.dst_host} ({addr}) is not in zone '{rule.dst}', "
                    f"which the rule {rule.src} -> {rule.dst} expects"
                )


def load_inventory(root: Path | str = ".") -> Inventory:
    root = Path(root).resolve()
    inv_dir = root / "inventory"
    problems: list[str] = []

    policy = _parse(root, inv_dir / "zones.yaml", PolicyFile, problems)
    profiles = _parse(root, inv_dir / "port_profiles.yaml", ProfilesFile, problems)

    sites: dict[str, Site] = {}
    site_files = sorted((inv_dir / "sites").glob("*.yaml"))
    if not site_files:
        problems.append(f"{_rel(root, inv_dir / 'sites')}: no site files found")
    for path in site_files:
        label = _rel(root, path)
        site = _parse(root, path, Site, problems)
        if site is None:
            continue
        if site.site != path.stem:
            problems.append(f"{label}: site name '{site.site}' must match the file name '{path.stem}'")
            continue
        sites[site.site] = site
        if policy is not None and profiles is not None:
            _cross_check(label, site, policy, profiles, problems)

    if problems:
        raise InventoryError(problems)
    assert policy is not None and profiles is not None
    return Inventory(root=root, policy=policy, profiles=profiles, sites=sites)
