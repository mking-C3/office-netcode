"""Render FortiOS 7.6 CLI from the inventory, and diff it against the golden files.

The FortiSwitch config is written as FortiGate CLI too: with FortiLink, the
FortiGate manages its switches through switch-controller commands.
"""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from netcode.export import matrix_json
from netcode.inventory import Inventory
from netcode.policy import site_rules
from netcode.schema import Site

FORTIGATE_TEMPLATES = [
    "fortigate/01-system.j2",
    "fortigate/02-interfaces.j2",
    "fortigate/03-zones.j2",
    "fortigate/04-addresses.j2",
    "fortigate/05-services.j2",
    "fortigate/06-policies.j2",
    "fortigate/07-dhcp.j2",
    "fortigate/08-radius.j2",
    "fortigate/09-logging.j2",
]
FORTISWITCH_TEMPLATES = [
    "fortiswitch/01-qos.j2",
    "fortiswitch/02-igmp.j2",
    "fortiswitch/03-security-policy.j2",
    "fortiswitch/04-managed-switch.j2",
]
QOS_POLICY = {"standard": "QOS-EDGE", "av": "QOS-AV"}


def cli_name(text: str) -> str:
    return text.upper().replace("_", "-")


def quote(text: str) -> str:
    return '"' + str(text).replace("\\", "\\\\").replace('"', '\\"') + '"'


def environment(root: Path) -> Environment:
    env = Environment(
        loader=FileSystemLoader(root / "templates"),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        autoescape=False,
    )
    env.filters["q"] = quote
    env.filters["cli"] = cli_name
    return env


def context(inv: Inventory, site: Site) -> dict:
    present = site.zones_present()
    wan = site.fortigate.wan

    vlans = [
        {
            "id": v.id,
            "name": v.name,
            "zone": v.zone,
            "zone_name": inv.zone(v.zone).name,
            "gateway": str(v.gateway),
            "network": str(v.subnet.network_address),
            "netmask": str(v.subnet.netmask),
            "multicast": v.multicast,
            "dhcp": v.dhcp,
            "is_mgmt": v.zone == "management",
        }
        for v in site.vlans
    ]

    zones = []
    for z in inv.policy.zones:
        if z.id not in present:
            continue
        members = [wan.interface] if z.id == "internet" else [v.name for v in site.vlans if v.zone == z.id]
        zones.append(
            {
                "id": z.id,
                "name": z.name,
                "intf": f"Z-{cli_name(z.id)}",
                "group": f"G-{cli_name(z.id)}",
                "intrazone": z.intrazone,
                "members": members,
                "subnets": [] if z.id == "internet" else [f"N-{m}" for m in members],
            }
        )
    zone_by_id = {z["id"]: z for z in zones}

    policies = []
    used_services: set[str] = set()
    for sr in site_rules(inv.policy, site):
        r = sr.rule
        src, dst = zone_by_id[r.src], zone_by_id[r.dst]
        if r.dst == "internet":
            dstaddr = "all"
        elif r.dst_host:
            dstaddr = f"H-{r.dst_host}"
        else:
            dstaddr = dst["group"]
        if sr.skipped_reason is None:
            used_services.update(r.services)
        policies.append(
            {
                "id": sr.policy_id,
                "name": f"{cli_name(r.src)}-to-{cli_name(r.dst)}",
                "srcintf": src["intf"],
                "dstintf": dst["intf"],
                "srcaddr": src["group"],
                "dstaddr": dstaddr,
                "action": "accept" if r.action == "allow" else "deny",
                "services": list(r.services) if r.services else ["ALL"],
                "nat": r.action == "allow" and r.dst == "internet",
                "rationale": r.rationale,
                "skipped": sr.skipped_reason,
            }
        )

    services = [
        s for s in inv.policy.services if s.name in used_services and not s.predefined and s.ports is not None
    ]
    hosts = [
        {"name": f"H-{name}", "address": str(addr)}
        for name, addr in sorted(site.hosts.items())
        if any(p["dstaddr"] == f"H-{name}" and not p["skipped"] for p in policies)
    ]

    used_profiles = []
    for name in sorted({a.profile for sw in site.switches for a in sw.ports}):
        p = inv.profile(name)
        used_profiles.append(
            {
                "name": p.name,
                "mode": p.mode,
                "native_vlan": p.native_vlan,
                "qos_policy": QOS_POLICY[p.qos],
                "security_policy": f"SP-{cli_name(p.name)}" if p.mode == "nac" else None,
                "description": p.description,
            }
        )
    profile_by_name = {p["name"]: p for p in used_profiles}

    switches = []
    for sw in site.switches:
        ports = []
        for a in sw.ports:
            prof = profile_by_name[a.profile]
            for n in a.numbers:
                ports.append({"name": f"port{n}", "profile": prof})
        ports.sort(key=lambda p: int(p["name"][4:]))
        switches.append(
            {"serial": sw.serial, "name": sw.name, "model": sw.model, "location": sw.location, "ports": ports}
        )

    return {
        "site": site,
        "fgt": site.fortigate,
        "wan": {
            "interface": wan.interface,
            "ip": str(wan.address.ip),
            "netmask": str(wan.address.netmask),
            "gateway": str(wan.gateway),
        },
        "fortilink": {
            "interface": site.fortigate.fortilink.interface,
            "ip": str(site.fortigate.fortilink.address.ip),
            "netmask": str(site.fortigate.fortilink.address.netmask),
        },
        "vlans": vlans,
        "multicast_vlans": [v for v in vlans if v["multicast"]],
        "zones": zones,
        "hosts": hosts,
        "services": services,
        "policies": policies,
        "radius": site.radius_servers,
        "logging": site.logging,
        "profiles": used_profiles,
        "nac_profiles": [p for p in used_profiles if p["mode"] == "nac"],
        "qos_policies_used": sorted({p["qos_policy"] for p in used_profiles}),
        "switches": switches,
    }


def _header(site: Site, device: str) -> str:
    return (
        f"# {site.site} {device} configuration, FortiOS 7.6 CLI.\n"
        f"# Generated by netcode from inventory/sites/{site.site}.yaml, inventory/zones.yaml,\n"
        "# and inventory/port_profiles.yaml. Do not edit by hand; change the inventory and re-render.\n"
    )


def render_site(inv: Inventory, site_name: str) -> dict[str, str]:
    """Return {file name: content} for one site."""
    site = inv.site(site_name)
    env = environment(inv.root)
    ctx = context(inv, site)
    out = {}
    for fname, device, templates in (
        ("fortigate.conf", "FortiGate", FORTIGATE_TEMPLATES),
        ("fortiswitch.conf", "FortiSwitch (FortiLink, applied on the FortiGate)", FORTISWITCH_TEMPLATES),
    ):
        parts = [_header(site, device)]
        parts += [env.get_template(t).render(**ctx).strip("\n") + "\n" for t in templates]
        out[fname] = "\n".join(parts)
    return out


def render_matrix(inv: Inventory) -> str:
    return json.dumps(matrix_json(inv), indent=2) + "\n"


@dataclass(frozen=True)
class FileDiff:
    path: str
    diff: str  # empty when the golden file matches


def _golden_path(inv: Inventory, rel: str) -> Path:
    return inv.root / "rendered" / rel


def _compare(inv: Inventory, rel: str, fresh: str) -> FileDiff:
    path = _golden_path(inv, rel)
    old = path.read_text(encoding="utf-8") if path.exists() else ""
    if old == fresh:
        return FileDiff(f"rendered/{rel}", "")
    lines = difflib.unified_diff(
        old.splitlines(keepends=True),
        fresh.splitlines(keepends=True),
        fromfile=f"rendered/{rel} (committed)" if path.exists() else f"rendered/{rel} (missing)",
        tofile=f"rendered/{rel} (rendered now)",
    )
    return FileDiff(f"rendered/{rel}", "".join(lines))


def diff_site(inv: Inventory, site_name: str) -> list[FileDiff]:
    return [_compare(inv, f"{site_name}/{f}", text) for f, text in render_site(inv, site_name).items()]


def diff_matrix(inv: Inventory) -> FileDiff:
    return _compare(inv, "zones.json", render_matrix(inv))


def write_site(inv: Inventory, site_name: str, out_dir: Path) -> list[Path]:
    written = []
    for fname, text in render_site(inv, site_name).items():
        path = out_dir / site_name / fname
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        written.append(path)
    return written
