"""Export one site as Ansible variables for the fortinet.fortios collection.

The rendered CLI in rendered/ is for review. The playbook in deploy/ applies the
same design object by object through the FortiOS REST API, using these variables,
so both come from the same inventory and the same context builder.
"""

from __future__ import annotations

from netcode.inventory import Inventory
from netcode.render import context


def site_vars(inv: Inventory, site_name: str) -> dict:
    site = inv.site(site_name)
    ctx = context(inv, site)

    interfaces = [
        {
            "name": v["name"],
            "vdom": "root",
            "type": "vlan",
            "interface": ctx["fortilink"]["interface"],
            "vlanid": v["id"],
            "ip": f"{v['gateway']} {v['netmask']}",
            "allowaccess": ["ping", "https", "ssh", "snmp"] if v["is_mgmt"] else ["ping"],
            "alias": v["zone_name"],
            "description": f"Zone {v['zone']}, VLAN {v['id']}",
            "role": "lan",
            "device_identification": "enable",
        }
        for v in ctx["vlans"]
    ]
    zones = [
        {
            "name": z["intf"],
            "description": z["name"],
            "intrazone": z["intrazone"],
            "interface": [{"interface_name": m} for m in z["members"]],
        }
        for z in ctx["zones"]
    ]
    addresses = [
        {
            "name": f"N-{v['name']}",
            "type": "ipmask",
            "subnet": f"{v['network']} {v['netmask']}",
            "comment": f"VLAN {v['id']}, {v['zone_name']}",
        }
        for v in ctx["vlans"]
    ] + [
        {"name": h["name"], "type": "ipmask", "subnet": f"{h['address']} 255.255.255.255"}
        for h in ctx["hosts"]
    ]
    addrgrps = [
        {"name": z["group"], "member": [{"name": s} for s in z["subnets"]], "comment": f"Zone {z['name']}"}
        for z in ctx["zones"]
        if z["subnets"]
    ]
    services = []
    for s in ctx["services"]:
        item = {"name": s.name, "comment": s.comment or ""}
        item[f"{s.protocol}_portrange"] = s.ports
        services.append(item)
    policies = [
        {
            "policyid": p["id"],
            "name": p["name"],
            "srcintf": [{"name": p["srcintf"]}],
            "dstintf": [{"name": p["dstintf"]}],
            "srcaddr": [{"name": p["srcaddr"]}],
            "dstaddr": [{"name": p["dstaddr"]}],
            "action": p["action"],
            "schedule": "always",
            "service": [{"name": s} for s in p["services"]],
            "logtraffic": "all",
            "nat": "enable" if p["nat"] else "disable",
            "comments": p["rationale"],
        }
        for p in ctx["policies"]
        if not p["skipped"]
    ]
    dhcp = [
        {
            "id": v["id"],
            "interface": v["name"],
            "default_gateway": v["gateway"],
            "netmask": v["netmask"],
            "lease_time": v["dhcp"].lease_seconds,
            "dns_service": "local",
            "ntp_service": "local",
            "ip_range": [{"id": 1, "start_ip": str(v["dhcp"].start), "end_ip": str(v["dhcp"].end)}],
        }
        for v in ctx["vlans"]
        if v["dhcp"]
    ]
    radius = [
        {"name": r.name, "server": str(r.address), "secret_env": r.secret_env, "auth_type": "auto"}
        for r in site.radius_servers
    ]
    security_policies = [
        {
            "name": p["security_policy"],
            "security_mode": "802.1X",
            "user_group": [{"name": "G-NAC"}],
            "mac_auth_bypass": "enable",
            "guest_vlan": "enable",
            "guest_vlan_id": p["native_vlan"],
            "auth_fail_vlan": "enable",
            "auth_fail_vlan_id": p["native_vlan"],
            "framevid_apply": "enable",
            "radius_timeout_overwrite": "enable",
        }
        for p in ctx["nac_profiles"]
    ]
    return {
        "netcode_site": site.site,
        "fgt_interfaces": interfaces,
        "fgt_zones": zones,
        "fgt_addresses": addresses,
        "fgt_addrgrps": addrgrps,
        "fgt_services": services,
        "fgt_policies": policies,
        "fgt_dhcp_servers": dhcp,
        "fgt_radius_servers": radius,
        "fgt_radius_group": {"name": "G-NAC", "member": [{"name": r.name} for r in site.radius_servers]},
        "fsw_security_policies": security_policies,
    }
