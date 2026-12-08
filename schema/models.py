"""Pydantic v2 models for every inventory file.

Each model checks what it can see on its own. Checks that need two files at once
(a VLAN naming a zone, a port naming a profile) live in netcode.inventory.
"""

from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# RFC 5737 documentation ranges, used for anything that would be public in real life.
DOCUMENTATION_NETS = [
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24"),
]
# RFC 1918 private ranges, used for everything inside the office.
PRIVATE_NETS = [
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
]

PORT_SPEC = re.compile(r"^\d{1,5}(-\d{1,5})?( \d{1,5}(-\d{1,5})?)*$")
PORT_RANGE = re.compile(r"^port(\d+)(?:-port(\d+))?$")


def _in_any(addr: IPv4Address | IPv4Network, nets: list[IPv4Network]) -> bool:
    if isinstance(addr, IPv4Network):
        return any(addr.subnet_of(n) for n in nets)
    return any(addr in n for n in nets)


def _require_private(value, label: str):
    if not _in_any(value, PRIVATE_NETS):
        raise ValueError(f"{label} {value} must be in an RFC 1918 private range")
    return value


def _require_documentation(value, label: str):
    if not _in_any(value, DOCUMENTATION_NETS):
        raise ValueError(
            f"{label} {value} must be in an RFC 5737 documentation range "
            "(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)"
        )
    return value


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# ---------------------------------------------------------------- zones.yaml


class Zone(Strict):
    id: str = Field(pattern=r"^[a-z][a-z_]*$")
    name: str = Field(min_length=2)
    description: str = Field(min_length=10)
    agent: bool
    intrazone: Literal["allow", "deny"]
    intrazone_rationale: str = Field(min_length=10)


class Service(Strict):
    name: str = Field(pattern=r"^[A-Z0-9][A-Z0-9-]*$")
    predefined: bool = False
    protocol: Literal["tcp", "udp", "icmp"]
    ports: str | None = None
    comment: str | None = None

    @model_validator(mode="after")
    def check_ports(self) -> Service:
        if self.name == "ALL":
            raise ValueError("the ALL service is not allowed; name the services a rule needs")
        if self.protocol == "icmp":
            if self.ports:
                raise ValueError(f"service {self.name}: icmp services take no ports")
            return self
        if not self.ports or not PORT_SPEC.match(self.ports):
            raise ValueError(
                f"service {self.name}: ports must look like '443', '3478-3481', or '41794 41796'"
            )
        for chunk in self.ports.split():
            low, _, high = chunk.partition("-")
            lo, hi = int(low), int(high or low)
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"service {self.name}: port range {chunk} is out of bounds")
        return self


class Rule(Strict):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    src: str = Field(alias="from")
    dst: str = Field(alias="to")
    action: Literal["allow", "deny"]
    services: tuple[str, ...] = ()
    dst_host: str | None = None
    rationale: str = Field(min_length=10)

    @model_validator(mode="after")
    def check_shape(self) -> Rule:
        pair = f"{self.src} -> {self.dst}"
        if self.src == self.dst:
            raise ValueError(f"rule {pair}: traffic inside a zone is set by the zone's intrazone field")
        if self.action == "allow" and not self.services:
            raise ValueError(f"rule {pair}: an allow rule must list the services it permits")
        if self.action == "deny" and self.services:
            raise ValueError(f"rule {pair}: a deny rule blocks everything, so it takes no services")
        if self.action == "deny" and self.dst_host:
            raise ValueError(f"rule {pair}: dst_host only applies to allow rules")
        if "ALL" in self.services:
            raise ValueError(f"rule {pair}: the ALL service is not allowed")
        if len(set(self.services)) != len(self.services):
            raise ValueError(f"rule {pair}: a service is listed twice")
        return self


class PolicyFile(Strict):
    zones: tuple[Zone, ...]
    services: tuple[Service, ...]
    rules: tuple[Rule, ...]

    @model_validator(mode="after")
    def check_references(self) -> PolicyFile:
        zone_ids = [z.id for z in self.zones]
        dupes = {z for z in zone_ids if zone_ids.count(z) > 1}
        if dupes:
            raise ValueError(f"duplicate zone ids: {sorted(dupes)}")
        if "internet" not in zone_ids:
            raise ValueError("an 'internet' zone is required for the WAN side")
        names = [s.name for s in self.services]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate service names: {sorted(dupes)}")
        seen: set[tuple[str, str]] = set()
        for rule in self.rules:
            pair = f"{rule.src} -> {rule.dst}"
            for zone in (rule.src, rule.dst):
                if zone not in zone_ids:
                    raise ValueError(f"rule {pair}: unknown zone '{zone}'")
            for svc in rule.services:
                if svc not in names:
                    raise ValueError(f"rule {pair}: unknown service '{svc}'")
            if (rule.src, rule.dst) in seen:
                raise ValueError(f"rule {pair}: only one rule per zone pair; merge the services")
            seen.add((rule.src, rule.dst))
            if rule.src == "internet" and rule.action == "allow":
                raise ValueError(f"rule {pair}: no inbound allow rules from the internet")
        return self


# -------------------------------------------------------- port_profiles.yaml


class PortProfile(Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9-]*$")
    mode: Literal["nac", "static"]
    native_vlan: str
    qos: Literal["standard", "av"]
    description: str = Field(min_length=10)


class ProfilesFile(Strict):
    profiles: tuple[PortProfile, ...]

    @model_validator(mode="after")
    def unique(self) -> ProfilesFile:
        names = [p.name for p in self.profiles]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate port profile names: {sorted(dupes)}")
        return self


# ---------------------------------------------------------- sites/<SITE>.yaml


class Wan(Strict):
    interface: str
    address: IPv4Interface
    gateway: IPv4Address

    @model_validator(mode="after")
    def check(self) -> Wan:
        _require_documentation(self.address.ip, "WAN address")
        _require_documentation(self.gateway, "WAN gateway")
        if self.gateway not in self.address.network:
            raise ValueError(f"WAN gateway {self.gateway} is not in {self.address.network}")
        if self.gateway == self.address.ip:
            raise ValueError("WAN gateway cannot equal the WAN address")
        return self


class FortiLink(Strict):
    interface: str
    address: IPv4Interface

    @field_validator("address")
    @classmethod
    def private(cls, v: IPv4Interface) -> IPv4Interface:
        _require_private(v.ip, "FortiLink address")
        return v


class FortiGate(Strict):
    hostname: str = Field(pattern=r"^[A-Z0-9][A-Z0-9-]{2,34}$")
    model: str
    wan: Wan
    fortilink: FortiLink
    upstream_dns: tuple[IPv4Address, ...] = Field(min_length=1)

    @field_validator("upstream_dns")
    @classmethod
    def documentation(cls, v):
        for addr in v:
            _require_documentation(addr, "upstream DNS server")
        return v


class RadiusServer(Strict):
    name: str = Field(pattern=r"^[A-Z0-9][A-Z0-9-]*$")
    address: IPv4Address
    secret_env: str = Field(pattern=r"^[A-Z][A-Z0-9_]*$")

    @field_validator("address")
    @classmethod
    def private(cls, v):
        return _require_private(v, "RADIUS server")


class Logging(Strict):
    syslog: IPv4Address
    netflow: IPv4Address
    netflow_port: int = Field(ge=1, le=65535)

    @field_validator("syslog", "netflow")
    @classmethod
    def private(cls, v):
        return _require_private(v, "log collector")


class Dhcp(Strict):
    start: IPv4Address
    end: IPv4Address
    lease_seconds: int = Field(default=28800, ge=300, le=604800)


class Vlan(Strict):
    id: int = Field(ge=2, le=4094)
    name: str = Field(pattern=r"^[A-Z][A-Z0-9_]{0,14}$")
    zone: str
    subnet: IPv4Network
    multicast: bool = False
    dhcp: Dhcp | None = None

    @property
    def gateway(self) -> IPv4Address:
        return self.subnet.network_address + 1

    @model_validator(mode="after")
    def check(self) -> Vlan:
        _require_private(self.subnet, f"VLAN {self.name} subnet")
        if self.subnet.prefixlen > 29:
            raise ValueError(f"VLAN {self.name}: subnet {self.subnet} is too small")
        if self.dhcp:
            lo, hi = self.dhcp.start, self.dhcp.end
            for addr in (lo, hi):
                if addr not in self.subnet:
                    raise ValueError(f"VLAN {self.name}: DHCP address {addr} is outside {self.subnet}")
            if lo > hi:
                raise ValueError(f"VLAN {self.name}: DHCP start {lo} is after end {hi}")
            if lo <= self.gateway <= hi:
                raise ValueError(f"VLAN {self.name}: DHCP range includes the gateway {self.gateway}")
            if hi == self.subnet.broadcast_address:
                raise ValueError(f"VLAN {self.name}: DHCP range includes the broadcast address")
        return self


class PortAssignment(Strict):
    range: str
    profile: str

    @property
    def numbers(self) -> list[int]:
        m = PORT_RANGE.match(self.range)
        assert m is not None
        lo = int(m.group(1))
        hi = int(m.group(2) or lo)
        return list(range(lo, hi + 1))

    @field_validator("range")
    @classmethod
    def shape(cls, v: str) -> str:
        m = PORT_RANGE.match(v)
        if not m:
            raise ValueError(f"port range '{v}' must look like 'port1-port24' or 'port5'")
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if lo < 1 or hi < lo:
            raise ValueError(f"port range '{v}' is empty or backwards")
        return v


class Switch(Strict):
    name: str = Field(pattern=r"^[A-Z0-9][A-Z0-9-]*$")
    serial: str = Field(pattern=r"^S[0-9A-Z]{15}$")
    model: str
    location: str
    ports: tuple[PortAssignment, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def no_overlap(self) -> Switch:
        used: dict[int, str] = {}
        for assignment in self.ports:
            for n in assignment.numbers:
                if n in used:
                    raise ValueError(
                        f"switch {self.name}: port{n} is in both '{used[n]}' and '{assignment.range}'"
                    )
                used[n] = assignment.range
        return self


class Site(Strict):
    site: str = Field(pattern=r"^[A-Z]+-\d{2}$")
    description: str
    fortigate: FortiGate
    radius_servers: tuple[RadiusServer, ...] = Field(min_length=1)
    logging: Logging
    hosts: dict[str, IPv4Address] = Field(default_factory=dict)
    vlans: tuple[Vlan, ...] = Field(min_length=1)
    switches: tuple[Switch, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def check(self) -> Site:
        ids = [v.id for v in self.vlans]
        if len(set(ids)) != len(ids):
            raise ValueError(f"duplicate VLAN ids in {sorted(ids)}")
        names = [v.name for v in self.vlans]
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate VLAN names in {sorted(names)}")
        nets = [v.subnet for v in self.vlans] + [self.fortigate.fortilink.address.network]
        for i, a in enumerate(nets):
            for b in nets[i + 1 :]:
                if a.overlaps(b):
                    raise ValueError(f"subnets {a} and {b} overlap")
        for host, addr in self.hosts.items():
            _require_private(addr, f"host {host}")
            if not any(addr in v.subnet for v in self.vlans):
                raise ValueError(f"host {host} ({addr}) is not inside any VLAN at this site")
        serials = [s.serial for s in self.switches]
        if len(set(serials)) != len(serials):
            raise ValueError("duplicate switch serials")
        return self

    def vlan(self, name: str) -> Vlan | None:
        return next((v for v in self.vlans if v.name == name), None)

    def zones_present(self) -> set[str]:
        return {v.zone for v in self.vlans} | {"internet"}
