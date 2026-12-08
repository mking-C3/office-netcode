"""Export the policy matrix as JSON. The website's interactive matrix reads this file."""

from __future__ import annotations

from netcode.inventory import Inventory
from netcode.policy import matrix


def _describe(inv: Inventory, name: str) -> str:
    svc = inv.service(name)
    if svc.protocol == "icmp":
        return f"{name} (ICMP)"
    return f"{name} ({svc.protocol.upper()} {svc.ports.replace(' ', ', ')})"


def matrix_json(inv: Inventory) -> dict:
    zones = [
        {"id": z.id, "name": z.name, "description": z.description, "agent": z.agent} for z in inv.policy.zones
    ]
    rows = []
    for row in matrix(inv.policy):
        rows.append(
            [
                {
                    "action": c.action,
                    "kind": c.kind,
                    "services": [_describe(inv, s) for s in c.services],
                    "dst_host": c.dst_host,
                    "rationale": c.rationale,
                }
                for c in row
            ]
        )
    return {
        "source": "inventory/zones.yaml",
        "note": "Rows are source zones, columns are destination zones.",
        "zones": zones,
        "cells": rows,
    }
