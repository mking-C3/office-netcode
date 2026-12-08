# Incident 02: Firewall configuration from 45 minutes down to 10

I manage more than 150 VPN tunnels, including direct site-to-site VPNs with clients. 110 of them run to firewalls my employer leases to clients for air-gapped AV networks, and most of those firewalls are Fortinet FortiGates. Every new unit needs a configuration before it goes out.

## Symptom

Configuring each firewall took 30 to 45 minutes per unit.

## Impact

That time repeated for every unit deployed.

## Root cause

Each configuration was built by hand, even though only a few parameters change from one deployment to the next.

## Fix at the source

Using Claude, I built a tool that creates the configuration from the few parameters that change per deployment. Everything that stays the same is built once, in the tool, instead of retyped for every unit.

## What changed after

The tool is now used in production. Firewall configuration dropped from 30 to 45 minutes per unit to 5 to 10 minutes.

The office-netcode repo applies the same idea to a whole office: the parts that differ per site live in one YAML file, and everything else is generated.
