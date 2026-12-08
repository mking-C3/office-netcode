# Deploy

An optional Ansible playbook that applies one site's design to a FortiGate through the FortiOS REST API, using the `fortinet.fortios` collection. CI never runs it. Nothing here has been run against real hardware.

## Check mode is the default

`site.yml` runs every change task in check mode unless you pass `-e apply=true`. A plain run shows what would change and changes nothing.

```bash
pip install ansible-core
ansible-galaxy collection install -r deploy/requirements.yml
export FORTIOS_ACCESS_TOKEN=...        # REST API admin token for the target FortiGate
ansible-playbook -i deploy/inventory.yml deploy/site.yml --limit lab --diff
```

To apply, set the RADIUS shared secret for the site and add `-e apply=true`:

```bash
export RADIUS_SECRET_BRANCH02=...
ansible-playbook -i deploy/inventory.yml deploy/site.yml --limit lab --diff -e apply=true
```

Secrets never live in git. The site files name the environment variable that holds each RADIUS secret, and the playbook refuses to apply if it is empty.

## How the playbook gets its data

The playbook does not parse YAML or templates itself. It runs `netcode validate`, then `netcode export-vars --site <SITE>`, which writes `deploy/vars/<SITE>.json` (ignored by git). Those variables come from the same code that renders `rendered/`, so the review copy and what gets applied cannot drift apart.

## Staged rollout

`inventory.yml` puts devices in three groups. Run them in order, and do not start a stage until the one before it has been stable for an agreed soak period.

1. **lab**: a bench FortiGate and FortiSwitch loaded with the BRANCH-02 design. Run check mode, apply, then test: 802.1X with a managed laptop, MAB with each agentless device type, a guest device landing in the guest VLAN, and Dante audio with clock sync holding through a switch reboot.
2. **pilot**: one real branch, BRANCH-02, in a change window with the rollback plan written down. Run check mode first and compare its output with `git diff` of `rendered/BRANCH-02/`.
3. **remaining**: every other site, one at a time (`serial: 1`), starting with the smallest.

Rollback for any stage: restore the FortiGate configuration backup taken at the start of the change window.

## What the playbook covers

| Covered by the playbook | Applied from `rendered/` during the lab stage |
| --- | --- |
| VLAN interfaces, zones, addresses, address groups | Switch port assignments (`managed-switch` ports) |
| Custom services and firewall policies | QoS maps, queue policy, and QoS policies |
| DHCP servers | IGMP snooping and querier settings |
| RADIUS servers and the NAC user group | Syslog and NetFlow settings |
| 802.1X and MAB port security policies | DNS and NTP server settings |

Module argument names can change between `fortinet.fortios` releases. Check `ansible-doc fortinet.fortios.<module>` for the version you install before applying.
