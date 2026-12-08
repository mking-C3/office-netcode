# Office network reference design

This is the design that `inventory/` describes and `rendered/` implements. It targets one goal: put every device that cannot run a security agent (AV, building systems, physical security, IoT) where it can do its job and nothing else, and make the network itself the place where those devices are watched.

All names and addresses are fictional. Sites are HQ-01 and BRANCH-02.

## Layout

```mermaid
flowchart TB
    INET["Internet"]
    FGT["FortiGate<br/>zones, policy, DHCP, DNS, NTP"]
    MDF["MDF switch<br/>FortiSwitch over FortiLink"]
    IDF["IDF switch<br/>FortiSwitch over FortiLink"]
    NAC["NAC and RADIUS<br/>Management zone"]
    LOG["Log collector to SIEM<br/>Management zone"]

    INET --- FGT
    FGT ---|FortiLink| MDF
    MDF ---|FortiLink ISL| IDF
    MDF --- NAC
    MDF --- LOG

    subgraph EDGE["Edge ports: 802.1X first, then MAB with dynamic VLAN"]
        CORP["Corporate<br/>EAP-TLS"]
        MTR["Conference Rooms"]
        AV["AV Control"]
        BLDG["Building Systems"]
        SEC["Physical Security"]
        IOT["IoT"]
        GUEST["Guest<br/>failed auth lands here"]
    end

    subgraph STATIC["Static ports"]
        DANTE["Dante Audio<br/>IGMP snooping, querier, CS7 and EF"]
    end

    MDF --- EDGE
    IDF --- EDGE
    MDF --- STATIC
    IDF --- STATIC
```

- **Main distribution frame (MDF):** the FortiGate, the core FortiSwitch, and the management servers (network access control (NAC) and RADIUS, log collector, jump host).
- **Intermediate distribution frame (IDF):** one FortiSwitch per closet, joined to the MDF switch by a FortiLink inter-switch link (ISL). Every switch is managed from the FortiGate, so there is one place to read and change switch config.
- **Routing:** the FortiGate is the gateway for every VLAN. All traffic between zones crosses a firewall policy, and every policy logs.
- **DNS and NTP:** each VLAN uses its FortiGate interface for DNS and NTP. No zone needs a firewall rule to reach DNS or NTP servers.

## Zones

| Zone | What lives there | Agent | Traffic inside the zone |
| --- | --- | --- | --- |
| Corporate | Managed laptops and desktops | Yes | Denied |
| Conference Rooms | Microsoft Teams Rooms (MTR) consoles, room cameras, room touch panels | No | Allowed |
| Dante Audio | Dante endpoints, amplifiers, the audio processor's Dante interface | No | Allowed |
| AV Control | Control processors, touch panels, displays, video over IP | No | Allowed |
| Building Systems | Heating, ventilation, and air conditioning (HVAC) controllers, lighting control, BACnet devices | No | Allowed |
| Physical Security | Cameras, door controllers, video management server | No | Allowed |
| IoT | Printers, sensors, signage players | No | Denied |
| Guest | Visitors, and any wired device that fails authentication | No | Denied |
| Management | Switch, access point, and firewall management, NAC, log collector, jump host | Yes | Allowed |
| Internet | Everything past the WAN interface | No | Not applicable |

The full matrix, with the services and the reason for every allowed pair, is in `inventory/zones.yaml`. The rules it enforces, checked by `netcode validate` and the tests:

- Allow rules name specific services. There is no allow rule for all services, anywhere.
- Every rule and every zone's inside traffic setting carries a written reason.
- Guest reaches the internet and nothing else.
- A zone without an agent never starts a connection to Corporate.
- Nothing on the internet can start a connection in.
- Any pair not listed hits the FortiGate implicit deny, which is logged.

## How devices without an agent are identified and placed

Every edge port uses one profile, `edge-nac`, so a technician never needs to know which VLAN a device belongs to.

1. **802.1X first.** Managed laptops present a certificate (EAP-TLS, the Extensible Authentication Protocol with Transport Layer Security). RADIUS checks it and returns the Corporate VLAN.
2. **MAC authentication bypass (MAB) next.** A device with no supplicant times out of 802.1X, and the switch sends its MAC address to RADIUS instead.
3. **Profiling decides the VLAN.** The NAC server matches the device using more than its MAC address: the manufacturer prefix of the MAC (OUI), DHCP options, LLDP and CDP announcements, and the FortiGate's own device identification on each VLAN interface. A known device type maps to a zone, and RADIUS returns that zone's VLAN name. The switch applies it to the port (`framevid-apply`).
4. **Unknown means Guest.** A device that matches no profile, or fails authentication, lands in the Guest VLAN: internet only, no internal access, and a log entry that someone should look at.

A MAC address is easy to copy, which is why profiling matters. A device that claims to be a display but sends DHCP options like a laptop does not match the display profile, so it goes to Guest.

Dante ports are the exception. They use a static VLAN with no authentication, because audio and clock sync must start the moment a device powers up, not after RADIUS answers. These ports sit in locked racks, and the switch still logs every MAC address it learns on them.

## Dante: multicast and clock sync

Dante uses multicast for device discovery, for Precision Time Protocol (PTP) clock sync, and for multicast audio flows. Without care, that multicast floods every port in the VLAN.

- **IGMP snooping** is on for the Dante VLAN, so switches send multicast only to ports that asked for it.
- **The FortiGate is the IGMP querier** on the Dante VLAN. Without a querier, switches stop seeing membership reports, memberships time out, and audio drops after a few minutes.
- **Unknown multicast is not flooded**, so a misbehaving device cannot fill other ports.
- **QoS on Dante ports** follows Audinate's guidance: PTP clock sync marked CS7 goes to the highest queue (7), Dante audio marked EF goes to queue 5, and video conferencing marked AF41 goes to queue 4. Queues are strict priority.
- **Edge ports trust only AF41.** A guest laptop marking its traffic EF or CS7 gets no priority, so it cannot disrupt audio clock sync.
- **Dante audio never leaves its VLAN.** The only rule into the Dante zone from another zone is control traffic from AV Control to the audio processor's control port, plus management from the jump host.

## The network as a detection source

Endpoint agents cannot see a camera or an HVAC controller. The network can.

- **Every policy logs all traffic**, including denies, and the implicit deny is logged. A building controller trying to reach the internet is a log entry, not a silent drop.
- **Syslog to the SIEM** in reliable mode (TCP) with RFC 5424 format, from the FortiGate and from the devices themselves through the syslog rules in the matrix.
- **NetFlow from every VLAN interface** to the flow collector. Flow records show who talked to whom even when no policy fired, which catches lateral movement inside zones where traffic is allowed.
- **Device identification on every VLAN interface** gives the SIEM a device type and MAC address next to each IP address.
- **RADIUS accounting** records which device was on which switch port and when.

Useful detections from these sources: a device in an agentless zone talking to a new destination, an authentication failure followed by a Guest VLAN placement on a port that normally carries a known device type, and spikes in denied traffic from one zone.

## What is out of scope

- Wi-Fi SSIDs, the site-to-site VPN, and the WAN provider handoff.
- The NAC product itself. Any RADIUS server that can profile devices and return a VLAN name works with this design.
- Validation on real hardware. The rendered CLI follows FortiOS 7.6 syntax and is checked for structure by the tests, but it has not been loaded onto a device.
