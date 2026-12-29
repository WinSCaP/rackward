# 0177 — An Aruba Instant access point's ports and cables, over SSH
Status: accepted
Date: 2026-12-29
Amends: 0175 (Aruba Instant over SSH)

## Context
Instant's SNMP agent has no LLDP-MIB and lists only the conductor's ports (0174), so the map had an access point's cable only when its
switch reported it. Each access point answers `show ap debug lldp neighbor` to the View Only account (seen on three AP-515s, 8.13.0.0),
but only about itself. The short form has no name, address or port ID of the neighbour; `interface eth0 detail` has.

## Decision
- **`aruba_ssh` reads each access point's neighbours**, with the short form and then the detail of each port it lists. Commands stay a
  fixed list: eth0 and eth1.
- **Ports are those known to be in use:** the uplink port in `show aps`, and any port with a neighbour. No other port is made up.
- **All neighbours are passed on**, RouterOS's one per VLAN too. `correlate` already prefers the port over the VLANs.
- **Still one login per access point and cycle.** The members were already read for their logs, by the log loop. The cycle's visit now
  reads both, and the log loop uses them.

## Consequences
- A cable shows without help from the switch's side. With both sides it is confirmed (100).
- A cycle now waits for the members. One that can't be read is a warning, and its cable then rests on the switch's report alone.
- Speed and unused ports of the other access points stay unknown.
