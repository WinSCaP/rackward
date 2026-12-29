# 0176 — One card on Home for an Aruba Instant cluster
Status: accepted
Date: 2026-12-29
Amends: 0024 (the start page), 0101 (live figures on cards); builds on 0174 (Aruba Instant over SNMP)

## Context
A MikroTik source has a card on Home and an Aruba Instant cluster had none. Its source is a plain `snmp` one, stored without its
preset, and SNMP sources have no web page to open.

## Decision
- **What was read says what it is.** An SNMP source gets a card when the devices it reported run Aruba Instant (`WebSources`). Other
  SNMP sources stay without one, and their failures stay off Home, as before.
- **One card for the cluster**, not one per access point. A member added as a source of its own next to its cluster has none.
- **It opens `https://<target>:4343/`**, the virtual controller's page. Rackward itself doesn't read that page.
- **The figures are what Rackward holds already** (0101), without a widget to add or another request: uptime, processor, memory and
  Wi-Fi clients as blocks, then access points up and the firmware.
- **The access point worst off speaks for all**: the shortest uptime, the highest processor and memory use. An average hides the one in
  trouble. The labels say min and max. One that is down counts only as down.
- **Problems of any of its access points** show on the card when they have no card of their own.

## Consequences
- The card appears after the first successful read, not when the source is saved.
- When the source can't be read, the card says so and keeps the last figures.
- Read at an access point that is no longer the conductor, the card shows that one alone.
