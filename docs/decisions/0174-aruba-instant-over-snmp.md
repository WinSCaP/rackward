# 0174 — Aruba Instant over SNMP, as a quirk of the snmp collector
Status: accepted
Date: 2026-12-28
Amends: 0017 (the snmp collector)

## Context
The access points of an Aruba Instant cluster elect one of them, the conductor, to run the virtual controller. There are two
ways to read a cluster: the REST API, which returns CLI text and by reports needs a full-privilege user, and SNMP, which is
read with a community or v3 user of its own. AI-AP-MIB aiAccessPointTable lists every access point with its name, address,
serial, model, processor, memory, uptime and status. The MIB says it is empty on access points where the virtual controller
isn't active.

## Decision
- **Not a new kind.** Like ESXi (0051), Instant is a quirk of `snmp` (`aruba.go`), keyed on a sysObjectID under
  `.1.3.6.1.4.1.14823.1.2` (apProducts). Aruba's controllers and switches are elsewhere and are read as before.
- **One device per access point**, self-reported like a UniFi controller's devices, with `Usage` for processor, memory and uptime.
- **Keyed by MAC** (`ap:<mac>`), also the one that answers: the conductor role and the virtual controller's address move.
- **The agent's own record is the access point that answered**, matched by its ports' MACs, else the conductor address the
  virtual controller gives, else the address read. Without any of these it stays separate, with a warning, rather than guessed.
- **Firmware** is the virtual controller's version, the only one the MIB has. `8.6.0.4-8.6.0.4_74969` is shown as
  `8.6.0.4_74969`; two halves that differ are kept as they are.
- **No MAC table.** The agent serves Q-BRIDGE, with Wi-Fi clients on a radio's ifIndex and the wired side on port 0 (on 8.4,
  port 1). `correlate` would take either for devices cabled to the access point.
- **aiVirtualControllerKey is never read**: it is a secret.

## Consequences
- One source at the virtual controller's address gives the whole cluster. A source at a member gives that member alone.
- A cluster can have no virtual controller address. The source is then the conductor's own address, and once another access
  point takes the role it no longer lists the others. Setting the address avoids that.
- Only the ports of the access point that answers are known.
- Checked against a read-out of a real cluster (three AP-515s, 8.13.0.0, SNMPv3): `testdata/snmp/aruba-instant-8.13`. It
  has no virtual controller scalars, so the firmware's build number and the conductor's address are still from the MIB only.
- The agent has no LLDP-MIB: an access point's cable has to come from its switch.
