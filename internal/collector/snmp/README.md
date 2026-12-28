# collector/snmp — M8 (decision 0017)
Any device that answers SNMP v1, v2c or v3. **Read-only:** GET, GETNEXT (v1) and GETBULK only; there is no SET
code. Access setup: `docs/setup-guide.md` §9. Fixtures: `testdata/snmp/`.

- `Fetch` walks only the columns in `oids.go` (`walkRoots`, plus `vendorRoots` by sysObjectID). Each request has a
  3 s timeout and 1 retry, all under the cycle's ctx. The system group must answer; a timeout later fails the
  read; other per-subtree errors become warnings (`_missing.txt`).
- Raw files: `walk.txt` (one varbind per line, `walk.go`) and `target.txt` (the address read; an IP there is the
  device's management IP). `Parse` is pure.
- Interfaces: name = ifName if unique, else ifDescr, else `if<n>`; the other is an alias; ifAlias is the label.
  Loopbacks are skipped. `PortIndex` counts physical ports by ifIndex.
- MAC table: Q-BRIDGE (fdbId → VLAN via dot1qVlanCurrentTable) or BRIDGE-MIB, status self/invalid dropped.
  Bridge port → ifIndex via dot1dBasePortIfIndex; a bridge port without one gets a virtual `BridgePort<n>`.
- LLDP: the local port number is resolved through lldpLocPortTable (by name/alias, MAC), falling back to the
  same ifIndex. Chassis/port IDs: a MAC (subtype 4 / 3) is normalised; an IPv4 network address is printed;
  anything else is text.
- ENTITY-MIB: the top chassis (class 3, contained in 0) gives model, vendor, serial, version.
- LAG MIB: members' `BondParent`, `LACPPartner` (system MAC) and `LACPPartnerPort`.
- Vendor quirks (`vendor.go`) are keyed only on what the agent says (sysObjectID / sysDescr):
  - MikroTik SwitchOS: IF-MIB names are user labels, so ports are `Port<ifIndex>` (like the swos
    collector), the text is the label, and model/version come from sysDescr.
  - MikroTik: serial and version from MIKROTIK-MIB, SFP cages from its optical table.
  - VMware ESXi: the host, its VMs as guests and its datastores ("VMware ESXi" below).
  - Aruba Instant: every access point of the cluster as a device ("Aruba Instant" below).
- Logical interfaces (`stack.go`, any vendor): an LLDP local port, bridge port or LAG member that is a logical
  interface (a Junos unit `ge-0/0/1.0`, a VLAN sub-interface) stands for the port under it: from IF-MIB
  ifStackTable while each layer has one interface under it, else the name `<port>.<number>`. Physical ports are
  never mapped, and an aggregate only to an aggregate (`ae0.0` → `ae0`), never to a member.
- An LLDP local port ID of subtype 7 (locally assigned, often an ifIndex) is what neighbours report, so the port
  takes it as an alias.
- Scrubbing: `Scrub(walk, mapper)` keeps only the OIDs above and maps names, labels, serials, MACs and IPs
  in values **and table indices** (FDB rows, ipAddrTable, LLDP management addresses).

| Fixture | What |
|---|---|
| `swos-2.18/` | CRS317-1G-16S+ on SwitchOS 2.18, v2c, scrubbed recording (2026-11-22). IF-MIB, BRIDGE-MIB, MikroTik OIDs |
| `ex2200c-12.3-01/`, `-02/` | Two Juniper EX2200-C on Junos 12.3R12-S21, v2c, scrubbed recordings (2026-12-07). IF-MIB with ifStackTable, BRIDGE-MIB, LLDP, LAG |
| `synthetic-ap-switch/` | **SYNTHETIC**, from the MIBs: a six-port switch with three Aruba Instant access points (the `synthetic-aruba-instant` cluster) in its LLDP table, each with another form of port ID |
| `synthetic-lldp/` | **SYNTHETIC**, hand-written from the MIBs: LLDP-MIB, Q-BRIDGE, ENTITY, LAG MIB, ipAddrTable |

### VMware ESXi (decision 0051, `esxi.go`)
An agent with sysObjectID `…6876.4.1` is read as a hypervisor. Its sysDescr only fills the version when
VMWARE-SYSTEM-MIB is missing.

- **Extra walks**, only from VMware agents:
  - VMWARE-SYSTEM-MIB product, version, build and update;
  - VMWARE-VMINFO-MIB vmwVmTable (name, guest OS, state) and vmwVmNetTable (NIC name, port group, connected,
    MAC);
  - when health is due (`vendorHealthRoots`), hrStorageTable.
- **Host:** kind server. Vendor, model and serial come from the top ENTITY-MIB entry, which ESXi reports as
  class backplane(4), not chassis. Backplane is accepted only from ESXi agents (`hostEntity`); for every other
  vendor `entity()` still reads chassis only. OS "VMware ESXi". Version `6.7.0 U3 (build 15160138)` on 6.x; from 7.0 the
  update is the third number, so `8.0.3 (build 24677879)`.
- **Guests:**
  - in `Snapshot.Guests`, `vm:<VM ID>` with parent `self` (how they're keyed: decision 0051);
  - up when powered on, down when powered off or suspended;
  - OS from VMware Tools; without Tools the agent says "E: tools not installed", and the OS stays empty;
  - NICs are virtual interfaces with their MAC (none until the VM first runs: ESXi reports zeros),
    `Bridge` = port group.
- **Health:** VMFS and NFS volumes become `storage` items named by the path's last element (ESXi gives no
  datastore name over SNMP). RAM-disk rows (boot banks) and memory are skipped. ESXi 7+ lists OSDATA (VMFS-L)
  as a fixed disk too. A row missing its size or use (a column's walk failed) is `unknown`, not 0 % used.
- **Not served:** BRIDGE-MIB, LLDP-MIB, ipAddrTable. The agent also has no SET support at all.
- **Scrubbing:** VM names → names; NIC names, port groups and volume paths → labels; VM MACs → MACs; guest OS →
  free text.

| Fixture | What |
|---|---|
| `esxi-6.7u3/` | ESXi 6.7 U3 on a mini PC, v3 (SHA/AES), scrubbed recording with health (2026-12-02): 4 VMs, one VMFS volume |
| `esxi-8.0u3/` | ESXi 8.0 U3 nested under VMware Workstation, v3 (SHA/AES), scrubbed recording with health (2026-12-02): one never-run VM without Tools, a datastore and OSDATA |

### Aruba Instant (decision 0174, `aruba.go`)
An agent with a sysObjectID under `…14823.1.2` (apProducts) is an access point. The conductor's agent, which also answers on
the virtual controller's address, lists the whole cluster in AI-AP-MIB aiAccessPointTable; on the others it is empty.

- **One device per access point:** key `ap:<MAC>`, kind ap, name, model as Aruba writes it (`515`), serial, address and
  status. CPU, memory and uptime are its `Usage`, left out while it is down. The version is the virtual controller's, for all.
- **The one that answered** is one of them, not an extra device: found by its own ports' MACs, else
  aiConductorIPAddress / aiMasterIPAddress, else the address read. Only its ports are read. When nothing says which one it
  is, it stays a device of its own, with a warning.
- **No virtual controller address set?** Then the source is the conductor's own address, and lists the cluster only while that
  access point is the conductor. With the address set, the source follows the role.
- **A member read directly** gives itself alone (model and version from sysDescr) and merges with its cluster entry by MAC.
- **MAC table:** not reported. Instant's Q-BRIDGE table holds Wi-Fi clients, on the radio's ifIndex, and the network behind the
  uplink, mostly on port 0; neither is a device cabled to the access point. Radio interfaces (ifType 188) are wireless. No LLDP-MIB.
- **Cables:** from the switch's LLDP, matched by the access point's MAC, address or name (`correlate`'s `aruba_test.go`). A member's own port
  stays unknown. eth0's MAC is also on the bridge and on eth99, a port that is never up.
- **Never read:** aiVirtualControllerKey, a secret.
- **Scrubbing:** access point names → names, serials → serials, MACs in the table index → MACs.

| Fixture | What |
|---|---|
| `aruba-instant-8.13/` | Three AP-515s on 8.13.0.0, v3 (SHA/AES), recorded 2026-12-28 with `snmpwalk` at the conductor and scrubbed; what its owner's masking had changed was put back first (`testdata/README.md`) |
| `synthetic-aruba-instant/` | **SYNTHETIC**, hand-written from AI-AP-MIB: three AP-515s read at the conductor |

### Aruba Instant: radios and Wi-Fi clients (`aruba_wifi.go`)
From the agent of the access point that runs the virtual controller, for the whole cluster; on the others these
AI-AP-MIB tables are empty.

- **Radios** (aiRadioTable): channel, width, transmit power, airtime in use (64 s average), number of clients. The width
  is the channel's suffix: none 20, `+` / `-` 40, `E` 80, `S` 160 MHz. Instant 6 writes the channel as a number, without a
  width that can be trusted. A radio that is down is left out, and so is a third one: it can be 6 GHz, whose channel
  numbers look like the others'.
- **Clients** (aiClientTable) are observed devices (`client:<mac>`, name as announced). The BSSID a client is on says
  which access point (aiWlanTable), and the radio: a radio's BSSIDs count up from its MAC. The access point's address
  in the client's row is only the fallback. A client on neither is a device without an access point, and a warning.
- **Signal** = the radio's noise floor + the client's signal-to-noise ratio: the MIB has no signal of its own. Without
  either it is 0, not known. The noise floor comes without its minus (AP-515, 8.13.0.0).
- **Rates:** Tx is to the client, Rx from it. The MIB says "transmit rate of client", but on a real cluster (AP-515,
  8.13.0.0) idle clients have an Rx rate of 1 or 6 Mbps, what their power-save frames go at, and Android and Linux clients far more Tx than
  Rx bytes.
- **Scrubbing:** a radio's BSSIDs get fakes that still count up from the radio's, so a scrubbed recording keeps each client
  on its radio.
- The name of a client can be a person's user name (802.1X). SSID names aren't read.

| Fixture | What |
|---|---|
| `synthetic-aruba-instant-wifi/` | **SYNTHETIC**, from AI-AP-MIB: three AP-515s, six radios, four clients |
| `aruba-instant-8.13/` | The recording above also has the six radios and 26 clients |

### UPSes and PDUs (M21, decision 0036, `power.go`)
One probe GET (`upsIdentModel`; on APC agents also `upsBasicIdentModel` and `rPDU2IdentModelNumber.1`); an agent that
answers is read further with GETs of its scalars and walks of its outlet columns. APC PowerNet UPS (`upsBasic`,
`upsAdv`, `upsHighPrec`: state from `upsBasicOutputStatus` + the state flags, outlet groups), RFC 1628 UPS-MIB (output
source, battery status, per-line volts / watts / load, alarms, rated power), APC rPDU2 (total watts, energy, outlets).
The UPS's serial is the device's; an APC card's default sysName "Unknown" becomes the UPS's name or model. `WatchPower`
GETs four state OIDs for the UPS watch. Scrubbing maps the UPS / PDU serials and names.

| Fixture | What |
|---|---|
| `apc-smx3000/` | Smart-UPS X 3000 with an AP9630 card, v2c, recorded 2026-11-26, hand-scrubbed (serials, MAC, address) |
| `synthetic-apc-onbattery/` | **SYNTHETIC**: the same with the mains pulled (output status 3, flag 2, 95 s on battery) |
| `synthetic-upsmib/` | **SYNTHETIC**, from RFC 1628: an Eaton on battery, battery low, battery-bad alarm |
| `synthetic-apc-pdu/` | **SYNTHETIC**, from PowerNet-MIB: an AP8853 rPDU2 with three outlets |
