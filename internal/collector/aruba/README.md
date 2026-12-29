# collector/aruba — Aruba Instant over SSH (decisions 0175, 0177)

The configuration, the logs and the cables of an Aruba Instant 8.x cluster. Its access points, radios and clients come from the `snmp`
collector (decision 0174). See ../README.md for the collector contract and docs/setup-guide.md §9d for setting up access.

| Command | Raw file | Gives |
|---|---|---|
| `show aps` | `show/aps.txt` | each access point's name, address, model, serial and uplink port. They yield to SNMP's |
| `show running-config` (twice) | `show/running-config.txt`, **masked at fetch** | the cluster's config, without a device; its `clock` lines date the logs |
| `show log system`, on every access point | `logs/ap/<ip>.txt` | log entries |
| `show ap debug lldp neighbor`, on every access point; then `… interface eth0 detail` (`eth1`) for a port it lists | `show/lldp/<ip>.txt` (the details) | LLDP neighbours |

- **Read-only:** `run` refuses every other command. The host key is checked before the password is sent.
- **Session** (`ssh.go`): a shell with a terminal. The prompt is learned after login (`ap-1# `, with a space in front when a crash
  file is kept) and marks the end of each answer.
- **Masking** (`config.go`): `secretPart` per line. New Instant versions can bring settings it doesn't know: rather mask too much.
- **Logins** are logged by Instant, so `Fetch` brings every access point's log along and `FetchLogs` uses them while they are fresh.
- `testdata/aruba_ssh/synthetic-8.13/` is hand-written. The scrubber has no rules for this kind: don't commit a recording.
