# collector/aruba — Aruba Instant over SSH (decision 0170)

The configuration and the logs of an Aruba Instant 8.x cluster. Its access points, radios and clients come from the `snmp`
collector (decision 0169). See ../README.md for the collector contract and docs/setup-guide.md §9d for setting up access.

| Command | Raw file | Gives |
|---|---|---|
| `show aps` | `show/aps.txt` | each access point's name, address, model and serial. They yield to SNMP's |
| `show running-config` (twice) | `show/running-config.txt`, **masked at fetch** | the cluster's config, without a device; its `clock` lines date the logs |
| `show log system`, on every access point | `logs/ap/<ip>.txt` | log entries |

- **Read-only:** `run` refuses every other command. The host key is checked before the password is sent.
- **Session** (`ssh.go`): a shell with a terminal. The prompt is learned after login (`ap-1# `, with a space in front when a crash
  file is kept) and marks the end of each answer.
- **Masking** (`config.go`): `secretPart` per line. New Instant versions can bring settings it doesn't know: rather mask too much.
- **Logins** are logged by Instant, so `Fetch` brings the conductor's log along and `FetchLogs` uses it while it is fresh.
- `testdata/aruba_ssh/synthetic-8.13/` is hand-written. The scrubber has no rules for this kind: don't commit a recording.
