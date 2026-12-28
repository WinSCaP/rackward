# 0170 — Aruba Instant's configuration and logs over SSH
Status: accepted
Date: 2026-12-28
Amends: 0021 (logs), 0035 (config history); next to 0169 (Aruba Instant over SNMP)

## Context
SNMP (0169) gives an Instant cluster's access points, radios and clients, but neither its configuration nor its logs. Instant's
REST API is off by default and by reports needs an account that can change things. Its command line answers `show running-config`
and `show log system` to the View Only account (seen on three AP-515s, 8.13.0.0). It needs a terminal, ends each answer with
its prompt, and has no paging (Oxidized's recorded session of an AP-515 on 8.10).

## Decision
- **A collector of its own, `aruba_ssh`**, next to the SNMP source and not part of it: another account, another port, and either
  works without the other. Three fixed commands: `show aps`, `show running-config`, `show log system`. Anything else is refused.
- **The access points stay one device each.** `show aps` gives serial and address, by which correlate joins them with the SNMP
  source's. These records yield (`Device.Yields`): what SNMP says wins.
- **The configuration has no device**, like that of a UniFi site without a gateway. It is the whole cluster's. Kept on the
  conductor, its history would start again whenever another access point takes that role.
- **Secrets are masked at fetch**, by a rule that rather masks too much: everything after a word that names a secret, after a user's
  name, and any long run of hex or base64.
- **The configuration is read twice in a row.** If the two differ in more than secrets, one is incomplete or a change is under way:
  it is left out until the next read. A secret that differs is one Instant encrypts anew each time. It is masked without a
  fingerprint, or every read would show a changed password.
- **Each access point's log** is read from itself, with the same account. An access point that can't be read is named, and the
  others are kept.
- **As few logins as possible**, because Instant logs each one. A cycle's login brings the log too, and the log loop uses that instead of
  its own. Rackward's own logins are left out of Logs, as is a "failed" login in the two seconds before a successful one by the same
  user: Instant writes it when a client asks which ways to log in there are. So is the line that says every five minutes that Activate is off.
- **Log times** are local and have no year. The zone and its summer time come from the config's `clock` lines.
- **The host key is checked before the password is sent.** Without one set, the source fails and says which key it was shown, to
  compare and paste. `insecure: true` takes any key and logs a warning. Several keys can be set: one per access point.

## Consequences
- A changed setting shows within a cycle. A changed secret shows too, unless Instant encrypts it anew for each read.
- An access point added to the cluster needs its host key added before its log is read.
- Read at an address that isn't the conductor's any more, `show aps` may not list the cluster.
- The parsers were run on real, masked output of one cluster. The SSH session itself was tested against a stand-in, not yet a real access point.
