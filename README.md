# Telemetry and evidence guide

| File | IDs | Conceptual source | Notes |
|---|---|---|---|
| signins.csv | S01–S15 | Entra SigninLogs and AADNonInteractiveUserSignInLogs | `timestamp` approximates an event timestamp, `user` maps to UserPrincipalName, `ip` to IPAddress, simplified `outcome` to ResultType interpretation, `app` to AppDisplayName, and `device` to an extracted device label. |
| mailbox.csv | M01–M06 | Microsoft 365 audit / OfficeActivity | `operation` maps to Operation, `ip` approximates ClientIP, and `user` is the affected mailbox in the fixture. In real data explicitly distinguish actor from target mailbox, especially for administrative remediation. |
| case_context.csv | C01–C12 | Synthetic case notes and scoped summaries | Service desk out-of-band user confirmation; a simulated bridge record; scoped Exchange trace, directory audit and endpoint review summaries. These are not raw vendor logs. |
| sha256.json | n/a | Fixture integrity manifest | Hashes of exact CSV bytes. The analyzer stops on mismatch before producing findings. Hash comparison checks file consistency, not who collected the evidence or whether it is authentic. |

The fixture uses stable IDs for traceability, not real Microsoft correlation IDs. No token, credential, session identifier, email content, or identifiable production data is present. Account addresses use *.example domains and all IP values are documentation ranges. Times are UTC.

## Collection and coverage

- Baseline: two earlier Ava managed-device successes (Dec 14 and 16) and one typical mailbox entry. This is a small sample, not proof an IP is globally novel.
- Primary pivot: Dec 17, 14:00–17:00 UTC. The identity window is wider than the message trace (14:08–15:00 UTC), and the Dec 18 entry is a follow-up note rather than additional raw audit exports.
- The supplied endpoint and directory audit records are summaries. No raw endpoint telemetry, full OAuth consent export, packet capture, forensic image, mail content, or confirmed session join is available. Missing data is not proof of absence.
- M02 records rule creation in the scenario. M03 records a mailbox access event. Neither contains a source-of-truth delivery event. Use the trace scope from C08 rather than inferring delivery from rule creation.
- Document the source, query and timezone, coverage, collector, acquisition time, hash, and access restrictions for any real export. Keep originals read-only, perform analysis on copies, and avoid putting production evidence in a public repository.
