# Incident bridge and response runbook

**Case IR-2026-017 | Tabletop record, not a production transcript**  
**Channels:** Incident bridge for coordination; restricted case record for evidence; verified out-of-band contact for the affected user.

## Bridge record

| UTC | Role | Decision / action | Verification |
|---|---|---|---|
| 14:20 | Service Desk | Verified user through an approved alternate channel; user denied sign-in and rule. | C02 |
| 14:24 | Incident Lead | Approved targeted account containment and Exchange evidence collection. No tenant-wide action. | C04 |
| 14:30 | Identity Admin | Recorded disablement and request to revoke sessions; do not assume instant revocation everywhere. | C05; record denied noninteractive attempt S08 as one verification point only |
| 14:40–14:46 | Exchange Admin | Preserved rule details; removed the identified rule. | C06 and M04; obtain separate evidence of rule state and review adjacent persistence in a real case |
| 15:01–15:40 | Identity / Exchange / Endpoint | Completed password and factor review and recorded scoped trace, endpoint, and directory findings. | C07–C10 |
| 16:05 onward | Incident Lead and Identity Admin | Approved managed-device return to service. SOC monitored scoped recurrence. | C11, S09, M05; follow-up C12 |

## Responder checklist

| Phase | Owner | Action | Exit evidence |
|---|---|---|---|
| Triage | SOC | Confirm timestamp, affected user, sign-in result, MFA details, IP, app and device. Verify expected activity outside the suspect mailbox. | Sign-in events, user verification in restricted case, initial severity and scope. |
| Preserve | SOC + Exchange | Record the case time range and export relevant logs. Preserve audit rule details and trace metadata before clearing state when feasible. Keep raw artifacts out of public systems. | Evidence inventory, checksums, restricted access, analyst notes, named collection gaps. |
| Contain | Incident Lead + Identity | Obtain approval; contain the affected account, request session revocation, and confirm limits for affected applications. Check business impact and alternate contact. | Action ID, actor and time; fresh interactive/noninteractive observations; owner for gaps. |
| Eradicate | Exchange + Identity | Remove unauthorized rules after preservation; review related forwarding, delegates, app grants, and authentication factors. Reset credentials and correct unauthorized changes when authorized. | Before/after evidence, documented changes and any incomplete checks. |
| Recover | Identity + user + SOC | Restore access under approval using a managed device and expected authentication factors. Verify expected login and mailbox behavior. Monitor at least one agreed review window. | Approved recovery, clean scoped follow-up, owners and deadlines for open impact checks. |
| Improve | SOC lead | Review alert tuning and response time, run a benign regression example, and verify the detection still routes only corroborated cases for priority review. | Updated rules and a retest record. |

## Stakeholder update example

> We contained a finance account after finding an unusual sign-in and an unauthorized mailbox rule. The rule was removed and normal access was restored after review. The scoped trace did not show delivered forwards to the configured target. We are continuing to assess what data may have been accessed and monitoring for recurrence.

This example is for the fictional case. Avoid sending raw event details to business stakeholders who do not need them.
