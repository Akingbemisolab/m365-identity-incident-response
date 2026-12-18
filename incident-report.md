# IR-2026-017: Suspected Microsoft 365 identity and mailbox compromise

**Scenario:** Northline, a fictional organization  
**Severity:** High in the scenario, because a finance mailbox was affected and an external forwarding rule was created.  
**Confidence:** High that the account was used without authorization in the scenario; unknown initial access mechanism and unconfirmed data disclosure.  
**Status at handoff:** Account access was restored in the tabletop after approval. The recorded follow-up found no recurrence in the scoped review. Disclosure assessment remains limited by the available evidence.

## Timeline (UTC, December 17)

| Time | Evidence | What it establishes |
|---|---|---|
| 14:01–14:05 | S03–S05 | Three failed interactive sign-ins for Ava from 203.0.113.77. Result details are not all identical. |
| 14:08 | S06 | A successful interactive sign-in for the same identity and IP. No device ID in the event; MFA was reported as satisfied by claim. |
| 14:09 | S14 | A second identity, Jules, has a failure from the same IP. No success from that IP appears in the supplied window. |
| 14:11–14:14 | M02, M03, S07 | A successful external forwarding rule creation, a mailbox access audit event, and a noninteractive success. Common account, IP and time support correlation; session linkage is unavailable. |
| 14:20–14:24 | C02, C04 | Ava denies both actions via a verified alternate channel. Incident lead approves identity containment and Exchange evidence collection. |
| 14:30–14:46 | C05, S08, C06, M04 | Sign-in disabled; revocation requested; subsequent noninteractive request rejected. Rule details preserved before Exchange removes it. One rejected request does not prove all sessions were invalidated. |
| 15:01–15:40 | C07–C10 | Password and factor review recorded; scoped message trace, endpoint and directory summaries reviewed. |
| 16:05–16:14 | C11, S09, M05 | Re-enable approved and use observed from Ava's managed device. |

## Analysis and competing explanations

1. **Suspicious identity use:** S03–S06 meet the threshold of at least three prior failures in ten minutes on the same user and IP, followed by an interactive success. S01–S02 show a different managed-device baseline. Missing device identity increases uncertainty; it does not prove the device was unmanaged or malicious.
2. **Mailbox compromise:** M02 links a sensitive rule operation to the same user and IP three minutes after S06. M03 supports that a mailbox access event occurred but does not provide message contents. Ava's denial (C02) makes authorized travel, remote work, or a routine device change much less persuasive. The source IP is an investigative lead, not proof of location or who acted.
3. **False positive:** Devon's S10–S13 also cross the threshold. An expected managed device, ordinary mailbox access (M06), no corresponding rule change in the fixture, and user confirmation (C03) support benign disposition. Do not dismiss future events just because an IP or device is familiar.
4. **Possible broader scope:** Jules's S14 justifies checking the source across identities. The dataset does not show a successful sign-in from that source for Jules and does not establish a multi-user compromise or a password spray.
5. **Unknown access mechanism:** In S06 MFA is shown as satisfied by claim. That does not prove the user approved a prompt during the event, a token was stolen, or an MFA control was bypassed. Validate authentication detail, Conditional Access, and noninteractive logs in a real incident before attributing mechanism.
6. **Impact not established beyond observed access and rule change:** C08 reports no delivered forwards to the scoped target in the stated trace window. Other delivery routes, activities outside coverage, and what mailbox content was viewed are unresolved. C09 does not establish that the endpoint is clean. C10 narrows two directory changes but is not a complete persistence sweep.

## Handoff and follow-up

- **Identity:** Review interactive/noninteractive activity after containment and confirm the account only resumes expected access. Preserve authentication and audit export details; review risky sign-ins, enrolled factors, device registrations, app consent, and privileged group/role changes as coverage permits.
- **Exchange:** Confirm the rule is absent, review mailbox-level forwarding, delegates and permissions, and extend trace scope if new targets or indicators emerge. Preserve message trace evidence separately.
- **SOC lead:** Watch for renewed unusual success or mailbox rule changes. Escalate to privacy/legal through the organization's process if evidence supports disclosure or notification assessment. Do not label the exercise a confirmed reportable breach.
- **Control improvement:** Pilot a mailbox-rule correlation after the sign-in threshold. Track alerts per day, cases with corroborating evidence, and benign cases reviewed. Baseline results on known authorized activity before enabling high-severity paging.

All findings above apply only to the bundled exercise. The case has two threshold hits and one corroborated mailbox-rule hit; this is a sample outcome, not a detection performance estimate.
