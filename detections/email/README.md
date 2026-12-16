# Microsoft Defender for Office 365 | Email Security

[← Main portfolio](../../README.md) · [Data sources](../../docs/data-sources.md) · [Deployment guide](../../analytics-rules/README.md)

**10 detection candidates | 5 High · 4 Medium · 1 Low**

## Overview

Detect threat-classified email delivery, phishing campaigns, suspicious outbound volume, URL click-through and post-delivery activity. The rules combine detection verdicts with message delivery evidence to support investigation.

**Status:** Draft lab examples. Live KQL execution, tenant-specific schema checks and production validation are pending. Severity and MITRE ATT&CK mappings are suggested and contextual; a matching event is not automatically an incident.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-009](./DE-009-delivered-phishing.kql) | Phishing verdict on delivered email | `EmailEvents` | High | T1566 (potential) |
| [DE-047](./DE-047-delivered-malware.kql) | Malware verdict on delivered email | `EmailEvents` | High | T1566.001 (potential) |
| [DE-048](./DE-048-phish-campaign.kql) | Phishing verdict campaign targeting multiple recipients | `EmailEvents` | High | T1566 (potential) |
| [DE-049](./DE-049-first-contact-phish.kql) | First-contact inbound phishing verdict | `EmailEvents` | Medium | T1566 (potential) |
| [DE-050](./DE-050-impersonation-policy.kql) | Anti-phishing impersonation policy match | `EmailEvents` | Medium | T1656 (potential) |
| [DE-051](./DE-051-outbound-recipient-burst.kql) | Outbound sender with unusually broad recipient fan-out | `EmailEvents` | Medium | T1078.004 (contextual) |
| [DE-052](./DE-052-delivered-authentication-failure.kql) | Delivered inbound message with failed DMARC verdict | `EmailEvents` | Low | T1566 (contextual) |
| [DE-053](./DE-053-malicious-url-clickthrough.kql) | Threat-classified Safe Links click-through | `UrlClickEvents` | High | T1204.001 (potential) |
| [DE-054](./DE-054-malicious-attachment-verdict.kql) | Malicious attachment verdict in email telemetry | `EmailAttachmentInfo` | High | T1566.001 (potential) |
| [DE-055](./DE-055-post-delivery-phish-remediation.kql) | Post-delivery action on phishing-classified email | `EmailPostDeliveryEvents`, `EmailEvents` | Medium | T1566 (contextual) |

Every linked query contains its own hypothesis, rule schedule, entity mapping, false positives, investigation steps and expected test scenarios.

## Telemetry and prerequisites

| Table | Collection source | Important fields |
|---|---|---|
| `EmailEvents` | Defender XDR email event telemetry | NetworkMessageId, RecipientEmailAddress, SenderFromAddress, ThreatTypes, DeliveryAction, AuthenticationDetails |
| `UrlClickEvents` | Safe Links click telemetry | AccountUpn, Url, ThreatTypes, IsClickedThrough, ReportId |
| `EmailAttachmentInfo` | Email attachment telemetry | NetworkMessageId, RecipientEmailAddress, FileName, SHA256, ThreatTypes |
| `EmailPostDeliveryEvents` | Post-delivery action telemetry | NetworkMessageId, RecipientEmailAddress, ActionType, ActionResult |

1. Confirm applicable Defender for Office 365 licensing and enable required Defender XDR advanced hunting data in Sentinel.
2. Verify that each selected table contains workspace data with TimeGenerated and the expected field types and verdicts.
3. Confirm Safe Links click and attachment telemetry availability; ensure authorized access to Explorer or equivalent investigation tools.

### Telemetry health check

Run this example in the Sentinel Logs workspace before configuring rules. Repeat for each required table.

```kusto
EmailEvents
| where TimeGenerated > ago(24h)
| summarize Events=count(), LatestEvent=max(TimeGenerated)
```

## Detection deployment

1. Open the linked KQL file and run the query in Logs against authorized data.
2. Confirm output columns, timestamps, event values and expected volume.
3. Configure a scheduled analytics rule using the frequency, lookback and suggested severity in the query header.
4. Map compatible entities, review incident grouping and overlap, and validate in a controlled pilot before enabling.
5. Record the rule version, owner, test evidence and approval; do not configure automatic containment from an unvalidated candidate.

See the [scheduled rule configuration guide](../../analytics-rules/README.md).

## False-positive tuning

- Account for approved phishing simulations, legitimate bulk senders, first-contact correspondence and mail forwarding.
- Inspect DMARC alignment and message headers; authentication failure alone is not proof of phishing.
- Check ZAP and latest delivery state, deduplicate by message ID and recipient, and avoid duplicate incidents with Defender XDR.

## Investigation workflow

1. Identify message ID, sender, recipient, subject and verdict; verify current mailbox delivery state.
2. Review authentication headers, URL click events and attachment hashes; check endpoint or identity evidence if user interaction is suspected.
3. Assess campaign scope, existing remediation and related incidents; coordinate approved message or account remediation.

## Validation and testing

- Use synthetic rows with delivered versus blocked actions, threat versus benign verdicts, and matching versus unrelated message IDs.
- Use authorized simulations in a lab if available. Do not send real malicious attachments or collect customer mail for public evidence.
- Test missing fields, threshold boundaries, duplicate events and ingestion delays where applicable.
- Record expected and observed output, UTC date, environment, query version and reviewer in the [validation matrix](../../docs/validation-matrix.md).
- See [synthetic tests](../../tests/README.md) for the two available executable fixtures. Other use cases have written test scenarios in their KQL headers.

## References

- [EmailEvents schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)
- [UrlClickEvents schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/urlclickevents)
- [EmailAttachmentInfo schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailattachmentinfo)
- [EmailPostDeliveryEvents schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailpostdeliveryevents)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

## Responsible use

These are independently recreated portfolio examples. Use only in authorized environments; do not publish customer logs, credentials, proprietary configurations or personal data.
