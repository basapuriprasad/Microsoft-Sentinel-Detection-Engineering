# Microsoft Entra ID Security

[← Main portfolio](../../README.md) · [Data sources](../../docs/data-sources.md) · [Deployment guide](../../analytics-rules/README.md)

**15 detection candidates | 1 High · 10 Medium · 4 Low**

## Overview

Detect suspicious authentication patterns, identity lifecycle changes and privileged directory operations. The goal is to identify potential account compromise or unauthorized identity changes while distinguishing legitimate administration from malicious activity.

**Status:** Draft lab examples. Live KQL execution, tenant-specific schema checks and production validation are pending. Severity and MITRE ATT&CK mappings are suggested and contextual; a matching event is not automatically an incident.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-001](./DE-001-password-spray.kql) | Potential password spray | `SigninLogs` | Medium | T1110.003 |
| [DE-002](./DE-002-guest-invitation.kql) | Successful external guest invitation | `AuditLogs` | Low | T1136.003 (contextual) |
| [DE-003](./DE-003-directory-role-addition.kql) | Successful directory role membership addition | `AuditLogs` | Medium | T1098.003 |
| [DE-010](./DE-010-repeated-user-failures.kql) | Repeated invalid credentials against one account | `SigninLogs` | Medium | T1110.001 (potential) |
| [DE-011](./DE-011-distributed-user-failures.kql) | Distributed invalid-credential attempts against one account | `SigninLogs` | Medium | T1110.001 (potential) |
| [DE-012](./DE-012-mfa-denials.kql) | Repeated MFA denials or authentication failures | `SigninLogs` | Medium | T1621 (potential) |
| [DE-013](./DE-013-high-risk-success.kql) | Successful sign-in with high sign-in risk | `SigninLogs` | High | T1078.004 (potential) |
| [DE-014](./DE-014-ca-block-burst.kql) | Repeated Conditional Access blocked sign-ins | `SigninLogs` | Low | Contextual policy enforcement; no direct technique asserted |
| [DE-015](./DE-015-multiple-countries.kql) | Successful sign-ins from multiple countries in one hour | `SigninLogs` | Medium | T1078.004 (potential) |
| [DE-016](./DE-016-authentication-method-change.kql) | Authentication method registration or change | `AuditLogs` | Medium | T1098.005 (potential) |
| [DE-017](./DE-017-application-consent.kql) | Application consent granted | `AuditLogs` | Medium | T1098 (potential) |
| [DE-018](./DE-018-service-principal-credential.kql) | Application or service principal credential change | `AuditLogs` | Medium | T1098.001 (potential) |
| [DE-019](./DE-019-conditional-access-change.kql) | Conditional Access policy added, updated or deleted | `AuditLogs` | Medium | T1556 (contextual) |
| [DE-020](./DE-020-account-enabled.kql) | Directory user account enabled | `AuditLogs` | Low | T1098 (potential) |
| [DE-021](./DE-021-password-reset.kql) | Administrative or self-service password reset | `AuditLogs` | Low | T1098 (potential) |

Every linked query contains its own hypothesis, rule schedule, entity mapping, false positives, investigation steps and expected test scenarios.

## Telemetry and prerequisites

| Table | Collection source | Important fields |
|---|---|---|
| `SigninLogs` | Entra sign-in logs | ResultType, UserPrincipalName, IPAddress, ConditionalAccessStatus, risk fields and LocationDetails |
| `AuditLogs` | Entra directory audit logs | OperationName, Result, InitiatedBy, TargetResources, CorrelationId |

1. Collect Entra sign-in and audit telemetry using the Microsoft Entra ID connector or configured diagnostic export.
2. Verify licensing and permissions, especially for sign-in risk data; confirm audit activity names in the actual tenant.
3. Baseline sign-in failures and administrative activity by user, application, service account and shared egress IP.

### Telemetry health check

Run this example in the Sentinel Logs workspace before configuring rules. Repeat for each required table.

```kusto
SigninLogs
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

- Account for corporate NAT, VPN exits, mobile users and service-account retries before adjusting failure thresholds.
- Treat guest invitations, password resets, consent and role changes as context-dependent events; use approved change records and identity ownership.
- Do not label multiple countries as impossible travel without reliable timestamps and distance calculation; review risk and authentication details.

## Investigation workflow

1. Identify the account or target object, source IP, application and time window.
2. Review MFA, Conditional Access, device and risk details, followed by successful sign-ins and adjacent audit events.
3. Confirm privilege, guest sponsorship, app consent scope or approved helpdesk activity as applicable; escalate verified compromise using authorized procedures.

## Validation and testing

- Use the password spray synthetic fixture in the repository; confirm its positive and negative outputs.
- Use mock audit events with successful versus failed results and relevant operation names. Never change real privileged access solely for testing.
- Test missing fields, threshold boundaries, duplicate events and ingestion delays where applicable.
- Record expected and observed output, UTC date, environment, query version and reviewer in the [validation matrix](../../docs/validation-matrix.md).
- See [synthetic tests](../../tests/README.md) for the two available executable fixtures. Other use cases have written test scenarios in their KQL headers.

## References

- [SigninLogs schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [AuditLogs schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

## Responsible use

These are independently recreated portfolio examples. Use only in authorized environments; do not publish customer logs, credentials, proprietary configurations or personal data.
