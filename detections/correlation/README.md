# Advanced Security Event Correlation

[← Main portfolio](../../README.md) · [Data sources](../../docs/data-sources.md) · [Deployment guide](../../analytics-rules/README.md)

**5 detection candidates | 5 High · 0 Medium · 0 Low**

## Overview

Use KQL joins, normalized identity or host keys and explicit time ordering to connect related authentication, directory, cloud, email and endpoint events. The sequences are investigative hypotheses; correlation is not proof of causation.

**Status:** Draft lab examples. Live KQL execution, tenant-specific schema checks and production validation are pending. Severity and MITRE ATT&CK mappings are suggested and contextual; a matching event is not automatically an incident.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-066](./DE-066-password-failures-then-success.kql) | Entra repeated invalid credentials followed by success | `SigninLogs` | High | T1110.001; T1078.004 (potential) |
| [DE-067](./DE-067-risky-signin-then-rbac.kql) | High-risk successful sign-in followed by Azure RBAC write | `SigninLogs`, `AzureActivity` | High | T1078.004; T1098.003 (potential) |
| [DE-068](./DE-068-phish-click-then-risky-signin.kql) | Threat-classified click-through followed by high-risk sign-in | `UrlClickEvents`, `SigninLogs` | High | T1204.001; T1078.004 (potential) |
| [DE-069](./DE-069-guest-then-directory-role.kql) | External guest invitation followed by directory role addition | `AuditLogs` | High | T1136.003; T1098.003 (potential) |
| [DE-070](./DE-070-rdp-fail-then-success.kql) | Windows remote interactive failures followed by success | `SecurityEvent` | High | T1110.001; T1021.001 (potential) |

Every linked query contains its own hypothesis, rule schedule, entity mapping, false positives, investigation steps and expected test scenarios.

## Telemetry and prerequisites

| Table | Collection source | Important fields |
|---|---|---|
| `SigninLogs` | Entra sign-in events | UserPrincipalName, IPAddress, ResultType, RiskLevelDuringSignIn |
| `AuditLogs` | Entra directory audit events | OperationName, Result, TargetResources |
| `AzureActivity` | Azure control-plane activity | Caller, OperationNameValue, ActivityStatusValue, ResourceId |
| `UrlClickEvents` | Defender Safe Links telemetry | AccountUpn, IsClickedThrough, ThreatTypes, Url |
| `SecurityEvent` | Windows security audit telemetry | Account, Computer, EventID, LogonType, IpAddress |

1. Confirm all tables needed by each selected query are queryable in the same workspace with appropriate retention.
2. Validate normalized UPNs, directory object IDs and Windows account/host keys; verify guest target object schema and event time semantics.
3. Measure event latency and join cardinality; the queries use one-hour lookbacks and recent-event filters, which may require adjustment.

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

- Avoid assuming that shared IPs or identical names identify the same person; prefer stable object identifiers where available.
- Account for routine failed-then-successful logins, planned privileged changes and approved simulations.
- Measure duplicate join matches and ingestion delays; tune grouping and lookback without losing coverage.

## Investigation workflow

1. Review both events independently and verify matching entity identifiers and chronological order.
2. Check the interval, actor, target, source and supporting telemetry; identify plausible benign explanations.
3. Escalate based on corroborated risk and impact, not correlation alone; preserve evidence for analyst review.

## Validation and testing

- Construct synthetic matching pairs with correct order and time interval, then reverse order, change entity keys or exceed the window for negative tests.
- Test duplicate matches and delayed events; record expected versus actual rows for every correlation candidate.
- Test missing fields, threshold boundaries, duplicate events and ingestion delays where applicable.
- Record expected and observed output, UTC date, environment, query version and reviewer in the [validation matrix](../../docs/validation-matrix.md).
- See [synthetic tests](../../tests/README.md) for the two available executable fixtures. Other use cases have written test scenarios in their KQL headers.

## References

- [KQL join operator](https://learn.microsoft.com/en-us/kusto/query/join-operator)
- [Scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

## Responsible use

These are independently recreated portfolio examples. Use only in authorized environments; do not publish customer logs, credentials, proprietary configurations or personal data.
