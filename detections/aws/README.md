# AWS CloudTrail Security

[← Main portfolio](../../README.md) · [Data sources](../../docs/data-sources.md) · [Deployment guide](../../analytics-rules/README.md)

**10 detection candidates | 4 High · 6 Medium · 0 Low**

## Overview

Monitor AWS account and management API activity for potentially unauthorized root use, IAM changes, network-policy modifications and disruption of logging or security services. API success does not by itself prove a harmful configuration.

**Status:** Draft lab examples. Live KQL execution, tenant-specific schema checks and production validation are pending. Severity and MITRE ATT&CK mappings are suggested and contextual; a matching event is not automatically an incident.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-056](./DE-056-root-management-use.kql) | AWS root principal management activity | `AWSCloudTrail` | High | T1078.004 (potential) |
| [DE-057](./DE-057-iam-user-created.kql) | AWS IAM user creation | `AWSCloudTrail` | Medium | T1136.003 (potential) |
| [DE-058](./DE-058-access-key-created.kql) | AWS IAM access key creation | `AWSCloudTrail` | Medium | T1098.001 (potential) |
| [DE-059](./DE-059-iam-policy-grant.kql) | AWS IAM managed or inline policy grant | `AWSCloudTrail` | Medium | T1098.003 (potential) |
| [DE-060](./DE-060-cloudtrail-logging-disabled.kql) | AWS CloudTrail logging stop or trail deletion | `AWSCloudTrail` | High | T1562.008 (potential) |
| [DE-061](./DE-061-security-group-ingress.kql) | AWS security group ingress authorization or modification | `AWSCloudTrail` | Medium | T1562.007 (potential) |
| [DE-062](./DE-062-s3-public-block-change.kql) | AWS S3 public access block configuration change | `AWSCloudTrail` | Medium | T1530 (contextual exposure) |
| [DE-063](./DE-063-kms-key-disable.kql) | AWS KMS key disabled or scheduled for deletion | `AWSCloudTrail` | High | T1485 (potential) |
| [DE-064](./DE-064-guardduty-detector-change.kql) | AWS GuardDuty detector update or deletion | `AWSCloudTrail` | High | T1562.001 (potential) |
| [DE-065](./DE-065-api-denial-burst.kql) | AWS principal with repeated authorization failures | `AWSCloudTrail` | Medium | T1087 / T1580 (contextual; depends on API) |

Every linked query contains its own hypothesis, rule schedule, entity mapping, false positives, investigation steps and expected test scenarios.

## Telemetry and prerequisites

| Table | Collection source | Important fields |
|---|---|---|
| `AWSCloudTrail` | Amazon Web Services S3 CloudTrail connector | EventSource, EventName, UserIdentityArn, UserIdentityType, SourceIpAddress, RecipientAccountId, AWSRegion, ErrorCode, RequestParameters |

1. Configure CloudTrail delivery and the supported Sentinel AWS S3 connector, including the S3/SQS notification flow and authorized IAM role as applicable.
2. Verify intended accounts, regions, management-event coverage and cross-account permissions; confirm data reaches AWSCloudTrail.
3. Validate API event names, request JSON and identity fields; verify actual connector setup against Microsoft documentation.

### Telemetry health check

Run this example in the Sentinel Logs workspace before configuring rules. Repeat for each required table.

```kusto
AWSCloudTrail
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

- Baseline approved IAM rotation, infrastructure deployment, account setup and security-service reconfiguration.
- Inspect request parameters and effective state; a policy or detector update may strengthen rather than weaken security.
- Treat empty ErrorCode as a success indicator, not definitive state verification; SourceIpAddress may contain service names.

## Investigation workflow

1. Identify AWS account, region, principal ARN, API name, event ID and source.
2. Inspect CloudTrail request details, IAM policy/scope or effective resource configuration and approved change.
3. Correlate adjacent API actions, GuardDuty findings and identity context; coordinate authorized changes with cloud owners.

## Validation and testing

- Use synthetic CloudTrail events with matching and unrelated API names, empty/nonempty ErrorCode and relevant identity types.
- Test authorization failure counts with synthetic events; avoid disabling real trails, detectors or KMS keys.
- Test missing fields, threshold boundaries, duplicate events and ingestion delays where applicable.
- Record expected and observed output, UTC date, environment, query version and reviewer in the [validation matrix](../../docs/validation-matrix.md).
- See [synthetic tests](../../tests/README.md) for the two available executable fixtures. Other use cases have written test scenarios in their KQL headers.

## References

- [AWSCloudTrail schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/awscloudtrail)
- [Connect AWS to Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/connect-aws)
- [AWS CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

## Responsible use

These are independently recreated portfolio examples. Use only in authorized environments; do not publish customer logs, credentials, proprietary configurations or personal data.
