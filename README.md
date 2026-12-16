# Microsoft Sentinel | Detection Engineering

**Prasad Basapuri · Security Engineering Portfolio**

A practical library of Microsoft Sentinel detection concepts, Kusto Query Language (KQL) rules and investigation workflows covering identity, Azure control-plane, endpoint, network and email security.

This portfolio reflects areas of professional security engineering experience and independently recreated examples. It does not contain customer configurations or claim that these specific rules were deployed in production.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-001](detections/identity/DE-001-password-spray.kql) | Potential password spray | `SigninLogs` | Medium | T1110.003 |
| [DE-002](detections/identity/DE-002-guest-invitation.kql) | Successful external guest invitation | `AuditLogs` | Low | T1136.003 (contextual) |
| [DE-003](detections/identity/DE-003-directory-role-addition.kql) | Successful directory role membership addition | `AuditLogs` | Medium | T1098.003 |
| [DE-004](detections/cloud/DE-004-azure-rbac-write.kql) | Successful Azure RBAC role assignment write | `AzureActivity` | Medium | T1098.003 |
| [DE-005](detections/cloud/DE-005-public-ip-write.kql) | Successful public IP resource write | `AzureActivity` | Low | Contextual cloud exposure monitoring; no direct technique asserted |
| [DE-006](detections/endpoint/DE-006-windows-audit-log-cleared.kql) | Windows security audit log cleared | `SecurityEvent` | High | T1070.001 |
| [DE-007](detections/endpoint/DE-007-rdp-failed-logons.kql) | Repeated failed remote interactive logons | `SecurityEvent` | Medium | T1110.001 (potential) |
| [DE-008](detections/network/DE-008-multiple-destination-ports.kql) | Potential network port scan | `CommonSecurityLog` | Medium | T1046 (potential) |
| [DE-009](detections/email/DE-009-delivered-phishing.kql) | Phishing verdict on delivered email | `EmailEvents` | High | T1566 (potential) |

**Status:** v0.1 starter library. All queries are draft candidates; schema and logic were reviewed against public documentation, but no live Sentinel execution or production validation has been performed. Thresholds and severity are starting points, not universal defaults. MITRE mappings are contextual where indicated.

## Repository layout

```text
detections/
  identity/    # Entra sign-in and directory audit events
  cloud/       # Azure control-plane monitoring
  endpoint/    # Windows Security events
  network/     # Firewall CEF events
  email/       # Defender for Office 365 telemetry
hunting/       # Investigation pivots
analytics-rules/ # Configuration and deployment guide
tests/         # Synthetic validation queries
docs/          # Data onboarding, tuning, triage and roadmap
```

## How to use

1. Ensure the relevant connector is configured and the required table contains events in the Sentinel workspace.
2. Open Logs and run a selected KQL query. Verify columns, event values and output before using it as a rule.
3. Follow the per-query comments for severity, scheduling, suggested entity mappings, false positives, investigation and expected tests.
4. Configure a scheduled rule using the [deployment guide](analytics-rules/README.md). Review overlap, ingestion latency and incident grouping.
5. Validate using [synthetic fixtures](tests/README.md), then perform authorized lab testing and document the results.

## Engineering principles

- Use explicit detection hypotheses and scoped data sources.
- Prefer observable evidence over assumptions; a successful operation does not itself establish malicious intent.
- Return an event timestamp and useful investigation entities.
- Baseline noisy activity, tune thresholds and measure coverage before production use.
- Use change control and analyst approval before response or containment actions.
- Keep personal labs and professional experience clearly distinguished.

## Further reading

- [Microsoft Sentinel scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview)
- [Create scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules)
- [Azure Monitor table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables-index)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)
- [Validation and tuning](docs/detection-lifecycle.md) · [Data prerequisites](docs/data-sources.md) · [Roadmap](docs/roadmap.md)

## Responsible use

Use only in authorized environments. No customer identifiers, production logs, proprietary code, secrets or real user records are included. Sample IPs and names in fixtures are reserved or fictional. Review any employer confidentiality and intellectual property obligations before adding work-derived material.
