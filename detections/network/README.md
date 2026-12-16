# Network & Palo Alto Firewall Security

[← Main portfolio](../../README.md) · [Data sources](../../docs/data-sources.md) · [Deployment guide](../../analytics-rules/README.md)

**10 detection candidates | 1 High · 6 Medium · 3 Low**

## Overview

Analyze firewall CEF telemetry for reconnaissance-like patterns, unexpected administrative traffic, abnormal outbound volume and threat-classified sessions. These queries target observed network behavior, not proof of intrusion.

**Status:** Draft lab examples. Live KQL execution, tenant-specific schema checks and production validation are pending. Severity and MITRE ATT&CK mappings are suggested and contextual; a matching event is not automatically an incident.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-008](./DE-008-multiple-destination-ports.kql) | Potential network port scan | `CommonSecurityLog` | Medium | T1046 (potential) |
| [DE-030](./DE-030-denied-connection-burst.kql) | Palo Alto repeated denied connections to one destination | `CommonSecurityLog` | Medium | T1046 (potential) |
| [DE-031](./DE-031-horizontal-scan.kql) | Palo Alto one source contacting many hosts on one port | `CommonSecurityLog` | Medium | T1046 (potential) |
| [DE-032](./DE-032-outbound-volume.kql) | Palo Alto high outbound byte volume to public IP | `CommonSecurityLog` | Medium | T1041 (potential) |
| [DE-033](./DE-033-outbound-admin-ports.kql) | Palo Alto permitted outbound remote administration traffic | `CommonSecurityLog` | Low | T1021 (contextual) |
| [DE-034](./DE-034-inbound-admin-ports.kql) | Palo Alto permitted inbound remote administration traffic | `CommonSecurityLog` | Medium | T1133 (potential) |
| [DE-035](./DE-035-rare-egress-port.kql) | Palo Alto repeated allowed high-port egress | `CommonSecurityLog` | Low | Contextual network anomaly; no direct technique asserted |
| [DE-036](./DE-036-threat-log-allowed.kql) | Palo Alto threat-classified event with allowed action | `CommonSecurityLog` | High | Contextual threat telemetry; technique depends on signature |
| [DE-037](./DE-037-many-public-destinations.kql) | Palo Alto broad outbound destination fan-out | `CommonSecurityLog` | Low | T1071 (contextual) |
| [DE-038](./DE-038-denied-then-allowed.kql) | Palo Alto denied connections followed by allowed connection | `CommonSecurityLog` | Medium | Contextual policy change or access attempt; no direct technique asserted |

Every linked query contains its own hypothesis, rule schedule, entity mapping, false positives, investigation steps and expected test scenarios.

## Telemetry and prerequisites

| Table | Collection source | Important fields |
|---|---|---|
| `CommonSecurityLog` | CEF via AMA; Palo Alto traffic and threat logs where configured | DeviceVendor, DeviceAction, SourceIP, DestinationIP, DestinationPort, SentBytes, Activity, DeviceEventCategory |

1. Forward authorized firewall CEF logs to a Linux collector running Azure Monitor Agent (AMA), with an appropriate data collection rule (DCR).
2. Confirm the selected facilities, forwarding transport and CEF field parsing; verify Palo Alto vendor labels and action strings.
3. Check session-end logging, byte direction, NAT/translated IPs, zones and duplicate events before deploying.

### Telemetry health check

Run this example in the Sentinel Logs workspace before configuring rules. Repeat for each required table.

```kusto
CommonSecurityLog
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

- Baseline authorized scanners, backup traffic, proxies, bastions and management systems.
- Validate byte totals and session semantics; non-private IPv4 is not necessarily publicly routable. Add separate IPv6 logic where required.
- Treat high ports, denied sessions and destination fan-out as contextual signals; adjust by asset role and application.

## Investigation workflow

1. Identify source, destination, destination port and enforcement action; confirm original versus translated addresses.
2. Review firewall policy, zone, application, threat signature and session details.
3. Correlate endpoint telemetry and approved scanning or transfer activity; verify impact before any blocking action.

## Validation and testing

- Run the standalone port-scan fixture and compare distinct-port counts with the negative case.
- Use synthetic CEF rows for denied/allowed actions, byte totals, destination fan-out and event ordering; avoid probing networks without authorization.
- Test missing fields, threshold boundaries, duplicate events and ingestion delays where applicable.
- Record expected and observed output, UTC date, environment, query version and reviewer in the [validation matrix](../../docs/validation-matrix.md).
- See [synthetic tests](../../tests/README.md) for the two available executable fixtures. Other use cases have written test scenarios in their KQL headers.

## References

- [CommonSecurityLog schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)
- [CEF and Syslog via AMA](https://learn.microsoft.com/en-us/azure/sentinel/connect-cef-syslog-ama)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

## Responsible use

These are independently recreated portfolio examples. Use only in authorized environments; do not publish customer logs, credentials, proprietary configurations or personal data.
