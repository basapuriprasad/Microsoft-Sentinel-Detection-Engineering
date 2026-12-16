# Detection lifecycle and validation

## Design
State the hypothesis, adversary behavior, required telemetry, blind spots, rule owner and investigation objective. Choose thresholds using baseline data.

## Validate
- Confirm table schema, data freshness and sampling.
- Execute positive and negative fixtures, boundary cases, missing fields and benign lookalikes.
- Run against an authorized lab workspace. Record UTC date, query version, input, expected and observed results.
- Measure ingestion latency, overlap, duplicate alerts and query runtime.
- Pilot, review alerts with analysts, tune and obtain approval before production.

## Investigate
Validate the event and entity; correlate identity, cloud and endpoint context; check change records and existing incidents. Preserve evidence. Containment requires authorized procedures and appropriate approval.

## Measure
Track alert volume, confirmed true positives, false positives, duplicate rate, time to triage and telemetry gaps. Alert precision can be estimated as true positives / (true positives + false positives) for reviewed, labeled alerts; recall cannot be reliably inferred without known missed events.

## Evidence template
| Rule/version | Environment | Date UTC | Test input | Expected | Actual | Result |
|---|---|---|---|---|---|---|
| DE-001 v0.1 | Synthetic | Pending | Positive and negative cases | See tests | Not executed | Pending |

No live results or production metrics are claimed.
