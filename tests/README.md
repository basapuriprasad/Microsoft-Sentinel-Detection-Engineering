# Synthetic validation

These standalone KQL fixtures use datatable/range rather than real tenant records. Paste each into Logs or a compatible Kusto environment. No attack or production change is required. They mirror the core aggregation logic, not connector integration or the full rule deployment.

| Fixture | Expected |
|---|---|
| [Password spray](DE-001-synthetic.kql) | One matching source, 20 failures and five accounts; the one-account source is excluded. |
| [Port scan](DE-008-synthetic.kql) | One matching source/destination pair with 20 ports; the single-port source is excluded. |

Actual execution: **pending**. Other detection test cases are described in each query header; construct synthetic data with matching schema or generate authorized benign lab events. Record expected vs actual results in the [lifecycle evidence template](../docs/detection-lifecycle.md).
