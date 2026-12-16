# Scheduled analytics rule configuration

The detection files are KQL source, not importable ARM/YAML rules. Configure them manually in a Sentinel-enabled workspace after confirming table availability. 

1. Open Analytics in Microsoft Sentinel, create a scheduled analytics rule.
2. Set the name and suggested severity from the query header.
3. Paste the query and configure its frequency and lookback as listed.
4. Set alert threshold to greater than zero returned rows. Review the rule simulation.
5. Map only fields available in the output to compatible entity identifiers. Leave optional empty fields unmapped; check the [entity reference](https://learn.microsoft.com/en-us/azure/sentinel/entities-reference).
6. Configure incident creation and grouping for the same affected entity where appropriate; avoid automatic containment initially.
7. Test positive and negative cases, inspect ingestion latency and duplicate results, obtain change approval and enable in a controlled pilot.

Overlapping lookbacks and fixed time buckets can create repeated alerts or miss patterns crossing bucket boundaries. Measure real ingestion delay and test boundary cases; consider sliding windows, deduplication or grouping where appropriate. Do not disable alerts solely because an IP is shared or trusted.

Microsoft guidance: https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules
