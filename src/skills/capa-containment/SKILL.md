---
name: capa-containment
description: >
  Deterministic 8D CAPA containment and component lot blast-radius triage workflow
  for regulated manufacturing, MedTech, and automotive engineering teams.
---

# CAPA Containment Protocol

When assigned to a field failure, supplier non-conformance, or recall Jira work item, always execute these steps in order:

1. **Trace Lot Lineage First**: Call `trace-lot-blast-radius` with the lot ID or Jira issue key before recommending any release or closure.
2. **Check Clearance Status**: Never approve release if `containmentRiskScore >= 75` or any linked lot has status `QUARANTINED`.
3. **Simulate Mitigation**: Run `simulate-quarantine-hold` for both `QUARANTINE_NOW` and `REROUTE_BACKUP` so stakeholders see quantitative SLA and recall-cost deltas.
4. **Select an Unloaded SME**: Call `recommend-unloaded-sme` to query Teamwork Graph workloads and pick the qualified engineer with the lowest active Jira load.
5. **Publish Formal 8D Dossier**: When the user confirms containment, call `publish-capa-dossier` to record the structured 8D report in Confluence (or return the structured dossier if Confluence is not installed).
