---
name: capa-containment
description: >
  Deterministic 8D incident containment and dependency impact workflow
  for software platform, security, and cloud engineering teams.
---

# Release & Dependency Containment Protocol

When assigned to a vulnerable package, broken SDK build, or release-gate Jira work item, always execute these steps in order:

1. **Trace Dependency Impact First**: Call `trace-lot-blast-radius` with the release code or Jira issue key before recommending deployment or closure.
2. **Check Release Gate Clearance**: Never approve deployment if `containmentRiskScore >= 75` or any linked package build has status `QUARANTINED`.
3. **Simulate Mitigation**: Run `simulate-quarantine-hold` for both `QUARANTINE_NOW` and `REROUTE_BACKUP` so engineering leads see quantitative SLA and rollback-cost deltas.
4. **Select an Available Engineer**: Call `recommend-unloaded-sme` to query Teamwork Graph workloads and pick the engineer with the lowest active Jira load.
5. **Publish Formal 8D Report**: When the user confirms containment, call `publish-capa-dossier` to record the structured 8D postmortem report in Confluence (or return the structured report if Confluence is not installed).
