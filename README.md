# RecallTwin — Cross-Silo Component Lineage, Recall Blast-Radius Simulator & CAPA Clearance

Built on **Atlassian Forge** for **Codegeist 2026** (*Category: Apps for Specialized Industries*).

## Problem
When a component lot, supplier batch, or firmware version fails in regulated manufacturing (MedTech FDA 21 CFR 820, Automotive ISO 26262, Aerospace AS9100), Jira shows a single isolated ticket. Quality and release engineers lack live visibility into downstream assemblies, Confluence FMEA/SOP documents, Atlassian Goals, and engineer workloads before shipping or issuing a containment hold.

## Architecture & Bonus Track Integrations
- **Forge SQL (`@forge/sql`):** Multi-tenant isolated MySQL relational store (`rt_suppliers`, `rt_component_lots`, `rt_assemblies`, `rt_lot_edges`, `rt_linked_artifacts`, `rt_audit_events`) using `migrationRunner` and 100% parameterized `sql.prepare().bindParams()`.
- **Bounded Blast-Radius & Computational Reliability Engine (`src/domain/blastRadius.ts`, `src/domain/reliabilityEngine.ts`):** Directed lineage BFS (`MAX_GRAPH_HOPS = 6`, `MAX_VISITED_NODES = 500`, `MAX_EDGES = 1000`) preventing cross-lot contamination across shared assemblies, computing Containment Risk Score (0-100), Units Exposed, AIAG-VDA FMEA `S x O x D` RPN, Supply SPOF & Line Buffer Hours, 0-30 day Weibull Field-Escape Trajectories, Contamination Probability (`%`) across sibling batches, and two-axis What-If deltas (`REROUTE_BACKUP`, `QUARANTINE_NOW`, `DELAYED_RECALL`, `10-100%` containment scope).
- **Teamwork Graph Read + Write:**
  - Queries curated Teamwork Graph fields (`atlassianUserInTeams`, `atlassianTeamMembers`, `atlassianUserAssignedJiraWorkItems`, `atlassianUserGoalsAndProjects`) via `api.asUser().requestTeamworkGraph()` to rank least-loaded SMEs.
  - Exposes `graph:connector` (`recalltwin-twg-connector`) using `@forge/teamwork-graph` `graph.setObjects()` and `@forge/kvs` to index lot lineage in Rovo Search and Rovo Chat.
- **Assignable Rovo Agent, Skill & Actions (`rovo:agent`, `rovo:skill`, `action`):** `@RecallTwin CAPA Agent` bundled with `capa-containment-skill` and 6 typed Forge actions (including Confluence 8D CAPA Dossier publishing).
- **Atlassian MCP Server (`rovo:mcp`):** Exposes `trace-lot-blast-radius`, `simulate-quarantine-hold`, `check-lot-clearance`, and `recommend-unloaded-sme` to Rovo Studio and external MCP clients.
- **Runs on Atlassian Eligible:** Zero external fetch egress; all data and UI stay inside Atlassian Forge.

## Judge Quick-Start
1. Install RecallTwin onto your Jira Cloud site (and optionally Confluence for 8D Dossier auto-publishing).
2. Open any Jira project -> **RecallTwin Command Center** in the left sidebar.
3. Click **Load Case Study** for an instant populated scenario, OR click **+ Register Lot** to register custom suppliers, component lots, firmware revisions, fractional unit costs, regulated assemblies, and Jira issue links.
4. Explore the **Blast-Radius Map** (click any node for cross-surface handoff across tabs), track **8D CAPA Containment Progress** with 1-click gap auto-fix and **Cascade Hold**, adjust both **Delay Window** (`1-30` days) and **Containment Scope** (`10-100%`) sliders in **Containment Simulator**, assign the lowest-load SME directly to your Jira CAPA issue in **Teamwork Graph**, or run live MCP tools in **MCP & Audit Log**.
5. Open any Jira issue to use the **RecallTwin Lot Clearance** panel: auto-detect unlinked lot mentions, link any issue to a component lot (`Link Lot to {ISSUE-KEY}`), view inline FMEA RPN/buffer telemetry, enforce release holds, or publish a Confluence 8D CAPA Dossier (`D1-D8` + FMEA S/O/D table).
6. *(Optional for TWG Connector push)* In **Atlassian Administration -> Apps -> Connected apps -> RecallTwin -> Connections**, click **Connect** (no external OAuth required), then click **Sync Lots to Teamwork Graph**.

## Key Regulatory & Research Foundations
- **AIAG-VDA FMEA Action Priority (`HIGH` / `MEDIUM` / `LOW`):** Prioritizes containment gates beyond naive risk thresholds.
- **FDA 21 CFR 7.3(m) & 820.100 8D CAPA Dossier:** Automates structured 8D problem definition, interim containment, and verification records directly in Confluence.
- **Supply Chain Ripple Effect & Capacity-Constrained Backup Rerouting:** Models multi-hop supplier-to-assembly SLA penalties and backup vendor capacity coverage client-side at zero extra cloud cost.
