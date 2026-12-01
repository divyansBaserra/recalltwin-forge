# RecallTwin — Cross-Silo Component Lineage, Recall Blast-Radius Simulator & CAPA Clearance

Built on **Atlassian Forge** for **Codegeist 2026** (*Category: Apps for Specialized Industries*).

## Problem
When a component lot, supplier batch, or firmware version fails in regulated manufacturing (MedTech FDA 21 CFR 820, Automotive ISO 26262, Aerospace AS9100), Jira shows a single isolated ticket. Quality and release engineers lack live visibility into downstream assemblies, Confluence FMEA/SOP documents, Atlassian Goals, and engineer workloads before shipping or issuing a containment hold.

## Architecture & Bonus Track Integrations
- **Forge SQL (`@forge/sql`):** Multi-tenant isolated MySQL relational store (`rt_suppliers`, `rt_component_lots`, `rt_assemblies`, `rt_lot_edges`, `rt_linked_artifacts`, `rt_audit_events`) using `migrationRunner` and 100% parameterized `sql.prepare().bindParams()`.
- **Bounded Blast-Radius & Simulation Engine (`src/domain/blastRadius.ts`):** Pure, finite-bound BFS (`MAX_GRAPH_HOPS = 6`, `MAX_VISITED_NODES = 500`) computing Containment Risk Score (0-100), Units at Risk, Daily SLA Exposure, and deterministic What-If deltas (`QUARANTINE_NOW`, `REROUTE_BACKUP`, `DELAYED_RECALL`).
- **Teamwork Graph Read + Write:**
  - Queries curated Teamwork Graph fields (`atlassianUserInTeams`, `atlassianTeamMembers`, `atlassianUserAssignedJiraWorkItems`, `atlassianUserGoalsAndProjects`) via `api.asUser().requestTeamworkGraph()` to rank least-loaded SMEs.
  - Exposes `graph:connector` (`recalltwin-twg-connector`) using `@forge/teamwork-graph` `graph.setObjects()` and `@forge/kvs` to index lot lineage in Rovo Search and Rovo Chat.
- **Assignable Rovo Agent, Skill & Actions (`rovo:agent`, `rovo:skill`, `action`):** `@RecallTwin CAPA Agent` bundled with `capa-containment-skill` and 6 typed Forge actions (including Confluence 8D CAPA Dossier publishing).
- **Atlassian MCP Server (`rovo:mcp`):** Exposes `trace-lot-blast-radius`, `simulate-quarantine-hold`, `check-lot-clearance`, and `recommend-unloaded-sme` to Rovo Studio and external MCP clients.
- **Runs on Atlassian Eligible:** Zero external fetch egress; all data and UI stay inside Atlassian Forge.

## Judge Quick-Start
1. Install RecallTwin onto your Jira Cloud site (and optionally Confluence for 8D Dossier auto-publishing).
2. Open any Jira project -> **RecallTwin Command Center** in the left sidebar.
3. Click **Load Reference Case Study** for an instant populated scenario, OR click **+ Register Lot** to register custom suppliers, component lots, regulated assemblies, IQC QA notes, and Jira issue links.
4. Explore the interactive **Blast-Radius Map** (click any node to highlight its lineage and inspect metrics), track **8D CAPA Containment Progress**, run the deterministic **What-If Simulator**, assign the top unloaded SME directly to your Jira CAPA issue in **Teamwork Graph & SMEs**, or execute live MCP tools in **MCP Tools & Audit Trail**.
5. Open any Jira issue to use the **RecallTwin Lot Clearance** panel: link any issue to a component lot (`Link Lot to {ISSUE-KEY}`), enforce release clearance holds, or publish a Confluence 8D CAPA Dossier with direct navigation.
6. *(Optional for TWG Connector push)* In **Atlassian Administration -> Apps -> Connected apps -> RecallTwin -> Connections**, click **Connect** (no external OAuth required), then click **Sync Lots to Teamwork Graph**.

## Key Regulatory & Research Foundations
- **AIAG-VDA FMEA Action Priority (`HIGH` / `MEDIUM` / `LOW`):** Prioritizes containment gates beyond naive risk thresholds.
- **FDA 21 CFR 7.3(m) & 820.100 8D CAPA Dossier:** Automates structured 8D problem definition, interim containment, and verification records directly in Confluence.
- **Supply Chain Ripple Effect & Capacity-Constrained Backup Rerouting:** Models multi-hop supplier-to-assembly SLA penalties and backup vendor capacity coverage client-side at zero extra cloud cost.
