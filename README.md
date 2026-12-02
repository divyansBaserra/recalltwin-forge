# RecallTwin — Component Lot Traceability, Recall Cost Simulator & Release Clearance

Built on **Atlassian Forge** for **Codegeist 2026** (*Category: Apps for Specialized Industries*).

## Problem
When a supplied component lot or firmware revision fails incoming inspection in regulated manufacturing (`FDA 21 CFR 820`, `ISO 26262`, `AS9100`), a single Jira ticket does not show which finished products, Confluence procedures, Atlassian Goals, and busy engineers are impacted before products ship.

## Architecture & Bonus Track Integrations
- **Forge SQL (`@forge/sql`):** Multi-tenant isolated MySQL relational store (`rt_suppliers`, `rt_component_lots`, `rt_assemblies`, `rt_lot_edges`, `rt_linked_artifacts`, `rt_audit_events`) using `migrationRunner` and 100% parameterized `sql.prepare().bindParams()`.
- **Bounded Blast-Radius & Unified Economic Model (`src/domain/blastRadius.ts`, `src/domain/reliabilityEngine.ts`):** Directed lineage BFS (`MAX_GRAPH_HOPS = 6`, `MAX_VISITED_NODES = 500`, `MAX_EDGES = 1000`), FMEA risk scoring (`S x O x D = RPN`), Stock Buffer Hours, Single-Supplier Risk (`%`), correlated batch matching, and a unified 0–30 day economic model (`computeScenarioCostsAtDay`) shared 1-to-1 between the interactive cost chart and strategy comparison matrix.
- **Teamwork Graph Read + Write:**
  - Queries curated Teamwork Graph fields (`atlassianUserInTeams`, `atlassianTeamMembers`, `atlassianUserAssignedJiraWorkItems`, `atlassianUserGoalsAndProjects`) via `api.asUser().requestTeamworkGraph()` to rank available engineers by open Jira load.
  - Exposes `graph:connector` (`recalltwin-twg-connector`) using `@forge/teamwork-graph` `graph.setObjects()` and `@forge/kvs` to index component lot records in Rovo Search and Rovo Chat.
- **Jira Workflow Gate & Event Auto-Linking (`jira:workflowValidator`, `trigger`):** Hard-enforces containment clearance during Jira workflow transitions (`validateReleaseGateTransition`) whenever linked batches are `QUARANTINED`, and automatically links newly created Jira issues referencing batch codes or part numbers (`avi:jira:created:issue`).
- **Assignable Rovo Agent, Skill & Actions (`rovo:agent`, `rovo:skill`, `action`):** `@RecallTwin CAPA Agent` bundled with `capa-containment-skill` and 6 typed Forge actions (including Confluence investigation report publishing with automatic cross-link comments back onto tracked Jira tickets).
- **Atlassian MCP Server (`rovo:mcp`):** Exposes `trace-lot-blast-radius`, `simulate-quarantine-hold`, `check-lot-clearance`, and `recommend-unloaded-sme` to Rovo Studio and external MCP clients.
- **Runs on Atlassian Eligible:** Zero external fetch egress; all data, calculations, and UI stay inside Atlassian Forge (`$0` LLM / external API billing).

## Quick-Start Verification
1. Install RecallTwin onto your Jira Cloud site (and optionally Confluence for automated investigation report publishing).
2. Open any Jira project -> **RecallTwin Command Center** in the project navigation.
3. Click **Initialize Sample Dataset** to populate a critical-care hardware BOM dataset (`Keller Sensorik GmbH`, `Bergman Electronics AB`, `LOT-2026-402B MEMS Differential Pressure Transducer`, `ICU Patient Monitor PM-400`, `Critical Care Ventilator CV-800`), or click **+ Register Lot** to enter your own batch.
4. Explore the 5 views:
   - **Traceability Map:** Trace upstream supplier to downstream products, SOPs, Jira tickets, and Goals; place/release quarantine holds; apply **Cascade Hold** across related batches; expand **Readiness Checklist & Linked Records**; or **Publish Report to Confluence**.
   - **Lot Matrix:** Inspect all registered batches and scan Jira project issues to link mentions in 1 click.
   - **Cost Simulator:** Scrub the `0–30` day **Projected Cost Over Time** chart and adjust **Delay Window** (`1–30` days) and **Containment Scope** (`10–100%`) sliders in-browser.
   - **Team Workload:** Rank engineers via Teamwork Graph and assign directly to the linked Jira ticket.
   - **Tools & Audit:** Run `recalltwin-mcp` tools live, copy a ready Rovo prompt, and filter the SQL audit log.
5. Open any Jira issue to use **RecallTwin Lot Clearance**: auto-detect lot references, enforce release blocks on quarantined lots, or publish a Confluence report.
6. *(Optional for TWG Connector push)* In **Atlassian Administration -> Apps -> Connected apps -> RecallTwin -> Connections**, click **Connect** (no external OAuth required), then click **Sync Lots to Teamwork Graph**.
