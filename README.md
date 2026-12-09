# RecallTwin — Software Supply-Chain Dependency Impact, Cost Simulator & Jira Release Gate

Built on **Atlassian Forge** for **Codegeist 2026**.

## Problem
When a vulnerable npm/PyPI package, faulty SDK release, or regression fails CI/SCA checks (`PCI-DSS 4.0`, `SOC 2 Type II`, `ISO 27001`), a single Jira issue does not show which production services, Confluence runbooks, Atlassian Goals, and busy engineers are affected before deployment goes live.

## Architecture & Bonus Track Integrations
- **Forge SQL (`@forge/sql`):** Multi-tenant isolated MySQL relational store (`rt_suppliers`, `rt_component_lots`, `rt_assemblies`, `rt_lot_edges`, `rt_linked_artifacts`, `rt_audit_events`) using `migrationRunner` and 100% parameterized `sql.prepare().bindParams()`.
- **Bounded Traceability & Economic Model (`src/domain/blastRadius.ts`, `src/domain/reliabilityEngine.ts`):** Directed lineage BFS (`MAX_GRAPH_HOPS = 6`, `MAX_VISITED_NODES = 500`, `MAX_EDGES = 1000`), FMEA risk scoring (`S x O x D = RPN`), Mirror Buffer Hours, Single-Registry Risk (`%`), correlated release matching, and a unified 0–30 day economic model (`computeScenarioCostsAtDay`) shared 1-to-1 between the interactive cost chart and strategy comparison matrix.
- **Jira Workflow Gate & Event Auto-Linking (`jira:workflowValidator`, `trigger`):** Hard-enforces containment clearance during Jira workflow transitions (`validateReleaseGateTransition`) whenever linked releases are `QUARANTINED`, and automatically links newly created Jira issues referencing release codes or package IDs (`avi:jira:created:issue`).
- **Teamwork Graph Read + Write:**
  - Queries curated Teamwork Graph fields (`atlassianUserInTeams`, `atlassianTeamMembers`, `atlassianUserAssignedJiraWorkItems`, `atlassianUserGoalsAndProjects`) via `api.asUser().requestTeamworkGraph()` to rank available engineers by open Jira load.
  - Exposes `graph:connector` (`recalltwin-twg-connector`) using `@forge/teamwork-graph` `graph.setObjects()` and `@forge/kvs` to index package release records in Rovo Search and Rovo Chat.
- **Assignable Rovo Agent, Skill & Actions (`rovo:agent`, `rovo:skill`, `action`):** `@RecallTwin Release Agent` bundled with `capa-containment-skill` and 6 typed Forge actions (including Confluence 8D postmortem publishing with automatic cross-link comments back onto tracked Jira tickets).
- **Atlassian MCP Server (`rovo:mcp`):** Exposes `trace-lot-blast-radius`, `simulate-quarantine-hold`, `check-lot-clearance`, and `recommend-unloaded-sme` to Rovo Studio and external MCP clients.
- **Runs on Atlassian Eligible:** Zero external fetch egress; all data, calculations, and UI stay inside Atlassian Forge (`$0` LLM / external API billing).

## Quick-Start Verification
1. Install RecallTwin onto your Jira Cloud site (and optionally Confluence for automated 8D postmortem publishing).
2. Open any Jira project -> **RecallTwin Command Center** in the project navigation.
3. Click **Initialize Sample Dataset** to populate a realistic software supply-chain dataset (`npm Upstream Registry`, `Internal Artifact Mirror`, `REL-2610-402B @acme/auth-jwt v4.2.1`, `Checkout & Billing API`, `Merchant Settlement Engine`), or click **+ Register Release** to add your own package release.
4. Explore the 5 interactive views:
   - **Dependency Map:** Zoom, filter, hover-highlight dependency paths in real time, and use the sticky right inspector rail to hold/release packages, apply **Cascade Hold**, review **Incident Checklist & Linked Records**, or **Publish 8D Report**.
   - **Release Matrix:** Search across releases, toggle holds inline in 1 click, and scan Jira project issues to link mentions automatically.
   - **Cost Simulator:** Scrub the `0–30` day **Projected Cost Over Time** chart and adjust **Delay Window** (`1–30` days) and **Deployment Coverage** (`10–100%`) sliders live.
   - **Team Workload:** Rank engineers via Teamwork Graph and assign directly to the linked Jira incident.
   - **Tools & Audit:** Run `recalltwin-mcp` tools live, inspect **Tool Contracts**, copy a ready Rovo prompt, and filter the SQL audit log.
5. Open any Jira issue to use **RecallTwin Lot Clearance**: auto-detect release references, enforce release blocks on held packages, or publish a Confluence postmortem.
6. *(Optional for Teamwork Graph Connector push)* In **Atlassian Administration -> Apps -> Connected apps -> RecallTwin -> Connections**, click **Connect** (no external OAuth required), then click **Sync Packages to Teamwork Graph**.
