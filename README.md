# RecallTwin

![Platform](https://img.shields.io/badge/Atlassian-Forge-0052CC?style=flat-square&logo=atlassian)
![Runtime](https://img.shields.io/badge/Node.js-24.x-339933?style=flat-square&logo=node.js&logoColor=white)
![Language](https://img.shields.io/badge/TypeScript-5.8-3178C6?style=flat-square&logo=typescript&logoColor=white)
![Spec](https://img.shields.io/badge/CycloneDX-1.4--1.6-1F2328?style=flat-square)

Project-scoped CycloneDX SBOM checks, dependency impact tracking, and Jira release gates built on Atlassian Forge.

---

## How it works

```mermaid
flowchart LR
  A["CycloneDX 1.4-1.6 (UI / Webhook)"] --> B["Package Identity & Dependency Graph"]
  B --> C["Findings & Policy (Warn / Block)"]
  C --> D["Jira Release Gate (Panel & Validator)"]
  C --> E["Rovo Agent, MCP & Audit Log"]
```

1. **Ingest:** Import a CycloneDX JSON payload from the Command Center (`Import SBOM`) or the `recalltwin-sbom-ingest` CI/CD webtrigger.
2. **Track:** Normalize package identities/PURLs, map downstream service dependencies, and evaluate advisory findings per Jira project.
3. **Control:** Place manual holds or enforce project-level blocking rules (`Warn only` vs `Block releases`), surfaced directly on linked Jira issues.

---

## Command Center workspaces

| Workspace | Purpose | Key capabilities |
| :--- | :--- | :--- |
| **Releases** | Monitor release readiness | Health filters (`On hold`, `Needs review`, `Ready`), package table, inspector, interactive dependency graph, read-only gate simulator & fix options, owner assignment, Jira task creation |
| **Security & policy** | Triage advisories and set gate rules | Filterable findings by severity and review status (`Needs review`, `Confirmed`, `Fixed`, `Not affected`), SBOM scan history link, `Warn only` / `Block releases` policy toggle |
| **Activity & setup** | Audit and integration setup | Project audit trail (`CSV` export), CycloneDX SBOM documents & scan history, CI/CD webhook secret setup, integration health status, Teamwork Graph sync, MCP/Rovo preview |

---

## Verified workflow (`KAN` reference scenario)

1. **Ingest CycloneDX 1.4–1.6 SBOMs:** Importing `sbom-express-lodash.json` (or triggering `recalltwin-sbom-ingest`) populates `Express 4.18.2` (`On hold`, manually held) and `Lodash 4.17.21` (`Ready`).
2. **Trace dependency blast radius:** Opening **Dependencies** on `Express 4.18.2` maps downstream edges to `recalltwin-wave76-e2e` and linked Jira work items (`KAN-10`, `KAN-11`, `KAN-12`, `KAN-3`, `KAN-4`, `KAN-9`).
3. **Simulate gate & fix options (read-only):** **Release gate simulator & fix options** shows why `Express 4.18.2` would fail a gate check (`Express 4.18.2 is on manual release hold`) and compares modeled mitigation options without modifying release status, Jira issues, or audit logs.
4. **Review policy & audit history:** **Security & policy** tracks findings (`Warn only` active) and links directly via **View SBOM scan history** to **Activity & setup**, showing the 7-event project audit log and recorded CycloneDX `1.5` SBOM import.
5. **Surface status inside Jira (`KAN-9`):** The **RecallTwin Release Gate** issue panel on `KAN-9` surfaces `Blocked` (`CDX-EXPRESS-D628327CF1AB`, `On hold`), the affected service, policy state, and release actions without leaving Jira.

---

## Forge modules

| Surface | Manifest key | Role |
| :--- | :--- | :--- |
| Project Page | `recalltwin-command-center` | Hosts the 3-workspace Command Center Custom UI |
| Issue Panel | `recalltwin-issue-panel` | Displays release gate verdict and hold/clear actions on Jira issues |
| Workflow Validator | `recalltwin-release-gate` | Blocks Jira workflow transitions on company-managed projects when releases fail gate rules |
| Issue Trigger | `recalltwin-auto-link-trigger` | Auto-links Jira issues (`created` / `updated`) matching tracked release IDs |
| Webtrigger | `recalltwin-sbom-ingest` | Authenticated endpoint for CI/CD CycloneDX ingestion |
| Rovo Agent & Skill | `recalltwin-capa-agent` | Release tracing, hold simulation, clearance checks, SME lookup, and Confluence report publishing |
| MCP Server | `recalltwin-mcp` | Exposes `trace-lot-blast-radius`, `simulate-quarantine-hold`, `check-lot-clearance`, and `recommend-unloaded-sme` |
| Teamwork Graph | `recalltwin-twg-connector` | Indexes package release objects into Atlassian Teamwork Graph |

---

## Storage & project layout

- **Forge SQL (`@forge/sql`):** Project-scoped MySQL tables managed via `v001`–`v022` migrations in [`src/storage/schema.ts`](src/storage/schema.ts) with parameterized `sql.prepare().bindParams()` queries.
- **Forge KVS (`@forge/kvs`):** `migration-lease` custom entity for atomic migration locking and expired-lease takeover across cold isolates.
- **Custom UI:** React + TypeScript + Vite app in `static/ui/`, built to `static/ui/dist/`.

```text
recalltwin/
├── src/
│   ├── domain/       CycloneDX parser, PURL normalization, graph traversal, policy & Jira templates
│   ├── handlers/     UI resolver, workflow validator, Jira triggers, Rovo actions, SBOM webhook
│   ├── services/     Project-scoped domain services, SBOM ingestion, Jira/Confluence/TWG sync
│   └── storage/      SQL migrations (v001-v022), KVS lease, repository queries
├── static/ui/        React Custom UI bundle
├── tests/            Unit and integration tests (node:test with mocked Forge APIs)
└── manifest.yml      Forge modules, scopes, and runtime configuration
```

---

## Local development

Install dependencies in both the root package and `static/ui`, then run:

```bash
npm run build:backend   # TypeScript typecheck (tsc --noEmit)
npm run build:ui        # Build Custom UI bundle (static/ui/dist)
npm test                # Compile and run node:test suite
npm run lint            # Run Forge CLI linter
```

> **Note:** `npm run lint` invokes `forge lint`, which requires Node `^22.23.4 || ^24.22.1 || >=26.12.1`.

---

## Deployment & workflow limitations

- `manifest.yml` runs entirely on Atlassian Forge (`nodejs24.x`, Forge SQL, Forge KVS, Rovo, and MCP) with no external paid APIs.
- Teamwork Graph connector sync and external MCP tool execution require enabling the corresponding app/connector toggles in **Atlassian Administration** on the target site.
- **Company-managed vs. team-managed enforcement:** `jira:issuePanel` (**RecallTwin Release Gate**) is read-only and evaluates linked package state in-place across projects. Automated Jira workflow transition blocking (`jira:workflowValidator` — `recalltwin-release-gate`) applies only when bound to a **company-managed (classic)** Jira workflow; on **team-managed** projects (such as `KAN` in the demo), automated workflow transition blocking is inactive and teams rely on issue-panel visibility and `Warn only` advisories.
- Privacy & legal notices: [`PRIVACY.md`](PRIVACY.md) · [`TERMS.md`](TERMS.md).
