# RecallTwin Privacy Policy

Effective Date: November 28, 2026

## 1. Data Residency & Platform Execution
RecallTwin is built on **Atlassian Forge** and executes exclusively within Atlassian's serverless cloud infrastructure (**Runs on Atlassian**). RecallTwin does not transmit, egress, or store customer Jira, Confluence, or Teamwork Graph data on any external third-party servers.

## 2. Data Accessed & Stored
- **Atlassian Cloud APIs (User-Scoped):** RecallTwin accesses Jira work items, Jira assignable users, Confluence spaces/pages (when Confluence is installed), and Atlassian Teamwork Graph context strictly under the invoking user's permissions (`asUser()`).
- **Forge SQL & Forge KVS:** Component lot metadata, supplier records, assembly mappings, and immutable containment audit events are stored inside the tenant-isolated Forge SQL database and Forge Key-Value Store provisioned for your Atlassian site.
- **No Sensitive Credential Harvesting:** RecallTwin does not collect external passwords, payment details, or advertising telemetry.

## 3. Data Retention & Deletion
All app-stored records reside within your Atlassian site's Forge storage and are automatically deleted when the app is uninstalled or when a Teamwork Graph connection is disconnected in Atlassian Administration.

## 4. Contact
For privacy or data deletion inquiries, open an issue in the project repository or contact the maintainer listed on the Atlassian Marketplace listing.
