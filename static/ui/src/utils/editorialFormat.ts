const ACTION_LABELS: Record<string, string> = {
  IMMEDIATE_QUARANTINE_AND_8D_CAPA: 'Hold release & start remediation plan',
  ENGINEERING_HOLD_AND_SUPPLIER_AUDIT: 'Place hold & audit upstream dependency',
  MONITOR_WITH_CONFLUENCE_TRACE: 'Monitor & log in Confluence',
};

const DISPOSITION_LABELS: Record<string, string> = {
  RETURN_TO_VENDOR_SCAR: 'Switch to fallback mirror',
  HOLD_PENDING_MRB: 'Freeze deployments (review)',
  REWORK: 'Pin alternative version',
  SCRAP: 'Revoke package release',
};

const STANDARD_LABELS: Record<string, string> = {
  PCI_DSS_4_0: 'PCI-DSS 4.0',
  SOC2_TYPE_II: 'SOC 2 Type II',
  ISO_27001: 'ISO 27001',
  FDA_21_CFR_820: 'FDA 21 CFR 820',
  ISO_26262: 'ISO 26262',
  AS9100: 'AS9100',
};

const FDA_CLASS_LABELS: Record<string, string> = {
  CLASS_I: 'SEV-1 (Critical)',
  CLASS_II: 'SEV-2 (High)',
  CLASS_III: 'SEV-3 (Moderate)',
};

const STATUS_LABELS: Record<string, string> = {
  QUARANTINED: 'On hold',
  AT_RISK: 'At risk',
  CLEARED: 'Cleared',
};

const AUDIT_LABELS: Record<string, string> = {
  LOT_REGISTERED: 'Package Registered',
  STATUS_QUARANTINED: 'Release Hold Applied',
  STATUS_AT_RISK: 'Flagged At Risk',
  STATUS_CLEARED: 'Release Cleared',
  DOSSIER_PUBLISHED: 'Incident Dossier Published',
  SME_ASSIGNED: 'Incident Owner Assigned',
  JIRA_LINKED: 'Jira Ticket Linked',
  CAPA_PLAN_SPAWNED: 'Remediation Tasks Created',
  QUARANTINE_HOLD_INITIATED: 'Hold Initiated',
  IQC_WATCH_ALERT: 'Correlated Package Flagged',
  SBOM_INGESTED: 'CI/CD SBOM Ingested',
  WORKFLOW_GATE_PASSED: 'Workflow Gate Cleared',
  WORKFLOW_GATE_BLOCKED: 'Workflow Gate Blocked',
  CASCADE_HOLD: 'Cascade Hold Applied',
  TWG_OBJECT_SYNC: 'Teamwork Graph Synced',
  FINDING_TRIAGE_UPDATED: 'Vulnerability Triage Updated',
  VULNERABILITY_POLICY_UPDATED: 'Vulnerability Policy Updated',
};

function titleFallback(raw: string): string {
  return raw
    .split('_')
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
    .join(' ');
}

export function formatRecommendedAction(code: string): string {
  return ACTION_LABELS[code] ?? titleFallback(code);
}

export function formatDisposition(code: string): string {
  return DISPOSITION_LABELS[code] ?? titleFallback(code);
}

export function formatStandard(code: string): string {
  return STANDARD_LABELS[code] ?? code.replace(/_/g, ' ');
}

export function formatFdaClass(code: string): string {
  return FDA_CLASS_LABELS[code] ?? titleFallback(code);
}

export function formatLotStatus(code: string): string {
  return STATUS_LABELS[code] ?? titleFallback(code);
}

const ARTIFACT_KIND_LABELS: Record<string, string> = {
  JIRA_ISSUE: 'Jira Incident',
  CONFLUENCE_SOP: 'Confluence Runbook',
  ATLASSIAN_GOAL: 'Atlassian Goal',
};

const NODE_CATEGORY_LABELS: Record<string, string> = {
  SUPPLIER: 'Registry',
  LOT: 'Package Release',
  ASSEMBLY: 'Service',
  JIRA_ISSUE: 'Jira Incident',
  CONFLUENCE_SOP: 'Confluence Runbook',
  ATLASSIAN_GOAL: 'Atlassian Goal',
};

export function formatAuditAction(code: string): string {
  return AUDIT_LABELS[code] ?? titleFallback(code);
}

export function formatArtifactKind(code: string): string {
  return ARTIFACT_KIND_LABELS[code] ?? titleFallback(code);
}

export function formatNodeCategory(code: string): string {
  return NODE_CATEGORY_LABELS[code] ?? titleFallback(code);
}
