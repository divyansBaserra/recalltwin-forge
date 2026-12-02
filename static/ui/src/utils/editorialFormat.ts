const ACTION_LABELS: Record<string, string> = {
  IMMEDIATE_QUARANTINE_AND_8D_CAPA: 'Quarantine Lot & Start Investigation',
  ENGINEERING_HOLD_AND_SUPPLIER_AUDIT: 'Engineering Hold & Supplier Review',
  MONITOR_WITH_CONFLUENCE_TRACE: 'Monitor & Track in Confluence',
};

const DISPOSITION_LABELS: Record<string, string> = {
  RETURN_TO_VENDOR_SCAR: 'Return to Supplier (SCAR)',
  HOLD_PENDING_MRB: 'Hold Pending Quality Review',
  REWORK: 'Authorized Rework',
  SCRAP: 'Quarantine & Scrap',
};

const STANDARD_LABELS: Record<string, string> = {
  FDA_21_CFR_820: 'FDA 21 CFR 820 (MedTech)',
  ISO_26262: 'ISO 26262 (Automotive)',
  AS9100: 'AS9100 (Aerospace)',
};

const FDA_CLASS_LABELS: Record<string, string> = {
  CLASS_I: 'Class I (High)',
  CLASS_II: 'Class II (Medium)',
  CLASS_III: 'Class III (Low)',
};

const STATUS_LABELS: Record<string, string> = {
  QUARANTINED: 'Quarantined',
  AT_RISK: 'At Risk',
  CLEARED: 'Cleared',
};

const AUDIT_LABELS: Record<string, string> = {
  LOT_REGISTERED: 'Lot Registered',
  STATUS_QUARANTINED: 'Quarantine Applied',
  STATUS_AT_RISK: 'Flagged At Risk',
  STATUS_CLEARED: 'Cleared for Release',
  DOSSIER_PUBLISHED: 'Report Published',
  SME_ASSIGNED: 'Owner Assigned',
  JIRA_LINKED: 'Jira Ticket Linked',
  CAPA_PLAN_SPAWNED: 'Follow-Up Tasks Created',
  QUARANTINE_HOLD_INITIATED: 'Quarantine Started',
  IQC_WATCH_ALERT: 'Related Lot Flagged',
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

export function formatAuditAction(code: string): string {
  return AUDIT_LABELS[code] ?? titleFallback(code);
}
