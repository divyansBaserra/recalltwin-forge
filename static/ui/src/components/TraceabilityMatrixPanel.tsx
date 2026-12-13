import React, { useEffect, useMemo, useState } from 'react';
import { invoke } from '@forge/bridge';
import {
  AdvisoryRecord,
  ApplicabilityStatus,
  BlastRadiusInput,
  EdgeEvidenceRecord,
  PackageFindingRecord,
  PackageIdentityRecord,
  SbomComponentMembershipRecord,
  SbomDocumentRecord,
  SbomLifecycleState,
  VulnerabilityGatePolicy,
  VulnerabilitySeverity,
} from '../types';
import { formatStandard } from '../utils/editorialFormat';
import {
  MAX_BULK_HOLD_SELECTION,
  selectVisibleBulkBatch,
  toggleBoundedBulkSelection,
} from '../utils/issueGateDisplay';
import {
  ApplicabilityFilter,
  buildManualTriagePayload,
  filterAndPaginateFindings,
  FINDINGS_PAGE_SIZE,
  ManualTriageInput,
  POLICY_SEVERITY_OPTIONS,
  resolvePolicyViewState,
  SeverityFilter,
  togglePolicySeverity,
} from '../utils/vulnFindingsView';

interface ScannedIssue {
  key: string;
  summary: string;
  status: string;
  assigneeName: string;
  matchedLotCode?: string;
}

interface Props {
  dataset: BlastRadiusInput;
  selectedLotId: string;
  selectedLotCode: string;
  projectKey?: string;
  busy: boolean;
  packageIdentities?: PackageIdentityRecord[];
  sbomDocuments?: SbomDocumentRecord[];
  sbomComponents?: SbomComponentMembershipRecord[];
  edgeEvidence?: EdgeEvidenceRecord[];
  advisories?: AdvisoryRecord[];
  packageFindings?: PackageFindingRecord[];
  vulnerabilityPolicy?: VulnerabilityGatePolicy;
  vulnerabilityPolicyCorrupt?: boolean;
  vulnerabilityPolicyError?: string;
  onSaveVulnerabilityPolicy?: (policy: VulnerabilityGatePolicy) => Promise<void>;
  onTriageFinding?: (input: ManualTriageInput) => Promise<boolean | void>;
  onOpenSbomImport?: () => void;
  onFocusLot: (lotId: string) => void;
  onSimulateLot?: (lotId: string) => void;
  onQuickStatusChange: (lotId: string, status: 'QUARANTINED' | 'CLEARED') => Promise<void>;
  onBulkHold?: (lotIds: string[]) => Promise<boolean | void>;
  onLinkIssue: (lotId: string, issueKey: string) => Promise<void>;
}

function sbomBadgeClass(state: SbomLifecycleState): string {
  if (state === 'COMPLETED') return 'rt-badge-CLEARED';
  if (state === 'FAILED') return 'rt-badge-QUARANTINED';
  return 'rt-badge-AT_RISK';
}

function formatSbomStateLabel(state: SbomLifecycleState): string {
  if (state === 'COMPLETED') return 'Completed';
  if (state === 'PARTIAL') return 'Partial (Incomplete)';
  if (state === 'FAILED') return 'Failed';
  if (state === 'PROCESSING') return 'Processing';
  return 'Received';
}

function formatTrustLabel(trust: PackageIdentityRecord['registryTrust'] | undefined): string {
  if (trust === 'VERIFIED_PUBLIC') return 'Verified public registry';
  if (trust === 'CLAIMED_PUBLIC') return 'Claimed public origin';
  if (trust === 'CLAIMED_PRIVATE') return 'Claimed private registry';
  return 'Unknown provenance';
}

function applicabilityBadgeClass(status: ApplicabilityStatus): string {
  if (status === 'AFFECTED') return 'rt-badge-QUARANTINED';
  if (status === 'FIXED' || status === 'NOT_AFFECTED') return 'rt-badge-CLEARED';
  return 'rt-badge-AT_RISK';
}

function formatApplicabilityLabel(status: ApplicabilityStatus): string {
  if (status === 'AFFECTED') return 'Affected';
  if (status === 'NOT_AFFECTED') return 'Not Affected';
  if (status === 'FIXED') return 'Fixed';
  return 'Unknown Applicability';
}

function severityBadgeClass(severity: VulnerabilitySeverity): string {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'rt-badge-QUARANTINED';
  if (severity === 'MEDIUM' || severity === 'UNKNOWN') return 'rt-badge-AT_RISK';
  return 'rt-badge-CLEARED';
}

type MatrixStatusFilter = 'ALL' | 'QUARANTINED' | 'AT_RISK' | 'CLEARED';
type SortField = 'LOT_CODE' | 'DEPLOYMENTS' | 'STATUS';

export const TraceabilityMatrixPanel: React.FC<Props> = ({
  dataset,
  selectedLotId,
  selectedLotCode,
  projectKey,
  busy,
  packageIdentities = [],
  sbomDocuments = [],
  sbomComponents = [],
  edgeEvidence = [],
  advisories = [],
  packageFindings = [],
  vulnerabilityPolicy,
  vulnerabilityPolicyCorrupt = false,
  vulnerabilityPolicyError,
  onSaveVulnerabilityPolicy,
  onTriageFinding,
  onOpenSbomImport,
  onFocusLot,
  onSimulateLot,
  onQuickStatusChange,
  onBulkHold,
  onLinkIssue,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<MatrixStatusFilter>('ALL');
  const [sortField, setSortField] = useState<SortField>('STATUS');
  const [sortAsc, setSortAsc] = useState<boolean>(true);
  const [expandedLotId, setExpandedLotId] = useState<string | null>(null);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [bulkCapHit, setBulkCapHit] = useState<boolean>(false);
  const [findingSeverityFilter, setFindingSeverityFilter] = useState<SeverityFilter>('ALL');
  const [findingApplicabilityFilter, setFindingApplicabilityFilter] = useState<ApplicabilityFilter>('ALL');
  const [findingSearchQuery, setFindingSearchQuery] = useState<string>('');
  const [findingsPage, setFindingsPage] = useState<number>(1);
  const [editingFindingId, setEditingFindingId] = useState<string | null>(null);
  const [triageDraftStatus, setTriageDraftStatus] = useState<ApplicabilityStatus>('AFFECTED');
  const [triageDraftUpgrade, setTriageDraftUpgrade] = useState<string>('');
  const [triageDraftDetail, setTriageDraftDetail] = useState<string>('');
  const [scanning, setScanning] = useState(false);
  const [scanned, setScanned] = useState<ScannedIssue[] | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  const identityByLotId = useMemo(
    () => new Map(packageIdentities.map((p) => [p.lotId, p])),
    [packageIdentities],
  );
  const sbomById = useMemo(() => new Map(sbomDocuments.map((d) => [d.id, d])), [sbomDocuments]);
  const lotNamesById = useMemo(() => new Map(dataset.lots.map((l) => [l.id, l.lotCode])), [dataset.lots]);
  const advisoryById = useMemo(() => new Map(advisories.map((a) => [a.id, a])), [advisories]);
  const findingCounts = useMemo(() => {
    const counts = { affected: 0, unknown: 0, fixed: 0, notAffected: 0 };
    for (const f of packageFindings) {
      if (f.applicabilityStatus === 'AFFECTED') counts.affected += 1;
      else if (f.applicabilityStatus === 'UNKNOWN') counts.unknown += 1;
      else if (f.applicabilityStatus === 'FIXED') counts.fixed += 1;
      else if (f.applicabilityStatus === 'NOT_AFFECTED') counts.notAffected += 1;
    }
    return counts;
  }, [packageFindings]);
  const policyView = useMemo(
    () =>
      resolvePolicyViewState({
        vulnerabilityPolicy,
        vulnerabilityPolicyCorrupt,
        vulnerabilityPolicyError,
      }),
    [vulnerabilityPolicy, vulnerabilityPolicyCorrupt, vulnerabilityPolicyError],
  );
  const fallbackPolicy: VulnerabilityGatePolicy = vulnerabilityPolicy ?? {
    mode: 'ADVISORY_WARNING',
    blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
    blockOnUnknownApplicability: false,
  };
  const [policyDraftMode, setPolicyDraftMode] = useState<'ADVISORY_WARNING' | 'ENFORCE_POLICY'>(fallbackPolicy.mode);
  const [policyDraftSeverities, setPolicyDraftSeverities] = useState<VulnerabilitySeverity[]>(
    fallbackPolicy.blockOnAffectedSeverities,
  );
  const [policyDraftUnknown, setPolicyDraftUnknown] = useState<boolean>(fallbackPolicy.blockOnUnknownApplicability);

  const policySevsKey = fallbackPolicy.blockOnAffectedSeverities.join(',');
  useEffect(() => {
    setPolicyDraftMode(fallbackPolicy.mode);
    setPolicyDraftSeverities(fallbackPolicy.blockOnAffectedSeverities);
    setPolicyDraftUnknown(fallbackPolicy.blockOnUnknownApplicability);
  }, [fallbackPolicy.mode, policySevsKey, fallbackPolicy.blockOnUnknownApplicability]);

  const paginatedFindings = useMemo(
    () =>
      filterAndPaginateFindings({
        findings: packageFindings,
        advisoriesById: advisoryById,
        lotNamesById,
        severityFilter: findingSeverityFilter,
        applicabilityFilter: findingApplicabilityFilter,
        searchQuery: findingSearchQuery,
        page: findingsPage,
        pageSize: FINDINGS_PAGE_SIZE,
      }),
    [
      packageFindings,
      advisoryById,
      lotNamesById,
      findingSeverityFilter,
      findingApplicabilityFilter,
      findingSearchQuery,
      findingsPage,
    ],
  );
  const hasFindingFilters =
    findingSeverityFilter !== 'ALL' || findingApplicabilityFilter !== 'ALL' || findingSearchQuery.trim().length > 0;
  const asmNamesById = useMemo(() => new Map(dataset.assemblies.map((a) => [a.id, a.name])), [dataset.assemblies]);
  const componentsByLotId = useMemo(() => {
    const map = new Map<string, SbomComponentMembershipRecord[]>();
    for (const c of sbomComponents) {
      const list = map.get(c.lotId) ?? [];
      list.push(c);
      map.set(c.lotId, list);
    }
    return map;
  }, [sbomComponents]);
  const evidenceByLotId = useMemo(() => {
    const map = new Map<string, EdgeEvidenceRecord[]>();
    for (const ev of edgeEvidence) {
      for (const nodeId of [ev.sourceId, ev.targetId]) {
        const list = map.get(nodeId) ?? [];
        list.push(ev);
        map.set(nodeId, list);
      }
    }
    return map;
  }, [edgeEvidence]);

  const statusCounts = useMemo(
    () => ({
      ALL: dataset.lots.length,
      QUARANTINED: dataset.lots.filter((l) => l.status === 'QUARANTINED').length,
      AT_RISK: dataset.lots.filter((l) => l.status === 'AT_RISK').length,
      CLEARED: dataset.lots.filter((l) => l.status === 'CLEARED').length,
    }),
    [dataset.lots],
  );

  const visibleLots = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const filtered = dataset.lots.filter((lot) => {
      if (statusFilter !== 'ALL' && lot.status !== statusFilter) return false;
      if (!q) return true;
      const sup = dataset.suppliers.find((s) => s.id === lot.supplierId)?.name ?? '';
      const services = dataset.assemblies
        .filter((a) => a.lotIds.includes(lot.id))
        .map((a) => a.name)
        .join(' ');
      const pkg = identityByLotId.get(lot.id);
      return `${lot.lotCode} ${lot.partNumber} ${lot.partName} ${lot.firmwareVersion ?? ''} ${sup} ${services} ${pkg?.canonicalPurl ?? ''} ${pkg?.ecosystem ?? ''} ${pkg?.namespace ?? ''} ${pkg?.packageName ?? ''} ${pkg?.digestHex ?? ''}`
        .toLowerCase()
        .includes(q);
    });
    const statusRank: Record<string, number> = { QUARANTINED: 0, AT_RISK: 1, CLEARED: 2 };
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortField === 'DEPLOYMENTS') {
        cmp = a.unitCount - b.unitCount;
      } else if (sortField === 'STATUS') {
        cmp = (statusRank[a.status] ?? 9) - (statusRank[b.status] ?? 9);
      } else {
        cmp = a.lotCode.localeCompare(b.lotCode);
      }
      return sortAsc ? cmp : -cmp;
    });
  }, [dataset, identityByLotId, searchQuery, statusFilter, sortField, sortAsc]);

  function toggleSort(field: SortField) {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortField(field);
      setSortAsc(field === 'LOT_CODE' || field === 'STATUS');
    }
  }

  function toggleCheck(lotId: string) {
    setCheckedIds((prev) => {
      const next = toggleBoundedBulkSelection(prev, lotId);
      if (!prev.includes(lotId) && prev.length >= MAX_BULK_HOLD_SELECTION) {
        setBulkCapHit(true);
      } else {
        setBulkCapHit(next.length >= MAX_BULK_HOLD_SELECTION && visibleLots.length > MAX_BULK_HOLD_SELECTION);
      }
      return next;
    });
  }

  async function handleScanIssues() {
    setScanning(true);
    setScanError(null);
    try {
      const res = (await invoke('scanProjectIssuesAction', { projectKey })) as {
        issues: ScannedIssue[];
      };
      setScanned(res.issues ?? []);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to scan project Jira issues.');
    } finally {
      setScanning(false);
    }
  }

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12, marginBottom: 12 }}>
          <div>
            <h3 style={{ margin: '0 0 4px', fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Package &amp; release dependency matrix
            </h3>
            <p className="rt-subtitle" style={{ margin: 0 }}>
              Real-time release gate state, upstream registry mapping, and affected production services
            </p>
          </div>
          <div className="rt-actions" style={{ gap: 8 }}>
            <input
              className="rt-input"
              style={{ maxWidth: 240, height: 32 }}
              placeholder="Search releases or PURL"
              aria-label="Search package releases"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            {onOpenSbomImport && (
              <button
                className="rt-btn rt-btn-compact rt-btn-primary"
                type="button"
                disabled={busy}
                onClick={onOpenSbomImport}
              >
                Import CycloneDX SBOM
              </button>
            )}
          </div>
        </div>
        <div className="rt-actions" style={{ gap: 8, marginBottom: 12 }}>
          {(['ALL', 'QUARANTINED', 'AT_RISK', 'CLEARED'] as MatrixStatusFilter[]).map((sf) => (
            <button
              key={sf}
              type="button"
              className={`rt-pill-btn ${statusFilter === sf ? 'rt-pill-btn-active' : ''}`}
              onClick={() => setStatusFilter(sf)}
            >
              {sf === 'ALL' && `All (${statusCounts.ALL})`}
              {sf === 'QUARANTINED' && `On hold (${statusCounts.QUARANTINED})`}
              {sf === 'AT_RISK' && `At risk (${statusCounts.AT_RISK})`}
              {sf === 'CLEARED' && `Cleared (${statusCounts.CLEARED})`}
            </button>
          ))}
        </div>
        {checkedIds.length > 0 && onBulkHold && (
          <div className="rt-bulk-bar">
            <span>
              <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{checkedIds.length}</span> of{' '}
              {MAX_BULK_HOLD_SELECTION} max release(s) selected for batch containment
              {bulkCapHit ? ` (batch limit of ${MAX_BULK_HOLD_SELECTION} reached)` : ''}
            </span>
            <div className="rt-actions" style={{ gap: 8 }}>
              <button
                type="button"
                className="rt-btn rt-btn-compact rt-btn-subtle-danger"
                disabled={busy}
                onClick={() => {
                  const targets = [...checkedIds];
                  void (async () => {
                    const ok = await onBulkHold(targets);
                    if (ok !== false) {
                      setCheckedIds([]);
                      setBulkCapHit(false);
                    }
                  })();
                }}
              >
                Hold selected ({checkedIds.length})
              </button>
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                onClick={() => {
                  setCheckedIds([]);
                  setBulkCapHit(false);
                }}
              >
                Clear selection
              </button>
            </div>
          </div>
        )}
        <div className="rt-table-scroll">
        <table className="rt-table">
          <thead>
            <tr>
              <th style={{ width: 28 }}>
                <input
                  type="checkbox"
                  aria-label="Select all visible releases (max 10)"
                  checked={(() => {
                    const { selectedIds } = selectVisibleBulkBatch(visibleLots.map((l) => l.id));
                    return selectedIds.length > 0 && selectedIds.every((id) => checkedIds.includes(id));
                  })()}
                  onChange={(e) => {
                    if (e.target.checked) {
                      const { selectedIds, capped } = selectVisibleBulkBatch(visibleLots.map((l) => l.id));
                      setCheckedIds(selectedIds);
                      setBulkCapHit(capped);
                    } else {
                      setCheckedIds([]);
                      setBulkCapHit(false);
                    }
                  }}
                />
              </th>
              <th>
                <button type="button" className="rt-sort-btn" onClick={() => toggleSort('LOT_CODE')}>
                  Release Code {sortField === 'LOT_CODE' ? (sortAsc ? '▲' : '▼') : ''}
                </button>
              </th>
              <th>Package / Version</th>
              <th>Registry</th>
              <th>
                <button type="button" className="rt-sort-btn" onClick={() => toggleSort('DEPLOYMENTS')}>
                  Affected Services {sortField === 'DEPLOYMENTS' ? (sortAsc ? '▲' : '▼') : ''}
                </button>
              </th>
              <th>
                <button type="button" className="rt-sort-btn" onClick={() => toggleSort('STATUS')}>
                  Gate State {sortField === 'STATUS' ? (sortAsc ? '▲' : '▼') : ''}
                </button>
              </th>
              <th>Quick Actions</th>
            </tr>
          </thead>
          <tbody>
            {visibleLots.map((lot) => {
              const supplier = dataset.suppliers.find((s) => s.id === lot.supplierId);
              const exposedAssemblies = dataset.assemblies.filter((a) => a.lotIds.includes(lot.id));
              const isExpanded = expandedLotId === lot.id;
              const identity = identityByLotId.get(lot.id);
              const sbomRefs = componentsByLotId.get(lot.id) ?? [];
              const lotEvidence = evidenceByLotId.get(lot.id) ?? [];
              const gateLabel =
                lot.status === 'QUARANTINED' ? 'On hold' : lot.status === 'AT_RISK' ? 'At risk' : 'Cleared';
              const nextStatus = lot.status === 'QUARANTINED' ? 'CLEARED' : 'QUARANTINED';
              return (
                <React.Fragment key={lot.id}>
                  <tr>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Select ${lot.lotCode}`}
                        checked={checkedIds.includes(lot.id)}
                        disabled={!checkedIds.includes(lot.id) && checkedIds.length >= MAX_BULK_HOLD_SELECTION}
                        title={
                          !checkedIds.includes(lot.id) && checkedIds.length >= MAX_BULK_HOLD_SELECTION
                            ? `Maximum ${MAX_BULK_HOLD_SELECTION} releases per batch hold`
                            : undefined
                        }
                        onChange={() => toggleCheck(lot.id)}
                      />
                    </td>
                    <td>
                      <button
                        type="button"
                        className="rt-link-btn"
                        onClick={() => setExpandedLotId(isExpanded ? null : lot.id)}
                        title="Expand package identity and provenance"
                      >
                        <span className="rt-mono-chip">{lot.lotCode}</span>
                      </button>
                    </td>
                    <td>
                      <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{lot.partName}</span>
                      <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                        {identity?.canonicalPurl ? (
                          <span className="rt-mono-chip" style={{ fontSize: 11 }} title={identity.canonicalPurl}>
                            {identity.canonicalPurl.length > 52
                              ? `${identity.canonicalPurl.slice(0, 51)}...`
                              : identity.canonicalPurl}
                          </span>
                        ) : (
                          <span>
                            {lot.partNumber} {lot.firmwareVersion ? `· ${lot.firmwareVersion}` : ''} ·{' '}
                            {identity?.identityKind === 'LEGACY_COMPONENT'
                              ? 'Legacy component (no PURL)'
                              : 'No package identity record'}
                          </span>
                        )}
                      </div>
                    </td>
                    <td>{supplier?.name ?? lot.supplierId}</td>
                    <td>
                      {exposedAssemblies.length > 0
                        ? exposedAssemblies.map((a) => `${a.name} (${formatStandard(a.regulatedStandard)})`).join(', ')
                        : 'None'}
                    </td>
                    <td>
                      <span className={`rt-badge rt-badge-${lot.status}`}>{gateLabel}</span>
                    </td>
                    <td style={{ whiteSpace: 'nowrap' }}>
                      <div className="rt-actions" style={{ gap: 8, flexWrap: 'nowrap' }}>
                        <button className="rt-btn rt-btn-compact" type="button" onClick={() => onFocusLot(lot.id)}>
                          {lot.id === selectedLotId ? 'Focused' : 'Inspect'}
                        </button>
                        <button
                          className={`rt-btn rt-btn-compact ${nextStatus === 'QUARANTINED' ? 'rt-btn-subtle-danger' : 'rt-btn-subtle-success'}`}
                          type="button"
                          disabled={busy}
                          onClick={() => void onQuickStatusChange(lot.id, nextStatus)}
                        >
                          {nextStatus === 'QUARANTINED' ? 'Place on Hold' : 'Release Hold'}
                        </button>
                      </div>
                    </td>
                  </tr>
                  {isExpanded && (
                    <tr className="rt-detail-row">
                      <td colSpan={7}>
                        <div style={{ display: 'grid', gap: 10 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                            <div style={{ fontSize: 13, color: 'var(--rt-ink-subtle)' }}>
                              <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{lot.partNumber} {lot.firmwareVersion ?? ''}</span>
                              {' · '}Est. deployments: <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{lot.unitCount.toLocaleString()}</span> (model ${lot.unitCostUsd}/node)
                              {' · '}Registry risk: <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{supplier?.riskRating ?? 50}/100</span>
                              {' · '}Fallback capacity estimate: <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{supplier?.maxWeeklyCapacityUnits?.toLocaleString() ?? 'N/A'}/wk</span>
                            </div>
                            <div className="rt-actions" style={{ gap: 8 }}>
                              <button className="rt-btn rt-btn-compact" type="button" onClick={() => onFocusLot(lot.id)}>
                                Open dependency map
                              </button>
                              {onSimulateLot && (
                                <button className="rt-btn rt-btn-compact rt-btn-primary" type="button" onClick={() => onSimulateLot(lot.id)}>
                                  Model impact
                                </button>
                              )}
                            </div>
                          </div>

                          <div
                            style={{
                              display: 'grid',
                              gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
                              gap: 10,
                              padding: '10px 12px',
                              background: 'var(--rt-surface-raised)',
                              border: '1px solid var(--rt-border)',
                              borderRadius: 6,
                              fontSize: 12,
                            }}
                          >
                            <div>
                              <div className="rt-prop-label">Identity &amp; PURL</div>
                              {identity ? (
                                <div style={{ color: 'var(--rt-ink)' }}>
                                  <span style={{ fontWeight: 500 }}>{identity.identityKind}</span> ·{' '}
                                  <span className="rt-mono-chip" style={{ fontSize: 11 }}>
                                    {identity.canonicalPurl ?? 'No PURL (legacy)'}
                                  </span>
                                </div>
                              ) : (
                                <div style={{ color: 'var(--rt-ink-muted)' }}>No package identity record persisted</div>
                              )}
                            </div>
                            <div>
                              <div className="rt-prop-label">Ecosystem / Namespace / Name / Version</div>
                              {identity ? (
                                <div style={{ color: 'var(--rt-ink)' }}>
                                  {identity.ecosystem} · {identity.namespace ?? '(no namespace)'} ·{' '}
                                  {identity.packageName} @ {identity.versionString ?? '(unversioned)'}
                                </div>
                              ) : (
                                <div style={{ color: 'var(--rt-ink-muted)' }}>Not recorded</div>
                              )}
                            </div>
                            <div>
                              <div className="rt-prop-label">Digest &amp; Registry Trust</div>
                              {identity ? (
                                <div style={{ color: 'var(--rt-ink)' }}>
                                  <div>
                                    Digest:{' '}
                                    {identity.digestHex
                                      ? <span className="rt-mono-chip" style={{ fontSize: 11 }}>{identity.digestAlg}:{identity.digestHex.slice(0, 16)}...</span>
                                      : 'None recorded'}
                                  </div>
                                  <div style={{ color: 'var(--rt-ink-subtle)', marginTop: 2 }}>
                                    {formatTrustLabel(identity.registryTrust)} ({identity.registryOrigin})
                                  </div>
                                </div>
                              ) : (
                                <div style={{ color: 'var(--rt-ink-muted)' }}>Unknown provenance</div>
                              )}
                            </div>
                            <div>
                              <div className="rt-prop-label">SBOM Provenance &amp; Dependencies</div>
                              {sbomRefs.length > 0 ? (
                                <div style={{ color: 'var(--rt-ink)' }}>
                                  {sbomRefs.slice(0, 3).map((ref) => {
                                    const doc = sbomById.get(ref.sbomId);
                                    return (
                                      <div key={ref.membershipKey}>
                                        <span className="rt-mono-chip" style={{ fontSize: 11 }}>{ref.sbomId}</span>{' '}
                                        ({ref.componentRole}, {ref.componentType}
                                        {doc ? ` · CDX ${doc.specVersion} · ${formatSbomStateLabel(doc.lifecycleState)}` : ''})
                                      </div>
                                    );
                                  })}
                                  {lotEvidence.length > 0 && (
                                    <div style={{ color: 'var(--rt-ink-subtle)', marginTop: 4 }}>
                                      {lotEvidence.length} SBOM dependency link(s):{' '}
                                      {lotEvidence.slice(0, 2).map((ev) => {
                                        const srcName = lotNamesById.get(ev.sourceId) ?? ev.sourceId;
                                        const dstName = lotNamesById.get(ev.targetId) ?? asmNamesById.get(ev.targetId) ?? ev.targetId;
                                        return `${srcName} -> ${dstName}`;
                                      }).join('; ')}
                                    </div>
                                  )}
                                </div>
                              ) : (
                                <div style={{ color: 'var(--rt-ink-muted)' }}>Manual / non-SBOM registration</div>
                              )}
                            </div>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
          </tbody>
        </table>
        </div>
      </div>

        <div className="rt-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
            <div>
              <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
                CycloneDX SBOM documents ({sbomDocuments.length})
              </h3>
              <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
                Persisted document serials, ingestion lifecycle state, component totals, and payload provenance
              </p>
            </div>
            {onOpenSbomImport && (
              <button className="rt-btn rt-btn-compact" type="button" disabled={busy} onClick={onOpenSbomImport}>
                + Import CycloneDX SBOM
              </button>
            )}
          </div>
          {sbomDocuments.length === 0 ? (
            <p style={{ fontSize: 13, color: 'var(--rt-ink-muted)', margin: 0 }}>
              No CycloneDX SBOM documents have been ingested into this project yet.
            </p>
          ) : (
            <div className="rt-table-scroll">
            <table className="rt-table">
              <thead>
                <tr>
                  <th>Document ID</th>
                  <th>Serial / Version</th>
                  <th>Lifecycle Status</th>
                  <th>Scope</th>
                  <th>Provenance / Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {sbomDocuments.map((doc) => (
                  <tr key={doc.id}>
                    <td>
                      <span className="rt-mono-chip">{doc.id}</span>
                      <div style={{ fontSize: 11, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                        {doc.bomFormat} {doc.specVersion} · SHA {doc.payloadSha256.slice(0, 12)}
                      </div>
                    </td>
                    <td>
                      <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>
                        {doc.serialNumber ?? 'No serial number'}
                      </span>
                      <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                        BOM v{doc.bomVersion}
                      </div>
                    </td>
                    <td>
                      <span className={`rt-badge ${sbomBadgeClass(doc.lifecycleState)}`}>
                        {formatSbomStateLabel(doc.lifecycleState)}
                      </span>
                      {doc.errorSummary && (
                        <div style={{ fontSize: 11, color: 'var(--rt-danger-ink)', marginTop: 4, maxWidth: 260 }}>
                          {doc.errorSummary}
                        </div>
                      )}
                    </td>
                    <td style={{ fontVariantNumeric: 'tabular-nums' }}>
                      {doc.componentCount} component(s) · {doc.edgeCount} edge(s)
                    </td>
                    <td style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                      <div>Actor: {doc.ingestedBy}</div>
                      <div style={{ fontVariantNumeric: 'tabular-nums', color: 'var(--rt-ink-muted)' }}>
                        {doc.updatedAt || doc.createdAt}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          )}
        </div>

        <div className="rt-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
                  Vulnerability advisories &amp; release gate policy ({packageFindings.length} loaded findings · {advisories.length} advisories)
                </h3>
                <span
                  className={`rt-badge ${
                    policyView.status === 'CORRUPT'
                      ? 'rt-badge-QUARANTINED'
                      : policyView.status === 'UNAVAILABLE'
                        ? 'rt-badge-AT_RISK'
                        : policyView.savedPolicy?.mode === 'ENFORCE_POLICY'
                          ? 'rt-badge-AT_RISK'
                          : 'rt-badge-CLEARED'
                  }`}
                >
                  Active policy: {policyView.statusLabel}
                </span>
              </div>
              <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
                Affected: {findingCounts.affected} · Unknown: {findingCounts.unknown} · Fixed: {findingCounts.fixed} · Not Affected: {findingCounts.notAffected}
                {packageFindings.length >= 200 ? ' (across 200 loaded findings)' : ''}
              </p>
              <p style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', margin: '6px 0 0' }}>
                {policyView.explanation}
              </p>
            </div>
            {onSaveVulnerabilityPolicy && (
              <div
                style={{
                  display: 'grid',
                  gap: 8,
                  padding: '10px 12px',
                  borderRadius: 8,
                  border: '1px solid var(--rt-border)',
                  background: 'var(--rt-surface-sunken)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <select
                    className="rt-input"
                    style={{ width: 'auto', minHeight: 32, padding: '4px 8px', fontSize: 12 }}
                    aria-label="Vulnerability release gate policy mode"
                    value={policyDraftMode}
                    disabled={busy}
                    onChange={(e) => setPolicyDraftMode(e.target.value as 'ADVISORY_WARNING' | 'ENFORCE_POLICY')}
                  >
                    <option value="ADVISORY_WARNING">Advisory Warning (Default — warn only)</option>
                    <option value="ENFORCE_POLICY">Enforce Gate (Block matching affected)</option>
                  </select>
                  <label style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', display: 'flex', alignItems: 'center', gap: 4 }}>
                    <input
                      type="checkbox"
                      checked={policyDraftUnknown}
                      disabled={busy}
                      onChange={(e) => setPolicyDraftUnknown(e.target.checked)}
                    />
                    Block Unknown applicability
                  </label>
                  <button
                    className="rt-btn rt-btn-compact rt-btn-primary"
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void onSaveVulnerabilityPolicy({
                        mode: policyDraftMode,
                        blockOnAffectedSeverities: policyDraftSeverities,
                        blockOnUnknownApplicability: policyDraftUnknown,
                      })
                    }
                  >
                    Save policy
                  </button>
                </div>
                <div
                  role="group"
                  aria-label="Severities blocked when Enforce Gate mode is active"
                  style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', fontSize: 12, color: 'var(--rt-ink-subtle)' }}
                >
                  <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>
                    Block affected severities{policyDraftMode === 'ADVISORY_WARNING' ? ' (when enforced)' : ''}:
                  </span>
                  {POLICY_SEVERITY_OPTIONS.map((opt) => (
                    <label key={opt.value} style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                      <input
                        type="checkbox"
                        checked={policyDraftSeverities.includes(opt.value)}
                        disabled={busy}
                        onChange={() => setPolicyDraftSeverities((prev) => togglePolicySeverity(prev, opt.value))}
                      />
                      {opt.label}
                    </label>
                  ))}
                </div>
              </div>
            )}
          </div>
          {policyView.status === 'CORRUPT' && (
            <div className="rt-banner rt-banner-error" role="alert" style={{ marginBottom: 12 }}>
              {policyView.explanation}
            </div>
          )}
          {policyView.status === 'UNAVAILABLE' && (
            <div className="rt-banner rt-banner-warning" role="status" style={{ marginBottom: 12 }}>
              {policyView.explanation}
            </div>
          )}
          {packageFindings.length >= 200 && (
            <div className="rt-banner rt-banner-warning" role="status" style={{ marginBottom: 12 }}>
              Dashboard loaded 200 findings (the current per-request maximum). Additional findings may exist in this project; backend dashboard state does not indicate whether results are truncated.
            </div>
          )}
          {packageFindings.length === 0 ? (
            <p style={{ fontSize: 13, color: 'var(--rt-ink-muted)', margin: 0 }}>
              No vulnerability findings have been persisted for this project yet. Import a CycloneDX SBOM with advisories to inspect applicability and remediation provenance.
            </p>
          ) : (
            <>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: 8,
                  marginBottom: 12,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <input
                    className="rt-input"
                    style={{ width: 200, height: 32 }}
                    placeholder="Filter advisory or package"
                    aria-label="Filter vulnerability findings by advisory or package"
                    value={findingSearchQuery}
                    onChange={(e) => {
                      setFindingSearchQuery(e.target.value);
                      setFindingsPage(1);
                    }}
                  />
                  <select
                    className="rt-select"
                    style={{ height: 32 }}
                    aria-label="Filter vulnerability findings by severity"
                    value={findingSeverityFilter}
                    onChange={(e) => {
                      setFindingSeverityFilter(e.target.value as SeverityFilter);
                      setFindingsPage(1);
                    }}
                  >
                    <option value="ALL">All severities</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                    <option value="INFO">Info</option>
                    <option value="NONE">None</option>
                    <option value="UNKNOWN">Unknown</option>
                  </select>
                  <select
                    className="rt-select"
                    style={{ height: 32 }}
                    aria-label="Filter vulnerability findings by applicability"
                    value={findingApplicabilityFilter}
                    onChange={(e) => {
                      setFindingApplicabilityFilter(e.target.value as ApplicabilityFilter);
                      setFindingsPage(1);
                    }}
                  >
                    <option value="ALL">All applicability states</option>
                    <option value="AFFECTED">Affected</option>
                    <option value="UNKNOWN">Unknown</option>
                    <option value="FIXED">Fixed</option>
                    <option value="NOT_AFFECTED">Not Affected</option>
                  </select>
                  {hasFindingFilters && (
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      onClick={() => {
                        setFindingSeverityFilter('ALL');
                        setFindingApplicabilityFilter('ALL');
                        setFindingSearchQuery('');
                        setFindingsPage(1);
                      }}
                    >
                      Reset filters
                    </button>
                  )}
                </div>
                <div className="rt-quiet-chip">
                  {hasFindingFilters
                    ? `Showing ${paginatedFindings.showingFrom}–${paginatedFindings.showingTo} of ${paginatedFindings.filteredCount} matching (${paginatedFindings.totalCount} loaded)`
                    : `Showing ${paginatedFindings.showingFrom}–${paginatedFindings.showingTo} of ${paginatedFindings.totalCount} loaded findings`}
                </div>
              </div>

              {paginatedFindings.filteredCount === 0 ? (
                <div className="rt-empty" style={{ padding: '20px 16px' }}>
                  <p style={{ margin: '0 0 10px', fontSize: 13, color: 'var(--rt-ink-subtle)' }}>
                    No loaded vulnerability findings match the current severity, applicability, or search filters ({paginatedFindings.totalCount} loaded).
                  </p>
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact"
                    onClick={() => {
                      setFindingSeverityFilter('ALL');
                      setFindingApplicabilityFilter('ALL');
                      setFindingSearchQuery('');
                      setFindingsPage(1);
                    }}
                  >
                    Reset finding filters
                  </button>
                </div>
              ) : (
                <>
                  <div className="rt-table-scroll">
                  <table className="rt-table">
                    <thead>
                      <tr>
                        <th>Advisory</th>
                        <th>Package Release</th>
                        <th>Applicability &amp; Evidence</th>
                        <th>Remediation Provenance</th>
                        <th>Triage</th>
                      </tr>
                    </thead>
                    <tbody>
                      {paginatedFindings.visibleFindings.map((finding) => {
                        const adv = advisoryById.get(finding.advisoryId);
                        const pkgLabel = lotNamesById.get(finding.lotId) ?? finding.lotId;
                        const sev = adv?.primarySeverity ?? 'UNKNOWN';
                        const isEditing = editingFindingId === finding.id;
                        return (
                          <React.Fragment key={finding.id}>
                            <tr>
                              <td>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                  <span className="rt-mono-chip">{adv?.primaryId ?? finding.advisoryId}</span>
                                  <span className={`rt-badge ${severityBadgeClass(sev)}`}>
                                    {sev}{adv?.cvssScore !== null && adv?.cvssScore !== undefined ? ` ${adv.cvssScore}` : ''}
                                  </span>
                                </div>
                                {adv?.sourceName && (
                                  <div style={{ fontSize: 11, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                                    Source: {adv.sourceName}
                                  </div>
                                )}
                              </td>
                              <td>
                                <button
                                  type="button"
                                  className="rt-chip-btn"
                                  onClick={() => onFocusLot(finding.lotId)}
                                >
                                  {pkgLabel}
                                </button>
                              </td>
                              <td>
                                <span className={`rt-badge ${applicabilityBadgeClass(finding.applicabilityStatus)}`}>
                                  {formatApplicabilityLabel(finding.applicabilityStatus)}
                                </span>
                                <div style={{ fontSize: 11, color: 'var(--rt-ink-muted)', marginTop: 3 }}>
                                  {finding.evidenceSource} · {finding.matchConfidence}
                                  {finding.analysisState ? ` · VEX ${finding.analysisState}` : ''}
                                </div>
                                {finding.analysisDetail && (
                                  <div style={{ fontSize: 11, color: 'var(--rt-ink-subtle)', marginTop: 3, maxWidth: 280 }}>
                                    Note: {finding.analysisDetail.length > 96
                                      ? `${finding.analysisDetail.slice(0, 95)}...`
                                      : finding.analysisDetail}
                                  </div>
                                )}
                              </td>
                              <td style={{ fontSize: 12 }}>
                                {finding.fixedVersion && finding.fixProvenance === 'VERIFIED_ADVISORY_FIELD' ? (
                                  <div>
                                    <strong style={{ color: 'var(--rt-positive-ink)' }}>Verified advisory fix: {finding.fixedVersion}</strong>
                                  </div>
                                ) : finding.fixedVersion ? (
                                  <div>
                                    <span>Unverified fix target: {finding.fixedVersion}</span>
                                  </div>
                                ) : (
                                  <span style={{ color: 'var(--rt-ink-muted)' }}>No verified fix version</span>
                                )}
                                {finding.recommendedUpgrade && (
                                  <div style={{ fontSize: 11, color: 'var(--rt-ink-subtle)', marginTop: 2 }}>
                                    Unverified guidance: {finding.recommendedUpgrade}
                                  </div>
                                )}
                              </td>
                              <td>
                                {onTriageFinding ? (
                                  <button
                                    type="button"
                                    className="rt-btn rt-btn-compact"
                                    disabled={busy}
                                    aria-expanded={isEditing}
                                    onClick={() => {
                                      if (isEditing) {
                                        setEditingFindingId(null);
                                      } else {
                                        setEditingFindingId(finding.id);
                                        setTriageDraftStatus(finding.applicabilityStatus);
                                        setTriageDraftUpgrade(finding.recommendedUpgrade ?? '');
                                        setTriageDraftDetail(finding.analysisDetail ?? '');
                                      }
                                    }}
                                  >
                                    {isEditing ? 'Close' : 'Triage'}
                                  </button>
                                ) : (
                                  <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>{finding.evidenceSource}</span>
                                )}
                              </td>
                            </tr>
                            {isEditing && onTriageFinding && (
                              <tr className="rt-detail-row">
                                <td colSpan={5}>
                                  <div style={{ display: 'grid', gap: 10 }}>
                                    <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                                      <strong style={{ color: 'var(--rt-ink)' }}>Evidence &amp; advisory context:</strong>{' '}
                                      {adv?.summary ? `${adv.summary} · ` : ''}
                                      Source: {finding.evidenceSource} ({finding.matchConfidence})
                                      {finding.affectedRangeRaw ? ` · Range: ${finding.affectedRangeRaw}` : ''}
                                      {finding.analysisJustification ? ` · VEX justification: ${finding.analysisJustification}` : ''}
                                      {finding.updatedBy ? ` · Last updated by ${finding.updatedBy}` : ''}
                                    </div>
                                    <div className="rt-form-grid">
                                      <label className="rt-field">
                                        <span>Applicability decision</span>
                                        <select
                                          className="rt-select"
                                          aria-label={`Applicability decision for ${adv?.primaryId ?? finding.advisoryId} on ${pkgLabel}`}
                                          value={triageDraftStatus}
                                          disabled={busy}
                                          onChange={(e) => setTriageDraftStatus(e.target.value as ApplicabilityStatus)}
                                        >
                                          <option value="AFFECTED">Affected</option>
                                          <option value="NOT_AFFECTED">Not Affected</option>
                                          <option value="FIXED">Fixed</option>
                                          <option value="UNKNOWN">Unknown</option>
                                        </select>
                                      </label>
                                      <label className="rt-field">
                                        <span>Manual upgrade guidance (always unverified)</span>
                                        <input
                                          className="rt-input"
                                          aria-label={`Manual upgrade guidance for ${adv?.primaryId ?? finding.advisoryId}`}
                                          maxLength={512}
                                          placeholder="e.g. Pin >= 2.1.4 or disable vulnerable endpoint (unverified)"
                                          value={triageDraftUpgrade}
                                          disabled={busy}
                                          onChange={(e) => setTriageDraftUpgrade(e.target.value)}
                                        />
                                      </label>
                                    </div>
                                    <label className="rt-field">
                                      <span>Triage rationale / analysis detail</span>
                                      <textarea
                                        className="rt-input"
                                        aria-label={`Triage rationale for ${adv?.primaryId ?? finding.advisoryId}`}
                                        style={{ minHeight: 68, padding: 10 }}
                                        maxLength={1000}
                                        placeholder="Record engineering rationale, exploitability review, or mitigation justification"
                                        value={triageDraftDetail}
                                        disabled={busy}
                                        onChange={(e) => setTriageDraftDetail(e.target.value)}
                                      />
                                    </label>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                                      <span style={{ fontSize: 11, color: 'var(--rt-ink-muted)' }}>
                                        Manual upgrade guidance is recorded as Unverified guidance and never marked as a verified advisory fix.
                                      </span>
                                      <div className="rt-actions" style={{ gap: 8 }}>
                                        <button
                                          type="button"
                                          className="rt-btn rt-btn-compact"
                                          disabled={busy}
                                          onClick={() => setEditingFindingId(null)}
                                        >
                                          Cancel
                                        </button>
                                        <button
                                          type="button"
                                          className="rt-btn rt-btn-compact rt-btn-primary"
                                          disabled={busy}
                                          onClick={() => {
                                            const payload = buildManualTriagePayload({
                                              findingId: finding.id,
                                              applicabilityStatus: triageDraftStatus,
                                              recommendedUpgrade: triageDraftUpgrade,
                                              analysisDetail: triageDraftDetail,
                                            });
                                            void (async () => {
                                              const saved = await onTriageFinding(payload);
                                              if (saved !== false) {
                                                setEditingFindingId(null);
                                              }
                                            })();
                                          }}
                                        >
                                          Save triage
                                        </button>
                                      </div>
                                    </div>
                                  </div>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                  </div>

                  {paginatedFindings.totalPages > 1 && (
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: 8,
                        marginTop: 12,
                      }}
                    >
                      <span className="rt-quiet-chip">
                        Page {paginatedFindings.currentPage} of {paginatedFindings.totalPages}
                      </span>
                      <div className="rt-actions" style={{ gap: 8 }}>
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact"
                          disabled={paginatedFindings.currentPage <= 1}
                          onClick={() => setFindingsPage((p) => Math.max(1, p - 1))}
                        >
                          Previous
                        </button>
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact"
                          disabled={paginatedFindings.currentPage >= paginatedFindings.totalPages}
                          onClick={() =>
                            setFindingsPage((p) => Math.min(paginatedFindings.totalPages, p + 1))
                          }
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </>
          )}
        </div>

        <div className="rt-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Link existing Jira issues ({projectKey ?? 'Current project'})
            </h3>
            <p className="rt-subtitle">
              Scan this project for issues referencing release IDs or package names and link them to{' '}
              <span className="rt-mono-chip">{selectedLotCode}</span>
            </p>
          </div>
          <button
            className="rt-btn rt-btn-primary"
            type="button"
            disabled={scanning || busy || !projectKey}
            onClick={() => void handleScanIssues()}
          >
            {scanning ? 'Scanning Jira' : `Scan project ${projectKey ?? ''} issues`}
          </button>
        </div>

        {scanError && <div className="rt-banner rt-banner-error" style={{ marginTop: 12 }}>{scanError}</div>}

        {scanned && (
          <div style={{ marginTop: 12 }}>
            {scanned.length === 0 ? (
              <p style={{ fontSize: 13, color: 'var(--rt-ink-muted)', margin: 0 }}>
                No issues returned in this Jira project yet
              </p>
            ) : (
              <div className="rt-table-scroll">
              <table className="rt-table">
                <thead>
                  <tr>
                    <th>Key</th>
                    <th>Summary</th>
                    <th>Status</th>
                    <th>Assignee</th>
                    <th>Match</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {scanned.map((iss) => (
                    <tr key={iss.key}>
                      <td><span className="rt-mono-chip">{iss.key}</span></td>
                      <td>{iss.summary}</td>
                      <td>{iss.status}</td>
                      <td>{iss.assigneeName}</td>
                      <td>
                        {iss.matchedLotCode ? (
                          <span className="rt-badge rt-badge-CLEARED">Matches {iss.matchedLotCode}</span>
                        ) : (
                          <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>Manual</span>
                        )}
                      </td>
                      <td>
                        <button
                          className="rt-btn"
                          type="button"
                          disabled={busy}
                          onClick={() => void onLinkIssue(selectedLotId, iss.key)}
                        >
                          Link to {selectedLotCode}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
