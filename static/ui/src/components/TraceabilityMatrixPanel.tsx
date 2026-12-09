import React, { useMemo, useState } from 'react';
import { invoke } from '@forge/bridge';
import { BlastRadiusInput } from '../types';
import { formatStandard } from '../utils/editorialFormat';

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
  onFocusLot: (lotId: string) => void;
  onSimulateLot?: (lotId: string) => void;
  onQuickStatusChange: (lotId: string, status: 'QUARANTINED' | 'CLEARED') => Promise<void>;
  onBulkHold?: (lotIds: string[]) => Promise<void>;
  onLinkIssue: (lotId: string, issueKey: string) => Promise<void>;
}

type MatrixStatusFilter = 'ALL' | 'QUARANTINED' | 'AT_RISK' | 'CLEARED';
type SortField = 'LOT_CODE' | 'DEPLOYMENTS' | 'STATUS';

export const TraceabilityMatrixPanel: React.FC<Props> = ({
  dataset,
  selectedLotId,
  selectedLotCode,
  projectKey,
  busy,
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
  const [scanning, setScanning] = useState(false);
  const [scanned, setScanned] = useState<ScannedIssue[] | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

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
      return `${lot.lotCode} ${lot.partNumber} ${lot.partName} ${lot.firmwareVersion ?? ''} ${sup} ${services}`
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
  }, [dataset, searchQuery, statusFilter, sortField, sortAsc]);

  function toggleSort(field: SortField) {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortField(field);
      setSortAsc(field === 'LOT_CODE' || field === 'STATUS');
    }
  }

  function toggleCheck(lotId: string) {
    setCheckedIds((prev) => (prev.includes(lotId) ? prev.filter((id) => id !== lotId) : [...prev, lotId]));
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
          <input
            className="rt-input"
            style={{ maxWidth: 240, height: 32 }}
            placeholder="Search releases"
            aria-label="Search package releases"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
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
              {sf === 'QUARANTINED' && `Blocked (${statusCounts.QUARANTINED})`}
              {sf === 'AT_RISK' && `Watch (${statusCounts.AT_RISK})`}
              {sf === 'CLEARED' && `Cleared (${statusCounts.CLEARED})`}
            </button>
          ))}
        </div>
        {checkedIds.length > 0 && onBulkHold && (
          <div className="rt-bulk-bar">
            <span>
              <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{checkedIds.length}</span> release(s) selected for batch containment
            </span>
            <div className="rt-actions" style={{ gap: 8 }}>
              <button
                type="button"
                className="rt-btn rt-btn-compact rt-btn-subtle-danger"
                disabled={busy}
                onClick={() => {
                  const targets = [...checkedIds];
                  setCheckedIds([]);
                  void onBulkHold(targets);
                }}
              >
                Hold selected ({checkedIds.length})
              </button>
              <button type="button" className="rt-btn rt-btn-compact" onClick={() => setCheckedIds([])}>
                Clear selection
              </button>
            </div>
          </div>
        )}
        <table className="rt-table">
          <thead>
            <tr>
              <th style={{ width: 28 }}>
                <input
                  type="checkbox"
                  aria-label="Select all visible releases"
                  checked={visibleLots.length > 0 && visibleLots.every((l) => checkedIds.includes(l.id))}
                  onChange={(e) => setCheckedIds(e.target.checked ? visibleLots.map((l) => l.id) : [])}
                />
              </th>
              <th>
                <button type="button" className="rt-sort-btn" onClick={() => toggleSort('LOT_CODE')}>
                  Release ID {sortField === 'LOT_CODE' ? (sortAsc ? '▲' : '▼') : ''}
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
              const gateLabel =
                lot.status === 'QUARANTINED' ? 'Blocked' : lot.status === 'AT_RISK' ? 'Watch' : 'Cleared';
              const nextStatus = lot.status === 'QUARANTINED' ? 'CLEARED' : 'QUARANTINED';
              return (
                <React.Fragment key={lot.id}>
                  <tr>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Select ${lot.lotCode}`}
                        checked={checkedIds.includes(lot.id)}
                        onChange={() => toggleCheck(lot.id)}
                      />
                    </td>
                    <td>
                      <button
                        type="button"
                        className="rt-link-btn"
                        onClick={() => setExpandedLotId(isExpanded ? null : lot.id)}
                        title="Expand release telemetry"
                      >
                        <span className="rt-mono-chip">{lot.lotCode}</span>
                      </button>
                    </td>
                    <td>
                      <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{lot.partName}</span>
                      <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                        {lot.partNumber} {lot.firmwareVersion ? `· ${lot.firmwareVersion}` : ''} · {lot.unitCount.toLocaleString()} nodes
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
                          {nextStatus === 'QUARANTINED' ? 'Hold' : 'Clear'}
                        </button>
                      </div>
                    </td>
                  </tr>
                  {isExpanded && (
                    <tr className="rt-detail-row">
                      <td colSpan={7}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                          <div style={{ fontSize: 13, color: 'var(--rt-ink-subtle)' }}>
                            <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{lot.partNumber} {lot.firmwareVersion ?? ''}</span>
                            {' · '}Deployments: <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{lot.unitCount.toLocaleString()}</span> @ ${lot.unitCostUsd}/node
                            {' · '}Registry risk: <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{supplier?.riskRating ?? 50}/100</span>
                            {' · '}Mirror capacity: <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{supplier?.maxWeeklyCapacityUnits?.toLocaleString() ?? 'N/A'} nodes/wk</span>
                          </div>
                          <div className="rt-actions" style={{ gap: 8 }}>
                            <button className="rt-btn rt-btn-compact" type="button" onClick={() => onFocusLot(lot.id)}>
                              Open dependency map
                            </button>
                            {onSimulateLot && (
                              <button className="rt-btn rt-btn-compact rt-btn-primary" type="button" onClick={() => onSimulateLot(lot.id)}>
                                Simulate cost
                              </button>
                            )}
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
                          <span style={{ fontSize: 12, color: '#626f86' }}>Manual</span>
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
            )}
          </div>
        )}
      </div>
    </div>
  );
};
