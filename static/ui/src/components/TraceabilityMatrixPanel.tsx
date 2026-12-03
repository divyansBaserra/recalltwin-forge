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
    <div style={{ display: 'grid', gap: 14 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10, marginBottom: 10 }}>
          <div>
            <h3 style={{ margin: '0 0 4px', fontSize: 15, letterSpacing: '-0.015em', color: '#172b4d' }}>
              Package &amp; Release Dependency Matrix
            </h3>
            <p className="rt-subtitle" style={{ margin: 0 }}>
              Real-time release gate state, upstream registry mapping, and affected production services.
            </p>
          </div>
          <input
            className="rt-input"
            style={{ maxWidth: 250 }}
            placeholder="Search release, package, registry..."
            aria-label="Search package releases"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
        <div className="rt-actions" style={{ gap: 6, marginBottom: 12 }}>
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
              <strong>{checkedIds.length}</strong> release(s) selected for batch containment
            </span>
            <div className="rt-actions" style={{ gap: 6 }}>
              <button
                type="button"
                className="rt-btn rt-btn-danger"
                disabled={busy}
                onClick={() => {
                  const targets = [...checkedIds];
                  setCheckedIds([]);
                  void onBulkHold(targets);
                }}
              >
                Hold Selected ({checkedIds.length})
              </button>
              <button type="button" className="rt-btn" onClick={() => setCheckedIds([])}>
                Clear Selection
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
                      <strong>{lot.partName}</strong>
                      <div style={{ fontSize: 11.5, color: '#626f86' }}>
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
                      <div className="rt-actions" style={{ gap: 6, flexWrap: 'nowrap' }}>
                        <button className="rt-btn" style={{ padding: '4px 10px', fontSize: 12 }} type="button" onClick={() => onFocusLot(lot.id)}>
                          {lot.id === selectedLotId ? 'Focused' : 'Inspect'}
                        </button>
                        <button
                          className={`rt-btn ${nextStatus === 'QUARANTINED' ? 'rt-btn-subtle-danger' : 'rt-btn-subtle-success'}`}
                          style={{ padding: '4px 10px', fontSize: 12 }}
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
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                          <div style={{ fontSize: 12.5, color: '#44546f' }}>
                            <strong style={{ color: '#172b4d' }}>{lot.partNumber} {lot.firmwareVersion ?? ''}</strong>
                            {' · '}Deployments: <strong>{lot.unitCount.toLocaleString()}</strong> @ ${lot.unitCostUsd}/node
                            {' · '}Registry Risk: <strong>{supplier?.riskRating ?? 50}/100</strong>
                            {' · '}Mirror Capacity: <strong>{supplier?.maxWeeklyCapacityUnits?.toLocaleString() ?? 'N/A'} nodes/wk</strong>
                          </div>
                          <div className="rt-actions" style={{ gap: 6 }}>
                            <button className="rt-btn" type="button" onClick={() => onFocusLot(lot.id)}>
                              Open Dependency Map
                            </button>
                            {onSimulateLot && (
                              <button className="rt-btn rt-btn-primary" type="button" onClick={() => onSimulateLot(lot.id)}>
                                Simulate Cost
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
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 15, color: '#172b4d' }}>Link Existing Jira Issues ({projectKey ?? 'Current Project'})</h3>
            <p className="rt-subtitle">
              Scan this project for issues mentioning release IDs or package names and link them to{' '}
              <span className="rt-mono-chip">{selectedLotCode}</span>.
            </p>
          </div>
          <button
            className="rt-btn rt-btn-primary"
            type="button"
            disabled={scanning || busy || !projectKey}
            onClick={() => void handleScanIssues()}
          >
            {scanning ? 'Scanning Jira...' : `Scan Project ${projectKey ?? ''} Issues`}
          </button>
        </div>

        {scanError && <div className="rt-banner rt-banner-error" style={{ marginTop: 12 }}>{scanError}</div>}

        {scanned && (
          <div style={{ marginTop: 12 }}>
            {scanned.length === 0 ? (
              <p style={{ fontSize: 13, color: '#626f86' }}>No issues returned in this Jira project yet.</p>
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
