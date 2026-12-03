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
  onQuickStatusChange: (lotId: string, status: 'QUARANTINED' | 'CLEARED') => Promise<void>;
  onLinkIssue: (lotId: string, issueKey: string) => Promise<void>;
}

export const TraceabilityMatrixPanel: React.FC<Props> = ({
  dataset,
  selectedLotId,
  selectedLotCode,
  projectKey,
  busy,
  onFocusLot,
  onQuickStatusChange,
  onLinkIssue,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanned, setScanned] = useState<ScannedIssue[] | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  const visibleLots = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return dataset.lots;
    return dataset.lots.filter((lot) => {
      const sup = dataset.suppliers.find((s) => s.id === lot.supplierId)?.name ?? '';
      const services = dataset.assemblies
        .filter((a) => a.lotIds.includes(lot.id))
        .map((a) => a.name)
        .join(' ');
      return `${lot.lotCode} ${lot.partNumber} ${lot.partName} ${lot.firmwareVersion ?? ''} ${sup} ${services}`
        .toLowerCase()
        .includes(q);
    });
  }, [dataset, searchQuery]);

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
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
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
            style={{ maxWidth: 260 }}
            placeholder="Search release, package, registry..."
            aria-label="Search package releases"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
        <table className="rt-table">
          <thead>
            <tr>
              <th>Release ID</th>
              <th>Package / Version</th>
              <th>Registry</th>
              <th>Affected Services</th>
              <th>Gate State</th>
              <th>Quick Actions</th>
            </tr>
          </thead>
          <tbody>
            {visibleLots.map((lot) => {
              const supplier = dataset.suppliers.find((s) => s.id === lot.supplierId);
              const exposedAssemblies = dataset.assemblies.filter((a) => a.lotIds.includes(lot.id));
              const gateLabel =
                lot.status === 'QUARANTINED' ? 'Blocked' : lot.status === 'AT_RISK' ? 'Watch' : 'Cleared';
              const nextStatus = lot.status === 'QUARANTINED' ? 'CLEARED' : 'QUARANTINED';
              return (
                <tr key={lot.id}>
                  <td>
                    <span className="rt-mono-chip">{lot.lotCode}</span>
                  </td>
                  <td>
                    <strong>{lot.partName}</strong>
                    <div style={{ fontSize: 11.5, color: '#626f86' }}>
                      {lot.partNumber} {lot.firmwareVersion ? `· ${lot.firmwareVersion}` : ''}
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
                  <td>
                    <div className="rt-actions" style={{ gap: 6 }}>
                      <button className="rt-btn" type="button" onClick={() => onFocusLot(lot.id)}>
                        {lot.id === selectedLotId ? 'Focused' : 'Inspect'}
                      </button>
                      <button
                        className={`rt-btn ${nextStatus === 'QUARANTINED' ? 'rt-btn-subtle-danger' : 'rt-btn-subtle-success'}`}
                        type="button"
                        disabled={busy}
                        onClick={() => void onQuickStatusChange(lot.id, nextStatus)}
                      >
                        {nextStatus === 'QUARANTINED' ? 'Hold' : 'Clear'}
                      </button>
                    </div>
                  </td>
                </tr>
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
