import React from 'react';
import { TwgContextSnapshot } from '../types';

interface Props {
  twg: TwgContextSnapshot;
  busy: boolean;
  onSyncConnector: () => void;
}

export const TwgContextPanel: React.FC<Props> = ({ twg, busy, onSyncConnector }) => {
  return (
    <div style={{ display: 'grid', gap: 12 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}>Teamwork Graph Context & Connector Status</h3>
            <p className="rt-subtitle">
              Context Source: <strong>{twg.source}</strong> | Goals Linked: {twg.userGoalsCount} | Your Active Items: {twg.assignedWorkItemsCount}
            </p>
          </div>
          <button className="rt-btn rt-btn-primary" disabled={busy} onClick={onSyncConnector}>
            Sync Lots to Teamwork Graph
          </button>
        </div>
        <div style={{ marginTop: 10, fontSize: 13 }}>
          <strong>Connector State:</strong>{' '}
          <span className={`rt-badge ${twg.connectorConnected ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
            {twg.connectorConnected ? 'CONNECTED' : 'AWAITING ADMIN CONNECT'}
          </span>
          {twg.lastSyncSummary && (
            <span style={{ marginLeft: 10, color: '#5e6c84' }}>{twg.lastSyncSummary}</span>
          )}
        </div>
        {twg.diagnosticNote && (
          <div style={{ marginTop: 8, fontSize: 12, color: '#5e6c84' }}>
            Diagnostic: {twg.diagnosticNote}
          </div>
        )}
      </div>

      <div className="rt-card">
        <h3 style={{ marginTop: 0 }}>Workload-Aware SME Containment Routing</h3>
        {twg.rankedSmes.length === 0 ? (
          <p style={{ fontSize: 13, color: '#5e6c84' }}>
            No Jira candidates returned for the current site.
          </p>
        ) : (
          <table className="rt-table">
            <thead>
              <tr>
                <th>Engineer</th>
                <th>Team</th>
                <th>Active Jira Load</th>
                <th>Suitability Score</th>
              </tr>
            </thead>
            <tbody>
              {twg.rankedSmes.map((sme) => (
                <tr key={sme.accountId}>
                  <td><strong>{sme.displayName}</strong></td>
                  <td>{sme.teamName}</td>
                  <td>{sme.activeJiraCount} active issues</td>
                  <td><span className="rt-badge rt-badge-CLEARED">{sme.suitabilityScore}/100</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
