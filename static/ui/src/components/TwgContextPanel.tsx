import React, { useState } from 'react';
import { TwgContextSnapshot } from '../types';

interface LinkedIssueOption {
  externalKey: string;
  title: string;
}

interface Props {
  twg: TwgContextSnapshot;
  linkedIssues: LinkedIssueOption[];
  busy: boolean;
  onSyncConnector: () => void;
  onAssignSme: (accountId: string, displayName: string, rationale: string, issueKey: string) => void;
}

export const TwgContextPanel: React.FC<Props> = ({
  twg,
  linkedIssues,
  busy,
  onSyncConnector,
  onAssignSme,
}) => {
  const [targetIssueKey, setTargetIssueKey] = useState<string>(linkedIssues[0]?.externalKey ?? '');
  const activeKey = linkedIssues.some((i) => i.externalKey === targetIssueKey)
    ? targetIssueKey
    : linkedIssues[0]?.externalKey ?? '';

  return (
    <div style={{ display: 'grid', gap: 12 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <div>
            <h3 style={{ margin: 0 }}>Teamwork Graph Context &amp; Connector Sync</h3>
            <p className="rt-subtitle">
              Context Source: <strong>{twg.source}</strong> | Goals Linked: {twg.userGoalsCount} | Active Work Items: {twg.assignedWorkItemsCount}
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
            <span style={{ marginLeft: 10, color: '#44546f' }}>{twg.lastSyncSummary}</span>
          )}
        </div>
        {twg.diagnosticNote && (
          <div style={{ marginTop: 8, fontSize: 12, color: '#44546f' }}>
            Diagnostic: {twg.diagnosticNote}
          </div>
        )}
      </div>

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}>Workload-Aware SME Containment Routing</h3>
            <p className="rt-subtitle">Assign a low-load engineer directly to the active Jira CAPA ticket.</p>
          </div>
          {linkedIssues.length > 0 && (
            <select
              className="rt-select"
              aria-label="Target Jira CAPA Issue"
              value={activeKey}
              onChange={(e) => setTargetIssueKey(e.target.value)}
            >
              {linkedIssues.map((iss) => (
                <option key={iss.externalKey} value={iss.externalKey}>
                  Target: {iss.externalKey}
                </option>
              ))}
            </select>
          )}
        </div>

        {twg.rankedSmes.length === 0 ? (
          <p style={{ fontSize: 13, color: '#44546f' }}>
            No Jira candidates returned for the current project.
          </p>
        ) : (
          <table className="rt-table">
            <thead>
              <tr>
                <th>Engineer</th>
                <th>Team</th>
                <th>Active Load</th>
                <th>Suitability</th>
                <th>Jira Assignment</th>
              </tr>
            </thead>
            <tbody>
              {twg.rankedSmes.map((sme) => (
                <tr key={sme.accountId}>
                  <td>
                    <strong>{sme.displayName}</strong>
                    <div style={{ fontSize: 11, color: '#44546f' }}>{sme.rationale}</div>
                  </td>
                  <td>{sme.teamName}</td>
                  <td>{sme.activeJiraCount} active issues</td>
                  <td><span className="rt-badge rt-badge-CLEARED">{sme.suitabilityScore}/100</span></td>
                  <td>
                    {activeKey ? (
                      <button
                        className="rt-btn"
                        disabled={busy}
                        onClick={() => onAssignSme(sme.accountId, sme.displayName, sme.rationale, activeKey)}
                      >
                        Assign to {activeKey}
                      </button>
                    ) : (
                      <span style={{ fontSize: 12, color: '#5e6c84' }}>Link a Jira issue first</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
