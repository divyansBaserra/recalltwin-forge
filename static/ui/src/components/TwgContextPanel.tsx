import React, { useState } from 'react';
import { TwgContextSnapshot, WorkflowGateStatus } from '../types';

interface LinkedIssueOption {
  externalKey: string;
  title: string;
}

interface Props {
  twg: TwgContextSnapshot;
  workflowGateStatus?: WorkflowGateStatus;
  projectKey?: string;
  linkedIssues: LinkedIssueOption[];
  busy: boolean;
  onSyncConnector: () => void;
  onAssignSme: (accountId: string, displayName: string, rationale: string, issueKey: string) => void;
}

export const TwgContextPanel: React.FC<Props> = ({
  twg,
  workflowGateStatus,
  projectKey,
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
            <h3 style={{ margin: 0, fontSize: 15, color: '#172b4d' }}>Atlassian Teamwork Graph Sync</h3>
            <p className="rt-subtitle">
              Source: <strong>{twg.source === 'TEAMWORK_GRAPH' ? 'Teamwork Graph' : 'Jira Project Directory'}</strong> · {twg.userGoalsCount} linked goals · {twg.assignedWorkItemsCount} active work items
            </p>
          </div>
          <button className="rt-btn rt-btn-primary" disabled={busy} onClick={onSyncConnector}>
            Sync Packages to Teamwork Graph
          </button>
        </div>
        <div style={{ marginTop: 10, fontSize: 12.5, color: '#44546f' }}>
          <strong>Connector Status:</strong>{' '}
          <span className={`rt-badge ${twg.connectorConnected ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
            {twg.connectorConnected ? 'Connected' : 'Pending Setup'}
          </span>
          {twg.lastSyncSummary && (
            <span style={{ marginLeft: 10 }}>{twg.lastSyncSummary}</span>
          )}
        </div>
        {twg.diagnosticNote && (
          <div style={{ marginTop: 8, fontSize: 12, color: '#626f86' }}>
            Note: {twg.diagnosticNote}
          </div>
        )}
      </div>

      {workflowGateStatus && (
        <div className="rt-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <div>
              <h3 style={{ margin: '0 0 4px', fontSize: 15, color: '#172b4d' }}>
                Jira Workflow Release Gate ({projectKey ?? 'Project'})
              </h3>
              <p className="rt-subtitle" style={{ margin: 0 }}>
                Module <span className="rt-mono-chip">{workflowGateStatus.validatorKey}</span> blocks Done/Release transitions when linked packages are On Hold.
              </p>
            </div>
            <span className={`rt-badge ${workflowGateStatus.verifiedRuntimeCheck ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
              {workflowGateStatus.verifiedRuntimeCheck ? 'Verified Active' : 'Pending Workflow Bind'}
            </span>
          </div>
          <div style={{ marginTop: 8, fontSize: 12, color: '#44546f' }}>
            {workflowGateStatus.verifiedRuntimeCheck
              ? `Live validator check confirmed across project statuses (${workflowGateStatus.statusCount} workflow states detected).`
              : `To enforce automatically on transitions: Project Settings -> Workflows -> Edit transition -> Add Validator -> RecallTwin Release Gate Validator (${workflowGateStatus.statusCount} states detected).`}
          </div>
        </div>
      )}

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 15, color: '#172b4d' }}>Containment Lead Assignment</h3>
            <p className="rt-subtitle">Candidates ranked by open Jira workload and domain history.</p>
          </div>
          {linkedIssues.length > 0 && (
            <select
              className="rt-select"
              aria-label="Target Jira Issue"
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
                <th>Open Issues</th>
                <th>Availability Score</th>
                <th>Assignment</th>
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
