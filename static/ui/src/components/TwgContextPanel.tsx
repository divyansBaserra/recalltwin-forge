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
  onAssignSme: (accountId: string, displayName: string, rationale: string, issueKey: string) => void;
}

export const TwgContextPanel: React.FC<Props> = ({
  twg,
  workflowGateStatus,
  projectKey,
  linkedIssues,
  busy,
  onAssignSme,
}) => {
  const [targetIssueKey, setTargetIssueKey] = useState<string>(linkedIssues[0]?.externalKey ?? '');
  const activeKey = linkedIssues.some((i) => i.externalKey === targetIssueKey)
    ? targetIssueKey
    : linkedIssues[0]?.externalKey ?? '';

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Atlassian Teamwork Graph integration
            </h3>
            <p className="rt-subtitle">
              Owner directory source: <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{twg.source === 'TEAMWORK_GRAPH' ? 'Teamwork Graph' : 'Jira Project Directory'}</span> · {twg.userGoalsCount} linked goals · {twg.assignedWorkItemsCount} active work items
            </p>
          </div>
          <span className="rt-badge rt-badge-AT_RISK">
            Object ingestion disabled
          </span>
        </div>
        <div className="rt-banner rt-banner-warning" role="status" style={{ marginTop: 12, marginBottom: 0 }}>
          Pushing package release objects into Teamwork Graph is currently disabled pending verified project-level ACL and visibility enforcement. Read-only owner workload routing remains active via Jira/Teamwork Graph queries.
        </div>
        <div style={{ marginTop: 12, fontSize: 13, color: 'var(--rt-ink-subtle)', display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 10 }}>
          <span>
            <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>Connector status:</span>{' '}
            <span className={`rt-badge ${twg.connectorConnected ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
              {twg.connectorConnected ? 'Connected' : 'Pending setup'}
            </span>
          </span>
          <span>
            <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>Sync health:</span>{' '}
            <span
              className={`rt-badge ${
                twg.syncHealth === 'SYNCED'
                  ? 'rt-badge-CLEARED'
                  : twg.syncHealth === 'FAILED'
                    ? 'rt-badge-QUARANTINED'
                    : 'rt-badge-AT_RISK'
              }`}
            >
              {twg.syncHealth === 'SYNCED'
                ? 'Synced'
                : twg.syncHealth === 'PARTIAL'
                  ? 'Partial sync'
                  : twg.syncHealth === 'DISABLED'
                    ? 'Ingestion disabled'
                    : twg.syncHealth === 'FAILED'
                      ? 'Sync failed'
                      : 'Disconnected'}
            </span>
          </span>
          {twg.lastSyncSummary && (
            <span>{twg.lastSyncSummary}</span>
          )}
        </div>
        {twg.diagnosticNote && (
          <div style={{ marginTop: 8, fontSize: 12, color: 'var(--rt-ink-muted)' }}>
            Note: {twg.diagnosticNote}
          </div>
        )}
      </div>

      {workflowGateStatus && (
        <div className="rt-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <div>
              <h3 style={{ margin: '0 0 4px', fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
                Jira workflow release gate ({projectKey ?? 'Project'})
              </h3>
              <p className="rt-subtitle" style={{ margin: 0 }}>
                Module <span className="rt-mono-chip">{workflowGateStatus.validatorKey}</span> blocks Done/Release transitions when linked packages are On Hold, dependency traversal is incomplete, vulnerability policy is corrupted, or Enforce Gate policy blocks affected CVEs
              </p>
            </div>
            <span className={`rt-badge ${workflowGateStatus.verifiedRuntimeCheck ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
              {workflowGateStatus.verifiedRuntimeCheck ? 'Verified active' : 'Pending workflow bind'}
            </span>
          </div>
          <div style={{ marginTop: 8, fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
            {workflowGateStatus.verifiedRuntimeCheck
              ? `Live validator check confirmed across project statuses (${workflowGateStatus.statusCount} workflow states detected)`
              : `Project Settings -> Workflows -> Edit transition -> Add Validator -> RecallTwin Release Gate Validator (${workflowGateStatus.statusCount} states detected)`}
          </div>
        </div>
      )}

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>Containment lead assignment</h3>
            <p className="rt-subtitle">Candidates ranked by open Jira workload and domain history</p>
          </div>
          {linkedIssues.length > 0 && (
            <select
              className="rt-select"
              style={{ height: 32 }}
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
          <p style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', margin: 0 }}>
            No Jira candidates returned for the current project
          </p>
        ) : (
          <div className="rt-table-scroll">
          <table className="rt-table">
            <thead>
              <tr>
                <th>Engineer</th>
                <th>Team</th>
                <th>Open issues</th>
                <th>Availability score</th>
                <th>Assignment</th>
              </tr>
            </thead>
            <tbody>
              {twg.rankedSmes.map((sme) => (
                <tr key={sme.accountId}>
                  <td>
                    <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{sme.displayName}</span>
                    <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', marginTop: 2 }}>{sme.rationale}</div>
                  </td>
                  <td>{sme.teamName}</td>
                  <td style={{ fontVariantNumeric: 'tabular-nums' }}>{sme.activeJiraCount} active issues</td>
                  <td><span className="rt-badge rt-badge-CLEARED">{sme.suitabilityScore}/100</span></td>
                  <td>
                    {activeKey ? (
                      <button
                        className="rt-btn rt-btn-compact"
                        disabled={busy}
                        onClick={() => onAssignSme(sme.accountId, sme.displayName, sme.rationale, activeKey)}
                      >
                        Assign to {activeKey}
                      </button>
                    ) : (
                      <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>Link a Jira issue first</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        )}
      </div>
    </div>
  );
};
