import React, { useEffect, useState } from 'react';
import { invoke } from '@forge/bridge';
import { AuditEventRow, ComponentLot } from '../types';
import { formatAuditAction } from '../utils/editorialFormat';

type McpToolKey =
  | 'trace-lot-blast-radius'
  | 'simulate-quarantine-hold'
  | 'check-lot-clearance'
  | 'recommend-unloaded-sme';

interface Props {
  lots: ComponentLot[];
  selectedLotId: string;
  issueKey?: string;
  projectKey?: string;
  auditEvents: AuditEventRow[];
}

interface McpRunResult {
  success: boolean;
  message: string;
  data?: unknown;
}

export const McpConsolePanel: React.FC<Props> = ({ lots, selectedLotId, issueKey, projectKey, auditEvents }) => {
  const [toolKey, setToolKey] = useState<McpToolKey>('trace-lot-blast-radius');
  const [targetInput, setTargetInput] = useState<string>(selectedLotId || 'lot-402');
  const [scenario, setScenario] = useState<'REROUTE_BACKUP' | 'QUARANTINE_NOW' | 'DELAYED_RECALL'>('REROUTE_BACKUP');
  const [running, setRunning] = useState(false);
  const [mcpResult, setMcpResult] = useState<McpRunResult | null>(null);
  const [mcpError, setMcpError] = useState<string | null>(null);
  const [auditFilter, setAuditFilter] = useState('');
  const [copiedPrompt, setCopiedPrompt] = useState<'IDLE' | 'COPIED' | 'FAILED'>('IDLE');
  const [showToolSpec, setShowToolSpec] = useState(false);

  async function copyRovoPrompt() {
    const selectedCode = lots.find((l) => l.id === selectedLotId)?.lotCode ?? selectedLotId;
    const promptText = `Trace service dependency impact for ${selectedCode}, compare verified mirror rollback cost, and recommend an available engineer.`;
    try {
      await navigator.clipboard.writeText(promptText);
      setCopiedPrompt('COPIED');
    } catch {
      setCopiedPrompt('FAILED');
    }
    window.setTimeout(() => setCopiedPrompt('IDLE'), 2000);
  }

  useEffect(() => {
    if (toolKey === 'check-lot-clearance') {
      if (issueKey) {
        setTargetInput(issueKey);
      } else if (!/^[A-Z][A-Z0-9_]{1,15}-\d{1,8}$/.test(targetInput.trim().toUpperCase())) {
        setTargetInput(projectKey ? `${projectKey}-1` : 'KAN-1');
      }
    } else if (selectedLotId) {
      setTargetInput(selectedLotId);
    }
  }, [selectedLotId, issueKey, projectKey, toolKey]);

  async function executeMcpTool() {
    setRunning(true);
    setMcpError(null);
    try {
      const input: Record<string, string> = {};
      if (toolKey === 'trace-lot-blast-radius') input.targetId = targetInput.trim() || selectedLotId;
      if (toolKey === 'simulate-quarantine-hold') {
        input.lotId = targetInput.trim() || selectedLotId;
        input.scenario = scenario;
      }
      if (toolKey === 'check-lot-clearance') input.issueKey = targetInput.trim() || issueKey || 'KAN-1';
      if (toolKey === 'recommend-unloaded-sme' && projectKey) input.projectKey = projectKey;

      const res = (await invoke('runMcpToolPreview', { toolKey, input })) as McpRunResult;
      setMcpResult(res);
    } catch (err) {
      setMcpError(err instanceof Error ? err.message : 'MCP execution failed.');
    } finally {
      setRunning(false);
    }
  }

  const normalizedFilter = auditFilter.trim().toLowerCase();
  const filteredAudit = normalizedFilter
    ? auditEvents.filter((evt) =>
        `${evt.lot_id} ${evt.action_type} ${evt.detail}`.toLowerCase().includes(normalizedFilter),
      )
    : auditEvents;

  return (
    <div style={{ display: 'grid', gap: 12 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 15, color: '#172b4d' }}>Automation Tools &amp; Audit Trail</h3>
            <p className="rt-subtitle">
              Invoke registered <code>recalltwin-mcp</code> server tools and review immutable release gate logs.
            </p>
          </div>
          <div className="rt-actions">
            <button className="rt-btn" type="button" onClick={() => setShowToolSpec((prev) => !prev)}>
              {showToolSpec ? 'Hide Tool Contracts' : 'Tool Contracts'}
            </button>
            <button className="rt-btn" type="button" onClick={() => void copyRovoPrompt()}>
              {copiedPrompt === 'COPIED' ? 'Copied Prompt' : copiedPrompt === 'FAILED' ? 'Clipboard Blocked' : 'Copy Rovo Prompt'}
            </button>
            <button className="rt-btn rt-btn-primary" disabled={running} onClick={() => void executeMcpTool()}>
              {running ? 'Running...' : 'Execute Tool'}
            </button>
          </div>
        </div>

        {showToolSpec && (
          <pre className="rt-code-block" style={{ marginTop: 10 }}>
{JSON.stringify(
  {
    serverKey: 'recalltwin-mcp',
    tools: [
      { key: 'trace-lot-blast-radius', verb: 'GET', required: ['targetId'] },
      { key: 'simulate-quarantine-hold', verb: 'GET', required: ['lotId', 'scenario'] },
      { key: 'check-lot-clearance', verb: 'GET', required: ['issueKey'] },
      { key: 'recommend-unloaded-sme', verb: 'GET', optional: ['projectKey'] },
    ],
  },
  null,
  2,
)}
          </pre>
        )}

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 12 }}>
          <select className="rt-select" aria-label="Select MCP tool" value={toolKey} onChange={(e) => setToolKey(e.target.value as McpToolKey)}>
            <option value="trace-lot-blast-radius">Trace Dependency Impact (trace-lot-blast-radius)</option>
            <option value="simulate-quarantine-hold">Simulate Rollback Cost (simulate-quarantine-hold)</option>
            <option value="check-lot-clearance">Check Release Gate Status (check-lot-clearance)</option>
            <option value="recommend-unloaded-sme">Recommend On-Call Owner (recommend-unloaded-sme)</option>
          </select>

          {toolKey !== 'recommend-unloaded-sme' && (
            <input
              className="rt-input"
              aria-label="MCP target release ID or Jira key"
              style={{ maxWidth: 220 }}
              placeholder={toolKey === 'check-lot-clearance' ? 'Issue Key (e.g. KAN-1)' : 'Release Code or Package ID'}
              value={targetInput}
              list="rt-lot-suggestions"
              onChange={(e) => setTargetInput(e.target.value)}
            />
          )}
          <datalist id="rt-lot-suggestions">
            {lots.map((l) => (
              <option key={l.id} value={l.lotCode} />
            ))}
          </datalist>

          {toolKey === 'simulate-quarantine-hold' && (
            <select
              className="rt-select"
              aria-label="Simulation scenario"
              value={scenario}
              onChange={(e) => setScenario(e.target.value as typeof scenario)}
            >
              <option value="REROUTE_BACKUP">Switch to Verified Mirror</option>
              <option value="QUARANTINE_NOW">Freeze Deployments Now</option>
              <option value="DELAYED_RECALL">Delay Patch</option>
            </select>
          )}
        </div>

        {mcpError && <div className="rt-banner rt-banner-error" style={{ marginTop: 10 }}>{mcpError}</div>}
        {mcpResult && (
          <div style={{ marginTop: 10 }}>
            <div className="rt-banner" style={{ marginBottom: 8 }}>
              <strong>{mcpResult.success ? 'Succeeded' : 'Validation Error'}:</strong> {mcpResult.message}
            </div>
            <pre className="rt-code-block">{JSON.stringify(mcpResult.data, null, 2)}</pre>
          </div>
        )}
      </div>

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
          <h3 style={{ margin: 0, fontSize: 15, color: '#172b4d' }}>Audit Trail</h3>
          <input
            className="rt-input"
            style={{ maxWidth: 240 }}
            placeholder="Filter by release, event, or detail..."
            value={auditFilter}
            onChange={(e) => setAuditFilter(e.target.value)}
          />
        </div>
        <table className="rt-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Release</th>
              <th>Event</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {filteredAudit.map((evt) => (
              <tr key={evt.id}>
                <td>{evt.created_at}</td>
                <td><span className="rt-mono-chip">{evt.lot_id}</span></td>
                <td style={{ fontWeight: 600, color: '#172b4d' }}>{formatAuditAction(evt.action_type)}</td>
                <td>{evt.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
