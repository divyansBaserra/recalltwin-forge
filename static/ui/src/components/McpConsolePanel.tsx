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
      <div className="rt-grid-kpis" style={{ marginBottom: 0 }}>
        <div className="rt-card">
          <div className="rt-kpi-label">Data Residency</div>
          <div style={{ fontWeight: 700, marginTop: 4, color: '#1d7a36' }}>Runs on Atlassian (Zero Egress)</div>
        </div>
        <div className="rt-card">
          <div className="rt-kpi-label">Rovo Agent &amp; Skill</div>
          <div style={{ fontWeight: 700, marginTop: 4 }}>RecallTwin CAPA Agent</div>
        </div>
        <div className="rt-card">
          <div className="rt-kpi-label">Atlassian MCP Server</div>
          <div style={{ fontWeight: 700, marginTop: 4 }}>recalltwin-mcp (4 tools)</div>
        </div>
        <div className="rt-card">
          <div className="rt-kpi-label">Forge SQL &amp; TWG</div>
          <div style={{ fontWeight: 700, marginTop: 4 }}>6 MySQL Tables + Graph Sync</div>
        </div>
      </div>

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}>Live MCP Tool Console (recalltwin-mcp)</h3>
            <p className="rt-subtitle">
              Invoke the same validated tools exposed via <code>rovo:mcp</code> to external MCP clients and Rovo Studio.
            </p>
          </div>
          <button className="rt-btn rt-btn-primary" disabled={running} onClick={() => void executeMcpTool()}>
            {running ? 'Running MCP Tool...' : 'Execute MCP Tool'}
          </button>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 12 }}>
          <select className="rt-select" aria-label="Select MCP tool" value={toolKey} onChange={(e) => setToolKey(e.target.value as McpToolKey)}>
            <option value="trace-lot-blast-radius">trace-lot-blast-radius</option>
            <option value="simulate-quarantine-hold">simulate-quarantine-hold</option>
            <option value="check-lot-clearance">check-lot-clearance</option>
            <option value="recommend-unloaded-sme">recommend-unloaded-sme</option>
          </select>

          {toolKey !== 'recommend-unloaded-sme' && (
            <input
              className="rt-input"
              aria-label="MCP target ID or issue key"
              style={{ maxWidth: 220 }}
              placeholder={toolKey === 'check-lot-clearance' ? 'Issue Key (e.g. KAN-1)' : 'Lot ID or Lot Code'}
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
              <option value="REROUTE_BACKUP">Backup Supplier Reroute</option>
              <option value="QUARANTINE_NOW">Immediate Quarantine Hold</option>
              <option value="DELAYED_RECALL">Delayed Containment</option>
            </select>
          )}
        </div>

        {mcpError && <div className="rt-banner rt-banner-error" style={{ marginTop: 10 }}>{mcpError}</div>}
        {mcpResult && (
          <div style={{ marginTop: 10 }}>
            <div className="rt-banner" style={{ marginBottom: 8 }}>
              <strong>{mcpResult.success ? 'Verified' : 'Rejected'}:</strong> {mcpResult.message}
            </div>
            <pre className="rt-code-block">{JSON.stringify(mcpResult.data, null, 2)}</pre>
          </div>
        )}
      </div>

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
          <h3 style={{ margin: 0, letterSpacing: '-0.02em' }}>Immutable Audit Log</h3>
          <input
            className="rt-input"
            style={{ maxWidth: 240 }}
            placeholder="Filter by lot, event, or detail..."
            value={auditFilter}
            onChange={(e) => setAuditFilter(e.target.value)}
          />
        </div>
        <table className="rt-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Lot</th>
              <th>Event</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {filteredAudit.map((evt) => (
              <tr key={evt.id}>
                <td>{evt.created_at}</td>
                <td><span className="rt-mono-chip">{evt.lot_id}</span></td>
                <td><span className="rt-mono-chip">{formatAuditAction(evt.action_type)}</span></td>
                <td>{evt.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
