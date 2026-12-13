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
  auditTotalCount?: number;
  auditHasMore?: boolean;
}

interface McpRunResult {
  success: boolean;
  message: string;
  data?: unknown;
}

interface SbomWebhookInfo {
  url: string | null;
  tokenPreview: string;
  token?: string;
}

export const McpConsolePanel: React.FC<Props> = ({
  lots,
  selectedLotId,
  issueKey,
  projectKey,
  auditEvents,
  auditTotalCount,
  auditHasMore,
}) => {
  const [toolKey, setToolKey] = useState<McpToolKey>('trace-lot-blast-radius');
  const [targetInput, setTargetInput] = useState<string>(selectedLotId || lots[0]?.id || '');
  const [scenario, setScenario] = useState<'REROUTE_BACKUP' | 'QUARANTINE_NOW' | 'DELAYED_RECALL'>('REROUTE_BACKUP');
  const [running, setRunning] = useState(false);
  const [mcpResult, setMcpResult] = useState<McpRunResult | null>(null);
  const [mcpError, setMcpError] = useState<string | null>(null);
  const [auditFilter, setAuditFilter] = useState('');
  const [extraAudit, setExtraAudit] = useState<AuditEventRow[]>([]);
  const [hasMoreAudit, setHasMoreAudit] = useState<boolean>(Boolean(auditHasMore));
  const [loadingAudit, setLoadingAudit] = useState<boolean>(false);
  const [webhookInfo, setWebhookInfo] = useState<SbomWebhookInfo | null>(null);
  const [webhookBusy, setWebhookBusy] = useState<boolean>(false);
  const [webhookMsg, setWebhookMsg] = useState<string | null>(null);
  const [copiedPrompt, setCopiedPrompt] = useState<'IDLE' | 'COPIED' | 'FAILED'>('IDLE');
  const [showToolSpec, setShowToolSpec] = useState(false);

  useEffect(() => {
    setExtraAudit([]);
    setHasMoreAudit(Boolean(auditHasMore));
  }, [auditEvents, auditHasMore]);

  useEffect(() => {
    void invoke('getSbomWebhookAction', { reveal: false })
      .then((res) => setWebhookInfo(res as SbomWebhookInfo))
      .catch(() => {});
  }, []);

  async function loadMoreAuditEvents() {
    setLoadingAudit(true);
    try {
      const nextOffset = auditEvents.length + extraAudit.length;
      const res = (await invoke('listAuditEventsAction', { limit: 25, offset: nextOffset })) as {
        events: AuditEventRow[];
        hasMore: boolean;
      };
      setExtraAudit((prev) => [...prev, ...(res.events ?? [])]);
      setHasMoreAudit(Boolean(res.hasMore));
    } catch (err) {
      setMcpError(err instanceof Error ? err.message : 'Unable to load older audit events.');
    } finally {
      setLoadingAudit(false);
    }
  }

  async function handleWebhookAction(reveal: boolean, rotate: boolean) {
    setWebhookBusy(true);
    setWebhookMsg(null);
    try {
      const res = (await invoke('getSbomWebhookAction', { reveal, rotate })) as SbomWebhookInfo;
      setWebhookInfo(res);
      setWebhookMsg(rotate ? 'Rotated CI/CD webhook secret token.' : 'Loaded webhook secret token.');
    } catch (err) {
      setWebhookMsg(err instanceof Error ? err.message : 'Failed to load webhook configuration.');
    } finally {
      setWebhookBusy(false);
    }
  }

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
        setTargetInput(projectKey ? `${projectKey}-1` : 'PROJ-1');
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
      if (toolKey === 'check-lot-clearance') input.issueKey = targetInput.trim() || issueKey || (projectKey ? `${projectKey}-1` : 'PROJ-1');
      if (toolKey === 'recommend-unloaded-sme' && projectKey) input.projectKey = projectKey;

      const res = (await invoke('runMcpToolPreview', { toolKey, input })) as McpRunResult;
      setMcpResult(res);
    } catch (err) {
      setMcpError(err instanceof Error ? err.message : 'MCP execution failed.');
    } finally {
      setRunning(false);
    }
  }

  const allAudit = extraAudit.length > 0 ? [...auditEvents, ...extraAudit] : auditEvents;
  const normalizedFilter = auditFilter.trim().toLowerCase();
  const filteredAudit = normalizedFilter
    ? allAudit.filter((evt) =>
        `${evt.lot_id} ${evt.action_type} ${evt.detail}`.toLowerCase().includes(normalizedFilter),
      )
    : allAudit;

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Automation tools &amp; audit trail
            </h3>
            <p className="rt-subtitle">
              Invoke registered <code>recalltwin-mcp</code> server tools and review immutable release gate logs
            </p>
          </div>
          <div className="rt-actions">
            <button className="rt-btn rt-btn-compact" type="button" onClick={() => setShowToolSpec((prev) => !prev)}>
              {showToolSpec ? 'Hide contracts' : 'Tool contracts'}
            </button>
            <button className="rt-btn rt-btn-compact" type="button" onClick={() => void copyRovoPrompt()}>
              {copiedPrompt === 'COPIED' ? 'Copied prompt' : copiedPrompt === 'FAILED' ? 'Clipboard blocked' : 'Copy Rovo prompt'}
            </button>
            <button className="rt-btn rt-btn-compact rt-btn-primary" disabled={running} onClick={() => void executeMcpTool()}>
              {running ? 'Running' : 'Execute Tool'}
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
              placeholder={toolKey === 'check-lot-clearance' ? 'Issue Key (e.g. PROJ-1)' : 'Release Code or Package ID'}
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
              <option value="REROUTE_BACKUP">Switch to Fallback Mirror</option>
              <option value="QUARANTINE_NOW">Freeze Deployments Now</option>
              <option value="DELAYED_RECALL">Delay Patch</option>
            </select>
          )}
        </div>

        {mcpError && <div className="rt-banner rt-banner-error" style={{ marginTop: 10 }}>{mcpError}</div>}
        {mcpResult && (
          <div style={{ marginTop: 10 }}>
            <div
              className={`rt-banner ${mcpResult.success ? '' : 'rt-banner-error'}`}
              role={mcpResult.success ? 'status' : 'alert'}
              style={{ marginBottom: 8 }}
            >
              <strong>{mcpResult.success ? 'Succeeded' : 'Validation Error'}:</strong> {mcpResult.message}
            </div>
            <pre className="rt-code-block">{JSON.stringify(mcpResult.data, null, 2)}</pre>
          </div>
        )}
      </div>

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, marginBottom: 12, flexWrap: 'wrap' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              CI/CD CycloneDX SBOM &amp; alert webhook
            </h3>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Supports CycloneDX 1.4–1.6 JSON documents or RecallTwin’s custom package-alert JSON schema (below). Native Dependabot and Snyk webhook schemas are not supported.
            </p>
          </div>
          <div className="rt-actions" style={{ gap: 8 }}>
            <button
              className="rt-btn rt-btn-compact"
              type="button"
              disabled={webhookBusy}
              onClick={() => void handleWebhookAction(true, false)}
            >
              Reveal token
            </button>
            <button
              className="rt-btn rt-btn-compact"
              type="button"
              disabled={webhookBusy}
              onClick={() => void handleWebhookAction(true, true)}
            >
              Rotate secret
            </button>
          </div>
        </div>
        {webhookMsg && <div className="rt-banner">{webhookMsg}</div>}
        {webhookInfo && (
          <pre className="rt-code-block" style={{ fontSize: 12 }}>{`POST ${webhookInfo.url ?? '<deploy-to-provision-webtrigger-url>'}
x-recalltwin-token: ${webhookInfo.token ?? webhookInfo.tokenPreview}

${JSON.stringify(
  {
    projectKey: projectKey ?? 'PROJ',
    lotCode: 'REL-CI-842A',
    packageName: '@acme/crypto-core',
    version: '3.1.4',
    status: 'QUARANTINED',
    registryName: 'npm Upstream Registry',
    serviceName: 'Checkout & Billing API',
    cveId: 'CVE-2026-9910',
  },
  null,
  2,
)}`}</pre>
        )}
      </div>

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, marginBottom: 12 }}>
          <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
            Audit trail ({allAudit.length}{auditTotalCount && auditTotalCount > allAudit.length ? ` of ${auditTotalCount}` : ''})
          </h3>
          <input
            className="rt-input"
            style={{ maxWidth: 240, height: 32 }}
            placeholder="Filter audit trail"
            aria-label="Filter audit trail events"
            value={auditFilter}
            onChange={(e) => setAuditFilter(e.target.value)}
          />
        </div>
        <div className="rt-table-scroll">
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
                <td style={{ fontVariantNumeric: 'tabular-nums' }}>{evt.created_at}</td>
                <td><span className="rt-mono-chip">{evt.lot_id}</span></td>
                <td style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{formatAuditAction(evt.action_type)}</td>
                <td>{evt.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
        {hasMoreAudit && (
          <div style={{ marginTop: 12, display: 'flex', justifyContent: 'center' }}>
            <button
              className="rt-btn rt-btn-compact"
              type="button"
              disabled={loadingAudit}
              onClick={() => void loadMoreAuditEvents()}
            >
              {loadingAudit ? 'Loading' : 'Load older events'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
