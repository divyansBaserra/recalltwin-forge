import React, { useEffect, useMemo, useState } from 'react';
import { invoke } from '@forge/bridge';
import {
  AuditEventRow,
  ComponentLot,
  PackageIdentityRecord,
  SbomDocumentRecord,
  SbomLifecycleState,
  TwgContextSnapshot,
} from '../types';
import { formatAuditAction, formatFriendlyTimestamp, formatPackageDisplayName } from '../utils/editorialFormat';
import { MCP_LOCAL_PREVIEW_NOTE } from '../utils/navigationModel';

type McpToolKey =
  | 'trace-lot-blast-radius'
  | 'simulate-quarantine-hold'
  | 'check-lot-clearance'
  | 'recommend-unloaded-sme';

interface Props {
  lots: ComponentLot[];
  packageIdentities?: PackageIdentityRecord[];
  sbomDocuments?: SbomDocumentRecord[];
  selectedLotId: string;
  issueKey?: string;
  projectKey?: string;
  auditEvents: AuditEventRow[];
  auditTotalCount?: number;
  auditHasMore?: boolean;
  twg?: TwgContextSnapshot;
  busy?: boolean;
  hasWorkspaceData?: boolean;
  initialAuditFilter?: string;
  onOpenSbomImport?: () => void;
  onSeedDemo?: (confirmReset: boolean) => Promise<void>;
}

function sbomBadgeClass(state: SbomLifecycleState): string {
  if (state === 'COMPLETED') return 'rt-badge-CLEARED';
  if (state === 'FAILED') return 'rt-badge-QUARANTINED';
  return 'rt-badge-AT_RISK';
}

function formatSbomStateLabel(state: SbomLifecycleState): string {
  if (state === 'COMPLETED') return 'Completed';
  if (state === 'PARTIAL') return 'Partial (Incomplete)';
  if (state === 'FAILED') return 'Failed';
  if (state === 'PROCESSING') return 'Processing';
  return 'Received';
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
  packageIdentities = [],
  sbomDocuments = [],
  selectedLotId,
  issueKey,
  projectKey,
  auditEvents,
  auditTotalCount,
  auditHasMore,
  twg,
  busy = false,
  hasWorkspaceData = false,
  initialAuditFilter,
  onOpenSbomImport,
  onSeedDemo,
}) => {
  const [expandedSbomId, setExpandedSbomId] = useState<string | null>(null);
  const [showResetConfirm, setShowResetConfirm] = useState<boolean>(false);
  const identityByLotId = useMemo(
    () => new Map(packageIdentities.map((p) => [p.lotId, p])),
    [packageIdentities],
  );
  const [toolKey, setToolKey] = useState<McpToolKey>('trace-lot-blast-radius');
  const [targetInput, setTargetInput] = useState<string>(selectedLotId || lots[0]?.id || '');

  useEffect(() => {
    if (toolKey !== 'check-lot-clearance' && selectedLotId) {
      setTargetInput(selectedLotId);
    }
  }, [selectedLotId, toolKey]);
  const [scenario, setScenario] = useState<'REROUTE_BACKUP' | 'QUARANTINE_NOW' | 'DELAYED_RECALL'>('REROUTE_BACKUP');
  const [running, setRunning] = useState(false);
  const [mcpResult, setMcpResult] = useState<McpRunResult | null>(null);
  const [mcpError, setMcpError] = useState<string | null>(null);
  const [auditFilter, setAuditFilter] = useState(initialAuditFilter ?? '');
  const [extraAudit, setExtraAudit] = useState<AuditEventRow[]>([]);

  useEffect(() => {
    if (initialAuditFilter !== undefined) {
      setAuditFilter(initialAuditFilter);
    }
  }, [initialAuditFilter]);
  const [hasMoreAudit, setHasMoreAudit] = useState<boolean>(Boolean(auditHasMore));
  const [loadingAudit, setLoadingAudit] = useState<boolean>(false);
  const [webhookInfo, setWebhookInfo] = useState<SbomWebhookInfo | null>(null);
  const [webhookBusy, setWebhookBusy] = useState<boolean>(false);
  const [webhookMsg, setWebhookMsg] = useState<string | null>(null);
  const [copiedPrompt, setCopiedPrompt] = useState<'IDLE' | 'COPIED' | 'FAILED'>('IDLE');
  const [showToolSpec, setShowToolSpec] = useState(false);
  const [showWebhookPanel, setShowWebhookPanel] = useState(false);
  const [showMcpPreview, setShowMcpPreview] = useState(false);
  const [showAdminIntegrations, setShowAdminIntegrations] = useState(false);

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
      <div className="rt-page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="rt-title">Activity &amp; Setup</h1>
          <p className="rt-subtitle">
            Review project governance audit events, CycloneDX SBOM import history, and developer integration settings.
          </p>
        </div>
        {onOpenSbomImport && (
          <button type="button" className="rt-btn rt-btn-primary" disabled={busy} onClick={onOpenSbomImport}>
            + Import SBOM
          </button>
        )}
      </div>

      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Audit log ({allAudit.length}{auditTotalCount && auditTotalCount > allAudit.length ? ` of ${auditTotalCount}` : ''})
            </h3>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Recorded SBOM imports, release holds, vulnerability policy saves, triage updates, and Jira gate events
            </p>
          </div>
          <div className="rt-actions" style={{ gap: 8, flexWrap: 'nowrap' }}>
            <input
              className="rt-input"
              style={{ width: 220, height: 32 }}
              placeholder="Filter audit log"
              aria-label="Filter audit log events"
              value={auditFilter}
              onChange={(e) => setAuditFilter(e.target.value)}
            />
            {auditFilter.trim().length > 0 && (
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                style={{ flexShrink: 0 }}
                onClick={() => setAuditFilter('')}
              >
                Show all
              </button>
            )}
          </div>
        </div>
        {filteredAudit.length === 0 ? (
          <p style={{ fontSize: 13, color: 'var(--rt-ink-muted)', margin: 0 }}>
            No recorded audit events match the current filter.
          </p>
        ) : (
          <div className="rt-table-scroll">
            <table className="rt-table">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Release</th>
                  <th>Who &amp; action</th>
                  <th>What changed</th>
                </tr>
              </thead>
              <tbody>
                {filteredAudit.map((evt) => {
                  const matchedLot = lots.find((l) => l.id === evt.lot_id || l.lotCode === evt.lot_id);
                  return (
                  <tr key={evt.id}>
                    <td style={{ fontVariantNumeric: 'tabular-nums', fontSize: 12 }} title={evt.created_at}>
                      {formatFriendlyTimestamp(evt.created_at)}
                    </td>
                    <td>
                      {matchedLot ? (
                        <div>
                          <div style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>
                            {formatPackageDisplayName(matchedLot, identityByLotId.get(matchedLot.id))}
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--rt-ink-muted)' }}>{evt.lot_id}</div>
                        </div>
                      ) : (
                        <span className="rt-mono-chip">{evt.lot_id}</span>
                      )}
                    </td>
                    <td>
                      <div style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{formatAuditAction(evt.action_type)}</div>
                      {evt.actor_account_id && (
                        <div style={{ fontSize: 11, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                          By {evt.actor_account_id}
                        </div>
                      )}
                    </td>
                    <td>{evt.detail}</td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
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

      <div className="rt-card">
        <div className="rt-disclosure-header" style={{ marginBottom: sbomDocuments.length > 0 ? 12 : 0 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              CycloneDX SBOM documents ({sbomDocuments.length})
            </h3>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Imported software package lists, document hashes, and ingestion status
            </p>
          </div>
          {onOpenSbomImport && (
            <button className="rt-btn rt-btn-compact" type="button" disabled={busy} onClick={onOpenSbomImport}>
              + Import SBOM
            </button>
          )}
        </div>
        {sbomDocuments.length === 0 ? (
          <p style={{ fontSize: 13, color: 'var(--rt-ink-muted)', margin: '10px 0 0' }}>
            No CycloneDX SBOM documents have been imported into this project yet.
          </p>
        ) : (
          <div className="rt-table-scroll" tabIndex={0} role="region" aria-label="Imported SBOM documents">
            <table className="rt-table">
              <thead>
                <tr>
                  <th scope="col">Imported</th>
                  <th scope="col">Status</th>
                  <th scope="col">Packages &amp; links</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Details</th>
                </tr>
              </thead>
              <tbody>
                {sbomDocuments.map((doc) => {
                  const docOpen = expandedSbomId === doc.id;
                  return (
                    <React.Fragment key={doc.id}>
                      <tr>
                        <td title={doc.updatedAt || doc.createdAt}>
                          <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>
                            {formatFriendlyTimestamp(doc.updatedAt || doc.createdAt)}
                          </span>
                          <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                            {doc.bomFormat} {doc.specVersion} (version {doc.bomVersion})
                          </div>
                        </td>
                        <td>
                          <span className={`rt-badge ${sbomBadgeClass(doc.lifecycleState)}`}>
                            {formatSbomStateLabel(doc.lifecycleState)}
                          </span>
                          {doc.errorSummary && (
                            <div style={{ fontSize: 11, color: 'var(--rt-danger-ink)', marginTop: 4, maxWidth: 260 }}>
                              {doc.errorSummary}
                            </div>
                          )}
                        </td>
                        <td style={{ fontVariantNumeric: 'tabular-nums' }}>
                          {doc.componentCount} package(s) · {doc.edgeCount} link(s)
                        </td>
                        <td style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>{doc.ingestedBy}</td>
                        <td>
                          <button
                            type="button"
                            className="rt-link-btn"
                            style={{ fontSize: 12 }}
                            aria-expanded={docOpen}
                            onClick={() => setExpandedSbomId(docOpen ? null : doc.id)}
                          >
                            {docOpen ? 'Hide technical details' : 'Technical details'}
                          </button>
                        </td>
                      </tr>
                      {docOpen && (
                        <tr className="rt-detail-row">
                          <td colSpan={5}>
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                              <span>Document ID: <span className="rt-mono-chip">{doc.id}</span></span>
                              <span>Serial: <span className="rt-mono-chip">{doc.serialNumber ?? 'None'}</span></span>
                              <span>SHA-256: <span className="rt-mono-chip">{doc.payloadSha256}</span></span>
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
        )}
      </div>

      <div className="rt-card">
        <div className="rt-disclosure-header">
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Advanced integration administration
            </h3>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              CI/CD SBOM webhooks, local MCP/Rovo tool previews, and Teamwork Graph sync diagnostics
            </p>
          </div>
          <button
            type="button"
            className="rt-btn rt-btn-compact"
            aria-expanded={showAdminIntegrations}
            onClick={() => setShowAdminIntegrations((prev) => !prev)}
          >
            {showAdminIntegrations ? 'Hide developer integrations' : 'Configure developer integrations'}
          </button>
        </div>

        {showAdminIntegrations && (
          <div style={{ marginTop: 16, display: 'grid', gap: 16 }}>
            <div style={{ paddingTop: 14, borderTop: '1px solid var(--rt-border)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                <div>
                  <h4 style={{ margin: 0, fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                    CI/CD SBOM &amp; alert webhook
                  </h4>
                  <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
                    Accepts CycloneDX 1.4–1.6 JSON documents or RecallTwin’s JSON alert schema. Native Dependabot and Snyk webhook schemas are not supported.
                  </p>
                </div>
                <div className="rt-actions" style={{ gap: 8 }}>
                  <button
                    className="rt-btn rt-btn-compact"
                    type="button"
                    aria-expanded={showWebhookPanel}
                    onClick={() => setShowWebhookPanel((prev) => !prev)}
                  >
                    {showWebhookPanel ? 'Hide setup' : 'Configure webhook'}
                  </button>
                </div>
              </div>
              {showWebhookPanel && (
                <div style={{ marginTop: 12, display: 'grid', gap: 10 }}>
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
              )}
            </div>

            <div style={{ paddingTop: 14, borderTop: '1px solid var(--rt-border)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <h4 style={{ margin: 0, fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                      MCP &amp; Rovo tool preview
                    </h4>
                    <span className="rt-badge rt-badge-AT_RISK">Local UI preview only</span>
                  </div>
                  <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
                    {MCP_LOCAL_PREVIEW_NOTE}
                  </p>
                </div>
                <div className="rt-actions">
                  <button
                    className="rt-btn rt-btn-compact"
                    type="button"
                    aria-expanded={showMcpPreview}
                    onClick={() => setShowMcpPreview((prev) => !prev)}
                  >
                    {showMcpPreview ? 'Hide preview' : 'Open preview'}
                  </button>
                </div>
              </div>

              {showMcpPreview && (
                <div style={{ marginTop: 12 }}>
                  <div className="rt-actions" style={{ marginBottom: 10 }}>
                    <button className="rt-btn rt-btn-compact" type="button" onClick={() => setShowToolSpec((prev) => !prev)}>
                      {showToolSpec ? 'Hide contracts' : 'Tool contracts'}
                    </button>
                    <button className="rt-btn rt-btn-compact" type="button" onClick={() => void copyRovoPrompt()}>
                      {copiedPrompt === 'COPIED' ? 'Copied prompt' : copiedPrompt === 'FAILED' ? 'Clipboard blocked' : 'Copy Rovo prompt'}
                    </button>
                    <button className="rt-btn rt-btn-compact rt-btn-primary" disabled={running} onClick={() => void executeMcpTool()}>
                      {running ? 'Running' : 'Run Local Preview'}
                    </button>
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

                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 10 }}>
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
                        <option
                          key={l.id}
                          value={l.lotCode}
                          label={formatPackageDisplayName(l, identityByLotId.get(l.id))}
                        />
                      ))}
                    </datalist>

                    {toolKey === 'simulate-quarantine-hold' && (
                      <select
                        className="rt-select"
                        aria-label="Simulation scenario"
                        value={scenario}
                        onChange={(e) => setScenario(e.target.value as typeof scenario)}
                      >
                        <option value="REROUTE_BACKUP">Switch to verified backup source</option>
                        <option value="QUARANTINE_NOW">Hold deployments immediately</option>
                        <option value="DELAYED_RECALL">Delay update</option>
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
              )}
            </div>

            {twg && (
              <div style={{ paddingTop: 14, borderTop: '1px solid var(--rt-border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                  <div>
                    <h4 style={{ margin: 0, fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                      Atlassian Teamwork Graph status
                    </h4>
                    <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
                      Read-only owner workload routing active ({twg.source === 'TEAMWORK_GRAPH' ? 'Teamwork Graph' : 'Jira Project Directory'}). Object ingestion is disabled pending project-level ACL and visibility verification.
                    </p>
                  </div>
                  <span className="rt-badge rt-badge-AT_RISK">Object ingestion disabled</span>
                </div>
                {twg.lastSyncSummary && (
                  <div style={{ marginTop: 8, fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                    {twg.lastSyncSummary}{twg.diagnosticNote ? ` · ${twg.diagnosticNote}` : ''}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {onSeedDemo && (
        <div className="rt-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                Optional demo dataset
              </h3>
              <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
                Load sample releases and services into {projectKey ?? 'this project'} for exploration only.
              </p>
            </div>
            {hasWorkspaceData && showResetConfirm ? (
              <div className="rt-confirm-box" style={{ flex: '1 1 320px' }}>
                <span>
                  Overwrite project data in <strong>{projectKey ?? 'this project'}</strong> with demo packages?
                </span>
                <div className="rt-actions">
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact rt-btn-danger"
                    disabled={busy}
                    onClick={() => {
                      setShowResetConfirm(false);
                      void onSeedDemo(true);
                    }}
                  >
                    Confirm Demo Reset
                  </button>
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact"
                    disabled={busy}
                    onClick={() => setShowResetConfirm(false)}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                disabled={busy}
                onClick={() => {
                  if (hasWorkspaceData) {
                    setShowResetConfirm(true);
                  } else {
                    void onSeedDemo(false);
                  }
                }}
              >
                {hasWorkspaceData ? 'Reset Demo Data' : 'Load Demo Dataset'}
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
