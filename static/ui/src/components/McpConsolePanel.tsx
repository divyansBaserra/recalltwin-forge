import React, { useEffect, useMemo, useState } from 'react';
import { invoke } from '@forge/bridge';
import {
  AuditEventRow,
  ComponentLot,
  LinkedArtifact,
  PackageIdentityRecord,
  SbomComponentMembershipRecord,
  SbomDocumentRecord,
  SbomLifecycleState,
  TwgContextSnapshot,
} from '../types';
import {
  buildActorNameMap,
  formatAuditAction,
  formatFriendlyTimestamp,
  formatPackageDisplayName,
  formatPackageRegistryLabel,
  formatSbomFilename,
  resolveActorDisplay,
  sanitizeAuditDetailText,
} from '../utils/editorialFormat';
import { MCP_LOCAL_PREVIEW_NOTE } from '../utils/navigationModel';
import { ActorAvatarBadge, JsonDocIcon, SearchIcon } from './UiIcons';

type McpToolKey =
  | 'trace-lot-blast-radius'
  | 'simulate-quarantine-hold'
  | 'check-lot-clearance'
  | 'recommend-unloaded-sme';

interface Props {
  lots: ComponentLot[];
  packageIdentities?: PackageIdentityRecord[];
  sbomDocuments?: SbomDocumentRecord[];
  sbomComponents?: SbomComponentMembershipRecord[];
  artifacts?: LinkedArtifact[];
  selectedLotId: string;
  issueKey?: string;
  projectKey?: string;
  auditEvents: AuditEventRow[];
  auditTotalCount?: number;
  auditHasMore?: boolean;
  twg?: TwgContextSnapshot;
  busy?: boolean;
  loading?: boolean;
  hasWorkspaceData?: boolean;
  initialAuditFilter?: string;
  onOpenSbomImport?: () => void;
  onSeedDemo?: (confirmReset: boolean) => Promise<void>;
  rovoAvailable?: boolean;
  onAskRovo?: () => void;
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

function formatDateParts(iso: string): { date: string; time: string } {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return { date: iso, time: '' };
  }
  return {
    date: parsed.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' }),
    time: parsed.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }),
  };
}

function formatAuditStatus(actionType: string): { label: string; className: string } {
  const upper = actionType.toUpperCase();
  if (upper.includes('QUARANTIN') || upper.includes('HOLD') || upper.includes('BLOCKED')) {
    return { label: 'On hold', className: 'rt-badge-QUARANTINED' };
  }
  if (upper === 'SBOM_INGESTED' || upper === 'DOSSIER_PUBLISHED') {
    return { label: 'Passed', className: 'rt-badge-CLEARED' };
  }
  return { label: 'Passed', className: 'rt-badge-CLEARED' };
}

function escapeCsvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${safe.replace(/"/g, '""')}"`;
}

const EventRowIcon: React.FC<{ actionType: string }> = ({ actionType }) => {
  const upper = actionType.toUpperCase();
  if (upper.includes('JIRA')) {
    return (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" style={{ flexShrink: 0, color: 'var(--rt-ink-muted)' }}>
        <path d="M6.8 9.2L9.2 6.8M5.2 10.8L4 12C3.2 12.8 3.2 14.1 4 14.9C4.8 15.7 6.1 15.7 6.9 14.9L8.3 13.5M10.8 5.2L12 4C12.8 3.2 12.8 1.9 12 1.1C11.2 0.3 9.9 0.3 9.1 1.1L7.7 2.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" transform="scale(0.82) translate(1.8, 1.8)" />
      </svg>
    );
  }
  if (upper.includes('QUARANTIN') || upper.includes('HOLD') || upper.includes('BLOCKED')) {
    return (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" style={{ flexShrink: 0, color: 'var(--rt-ink-muted)' }}>
        <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.4" />
        <path d="M6.6 6V10M9.4 6V10" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
      </svg>
    );
  }
  if (upper.includes('SBOM')) {
    return (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" style={{ flexShrink: 0, color: 'var(--rt-ink-muted)' }}>
        <path d="M4.5 2.5H9.5L12 5V13C12 13.3 11.7 13.5 11.4 13.5H4.5C4.2 13.5 4 13.3 4 13V3C4 2.7 4.2 2.5 4.5 2.5Z" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
        <path d="M9.5 2.5V5H12" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
      </svg>
    );
  }
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" style={{ flexShrink: 0, color: 'var(--rt-ink-muted)' }}>
      <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.4" />
      <path d="M5.7 8.1L7.3 9.7L10.4 6.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
};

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
  sbomComponents = [],
  artifacts = [],
  selectedLotId,
  issueKey,
  projectKey,
  auditEvents,
  auditTotalCount,
  auditHasMore,
  twg,
  busy = false,
  loading = false,
  hasWorkspaceData = false,
  initialAuditFilter,
  onOpenSbomImport,
  onSeedDemo,
  rovoAvailable = false,
  onAskRovo,
}) => {
  const [expandedSbomId, setExpandedSbomId] = useState<string | null>(null);
  const [showResetConfirm, setShowResetConfirm] = useState<boolean>(false);
  const identityByLotId = useMemo(
    () => new Map(packageIdentities.map((p) => [p.lotId, p])),
    [packageIdentities],
  );
  const lotsById = useMemo(() => new Map(lots.map((l) => [l.id, l])), [lots]);
  const actorMap = useMemo(
    () => buildActorNameMap({ rankedSmes: twg?.rankedSmes, artifacts }),
    [twg?.rankedSmes, artifacts],
  );
  const sbomNamesById = useMemo(() => {
    const map = new Map<string, string>();
    for (const doc of sbomDocuments) {
      map.set(doc.id, formatSbomFilename(doc, sbomComponents, lotsById, identityByLotId));
    }
    return map;
  }, [sbomDocuments, sbomComponents, lotsById, identityByLotId]);
  const sbomById = useMemo(() => new Map(sbomDocuments.map((d) => [d.id, d])), [sbomDocuments]);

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
  const [eventTypeFilter, setEventTypeFilter] = useState<string>('ALL');
  const [actorFilter, setActorFilter] = useState<string>('ALL');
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
  const [showAutomationPanel, setShowAutomationPanel] = useState(false);
  const [showMcpPreview, setShowMcpPreview] = useState(false);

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

  const enrichedAudit = useMemo(() => {
    return allAudit.map((evt) => {
      const detailLower = (evt.detail ?? '').toLowerCase();
      const matchedLot =
        lots.find((l) => l.id === evt.lot_id || l.lotCode === evt.lot_id) ??
        lots.find(
          (l) =>
            (l.id && detailLower.includes(l.id.toLowerCase())) ||
            (l.lotCode && detailLower.includes(l.lotCode.toLowerCase())) ||
            (l.partNumber && detailLower.includes(l.partNumber.toLowerCase())),
        );
      const matchedSbom = sbomById.get(evt.lot_id);
      const eventLabel = formatAuditAction(evt.action_type);
      const actor = resolveActorDisplay(evt.actor_account_id, actorMap, evt.detail);
      const cleanDetail = sanitizeAuditDetailText(evt.detail, lots, identityByLotId, sbomNamesById);
      const targetTitle = matchedLot
        ? formatPackageDisplayName(matchedLot, identityByLotId.get(matchedLot.id))
        : matchedSbom
          ? (sbomNamesById.get(matchedSbom.id) ?? `sbom-${matchedSbom.specVersion}.json`)
          : `Project ${projectKey ?? 'Settings'}`;
      const targetSub = matchedLot
        ? formatPackageRegistryLabel(identityByLotId.get(matchedLot.id), null)
        : matchedSbom
          ? `CycloneDX ${matchedSbom.specVersion}`
          : 'Governance';
      const status = formatAuditStatus(evt.action_type);
      return {
        evt,
        eventLabel,
        actor,
        cleanDetail,
        targetTitle,
        targetSub,
        status,
      };
    });
  }, [allAudit, lots, sbomById, actorMap, identityByLotId, sbomNamesById, projectKey]);

  const distinctEventLabels = useMemo(
    () => Array.from(new Set(enrichedAudit.map((row) => row.eventLabel))),
    [enrichedAudit],
  );
  const distinctActorNames = useMemo(
    () => Array.from(new Set(enrichedAudit.map((row) => row.actor.displayName))),
    [enrichedAudit],
  );

  const normalizedFilter = auditFilter.trim().toLowerCase();
  const filteredAudit = enrichedAudit.filter((row) => {
    if (eventTypeFilter !== 'ALL' && row.eventLabel !== eventTypeFilter) return false;
    if (actorFilter !== 'ALL' && row.actor.displayName !== actorFilter) return false;
    if (!normalizedFilter) return true;
    return `${row.eventLabel} ${row.targetTitle} ${row.actor.displayName} ${row.cleanDetail} ${row.evt.lot_id}`
      .toLowerCase()
      .includes(normalizedFilter);
  });

  function handleExportCsv() {
    const header = ['Date & Time', 'Event', 'Package / Target', 'Performed by', 'Action details', 'Status'];
    const lines = [
      header.map(escapeCsvCell).join(','),
      ...filteredAudit.map((row) =>
        [
          formatFriendlyTimestamp(row.evt.created_at),
          row.eventLabel,
          row.targetTitle,
          row.actor.displayName,
          row.cleanDetail,
          row.status.label,
        ]
          .map(escapeCsvCell)
          .join(','),
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `recalltwin-${(projectKey ?? 'project').toLowerCase()}-audit-log.csv`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div>
        <h2 className="rt-title">Activity &amp; setup</h2>
      </div>

      {/* FILTER TOOLBAR */}
      <div className="rt-filter-toolbar">
        <div className="rt-actions" style={{ gap: 8 }}>
          <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
            <span className="rt-search-icon" aria-hidden="true">
              <SearchIcon size={14} />
            </span>
            <input
              className="rt-input"
              style={{ width: 220, height: 32, paddingLeft: 30 }}
              placeholder="Filter audit log..."
              aria-label="Filter audit log events"
              value={auditFilter}
              onChange={(e) => setAuditFilter(e.target.value)}
            />
          </div>

          <select
            className="rt-select"
            style={{ height: 32 }}
            aria-label="Filter by event type"
            value={eventTypeFilter}
            onChange={(e) => setEventTypeFilter(e.target.value)}
          >
            <option value="ALL">All events</option>
            {distinctEventLabels.map((label) => (
              <option key={label} value={label}>{label}</option>
            ))}
          </select>

          <select
            className="rt-select"
            style={{ height: 32 }}
            aria-label="Filter by actor"
            value={actorFilter}
            onChange={(e) => setActorFilter(e.target.value)}
          >
            <option value="ALL">All actors</option>
            {distinctActorNames.map((name) => (
              <option key={name} value={name}>{name}</option>
            ))}
          </select>
        </div>

        <div className="rt-actions" style={{ gap: 8 }}>
          <button
            type="button"
            className="rt-btn rt-btn-compact"
            disabled={filteredAudit.length === 0}
            onClick={handleExportCsv}
          >
            Export CSV
          </button>
          <button
            type="button"
            className="rt-btn rt-btn-compact"
            onClick={() => {
              const next = !(showWebhookPanel || showAutomationPanel);
              setShowWebhookPanel(next);
              setShowAutomationPanel(next);
            }}
          >
            Configure integrations
          </button>
        </div>
      </div>

      {/* CARD 1: AUDIT LOG */}
      <section className="rt-card" aria-label="Audit log">
        <div className="rt-card-head-row">
          <h3 className="rt-card-title">
            Audit log ({filteredAudit.length}{auditTotalCount && auditTotalCount > allAudit.length && !normalizedFilter ? ` of ${auditTotalCount}` : ''} {filteredAudit.length === 1 ? 'event' : 'events'})
          </h3>
          {(auditFilter.trim().length > 0 || eventTypeFilter !== 'ALL' || actorFilter !== 'ALL') && (
            <button
              type="button"
              className="rt-link-btn"
              style={{ fontSize: 12.5 }}
              onClick={() => {
                setAuditFilter('');
                setEventTypeFilter('ALL');
                setActorFilter('ALL');
              }}
            >
              Show all
            </button>
          )}
        </div>

        {loading && allAudit.length === 0 ? (
          <div className="rt-table-skeleton" aria-label="Loading audit log" aria-busy="true">
            {[0, 1, 2].map((row) => (
              <div key={row} className="rt-skeleton-table-row">
                <span className="rt-skeleton-bar" style={{ width: '16%' }} />
                <span className="rt-skeleton-bar" style={{ width: '20%' }} />
                <span className="rt-skeleton-bar" style={{ width: '18%' }} />
                <span className="rt-skeleton-bar" style={{ width: '32%' }} />
              </div>
            ))}
          </div>
        ) : filteredAudit.length === 0 ? (
          <p style={{ fontSize: 13, color: 'var(--rt-ink-muted)', margin: 0 }}>
            No recorded audit events match the current filter.
          </p>
        ) : (
          <div className="rt-table-scroll" tabIndex={0} role="region" aria-label="Audit log events table">
            <table className="rt-table">
              <thead>
                <tr>
                  <th scope="col">Date &amp; time</th>
                  <th scope="col">Event</th>
                  <th scope="col">Package / target</th>
                  <th scope="col">Performed by</th>
                  <th scope="col">Action details</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {filteredAudit.map(({ evt, eventLabel, actor, cleanDetail, targetTitle, targetSub, status }) => {
                  const when = formatDateParts(evt.created_at);
                  return (
                    <tr key={evt.id}>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ fontWeight: 500, color: 'var(--rt-ink)', fontSize: 13 }}>{when.date}</div>
                        {when.time && (
                          <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 1 }}>{when.time}</div>
                        )}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontWeight: 500, color: 'var(--rt-ink)' }}>
                          <EventRowIcon actionType={evt.action_type} />
                          <span>{eventLabel}</span>
                        </span>
                      </td>
                      <td>
                        <div style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{targetTitle}</div>
                        <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 1 }}>{targetSub}</div>
                      </td>
                      <td>
                        <ActorAvatarBadge
                          displayName={actor.displayName}
                          initials={actor.initials}
                          isSystem={actor.isSystem}
                        />
                      </td>
                      <td style={{ fontSize: 13, color: 'var(--rt-ink-subtle)' }}>{cleanDetail}</td>
                      <td>
                        <span className={`rt-badge ${status.className}`}>{status.label}</span>
                      </td>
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
      </section>

      {/* CARD 2: CYCLONEDX SBOM DOCUMENTS */}
      <section className="rt-card" aria-label="SBOM documents">
        <div className="rt-card-head-row" style={{ marginBottom: sbomDocuments.length > 0 ? 8 : 0 }}>
          <h3 className="rt-card-title">
            SBOM documents ({sbomDocuments.length})
          </h3>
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
          <div>
            {sbomDocuments.map((doc) => {
              const docOpen = expandedSbomId === doc.id;
              const friendlyFile = sbomNamesById.get(doc.id) ?? `sbom-cyclonedx-${doc.specVersion}.json`;
              const ingestedActor = resolveActorDisplay(doc.ingestedBy, actorMap);
              return (
                <div key={doc.id}>
                  <div className="rt-sbom-row">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 240, flex: '1 1 280px' }}>
                      <JsonDocIcon size={20} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 600, fontSize: 13.5, color: 'var(--rt-ink)' }}>{friendlyFile}</div>
                        <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 1 }}>
                          {doc.bomFormat} {doc.specVersion} · {doc.componentCount} {doc.componentCount === 1 ? 'package' : 'packages'}, {doc.edgeCount} dependency {doc.edgeCount === 1 ? 'link' : 'links'}
                        </div>
                        {doc.errorSummary && (
                          <div style={{ fontSize: 11.5, color: 'var(--rt-danger-ink)', marginTop: 2 }}>
                            {doc.errorSummary}
                          </div>
                        )}
                      </div>
                    </div>

                    <span className={`rt-badge ${sbomBadgeClass(doc.lifecycleState)}`}>
                      {formatSbomStateLabel(doc.lifecycleState)}
                    </span>

                    <ActorAvatarBadge
                      displayName={ingestedActor.displayName}
                      initials={ingestedActor.initials}
                      isSystem={ingestedActor.isSystem}
                    />

                    <span style={{ fontSize: 12.5, color: 'var(--rt-ink-subtle)', fontVariantNumeric: 'tabular-nums' }}>
                      {formatFriendlyTimestamp(doc.updatedAt || doc.createdAt)}
                    </span>

                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5 }}>
                      <button
                        type="button"
                        className="rt-link-btn"
                        style={{ fontSize: 12.5 }}
                        aria-expanded={docOpen}
                        onClick={() => setExpandedSbomId(docOpen ? null : doc.id)}
                      >
                        {docOpen ? 'Hide JSON details' : 'View JSON'}
                      </button>
                      {onOpenSbomImport && (
                        <>
                          <span aria-hidden="true" style={{ color: 'var(--rt-ink-muted)' }}>•</span>
                          <button
                            type="button"
                            className="rt-link-btn"
                            style={{ fontSize: 12.5 }}
                            disabled={busy}
                            onClick={onOpenSbomImport}
                          >
                            Re-scan
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {docOpen && (
                    <div
                      style={{
                        marginBottom: 10,
                        padding: '10px 12px',
                        borderRadius: 6,
                        border: '1px solid var(--rt-border)',
                        background: 'var(--rt-surface-sunken)',
                        display: 'flex',
                        flexWrap: 'wrap',
                        gap: 12,
                        fontSize: 12,
                        color: 'var(--rt-ink-subtle)',
                      }}
                    >
                      <span>Document ID: <span className="rt-mono-chip">{doc.id}</span></span>
                      <span>Serial: <span className="rt-mono-chip">{doc.serialNumber ?? 'None'}</span></span>
                      <span>SHA-256: <span className="rt-mono-chip">{doc.payloadSha256}</span></span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* CARD 3: INTEGRATIONS */}
      <section className="rt-card" aria-label="Integrations">
        <div className="rt-card-head-row" style={{ marginBottom: 4 }}>
          <h3 className="rt-card-title">Integrations</h3>
        </div>

        <div>
          <div className="rt-integration-row">
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, minWidth: 0, flex: '1 1 320px' }}>
              <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden="true" style={{ marginTop: 2, flexShrink: 0, color: 'var(--rt-ink-subtle)' }}>
                <circle cx="9" cy="4" r="2" stroke="currentColor" strokeWidth="1.4" />
                <circle cx="4.5" cy="13.5" r="2" stroke="currentColor" strokeWidth="1.4" />
                <circle cx="13.5" cy="13.5" r="2" stroke="currentColor" strokeWidth="1.4" />
                <path d="M8.1 5.8L5.4 11.7M9.9 5.8L12.6 11.7M6.5 13.5H11.5" stroke="currentColor" strokeWidth="1.3" />
              </svg>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <strong style={{ fontSize: 13.5, color: 'var(--rt-ink)' }}>CI/CD webhook →</strong>
                  <span className="rt-badge rt-badge-CLEARED">Active</span>
                </div>
                <div style={{ fontSize: 12.5, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                  GitHub Actions &amp; GitLab webhook active for automated package scans.
                </div>
              </div>
            </div>
            <button
              type="button"
              className="rt-link-btn"
              style={{ fontSize: 13 }}
              aria-expanded={showWebhookPanel}
              onClick={() => setShowWebhookPanel((prev) => !prev)}
            >
              {showWebhookPanel ? 'Hide webhook settings' : 'View webhook settings'}
            </button>
          </div>

          {showWebhookPanel && (
            <div style={{ padding: '12px 14px', marginBottom: 12, borderRadius: 6, border: '1px solid var(--rt-border)', background: 'var(--rt-surface-sunken)', display: 'grid', gap: 10 }}>
              <div style={{ fontSize: 12.5, color: 'var(--rt-ink-subtle)' }}>
                Accepts CycloneDX 1.4–1.6 JSON documents or RecallTwin’s JSON alert schema. Native Dependabot and Snyk webhook schemas are not supported.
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
              {webhookMsg && <div className="rt-banner" style={{ marginBottom: 0 }}>{webhookMsg}</div>}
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

          <div className="rt-integration-row">
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, minWidth: 0, flex: '1 1 320px' }}>
              <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden="true" style={{ marginTop: 2, flexShrink: 0, color: '#0C66E4' }}>
                <path d="M9 2.2L15 5.6V10C15 13.3 12.4 15.8 9 16.8C5.6 15.8 3 13.3 3 10V5.6L9 2.2Z" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
                <path d="M6.8 9.2L8.4 10.8L11.5 7.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <strong style={{ fontSize: 13.5, color: 'var(--rt-ink)' }}>Jira release gates →</strong>
                  <span className="rt-badge rt-badge-INFO">Connected</span>
                </div>
                <div style={{ fontSize: 12.5, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                  Linked to {projectKey ?? 'project'} board. Automated release gates enabled.
                </div>
              </div>
            </div>
            <button
              type="button"
              className="rt-link-btn"
              style={{ fontSize: 13 }}
              aria-expanded={showAutomationPanel}
              onClick={() => setShowAutomationPanel((prev) => !prev)}
            >
              {showAutomationPanel ? 'Hide rules' : 'Manage rules'}
            </button>
          </div>

          {showAutomationPanel && (
            <div style={{ padding: '14px', marginTop: 4, borderRadius: 6, border: '1px solid var(--rt-border)', background: 'var(--rt-surface-sunken)', display: 'grid', gap: 14 }}>
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <strong style={{ fontSize: 13.5, color: 'var(--rt-ink)' }}>MCP &amp; Rovo tool preview</strong>
                      <span className="rt-badge rt-badge-AT_RISK">Local UI preview only</span>
                    </div>
                    <p className="rt-subtitle" style={{ margin: '4px 0 0', fontSize: 12 }}>
                      {MCP_LOCAL_PREVIEW_NOTE}
                    </p>
                  </div>
                  <button
                    className="rt-btn rt-btn-compact"
                    type="button"
                    aria-expanded={showMcpPreview}
                    onClick={() => setShowMcpPreview((prev) => !prev)}
                  >
                    {showMcpPreview ? 'Hide preview' : 'Open preview'}
                  </button>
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
                      {rovoAvailable && onAskRovo && (
                        <button className="rt-btn rt-btn-compact" type="button" onClick={onAskRovo}>
                          Ask Rovo
                        </button>
                      )}
                      <button className="rt-btn rt-btn-compact rt-btn-primary" disabled={running} onClick={() => void executeMcpTool()}>
                        {running ? 'Running' : 'Run local preview'}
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
                <div style={{ paddingTop: 12, borderTop: '1px solid var(--rt-border)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                    <div>
                      <strong style={{ fontSize: 13.5, color: 'var(--rt-ink)' }}>Atlassian Teamwork Graph status</strong>
                      <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', marginTop: 2 }}>
                        Read-only owner workload routing active ({twg.source === 'TEAMWORK_GRAPH' ? 'Teamwork Graph' : 'Jira Project Directory'}).
                      </div>
                    </div>
                    <span className="rt-badge rt-badge-AT_RISK">Object ingestion disabled</span>
                  </div>
                </div>
              )}

              {onSeedDemo && (
                <div style={{ paddingTop: 12, borderTop: '1px solid var(--rt-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                  <div>
                    <strong style={{ fontSize: 13.5, color: 'var(--rt-ink)' }}>Optional demo dataset</strong>
                    <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 2 }}>
                      Load sample releases and services into {projectKey ?? 'this project'} for exploration only.
                    </div>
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
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
