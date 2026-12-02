import React, { useEffect, useMemo, useRef, useState } from 'react';
import { invoke, NavigationTarget, router, view } from '@forge/bridge';
import { computeBlastRadius, simulateMitigation } from '../../../src/domain/blastRadius';
import { computePrecisionRecallTelemetry } from '../../../src/domain/reliabilityEngine';
import { BlastGraphCanvas } from './components/BlastGraphCanvas';
import { GuidedPlaybookBar } from './components/GuidedPlaybookBar';
import { CreateLotFormPayload, LotManagerModal } from './components/LotManagerModal';
import { McpConsolePanel } from './components/McpConsolePanel';
import { SimulationPanel } from './components/SimulationPanel';
import { TraceabilityMatrixPanel } from './components/TraceabilityMatrixPanel';
import { TwgContextPanel } from './components/TwgContextPanel';
import { DashboardState, GraphNodeView, SimulationDelta } from './types';
import {
  formatFdaClass,
  formatLotStatus,
  formatRecommendedAction,
  formatStandard,
} from './utils/editorialFormat';

type TabKey = 'GRAPH' | 'MATRIX' | 'SIMULATOR' | 'TWG' | 'AUDIT';
type StatusFilter = 'ALL' | 'QUARANTINED' | 'AT_RISK' | 'CLEARED';

function isSafeAtlassianPath(url: string | undefined): url is string {
  return Boolean(
    url &&
      (url.startsWith('/wiki/') ||
        url.startsWith('/browse/') ||
        url.startsWith('/jira') ||
        url.startsWith('content:')),
  );
}

export const App: React.FC = () => {
  const [moduleKey, setModuleKey] = useState<string>('recalltwin-command-center');
  const [state, setState] = useState<DashboardState | null>(null);
  const [selectedLotId, setSelectedLotId] = useState<string>('lot-402');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('lot-402');
  const [maxHops, setMaxHops] = useState<number>(4);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('ALL');
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [createModalError, setCreateModalError] = useState<string | null>(null);
  const [showIssueLinkBox, setShowIssueLinkBox] = useState<boolean>(false);
  const [linkLotId, setLinkLotId] = useState<string>('');
  const [actionReason, setActionReason] = useState<string>('');
  const [delayDays, setDelayDays] = useState<number>(7);
  const [scopePct, setScopePct] = useState<number>(100);
  const [simulation, setSimulation] = useState<SimulationDelta | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>('GRAPH');
  const [busy, setBusy] = useState<boolean>(false);
  const [notice, setNotice] = useState<{ text: string; linkUrl?: string; linkLabel?: string } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const refreshSeqRef = useRef<number>(0);

  async function refreshDashboard(lotId?: string, hopsOverride?: number) {
    const seq = ++refreshSeqRef.current;
    setBusy(true);
    setErrorMsg(null);
    try {
      const ctx = (await view.getContext()) as { moduleKey?: string };
      if (seq !== refreshSeqRef.current) return;
      if (ctx?.moduleKey) setModuleKey(ctx.moduleKey);
      const data = (await invoke('getDashboardState', {
        selectedRootId: lotId,
        maxHops: hopsOverride ?? maxHops,
      })) as DashboardState;
      if (seq !== refreshSeqRef.current) return;
      setState(data);

      const lots = data.dataset.lots;
      const rootInLots =
        data.blast?.rootId && lots.some((l) => l.id === data.blast?.rootId)
          ? data.blast.rootId
          : undefined;
      const resolvedLotId =
        lotId && lots.some((l) => l.id === lotId)
          ? lotId
          : (data.linkedLotId && lots.some((l) => l.id === data.linkedLotId)
              ? data.linkedLotId
              : undefined) ??
            rootInLots ??
            (data.suggestedLotId && lots.some((l) => l.id === data.suggestedLotId)
              ? data.suggestedLotId
              : undefined) ??
            lots[0]?.id;

      if (resolvedLotId) {
        setSelectedLotId(resolvedLotId);
      }
      const nextNode = data.blast?.rootId ?? resolvedLotId;
      if (nextNode) {
        setSelectedNodeId(nextNode);
      }

      if (!linkLotId || !lots.some((l) => l.id === linkLotId)) {
        const preferredLotId = data.suggestedLotId ?? lots[0]?.id ?? '';
        setLinkLotId(preferredLotId);
      }
    } catch (err) {
      if (seq === refreshSeqRef.current) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to load RecallTwin data.');
      }
    } finally {
      if (seq === refreshSeqRef.current) {
        setBusy(false);
      }
    }
  }

  useEffect(() => {
    void refreshDashboard();
  }, []);

  async function openSafeUrl(url?: string) {
    if (!isSafeAtlassianPath(url)) {
      return;
    }
    try {
      if (url.startsWith('/browse/')) {
        const key = url.slice('/browse/'.length).trim();
        if (/^[A-Z][A-Z0-9_]{1,15}-\d{1,8}$/.test(key)) {
          await router.open({ target: NavigationTarget.Issue, issueKey: key });
          return;
        }
      }
      if (url.startsWith('content:')) {
        const contentId = url.slice('content:'.length).trim();
        if (/^[A-Za-z0-9_-]{1,32}$/.test(contentId)) {
          await router.open({ target: NavigationTarget.ContentView, contentId });
          return;
        }
      }
      await router.open(url);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to navigate to Atlassian target.');
    }
  }

  async function handleSeedDemo() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('seedDemoWorkspace', {})) as {
        seededLots: number;
        createdIssueKey: string | null;
        twgSyncMessage: string;
      };
      setSimulation(null);
      setNotice({
        text: `Seeded ${res.seededLots} lots${res.createdIssueKey ? ` and linked ${res.createdIssueKey}` : ''}. ${res.twgSyncMessage}`,
        linkUrl: res.createdIssueKey ? `/browse/${res.createdIssueKey}` : undefined,
        linkLabel: res.createdIssueKey ? `Open ${res.createdIssueKey}` : undefined,
      });
      await refreshDashboard('lot-402');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Demo seeding failed.');
      setBusy(false);
    }
  }

  async function handleCreateLot(payload: CreateLotFormPayload) {
    setBusy(true);
    setErrorMsg(null);
    setCreateModalError(null);
    try {
      const res = (await invoke('createLotAction', payload)) as {
        lot: { id: string; lotCode: string };
        linkedIssueKey: string | null;
        twgSyncMessage: string;
        warning?: string;
      };
      setShowCreateModal(false);
      setSimulation(null);
      setNotice({
        text: `Registered lot ${res.lot.lotCode}${res.linkedIssueKey ? ` and linked ${res.linkedIssueKey}` : ''}. ${res.twgSyncMessage}${res.warning ? ` (${res.warning})` : ''}`,
        linkUrl: res.linkedIssueKey ? `/browse/${res.linkedIssueKey}` : undefined,
        linkLabel: res.linkedIssueKey ? `Open ${res.linkedIssueKey}` : undefined,
      });
      await refreshDashboard(res.lot.id);
    } catch (err) {
      setCreateModalError(err instanceof Error ? err.message : 'Failed to register lot.');
      setBusy(false);
    }
  }

  async function handleLinkCurrentIssue() {
    const targetLotId = linkLotId || state?.dataset.lots[0]?.id;
    if (!state?.issueKey || !targetLotId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('linkIssueToLotAction', {
        lotId: targetLotId,
        issueKey: state.issueKey,
      })) as { lotCode: string; issueKey: string };
      setSimulation(null);
      setShowIssueLinkBox(false);
      setNotice({ text: `Linked ${res.issueKey} to lot ${res.lotCode}.` });
      await refreshDashboard(targetLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to link Jira issue.');
      setBusy(false);
    }
  }

  async function handleStatusChange(status: 'QUARANTINED' | 'CLEARED') {
    setBusy(true);
    setErrorMsg(null);
    const reasonText = actionReason.trim() || `Status set to ${status} via RecallTwin UI`;
    try {
      await invoke('updateLotStatusAction', {
        lotId: selectedLotId,
        status,
        reason: reasonText,
      });
      setActionReason('');
      setSimulation(null);
      setNotice({ text: `Lot ${selectedLotId} updated to ${status} (${reasonText}).` });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Status update failed.');
      setBusy(false);
    }
  }

  const localBlast = useMemo(() => {
    if (!state || state.dataset.lots.length === 0) return state?.blast ?? null;
    try {
      return computeBlastRadius({ ...state.dataset, rootId: selectedLotId, maxHops });
    } catch {
      return state.blast;
    }
  }, [state, selectedLotId, maxHops]);

  const scenarioComparisons = useMemo(() => {
    if (!state || !localBlast) return [];
    const modes: Array<'REROUTE_BACKUP' | 'QUARANTINE_NOW' | 'DELAYED_RECALL'> = [
      'REROUTE_BACKUP',
      'QUARANTINE_NOW',
      'DELAYED_RECALL',
    ];
    return modes.map((scenario) =>
      simulateMitigation(localBlast, state.dataset.lots, state.dataset.suppliers, {
        scenario,
        targetLotId: selectedLotId,
        delayDays,
        containmentScopePct: scopePct,
      }),
    );
  }, [state, localBlast, selectedLotId, delayDays, scopePct]);

  const telemetry = useMemo(() => {
    if (!state || !localBlast) return null;
    const activeLot = state.dataset.lots.find((l) => l.id === selectedLotId);
    if (!activeLot) return null;
    const hasDossier =
      state.auditEvents.some((e) => e.lot_id === selectedLotId && e.action_type.includes('DOSSIER')) ||
      localBlast.affectedArtifacts.some(
        (a) => a.kind === 'CONFLUENCE_SOP' && a.externalKey.startsWith('8D-'),
      );
    const hasOwner =
      localBlast.affectedArtifacts.some(
        (a) => a.kind === 'JIRA_ISSUE' && Boolean(a.ownerAccountId || a.ownerName),
      ) ||
      state.auditEvents.some((e) => e.lot_id === selectedLotId && e.action_type === 'SME_ASSIGNED');
    return computePrecisionRecallTelemetry(activeLot, state.dataset, localBlast, {
      hasDossierEvent: hasDossier,
      hasAssignedSme: hasOwner,
      containmentScopePct: scopePct,
    });
  }, [state, localBlast, selectedLotId, scopePct]);

  const siblingExposed = telemetry?.siblingCorrelations ?? [];
  const unquarantinedSiblingIds = siblingExposed
    .filter((s) => s.status !== 'QUARANTINED')
    .map((s) => s.lotId);

  async function handleCascadeHold() {
    if (unquarantinedSiblingIds.length === 0) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('cascadeHoldLotsAction', {
        lotIds: unquarantinedSiblingIds,
        reason: `Cascade containment hold correlated with ${currentLot?.lotCode ?? selectedLotId}`,
      })) as { quarantinedCount: number; lotCodes: string[] };
      setSimulation(null);
      setNotice({
        text: `Cascade hold applied to ${res.quarantinedCount} correlated sibling lot(s): ${res.lotCodes.join(', ')}.`,
      });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Cascade containment hold failed.');
      setBusy(false);
    }
  }

  async function handleLinkIssueFromScanner(lotId: string, targetIssueKey: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('linkIssueToLotAction', { lotId, issueKey: targetIssueKey })) as {
        lotCode: string;
        issueKey: string;
      };
      setNotice({
        text: `Linked Jira issue ${res.issueKey} to lot ${res.lotCode}.`,
        linkUrl: `/browse/${res.issueKey}`,
        linkLabel: `Open ${res.issueKey}`,
      });
      await refreshDashboard(lotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to link issue.');
      setBusy(false);
    }
  }

  async function handleSpawnEightDPlan() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('spawnEightDPlanAction', {
        lotId: selectedLotId,
        projectKey: state?.projectKey,
        assigneeAccountId: topSme?.accountId,
      })) as { lotCode: string; createdKeys: string[] };
      setNotice({
        text: `Spawned ${res.createdKeys.length} Jira 8D containment tasks (${res.createdKeys.join(', ')}) for ${res.lotCode}.`,
        linkUrl: res.createdKeys[0] ? `/browse/${res.createdKeys[0]}` : undefined,
        linkLabel: res.createdKeys[0] ? `Open ${res.createdKeys[0]}` : undefined,
      });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to spawn 8D action plan.');
      setBusy(false);
    }
  }

  function handleExportReport(format: 'md' | 'json') {
    if (!localBlast || !currentLot) return;
    const isJson = format === 'json';
    const content = isJson
      ? JSON.stringify({ lot: currentLot, blast: localBlast, telemetry, scenarios: scenarioComparisons }, null, 2)
      : [
          `# RecallTwin 8D CAPA Audit Report: ${currentLot.lotCode}`,
          `Generated: ${new Date().toISOString()}`,
          '',
          `- **Part:** ${currentLot.partNumber} (${currentLot.partName})`,
          `- **Status:** ${currentLot.status} | **AIAG-VDA AP:** ${localBlast.actionPriority} | **FDA Class:** ${localBlast.fdaRecallClass}`,
          `- **Risk Score:** ${localBlast.containmentRiskScore}/100 | **Ripple Index:** ${localBlast.rippleIndex}`,
          `- **Units at Risk:** ${localBlast.unitsAtRisk} | **Est. Exposure:** $${localBlast.estimatedRecallCostUsd.toLocaleString()}`,
          ...(telemetry
            ? [
                `- **FMEA S/O/D RPN:** ${telemetry.fmea.rpn} (S${telemetry.fmea.severityScore} x O${telemetry.fmea.occurrenceScore} x D${telemetry.fmea.detectionScore}) | **SPOF Risk:** ${telemetry.fmea.spofRiskPct}% | **Line Buffer:** ${telemetry.fmea.bufferHours} hrs | **8D Readiness:** ${telemetry.readinessPct}%`,
              ]
            : []),
          '',
          '## Affected Regulated Assemblies',
          ...localBlast.affectedAssemblies.map(
            (a) => `- ${a.name} (${a.regulatedStandard}) - $${a.slaPenaltyPerDayUsd.toLocaleString()}/day SLA`,
          ),
          '',
          '## Mitigation Scenarios',
          ...scenarioComparisons.map(
            (s) => `- **${s.scenario}**: $${s.simulatedExposureUsd.toLocaleString()} (${s.recommendedDisposition}) - ${s.summary}`,
          ),
        ].join('\n');

    const safeFileSlug = currentLot.lotCode.toLowerCase().replace(/[^a-z0-9_-]+/g, '-');
    const blob = new Blob([content], { type: isJson ? 'application/json' : 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `recalltwin-${safeFileSlug}.${format}`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function handleSimulate(scenario: 'QUARANTINE_NOW' | 'REROUTE_BACKUP' | 'DELAYED_RECALL') {
    if (!state || !localBlast) return;
    setErrorMsg(null);
    try {
      setSimulation(
        simulateMitigation(localBlast, state.dataset.lots, state.dataset.suppliers, {
          scenario,
          targetLotId: selectedLotId,
          delayDays,
          containmentScopePct: scopePct,
        }),
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Simulation failed.');
    }
  }

  function renderGapFixButton(gate: string) {
    if (gate === 'D1') {
      const targetIssueKey = linkedJiraIssues[0]?.externalKey ?? state?.issueKey;
      if (topSme && targetIssueKey) {
        return (
          <button
            className="rt-link-btn"
            type="button"
            disabled={busy}
            onClick={() => void handleAssignSme(topSme.accountId, topSme.displayName, topSme.rationale, targetIssueKey)}
          >
            Assign {topSme.displayName} to {targetIssueKey}
          </button>
        );
      }
      return (
        <button className="rt-link-btn" type="button" onClick={() => setActiveTab('TWG')}>
          Open SME Routing
        </button>
      );
    }
    if (gate === 'D2') {
      return state?.projectKey ? (
        <button className="rt-link-btn" type="button" disabled={busy} onClick={() => void handleSpawnEightDPlan()}>
          Spawn 8D Tasks ({state.projectKey})
        </button>
      ) : (
        <button className="rt-link-btn" type="button" onClick={() => setActiveTab('MATRIX')}>
          Link Jira Issue
        </button>
      );
    }
    if (gate === 'D3') {
      return (
        <button className="rt-link-btn" type="button" disabled={busy} onClick={() => void handleStatusChange('QUARANTINED')}>
          Apply Quarantine Hold
        </button>
      );
    }
    if (gate === 'D4-D8') {
      return (
        <button className="rt-link-btn" type="button" disabled={busy} onClick={() => void handlePublishDossier()}>
          Publish 8D Dossier
        </button>
      );
    }
    return (
      <button
        className="rt-link-btn"
        type="button"
        onClick={() => {
          handleSimulate('REROUTE_BACKUP');
          setActiveTab('SIMULATOR');
        }}
      >
        Model Backup Reroute
      </button>
    );
  }

  async function handlePublishDossier() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('publishDossierAction', { lotId: selectedLotId })) as {
        published: boolean;
        errorReason?: string;
        page?: { id?: string; title: string; url: string };
      };
      setNotice(
        res.published && res.page
          ? {
              text: `Published Confluence 8D CAPA Dossier: ${res.page.title}`,
              linkUrl: res.page.id ? `content:${res.page.id}` : res.page.url,
              linkLabel: 'Open Confluence Dossier',
            }
          : {
              text: `Confluence publish unavailable${res.errorReason ? ` (${res.errorReason})` : ''}; 8D markdown generated for Rovo/local export.`,
            },
      );
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to publish dossier.');
      setBusy(false);
    }
  }

  async function handleSyncConnector() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('syncTwgConnector', {})) as { message: string };
      setNotice({ text: res.message });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Sync failed.');
      setBusy(false);
    }
  }

  async function handleAssignSme(
    accountId: string,
    displayName: string,
    rationale: string,
    targetIssueKey: string,
  ) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('assignSmeToIssueAction', {
        lotId: selectedLotId,
        issueKey: targetIssueKey,
        assigneeAccountId: accountId,
        assigneeName: displayName,
        rationale,
      })) as { issueKey: string; assigneeName: string };
      setNotice({
        text: `Assigned ${res.assigneeName} as Containment Lead on ${res.issueKey}.`,
        linkUrl: `/browse/${res.issueKey}`,
        linkLabel: `Open ${res.issueKey}`,
      });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to assign SME.');
      setBusy(false);
    }
  }

  function renderNodeInspector(node: GraphNodeView) {
    if (!state) return null;
    const isLotNode = state.dataset.lots.some((l) => l.id === node.id);
    const sup = state.dataset.suppliers.find((s) => s.id === node.id);
    const lot = state.dataset.lots.find((l) => l.id === node.id);
    const asm = state.dataset.assemblies.find((a) => a.id === node.id);
    const art = state.dataset.artifacts.find((a) => a.id === node.id);

    const nodeTelemetry = sup
      ? `${sup.region} · Risk ${sup.riskRating}/100`
      : lot
        ? `${lot.partNumber} · ${lot.unitCount.toLocaleString()} units @ $${lot.unitCostUsd}/unit`
        : asm
          ? `${formatStandard(asm.regulatedStandard)} · $${asm.slaPenaltyPerDayUsd.toLocaleString()}/day SLA`
          : art
            ? `${art.externalKey} · ${art.status ?? 'Linked'}`
            : `Hop ${node.hop}`;

    return (
      <div className="rt-inspector">
        <div className="rt-inspector-grid">
          <div>
            <div className="rt-prop-label">{node.category.replace(/_/g, ' ')} · Hop {node.hop}</div>
            <div className="rt-prop-val">{node.label}</div>
          </div>
          <div>
            <div className="rt-prop-label">State</div>
            <div style={{ marginTop: 2 }}>
              <span className={`rt-badge rt-badge-${node.status === 'QUARANTINED' || node.status === 'CLEARED' ? node.status : 'AT_RISK'}`}>
                {node.status === 'QUARANTINED' || node.status === 'CLEARED' || node.status === 'AT_RISK'
                  ? formatLotStatus(node.status)
                  : formatStandard(node.status)}
              </span>
            </div>
          </div>
          <div>
            <div className="rt-prop-label">Telemetry</div>
            <div className="rt-prop-val">{nodeTelemetry}</div>
          </div>
        </div>
        <div className="rt-actions">
          {isLotNode && node.id !== selectedLotId && (
            <button
              className="rt-btn"
              onClick={() => {
                setSelectedLotId(node.id);
                setSimulation(null);
              }}
            >
              Focus Blast Radius
            </button>
          )}
          {(sup || asm || isLotNode) && (
            <button
              className="rt-btn"
              onClick={() => {
                handleSimulate('REROUTE_BACKUP');
                setActiveTab('SIMULATOR');
              }}
            >
              Open in Simulator
            </button>
          )}
          {isLotNode && (
            <button className="rt-btn" onClick={() => setActiveTab('AUDIT')}>
              Run MCP Trace
            </button>
          )}
          {art?.kind === 'JIRA_ISSUE' && (
            <button className="rt-btn" onClick={() => setActiveTab('TWG')}>
              Route Lead
            </button>
          )}
          {art && isSafeAtlassianPath(art.url) && (
            <button className="rt-btn rt-btn-primary" onClick={() => void openSafeUrl(art.url)}>
              Open {art.externalKey}
            </button>
          )}
        </div>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="rt-shell">
        {errorMsg ? (
          <div className="rt-card">
            <div className="rt-banner rt-banner-error">{errorMsg}</div>
            <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void refreshDashboard()}>
              Retry Loading RecallTwin
            </button>
          </div>
        ) : (
          <div className="rt-skeleton-box" aria-label="Loading RecallTwin workspace">
            <div className="rt-skeleton-line" style={{ width: '38%', height: 22 }} />
            <div className="rt-skeleton-line" style={{ width: '62%' }} />
            <div className="rt-skeleton-line" style={{ width: '100%', height: 84 }} />
          </div>
        )}
      </div>
    );
  }

  const lots = state.dataset.lots;
  const filteredLots = statusFilter === 'ALL' ? lots : lots.filter((l) => l.status === statusFilter);
  const blast = localBlast;
  const currentLot = lots.find((l) => l.id === selectedLotId) ?? lots[0];
  const activeNode = blast?.graphNodes.find((n) => n.id === selectedNodeId);
  const hasDossierEvent = state.auditEvents.some(
    (e) => e.lot_id === selectedLotId && e.action_type.includes('DOSSIER'),
  );
  const topSme = state.twg.rankedSmes[0];
  const linkedJiraIssues = state.dataset.artifacts
    .filter((a) => a.kind === 'JIRA_ISSUE')
    .map((a) => ({ externalKey: a.externalKey, title: a.title }));

  if (moduleKey === 'recalltwin-issue-panel') {
    const blocked = blast?.affectedLots.some((l) => l.status === 'QUARANTINED') ?? false;
    return (
      <div className="rt-shell" style={{ padding: 10 }}>
        {errorMsg && <div className="rt-banner rt-banner-error">{errorMsg}</div>}
        {notice && (
          <div className="rt-banner" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span>{notice.text}</span>
            {notice.linkUrl && (
              <button className="rt-link-btn" onClick={() => void openSafeUrl(notice.linkUrl)}>
                {notice.linkLabel ?? 'Open'}
              </button>
            )}
          </div>
        )}
        {lots.length === 0 ? (
          <div className="rt-empty">
            <p>No component lot lineage seeded yet for this workspace.</p>
            <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handleSeedDemo()}>
              Load Reference Case Study
            </button>
          </div>
        ) : !state.issueLinked && state.issueKey ? (
          <div className="rt-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
              <strong>Link {state.issueKey} to Component Lot</strong>
              <span className="rt-badge rt-badge-AT_RISK">UNLINKED ISSUE</span>
            </div>
            {state.suggestedLotCode ? (
              <div className="rt-banner rt-banner-info" style={{ marginBottom: 10 }}>
                Auto-detected {state.suggestedLotCode} reference in {state.issueKey} summary.
              </div>
            ) : null}
            <p style={{ fontSize: 12, color: '#5e6c84', margin: '0 0 10px' }}>
              Associate {state.issueKey} with a component lot to enforce automated release clearance checks.
            </p>
            <div className="rt-actions">
              <select className="rt-select" aria-label="Select component lot to link" value={linkLotId || lots[0].id} onChange={(e) => setLinkLotId(e.target.value)}>
                {lots.map((l) => (
                  <option key={l.id} value={l.id}>
                    {l.lotCode} - {l.partName} ({formatLotStatus(l.status)})
                  </option>
                ))}
              </select>
              <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handleLinkCurrentIssue()}>
                Link Lot to {state.issueKey}
              </button>
            </div>
          </div>
        ) : blast ? (
          <div className="rt-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
              <div>
                <div className="rt-kpi-label">Release Clearance Gate</div>
                <div style={{ fontSize: 15, fontWeight: 700, marginTop: 2 }}>
                  <span className="rt-mono-chip">{currentLot?.lotCode}</span> · {currentLot?.partName}
                </div>
              </div>
              <span className={`rt-badge ${blocked ? 'rt-badge-QUARANTINED' : 'rt-badge-CLEARED'}`}>
                {blocked ? 'BLOCKED · QUARANTINED LOT' : 'CLEARED'}
              </span>
            </div>
            <div className="rt-inspector-grid" style={{ margin: '10px 0 12px' }}>
              <div>
                <div className="rt-prop-label">Risk Score</div>
                <div className="rt-prop-val">{blast.containmentRiskScore}/100 ({blast.actionPriority})</div>
              </div>
              <div>
                <div className="rt-prop-label">Units at Risk</div>
                <div className="rt-prop-val">{blast.unitsAtRisk.toLocaleString()}</div>
              </div>
              <div>
                <div className="rt-prop-label">Est. Exposure</div>
                <div className="rt-prop-val">${blast.estimatedRecallCostUsd.toLocaleString()}</div>
              </div>
            </div>
            {telemetry && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 10 }}>
                <span className="rt-mono-chip">
                  FMEA RPN: {telemetry.fmea.rpn} (S{telemetry.fmea.severityScore}·O{telemetry.fmea.occurrenceScore}·D{telemetry.fmea.detectionScore})
                </span>
                <span className="rt-mono-chip">Buffer: {telemetry.fmea.bufferHours}h</span>
                <span className="rt-mono-chip">SPOF: {telemetry.fmea.spofRiskPct}%</span>
              </div>
            )}
            {blast.affectedAssemblies.length > 0 && (
              <p style={{ fontSize: 12, color: '#6e6e73', margin: '0 0 10px' }}>
                <strong>Affected Assemblies:</strong>{' '}
                {blast.affectedAssemblies.map((a) => `${a.name} (${formatStandard(a.regulatedStandard)})`).join(', ')}
              </p>
            )}
            <div className="rt-actions">
              <button className="rt-btn rt-btn-danger" disabled={busy} onClick={() => void handleStatusChange('QUARANTINED')}>
                Quarantine Lot
              </button>
              <button className="rt-btn rt-btn-success" disabled={busy} onClick={() => void handleStatusChange('CLEARED')}>
                Clear Lot
              </button>
              <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handlePublishDossier()}>
                Publish 8D Dossier
              </button>
              {topSme && state.issueKey && (
                <button
                  className="rt-btn"
                  disabled={busy}
                  onClick={() =>
                    void handleAssignSme(topSme.accountId, topSme.displayName, topSme.rationale, state.issueKey!)
                  }
                >
                  Assign Lead ({topSme.displayName})
                </button>
              )}
              {state.issueKey && (
                <button className="rt-btn" type="button" onClick={() => setShowIssueLinkBox(!showIssueLinkBox)}>
                  {showIssueLinkBox ? 'Hide Lot Linker' : 'Link Another Lot'}
                </button>
              )}
            </div>
            {showIssueLinkBox && state.issueKey && (
              <div className="rt-actions" style={{ marginTop: 10 }}>
                <select className="rt-select" aria-label="Select another component lot to link" value={linkLotId || lots[0].id} onChange={(e) => setLinkLotId(e.target.value)}>
                  {lots.map((l) => (
                    <option key={l.id} value={l.id}>{l.lotCode} ({formatLotStatus(l.status)})</option>
                  ))}
                </select>
                <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handleLinkCurrentIssue()}>
                  Link to {state.issueKey}
                </button>
              </div>
            )}
          </div>
        ) : null}
      </div>
    );
  }

  return (
    <div className="rt-shell">
      <div className="rt-header">
        <div>
          <span className="rt-eyebrow">
            RecallTwin · Quality Intelligence{state.projectKey ? ` · ${state.projectKey}` : ''}
          </span>
          <h1 className="rt-title">Every lot. Traceable in seconds.</h1>
          <p className="rt-subtitle">
            Instant supplier blast radius, containment economics, and automated Jira release clearance.
          </p>
        </div>
        <div className="rt-actions">
          {telemetry && (
            <span className="rt-header-ring" title="FDA 8D Audit Readiness">
              <svg width="22" height="22" viewBox="0 0 22 22" aria-hidden="true">
                <circle cx="11" cy="11" r="8" fill="none" stroke="rgba(255,255,255,0.18)" strokeWidth="2.6" />
                <circle
                  cx="11"
                  cy="11"
                  r="8"
                  fill="none"
                  stroke={telemetry.readinessPct >= 80 ? '#30d158' : '#0a84ff'}
                  strokeWidth="2.6"
                  strokeLinecap="round"
                  strokeDasharray="50.265"
                  strokeDashoffset={50.265 * (1 - telemetry.readinessPct / 100)}
                  transform="rotate(-90 11 11)"
                />
              </svg>
              <span>8D Ready · {telemetry.readinessPct}%</span>
            </span>
          )}
          {lots.length > 0 && (
            <>
              <select
                className="rt-select"
                aria-label="Filter lots by status"
                value={statusFilter}
                onChange={(e) => {
                  const nextFilter = e.target.value as StatusFilter;
                  setStatusFilter(nextFilter);
                  const matching = nextFilter === 'ALL' ? lots : lots.filter((l) => l.status === nextFilter);
                  if (matching.length > 0 && !matching.some((l) => l.id === selectedLotId)) {
                    setSelectedLotId(matching[0].id);
                    setSelectedNodeId(matching[0].id);
                    setSimulation(null);
                  }
                }}
              >
                <option value="ALL">All Lots ({lots.length})</option>
                <option value="QUARANTINED">Quarantined</option>
                <option value="AT_RISK">At Risk</option>
                <option value="CLEARED">Cleared</option>
              </select>
              <select
                className="rt-select"
                aria-label="Select active component lot"
                value={selectedLotId}
                onChange={(e) => {
                  setSelectedLotId(e.target.value);
                  setSelectedNodeId(e.target.value);
                  setSimulation(null);
                }}
              >
                {(filteredLots.length > 0 ? filteredLots : lots).map((l) => (
                  <option key={l.id} value={l.id}>
                    {l.lotCode} · {l.partName} ({formatLotStatus(l.status)})
                  </option>
                ))}
              </select>
            </>
          )}
          <button
            className="rt-btn"
            disabled={busy}
            onClick={() => {
              setCreateModalError(null);
              setShowCreateModal(true);
            }}
          >
            + Register Lot
          </button>
          <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handleSeedDemo()}>
            {lots.length > 0 ? 'Reset Case Study' : 'Load Case Study'}
          </button>
        </div>
      </div>

      {errorMsg && <div className="rt-banner rt-banner-error">{errorMsg}</div>}
      {notice && (
        <div className="rt-banner" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span>{notice.text}</span>
          {notice.linkUrl && (
            <button className="rt-link-btn" onClick={() => void openSafeUrl(notice.linkUrl)}>
              {notice.linkLabel ?? 'Open in Atlassian'}
            </button>
          )}
        </div>
      )}

      {showCreateModal && state && (
        <LotManagerModal
          suppliers={state.dataset.suppliers}
          assemblies={state.dataset.assemblies}
          busy={busy}
          submitError={createModalError}
          onClose={() => {
            setCreateModalError(null);
            setShowCreateModal(false);
          }}
          onSubmit={handleCreateLot}
        />
      )}

      {lots.length === 0 || !blast ? (
        <div className="rt-card" style={{ padding: 30 }}>
          <span className="rt-eyebrow" style={{ color: '#0071e3' }}>Workspace Ready</span>
          <h2 style={{ margin: '2px 0 8px', fontSize: 24, letterSpacing: '-0.03em' }}>
            Precision recall intelligence.
          </h2>
          <p style={{ fontSize: 14, color: '#6e6e73', margin: '0 0 20px', maxWidth: 660 }}>
            One continuous thread from silicon wafer to Jira release gate, backup supply curve, and signed Confluence 8D record.
          </p>
          <div className="rt-onboarding-grid">
            <div className="rt-bento-feature">
              <div>
                <h3 style={{ margin: '0 0 6px', fontSize: 16, letterSpacing: '-0.02em' }}>
                  MedTech &amp; EV Case Study
                </h3>
                <p style={{ fontSize: 13.5, color: '#6e6e73', margin: 0 }}>
                  Explore four live component lots across FDA 21 CFR 820 and ISO 26262 assemblies with backup supplier capacity modeling and a linked Jira CAPA gate.
                </p>
              </div>
              <div>
                <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handleSeedDemo()}>
                  Load Reference Case Study
                </button>
              </div>
            </div>
            <div className="rt-bento-feature">
              <div>
                <h3 style={{ margin: '0 0 6px', fontSize: 16, letterSpacing: '-0.02em' }}>
                  Register Production Lot
                </h3>
                <p style={{ fontSize: 13.5, color: '#6e6e73', margin: 0 }}>
                  Capture your supplier batch, part specification, assembly SLA, and inspection telemetry with optional automatic Jira CAPA creation.
                </p>
              </div>
              <div>
                <button className="rt-btn" disabled={busy} onClick={() => setShowCreateModal(true)}>
                  + Register Production Lot
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : (
        <>
          <GuidedPlaybookBar
            lotCode={currentLot?.lotCode ?? selectedLotId}
            unitsAtRisk={blast.unitsAtRisk}
            assemblyCount={blast.affectedAssemblies.length}
            bestScenario={scenarioComparisons.find((s) => s.scenario === 'REROUTE_BACKUP')}
            topSmeName={topSme?.displayName}
            onJumpTab={(tab) => setActiveTab(tab)}
            onFocusReroute={() => {
              handleSimulate('REROUTE_BACKUP');
              setActiveTab('SIMULATOR');
            }}
          />

          <div className="rt-grid-kpis">
            <div className="rt-card">
              <div className="rt-kpi-label">Lot Disposition</div>
              <div className="rt-kpi-value" style={{ fontSize: 19 }}>
                <span className={`rt-badge rt-badge-${currentLot?.status ?? 'AT_RISK'}`}>
                  {formatLotStatus(currentLot?.status ?? 'AT_RISK')}
                </span>
              </div>
              <div className="rt-kpi-sub">
                <span className="rt-mono-chip">{currentLot?.lotCode}</span> · {currentLot?.partNumber}
              </div>
            </div>
            <div className="rt-card">
              <div className="rt-kpi-label">Regulatory Priority</div>
              <div className="rt-kpi-value" style={{ fontSize: 17 }}>
                <span className={`rt-badge ${blast.actionPriority === 'HIGH' ? 'rt-badge-QUARANTINED' : 'rt-badge-AT_RISK'}`}>
                  AP {blast.actionPriority}
                </span>{' '}
                <span className="rt-badge rt-badge-AT_RISK">{formatFdaClass(blast.fdaRecallClass)}</span>
              </div>
              <div className="rt-kpi-sub">
                {blast.fdaRecallClass === 'CLASS_I'
                  ? 'Critical Field Hazard'
                  : blast.fdaRecallClass === 'CLASS_II'
                    ? 'Containment Hold'
                    : 'Monitor'}
                {' · '}Ripple {blast.rippleIndex}
              </div>
            </div>
            <div className="rt-card">
              <div className="rt-kpi-label">Containment Index</div>
              <div className="rt-kpi-value">{blast.containmentRiskScore} / 100</div>
              <div className="rt-meter-track">
                <div
                  className="rt-meter-fill"
                  style={{
                    width: `${Math.max(4, blast.containmentRiskScore)}%`,
                    background:
                      blast.containmentRiskScore >= 75
                        ? '#ff3b30'
                        : blast.containmentRiskScore >= 45
                          ? '#ff9500'
                          : '#248a3d',
                  }}
                />
              </div>
            </div>
            <div className="rt-card">
              <div className="rt-kpi-label">Units Exposed</div>
              <div className="rt-kpi-value">{blast.unitsAtRisk.toLocaleString()}</div>
              <div className="rt-kpi-sub">
                Across {blast.affectedAssemblies.length} regulated {blast.affectedAssemblies.length === 1 ? 'assembly' : 'assemblies'}
              </div>
            </div>
            <div className="rt-card">
              <div className="rt-kpi-label">Projected Liability</div>
              <div className="rt-kpi-value">${blast.estimatedRecallCostUsd.toLocaleString()}</div>
              <div className="rt-kpi-sub">
                ${blast.dailySlaExposureUsd.toLocaleString()}/day SLA impact
              </div>
            </div>
          </div>

          <div className="rt-tabs" role="tablist" aria-label="RecallTwin views">
            {(['GRAPH', 'MATRIX', 'SIMULATOR', 'TWG', 'AUDIT'] as TabKey[]).map((tab) => (
              <button
                key={tab}
                role="tab"
                aria-selected={activeTab === tab}
                className={`rt-tab ${activeTab === tab ? 'rt-tab-active' : ''}`}
                onClick={() => setActiveTab(tab)}
              >
                {tab === 'GRAPH' && 'Blast-Radius Map'}
                {tab === 'MATRIX' && 'Traceability Matrix'}
                {tab === 'SIMULATOR' && 'Containment Simulator'}
                {tab === 'TWG' && 'Teamwork Graph'}
                {tab === 'AUDIT' && 'MCP & Audit Log'}
              </button>
            ))}
          </div>

          {activeTab === 'GRAPH' && (
            <div style={{ display: 'grid', gap: 14 }}>
              <div className="rt-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, flexWrap: 'wrap', gap: 10 }}>
                  <div>
                    <div style={{ fontSize: 16, fontWeight: 700, letterSpacing: '-0.02em' }}>
                      Multi-Hop Blast Lineage
                    </div>
                    <div style={{ fontSize: 12.5, color: '#6e6e73', marginTop: 2 }}>
                      Recommended Protocol: <strong style={{ color: '#1d1d1f' }}>{formatRecommendedAction(blast.recommendedAction)}</strong>
                    </div>
                  </div>
                  <div className="rt-actions">
                    <select
                      className="rt-select"
                      aria-label="Blast traversal depth"
                      value={maxHops}
                      onChange={(e) => setMaxHops(Number(e.target.value))}
                    >
                      {[1, 2, 3, 4, 5, 6].map((h) => (
                        <option key={h} value={h}>Depth: {h} {h === 1 ? 'Hop' : 'Hops'}</option>
                      ))}
                    </select>
                    <button className="rt-btn" type="button" onClick={() => handleExportReport('md')}>
                      Export 8D (.md)
                    </button>
                    <button className="rt-btn" type="button" onClick={() => handleExportReport('json')}>
                      Export JSON
                    </button>
                    <button className="rt-btn" type="button" onClick={() => window.print()}>
                      Print 8D Brief
                    </button>
                  </div>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, fontSize: 11.5, color: '#6e6e73', marginBottom: 10, alignItems: 'center' }}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
                    <span><span className="rt-badge rt-badge-QUARANTINED">Quarantined</span> Hold Active</span>
                    <span><span className="rt-badge rt-badge-AT_RISK">At Risk</span> Upstream / Goal Impact</span>
                    <span><span className="rt-badge rt-badge-CLEARED">Cleared</span> Verified Safe</span>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    <span className="rt-mono-chip">Lots: {blast.affectedLots.length}</span>
                    <span className="rt-mono-chip">Assemblies: {blast.affectedAssemblies.length}</span>
                    <span className="rt-mono-chip">Jira/SOP/Goals: {blast.affectedArtifacts.length}</span>
                  </div>
                </div>
                <BlastGraphCanvas
                  nodes={blast.graphNodes}
                  edges={blast.graphEdges}
                  selectedNodeId={selectedNodeId}
                  onSelectNode={(id) => setSelectedNodeId(id)}
                />
                {activeNode && renderNodeInspector(activeNode)}

                <div className="rt-action-dock">
                  <input
                    className="rt-input"
                    style={{ maxWidth: 320, borderRadius: 999 }}
                    placeholder="Containment / QA disposition reason (optional)"
                    aria-label="Containment or QA disposition reason"
                    maxLength={200}
                    value={actionReason}
                    onChange={(e) => setActionReason(e.target.value)}
                  />
                  <div className="rt-actions">
                    <button className="rt-btn rt-btn-danger" disabled={busy} onClick={() => void handleStatusChange('QUARANTINED')}>
                      Quarantine Lot
                    </button>
                    <button className="rt-btn rt-btn-success" disabled={busy} onClick={() => void handleStatusChange('CLEARED')}>
                      Clear Lot
                    </button>
                    <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handlePublishDossier()}>
                      Publish 8D Dossier to Confluence
                    </button>
                  </div>
                </div>
              </div>

              <div className="rt-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
                  <div>
                    <h3 style={{ margin: 0, fontSize: 15 }}>8D CAPA Containment Progress (FDA 21 CFR 820.100)</h3>
                    {telemetry && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 6, fontSize: 11.5 }}>
                        <span className="rt-mono-chip">
                          FMEA RPN: {telemetry.fmea.rpn} (S{telemetry.fmea.severityScore}·O{telemetry.fmea.occurrenceScore}·D{telemetry.fmea.detectionScore})
                        </span>
                        <span className="rt-mono-chip">SPOF Risk: {telemetry.fmea.spofRiskPct}%</span>
                        <span className="rt-mono-chip">Line Buffer: {telemetry.fmea.bufferHours}h</span>
                        <span className={`rt-badge ${telemetry.readinessPct >= 80 ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
                          Audit Readiness: {telemetry.readinessPct}%
                        </span>
                      </div>
                    )}
                  </div>
                  {state.projectKey && (
                    <button className="rt-btn rt-btn-primary" type="button" disabled={busy} onClick={() => void handleSpawnEightDPlan()}>
                      Spawn 8D Jira Tasks ({state.projectKey})
                    </button>
                  )}
                </div>
                {siblingExposed.length > 0 && (
                  <div className="rt-banner" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 10 }}>
                    <span>
                      <strong>Cross-Lot Ripple Watch:</strong>{' '}
                      {siblingExposed
                        .map((s) => `${s.lotCode} (${s.contaminationProbabilityPct}% match · ${s.sharedSignals.join(' + ')})`)
                        .join(' | ')}
                    </span>
                    <div className="rt-actions">
                      <button
                        className="rt-link-btn"
                        type="button"
                        onClick={() => {
                          setSelectedLotId(siblingExposed[0].lotId);
                          setSelectedNodeId(siblingExposed[0].lotId);
                          setSimulation(null);
                        }}
                      >
                        Inspect {siblingExposed[0].lotCode}
                      </button>
                      {unquarantinedSiblingIds.length > 0 && (
                        <button
                          className="rt-btn rt-btn-danger"
                          type="button"
                          disabled={busy}
                          onClick={() => void handleCascadeHold()}
                        >
                          Cascade Hold ({unquarantinedSiblingIds.length})
                        </button>
                      )}
                    </div>
                  </div>
                )}
                <div className="rt-capa-steps">
                  {(telemetry?.readinessItems ?? []).map((item) => (
                    <div key={item.gate} className="rt-capa-step">
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                        <strong>{item.gate}: {item.label}</strong>
                        <span className={`rt-badge ${item.passed ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
                          {item.passed ? 'VERIFIED' : 'GAP'}
                        </span>
                      </div>
                      {!item.passed && (
                        <div style={{ marginTop: 6, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span style={{ fontSize: 11.5, color: '#6e6e73' }}>{item.remediation}</span>
                          {renderGapFixButton(item.gate)}
                        </div>
                      )}
                    </div>
                  ))}
                  {!telemetry && (
                    <>
                      <div className="rt-capa-step">
                        <strong>D1 Team Routing:</strong>{' '}
                        {state.twg.rankedSmes[0] ? `Ready (${state.twg.rankedSmes[0].displayName})` : 'Pending SME'}
                      </div>
                      <div className="rt-capa-step">
                        <strong>D2 Blast Traced:</strong> {blast.affectedAssemblies.length} assemblies, {blast.unitsAtRisk} units
                      </div>
                      <div className="rt-capa-step">
                        <strong>D3 Quarantine Gate:</strong>{' '}
                        {currentLot?.status === 'QUARANTINED' ? 'HOLD ACTIVE (BLOCKED)' : currentLot?.status}
                      </div>
                      <div className="rt-capa-step">
                        <strong>D4-D8 Confluence Dossier:</strong> {hasDossierEvent ? 'Published' : 'Ready to Publish'}
                      </div>
                    </>
                  )}
                </div>
              </div>

              <div className="rt-card">
                <h3 style={{ marginTop: 0 }}>Affected Atlassian Artifacts &amp; Regulated Assemblies</h3>
                <table className="rt-table">
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Identifier</th>
                      <th>Title / Standard</th>
                      <th>Status / Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {blast.affectedAssemblies.map((a) => (
                      <tr key={a.id}>
                        <td>Assembly</td>
                        <td>{a.productLine}</td>
                        <td>{a.name} ({formatStandard(a.regulatedStandard)})</td>
                        <td>${a.slaPenaltyPerDayUsd.toLocaleString()}/day SLA</td>
                      </tr>
                    ))}
                    {blast.affectedArtifacts.map((art) => (
                      <tr key={art.id}>
                        <td>{art.kind}</td>
                        <td><span className="rt-mono-chip">{art.externalKey}</span></td>
                        <td>{art.title}</td>
                        <td>
                          {isSafeAtlassianPath(art.url) ? (
                            <button className="rt-link-btn" onClick={() => void openSafeUrl(art.url)}>
                              Open ({art.status ?? 'LINKED'})
                            </button>
                          ) : (
                            art.status ?? 'LINKED'
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === 'MATRIX' && (
            <TraceabilityMatrixPanel
              dataset={state.dataset}
              selectedLotId={selectedLotId}
              selectedLotCode={currentLot?.lotCode ?? selectedLotId}
              projectKey={state.projectKey}
              busy={busy}
              onFocusLot={(lotId) => {
                setSelectedLotId(lotId);
                setSelectedNodeId(lotId);
                setSimulation(null);
                setActiveTab('GRAPH');
              }}
              onLinkIssue={handleLinkIssueFromScanner}
            />
          )}

          {activeTab === 'SIMULATOR' && (
            <SimulationPanel
              targetLotId={selectedLotId}
              delayDays={delayDays}
              onDelayDaysChange={(days) => {
                setDelayDays(days);
                if (simulation) {
                  setSimulation(
                    simulateMitigation(localBlast, state.dataset.lots, state.dataset.suppliers, {
                      scenario: simulation.scenario,
                      targetLotId: selectedLotId,
                      delayDays: days,
                      containmentScopePct: scopePct,
                    }),
                  );
                }
              }}
              scopePct={scopePct}
              onScopePctChange={(pct) => {
                setScopePct(pct);
                if (simulation) {
                  setSimulation(
                    simulateMitigation(localBlast, state.dataset.lots, state.dataset.suppliers, {
                      scenario: simulation.scenario,
                      targetLotId: selectedLotId,
                      delayDays,
                      containmentScopePct: pct,
                    }),
                  );
                }
              }}
              simulation={simulation}
              comparisons={scenarioComparisons}
              telemetry={telemetry}
              busy={busy}
              onSimulate={handleSimulate}
            />
          )}

          {activeTab === 'TWG' && (
            <TwgContextPanel
              twg={state.twg}
              linkedIssues={linkedJiraIssues}
              busy={busy}
              onSyncConnector={handleSyncConnector}
              onAssignSme={(accountId, displayName, rationale, targetKey) =>
                void handleAssignSme(accountId, displayName, rationale, targetKey)
              }
            />
          )}

          {activeTab === 'AUDIT' && (
            <McpConsolePanel
              lots={lots}
              selectedLotId={selectedLotId}
              issueKey={state.issueKey}
              projectKey={state.projectKey}
              auditEvents={state.auditEvents}
            />
          )}
        </>
      )}
    </div>
  );
};
