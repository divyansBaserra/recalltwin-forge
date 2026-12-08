import React, { useEffect, useMemo, useRef, useState } from 'react';
import { events, invoke, NavigationTarget, router, rovo, showFlag, view } from '@forge/bridge';
import { computeBlastRadius, simulateMitigation } from '../../../src/domain/blastRadius';
import { computePrecisionRecallTelemetry } from '../../../src/domain/reliabilityEngine';
import { BlastGraphCanvas } from './components/BlastGraphCanvas';
import { CreateLotFormPayload, LotManagerModal } from './components/LotManagerModal';
import { McpConsolePanel } from './components/McpConsolePanel';
import { SimulationPanel } from './components/SimulationPanel';
import { TraceabilityMatrixPanel } from './components/TraceabilityMatrixPanel';
import { TwgContextPanel } from './components/TwgContextPanel';
import { DashboardState, GraphNodeView, SimulationDelta } from './types';
import {
  formatArtifactKind,
  formatFdaClass,
  formatLotStatus,
  formatNodeCategory,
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
  const [showExportMenu, setShowExportMenu] = useState<boolean>(false);
  const [showComplianceDrawer, setShowComplianceDrawer] = useState<boolean>(false);
  const [busy, setBusy] = useState<boolean>(false);
  const [notice, setNotice] = useState<{ text: string; linkUrl?: string; linkLabel?: string } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<string>('');
  const [rovoAvailable, setRovoAvailable] = useState<boolean>(false);
  const [sidebarQuery, setSidebarQuery] = useState<string>('');
  const refreshSeqRef = useRef<number>(0);
  const lastRefreshMsRef = useRef<number>(0);
  const selectedLotIdRef = useRef<string>('lot-402');
  const historyRef = useRef<{ replace: (to: string | { search?: string }) => void } | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  selectedLotIdRef.current = selectedLotId;

  function emitLiveUpdate(action: string, title: string, type: 'info' | 'success' | 'warning' | 'error' = 'info') {
    try {
      showFlag({ id: `rt-${Date.now()}`, title, type, isAutoDismiss: true });
    } catch {
      // Ignore outside Forge host
    }
    try {
      void events.emit('recalltwin:state-updated', { action, at: Date.now() });
    } catch {
      // Ignore outside Forge host
    }
    try {
      if (typeof BroadcastChannel !== 'undefined') {
        const ch = new BroadcastChannel('recalltwin-live-sync');
        ch.postMessage({ action, at: Date.now() });
        ch.close();
      }
    } catch {
      // Ignore unsupported environments
    }
  }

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
        lastRefreshMsRef.current = Date.now();
        setLastSyncedAt(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }));
        setBusy(false);
      }
    }
  }

  useEffect(() => {
    void view.theme?.enable().catch(() => {});
    let initialLot: string | undefined;
    let initialHops: number | undefined;
    void (async () => {
      try {
        const history = await view.createHistory();
        historyRef.current = history;
        const qs = new URLSearchParams(history.location.search || window.location.search);
        const tabParam = qs.get('tab')?.toUpperCase();
        if (tabParam === 'GRAPH' || tabParam === 'MATRIX' || tabParam === 'SIMULATOR' || tabParam === 'TWG' || tabParam === 'AUDIT') {
          setActiveTab(tabParam);
        }
        const lotParam = qs.get('lot')?.trim();
        if (lotParam) {
          initialLot = lotParam;
          setSelectedLotId(lotParam);
        }
        const hopsParam = Number(qs.get('hops'));
        if (Number.isFinite(hopsParam) && hopsParam >= 1 && hopsParam <= 6) {
          initialHops = Math.floor(hopsParam);
          setMaxHops(initialHops);
        }
      } catch {
        // Fallback outside Forge history runtime
      } finally {
        void refreshDashboard(initialLot, initialHops);
      }
    })();

    void rovo
      .isEnabled()
      .then((enabled) => setRovoAvailable(Boolean(enabled)))
      .catch(() => setRovoAvailable(false));

    let unsubJira: (() => void) | undefined;
    let unsubLocal: (() => void) | undefined;

    void events
      .on('JIRA_ISSUE_CHANGED', () => {
        void refreshDashboard(selectedLotIdRef.current);
      })
      .then((sub) => {
        unsubJira = sub?.unsubscribe;
      })
      .catch(() => {});

    void events
      .on('recalltwin:state-updated', () => {
        void refreshDashboard(selectedLotIdRef.current);
      })
      .then((sub) => {
        unsubLocal = sub?.unsubscribe;
      })
      .catch(() => {});

    let bc: BroadcastChannel | null = null;
    try {
      if (typeof BroadcastChannel !== 'undefined') {
        bc = new BroadcastChannel('recalltwin-live-sync');
        bc.onmessage = () => {
          void refreshDashboard(selectedLotIdRef.current);
        };
      }
    } catch {
      bc = null;
    }

    const onVisibility = () => {
      if (document.visibilityState === 'visible' && Date.now() - lastRefreshMsRef.current > 12_000) {
        void refreshDashboard(selectedLotIdRef.current);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    document.addEventListener('visibilitychange', onVisibility);
    document.addEventListener('keydown', onKeyDown);

    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      document.removeEventListener('keydown', onKeyDown);
      if (bc) bc.close();
      if (unsubJira) void unsubJira();
      if (unsubLocal) void unsubLocal();
    };
  }, []);

  useEffect(() => {
    if (!state || moduleKey === 'recalltwin-issue-panel') return;
    try {
      const qs = new URLSearchParams();
      qs.set('tab', activeTab);
      if (selectedLotId) qs.set('lot', selectedLotId);
      qs.set('hops', String(maxHops));
      const searchStr = `?${qs.toString()}`;
      if (historyRef.current) {
        historyRef.current.replace({ search: searchStr });
      }
    } catch {
      // Ignore outside Forge host
    }
  }, [activeTab, selectedLotId, maxHops, moduleKey, Boolean(state)]);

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
      emitLiveUpdate('DEMO_SEEDED', `Seeded ${res.seededLots} package releases`, 'success');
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
      emitLiveUpdate('LOT_CREATED', `Registered release ${res.lot.lotCode}`, 'success');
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

  async function handleStatusChange(status: 'QUARANTINED' | 'CLEARED', targetLotId?: string) {
    const lotId = targetLotId ?? selectedLotId;
    const lotCode = state?.dataset.lots.find((l) => l.id === lotId)?.lotCode ?? lotId;
    setBusy(true);
    setErrorMsg(null);
    const reasonText = actionReason.trim() || `Release gate set to ${formatLotStatus(status)} via RecallTwin`;
    try {
      await invoke('updateLotStatusAction', {
        lotId,
        status,
        reason: reasonText,
      });
      setActionReason('');
      setSimulation(null);
      const label = formatLotStatus(status);
      setNotice({ text: `Release ${lotCode} updated to ${label} (${reasonText}).` });
      emitLiveUpdate('STATUS_UPDATED', `${lotCode} marked ${label}`, status === 'QUARANTINED' ? 'warning' : 'success');
      await refreshDashboard(lotId);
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

  async function handleBulkHold(targetIds: string[]) {
    if (targetIds.length === 0) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('cascadeHoldLotsAction', {
        lotIds: targetIds,
        reason: 'Batch containment hold triggered from Release Matrix',
      })) as { quarantinedCount: number; lotCodes: string[] };
      setSimulation(null);
      setNotice({
        text: `Placed ${res.quarantinedCount} release(s) on hold: ${res.lotCodes.join(', ')}.`,
      });
      emitLiveUpdate('BULK_HOLD', `Release hold placed on ${res.lotCodes.join(', ')}`, 'warning');
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Batch release hold failed.');
      setBusy(false);
    }
  }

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
      emitLiveUpdate('CASCADE_HOLD', `Cascade hold applied: ${res.lotCodes.join(', ')}`, 'warning');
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
        text: `Created ${res.createdKeys.length} Jira 8D containment tasks (${res.createdKeys.join(', ')}) for ${res.lotCode}.`,
        linkUrl: res.createdKeys[0] ? `/browse/${res.createdKeys[0]}` : undefined,
        linkLabel: res.createdKeys[0] ? `Open ${res.createdKeys[0]}` : undefined,
      });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create 8D follow-up tasks.');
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
                `- **FMEA S/O/D RPN:** ${telemetry.fmea.rpn} (S${telemetry.fmea.severityScore} x O${telemetry.fmea.occurrenceScore} x D${telemetry.fmea.detectionScore}) | **Single-Supplier Risk:** ${telemetry.fmea.spofRiskPct}% | **Line Buffer:** ${telemetry.fmea.bufferHours} hrs | **8D Readiness:** ${telemetry.readinessPct}%`,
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
          Create 8D Tasks ({state.projectKey})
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
          Place on Hold
        </button>
      );
    }
    if (gate === 'D4-D8') {
      return (
        <button className="rt-link-btn" type="button" disabled={busy} onClick={() => void handlePublishDossier()}>
          Publish 8D Report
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
              text: `Published Confluence 8D Report: ${res.page.title}`,
              linkUrl: res.page.id ? `content:${res.page.id}` : res.page.url,
              linkLabel: 'Open 8D Report',
            }
          : {
              text: `Confluence publish unavailable${res.errorReason ? ` (${res.errorReason})` : ''}; 8D markdown generated for local export.`,
            },
      );
      if (res.published) {
        emitLiveUpdate('DOSSIER_PUBLISHED', 'Published 8D Report to Confluence', 'success');
      }
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to publish 8D report.');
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
      emitLiveUpdate('SME_ASSIGNED', `Assigned ${res.assigneeName} to ${res.issueKey}`, 'info');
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
        ? `${lot.partNumber}${lot.firmwareVersion ? ` ${lot.firmwareVersion}` : ''} · ${lot.unitCount.toLocaleString()} nodes @ $${lot.unitCostUsd}/node`
        : asm
          ? `${formatStandard(asm.regulatedStandard)} · $${asm.slaPenaltyPerDayUsd.toLocaleString()}/day SLA`
          : art
            ? `${art.externalKey} · ${art.status ?? 'Linked'}`
            : `Level ${node.hop}`;

      const connectedNodes = (localBlast?.graphNodes ?? []).filter((candidate) =>
        (localBlast?.graphEdges ?? []).some(
          (edge) =>
            (edge.sourceId === node.id && edge.targetId === candidate.id) ||
            (edge.targetId === node.id && edge.sourceId === candidate.id),
        ),
      );

      return (
      <div className="rt-card" style={{ padding: 20 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
          <div className="rt-prop-label">{formatNodeCategory(node.category)} · Level {node.hop}</div>
          <span className={`rt-badge rt-badge-${node.status === 'QUARANTINED' || node.status === 'CLEARED' ? node.status : 'AT_RISK'}`}>
            {node.status === 'QUARANTINED' || node.status === 'CLEARED' || node.status === 'AT_RISK'
              ? formatLotStatus(node.status)
              : formatStandard(node.status)}
          </span>
        </div>
        <div style={{ fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)', lineHeight: 1.35, marginBottom: 8 }}>
          {node.label}
        </div>
        <div style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', marginBottom: 12 }}>
          {nodeTelemetry}
        </div>

        {connectedNodes.length > 0 && (
          <div style={{ marginBottom: 12 }}>
            <div className="rt-prop-label" style={{ marginBottom: 8 }}>Connected nodes ({connectedNodes.length})</div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
              {connectedNodes.slice(0, 6).map((cn) => (
                <button
                  key={cn.id}
                  type="button"
                  className="rt-chip-btn"
                  onClick={() => setSelectedNodeId(cn.id)}
                >
                  {cn.label.length > 22 ? `${cn.label.slice(0, 21)}...` : cn.label}
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="rt-actions" style={{ gap: 8 }}>
          {isLotNode && node.id !== selectedLotId && (
            <button
              className="rt-btn rt-btn-compact"
              type="button"
              onClick={() => {
                setSelectedLotId(node.id);
                setSimulation(null);
              }}
            >
              Focus package
            </button>
          )}
          {(sup || asm || isLotNode) && (
            <button
              className="rt-btn rt-btn-compact rt-btn-primary"
              type="button"
              onClick={() => {
                handleSimulate('REROUTE_BACKUP');
                setActiveTab('SIMULATOR');
              }}
            >
              Simulate cost
            </button>
          )}
          {isLotNode && (
            <button className="rt-btn rt-btn-compact" type="button" onClick={() => setActiveTab('AUDIT')}>
              MCP &amp; audit
            </button>
          )}
          {art?.kind === 'JIRA_ISSUE' && (
            <button className="rt-btn rt-btn-compact" type="button" onClick={() => setActiveTab('TWG')}>
              Assign owner
            </button>
          )}
          {art && isSafeAtlassianPath(art.url) && (
            <button className="rt-btn rt-btn-compact rt-btn-primary" type="button" onClick={() => void openSafeUrl(art.url)}>
              Open {art.externalKey}
            </button>
          )}
        </div>
      </div>
    );
  }

  if (!state) {
    return (
      <main className="rt-main" style={{ maxWidth: 1200, margin: '0 auto' }}>
        {errorMsg ? (
          <div className="rt-card">
            <div className="rt-banner rt-banner-error">{errorMsg}</div>
            <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void refreshDashboard()}>
              Retry loading RecallTwin
            </button>
          </div>
        ) : (
          <div className="rt-skeleton-box" aria-label="Loading RecallTwin workspace">
            <div className="rt-skeleton-line" style={{ width: '38%', height: 24 }} />
            <div className="rt-skeleton-line" style={{ width: '62%' }} />
            <div className="rt-skeleton-line" style={{ width: '100%', height: 84 }} />
          </div>
        )}
      </main>
    );
  }

  const lots = state.dataset.lots;
  const filteredLots = statusFilter === 'ALL' ? lots : lots.filter((l) => l.status === statusFilter);
  const queryNorm = sidebarQuery.trim().toLowerCase();
  const visibleSidebarLots = queryNorm
    ? filteredLots.filter(
        (l) =>
          l.lotCode.toLowerCase().includes(queryNorm) ||
          l.partName.toLowerCase().includes(queryNorm) ||
          l.partNumber.toLowerCase().includes(queryNorm),
      )
    : filteredLots;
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
      <div className="rt-issue-shell">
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
            <p style={{ margin: '0 0 12px', color: 'var(--rt-ink-subtle)' }}>
              No package releases are registered for this project yet
            </p>
            <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handleSeedDemo()}>
              Initialize Sample Dataset
            </button>
          </div>
        ) : !state.issueLinked && state.issueKey ? (
          <div className="rt-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
              <span style={{ fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                Link {state.issueKey} to package release
              </span>
              <span className="rt-badge rt-badge-AT_RISK">Unlinked issue</span>
            </div>
            {state.suggestedLotCode ? (
              <div className="rt-banner rt-banner-info" style={{ marginBottom: 12 }}>
                Detected {state.suggestedLotCode} reference in {state.issueKey} summary
              </div>
            ) : null}
            <p style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', margin: '0 0 12px' }}>
              Associate {state.issueKey} with a package release to enforce automated clearance checks
            </p>
            <div className="rt-actions">
              <select className="rt-select" aria-label="Select package release to link" value={linkLotId || lots[0].id} onChange={(e) => setLinkLotId(e.target.value)}>
                {lots.map((l) => (
                  <option key={l.id} value={l.id}>
                    {l.lotCode} — {l.partName} ({formatLotStatus(l.status)})
                  </option>
                ))}
              </select>
              <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handleLinkCurrentIssue()}>
                Link {state.issueKey}
              </button>
            </div>
          </div>
        ) : blast ? (
          <div className="rt-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
              <div>
                <div className="rt-kpi-label" style={{ marginBottom: 4 }}>Release clearance gate</div>
                <div style={{ fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                  <span className="rt-mono-chip">{currentLot?.lotCode}</span> · {currentLot?.partName}
                </div>
              </div>
              <span className={`rt-badge ${blocked ? 'rt-badge-QUARANTINED' : 'rt-badge-CLEARED'}`}>
                {blocked ? 'Blocked · Release on hold' : 'Cleared'}
              </span>
            </div>
            <div className="rt-inspector-grid" style={{ margin: '12px 0' }}>
              <div>
                <div className="rt-prop-label">Risk score</div>
                <div className="rt-prop-val">{blast.containmentRiskScore}/100 ({blast.actionPriority})</div>
              </div>
              <div>
                <div className="rt-prop-label">Deployments</div>
                <div className="rt-prop-val">{blast.unitsAtRisk.toLocaleString()}</div>
              </div>
              <div>
                <div className="rt-prop-label">SLA exposure</div>
                <div className="rt-prop-val">${blast.estimatedRecallCostUsd.toLocaleString()}</div>
              </div>
            </div>
            {telemetry && (
              <div style={{ marginBottom: 12 }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 8 }}>
                  <span className="rt-mono-chip">
                    FMEA RPN {telemetry.fmea.rpn} (S{telemetry.fmea.severityScore}·O{telemetry.fmea.occurrenceScore}·D{telemetry.fmea.detectionScore})
                  </span>
                  <span className="rt-mono-chip">Mirror buffer {telemetry.fmea.bufferHours}h</span>
                  <span className="rt-mono-chip">Single-registry risk {telemetry.fmea.spofRiskPct}%</span>
                  <span className="rt-mono-chip">8D readiness {telemetry.readinessPct}%</span>
                </div>
                <div className="rt-score-track" aria-label={`8D containment readiness ${telemetry.readinessPct} percent`}>
                  <div
                    className="rt-score-fill"
                    style={{
                      width: `${telemetry.readinessPct}%`,
                      background:
                        telemetry.readinessPct >= 80
                          ? 'var(--rt-positive)'
                          : telemetry.readinessPct >= 50
                            ? 'var(--rt-warning)'
                            : 'var(--rt-danger)',
                    }}
                  />
                </div>
              </div>
            )}
            {blast.affectedAssemblies.length > 0 && (
              <p style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', margin: '0 0 12px' }}>
                <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>Affected services:</span>{' '}
                {blast.affectedAssemblies.map((a) => `${a.name} (${formatStandard(a.regulatedStandard)})`).join(', ')}
              </p>
            )}
            <div className="rt-actions">
              <button className="rt-btn rt-btn-compact rt-btn-subtle-danger" disabled={busy} onClick={() => void handleStatusChange('QUARANTINED')}>
                Place on Hold
              </button>
              <button className="rt-btn rt-btn-compact rt-btn-subtle-success" disabled={busy} onClick={() => void handleStatusChange('CLEARED')}>
                Release Hold
              </button>
              <button className="rt-btn rt-btn-compact rt-btn-primary" disabled={busy} onClick={() => void handlePublishDossier()}>
                Publish 8D Report
              </button>
              {topSme && state.issueKey && (
                <button
                  className="rt-btn rt-btn-compact"
                  disabled={busy}
                  onClick={() =>
                    void handleAssignSme(topSme.accountId, topSme.displayName, topSme.rationale, state.issueKey!)
                  }
                >
                  Assign lead ({topSme.displayName})
                </button>
              )}
              {state.issueKey && (
                <button className="rt-btn rt-btn-compact" type="button" onClick={() => setShowIssueLinkBox(!showIssueLinkBox)}>
                  {showIssueLinkBox ? 'Hide linker' : 'Link release'}
                </button>
              )}
            </div>
            {showIssueLinkBox && state.issueKey && (
              <div className="rt-actions" style={{ marginTop: 12 }}>
                <select className="rt-select" aria-label="Select another package release to link" value={linkLotId || lots[0].id} onChange={(e) => setLinkLotId(e.target.value)}>
                  {lots.map((l) => (
                    <option key={l.id} value={l.id}>{l.lotCode} ({formatLotStatus(l.status)})</option>
                  ))}
                </select>
                <button className="rt-btn rt-btn-compact rt-btn-primary" disabled={busy} onClick={() => void handleLinkCurrentIssue()}>
                  Link to {state.issueKey}
                </button>
              </div>
            )}
          </div>
        ) : null}
      </div>
    );
  }

  const TAB_TITLES: Record<TabKey, string> = {
    GRAPH: 'Release dependency overview',
    MATRIX: 'Release matrix & workflow scanner',
    SIMULATOR: 'Cost & SLA impact analysis',
    TWG: 'Team workload & Jira gates',
    AUDIT: 'Automation & audit log',
  };

  const TAB_SUBTITLES: Record<TabKey, string> = {
    GRAPH: 'Trace vulnerable package releases across services, Jira gates, and Confluence runbooks',
    MATRIX: 'Inspect active release dispositions, upstream registries, and bulk hold controls',
    SIMULATOR: 'Compare immediate freeze, mirror fallback, and patch delay SLA curves',
    TWG: 'Review ownership routing, active workload, and synced Jira workflow blockers',
    AUDIT: 'Inspect immutable containment mutations, Rovo prompts, and SBOM sync records',
  };

  const STATUS_DOT_COLORS: Record<string, string> = {
    QUARANTINED: 'var(--rt-danger)',
    AT_RISK: 'var(--rt-warning)',
    CLEARED: 'var(--rt-positive)',
  };

  return (
    <div className="rt-app-grid">
      <aside className="rt-sidebar" aria-label="RecallTwin workspace navigation">
        <div className="rt-brand-row">
          <div className="rt-brand">
            <svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden="true">
              <rect x="2" y="2" width="16" height="16" rx="4" stroke="#0052cc" strokeWidth="1.5" />
              <circle cx="7.5" cy="7.5" r="2" fill="#0052cc" />
              <circle cx="13" cy="12.5" r="2" stroke="#0052cc" strokeWidth="1.5" />
              <path d="M9 8.5L11.5 11" stroke="#0052cc" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
            <span>RecallTwin</span>
          </div>
          <span
            className="rt-live-chip"
            title={lastSyncedAt ? `Live sync updated ${lastSyncedAt}` : 'Subscribed to Jira issue and panel sync events'}
          >
            <span className="rt-live-dot" />
            Live
          </span>
        </div>

        <div className="rt-search-box">
          <span className="rt-search-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <circle cx="7" cy="7" r="4.5" stroke="currentColor" strokeWidth="1.5" />
              <path d="M10.5 10.5L13.5 13.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
          </span>
          <input
            ref={searchInputRef}
            className="rt-search-input"
            placeholder="Search releases"
            aria-label="Filter releases in sidebar"
            value={sidebarQuery}
            onChange={(e) => setSidebarQuery(e.target.value)}
          />
          <kbd className="rt-kbd">⌘K</kbd>
        </div>

        <nav className="rt-nav-group" aria-label="Primary views">
          <div className="rt-nav-section-label">Workspace</div>
          {([
            {
              tab: 'GRAPH' as TabKey,
              label: 'Dependency Map',
              count: blast?.graphNodes.length ?? 0,
              icon: (
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <circle cx="3.5" cy="8" r="2" stroke="currentColor" strokeWidth="1.5" />
                  <circle cx="12.5" cy="4" r="2" stroke="currentColor" strokeWidth="1.5" />
                  <circle cx="12.5" cy="12" r="2" stroke="currentColor" strokeWidth="1.5" />
                  <path d="M5.3 7.2L10.7 4.8M5.3 8.8L10.7 11.2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                </svg>
              ),
            },
            {
              tab: 'MATRIX' as TabKey,
              label: 'Release Matrix',
              count: lots.length,
              icon: (
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <rect x="2" y="2.5" width="12" height="11" rx="2" stroke="currentColor" strokeWidth="1.5" />
                  <path d="M2 6.5H14M6.5 6.5V13.5" stroke="currentColor" strokeWidth="1.5" />
                </svg>
              ),
            },
            {
              tab: 'SIMULATOR' as TabKey,
              label: 'Cost Simulator',
              count: lots.length > 0 ? scenarioComparisons.length || 3 : 0,
              icon: (
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path d="M2.5 12.5L6 8.5L9.5 10.5L13.5 4.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              ),
            },
            {
              tab: 'TWG' as TabKey,
              label: 'Team Workload',
              count: state.twg.rankedSmes.length,
              icon: (
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <circle cx="6" cy="5.5" r="2.2" stroke="currentColor" strokeWidth="1.5" />
                  <path d="M2.2 13C2.6 10.8 4.1 9.5 6 9.5C7.9 9.5 9.4 10.8 9.8 13" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                  <path d="M11 6.5H14M11 9.5H13.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                </svg>
              ),
            },
            {
              tab: 'AUDIT' as TabKey,
              label: 'Tools & Audit',
              count: state.auditTotalCount ?? state.auditEvents.length,
              icon: (
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path d="M3.5 2.5H10L12.5 5V13.5H3.5V2.5Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
                  <path d="M5.5 8H10.5M5.5 10.5H8.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                </svg>
              ),
            },
          ]).map((item) => (
            <button
              key={item.tab}
              type="button"
              className={`rt-nav-item ${activeTab === item.tab ? 'rt-nav-item-active' : ''}`}
              aria-current={activeTab === item.tab ? 'page' : undefined}
              onClick={() => setActiveTab(item.tab)}
            >
              <span className="rt-nav-item-left">
                <span className="rt-nav-icon">{item.icon}</span>
                <span>{item.label}</span>
              </span>
              <span className="rt-nav-count">{item.count}</span>
            </button>
          ))}
        </nav>

        {lots.length > 0 && (
          <div className="rt-nav-group">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0 8px' }}>
              <span className="rt-nav-section-label" style={{ padding: 0, marginBottom: 0 }}>
                Releases ({visibleSidebarLots.length})
              </span>
            </div>
            <select
              className="rt-select"
              style={{ height: 32, marginBottom: 4 }}
              aria-label="Filter releases by status"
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
              <option value="ALL">All releases ({lots.length})</option>
              <option value="QUARANTINED">On hold</option>
              <option value="AT_RISK">At risk</option>
              <option value="CLEARED">Cleared</option>
            </select>
            <div className="rt-sidebar-releases">
              {(visibleSidebarLots.length > 0 ? visibleSidebarLots : filteredLots).map((l) => (
                <button
                  key={l.id}
                  type="button"
                  className={`rt-release-item ${l.id === selectedLotId ? 'rt-release-item-active' : ''}`}
                  onClick={() => {
                    setSelectedLotId(l.id);
                    setSelectedNodeId(l.id);
                    setSimulation(null);
                  }}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
                    <span className="rt-dot" style={{ background: STATUS_DOT_COLORS[l.status] ?? 'var(--rt-warning)' }} />
                    <span style={{ fontFamily: "'JetBrains Mono', ui-monospace, monospace", fontSize: 12, whiteSpace: 'nowrap' }}>
                      {l.lotCode}
                    </span>
                  </span>
                  <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {l.partName}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="rt-sidebar-footer">
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
            <button
              className="rt-btn rt-btn-compact"
              type="button"
              disabled={busy}
              onClick={() => void refreshDashboard(selectedLotId)}
              title="Sync latest Jira, Confluence, and SQL state"
            >
              Sync
            </button>
            <button
              className="rt-btn rt-btn-compact"
              type="button"
              disabled={busy}
              onClick={() => {
                setCreateModalError(null);
                setShowCreateModal(true);
              }}
            >
              + New release
            </button>
          </div>
          <button
            className="rt-btn rt-btn-compact"
            type="button"
            disabled={busy}
            onClick={() => void handleSeedDemo()}
          >
            {lots.length > 0 ? 'Reset Sample Data' : 'Initialize Sample Dataset'}
          </button>
        </div>
      </aside>

      <main className="rt-main">
        <header className="rt-topbar">
          <div>
            <div className="rt-breadcrumb">
              RecallTwin{state.projectKey ? ` / Project ${state.projectKey}` : ' / Release engineering'}
              {lots.length > 0 && currentLot ? ` / ${currentLot.lotCode}` : ''}
            </div>
            <h1 className="rt-title">{lots.length === 0 ? 'Workspace setup' : TAB_TITLES[activeTab]}</h1>
            <p className="rt-subtitle">
              {lots.length === 0
                ? 'Trace vulnerable package releases across services, Jira gates, and Confluence runbooks'
                : TAB_SUBTITLES[activeTab]}
            </p>
          </div>
          <div className="rt-actions">
            {rovoAvailable && (
              <button
                className="rt-btn"
                type="button"
                onClick={() =>
                  void rovo.open({
                    type: 'forge',
                    agentName: 'RecallTwin Release Agent',
                    agentKey: 'recalltwin-capa-agent',
                    prompt: `Trace dependency risk and recommend containment steps for ${currentLot?.lotCode ?? selectedLotId} (${currentLot?.partNumber ?? ''}).`,
                  })
                }
              >
                Ask Rovo
              </button>
            )}
            {lots.length > 0 && blast && (
              <button className="rt-btn rt-btn-primary" type="button" disabled={busy} onClick={() => void handlePublishDossier()}>
                Publish 8D Report
              </button>
            )}
          </div>
        </header>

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
        <div className="rt-card" style={{ padding: 24 }}>
          <h2 style={{ margin: '0 0 8px', fontSize: 18, fontWeight: 500, color: 'var(--rt-ink)' }}>
            Trace dependency impact and release risk across Jira and Confluence
          </h2>
          <p style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', margin: '0 0 20px', maxWidth: 640 }}>
            Map compromised packages to downstream production services, Jira release gates, and Confluence runbooks, compare mirror rollback vs outage SLA costs, and block risky releases automatically
          </p>
          <div className="rt-onboarding-grid">
            <div className="rt-setup-card">
              <div>
                <h3 style={{ margin: '0 0 8px', fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                  Initialize sample dataset
                </h3>
                <p style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', margin: 0 }}>
                  Seed four software package releases across npm Upstream Registry, Internal Artifact Mirror, and PyPI Cloud SDKs
                </p>
              </div>
              <div>
                <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void handleSeedDemo()}>
                  Initialize Sample Dataset
                </button>
              </div>
            </div>
            <div className="rt-setup-card">
              <div>
                <h3 style={{ margin: '0 0 8px', fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                  Register package release
                </h3>
                <p style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', margin: 0 }}>
                  Add a package identifier, semantic version, upstream registry, active deployments, and impacted production services
                </p>
              </div>
              <div>
                <button className="rt-btn" disabled={busy} onClick={() => setShowCreateModal(true)}>
                  + Register Release
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : (
        <>
          <div className="rt-kpi-grid" aria-label="Release summary metrics">
            <div className="rt-stat-card">
              <div className="rt-kpi-label">Release gate</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className={`rt-badge rt-badge-${currentLot?.status ?? 'AT_RISK'}`}>
                  {formatLotStatus(currentLot?.status ?? 'AT_RISK')}
                </span>
                <span className="rt-mono-chip">{currentLot?.lotCode}</span>
              </div>
              <div className="rt-kpi-sub">
                {telemetry ? `${telemetry.readinessPct}% 8D readiness` : currentLot?.partName}
              </div>
            </div>
            <div className="rt-stat-card">
              <div className="rt-kpi-label">Risk score</div>
              <div className="rt-kpi-value">{blast.containmentRiskScore} / 100</div>
              <div className="rt-kpi-sub">
                {formatFdaClass(blast.fdaRecallClass)} · Priority {blast.actionPriority}
              </div>
            </div>
            <div className="rt-stat-card">
              <div className="rt-kpi-label">Deployments impacted</div>
              <div className="rt-kpi-value">{blast.unitsAtRisk.toLocaleString()}</div>
              <div className="rt-kpi-sub">
                {blast.affectedAssemblies.length} affected {blast.affectedAssemblies.length === 1 ? 'service' : 'services'}
              </div>
            </div>
            <div className="rt-stat-card">
              <div className="rt-kpi-label">Estimated SLA risk</div>
              <div className="rt-kpi-value">${blast.estimatedRecallCostUsd.toLocaleString()}</div>
              <div className="rt-kpi-sub">
                ${blast.dailySlaExposureUsd.toLocaleString()}/day downtime SLA
              </div>
            </div>
          </div>

          {activeTab === 'GRAPH' && (
            <div className="rt-workspace-split">
              <div style={{ display: 'grid', gap: 16 }}>
                <div className="rt-card">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12, flexWrap: 'wrap', gap: 12 }}>
                    <div>
                      <div style={{ fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
                        Service &amp; Package Dependency Map
                      </div>
                      <div style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', marginTop: 4 }}>
                        Recommended action: <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{formatRecommendedAction(blast.recommendedAction)}</span>
                      </div>
                    </div>
                    <div className="rt-actions">
                      <select
                        className="rt-select"
                        style={{ height: 32 }}
                        aria-label="Traceability traversal depth"
                        value={maxHops}
                        onChange={(e) => setMaxHops(Number(e.target.value))}
                      >
                        {[1, 2, 3, 4, 5, 6].map((h) => (
                          <option key={h} value={h}>Depth: {h} {h === 1 ? 'level' : 'levels'}</option>
                        ))}
                      </select>
                      <button
                        className="rt-btn rt-btn-compact"
                        type="button"
                        onClick={() => setShowExportMenu((prev) => !prev)}
                      >
                        {showExportMenu ? 'Close export' : 'Export'}
                      </button>
                    </div>
                  </div>
                  {showExportMenu && (
                    <div className="rt-action-dock" style={{ marginTop: 0, marginBottom: 12 }}>
                      <span className="rt-mono-chip">Offline compliance report</span>
                      <div className="rt-actions">
                        <button className="rt-btn rt-btn-compact" type="button" onClick={() => handleExportReport('md')}>
                          Export 8D (.md)
                        </button>
                        <button className="rt-btn rt-btn-compact" type="button" onClick={() => handleExportReport('json')}>
                          Export JSON
                        </button>
                        <button className="rt-btn rt-btn-compact" type="button" onClick={() => window.print()}>
                          Print brief
                        </button>
                      </div>
                    </div>
                  )}
                  <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, fontSize: 12, color: 'var(--rt-ink-subtle)', marginBottom: 12, alignItems: 'center' }}>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <span className="rt-dot" style={{ background: 'var(--rt-danger)' }} />On hold
                      </span>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <span className="rt-dot" style={{ background: 'var(--rt-warning)' }} />At risk
                      </span>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <span className="rt-dot" style={{ background: 'var(--rt-positive)' }} />Cleared
                      </span>
                    </div>
                    <div className="rt-mono-chip">
                      {blast.affectedLots.length} {blast.affectedLots.length === 1 ? 'release' : 'releases'} ·{' '}
                      {blast.affectedAssemblies.length} {blast.affectedAssemblies.length === 1 ? 'service' : 'services'} ·{' '}
                      {blast.affectedArtifacts.length} linked records
                    </div>
                  </div>
                  <BlastGraphCanvas
                    nodes={blast.graphNodes}
                    edges={blast.graphEdges}
                    selectedNodeId={selectedNodeId}
                    onSelectNode={(id) => setSelectedNodeId(id)}
                    onPivotLot={(lotId) => {
                      setSelectedLotId(lotId);
                      setSelectedNodeId(lotId);
                      setSimulation(null);
                    }}
                    onOpenNode={(nodeId) => {
                      const target = state.dataset.artifacts.find((a) => a.id === nodeId);
                      if (target && isSafeAtlassianPath(target.url)) {
                        void openSafeUrl(target.url);
                      }
                    }}
                  />
                </div>

                {siblingExposed.length > 0 && (
                  <div className="rt-banner" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 0 }}>
                    <span>
                      <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>Correlated packages at risk:</span>{' '}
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
                          className="rt-btn rt-btn-compact rt-btn-subtle-danger"
                          type="button"
                          disabled={busy}
                          onClick={() => void handleCascadeHold()}
                        >
                          Cascade hold ({unquarantinedSiblingIds.length})
                        </button>
                      )}
                    </div>
                  </div>
                )}

                <div className="rt-card">
                  <div className="rt-accordion-bar">
                    <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                      <h3 style={{ margin: 0, fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
                        Incident checklist &amp; linked records
                      </h3>
                      {telemetry && (
                        <span className={`rt-badge ${telemetry.readinessPct >= 80 ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
                          {telemetry.readinessPct}% ready
                        </span>
                      )}
                      {telemetry && (
                        <span className="rt-mono-chip">
                          Mirror buffer {telemetry.fmea.bufferHours}h · Single-registry risk {telemetry.fmea.spofRiskPct}%
                        </span>
                      )}
                      <span className="rt-mono-chip">
                        {blast.affectedAssemblies.length + blast.affectedArtifacts.length} linked records
                      </span>
                    </div>
                    <div className="rt-actions">
                      {state.projectKey && (
                        <button className="rt-btn rt-btn-compact" type="button" disabled={busy} onClick={() => void handleSpawnEightDPlan()}>
                          Create 8D tasks ({state.projectKey})
                        </button>
                      )}
                      <button
                        className="rt-btn rt-btn-compact"
                        type="button"
                        onClick={() => setShowComplianceDrawer((prev) => !prev)}
                      >
                        {showComplianceDrawer ? 'Hide details' : 'Show details'}
                      </button>
                    </div>
                  </div>

                  {telemetry && telemetry.readinessItems.length > 0 && (
                    <div className="rt-scorecard-pills" aria-label="8D release scorecard gates">
                      {telemetry.readinessItems.map((item) =>
                        item.passed ? (
                          <span key={item.gate} className="rt-gate-chip rt-gate-chip-pass">
                            <span className="rt-dot" style={{ background: 'var(--rt-positive)' }} />
                            {item.gate} · {item.label}
                          </span>
                        ) : (
                          <button
                            key={item.gate}
                            type="button"
                            className="rt-gate-chip rt-gate-chip-warn"
                            title={item.remediation}
                            onClick={() => setShowComplianceDrawer(true)}
                          >
                            <span className="rt-dot" style={{ background: 'var(--rt-warning)' }} />
                            {item.gate} · {item.label}
                          </button>
                        ),
                      )}
                    </div>
                  )}

                  {showComplianceDrawer && (
                    <div style={{ marginTop: 16, display: 'grid', gap: 16 }}>
                      <div className="rt-capa-steps">
                        {(telemetry?.readinessItems ?? []).map((item) => (
                          <div key={item.gate} className="rt-capa-step">
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                              <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{item.gate}: {item.label}</span>
                              <span className={`rt-badge ${item.passed ? 'rt-badge-CLEARED' : 'rt-badge-AT_RISK'}`}>
                                {item.passed ? 'Verified' : 'Action needed'}
                              </span>
                            </div>
                            {!item.passed && (
                              <div style={{ marginTop: 8, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                <span style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>{item.remediation}</span>
                                {renderGapFixButton(item.gate)}
                              </div>
                            )}
                          </div>
                        ))}
                        {!telemetry && (
                          <>
                            <div className="rt-capa-step">
                              <span style={{ fontWeight: 500 }}>D1 team routing:</span>{' '}
                              {state.twg.rankedSmes[0] ? `Ready (${state.twg.rankedSmes[0].displayName})` : 'Pending assignment'}
                            </div>
                            <div className="rt-capa-step">
                              <span style={{ fontWeight: 500 }}>D2 dependencies mapped:</span> {blast.affectedAssemblies.length} services, {blast.unitsAtRisk} nodes
                            </div>
                            <div className="rt-capa-step">
                              <span style={{ fontWeight: 500 }}>D3 release gate:</span>{' '}
                              {currentLot?.status === 'QUARANTINED' ? 'Release hold active' : formatLotStatus(currentLot?.status ?? 'AT_RISK')}
                            </div>
                            <div className="rt-capa-step">
                              <span style={{ fontWeight: 500 }}>D4-D8 Confluence 8D report:</span> {hasDossierEvent ? 'Published' : 'Ready to publish'}
                            </div>
                          </>
                        )}
                      </div>

                      <div>
                        <h4 style={{ margin: '0 0 8px', fontSize: 13, fontWeight: 500, color: 'var(--rt-ink-subtle)' }}>
                          Affected Atlassian records &amp; production services
                        </h4>
                        <table className="rt-table">
                          <thead>
                            <tr>
                              <th>Type</th>
                              <th>Identifier</th>
                              <th>Title / Compliance</th>
                              <th>Status / Action</th>
                            </tr>
                          </thead>
                          <tbody>
                            {blast.affectedAssemblies.map((a) => (
                              <tr key={a.id}>
                                <td>Service</td>
                                <td>{a.productLine}</td>
                                <td>{a.name} ({formatStandard(a.regulatedStandard)})</td>
                                <td>${a.slaPenaltyPerDayUsd.toLocaleString()}/day SLA</td>
                              </tr>
                            ))}
                            {blast.affectedArtifacts.map((art) => (
                              <tr key={art.id}>
                                <td>{formatArtifactKind(art.kind)}</td>
                                <td><span className="rt-mono-chip">{art.externalKey}</span></td>
                                <td>{art.title}</td>
                                <td>
                                  {isSafeAtlassianPath(art.url) ? (
                                    <button className="rt-link-btn" onClick={() => void openSafeUrl(art.url)}>
                                      Open ({art.status ?? 'Linked'})
                                    </button>
                                  ) : (
                                    art.status ?? 'Linked'
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <aside className="rt-inspector-rail" aria-label="Live Context Inspector and Gate Controls">
                {activeNode && renderNodeInspector(activeNode)}

                <div className="rt-card" style={{ padding: 20 }}>
                  <div className="rt-prop-label">Release gate controls · {currentLot?.lotCode}</div>
                  <div style={{ fontSize: 14, fontWeight: 500, color: 'var(--rt-ink)', margin: '4px 0 12px' }}>
                    {currentLot?.partNumber} · {currentLot?.partName}
                  </div>
                  <input
                    className="rt-input"
                    style={{ marginBottom: 12 }}
                    placeholder="Reason for hold or clearance (optional)"
                    aria-label="Reason for status change"
                    maxLength={200}
                    value={actionReason}
                    onChange={(e) => setActionReason(e.target.value)}
                  />
                  <div className="rt-actions" style={{ gap: 8 }}>
                    <button
                      className="rt-btn rt-btn-compact rt-btn-subtle-danger"
                      style={{ flex: 1 }}
                      disabled={busy}
                      onClick={() => void handleStatusChange('QUARANTINED')}
                    >
                      Place on Hold
                    </button>
                    <button
                      className="rt-btn rt-btn-compact rt-btn-subtle-success"
                      style={{ flex: 1 }}
                      disabled={busy}
                      onClick={() => void handleStatusChange('CLEARED')}
                    >
                      Release Hold
                    </button>
                  </div>
                </div>

                {scenarioComparisons.length > 0 && (
                  <div className="rt-card" style={{ padding: 20 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
                      <div className="rt-prop-label">Live what-if sandbox</div>
                      <span className="rt-mono-chip">{scopePct}% · {delayDays}d</span>
                    </div>
                    <div style={{ display: 'grid', gap: 12, marginBottom: 12 }}>
                      <label style={{ display: 'grid', gap: 4, fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                        <span style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <span>Deployment scope</span>
                          <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{scopePct}%</span>
                        </span>
                        <input
                          type="range"
                          min={10}
                          max={100}
                          step={5}
                          aria-label="Live deployment scope percentage"
                          value={scopePct}
                          onChange={(e) => setScopePct(Number(e.target.value))}
                        />
                      </label>
                      <label style={{ display: 'grid', gap: 4, fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                        <span style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <span>Patch delay window</span>
                          <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{delayDays} days</span>
                        </span>
                        <input
                          type="range"
                          min={1}
                          max={30}
                          step={1}
                          aria-label="Live patch delay days"
                          value={delayDays}
                          onChange={(e) => setDelayDays(Number(e.target.value))}
                        />
                      </label>
                    </div>
                    {(() => {
                      const mirror = scenarioComparisons.find((c) => c.scenario === 'REROUTE_BACKUP');
                      const delay = scenarioComparisons.find((c) => c.scenario === 'DELAYED_RECALL');
                      if (!mirror || !delay) return null;
                      return (
                        <div style={{ fontSize: 12, background: 'var(--rt-surface-sunken)', border: '1px solid var(--rt-border)', borderRadius: 8, padding: '8px 12px', marginBottom: 12 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                            <span style={{ color: 'var(--rt-ink-subtle)' }}>Verified mirror cost</span>
                            <span style={{ fontWeight: 500, color: 'var(--rt-positive-ink)' }}>
                              ${mirror.simulatedExposureUsd.toLocaleString()} ({mirror.savingsUsd >= 0 ? '+' : '-'}${Math.abs(mirror.savingsUsd).toLocaleString()} saved)
                            </span>
                          </div>
                          <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                            <span style={{ color: 'var(--rt-ink-subtle)' }}>Delay {delayDays}d risk</span>
                            <span style={{ fontWeight: 500, color: 'var(--rt-danger-ink)' }}>${delay.simulatedExposureUsd.toLocaleString()}</span>
                          </div>
                        </div>
                      );
                    })()}
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      style={{ width: '100%' }}
                      onClick={() => {
                        handleSimulate('REROUTE_BACKUP');
                        setActiveTab('SIMULATOR');
                      }}
                    >
                      Open full cost simulator
                    </button>
                  </div>
                )}
              </aside>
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
              onSimulateLot={(lotId) => {
                setSelectedLotId(lotId);
                setSelectedNodeId(lotId);
                handleSimulate('REROUTE_BACKUP');
                setActiveTab('SIMULATOR');
              }}
              onQuickStatusChange={(lotId, status) => handleStatusChange(status, lotId)}
              onBulkHold={handleBulkHold}
              onLinkIssue={handleLinkIssueFromScanner}
            />
          )}

          {activeTab === 'SIMULATOR' && (
            <SimulationPanel
              targetLotId={selectedLotId}
              targetLotCode={currentLot?.lotCode ?? selectedLotId}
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
              workflowGateStatus={state.workflowGateStatus}
              projectKey={state.projectKey}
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
              auditTotalCount={state.auditTotalCount}
              auditHasMore={state.auditHasMore}
            />
          )}
        </>
      )}
      </main>
    </div>
  );
};
