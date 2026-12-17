import React, { useMemo, useRef, useState } from 'react';
import { GraphNodeView, LotEdge } from '../types';

interface Props {
  nodes: GraphNodeView[];
  edges: LotEdge[];
  selectedNodeId: string;
  truncated?: boolean;
  truncationReason?: string;
  onSelectNode: (nodeId: string) => void;
  onPivotLot?: (lotId: string) => void;
  onOpenNode?: (nodeId: string) => void;
}

interface PositionedNode extends GraphNodeView {
  x: number;
  y: number;
}

type CategoryFilter = 'ALL' | 'PACKAGE' | 'SERVICE' | 'GOVERNANCE';

const NODE_W = 186;
const NODE_H = 68;
const COL_GAP = 304;
const ROW_GAP = 100;
const TOP_PAD = 44;
const MAX_VISIBLE_PER_HOP = 5;
const MAX_CANVAS_NODES = 48;

const SHORT_REL: Record<string, string> = {
  SUPPLIES: 'Publishes',
  INSTALLED_IN: 'Used by',
  GOVERNED_BY_SOP: 'Runbook',
  TRACKED_IN_JIRA: 'Release gate',
  BLOCKS_GOAL: 'Impacts SLA',
};

const CATEGORY_LABELS: Record<string, string> = {
  SUPPLIER: 'Registry',
  LOT: 'Package',
  ASSEMBLY: 'Service',
  JIRA_ISSUE: 'Jira incident',
  CONFLUENCE_SOP: 'Runbook',
  ATLASSIAN_GOAL: 'Goal',
};

function formatNodeMeta(val: string): string {
  if (val === 'QUARANTINED') return 'On hold';
  if (val === 'AT_RISK') return 'Needs review';
  if (val === 'CLEARED') return 'Ready';
  if (val === 'PCI_DSS_4_0') return 'PCI-DSS 4.0';
  if (val === 'SOC2_TYPE_II') return 'SOC 2 Type II';
  if (val === 'ISO_27001') return 'ISO 27001';
  if (val === 'FDA_21_CFR_820') return 'FDA 21 CFR 820';
  if (val === 'ISO_26262') return 'ISO 26262';
  if (val === 'AS9100') return 'AS9100';
  if (val === 'TIER_1') return 'Tier 1';
  if (val === 'TIER_2') return 'Tier 2';
  if (val === 'ON_TRACK') return 'On track';
  if (val === 'APPROVED') return 'Approved';
  if (val === 'IN_PROGRESS') return 'In progress';
  return val.replace(/_/g, ' ');
}

function statusStroke(status: string): string {
  if (status === 'QUARANTINED') return '#C9372C';
  if (status === 'AT_RISK') return '#B38600';
  if (status === 'CLEARED' || status === 'APPROVED') return '#1F845A';
  return '#0C66E4';
}

function hopHeading(hop: number): string {
  if (hop === 0) return 'Level 0 · Selected release';
  if (hop === 1) return 'Level 1 · Connected records';
  if (hop === 2) return 'Level 2 · Downstream & goals';
  return `Level ${hop} · Governance`;
}

function matchesCategoryFilter(node: GraphNodeView, filter: CategoryFilter): boolean {
  if (filter === 'ALL') return true;
  if (filter === 'PACKAGE') return node.category === 'LOT' || node.category === 'SUPPLIER';
  if (filter === 'SERVICE') return node.category === 'ASSEMBLY';
  return node.category === 'JIRA_ISSUE' || node.category === 'CONFLUENCE_SOP' || node.category === 'ATLASSIAN_GOAL';
}

export const BlastGraphCanvas: React.FC<Props> = ({
  nodes,
  edges,
  selectedNodeId,
  truncated = false,
  truncationReason,
  onSelectNode,
  onPivotLot,
  onOpenNode,
}) => {
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('ALL');
  const [zoom, setZoom] = useState<number>(1);
  const [traceSelectedOnly, setTraceSelectedOnly] = useState<boolean>(false);
  const [expandedHops, setExpandedHops] = useState<Record<number, boolean>>({});
  const [dragging, setDragging] = useState<boolean>(false);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const dragOriginRef = useRef<{ startX: number; startY: number; scrollLeft: number; scrollTop: number } | null>(null);

  const focusNodeId = hoveredNodeId ?? selectedNodeId;
  const canvasNodesTruncated = nodes.length > MAX_CANVAS_NODES;

  const { positioned, hops, hiddenCounts, svgWidth, svgHeight, connectedIds } = useMemo(() => {
    const byHop = new Map<number, GraphNodeView[]>();
    for (const node of nodes.slice(0, MAX_CANVAS_NODES)) {
      const bucket = byHop.get(node.hop) ?? [];
      bucket.push(node);
      byHop.set(node.hop, bucket);
    }

    const sortedHops = Array.from(byHop.keys()).sort((a, b) => a - b);
    const posMap = new Map<string, PositionedNode>();
    const overflowByHop = new Map<number, number>();
    let maxRows = 1;

    for (let col = 0; col < sortedHops.length; col += 1) {
      const hopKey = sortedHops[col];
      const fullGroup = byHop.get(hopKey) ?? [];
      const isExpanded = Boolean(expandedHops[hopKey]);
      const group = isExpanded ? fullGroup : fullGroup.slice(0, MAX_VISIBLE_PER_HOP);
      if (!isExpanded && fullGroup.length > MAX_VISIBLE_PER_HOP) {
        overflowByHop.set(hopKey, fullGroup.length - MAX_VISIBLE_PER_HOP);
      }
      const rowsForCol = group.length + (overflowByHop.has(hopKey) ? 0.5 : 0);
      maxRows = Math.max(maxRows, Math.ceil(rowsForCol));
      for (let row = 0; row < group.length; row += 1) {
        posMap.set(group[row].id, {
          ...group[row],
          x: 16 + col * COL_GAP,
          y: TOP_PAD + row * ROW_GAP,
        });
      }
    }

    const conn = new Set<string>([focusNodeId]);
    for (const edge of edges) {
      if (edge.sourceId === focusNodeId) conn.add(edge.targetId);
      if (edge.targetId === focusNodeId) conn.add(edge.sourceId);
    }

    return {
      positioned: posMap,
      hops: sortedHops,
      hiddenCounts: overflowByHop,
      svgWidth: Math.max(540, sortedHops.length * COL_GAP - 16),
      svgHeight: Math.max(280, TOP_PAD + maxRows * ROW_GAP + 30),
      connectedIds: conn,
    };
  }, [nodes, edges, focusNodeId, expandedHops]);

  const queryLower = searchQuery.trim().toLowerCase();

  const edgeItems = edges
    .map((edge) => {
      const src = positioned.get(edge.sourceId);
      const dst = positioned.get(edge.targetId);
      if (!src || !dst) return null;

      const isActive = edge.sourceId === focusNodeId || edge.targetId === focusNodeId;
      const isDanger = src.status === 'QUARANTINED' || dst.status === 'QUARANTINED';
      const forward = dst.x >= src.x;
      const x1 = forward ? src.x + NODE_W : src.x;
      const y1 = src.y + NODE_H / 2;
      const x2 = forward ? dst.x : dst.x + NODE_W;
      const y2 = dst.y + NODE_H / 2;
      const handle = Math.max(46, Math.abs(x2 - x1) * 0.54);
      const c1x = x1 + (forward ? handle : -handle);
      const c2x = x2 - (forward ? handle : -handle);
      const d = `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`;

      const t = forward ? 0.74 : 0.26;
      const omt = 1 - t;
      const lx = omt ** 3 * x1 + 3 * omt ** 2 * t * c1x + 3 * omt * t ** 2 * c2x + t ** 3 * x2;
      const ly = omt ** 3 * y1 + 3 * omt ** 2 * t * y1 + 3 * omt * t ** 2 * y2 + t ** 3 * y2;

      return {
        edge,
        isActive,
        isDanger,
        d,
        lx,
        ly,
        label: SHORT_REL[edge.relation] ?? edge.relation,
      };
    })
    .filter((item): item is NonNullable<typeof item> => item !== null);

  const renderEdgePaths = (activeOnly: boolean) =>
    edgeItems
      .filter((item) => item.isActive === activeOnly)
      .map((item, idx) => {
        const stroke = item.isActive ? (item.isDanger ? '#dc2626' : '#0052cc') : '#cbd5e1';
        const markerEnd = item.isActive
          ? item.isDanger
            ? 'url(#rt-arrow-danger)'
            : 'url(#rt-arrow-active)'
          : 'url(#rt-arrow-muted)';
        return (
          <path
            key={`path-${item.edge.sourceId}-${item.edge.targetId}-${idx}`}
            d={item.d}
            fill="none"
            stroke={stroke}
            strokeWidth={item.isActive ? 2 : 1.25}
            strokeLinecap="round"
            opacity={item.isActive ? 0.92 : 0.65}
            markerEnd={markerEnd}
          />
        );
      });

  const renderActiveEdgeLabels = () =>
    edgeItems
      .filter((item) => item.isActive)
      .map((item, idx) => (
        <g key={`lbl-${item.edge.sourceId}-${item.edge.targetId}-${idx}`} transform={`translate(${item.lx.toFixed(1)}, ${item.ly.toFixed(1)})`}>
          <rect
            x={-40}
            y={-10}
            width={80}
            height={20}
            rx={6}
            fill="#ffffff"
            stroke={item.isDanger ? 'rgba(220, 38, 38, 0.35)' : 'rgba(0, 82, 204, 0.3)'}
          />
          <text
            y={3.5}
            fontSize="10"
            fontWeight="500"
            fill={item.isDanger ? '#b91c1c' : '#0052cc'}
            textAnchor="middle"
          >
            {item.label}
          </text>
        </g>
      ));

  return (
    <div className="rt-canvas-shell">
      <div className="rt-canvas-toolbar">
        <div className="rt-actions" style={{ gap: 4 }}>
          <input
            className="rt-input"
            style={{ width: 140, height: 28, padding: '0 8px', fontSize: 12 }}
            placeholder="Filter nodes"
            aria-label="Filter dependency map nodes"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          {(['ALL', 'PACKAGE', 'SERVICE', 'GOVERNANCE'] as CategoryFilter[]).map((f) => (
            <button
              key={f}
              type="button"
              className={`rt-pill-btn ${categoryFilter === f ? 'rt-pill-btn-active' : ''}`}
              onClick={() => setCategoryFilter(f)}
            >
              {f === 'ALL' && 'All'}
              {f === 'PACKAGE' && 'Packages'}
              {f === 'SERVICE' && 'Services'}
              {f === 'GOVERNANCE' && 'Jira & Docs'}
            </button>
          ))}
        </div>

        <div className="rt-actions" style={{ gap: 4 }}>
          <button
            type="button"
            className={`rt-pill-btn ${traceSelectedOnly ? 'rt-pill-btn-active' : ''}`}
            title="Dim unrelated branches to isolate the active node dependencies"
            onClick={() => setTraceSelectedOnly((prev) => !prev)}
          >
            {traceSelectedOnly ? 'Active path' : 'Isolate path'}
          </button>
          <button
            type="button"
            className="rt-icon-btn"
            aria-label="Zoom out dependency map"
            onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.1).toFixed(2))))}
          >
            -
          </button>
          <span className="rt-mono-chip" style={{ minWidth: 44, textAlign: 'center' }}>
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            className="rt-icon-btn"
            aria-label="Zoom in dependency map"
            onClick={() => setZoom((z) => Math.min(1.35, Number((z + 0.1).toFixed(2))))}
          >
            +
          </button>
          <button
            type="button"
            className="rt-icon-btn"
            onClick={() => {
              setZoom(1);
              setSearchQuery('');
              setCategoryFilter('ALL');
              setTraceSelectedOnly(false);
              setExpandedHops({});
              if (wrapRef.current) {
                const prefersReducedMotion =
                  typeof window !== 'undefined' &&
                  typeof window.matchMedia === 'function' &&
                  window.matchMedia('(prefers-reduced-motion: reduce)').matches;
                wrapRef.current.scrollTo({
                  left: 0,
                  top: 0,
                  behavior: prefersReducedMotion ? 'auto' : 'smooth',
                });
              }
            }}
          >
            Reset
          </button>
        </div>
      </div>

      {(truncated || canvasNodesTruncated) && (
        <div
          className="rt-banner rt-banner-warning"
          role="status"
          style={{ margin: '10px 12px 0', borderRadius: 6, padding: '8px 12px', fontSize: 12 }}
        >
          <strong>Partial dependency graph:</strong>{' '}
          {truncated
            ? `Traversal stopped at ${truncationReason ?? 'graph depth/size limit'}; downstream links beyond this boundary were not inspected and release gates fail closed.`
            : ''}{' '}
          {canvasNodesTruncated
            ? `Canvas displays ${MAX_CANVAS_NODES} of ${nodes.length} traced nodes.`
            : ''}
        </div>
      )}

      <div
        ref={wrapRef}
        className="rt-canvas-wrap"
        style={{ cursor: dragging ? 'grabbing' : 'grab', userSelect: dragging ? 'none' : undefined }}
        onMouseDown={(e) => {
          if ((e.target as HTMLElement)?.closest('[role="button"]') || !wrapRef.current) {
            return;
          }
          setDragging(true);
          dragOriginRef.current = {
            startX: e.clientX,
            startY: e.clientY,
            scrollLeft: wrapRef.current.scrollLeft,
            scrollTop: wrapRef.current.scrollTop,
          };
        }}
        onMouseMove={(e) => {
          if (!dragging || !dragOriginRef.current || !wrapRef.current) return;
          wrapRef.current.scrollLeft = dragOriginRef.current.scrollLeft - (e.clientX - dragOriginRef.current.startX);
          wrapRef.current.scrollTop = dragOriginRef.current.scrollTop - (e.clientY - dragOriginRef.current.startY);
        }}
        onMouseUp={() => {
          setDragging(false);
          dragOriginRef.current = null;
        }}
        onMouseLeave={() => {
          if (dragging) {
            setDragging(false);
            dragOriginRef.current = null;
          }
        }}
      >
        <svg
          width={Math.round(svgWidth * zoom)}
          height={Math.round(svgHeight * zoom)}
          viewBox={`0 0 ${svgWidth} ${svgHeight}`}
          role="img"
          aria-label="Service and Package Dependency Graph"
        >
          <defs>
            <filter id="rt-node-shadow" x="-6%" y="-10%" width="112%" height="128%">
              <feDropShadow dx="0" dy="1" stdDeviation="2" floodColor="#0f172a" floodOpacity="0.05" />
            </filter>
            <marker id="rt-arrow-active" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
              <polygon points="0 0, 7 3, 0 6" fill="#0C66E4" />
            </marker>
            <marker id="rt-arrow-danger" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
              <polygon points="0 0, 7 3, 0 6" fill="#C9372C" />
            </marker>
            <marker id="rt-arrow-muted" markerWidth="6" markerHeight="5" refX="5" refY="2.5" orient="auto">
              <polygon points="0 0, 6 2.5, 0 5" fill="#94a3b8" />
            </marker>
          </defs>

          {hops.map((hop, col) => (
            <text
              key={`hdr-${hop}`}
              x={16 + col * COL_GAP}
              y={22}
              fontSize="12"
              fontWeight="500"
              fill="#64748b"
            >
              {hopHeading(hop)}
            </text>
          ))}

          {renderEdgePaths(false)}
          {renderEdgePaths(true)}

          {Array.from(positioned.values()).map((node) => {
            const isSelected = node.id === selectedNodeId;
            const isHovered = node.id === hoveredNodeId;
            const matchesQuery =
              !queryLower ||
              node.label.toLowerCase().includes(queryLower) ||
              node.category.toLowerCase().includes(queryLower) ||
              node.status.toLowerCase().includes(queryLower);
            const matchesCat = matchesCategoryFilter(node, categoryFilter);
            const inConnectedPath = connectedIds.has(node.id);
            const pathIsolated = (hoveredNodeId !== null || traceSelectedOnly) && !inConnectedPath;
            const dimmed = (!matchesQuery || !matchesCat) || pathIsolated;
            const accent = statusStroke(node.status);
            const isQuarantinedOrigin = node.hop === 0 && node.status === 'QUARANTINED';

            const handleArrowNav = (e: React.KeyboardEvent<SVGGElement>) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onSelectNode(node.id);
                return;
              }
              if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                e.preventDefault();
                const delta = e.key === 'ArrowRight' ? 1 : -1;
                const next = nodes.find((candidate) => candidate.hop === node.hop + delta);
                if (next) onSelectNode(next.id);
                return;
              }
              if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                const sameHop = nodes.filter((candidate) => candidate.hop === node.hop);
                const idx = sameHop.findIndex((candidate) => candidate.id === node.id);
                if (idx >= 0 && sameHop.length > 1) {
                  const nextIdx = (idx + (e.key === 'ArrowDown' ? 1 : sameHop.length - 1)) % sameHop.length;
                  onSelectNode(sameHop[nextIdx].id);
                }
              }
            };

            return (
              <g
                key={node.id}
                transform={`translate(${node.x}, ${node.y})`}
                role="button"
                tabIndex={0}
                aria-label={`${CATEGORY_LABELS[node.category] ?? node.category}: ${node.label} (${formatNodeMeta(node.status)})`}
                onClick={() => onSelectNode(node.id)}
                onDoubleClick={() => {
                  if (node.category === 'LOT' && onPivotLot) {
                    onPivotLot(node.id);
                  } else if ((node.category === 'JIRA_ISSUE' || node.category === 'CONFLUENCE_SOP') && onOpenNode) {
                    onOpenNode(node.id);
                  }
                }}
                onMouseEnter={() => setHoveredNodeId(node.id)}
                onMouseLeave={() => setHoveredNodeId(null)}
                onKeyDown={handleArrowNav}
                style={{
                  cursor: 'pointer',
                  opacity: dimmed ? 0.34 : 1,
                  transition: 'opacity 0.16s ease',
                }}
              >
                <rect
                  width={NODE_W}
                  height={NODE_H}
                  rx={8}
                  fill={isSelected ? '#eaf2ff' : isQuarantinedOrigin ? '#fef2f2' : '#ffffff'}
                  stroke={
                    isSelected || isHovered
                      ? '#0052cc'
                      : isQuarantinedOrigin
                        ? 'rgba(220, 38, 38, 0.35)'
                        : 'rgba(15, 23, 42, 0.12)'
                  }
                  strokeWidth={isSelected ? 1.75 : isHovered ? 1.5 : 1}
                  filter="url(#rt-node-shadow)"
                />
                <rect x={0} y={0} width={4} height={NODE_H} rx={2} fill={accent} />
                <g transform="translate(13, 12)" fill="none" stroke={accent} strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round">
                  {node.category === 'SUPPLIER' && (
                    <>
                      <rect x={1} y={1} width={10} height={4} rx={1} />
                      <rect x={1} y={7} width={10} height={4} rx={1} />
                    </>
                  )}
                  {node.category === 'LOT' && (
                    <polygon points="6,1 11,3.5 11,8.5 6,11 1,8.5 1,3.5" />
                  )}
                  {node.category === 'ASSEMBLY' && (
                    <>
                      <polyline points="1,4 6,1.5 11,4 6,6.5 1,4" />
                      <polyline points="1,8 6,10.5 11,8" />
                    </>
                  )}
                  {node.category === 'JIRA_ISSUE' && (
                    <>
                      <rect x={1.5} y={1.5} width={9} height={9} rx={1.5} />
                      <polyline points="3.5,6 5.3,7.8 8.7,4.2" />
                    </>
                  )}
                  {node.category === 'CONFLUENCE_SOP' && (
                    <>
                      <rect x={2} y={1} width={8} height={10} rx={1} />
                      <line x1={4} y1={4.5} x2={8} y2={4.5} />
                      <line x1={4} y1={7.5} x2={7} y2={7.5} />
                    </>
                  )}
                  {node.category === 'ATLASSIAN_GOAL' && (
                    <>
                      <circle cx={6} cy={6} r={4.5} />
                      <circle cx={6} cy={6} r={1.6} fill={accent} />
                    </>
                  )}
                </g>
                <text x={30} y={22} fontSize="11" fontWeight="500" fill="#64748b">
                  {CATEGORY_LABELS[node.category] ?? node.category} · {formatNodeMeta(node.status)}
                </text>
                <text x={14} y={46} fontSize="13" fontWeight="500" fill="#0f172a">
                  {node.label.length > 22 ? `${node.label.slice(0, 21)}...` : node.label}
                </text>
              </g>
            );
          })}

          {renderActiveEdgeLabels()}

          {hops.map((hop, col) => {
            const extraCount = hiddenCounts.get(hop);
            const isExpanded = Boolean(expandedHops[hop]);
            if (!extraCount && !isExpanded) return null;
            const visibleCount = Array.from(positioned.values()).filter((n) => n.hop === hop).length;
            const yPos = TOP_PAD + visibleCount * ROW_GAP - 6;
            return (
              <g
                key={`expand-${hop}`}
                transform={`translate(${20 + col * COL_GAP}, ${yPos})`}
                role="button"
                tabIndex={0}
                aria-label={isExpanded ? `Collapse extra nodes in Level ${hop}` : `Show ${extraCount} more nodes in Level ${hop}`}
                style={{ cursor: 'pointer' }}
                onClick={() => setExpandedHops((prev) => ({ ...prev, [hop]: !prev[hop] }))}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setExpandedHops((prev) => ({ ...prev, [hop]: !prev[hop] }));
                  }
                }}
              >
                <rect x={0} y={0} width={NODE_W} height={26} rx={4} fill="#e9f2ff" stroke="rgba(0, 82, 204, 0.3)" />
                <text x={NODE_W / 2} y={17} fontSize="11" fontWeight="600" fill="#0052cc" textAnchor="middle">
                  {isExpanded ? 'Collapse Extra Nodes' : `+${extraCount} More in Level ${hop}`}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};
