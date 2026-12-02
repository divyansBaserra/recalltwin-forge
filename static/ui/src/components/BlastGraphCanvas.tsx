import React from 'react';
import { GraphNodeView, LotEdge } from '../types';

interface Props {
  nodes: GraphNodeView[];
  edges: LotEdge[];
  selectedNodeId: string;
  onSelectNode: (nodeId: string) => void;
}

interface PositionedNode extends GraphNodeView {
  x: number;
  y: number;
}

const NODE_W = 220;
const NODE_H = 64;
const COL_GAP = 320;
const ROW_GAP = 100;
const TOP_PAD = 44;

const SHORT_REL: Record<string, string> = {
  SUPPLIES: 'Supplies',
  INSTALLED_IN: 'Installed In',
  GOVERNED_BY_SOP: 'Governed By',
  TRACKED_IN_JIRA: 'Jira Gate',
  BLOCKS_GOAL: 'Blocks Goal',
};

const CATEGORY_LABELS: Record<string, string> = {
  SUPPLIER: 'Supplier',
  LOT: 'Lot',
  ASSEMBLY: 'Assembly',
  JIRA_ISSUE: 'Jira Issue',
  CONFLUENCE_SOP: 'Confluence SOP',
  ATLASSIAN_GOAL: 'Atlassian Goal',
};

function formatNodeMeta(val: string): string {
  if (val === 'QUARANTINED') return 'Quarantined';
  if (val === 'AT_RISK') return 'At Risk';
  if (val === 'CLEARED') return 'Cleared';
  if (val === 'FDA_21_CFR_820') return 'FDA 21 CFR 820';
  if (val === 'ISO_26262') return 'ISO 26262';
  if (val === 'AS9100') return 'AS9100';
  if (val === 'TIER_1') return 'Tier 1';
  if (val === 'TIER_2') return 'Tier 2';
  if (val === 'ON_TRACK') return 'On Track';
  if (val === 'APPROVED') return 'Approved';
  if (val === 'IN_PROGRESS') return 'In Progress';
  return val.replace(/_/g, ' ');
}

function statusStroke(status: string): string {
  if (status === 'QUARANTINED') {
    return '#c9372c';
  }
  if (status === 'AT_RISK') {
    return '#cf9f02';
  }
  if (status === 'CLEARED' || status === 'APPROVED') {
    return '#1f845a';
  }
  return '#0c66e4';
}

function hopHeading(hop: number): string {
  if (hop === 0) return 'Level 0 · Source Lot';
  if (hop === 1) return 'Level 1 · Affected Products';
  if (hop === 2) return 'Level 2 · SOPs & Goals';
  return `Level ${hop} · Governance`;
}

export const BlastGraphCanvas: React.FC<Props> = ({ nodes, edges, selectedNodeId, onSelectNode }) => {
  const byHop = new Map<number, GraphNodeView[]>();
  for (const node of nodes.slice(0, 32)) {
    const bucket = byHop.get(node.hop) ?? [];
    bucket.push(node);
    byHop.set(node.hop, bucket);
  }

  const hops = Array.from(byHop.keys()).sort((a, b) => a - b);
  const positioned = new Map<string, PositionedNode>();
  let maxRows = 1;

  for (let col = 0; col < hops.length; col += 1) {
    const group = byHop.get(hops[col]) ?? [];
    maxRows = Math.max(maxRows, group.length);
    for (let row = 0; row < group.length; row += 1) {
      positioned.set(group[row].id, {
        ...group[row],
        x: 20 + col * COL_GAP,
        y: TOP_PAD + row * ROW_GAP,
      });
    }
  }

  const svgWidth = Math.max(660, hops.length * COL_GAP + 20);
  const svgHeight = Math.max(274, TOP_PAD + maxRows * ROW_GAP + 24);

  const computeEdgeGeometry = (edge: LotEdge) => {
    const src = positioned.get(edge.sourceId);
    const dst = positioned.get(edge.targetId);
    if (!src || !dst) return null;

    const isActive = edge.sourceId === selectedNodeId || edge.targetId === selectedNodeId;
    const isDanger = src.status === 'QUARANTINED' || dst.status === 'QUARANTINED';
    const forward = dst.x >= src.x;
    const x1 = forward ? src.x + NODE_W : src.x;
    const y1 = src.y + NODE_H / 2;
    const x2 = forward ? dst.x : dst.x + NODE_W;
    const y2 = dst.y + NODE_H / 2;
    const handle = Math.max(48, Math.abs(x2 - x1) * 0.54);
    const c1x = x1 + (forward ? handle : -handle);
    const c2x = x2 - (forward ? handle : -handle);
    const d = `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`;

    const t = 0.72;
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
  };

  const edgeItems = edges
    .map(computeEdgeGeometry)
    .filter((item): item is NonNullable<ReturnType<typeof computeEdgeGeometry>> => item !== null);

  const renderEdgePaths = (activeOnly: boolean) =>
    edgeItems
      .filter((item) => item.isActive === activeOnly)
      .map((item, idx) => {
        const stroke = item.isActive ? (item.isDanger ? '#d92d20' : '#0071e3') : '#d2d2d7';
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
            strokeWidth={item.isActive ? 1.85 : 1.2}
            strokeLinecap="round"
            opacity={item.isActive ? 0.85 : 0.7}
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
            x={-39}
            y={-10}
            width={78}
            height={20}
            rx={10}
            fill="#ffffff"
            stroke={item.isDanger ? 'rgba(217, 45, 32, 0.25)' : 'rgba(0, 113, 227, 0.25)'}
          />
          <text
            y={3.5}
            fontSize="9.5"
            fontWeight="600"
            fill={item.isDanger ? '#b42318' : '#0051a8'}
            textAnchor="middle"
          >
            {item.label}
          </text>
        </g>
      ));

  return (
    <div className="rt-canvas-wrap">
      <svg width={svgWidth} height={svgHeight} role="img" aria-label="Component Lot Traceability Graph">
        <defs>
          <filter id="rt-node-shadow" x="-6%" y="-10%" width="112%" height="128%">
            <feDropShadow dx="0" dy="1.5" stdDeviation="2.5" floodColor="#000000" floodOpacity="0.06" />
          </filter>
          <marker id="rt-arrow-active" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
            <polygon points="0 0, 7 3, 0 6" fill="#0071e3" />
          </marker>
          <marker id="rt-arrow-danger" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
            <polygon points="0 0, 7 3, 0 6" fill="#d92d20" />
          </marker>
          <marker id="rt-arrow-muted" markerWidth="6" markerHeight="5" refX="5" refY="2.5" orient="auto">
            <polygon points="0 0, 6 2.5, 0 5" fill="#c7c7cc" />
          </marker>
        </defs>

        {hops.map((hop, col) => (
          <text
            key={`hdr-${hop}`}
            x={24 + col * COL_GAP}
            y={22}
            fontSize="10.5"
            fontWeight="600"
            letterSpacing="0.06em"
            fill="#6e6e73"
          >
            {hopHeading(hop).toUpperCase()}
          </text>
        ))}

        {renderEdgePaths(false)}
        {renderEdgePaths(true)}

        {Array.from(positioned.values()).map((node) => {
          const isSelected = node.id === selectedNodeId;
          const accent = statusStroke(node.status);
          const isQuarantinedOrigin = node.hop === 0 && node.status === 'QUARANTINED';
          return (
            <g
              key={node.id}
              transform={`translate(${node.x}, ${node.y})`}
              role="button"
              tabIndex={0}
              aria-label={`${CATEGORY_LABELS[node.category] ?? node.category}: ${node.label} (${formatNodeMeta(node.status)})`}
              onClick={() => onSelectNode(node.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelectNode(node.id);
                }
              }}
              style={{ cursor: 'pointer', outline: 'none' }}
            >
              <rect
                width={NODE_W}
                height={NODE_H}
                rx={12}
                fill={isSelected ? '#f5f9ff' : isQuarantinedOrigin ? '#fffafa' : '#ffffff'}
                stroke={isSelected ? '#0071e3' : isQuarantinedOrigin ? 'rgba(217, 45, 32, 0.35)' : '#e5e5ea'}
                strokeWidth={isSelected ? 1.8 : 1}
                filter="url(#rt-node-shadow)"
              />
              <rect x={7} y={11} width={4} height={NODE_H - 22} rx={2} fill={accent} />
              <text x={19} y={22} fontSize="9.5" fontWeight="600" letterSpacing="0.03em" fill="#6e6e73">
                {CATEGORY_LABELS[node.category] ?? node.category} · {formatNodeMeta(node.status)}
              </text>
              <text x={19} y={43} fontSize="12.5" fontWeight="600" fill="#1d1d1f">
                {node.label.length > 24 ? `${node.label.slice(0, 23)}...` : node.label}
              </text>
            </g>
          );
        })}

        {renderActiveEdgeLabels()}
      </svg>
    </div>
  );
};
