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

const NODE_W = 228;
const NODE_H = 64;
const COL_GAP = 300;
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
  return val.replace(/_/g, ' ');
}

function statusStroke(status: string): string {
  if (status === 'QUARANTINED') {
    return '#ff3b30';
  }
  if (status === 'AT_RISK') {
    return '#ff9500';
  }
  if (status === 'CLEARED' || status === 'APPROVED') {
    return '#248a3d';
  }
  return '#007aff';
}

function hopHeading(hop: number): string {
  if (hop === 0) return 'Hop 0 · Origin Lot';
  if (hop === 1) return 'Hop 1 · Direct Impact';
  if (hop === 2) return 'Hop 2 · Assemblies & SOPs';
  return `Hop ${hop} · Governance`;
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

  const renderEdges = (activeOnly: boolean) =>
    edges.map((edge, idx) => {
      const src = positioned.get(edge.sourceId);
      const dst = positioned.get(edge.targetId);
      if (!src || !dst) return null;

      const isActive = edge.sourceId === selectedNodeId || edge.targetId === selectedNodeId;
      if (isActive !== activeOnly) return null;

      const forward = dst.x >= src.x;
      const x1 = forward ? src.x + NODE_W : src.x;
      const y1 = src.y + NODE_H / 2;
      const x2 = forward ? dst.x : dst.x + NODE_W;
      const y2 = dst.y + NODE_H / 2;
      const curveOffset = ((idx % 3) - 1) * 18;
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2 + curveOffset;
      const t = 0.34 + (idx % 3) * 0.16;
      const omt = 1 - t;
      const lx = omt * omt * x1 + 2 * omt * t * mx + t * t * x2;
      const ly = omt * omt * y1 + 2 * omt * t * my + t * t * y2;
      const label = SHORT_REL[edge.relation] ?? edge.relation;

      const isDanger = src.status === 'QUARANTINED' || dst.status === 'QUARANTINED';
      const markerEnd = isActive
        ? isDanger
          ? 'url(#rt-arrow-danger)'
          : 'url(#rt-arrow-active)'
        : 'url(#rt-arrow-muted)';

      return (
        <g key={`${edge.sourceId}-${edge.targetId}-${idx}`}>
          <path
            d={`M ${x1} ${y1} Q ${mx} ${my}, ${x2} ${y2}`}
            fill="none"
            className={isActive && isDanger ? 'rt-edge-pulse' : undefined}
            stroke={isActive ? (isDanger ? '#ff3b30' : '#007aff') : '#c7c7cc'}
            strokeWidth={isActive ? 2.2 : 1.25}
            opacity={isActive ? 0.96 : 0.55}
            markerEnd={markerEnd}
          />
          {isActive && (
            <g transform={`translate(${lx.toFixed(1)}, ${ly.toFixed(1)})`}>
              <rect
                x={-42}
                y={-10}
                width={84}
                height={20}
                rx={10}
                fill="#ffffff"
                stroke={isDanger ? 'rgba(255,59,48,0.35)' : 'rgba(0,122,255,0.35)'}
              />
              <text
                y={3.5}
                fontSize="9.5"
                fontWeight="600"
                fill={isDanger ? '#b71c1c' : '#0051a8'}
                textAnchor="middle"
              >
                {label}
              </text>
            </g>
          )}
        </g>
      );
    });

  return (
    <div className="rt-canvas-wrap">
      <svg width={svgWidth} height={svgHeight} role="img" aria-label="Blast Radius Dependency Graph">
        <defs>
          <filter id="rt-apple-shadow" x="-6%" y="-10%" width="112%" height="128%">
            <feDropShadow dx="0" dy="1.5" stdDeviation="2.5" floodColor="#000000" floodOpacity="0.06" />
          </filter>
          <marker id="rt-arrow-active" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#007aff" />
          </marker>
          <marker id="rt-arrow-danger" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#ff3b30" />
          </marker>
          <marker id="rt-arrow-muted" markerWidth="7" markerHeight="5" refX="6" refY="2.5" orient="auto">
            <polygon points="0 0, 7 2.5, 0 5" fill="#c7c7cc" />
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

        {renderEdges(false)}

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
              {isQuarantinedOrigin && (
                <rect
                  x={-4}
                  y={-4}
                  width={NODE_W + 8}
                  height={NODE_H + 8}
                  rx={12}
                  fill="none"
                  stroke="#ff3b30"
                  strokeWidth={1.5}
                  strokeDasharray="4 3"
                  opacity={0.75}
                />
              )}
              <rect
                width={NODE_W}
                height={NODE_H}
                rx={10}
                fill={isSelected ? '#f0f7ff' : '#ffffff'}
                stroke={isSelected ? '#007aff' : '#e5e5ea'}
                strokeWidth={isSelected ? 1.8 : 1}
                filter="url(#rt-apple-shadow)"
              />
              <rect x={6} y={10} width={4} height={NODE_H - 20} rx={2} fill={accent} />
              <text x={18} y={22} fontSize="9.5" fontWeight="600" letterSpacing="0.03em" fill="#6e6e73">
                {CATEGORY_LABELS[node.category] ?? node.category} · {formatNodeMeta(node.status)}
              </text>
              <text x={18} y={43} fontSize="12.5" fontWeight="600" fill="#1d1d1f">
                {node.label.length > 25 ? `${node.label.slice(0, 24)}...` : node.label}
              </text>
            </g>
          );
        })}

        {renderEdges(true)}
      </svg>
    </div>
  );
};
