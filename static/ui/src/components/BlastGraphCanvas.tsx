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

const NODE_W = 224;
const NODE_H = 62;
const COL_GAP = 296;
const ROW_GAP = 98;
const TOP_PAD = 42;

const SHORT_REL: Record<string, string> = {
  SUPPLIES: 'SUPPLIES',
  INSTALLED_IN: 'INSTALLED IN',
  GOVERNED_BY_SOP: 'SOP',
  TRACKED_IN_JIRA: 'JIRA CAPA',
  BLOCKS_GOAL: 'BLOCKS GOAL',
};

function statusStroke(status: string): string {
  if (status === 'QUARANTINED') {
    return '#de350b';
  }
  if (status === 'AT_RISK') {
    return '#ff8b00';
  }
  if (status === 'CLEARED' || status === 'APPROVED') {
    return '#006644';
  }
  return '#0052cc';
}

function hopHeading(hop: number): string {
  if (hop === 0) return 'Hop 0: Origin Lot';
  if (hop === 1) return 'Hop 1: Direct Impact';
  if (hop === 2) return 'Hop 2: Assemblies & SOPs';
  return `Hop ${hop}: Governance`;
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
  const svgHeight = Math.max(270, TOP_PAD + maxRows * ROW_GAP + 24);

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
      const curveOffset = ((idx % 3) - 1) * 16;
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2 + curveOffset;
      const label = SHORT_REL[edge.relation] ?? edge.relation;

      return (
        <g key={`${edge.sourceId}-${edge.targetId}-${idx}`}>
          <path
            d={`M ${x1} ${y1} Q ${mx} ${my}, ${x2} ${y2}`}
            fill="none"
            stroke={isActive ? '#0052cc' : '#b3bac5'}
            strokeWidth={isActive ? 2.2 : 1.25}
            opacity={isActive ? 0.95 : 0.45}
            markerEnd={isActive ? 'url(#rt-arrow-active)' : 'url(#rt-arrow-muted)'}
          />
          {isActive && (
            <g transform={`translate(${mx}, ${my})`}>
              <rect x={-44} y={-9} width={88} height={18} rx={9} fill="#ffffff" stroke="#b3d4ff" />
              <text y={3} fontSize="9.5" fontWeight="700" fill="#0747a6" textAnchor="middle">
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
          <marker id="rt-arrow-active" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#0052cc" />
          </marker>
          <marker id="rt-arrow-muted" markerWidth="7" markerHeight="5" refX="6" refY="2.5" orient="auto">
            <polygon points="0 0, 7 2.5, 0 5" fill="#b3bac5" />
          </marker>
        </defs>

        {hops.map((hop, col) => (
          <text key={`hdr-${hop}`} x={24 + col * COL_GAP} y={22} fontSize="11" fontWeight="700" fill="#5e6c84">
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
              onClick={() => onSelectNode(node.id)}
              style={{ cursor: 'pointer' }}
            >
              {isQuarantinedOrigin && (
                <rect
                  x={-4}
                  y={-4}
                  width={NODE_W + 8}
                  height={NODE_H + 8}
                  rx={8}
                  fill="none"
                  stroke="#de350b"
                  strokeWidth={1.5}
                  strokeDasharray="4 3"
                  opacity={0.75}
                />
              )}
              <rect
                width={NODE_W}
                height={NODE_H}
                rx={6}
                fill={isSelected ? '#deebff' : '#ffffff'}
                stroke={isSelected ? '#0c66e4' : '#dfe1e6'}
                strokeWidth={isSelected ? 2 : 1.2}
              />
              <rect width={5} height={NODE_H} rx={2} fill={accent} />
              <text x={14} y={20} fontSize="9.5" fontWeight="700" fill="#5e6c84">
                {node.category} | {node.status}
              </text>
              <text x={14} y={41} fontSize="12" fontWeight="600" fill="#172b4d">
                {node.label.length > 26 ? `${node.label.slice(0, 25)}...` : node.label}
              </text>
            </g>
          );
        })}

        {renderEdges(true)}
      </svg>
    </div>
  );
};
