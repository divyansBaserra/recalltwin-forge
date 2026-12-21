import React, { useState } from 'react';
import { ExposureCurvePoint, FmeaTelemetry } from '../types';

interface Props {
  points: ExposureCurvePoint[];
  delayDays: number;
  scopePct: number;
  breakevenDelayDay: number;
  fmea: FmeaTelemetry;
}

interface Coord {
  x: number;
  y: number;
}

function interpolateMetric(
  points: ExposureCurvePoint[],
  day: number,
  key: keyof Omit<ExposureCurvePoint, 'day'>,
): number {
  if (points.length === 0) return 0;
  if (day <= points[0].day) return points[0][key];
  const last = points[points.length - 1];
  if (day >= last.day) return last[key];

  for (let i = 1; i < points.length; i += 1) {
    const prev = points[i - 1];
    const curr = points[i];
    if (day <= curr.day) {
      const ratio = (day - prev.day) / Math.max(1, curr.day - prev.day);
      return Math.round(prev[key] + (curr[key] - prev[key]) * ratio);
    }
  }
  return last[key];
}

function computeNiceAxis(rawMax: number): { axisMax: number; ticks: number[] } {
  const safeMax = Math.max(10_000, rawMax * 1.1);
  const roughStep = safeMax / 4;
  const magnitude = Math.pow(10, Math.floor(Math.log10(roughStep)));
  const norm = roughStep / magnitude;
  const niceFactor = norm <= 1.2 ? 1 : norm <= 2.5 ? 2 : norm <= 5 ? 5 : 10;
  const step = niceFactor * magnitude;
  const axisMax = Math.ceil(safeMax / step) * step;
  const tickCount = Math.max(2, Math.round(axisMax / step));
  const ticks: number[] = [];
  for (let i = 0; i <= tickCount; i += 1) {
    ticks.push(Math.round(i * step));
  }
  return { axisMax, ticks };
}

/**
 * Fritsch-Carlson monotone cubic spline for smooth non-overshooting curves.
 */
function toMonotonePath(coords: Coord[]): string {
  if (coords.length === 0) return '';
  if (coords.length === 1) return `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`;
  if (coords.length === 2) {
    return `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)} L ${coords[1].x.toFixed(1)} ${coords[1].y.toFixed(1)}`;
  }

  const n = coords.length;
  const dx: number[] = [];
  const secants: number[] = [];
  for (let i = 0; i < n - 1; i += 1) {
    const deltaX = Math.max(0.001, coords[i + 1].x - coords[i].x);
    const deltaY = coords[i + 1].y - coords[i].y;
    dx.push(deltaX);
    secants.push(deltaY / deltaX);
  }

  const tangents: number[] = new Array<number>(n).fill(0);
  tangents[0] = secants[0];
  tangents[n - 1] = secants[n - 2];
  for (let i = 1; i < n - 1; i += 1) {
    tangents[i] = secants[i - 1] * secants[i] <= 0 ? 0 : (secants[i - 1] + secants[i]) / 2;
  }

  for (let i = 0; i < n - 1; i += 1) {
    if (Math.abs(secants[i]) < 1e-6) {
      tangents[i] = 0;
      tangents[i + 1] = 0;
      continue;
    }
    const alpha = tangents[i] / secants[i];
    const beta = tangents[i + 1] / secants[i];
    const mag = Math.hypot(alpha, beta);
    if (mag > 3) {
      const scale = 3 / mag;
      tangents[i] = scale * alpha * secants[i];
      tangents[i + 1] = scale * beta * secants[i];
    }
  }

  const parts: string[] = [`M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`];
  for (let i = 0; i < n - 1; i += 1) {
    const h = dx[i];
    const c1x = coords[i].x + h / 3;
    const c1y = coords[i].y + (tangents[i] * h) / 3;
    const c2x = coords[i + 1].x - h / 3;
    const c2y = coords[i + 1].y - (tangents[i + 1] * h) / 3;
    parts.push(
      `C ${c1x.toFixed(1)} ${c1y.toFixed(1)}, ${c2x.toFixed(1)} ${c2y.toFixed(1)}, ${coords[i + 1].x.toFixed(1)} ${coords[i + 1].y.toFixed(1)}`,
    );
  }
  return parts.join(' ');
}

function formatAxisUsd(usd: number): string {
  if (usd === 0) return '$0';
  if (usd >= 1_000_000) return `$${(usd / 1_000_000).toFixed(1)}M`;
  if (usd >= 1_000) return `$${Math.round(usd / 1_000)}k`;
  return `$${usd}`;
}

export const PrecisionExposureChart: React.FC<Props> = ({
  points,
  delayDays,
  scopePct,
  breakevenDelayDay,
  fmea,
}) => {
  const [hoverDay, setHoverDay] = useState<number | null>(null);
  if (points.length < 2) return null;

  const activeDay = hoverDay ?? delayDays;
  const width = 760;
  const height = 248;
  const padL = 54;
  const padR = 18;
  const padT = 14;
  const padB = 34;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;
  const baseY = padT + innerH;

  const rawMax = Math.max(1, ...points.map((p) => Math.max(p.delayedUsd, p.quarantineUsd, p.rerouteUsd)));
  const { axisMax, ticks } = computeNiceAxis(rawMax);
  const xForDay = (d: number) => padL + (Math.min(30, Math.max(0, d)) / 30) * innerW;
  const yForUsd = (usd: number) => padT + innerH - (Math.max(0, usd) / axisMax) * innerH;

  const delayedCoords = points.map((p) => ({ x: xForDay(p.day), y: yForUsd(p.delayedUsd) }));
  const quarantineCoords = points.map((p) => ({ x: xForDay(p.day), y: yForUsd(p.quarantineUsd) }));
  const rerouteCoords = points.map((p) => ({ x: xForDay(p.day), y: yForUsd(p.rerouteUsd) }));

  const delayedPath = toMonotonePath(delayedCoords);
  const quarantinePath = toMonotonePath(quarantineCoords);
  const reroutePath = toMonotonePath(rerouteCoords);
  const rerouteArea = `${reroutePath} L ${rerouteCoords[rerouteCoords.length - 1].x.toFixed(1)} ${baseY.toFixed(1)} L ${rerouteCoords[0].x.toFixed(1)} ${baseY.toFixed(1)} Z`;

  const cursorX = xForDay(activeDay);
  const delayedAtDay = interpolateMetric(points, activeDay, 'delayedUsd');
  const quarantineAtDay = interpolateMetric(points, activeDay, 'quarantineUsd');
  const rerouteAtDay = interpolateMetric(points, activeDay, 'rerouteUsd');
  const netSavedAtDay = Math.max(0, delayedAtDay - rerouteAtDay);

  const scrapAtDay = interpolateMetric(points, activeDay, 'componentScrapUsd');
  const wipAtDay = interpolateMetric(points, activeDay, 'wipLineHoldUsd');
  const fieldAtDay = interpolateMetric(points, activeDay, 'fieldEscapeUsd');
  const compTotal = Math.max(1, scrapAtDay + wipAtDay + fieldAtDay);
  const scrapPct = Math.round((scrapAtDay / compTotal) * 100);
  const wipPct = Math.round((wipAtDay / compTotal) * 100);
  const fieldPct = Math.max(0, 100 - scrapPct - wipPct);

  const tipW = 166;
  const tipH = 74;
  const tipX = cursorX + tipW + 16 > width - padR ? cursorX - tipW - 10 : cursorX + 10;
  const tipY = padT + 6;

  function handlePointerMove(evt: React.MouseEvent<SVGSVGElement>) {
    const rect = evt.currentTarget.getBoundingClientRect();
    if (rect.width <= 0) return;
    const svgX = ((evt.clientX - rect.left) / rect.width) * width;
    const rawDay = Math.round(((svgX - padL) / innerW) * 30);
    setHoverDay(Math.max(0, Math.min(30, rawDay)));
  }

  return (
    <div style={{ marginTop: 16, paddingTop: 16, borderTop: '1px solid var(--rt-border)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', flexWrap: 'wrap', gap: 12, marginBottom: 12 }}>
        <div>
          <div style={{ fontSize: 15, fontWeight: 500, color: 'var(--rt-ink)' }}>
            Modeled financial exposure over 30 days
          </div>
          <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', marginTop: 4, fontVariantNumeric: 'tabular-nums' }}>
            Scope {scopePct}% · Break-even day {breakevenDelayDay} · Net savings at day {activeDay}:{' '}
            <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>${netSavedAtDay.toLocaleString()}</span>
          </div>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, fontSize: 12, color: 'var(--rt-ink-subtle)', fontVariantNumeric: 'tabular-nums' }}>
          <span>Single-source dependency risk <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{fmea.spofRiskPct}%</span></span>
          <span>·</span>
          <span>
            {fmea.hasQualifiedBackup ? (
              <>Fallback buffer <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{fmea.bufferHours}h</span></>
            ) : (
              'No qualified backup source'
            )}
          </span>
          {fmea.capacityShortfallUnits > 0 && (
            <>
              <span>·</span>
              <span style={{ color: 'var(--rt-danger-ink)', fontWeight: 500 }}>Capacity gap {fmea.capacityShortfallUnits}/wk</span>
            </>
          )}
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Projected cost over time comparison chart"
        onMouseMove={handlePointerMove}
        onMouseLeave={() => setHoverDay(null)}
        style={{
          width: '100%',
          height: 'auto',
          display: 'block',
          cursor: 'crosshair',
        }}
      >
        <defs>
          <linearGradient id="rtBackupArea" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#16a34a" stopOpacity="0.09" />
            <stop offset="100%" stopColor="#16a34a" stopOpacity="0.00" />
          </linearGradient>
        </defs>

        {/* Horizontal Gridlines & Y-Axis Ticks */}
        {ticks.map((tickVal) => {
          const y = yForUsd(tickVal);
          return (
            <g key={tickVal}>
              <line
                x1={padL}
                y1={y}
                x2={width - padR}
                y2={y}
                stroke={tickVal === 0 ? 'rgba(15, 23, 42, 0.16)' : 'rgba(15, 23, 42, 0.06)'}
                strokeWidth="1"
              />
              <text
                x={padL - 8}
                y={y + 4}
                textAnchor="end"
                fontSize="11"
                fill="#526074"
                style={{ fontVariantNumeric: 'tabular-nums' }}
              >
                {formatAxisUsd(tickVal)}
              </text>
            </g>
          );
        })}

        {/* Left Y-Axis Spine */}
        <line x1={padL} y1={padT} x2={padL} y2={baseY} stroke="rgba(15, 23, 42, 0.14)" strokeWidth="1" />

        {/* X-Axis Horizon Ticks */}
        {points.map((p) => {
          const x = xForDay(p.day);
          const isFocused = p.day === activeDay;
          return (
            <g key={p.day}>
              <line x1={x} y1={baseY} x2={x} y2={baseY + 4} stroke="rgba(15, 23, 42, 0.2)" strokeWidth="1" />
              <text
                x={x}
                y={height - 10}
                textAnchor="middle"
                fontSize="11"
                fontWeight={isFocused ? '500' : '400'}
                fill={isFocused ? '#0f172a' : '#526074'}
                style={{ fontVariantNumeric: 'tabular-nums' }}
              >
                D{p.day}
              </text>
            </g>
          );
        })}

        {/* Backup Savings Area + Series Curves */}
        <path d={rerouteArea} fill="url(#rtBackupArea)" />
        <path d={delayedPath} fill="none" stroke="#dc2626" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
        <path d={quarantinePath} fill="none" stroke="#0052cc" strokeWidth="1.5" strokeDasharray="4 3" strokeLinecap="round" />
        <path d={reroutePath} fill="none" stroke="#16a34a" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />

        {/* Plotted Sample Markers */}
        {points.map((p) => (
          <g key={`pts-${p.day}`}>
            <circle cx={xForDay(p.day)} cy={yForUsd(p.delayedUsd)} r="2.2" fill="#dc2626" />
            <circle cx={xForDay(p.day)} cy={yForUsd(p.quarantineUsd)} r="2" fill="#0052cc" />
            <circle cx={xForDay(p.day)} cy={yForUsd(p.rerouteUsd)} r="2.2" fill="#16a34a" />
          </g>
        ))}

        {/* Vertical Crosshair Scrubber */}
        <line x1={cursorX} y1={padT} x2={cursorX} y2={baseY} stroke="rgba(15, 23, 42, 0.22)" strokeWidth="1" />
        <circle cx={cursorX} cy={yForUsd(delayedAtDay)} r="3.6" fill="#dc2626" stroke="#ffffff" strokeWidth="1.5" />
        <circle cx={cursorX} cy={yForUsd(quarantineAtDay)} r="3.4" fill="#0052cc" stroke="#ffffff" strokeWidth="1.5" />
        <circle cx={cursorX} cy={yForUsd(rerouteAtDay)} r="3.6" fill="#16a34a" stroke="#ffffff" strokeWidth="1.5" />

        {/* Clean Architectural White Paper Tooltip on Hover Only */}
        {hoverDay !== null && (
          <g transform={`translate(${tipX.toFixed(1)}, ${tipY.toFixed(1)})`}>
            <rect
              width={tipW}
              height={tipH}
              rx="8"
              fill="#ffffff"
              stroke="rgba(15, 23, 42, 0.14)"
              strokeWidth="1"
            />
            <text x="12" y="18" fontSize="11" fontWeight="500" fill="#0f172a">
              Day {activeDay} exposure
            </text>
            <text x="12" y="34" fontSize="11" fill="#475569" style={{ fontVariantNumeric: 'tabular-nums' }}>
              Wait for update: ${delayedAtDay.toLocaleString()}
            </text>
            <text x="12" y="50" fontSize="11" fill="#475569" style={{ fontVariantNumeric: 'tabular-nums' }}>
              Hold deployments: ${quarantineAtDay.toLocaleString()}
            </text>
            <text x="12" y="66" fontSize="11" fontWeight="500" fill="#15803d" style={{ fontVariantNumeric: 'tabular-nums' }}>
              Use backup source: ${rerouteAtDay.toLocaleString()}
            </text>
          </g>
        )}
      </svg>

      {/* Series Legend + Clean Engineering Readout Strip */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 12,
          marginTop: 8,
          paddingTop: 12,
          borderTop: '1px solid var(--rt-border)',
          fontSize: 12,
          color: 'var(--rt-ink-subtle)',
          fontVariantNumeric: 'tabular-nums',
        }}
      >
        <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <span style={{ width: 12, height: 2, background: '#dc2626', display: 'inline-block' }} />
            Wait for update (${delayedAtDay.toLocaleString()})
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <span style={{ width: 12, height: 0, borderTop: '2px dashed #0052cc', display: 'inline-block' }} />
            Hold deployments (${quarantineAtDay.toLocaleString()})
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <span style={{ width: 12, height: 2, background: '#16a34a', display: 'inline-block' }} />
            Use backup source (${rerouteAtDay.toLocaleString()})
          </span>
        </div>

        <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>
          Modeled Day {activeDay} breakdown: Replacement ${scrapAtDay.toLocaleString()} ({scrapPct}%) · Hold ${wipAtDay.toLocaleString()} ({wipPct}%) · Service impact ${fieldAtDay.toLocaleString()} ({fieldPct}%)
        </div>
      </div>
    </div>
  );
};
