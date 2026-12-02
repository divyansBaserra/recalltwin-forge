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
  const safeMax = Math.max(10_000, rawMax * 1.08);
  const roughStep = safeMax / 3;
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
 * Fritsch-Carlson monotone cubic Hermite spline so curves never kink or overshoot.
 */
function toMonotonePath(coords: Coord[]): string {
  if (coords.length === 0) return '';
  if (coords.length === 1) return `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`;
  if (coords.length === 2) {
    return `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)} L ${coords[1].x.toFixed(1)} ${coords[1].y.toFixed(1)}`;
  }

  const n = coords.length;
  const dx: number[] = [];
  const dy: number[] = [];
  const secants: number[] = [];
  for (let i = 0; i < n - 1; i += 1) {
    const deltaX = Math.max(0.001, coords[i + 1].x - coords[i].x);
    const deltaY = coords[i + 1].y - coords[i].y;
    dx.push(deltaX);
    dy.push(deltaY);
    secants.push(deltaY / deltaX);
  }

  const tangents: number[] = new Array<number>(n).fill(0);
  tangents[0] = secants[0];
  tangents[n - 1] = secants[n - 2];
  for (let i = 1; i < n - 1; i += 1) {
    if (secants[i - 1] * secants[i] <= 0) {
      tangents[i] = 0;
    } else {
      tangents[i] = (secants[i - 1] + secants[i]) / 2;
    }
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

function formatCompactUsd(usd: number): string {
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
  const width = 720;
  const height = 224;
  const padL = 52;
  const padR = 20;
  const padT = 18;
  const padB = 30;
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

  const delayedArea = `${delayedPath} L ${delayedCoords[delayedCoords.length - 1].x.toFixed(1)} ${baseY.toFixed(1)} L ${delayedCoords[0].x.toFixed(1)} ${baseY.toFixed(1)} Z`;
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

  const pillWidth = 178;
  const pillX = cursorX + pillWidth + 18 > width - padR ? cursorX - pillWidth - 10 : cursorX + 10;

  function handlePointerMove(evt: React.MouseEvent<SVGSVGElement>) {
    const rect = evt.currentTarget.getBoundingClientRect();
    if (rect.width <= 0) return;
    const svgX = ((evt.clientX - rect.left) / rect.width) * width;
    const rawDay = Math.round(((svgX - padL) / innerW) * 30);
    setHoverDay(Math.max(0, Math.min(30, rawDay)));
  }

  return (
    <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid rgba(9, 30, 66, 0.08)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10, marginBottom: 10 }}>
        <div>
          <div style={{ fontSize: 14, fontWeight: 700, color: '#172b4d', letterSpacing: '-0.015em' }}>
            Projected Cost Over Time (0–30 Days)
          </div>
          <div style={{ fontSize: 12, color: '#44546f', marginTop: 2, fontVariantNumeric: 'tabular-nums' }}>
            Day {activeDay} ({scopePct}% scope): Delay{' '}
            <strong style={{ color: '#c9372c' }}>{formatCompactUsd(delayedAtDay)}</strong> · Hold{' '}
            <strong style={{ color: '#0052cc' }}>{formatCompactUsd(quarantineAtDay)}</strong> · Backup{' '}
            <strong style={{ color: '#1f845a' }}>{formatCompactUsd(rerouteAtDay)}</strong> · Break-even: Day {breakevenDelayDay}
          </div>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, fontSize: 11.5 }}>
          <span className="rt-mono-chip">Single-Supplier Risk: {fmea.spofRiskPct}%</span>
          <span className="rt-mono-chip">Stock Buffer: {fmea.bufferHours} hrs</span>
          {fmea.capacityShortfallUnits > 0 && (
            <span className="rt-badge rt-badge-AT_RISK">Backup Shortfall: {fmea.capacityShortfallUnits} units/wk</span>
          )}
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Projected Cost Over Time Comparison Chart"
        onMouseMove={handlePointerMove}
        onMouseLeave={() => setHoverDay(null)}
        style={{
          width: '100%',
          height: 'auto',
          display: 'block',
          background: '#ffffff',
          borderRadius: 10,
          border: '1px solid rgba(9, 30, 66, 0.08)',
          cursor: 'crosshair',
        }}
      >
        <defs>
          <linearGradient id="rtDelayedFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#e34935" stopOpacity="0.12" />
            <stop offset="100%" stopColor="#e34935" stopOpacity="0.00" />
          </linearGradient>
          <linearGradient id="rtRerouteFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#1f845a" stopOpacity="0.16" />
            <stop offset="100%" stopColor="#1f845a" stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {ticks.map((tickVal) => {
          const y = yForUsd(tickVal);
          return (
            <g key={tickVal}>
              <line
                x1={padL}
                y1={y}
                x2={width - padR}
                y2={y}
                stroke={tickVal === 0 ? 'rgba(9,30,66,0.12)' : 'rgba(9,30,66,0.06)'}
              />
              <text
                x={padL - 8}
                y={y + 3.5}
                textAnchor="end"
                fontSize="10.5"
                fill="#626f86"
                style={{ fontVariantNumeric: 'tabular-nums' }}
              >
                {formatCompactUsd(tickVal)}
              </text>
            </g>
          );
        })}

        {points.map((p) => (
          <text
            key={p.day}
            x={xForDay(p.day)}
            y={height - 10}
            textAnchor="middle"
            fontSize="10.5"
            fontWeight={p.day === activeDay ? '700' : '500'}
            fill={p.day === activeDay ? '#172b4d' : '#626f86'}
            style={{ fontVariantNumeric: 'tabular-nums' }}
          >
            D{p.day}
          </text>
        ))}

        <path d={delayedArea} fill="url(#rtDelayedFill)" />
        <path d={rerouteArea} fill="url(#rtRerouteFill)" />

        <path d={delayedPath} fill="none" stroke="#e34935" strokeWidth="2.3" strokeLinecap="round" strokeLinejoin="round" />
        <path d={quarantinePath} fill="none" stroke="#0c66e4" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
        <path d={reroutePath} fill="none" stroke="#1f845a" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />

        <line x1={cursorX} y1={padT} x2={cursorX} y2={baseY} stroke="rgba(23, 43, 77, 0.22)" strokeWidth="1" />

        <circle cx={cursorX} cy={yForUsd(delayedAtDay)} r="4.2" fill="#ffffff" stroke="#e34935" strokeWidth="2.4" />
        <circle cx={cursorX} cy={yForUsd(quarantineAtDay)} r="3.8" fill="#ffffff" stroke="#0c66e4" strokeWidth="2.2" />
        <circle cx={cursorX} cy={yForUsd(rerouteAtDay)} r="4.2" fill="#ffffff" stroke="#1f845a" strokeWidth="2.4" />

        <g transform={`translate(${pillX.toFixed(1)}, ${(padT + 4).toFixed(1)})`}>
          <rect
            width={pillWidth}
            height="24"
            rx="12"
            fill="#172b4d"
            fillOpacity="0.92"
          />
          <text
            x={pillWidth / 2}
            y="15.5"
            textAnchor="middle"
            fontSize="10.5"
            fontWeight="600"
            fill="#ffffff"
            style={{ fontVariantNumeric: 'tabular-nums' }}
          >
            Day {activeDay} · Save {formatCompactUsd(netSavedAtDay)}
          </text>
        </g>
      </svg>

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12, marginTop: 10 }}>
        <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', fontSize: 12, color: '#44546f' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center' }}>
            <span className="rt-dot" style={{ background: '#e34935' }} />Delayed Action
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center' }}>
            <span className="rt-dot" style={{ background: '#0c66e4' }} />Immediate Hold
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center' }}>
            <span className="rt-dot" style={{ background: '#1f845a' }} />Backup Supplier
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', fontSize: 11.5, color: '#626f86', fontVariantNumeric: 'tabular-nums' }}>
          <span>Day {activeDay} cost mix:</span>
          <span>Scrap {scrapPct}%</span>
          <span>Line Hold {wipPct}%</span>
          <span>Field Recall {fieldPct}%</span>
        </div>
      </div>

      <div
        aria-hidden="true"
        style={{
          display: 'flex',
          gap: 3,
          height: 5,
          marginTop: 7,
        }}
      >
        <div style={{ width: `${scrapPct}%`, borderRadius: 999, background: '#579dff' }} title={`Scrap ${scrapPct}%`} />
        <div style={{ width: `${wipPct}%`, borderRadius: 999, background: '#f5cd47' }} title={`Line Hold ${wipPct}%`} />
        <div style={{ width: `${fieldPct}%`, borderRadius: 999, background: '#f87168' }} title={`Field Recall ${fieldPct}%`} />
      </div>
    </div>
  );
};
