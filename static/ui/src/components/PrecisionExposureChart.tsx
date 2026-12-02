import React from 'react';
import { ExposureCurvePoint, FmeaTelemetry } from '../types';

interface Props {
  points: ExposureCurvePoint[];
  delayDays: number;
  scopePct: number;
  breakevenDelayDay: number;
  fmea: FmeaTelemetry;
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

export const PrecisionExposureChart: React.FC<Props> = ({
  points,
  delayDays,
  scopePct,
  breakevenDelayDay,
  fmea,
}) => {
  if (points.length < 2) return null;

  const width = 640;
  const height = 156;
  const padL = 56;
  const padR = 20;
  const padT = 14;
  const padB = 24;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const maxY = Math.max(1, ...points.map((p) => Math.max(p.delayedUsd, p.quarantineUsd, p.rerouteUsd)));
  const xForDay = (d: number) => padL + (Math.min(30, Math.max(0, d)) / 30) * innerW;
  const yForUsd = (usd: number) => padT + innerH - (usd / maxY) * innerH;

  const toPath = (key: 'delayedUsd' | 'quarantineUsd' | 'rerouteUsd') =>
    points.map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${xForDay(p.day).toFixed(1)} ${yForUsd(p[key]).toFixed(1)}`).join(' ');

  const rerouteLine = toPath('rerouteUsd');
  const rerouteArea = `${rerouteLine} L ${xForDay(points[points.length - 1].day).toFixed(1)} ${(padT + innerH).toFixed(1)} L ${xForDay(0).toFixed(1)} ${(padT + innerH).toFixed(1)} Z`;

  const cursorX = xForDay(delayDays);
  const delayedAtDay = interpolateMetric(points, delayDays, 'delayedUsd');
  const rerouteAtDay = interpolateMetric(points, delayDays, 'rerouteUsd');
  const scrapAtDay = interpolateMetric(points, delayDays, 'componentScrapUsd');
  const wipAtDay = interpolateMetric(points, delayDays, 'wipLineHoldUsd');
  const fieldAtDay = interpolateMetric(points, delayDays, 'fieldEscapeUsd');
  const compTotal = Math.max(1, scrapAtDay + wipAtDay + fieldAtDay);

  return (
    <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid rgba(60, 60, 67, 0.1)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 8 }}>
        <div>
          <strong style={{ fontSize: 13.5, color: '#172b4d' }}>Projected Cost Over Time (0–30 Days)</strong>
          <div style={{ fontSize: 11.5, color: '#44546f' }}>
            At Day {delayDays} ({scopePct}% scope): Delay ${delayedAtDay.toLocaleString()} vs. Backup Supplier ${rerouteAtDay.toLocaleString()} · Break-even: Day {breakevenDelayDay}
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
        aria-label="Weibull Field-Escape Financial Exposure Trajectory"
        style={{ width: '100%', height: 'auto', display: 'block', background: '#fbfbfd', borderRadius: 12, border: '1px solid rgba(60, 60, 67, 0.1)' }}
      >
        <defs>
          <linearGradient id="rtRerouteFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#34c759" stopOpacity="0.26" />
            <stop offset="100%" stopColor="#34c759" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {[0, 0.5, 1].map((frac) => {
          const y = padT + innerH * (1 - frac);
          const labelVal = Math.round((maxY * frac) / 1000);
          return (
            <g key={frac}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="rgba(60,60,67,0.1)" strokeDasharray="3 3" />
              <text x={padL - 8} y={y + 4} textAnchor="end" fontSize="10" fill="#6e6e73">
                ${labelVal}k
              </text>
            </g>
          );
        })}

        {points.map((p) => (
          <text key={p.day} x={xForDay(p.day)} y={height - 8} textAnchor="middle" fontSize="10" fill="#6e6e73">
            D{p.day}
          </text>
        ))}

        <path d={rerouteArea} fill="url(#rtRerouteFill)" />
        <path d={toPath('delayedUsd')} fill="none" stroke="#ff3b30" strokeWidth="2.5" strokeLinecap="round" />
        <path d={toPath('quarantineUsd')} fill="none" stroke="#0071e3" strokeWidth="2.2" strokeLinecap="round" strokeDasharray="5 3" />
        <path d={rerouteLine} fill="none" stroke="#248a3d" strokeWidth="2.5" strokeLinecap="round" />

        <line x1={cursorX} y1={padT} x2={cursorX} y2={padT + innerH} stroke="#1d1d1f" strokeWidth="1.2" strokeDasharray="2 2" />
        <circle cx={cursorX} cy={yForUsd(delayedAtDay)} r="4.5" fill="#ff3b30" stroke="#ffffff" strokeWidth="1.5" />
        <circle cx={cursorX} cy={yForUsd(rerouteAtDay)} r="4.5" fill="#248a3d" stroke="#ffffff" strokeWidth="1.5" />
      </svg>

      <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, marginTop: 8, fontSize: 11.5, color: '#6e6e73' }}>
        <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
          <span><strong style={{ color: '#c9372c' }}>— Delayed Action</strong></span>
          <span><strong style={{ color: '#0052cc' }}>-- Immediate Hold</strong></span>
          <span><strong style={{ color: '#1f845a' }}>— Backup Supplier</strong></span>
        </div>
        <div>
          Day {delayDays} Breakdown: Scrap {Math.round((scrapAtDay / compTotal) * 100)}% · Line Hold SLA {Math.round((wipAtDay / compTotal) * 100)}% · Field Recall {Math.round((fieldAtDay / compTotal) * 100)}%
        </div>
      </div>

      <div style={{ display: 'flex', height: 8, borderRadius: 999, overflow: 'hidden', marginTop: 6, background: '#ececef' }}>
        <div style={{ width: `${(scrapAtDay / compTotal) * 100}%`, background: '#5ac8fa' }} title="Component Value" />
        <div style={{ width: `${(wipAtDay / compTotal) * 100}%`, background: '#ff9500' }} title="Line Hold SLA" />
        <div style={{ width: `${(fieldAtDay / compTotal) * 100}%`, background: '#c9372c' }} title="Field Recall Cost" />
      </div>
    </div>
  );
};
