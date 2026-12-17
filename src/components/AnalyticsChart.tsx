import { useState } from "react";
import { CheckCircle2, ChevronDown, Clock, Database, Star } from "lucide-react";
import { ANALYTICS_SERIES } from "../data/reapayData";
import { AnalyticsPoint } from "../types/reapay";

interface AnalyticsChartProps {
  totalAnalyses: number;
  successRate?: number;
  avgDurationMs?: number;
}

function buildSmoothPath(points: { x: number; y: number }[]): string {
  if (points.length === 0) return "";
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x} ${points[0].y}`;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[i];
    const p1 = points[i + 1];
    const cpx = (p0.x + p1.x) / 2;
    d += ` C ${cpx} ${p0.y}, ${cpx} ${p1.y}, ${p1.x} ${p1.y}`;
  }
  return d;
}

export function AnalyticsChart({ totalAnalyses, successRate, avgDurationMs }: AnalyticsChartProps) {
  const [range, setRange] = useState<"7d" | "30d" | "90d">("30d");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const series: AnalyticsPoint[] = ANALYTICS_SERIES[range];

  const width = 460;
  const height = 148;
  const padLeft = 28;
  const padRight = 14;
  const padTop = 14;
  const padBottom = 24;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const toXY = (idx: number, val: number) => {
    const x = padLeft + (idx / Math.max(series.length - 1, 1)) * plotW;
    const y = padTop + plotH - (val / 100) * plotH;
    return { x, y };
  };

  const analysesPts = series.map((pt, i) => toXY(i, pt.analyses));
  const successPts = series.map((pt, i) => toXY(i, pt.successRate));

  const analysesLine = buildSmoothPath(analysesPts);
  const successLine = buildSmoothPath(successPts);

  const analysesArea = `${analysesLine} L ${analysesPts[analysesPts.length - 1].x} ${padTop + plotH} L ${analysesPts[0].x} ${padTop + plotH} Z`;
  const successArea = `${successLine} L ${successPts[successPts.length - 1].x} ${padTop + plotH} L ${successPts[0].x} ${padTop + plotH} Z`;

  const displayCount =
    totalAnalyses >= 1000
      ? `${(totalAnalyses / 1000).toFixed(1)}K`
      : String(totalAnalyses);

  const xLabels =
    range === "30d"
      ? ["Apr 1", "Apr 7", "Apr 14", "Apr 21", "Apr 30"]
      : [
          series[0]?.label,
          series[Math.floor(series.length * 0.25)]?.label,
          series[Math.floor(series.length * 0.5)]?.label,
          series[Math.floor(series.length * 0.75)]?.label,
          series[series.length - 1]?.label,
        ];

  return (
    <div className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4 sm:p-5 flex flex-col justify-between">
      {/* Header */}
      <div className="flex items-center justify-between gap-3 mb-3.5">
        <h2 className="font-display text-[15px] font-semibold text-slate-900 dark:text-white">
          Analytics Dashboard
        </h2>

        <div className="relative">
          <select
            aria-label="Analytics timeframe"
            value={range}
            onChange={(e) => setRange(e.target.value as "7d" | "30d" | "90d")}
            className="appearance-none rounded-lg border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#101933] pl-2.5 pr-7 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 focus:outline-none focus:ring-2 focus:ring-blue-500/50 cursor-pointer"
          >
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
            <option value="90d">Last 90 Days</option>
          </select>
          <ChevronDown className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400" />
        </div>
      </div>

      {/* 4 KPI Mini-Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 mb-3">
        <div className="flex items-center gap-2.5 rounded-xl border border-slate-200/80 dark:border-[#1C2847] bg-slate-50/70 dark:bg-[#0F1730] px-3 py-2.5">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-violet-500/15 text-violet-500 dark:text-violet-400">
            <Database className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <div className="font-display text-sm sm:text-base font-bold text-slate-900 dark:text-white tabular-nums leading-tight">
              {displayCount}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              Analyses
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2.5 rounded-xl border border-slate-200/80 dark:border-[#1C2847] bg-slate-50/70 dark:bg-[#0F1730] px-3 py-2.5">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
            <CheckCircle2 className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <div className="font-display text-sm sm:text-base font-bold text-slate-900 dark:text-white tabular-nums leading-tight">
              {typeof successRate === "number" ? `${successRate.toFixed(1)}%` : "98.7%"}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              Success Rate
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2.5 rounded-xl border border-slate-200/80 dark:border-[#1C2847] bg-slate-50/70 dark:bg-[#0F1730] px-3 py-2.5">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:text-sky-400">
            <Clock className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <div className="font-display text-sm sm:text-base font-bold text-slate-900 dark:text-white tabular-nums leading-tight">
              {typeof avgDurationMs === "number" && avgDurationMs > 0 ? `${Math.round(avgDurationMs)} ms` : "18 ms"}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              Avg Time
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2.5 rounded-xl border border-slate-200/80 dark:border-[#1C2847] bg-slate-50/70 dark:bg-[#0F1730] px-3 py-2.5">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-amber-500/15 text-amber-500 dark:text-amber-400">
            <Star className="h-4 w-4 fill-current" />
          </span>
          <div className="min-w-0">
            <div className="font-display text-sm sm:text-base font-bold text-slate-900 dark:text-white tabular-nums leading-tight">
              4.9<span className="text-xs font-medium text-slate-400">/5</span>
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              User Rating
            </div>
          </div>
        </div>
      </div>

      {/* Legend */}
      <div className="flex items-center justify-center gap-5 text-[11px] text-slate-500 dark:text-slate-400 mb-1">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-blue-500" />
          Analyses
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-emerald-400" />
          Success Rate
        </span>
      </div>

      {/* Interactive Dual-Series Spline Chart */}
      <div className="relative w-full">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-[142px] overflow-visible"
          onMouseLeave={() => setHoverIdx(null)}
        >
          <defs>
            <linearGradient id="analysesFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#2563EB" stopOpacity="0.32" />
              <stop offset="100%" stopColor="#2563EB" stopOpacity="0.01" />
            </linearGradient>
            <linearGradient id="successFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10B981" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0.01" />
            </linearGradient>
          </defs>

          {/* Horizontal Y gridlines */}
          {[0, 25, 50, 75, 100].map((tick) => {
            const y = padTop + plotH - (tick / 100) * plotH;
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke="currentColor"
                  className="text-slate-200 dark:text-slate-800/80"
                  strokeWidth="1"
                />
                <text
                  x={padLeft - 6}
                  y={y + 3}
                  textAnchor="end"
                  className="fill-slate-400 dark:fill-slate-500 text-[9px] font-mono tabular-nums"
                >
                  {tick}
                </text>
              </g>
            );
          })}

          {/* Area fills */}
          <path d={successArea} fill="url(#successFill)" />
          <path d={analysesArea} fill="url(#analysesFill)" />

          {/* Spline lines */}
          <path
            d={successLine}
            fill="none"
            stroke="#10B981"
            strokeWidth="2.2"
            strokeLinecap="round"
          />
          <path
            d={analysesLine}
            fill="none"
            stroke="#2563EB"
            strokeWidth="2.2"
            strokeLinecap="round"
          />

          {/* Interactive hover targets */}
          {series.map((pt, i) => {
            const pA = analysesPts[i];
            const pS = successPts[i];
            const isHovered = hoverIdx === i;
            return (
              <g key={pt.label}>
                {isHovered && (
                  <>
                    <line
                      x1={pA.x}
                      y1={padTop}
                      x2={pA.x}
                      y2={padTop + plotH}
                      stroke="#60A5FA"
                      strokeDasharray="3 3"
                      strokeWidth="1"
                    />
                    <circle cx={pA.x} cy={pA.y} r="4" fill="#2563EB" stroke="#fff" strokeWidth="1.5" />
                    <circle cx={pS.x} cy={pS.y} r="4" fill="#10B981" stroke="#fff" strokeWidth="1.5" />
                  </>
                )}
                <rect
                  x={pA.x - plotW / (series.length * 2)}
                  y={padTop}
                  width={plotW / series.length}
                  height={plotH}
                  fill="transparent"
                  className="cursor-crosshair"
                  onMouseEnter={() => setHoverIdx(i)}
                />
              </g>
            );
          })}

          {/* X axis labels */}
          {xLabels.map((lbl, idx) => {
            const x = padLeft + (idx / Math.max(xLabels.length - 1, 1)) * plotW;
            return (
              <text
                key={`${lbl}-${idx}`}
                x={x}
                y={height - 4}
                textAnchor={idx === 0 ? "start" : idx === xLabels.length - 1 ? "end" : "middle"}
                className="fill-slate-400 dark:fill-slate-500 text-[9.5px] font-mono"
              >
                {lbl}
              </text>
            );
          })}
        </svg>

        {hoverIdx !== null && series[hoverIdx] && (
          <div className="pointer-events-none absolute top-1 right-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white/95 dark:bg-[#0D1631]/95 px-2.5 py-1.5 text-[11px] shadow-md backdrop-blur-sm tabular-nums">
            <div className="font-semibold text-slate-900 dark:text-white mb-0.5">
              {series[hoverIdx].label}
            </div>
            <div className="flex items-center gap-2 text-blue-500 dark:text-blue-400">
              <span>Analyses:</span>
              <span className="font-mono font-semibold">{series[hoverIdx].analyses}</span>
            </div>
            <div className="flex items-center gap-2 text-emerald-600 dark:text-emerald-400">
              <span>Success:</span>
              <span className="font-mono font-semibold">{series[hoverIdx].successRate}%</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
