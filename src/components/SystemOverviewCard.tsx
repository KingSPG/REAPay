import { useEffect, useState } from "react";

interface SystemOverviewCardProps {
  activeJobs: number;
  completedCount: number;
  totalProjects: number;
}

interface RadialGaugeProps {
  valueText: string;
  label: string;
  percent: number;
  strokeColor: string;
  trackColor?: string;
}

function RadialGauge({
  valueText,
  label,
  percent,
  strokeColor,
}: RadialGaugeProps) {
  const radius = 29;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, percent));
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="flex flex-col items-center">
      <div className="relative flex items-center justify-center w-[74px] h-[74px]">
        <svg className="w-full h-full -rotate-90" viewBox="0 0 72 72">
          <circle
            cx="36"
            cy="36"
            r={radius}
            fill="none"
            stroke="currentColor"
            className="text-slate-200 dark:text-[#1A2644]"
            strokeWidth="5.5"
          />
          <circle
            cx="36"
            cy="36"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="5.5"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: "stroke-dashoffset 500ms ease" }}
          />
        </svg>
        <span className="absolute font-display text-[13px] font-bold text-slate-900 dark:text-white tabular-nums">
          {valueText}
        </span>
      </div>
      <span className="mt-1.5 text-[11.5px] font-medium text-slate-600 dark:text-slate-300">
        {label}
      </span>
    </div>
  );
}

export function SystemOverviewCard({
  activeJobs,
  completedCount,
  totalProjects,
}: SystemOverviewCardProps) {
  const [liveMode, setLiveMode] = useState(true);
  const [health, setHealth] = useState(98);
  const [memoryGb, setMemoryGb] = useState(1.2);
  const [memoryTotalGb, setMemoryTotalGb] = useState(16);
  const [cpu, setCpu] = useState(12);
  const [liveActiveJobs, setLiveActiveJobs] = useState(activeJobs);
  const [sparkline, setSparkline] = useState<number[]>([
    26, 30, 28, 39, 58, 42, 46, 52, 74, 48, 66, 84, 72,
  ]);

  useEffect(() => {
    if (!liveMode) return;
    let cancelled = false;
    const poll = () => {
      fetch("/api/telemetry")
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => {
          if (!data || cancelled) return;
          if (typeof data.healthPercent === "number") setHealth(data.healthPercent);
          if (typeof data.memoryUsedGb === "number") setMemoryGb(data.memoryUsedGb);
          if (typeof data.memoryTotalGb === "number" && data.memoryTotalGb > 0) {
            setMemoryTotalGb(data.memoryTotalGb);
          }
          if (typeof data.cpuPercent === "number") {
            setCpu(data.cpuPercent);
            setSparkline((prev) => [...prev.slice(1), Math.max(12, Math.min(95, data.cpuPercent + 20))]);
          }
          if (typeof data.activeJobs === "number") setLiveActiveJobs(data.activeJobs);
        })
        .catch(() => {
          // keep previous values on transient error
        });
    };
    poll();
    const timer = setInterval(poll, 4000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [liveMode]);

  // Smooth sparkline SVG path
  const w = 280;
  const h = 46;
  const pts = sparkline.map((v, idx) => ({
    x: (idx / (sparkline.length - 1)) * w,
    y: h - (v / 100) * (h - 6) - 3,
  }));

  let lineD = `M ${pts[0].x} ${pts[0].y}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const cx = (pts[i].x + pts[i + 1].x) / 2;
    lineD += ` C ${cx} ${pts[i].y}, ${cx} ${pts[i + 1].y}, ${pts[i + 1].x} ${pts[i + 1].y}`;
  }
  const areaD = `${lineD} L ${w} ${h} L 0 ${h} Z`;

  return (
    <section className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4 sm:p-5">
      <div className="flex items-center justify-between mb-4">
        <h2 className="font-display text-[15px] font-semibold text-slate-900 dark:text-white">
          System Overview
        </h2>
        <button
          type="button"
          onClick={() => setLiveMode((v) => !v)}
          title="Toggle live Python daemon telemetry"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400 hover:opacity-80 cursor-pointer"
        >
          <span
            className={`h-2 w-2 rounded-full ${
              liveMode ? "bg-emerald-400 animate-pulse" : "bg-slate-400"
            }`}
          />
          <span>{liveMode ? "Live" : "Paused"}</span>
        </button>
      </div>

      {/* 3 Radial Gauges */}
      <div className="grid grid-cols-3 gap-2 mb-3">
        <RadialGauge
          valueText={`${health}%`}
          label="Health"
          percent={health}
          strokeColor="#10B981"
        />
        <RadialGauge
          valueText={`${memoryGb.toFixed(1)} GB`}
          label="Memory"
          percent={(memoryGb / Math.max(1, memoryTotalGb)) * 100}
          strokeColor="#0EA5E9"
        />
        <RadialGauge
          valueText={`${cpu}%`}
          label="CPU"
          percent={cpu}
          strokeColor="#3B82F6"
        />
      </div>

      {/* Sparkline */}
      <div className="my-3 overflow-hidden rounded-lg">
        <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-[46px]">
          <defs>
            <linearGradient id="sysSparkFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10B981" stopOpacity="0.32" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0.02" />
            </linearGradient>
          </defs>
          <path d={areaD} fill="url(#sysSparkFill)" />
          <path d={lineD} fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" />
        </svg>
      </div>

      {/* Footer Counters */}
      <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-200/80 dark:border-[#192441]">
        <div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">Active Jobs</div>
          <div className="font-display text-base font-bold text-slate-900 dark:text-white tabular-nums mt-0.5">
            {liveActiveJobs}
          </div>
        </div>
        <div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">Completed</div>
          <div className="font-display text-base font-bold text-slate-900 dark:text-white tabular-nums mt-0.5">
            {completedCount}
          </div>
        </div>
        <div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">Total Projects</div>
          <div className="font-display text-base font-bold text-slate-900 dark:text-white tabular-nums mt-0.5">
            {totalProjects}
          </div>
        </div>
      </div>
    </section>
  );
}
