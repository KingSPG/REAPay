import { ModuleDefinition } from "../types/reapay";

export function ColorfulModuleIcon({
  accentColor,
  iconName,
}: {
  accentColor: ModuleDefinition["accentColor"];
  iconName: string;
}) {
  const glowClass: Record<ModuleDefinition["accentColor"], string> = {
    purple:
      "bg-gradient-to-br from-purple-500/25 via-fuchsia-500/15 to-indigo-500/10 border-purple-400/35 shadow-[0_0_20px_-4px_rgba(168,85,247,0.55)]",
    blue:
      "bg-gradient-to-br from-sky-500/25 via-blue-500/15 to-indigo-500/10 border-sky-400/35 shadow-[0_0_20px_-4px_rgba(56,189,248,0.55)]",
    emerald:
      "bg-gradient-to-br from-emerald-500/25 via-teal-500/15 to-green-500/10 border-emerald-400/35 shadow-[0_0_20px_-4px_rgba(16,185,129,0.55)]",
    amber:
      "bg-gradient-to-br from-orange-500/25 via-amber-500/15 to-yellow-500/10 border-amber-400/35 shadow-[0_0_20px_-4px_rgba(245,158,11,0.55)]",
    cyan:
      "bg-gradient-to-br from-cyan-500/25 via-sky-500/15 to-teal-500/10 border-cyan-400/35 shadow-[0_0_20px_-4px_rgba(6,182,212,0.55)]",
    green:
      "bg-gradient-to-br from-green-500/25 via-emerald-500/15 to-teal-500/10 border-green-400/35 shadow-[0_0_20px_-4px_rgba(34,197,94,0.55)]",
    indigo:
      "bg-gradient-to-br from-blue-500/25 via-indigo-500/15 to-sky-500/10 border-blue-400/35 shadow-[0_0_20px_-4px_rgba(59,130,246,0.55)]",
    violet:
      "bg-gradient-to-br from-violet-500/25 via-purple-500/15 to-fuchsia-500/10 border-violet-400/35 shadow-[0_0_20px_-4px_rgba(139,92,246,0.55)]",
    yellow:
      "bg-gradient-to-br from-yellow-500/25 via-amber-500/15 to-orange-500/10 border-yellow-400/35 shadow-[0_0_20px_-4px_rgba(234,179,8,0.55)]",
    pink:
      "bg-gradient-to-br from-pink-500/25 via-rose-500/15 to-fuchsia-500/10 border-pink-400/35 shadow-[0_0_20px_-4px_rgba(236,72,153,0.55)]",
  };

  return (
    <div
      className={`inline-flex h-11 w-11 items-center justify-center rounded-xl border ${glowClass[accentColor]}`}
    >
      <svg viewBox="0 0 28 28" className="h-6 w-6" aria-hidden="true">
        <defs>
          <linearGradient id="g-purple" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#E879F9" />
            <stop offset="100%" stopColor="#8B5CF6" />
          </linearGradient>
          <linearGradient id="g-blue" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#38BDF8" />
            <stop offset="100%" stopColor="#3B82F6" />
          </linearGradient>
          <linearGradient id="g-emerald" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#34D399" />
            <stop offset="100%" stopColor="#10B981" />
          </linearGradient>
          <linearGradient id="g-amber" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#FBBF24" />
            <stop offset="100%" stopColor="#F97316" />
          </linearGradient>
          <linearGradient id="g-cyan" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#67E8F9" />
            <stop offset="100%" stopColor="#06B6D4" />
          </linearGradient>
          <linearGradient id="g-violet" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#C084FC" />
            <stop offset="100%" stopColor="#7C3AED" />
          </linearGradient>
          <linearGradient id="g-yellow" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#FDE047" />
            <stop offset="100%" stopColor="#EAB308" />
          </linearGradient>
          <linearGradient id="g-pink" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#F472B6" />
            <stop offset="100%" stopColor="#E11D48" />
          </linearGradient>
        </defs>

        {iconName === "Brain" && (
          <g fill="none" stroke="url(#g-purple)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M11 6C8.2 6 6.5 8 7 10.6C5.2 11.7 5.2 15 7.2 16.3C6.8 19 8.8 21.5 11.5 21.2C12.5 22 13.7 22 14 21.2" />
            <path d="M17 6C19.8 6 21.5 8 21 10.6C22.8 11.7 22.8 15 20.8 16.3C21.2 19 19.2 21.5 16.5 21.2C15.5 22 14.3 22 14 21.2" />
            <path d="M14 6.5V21" />
            <circle cx="10.5" cy="12" r="1" fill="#F0ABFC" stroke="none" />
            <circle cx="17.5" cy="12" r="1" fill="#F0ABFC" stroke="none" />
          </g>
        )}

        {iconName === "Box" && (
          <g fill="none" stroke="url(#g-blue)" strokeWidth="2" strokeLinejoin="round">
            <polygon points="14,4 23,9 23,19 14,24 5,19 5,9" />
            <polyline points="5,9 14,14 23,9" />
            <line x1="14" y1="14" x2="14" y2="24" />
          </g>
        )}

        {iconName === "Cpu" && (
          <g fill="none" stroke="url(#g-emerald)" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
            <rect x="8" y="8" width="12" height="12" rx="2" fill="#10B981" fillOpacity="0.18" />
            <rect x="11.5" y="11.5" width="5" height="5" rx="0.8" fill="#34D399" />
            <path d="M11 4V7M14 4V7M17 4V7M11 21V24M14 21V24M17 21V24M4 11H7M4 14H7M4 17H7M21 11H24M21 14H24M21 17H24" />
          </g>
        )}

        {iconName === "Settings2" && (
          <g fill="none" stroke="url(#g-amber)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="14" cy="14" r="4.2" fill="#F59E0B" fillOpacity="0.2" />
            <path d="M14 4.5V7M14 21V23.5M4.5 14H7M21 14H23.5M7.3 7.3L9.1 9.1M18.9 18.9L20.7 20.7M20.7 7.3L18.9 9.1M9.1 18.9L7.3 20.7" />
          </g>
        )}

        {iconName === "Share2" && (
          <g fill="none" stroke="url(#g-cyan)" strokeWidth="1.9" strokeLinecap="round">
            <circle cx="14" cy="6.5" r="2.6" fill="#22D3EE" fillOpacity="0.3" />
            <circle cx="7" cy="19.5" r="2.6" fill="#22D3EE" fillOpacity="0.3" />
            <circle cx="21" cy="19.5" r="2.6" fill="#22D3EE" fillOpacity="0.3" />
            <line x1="12.6" y1="8.8" x2="8.4" y2="17.2" />
            <line x1="15.4" y1="8.8" x2="19.6" y2="17.2" />
            <line x1="9.6" y1="19.5" x2="18.4" y2="19.5" />
          </g>
        )}

        {iconName === "Lock" && (
          <g fill="none" stroke="url(#g-emerald)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <rect x="6.5" y="12" width="15" height="11" rx="2.5" fill="#22C55E" fillOpacity="0.2" />
            <path d="M9.5 12V9C9.5 6.5 11.5 4.5 14 4.5C16.5 4.5 18.5 6.5 18.5 9V12" />
            <circle cx="14" cy="17.2" r="1.4" fill="#4ADE80" stroke="none" />
          </g>
        )}

        {iconName === "BarChart2" && (
          <g stroke="none">
            <rect x="5" y="14" width="4" height="9" rx="1.2" fill="url(#g-blue)" />
            <rect x="12" y="6" width="4" height="17" rx="1.2" fill="url(#g-cyan)" />
            <rect x="19" y="10" width="4" height="13" rx="1.2" fill="url(#g-blue)" />
          </g>
        )}

        {iconName === "LayoutGrid" && (
          <g fill="none" stroke="url(#g-violet)" strokeWidth="2" strokeLinejoin="round">
            <rect x="5" y="5" width="7" height="7" rx="1.8" fill="#A855F7" fillOpacity="0.22" />
            <rect x="16" y="5" width="7" height="7" rx="1.8" fill="#C084FC" fillOpacity="0.22" />
            <rect x="5" y="16" width="7" height="7" rx="1.8" fill="#C084FC" fillOpacity="0.22" />
            <rect x="16" y="16" width="7" height="7" rx="1.8" fill="#A855F7" fillOpacity="0.22" />
          </g>
        )}

        {iconName === "Code2" && (
          <g fill="none" stroke="url(#g-yellow)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <polyline points="10,9 5,14 10,19" />
            <polyline points="18,9 23,14 18,19" />
            <line x1="15.5" y1="7" x2="12.5" y2="21" />
          </g>
        )}

        {iconName === "Shield" && (
          <g fill="none" stroke="url(#g-pink)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path
              d="M14 4.5L22 8V14.5C22 19.5 18.5 23 14 24.5C9.5 23 6 19.5 6 14.5V8L14 4.5Z"
              fill="#EC4899"
              fillOpacity="0.22"
            />
            <polyline points="10.5,14.2 13,16.7 17.8,11.8" />
          </g>
        )}
      </svg>
    </div>
  );
}

export function AdminAvatarSVG() {
  return (
    <svg viewBox="0 0 32 32" className="h-6 w-6 rounded-full shrink-0" aria-hidden="true">
      <defs>
        <linearGradient id="admBg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#0EA5E9" />
          <stop offset="100%" stopColor="#4F46E5" />
        </linearGradient>
      </defs>
      <circle cx="16" cy="16" r="16" fill="url(#admBg)" />
      <circle cx="16" cy="12.5" r="5" fill="#FDE68A" />
      <path d="M11 11.2 C11 8, 21 8, 21 11.2 C19.5 9.5, 12.5 9.5, 11 11.2 Z" fill="#1E293B" />
      <rect x="12" y="11.5" width="3.4" height="2" rx="0.6" fill="#0F172A" />
      <rect x="16.6" y="11.5" width="3.4" height="2" rx="0.6" fill="#0F172A" />
      <path d="M7.5 28 C8.5 21.5, 23.5 21.5, 24.5 28 Z" fill="#0F172A" />
    </svg>
  );
}
