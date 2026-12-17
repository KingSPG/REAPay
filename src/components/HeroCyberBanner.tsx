import { useState } from "react";
import { BookOpen, Check, Copy, Plus, Terminal } from "lucide-react";

interface HeroCyberBannerProps {
  onNewAnalysis: () => void;
  onViewDocs: () => void;
  lang: "en" | "bn";
}

export function HeroCyberBanner({
  onNewAnalysis,
  onViewDocs,
  lang,
}: HeroCyberBannerProps) {
  const [copiedPip, setCopiedPip] = useState(false);

  const handleCopyPip = () => {
    navigator.clipboard.writeText("pip install reapay-framework");
    setCopiedPip(true);
    setTimeout(() => setCopiedPip(false), 1800);
  };

  return (
    <section className="relative overflow-hidden rounded-2xl border border-blue-500/25 bg-[#050C22] shadow-[0_16px_48px_-14px_rgba(14,84,218,0.45)]">
      {/* Multi-layered atmospheric cyber gradient & digital grid */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          backgroundImage:
            "radial-gradient(ellipse 55% 85% at 74% 52%, rgba(0, 148, 255, 0.34), rgba(14, 58, 160, 0.14) 55%, transparent 78%), radial-gradient(ellipse 40% 60% at 12% 24%, rgba(56, 189, 248, 0.12), transparent 65%), linear-gradient(to right, rgba(37, 99, 235, 0.08) 1px, transparent 1px), linear-gradient(to bottom, rgba(37, 99, 235, 0.08) 1px, transparent 1px)",
          backgroundSize: "100% 100%, 100% 100%, 32px 32px, 32px 32px",
        }}
      />

      <div className="relative z-10 grid grid-cols-1 lg:grid-cols-12 items-center gap-4 px-6 py-6 sm:px-8 sm:py-7">
        {/* Left Copy & Actions */}
        <div className="lg:col-span-6 xl:col-span-6 flex flex-col items-start">
          <div className="flex flex-wrap items-center gap-3 mb-2">
            <span className="font-display text-4xl sm:text-[46px] font-extrabold tracking-tight leading-none">
              <span className="bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] bg-clip-text text-transparent">
                REA
              </span>
              <span className="bg-gradient-to-r from-[#6366F1] to-[#A855F7] bg-clip-text text-transparent">
                Pay
              </span>
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-cyan-400/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-cyan-300">
              <Terminal className="h-3 w-3" />
              Python Framework
            </span>
          </div>

          <h1
            className="font-display text-[25px] sm:text-[31px] font-bold text-white leading-[1.16] tracking-tight"
            style={{ textWrap: "balance" }}
          >
            {lang === "bn"
              ? "যেকোনো কিছু রিভার্স ইঞ্জিনিয়ার করুন। সবকিছু নতুনভাবে গড়ুন।"
              : "Reverse Engineer Anything. Reimagine Everything."}
          </h1>

          <p className="mt-2.5 text-[13.5px] sm:text-[14.5px] leading-relaxed text-slate-300/95 max-w-[490px]">
            {lang === "bn"
              ? "রিভার্স ইঞ্জিনিয়ারিং, সফটওয়্যার ইন্টেলিজেন্স এবং স্বয়ংক্রিয় পাইথন ডেভেলপমেন্টের জন্য একটি উন্নত এআই-চালিত পাইথন ফ্রেমওয়ার্ক।"
              : "An advanced AI-powered Python framework for reverse engineering, software intelligence and automated development."}
          </p>

          <div className="mt-4 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={onNewAnalysis}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#1A7CFF] to-[#1D4ED8] px-5 py-2.5 text-sm font-semibold text-white shadow-[0_8px_28px_-4px_rgba(29,114,255,0.75)] hover:brightness-110 active:scale-[0.99] transition-all cursor-pointer whitespace-nowrap shrink-0"
            >
              <Plus className="h-4 w-4 stroke-[2.5]" />
              <span>{lang === "bn" ? "নতুন অ্যানালাইসিস" : "New Analysis"}</span>
            </button>

            <button
              type="button"
              onClick={onViewDocs}
              className="inline-flex items-center gap-2 rounded-xl border border-slate-400/25 bg-[#0D1A38]/85 px-5 py-2.5 text-sm font-semibold text-slate-100 backdrop-blur-md hover:bg-[#14254E] hover:border-cyan-400/45 transition-all cursor-pointer whitespace-nowrap shrink-0"
            >
              <BookOpen className="h-4 w-4 text-sky-300" />
              <span>{lang === "bn" ? "ডকুমেন্টেশন দেখুন" : "View Documentation"}</span>
            </button>
          </div>

          {/* Sleek Python CLI Quick Install */}
          <div className="mt-3.5 inline-flex items-center gap-2 rounded-lg border border-blue-400/20 bg-[#071128]/85 px-3 py-1 text-[11.5px] text-slate-300">
            <span className="font-mono text-cyan-400 select-none">$</span>
            <code className="font-mono text-slate-100">pip install reapay-framework</code>
            <button
              type="button"
              onClick={handleCopyPip}
              title="Copy Python install command"
              className="ml-1 rounded p-0.5 text-slate-400 hover:bg-white/10 hover:text-white transition-colors cursor-pointer"
            >
              {copiedPip ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
        </div>

        {/* Right High-Fidelity Cyber-Architect & Globe Artwork */}
        <div className="lg:col-span-6 xl:col-span-6 relative flex items-center justify-center min-h-[230px] sm:min-h-[265px]">
          <svg
            viewBox="0 0 520 310"
            className="w-full max-w-[500px] h-auto"
            role="img"
            aria-label="REAPay AI Python Cyber Intelligence Visual"
          >
            <defs>
              <radialGradient id="cyberCoreGlow" cx="50%" cy="58%" r="48%">
                <stop offset="0%" stopColor="#00E5FF" stopOpacity="0.65" />
                <stop offset="40%" stopColor="#0EA5E9" stopOpacity="0.28" />
                <stop offset="75%" stopColor="#1D4ED8" stopOpacity="0.1" />
                <stop offset="100%" stopColor="#050C22" stopOpacity="0" />
              </radialGradient>
              <radialGradient id="globeSphere" cx="42%" cy="38%" r="58%">
                <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.55" />
                <stop offset="55%" stopColor="#0284C7" stopOpacity="0.32" />
                <stop offset="100%" stopColor="#082F49" stopOpacity="0.92" />
              </radialGradient>
              <linearGradient id="hoodRim" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="#38BDF8" />
                <stop offset="50%" stopColor="#0EA5E9" />
                <stop offset="100%" stopColor="#1D4ED8" />
              </linearGradient>
              <linearGradient id="cloakFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#0E2556" />
                <stop offset="100%" stopColor="#06112C" />
              </linearGradient>
              <linearGradient id="glassTile" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="#1E40AF" stopOpacity="0.55" />
                <stop offset="100%" stopColor="#081330" stopOpacity="0.88" />
              </linearGradient>
              <filter id="neonBloom" x="-25%" y="-25%" width="150%" height="150%">
                <feGaussianBlur stdDeviation="3.5" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Vertical Digital Data Beams */}
            <g stroke="#0EA5E9" strokeOpacity="0.22" strokeWidth="1">
              <line x1="65" y1="15" x2="65" y2="210" strokeDasharray="3 6" />
              <line x1="152" y1="10" x2="152" y2="145" strokeDasharray="2 5" />
              <line x1="378" y1="12" x2="378" y2="155" strokeDasharray="3 5" />
              <line x1="458" y1="22" x2="458" y2="225" strokeDasharray="2 6" />
            </g>

            {/* Ambient Halo */}
            <circle cx="265" cy="175" r="155" fill="url(#cyberCoreGlow)" />

            {/* Perspective Illuminated Console Base */}
            <g stroke="#22D3EE" strokeOpacity="0.38" strokeWidth="1">
              <line x1="38" y1="266" x2="492" y2="266" />
              <line x1="62" y1="278" x2="468" y2="278" />
              <line x1="90" y1="291" x2="440" y2="291" />
              <line x1="265" y1="248" x2="72" y2="298" />
              <line x1="265" y1="248" x2="164" y2="298" />
              <line x1="265" y1="248" x2="265" y2="298" />
              <line x1="265" y1="248" x2="366" y2="298" />
              <line x1="265" y1="248" x2="458" y2="298" />
            </g>

            {/* Glowing Circuit Traces to Floating Tiles */}
            <g stroke="#38BDF8" strokeOpacity="0.48" strokeWidth="1.3" fill="none">
              <path d="M122 86 H174 L198 112" />
              <path d="M402 72 H348 L325 102" />
              <path d="M112 192 H158 L184 176" />
              <path d="M418 148 H366 L342 162" />
              <path d="M396 226 H344 L318 206" />
              <circle cx="174" cy="86" r="2.2" fill="#38BDF8" />
              <circle cx="348" cy="72" r="2.2" fill="#38BDF8" />
              <circle cx="158" cy="192" r="2.2" fill="#38BDF8" />
              <circle cx="366" cy="148" r="2.2" fill="#38BDF8" />
            </g>

            {/* Hooded Cyber-Architect Silhouette */}
            <g>
              {/* Shoulders / Cloak */}
              <path
                d="M164 256 C168 198, 202 166, 265 166 C328 166, 362 198, 366 256 Z"
                fill="url(#cloakFill)"
                stroke="url(#hoodRim)"
                strokeWidth="1.8"
              />
              {/* Inner Jacket Collar Lines */}
              <path
                d="M214 172 L242 222 M316 172 L288 222"
                stroke="#38BDF8"
                strokeOpacity="0.4"
                strokeWidth="1.4"
              />
              {/* Hood */}
              <path
                d="M212 118 C212 68, 236 42, 265 42 C294 42, 318 68, 318 118 C318 148, 300 168, 265 168 C230 168, 212 148, 212 118 Z"
                fill="#09193D"
                stroke="url(#hoodRim)"
                strokeWidth="2.2"
                filter="url(#neonBloom)"
              />
              {/* Deep Shadow Visor */}
              <ellipse cx="265" cy="120" rx="31" ry="34" fill="#03091B" />
              {/* Luminous R Emblem on Hood */}
              <text
                x="265"
                y="97"
                textAnchor="middle"
                fill="#38BDF8"
                fontSize="24"
                fontWeight="800"
                fontFamily="Outfit, sans-serif"
                filter="url(#neonBloom)"
              >
                R
              </text>

              {/* Cybernetic Hands Framing the Globe */}
              <path
                d="M190 236 C185 212, 194 190, 212 186 L218 205 L209 242 Z"
                fill="#0F295C"
                stroke="#38BDF8"
                strokeWidth="1.4"
              />
              <path
                d="M340 236 C345 212, 336 190, 318 186 L312 205 L321 242 Z"
                fill="#0F295C"
                stroke="#38BDF8"
                strokeWidth="1.4"
              />
            </g>

            {/* Luminous Holographic Intelligence Globe */}
            <g transform="translate(265, 208)">
              <circle
                r="52"
                fill="url(#globeSphere)"
                stroke="#38BDF8"
                strokeWidth="2"
                filter="url(#neonBloom)"
              />
              {/* Wireframe Lat/Long Arcs */}
              <ellipse rx="52" ry="18" fill="none" stroke="#7DD3FC" strokeOpacity="0.65" strokeWidth="1" />
              <ellipse rx="52" ry="36" fill="none" stroke="#38BDF8" strokeOpacity="0.45" strokeWidth="0.9" />
              <ellipse rx="19" ry="52" fill="none" stroke="#7DD3FC" strokeOpacity="0.65" strokeWidth="1" />
              <ellipse rx="37" ry="52" fill="none" stroke="#38BDF8" strokeOpacity="0.45" strokeWidth="0.9" />
              {/* Stylized Illuminated Continents / Mesh */}
              <path
                d="M-26 -14 Q-12 -24 4 -12 T24 -18 Q32 -4 18 10 T-10 18 Q-28 8 -26 -14 Z"
                fill="#38BDF8"
                fillOpacity="0.24"
                stroke="#BAE6FD"
                strokeOpacity="0.55"
                strokeWidth="0.9"
              />
              {/* Glowing Data Nodes */}
              <circle cx="-20" cy="-14" r="3" fill="#67E8F9" />
              <circle cx="24" cy="12" r="3" fill="#34D399" />
              <circle cx="8" cy="-30" r="2.5" fill="#A78BFA" />
              {/* Base Projection Ring */}
              <ellipse
                cx="0"
                cy="55"
                rx="64"
                ry="8"
                fill="none"
                stroke="#22D3EE"
                strokeOpacity="0.6"
                strokeWidth="1.4"
              />
            </g>

            {/* Floating Holographic Glassmorphic Cards */}
            {/* 1. Neural Brain Tile (Top Left) */}
            <g transform="translate(66, 48)" className="animate-float-subtle">
              <rect
                width="58"
                height="58"
                rx="13"
                fill="url(#glassTile)"
                stroke="#38BDF8"
                strokeOpacity="0.8"
                strokeWidth="1.5"
              />
              <path
                d="M23 17 C17 17 15 22 16 26 C13 28 14 34 18 35 C18 39 23 41 26 39 M35 17 C41 17 43 22 42 26 C45 28 44 34 40 35 C40 39 35 41 32 39 M29 16 V41"
                fill="none"
                stroke="#67E8F9"
                strokeWidth="2.1"
                strokeLinecap="round"
              />
            </g>

            {/* 2. Python </> Tile (Top Right) */}
            <g transform="translate(396, 38)" className="animate-float-subtle">
              <rect
                width="64"
                height="52"
                rx="13"
                fill="url(#glassTile)"
                stroke="#38BDF8"
                strokeOpacity="0.8"
                strokeWidth="1.5"
              />
              <text
                x="32"
                y="33"
                textAnchor="middle"
                fill="#67E8F9"
                fontSize="20"
                fontWeight="700"
                fontFamily="JetBrains Mono, monospace"
              >
                {"</>"}
              </text>
            </g>

            {/* 3. 3D Cube Tile (Bottom Left) */}
            <g transform="translate(64, 162)">
              <rect
                width="52"
                height="52"
                rx="12"
                fill="url(#glassTile)"
                stroke="#60A5FA"
                strokeOpacity="0.7"
                strokeWidth="1.4"
              />
              <polygon
                points="26,11 38,18 38,32 26,39 14,32 14,18"
                fill="none"
                stroke="#93C5FD"
                strokeWidth="1.9"
              />
              <polyline points="14,18 26,25 38,18" fill="none" stroke="#93C5FD" strokeWidth="1.7" />
              <line x1="26" y1="25" x2="26" y2="39" stroke="#93C5FD" strokeWidth="1.7" />
            </g>

            {/* 4. Security Shield Tile (Mid Right) */}
            <g transform="translate(416, 120)">
              <rect
                width="52"
                height="52"
                rx="12"
                fill="url(#glassTile)"
                stroke="#34D399"
                strokeOpacity="0.65"
                strokeWidth="1.4"
              />
              <path
                d="M26 12 L37 16.5 V25.5 C37 32 32 37.5 26 40 C20 37.5 15 32 15 25.5 V16.5 Z"
                fill="none"
                stroke="#6EE7B7"
                strokeWidth="2"
              />
              <polyline
                points="21,25 24.5,28.5 31.5,21.5"
                fill="none"
                stroke="#6EE7B7"
                strokeWidth="1.9"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </g>

            {/* 5. Protocol Topology Tile (Bottom Right) */}
            <g transform="translate(394, 198)">
              <rect
                width="52"
                height="52"
                rx="12"
                fill="url(#glassTile)"
                stroke="#22D3EE"
                strokeOpacity="0.65"
                strokeWidth="1.4"
              />
              <circle cx="26" cy="15" r="3.5" fill="#67E8F9" />
              <circle cx="16" cy="34" r="3.5" fill="#67E8F9" />
              <circle cx="36" cy="34" r="3.5" fill="#67E8F9" />
              <line x1="26" y1="18.5" x2="17.5" y2="31" stroke="#67E8F9" strokeWidth="1.6" />
              <line x1="26" y1="18.5" x2="34.5" y2="31" stroke="#67E8F9" strokeWidth="1.6" />
              <line x1="19.5" y1="34" x2="32.5" y2="34" stroke="#67E8F9" strokeWidth="1.6" />
            </g>
          </svg>
        </div>
      </div>
    </section>
  );
}
