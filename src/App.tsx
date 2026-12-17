import { useEffect, useState } from "react";
import {
  AppWindow,
  ArrowRight,
  BarChart3,
  Bell,
  Box,
  Boxes,
  Brain,
  ChevronDown,
  Code2,
  Cpu,
  FileText,
  FolderKanban,
  HelpCircle,
  LayoutDashboard,
  Lock,
  Menu,
  Moon,
  Network,
  Play,
  Puzzle,
  Search,
  Server,
  Settings,
  Share2,
  ShieldCheck,
  Sun,
  Terminal,
  Webhook,
  X,
} from "lucide-react";
import { AnalyticsChart } from "./components/AnalyticsChart";
import { AIAssistantPanel } from "./components/AIAssistantPanel";
import { HeroCyberBanner } from "./components/HeroCyberBanner";
import {
  CommandPaletteModal,
  FooterInfoModal,
  NewAnalysisModal,
  ProjectDetailModal,
} from "./components/Modals";
import { AdminAvatarSVG, ColorfulModuleIcon } from "./components/ModuleIcons";
import { ModuleWorkbench } from "./components/ModuleWorkbench";
import { SystemOverviewCard } from "./components/SystemOverviewCard";
import {
  INITIAL_NOTIFICATIONS,
  INITIAL_PROJECTS,
  NAV_ITEMS,
  POWERFUL_MODULES,
} from "./data/reapayData";
import { NavId, NotificationItem, ProjectItem } from "./types/reapay";

function renderSidebarIcon(iconName: string, className = "h-4 w-4") {
  switch (iconName) {
    case "LayoutDashboard":
      return <LayoutDashboard className={className} />;
    case "Brain":
      return <Brain className={className} />;
    case "Boxes":
      return <Boxes className={className} />;
    case "Cpu":
      return <Cpu className={className} />;
    case "Network":
      return <Network className={className} />;
    case "Webhook":
      return <Webhook className={className} />;
    case "Share2":
      return <Share2 className={className} />;
    case "Lock":
      return <Lock className={className} />;
    case "BarChart3":
      return <BarChart3 className={className} />;
    case "AppWindow":
      return <AppWindow className={className} />;
    case "Code2":
      return <Code2 className={className} />;
    case "FileText":
      return <FileText className={className} />;
    case "ShieldCheck":
      return <ShieldCheck className={className} />;
    case "Puzzle":
      return <Puzzle className={className} />;
    case "FolderKanban":
      return <FolderKanban className={className} />;
    case "Server":
      return <Server className={className} />;
    case "Settings":
      return <Settings className={className} />;
    case "HelpCircle":
      return <HelpCircle className={className} />;
    default:
      return <Terminal className={className} />;
  }
}

const SIDEBAR_ICON_COLORS: Record<NavId, string> = {
  dashboard: "text-sky-400",
  "ai-intelligence": "text-purple-400",
  "model-analysis": "text-indigo-400",
  "binary-analysis": "text-emerald-400",
  "ai-reverse-engineering": "text-blue-400",
  "api-discovery": "text-amber-400",
  "protocol-analysis": "text-cyan-400",
  cryptography: "text-green-400",
  "ml-analysis": "text-sky-400",
  "app-analysis": "text-violet-400",
  "sdk-generator": "text-yellow-400",
  documentation: "text-blue-300",
  sandbox: "text-rose-400",
  plugins: "text-fuchsia-400",
  "project-manager": "text-teal-400",
  "server-api": "text-cyan-300",
  settings: "text-slate-400",
  "help-support": "text-sky-300",
};

const PROJECT_ICON_STYLES: Record<ProjectItem["iconColor"], string> = {
  blue: "bg-gradient-to-br from-blue-500/25 to-indigo-500/15 text-sky-400 border-blue-400/35 shadow-[0_0_14px_-4px_rgba(56,189,248,0.45)]",
  cyan: "bg-gradient-to-br from-cyan-500/25 to-sky-500/15 text-cyan-300 border-cyan-400/35 shadow-[0_0_14px_-4px_rgba(34,211,238,0.45)]",
  emerald: "bg-gradient-to-br from-emerald-500/25 to-green-500/15 text-emerald-400 border-emerald-400/35 shadow-[0_0_14px_-4px_rgba(16,185,129,0.45)]",
  indigo: "bg-gradient-to-br from-indigo-500/25 to-blue-500/15 text-indigo-300 border-indigo-400/35 shadow-[0_0_14px_-4px_rgba(99,102,241,0.45)]",
};

export default function App() {
  const [activeNav, setActiveNav] = useState<NavId>("dashboard");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [isDark, setIsDark] = useState(true);
  const [lang, setLang] = useState<"en" | "bn">("en");
  const [projects, setProjects] = useState<ProjectItem[]>(() => {
    try {
      const saved = localStorage.getItem("reapay_projects_v2");
      return saved ? JSON.parse(saved) : INITIAL_PROJECTS;
    } catch {
      return INITIAL_PROJECTS;
    }
  });
  const [notifications, setNotifications] = useState<NotificationItem[]>(
    INITIAL_NOTIFICATIONS
  );
  const [notifOpen, setNotifOpen] = useState(false);
  const [langOpen, setLangOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [newAnalysisOpen, setNewAnalysisOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [selectedProject, setSelectedProject] = useState<ProjectItem | null>(null);
  const [footerTopic, setFooterTopic] = useState<string | null>(null);

  const [telemetry, setTelemetry] = useState<{
    activeJobs: number;
    projectCount: number;
    jobCount: number;
    successRate: number;
    avgDurationMs: number;
  }>({
    activeJobs: 0,
    projectCount: 0,
    jobCount: 0,
    successRate: 100,
    avgDurationMs: 0,
  });

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
  }, [isDark]);

  useEffect(() => {
    fetch("/api/projects")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data && Array.isArray(data.projects) && data.projects.length > 0) {
          setProjects(data.projects);
        }
      })
      .catch(() => {
        // fallback to cached localStorage projects
      });

    fetch("/api/telemetry")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data && typeof data.projectCount === "number") {
          setTelemetry({
            activeJobs: Number(data.activeJobs || 0),
            projectCount: Number(data.projectCount || 0),
            jobCount: Number(data.jobCount || 0),
            successRate: Number(data.successRate ?? 100),
            avgDurationMs: Number(data.avgDurationMs || 0),
          });
        }
      })
      .catch(() => {
        // ignore transient errors
      });
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem("reapay_projects_v2", JSON.stringify(projects));
    } catch {
      // ignore storage quota errors
    }
  }, [projects]);

  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (e.key === "Escape") {
        setCmdOpen(false);
        setNotifOpen(false);
        setLangOpen(false);
        setProfileOpen(false);
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, []);

  const unreadCount = notifications.filter((n) => n.unread).length;
  const activeNavMeta =
    NAV_ITEMS.find((n) => n.id === activeNav) || NAV_ITEMS[0];

  const handleAddProject = (project: ProjectItem) => {
    setProjects((prev) => [project, ...prev]);
    fetch("/api/projects", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(project),
    }).catch(() => undefined);
  };

  const handleDeleteProject = (id: string) => {
    setProjects((prev) => prev.filter((p) => p.id !== id));
    fetch(`/api/projects/${encodeURIComponent(id)}`, { method: "DELETE" }).catch(() => undefined);
  };

  const completedTotal = 244 + projects.length + telemetry.jobCount;
  const totalAnalyses = 1196 + projects.length + telemetry.jobCount;

  return (
    <div className="min-h-screen flex bg-slate-100 dark:bg-[#060914] text-slate-900 dark:text-slate-100 transition-colors">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-xs lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Left Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen w-[240px] shrink-0 flex flex-col border-r border-slate-200 dark:border-[#141D35] bg-white dark:bg-[#090E1D] transition-transform duration-200 ${
          mobileMenuOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        }`}
      >
        {/* Brand Block */}
        <div className="px-4 pt-4 pb-3 border-b border-slate-200/70 dark:border-[#141D35]">
          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={() => {
                setActiveNav("dashboard");
                setMobileMenuOpen(false);
              }}
              className="flex items-center gap-2.5 text-left cursor-pointer"
            >
              {/* Custom Geometric R Emblem */}
              <svg
                viewBox="0 0 36 36"
                className="h-9 w-9 shrink-0"
                aria-hidden="true"
              >
                <defs>
                  <linearGradient id="logoR" x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stopColor="#38BDF8" />
                    <stop offset="100%" stopColor="#2563EB" />
                  </linearGradient>
                </defs>
                <path
                  d="M7 5 H21 C26.5 5 29 8.2 29 12.8 C29 16.5 26.8 19.1 22.8 20 L29.5 31 H22.4 L16.6 20.6 H13.2 V31 H7 V5 Z M13.2 10.4 V15.6 H20.1 C22.1 15.6 23.1 14.5 23.1 13 C23.1 11.4 22.1 10.4 20.1 10.4 H13.2 Z"
                  fill="url(#logoR)"
                />
              </svg>
              <div>
                <div className="font-display text-lg font-extrabold tracking-tight leading-none text-slate-900 dark:text-white">
                  REAPay
                </div>
                <div className="mt-1 text-[10px] leading-tight text-slate-500 dark:text-slate-400">
                  Reverse Engineer Anything.
                  <br />
                  Reimagine Everything.
                </div>
              </div>
            </button>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="lg:hidden rounded-lg p-1 text-slate-400 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-0.5">
          {NAV_ITEMS.map((item) => {
            const isActive = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveNav(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`relative w-full flex items-center gap-2.5 rounded-xl px-3 py-2 text-[12.5px] font-medium transition-all cursor-pointer whitespace-nowrap ${
                  isActive
                    ? "bg-gradient-to-r from-[#1764DF] to-[#0E2F70] text-white shadow-[0_4px_18px_-4px_rgba(29,114,255,0.6)]"
                    : "text-slate-600 dark:text-slate-300/90 hover:bg-slate-100 dark:hover:bg-[#101830] hover:text-slate-900 dark:hover:text-white"
                }`}
              >
                <span className={isActive ? "text-white" : SIDEBAR_ICON_COLORS[item.id]}>
                  {renderSidebarIcon(item.iconName, "h-4 w-4")}
                </span>
                <span className="truncate">
                  {lang === "bn" ? item.labelBn : item.label}
                </span>
              </button>
            );
          })}
        </nav>

        {/* Bottom REAPay Pro Card */}
        <div className="p-3">
          <div className="rounded-xl border border-emerald-500/30 bg-slate-50 dark:bg-[#081226] p-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-display font-bold text-slate-900 dark:text-white">
                REAPay Pro
              </span>
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                v2.0.0
              </span>
            </div>
            <div className="mt-1 flex items-center gap-1.5 text-[11px] text-emerald-600 dark:text-emerald-400">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span>Py 3.12 · All Systems Online</span>
            </div>
            <svg viewBox="0 0 180 34" className="mt-2 w-full h-7">
              <defs>
                <linearGradient id="sideWave" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#10B981" stopOpacity="0.35" />
                  <stop offset="100%" stopColor="#10B981" stopOpacity="0" />
                </linearGradient>
              </defs>
              <path
                d="M0 24 C20 24, 30 14, 48 18 C66 22, 82 6, 102 14 C122 22, 136 28, 152 14 C164 4, 172 16, 180 18 L180 34 L0 34 Z"
                fill="url(#sideWave)"
              />
              <path
                d="M0 24 C20 24, 30 14, 48 18 C66 22, 82 6, 102 14 C122 22, 136 28, 152 14 C164 4, 172 16, 180 18"
                fill="none"
                stroke="#10B981"
                strokeWidth="1.8"
                strokeLinecap="round"
              />
            </svg>
          </div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Header */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-slate-200 dark:border-[#141D35] bg-white/90 dark:bg-[#070B18]/90 backdrop-blur-md px-4 sm:px-6 py-2.5">
          <div className="flex items-center gap-3 flex-1 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden rounded-lg border border-slate-200 dark:border-slate-800 p-2 text-slate-600 dark:text-slate-300"
            >
              <Menu className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="w-full max-w-sm flex items-center gap-2.5 rounded-xl border border-slate-200 dark:border-[#1B2542] bg-slate-50 dark:bg-[#0D1429] px-3.5 py-2 text-left text-xs text-slate-500 dark:text-slate-400 hover:border-blue-500/40 transition-colors cursor-pointer"
            >
              <Search className="h-3.5 w-3.5 shrink-0 text-slate-400" />
              <span className="truncate">
                {lang === "bn"
                  ? "যেকোনো কিছু খুঁজুন... (Ctrl + K)"
                  : "Search anything... (Ctrl + K)"}
              </span>
            </button>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 shrink-0 relative">
            {/* Notifications */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotifOpen((v) => !v);
                  setLangOpen(false);
                  setProfileOpen(false);
                }}
                aria-label="Notifications"
                className="relative flex h-9 w-9 items-center justify-center rounded-xl border border-slate-200 dark:border-[#1B2542] bg-slate-50 dark:bg-[#0D1429] text-slate-600 dark:text-slate-300 hover:text-blue-500 dark:hover:text-white transition-colors cursor-pointer"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -right-1 flex h-4 w-4 items-center justify-center rounded-full bg-rose-500 text-[10px] font-bold text-white tabular-nums">
                    {unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-72 rounded-2xl border border-slate-200 dark:border-[#1D2A4D] bg-white dark:bg-[#0C1329] p-3 shadow-2xl z-50">
                  <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-200 dark:border-[#192441]">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">
                      Notifications
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setNotifications((prev) =>
                          prev.map((n) => ({ ...n, unread: false }))
                        )
                      }
                      className="text-[11px] text-blue-500 hover:underline cursor-pointer"
                    >
                      Mark all read
                    </button>
                  </div>
                  <div className="space-y-2">
                    {notifications.map((n) => (
                      <div
                        key={n.id}
                        className="rounded-xl bg-slate-50 dark:bg-[#111B36] p-2.5 text-xs"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-slate-900 dark:text-white">
                            {n.title}
                          </span>
                          <span className="text-[10px] text-slate-400">{n.time}</span>
                        </div>
                        <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                          {n.detail}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Theme Toggle */}
            <button
              type="button"
              onClick={() => setIsDark((d) => !d)}
              aria-label="Toggle dark or light theme"
              className="flex h-9 w-9 items-center justify-center rounded-xl border border-slate-200 dark:border-[#1B2542] bg-slate-50 dark:bg-[#0D1429] text-slate-600 dark:text-slate-300 hover:text-amber-400 transition-colors cursor-pointer"
            >
              {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            {/* Language Selector */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setLangOpen((v) => !v);
                  setNotifOpen(false);
                  setProfileOpen(false);
                }}
                className="flex items-center gap-1.5 rounded-xl border border-slate-200 dark:border-[#1B2542] bg-slate-50 dark:bg-[#0D1429] px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/40 cursor-pointer whitespace-nowrap"
              >
                <span>{lang === "en" ? "English" : "বাংলা"}</span>
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
              </button>

              {langOpen && (
                <div className="absolute right-0 mt-2 w-32 rounded-xl border border-slate-200 dark:border-[#1D2A4D] bg-white dark:bg-[#0C1329] p-1.5 shadow-xl z-50">
                  <button
                    type="button"
                    onClick={() => {
                      setLang("en");
                      setLangOpen(false);
                    }}
                    className={`w-full rounded-lg px-2.5 py-1.5 text-left text-xs cursor-pointer ${
                      lang === "en"
                        ? "bg-blue-500/15 text-blue-400 font-semibold"
                        : "text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                    }`}
                  >
                    English
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setLang("bn");
                      setLangOpen(false);
                    }}
                    className={`w-full rounded-lg px-2.5 py-1.5 text-left text-xs cursor-pointer ${
                      lang === "bn"
                        ? "bg-blue-500/15 text-blue-400 font-semibold"
                        : "text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                    }`}
                  >
                    বাংলা
                  </button>
                </div>
              )}
            </div>

            {/* Admin Profile */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setProfileOpen((v) => !v);
                  setNotifOpen(false);
                  setLangOpen(false);
                }}
                className="flex items-center gap-2 rounded-xl border border-slate-200 dark:border-[#1B2542] bg-slate-50 dark:bg-[#0D1429] pl-1.5 pr-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/40 cursor-pointer whitespace-nowrap"
              >
                <AdminAvatarSVG />
                <span>Admin</span>
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-48 rounded-xl border border-slate-200 dark:border-[#1D2A4D] bg-white dark:bg-[#0C1329] p-2 shadow-xl z-50 text-xs">
                  <div className="px-2 py-1.5 border-b border-slate-200 dark:border-[#192441] mb-1">
                    <div className="font-semibold text-slate-900 dark:text-white">
                      Lead Security Engineer
                    </div>
                    <div className="font-mono text-[10px] text-sky-400">
                      Python 3.12.7 · venv active
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveNav("project-manager");
                      setProfileOpen(false);
                    }}
                    className="w-full rounded-lg px-2 py-1.5 text-left text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    Project Manager
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveNav("settings");
                      setProfileOpen(false);
                    }}
                    className="w-full rounded-lg px-2 py-1.5 text-left text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    Python Settings
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Main Workspace + Right Telemetry/AI Column */}
        <main className="flex-1 p-4 sm:p-5 grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          {/* Center Workspace (8/12 or 9/12 on ultra-wide) */}
          <div className="xl:col-span-8 2xl:col-span-9 min-w-0 space-y-5">
            {activeNav === "dashboard" ? (
              <>
                <HeroCyberBanner
                  lang={lang}
                  onNewAnalysis={() => setNewAnalysisOpen(true)}
                  onViewDocs={() => setActiveNav("documentation")}
                />

                {/* Our Powerful Modules (10-Card 5x2 Grid) */}
                <section>
                  <div className="flex items-center justify-between mb-3">
                    <h2 className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white">
                      {lang === "bn" ? (
                        "আমাদের শক্তিশালী পাইথন মডিউলসমূহ"
                      ) : (
                        <>
                          Our{" "}
                          <span className="text-violet-500 dark:text-violet-400">
                            Powerful
                          </span>{" "}
                          Modules
                        </>
                      )}
                    </h2>
                    <span className="hidden sm:inline-flex items-center gap-1.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      <Terminal className="h-3.5 w-3.5 text-sky-400" />
                      10 Native Python Modules
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-3">
                    {POWERFUL_MODULES.map((mod) => (
                      <button
                        key={mod.id}
                        type="button"
                        onClick={() => setActiveNav(mod.id)}
                        className="group relative flex flex-col justify-between rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1226] p-4 text-left hover:border-blue-500/55 hover:bg-slate-50/80 dark:hover:bg-[#101A36] hover:-translate-y-0.5 transition-all cursor-pointer"
                      >
                        <div>
                          <ColorfulModuleIcon
                            accentColor={mod.accentColor}
                            iconName={mod.iconName}
                          />
                          <h3 className="mt-3 font-display text-[13.5px] font-semibold text-slate-900 dark:text-white leading-snug">
                            {mod.title}
                          </h3>
                          <p className="mt-1 text-[11.5px] leading-relaxed text-slate-500 dark:text-slate-400 pr-5">
                            {mod.description}
                          </p>
                        </div>

                        <span className="self-end mt-2 flex h-6 w-6 items-center justify-center rounded-full border border-slate-200 dark:border-slate-700/60 bg-slate-100 dark:bg-[#141F3E] text-slate-500 dark:text-slate-300 group-hover:bg-blue-600 group-hover:border-blue-500 group-hover:text-white transition-colors">
                          <ArrowRight className="h-3.5 w-3.5" />
                        </span>
                      </button>
                    ))}
                  </div>
                </section>

                {/* Bottom Row: Recent Projects + Analytics Dashboard */}
                <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                  {/* Recent Projects */}
                  <div className="lg:col-span-5 rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4 sm:p-5 flex flex-col justify-between">
                    <div>
                      <div className="flex items-center justify-between mb-3.5">
                        <h2 className="font-display text-[15px] font-semibold text-slate-900 dark:text-white">
                          Recent Projects
                        </h2>
                        <button
                          type="button"
                          onClick={() => setActiveNav("project-manager")}
                          className="inline-flex items-center gap-1 text-xs font-medium text-blue-500 hover:text-blue-400 cursor-pointer"
                        >
                          <span>View All</span>
                          <ArrowRight className="h-3.5 w-3.5" />
                        </button>
                      </div>

                      <div className="space-y-2.5">
                        {projects.slice(0, 4).map((proj) => (
                          <button
                            key={proj.id}
                            type="button"
                            onClick={() => setSelectedProject(proj)}
                            className="w-full flex items-center justify-between gap-3 rounded-xl border border-slate-200/70 dark:border-[#192441] bg-slate-50/70 dark:bg-[#0F1730] px-3 py-2.5 text-left hover:border-blue-500/40 transition-colors cursor-pointer"
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              <span
                                className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${
                                  PROJECT_ICON_STYLES[proj.iconColor]
                                }`}
                              >
                                {proj.moduleId === "binary-analysis" ? (
                                  <Cpu className="h-4 w-4" />
                                ) : proj.moduleId === "api-discovery" ? (
                                  <Webhook className="h-4 w-4" />
                                ) : proj.moduleId === "ml-analysis" ? (
                                  <FileText className="h-4 w-4" />
                                ) : (
                                  <Box className="h-4 w-4" />
                                )}
                              </span>
                              <div className="min-w-0">
                                <div className="truncate text-xs font-semibold text-slate-900 dark:text-white">
                                  {proj.title}
                                </div>
                                <div className="truncate text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                                  {proj.subtitle} · {proj.timeAgo}
                                </div>
                              </div>
                            </div>

                            <span className="shrink-0 rounded-md border border-emerald-500/25 bg-emerald-500/15 px-2.5 py-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                              {proj.status}
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>

                  {/* Analytics Dashboard */}
                  <div className="lg:col-span-7">
                    <AnalyticsChart
                      totalAnalyses={totalAnalyses}
                      successRate={telemetry.successRate}
                      avgDurationMs={telemetry.avgDurationMs}
                    />
                  </div>
                </section>
              </>
            ) : (
              <ModuleWorkbench
                activeNav={activeNav}
                projects={projects}
                onBackDashboard={() => setActiveNav("dashboard")}
                onAddProject={handleAddProject}
                onDeleteProject={handleDeleteProject}
                onSelectProject={(p) => setSelectedProject(p)}
              />
            )}
          </div>

          {/* Right Sidebar Column: System Overview + AI Assistant */}
          <aside className="xl:col-span-4 2xl:col-span-3 flex flex-col gap-4">
            <SystemOverviewCard
              activeJobs={telemetry.activeJobs}
              completedCount={completedTotal}
              totalProjects={Math.max(projects.length, telemetry.projectCount) + 53}
            />
            <AIAssistantPanel activeModuleTitle={activeNavMeta.label} />
          </aside>
        </main>

        {/* Bottom Footer */}
        <footer className="border-t border-slate-200 dark:border-[#141D35] px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3 text-[11.5px] text-slate-500 dark:text-slate-400">
          <div className="flex flex-wrap items-center gap-2">
            <span>© 2025 REAPay. All rights reserved.</span>
            <span aria-hidden="true">|</span>
            <span>Reverse Engineer Anything. Reimagine Everything.</span>
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={() => setFooterTopic("GitHub")}
              className="hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
            >
              GitHub
            </button>
            <button
              type="button"
              onClick={() => setFooterTopic("Discord")}
              className="hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
            >
              Discord
            </button>
            <button
              type="button"
              onClick={() => setFooterTopic("YouTube")}
              className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
            >
              <Play className="h-3 w-3" />
              <span>YouTube</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveNav("documentation")}
              className="hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
            >
              Documentation
            </button>
            <button
              type="button"
              onClick={() => setFooterTopic("Changelog")}
              className="hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
            >
              Changelog
            </button>
            <span className="font-mono font-semibold text-emerald-500 dark:text-emerald-400">
              v2.0.0
            </span>
          </div>
        </footer>
      </div>

      {/* Modals */}
      <NewAnalysisModal
        open={newAnalysisOpen}
        onClose={() => setNewAnalysisOpen(false)}
        onCreated={(proj) => {
          handleAddProject(proj);
          setSelectedProject(proj);
        }}
      />

      <CommandPaletteModal
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        projects={projects}
        onNavigate={(id) => setActiveNav(id)}
        onSelectProject={(p) => setSelectedProject(p)}
      />

      <ProjectDetailModal
        project={selectedProject}
        onClose={() => setSelectedProject(null)}
        onOpenWorkbench={(modId) => setActiveNav(modId)}
      />

      <FooterInfoModal
        topic={footerTopic}
        onClose={() => setFooterTopic(null)}
      />
    </div>
  );
}
