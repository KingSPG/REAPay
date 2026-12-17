import { ChangeEvent, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  Database,
  Download,
  Info,
  Play,
  Puzzle,
  Server,
  Settings as SettingsIcon,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
} from "lucide-react";
import { POWERFUL_MODULES, PYTHON_DOCS_SECTIONS } from "../data/reapayData";
import { AnalysisFinding, ModuleDefinition, NavId, ProjectItem } from "../types/reapay";

interface ModuleWorkbenchProps {
  activeNav: NavId;
  projects: ProjectItem[];
  onBackDashboard: () => void;
  onAddProject: (project: ProjectItem) => void;
  onDeleteProject: (id: string) => void;
  onSelectProject: (project: ProjectItem) => void;
}

interface PluginItem {
  plugin_id: string;
  name: string;
  version: string;
  description: string;
  capabilities?: string[];
  permissions?: string[];
  enabled: boolean;
}

const FALLBACK_MODULE_MAP: Partial<Record<NavId, ModuleDefinition>> = {
  "model-analysis": POWERFUL_MODULES.find((m) => m.id === "ml-analysis"),
};

export function ModuleWorkbench({
  activeNav,
  projects,
  onBackDashboard,
  onAddProject,
  onDeleteProject,
  onSelectProject,
}: ModuleWorkbenchProps) {
  const matchedModule =
    POWERFUL_MODULES.find((m) => m.id === activeNav) ||
    FALLBACK_MODULE_MAP[activeNav];

  const [targetName, setTargetName] = useState(
    matchedModule?.sampleTargetName || "target_module.py"
  );
  const [payload, setPayload] = useState(matchedModule?.samplePayload || "");
  const [sdkLang, setSdkLang] = useState("Python 3.12 (httpx + Pydantic v2)");
  const [running, setRunning] = useState<"none" | "python" | "ai">("none");
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    engine?: string;
    summary: string;
    findings: AnalysisFinding[];
    artifactLabel?: string;
    artifact?: string;
    pythonScript: string;
  } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [projectSearch, setProjectSearch] = useState("");
  const [plugins, setPlugins] = useState<PluginItem[]>([]);
  const [pluginsLoading, setPluginsLoading] = useState(false);
  const [pythonRuntimePath, setPythonRuntimePath] = useState(() => {
    try {
      const saved = localStorage.getItem("reapay_settings_v2");
      return saved ? JSON.parse(saved).pythonRuntimePath || "/usr/bin/python3" : "/usr/bin/python3";
    } catch {
      return "/usr/bin/python3";
    }
  });
  const [sandboxMemoryMb, setSandboxMemoryMb] = useState<number>(() => {
    try {
      const saved = localStorage.getItem("reapay_settings_v2");
      return saved ? Number(JSON.parse(saved).sandboxMemoryMb || 512) : 512;
    } catch {
      return 512;
    }
  });
  const [databaseUrl, setDatabaseUrl] = useState("sqlite:///./data/reapay.db");
  const [settingsSaved, setSettingsSaved] = useState(false);
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagReport, setDiagReport] = useState<{ doctor: string; tests: string; passed: boolean } | null>(null);
  const [serverLive, setServerLive] = useState<{
    health?: Record<string, unknown>;
    doctor?: Record<string, unknown>;
    mcp?: Record<string, unknown>;
    dbStatus?: {
      active_database_url: string;
      active_dialect: string;
      supported_count: number;
      backends: Array<{
        dialect: string;
        name: string;
        schemes: string[];
        ready: boolean;
        installed_drivers: string[];
        supported_drivers: string[];
        example_url: string;
      }>;
    };
  } | null>(null);
  const [ddlDialect, setDdlDialect] = useState("postgresql");
  const [ddlOutput, setDdlOutput] = useState("");
  const [ddlLoading, setDdlLoading] = useState(false);
  const [dbDumpInput, setDbDumpInput] = useState(
    `CREATE TABLE users (\n  id SERIAL PRIMARY KEY,\n  email TEXT NOT NULL,\n  password_hash TEXT NOT NULL\n);\nINSERT INTO users (email, password_hash) VALUES ('admin@reapay.dev', 'hash_redacted_123');`
  );
  const [dbInspectResult, setDbInspectResult] = useState<Record<string, unknown> | null>(null);
  const [dbInspectLoading, setDbInspectLoading] = useState(false);
  const [uploading, setUploading] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [pmTab, setPmTab] = useState<"projects" | "audit">("projects");
  const [auditLogs, setAuditLogs] = useState<Array<Record<string, unknown>>>([]);
  const [jobHistory, setJobHistory] = useState<Array<Record<string, unknown>>>([]);
  const [bridgeTool, setBridgeTool] = useState("ghidra");
  const [bridgeTarget, setBridgeTarget] = useState("./sample_firmware.elf");
  const [bridgePlan, setBridgePlan] = useState<Record<string, unknown> | null>(null);
  const [hexReport, setHexReport] = useState<{
    target: string;
    size_bytes: number;
    overall_entropy: number;
    packed_or_encrypted_likely: boolean;
    entropy_regions: Array<{ region: string; offset_start: string; offset_end: string; entropy: number }>;
    hex_preview: string;
    strings_summary: {
      total_unique_strings: number;
      urls: string[];
      ip_addresses: string[];
      sensitive_string_hints: string[];
      strings: string[];
    };
  } | null>(null);
  const [hexLoading, setHexLoading] = useState(false);

  useEffect(() => {
    if (matchedModule) {
      setTargetName(matchedModule.sampleTargetName);
      setPayload(matchedModule.samplePayload);
      setResult(null);
      setHexReport(null);
      setError(null);
    }
  }, [activeNav, matchedModule]);

  useEffect(() => {
    if (activeNav === "plugins") {
      setPluginsLoading(true);
      fetch("/api/python-plugins")
        .then((r) => r.json())
        .then((data) => {
          if (Array.isArray(data.plugins)) {
            setPlugins(data.plugins);
          }
        })
        .catch(() => {
          // leave empty on network failure
        })
        .finally(() => setPluginsLoading(false));
    } else if (activeNav === "project-manager") {
      Promise.all([
        fetch("/api/audit-logs").then((r) => (r.ok ? r.json() : { logs: [] })),
        fetch("/api/jobs").then((r) => (r.ok ? r.json() : { jobs: [] })),
      ])
        .then(([a, j]) => {
          if (Array.isArray(a.logs)) setAuditLogs(a.logs);
          if (Array.isArray(j.jobs)) setJobHistory(j.jobs);
        })
        .catch(() => undefined);
    } else if (activeNav === "server-api") {
      Promise.all([
        fetch("/api/health").then((r) => r.json()),
        fetch("/api/python-doctor").then((r) => r.json()),
        fetch("/api/mcp-tools").then((r) => r.json()),
        fetch("/api/database/status").then((r) => r.json()),
      ])
        .then(([health, doctor, mcp, dbStatus]) => setServerLive({ health, doctor, mcp, dbStatus }))
        .catch(() => {
          // ignore transient failure
        });
    } else if (activeNav === "settings") {
      fetch("/api/settings")
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => {
          const s = data?.settings;
          if (s && typeof s === "object") {
            if (s.pythonRuntimePath) setPythonRuntimePath(String(s.pythonRuntimePath));
            if (s.sandboxMemoryMb) setSandboxMemoryMb(Number(s.sandboxMemoryMb));
            if (s.databaseUrl) setDatabaseUrl(String(s.databaseUrl));
          }
        })
        .catch(() => undefined);
    }
  }, [activeNav]);

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  const downloadFile = (filename: string, content: string, mime = "text/plain") => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const runLocalPythonEngine = async () => {
    if (!payload.trim() || running !== "none") return;
    setRunning("python");
    setError(null);
    try {
      const res = await fetch("/api/python-run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          moduleId: activeNav,
          targetName,
          payload,
          language: sdkLang,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Python engine failed.");
      setResult(data);

      onAddProject({
        id: `proj-${Date.now()}`,
        title: `${matchedModule?.title || "Python"} - ${targetName}`,
        subtitle: data.summary?.slice(0, 44) || "Local Python AST scan complete",
        timeAgo: "Just now",
        status: "Completed",
        moduleId: activeNav,
        iconColor: "emerald",
        summary: data.summary,
        pythonSnippet: data.pythonScript,
        findings: data.findings || [],
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run Python engine.");
    } finally {
      setRunning("none");
    }
  };

  const runModuleAnalysis = async () => {
    if (!payload.trim() || running !== "none") return;
    setRunning("ai");
    setError(null);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetName,
          moduleType: matchedModule?.title || activeNav,
          payload,
          language: sdkLang,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Analysis failed.");
      setResult({ ...data, engine: "REAPay Gemini + Python Core" });

      onAddProject({
        id: `proj-${Date.now()}`,
        title: `${matchedModule?.title || "Python"} - ${targetName}`,
        subtitle: data.summary?.slice(0, 44) || "AI Python analysis completed",
        timeAgo: "Just now",
        status: "Completed",
        moduleId: activeNav,
        iconColor: "blue",
        summary: data.summary,
        pythonSnippet: data.pythonScript,
        findings: data.findings || [],
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run Python analysis.");
    } finally {
      setRunning("none");
    }
  };

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || uploading) return;

    setUploading(true);
    setError(null);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = "";
      const chunkSize = 0x8000;
      for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
      }
      const contentBase64 = btoa(binary);
      const res = await fetch("/api/python-upload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: file.name,
          moduleId: activeNav,
          contentBase64,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "File inspection failed.");
      setTargetName(file.name);
      setResult(data);
      if (data.project) {
        onAddProject(data.project);
      } else {
        onAddProject({
          id: `proj-${Date.now()}`,
          title: `File Upload - ${file.name}`,
          subtitle: data.summary?.slice(0, 44) || "Uploaded file inspected",
          timeAgo: "Just now",
          status: "Completed",
          moduleId: activeNav,
          iconColor: "emerald",
          summary: data.summary,
          pythonSnippet: data.pythonScript,
          findings: data.findings || [],
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to inspect uploaded file.");
    } finally {
      setUploading(false);
    }
  };

  const generateDialectDdl = async (dialect: string) => {
    setDdlLoading(true);
    try {
      const res = await fetch("/api/database/ddl", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dialect }),
      });
      const data = await res.json();
      if (res.ok && data.ddl) {
        setDdlOutput(data.ddl);
      }
    } finally {
      setDdlLoading(false);
    }
  };

  const runDbDumpInspect = async () => {
    if (!dbDumpInput.trim() || dbInspectLoading) return;
    setDbInspectLoading(true);
    try {
      const res = await fetch("/api/database/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload: dbDumpInput, targetName: "schema_dump.sql" }),
      });
      const data = await res.json();
      setDbInspectResult(data);
    } finally {
      setDbInspectLoading(false);
    }
  };

  // 1. Documentation View
  if (activeNav === "documentation") {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <button
              type="button"
              onClick={onBackDashboard}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-500 hover:text-blue-400 mb-1 cursor-pointer"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to Dashboard
            </button>
            <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
              REAPay Python Framework Documentation
            </h1>
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Official Python 3.12+ SDK reference, AsyncIO pipelines, and CLI automation guides.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={async () => {
                setDiagLoading(true);
                try {
                  const [docRes, testRes] = await Promise.all([
                    fetch("/api/python-doctor"),
                    fetch("/api/python-tests", { method: "POST" }),
                  ]);
                  const docJson = await docRes.json();
                  const testJson = await testRes.json();
                  setDiagReport({
                    doctor: JSON.stringify(docJson, null, 2),
                    tests: testJson.output || "",
                    passed: Boolean(testJson.passed),
                  });
                } finally {
                  setDiagLoading(false);
                }
              }}
              disabled={diagLoading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 font-mono text-xs font-semibold text-emerald-400 hover:bg-emerald-500/25 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              <span>{diagLoading ? "Running Python Tests..." : "Verify Python Suite & Doctor"}</span>
            </button>
            <span className="rounded-lg border border-blue-500/30 bg-blue-500/10 px-3 py-1.5 font-mono text-xs text-blue-400">
              reapay==2.0.0
            </span>
          </div>
        </div>

        {diagReport && (
          <div className="rounded-2xl border border-emerald-500/30 bg-[#071324] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="font-display text-sm font-semibold text-emerald-400">
                {diagReport.passed
                  ? "Python Unit Test Suite & Runtime Doctor Passed"
                  : "Python Diagnostic Output"}
              </span>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-emerald-300 overflow-x-auto max-h-60">
                {diagReport.tests}
              </pre>
              <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-sky-200 overflow-x-auto max-h-60">
                {diagReport.doctor}
              </pre>
            </div>
          </div>
        )}

        <div className="space-y-4">
          {PYTHON_DOCS_SECTIONS.map((sec, idx) => (
            <div
              key={sec.title}
              className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-5"
            >
              <div className="flex items-center justify-between gap-3 mb-2">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  {sec.title}
                </h2>
                <button
                  type="button"
                  onClick={() => copyText(`doc-${idx}`, sec.code)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs text-slate-500 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  {copiedId === `doc-${idx}` ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
              <p className="text-sm text-slate-600 dark:text-slate-400 mb-3">{sec.description}</p>
              <pre className="rounded-xl border border-slate-200 dark:border-[#182240] bg-slate-950 p-4 font-mono text-xs text-sky-200 overflow-x-auto leading-relaxed">
                {sec.code}
              </pre>
            </div>
          ))}
        </div>
      </div>
    );
  }

  // 2. Project Manager View
  if (activeNav === "project-manager") {
    const filtered = projects.filter(
      (p) =>
        p.title.toLowerCase().includes(projectSearch.toLowerCase()) ||
        p.subtitle.toLowerCase().includes(projectSearch.toLowerCase())
    );
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <button
              type="button"
              onClick={onBackDashboard}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-500 hover:text-blue-400 mb-1 cursor-pointer"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to Dashboard
            </button>
            <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
              Python Project Manager & Audit Trail
            </h1>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setPmTab("projects")}
              className={`rounded-xl px-3.5 py-2 text-xs font-semibold cursor-pointer ${
                pmTab === "projects"
                  ? "bg-blue-600 text-white"
                  : "border border-slate-200 dark:border-[#1E2C4F] text-slate-600 dark:text-slate-300"
              }`}
            >
              Saved Projects ({projects.length})
            </button>
            <button
              type="button"
              onClick={() => setPmTab("audit")}
              className={`rounded-xl px-3.5 py-2 text-xs font-semibold cursor-pointer ${
                pmTab === "audit"
                  ? "bg-blue-600 text-white"
                  : "border border-slate-200 dark:border-[#1E2C4F] text-slate-600 dark:text-slate-300"
              }`}
            >
              Audit & Job Trail ({auditLogs.length + jobHistory.length})
            </button>
            {pmTab === "projects" && (
              <input
                type="text"
                value={projectSearch}
                onChange={(e) => setProjectSearch(e.target.value)}
                placeholder="Filter projects..."
                className="rounded-xl border border-slate-200 dark:border-[#1E2C4F] bg-white dark:bg-[#0D152B] px-3.5 py-2 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
              />
            )}
          </div>
        </div>

        {pmTab === "projects" ? (
          <div className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] overflow-hidden">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#192441] text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-4">Project Target</th>
                  <th className="py-3 px-4">Summary</th>
                  <th className="py-3 px-4">Updated</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-[#151F3B] text-sm">
                {filtered.map((p) => (
                  <tr
                    key={p.id}
                    onClick={() => onSelectProject(p)}
                    className="hover:bg-slate-50 dark:hover:bg-[#101933] cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-4 font-medium text-slate-900 dark:text-white">
                      {p.title}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-500 dark:text-slate-400">
                      {p.subtitle}
                    </td>
                    <td className="py-3 px-4 text-xs font-mono text-slate-400 tabular-nums">
                      {p.timeAgo}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-2">
                        <span className="inline-block rounded-md bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-500 dark:text-emerald-400">
                          {p.status}
                        </span>
                        <button
                          type="button"
                          title="Export Python Script"
                          onClick={(e) => {
                            e.stopPropagation();
                            downloadFile(`${p.id}.py`, p.pythonSnippet, "text/x-python");
                          }}
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-blue-500/15 hover:text-blue-400 cursor-pointer"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          title="Delete Project"
                          onClick={(e) => {
                            e.stopPropagation();
                            onDeleteProject(p.id);
                          }}
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-400 cursor-pointer"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4 space-y-2">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                Forensic Database Audit Logs
              </h2>
              {auditLogs.length === 0 ? (
                <div className="text-xs text-slate-400 py-4">No audit events recorded yet. Run an analysis or update settings to populate the trail.</div>
              ) : (
                <div className="space-y-2 max-h-80 overflow-y-auto">
                  {auditLogs.slice(0, 30).map((log, idx) => (
                    <div key={String(log.id || idx)} className="rounded-xl border border-slate-200/70 dark:border-[#192441] bg-slate-50/70 dark:bg-[#0F1730] p-2.5 text-xs">
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <span className="text-sky-400 font-semibold">{String(log.action || "")}</span>
                        <span className="text-emerald-400">{String(log.outcome || "")}</span>
                      </div>
                      <div className="text-slate-600 dark:text-slate-300 truncate mt-0.5">{String(log.target || "")}</div>
                      <div className="text-[10px] font-mono text-slate-400 mt-0.5">{String(log.actor || "")} · {String(log.created_at || "")}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4 space-y-2">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                Recorded Execution Jobs
              </h2>
              {jobHistory.length === 0 ? (
                <div className="text-xs text-slate-400 py-4">No execution jobs recorded yet.</div>
              ) : (
                <div className="space-y-2 max-h-80 overflow-y-auto">
                  {jobHistory.slice(0, 30).map((job, idx) => (
                    <div key={String(job.id || idx)} className="rounded-xl border border-slate-200/70 dark:border-[#192441] bg-slate-50/70 dark:bg-[#0F1730] p-2.5 text-xs">
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <span className="text-blue-400 font-semibold">{String(job.module || "")}</span>
                        <span className="text-emerald-400">{Number(job.duration_ms || 0).toFixed(1)} ms</span>
                      </div>
                      <div className="text-[10px] font-mono text-slate-400 mt-0.5">{String(job.status || "")} · {String(job.created_at || "")}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    );
  }

  // 3. Plugins View
  if (activeNav === "plugins") {
    return (
      <div className="space-y-5">
        <div>
          <button
            type="button"
            onClick={onBackDashboard}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-500 hover:text-blue-400 mb-1 cursor-pointer"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Dashboard
          </button>
          <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
            Python Framework Plugins
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Manage native Python wheel extensions and reverse-engineering bridges.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {pluginsLoading && (
            <div className="col-span-full text-xs font-mono text-slate-400">
              Loading live plugins from reapay.plugins.PluginRegistry...
            </div>
          )}
          {plugins.map((plg, i) => (
            <div
              key={plg.plugin_id}
              className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4 flex items-start justify-between gap-4"
            >
              <div className="flex items-start gap-3">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-blue-500/15 text-blue-400">
                  <Puzzle className="h-5 w-5" />
                </span>
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                      {plg.name}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">v{plg.version}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{plg.description}</p>
                  {plg.capabilities && plg.capabilities.length > 0 && (
                    <div className="mt-1.5 font-mono text-[10px] text-sky-400">
                      {plg.capabilities.join(" · ")}
                    </div>
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={async () => {
                  const nextEnabled = !plg.enabled;
                  setPlugins((prev) =>
                    prev.map((item, idx) =>
                      idx === i ? { ...item, enabled: nextEnabled } : item
                    )
                  );
                  try {
                    const res = await fetch("/api/python-plugins/toggle", {
                      method: "POST",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({ plugin_id: plg.plugin_id, enabled: nextEnabled }),
                    });
                    const data = await res.json();
                    if (res.ok && Array.isArray(data.plugins)) {
                      setPlugins(data.plugins);
                    }
                  } catch {
                    // keep optimistic UI state
                  }
                }}
                className={`rounded-lg px-3 py-1 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                  plg.enabled
                    ? "bg-emerald-500/15 text-emerald-500 dark:text-emerald-400 border border-emerald-500/30"
                    : "bg-slate-200 dark:bg-slate-800 text-slate-500 dark:text-slate-400"
                }`}
              >
                {plg.enabled ? "Active" : "Enable"}
              </button>
            </div>
          ))}
        </div>
      </div>
    );
  }

  // 4. Server & API, Settings, Help & Support
  if (activeNav === "server-api" || activeNav === "settings" || activeNav === "help-support") {
    return (
      <div className="space-y-5">
        <div>
          <button
            type="button"
            onClick={onBackDashboard}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-500 hover:text-blue-400 mb-1 cursor-pointer"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Dashboard
          </button>
          <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
            {activeNav === "server-api"
              ? "FastAPI, MCP & Python RPC Server"
              : activeNav === "settings"
                ? "Python Environment Settings"
                : "Help & Python Support"}
          </h1>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-5 space-y-4">
          {activeNav === "server-api" && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-emerald-400 text-sm font-medium">
                  <Server className="h-4 w-4" />
                  <span>Live Python Core, Universal Multi-DB & MCP Server Active</span>
                </div>
                {serverLive?.dbStatus && (
                  <span className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono text-[11px] text-cyan-300">
                    Active DB: {serverLive.dbStatus.active_dialect.toUpperCase()} ({serverLive.dbStatus.supported_count} engines supported)
                  </span>
                )}
              </div>

              <pre className="rounded-xl bg-slate-950 border border-slate-800 p-4 font-mono text-xs text-sky-200 overflow-x-auto">
{`# Start FastAPI HTTP server OR JSON-RPC 2.0 MCP STDIO Server:
uvicorn reapay.server:app --host 0.0.0.0 --port 8000 --workers 4
python3 -m reapay mcp serve

# Multi-Database CLI & Live API Endpoints:
GET  /api/telemetry         # Live OS RAM/CPU & persistent DB job analytics
GET  /api/database/status   # 9 database backends (SQLite, PostgreSQL, MySQL, MSSQL, DuckDB, Oracle, MongoDB, Redis, JSON)
POST /api/database/ddl      # Generate REAPay schema DDL for any SQL/NoSQL engine
POST /api/database/inspect  # Forensic inspection of SQL dumps, JSON/NDJSON & CSV
POST /api/python-upload     # Binary/APK/ASAR/GGUF/PE/.NET/SQLite file upload inspection
GET  /api/mcp-tools         # 13 MCP tool manifests`}
              </pre>

              {serverLive?.dbStatus && (
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                    <Database className="h-4 w-4 text-sky-400" />
                    <span>Universal Any-Database Engine Matrix ({serverLive.dbStatus.supported_count} Backends)</span>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                    {serverLive.dbStatus.backends.map((bk) => (
                      <div
                        key={bk.dialect}
                        className="rounded-xl border border-slate-200 dark:border-[#1B2644] bg-slate-50/70 dark:bg-[#0D152B] p-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-900 dark:text-white">
                            {bk.name}
                          </span>
                          <span
                            className={`rounded-md px-2 py-0.5 font-mono text-[10px] ${
                              bk.ready
                                ? "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
                                : "bg-amber-500/10 text-amber-300 border border-amber-500/25"
                            }`}
                          >
                            {bk.ready ? "Ready" : "Driver Needed"}
                          </span>
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-slate-400 truncate">
                          {bk.example_url}
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-sky-400">
                          Drivers: {bk.supported_drivers.join(", ")}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Multi-Dialect Schema DDL Generator */}
              <div className="rounded-xl border border-slate-200 dark:border-[#1B2644] bg-slate-50/50 dark:bg-[#0D152B]/60 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    Multi-Database Schema DDL Generator
                  </span>
                  <div className="flex items-center gap-2">
                    <select
                      value={ddlDialect}
                      onChange={(e) => setDdlDialect(e.target.value)}
                      className="rounded-lg border border-slate-200 dark:border-[#1F2C4E] bg-white dark:bg-[#0A1022] px-2.5 py-1.5 text-xs font-mono text-slate-800 dark:text-slate-200"
                    >
                      <option value="postgresql">PostgreSQL (JSONB)</option>
                      <option value="mysql">MySQL / MariaDB (InnoDB)</option>
                      <option value="mssql">Microsoft SQL Server</option>
                      <option value="sqlite">SQLite 3</option>
                      <option value="duckdb">DuckDB Analytical</option>
                      <option value="oracle">Oracle Database</option>
                      <option value="mongodb">MongoDB Collections</option>
                      <option value="redis">Redis Keyspace</option>
                      <option value="jsonfile">JSON Document Store</option>
                    </select>
                    <button
                      type="button"
                      onClick={() => generateDialectDdl(ddlDialect)}
                      disabled={ddlLoading}
                      className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
                    >
                      {ddlLoading ? "Generating..." : "Generate Schema DDL"}
                    </button>
                  </div>
                </div>
                {ddlOutput && (
                  <div className="space-y-1.5">
                    <div className="flex justify-end">
                      <button
                        type="button"
                        onClick={() => copyText("ddl-out", ddlOutput)}
                        className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300 cursor-pointer"
                      >
                        {copiedId === "ddl-out" ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{copiedId === "ddl-out" ? "Copied DDL" : "Copy DDL"}</span>
                      </button>
                    </div>
                    <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-emerald-300 overflow-x-auto max-h-56">
                      {ddlOutput}
                    </pre>
                  </div>
                )}
              </div>

              {/* Forensic SQL Dump / Document Store Inspector */}
              <div className="rounded-xl border border-slate-200 dark:border-[#1B2644] bg-slate-50/50 dark:bg-[#0D152B]/60 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    Forensic SQL Dump & NoSQL Document Inspector
                  </span>
                  <button
                    type="button"
                    onClick={runDbDumpInspect}
                    disabled={dbInspectLoading || !dbDumpInput.trim()}
                    className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-400 hover:bg-emerald-500/25 cursor-pointer"
                  >
                    {dbInspectLoading ? "Inspecting..." : "Inspect SQL / JSON / CSV"}
                  </button>
                </div>
                <textarea
                  rows={4}
                  value={dbDumpInput}
                  onChange={(e) => setDbDumpInput(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-950 p-3 font-mono text-xs text-slate-100"
                />
                {dbInspectResult && (
                  <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-sky-200 overflow-x-auto max-h-56">
                    {JSON.stringify(dbInspectResult, null, 2)}
                  </pre>
                )}
              </div>

              {/* Decompiler Bridge Headless Command Planner */}
              <div className="rounded-xl border border-slate-200 dark:border-[#1B2644] bg-slate-50/50 dark:bg-[#0D152B]/60 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    External Decompiler Bridge Command Planner
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      value={bridgeTool}
                      onChange={(e) => setBridgeTool(e.target.value)}
                      className="rounded-lg border border-slate-200 dark:border-[#1F2C4E] bg-white dark:bg-[#0A1022] px-2.5 py-1.5 text-xs font-mono text-slate-800 dark:text-slate-200"
                    >
                      <option value="ghidra">Ghidra Headless</option>
                      <option value="rizin">Rizin / Radare2</option>
                      <option value="jadx">JADX Android APK</option>
                      <option value="lldb">LLDB Debugger</option>
                      <option value="objdump">GNU Objdump</option>
                      <option value="frida">Frida Instrumentation</option>
                    </select>
                    <input
                      type="text"
                      value={bridgeTarget}
                      onChange={(e) => setBridgeTarget(e.target.value)}
                      className="rounded-lg border border-slate-200 dark:border-[#1F2C4E] bg-white dark:bg-[#0A1022] px-2.5 py-1.5 text-xs font-mono text-slate-800 dark:text-slate-200"
                    />
                    <button
                      type="button"
                      onClick={async () => {
                        const res = await fetch("/api/bridges/plan", {
                          method: "POST",
                          headers: { "Content-Type": "application/json" },
                          body: JSON.stringify({ toolId: bridgeTool, targetPath: bridgeTarget }),
                        });
                        if (res.ok) setBridgePlan(await res.json());
                      }}
                      className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500 cursor-pointer"
                    >
                      Plan Bridge Command
                    </button>
                  </div>
                </div>
                {bridgePlan && (
                  <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-emerald-300 overflow-x-auto max-h-48">
                    {JSON.stringify(bridgePlan, null, 2)}
                  </pre>
                )}
              </div>

              {serverLive && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-emerald-300 overflow-x-auto max-h-60">
                    {JSON.stringify(serverLive.doctor, null, 2)}
                  </pre>
                  <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-sky-200 overflow-x-auto max-h-60">
                    {JSON.stringify(serverLive.mcp, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}

          {activeNav === "settings" && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                    Primary Python Interpreter
                  </label>
                  <div className="flex items-center gap-2">
                    <SettingsIcon className="h-4 w-4 text-blue-400 shrink-0" />
                    <input
                      type="text"
                      value={pythonRuntimePath}
                      onChange={(e) => {
                        setPythonRuntimePath(e.target.value);
                        setSettingsSaved(false);
                      }}
                      className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#0D152B] px-3 py-2 font-mono text-xs text-slate-900 dark:text-white"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                    Sandbox Memory Limit (MB)
                  </label>
                  <input
                    type="number"
                    value={sandboxMemoryMb}
                    onChange={(e) => {
                      setSandboxMemoryMb(Number(e.target.value));
                      setSettingsSaved(false);
                    }}
                    className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#0D152B] px-3 py-2 font-mono text-xs text-slate-900 dark:text-white tabular-nums"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                  Database Connection URL (SQLite, PostgreSQL, MySQL, MSSQL, DuckDB, Oracle, MongoDB, Redis, JSON)
                </label>
                <div className="flex items-center gap-2">
                  <Database className="h-4 w-4 text-cyan-400 shrink-0" />
                  <input
                    type="text"
                    value={databaseUrl}
                    onChange={(e) => {
                      setDatabaseUrl(e.target.value);
                      setSettingsSaved(false);
                    }}
                    className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#0D152B] px-3 py-2 font-mono text-xs text-slate-900 dark:text-white"
                  />
                </div>
              </div>
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={async () => {
                    const payloadSettings = { pythonRuntimePath, sandboxMemoryMb, databaseUrl };
                    localStorage.setItem("reapay_settings_v2", JSON.stringify(payloadSettings));
                    await fetch("/api/settings", {
                      method: "POST",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify(payloadSettings),
                    }).catch(() => undefined);
                    setSettingsSaved(true);
                  }}
                  className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
                >
                  Save Settings to Database
                </button>
                {settingsSaved && (
                  <span className="text-xs font-medium text-emerald-400">
                    Saved to REAPay database
                  </span>
                )}
              </div>
            </div>
          )}

          {activeNav === "help-support" && (
            <div className="space-y-3 text-sm text-slate-600 dark:text-slate-300">
              <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
                <span>REAPay Pro v2.0.0 — Python-First Reverse Engineering</span>
              </div>
              <p>
                Need help inspecting a compiled Python extension, decompiling bytecode, or
                generating an async <code className="font-mono text-sky-400">httpx</code> SDK? Use
                the live <strong>AI Assistant</strong> on the right panel or open any module
                workbench to run interactive Gemini-backed Python analysis.
              </p>
            </div>
          )}
        </div>
      </div>
    );
  }

  // 5. Dedicated Interactive Python Module Workbench (for all 10 Modules + Model Analysis)
  const mod = matchedModule || POWERFUL_MODULES[0];

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <button
            type="button"
            onClick={onBackDashboard}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-500 hover:text-blue-400 mb-1 cursor-pointer"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Dashboard
          </button>
          <div className="flex items-center gap-3">
            <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
              {activeNav === "model-analysis" ? "Model Analysis" : mod.title}
            </h1>
            <span className="rounded-md border border-blue-500/30 bg-blue-500/10 px-2.5 py-0.5 font-mono text-xs text-blue-400">
              {mod.pythonPackage}
            </span>
          </div>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
            {mod.description}
          </p>
        </div>

        <div className="flex items-center gap-2 rounded-xl border border-slate-200 dark:border-[#1E2C50] bg-slate-50 dark:bg-[#0E1630] px-3 py-1.5 font-mono text-xs text-slate-600 dark:text-sky-300">
          <Terminal className="h-3.5 w-3.5 text-blue-400 shrink-0" />
          <span className="truncate max-w-[260px]">{mod.cliCommand}</span>
          <button
            type="button"
            onClick={() => copyText("cli", mod.cliCommand)}
            className="text-slate-400 hover:text-white cursor-pointer"
          >
            {copiedId === "cli" ? (
              <Check className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      </div>

      {/* Capabilities & Python SDK Reference */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-5 rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4 space-y-3">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
            Python Capabilities
          </h2>
          <ul className="space-y-2">
            {mod.capabilities.map((cap) => (
              <li
                key={cap}
                className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300"
              >
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                <span>{cap}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="xl:col-span-7 rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4">
          <div className="flex items-center justify-between mb-2">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              Python 3.12+ SDK Usage
            </h2>
            <button
              type="button"
              onClick={() => copyText("sdk", mod.pythonSnippet)}
              className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-white cursor-pointer"
            >
              {copiedId === "sdk" ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>{copiedId === "sdk" ? "Copied" : "Copy"}</span>
            </button>
          </div>
          <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3.5 font-mono text-[11.5px] text-sky-200 overflow-x-auto leading-relaxed">
            {mod.pythonSnippet}
          </pre>
        </div>
      </div>

      {/* Live AI-Powered Python Analyzer */}
      <div className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Interactive Python Analyzer
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Inspect Python source, bytecode, disassembly, OpenAPI specs, or model metadata.
            </p>
          </div>

          {mod.id === "sdk-generator" && (
            <select
              value={sdkLang}
              onChange={(e) => setSdkLang(e.target.value)}
              className="rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#0D152B] px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200"
            >
              <option value="Python 3.12 (httpx + Pydantic v2)">Python 3.12 Async (Recommended)</option>
              <option value="Python Sync (requests + dataclasses)">Python Sync (requests)</option>
              <option value="TypeScript (fetch)">TypeScript (fetch)</option>
              <option value="Go (net/http)">Go (net/http)</option>
              <option value="Rust (reqwest)">Rust</option>
              <option value="Java (HttpClient)">Java</option>
            </select>
          )}
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <div className="lg:col-span-4">
            <label className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
              Target Filename / Identifier
            </label>
            <input
              type="text"
              value={targetName}
              onChange={(e) => setTargetName(e.target.value)}
              className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#0D152B] px-3 py-2 font-mono text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
            />
          </div>
          <div className="lg:col-span-2 flex items-end">
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={handleFileUpload}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={uploading}
              className="w-full inline-flex items-center justify-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-3 py-2 text-xs font-semibold text-cyan-400 hover:bg-cyan-500/25 disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>{uploading ? "Inspecting..." : "Upload File"}</span>
            </button>
          </div>
          <div className="lg:col-span-3 flex items-end">
            <button
              type="button"
              onClick={runLocalPythonEngine}
              disabled={running !== "none" || !payload.trim()}
              className="w-full inline-flex items-center justify-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-500 dark:text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              <Terminal className="h-3.5 w-3.5" />
              <span>{running === "python" ? "Running Python..." : "Run Python Engine"}</span>
            </button>
          </div>
          <div className="lg:col-span-3 flex items-end">
            <button
              type="button"
              onClick={runModuleAnalysis}
              disabled={running !== "none" || !payload.trim()}
              className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#1677FF] to-[#2563EB] px-3.5 py-2 text-xs font-semibold text-white hover:brightness-110 disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              <span>{running === "ai" ? "Analyzing..." : "Deep AI Analysis"}</span>
            </button>
          </div>
        </div>

        <textarea
          rows={6}
          value={payload}
          onChange={(e) => setPayload(e.target.value)}
          placeholder="Paste Python code, ELF/PE symbol dump, GGUF metadata, or API routes..."
          className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-950 p-3.5 font-mono text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/50"
        />

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-400">
            {error}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            disabled={hexLoading || !payload.trim()}
            onClick={async () => {
              setHexLoading(true);
              try {
                const res = await fetch("/api/python-hex", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ payload, targetName }),
                });
                if (res.ok) setHexReport(await res.json());
              } finally {
                setHexLoading(false);
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-violet-500/40 bg-violet-500/10 px-3 py-1.5 text-xs font-semibold text-violet-300 hover:bg-violet-500/20 disabled:opacity-50 cursor-pointer"
          >
            <span>{hexLoading ? "Profiling Entropy..." : "Hex Dump, Entropy & Strings"}</span>
          </button>

          {result && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  const md = [
                    `# REAPay Analysis Report — ${targetName}`,
                    ``,
                    `- **Engine:** ${result.engine || "REAPay Python Core"}`,
                    ``,
                    `## Summary`,
                    result.summary,
                    ``,
                    `## Findings`,
                    ...result.findings.map((f) => `- **[${f.severity.toUpperCase()}] ${f.title}**: ${f.detail}`),
                    ``,
                    `## Python Automation Script`,
                    "```python",
                    result.pythonScript,
                    "```",
                  ].join("\n");
                  downloadFile(`${targetName}.report.md`, md, "text/markdown");
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-800 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Export .md</span>
              </button>
              <button
                type="button"
                onClick={() => downloadFile(`${targetName}.report.json`, JSON.stringify(result, null, 2), "application/json")}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-800 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Export .json</span>
              </button>
            </div>
          )}
        </div>

        {hexReport && (
          <div className="rounded-xl border border-violet-500/30 bg-[#080E22] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-violet-300">
                Hex & Shannon Entropy Profile — {hexReport.target} ({hexReport.size_bytes} bytes)
              </span>
              <span className="font-mono text-emerald-400">
                Entropy: {hexReport.overall_entropy} bits/byte {hexReport.packed_or_encrypted_likely ? "(High/Packed)" : "(Normal)"}
              </span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {hexReport.entropy_regions.map((r) => (
                <div key={r.region} className="rounded-lg border border-slate-800 bg-slate-950 p-2 text-[11px] font-mono">
                  <div className="text-slate-400">{r.region} ({r.offset_start}–{r.offset_end})</div>
                  <div className="text-cyan-300 font-semibold">{r.entropy} b/B</div>
                </div>
              ))}
            </div>
            <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-sky-200 overflow-x-auto max-h-44">
              {hexReport.hex_preview}
            </pre>
            <div className="text-[11px] font-mono text-slate-400">
              Extracted Strings ({hexReport.strings_summary.total_unique_strings}) · URLs: {hexReport.strings_summary.urls.length} · Secret Hints: {hexReport.strings_summary.sensitive_string_hints.length}
            </div>
          </div>
        )}

        {result && (
          <div className="space-y-4 pt-2 border-t border-slate-200 dark:border-[#1B2644]">
            <div className="rounded-xl border border-blue-500/25 bg-blue-500/5 p-3.5 text-sm text-slate-700 dark:text-slate-200">
              {result.engine && (
                <div className="font-mono text-[11px] font-semibold text-emerald-400 mb-1">
                  Engine: {result.engine}
                </div>
              )}
              {result.summary}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {result.findings.map((f, idx) => (
                <div
                  key={idx}
                  className="rounded-xl border border-slate-200 dark:border-[#1B2644] bg-slate-50/70 dark:bg-[#0F1730] p-3.5"
                >
                  <div className="flex items-center gap-2 mb-1">
                    {f.severity === "critical" ? (
                      <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0" />
                    ) : f.severity === "warning" ? (
                      <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" />
                    ) : (
                      <Info className="h-4 w-4 text-sky-400 shrink-0" />
                    )}
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">
                      {f.title}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">{f.detail}</p>
                </div>
              ))}
            </div>

            {result.artifact && (
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    {result.artifactLabel || "Python Engine Artifact"}
                  </span>
                  <button
                    type="button"
                    onClick={() => copyText("art-py", result.artifact || "")}
                    className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300 cursor-pointer"
                  >
                    {copiedId === "art-py" ? (
                      <Check className="h-3.5 w-3.5" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    <span>{copiedId === "art-py" ? "Copied" : "Copy Output"}</span>
                  </button>
                </div>
                <pre className="rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-sky-200 overflow-x-auto leading-relaxed">
                  {result.artifact}
                </pre>
              </div>
            )}

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs font-semibold text-slate-900 dark:text-white">
                  Generated Python Automation Script
                </span>
                <button
                  type="button"
                  onClick={() => copyText("gen-py", result.pythonScript)}
                  className="inline-flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
                >
                  {copiedId === "gen-py" ? (
                    <Check className="h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  <span>{copiedId === "gen-py" ? "Copied" : "Copy Python"}</span>
                </button>
              </div>
              <pre className="rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-emerald-300 overflow-x-auto leading-relaxed">
                {result.pythonScript}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
