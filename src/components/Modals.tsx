import { ChangeEvent, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Info,
  Play,
  Search,
  Terminal,
  Upload,
  X,
} from "lucide-react";
import { NAV_ITEMS, POWERFUL_MODULES } from "../data/reapayData";
import { NavId, ProjectItem } from "../types/reapay";

interface NewAnalysisModalProps {
  open: boolean;
  onClose: () => void;
  onCreated: (project: ProjectItem) => void;
}

export function NewAnalysisModal({
  open,
  onClose,
  onCreated,
}: NewAnalysisModalProps) {
  const [selectedModId, setSelectedModId] = useState<NavId>("binary-analysis");
  const activeMod =
    POWERFUL_MODULES.find((m) => m.id === selectedModId) || POWERFUL_MODULES[0];

  const [targetName, setTargetName] = useState(activeMod.sampleTargetName);
  const [payload, setPayload] = useState(activeMod.samplePayload);
  const [running, setRunning] = useState<"none" | "python" | "ai" | "upload">("none");
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  if (!open) return null;

  const handleModuleChange = (nextId: NavId) => {
    setSelectedModId(nextId);
    const mod = POWERFUL_MODULES.find((m) => m.id === nextId);
    if (mod) {
      setTargetName(mod.sampleTargetName);
      setPayload(mod.samplePayload);
    }
  };

  const handleRunPython = async () => {
    if (!payload.trim() || running !== "none") return;
    setRunning("python");
    setError(null);
    try {
      const res = await fetch("/api/python-run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          moduleId: activeMod.id,
          targetName,
          payload,
          language: "Python 3.12 (httpx + Pydantic v2)",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Python analysis failed.");

      const newProj: ProjectItem = {
        id: `proj-${Date.now()}`,
        title: `${activeMod.title} - ${targetName}`,
        subtitle: (data.summary || "Python analysis complete").slice(0, 48),
        timeAgo: "Just now",
        status: "Completed",
        moduleId: activeMod.id,
        iconColor: "emerald",
        summary: data.summary,
        pythonSnippet: data.pythonScript,
        findings: data.findings || [],
      };
      onCreated(newProj);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run Python analysis.");
    } finally {
      setRunning("none");
    }
  };

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || running !== "none") return;
    setRunning("upload");
    setError(null);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = "";
      for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      }
      const res = await fetch("/api/python-upload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: file.name,
          moduleId: activeMod.id,
          contentBase64: btoa(binary),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "File inspection failed.");
      onCreated(
        data.project || {
          id: `proj-${Date.now()}`,
          title: `File Upload - ${file.name}`,
          subtitle: (data.summary || "Uploaded file inspected").slice(0, 48),
          timeAgo: "Just now",
          status: "Completed",
          moduleId: activeMod.id,
          iconColor: "emerald",
          summary: data.summary,
          pythonSnippet: data.pythonScript,
          findings: data.findings || [],
        }
      );
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to inspect file.");
    } finally {
      setRunning("none");
    }
  };

  const handleRun = async () => {
    if (!payload.trim() || running !== "none") return;
    setRunning("ai");
    setError(null);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetName,
          moduleType: activeMod.title,
          payload,
          language: "Python 3.12+",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Analysis failed.");

      const newProj: ProjectItem = {
        id: `proj-${Date.now()}`,
        title: `${activeMod.title} - ${targetName}`,
        subtitle: (data.summary || "Python analysis complete").slice(0, 48),
        timeAgo: "Just now",
        status: "Completed",
        moduleId: activeMod.id,
        iconColor: "blue",
        summary: data.summary,
        pythonSnippet: data.pythonScript,
        findings: data.findings || [],
      };
      onCreated(newProj);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run analysis.");
    } finally {
      setRunning("none");
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl rounded-2xl border border-slate-200 dark:border-[#1E2C50] bg-white dark:bg-[#0B1124] p-5 sm:p-6 shadow-2xl space-y-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <div>
            <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
              New Python Reverse Engineering Analysis
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Select a REAPay Python module and target artifact to inspect.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
              Python Module
            </label>
            <select
              value={selectedModId}
              onChange={(e) => handleModuleChange(e.target.value as NavId)}
              className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#0D152B] px-3 py-2 text-xs text-slate-900 dark:text-white"
            >
              {POWERFUL_MODULES.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.title} ({m.pythonPackage})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
              Target Filename / Service
            </label>
            <input
              type="text"
              value={targetName}
              onChange={(e) => setTargetName(e.target.value)}
              className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#0D152B] px-3 py-2 font-mono text-xs text-slate-900 dark:text-white"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
            Source Code, Bytecode, Symbols, or Spec
          </label>
          <textarea
            rows={7}
            value={payload}
            onChange={(e) => setPayload(e.target.value)}
            className="w-full rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-950 p-3 font-mono text-xs text-sky-100 focus:outline-none focus:ring-2 focus:ring-blue-500/50"
          />
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-400">
            {error}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2.5 pt-1">
          <div>
            <input ref={fileRef} type="file" className="hidden" onChange={handleFileUpload} />
            <button
              type="button"
              onClick={() => fileRef.current?.click()}
              disabled={running !== "none"}
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-400 hover:bg-cyan-500/25 disabled:opacity-50 cursor-pointer"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>{running === "upload" ? "Inspecting File..." : "Upload File"}</span>
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-slate-200 dark:border-slate-700 px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleRunPython}
              disabled={running !== "none" || !payload.trim()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-400 hover:bg-emerald-500/25 disabled:opacity-50 cursor-pointer"
            >
              <Terminal className="h-3.5 w-3.5" />
              <span>{running === "python" ? "Running..." : "Run Python Engine"}</span>
            </button>
            <button
              type="button"
              onClick={handleRun}
              disabled={running !== "none" || !payload.trim()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[#1D72FF] px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              <span>{running === "ai" ? "Analyzing..." : "Deep AI Analysis"}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  projects: ProjectItem[];
  onNavigate: (navId: NavId) => void;
  onSelectProject: (p: ProjectItem) => void;
}

export function CommandPaletteModal({
  open,
  onClose,
  projects,
  onNavigate,
  onSelectProject,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");

  if (!open) return null;

  const q = query.trim().toLowerCase();
  const matchedNav = NAV_ITEMS.filter(
    (item) => !q || item.label.toLowerCase().includes(q)
  ).slice(0, 7);
  const matchedProjects = projects.filter(
    (p) =>
      !q ||
      p.title.toLowerCase().includes(q) ||
      p.subtitle.toLowerCase().includes(q)
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 backdrop-blur-sm pt-20 p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-2xl border border-slate-200 dark:border-[#1E2C50] bg-white dark:bg-[#0B1124] shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-slate-200 dark:border-[#192441] px-4 py-3">
          <Search className="h-4 w-4 text-slate-400" />
          <input
            autoFocus
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search REAPay Python modules, projects, or CLI commands..."
            className="flex-1 bg-transparent text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="rounded px-1.5 py-0.5 font-mono text-[11px] text-slate-400 border border-slate-700 cursor-pointer"
          >
            ESC
          </button>
        </div>

        <div className="max-h-[340px] overflow-y-auto p-3 space-y-3">
          <div>
            <div className="px-2 pb-1 text-[11px] font-semibold text-slate-400">
              Modules & Views
            </div>
            {matchedNav.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onNavigate(item.id);
                  onClose();
                }}
                className="w-full flex items-center justify-between rounded-xl px-3 py-2 text-left text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-blue-500/15 hover:text-blue-500 dark:hover:text-white cursor-pointer"
              >
                <span>{item.label}</span>
                <span className="font-mono text-[10px] text-slate-400">
                  reapay.{item.id.replace(/-/g, "_")}
                </span>
              </button>
            ))}
          </div>

          {matchedProjects.length > 0 && (
            <div>
              <div className="px-2 pb-1 text-[11px] font-semibold text-slate-400">
                Recent Projects
              </div>
              {matchedProjects.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => {
                    onSelectProject(p);
                    onClose();
                  }}
                  className="w-full flex items-center justify-between rounded-xl px-3 py-2 text-left text-xs text-slate-700 dark:text-slate-200 hover:bg-blue-500/15 cursor-pointer"
                >
                  <span className="font-medium">{p.title}</span>
                  <span className="text-[11px] text-slate-400">{p.timeAgo}</span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

interface ProjectDetailModalProps {
  project: ProjectItem | null;
  onClose: () => void;
  onOpenWorkbench: (moduleId: NavId) => void;
}

export function ProjectDetailModal({
  project,
  onClose,
  onOpenWorkbench,
}: ProjectDetailModalProps) {
  const [copied, setCopied] = useState(false);
  if (!project) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl rounded-2xl border border-slate-200 dark:border-[#1E2C50] bg-white dark:bg-[#0B1124] p-5 sm:p-6 shadow-2xl space-y-4 max-h-[88vh] overflow-y-auto"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                {project.title}
              </h2>
              <span className="rounded-md bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-400">
                {project.status}
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              {project.subtitle} · {project.timeAgo}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="rounded-xl border border-blue-500/20 bg-blue-500/5 p-3.5 text-xs sm:text-sm leading-relaxed text-slate-700 dark:text-slate-200">
          {project.summary}
        </div>

        <div className="space-y-2">
          <div className="text-xs font-semibold text-slate-900 dark:text-white">
            Inspection Findings
          </div>
          {project.findings.map((f, i) => (
            <div
              key={i}
              className="rounded-xl border border-slate-200 dark:border-[#1B2644] bg-slate-50 dark:bg-[#0F1730] p-3 flex items-start gap-2.5"
            >
              {f.severity === "critical" || f.severity === "warning" ? (
                <AlertTriangle
                  className={`h-4 w-4 shrink-0 mt-0.5 ${
                    f.severity === "critical" ? "text-rose-400" : "text-amber-400"
                  }`}
                />
              ) : (
                <Info className="h-4 w-4 text-sky-400 shrink-0 mt-0.5" />
              )}
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  {f.title}
                </div>
                <div className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                  {f.detail}
                </div>
              </div>
            </div>
          ))}
        </div>

        <div>
          <div className="flex items-center justify-between mb-1.5">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
              <Terminal className="h-3.5 w-3.5 text-blue-400" />
              REAPay Python Script
            </span>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard.writeText(project.pythonSnippet);
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
              }}
              className="inline-flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
            >
              {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copied ? "Copied" : "Copy"}</span>
            </button>
          </div>
          <pre className="rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs text-emerald-300 overflow-x-auto leading-relaxed">
            {project.pythonSnippet}
          </pre>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <button
            type="button"
            onClick={() => {
              const md = [
                `# ${project.title}`,
                ``,
                `- **Status:** ${project.status}`,
                `- **Module:** \`${project.moduleId}\``,
                `- **Updated:** ${project.timeAgo}`,
                ``,
                `## Technical Summary`,
                project.summary,
                ``,
                `## Inspection Findings`,
                ...project.findings.map((f) => `- **[${f.severity.toUpperCase()}] ${f.title}**: ${f.detail}`),
                ``,
                `## Reproducible REAPay Python Script`,
                "```python",
                project.pythonSnippet,
                "```",
              ].join("\n");
              const blob = new Blob([md], { type: "text/markdown" });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = url;
              a.download = `${project.id}_report.md`;
              a.click();
              URL.revokeObjectURL(url);
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 dark:border-slate-700 px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5 text-sky-400" />
            <span>Export Report (.md)</span>
          </button>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-slate-200 dark:border-slate-700 px-4 py-2 text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
            >
              Close
            </button>
            <button
              type="button"
              onClick={() => {
                onOpenWorkbench(project.moduleId);
                onClose();
              }}
              className="rounded-xl bg-[#1D72FF] px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
            >
              Open in Python Workbench
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

interface FooterInfoModalProps {
  topic: string | null;
  onClose: () => void;
}

export function FooterInfoModal({ topic, onClose }: FooterInfoModalProps) {
  if (!topic) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-[#1E2C50] bg-white dark:bg-[#0B1124] p-5 shadow-2xl space-y-3"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <h3 className="font-display text-base font-bold text-slate-900 dark:text-white">
            REAPay Python — {topic}
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        {topic === "Changelog" ? (
          <div className="space-y-2 text-xs text-slate-600 dark:text-slate-300">
            <div className="font-semibold text-emerald-400">v2.0.0 — Python 3.12 Async Core</div>
            <ul className="list-disc pl-4 space-y-1">
              <li>Native AsyncIO reverse engineering pipelines across all 10 modules.</li>
              <li>Safe zero-deserialization GGUF & Safetensors model inspector.</li>
              <li>Automated Pydantic v2 + httpx Python SDK generator.</li>
            </ul>
          </div>
        ) : (
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            REAPay v2.0.0 Python Framework community channel for{" "}
            <strong className="text-white">{topic}</strong>. Install the CLI locally via{" "}
            <code className="font-mono text-sky-400">pip install reapay-framework</code> to connect
            your workspace.
          </p>
        )}
        <div className="flex justify-end pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl bg-[#1D72FF] px-4 py-1.5 text-xs font-semibold text-white cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
