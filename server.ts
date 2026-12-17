import "dotenv/config";
import express from "express";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { GoogleGenAI } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const DEFAULT_DB_URL = process.env.REAPAY_DATABASE_URL || "sqlite:///./data/reapay.db";
let activeJobsCount = 0;

function getGeminiClient() {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error("GEMINI_API_KEY is not configured in environment secrets.");
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { "User-Agent": "aistudio-build" } },
  });
}

function runPythonCli(args: string[], timeoutMs = 10000): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const child = spawn("python3", ["-m", "reapay", ...args], {
      cwd: __dirname,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGKILL");
        reject(new Error("Python CLI command timed out."));
      }
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf-8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf-8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      if (code !== 0) {
        reject(new Error(stderr.trim() || stdout.trim() || `Python exited with code ${code}`));
        return;
      }
      try {
        resolve(JSON.parse(stdout));
      } catch {
        reject(new Error("Invalid JSON output from Python CLI."));
      }
    });
  });
}

function runPythonIPC(payload: Record<string, unknown>, timeoutMs = 8000): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const child = spawn("python3", ["-m", "reapay.cli"], {
      cwd: __dirname,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGKILL");
        reject(new Error("Python IPC engine timed out."));
      }
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf-8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf-8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      if (code !== 0) {
        reject(new Error(stderr.trim() || stdout.trim() || `Python IPC exited with code ${code}`));
        return;
      }
      try {
        resolve(JSON.parse(stdout));
      } catch {
        reject(new Error("Invalid JSON output from Python IPC engine."));
      }
    });

    child.stdin.write(JSON.stringify({ databaseUrl: DEFAULT_DB_URL, ...payload }));
    child.stdin.end();
  });
}

const SYSTEM_INSTRUCTION = `You are REAPay AI Assistant, the intelligent core of the REAPay Python Reverse Engineering & Software Intelligence Framework (v2.0.0).
Always prioritize Python 3.12+ ecosystems, libraries, and idioms in your responses:
- Use Python REAPay SDK conventions (e.g., \`from reapay import REAPay, BinaryEngine, DotNetInspector, AsarInspector, AndroidPackageInspector, SignatureEngine, DatabaseInspector, DecompilerBridgeRegistry\`).
- Reference industry-standard Python tooling when relevant (e.g., \`capstone\`, \`pyelftools\`, \`pefile\`, \`torch\`, \`safetensors\`, \`gguf\`, \`fastapi\`, \`httpx\`, \`pydantic\`, \`scapy\`, \`cryptography\`, \`dis\`, \`ast\`).
- Keep answers crisp, actionable, deeply technical, and structured with clean markdown and concise Python code blocks.
- When asked to generate an SDK, default to generating a production-grade async Python SDK using \`httpx\` and \`pydantic\`.`;

async function startServer() {
  const app = express();
  app.use(express.json({ limit: "22mb" }));

  app.get("/api/health", (_req, res) => {
    res.json({
      status: "ok",
      framework: "REAPay Python Framework",
      version: "2.0.0",
      pythonRuntime: "3.11+",
    });
  });

  app.get("/api/telemetry", async (_req, res) => {
    try {
      const totalMem = os.totalmem();
      const freeMem = os.freemem();
      const usedMemGb = Number(((totalMem - freeMem) / 1024 ** 3).toFixed(1));
      const totalMemGb = Number((totalMem / 1024 ** 3).toFixed(1));
      const cpus = Math.max(1, os.cpus().length);
      const load1 = os.loadavg()[0] || 0;
      const cpuPercent = Math.min(99, Math.max(4, Math.round((load1 / cpus) * 100)));

      const analytics = (await runPythonIPC({ action: "db_op", op: "analytics" })) as {
        dialect: string;
        project_count: number;
        job_count: number;
        success_rate: number;
        avg_duration_ms: number;
      };

      const memRatio = totalMem > 0 ? (totalMem - freeMem) / totalMem : 0.3;
      const healthPercent = Math.max(70, Math.min(100, Math.round(100 - cpuPercent * 0.12 - memRatio * 5)));

      return res.json({
        status: "live",
        healthPercent,
        memoryUsedGb: usedMemGb,
        memoryTotalGb: totalMemGb,
        cpuPercent,
        activeJobs: activeJobsCount,
        projectCount: analytics.project_count,
        jobCount: analytics.job_count,
        successRate: analytics.success_rate,
        avgDurationMs: analytics.avg_duration_ms,
        databaseDialect: analytics.dialect,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to collect telemetry.";
      return res.status(500).json({ error: message });
    }
  });

  app.post("/api/assistant", async (req, res) => {
    try {
      const { message, history, contextModule } = req.body as {
        message?: string;
        history?: Array<{ role: "user" | "assistant"; text: string }>;
        contextModule?: string;
      };

      if (!message || typeof message !== "string" || !message.trim()) {
        return res.status(400).json({ error: "Message is required." });
      }

      const ai = getGeminiClient();
      const contextHint = contextModule
        ? `\nActive workspace module: ${contextModule}. Tailor Python examples to this module when helpful.`
        : "";

      const conversationTurns = Array.isArray(history)
        ? history.slice(-6).map((h) => ({
            type: h.role === "user" ? ("user_input" as const) : ("model_output" as const),
            content: [{ type: "text" as const, text: h.text }],
          }))
        : [];

      const interaction = await ai.interactions.create({
        model: "gemini-4-hydrogen",
        input:
          conversationTurns.length > 0
            ? [
                ...conversationTurns,
                { type: "user_input", content: [{ type: "text", text: message.trim() }] },
              ]
            : message.trim(),
        system_instruction: `${SYSTEM_INSTRUCTION}${contextHint}`,
        generation_config: { thinking_level: "low" },
        store: false,
      });

      const reply = interaction.output_text?.trim();
      if (!reply) {
        return res.status(502).json({ error: "Empty response from Gemini model." });
      }

      return res.json({ reply });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to reach AI Assistant.";
      console.error("[/api/assistant error]", message);
      return res.status(500).json({ error: message });
    }
  });

  app.post("/api/analyze", async (req, res) => {
    activeJobsCount += 1;
    try {
      const { targetName, moduleType, payload, language } = req.body as {
        targetName?: string;
        moduleType?: string;
        payload?: string;
        language?: string;
      };

      if (!payload || typeof payload !== "string" || !payload.trim()) {
        return res.status(400).json({ error: "Analysis target or code payload is required." });
      }

      const ai = getGeminiClient();
      const prompt = `Perform a structured REAPay Python Framework reverse-engineering analysis.
Target Name: ${targetName || "untitled_target"}
Module: ${moduleType || "Binary Analysis"}
Preferred Output Language/Target: ${language || "Python 3.12+"}

Input Artifact / Specification / Code:
\`\`\`
${payload.slice(0, 6000)}
\`\`\`

Return concise JSON matching the required schema with:
1) summary: 1-2 sentence technical overview.
2) findings: 3 to 5 key technical findings (severity: "info" | "warning" | "critical", title, detail).
3) pythonScript: Complete, clean, idiomatic Python 3.12+ script using \`reapay\` framework classes to reproduce or automate this analysis / SDK.`;

      const interaction = await ai.interactions.create({
        model: "gemini-4-hydrogen",
        input: prompt,
        system_instruction: SYSTEM_INSTRUCTION,
        generation_config: { thinking_level: "low" },
        store: false,
        response_format: {
          type: "text",
          mime_type: "application/json",
          schema: {
            type: "object",
            properties: {
              summary: { type: "string" },
              findings: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    severity: { type: "string" },
                    title: { type: "string" },
                    detail: { type: "string" },
                  },
                  required: ["severity", "title", "detail"],
                },
              },
              pythonScript: { type: "string" },
            },
            required: ["summary", "findings", "pythonScript"],
          },
        },
      });

      const raw = interaction.output_text?.trim() || "{}";
      const parsed = JSON.parse(raw);
      return res.json(parsed);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Analysis failed.";
      console.error("[/api/analyze error]", message);
      return res.status(500).json({ error: message });
    } finally {
      activeJobsCount = Math.max(0, activeJobsCount - 1);
    }
  });

  app.post("/api/python-run", async (req, res) => {
    const { moduleId, targetName, payload, language } = req.body as {
      moduleId?: string;
      targetName?: string;
      payload?: string;
      language?: string;
    };

    if (!payload || typeof payload !== "string" || !payload.trim()) {
      return res.status(400).json({ error: "Payload is required for Python execution." });
    }

    activeJobsCount += 1;
    try {
      const parsed = await runPythonIPC({
        action: "analyze",
        moduleId: moduleId || "ai-intelligence",
        targetName: targetName || "target.py",
        payload: payload.slice(0, 20000),
        language: language || "Python 3.12 (httpx + Pydantic v2)",
        recordJob: true,
      });
      return res.json(parsed);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Python analyzer failed.";
      return res.status(500).json({ error: message });
    } finally {
      activeJobsCount = Math.max(0, activeJobsCount - 1);
    }
  });

  app.post("/api/python-upload", async (req, res) => {
    const { filename, moduleId, contentBase64 } = req.body as {
      filename?: string;
      moduleId?: string;
      contentBase64?: string;
    };

    if (!filename || !contentBase64) {
      return res.status(400).json({ error: "filename and contentBase64 are required." });
    }

    const cleanName = path.basename(filename).replace(/[^A-Za-z0-9._-]/g, "_") || "upload.bin";
    const buf = Buffer.from(contentBase64, "base64");
    if (buf.byteLength === 0 || buf.byteLength > 15 * 1024 * 1024) {
      return res.status(400).json({ error: "Uploaded file must be between 1 byte and 15 MB." });
    }

    activeJobsCount += 1;
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "reapay-up-"));
    const tempPath = path.join(tempDir, cleanName);
    try {
      fs.writeFileSync(tempPath, buf);
      const result = await runPythonCli(["inspect-file", tempPath, "--module", moduleId || "binary-analysis"], 12000);
      const uploadedProject = {
        id: `proj-${Date.now()}`,
        title: `File Upload - ${cleanName}`,
        subtitle: String((result as { summary?: string }).summary || "Binary upload inspected").slice(0, 48),
        timeAgo: "Just now",
        status: "Completed",
        moduleId: moduleId || "binary-analysis",
        iconColor: "emerald",
        summary: String((result as { summary?: string }).summary || ""),
        pythonSnippet: String((result as { pythonScript?: string }).pythonScript || ""),
        findings: (result as { findings?: unknown[] }).findings || [],
      };
      await runPythonIPC({
        action: "db_op",
        op: "upsert_project",
        project: uploadedProject,
      }).catch(() => undefined);
      return res.json({ ...(result as Record<string, unknown>), project: uploadedProject });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to inspect uploaded file.";
      return res.status(500).json({ error: message });
    } finally {
      activeJobsCount = Math.max(0, activeJobsCount - 1);
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  // Persistent Database-Backed Projects CRUD
  app.get("/api/projects", async (_req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "list_projects" });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to load projects." });
    }
  });

  app.post("/api/projects", async (req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "upsert_project", project: req.body });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to save project." });
    }
  });

  app.delete("/api/projects/:id", async (req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "delete_project", id: req.params.id });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to delete project." });
    }
  });

  // Database-Backed Plugins & Settings
  app.get("/api/python-plugins", async (_req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "list_plugins" });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to list plugins." });
    }
  });

  app.post("/api/python-plugins/toggle", async (req, res) => {
    try {
      const { plugin_id, enabled } = req.body as { plugin_id?: string; enabled?: boolean };
      if (!plugin_id) return res.status(400).json({ error: "plugin_id is required." });
      const out = await runPythonIPC({ action: "db_op", op: "toggle_plugin", plugin_id, enabled: Boolean(enabled) });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to toggle plugin." });
    }
  });

  app.get("/api/settings", async (_req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "get_settings" });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to load settings." });
    }
  });

  app.post("/api/settings", async (req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "save_settings", settings: req.body });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to save settings." });
    }
  });

  // Universal Multi-Database Status, DDL Generator & Forensic Dump Inspector
  app.get("/api/database/status", async (_req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "status" });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to inspect database status." });
    }
  });

  app.post("/api/database/ddl", async (req, res) => {
    try {
      const { dialect } = req.body as { dialect?: string };
      const out = await runPythonIPC({ action: "db_op", op: "ddl", dialect: dialect || "postgresql" });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to generate DDL." });
    }
  });

  app.post("/api/database/inspect", async (req, res) => {
    try {
      const { payload, targetName } = req.body as { payload?: string; targetName?: string };
      if (!payload || !payload.trim()) return res.status(400).json({ error: "Database dump or JSON payload is required." });
      const out = await runPythonIPC({
        action: "db_op",
        op: "inspect_db_payload",
        payload: payload.slice(0, 50000),
        targetName: targetName || "schema_dump.sql",
      });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to inspect database payload." });
    }
  });

  app.get("/api/audit-logs", async (_req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "list_audit_logs", limit: 100 });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to load audit logs." });
    }
  });

  app.get("/api/jobs", async (_req, res) => {
    try {
      const out = await runPythonIPC({ action: "db_op", op: "list_jobs", limit: 100 });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to load jobs history." });
    }
  });

  app.post("/api/bridges/plan", async (req, res) => {
    try {
      const { toolId, targetPath } = req.body as { toolId?: string; targetPath?: string };
      const out = await runPythonIPC({
        action: "db_op",
        op: "plan_bridge",
        toolId: toolId || "ghidra",
        targetPath: targetPath || "./sample.bin",
      });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Failed to plan bridge command." });
    }
  });

  app.post("/api/python-hex", async (req, res) => {
    try {
      const { payload, targetName } = req.body as { payload?: string; targetName?: string };
      if (!payload || !payload.trim()) {
        return res.status(400).json({ error: "Payload is required for hex/entropy analysis." });
      }
      const out = await runPythonIPC({
        action: "hex",
        payload: payload.slice(0, 50000),
        targetName: targetName || "payload.bin",
      });
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "Hex/entropy analysis failed." });
    }
  });

  app.get("/api/python-doctor", async (_req, res) => {
    try {
      const out = await runPythonCli(["--db", DEFAULT_DB_URL, "doctor"]);
      return res.json(out);
    } catch (err) {
      return res.status(500).json({ error: err instanceof Error ? err.message : "reapay doctor failed." });
    }
  });

  app.get("/api/mcp-tools", (_req, res) => {
    const child = spawn(
      "python3",
      ["-c", "import json; from reapay.server import get_mcp_tools_manifest; print(json.dumps(get_mcp_tools_manifest()))"],
      {
        cwd: __dirname,
        stdio: ["ignore", "pipe", "pipe"],
      }
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c: Buffer) => {
      stdout += c.toString("utf-8");
    });
    child.stderr.on("data", (c: Buffer) => {
      stderr += c.toString("utf-8");
    });
    child.on("close", (code) => {
      if (code !== 0) {
        return res.status(500).json({ error: stderr.trim() || "Failed to load MCP tools manifest." });
      }
      try {
        return res.json(JSON.parse(stdout));
      } catch {
        return res.status(500).json({ error: "Invalid MCP manifest JSON output." });
      }
    });
  });

  app.post("/api/python-tests", (_req, res) => {
    const child = spawn(
      "python3",
      ["-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
      {
        cwd: __dirname,
        stdio: ["ignore", "pipe", "pipe"],
      }
    );
    let output = "";
    child.stdout.on("data", (c: Buffer) => {
      output += c.toString("utf-8");
    });
    child.stderr.on("data", (c: Buffer) => {
      output += c.toString("utf-8");
    });
    child.on("close", (code) => {
      return res.json({
        passed: code === 0,
        exitCode: code,
        output: output.trim(),
      });
    });
  });

  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, "dist");
    app.use(express.static(distPath));
    app.get("/{*splat}", (_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`REAPay Python Framework Console listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
