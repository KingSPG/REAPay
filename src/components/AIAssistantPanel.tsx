import { useEffect, useRef, useState } from "react";
import {
  Bot,
  Check,
  Code2,
  Copy,
  FileSearch,
  RotateCcw,
  Send,
  ShieldAlert,
  Sparkles,
  Terminal,
} from "lucide-react";
import { AI_QUICK_PROMPTS } from "../data/reapayData";
import { ChatMessage } from "../types/reapay";

interface AIAssistantPanelProps {
  activeModuleTitle: string;
}

function FormattedMessage({ text }: { text: string }) {
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const parts = text.split(/(```[\s\S]*?```)/g);

  return (
    <div className="space-y-2 text-[12.5px] leading-relaxed">
      {parts.map((part, idx) => {
        if (part.startsWith("```") && part.endsWith("```")) {
          const inner = part.slice(3, -3).replace(/^[a-zA-Z0-9_+-]+\n/, "");
          return (
            <div
              key={idx}
              className="relative rounded-lg border border-slate-700/70 bg-[#050914] p-2.5 font-mono text-[11px] text-sky-200 overflow-x-auto"
            >
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(inner.trim());
                  setCopiedIdx(idx);
                  setTimeout(() => setCopiedIdx(null), 1500);
                }}
                className="absolute right-1.5 top-1.5 rounded bg-slate-800/90 p-1 text-slate-400 hover:text-white"
                title="Copy Python snippet"
              >
                {copiedIdx === idx ? (
                  <Check className="h-3 w-3 text-emerald-400" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
              </button>
              <pre className="pr-6 whitespace-pre-wrap break-words">{inner.trim()}</pre>
            </div>
          );
        }
        return (
          <p key={idx} className="whitespace-pre-wrap break-words">
            {part}
          </p>
        );
      })}
    </div>
  );
}

export function AIAssistantPanel({ activeModuleTitle }: AIAssistantPanelProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, loading]);

  const sendMessage = async (textToSend: string) => {
    const trimmed = textToSend.trim();
    if (!trimmed || loading) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: "user",
      text: trimmed,
      timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    };

    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput("");
    setLoading(true);

    try {
      const res = await fetch("/api/assistant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: trimmed,
          contextModule: activeModuleTitle,
          history: nextHistory.slice(0, -1).map((m) => ({
            role: m.role,
            text: m.text,
          })),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Assistant request failed.");
      }

      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: "assistant",
          text: data.reply,
          timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        },
      ]);
    } catch (err) {
      const errMsg =
        err instanceof Error
          ? err.message
          : "Unable to reach AI Assistant. Check Settings > Secrets.";
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          role: "assistant",
          text: errMsg,
          timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
          error: true,
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const quickPromptIcons = [
    <FileSearch key="b" className="h-3.5 w-3.5 text-sky-400" />,
    <Sparkles key="m" className="h-3.5 w-3.5 text-violet-400" />,
    <Code2 key="s" className="h-3.5 w-3.5 text-cyan-400" />,
    <Terminal key="a" className="h-3.5 w-3.5 text-indigo-400" />,
    <ShieldAlert key="c" className="h-3.5 w-3.5 text-emerald-400" />,
  ];

  return (
    <section className="rounded-2xl border border-slate-200 dark:border-[#1B2644] bg-white dark:bg-[#0B1124] p-4 sm:p-5 flex flex-col flex-1 min-h-[430px]">
      {/* Header */}
      <div className="flex items-center justify-between mb-3.5">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-violet-500/25 to-indigo-600/25 border border-violet-400/30 text-violet-500 dark:text-violet-300">
            <Bot className="h-4.5 w-4.5" />
          </div>
          <h2 className="font-display text-[15px] font-semibold text-slate-900 dark:text-white">
            AI Assistant
          </h2>
        </div>

        <div className="flex items-center gap-2">
          {messages.length > 0 && (
            <button
              type="button"
              onClick={() => setMessages([])}
              title="Reset conversation"
              className="rounded-md p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-700 dark:hover:text-slate-200 transition-colors cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          )}
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            Online
          </span>
        </div>
      </div>

      {/* Scrollable Body */}
      <div
        ref={scrollRef}
        className="flex-1 overflow-y-auto space-y-3 pr-1 mb-3 max-h-[360px]"
      >
        {/* Welcome Bubble */}
        <div className="rounded-xl border border-slate-200 dark:border-[#1E2B4D] bg-slate-50 dark:bg-[#111A36] px-3.5 py-3 text-[13px] leading-relaxed text-slate-700 dark:text-slate-200">
          Hello! I&apos;m REAPay AI Assistant. How can I help you today?
        </div>

        {/* Quick Prompts (shown prominently when conversation starts, or collapsed cleanly) */}
        {messages.length === 0 && (
          <div className="flex flex-col items-start gap-2 pt-0.5">
            {AI_QUICK_PROMPTS.map((qp, index) => (
              <button
                key={qp.id}
                type="button"
                onClick={() => sendMessage(qp.prompt)}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-200 dark:border-[#1E2C50] bg-slate-50/90 dark:bg-[#101933] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/50 hover:bg-blue-500/10 hover:text-blue-600 dark:hover:text-white transition-all cursor-pointer text-left"
              >
                {quickPromptIcons[index]}
                <span>{qp.label}</span>
              </button>
            ))}
          </div>
        )}

        {/* Chat History */}
        {messages.map((m) => (
          <div
            key={m.id}
            className={`rounded-xl px-3.5 py-2.5 ${
              m.role === "user"
                ? "ml-6 bg-blue-600 text-white"
                : m.error
                  ? "border border-rose-500/40 bg-rose-500/10 text-rose-300"
                  : "border border-slate-200 dark:border-[#1E2B4D] bg-slate-50 dark:bg-[#111A36] text-slate-800 dark:text-slate-200"
            }`}
          >
            <FormattedMessage text={m.text} />
          </div>
        ))}

        {loading && (
          <div className="rounded-xl border border-slate-200 dark:border-[#1E2B4D] bg-slate-50 dark:bg-[#111A36] px-3.5 py-2.5 text-xs text-slate-500 dark:text-slate-400 flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-blue-400 animate-ping" />
            <span>Synthesizing Python analysis...</span>
          </div>
        )}
      </div>

      {/* Input Row */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          sendMessage(input);
        }}
        className="flex items-center gap-2 rounded-xl border border-slate-200 dark:border-[#1F2C4E] bg-slate-50 dark:bg-[#0D152B] p-1.5 focus-within:border-blue-500/60"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Type your message..."
          className="flex-1 bg-transparent px-2.5 py-1.5 text-xs sm:text-[13px] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none"
        />
        <button
          type="submit"
          disabled={loading || !input.trim()}
          aria-label="Send message"
          className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#1D72FF] text-white hover:bg-blue-500 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
        >
          <Send className="h-3.5 w-3.5" />
        </button>
      </form>
    </section>
  );
}
