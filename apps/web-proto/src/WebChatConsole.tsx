import { useCallback, useEffect, useMemo, useRef, useState } from "react";

export type SessionMode = "bootstrap" | "opaque";

export type WebChatConsoleProps = {
  token: string;
  sessionMode: SessionMode;
  onSessionModeChange: (mode: SessionMode) => void;
  opaqueToken: string;
  onOpaqueTokenChange: (value: string) => void;
  onInvalidIdentity: () => void;
  reportClientError: (label: string, err: unknown) => void;
};

type ChatMessage = {
  role: string;
  content: string;
  created_at?: string;
  job_id?: string;
  status?: string;
  fallback_reason?: string;
  metadata?: {
    status?: string;
    fallback_reason?: string;
    retryable?: boolean;
  } | null;
};

type LifecycleStatus = "queued" | "persisted" | "reply_received" | "error";

type PendingSend = {
  job_id: string;
  text: string;
  status: LifecycleStatus;
  error?: string;
  created_at: string;
};

type SendError = {
  text: string;
  message: string;
};

const BASE_POLL_MS = 1500;
const MAX_POLL_MS = 15000;
const BACKOFF_FACTOR = 1.6;
const QUEUE_TIMEOUT_MS = 25000;

const DEGRADED_RE = /temporarily unavailable \(([a-z_]+)\)/i;

function formatTimestamp(value?: string): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString(undefined, { hour12: false });
}

function isDegraded(message: ChatMessage): boolean {
  if (message.status === "degraded" || message.metadata?.status === "degraded") return true;
  return message.role === "assistant" && DEGRADED_RE.test(message.content);
}

function degradedReason(message: ChatMessage): string | null {
  const reason = message.fallback_reason || message.metadata?.fallback_reason;
  if (reason) return reason;
  const match = DEGRADED_RE.exec(message.content);
  return match ? match[1] : null;
}

function StatusBadge({ status }: { status: LifecycleStatus }) {
  const config: Record<LifecycleStatus, { label: string; className: string }> = {
    queued: { label: "Queued (202)", className: "border-slate-200 bg-slate-50 text-slate-600" },
    persisted: { label: "Persisted", className: "border-sky-200/80 bg-sky-50/70 text-sky-800" },
    reply_received: { label: "Reply received", className: "border-emerald-200/80 bg-emerald-50/70 text-emerald-800" },
    error: { label: "Error", className: "border-rose-200/80 bg-rose-50/70 text-rose-800" },
  };
  const item = config[status];
  return (
    <span className={`inline-flex items-center rounded-sm border px-1.5 py-0.5 text-[10px] font-medium tracking-[0.03em] ${item.className}`}>
      {item.label}
    </span>
  );
}

function CopyJobId({ jobId }: { jobId: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      title={`Copy job_id: ${jobId}`}
      onClick={() => {
        void navigator.clipboard?.writeText(jobId)
          .then(() => {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1500);
          })
          .catch(() => undefined);
      }}
      className="inline-flex max-w-full items-center gap-1.5 rounded-sm border border-slate-200 bg-white px-1.5 py-0.5 font-mono-ui text-[10px] tabular-nums text-slate-500 hover:border-slate-300 hover:text-slate-800"
    >
      <span>{copied ? "Copied" : "job_id"}</span>
      <span className="max-w-[150px] truncate text-slate-700">{jobId.replace(/^web-/, "")}</span>
    </button>
  );
}

function LifecycleStrip({ pending }: { pending: PendingSend }) {
  const steps: LifecycleStatus[] = ["queued", "persisted", "reply_received"];
  const currentIndex = pending.status === "error" ? 0 : steps.indexOf(pending.status);
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {steps.map((step, index) => {
        const reached = currentIndex >= index && pending.status !== "error";
        const active = pending.status === step;
        return (
          <span key={step} className="inline-flex items-center gap-1.5">
            {index > 0 && <span className="text-[10px] text-slate-300">→</span>}
            <span
              className={`inline-flex items-center rounded-sm border px-1.5 py-0.5 text-[10px] font-medium ${
                active
                  ? step === "error"
                    ? "border-rose-200 bg-rose-50 text-rose-800"
                    : "border-slate-300 bg-white text-slate-800"
                  : reached
                    ? "border-emerald-200/80 bg-emerald-50/60 text-emerald-800"
                    : "border-slate-200/70 bg-slate-50/60 text-slate-400"
              }`}
            >
              {step === "queued" ? "Queued (202)" : step === "persisted" ? "Persisted" : "Reply received"}
            </span>
          </span>
        );
      })}
      {pending.status === "error" && <StatusBadge status="error" />}
      <CopyJobId jobId={pending.job_id} />
    </div>
  );
}

export function WebChatConsole({
  token,
  sessionMode,
  onSessionModeChange,
  opaqueToken,
  onOpaqueTokenChange,
  onInvalidIdentity,
  reportClientError,
}: WebChatConsoleProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [pending, setPending] = useState<PendingSend[]>([]);
  const [chatText, setChatText] = useState("");
  const [chatBusy, setChatBusy] = useState(false);
  const [sendError, setSendError] = useState<SendError | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [invalidIdentity, setInvalidIdentity] = useState(false);
  const [pollDelayMs, setPollDelayMs] = useState(BASE_POLL_MS);
  const [backingOff, setBackingOff] = useState(false);

  const tokenRef = useRef(token);
  const delayRef = useRef(BASE_POLL_MS);
  const invalidRef = useRef(onInvalidIdentity);
  const reportRef = useRef(reportClientError);
  tokenRef.current = token;
  invalidRef.current = onInvalidIdentity;
  reportRef.current = reportClientError;

  const pollMessages = useCallback(async (): Promise<boolean> => {
    const activeToken = tokenRef.current;
    if (!activeToken) return false;
    try {
      const res = await fetch("/api/chat/messages", {
        headers: { Authorization: `Bearer ${activeToken}` },
      });
      if (res.status === 401) {
        const data = await res.json().catch(() => ({}));
        setInvalidIdentity(true);
        reportRef.current("pollMessages 401", `status=401 error=${String(data.error || "unauthorized")}`);
        invalidRef.current();
        return false;
      }
      if (!res.ok) {
        reportRef.current("pollMessages http", `status=${res.status}`);
        setSyncError(`Sync degraded (HTTP ${res.status}). Retrying automatically.`);
        return false;
      }
      const data = await res.json();
      if (Array.isArray(data.messages)) {
        const received: ChatMessage[] = data.messages;
        setMessages(received);
        setSyncError(null);
        setInvalidIdentity(false);
        setPending((prev) =>
          prev.map((item) => {
            const userSaved = received.some((m) => m.role === "user" && m.job_id === item.job_id);
            const assistant = received.find((m) => m.role === "assistant" && m.job_id === item.job_id);
            if (assistant) {
              return { ...item, status: isDegraded(assistant) ? "error" : "reply_received", error: isDegraded(assistant) ? degradedReason(assistant) || "provider_unavailable" : undefined };
            }
            if (userSaved) return { ...item, status: "persisted" };
            if (Date.now() - new Date(item.created_at).getTime() > QUEUE_TIMEOUT_MS) {
              return { ...item, status: "error", error: "persistence_timeout" };
            }
            return item.status === "queued" ? { ...item, status: "queued" } : item;
          })
        );
      }
      return true;
    } catch (err) {
      reportRef.current("pollMessages", err);
      setSyncError("Sync degraded (network). Retrying automatically.");
      return false;
    }
  }, []);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    let timer: number | undefined;
    const tick = async () => {
      if (cancelled) return;
      const ok = await pollMessages();
      if (cancelled) return;
      const nextDelay = ok ? BASE_POLL_MS : Math.min(Math.round(delayRef.current * BACKOFF_FACTOR), MAX_POLL_MS);
      delayRef.current = nextDelay;
      setPollDelayMs(nextDelay);
      setBackingOff(!ok);
      timer = window.setTimeout(() => void tick(), nextDelay);
    };
    void tick();
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [token, pollMessages]);

  async function submit(overrideText?: string): Promise<void> {
    const bodyText = (overrideText ?? chatText).trim();
    if (!token || !bodyText || chatBusy) return;
    setChatBusy(true);
    setSendError(null);
    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ text: bodyText }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 401) {
        setInvalidIdentity(true);
        reportRef.current("sendChat 401", `status=401 error=${String(data.error || "unauthorized")}`);
        invalidRef.current();
        return;
      }
      if (!res.ok || typeof data.job_id !== "string") {
        reportRef.current("sendChat http", `status=${res.status} error=${String(data.error || "unknown")}`);
        setSendError({
          text: bodyText,
          message: data.error === "web_chat_unavailable"
            ? "Web chat is unavailable for this tenant."
            : `Could not queue message (HTTP ${res.status}).`,
        });
        return;
      }
      if (overrideText === undefined) setChatText("");
      const queued: PendingSend = {
        job_id: String(data.job_id),
        text: bodyText,
        status: "queued",
        created_at: new Date().toISOString(),
      };
      setPending((prev) => [queued, ...prev].slice(0, 12));
      delayRef.current = BASE_POLL_MS;
      setPollDelayMs(BASE_POLL_MS);
      setBackingOff(false);
      void pollMessages();
    } catch (err) {
      reportRef.current("sendChat", err);
      setSendError({ text: bodyText, message: "Network error while queuing message." });
    } finally {
      setChatBusy(false);
    }
  }

  const visiblePending = useMemo(() => pending.slice(0, 6), [pending]);

  return (
    <section className="rounded-sm border border-[#e2e8f0] bg-white shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#e2e8f0] px-5 py-4">
        <div>
          <h3 className="font-display text-sm font-semibold tracking-tight text-slate-900">Intelligence console · Web chat</h3>
          <p className="mt-1 text-xs text-slate-500">Tenant-scoped inbound queue with persisted message lifecycle.</p>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-sm border border-slate-200 bg-slate-50 px-2 py-1 text-[10px] font-medium text-slate-600">
            <span className={`h-1.5 w-1.5 rounded-full ${backingOff ? "bg-amber-500" : "bg-emerald-500"}`} />
            {backingOff ? "Backoff" : "Live"} · {(pollDelayMs / 1000).toFixed(1)}s
          </span>
          <button
            type="button"
            onClick={() => {
              delayRef.current = BASE_POLL_MS;
              setPollDelayMs(BASE_POLL_MS);
              setBackingOff(false);
              void pollMessages();
            }}
            className="rounded-sm border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-600 hover:border-slate-300 hover:text-slate-900"
          >
            Sync now
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 border-b border-[#e2e8f0] bg-slate-50/50 px-5 py-2.5">
        <span className="text-[11px] font-medium uppercase tracking-[0.08em] text-slate-500">Session</span>
        <div className="inline-flex rounded-sm border border-slate-200 bg-white p-0.5">
          <button
            type="button"
            onClick={() => onSessionModeChange("bootstrap")}
            className={`rounded-sm px-2.5 py-1 text-[11px] font-medium ${sessionMode === "bootstrap" ? "bg-slate-900 text-white" : "text-slate-600 hover:text-slate-900"}`}
          >
            Bootstrap HMAC
          </button>
          <button
            type="button"
            onClick={() => onSessionModeChange("opaque")}
            className={`rounded-sm px-2.5 py-1 text-[11px] font-medium ${sessionMode === "opaque" ? "bg-slate-900 text-white" : "text-slate-600 hover:text-slate-900"}`}
          >
            Opaque sifi_tok_*
          </button>
        </div>
        {sessionMode === "opaque" && (
          <input
            type="password"
            value={opaqueToken}
            onChange={(e) => onOpaqueTokenChange(e.target.value)}
            placeholder="sifi_tok_…"
            autoComplete="off"
            spellCheck={false}
            aria-label="Opaque session token"
            className="min-w-[220px] flex-1 rounded-sm border border-slate-200 bg-white px-2.5 py-1 font-mono-ui text-[11px] text-slate-800 focus:border-slate-900 focus:outline-none"
          />
        )}
        {sessionMode === "opaque" && opaqueToken && (
          <button
            type="button"
            onClick={() => onOpaqueTokenChange("")}
            className="text-[11px] font-medium text-slate-500 hover:text-slate-900"
          >
            Clear
          </button>
        )}
      </div>

      {invalidIdentity && (
        <div role="alert" className="mx-5 mt-4 rounded-sm border border-rose-200 bg-rose-50/70 px-4 py-3">
          <p className="text-xs font-semibold text-rose-800">401 invalid_identity</p>
          <p className="mt-0.5 text-xs text-rose-700">
            This session token is invalid, revoked, or expired. Switch session or sign in again.
          </p>
          {sessionMode === "opaque" && (
            <button
              type="button"
              onClick={() => {
                onOpaqueTokenChange("");
                setInvalidIdentity(false);
              }}
              className="mt-2 rounded-sm border border-rose-200 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-800"
            >
              Clear opaque token
            </button>
          )}
        </div>
      )}

      {syncError && !invalidIdentity && (
        <div role="status" className="mx-5 mt-4 rounded-sm border border-amber-200/80 bg-amber-50/60 px-4 py-2.5 text-xs text-amber-900">
          <span>{syncError}</span>
          <button type="button" onClick={() => void pollMessages()} className="ml-3 font-medium underline underline-offset-2">Retry now</button>
        </div>
      )}

      <div className="p-5">
        <div className="max-h-[420px] space-y-2 overflow-y-auto rounded-sm border border-slate-200/80 bg-slate-50/40 p-3">
          {messages.length === 0 && visiblePending.length === 0 && (
            <div className="px-2 py-8 text-center">
              <p className="font-display text-sm font-medium text-slate-700">No activity recorded</p>
              <p className="mt-1 text-xs text-slate-500">Send a message to queue an inbound job and track its persistence.</p>
            </div>
          )}

          {visiblePending.map((item) => (
            <div key={`pending-${item.job_id}`} className="rounded-sm border border-slate-200/80 bg-white px-3 py-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <LifecycleStrip pending={item} />
                <span className="font-mono-ui text-[10px] tabular-nums text-slate-400">{formatTimestamp(item.created_at)}</span>
              </div>
              <p className="mt-2 whitespace-pre-wrap text-sm text-slate-700">{item.text}</p>
              {item.status === "error" && (
                <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-rose-700">
                  <span>{item.error === "persistence_timeout" ? "Persistence not confirmed." : `Degraded: ${item.error}`}</span>
                  <button
                    type="button"
                    onClick={() => void submit(item.text)}
                    className="rounded-sm border border-rose-200 bg-white px-2 py-0.5 text-[11px] font-medium text-rose-800"
                  >
                    Retry
                  </button>
                </div>
              )}
            </div>
          ))}

          {messages.map((m, i) => {
            const degraded = isDegraded(m);
            return (
              <div key={`${m.job_id || m.created_at || i}-${i}`} className="rounded-sm border border-slate-200/70 bg-white px-3 py-2.5">
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.06em] text-slate-500">{m.role}</span>
                    {degraded ? <StatusBadge status="error" /> : <StatusBadge status={m.role === "assistant" ? "reply_received" : "persisted"} />}
                    {m.job_id && <CopyJobId jobId={m.job_id} />}
                  </div>
                  {m.created_at && <span className="font-mono-ui text-[10px] tabular-nums text-slate-400">{formatTimestamp(m.created_at)}</span>}
                </div>
                <p className={`whitespace-pre-wrap text-sm ${degraded ? "text-rose-800" : "text-slate-700"}`}>{m.content}</p>
                {degraded && (
                  <div className="mt-2 flex items-center gap-2">
                    <span className="font-mono-ui text-[10px] text-rose-600">{degradedReason(m) || "provider_unavailable"} · retryable</span>
                    <button
                      type="button"
                      onClick={() => {
                        const prior = [...messages].reverse().find((entry) => entry.role === "user" && entry.job_id === m.job_id);
                        if (prior?.content) void submit(prior.content);
                      }}
                      className="rounded-sm border border-rose-200 bg-white px-2 py-0.5 text-[11px] font-medium text-rose-800"
                    >
                      Retry turn
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {sendError && (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-sm border border-rose-200 bg-rose-50/60 px-3 py-2 text-xs text-rose-800">
            <span>{sendError.message}</span>
            <button
              type="button"
              onClick={() => {
                const text = sendError.text;
                setSendError(null);
                void submit(text);
              }}
              className="rounded-sm border border-rose-200 bg-white px-2 py-0.5 text-[11px] font-medium text-rose-800"
            >
              Retry
            </button>
          </div>
        )}

        <form onSubmit={(e) => { e.preventDefault(); void submit(); }} className="mt-3 rounded-sm border border-slate-200 bg-white focus-within:border-slate-400">
          <textarea
            value={chatText}
            onChange={(e) => setChatText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                void submit();
              }
            }}
            rows={2}
            maxLength={4000}
            placeholder="Message Sifi · Enter to send, Shift+Enter for newline"
            aria-label="Message Sifi"
            className="w-full resize-none bg-transparent px-3 py-2.5 text-sm text-slate-800 placeholder:text-slate-400 focus:outline-none"
          />
          <div className="flex items-center justify-between border-t border-slate-200/70 px-3 py-1.5">
            <span className="font-mono-ui text-[10px] tabular-nums text-slate-400">Enter ↵ · Shift+Enter newline · {chatText.length}/4000</span>
            <button
              type="submit"
              disabled={chatBusy || !chatText.trim() || !token}
              className="rounded-sm bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-45"
            >
              {chatBusy ? "Queuing…" : "Send"}
            </button>
          </div>
        </form>
      </div>
    </section>
  );
}
