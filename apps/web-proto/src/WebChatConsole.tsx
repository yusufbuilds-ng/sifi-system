import { useCallback, useEffect, useMemo, useRef, useState } from "react";

export type WebChatConsoleProps = {
  token: string;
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

type PendingSend = {
  job_id: string;
  text: string;
  status: "queued" | "sent" | "error";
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

export function WebChatConsole({
  token,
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
        setInvalidIdentity(true);
        reportRef.current("pollMessages 401", "status=401");
        invalidRef.current();
        return false;
      }
      if (!res.ok) {
        reportRef.current("pollMessages http", `status=${res.status}`);
        setSyncError("Connection interrupted. Retrying automatically.");
        return false;
      }
      const data = await res.json();
      if (Array.isArray(data.messages)) {
        const received: ChatMessage[] = data.messages;
        setMessages(received);
        setSyncError(null);
        setInvalidIdentity(false);
        setPending((prev) =>
          prev
            .filter((item) => !received.some((m) => m.role === "assistant" && m.job_id === item.job_id))
            .map((item) => {
              const userSaved = received.some((m) => m.role === "user" && m.job_id === item.job_id);
              if (Date.now() - new Date(item.created_at).getTime() > QUEUE_TIMEOUT_MS) {
                return { ...item, status: "error" };
              }
              return userSaved || item.status === "sent" ? { ...item, status: "sent" } : item;
            })
        );
      }
      return true;
    } catch (err) {
      reportRef.current("pollMessages", err);
      setSyncError("Connection interrupted. Retrying automatically.");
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
        reportRef.current("sendChat 401", "status=401");
        invalidRef.current();
        return;
      }
      if (!res.ok || typeof data.job_id !== "string") {
        reportRef.current("sendChat http", `status=${res.status}`);
        setSendError({
          text: bodyText,
          message: data.error === "web_chat_unavailable"
            ? "Web chat is unavailable for this workspace."
            : "We couldn't deliver your message right now.",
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
      setBackingOff(false);
      void pollMessages();
    } catch (err) {
      reportRef.current("sendChat", err);
      setSendError({ text: bodyText, message: "Network error while sending your message." });
    } finally {
      setChatBusy(false);
    }
  }

  const visiblePending = useMemo(() => pending.slice(0, 6), [pending]);

  return (
    <section className="rounded-sm border border-[#e2e8f0] bg-white shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#e2e8f0] px-5 py-4">
        <div>
          <h3 className="font-display text-sm font-semibold tracking-tight text-slate-900">Web chat</h3>
          <p className="mt-1 text-xs text-slate-500">Ask Sifi about your workspace and enrolled servers.</p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-sm border border-slate-200 bg-slate-50 px-2 py-1 text-[10px] font-medium text-slate-600">
          <span className={`h-1.5 w-1.5 rounded-full ${backingOff ? "bg-amber-500" : "bg-emerald-500"}`} />
          {backingOff ? "Reconnecting" : "Live"}
        </span>
      </div>

      {invalidIdentity && (
        <div role="alert" className="mx-5 mt-4 rounded-sm border border-rose-200 bg-rose-50/70 px-4 py-3">
          <p className="text-xs font-semibold text-rose-800">Session expired</p>
          <p className="mt-0.5 text-xs text-rose-700">Your session is invalid or has expired. Please sign in again.</p>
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
              <p className="font-display text-sm font-medium text-slate-700">No messages yet</p>
              <p className="mt-1 text-xs text-slate-500">Send a message to start a conversation with Sifi.</p>
            </div>
          )}

          {visiblePending.map((item) => (
            <div key={`pending-${item.job_id}`} className="rounded-sm border border-slate-200/80 bg-white px-3 py-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-[0.06em] text-slate-500">You</span>
                <span className="text-[10px] text-slate-400">{item.status === "error" ? "Not delivered" : "Sending…"}</span>
              </div>
              <p className="mt-2 whitespace-pre-wrap text-sm text-slate-700">{item.text}</p>
              {item.status === "error" && (
                <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-rose-700">
                  <span>Message could not be delivered.</span>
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
                  <span className="text-[11px] font-semibold uppercase tracking-[0.06em] text-slate-500">
                    {m.role === "assistant" ? "Sifi" : "You"}
                  </span>
                  {m.created_at && <span className="text-[10px] text-slate-400">{formatTimestamp(m.created_at)}</span>}
                </div>
                <p className={`whitespace-pre-wrap text-sm ${degraded ? "text-rose-800" : "text-slate-700"}`}>{m.content}</p>
                {degraded && (
                  <div className="mt-2 flex items-center gap-2">
                    <span className="text-xs text-rose-600">Response temporarily unavailable.</span>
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
            <span className="text-[10px] text-slate-400">Enter ↵ · Shift+Enter newline</span>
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
