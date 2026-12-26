import { memo, useCallback, useEffect, useRef, useState, type ReactNode } from "react";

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

type ActiveTurn = {
  text: string;
  reply: string;
  phase: "connecting" | "streaming" | "error";
  message?: string;
};

type SendError = {
  text: string;
  message: string;
};

const BASE_POLL_MS = 1500;
const MAX_POLL_MS = 15000;
const BACKOFF_FACTOR = 1.6;
const FLUSH_INTERVAL_MS = 70;
const DEGRADED_RE = /temporarily unavailable \(([a-z_]+)\)/i;
const DROPPED_STREAM_MESSAGE = "Response stream dropped. Please retry.";

function messagesSignature(messages: unknown): string {
  if (!Array.isArray(messages)) return "";
  let hash = 2166136261;
  for (const raw of messages) {
    const item = raw as ChatMessage;
    const text = `${item.role}|${item.created_at || ""}|${item.job_id || ""}|${item.status || ""}|${item.content}`;
    for (let i = 0; i < text.length; i += 1) {
      hash ^= text.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    hash ^= 0x1f;
    hash = Math.imul(hash, 16777619);
  }
  return `${messages.length}:${hash >>> 0}`;
}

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

function parseSseFrame(frame: string): { event: string; data: string } | null {
  let event = "message";
  const data: string[] = [];
  for (const line of frame.split("\n")) {
    if (line.startsWith("event:")) event = line.slice(6).trim();
    else if (line.startsWith("data:")) data.push(line.slice(5).trim());
  }
  if (!data.length) return null;
  return { event, data: data.join("\n") };
}

const INLINE_TOKEN_RE = /(\*\*(.+?)\*\*|`([^`]+)`|\*([^*\n]+)\*|\[([^\]]+)\]\((https?:\/\/[^\s)]+)\))/g;
const UNORDERED_RE = /^\s*[-*+]\s+(.+)$/;
const ORDERED_RE = /^\s*\d+[.)]\s+(.+)$/;
const HEADING_RE = /^\s*(#{1,4})\s+(.+)$/;
const QUOTE_RE = /^\s*>\s?(.*)$/;

function balanceInlineMarkers(content: string): string {
  const withoutBullets = content.replace(/^\s*[-*+]\s+/gm, "");
  const boldMarkers = (withoutBullets.match(/\*\*/g) || []).length;
  if (boldMarkers % 2 === 1) return `${content}**`;
  const italicMarkers = (withoutBullets.replace(/\*\*/g, "").match(/\*/g) || []).length;
  return italicMarkers % 2 === 1 ? `${content}*` : content;
}

function renderInline(text: string, depth = 0): ReactNode[] {
  if (depth > 2) return [text];
  const nodes: ReactNode[] = [];
  let last = 0;
  INLINE_TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = INLINE_TOKEN_RE.exec(text)) !== null) {
    if (match.index > last) nodes.push(text.slice(last, match.index));
    const key = `in-${match.index}-${depth}`;
    if (match[2] !== undefined) {
      nodes.push(<strong key={key} className="font-semibold text-slate-900">{renderInline(match[2], depth + 1)}</strong>);
    } else if (match[3] !== undefined) {
      nodes.push(<code key={key} className="rounded-sm bg-slate-100 px-1 py-0.5 font-mono text-[12px] text-slate-800">{match[3]}</code>);
    } else if (match[4] !== undefined) {
      nodes.push(<em key={key} className="italic">{renderInline(match[4], depth + 1)}</em>);
    } else if (match[5] !== undefined && match[6] !== undefined) {
      nodes.push(
        <a key={key} href={match[6]} target="_blank" rel="noopener noreferrer" className="font-medium text-slate-900 underline underline-offset-2">
          {renderInline(match[5], depth + 1)}
        </a>
      );
    }
    last = match.index + match[0].length;
  }
  if (last < text.length) nodes.push(text.slice(last));
  return nodes;
}

const MarkdownContent = memo(function MarkdownContent({ content, degraded = false }: { content: string; degraded?: boolean }) {
  const lines = balanceInlineMarkers(content.replace(/\r\n/g, "\n")).split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  let key = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }
    if (line.trimStart().startsWith("```")) {
      const code: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trimStart().startsWith("```")) {
        code.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push(
        <pre key={`b-${key++}`} className="overflow-x-auto rounded-sm border border-slate-200 bg-slate-50 p-2 font-mono text-xs leading-relaxed text-slate-800">
          <code>{code.join("\n")}</code>
        </pre>
      );
      continue;
    }
    const heading = line.match(HEADING_RE);
    if (heading) {
      const Tag = heading[1].length <= 2 ? "h4" : "h5";
      blocks.push(
        <Tag key={`b-${key++}`} className={`font-display font-semibold tracking-tight ${degraded ? "text-rose-950" : "text-slate-900"} ${Tag === "h4" ? "text-sm" : "text-[13px]"}`}>
          {renderInline(heading[2])}
        </Tag>
      );
      i++;
      continue;
    }
    const quote = line.match(QUOTE_RE);
    if (quote) {
      const quoted: string[] = [];
      while (i < lines.length) {
        const q = lines[i].match(QUOTE_RE);
        if (!q) break;
        quoted.push(q[1]);
        i++;
      }
      blocks.push(
        <blockquote key={`b-${key++}`} className="border-l-2 border-slate-300 pl-3 text-slate-600">
          {quoted.map((q, idx) => <p key={idx}>{renderInline(q)}</p>)}
        </blockquote>
      );
      continue;
    }
    const ul = line.match(UNORDERED_RE);
    if (ul) {
      const items: string[] = [];
      while (i < lines.length) {
        const m = lines[i].match(UNORDERED_RE);
        if (!m) break;
        items.push(m[1]);
        i++;
      }
      blocks.push(
        <ul key={`b-${key++}`} className="list-disc space-y-1 pl-5 marker:text-slate-400">
          {items.map((item, idx) => <li key={idx} className="pl-0.5">{renderInline(item)}</li>)}
        </ul>
      );
      continue;
    }
    const ol = line.match(ORDERED_RE);
    if (ol) {
      const items: string[] = [];
      while (i < lines.length) {
        const m = lines[i].match(ORDERED_RE);
        if (!m) break;
        items.push(m[1]);
        i++;
      }
      blocks.push(
        <ol key={`b-${key++}`} className="list-decimal space-y-1 pl-5 marker:text-slate-400">
          {items.map((item, idx) => <li key={idx} className="pl-0.5">{renderInline(item)}</li>)}
        </ol>
      );
      continue;
    }
    const paragraph: string[] = [];
    while (i < lines.length) {
      const current = lines[i];
      if (
        !current.trim() ||
        HEADING_RE.test(current) ||
        QUOTE_RE.test(current) ||
        UNORDERED_RE.test(current) ||
        ORDERED_RE.test(current) ||
        current.trimStart().startsWith("```")
      ) {
        break;
      }
      paragraph.push(current);
      i++;
    }
    blocks.push(
      <p key={`b-${key++}`} className="whitespace-pre-wrap break-words">
        {paragraph.map((p, idx) => <span key={idx}>{idx > 0 && <br />}{renderInline(p)}</span>)}
      </p>
    );
  }
  return <div className="space-y-2 text-sm leading-relaxed">{blocks}</div>;
});

export function WebChatConsole({
  token,
  onInvalidIdentity,
  reportClientError,
}: WebChatConsoleProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [chatText, setChatText] = useState("");
  const [chatBusy, setChatBusy] = useState(false);
  const [activeTurn, setActiveTurn] = useState<ActiveTurn | null>(null);
  const [sendError, setSendError] = useState<SendError | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [invalidIdentity, setInvalidIdentity] = useState(false);
  const [backingOff, setBackingOff] = useState(false);

  const tokenRef = useRef(token);
  const delayRef = useRef(BASE_POLL_MS);
  const invalidRef = useRef(onInvalidIdentity);
  const reportRef = useRef(reportClientError);
  const mountedRef = useRef(true);
  const activeStreamRef = useRef<AbortController | null>(null);
  const flushTimerRef = useRef<number | undefined>(undefined);
  const pollInFlightRef = useRef(false);
  const messagesSigRef = useRef("");
  tokenRef.current = token;
  invalidRef.current = onInvalidIdentity;
  reportRef.current = reportClientError;

  useEffect(() => {
    mountedRef.current = true;
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") activeStreamRef.current?.abort();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      mountedRef.current = false;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      activeStreamRef.current?.abort();
      activeStreamRef.current = null;
      if (flushTimerRef.current !== undefined) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = undefined;
      }
    };
  }, []);

  const pollMessages = useCallback(async (): Promise<boolean> => {
    const activeToken = tokenRef.current;
    if (!activeToken || pollInFlightRef.current) return false;
    pollInFlightRef.current = true;
    try {
      const res = await fetch("/api/chat/messages", {
        headers: { Authorization: `Bearer ${activeToken}` },
      });
      if (!mountedRef.current) return false;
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
      if (!mountedRef.current) return false;
      if (Array.isArray(data.messages)) {
        const signature = messagesSignature(data.messages);
        if (signature !== messagesSigRef.current) {
          messagesSigRef.current = signature;
          setMessages(data.messages);
        }
        setSyncError(null);
        setInvalidIdentity(false);
      }
      return true;
    } catch (err) {
      if (mountedRef.current) {
        reportRef.current("pollMessages", err);
        setSyncError("Connection interrupted. Retrying automatically.");
      }
      return false;
    } finally {
      pollInFlightRef.current = false;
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
    const abortController = new AbortController();
    activeStreamRef.current = abortController;
    setChatBusy(true);
    setSendError(null);
    setActiveTurn({ text: bodyText, reply: "", phase: "connecting" });
    let accumulated = "";
    let pendingDelta = "";
    let streamFailed = false;
    let streamErrorMessage = DROPPED_STREAM_MESSAGE;
    let deliveryFailed = false;
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    const flushPending = () => {
      if (flushTimerRef.current !== undefined) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = undefined;
      }
      if (!pendingDelta || !mountedRef.current) {
        pendingDelta = "";
        return;
      }
      pendingDelta = "";
      const reply = accumulated;
      setActiveTurn({ text: bodyText, reply, phase: "streaming" });
    };
    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ text: bodyText }),
        signal: abortController.signal,
      });
      if (!mountedRef.current) return;
      if (res.status === 401) {
        setActiveTurn(null);
        setInvalidIdentity(true);
        reportRef.current("sendChat 401", "status=401");
        invalidRef.current();
        return;
      }
      if (!res.ok || !res.body) {
        deliveryFailed = true;
        reportRef.current("sendChat http", `status=${res.status}`);
        setSendError({
          text: bodyText,
          message: "We couldn't deliver your message right now.",
        });
        return;
      }
      if (overrideText === undefined) setChatText("");
      delayRef.current = BASE_POLL_MS;
      setBackingOff(false);

      reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      const handleFrame = (raw: string) => {
        const frame = parseSseFrame(raw);
        if (!frame) return;
        let payload: { delta?: unknown; error?: unknown; message?: unknown; ok?: unknown } = {};
        try {
          payload = JSON.parse(frame.data);
        } catch {
          return;
        }
        if (frame.event === "delta" && typeof payload.delta === "string" && payload.delta) {
          accumulated += payload.delta;
          pendingDelta += payload.delta;
          if (flushTimerRef.current === undefined) {
            flushTimerRef.current = window.setTimeout(flushPending, FLUSH_INTERVAL_MS);
          }
        } else if (frame.event === "error") {
          streamFailed = true;
          if (typeof payload.message === "string" && payload.message) streamErrorMessage = payload.message;
        }
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let boundary = buffer.indexOf("\n\n");
        while (boundary >= 0) {
          const raw = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          boundary = buffer.indexOf("\n\n");
          handleFrame(raw);
        }
      }
      const trailing = buffer.trim();
      if (trailing) handleFrame(trailing);
      flushPending();
      if (streamFailed) {
        if (mountedRef.current) {
          setActiveTurn({ text: bodyText, reply: accumulated, phase: "error", message: streamErrorMessage });
        }
      } else {
        await pollMessages();
        if (mountedRef.current) setActiveTurn(null);
      }
    } catch (err) {
      if (flushTimerRef.current !== undefined) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = undefined;
      }
      if (abortController.signal.aborted) {
        if (mountedRef.current) {
          setActiveTurn(null);
          setChatBusy(false);
          void pollMessages();
        }
      } else if (mountedRef.current) {
        reportRef.current("sendChat", err);
        if (!accumulated) {
          deliveryFailed = true;
          setSendError({ text: bodyText, message: "Network error while sending your message." });
        } else {
          streamFailed = true;
          setActiveTurn({ text: bodyText, reply: accumulated, phase: "error", message: DROPPED_STREAM_MESSAGE });
        }
      }
    } finally {
      if (flushTimerRef.current !== undefined) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = undefined;
      }
      if (reader) {
        try {
          await reader.cancel();
        } catch {}
      }
      if (activeStreamRef.current === abortController) activeStreamRef.current = null;
      if (mountedRef.current && !deliveryFailed) setChatBusy(false);
    }
  }

  const showActive = activeTurn !== null;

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
        <div className="flex max-h-[440px] flex-col gap-3 overflow-y-auto rounded-sm border border-slate-200/80 bg-slate-50/40 p-3">
          {messages.length === 0 && !showActive && (
            <div className="px-2 py-8 text-center">
              <p className="font-display text-sm font-medium text-slate-700">No messages yet</p>
              <p className="mt-1 text-xs text-slate-500">Send a message to start a conversation with Sifi.</p>
            </div>
          )}

          {messages.map((m, i) => {
            const degraded = isDegraded(m);
            const isUser = m.role !== "assistant";
            return (
              <div
                key={`${m.job_id || m.created_at || i}-${i}`}
                className={`flex max-w-[88%] flex-col ${isUser ? "ml-auto items-end" : "mr-auto items-start"}`}
              >
                <div className="mb-1 flex items-center gap-2 px-1">
                  <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-slate-500">
                    {isUser ? "You" : "Sifi"}
                  </span>
                  {m.created_at && <span className="text-[10px] text-slate-400">{formatTimestamp(m.created_at)}</span>}
                </div>
                <div
                  className={`rounded-md px-3.5 py-2.5 text-sm shadow-xs ${
                    isUser
                      ? "rounded-tr-none bg-slate-900 text-white"
                      : degraded
                        ? "rounded-tl-none border border-rose-200 bg-rose-50 text-rose-900"
                        : "rounded-tl-none border border-slate-200 bg-white text-slate-900"
                  }`}
                >
                  {isUser ? <p className="whitespace-pre-wrap break-words">{m.content}</p> : <MarkdownContent content={m.content} degraded={degraded} />}
                </div>
                {degraded && (
                  <div className="mt-1.5 flex items-center gap-2 px-1 text-xs text-rose-600">
                    <span>Response temporarily unavailable.</span>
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

          {activeTurn && (
            <>
              <div className="ml-auto flex max-w-[88%] flex-col items-end">
                <div className="mb-1 px-1 text-[10px] font-semibold uppercase tracking-[0.06em] text-slate-500">You</div>
                <div className="rounded-md rounded-tr-none bg-slate-900 px-3.5 py-2.5 text-sm text-white shadow-xs">
                  <p className="whitespace-pre-wrap break-words">{activeTurn.text}</p>
                  {activeTurn.phase === "connecting" && <span className="mt-1 block text-[10px] text-slate-300">Sending…</span>}
                </div>
              </div>

              <div className="mr-auto flex max-w-[88%] flex-col items-start">
                <div className="mb-1 flex items-center gap-2 px-1">
                  <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-slate-500">Sifi</span>
                  {activeTurn.phase === "connecting" && (
                    <span role="status" className="text-[10px] text-slate-400">Sifi is typing…</span>
                  )}
                  {activeTurn.phase === "streaming" && <span className="text-[10px] text-slate-400">Streaming…</span>}
                </div>
                <div
                  className={`rounded-md rounded-tl-none border px-3.5 py-2.5 text-sm shadow-xs ${
                    activeTurn.phase === "error"
                      ? "border-rose-200 bg-rose-50 text-rose-900"
                      : "border-slate-200 bg-white text-slate-900"
                  }`}
                >
                  {activeTurn.phase === "connecting" ? (
                    <span role="status" className="inline-flex items-center gap-1 py-0.5" aria-label="Sifi is typing">
                      <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-slate-400" />
                      <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-slate-400 [animation-delay:150ms]" />
                      <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-slate-400 [animation-delay:300ms]" />
                    </span>
                  ) : (
                    <MarkdownContent content={activeTurn.reply} degraded={activeTurn.phase === "error"} />
                  )}
                </div>
                {activeTurn.phase === "error" && (
                  <div className="mt-1.5 flex flex-wrap items-center gap-2 px-1 text-xs text-rose-600">
                    <span>{activeTurn.message || DROPPED_STREAM_MESSAGE}</span>
                    <button
                      type="button"
                      disabled={chatBusy}
                      onClick={() => void submit(activeTurn.text)}
                      className="rounded-sm border border-rose-200 bg-white px-2 py-0.5 text-[11px] font-medium text-rose-800 disabled:opacity-45"
                    >
                      Retry
                    </button>
                  </div>
                )}
              </div>
            </>
          )}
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
              {chatBusy ? "Streaming…" : "Send"}
            </button>
          </div>
        </form>
      </div>
    </section>
  );
}
