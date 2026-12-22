import { useEffect, useMemo, useState } from "react";

type ChannelKey = "telegram" | "slack" | "discord";
type PlanKey = "starter" | "growth" | "scale";
type AuthView = "signin" | "register" | "sso_verify";

type IdentityView = {
  tenant_id: string;
  identity: { provider: string; role: string; email: string } | null;
};

type BillingView = {
  plan_code: PlanKey;
  status: string;
  max_channels: number;
  customer_ready: boolean;
  subscription_id: string | null;
  current_period_end: string | null;
  cancel_at_period_end: boolean;
  provider: string;
};

type ConnectorView = {
  plan_code: string;
  scopes: string[];
  commands: Array<{ command: string; scope: string }>;
};

const PLANS: Record<PlanKey, { name: string; price: string; maxChannels: number; summary: string }> = {
  starter: { name: "Starter", price: "$29/mo", maxChannels: 1, summary: "1 production channel" },
  growth: { name: "Growth", price: "$99/mo", maxChannels: 3, summary: "Up to 3 production channels" },
  scale: { name: "Scale", price: "$299/mo", maxChannels: 5, summary: "Up to 5 production channels" },
};

const CHANNEL_FLOOR: Record<ChannelKey, PlanKey> = {
  telegram: "starter",
  slack: "growth",
  discord: "growth",
};

const TOKEN_KEY = "sifi_session_token";

type DiscoveredChat = {
  chat_id: string;
  title?: string;
  chat_type?: string;
  verified_admin?: boolean;
};

type ConnectSession = {
  id: string;
  channel_type: ChannelKey;
  status: "pending" | "awaiting_selection" | "completed" | "expired" | "revoked";
  connect_url?: string | null;
  expires_at?: string;
  discovered_chats?: DiscoveredChat[];
};

export function App() {
  const [token, setToken] = useState<string>(() => sessionStorage.getItem(TOKEN_KEY) || "");
  const [verified, setVerified] = useState<boolean>(false);
  const [authMode, setAuthMode] = useState<string>("dev");
  const [identity, setIdentity] = useState<IdentityView | null>(null);
  const [billing, setBilling] = useState<BillingView | null>(null);
  const [connector, setConnector] = useState<ConnectorView | null>(null);

  const [view, setView] = useState<AuthView>("signin");
  const [workEmail, setWorkEmail] = useState("");
  const [password, setPassword] = useState("");
  const [registerPlan, setRegisterPlan] = useState<PlanKey>("starter");
  const [ssoReady, setSsoReady] = useState(false);
  const [ssoState, setSsoState] = useState("");
  const [ssoSubject, setSsoSubject] = useState("");

  const [tab, setTab] = useState<"overview" | "channels" | "chat" | "billing">("overview");
  const [plan, setPlan] = useState<PlanKey>("starter");
  const [maxChannels, setMaxChannels] = useState<number>(1);
  const [connected, setConnected] = useState<Record<ChannelKey, boolean>>({
    telegram: false,
    slack: false,
    discord: false,
  });
  const [linkCode, setLinkCode] = useState<string | null>(null);
  const [connectSession, setConnectSession] = useState<ConnectSession | null>(null);
  const [bindingBusy, setBindingBusy] = useState(false);
  const [showManualFallback, setShowManualFallback] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [chatMessages, setChatMessages] = useState<Array<{ role: string; content: string; created_at?: string }>>([]);
  const [chatText, setChatText] = useState("");
  const [chatBusy, setChatBusy] = useState(false);
  const [toolRuns, setToolRuns] = useState<Array<{ id: string; tool_name: string; status: string; latency_ms?: number; created_at?: string }>>([]);
  const [memories, setMemories] = useState<Array<{ id: string; memory_key?: string; content: string; created_at?: string }>>([]);

  const activeCount = useMemo(() => Object.values(connected).filter(Boolean).length, [connected]);

  async function loadPhase2(authToken: string) {
    const headers = { Authorization: `Bearer ${authToken}` };
    const [meResult, billingResult, connectorResult] = await Promise.allSettled([
      fetch("/api/auth/me", { headers }),
      fetch("/api/billing/status", { headers }),
      fetch("/api/connectors/policy", { headers }),
    ]);
    if (meResult.status === "fulfilled" && meResult.value.ok) {
      const data = await meResult.value.json();
      setIdentity(data);
    }
    if (billingResult.status === "fulfilled" && billingResult.value.ok) {
      const data = await billingResult.value.json();
      setBilling(data);
      if (data.plan_code in PLANS) setPlan(data.plan_code);
      if (typeof data.max_channels === "number") setMaxChannels(data.max_channels);
    }
    if (connectorResult.status === "fulfilled" && connectorResult.value.ok) {
      const data = await connectorResult.value.json();
      setConnector(data);
    }
  }

  async function loadWorkspace(authToken: string) {
    const res = await fetch("/api/workspace", {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!res.ok) {
      sessionStorage.removeItem(TOKEN_KEY);
      setToken("");
      setVerified(false);
      return;
    }
    const data = await res.json();
    if (data.subscription?.plan_code in PLANS) {
      setPlan(data.subscription.plan_code);
      setMaxChannels(data.subscription.max_channels);
    }
    setConnected({
      telegram: Boolean(data.connected?.telegram),
      slack: Boolean(data.connected?.slack),
      discord: Boolean(data.connected?.discord),
    });
    setVerified(true);
    await loadPhase2(authToken);
  }

  async function loadChatMessages(authToken: string) {
    const res = await fetch("/api/chat/messages", {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!res.ok) return;
    const data = await res.json();
    if (Array.isArray(data.messages)) setChatMessages(data.messages);
  }

  async function loadTelemetry(authToken: string) {
    const headers = { Authorization: `Bearer ${authToken}` };
    const [runsRes, memRes] = await Promise.allSettled([
      fetch("/api/telemetry/tool-runs?limit=20", { headers }),
      fetch("/api/telemetry/memory?limit=20", { headers }),
    ]);
    if (runsRes.status === "fulfilled" && runsRes.value.ok) {
      const data = await runsRes.value.json().catch(() => ({}));
      if (Array.isArray(data.tool_runs)) setToolRuns(data.tool_runs);
    }
    if (memRes.status === "fulfilled" && memRes.value.ok) {
      const data = await memRes.value.json().catch(() => ({}));
      if (Array.isArray(data.memories)) setMemories(data.memories);
    }
  }

  async function sendChat(e: React.FormEvent) {
    e.preventDefault();
    if (!token || !verified || !chatText.trim()) return;
    setChatBusy(true);
    setNotice(null);
    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ text: chatText.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setNotice(data.error === "web_chat_unavailable"
          ? "Web chat is unavailable for this tenant."
          : "Could not send message.");
        return;
      }
      setChatText("");
      await loadChatMessages(token);
    } finally {
      setChatBusy(false);
    }
  }

  useEffect(() => {
    if (!token || !verified) return;
    void loadChatMessages(token);
    void loadTelemetry(token);
    const timer = window.setInterval(() => {
      void loadChatMessages(token);
      void loadTelemetry(token);
    }, 4000);
    return () => window.clearInterval(timer);
  }, [token, verified]);

  useEffect(() => {
    if (!token) {
      setVerified(false);
      setIdentity(null);
      setBilling(null);
      setConnector(null);
      return;
    }
    void loadWorkspace(token);
  }, [token]);

  useEffect(() => {
    void fetch("/api/auth/config")
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data?.mode) setAuthMode(String(data.mode));
      })
      .catch(() => undefined);
  }, []);

  async function discoverDomain() {
    setNotice(null);
    if (!workEmail.includes("@")) return;
    const res = await fetch("/api/auth/sso/discover", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: workEmail.trim() }),
    });
    if (!res.ok) {
      const msg = data?.error === "invalid_credentials" ? "Invalid email or password." : data?.error === "registration_unavailable" ? "Registration unavailable for this workspace." : data?.error === "sso_required" ? "Single sign-on is required for this account." : data?.error === "rate_limited" ? "Too many attempts. Try again later." : "Sign-in could not be completed.";
        setNotice(msg);
      return;
    }
    const data = await res.json();
    setSsoReady(Boolean(data.sso_enabled));
  }

  async function startSso() {
    setNotice(null);
    setBusy(true);
    try {
      const res = await fetch("/api/auth/sso/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: workEmail.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.authorize_url) {
        setNotice("Single sign-on verification could not be completed.");
        return;
      }
      const url = new URL(data.authorize_url);
      setSsoState(url.searchParams.get("state") || "");
      setView("sso_verify");
      setNotice("OIDC authorization state issued. Complete IdP assertion below.");
    } finally {
      setBusy(false);
    }
  }

  async function submitSsoExchange(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    setBusy(true);
    try {
      const res = await fetch("/api/auth/sso/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          state: ssoState.trim(),
          email: workEmail.trim(),
          subject_id: ssoSubject.trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.token) {
        const err = String(data?.error || "");
        const msg = err === "invalid_credentials" ? "Invalid email or password."
          : err === "registration_unavailable" ? (view === "register"
              ? "Account could not be created. Use a different email or sign in."
              : "Registration is unavailable for this account.")
          : err === "invalid_request" ? "Check your email and password (minimum 10 characters)."
          : err === "sso_required" ? "Single sign-on is required for this account."
          : err === "rate_limited" ? "Too many attempts. Try again later."
          : (view === "register" ? "Account could not be created." : "Sign-in could not be completed.");
        setNotice(msg);
        return;
      }
      sessionStorage.setItem(TOKEN_KEY, data.token);
      setToken(data.token);
    } finally {
      setBusy(false);
    }
  }

  async function submitCredentials(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    setBusy(true);
    try {
      const endpoint = view === "register" ? "/api/auth/register" : "/api/auth/login";
      const payload =
        view === "register"
          ? { email: workEmail.trim(), password, plan_code: registerPlan }
          : { email: workEmail.trim(), password };
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.token) {
        const err = String(data?.error || "");
        const msg = err === "invalid_credentials" ? "Invalid email or password."
          : err === "registration_unavailable" ? (view === "register"
              ? "Account could not be created. Use a different email or sign in."
              : "Registration is unavailable for this account.")
          : err === "invalid_request" ? "Check your email and password (minimum 10 characters)."
          : err === "sso_required" ? "Single sign-on is required for this account."
          : err === "rate_limited" ? "Too many attempts. Try again later."
          : (view === "register" ? "Account could not be created." : "Sign-in could not be completed.");
        setNotice(msg);
        return;
      }
      sessionStorage.setItem(TOKEN_KEY, data.token);
      setToken(data.token);
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  async function pollConnectSession(sessionId: string, authToken: string) {
    const res = await fetch(`/api/connect-sessions/${sessionId}`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.session) {
      setConnectSession(data.session as ConnectSession);
      if (data.session.status === "completed") {
        await loadWorkspace(authToken);
      }
    }
  }

  async function selectDiscoveredChat(sessionId: string, externalChatId: string) {
    if (!token || !verified) return;
    setBindingBusy(true);
    setNotice(null);
    try {
      const res = await fetch(`/api/connect-sessions/${sessionId}/select`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ external_chat_id: externalChatId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setNotice(data.error === "channel_quota_exceeded"
          ? "Channel cap reached for your plan."
          : `Could not bind group (${data.error || "rejected"}).`);
        return;
      }
      setConnectSession(null);
      setLinkCode(null);
      await loadWorkspace(token);
    } finally {
      setBindingBusy(false);
    }
  }

  async function toggleChannel(ch: ChannelKey) {
    if (!token || !verified) return;
    setNotice(null);
    if (connected[ch]) {
      const res = await fetch("/api/bindings/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ channel_type: ch }),
      });
      if (!res.ok) {
        setNotice("Channel revoke rejected by policy.");
        return;
      }
      if (connectSession?.channel_type === ch) setConnectSession(null);
      await loadWorkspace(token);
      return;
    }

    const res = await fetch("/api/connect-sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ channel_type: ch }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (data.error === "channel_quota_exceeded") {
        setNotice(`Channel cap reached (${data.active_count}/${data.max_channels}). Upgrade to Growth (3) or Scale (5).`);
        setTab("billing");
      } else {
        setNotice("Could not start connect session.");
      }
      return;
    }
    const sess = data.session as ConnectSession;
    setConnectSession(sess);
    if (sess.connect_url) {
      window.open(sess.connect_url, "_blank", "noopener,noreferrer");
    }
  }

  useEffect(() => {
    if (!token || !connectSession) return;
    if (!["pending", "awaiting_selection"].includes(connectSession.status)) return;
    const timer = window.setInterval(() => {
      void pollConnectSession(connectSession.id, token);
    }, 2500);
    return () => window.clearInterval(timer);
  }, [token, connectSession?.id, connectSession?.status]);

  async function selectPlan(next: PlanKey) {
    if (!token || !verified) return;
    setNotice(null);
    const res = await fetch("/api/subscription/plan", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ plan_code: next }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setNotice(
        data.error === "disconnect_excess_channels_first"
          ? `Revoke active channels before downgrading (${data.active_count} active > ${data.max_channels}).`
          : "Plan update rejected."
      );
      return;
    }
    await loadWorkspace(token);
  }

  async function startCheckout(next: PlanKey) {
    if (!token || !verified) return;
    setNotice(null);
    setBusy(true);
    try {
      const res = await fetch("/api/billing/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ plan_code: next }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.url) {
        setNotice(data.error === "billing_not_configured"
          ? "Billing is not configured for this deployment."
          : "Could not start checkout.");
        return;
      }
      window.location.assign(data.url);
    } finally {
      setBusy(false);
    }
  }

  async function openBillingPortal() {
    if (!token || !verified) return;
    setNotice(null);
    setBusy(true);
    try {
      const res = await fetch("/api/billing/portal", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.url) {
        setNotice(data.error === "billing_not_ready"
          ? "No billing account exists for this workspace yet."
          : "Could not open billing portal.");
        return;
      }
      window.location.assign(data.url);
    } finally {
      setBusy(false);
    }
  }

  if (!token || !verified) {
    return (
      <div className="min-h-screen bg-slate-50 px-4 font-['Inter',sans-serif] text-slate-900">
        <div className="mx-auto flex min-h-screen max-w-sm items-center justify-center py-10">
          <div className="w-full rounded-sm border border-slate-200 bg-white p-6">
            <div className="flex items-center justify-between gap-4 border-b border-slate-200 pb-4">
              <p className="font-['Plus_Jakarta_Sans',sans-serif] text-lg font-semibold tracking-tight text-slate-900">Sifi</p>
              <div className="flex shrink-0 rounded-sm border border-slate-200 bg-slate-50 p-0.5 text-xs">
                <button type="button" onClick={() => { setView("signin"); setNotice(null); }} className={`rounded-sm px-2.5 py-1 whitespace-nowrap ${view === "signin" ? "bg-white font-semibold text-slate-900" : "text-slate-600"}`}>Sign in</button>
                <button type="button" onClick={() => { setView("register"); setNotice(null); }} className={`rounded-sm px-2.5 py-1 whitespace-nowrap ${view === "register" ? "bg-white font-semibold text-slate-900" : "text-slate-600"}`}>Create account</button>
              </div>
            </div>

            {notice && (
              <div className="mt-4 rounded-sm border border-amber-200 bg-amber-50 px-3 py-2.5 text-sm text-slate-800" role="alert">
                <p className="text-[11px] font-semibold uppercase tracking-[0.08em] text-amber-800">Notice</p>
                <p className="mt-1">{notice}</p>
              </div>
            )}

            {view === "sso_verify" ? (
              <form onSubmit={submitSsoExchange} className="mt-5 space-y-3.5">
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-slate-700">SSO state</span>
                  <input value={ssoState} onChange={(e) => setSsoState(e.target.value)} className="w-full rounded-sm border border-slate-300 px-3 py-2 text-sm focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900" required />
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-slate-700">Work email</span>
                  <input type="email" value={workEmail} onChange={(e) => setWorkEmail(e.target.value)} className="w-full rounded-sm border border-slate-300 px-3 py-2 text-sm focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900" required />
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-slate-700">Subject ID</span>
                  <input value={ssoSubject} onChange={(e) => setSsoSubject(e.target.value)} className="w-full rounded-sm border border-slate-300 px-3 py-2 text-sm focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900" required />
                </label>
                <button type="submit" disabled={busy} className="w-full rounded-sm bg-slate-900 py-2.5 text-sm font-medium text-white disabled:opacity-60">{busy ? "Verifying..." : "Verify SSO"}</button>
              </form>
            ) : (
              <form onSubmit={submitCredentials} className="mt-5 space-y-3.5">
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-slate-700">Work email</span>
                  <input type="email" value={workEmail} onChange={(e) => setWorkEmail(e.target.value)} autoComplete="email" className="w-full rounded-sm border border-slate-300 px-3 py-2 text-sm focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900" required />
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-slate-700">Password</span>
                  <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete={view === "register" ? "new-password" : "current-password"} minLength={view === "register" ? 10 : undefined} placeholder={view === "register" ? "Minimum 10 characters" : undefined} className="w-full rounded-sm border border-slate-300 px-3 py-2 text-sm focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900" required />
                </label>
                {view === "register" && (
                  <label className="block">
                    <span className="mb-1 block text-xs font-medium text-slate-700">Plan</span>
                    <select value={registerPlan} onChange={(e) => setRegisterPlan(e.target.value as PlanKey)} className="w-full rounded-sm border border-slate-300 bg-white px-3 py-2 text-sm focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900">
                      <option value="starter">Starter</option>
                      <option value="growth">Growth</option>
                      <option value="scale">Scale</option>
                    </select>
                  </label>
                )}
                <button type="submit" disabled={busy} className="w-full rounded-sm bg-slate-900 py-2.5 text-sm font-medium text-white disabled:opacity-60">{busy ? "Processing..." : view === "register" ? "Create account" : "Sign in"}</button>
              </form>
            )}

            {ssoReady && (
              <div className="mt-4 border-t border-slate-200 pt-4">
                <button type="button" onClick={() => void startSso()} disabled={busy} className="w-full rounded-sm border border-slate-300 bg-white py-2 text-sm font-medium text-slate-700 disabled:opacity-50">Continue with SSO</button>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }
  return (
    <div className="min-h-screen bg-slate-50 font-['Inter',sans-serif] text-slate-900">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-6">
            <span className="font-['Plus_Jakarta_Sans',sans-serif] text-lg font-bold">Sifi</span>
            <nav className="flex gap-1 text-sm">
              {(["overview", "channels", "chat", "billing"] as const).map((t) => (
                <button
                  key={t}
                  onClick={() => setTab(t)}
                  className={`rounded-md px-3 py-1.5 font-medium capitalize ${
                    tab === t ? "bg-slate-900 text-white" : "text-slate-600 hover:bg-slate-100"
                  }`}
                >
                  {t}
                </button>
              ))}
            </nav>
          </div>
          <div className="flex items-center gap-3">
            <span className="rounded-sm border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-medium text-slate-700">
              {PLANS[plan].name} · {activeCount}/{maxChannels} channels
            </span>
            <button
              onClick={() => {
                sessionStorage.removeItem(TOKEN_KEY);
                setToken("");
                setVerified(false);
              }}
              className="text-xs text-slate-600"
            >
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-6 px-6 py-8">
        {notice && (
          <div className="rounded-sm border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-slate-800" role="alert">
            <p className="text-[11px] font-semibold uppercase tracking-[0.08em] text-amber-800">Action required</p>
            <p className="mt-1">{notice}</p>
          </div>
        )}
        {connectSession && (
          <div className="space-y-3 rounded-sm border border-slate-200 bg-white p-4 text-sm">
            <div className="flex items-center justify-between">
              <div>
                <p className="font-semibold capitalize">
                  {connectSession.channel_type} Connect Session ({connectSession.status.replace("_", " ")})
                </p>
                <p className="text-xs text-slate-600">
                  Add Sifi as an admin in your target group. Verified admin groups appear below.
                </p>
              </div>
              <div className="flex items-center gap-3">
                {connectSession.connect_url && (
                  <a
                    href={connectSession.connect_url}
                    target="_blank"
                    rel="noreferrer"
                    className="rounded-sm border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-900"
                  >
                    Open Telegram Group Picker
                  </a>
                )}
                <button
                  onClick={() => void pollConnectSession(connectSession.id, token!)}
                  className="text-xs text-slate-900 underline"
                >
                  Refresh
                </button>
                <button
                  onClick={() => setConnectSession(null)}
                  className="text-xs text-slate-600"
                >
                  Close
                </button>
              </div>
            </div>
            {(connectSession.discovered_chats || []).length > 0 ? (
              <div className="divide-y divide-slate-200 rounded-sm border border-slate-200">
                {(connectSession.discovered_chats || []).map((chat) => (
                  <div key={chat.chat_id} className="flex items-center justify-between px-3 py-2.5">
                    <div>
                      <p className="font-medium text-slate-900">{chat.title || chat.chat_id}</p>
                      <p className="text-xs text-slate-500">
                        {chat.chat_type || "group"} · {chat.verified_admin ? "Admin verified" : "Pending check"}
                      </p>
                    </div>
                    <button
                      disabled={bindingBusy || !chat.verified_admin}
                      onClick={() => void selectDiscoveredChat(connectSession.id, chat.chat_id)}
                      className="rounded-sm bg-slate-900 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
                    >
                      Bind Group
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-500">Waiting for admin group discovery webhook...</p>
            )}
          </div>
        )}
        {linkCode && (
          <div className="rounded-sm border border-slate-200 bg-white px-4 py-2.5 text-xs text-slate-600">
            <button
              onClick={() => setShowManualFallback((v) => !v)}
              className="font-medium text-slate-900 underline"
            >
              {showManualFallback ? "Hide manual /link fallback" : "Show manual /link fallback"}
            </button>
            {showManualFallback && (
              <div className="mt-2 flex items-center justify-between">
                <span>
                  Fallback only: send <strong className="font-mono">/link {linkCode}</strong> in your target bot chat.
                </span>
                <button onClick={() => setLinkCode(null)} className="text-slate-600">Dismiss</button>
              </div>
            )}
          </div>
        )}

        {tab === "overview" && (
          <div className="space-y-6">
            <section className="grid gap-4 sm:grid-cols-4">
              <div className="rounded-md border border-slate-300 bg-white p-5 ">
                <p className="text-xs uppercase tracking-[0.08em] text-slate-500">Plan</p>
                <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900">{PLANS[plan].name}</p>
                <p className="mt-1 text-xs text-slate-500">{billing?.status || "Status unavailable"}</p>
              </div>
              <div className="rounded-md border border-slate-300 bg-white p-5 ">
                <p className="text-xs uppercase tracking-[0.08em] text-slate-500">Channels</p>
                <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900">{activeCount} / {maxChannels}</p>
              </div>
              <div className="rounded-md border border-slate-300 bg-white p-5 ">
                <p className="text-xs uppercase tracking-[0.08em] text-slate-500">Connectors</p>
                <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900">{connector ? connector.scopes.length : "--"}</p>
                <p className="mt-1 text-xs text-slate-500">{connector ? `${connector.plan_code} plan scopes` : "Readiness unavailable"}</p>
              </div>
              <div className="rounded-md border border-slate-300 bg-white p-5 ">
                <p className="text-xs uppercase tracking-[0.08em] text-slate-500">Identity</p>
                <p className="mt-2 text-lg font-semibold capitalize text-slate-900">{identity?.identity?.provider || authMode}</p>
                <p className="mt-1 text-xs text-slate-500">{identity?.identity?.role || "Role unavailable"}</p>
              </div>
            </section>

            <div className="rounded-sm border border-slate-200 bg-white p-5">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <h3 className="text-sm font-semibold tracking-wide text-slate-900">Channel status</h3>
                  <p className="mt-1 text-xs text-slate-500">Tenant-scoped channel posture.</p>
                </div>
                <p className="text-[11px] tabular-nums text-slate-500">{activeCount}/{maxChannels} active</p>
              </div>
              <div className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {([
                  ["Web", "Session-authenticated", true],
                  ["Telegram", connected.telegram ? "Connected" : "Not connected", connected.telegram],
                  ["Slack", connected.slack ? "Connected" : "Not connected", connected.slack],
                  ["Discord", connected.discord ? "Connected" : "Not connected", connected.discord],
                ] as const).map(([name, status, ok]) => (
                  <div key={name} className="rounded-sm border border-slate-200 bg-slate-50 px-3 py-3">
                    <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-slate-500">{name}</p>
                    <p className={`mt-2 text-sm font-medium ${ok ? "text-slate-900" : "text-slate-600"}`}>{status}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="grid gap-6 lg:grid-cols-2">
              <div className="rounded-sm border border-slate-200 bg-white p-5">
                <h3 className="text-sm font-semibold tracking-wide text-slate-900">Tool runs</h3>
                <p className="mt-1 text-xs text-slate-500">Recent tenant-scoped tool executions (read-only).</p>
                <div className="mt-4 max-h-72 overflow-y-auto rounded-sm border border-slate-200">
                  {toolRuns.length === 0 ? <p className="p-4 text-sm text-slate-500">No tool runs recorded.</p> : (
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-500"><tr><th className="px-3 py-2 font-medium">Tool</th><th className="px-3 py-2 font-medium">Status</th><th className="px-3 py-2 font-medium">Latency</th></tr></thead>
                      <tbody>{toolRuns.map((r) => <tr key={r.id} className="border-t border-slate-100"><td className="px-3 py-2 font-mono text-slate-700">{r.tool_name}</td><td className="px-3 py-2 text-slate-700">{r.status}</td><td className="px-3 py-2 tabular-nums text-slate-500">{r.latency_ms ?? "—"} ms</td></tr>)}</tbody>
                    </table>
                  )}
                </div>
              </div>
              <div className="rounded-sm border border-slate-200 bg-white p-5">
                <h3 className="text-sm font-semibold tracking-wide text-slate-900">Memory records</h3>
                <p className="mt-1 text-xs text-slate-500">Recent tenant-scoped memory entries (read-only).</p>
                <div className="mt-4 max-h-72 space-y-2 overflow-y-auto">
                  {memories.length === 0 ? <p className="text-sm text-slate-500">No memory records.</p> : memories.map((m) => (
                    <div key={m.id} className="rounded-sm border border-slate-200 bg-slate-50 p-3">
                      <p className="text-[11px] font-medium uppercase tracking-wide text-slate-500">{m.memory_key || "memory"}</p>
                      <p className="mt-1 whitespace-pre-wrap break-words text-xs text-slate-700">{m.content}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "channels" && (
          <section className="grid gap-4 md:grid-cols-3">
            {(["telegram", "slack", "discord"] as ChannelKey[]).map((key) => (
              <div key={key} className="rounded-sm border border-slate-200 bg-white p-5">
                <h2 className="font-semibold capitalize">{key}</h2>
                <p className="mt-1 text-xs text-slate-500">
                  {PLANS[CHANNEL_FLOOR[key]].name}+ required · {connector?.commands.length ?? "--"} connector actions
                </p>
                <button
                  onClick={() => void toggleChannel(key)}
                  className="mt-4 w-full rounded-sm bg-slate-900 px-4 py-2 text-sm font-medium text-white"
                >
                  {connected[key] ? "Disconnect" : "Connect"}
                </button>
              </div>
            ))}
          </section>
        )}

        {tab === "chat" && (
          <section className="rounded-sm border border-slate-200 bg-white p-5">
            <h2 className="font-semibold">Web chat</h2>
            <p className="mt-1 text-xs text-slate-500">
              Messages are queued to the Sifi agent and stored in tenant-scoped history.
            </p>
            <div className="mt-4 max-h-72 space-y-2 overflow-y-auto rounded-sm border border-slate-200 bg-slate-50 p-3">
              {chatMessages.length === 0 && (
                <p className="text-xs text-slate-500">No messages recorded.</p>
              )}
              {chatMessages.map((m, i) => (
                <div key={`${m.created_at || i}-${i}`} className="rounded-sm bg-white px-3 py-2 text-sm">
                  <span className="mr-2 text-xs font-semibold uppercase text-slate-500">{m.role}</span>
                  <span className="whitespace-pre-wrap">{m.content}</span>
                </div>
              ))}
            </div>
            <form onSubmit={(e) => void sendChat(e)} className="mt-3 flex gap-2">
              <input
                value={chatText}
                onChange={(e) => setChatText(e.target.value)}
                placeholder="Message Sifi"
                maxLength={4000}
                className="flex-1 rounded-sm border border-slate-300 px-3 py-2 text-sm"
              />
              <button
                type="submit"
                disabled={chatBusy || !chatText.trim()}
                className="rounded-sm bg-slate-900 px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
              >
                {chatBusy ? "Sending..." : "Send"}
              </button>
            </form>
          </section>
        )}

        {tab === "billing" && (
          <section className="space-y-4">
            <div className="rounded-sm border border-slate-200 bg-white p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <p className="text-xs uppercase text-slate-500">Subscription</p>
                  <p className="mt-1 text-lg font-semibold">
                    {PLANS[plan].name} · {billing?.status || "unknown"}
                  </p>
                  <p className="mt-1 text-xs text-slate-600">
                    {billing?.customer_ready
                      ? "Billing account ready."
                      : "No billing account has been created for this workspace."}
                  </p>
                </div>
                <button
                  onClick={() => void openBillingPortal()}
                  disabled={busy || !billing?.customer_ready}
                  className="rounded-sm border border-slate-300 px-4 py-2 text-sm font-medium text-slate-900 disabled:opacity-50"
                >
                  Manage Billing
                </button>
              </div>
            </div>
            <div className="grid gap-4 md:grid-cols-3">
              {(Object.keys(PLANS) as PlanKey[]).map((k) => (
                <div key={k} className="rounded-sm border border-slate-200 bg-white p-5">
                  <h2 className="font-semibold">{PLANS[k].name}</h2>
                  <p className="mt-1 text-2xl font-bold">{PLANS[k].price}</p>
                  <p className="mt-1 text-sm text-slate-600">{PLANS[k].summary}</p>
                  <button
                    onClick={() => void (authMode === "dev" ? selectPlan(k) : startCheckout(k))}
                    disabled={busy || plan === k}
                    className="mt-4 w-full rounded-sm bg-slate-900 px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
                  >
                    {plan === k
                      ? "Current Plan"
                      : authMode === "dev"
                        ? "Dev Plan Override"
                        : "Checkout"}
                  </button>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
