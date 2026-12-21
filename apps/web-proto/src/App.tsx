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
const ENABLE_BOOTSTRAP = import.meta.env.VITE_ENABLE_BOOTSTRAP_AUTH === "true";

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
  const [bootstrapTenant, setBootstrapTenant] = useState("");
  const [bootstrapKey, setBootstrapKey] = useState("");
  const [showBootstrap, setShowBootstrap] = useState(false);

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
    const timer = window.setInterval(() => {
      void loadChatMessages(token);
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
      setNotice("Authentication failed. Verify your corporate credentials or rate limit.");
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
        setNotice("Authentication failed. Contact your workspace administrator.");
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
        setNotice("Authentication failed.");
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
        setNotice("Authentication failed.");
        return;
      }
      sessionStorage.setItem(TOKEN_KEY, data.token);
      setToken(data.token);
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  async function submitBootstrap(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    setBusy(true);
    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-bootstrap-key": bootstrapKey },
        body: JSON.stringify({ tenant_id: bootstrapTenant.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.token) {
        setNotice("Authentication failed.");
        return;
      }
      sessionStorage.setItem(TOKEN_KEY, data.token);
      setToken(data.token);
      setBootstrapKey("");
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
      <div className="flex min-h-screen items-center justify-center bg-[#f8fafc] px-4 py-10 font-['Inter',sans-serif] text-[#0f172a]">
        <div className="w-full max-w-md rounded-xl border border-[#e2e8f0] bg-white p-7">
          <div className="flex items-center justify-between border-b border-[#f1f5f9] pb-4">
            <div>
              <p className="font-['Plus_Jakarta_Sans',sans-serif] text-lg font-bold tracking-tight">Sifi</p>
              <p className="text-xs text-[#64748b]">Enterprise Tenant Gateway</p>
            </div>
            <div className="flex rounded-lg border border-[#e2e8f0] bg-[#f8fafc] p-0.5 text-xs">
              <button
                type="button"
                onClick={() => {
                  setView("signin");
                  setNotice(null);
                }}
                className={`rounded-md px-2.5 py-1 ${view === "signin" ? "bg-white font-semibold" : "text-[#475569]"}`}
              >
                Sign in
              </button>
              <button
                type="button"
                onClick={() => {
                  setView("register");
                  setNotice(null);
                }}
                className={`rounded-md px-2.5 py-1 ${view === "register" ? "bg-white font-semibold" : "text-[#475569]"}`}
              >
                Provision
              </button>
            </div>
          </div>

          {notice && (
            <div className="mt-4 rounded-lg border border-[#e2e8f0] bg-[#f8fafc] px-3.5 py-2.5 text-xs text-[#334155]">
              {notice}
            </div>
          )}

          {authMode !== "dev" && (
            <div className="mt-4 rounded-lg border border-[#cbd5e1] bg-[#f8fafc] px-3.5 py-2.5 text-xs text-[#475569]">
              External identity verification is active. Sign in through your organization identity provider and continue with the issued BFF session.
            </div>
          )}

          {view === "sso_verify" ? (
            <form onSubmit={submitSsoExchange} className="mt-5 space-y-3.5">
              <input
                value={ssoState}
                onChange={(e) => setSsoState(e.target.value)}
                placeholder="OIDC state token"
                className="w-full rounded-lg border border-[#cbd5e1] px-3 py-2 text-sm"
                required
              />
              <input
                value={ssoSubject}
                onChange={(e) => setSsoSubject(e.target.value)}
                placeholder="IdP subject identifier"
                className="w-full rounded-lg border border-[#cbd5e1] px-3 py-2 text-sm"
                required
              />
              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-lg bg-[#0f172a] py-2.5 text-sm font-medium text-white disabled:opacity-60"
              >
                {busy ? "Verifying assertion..." : "Complete SSO Sign-In"}
              </button>
            </form>
          ) : (
            <form onSubmit={submitCredentials} className="mt-5 space-y-3.5">
              <div>
                <label className="mb-1 block text-xs font-medium text-[#334155]">Corporate email</label>
                <input
                  type="email"
                  value={workEmail}
                  onChange={(e) => {
                    setWorkEmail(e.target.value);
                    setSsoReady(false);
                  }}
                  onBlur={() => void discoverDomain()}
                  placeholder="name@company.com"
                  className="w-full rounded-lg border border-[#cbd5e1] px-3 py-2 text-sm"
                  required
                />
              </div>

              {ssoReady && view === "signin" && (
                <button
                  type="button"
                  onClick={() => void startSso()}
                  disabled={busy}
                  className="w-full rounded-lg border border-[#0f172a] bg-white py-2 text-sm font-medium text-[#0f172a]"
                >
                  Continue with Corporate SSO (OIDC)
                </button>
              )}

              <div>
                <label className="mb-1 block text-xs font-medium text-[#334155]">Password</label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={view === "register" ? "Minimum 10 characters" : "Enter password"}
                  minLength={view === "register" ? 10 : 1}
                  className="w-full rounded-lg border border-[#cbd5e1] px-3 py-2 text-sm"
                  required
                />
              </div>

              {view === "register" && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-[#334155]">Entitlement tier</label>
                  <select
                    value={registerPlan}
                    onChange={(e) => setRegisterPlan(e.target.value as PlanKey)}
                    className="w-full rounded-lg border border-[#cbd5e1] px-3 py-2 text-sm"
                  >
                    <option value="starter">Starter — 1 channel ($29/mo)</option>
                    <option value="growth">Growth — 3 channels ($99/mo)</option>
                    <option value="scale">Scale — 5 channels ($299/mo)</option>
                  </select>
                </div>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-lg bg-[#0f172a] py-2.5 text-sm font-medium text-white disabled:opacity-60"
              >
                {busy ? "Verifying..." : view === "register" ? "Provision Tenant Workspace" : "Sign In"}
              </button>
            </form>
          )}

          {ENABLE_BOOTSTRAP && (
            <div className="mt-5 border-t border-[#f1f5f9] pt-3">
              <button
                type="button"
                onClick={() => setShowBootstrap((s) => !s)}
                className="text-xs text-[#64748b] underline"
              >
                {showBootstrap ? "Hide service bootstrap" : "Service bootstrap key"}
              </button>
              {showBootstrap && (
                <form onSubmit={submitBootstrap} className="mt-2.5 space-y-2">
                  <input
                    value={bootstrapTenant}
                    onChange={(e) => setBootstrapTenant(e.target.value)}
                    placeholder="Tenant UUID"
                    className="w-full rounded-lg border border-[#cbd5e1] px-3 py-1.5 text-xs"
                    required
                  />
                  <input
                    type="password"
                    value={bootstrapKey}
                    onChange={(e) => setBootstrapKey(e.target.value)}
                    placeholder="Bootstrap key"
                    className="w-full rounded-lg border border-[#cbd5e1] px-3 py-1.5 text-xs"
                    required
                  />
                  <button type="submit" className="w-full rounded-lg bg-[#334155] py-1.5 text-xs text-white">
                    Issue Session Token
                  </button>
                </form>
              )}
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#f8fafc] font-['Inter',sans-serif] text-[#0f172a]">
      <header className="border-b border-[#e2e8f0] bg-white">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-6">
            <span className="font-['Plus_Jakarta_Sans',sans-serif] text-lg font-bold">Sifi</span>
            <nav className="flex gap-1 text-sm">
              {(["overview", "channels", "chat", "billing"] as const).map((t) => (
                <button
                  key={t}
                  onClick={() => setTab(t)}
                  className={`rounded-md px-3 py-1.5 font-medium capitalize ${
                    tab === t ? "bg-[#0f172a] text-white" : "text-[#475569] hover:bg-[#f1f5f9]"
                  }`}
                >
                  {t}
                </button>
              ))}
            </nav>
          </div>
          <div className="flex items-center gap-3">
            <span className="rounded-full bg-[#ecfdf5] px-3 py-1 text-xs font-medium text-[#065f46]">
              {PLANS[plan].name} · {activeCount}/{maxChannels} channels
            </span>
            <button
              onClick={() => {
                sessionStorage.removeItem(TOKEN_KEY);
                setToken("");
                setVerified(false);
              }}
              className="text-xs text-[#475569]"
            >
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-6 px-6 py-8">
        {notice && (
          <div className="rounded-lg border border-[#e2e8f0] bg-white px-4 py-3 text-sm text-[#334155]">
            {notice}
          </div>
        )}
        {connectSession && (
          <div className="space-y-3 rounded-xl border border-[#cbd5e1] bg-white p-4 text-sm">
            <div className="flex items-center justify-between">
              <div>
                <p className="font-semibold capitalize">
                  {connectSession.channel_type} Connect Session ({connectSession.status.replace("_", " ")})
                </p>
                <p className="text-xs text-[#475569]">
                  Add Sifi as an admin in your target group. Verified admin groups appear below.
                </p>
              </div>
              <div className="flex items-center gap-3">
                {connectSession.connect_url && (
                  <a
                    href={connectSession.connect_url}
                    target="_blank"
                    rel="noreferrer"
                    className="rounded-lg border border-[#cbd5e1] px-3 py-1.5 text-xs font-medium text-[#0f172a]"
                  >
                    Open Telegram Group Picker
                  </a>
                )}
                <button
                  onClick={() => void pollConnectSession(connectSession.id, token!)}
                  className="text-xs text-[#0f172a] underline"
                >
                  Refresh
                </button>
                <button
                  onClick={() => setConnectSession(null)}
                  className="text-xs text-[#475569]"
                >
                  Close
                </button>
              </div>
            </div>
            {(connectSession.discovered_chats || []).length > 0 ? (
              <div className="divide-y divide-[#e2e8f0] rounded-lg border border-[#e2e8f0]">
                {(connectSession.discovered_chats || []).map((chat) => (
                  <div key={chat.chat_id} className="flex items-center justify-between px-3 py-2.5">
                    <div>
                      <p className="font-medium text-[#0f172a]">{chat.title || chat.chat_id}</p>
                      <p className="text-xs text-[#64748b]">
                        {chat.chat_type || "group"} · {chat.verified_admin ? "Admin verified" : "Pending check"}
                      </p>
                    </div>
                    <button
                      disabled={bindingBusy || !chat.verified_admin}
                      onClick={() => void selectDiscoveredChat(connectSession.id, chat.chat_id)}
                      className="rounded-lg bg-[#0f172a] px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
                    >
                      Bind Group
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-[#64748b]">Waiting for admin group discovery webhook...</p>
            )}
          </div>
        )}
        {linkCode && (
          <div className="rounded-lg border border-[#e2e8f0] bg-white px-4 py-2.5 text-xs text-[#475569]">
            <button
              onClick={() => setShowManualFallback((v) => !v)}
              className="font-medium text-[#0f172a] underline"
            >
              {showManualFallback ? "Hide manual /link fallback" : "Show manual /link fallback"}
            </button>
            {showManualFallback && (
              <div className="mt-2 flex items-center justify-between">
                <span>
                  Fallback only: send <strong className="font-mono">/link {linkCode}</strong> in your target bot chat.
                </span>
                <button onClick={() => setLinkCode(null)} className="text-[#475569]">Dismiss</button>
              </div>
            )}
          </div>
        )}

        {tab === "overview" && (
          <section className="grid gap-4 sm:grid-cols-4">
            <div className="rounded-xl border border-[#e2e8f0] bg-white p-5">
              <p className="text-xs uppercase text-[#64748b]">Plan</p>
              <p className="mt-2 text-2xl font-bold">{PLANS[plan].name}</p>
              <p className="mt-1 text-xs text-[#64748b]">{billing?.status || "Status unavailable"}</p>
            </div>
            <div className="rounded-xl border border-[#e2e8f0] bg-white p-5">
              <p className="text-xs uppercase text-[#64748b]">Channels</p>
              <p className="mt-2 text-2xl font-bold">{activeCount} / {maxChannels}</p>
            </div>
            <div className="rounded-xl border border-[#e2e8f0] bg-white p-5">
              <p className="text-xs uppercase text-[#64748b]">Connectors</p>
              <p className="mt-2 text-2xl font-bold">{connector ? connector.scopes.length : "--"}</p>
              <p className="mt-1 text-xs text-[#64748b]">
                {connector ? `${connector.plan_code} plan scopes` : "Readiness unavailable"}
              </p>
            </div>
            <div className="rounded-xl border border-[#e2e8f0] bg-white p-5">
              <p className="text-xs uppercase text-[#64748b]">Identity</p>
              <p className="mt-2 text-lg font-semibold capitalize">{identity?.identity?.provider || authMode}</p>
              <p className="mt-1 text-xs text-[#64748b]">{identity?.identity?.role || "Role unavailable"}</p>
            </div>
          </section>
        )}

        {tab === "channels" && (
          <section className="grid gap-4 md:grid-cols-3">
            {(["telegram", "slack", "discord"] as ChannelKey[]).map((key) => (
              <div key={key} className="rounded-xl border border-[#e2e8f0] bg-white p-5">
                <h2 className="font-semibold capitalize">{key}</h2>
                <p className="mt-1 text-xs text-[#64748b]">
                  {PLANS[CHANNEL_FLOOR[key]].name}+ required · {connector?.commands.length ?? "--"} connector actions
                </p>
                <button
                  onClick={() => void toggleChannel(key)}
                  className="mt-4 w-full rounded-lg bg-[#0f172a] px-4 py-2 text-sm font-medium text-white"
                >
                  {connected[key] ? "Disconnect" : "Connect"}
                </button>
              </div>
            ))}
          </section>
        )}

        {tab === "chat" && (
          <section className="rounded-xl border border-[#e2e8f0] bg-white p-5">
            <h2 className="font-semibold">Web chat</h2>
            <p className="mt-1 text-xs text-[#64748b]">
              Messages are queued to the Sifi agent and stored in tenant-scoped history.
            </p>
            <div className="mt-4 max-h-72 space-y-2 overflow-y-auto rounded-lg border border-[#e2e8f0] bg-[#f8fafc] p-3">
              {chatMessages.length === 0 && (
                <p className="text-xs text-[#64748b]">No messages yet.</p>
              )}
              {chatMessages.map((m, i) => (
                <div key={`${m.created_at || i}-${i}`} className="rounded-lg bg-white px-3 py-2 text-sm">
                  <span className="mr-2 text-xs font-semibold uppercase text-[#64748b]">{m.role}</span>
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
                className="flex-1 rounded-lg border border-[#cbd5e1] px-3 py-2 text-sm"
              />
              <button
                type="submit"
                disabled={chatBusy || !chatText.trim()}
                className="rounded-lg bg-[#0f172a] px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
              >
                {chatBusy ? "Sending..." : "Send"}
              </button>
            </form>
          </section>
        )}

        {tab === "billing" && (
          <section className="space-y-4">
            <div className="rounded-xl border border-[#e2e8f0] bg-white p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <p className="text-xs uppercase text-[#64748b]">Subscription</p>
                  <p className="mt-1 text-lg font-semibold">
                    {PLANS[plan].name} · {billing?.status || "unknown"}
                  </p>
                  <p className="mt-1 text-xs text-[#475569]">
                    {billing?.customer_ready
                      ? "Billing account ready."
                      : "No billing account has been created for this workspace."}
                  </p>
                </div>
                <button
                  onClick={() => void openBillingPortal()}
                  disabled={busy || !billing?.customer_ready}
                  className="rounded-lg border border-[#cbd5e1] px-4 py-2 text-sm font-medium text-[#0f172a] disabled:opacity-50"
                >
                  Manage Billing
                </button>
              </div>
            </div>
            <div className="grid gap-4 md:grid-cols-3">
              {(Object.keys(PLANS) as PlanKey[]).map((k) => (
                <div key={k} className="rounded-xl border border-[#e2e8f0] bg-white p-5">
                  <h2 className="font-semibold">{PLANS[k].name}</h2>
                  <p className="mt-1 text-2xl font-bold">{PLANS[k].price}</p>
                  <p className="mt-1 text-sm text-[#475569]">{PLANS[k].summary}</p>
                  <button
                    onClick={() => void (authMode === "dev" ? selectPlan(k) : startCheckout(k))}
                    disabled={busy || plan === k}
                    className="mt-4 w-full rounded-lg bg-[#0f172a] px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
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
