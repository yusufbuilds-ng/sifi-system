import { useCallback, useEffect, useMemo, useState } from "react";
import { WebChatConsole, type SessionMode } from "./WebChatConsole";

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

function reportClientError(label: string, err: unknown): void {
  const raw = err instanceof Error ? err.message : String(err ?? "");
  const safe = raw
    .replace(/Bearer\s+[A-Za-z0-9._\-]+/gi, "Bearer [REDACTED]")
    .replace(/\bsifi_tok_[A-Za-z0-9_-]+/g, "sifi_tok_[REDACTED]")
    .replace(/\b(?:postgres(?:ql)?|rediss?):\/\/[^\s"'<>]+/gi, "[REDACTED_URL]");
  console.warn(`[web-chat] ${label}: ${safe.slice(0, 300)}`);
}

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
  const [sessionMode, setSessionMode] = useState<SessionMode>("bootstrap");
  const [opaqueToken, setOpaqueToken] = useState("");
  const [toolRuns, setToolRuns] = useState<Array<{ id: string; tool_name: string; status: string; latency_ms?: number; created_at?: string }>>([]);
  const [memories, setMemories] = useState<Array<{ id: string; memory_key?: string; content: string; created_at?: string }>>([]);
  const [telemetryLoading, setTelemetryLoading] = useState(false);
  const [telemetryLoaded, setTelemetryLoaded] = useState(false);
  type EnrollmentToken = {
    id: string;
    name: string | null;
    token_prefix: string | null;
    token_masked: string | null;
    created_by_user_id: string | null;
    created_by_email: string | null;
    created_at: string;
    last_used_at: string | null;
    expires_at: string | null;
    revoked_at: string | null;
    enrollment_count: number;
    status: "active" | "expired" | "revoked";
    legacy: boolean;
  };
  const [enrollmentTokens, setEnrollmentTokens] = useState<EnrollmentToken[]>([]);
  const [enrollmentTokensLoaded, setEnrollmentTokensLoaded] = useState(false);
  const [enrollmentTokensCanManageAll, setEnrollmentTokensCanManageAll] = useState(false);
  const [newTokenName, setNewTokenName] = useState("");
  const [newTokenExpiresDays, setNewTokenExpiresDays] = useState("");
  const [renamingTokenId, setRenamingTokenId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [revealedEnrollmentToken, setRevealedEnrollmentToken] = useState<{ token: string; enroll_command: string } | null>(null);
  const [tokenBusy, setTokenBusy] = useState(false);

  const activeCount = useMemo(() => Object.values(connected).filter(Boolean).length, [connected]);
  const controlUrl = useMemo(() => (typeof window !== "undefined" ? window.location.origin : "<CONTROL_URL>"), []);
  const nodeBffOrigin = useMemo(() => {
    const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
    const configured = (env?.VITE_NODE_BFF_ORIGIN || env?.VITE_API_ORIGIN || "").trim().replace(/\/+$/, "");
    if (configured) return configured;
    if (typeof window !== "undefined" && window.location.port === "5173") return window.location.origin;
    if (typeof window !== "undefined" && window.location.hostname.endsWith(".netlify.app")) return "<NODE_BFF_ORIGIN>";
    return controlUrl;
  }, [controlUrl]);
  const enrollOrigin = nodeBffOrigin || controlUrl;
  const chatToken = sessionMode === "opaque" ? opaqueToken.trim() : token;
  const handleChatInvalidIdentity = useCallback(() => {
    setOpaqueToken("");
    setSessionMode("bootstrap");
    setNotice("Opaque session rejected (401 invalid_identity). Switched back to bootstrap session.");
  }, []);

  function clearAuthState() {
    sessionStorage.removeItem(TOKEN_KEY);
    setToken("");
    setVerified(false);
    setIdentity(null);
    setBilling(null);
    setConnector(null);
    setToolRuns([]);
    setMemories([]);
    setEnrollmentTokens([]);
    setEnrollmentTokensLoaded(false);
    setRevealedEnrollmentToken(null);
    setConnectSession(null);
    setOpaqueToken("");
    setSessionMode("bootstrap");
  }

  async function loadPhase2(authToken: string) {
    const headers = { Authorization: `Bearer ${authToken}` };
    const [meResult, billingResult, connectorResult] = await Promise.allSettled([
      fetch("/api/auth/me", { headers }),
      fetch("/api/billing/status", { headers }),
      fetch("/api/connectors/policy", { headers }),
    ]);
    if (meResult.status === "fulfilled") {
      if (meResult.value.status === 401 || meResult.value.status === 403) {
        throw new Error("session_invalid");
      }
      if (meResult.value.ok) {
        const data = await meResult.value.json().catch(() => null);
        if (data?.ok && data?.tenant_id && data?.identity) setIdentity(data);
      }
    }
    if (billingResult.status === "fulfilled" && billingResult.value.ok) {
      const data = await billingResult.value.json().catch(() => ({}));
      setBilling(data);
      if (data.plan_code in PLANS) setPlan(data.plan_code);
      if (typeof data.max_channels === "number") setMaxChannels(data.max_channels);
    }
    if (connectorResult.status === "fulfilled" && connectorResult.value.ok) {
      const data = await connectorResult.value.json().catch(() => ({}));
      setConnector(data);
    }
  }

  async function loadWorkspace(authToken: string) {
    const res = await fetch("/api/workspace", {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!res.ok) {
      clearAuthState();
      if (res.status !== 401 && res.status !== 403) setNotice("Session could not be verified. Please sign in again.");
      return;
    }
    const data = await res.json().catch(() => ({}));
    if (!data?.ok || typeof data?.tenant_id !== "string") {
      clearAuthState();
      setNotice("Session could not be verified. Please sign in again.");
      return;
    }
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
    try {
      await loadPhase2(authToken);
    } catch {
      clearAuthState();
      setNotice("Session expired. Please sign in again.");
    }
  }

  async function loadEnrollmentTokens(authToken: string) {
    try {
      const res = await fetch("/api/agent/enrollment-tokens", {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (!res.ok) return;
      const data = await res.json().catch(() => null);
      if (!data || data.ok !== true) return;
      setEnrollmentTokens(Array.isArray(data.tokens) ? data.tokens : []);
      setEnrollmentTokensCanManageAll(Boolean(data.can_manage_all));
      setEnrollmentTokensLoaded(true);
    } catch (err) {
      reportClientError("loadEnrollmentTokens", err);
    }
  }

  async function loadTelemetry(authToken: string) {
    setTelemetryLoading((prev) => prev && !telemetryLoaded ? prev : prev);
    if (!telemetryLoaded) setTelemetryLoading(true);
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
    setTelemetryLoaded(true);
    setTelemetryLoading(false);
  }

  useEffect(() => {
    if (!token || !verified) return;
    void loadTelemetry(token).catch((err) => reportClientError("loadTelemetry", err));
    void loadEnrollmentTokens(token);
    const timer = window.setInterval(() => {
      void loadTelemetry(token).catch((err) => reportClientError("loadTelemetry", err));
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
    if (!workEmail.includes("@")) return;
    const res = await fetch("/api/auth/sso/discover", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: workEmail.trim() }),
    });
    if (!res.ok) { setSsoReady(false); return; }
    const data = await res.json().catch(() => ({}));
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
      const tokenValue = typeof data?.token === "string" ? data.token : "";
      const tenantId = typeof data?.tenant_id === "string" ? data.tenant_id : "";
      if (!res.ok || !tokenValue || !tenantId) {
        sessionStorage.removeItem(TOKEN_KEY);
        setToken("");
        setVerified(false);
        setIdentity(null);
        const err = String(data?.error || "");
        const msg = err === "rate_limited" ? "Too many attempts. Try again later."
          : "Sign-in could not be completed.";
        setNotice(msg);
        return;
      }
      sessionStorage.setItem(TOKEN_KEY, tokenValue);
      setToken(tokenValue);
      setVerified(false);
      try {
        await loadWorkspace(tokenValue);
      } catch {
        sessionStorage.removeItem(TOKEN_KEY);
        setToken("");
        setVerified(false);
        setIdentity(null);
        setNotice("Sign-in could not be verified. Please try again.");
      }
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
      let res: Response;
      try {
        res = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      } catch (err) {
        sessionStorage.removeItem(TOKEN_KEY);
        setToken("");
        setVerified(false);
        setIdentity(null);
        const msg = err instanceof Error ? err.message : "network_error";
        setNotice(`Could not reach the API (${endpoint}). ${msg}. Check that node-bff is running on 127.0.0.1:4000 and the Vite proxy is active.`);
        return;
      }
      const data = await res.json().catch(() => ({}));
      const tokenValue = typeof data?.token === "string" ? data.token : "";
      const tenantId = typeof data?.tenant_id === "string" ? data.tenant_id : "";
      const user = data?.user && typeof data.user === "object" ? (data.user as Record<string, unknown>) : null;
      const registrationComplete = view !== "register" || (tenantId.length > 0 && !!user && typeof user.email === "string");
      if (!res.ok || !tokenValue || !tenantId || !registrationComplete) {
        sessionStorage.removeItem(TOKEN_KEY);
        setToken("");
        setVerified(false);
        setIdentity(null);
        const err = String(data?.error || "");
        const serverMsg = typeof data?.message === "string" && data.message ? data.message : "";
        const msg = serverMsg
          ? serverMsg
          : err === "invalid_credentials" ? "Invalid email or password."
          : err === "registration_unavailable" ? "Account could not be created. Use a different email or sign in."
          : err === "registration_conflict" ? "Account creation conflicted with existing data. Please try again."
          : err === "registration_schema_error" ? "Registration failed because the server database schema is incomplete/mismatched."
          : err === "registration_permission_error" ? "Registration failed due to a server database permission/RLS error."
          : err === "registration_db_auth_error" ? "Registration failed due to server database configuration/authentication."
          : err === "registration_db_unavailable" ? "Registration failed because the database is unreachable."
          : err === "registration_failed" ? "Account could not be created due to a server error."
          : err === "invalid_request" ? "Check your email and password (minimum 10 characters)."
          : err === "sso_required" ? "Single sign-on is required for this account."
          : err === "rate_limited" ? "Too many attempts. Try again later."
          : (view === "register"
              ? `Account could not be created (${res.status}${err ? `: ${err}` : ""}).`
              : `Sign-in could not be completed (${res.status}${err ? `: ${err}` : ""}).`);
        setNotice(msg);
        return;
      }
      sessionStorage.setItem(TOKEN_KEY, tokenValue);
      setToken(tokenValue);
      setVerified(false);
      setPassword("");
      try {
        await loadWorkspace(tokenValue);
      } catch {
        sessionStorage.removeItem(TOKEN_KEY);
        setToken("");
        setVerified(false);
        setIdentity(null);
        setNotice("Account was created, but session verification failed. Please sign in again.");
      }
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

  async function createEnrollmentToken() {
    if (!token) return;
    setTokenBusy(true);
    setNotice(null);
    try {
      const body: Record<string, unknown> = { name: newTokenName.trim() || "Enrollment token" };
      if (newTokenExpiresDays) body.expires_in_days = Number(newTokenExpiresDays);
      const res = await fetch("/api/agent/enrollment-tokens", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.ok || typeof data?.token !== "string") {
        setNotice(data?.error === "invalid_expires_in_days" ? "Expiration must be between 1 and 3650 days." : "Could not create enrollment token.");
        return;
      }
      setRevealedEnrollmentToken({
        token: data.token,
        enroll_command: `sudo sifi-agent enroll --server ${enrollOrigin} --token ${data.token}`,
      });
      setNewTokenName("");
      setNewTokenExpiresDays("");
      await loadEnrollmentTokens(token);
      setNotice("Enrollment token created. Copy it now; it is shown only once.");
    } finally {
      setTokenBusy(false);
    }
  }

  async function renameEnrollmentToken(id: string, name: string) {
    if (!token || !name.trim()) return;
    setTokenBusy(true);
    setNotice(null);
    try {
      const res = await fetch(`/api/agent/enrollment-tokens/${encodeURIComponent(id)}`, {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ name: name.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.ok) {
        setNotice(data?.error === "forbidden" ? "You can only rename tokens you created." : "Could not rename enrollment token.");
        return;
      }
      setRenamingTokenId(null);
      await loadEnrollmentTokens(token);
    } finally {
      setTokenBusy(false);
    }
  }

  async function revokeEnrollmentToken(id: string) {
    if (!token) return;
    setTokenBusy(true);
    setNotice(null);
    try {
      const res = await fetch(`/api/agent/enrollment-tokens/${encodeURIComponent(id)}/revoke`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.ok) {
        setNotice(data?.error === "forbidden" ? "You can only revoke tokens you created." : "Could not revoke enrollment token.");
        return;
      }
      await loadEnrollmentTokens(token);
      setNotice("Enrollment token revoked. Already-enrolled servers remain connected.");
    } finally {
      setTokenBusy(false);
    }
  }

  async function copyText(value: string, label: string) {
    try {
      if (!navigator.clipboard?.writeText) throw new Error("clipboard_unavailable");
      await navigator.clipboard.writeText(value);
      setNotice(`${label} copied.`);
    } catch {
      setNotice(`Could not copy ${label.toLowerCase()}.`);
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
  const displayEmail = identity?.identity?.email || workEmail || "Authenticated user";
  const displayRole = identity?.identity?.role || "Unavailable";
  const tenantLabel = identity?.tenant_id ? `${identity.tenant_id.slice(0, 8)}…${identity.tenant_id.slice(-4)}` : "Tenant scope";
  const nav = [
    { key: "overview" as const, label: "Overview", icon: (<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>) },
    { key: "channels" as const, label: "Channels", icon: (<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M4 6h16M4 12h16M4 18h10"/></svg>) },
    { key: "chat" as const, label: "Chat", icon: (<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>) },
    { key: "billing" as const, label: "Billing", icon: (<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20"/></svg>) },
  ];
  async function signOut() {
    setBusy(true);
    setNotice(null);
    const authToken = token;
    try {
      if (authToken) {
        const res = await fetch("/api/auth/logout", {
          method: "POST",
          headers: { Authorization: `Bearer ${authToken}` },
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          const err = typeof data?.error === "string" ? data.error : "logout_failed";
          setNotice(`Sign out failed (${err}). Please try again.`);
          return;
        }
      }
      sessionStorage.removeItem(TOKEN_KEY);
      setToken("");
      setVerified(false);
      setIdentity(null);
      setBilling(null);
      setConnector(null);
      setToolRuns([]);
      setMemories([]);
      setEnrollmentTokens([]);
      setEnrollmentTokensLoaded(false);
      setRevealedEnrollmentToken(null);
      setConnectSession(null);
      setOpaqueToken("");
      setSessionMode("bootstrap");
      setTab("overview");
      setView("signin");
    } catch {
      setNotice("Sign out failed due to a network error. Please try again.");
    } finally {
      setBusy(false);
    }
  }
  const healthOk = verified;
  const viewTitle = tab.charAt(0).toUpperCase() + tab.slice(1);

  return (
    <div className="min-h-screen bg-[#f8fafc] font-['Inter',sans-serif] text-slate-900">
      <div className="flex min-h-screen">
        <aside className="fixed inset-y-0 left-0 z-20 flex w-[240px] flex-col border-r border-[#e2e8f0] bg-white">
          <div className="px-5 py-5">
            <p className="font-display text-[20px] font-semibold tracking-tight text-slate-900">Sifi</p>
            <p className="mt-1 text-[11px] tracking-wide text-slate-500">Intelligence workspace</p>
            <p className="mt-2 font-mono-ui text-[10px] text-slate-400 truncate" title={identity?.tenant_id || ""}>{tenantLabel}</p>
          </div>
          <nav className="flex-1 space-y-1 px-3 py-2">
            {nav.map((item) => {
              const active = tab === item.key;
              return (
                <button key={item.key} onClick={() => setTab(item.key)} className={`group relative flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm ${active ? "bg-slate-100 font-medium text-slate-900" : "text-slate-600 hover:bg-slate-50 hover:text-slate-900"}`}>
                  {active && <span className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-full bg-slate-900" />}
                  <span className={active ? "text-slate-900" : "text-slate-500 group-hover:text-slate-700"}>{item.icon}</span>
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
          <div className="border-t border-[#e2e8f0] p-4">
            <div className="flex items-center gap-3">
              <div className="flex h-8 w-8 items-center justify-center rounded-full border border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-700">
                {(displayEmail[0] || "U").toUpperCase()}
              </div>
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-medium text-slate-900">{displayEmail}</p>
                <p className="truncate text-[11px] text-slate-500 capitalize">{displayRole}</p>
              </div>
            </div>
            <button onClick={() => void signOut()} disabled={busy} className="mt-3 flex w-full items-center justify-center rounded-sm border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60">
              {busy ? "Signing out..." : "Sign out"}
            </button>
          </div>
        </aside>

        <div className="ml-[240px] flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-10 flex h-14 items-center justify-between border-b border-[#e2e8f0] bg-white px-6">
            <div className="flex items-center gap-2 text-sm">
              <span className="text-slate-500">Workspace</span>
              <span className="text-slate-300">/</span>
              <span className="font-medium text-slate-900">{viewTitle}</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="inline-flex items-center rounded-sm border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-700">
                <span className="font-mono-ui tabular-nums">{PLANS[plan].name}</span>
                <span className="mx-1.5 text-slate-300">•</span>
                <span className="capitalize">{billing?.status || "unknown"}</span>
              </span>
              <span className="inline-flex items-center rounded-sm border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-700">
                <span className="font-mono-ui tabular-nums">{activeCount} / {maxChannels}</span>
                <span className="ml-1.5 text-slate-500">active</span>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-sm border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700">
                <span className={`h-1.5 w-1.5 rounded-full ${healthOk ? "bg-emerald-500" : "bg-slate-300"}`} />
                {healthOk ? "Session active" : "Session check"}
              </span>
            </div>
          </header>

          <main className="flex-1 px-6 py-6">
            <div className="mx-auto max-w-[1400px] space-y-6">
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
            <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              {[
                { label: "Plan", value: PLANS[plan].name, sub: (billing?.status || "Status unavailable"), icon: "plan" },
                { label: "Active channels", value: `${activeCount} / ${maxChannels}`, sub: "Tenant channel quota", icon: "channels" },
                { label: "Connected scopes", value: connector ? String(connector.scopes.length) : "--", sub: connector ? `${connector.plan_code} plan policy` : "Policy unavailable", icon: "scopes" },
                { label: "Session role", value: (identity?.identity?.role || "Unavailable"), sub: identity?.identity?.provider || (authMode === "password" ? "password" : "session"), icon: "role" },
              ].map((k) => (
                <div key={k.label} className="rounded-sm border border-[#e2e8f0] bg-white p-4 shadow-xs">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-slate-500">{k.label}</p>
                      <p className="mt-2 font-display text-2xl font-semibold tabular-nums text-slate-900">{k.value}</p>
                      <p className="mt-1 text-xs text-slate-500 capitalize">{k.sub}</p>
                    </div>
                    <div className="flex h-8 w-8 items-center justify-center rounded-sm border border-slate-200 bg-slate-50 text-slate-600">
                      {k.icon === "plan" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M12 2 2 7l10 5 10-5-10-5Z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/></svg>}
                      {k.icon === "channels" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M4 6h16M4 12h16M4 18h10"/></svg>}
                      {k.icon === "scopes" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><circle cx="12" cy="12" r="3"/><path d="M3 12h3m12 0h3M12 3v3m0 12v3"/></svg>}
                      {k.icon === "role" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M20 21a8 8 0 0 0-16 0"/><circle cx="12" cy="7" r="4"/></svg>}
                    </div>
                  </div>
                </div>
              ))}
            </section>

            <section className="rounded-sm border border-[#e2e8f0] bg-white shadow-xs">
              <div className="flex items-center justify-between border-b border-[#e2e8f0] px-5 py-4">
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">Channel matrix</h3>
                  <p className="mt-1 text-xs text-slate-500">Tenant-scoped channel posture and transport state.</p>
                </div>
                <button onClick={() => setTab("channels")} className="rounded-sm border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50">Manage channels</button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[720px] text-left text-sm">
                  <thead className="bg-slate-50 text-[11px] uppercase tracking-[0.06em] text-slate-500">
                    <tr>
                      <th className="px-5 py-3 font-medium">Channel</th>
                      <th className="px-5 py-3 font-medium">Transport / Auth</th>
                      <th className="px-5 py-3 font-medium">Status</th>
                      <th className="px-5 py-3 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {[
                      { name: "Web", mode: "Session token (BFF verified)", status: "active" as const },
                      { name: "Telegram", mode: "Webhook secret + tenant binding", status: connected.telegram ? "active" as const : "disconnected" as const },
                      { name: "Slack", mode: "Signed request + tenant binding", status: connected.slack ? "active" as const : "disconnected" as const },
                      { name: "Discord", mode: "Signature verify + tenant binding", status: connected.discord ? "active" as const : "disconnected" as const },
                    ].map((row) => (
                      <tr key={row.name} className="text-slate-700">
                        <td className="px-5 py-3">
                          <div className="flex items-center gap-3">
                            <span className="flex h-8 w-8 items-center justify-center rounded-sm border border-slate-200 bg-slate-50 text-slate-600">
                              {row.name === "Web" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg>}
                              {row.name === "Telegram" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/></svg>}
                              {row.name === "Slack" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M14 6a2 2 0 1 1 4 0v6a2 2 0 1 1-4 0zM4 14a2 2 0 1 1 0-4h6a2 2 0 1 1 0 4z"/><path d="M10 18a2 2 0 1 1-4 0v-6a2 2 0 1 1 4 0zM20 10a2 2 0 1 1 0 4h-6a2 2 0 1 1 0-4z"/></svg>}
                              {row.name === "Discord" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M8 9h.01M16 9h.01"/><path d="M7 16s1.5 2 5 2 5-2 5-2"/><path d="M15 5 17 7l3-1 1 10-4 3-2-2H9l-2 2-4-3L4 6l3 1 2-2z"/></svg>}
                            </span>
                            <span className="font-medium text-slate-900">{row.name}</span>
                          </div>
                        </td>
                        <td className="px-5 py-3 text-slate-600">{row.mode}</td>
                        <td className="px-5 py-3">
                          <span className={`inline-flex items-center gap-1.5 rounded-sm px-2 py-1 text-[11px] font-medium ${row.status === "active" ? "bg-emerald-50 text-emerald-700" : "bg-slate-100 text-slate-600"}`}>
                            <span className={`h-1.5 w-1.5 rounded-full ${row.status === "active" ? "bg-emerald-500" : "bg-slate-400"}`} />
                            {row.status === "active" ? "Active" : "Disconnected"}
                          </span>
                        </td>
                        <td className="px-5 py-3 text-right">
                          <button onClick={() => setTab("channels")} className="rounded-sm border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50">Manage</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="grid gap-6 xl:grid-cols-2">
              <div className="rounded-sm border border-[#e2e8f0] bg-white shadow-xs">
                <div className="border-b border-[#e2e8f0] px-5 py-4">
                  <h3 className="font-display text-sm font-semibold text-slate-900">Tool runs</h3>
                  <p className="mt-1 text-xs text-slate-500">Recent tenant-scoped tool executions.</p>
                </div>
                <div className="max-h-[340px] overflow-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="sticky top-0 bg-slate-50 text-[11px] uppercase tracking-[0.06em] text-slate-500">
                      <tr><th className="px-5 py-3 font-medium">Tool</th><th className="px-5 py-3 font-medium">Status</th><th className="px-5 py-3 font-medium">Timestamp</th></tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {telemetryLoading && !telemetryLoaded ? (
                        <tr><td colSpan={3} className="px-5 py-10 text-center text-sm text-slate-500">Loading telemetry...</td></tr>
                      ) : toolRuns.length === 0 ? (
                        <tr><td colSpan={3} className="px-5 py-10">
                          <div className="flex flex-col items-center text-center">
                            <div className="flex h-9 w-9 items-center justify-center rounded-sm border border-slate-200 bg-slate-50 text-slate-500"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg></div>
                            <p className="mt-3 text-sm font-medium text-slate-700">No executions in current tenant scope</p>
                            <p className="mt-1 text-xs text-slate-500">Tool activity will appear here when runs are recorded.</p>
                          </div>
                        </td></tr>
                      ) : toolRuns.map((r) => (
                        <tr key={r.id} className="text-slate-700">
                          <td className="px-5 py-3 font-mono-ui text-[11px] text-slate-800">{r.tool_name}</td>
                          <td className="px-5 py-3"><span className={`inline-flex rounded-sm px-2 py-0.5 text-[11px] font-medium ${r.status === "success" ? "bg-emerald-50 text-emerald-700" : r.status === "failed" ? "bg-rose-50 text-rose-700" : "bg-slate-100 text-slate-600"}`}>{r.status}</span></td>
                          <td className="px-5 py-3 font-mono-ui text-[11px] tabular-nums text-slate-500">{r.created_at ? new Date(r.created_at).toLocaleString() : "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="rounded-sm border border-[#e2e8f0] bg-white shadow-xs">
                <div className="border-b border-[#e2e8f0] px-5 py-4">
                  <h3 className="font-display text-sm font-semibold text-slate-900">Memory records</h3>
                  <p className="mt-1 text-xs text-slate-500">Recent tenant-scoped memory entries.</p>
                </div>
                <div className="max-h-[340px] overflow-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="sticky top-0 bg-slate-50 text-[11px] uppercase tracking-[0.06em] text-slate-500">
                      <tr><th className="px-5 py-3 font-medium">Key / Scope</th><th className="px-5 py-3 font-medium">Updated</th></tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {telemetryLoading && !telemetryLoaded ? (
                        <tr><td colSpan={2} className="px-5 py-10 text-center text-sm text-slate-500">Loading telemetry...</td></tr>
                      ) : memories.length === 0 ? (
                        <tr><td colSpan={2} className="px-5 py-10">
                          <div className="flex flex-col items-center text-center">
                            <div className="flex h-9 w-9 items-center justify-center rounded-sm border border-slate-200 bg-slate-50 text-slate-500"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><ellipse cx="12" cy="5" rx="8" ry="2"/><path d="M4 5v7c0 1.1 3.6 2 8 2s8-.9 8-2V5"/><path d="M4 12v7c0 1.1 3.6 2 8 2s8-.9 8-2v-7"/></svg></div>
                            <p className="mt-3 text-sm font-medium text-slate-700">No memory records in current tenant scope</p>
                            <p className="mt-1 text-xs text-slate-500">Persisted context will appear here when available.</p>
                          </div>
                        </td></tr>
                      ) : memories.map((m) => (
                        <tr key={m.id} className="text-slate-700 align-top">
                          <td className="px-5 py-3">
                            <p className="font-mono-ui text-[11px] text-slate-800">{m.memory_key || "memory"}</p>
                            <p className="mt-1 line-clamp-2 text-xs text-slate-500">{m.content}</p>
                          </td>
                          <td className="px-5 py-3 whitespace-nowrap font-mono-ui text-[11px] tabular-nums text-slate-500">{m.created_at ? new Date(m.created_at).toLocaleString() : "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          </div>
        )}

        {tab === "channels" && (
          <div className="space-y-6">
            <section className="rounded-sm border border-[#e2e8f0] bg-white shadow-xs">
              <div className="border-b border-[#e2e8f0] px-5 py-4">
                <h3 className="font-display text-sm font-semibold text-slate-900">Tenant Enrollment Tokens</h3>
                <p className="mt-1 text-xs text-slate-500">Create named keys to enroll servers with <code className="font-mono-ui">sifi-agent</code>. Only the hash and prefix are stored; plaintext is shown once. Revoking or expiring a key immediately invalidates it and disconnects all hosts enrolled under it.</p>
                <p className="mt-1 text-xs text-slate-500">API origin for enroll commands: <code className="font-mono-ui">{enrollOrigin}</code>{enrollOrigin === "<NODE_BFF_ORIGIN>" ? " (set VITE_NODE_BFF_ORIGIN to your node-bff ingress origin)" : ""}</p>
              </div>
              <div className="space-y-4 px-5 py-4">
                <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
                  <div className="flex-1">
                    <label className="text-[11px] font-medium uppercase tracking-[0.06em] text-slate-500" htmlFor="enroll-token-name">Token name</label>
                    <input id="enroll-token-name" value={newTokenName} onChange={(e) => setNewTokenName(e.target.value)} placeholder="e.g. Production web-01" maxLength={120} className="mt-1 w-full rounded-sm border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900" />
                  </div>
                  <div>
                    <label className="text-[11px] font-medium uppercase tracking-[0.06em] text-slate-500" htmlFor="enroll-token-expires">Expires</label>
                    <select id="enroll-token-expires" value={newTokenExpiresDays} onChange={(e) => setNewTokenExpiresDays(e.target.value)} className="mt-1 rounded-sm border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900">
                      <option value="">Never</option>
                      <option value="30">30 days</option>
                      <option value="90">90 days</option>
                      <option value="365">365 days</option>
                    </select>
                  </div>
                  <button onClick={() => void createEnrollmentToken()} disabled={tokenBusy} className="rounded-sm border border-slate-900 bg-slate-900 px-3 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50">
                    {tokenBusy ? "Working..." : "Create token"}
                  </button>
                </div>

                {revealedEnrollmentToken && (
                  <div className="rounded-sm border border-amber-200 bg-amber-50 p-3">
                    <p className="text-xs font-medium text-amber-900">New token (shown once — copy now)</p>
                    <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
                      <code className="block flex-1 overflow-x-auto rounded-sm border border-amber-200 bg-white px-3 py-2 font-mono-ui text-xs text-slate-900">{revealedEnrollmentToken.token}</code>
                      <button onClick={() => void copyText(revealedEnrollmentToken.token, "Token")} className="rounded-sm border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50">Copy token</button>
                    </div>
                    <p className="mt-3 text-[11px] font-medium uppercase tracking-[0.06em] text-amber-900">Enroll command</p>
                    <div className="mt-1 flex flex-col gap-2 sm:flex-row sm:items-center">
                      <code className="block flex-1 overflow-x-auto rounded-sm border border-amber-200 bg-white px-3 py-2 font-mono-ui text-xs text-slate-900">{revealedEnrollmentToken.enroll_command}</code>
                      <button onClick={() => void copyText(revealedEnrollmentToken.enroll_command, "Enroll command")} className="rounded-sm border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50">Copy</button>
                    </div>
                    <p className="mt-2 text-xs text-amber-800">Shown once. Already-enrolled servers keep their own per-host lease.</p>
                  </div>
                )}

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 text-[11px] uppercase tracking-[0.06em] text-slate-500">
                        <th className="px-3 py-2">Name</th>
                        <th className="px-3 py-2">Prefix</th>
                        <th className="px-3 py-2">Status</th>
                        <th className="px-3 py-2">Created by</th>
                        <th className="px-3 py-2">Created</th>
                        <th className="px-3 py-2">Last used</th>
                        <th className="px-3 py-2">Expires</th>
                        <th className="px-3 py-2">Enrollments</th>
                        <th className="px-3 py-2">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {!enrollmentTokensLoaded && (
                        <tr><td colSpan={9} className="px-3 py-3 text-slate-500">Loading...</td></tr>
                      )}
                      {enrollmentTokensLoaded && enrollmentTokens.length === 0 && (
                        <tr><td colSpan={9} className="px-3 py-3 text-slate-500">No enrollment tokens yet.</td></tr>
                      )}
                      {enrollmentTokens.map((item) => (
                        <tr key={item.id}>
                          <td className="px-3 py-2">
                            {renamingTokenId === item.id ? (
                              <div className="flex gap-1">
                                <input value={renameValue} onChange={(e) => setRenameValue(e.target.value)} maxLength={120} className="w-36 rounded-sm border border-slate-300 px-2 py-1 text-xs" />
                                <button onClick={() => void renameEnrollmentToken(item.id, renameValue)} disabled={tokenBusy} className="rounded-sm border border-slate-300 px-2 py-1 text-xs">Save</button>
                                <button onClick={() => setRenamingTokenId(null)} className="rounded-sm border border-slate-300 px-2 py-1 text-xs">Cancel</button>
                              </div>
                            ) : (
                              <span className="font-medium text-slate-900">{item.name || "Enrollment token"}</span>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono-ui text-slate-700">{item.token_masked || item.token_prefix || "—"}</td>
                          <td className="px-3 py-2">
                            <span className={item.status === "active" ? "text-emerald-700" : "text-slate-500"}>{item.status}</span>
                          </td>
                          <td className="px-3 py-2 text-slate-600">{item.created_by_email || "—"}</td>
                          <td className="px-3 py-2 text-slate-500">{item.created_at ? new Date(item.created_at).toLocaleString() : "—"}</td>
                          <td className="px-3 py-2 text-slate-500">{item.last_used_at ? new Date(item.last_used_at).toLocaleString() : "Never"}</td>
                          <td className="px-3 py-2 text-slate-500">{item.expires_at ? new Date(item.expires_at).toLocaleString() : "Never"}</td>
                          <td className="px-3 py-2 tabular-nums text-slate-600">{item.enrollment_count}</td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            <button onClick={() => { setRenamingTokenId(item.id); setRenameValue(item.name || ""); }} disabled={tokenBusy || item.status === "revoked"} className="mr-2 rounded-sm border border-slate-300 px-2 py-1 text-xs text-slate-700 hover:bg-slate-50 disabled:opacity-40">Rename</button>
                            <button onClick={() => void revokeEnrollmentToken(item.id)} disabled={tokenBusy || item.status === "revoked"} className="rounded-sm border border-rose-300 px-2 py-1 text-xs text-rose-700 hover:bg-rose-50 disabled:opacity-40">Revoke</button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>

            <section className="rounded-sm border border-[#e2e8f0] bg-white shadow-xs">
              <div className="border-b border-[#e2e8f0] px-5 py-4">
                <h3 className="font-display text-sm font-semibold text-slate-900">Channel management</h3>
                <p className="mt-1 text-xs text-slate-500">Connect or revoke tenant-scoped channel bindings. Limits are enforced server-side.</p>
              </div>
              <div className="divide-y divide-slate-100">
                {(["telegram", "slack", "discord"] as ChannelKey[]).map((key) => {
                  const isConnected = connected[key];
                  const floor = PLANS[CHANNEL_FLOOR[key]].name;
                  return (
                    <div key={key} className="flex flex-col gap-4 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
                      <div className="flex items-start gap-3">
                        <span className="mt-0.5 flex h-9 w-9 items-center justify-center rounded-sm border border-slate-200 bg-slate-50 text-slate-600">
                          {key === "telegram" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/></svg>}
                          {key === "slack" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M14 6a2 2 0 1 1 4 0v6a2 2 0 1 1-4 0zM4 14a2 2 0 1 1 0-4h6a2 2 0 1 1 0 4z"/><path d="M10 18a2 2 0 1 1-4 0v-6a2 2 0 1 1 4 0zM20 10a2 2 0 1 1 0 4h-6a2 2 0 1 1 0-4z"/></svg>}
                          {key === "discord" && <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M8 9h.01M16 9h.01"/><path d="M7 16s1.5 2 5 2 5-2 5-2"/><path d="M15 5 17 7l3-1 1 10-4 3-2-2H9l-2 2-4-3L4 6l3 1 2-2z"/></svg>}
                        </span>
                        <div>
                          <div className="flex items-center gap-2">
                            <p className="text-sm font-medium capitalize text-slate-900">{key}</p>
                            <span className={`inline-flex items-center gap-1.5 rounded-sm px-2 py-0.5 text-[11px] font-medium ${isConnected ? "bg-emerald-50 text-emerald-700" : "bg-slate-100 text-slate-600"}`}>
                              <span className={`h-1.5 w-1.5 rounded-full ${isConnected ? "bg-emerald-500" : "bg-slate-400"}`} />
                              {isConnected ? "Active" : "Disconnected"}
                            </span>
                          </div>
                          <p className="mt-1 text-xs text-slate-500">{floor}+ plan required · server-verified binding flow</p>
                        </div>
                      </div>
                      <button onClick={() => void toggleChannel(key)} className={`rounded-sm px-4 py-2 text-xs font-medium ${isConnected ? "border border-slate-300 bg-white text-slate-700 hover:bg-slate-50" : "bg-slate-900 text-white hover:bg-slate-800"}`}>
                        {isConnected ? "Disconnect" : "Connect"}
                      </button>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>
        )}

        {tab === "chat" && (
          <WebChatConsole
            token={chatToken}
            sessionMode={sessionMode}
            onSessionModeChange={setSessionMode}
            opaqueToken={opaqueToken}
            onOpaqueTokenChange={setOpaqueToken}
            onInvalidIdentity={handleChatInvalidIdentity}
            reportClientError={reportClientError}
          />
        )}

        {tab === "billing" && (
          <section className="space-y-4">
            <div className="rounded-sm border border-[#e2e8f0] bg-white p-5 shadow-xs">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-slate-500">Subscription</p>
                  <p className="mt-2 font-display text-xl font-semibold text-slate-900">{PLANS[plan].name} <span className="text-slate-300">·</span> <span className="capitalize text-slate-700">{billing?.status || "unknown"}</span></p>
                  <p className="mt-1 text-xs text-slate-500">{billing?.customer_ready ? "Billing account is provisioned for this tenant." : "No billing account has been created for this workspace."}</p>
                </div>
                <button onClick={() => void openBillingPortal()} disabled={busy || !billing?.customer_ready} className="rounded-sm border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50">Manage billing</button>
              </div>
            </div>
            <div className="grid gap-4 md:grid-cols-3">
              {(Object.keys(PLANS) as PlanKey[]).map((k) => {
                const current = plan === k;
                return (
                  <div key={k} className={`rounded-sm border bg-white p-5 shadow-xs ${current ? "border-slate-400" : "border-[#e2e8f0]"}`}>
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="font-display text-sm font-semibold text-slate-900">{PLANS[k].name}</p>
                        <p className="mt-1 text-xs text-slate-500">{PLANS[k].summary}</p>
                      </div>
                      {current && <span className="rounded-sm bg-slate-100 px-2 py-0.5 text-[10px] font-medium uppercase tracking-[0.06em] text-slate-700">Current</span>}
                    </div>
                    <p className="mt-4 font-display text-2xl font-semibold tabular-nums text-slate-900">{PLANS[k].price}</p>
                    <button onClick={() => void (authMode === "dev" ? selectPlan(k) : startCheckout(k))} disabled={busy || current} className="mt-4 w-full rounded-sm bg-slate-900 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">{current ? "Current plan" : authMode === "dev" ? "Apply plan" : "Checkout"}</button>
                  </div>
                );
              })}
            </div>
          </section>
        )}
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}
