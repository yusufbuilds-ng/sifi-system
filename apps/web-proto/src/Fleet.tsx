import { useEffect, useState } from "react";
import { hostArchiveKey, hostCheckFallback, hostLifecycle, isActiveOutage, isStaleHost, visibleFleetHosts } from "./fleetLogic";

type Host = {
  hostname:string; os:string; status:string; checked:string|null; last:string|null;
  codes:string[]; uptime:string|null; memory:number|null; disk:number|null;
  load:number|null; failures:number|null; high:number; sampled:string|null;
  services:{unit:string;state:string}[]; failedUnits:string[]; runningUnits:string[]; heartbeatAge:string; changed:string|null;
};
type Run = {tool_name:string; status:string; created_at:string; latency_ms?:number|null; detail?:string};
const labels:Record<string,string> = {
  listener_missing:"Required listener down", listener_unknown:"Listener check unavailable",
  memory:"High memory", disk:"Root disk nearly full", load:"High CPU load",
  late:"Heartbeat late", unreachable:"Heartbeat lost", services_unknown:"Service checks unavailable", service_failed:"Failed service",
  probe_stale:"Probe stale", posture:"High-risk finding", firewall:"Firewall inactive",
  unknown:"Awaiting heartbeat", delayed:"Monitor delayed", starting:"Awaiting evaluation",
  stale:"Stale / decommissioned", outage:"Active outage"
};

function ago(value:string|null) {
  if (!value) return "No sample";
  const seconds = Math.max(0,Math.round((Date.now()-Date.parse(value))/1000));
  if (seconds<60) return seconds+"s ago";
  if (seconds<3600) return Math.floor(seconds/60)+"m ago";
  if (seconds<86400) return Math.floor(seconds/3600)+"h ago";
  const days = Math.floor(seconds/86400);
  const hours = Math.floor((seconds%86400)/3600);
  return hours ? `${days}d ${hours}h ago` : `${days}d ago`;
}

function issues(host:Host) {
  const codes = new Set(host.codes);
  if (!host.checked) codes.add("starting");
  else if (Date.now()-Date.parse(host.checked)>120000) codes.add("delayed");
  const lifecycle = hostLifecycle(host);
  if (lifecycle.key !== "online") codes.add(lifecycle.key);
  return [...codes];
}

function Meter({value}:{value:number|null}) {
  if (typeof value !== "number" || !Number.isFinite(value)) return <span className="muted">—</span>;
  return <div className="meter"><div><i style={{width:value+"%",background:value>=90?"#cc503e":undefined}} /></div>{value}%</div>;
}

export function Fleet({token,openChat,enroll,role,tenantId}:{token:string;openChat:()=>void; enroll:()=>void; role:string; tenantId:string}) {
  const [hosts,setHosts]=useState<Host[]|null>(null);
  const [runs,setRuns]=useState<Run[]|null>(null);
  const [failed,setFailed]=useState(false);
  const [onlyAlerts,filter]=useState(false);
  const [showArchived,setShowArchived]=useState(false);
  const archiveStorageKey = `sifi:archived-fleet-hosts:${tenantId}`;
  const [archivedHosts,setArchivedHosts]=useState<Set<string>>(()=>{
    if (typeof window === "undefined") return new Set();
    try {
      const saved = JSON.parse(window.localStorage.getItem(archiveStorageKey) || "[]");
      return new Set(Array.isArray(saved) ? saved.filter((value): value is string => typeof value === "string") : []);
    } catch { return new Set(); }
  });
  const [refresh,update]=useState(0);
  const canArchive = role === "owner";
  useEffect(()=>{
    try {
      const saved = JSON.parse(window.localStorage.getItem(archiveStorageKey) || "[]");
      setArchivedHosts(new Set(Array.isArray(saved) ? saved.filter((value): value is string => typeof value === "string") : []));
    } catch { setArchivedHosts(new Set()); }
  },[archiveStorageKey]);
  function archiveHost(host:Host) {
    if (!canArchive || !isStaleHost(host) || !window.confirm(`Hide ${host.hostname} from the default Fleet view? It will remain under Archived / Stale.`)) return;
    const key = hostArchiveKey(host);
    setArchivedHosts((current)=>{
      const next = new Set(current); next.add(key);
      try { window.localStorage.setItem(archiveStorageKey, JSON.stringify([...next])); } catch { /* local preference only */ }
      return next;
    });
    setShowArchived(false);
  }
  function restoreHost(host:Host) {
    if (!canArchive) return;
    const key = hostArchiveKey(host);
    if (archivedHosts.size <= 1) setShowArchived(false);
    setArchivedHosts((current)=>{
      const next = new Set(current); next.delete(key);
      try { window.localStorage.setItem(archiveStorageKey, JSON.stringify([...next])); } catch { /* local preference only */ }
      return next;
    });
  }
  useEffect(()=>{
    const controller = new AbortController();
    let timer:number;
    async function read(path:string){
      const response=await fetch("/api/"+path,{headers:{Authorization:"Bearer "+token},signal:controller.signal,cache:"no-store"});
      if (!response.ok) throw Error();
      return response.json();
    }
    async function load(){
      if (document.hidden) return;
      try {
        const [fleet,tools]=await Promise.all([read("agent/hosts?limit=200"),read("telemetry/tool-runs?limit=6").catch(()=>null)]);
        if (controller.signal.aborted) return;
        if (!Array.isArray(fleet.hosts)) throw Error();
        setHosts(fleet.hosts);
        setRuns(tools?.tool_runs ?? null);
        setFailed(false);
      } catch {
        if (!controller.signal.aborted) {setFailed(true);setHosts(null);setRuns(null);}
      } finally {
        if (!controller.signal.aborted) timer=window.setTimeout(load,30000);
      }
    }
    function visible(){clearTimeout(timer);if (!document.hidden) update(n=>n+1);}
    document.addEventListener("visibilitychange",visible);
    void load();
    return ()=>{controller.abort();clearTimeout(timer);document.removeEventListener("visibilitychange",visible);};
  },[token,refresh]);
  if (!hosts) return <section className="fleet blank" role="status">{failed?"Host readings unavailable.":"Loading host readings…"} {failed&&<button onClick={()=>update(v=>v+1)}>Retry</button>}</section>;
  const archivedCount = hosts.filter(h=>archivedHosts.has(hostArchiveKey(h))).length;
  const visibleHosts = visibleFleetHosts(hosts, archivedHosts, showArchived);
  const alerts = visibleHosts.filter(h=>issues(h).length);
  const stale = visibleHosts.filter(h=>isStaleHost(h)).length;
  const outages = visibleHosts.filter(h=>isActiveOutage(h)).length;
  const online = visibleHosts.filter(h=>h.status==="online").length;
  const recentChecks:Run[] = [...(runs || []), ...hostCheckFallback(visibleHosts)].sort(
    (a,b) => Date.parse(b.created_at) - Date.parse(a.created_at),
  ).slice(0,6);
  return <div className="fleet">
    <div className="fleet-head"><div><div className="eyebrow">Host monitor</div>
      <h1>{!hosts.length?"Connect your first server":!visibleHosts.length?(showArchived?"No archived hosts":"All hosts archived"):alerts.length ? alerts.length===1?"One host needs attention":alerts.length+" hosts need attention":"All hosts reporting"}</h1>
      <p>{visibleHosts.length ? online+" of "+visibleHosts.length+" online · "+outages+" active outage"+(outages===1?"":"s")+" · "+stale+" stale / decommissioned · Refreshes every 30s":hosts.length?archivedCount+" archived / stale host"+(archivedCount===1?"":"s")+" hidden from the default view":"Enroll a server to start tracking heartbeats, resource usage and security findings."}</p></div>
      <div className="fleet-actions">
        {canArchive&&archivedCount>0&&<button className="fleet-action" aria-pressed={showArchived} onClick={()=>setShowArchived(v=>!v)}>{showArchived?"Hide archived":"Archived / Stale"} · {archivedCount}</button>}
        <button className="accent" onClick={visibleHosts.length?openChat:enroll}>{visibleHosts.length?"Ask Sifi":"Enroll server"} <span aria-hidden>↗</span></button>
      </div>
    </div>
    {!!visibleHosts.length && <section className="panel">
      <div className="band"><h2>Fleet</h2><div className="switcher">
        <button aria-pressed={!onlyAlerts} onClick={()=>filter(false)}>All {visibleHosts.length}</button>
        <button aria-pressed={onlyAlerts} onClick={()=>filter(true)}>Attention {alerts.length}</button>
      </div></div>
      <div className="fleet-row captions"><span>Host / system</span><span>Heartbeat</span><span>CPU load</span><span>Memory</span><span>Root disk</span><span>Uptime</span></div>
      {(onlyAlerts?alerts:visibleHosts).map((h,i)=><div className="fleet-row" key={i}>
        <div><strong>{h.hostname}</strong><small>{h.os||"OS unknown"}</small>{canArchive&&isStaleHost(h)&&!showArchived&&<button className="fleet-archive" onClick={()=>archiveHost(h)}>Archive stale host</button>}{canArchive&&isStaleHost(h)&&showArchived&&<button className="fleet-archive" onClick={()=>restoreHost(h)}>Restore to Fleet</button>}</div>
        <div>{(() => { const lifecycle=hostLifecycle(h); return <><span className={"pill "+lifecycle.key}>{lifecycle.label}</span><small>{lifecycle.detail}</small></>; })()}</div>
        <div><small className="mobile-label">CPU load</small>{typeof h.load === "number" && Number.isFinite(h.load) ? h.load : <span className="muted">—</span>}</div>
        <div><small className="mobile-label">Memory</small><Meter value={h.memory}/></div>
        <div><small className="mobile-label">Root disk</small><Meter value={h.disk}/></div>
        <div className="reading"><small className="mobile-label">Uptime</small>{h.uptime||"—"}<small>Probe · {ago(h.sampled)}</small><small>Services · {h.services?.length ? h.services.filter(s=>["active","running"].includes(s.state)).length+" active" : "unknown"}</small></div>
      </div>)}
      {onlyAlerts&&!alerts.length&&<p className="blank">No hosts need attention.</p>}
    </section>}
    <div className="fleet-bottom"><section className="panel"><div className="band"><h2>Open alerts</h2><span className="muted">By host</span></div>
      {!alerts.length&&<p className="blank">{hosts.length?"No active alerts.":"Waiting for the first heartbeat."}</p>}
      {alerts.map((h,i)=><article key={i} className="alert-line"><i className={hostLifecycle(h).key==="outage"?"urgent":""}/><div>
        <strong>{h.hostname}</strong><small>{issues(h).map(c=>labels[c]||c).join(" · ")}</small></div>
        <span>Last seen {ago(h.last)} · Checked {ago(h.checked)}</span></article>)}
    </section>
    <section className="panel"><div className="band"><h2>Recent checks</h2><span className="muted">Probes + tool activity</span></div>
      {!recentChecks.length&&<p className="blank">No probe or tool checks recorded yet.</p>}
      {recentChecks.map((r,i)=><article className="run-line" key={i}><div><strong>{r.tool_name.replace(/[._]/g," ")}</strong>{r.detail&&<small>{r.detail}</small>}</div>
        <span className={"pill "+r.status}>{labels[r.status]||r.status}</span><span>{ago(r.created_at)}</span></article>)}
    </section></div>
  </div>;
}
