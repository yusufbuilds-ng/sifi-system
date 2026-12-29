import { useEffect, useState } from "react";

type Host = {
  hostname:string; os:string; status:string; checked:string|null; last:string|null;
  codes:string[]; uptime:string|null; memory:number|null; disk:number|null;
  load:number|null; failures:number|null; high:number; sampled:string|null;
  services:{unit:string;state:string}[]; failedUnits:string[]; runningUnits:string[]; heartbeatAge:string; changed:string|null;
};
type Run = {tool_name:string; status:string; created_at:string; latency_ms:number|null};
const labels:Record<string,string> = {
  listener_missing:"Required listener down", listener_unknown:"Listener check unavailable",
  memory:"High memory", disk:"Root disk nearly full", load:"High CPU load",
  late:"Heartbeat late", unreachable:"Heartbeat lost", services_unknown:"Service checks unavailable", service_failed:"Failed service",
  probe_stale:"Probe stale", posture:"High-risk finding", firewall:"Firewall inactive",
  unknown:"Awaiting heartbeat", delayed:"Monitor delayed", starting:"Awaiting evaluation"
};

function ago(value:string|null) {
  if (!value) return "No sample";
  const seconds = Math.max(0,Math.round((Date.now()-Date.parse(value))/1000));
  return seconds<60 ? seconds+"s ago" : seconds<3600 ? Math.floor(seconds/60)+"m ago" : Math.floor(seconds/3600)+"h ago";
}

function issues(host:Host) {
  const codes = new Set(host.codes);
  if (!host.checked) codes.add("starting");
  else if (Date.now()-Date.parse(host.checked)>120000) codes.add("delayed");
  if (host.status !== "online") codes.add(host.status);
  return [...codes];
}

function Meter({value}:{value:number|null}) {
  if (typeof value !== "number" || !Number.isFinite(value)) return <span className="muted">—</span>;
  return <div className="meter"><div><i style={{width:value+"%",background:value>=90?"#cc503e":undefined}} /></div>{value}%</div>;
}

export function Fleet({token,openChat,enroll}:{token:string;openChat:()=>void; enroll:()=>void}) {
  const [hosts,setHosts]=useState<Host[]|null>(null);
  const [runs,setRuns]=useState<Run[]|null>(null);
  const [failed,setFailed]=useState(false);
  const [onlyAlerts,filter]=useState(false);
  const [refresh,update]=useState(0);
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
  const alerts = hosts.filter(h=>issues(h).length);
  const down = hosts.filter(h=>h.status==="unreachable").length;
  const online = hosts.filter(h=>h.status==="online").length;
  return <div className="fleet">
    <div className="fleet-head"><div><div className="eyebrow">Host monitor</div>
      <h1>{!hosts.length?"Connect your first server":alerts.length ? alerts.length===1?"One host needs attention":alerts.length+" hosts need attention":"All hosts reporting"}</h1>
      <p>{hosts.length ? online+" of "+hosts.length+" online · "+down+" unreachable · Refreshes every 30s":"Enroll a server to start tracking heartbeats, resource usage and security findings."}</p></div>
      <button className="accent" onClick={hosts.length?openChat:enroll}>{hosts.length?"Ask Sifi":"Enroll server"} <span aria-hidden>↗</span></button>
    </div>
    {!!hosts.length && <section className="panel">
      <div className="band"><h2>Fleet</h2><div className="switcher">
        <button aria-pressed={!onlyAlerts} onClick={()=>filter(false)}>All {hosts.length}</button>
        <button aria-pressed={onlyAlerts} onClick={()=>filter(true)}>Attention {alerts.length}</button>
      </div></div>
      <div className="fleet-row captions"><span>Host / system</span><span>Heartbeat</span><span>CPU load</span><span>Memory</span><span>Root disk</span><span>Uptime</span></div>
      {(onlyAlerts?alerts:hosts).map((h,i)=><div className="fleet-row" key={i}>
        <div><strong>{h.hostname}</strong><small>{h.os||"OS unknown"}</small></div>
        <div><span className={"pill "+h.status}>{h.status}</span><small>{ago(h.last)}</small></div>
        <div><small className="mobile-label">CPU load</small>{typeof h.load === "number" && Number.isFinite(h.load) ? h.load : <span className="muted">—</span>}</div>
        <div><small className="mobile-label">Memory</small><Meter value={h.memory}/></div>
        <div><small className="mobile-label">Root disk</small><Meter value={h.disk}/></div>
        <div className="reading"><small className="mobile-label">Uptime</small>{h.uptime||"—"}<small>Probe · {ago(h.sampled)}</small><small>Services · {h.services?.length ? h.services.filter(s=>["active","running"].includes(s.state)).length+" active" : "unknown"}</small></div>
      </div>)}
      {onlyAlerts&&!alerts.length&&<p className="blank">No hosts need attention.</p>}
    </section>}
    <div className="fleet-bottom"><section className="panel"><div className="band"><h2>Open alerts</h2><span className="muted">By host</span></div>
      {!alerts.length&&<p className="blank">{hosts.length?"No active alerts.":"Waiting for the first heartbeat."}</p>}
      {alerts.map((h,i)=><article key={i} className="alert-line"><i className={h.status==="unreachable"?"urgent":""}/><div>
        <strong>{h.hostname}</strong><small>{issues(h).map(c=>labels[c]||c).join(" · ")}</small></div>
        <span>{ago(h.checked)}</span></article>)}
    </section>
    <section className="panel"><div className="band"><h2>Recent checks</h2><span className="muted">Tool activity</span></div>
      {!runs?.length&&<p className="blank">{runs?"No checks recorded yet.":"Check history unavailable."}</p>}
      {runs?.map((r,i)=><article className="run-line" key={i}><strong>{r.tool_name.replace(/[._]/g," ")}</strong>
        <span className={"pill "+r.status}>{r.status}</span><span>{ago(r.created_at)}</span></article>)}
    </section></div>
  </div>;
}
