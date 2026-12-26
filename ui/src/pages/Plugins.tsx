import { useId, useState, type FormEvent } from "react";
import { send, type MonitorSummary } from "../api";
import { useLive } from "../live";
import { curve } from "../charts";
import { reading, stateLabel } from "./MonitorStrip";
import "./plugins.css";

type Info = {
  digest: string; publisher: string;
  review?: { trusted: boolean; reason?: string; bundled: boolean; fingerprint: string };
  manifest: { id: string; name: string; version: string; permissions: string[]; source: string; minimumIntervalSeconds: number };
  defaults: { intervalSeconds: number; retentionDays: number };
  panels: { label: string; unit: string }[];
};
type Machine = { id: number; created: string; hostname: string; plan: string; ips: string[]; cpus?: number; state: string;
  memoryMB?: number; diskMB?: number; bandwidthMB?: number; firewall?: number };
type Inventory = { backups: string[]; snapshot?: string; expires?: string; actions: { at: string; name: string; state: string }[] };
type Entry = {
  info: Info; previous?: Info; binding?: Machine; generation: number; enabled: boolean;
  summary: MonitorSummary; interval: number; retention: number; alerts: boolean; error?: string; next: number;
};
type Local = { at: number; p95Ms: number; rps: number; errorRatio: number;
  routes?: { name: string; rps: number; requests: number; errors: number; p95Ms: number | null }[];
  processes: { pid: number; project: string; service: string; ready: boolean; hostPercent: number | null; memory: number }[] };
type Point = [number, ...(number | null)[]];
type Detail = Entry & { cursor: string; latest?: { collectedAt?: number; timestamp: number; values: (number | null)[]; local?: Local; before?: Local };
  effectiveSeconds?: number; pointLimitReached?: boolean; history: Point[]; audit: { at: number; action: string; version: string }[] };
type Trial = {ticket: string; expires: number; interval: number; retention: number; latest: NonNullable<Detail["latest"]>; binding?: Machine};
type Review = { file?: string; builtin?: string; info: Info; generation: number };
type Doctor = { helper: boolean; policy: boolean; builtins: boolean; localKeys: boolean; providerToken: boolean; feedDirectory: boolean; handoffBlocked: boolean; enabled: string[] };
type Index = { damaged?: string[]; plugins: Entry[]; trustConfigured: boolean; tokenConfigured: boolean; error?: string };
const time = (unix?: number) => unix ? new Date(unix * 1000).toLocaleString() : "—";
const f = (n: number) => n.toLocaleString(undefined, { maximumFractionDigits: 2 });
const allowance = (mb?: number) => mb == null ? "—" : f(mb) + " MB";
const approve = (i: Info) => ({ digest: i.digest, grants: i.manifest.permissions });
const post = <T,>(body: object, path = "") => send<T>("/api/plugins" + path, { method: "POST", body: JSON.stringify(body) });

const feeds: Record<string, string> = {
  "org.pinghub.storage": "Free space, inode pressure and disk growth",
  "org.pinghub.containers": "Docker or Podman health, limits and restarts",
  "org.pinghub.postgres": "Connections, long queries, transactions and replication",
  "org.pinghub.mysql": "Connection pressure, slow queries and replica health",
  "org.pinghub.redis": "Memory, evictions, slow commands and replication",
  "org.pinghub.cloudflare": "Traffic, cache hits, DNS and origin errors",
  "org.pinghub.kuma": "External reachability, response time and uptime",
  "org.pinghub.delivery": "Open incidents, delivery failures and retries"
};

function Signature({ info }: { info: Info }) {
  return <div className="plug-sign">
    <strong>{info.manifest.name} · {info.manifest.version}</strong>
    <code>{info.manifest.id}</code>
    <div>{info.manifest.permissions.map(p => <span key={p}>{p}</span>)}</div>
    {info.review && <><small>Signing fingerprint · SHA-256</small><code>{info.review.fingerprint}</code></>}
    <small>Publisher key</small><code>{info.publisher}</code>
    <small>SHA-256</small><code>{info.digest}</code>
  </div>;
}

function History({ detail }: { detail: Detail }) {
  const id = useId();
  const [panel, select] = useState(0);
  const provider = detail.info.manifest.source === "hostinger";
  const options = detail.info.panels;
  const series = provider ? ["CPU used", "Throttled", "CPU limit"] : [options[panel].label];
  const points = detail.history.slice(-480);
  if (points.length < 4) return <p className="sub">Trend available after four samples · {points.length} collected</p>;
  const start = points[0][0], end = points[points.length - 1][0];
  const values = points.map(p => p[1 + panel]).filter((n): n is number => n != null);
  const low = provider ? 0 : Math.min(0, ...values);
  const high = provider ? 100 : Math.max(1, ...values);
  const colors = ["var(--copper-2)", "var(--bad)", "var(--copper)"];
  const lines = series.map((_, k) => {
    const segments: number[][][] = [];
    let last = -Infinity;
    for (const point of points) {
      const v = point[1 + k + panel];
      if (v == null) { last = -Infinity; continue; }
      if (point[0] - last > (provider ? 450 : detail.interval * 1.7)) segments.push([]);
      last = point[0];
      segments[segments.length - 1].push([800 * (point[0] - start) / (end - start), 142 - 138 * ((v - low) / (high - low))]);
    }
    return segments.map(segment => {
      // The provider limit is a step. Curves stay inside their endpoints, and
      // every gap starts a fresh segment with no synthetic intermediate sample.
      const stroke = provider && k === 2
        ? segment.map(([x,y], i) => i ? "H" + x.toFixed(1) + "V" + y.toFixed(1) : "M" + x.toFixed(1) + "," + y.toFixed(1)).join(" ")
        : curve(segment.map(([x,y]) => ({ x, y })));
      return { stroke: segment.length === 1 ? stroke + "h0.5" : stroke,
        area: stroke + " V142 H" + segment[0][0] + "Z" };
    });
  });
  return <section className="plug-trend">
    <div className="plug-row">
      {provider ? series.map((name, i) => <span key={name} style={{color: colors[i]}}>{name}</span>) :
        <select aria-label="Trend metric" value={panel} onChange={e => select(Number(e.target.value))}>{options.map((p, i) => <option value={i} key={p.label}>{p.label}</option>)}</select>}
      <small>{reading(low, provider ? "%" : options[panel].unit)} – {reading(high, provider ? "%" : options[panel].unit)}</small>
    </div>
    <svg viewBox="0 0 800 146" role="img" aria-label={series.join(", ") + " · " + time(start) + " to " + time(end)} preserveAspectRatio="none">
      <defs><linearGradient id={id} x2="0" y2="1"><stop stopColor="var(--copper-2)" stopOpacity=".36"/><stop offset="1" stopColor="var(--copper-2)" stopOpacity=".02"/></linearGradient></defs>
      {[4, 38.5, 73, 107.5, 142].map(y => <path key={y} stroke="var(--line)" vectorEffect="non-scaling-stroke" d={"M0 " + y + "h800"} />)}
      {lines.map((segments, k) => segments.map(({ stroke, area }, j) => <g key={k + "-" + j}>
        {!k && <path d={area} fill={"url(#" + id + ")"} />}
        <path d={stroke} fill="none" strokeWidth={2} stroke={colors[k]} strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" strokeDasharray={["", "3 3", "10 6"][k]}/>
      </g>))}
    </svg>
    <div className="plug-axis"><small>{time(start)}</small><small>{time(end)}</small></div>
    <details><summary>Recent readings</summary>
      {points.slice(-12).reverse().map(row => <div className="plug-row" key={row[0]}><small>{time(row[0])}</small>
        {series.map((label, i) => <span key={label}>{label} {reading(row[1 + panel + i], provider ? "%" : options[panel].unit)}</span>)}</div>)}
    </details>
  </section>;
}

function Context({ latest }: { latest: NonNullable<Detail["latest"]> }) {
  const { local, before } = latest;
  if (!local) return null;
  return <section className="card">
    <div className="plug-row"><h2>Local workload impact</h2><a href="#/workloads">Workloads ↗</a></div>
    <p className="sub">Pinghub sampled at {time(local.at)} · independent of Hostinger’s five-minute averages</p>
    {[local, before].map((s, i) => s && <div key={i} className="plug-row">
      <small>{i ? "Previous · " + time(s.at) : "Latest"}</small>
      <strong>{f(s.rps)} req/s</strong><span>{s.rps > 0 ? "p95 " + s.p95Ms + " ms · " + f(s.errorRatio * 100) + "% errors" : "No recent traffic"}</span>
    </div>)}
    {!!local.routes?.length && <><p className="sub">Active routes · last minute · p95 from available latency samples</p>
      <div className="plug-routes">{local.routes.map(route => <div key={route.name}>
        <strong>{route.name}</strong><span>{f(route.rps)} req/s</span>
        <span>p95 {reading(route.p95Ms, "ms")}</span>
        <span>{route.errors} errors / {route.requests}</span>
      </div>)}</div></>}
    {!!local.processes.length && <><p className="sub">Top managed processes · share of VPS CPU · excludes untracked children</p>
      {local.processes.map(p => <div className="plug-row" key={p.pid}>
        <strong>{p.project} / {p.service}</strong><small>PID {p.pid} · {p.ready ? "Ready" : "Starting"}</small>
        <span>{reading(p.hostPercent, "%")} CPU · {reading(p.memory, "bytes")}</span>
      </div>)}</>}
  </section>;
}

function machineName(m: Machine) {
  return [m.hostname || "Unnamed VPS", "#" + m.id, m.plan, m.state, ...m.ips, m.created && "Created " + m.created].filter(Boolean).join(" · ");
}

function Monitor({ detail: d, configured, busy, operate }: {
  detail: Detail; configured: boolean; busy: boolean;
  operate: (work: () => Promise<void>) => void;
}) {
  const [machines, setMachines] = useState<Machine[]>();
  const [vm, setVM] = useState<Machine>();
  const [inventory, setInventory] = useState<Inventory>();
  const { info, binding, latest } = d;
  const provider = info.manifest.source === "hostinger";
  const request = <T,>(action: string, extra: object = {}) => post<T>({ action, id: info.manifest.id, generation: d.generation, ...extra });
  function change(action: string, extra: object = {}) {
    operate(async () => { await request(action, extra); });
  }
  function configure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    change("configure", { interval: Number(data.get("interval")), retention: Number(data.get("retention")), alerts: data.has("alerts") });
  }
  return <>
    <section className="card">
      <div className="plug-row"><h2>{info.manifest.name}</h2><small>v{info.manifest.version}</small>
        <strong data-alert={d.summary.alert} className="plug-status">{stateLabel(d.summary.state)}</strong>
        {d.enabled && <button className="btn ghost" disabled={busy} onClick={() => change("disable")}>Disable</button>}
      </div>
      {d.error && <p className="error" role="alert">{d.error} {d.enabled ? "Retry at " + time(d.next) : "Monitoring paused."}</p>}
      {binding && <>
        <p>{machineName(binding)}</p>
        <small>{binding.cpus ?? "—"} vCPU · {allowance(binding.memoryMB)} RAM · {allowance(binding.diskMB)} disk · {allowance(binding.bandwidthMB)} monthly transfer</small>
      </>}
      {!d.enabled && <div className="plug-enroll">
        <details open><summary>Review access</summary><Signature info={info} /></details>
        {provider && <>
          {!configured && <p>Set <code>PINGHUB_HOSTINGER_TOKEN_FILE</code> on the server to the path of a private API token file. <a href="https://hpanel.hostinger.com/profile/api" target="_blank" rel="noreferrer">Open hPanel ↗</a></p>}
          <button className="btn ghost" disabled={!configured || busy} onClick={() => operate(async () => { setVM(undefined); setMachines(await request<Machine[]>("machines")); })}>List my VPS instances</button>
          {machines && (machines.length ? <fieldset><legend>Which VPS should Pinghub monitor?</legend>
            {machines.map(m => <label key={m.id}><input type="radio" name="vps" checked={vm?.id === m.id} onChange={() => setVM(m)} /> {machineName(m)}</label>)}
          </fieldset> : <p>No VPS instances returned.</p>)}
          {vm && binding && (binding.id !== vm.id || binding.created !== vm.created) && <p className="warn">Switching VPS clears the saved readings for the previous machine.</p>}
        </>}
        <button className="btn" disabled={busy || (provider && !vm)} onClick={() => change("enable", { ...approve(info), machine: vm })}>
          {provider ? "Confirm VPS and enable" : "Approve and enable"}
        </button>
      </div>}
      {latest && <>
        {d.summary.state === "stale" && <p role="alert" className="warn">These readings are older than expected. Check the provider or feed before making changes.</p>}
        <p className="sub">{d.enabled ? "Observed" : "Saved sample"} · {time(latest.timestamp)}{latest.collectedAt && " · Collected " + time(latest.collectedAt)}{d.enabled && !d.error && " · Next poll " + time(d.next)}</p>
        <small>{binding ? "Hostinger · VM " + binding.id : info.manifest.source === "system" ? "Host summary · system totals" : "Local feed · " + info.manifest.id}</small>
        <div className="plug-values" data-eight={info.panels.length === 8}>{info.panels.map(({ label, unit }, i) => <div key={label}><small>{label}</small>
          <strong>{reading(latest.values[i], unit)}</strong></div>)}</div>
        <History detail={d} />
      </>}
      {provider && d.enabled && ["limited", "throttled"].includes(d.summary.state) && <p className="plug-hint">Compare recent route latency with the processes below. Sustained lower demand can help the limit lift. <a href="https://www.hostinger.com/support/6899741-what-is-the-cpu-use-limit-for-vps-at-hostinger/" rel="noreferrer" target="_blank">CPU policy ↗</a></p>}
      {provider && <p className="sub">Hostinger reports five-minute CPU readings. Credit balance and recovery time are unavailable. <a href="https://hpanel.hostinger.com" target="_blank" rel="noreferrer">hPanel ↗</a></p>}
    </section>
    {latest?.local && <Context latest={latest} />}
    {provider && d.enabled && <section className="card">
      <div className="plug-row"><h2>Recovery inventory</h2>
        <button className="btn ghost" disabled={busy} onClick={() => operate(async () => setInventory(await request<Inventory>("inventory", { grants: ["provider.inventory.read"] })))}>Read backups, snapshot and actions</button></div>
      {inventory && <><p>Snapshot · {inventory.snapshot || "None"} {inventory.expires && " · Expires " + inventory.expires}</p>
        <p>Recent backups · {inventory.backups.join(", ") || "None returned"}</p>
        {inventory.actions.map((a, i) => <div className="plug-row" key={i}><small>{a.at}</small>{a.name} · {a.state}</div>)}</>}
    </section>}
    <section className="card">
      <details><summary>Advanced settings</summary>
      <p className="sub">Up to {f((d.effectiveSeconds ?? Math.min(d.interval*2016,86400*d.retention))/3600)} hours at this interval · 2,016 point limit{d.pointLimitReached && " reached"}. Trends show the latest 480.</p>
      <form className="plug-row" onSubmit={configure}>
        <label>Poll interval (seconds)<input type="number" name="interval" defaultValue={d.interval} required min={info.manifest.minimumIntervalSeconds} max={86400} /></label>
        <label>Keep history (days)<input type="number" name="retention" defaultValue={d.retention} min={1} max={7} required /></label>
        <label><input type="checkbox" name="alerts" defaultChecked={d.alerts} /> Highlight alerts on System</label>
        <button className="btn ghost" disabled={busy}>Save settings</button>
      </form></details>
      <details><summary>Activity and package controls</summary>
        {d.audit.slice().reverse().map((a, i) => <div className="plug-row" key={i}><small>{time(a.at)}</small>{a.action} · {a.version}</div>)}
        <Signature info={info} />
        {d.enabled && <p className="sub">Use Add monitor to review an update. Pause before listener handoff. Resume here after restart.</p>}
        {d.previous && <><h3>Previous revision</h3><Signature info={d.previous}/>
          <button className="btn ghost" disabled={busy} onClick={() => {if (confirm("Restore this revision and its saved history? Active monitors will recheck readings.")) change("rollback", {...approve(d.previous!), machine: binding})}}>Approve and roll back</button></>}
        <div className="plug-row">
          {binding && <button disabled={busy} className="btn ghost" onClick={() => { if (confirm("Stop collection and forget this VPS and all saved readings?")) change("disconnect"); }}>Disconnect VPS</button>}
          {!d.enabled && <button disabled={busy} className="btn danger" onClick={() => { if (confirm("Remove this plugin, both revisions and all collected data?")) change("uninstall", { digest: info.digest }); }}>Uninstall</button>}
        </div>
      </details>
    </section>
  </>;
}

export default function PluginsPage() {
  const [index, setIndex] = useState<Index>();
  const [chosen, choose] = useState(new URLSearchParams(location.hash.split("?")[1]).get("id") || "");
  const [detail, show] = useState<Detail>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [offline, setOffline] = useState("");
  const [review, setReview] = useState<Review>();
  const [catalog, browse] = useState<Pick<Info,"manifest"|"publisher"|"digest">[]>();
  const [doctor, diagnose] = useState<Doctor>();
  const id = index?.plugins.find(p => p.info.manifest.id === chosen)?.info.manifest.id ?? index?.plugins[0]?.info.manifest.id;
  const current = detail?.info.manifest.id === id ? detail : undefined;
  useLive(async signal => {
    try {
      const catalog = await send<Index>("/api/plugins", { signal });
      if (signal.aborted) return;
      setIndex(catalog);
      const selected = catalog.plugins.find(p => p.info.manifest.id === chosen) ?? catalog.plugins[0];
      if (selected) {
        const target = selected.info.manifest.id;
        const next = await send<Detail | { unchanged: true; summary: MonitorSummary }>("/api/plugins/" + target +
          (current && id === target ? "?after=" + current.cursor : ""), { signal });
        if (signal.aborted) return;
        if ("unchanged" in next) show(prev => prev && { ...prev, summary: next.summary });
        else show(next);
      } else show(undefined);
      setOffline("");
    } catch (e) { if (!signal.aborted) setOffline((e as Error).message); }
  }, !busy, chosen);
  async function operate(work: () => Promise<void>) {
    setBusy(true); setError("");
    try { await work(); } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  function inspect(file: File) {
    setReview(undefined);
    void operate(async () => {
      if (file.size > 524288) throw Error("Choose a .phplug file up to 512 KiB.");
      const data = new Uint8Array(await file.arrayBuffer());
      let bytes = "";
      for (let i = 0; i < data.length; i += 8192) bytes += String.fromCharCode(...data.subarray(i, i + 8192));
      const encoded = btoa(bytes);
      const info = await post<Info>({ package: encoded }, "/inspect");
      const old = index?.plugins.find(e => e.info.manifest.id === info.manifest.id);
      setReview({ file: encoded, info, generation: old?.generation ?? 0 });
    });
  }
  return <div className="plugins">
    <header className="top"><div><h1>Plugins</h1><p className="lede">Read-only monitors · stored on this server</p></div>
      <div className="plug-row"><button className="btn ghost" disabled={busy} onClick={()=>operate(async()=>diagnose(doctor ? undefined : await send<Doctor>("/api/plugins/tools/doctor")))}>Diagnostics</button>
      {!review && <button className="btn" disabled={busy} aria-expanded={!!catalog} onClick={()=>operate(async()=>browse(catalog ? undefined : await send<Pick<Info,"manifest"|"publisher"|"digest">[]>("/api/plugins/tools/catalog")))}>{catalog ? "Close" : "Add monitor"}</button>}</div>
    </header>
    {busy && <p className="sub" role="status">Checking with Pinghub…</p>}
    {(error || offline || index?.error) && <p className="error" role="alert">{error || offline || index?.error}</p>}
    {!!index?.damaged?.length && <p className="error" role="alert">Isolated damaged records · {index.damaged.join(", ")}. Restore these files from backup and restart.</p>}
    {doctor && <section className="card"><h2>Server checks</h2>
      <p>{doctor.helper ? "Companion installed" : "Install pinghub-plugin beside pinghubd"} · {doctor.policy ? "Policy readable" : "Check PINGHUB_PLUGIN_POLICY"}</p>
      <p className="sub">{[["Built-ins",doctor.builtins],["Publisher keys",doctor.localKeys],["Feed directory",doctor.feedDirectory],["Hostinger token",doctor.providerToken]].map(([k,v])=>k+(v?" ready":" unavailable")).join(" · ")}</p>
      <p>{doctor.handoffBlocked ? "Listener handoff blocked. Finish changes, repair damaged records and pause enabled monitors. Resume after restarting." : "No plugin handoff blockers."} {doctor.enabled.join(", ")}</p>
    </section>}
    {catalog && !review && <section className="card">
      <h2>Add a monitor</h2>
      <p className="sub">Local feeds require an exporter on the host. Review a sample before enabling collection.</p>
      <div className="plug-catalog">{catalog.map(({manifest:m})=><button key={m.id} disabled={busy} onClick={()=>operate(async()=>{
        const info=await post<Info>({builtin:m.id},"/inspect");
        setReview({builtin:m.id,info,generation:index?.plugins.find(e=>e.info.manifest.id===m.id)?.generation??0});
      })}><small>{m.source==="hostinger"?"Provider · experimental":m.source==="feed"?"Local feed":"Offline example"}</small><strong>{m.name}</strong>
        <span>{m.source==="hostinger"?"CPU limits and throttling on a selected VPS":m.source==="feed"?(feeds[m.id] ?? "Last successful backup, size and outcome"):"Try a sample with no credentials"}</span>
        <b>Review →</b></button>)}</div>
      <div className="plug-row"><label className="btn ghost plug-file">Inspect package
        <input type="file" accept=".phplug" disabled={busy} onChange={event => {
          const file = event.target.files?.[0]; event.target.value = ""; if (file) inspect(file);
        }} />
      </label><a href="https://pinghub.phzyx.xyz/plugins/" target="_blank" rel="noreferrer">Plugin directory ↗</a></div>
    </section>}
    {review && <ReviewPanel key={review.info.digest} review={review} old={index?.plugins.find(p=>p.info.manifest.id===review.info.manifest.id)} busy={busy || !!offline} operate={operate}
      finish={(selected)=>{setReview(undefined);setError("");if(selected){browse(undefined);choose(selected);show(undefined)}}} />}
    {index && !review && !catalog && !index.plugins.length && !index.error && <section className="card">
      <h2>No monitors installed</h2><p>Add a built-in example or inspect a signed .phplug file.</p>
      <p className="sub">No background collection runs until you enable a monitor.</p>
    </section>}
    {index && index.plugins.length > 1 && <div className="plug-row">{index.plugins.map(p =>
      <button className="btn ghost" aria-pressed={id === p.info.manifest.id} disabled={busy} key={p.info.manifest.id}
        onClick={() => { choose(p.info.manifest.id); setError(""); }}>{p.info.manifest.name}</button>)}</div>}
    {current && <div hidden={!!review}><Monitor key={current.info.digest + current.generation} detail={current} configured={!!index?.tokenConfigured}
      busy={busy || !!offline} operate={operate} /></div>}
  </div>;
}

function ReviewPanel({review,old,busy,operate,finish}: {review:Review; old?:Entry; busy:boolean; operate:(work:()=>Promise<void>)=>void;finish:(id?:string)=>void}) {
  const {info,generation,builtin,file}=review
  const m=info.manifest
  const provider=m.source==="hostinger"
  const [trial,setTrial]=useState<Trial>()
  const [choices,setChoices]=useState<Machine[]>()
  const [machine,pick]=useState<Machine>()
  const request={id:m.id,generation,...approve(info)}
  const payload={...request,builtin,package:file}
  const compatible=old?.info.manifest.source===m.source
  const interval=compatible?Math.max(m.minimumIntervalSeconds,old!.interval):info.defaults.intervalSeconds
  const retention=compatible?old!.retention:info.defaults.retentionDays
  const blocked=info.review?.reason || ((old?.generation??0)!==generation?"Monitor changed. Inspect again.":old?.info.publisher && old.info.publisher!==info.publisher?"Different signing key. Verify with the operator before reinstalling.":old?.info.digest===info.digest?"This version is already installed.":"")
  const scope=provider?"Hostinger VPS":m.source==="feed"?m.id+".json":"Host system totals"
  return <section className="card plug-review">
    <small>{info.review?.bundled ? "Phzyx · bundled" : "Local package"} · API v1 · valid signature</small>
    <h2>{m.name} · {m.version}</h2>
    <p>{scope} · {info.panels.map(p=>p.label).join(" · ")}</p>
    <p className="sub">Every {interval}s · local history up to {f(Math.min(retention*24,interval*2016/3600))} hours · no external reporting</p>
    {provider && <p className="plug-hint">Set PINGHUB_HOSTINGER_TOKEN_FILE to a private server file, mounted read-only in containers. Pinghub only reads details and metrics. The token may have broader account permissions.</p>}
    {m.source==="feed" && <p className="plug-hint">Your exporter writes <code>{m.id}.json</code> in PINGHUB_PLUGIN_FEEDS. Stale data means unknown.</p>}
    <div className="plug-row">{m.permissions.map(g=><code key={g}>{g}</code>)}</div>
    {old && <details open><summary>Changes from {old.info.manifest.version}</summary>
      <p>{old.info.manifest.source} → {m.source} · {old.interval}s → {interval}s · {old.retention}d → {retention}d</p>
      <p>Added · {m.permissions.filter(p=>!old.info.manifest.permissions.includes(p)).join(", ")||"none"} · Removed · {old.info.manifest.permissions.filter(p=>!m.permissions.includes(p)).join(", ")||"none"}</p>
      <p>New revision starts a separate history. One prior revision is retained.</p>
      <pre>{JSON.stringify({before:old.info.panels,after:info.panels},null,2)}</pre>
    </details>}
    <details><summary>Package details</summary><Signature info={info}/></details>
    {info.review?.bundled && feeds[m.id] && <details className="plug-hint">
      <summary>Connect this feed</summary>
      <p>Copy <code>plugins/operations/example.json</code> to a private file. Set the state and feed directories.
        {m.id === "org.pinghub.delivery"
          ? " Enable any source. Every collection writes notification health, even with no destinations."
          : <> Enable <code>{m.id.split(".").at(-1)}</code> under <code>sources</code>.</>}</p>
      <p>Run from <code>plugins/operations</code> after reviewing enabled channels. A run can send notifications.</p>
      <code>python3 -I ops.py once /path/to/private.json</code>
      <p>Point <code>PINGHUB_PLUGIN_FEEDS</code> at the feed directory. Schedule the companion every minute. Stop its schedule separately to stop notifications.</p>
    </details>}
    {blocked && <p role="alert" className="warn">{blocked}</p>}
    {provider && !blocked && !trial && <div className="plug-enroll">
      <button className="btn ghost" disabled={busy} onClick={()=>operate(async()=>{pick(undefined);setChoices(await post<Machine[]>({...payload,action:"machines"}))})}>List VPS instances</button>
      {choices && <fieldset><legend>Choose a VPS</legend>{choices.map(vm=><label key={vm.id}><input type="radio" name="machine" checked={machine?.id===vm.id} onChange={()=>pick(vm)}/>{machineName(vm)}</label>)}</fieldset>}
    </div>}
    {trial && <div aria-live="polite"><p>Observed {time(trial.latest.timestamp)} · {trial.binding?machineName(trial.binding):scope}</p>
      <div className="plug-values">{info.panels.map((p,i)=><div key={p.label}><small>{p.label}</small><strong>{reading(trial.latest.values[i],p.unit)}</strong></div>)}</div>
      <small>Approve recurring collection before {time(trial.expires)} or cancel and check again.</small></div>}
    <div className="plug-row">
      {!blocked && !trial && <button className="btn" disabled={busy || (provider&&!machine)} onClick={()=>operate(async()=>setTrial(await post<Trial>({...payload,action:"try",machine})))}>Check readings once</button>}
      {!blocked && trial && <button className="btn" disabled={busy} onClick={()=>operate(async()=>{await post({...request,action:old?"update":"activate",ticket:trial.ticket});finish(m.id)})}>{old?"Approve update and enable":"Enable monitoring"}</button>}
      {!blocked && !trial && !old?.enabled && <button className="btn ghost" disabled={busy} onClick={()=>operate(async()=>{await post({...payload,action:"install"});finish(m.id)})}>Approve and install</button>}
      <button className="btn ghost" disabled={busy} onClick={()=>operate(async()=>{try{if(trial)await post({...request,action:"cancel",ticket:trial.ticket})}finally{finish()}})}>Cancel</button>
    </div>
    {!old?.enabled && !trial && !blocked && <small>Install alone saves the monitor with collection off.</small>}
  </section>
}
