import { useId, useState, type FormEvent } from "react";
import { send, type MonitorSummary } from "../api";
import { useLive } from "../live";
import { curve } from "../charts";
import { reading, stateLabel } from "./MonitorStrip";
import "./plugins.css";

type Info = {
  digest: string; publisher: string;
  manifest: { id: string; name: string; version: string; permissions: string[]; source: string; minimumIntervalSeconds: number };
  defaults: { intervalSeconds: number; retentionDays: number };
  panels: { label: string; unit: string }[];
};
type Machine = { id: number; hostname: string; plan: string; ips: string[]; cpus?: number; state: string;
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
type Detail = Entry & { cursor: string; latest?: { timestamp: number; values: (number | null)[]; local?: Local; before?: Local };
  history: Point[]; audit: { at: number; action: string; version: string }[] };
type Index = { plugins: Entry[]; trustConfigured: boolean; tokenConfigured: boolean; error?: string };
const time = (unix?: number) => unix ? new Date(unix * 1000).toLocaleString() : "—";
const f = (n: number) => n.toLocaleString(undefined, { maximumFractionDigits: 2 });
const allowance = (mb?: number) => mb == null ? "—" : f(mb) + " MB";
const approve = (i: Info) => ({ digest: i.digest, grants: i.manifest.permissions });
const post = <T,>(body: object, path = "") => send<T>("/api/plugins" + path, { method: "POST", body: JSON.stringify(body) });

function Signature({ info }: { info: Info }) {
  return <div className="plug-sign">
    <strong>{info.manifest.name} · {info.manifest.version}</strong>
    <code>{info.manifest.id}</code>
    <div>{info.manifest.permissions.map(p => <span key={p}>{p}</span>)}</div>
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
  return [m.hostname || "Unnamed VPS", "#" + m.id, m.plan, m.state, ...m.ips].filter(Boolean).join(" · ");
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
          {machines && (machines.length ? <fieldset><legend>Which VPS runs this Pinghub instance?</legend>
            {machines.map(m => <label key={m.id}><input type="radio" name="vps" checked={vm?.id === m.id} onChange={() => setVM(m)} /> {machineName(m)}</label>)}
          </fieldset> : <p>No VPS instances returned.</p>)}
          {vm && binding && binding.id !== vm.id && <p className="warn">Switching VPS clears the saved readings for the previous machine.</p>}
        </>}
        <button className="btn" disabled={busy || (provider && !vm)} onClick={() => change("enable", { ...approve(info), machine: vm })}>
          {provider ? "Confirm VPS and enable" : "Approve and enable"}
        </button>
      </div>}
      {latest && <>
        {d.summary.state === "stale" && <p role="alert" className="warn">These readings are older than expected. Check the provider or feed before making changes.</p>}
        <p className="sub">{d.enabled ? "Last sample" : "Saved sample"} · {time(latest.timestamp)}{d.enabled && !d.error && " · Next poll " + time(d.next)}</p>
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
      <form className="plug-row" onSubmit={configure}>
        <label>Poll interval (seconds)<input type="number" name="interval" defaultValue={d.interval} required min={info.manifest.minimumIntervalSeconds} max={86400} /></label>
        <label>Keep history (days)<input type="number" name="retention" defaultValue={d.retention} min={1} max={7} required /></label>
        <label><input type="checkbox" name="alerts" defaultChecked={d.alerts} /> Highlight alerts on System</label>
        <button className="btn ghost" disabled={busy}>Save settings</button>
      </form>
      <details><summary>Activity and package controls</summary>
        {d.audit.slice().reverse().map((a, i) => <div className="plug-row" key={i}><small>{time(a.at)}</small>{a.action} · {a.version}</div>)}
        <Signature info={info} />
        {d.enabled && <p>Disable collection before changing the package.</p>}
        {!d.enabled && d.previous && <><h3>Previous revision</h3><Signature info={d.previous}/>
          <button className="btn ghost" disabled={busy} onClick={() => change("rollback", approve(d.previous!))}>Approve and roll back</button></>}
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
  const [review, setReview] = useState<{ file: string; info: Info; generation: number }>();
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
    <header className="top"><div><h1>Plugins</h1><p className="lede">Optional monitors · signed packages only</p></div>
      <label className="btn ghost plug-file">Inspect package
        <input type="file" accept=".phplug" disabled={!index?.trustConfigured || busy} onChange={event => {
          const file = event.target.files?.[0]; event.target.value = ""; if (file) inspect(file);
        }} />
      </label>
    </header>
    {busy && <p className="sub" role="status">Checking with Pinghub…</p>}
    {(error || offline || index?.error) && <p className="error" role="alert">{error || offline || index?.error}</p>}
    {index && !index.trustConfigured && <section className="card"><h2>Trust a publisher first</h2>
      <p>Set <code>PINGHUB_PLUGIN_KEYS</code> to the path of a trusted public-key file on this server. Check the key with the author before adding it.</p></section>}
    {review && <section className="card">
      <h2>Trusted signature · review permissions</h2>
      <Signature info={review.info} />
      <p>{review.info.panels.map(p => p.label).join(" · ")}</p>
      <p className="sub">Poll every {review.info.defaults.intervalSeconds}s · keep {review.info.defaults.retentionDays} day(s) · collection starts off</p>
      <div className="plug-row"><button className="btn" disabled={busy} onClick={() => operate(async () => {
        const id = review.info.manifest.id;
        await post({ action: "install", id, generation: review.generation, package: review.file, ...approve(review.info) });
        setReview(undefined); show(undefined); choose(id);
      })}>Approve and install</button>
      <button className="btn ghost" disabled={busy} onClick={() => setReview(undefined)}>Cancel</button></div>
    </section>}
    {index && !review && !index.plugins.length && !index.error && <section className="card">
      <h2>No monitors installed</h2><p>Inspect a .phplug file to review its publisher, requested access and polling schedule.</p>
      <p className="sub">No background collection runs until you enable a monitor.</p>
    </section>}
    {index && index.plugins.length > 1 && <div className="plug-row">{index.plugins.map(p =>
      <button className="btn ghost" aria-pressed={id === p.info.manifest.id} disabled={busy} key={p.info.manifest.id}
        onClick={() => { choose(p.info.manifest.id); setError(""); }}>{p.info.manifest.name}</button>)}</div>}
    {current && <Monitor key={current.info.digest + current.generation} detail={current} configured={!!index?.tokenConfigured}
      busy={busy || !!offline} operate={operate} />}
  </div>;
}
