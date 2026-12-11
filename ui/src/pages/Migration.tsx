import { Icon, IconButton } from "../icons";
import { useState, type FormEvent } from "react";
import { send } from "../api";
import { useLive } from "../live";

const SOURCES = { nginx: "Nginx", caddy: "Caddy", traefik: "Traefik", apache: "Apache HTTP Server", tomcat: "Tomcat" };
type SourceKind = keyof typeof SOURCES;
type Phase = keyof typeof PHASES;
const PHASES = {
  discovering: "Discovering", reviewing: "Reviewing", staging: "Staging", movingTraffic: "Moving traffic",
  verifying: "Verifying", successful: "Successful", blocked: "Blocked", failed: "Failed", cancelled: "Cancelled",
  reverting: "Reverting", reverted: "Reverted", recoveryRequired: "Recovery required",
};
type Step = { phase: Phase; atMillis: number; message: string };
type Probe = { listener: string; host: string; path: string; status: number; location?: string; stream?: string };
type Job = {
  id: string; kind: SourceKind; phase: Phase; source?: string; unit?: string; configPath?: string;
  steps: Step[]; checks: string[]; blockers: string[]; listeners: string[]; upstreams: string[];
  routes: string[]; probes?: Probe[]; changes?: { added: string[]; changed: string[]; removed: string[] }; listenerNames?: string[]; configFiles?: string[]; certificateReferences?: string[]; startup?: string; interruptionMs?: number; export?: string;
};
type Index = {
  jobs: Job[]; sources: { id: string; kind: SourceKind; unit?: string; config: string }[];
  registryError?: string;
};

export function MigrationPage() {
  const [index, setIndex] = useState<Index>();
  const [selected, select] = useState<Job>();
  const [form, setForm] = useState(false);
  const [kind, setKind] = useState<SourceKind>("nginx");
  const [source, setSource] = useState("");
  const [config, setConfig] = useState("");
  const [host, setHost] = useState("");
  const [listen, setListen] = useState("");
  const [probes, setProbes] = useState<Probe[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [ack, setAck] = useState(false);
  const [approveRollback, setApproveRollback] = useState(false);

  useLive(async (signal) => {
    try {
      if (selected) refreshSelected(await send<Job>(path(selected.id), { signal }));
      else setIndex(await send<Index>("/api/migration", { signal }));
      setError("");
    } catch (failure) {
      if (!signal.aborted) setError((failure as Error).message);
    }
  }, !form || !index, selected?.id);
  function refreshSelected(job: Job) { select((current) => current?.id === job.id ? job : current); }

  function openNew() {
    setKind("nginx");
    setSource("");
    setConfig("");
    setHost("");
    setListen("");
    setProbes([]);
    setAck(false);
    setApproveRollback(false);
    setError("");
    select(undefined);
    setForm(true);
  }

  function revise() {
    if (!selected) return;
    setKind(selected.kind);
    setSource(selected.source ?? "");
    setProbes(selected.probes?.length ? selected.probes : (selected.listenerNames ?? []).map((listener) => ({ listener, host: "", path: "/", status: 200 })));
    setAck(false);
    setApproveRollback(false);
    setError("");
    setForm(true);
  }

  async function preview(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setAck(false);
    setError("");
    try {
      const job = await send<Job>("/api/migration", {
        method: "POST", body: JSON.stringify({ kind, source: source || null, config: source ? "" : config, host, listen, probes }),
      });
      select(job);
      setForm(false);
    } catch (failure) {
      setError((failure as Error).message);
    } finally { setBusy(false); }
  }

  async function action(action: string) {
    if (!selected) return;
    setBusy(true);
    setError("");
    try {
      select(await send<Job>(path(selected.id) + "/" + action, { method: "POST" }));
      setAck(false);
      setApproveRollback(false);
    } catch (failure) {
      setError((failure as Error).message);
    } finally { setBusy(false); }
  }

  return <>
    <header className="top">
      <div><h1>Migration</h1><p className="lede">Import a proxy and verify the cutover.</p></div>
      <div className="job-actions">
        {(selected || form) && <IconButton icon="history" label="History" onClick={() => { select(undefined); setForm(false); setError(""); }} />}
        {!form && <button className="btn" onClick={openNew}><Icon name="add" /> New migration</button>}
      </div>
    </header>
    {error && <p className="error" role="alert">{error}</p>}
    {form ? <form className="card job-form" onSubmit={preview}>
      <div className="form-pair">
        <label><span>Source proxy</span><select value={kind} onChange={(e) => { setKind(e.target.value as SourceKind); setSource(""); }}>
          {Object.entries(SOURCES).map(([id, title]) => <option key={id} value={id}>{title}</option>)}
        </select></label>
        <label><span>Source instance</span><select value={source} onChange={(event) => setSource(event.target.value)}>
          <option value="">Paste or open a config export</option>
          {index?.sources.filter((item) => item.kind === kind).map((item) => <option value={item.id} key={item.id}>{item.id} · {item.unit || item.config}</option>)}
        </select></label>
      </div>
      {!source && <div className="job-form-field">
        <label htmlFor="migration-config"><span>Effective configuration</span></label>
        <input type="file" aria-label="Open effective configuration" onChange={async (event) => {
          const file = event.target.files?.[0];
          if (file && file.size <= 2 * 1024 * 1024) setConfig(await file.text());
          else if (file) setError("Choose a configuration smaller than 2 MiB.");
        }} />
        <textarea id="migration-config" className="mono" rows={9} value={config} onChange={(event) => setConfig(event.target.value)} required />
      </div>}
      {(kind === "tomcat" || kind === "traefik") && <div className="form-pair">
        <label><span>Pinghub listener address</span><input value={listen} onChange={(event) => setListen(event.target.value)} placeholder="127.0.0.1:8088" required={kind === "tomcat"} /></label>
        {kind === "tomcat" && <label><span>Route hostname</span><input value={host} onChange={(event) => setHost(event.target.value)} required /></label>}
      </div>}
      <fieldset className="job-probes">
        <legend>Verification probes</legend>
        {probes.map((item, index) => <div className="probe-row" key={index}>
          <label><span>Listener name</span><input value={item.listener} required onChange={(e) => updateProbe(index, { listener: e.target.value })} /></label>
          <label><span>Hostname</span><input value={item.host} required onChange={(e) => updateProbe(index, { host: e.target.value })} /></label>
          <label><span>Path</span><input value={item.path} required onChange={(e) => updateProbe(index, { path: e.target.value })} /></label>
          <label><span>Status</span><input type="number" min={item.stream === "websocket" ? 101 : 200} max={499} value={item.status} required onChange={(e) => updateProbe(index, { status: Number(e.target.value) })} /></label>
          <label><span>Protocol</span><select value={item.stream || ""} onChange={(e) => updateProbe(index, { stream: e.target.value || undefined, status: e.target.value === "websocket" ? 101 : 200 })}>
            <option value="">HTTP</option><option value="sse">SSE</option><option value="websocket">WebSocket</option>
          </select></label>
          {item.status >= 300 && item.status < 400 && <label><span>Redirect location</span><input value={item.location || ""} required onChange={(e) => updateProbe(index, { location: e.target.value })} /></label>}
          <IconButton icon="trash" label="Remove probe" onClick={() => setProbes(probes.filter((_, i) => i !== index))} />
        </div>)}
        <button className="btn ghost" type="button" disabled={probes.length === 64} onClick={() => setProbes([...probes, { listener: "listen-1", host: "", path: "/", status: 200 }])}><Icon name="add" /> Add probe</button>
      </fieldset>
      <button className="btn" disabled={busy}>{busy ? "Discovering…" : "Preview migration"}</button>
    </form> : selected ? <section className="job-layout">
      <article className="card">
        <div className="job-heading"><h2>{SOURCES[selected.kind]}</h2><span className="state-tag" data-state={selected.phase}>{PHASES[selected.phase]}</span></div>
        {selected.phase === "recoveryRequired" && <div className="warn" role="alert">
          <strong>Check traffic before retrying rollback</strong>
          <p>{selected.steps.at(-1)?.message}</p>
          <a href="#/diagnostics">Check active listeners</a>
        </div>}
        <dl className="job-summary">
          {selected.unit && <><dt>Service</dt><dd className="mono">{selected.unit}</dd></>}
          {selected.configPath && <><dt>Configuration</dt><dd className="mono">{selected.configPath}</dd></>}
          {selected.configFiles && selected.configFiles.length > 1 && <><dt>Included files</dt><dd className="mono">{selected.configFiles.join(", ")}</dd></>}
          {!!selected.certificateReferences?.length && <><dt>Source certificates</dt><dd className="mono">{selected.certificateReferences.join(", ")}</dd></>}
          <dt>Listeners</dt><dd>{selected.listeners.map((address, index) => (selected.listenerNames?.[index] ? selected.listenerNames[index] + " · " : "") + address).join(", ") || "—"}</dd>
          <dt>Upstreams</dt><dd>{selected.upstreams.join(", ") || "—"}</dd>
          <dt>Routes</dt><dd>{selected.routes.join(", ") || "—"}</dd>
          {selected.startup && <><dt>Source startup</dt><dd>{selected.startup} → disabled after verification</dd></>}
          {selected.interruptionMs !== null && selected.interruptionMs !== undefined && <><dt>Observed interruption</dt><dd>{selected.interruptionMs === 0 ? "None detected by the cutover probe" : Math.round(selected.interruptionMs) + " ms"}</dd></>}
        </dl>
        {!!selected.checks.length && <ul className="job-checks">{selected.checks.map((entry) => <li key={entry}>{entry}</li>)}</ul>}
        {!!selected.blockers.length && <div className="warn"><h3>Needs attention</h3><ul>{selected.blockers.map((entry) => <li key={entry}>{entry}</li>)}</ul></div>}
        {selected.changes && <details className="job-advanced"><summary>Configuration changes</summary>
          <ul>{selected.changes.added.map((change) => <li key={"add-" + change}>Add {change}</li>)}
          {selected.changes.changed.map((change) => <li key={"change-" + change}>Update {change}</li>)}
          {selected.changes.removed.map((change) => <li key={"remove-" + change}>Remove {change}</li>)}</ul>
        </details>}
        {(["reviewing", "failed", "blocked", "cancelled"].includes(selected.phase) || selected.export) && <div className="job-actions">
          {["reviewing", "failed", "blocked", "cancelled"].includes(selected.phase) && <button className="btn ghost" type="button" onClick={revise}>Revise preview</button>}
          {selected.export && <IconButton icon="download" label="Export YAML" onClick={() => download("pinghub-import.yaml", selected.export!)} />}
        </div>}
        {(selected.phase === "reviewing" || selected.phase === "staging") && <div className="job-actions">
          {selected.phase === "reviewing" && <>
            <label className="job-check"><input type="checkbox" checked={ack} onChange={(event) => setAck(event.target.checked)} />
              {selected.unit ? "I approve moving these listeners and retiring the selected proxy." : "I approve adding these routes to Pinghub."}
            </label>
            <button className="btn" disabled={busy || !ack} onClick={() => void action("start")}>Start migration</button>
          </>}
          <button className="btn ghost" disabled={busy} onClick={() => void action("cancel")}>Cancel</button>
        </div>}
        {(selected.phase === "successful" || selected.phase === "recoveryRequired") && <div className="job-actions">
          <label className="job-check"><input type="checkbox" checked={approveRollback} onChange={(event) => setApproveRollback(event.target.checked)} /> Restore the previous traffic configuration</label>
          <button className="btn ghost" disabled={busy || !approveRollback} onClick={() => void action("rollback")}>Roll back</button>
        </div>}
      </article>
      <article className="card"><h2>Activity</h2><JobTimeline steps={selected.steps.map((step) => ({ ...step, label: PHASES[step.phase] }))} /></article>
    </section> : <article className="card">
      <h2>History</h2>
      {index?.registryError && <p className="warn">{index.registryError}</p>}
      {!index?.jobs.length && <p className="sub">{index ? "No migrations yet." : "Reading history…"}</p>}
      <ul className="job-list">{index?.jobs.map((job) => <li key={job.id}>
        <button className="job-row" onClick={() => select(job)}>
          <span>{SOURCES[job.kind]}{job.unit && <small>{job.unit}</small>}</span>
          <span className="state-tag" data-state={job.phase}>{PHASES[job.phase]}</span>
        </button>
      </li>)}</ul>
    </article>}
  </>;

  function updateProbe(index: number, next: Partial<Probe>) {
    setProbes(probes.map((item, i) => i === index ? { ...item, ...next } : item));
  }
}

function path(id: string) { return "/api/migration/" + encodeURIComponent(id); }

export function JobTimeline({ steps }: { steps: { phase: string; atMillis: number; message: string; label: string }[] }) {
  return <ol className="job-timeline" aria-live="polite">
    {steps.map((step, i) => <li key={step.atMillis + "-" + i} data-state={step.phase}>
      <span><strong>{step.label}</strong><time>{new Date(step.atMillis).toLocaleTimeString()}</time></span>
      <p>{step.message}</p>
      {steps[i + 1] && <small>{(Math.max(0, steps[i + 1].atMillis - step.atMillis) / 1000).toFixed(1)} s</small>}
    </li>)}
  </ol>;
}

export function download(name: string, text: string) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  link.href = url;
  link.download = name;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1500);
}
