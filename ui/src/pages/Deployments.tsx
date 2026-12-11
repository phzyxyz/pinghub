import { Icon, IconButton } from "../icons";
import { lazy, Suspense, useState, type FormEvent } from "react";
import { send } from "../api";
import { useLive } from "../live";
import { download, JobTimeline } from "./Migration";

const DockerDiscovery = lazy(() => import("./DockerDiscovery"));

type Engine = "docker" | "podman";
const GROUPS = { ai: "AI services", apps: "Application templates", data: "Databases and queues", sites: "Static sites" } as const;
type Recipe = {
  id: string; title: string; group: keyof typeof GROUPS; summary: string; private: boolean;
  versions: string[]; repository: string; port: number; memory: number;
};
type Spec = {
  recipe: string; version: string; engine: Engine; image?: string; existing?: string;
  hostname?: string; readiness?: string; hostPort?: number; memoryMib?: number; cpus?: number; workers?: number; connectMongo?: boolean;
};
type Deployment = {
  name: string; spec: Spec; phase: string; events: { phase: string; atUnix: number; message: string }[];
  template?: Recipe; connection?: { network: string; address: string };
  canArchive?: boolean; imagePolicy?: string;
  compose?: string; secrets?: string[]; healthy?: string; canRollback: boolean;
};
type Index = { catalog: Recipe[]; deployments: Deployment[]; executionEngine?: Engine };
const PHASES: Record<string, string> = {
  draft: "Draft", queued: "Queued", preparing: "Preparing", starting: "Checking readiness",
  reachable: "TCP reachable", healthy: "Healthy", reverting: "Reverting", failed: "Failed", recoveryRequired: "Recovery required",
};
const ACTIVE = ["queued", "preparing", "starting", "reverting"];

export function DeploymentsPage() {
  const [index, setIndex] = useState<Index>();
  const [selected, select] = useState<Deployment>();
  const [name, setName] = useState("");
  const [spec, setSpec] = useState<Spec>();
  const [connection, setConnection] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [showBundle, setShowBundle] = useState(false);
  const [discovery, showDiscovery] = useState(false);

  const recipe = selected?.template || index?.catalog.find((item) => item.id === spec?.recipe);
  const managed = index?.executionEngine;
  const startNow = !!spec && !selected && (connection || (managed === spec.engine && !!(recipe?.repository || spec.image?.trim())));
  const localAI = recipe?.id === "llama-cpp";

  useLive(async (signal) => {
    try {
      if (selected) {
        const next = await send<Deployment>(path(selected.name), { signal });
        select((current) => current?.name === next.name ? next : current);
      } else {
        setIndex(await send<Index>("/api/deployments", { signal }));
      }
    } catch (failure) {
      if (!signal.aborted) setError((failure as Error).message);
    }
  }, !spec && !discovery, selected?.name);

  function choose(item: Recipe) {
    setError("");
    setName(item.repository ? (item.id === "llama-cpp" ? "local-ai" : item.id) : "");
    setSpec({
      recipe: item.id, version: item.versions[0], engine: managed || "docker",
      readiness: item.id === "streamlit" ? "/_stcore/health" : "/",
    });
    setConnection(false);
  }

  function update(fields: Partial<Spec>) { setSpec((value) => value ? { ...value, ...fields } : value); }

  function edit(deployment: Deployment) {
    setError("");
    setName(deployment.name);
    setSpec(deployment.spec);
    setConnection(!!deployment.spec.existing);
  }

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!spec) return;
    setBusy(true);
    setError("");
    try {
      const container = connection ? { ...spec, image: undefined, hostPort: undefined } : { ...spec, existing: undefined, image: spec.image?.trim() };
      select(await send<Deployment>("/api/deployments", {
        method: "POST", body: JSON.stringify({ name, spec: container, createOnly: !selected, start: startNow }),
      }));
      setSpec(undefined);
    } catch (failure) { setError((failure as Error).message); }
    finally { setBusy(false); }
  }

  async function apply(action: "apply" | "rollback") {
    if (!selected) return;
    setBusy(true);
    setError("");
    try { select(await send<Deployment>(path(selected.name) + "/" + action, { method: "POST" })); }
    catch (failure) { setError((failure as Error).message); }
    finally { setBusy(false); }
  }

  async function downloadBuild(url: string) {
    try {
      const response = await fetch(url + "/dockerfile");
      if (!response.ok) throw new Error("Could not generate the application build recipe.");
      download("Dockerfile", await response.text());
    } catch (failure) { setError((failure as Error).message); }
  }

  function overview() {
    select(undefined);
    setSpec(undefined);
    setError("");
    setShowBundle(false);
  }

  return <>
    <header className="top">
      <div><h1>Deployments</h1><p className="lede">{managed ? "Managed engine · " + engineLabel(managed) : "Export Compose or connect a service."}</p></div>
      {discovery ? <IconButton icon="back" label="Catalog" onClick={() => showDiscovery(false)} /> :
        selected || spec ? <IconButton icon="back" label="Catalog" disabled={busy} onClick={overview} /> :
        <button type="button" className="btn ghost" onClick={() => showDiscovery(true)}>Container discovery</button>}
    </header>
    {discovery ? <Suspense fallback={<p className="sub" role="status">Opening discovery…</p>}><DockerDiscovery /></Suspense> : <>
    {error && <p className="error" role="alert">{error}</p>}
    {spec && recipe ? <form className="card job-form" onSubmit={save}>
      <div className="job-heading">
        <div><h2>{recipe.title}</h2><p className="lede">{recipe.summary}</p></div>
        {!recipe.repository && !connection && <IconButton icon="download" label="Download Dockerfile"
          onClick={() => void downloadBuild(selected ? path(selected.name) : "/api/deployments/templates/" + recipe.id)} />}
      </div>
      <fieldset className="choice-row">
        <legend>Setup</legend>
        <label className="job-check"><input type="radio" name="setup" checked={!connection} onChange={() => setConnection(false)} /> Deploy a container</label>
        <label className="job-check"><input type="radio" name="setup" checked={connection} onChange={() => setConnection(true)} /> Connect an existing service</label>
      </fieldset>
      <div className="form-pair">
        <label><span>Name</span><input value={name} onChange={(e) => setName(e.target.value)} pattern="[a-z][a-z0-9\-]*" maxLength={40} required readOnly={!!selected} /></label>
        {!connection && (!recipe.repository || recipe.versions.length > 1) &&
          <label><span>{recipe.repository ? "Version" : "Runtime version"}</span><select value={spec.version} onChange={(e) => update({ version: e.target.value })}>
            {recipe.versions.map((version) => <option key={version}>{version}</option>)}
          </select></label>}
      </div>
      {connection ? <label><span>{recipe.private ? "Private service IP and port" : "Service URL"}</span><input value={spec.existing || ""} onChange={(e) => update({ existing: e.target.value })} required placeholder={recipe.private ? "127.0.0.1:" + recipe.port : "http://127.0.0.1:" + recipe.port} /></label> :
        !recipe.repository && <label><span>Application image digest</span><input value={spec.image || ""} onChange={(e) => update({ image: e.target.value })} placeholder="registry.example.org/app@sha256:…" />
          <small className="sub">Build from your project with the Dockerfile above or use an image from your registry.</small>
        </label>}
      {!recipe.private && <label><span>Route hostname</span><input value={spec.hostname || ""} onChange={(e) => update({ hostname: e.target.value })} placeholder="app.example.com" /></label>}
      {!connection && recipe.private && <p className="sub">
        {localAI ? "Private network · Qwen2.5 0.5B · 491 MB model download · CPU only" : "Private network and persistent storage"}
      </p>}
      {(!connection || !recipe.private) && <details className="job-advanced">
        <summary>Advanced settings</summary>
        {!recipe.private && <label><span>Readiness path</span><input value={spec.readiness ?? "/"} onChange={(e) => update({ readiness: e.target.value })} required /></label>}
        {!connection && <div className="form-pair">
          <label><span>Container engine</span><select value={spec.engine} onChange={(e) => update({ engine: e.target.value as Engine })}>
            <option value="docker">Docker</option><option value="podman">Podman</option>
          </select></label>
          {!!recipe.repository && <label><span>Image digest override</span><input value={spec.image || ""} onChange={(e) => update({ image: e.target.value })} placeholder={recipe.repository} /></label>}
        </div>}
        {!connection && <div className="form-pair">
          <label><span>Memory limit (MiB)</span><input type="number" value={spec.memoryMib || ""} onChange={(e) => update({ memoryMib: number(e.target.value) })} placeholder={String(recipe.memory)} min={64} max={32768} /></label>
          <label><span>CPU limit (cores)</span><input type="number" value={spec.cpus || ""} onChange={(e) => update({ cpus: number(e.target.value) })} placeholder={localAI ? "2" : "1"} min="0.25" step="0.25" max="32" /></label>
          {!recipe.private && <label><span>Loopback port</span><input type="number" value={spec.hostPort || ""} onChange={(e) => update({ hostPort: number(e.target.value) })} placeholder={String(recipe.port + 10000)} min={1024} max={65535} /></label>}
          {recipe.id === "fastapi" && <label><span>Workers</span><input type="number" value={spec.workers || ""} onChange={(e) => update({ workers: number(e.target.value) })} placeholder="1" min={1} max={32} /></label>}
        </div>}
        {!connection && ["mern", "mean"].includes(recipe.id) && <label className="job-check"><input type="checkbox" checked={!!spec.connectMongo} onChange={(e) => update({ connectMongo: e.target.checked })} /> Connect to MongoDB through the host secret</label>}
      </details>}
      {!connection && <p className="sub">
        {engineLabel(spec.engine)} · {spec.memoryMib || recipe.memory} MiB · {spec.cpus || (localAI ? 2 : 1)} CPU
        {recipe.private ? " · No published ports. Rollback preserves the volume and does not undo data changes."
          : " · " + (spec.hostPort ? "Loopback port " + spec.hostPort : "Private backend") + (spec.hostname ? " · Routed after readiness" : "")}
        {spec.engine !== managed && " · Export only. No managed provider selected for this engine."}
      </p>}
      <div className="job-actions">
        <button className="btn" disabled={busy}>
          {busy ? "Submitting…" : startNow ? (connection ? "Connect service" : "Deploy") : "Review deployment"}
        </button>
        <button className="btn ghost" type="button" disabled={busy} onClick={() => { setError(""); setSpec(undefined); }}>Cancel</button>
      </div>
    </form> : selected ? <div className="job-layout">
      <article className="card">
        <div className="job-heading"><h2>{selected.name}</h2><span className="state-tag" data-state={selected.phase}>{PHASES[selected.phase] || selected.phase}</span></div>
        <dl className="job-summary">
          <dt>Template</dt><dd>{selected.template?.title || selected.spec.recipe}</dd>
          <dt>Version</dt><dd>{selected.spec.version}</dd>
          <dt>{selected.spec.existing ? "Existing endpoint" : "Engine"}</dt><dd>{selected.spec.existing || engineLabel(selected.spec.engine)}</dd>
          {selected.spec.hostname && <><dt>Hostname</dt><dd>{selected.spec.hostname}</dd></>}
          {selected.connection && <>
            <dt>Private network</dt><dd className="mono">{selected.connection.network}</dd>
            <dt>Service address</dt><dd className="mono">{selected.connection.address}</dd>
          </>}
          {!!selected.secrets?.length && <><dt>Secret names</dt><dd className="mono">{selected.secrets.join(", ")}</dd></>}
          {selected.imagePolicy && <><dt>Image selection</dt><dd>{selected.imagePolicy}</dd></>}
          {selected.healthy && <><dt>Active image</dt><dd className="mono">{selected.healthy}</dd></>}
        </dl>
        <div className="job-actions">
          {(selected.spec.existing || selected.spec.engine === managed) && selected.phase !== "recoveryRequired" &&
            <button className="btn" onClick={() => void apply("apply")} disabled={busy || ACTIVE.includes(selected.phase)}>{selected.spec.existing ? "Connect service" : "Deploy"}</button>}
          <button className="btn ghost" disabled={busy || ACTIVE.includes(selected.phase) || selected.phase === "recoveryRequired"} onClick={() => edit(selected)}>Edit plan</button>
          {selected.compose && <button className="btn ghost" aria-expanded={showBundle} onClick={() => setShowBundle(!showBundle)}>{showBundle ? "Hide Compose" : "Review Compose"}</button>}
          {!selected.spec.existing && selected.template?.repository === "" &&
            <IconButton icon="download" label="Download Dockerfile" onClick={() => void downloadBuild(path(selected.name))} />}
          {selected.canArchive && <button className="btn ghost" disabled={busy} onClick={async () => {
            if (!window.confirm("Archive this inactive plan? Data volumes are retained.")) return;
            setBusy(true);
            try { await send(path(selected.name) + "/archive", { method: "POST" }); select(undefined); }
            catch (failure) { setError((failure as Error).message); }
            finally { setBusy(false); }
          }}>Archive plan</button>}
          {selected.canRollback && <button className="btn ghost" disabled={busy || ACTIVE.includes(selected.phase)} onClick={() => { if (window.confirm(`Restore the previous revision of ${selected.name}?`)) void apply("rollback"); }}>Restore previous revision</button>}
        </div>
        {showBundle && selected.compose && <>
          <pre className="code job-code">{selected.compose}</pre>
          <button className="btn ghost" onClick={() => download("compose.yaml", selected.compose!)}><Icon name="download" /> Download Compose</button>
        </>}
      </article>
      <article className="card"><h2>Activity</h2><JobTimeline steps={selected.events.map((event) => ({
        ...event, atMillis: event.atUnix * 1000, label: PHASES[event.phase] || event.phase,
      }))} /></article>
    </div> : <>
      {!index && <p className="sub">Loading deployment catalog…</p>}
      {!!index?.deployments.length && <article className="card"><h2>Existing deployments</h2><ul className="job-list">
        {index.deployments.map((deployment) => <li key={deployment.name}><button className="job-row" onClick={() => select(deployment)}>
          <span>{deployment.name}<small>{deployment.template?.title || deployment.spec.recipe}</small></span>
          <span className="state-tag" data-state={deployment.phase}>{PHASES[deployment.phase] || deployment.phase}</span>
        </button></li>)}
      </ul></article>}
      {index && <div className="recipe-catalog">
        {Object.entries(GROUPS).map(([group, label]) => <section key={group}>
          <h2>{label}</h2>
          <div className="recipe-grid">{index.catalog.filter((item) => item.group === group).map((item) => <button className="recipe" key={item.id} onClick={() => choose(item)}>
            <span className="recipe-symbol"><Icon name={item.id === "llama-cpp" ? "box" : item.private ? "database" : group === "sites" ? "image" : "terminal"} /></span>
            <span className="recipe-name"><strong>{item.title}</strong><small>{item.summary}</small></span>
            <span className="recipe-open"><Icon name="next" /></span>
          </button>)}</div>
        </section>)}
      </div>}
    </>}
    </>}
  </>;
}

function path(name: string) { return "/api/deployments/" + encodeURIComponent(name); }
function engineLabel(engine: Engine) { return engine === "docker" ? "Docker" : "Podman"; }
function number(raw: string) { return raw === "" ? undefined : Number(raw); }
