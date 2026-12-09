import { Icon, IconButton } from "../icons";
import { useState, type FormEvent } from "react";
import { send } from "../api";
import { useLive } from "../live";
import { download, JobTimeline } from "./Migration";

type Engine = "docker" | "podman";
type Recipe = { id: string; title: string; workload: "http" | "static" | "database"; versions: string[]; repository: string; port: number; memory: number };
type Spec = {
  recipe: string; version: string; engine: Engine; image?: string; existing?: string;
  hostname?: string; readiness?: string; hostPort?: number; memoryMib?: number; cpus?: number; workers?: number; connectMongo?: boolean;
};
type Deployment = {
  name: string; spec: Spec; phase: string; events: { phase: string; atUnix: number; message: string }[];
  compose?: string; secrets?: string[]; healthy?: string; canRollback: boolean;
};
type Index = { catalog: Recipe[]; deployments: Deployment[]; executionEngine?: Engine };
const PHASES: Record<string, string> = {
  draft: "Draft", queued: "Queued", preparing: "Preparing", starting: "Checking readiness",
  healthy: "Healthy", reverting: "Reverting", failed: "Failed", recoveryRequired: "Recovery required",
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

  const recipe = index?.catalog.find((item) => item.id === spec?.recipe);
  const managed = index?.executionEngine;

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
  }, !spec, selected?.name);

  function choose(item: Recipe) {
    setName("");
    setSpec({ recipe: item.id, version: item.versions[0], engine: managed || "docker", readiness: "/" });
    setConnection(false);
  }

  function update(fields: Partial<Spec>) { setSpec((value) => value ? { ...value, ...fields } : value); }

  function edit(deployment: Deployment) {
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
      const container = connection ? { ...spec, image: undefined, hostPort: undefined, existing: spec.existing } : { ...spec, existing: undefined };
      select(await send<Deployment>("/api/deployments", { method: "POST", body: JSON.stringify({ name, spec: container }) }));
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

  async function downloadBuild() {
    if (!selected) return;
    try {
      const response = await fetch(path(selected.name) + "/dockerfile");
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
      {(selected || spec) && <IconButton icon="back" label="Catalog" onClick={overview} />}
    </header>
    {error && <p className="error" role="alert">{error}</p>}
    {spec && recipe ? <form className="card job-form" onSubmit={save}>
      <h2>{recipe.title}</h2>
      <fieldset className="choice-row">
        <legend>Setup</legend>
        <label className="job-check"><input type="radio" name="setup" checked={!connection} onChange={() => setConnection(false)} /> Deploy a container</label>
        <label className="job-check"><input type="radio" name="setup" checked={connection} onChange={() => setConnection(true)} /> Connect an existing service</label>
      </fieldset>
      <div className="form-pair">
        <label><span>Name</span><input value={name} onChange={(e) => setName(e.target.value)} pattern="[a-z][a-z0-9\-]*" maxLength={40} required readOnly={!!selected} /></label>
        <label><span>{recipe.workload === "database" ? "Database version" : "Runtime version"}</span><select value={spec.version} onChange={(e) => update({ version: e.target.value })}>
          {recipe.versions.map((version) => <option key={version}>{version}</option>)}
        </select></label>
      </div>
      {connection ? <label><span>{recipe.workload === "database" ? "Private database address" : "Service URL"}</span><input value={spec.existing || ""} onChange={(e) => update({ existing: e.target.value })} required placeholder={recipe.workload === "database" ? "127.0.0.1:" + recipe.port : "http://127.0.0.1:" + recipe.port} /></label> :
        <div className="form-pair">
          <label><span>Container engine</span><select value={spec.engine} onChange={(e) => update({ engine: e.target.value as Engine })}>
            <option value="docker">Docker</option><option value="podman">Podman</option>
          </select></label>
          <label><span>{recipe.repository ? "Image digest override" : "Lockfile-built image digest"}</span><input value={spec.image || ""} onChange={(e) => update({ image: e.target.value })} placeholder={recipe.repository || "registry.example.org/app@sha256:…"} /></label>
        </div>}
      {recipe.workload !== "database" && <div className="form-pair">
        <label><span>Route hostname</span><input value={spec.hostname || ""} onChange={(e) => update({ hostname: e.target.value })} placeholder="app.example.com" /></label>
        <label><span>Readiness path</span><input value={spec.readiness || "/"} onChange={(e) => update({ readiness: e.target.value })} required /></label>
      </div>}
      {!connection && <details className="job-advanced">
        <summary>Advanced settings</summary>
        <div className="form-pair">
          <label><span>Memory limit (MiB)</span><input type="number" value={spec.memoryMib || ""} onChange={(e) => update({ memoryMib: number(e.target.value) })} placeholder={String(recipe.memory)} min={64} max={32768} /></label>
          <label><span>CPU limit (cores)</span><input type="number" value={spec.cpus || ""} onChange={(e) => update({ cpus: number(e.target.value) })} placeholder="1" min="0.25" step="0.25" max="32" /></label>
          {recipe.workload !== "database" && <label><span>Loopback port</span><input type="number" value={spec.hostPort || ""} onChange={(e) => update({ hostPort: number(e.target.value) })} placeholder={String(recipe.port + 10000)} min={1024} max={65535} /></label>}
          {recipe.id === "fastapi" && <label><span>Workers</span><input type="number" value={spec.workers || ""} onChange={(e) => update({ workers: number(e.target.value) })} placeholder="1" min={1} max={32} /></label>}
        </div>
        {["mern", "mean"].includes(recipe.id) && <label className="job-check"><input type="checkbox" checked={!!spec.connectMongo} onChange={(e) => update({ connectMongo: e.target.checked })} /> Connect to MongoDB through the host secret</label>}
      </details>}
      <div className="job-actions">
        <button className="btn" disabled={busy}>{busy ? "Saving…" : "Review deployment"}</button>
        <button className="btn ghost" type="button" onClick={() => setSpec(undefined)}>Cancel</button>
      </div>
    </form> : selected ? <div className="job-layout">
      <article className="card">
        <div className="job-heading"><h2>{selected.name}</h2><span className="state-tag" data-state={selected.phase}>{PHASES[selected.phase] || selected.phase}</span></div>
        <dl className="job-summary">
          <dt>Template</dt><dd>{index?.catalog.find((item) => item.id === selected.spec.recipe)?.title || selected.spec.recipe}</dd>
          <dt>Version</dt><dd>{selected.spec.version}</dd>
          <dt>{selected.spec.existing ? "Existing endpoint" : "Engine"}</dt><dd>{selected.spec.existing || engineLabel(selected.spec.engine)}</dd>
          {selected.spec.hostname && <><dt>Hostname</dt><dd>{selected.spec.hostname}</dd></>}
          {!!selected.secrets?.length && <><dt>Secret names</dt><dd className="mono">{selected.secrets.join(", ")}</dd></>}
          {selected.healthy && <><dt>Active image</dt><dd className="mono">{selected.healthy}</dd></>}
        </dl>
        <div className="job-actions">
          {(selected.spec.existing || selected.spec.engine === managed) && selected.phase !== "recoveryRequired" &&
            <button className="btn" onClick={() => void apply("apply")} disabled={busy || ACTIVE.includes(selected.phase)}>{selected.spec.existing ? "Connect service" : "Deploy"}</button>}
          <button className="btn ghost" disabled={busy || ACTIVE.includes(selected.phase) || selected.phase === "recoveryRequired"} onClick={() => edit(selected)}>Edit plan</button>
          {selected.compose && <button className="btn ghost" aria-expanded={showBundle} onClick={() => setShowBundle(!showBundle)}>{showBundle ? "Hide Compose" : "Review Compose"}</button>}
          {!selected.spec.existing && index?.catalog.find((item) => item.id === selected.spec.recipe)?.repository === "" &&
            <IconButton icon="download" label="Download Dockerfile" onClick={() => void downloadBuild()} />}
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
          <span>{deployment.name}<small>{index.catalog.find((item) => item.id === deployment.spec.recipe)?.title}</small></span>
          <span className="state-tag" data-state={deployment.phase}>{PHASES[deployment.phase] || deployment.phase}</span>
        </button></li>)}
      </ul></article>}
      {index && <section className="recipe-catalog">
        {(["static", "http", "database"] as const).map((type) => <div key={type}>
          <h2>{type === "static" ? "Static sites" : type === "http" ? "Applications" : "Databases"}</h2>
          <div className="recipe-grid">{index.catalog.filter((item) => item.workload === type).map((item) => <button className="recipe" key={item.id} onClick={() => choose(item)}>
            <span className="recipe-symbol"><Icon name={type === "database" ? "database" : type === "static" ? "image" : "terminal"} /></span>
            <span className="recipe-name"><strong>{item.title}</strong><small>{item.versions.join(" / ")}</small></span>
            <span className="recipe-open"><Icon name="next" /></span>
          </button>)}</div>
        </div>)}
      </section>}
    </>}
  </>;
}

function path(name: string) { return "/api/deployments/" + encodeURIComponent(name); }
function engineLabel(engine: Engine) { return engine === "docker" ? "Docker" : "Podman"; }
function number(raw: string) { return raw === "" ? undefined : Number(raw); }
