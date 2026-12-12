import { lazy, Suspense, useState, type FormEvent } from "react";
import { Icon, IconButton, type IconName } from "../icons";
import { send } from "../api";
import { useLive } from "../live";
import { download, JobTimeline } from "./Migration";
import { Publisher } from "./Publisher";
import "./deployments.css";

const DockerDiscovery = lazy(() => import("./DockerDiscovery"));
type Engine = "docker" | "podman";
type Recipe = { id: string; title: string; private: boolean; versions: string[]; repository: string; port: number; memory: number; summary: string };
type Spec = {
  recipe: string; version: string; engine: Engine; image?: string; existing?: string; hostname?: string;
  readiness?: string; hostPort?: number; memoryMib?: number; cpus?: number; workers?: number;
  containerPort?: number; environment?: Record<string,string>; command?: string[]; secretRefs?: string[];
  storagePath?: string; network?: string; graceSeconds?: number;
};
type Step = { atUnix: number; message: string; phase: string };
type Deployment = {
  name: string; spec: Spec; template: Recipe; phase: string; runtime: string; current?: Spec; events: Step[];
  generation: number; lastAction?: Step; pendingChanges: boolean; publisherEnabled: boolean; operation?: string;
  connection?: { network: string; address: string }; canArchive?: boolean; imagePolicy?: string;
  compose?: string; secrets?: string[]; healthy?: string; canRollback: boolean; retired: boolean;
};
type Summary = Pick<Deployment, "name" | "runtime" | "phase"> & {
  template: Pick<Recipe,"private" | "title">; updated?: number;
  spec: Pick<Spec,"hostname" | "existing" | "engine">;
};
const destinations = { sites: "Website", projects: "Processes", stacks: "Stack", discover: "Discovered container" };
type Related = { type: keyof typeof destinations; name: string; detail: number | string };
type Index = { catalog: Recipe[]; deployments: Summary[]; related: Related[]; executionEngine?: Engine; networks: string[]; network?: string };
type Preview = { external: boolean; private: boolean; inPlace: boolean; exportOnly: boolean; listener?: { entry: string[]; tls: boolean; policy: boolean } };
type Page = "home" | "new" | "connect" | "app" | "infra" | "discover" | "compose" | "form" | "detail";
const PHASES: Record<string,string> = {
  draft: "Draft", queued: "Queued", preparing: "Preparing", starting: "Checking readiness", reachable: "TCP reachable",
  healthy: "Readiness passed", reverting: "Reverting", failed: "Failed", recoveryRequired: "Recovery required",
  stopped: "Stopped", removed: "Removed", disconnected: "Disconnected", changing: "Working",
  inactive: "Inactive", deployed: "Deployed", unknown: "Check required", external: "External",
};
const ACTIVE = ["queued", "preparing", "starting", "reverting", "changing"];
const base = "/api/deployments";
const path = (name: string) => base + "/" + encodeURIComponent(name);
const start = (recipe: Recipe, engine?: Engine): Spec => ({
  recipe: recipe.id, version: recipe.versions[0], engine: engine || "docker",
  readiness: recipe.id === "streamlit" ? "/_stcore/health" : "/",
});
function Choice({ icon, label, hint, click }: { icon: IconName; label: string; hint: string; click: () => void }) {
  return <button className="recipe" type="button" onClick={click}>
    <span className="recipe-symbol"><Icon name={icon} /></span>
    <span className="recipe-name"><strong>{label}</strong><small>{hint}</small></span>
    <span className="recipe-open"><Icon name="next" /></span>
  </button>;
}
function owner(d: Deployment | Summary) {
  const spec = "current" in d && d.current || d.spec;
  return spec.existing ? "External" : (spec.engine === "docker" ? "Docker" : "Podman");
}

export function DeploymentsPage() {
  const [page, go] = useState<Page>("home");
  const [data, setData] = useState<Index>();
  const [item, select] = useState<Deployment>();
  const [spec, setSpec] = useState<Spec>();
  const [name, rename] = useState("");
  const [error, fail] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, show] = useState("");
  const [filter, setFilter] = useState("All");
  const [refresh, reload] = useState(0);

  useLive(async (signal) => {
    try {
      if (page === "detail" && item) {
        const d = await send<Deployment>(path(item.name), { signal });
        if (!signal.aborted) select((old) => old && old.generation <= d.generation ? d : old);
      } else {
        const index = await send<Index>(base + "?summary=true", { signal });
        if (!signal.aborted) setData(index);
      }
    } catch (e) { if (!signal.aborted) fail((e as Error).message); }
  }, !busy && (page === "home" || page === "detail" || !data), page + refresh + item?.name);

  function open(next: Page) { show(""); fail(""); select(undefined); setSpec(undefined); go(next); }
  function choose(id: string, connection = false) {
    const r = data!.catalog.find((t) => t.id === id)!;
    open("form");
    rename(connection || !r.private ? "" : id === "llama-cpp" ? "local-ai" : id);
    setSpec({ ...start(r, data?.executionEngine), existing: connection ? "" : undefined });
  }
  async function request<T,>(fn: () => Promise<T>, ok: (value:T) => void) {
    setBusy(true); fail(""); show("");
    try { ok(await fn()); } catch (e) { fail((e as Error).message); } finally { setBusy(false); }
  }
  function detail(d: Deployment) { select(d); go("detail"); setSpec(undefined); }
  function load(d: Summary) { void request(() => send<Deployment>(path(d.name)), detail); }

  function action(id: string) {
    if (!item) return;
    const prompts: Record<string,string> = {
      stop: "Detach traffic and stop this release?", restart: "Restart this release? Traffic will pause.",
      disconnect: "Detach the route and disconnect? The external service stays running.",
      remove: "Remove the runtime and its route? Named volumes will be retained.",
      rollback: "Restore the previous release? This does not reverse data changes.",
      archive: "Archive this inactive plan?", restore: "Restore the saved runtime with its retained data?",
      apply: item.current ? "Apply the reviewed plan to this release?" : "",
    };
    if (prompts[id] && !window.confirm(prompts[id])) return;
    const confirm = id === "purge" ? window.prompt("Permanently delete retained project volumes and credentials. Type " + item.name + " to confirm.") : "";
    if (id === "purge" && confirm !== item.name) return;
    const simple = ["apply","rollback","archive","check"].includes(id);
    void request(() => send<Deployment & {status?: string}>(path(item.name) + (simple ? "/" : "/actions/") + id,
      { method:"POST", headers: {"If-Match": '"' + item.generation + '"'}, body: simple ? undefined : JSON.stringify({ generation:item.generation, confirm }) }),
      (d) => {
        if (id === "archive") open("home");
        else if (id === "check") show((d.status || "") + " · " + new Date().toLocaleTimeString());
        else detail(d);
      });
  }
  const records = data?.deployments || [];
  const related = (data?.related || []).filter((r) => filter === "All" ||
    (filter === "External" ? r.type === "discover" : filter === "Applications" && r.type !== "sites" || filter === "Websites" && r.type === "sites"));
  const hasInventory = records.length > 0 || !!data?.related.length;
  const visible = records.filter((d) => filter === "All" || (filter === "Infrastructure" ? d.template.private :
    filter === "Applications" ? !d.template.private : filter === "External" && !!d.spec.existing));
  const actions = <div className="release-grid">
    <Choice label="Connect existing service" icon="branch" hint="Running endpoint or containers" click={() => open("connect")} />
    <Choice label="Deploy application" icon="box" hint="Image, worker or native process" click={() => open("app")} />
    <Choice label="Publish website" icon="image" hint="Static build or pipeline" click={() => location.hash = "/sites"} />
    <Choice label="Create infrastructure" icon="database" hint="Private database or cache" click={() => open("infra")} />
  </div>;

  return <div className="releases">
    <header className="top">
      <div><h1>Deployments</h1><p className="lede">{data?.executionEngine ? "Managed engine · " + (data.executionEngine === "docker" ? "Docker" : "Podman") : "Connect services or export Compose"}</p></div>
      {page === "home" ? <button className="btn" onClick={() => open("new")}><Icon name="add" /> New deployment</button> :
        <button className="btn ghost" disabled={busy} onClick={() => open("home")}><Icon name="back" /> All deployments</button>}
    </header>
    {error && <p role="alert" className="error">{error}</p>}
    {!data ? <p role="status">Reading inventory…</p> : <>
      {page === "home" && <>
        {!hasInventory && actions}
        {hasInventory && <article className="card">
          <div className="job-heading"><h2>Releases</h2>
            <select aria-label="Filter deployments" value={filter} onChange={(e) => setFilter(e.target.value)}>
              {["All","Applications","Infrastructure","External","Websites"].map((f) => <option key={f}>{f}</option>)}
            </select>
          </div>
          <ul className="job-list">{visible.map((d) => <li key={d.name}>
            <button className="release-row" disabled={busy} onClick={() => load(d)}>
              <span><strong>{d.name}</strong><small>{owner(d)} · {d.spec.existing && !d.template.private ? "HTTP endpoint" : d.template.title}</small></span>
              <span>{d.spec.hostname || d.spec.existing || (d.template.private ? "Private" : "No public route")}</span>
              <span><b>{PHASES[d.runtime]}</b><small data-state={d.phase}>{PHASES[d.phase]}{d.updated && " · " + new Date(d.updated*1000).toLocaleDateString()}</small></span>
              <Icon name="next" />
            </button>
          </li>)}{related.map((r) => <li key={r.type + ":" + r.name}>
            <button className="release-row" onClick={() => {
              if (r.type === "discover") open("discover");
              else location.hash = "/" + r.type;
            }}>
              <span><strong>{r.name}</strong><small>{destinations[r.type]}</small></span>
              <span>{typeof r.detail === "number" ? r.detail + (r.detail === 1 ? " service" : " services") : r.detail || "No public route"}</span>
              <span>{r.type === "discover" ? "External" : "Pinghub"}</span>
              <Icon name="next" />
            </button>
          </li>)}</ul>
          {!visible.length && !related.length && <p className="hint">No matching deployments.</p>}
        </article>}
        <nav className="release-links" aria-label="Related resources">
          <button onClick={() => open("discover")}><Icon name="branch" /> Container discovery</button>
          <a href="#/sites"><Icon name="image" /> Sites</a><a href="#/projects"><Icon name="terminal" /> Processes</a>
          <a href="#/stacks"><Icon name="box" /> Advanced stacks</a>
        </nav>
      </>}
      {page === "new" && actions}
      {page === "connect" && <div className="release-grid">
        <Choice icon="branch" label="HTTP or HTTPS" hint="Route a running application" click={() => choose("image",true)} />
        <Choice icon="box" label="Container discovery" hint="Docker or Podman · preview routes" click={() => open("discover")} />
        <Choice icon="database" label="Private endpoint" hint="TCP reachability only" click={() => choose("tcp-check",true)} />
        <Choice icon="terminal" label="Upstream pools" hint="Load balancing and health checks" click={() => location.hash = "/services"} />
        <Choice icon="tag" label="TLS tunnels" hint="Configure a TCP listener" click={() => location.hash = "/entrypoints"} />
      </div>}
      {page === "app" && <div className="release-grid">
        <Choice icon="box" label="Container image" hint="Any HTTP app · registry digest" click={() => choose("image")} />
        <Choice icon="terminal" label="Background worker" hint="Image without a route" click={() => choose("worker")} />
        <Choice icon="branch" label="Compose project" hint="Connect existing services" click={() => open("compose")} />
        <Choice icon="rocket" label="Native process" hint="Run a prepared command" click={() => location.hash = "/projects"} />
      </div>}
      {page === "infra" && <>
        <div className="release-grid">{data.catalog.filter((r) => r.private && !["pgvector","llama-cpp","tcp-check"].includes(r.id)).map((r) =>
          <Choice key={r.id} label={r.title} hint={r.id === "postgres" ? "SQL · optional pgvector" : r.summary} icon="database" click={() => choose(r.id)} />)}</div>
        <details className="job-advanced"><summary>Examples</summary>
          <Choice icon="box" label="Local inference demo" hint="Qwen2.5 0.5B · CPU only" click={() => choose("llama-cpp")} />
        </details>
      </>}
      {page === "compose" && <ComposeRoute discover={() => open("discover")} />}
      {page === "discover" && <Suspense fallback={<p>Loading discovery…</p>}><DockerDiscovery /></Suspense>}
      {page === "form" && spec && <Plan key={name + ":" + (item?.generation || 0)} data={data} initial={spec} name={name} item={item}
        done={detail} cancel={() => item ? detail(item) : open("home")} />}
      {page === "detail" && item && <Release item={item} data={data} busy={busy} result={result} action={action}
        reload={() => reload((i) => i+1)} edit={() => { fail(""); rename(item.name); setSpec(item.spec); go("form"); }} />}
    </>}
  </div>;
}

function Plan({data, initial, name: initialName, item, done, cancel}: {
  data: Index; initial: Spec; name: string; item?: Deployment; done: (d: Deployment) => void; cancel: () => void;
}) {
  const [spec, change] = useState(initial);
  const [name, rename] = useState(initialName);
  const [env, setEnv] = useState(Object.entries(spec.environment || {}).map(([k,v])=>k+"="+v).join("\n"));
  const [refs, setRefs] = useState(spec.secretRefs?.join(", ") || "");
  const [cmd, setCmd] = useState(spec.command?.join("\n") || "");
  const [review, preview] = useState<Preview>();
  const [busy, setBusy] = useState(false);
  const [error, fail] = useState("");
  const recipe = data.catalog.find((r) => r.id === spec.recipe) || item!.template;
  const external = item ? !!initial.existing : initial.existing !== undefined;
  const http = !recipe.private && spec.recipe !== "worker";
  const pg = ["postgres","pgvector"].includes(spec.recipe);
  const app = !external && !recipe.private;
  const demo = spec.recipe === "llama-cpp";
  const engine = spec.engine === "docker" ? "Docker" : "Podman";
  const update = (fields: Partial<Spec>) => change((s) => ({ ...s, ...fields }));
  const pick = (id: string) => {
    const next = data.catalog.find((r) => r.id === id)!;
    const preset = start(next,spec.engine);
    change({ ...spec, ...preset, containerPort: undefined, workers: undefined, image: undefined });
    if (!external && pg && (name === "postgres" || name === "pgvector")) rename(id);
  };
  const field = (title:string, key: "memoryMib" | "cpus" | "hostPort" | "workers" | "containerPort" | "graceSeconds", fallback: number, min: number, max: number, step = 1) =>
    <label><span>{title}</span><input type="number" value={spec[key] ?? ""} placeholder={String(fallback)} min={min} max={max} step={step}
      onChange={(e) => update({[key]: e.target.value ? Number(e.target.value) : undefined})} /></label>;
  async function submit(event: FormEvent) {
    event.preventDefault(); setBusy(true); fail("");
    try {
      const environment = Object.fromEntries(env.split("\n").filter(Boolean).map((line) => {
        const at = line.indexOf("=");
        if (at < 1) throw new Error("Use NAME=value on each environment line.");
        return [line.slice(0,at),line.slice(at+1)];
      }));
      const config = { ...spec, environment, secretRefs: refs.split(",").map((r) => r.trim()).filter(Boolean),
        command: cmd ? cmd.split("\n") : [], image: spec.image?.trim(), existing: spec.existing?.trim(), hostname: spec.hostname?.trim().toLowerCase() };
      if (external && !config.existing) throw new Error("Enter the running endpoint.");
      const body = { name, spec: config, generation: item?.generation, createOnly: !item };
      if (!review) {
        preview(await send<Preview>(base + "/preview-plan", { method: "POST", body: JSON.stringify(body) }));
      } else {
        const launch = !item && (external || (!review.exportOnly && !!(recipe.repository || config.image)));
        done(await send<Deployment>(base, { method: "POST", body: JSON.stringify({ ...body, start:launch }) }));
      }
    } catch (e) { fail((e as Error).message); } finally { setBusy(false); }
  }
  return <form className="card job-form release-plan" onSubmit={submit}>
    <div className="job-heading"><h2>{external ? recipe.private ? "Check private endpoint" : "Connect existing service" : recipe.title}</h2>
      {app && !["image","worker"].includes(spec.recipe) &&
        <a href={base + "/templates/" + spec.recipe + "/dockerfile"} download="Dockerfile" className="btn ghost"><Icon name="download" /> Dockerfile</a>}
    </div>
    <fieldset disabled={busy || !!review} hidden={!!review}>
      <div className="form-pair">
        <label><span>Name</span><input required pattern="[a-z][a-z0-9\-]*" maxLength={40} value={name} readOnly={!!item} onChange={(e) => rename(e.target.value)} /></label>
        {!item && recipe.private && !demo && (external || pg) && <label><span>{external ? "Service" : "PostgreSQL variant"}</span>
          <select value={spec.recipe} onChange={(e) => pick(e.target.value)}>{data.catalog.filter((r) => external ? r.private && r.id !== "llama-cpp" : ["postgres","pgvector"].includes(r.id))
            .map((r) => <option value={r.id} key={r.id}>{r.title}</option>)}</select></label>}
        {!external && recipe.private && !demo && <label><span>Version</span><select disabled={!!item?.current} value={spec.version} onChange={(e)=>update({version:e.target.value})}>
          {recipe.versions.map((v) => <option key={v}>{v}</option>)}</select></label>}
        {app && http && !item && <label><span>Optional defaults</span><select value={spec.recipe} onChange={(e) => pick(e.target.value)}>
          {data.catalog.filter((r) => !r.private && r.id !== "worker").map((r) => <option key={r.id} value={r.id}>{r.id === "image" ? "Custom HTTP service" : r.title}</option>)}
        </select></label>}
      </div>
      {external ? <>
        <label><span>{http ? "Service URL" : "Private service IP and port"}</span><input required value={spec.existing || ""} placeholder={http ? "http://127.0.0.1:8000" : "127.0.0.1:" + recipe.port}
          onChange={(e) => update({existing:e.target.value})} /></label>
        <p className="hint">{http ? "Your existing deployment tool keeps control of the application." : "This checks TCP reachability only. It does not verify credentials or create a public route."}</p>
      </> : <>
        <div className="form-pair">
          <label><span>Engine</span><select disabled={!!item?.current} value={spec.engine} onChange={(e) => update({engine:e.target.value as Engine})}>
            <option value="docker">Docker</option><option value="podman">Podman</option>
          </select></label>
          {app && http && field("Container port","containerPort",recipe.port,1,65535)}
        </div>
        {app && <label><span>Application image digest</span><input value={spec.image || ""} placeholder="registry.example.org/app@sha256:…" onChange={(e) => update({image:e.target.value})} />
          <small className="hint">The image supplies its runtime. Authenticate private registries on the engine host. Leave blank for a draft.</small></label>}
        {recipe.private && <p className="hint">Private network · persistent volume · no published port. Back up data separately.</p>}
        {spec.recipe === "pgvector" && <p className="hint">Enable the vector extension in each database that needs it.</p>}
        {demo && <p className="hint">Prototype · Qwen2.5 0.5B · 491 MB model download · CPU only</p>}
      </>}
      {http && <div className="form-pair">
        <label><span>Route hostname</span><input value={spec.hostname || ""} placeholder="Optional · app.example.com" onChange={(e) => update({hostname:e.target.value})} /></label>
        <label><span>Readiness path</span><input required value={spec.readiness ?? "/"} onChange={(e) => update({readiness:e.target.value})} /></label>
      </div>}
      {!external && <details className="job-advanced"><summary>Advanced settings</summary>
        <div className="form-pair">
          {field("Memory limit (MiB)","memoryMib",recipe.memory,64,32768)}
          {field("CPU limit (cores)","cpus",demo ? 2 : 1,0.25,32,0.25)}
          {http && !data.network && field("Loopback port","hostPort",Math.min(65535, recipe.port+10000),1024,65535)}
          {spec.recipe === "fastapi" && field("Workers · WEB_CONCURRENCY","workers",1,1,32)}
          {app && field("Shutdown grace (seconds)","graceSeconds",15,1,90)}
        </div>
        {app ? <>
          <div className="form-pair">
            <label><span>Environment · non-sensitive values</span><textarea rows={3} placeholder="LOG_LEVEL=info" value={env} onChange={(e) => setEnv(e.target.value)} /></label>
            <label><span>Command · one argument per line</span><textarea rows={3} value={cmd} placeholder={"node\nserver.js"} onChange={(e) => setCmd(e.target.value)} /></label>
          </div>
          <label><span>Secret references · comma separated</span><input placeholder="DATABASE_URL, API_KEY" value={refs} onChange={(e) => setRefs(e.target.value)} />
            <small>Supply values on the host as PINGHUB_SECRET_{name.replaceAll("-","_").toUpperCase() || "NAME"}_KEY</small></label>
          <div className="form-pair">
            <label><span>Persistent volume · container directory</span><input readOnly={!!item?.current} value={spec.storagePath || ""} placeholder="Optional · /data" onChange={(e) => update({storagePath:e.target.value})} /></label>
            <label><span>Additional private network</span><select value={spec.network || ""} onChange={(e) => update({network:e.target.value})}>
              <option value="">None</option>{data.networks.map((n) => <option key={n}>{n}</option>)}
            </select></label>
          </div>
        </> : <label><span>Image digest override</span><input placeholder={recipe.repository} value={spec.image || ""} onChange={(e) => update({image:e.target.value})} /></label>}
      </details>}
    </fieldset>
    {!external && <p className="hint">{engine} · {spec.memoryMib || recipe.memory} MiB · {spec.cpus || (demo ? 2 : 1)} CPU
      {spec.engine !== data.executionEngine && " · Export only"}</p>}
    {review && <section aria-label="Deployment preview">
      <h3>Review {name}</h3>
      <dl className="job-summary">
        <dt>Owner</dt><dd>{external ? "External · Pinghub will not start or stop this service" : review.exportOnly ? "External · Compose export" : "Pinghub"}</dd>
        {!external && review.exportOnly && <><dt>Routing</dt><dd>Run the bundle with your own pipeline. Connect its endpoint or use discovery to add a route.</dd></>}
        <dt>Target</dt><dd>{spec.existing || spec.image || (recipe.repository ? recipe.repository + ":" + spec.version : "Draft · supply an image before deployment")}</dd>
        <dt>Traffic</dt><dd>{review.exportOnly ? "No route will be added" : review.listener ? [spec.hostname, review.listener.entry.join(", "),review.listener.tls ? "HTTPS" : "HTTP", review.listener.policy ? "Access policy" : "No access policy"].join(" · ") : "No public route"}</dd>
        {http && <><dt>Readiness</dt><dd>{spec.readiness}</dd></>}
        {!external && !review.exportOnly && <><dt>Updates</dt><dd>{review.inPlace ? "In place · interruption possible" : "Separate candidate · switch after readiness"}</dd></>}
      </dl>
    </section>}
    {error && <p role="alert" className="error">{error}</p>}
    <div className="job-actions">
      <button className="btn" disabled={busy}>{busy ? "Working…" : !review ? "Review deployment" : item ? "Save plan" : external ? "Connect service" :
        review.exportOnly ? "Prepare Compose" : app && !spec.image ? "Save draft" : "Deploy"}</button>
      {review && <button className="btn ghost" type="button" disabled={busy} onClick={() => preview(undefined)}>Back to settings</button>}
      <button className="btn ghost" type="button" disabled={busy} onClick={cancel}>Cancel</button>
    </div>
  </form>;
}

function Release({item:d, data, action, busy, result, edit, reload}: { item: Deployment; data: Index; action: (id:string) => void;
  busy: boolean; result: string; edit: () => void; reload: () => void }) {
  const [bundle, toggle] = useState(false);
  const external = !!d.spec.existing;
  const active = !!d.current;
  const stopped = d.runtime === "stopped";
  const locked = busy || ACTIVE.includes(d.phase);
  const managed = d.spec.engine === data.executionEngine;
  const recover = d.phase === "recoveryRequired";
  const enabled = (external || managed) && (external || !!d.template.repository || !!d.spec.image);
  const command = (id: string, label: string, style = "ghost") =>
    <button className={"btn " + style} type="button" disabled={locked} onClick={() => action(id)}>{label}</button>;
  return <div className="job-layout">
    <article className="card">
      <div className="job-heading"><h2>{d.name}</h2><span className="state-tag" data-state={d.runtime}>{PHASES[d.runtime]}</span></div>
      <dl className="job-summary">
        <dt>Ownership</dt><dd>{external ? "External · connection only" : active ? "Pinghub · " + owner(d) : owner(d) + " plan"}</dd>
        <dt>Service</dt><dd>{external ? d.template.private ? "TCP endpoint" : "HTTP endpoint" : d.template.title}{!external && d.template.private && " · " + d.spec.version}</dd>
        {external && <><dt>Endpoint</dt><dd>{d.current?.existing || d.spec.existing}</dd></>}
        {d.current?.hostname && <><dt>Route</dt><dd>{d.current.hostname}{stopped || d.retired ? " · detached" : ""}</dd></>}
        {d.connection && <><dt>Network</dt><dd>{d.connection.network}</dd><dt>Service address</dt><dd>{d.connection.address}</dd></>}
        {d.healthy && <><dt>{stopped || d.retired ? "Saved image" : "Active image"}</dt><dd className="mono">{d.healthy}</dd></>}
        {d.pendingChanges && <><dt>Saved draft</dt><dd>{d.spec.existing || d.spec.image || d.spec.version} · {d.spec.hostname || "No public route"}</dd></>}
        {!external && d.imagePolicy && <><dt>Image policy</dt><dd>{d.imagePolicy}</dd></>}
        {!external && !!d.secrets?.length && <><dt>Secret names</dt><dd>{d.secrets.join(", ")}</dd></>}
        <dt>Last action</dt><dd data-state={d.lastAction?.phase}>{d.lastAction?.message || "Awaiting deployment"}</dd>
      </dl>
      {result && <p role="status" className="hint">{result}</p>}
      <div className="job-actions">
        {recover ? command(d.operation || "rollback", d.operation ? "Retry " + d.operation : "Recover", "") :
          d.retired ? managed && <>{command("restore","Restore runtime")}{command("purge","Delete retained data","danger")}</> : <>
            {enabled && !stopped && command("apply",external ? "Check and connect" : active ? "Redeploy" : "Deploy","")}
            {active && !stopped && command("check","Check health")}
            {!stopped && <button className="btn ghost" disabled={locked} onClick={edit}>Edit plan</button>}
            {active && managed && !external && (stopped ? command("start","Start","") : <>
              {command("restart","Restart")}{command("stop","Stop")}</>)}
            {d.canRollback && enabled && !stopped && command("rollback","Roll back")}
            {active && (external ? command("disconnect","Disconnect","danger") : managed && command("remove","Remove","danger"))}
            {d.canArchive && command("archive","Archive plan")}
          </>}
        {active && !d.retired && <a className="btn ghost" href={"#/workloads?deployment=" + encodeURIComponent(d.name)}>Metrics &amp; logs</a>}
        {d.compose && <button className="btn ghost" aria-expanded={bundle} onClick={() => toggle(!bundle)}>{bundle ? "Hide Compose" : "Review Compose"}</button>}
      </div>
      {bundle && d.compose && <>
        <pre className="code job-code">{d.compose}</pre>
        <button className="btn ghost" onClick={() => download("compose.yaml",d.compose!)}><Icon name="download" /> Download Compose</button>
      </>}
      {active && !d.template.private && !external && !d.retired &&
        <Publisher kind="apps" name={d.name} enabled={d.publisherEnabled} reload={reload} />}
    </article>
    <article className="card"><h2>Release history</h2><JobTimeline steps={d.events.map((s) => ({
      ...s, atMillis:s.atUnix*1000, label: PHASES[s.phase] || s.phase
    }))} /></article>
  </div>;
}

function ComposeRoute({discover}: {discover: () => void}) {
  const [service, setService] = useState("");
  const [hostname, setHostname] = useState("");
  const [network, setNetwork] = useState("");
  const [port, setPort] = useState(8080);
  const labels = { "pinghub.discovery":"true","pinghub.discovery.service":service,"pinghub.discovery.host":hostname,
    "pinghub.discovery.port":String(port), ...(network ? {"pinghub.discovery.network":network} : {}) };
  const content = JSON.stringify({ services: { [service]: { labels } } },null,2);
  return <form className="card job-form" onSubmit={(e) => { e.preventDefault(); download("compose.pinghub.yaml",content); }}>
    <h2>Connect a Compose project</h2>
    <p className="hint">Keep the original Compose file and pipeline. Include the generated override in your existing deployment, then preview the route in discovery.</p>
    <div className="form-pair">
      <label><span>Compose service</span><input required value={service} pattern="[a-z][a-z0-9\-]*" maxLength={40} onChange={(e) => setService(e.target.value)} /></label>
      <label><span>Route hostname</span><input required value={hostname} pattern="[a-zA-Z0-9.\-]+" onChange={(e) => setHostname(e.target.value)} /></label>
    </div>
    <div className="form-pair">
      <label><span>Container port</span><input type="number" min={1} max={65535} required value={port} onChange={(e) => setPort(Number(e.target.value))} /></label>
      <label><span>Approved bridge · optional</span><input value={network} pattern="[a-zA-Z0-9_.\-]+" onChange={(e) => setNetwork(e.target.value)} /></label>
    </div>
    <p className="hint">{network ? "Use an existing approved network with an unpublished port." : "Publish the selected port on loopback for discovery."}</p>
    <div className="job-actions"><button className="btn">Download override</button><button type="button" className="btn ghost" onClick={discover}>Container discovery</button></div>
  </form>;
}
