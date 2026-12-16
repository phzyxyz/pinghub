import { lazy, Suspense, useState, useEffect, type FormEvent } from "react";
import { Icon, IconButton, type IconName } from "../icons";
import { send } from "../api";
import { useLive } from "../live";
import { download, JobTimeline } from "./Migration";
import { Publisher } from "./Publisher";
import "./deployments.css";

const ServiceGroup = lazy(() => import("./ServiceGroup"));
const DockerDiscovery = lazy(() => import("./DockerDiscovery"));
type Engine = "docker" | "podman";
function versionLabel(recipe: string, tag: string) {
  if (recipe === "pgvector") {
    const match = /^(?:(.+)-)?pg(\d+)$/.exec(tag);
    if (match) return `PostgreSQL ${match[2]} + pgvector${match[1] ? " " + match[1] : ""}`;
  }
  if (recipe === "mysql") return `${tag} (${tag.startsWith("26.") ? "Innovation" : "LTS"})`;
  return tag;
}
type Recipe = { id: string; title: string; private: boolean; versions: string[]; repository: string; port: number; memory: number; summary: string };
type Listener = { entry: string[]; tls: boolean; policy: boolean; issuer?: string; resolver?: string; dns?: boolean;
  current?: { issuer: string; status: string; expires: number } };
type Spec = {
  certificateResolver?: string; acmeEmail?: string;
  recipe: string; version: string; engine: Engine; image?: string; existing?: string; hostname?: string;
  readiness?: string; hostPort?: number; memoryMib?: number; cpus?: number;
  containerPort?: number; environment?: Record<string,string>; command?: string[]; secretRefs?: string[];
  storagePath?: string; network?: string; graceSeconds?: number;
};
type Step = { atUnix: number; message: string; phase: string };
type Deployment = {
  listener?: Listener;
  name: string; spec: Spec; template: Recipe; phase: string; runtime: string; current?: Spec; events: Step[];
  generation: number; lastAction?: Step; pendingChanges: boolean; publisherEnabled: boolean; operation?: string;
  connection?: { network: string; address: string }; canArchive?: boolean; imagePolicy?: string;
  compose?: string; secrets?: string[]; healthy?: string; canRollback: boolean; retired: boolean;
};
type Summary = Pick<Deployment, "name" | "runtime" | "phase"> & {
  template: Pick<Recipe,"private" | "title">; updated?: number;
  spec: Pick<Spec,"hostname" | "existing" | "engine">;
};
const destinations = { sites: "Website", projects: "Processes", stacks: "Service group", discover: "Discovered container" };
type Related = { type: keyof typeof destinations; name: string; detail: number | string };
type Index = { issuers: {name: string; ca: string}[]; unreadable: number; catalog: Recipe[]; deployments: Summary[]; related: Related[]; executionEngine?: Engine; networks: string[]; network?: string };
type Preview = { external: boolean; private: boolean; inPlace: boolean; exportOnly: boolean; revision: string; listener?: Listener };
type Page = "home" | "new" | "connect" | "app" | "infra" | "discover" | "group" | "compose" | "form" | "detail";
const PHASES: Record<string,string> = {
  draft: "Draft", queued: "Queued", preparing: "Preparing", starting: "Checking readiness",
  healthy: "Readiness passed", reverting: "Reverting", failed: "Failed", recoveryRequired: "Recovery required",
  stopped: "Stopped", removed: "Removed", disconnected: "Disconnected", changing: "Working",
  inactive: "Inactive", deployed: "Deployed", unknown: "Check required", external: "External",
};
const ACTIVE = ["queued", "preparing", "starting", "reverting", "changing"];
const base = "/api/deployments";
const path = (name: string) => base + "/" + encodeURIComponent(name);
const start = (recipe: Recipe, engine?: Engine): Spec => ({
  recipe: recipe.id, version: recipe.versions[0], engine: engine || "docker",
  readiness: "/",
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

function issuerLabel(ca?: string) {
  switch (ca) {
    case "internal": return "Private CA · install its root on each client";
    case "letsencrypt": return "Let’s Encrypt · public ACME";
    case "letsencrypt-staging": return "Staging · test only";
    case "provided": return "Provided certificate";
    case "": case undefined: return "No automatic issuer";
    default: return "Custom ACME";
  }
}

function Trust({ listener }: { listener: Listener }) {
  const current = listener.current;
  return <>
    <dt>Certificate</dt><dd>{issuerLabel(listener.issuer)}
      {listener.issuer && listener.issuer !== "internal" && <small>{listener.dns ? " · DNS-01" : " · HTTP-01 needs public DNS and port 80"}</small>}
    </dd>
    <dt>Current state</dt><dd>{current ? [current.status, issuerLabel(current.issuer), current.expires && current.expires * 1000 < Date.now() ? "expired" : ""].filter(Boolean).join(" · ") : "No certificate recorded yet"} · <a href="#/certificates">Certificates</a></dd>
  </>;
}

function params() { return new URLSearchParams(location.hash.split("?")[1]); }
function step() {
  const id = params().get("task");
  if (id === "proxy") return "form";
  return (["new","connect","app","infra","discover","group","compose","form","detail"].includes(id || "") ? id : "home") as Page;
}

export function DeploymentsPage() {
  const [page, setPage] = useState<Page>(step);
  function go(next: Page, extra: Record<string,string> = {}, replace = false) {
    const url = "#/deployments" + (next === "home" ? "" : "?" + new URLSearchParams({ task: next, ...extra }));
    if (url !== location.hash) {
      if (replace) history.replaceState(null, "", url);
      else history.pushState(null, "", url);
    }
    setPage(next);
  }
  const [group, setGroup] = useState("");
  const [data, setData] = useState<Index>();
  const [item, select] = useState<Deployment>();
  const [spec, setSpec] = useState<Spec>();
  const [name, rename] = useState("");
  const [error, fail] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, show] = useState("");
  const [filter, setFilter] = useState("All");
  const [refresh, reload] = useState(0);

  useEffect(() => {
    if (!data) return;
    function navigate() {
      if (location.hash.split("?")[0] !== "#/deployments") return;
      const route = step();
      const query = params();
      const key = query.get("name");
      const proxy = query.get("task") === "proxy";
      setPage(route); show(""); fail("");
      if (route === "group") setGroup(key || "");
      if (route === "form" && !key) {
        const recipe = data!.catalog.find((r) => r.id === (proxy ? "image" : query.get("recipe")));
        if (!recipe) { go("home", {}, true); return; }
        select(undefined);
        rename(recipe.private ? recipe.id : "");
        setSpec({ ...start(recipe, data!.executionEngine), existing: proxy || query.has("external") ? "" : undefined });
      } else if (route === "detail" || route === "form") {
        if (!key || !/^[a-z][a-z0-9-]{0,39}$/.test(key)) { go("home", {}, true); return; }
        select(undefined); setSpec(undefined);
        const target = location.hash;
        void request(() => send<Deployment>(path(key)), (d) => {
          if (location.hash !== target) return;
          select(d); rename(key); if (route === "form") setSpec(d.spec);
        });
      }
    }
    navigate();
    window.addEventListener("hashchange", navigate);
    return () => window.removeEventListener("hashchange", navigate);
  }, [!!data]);

  useLive(async (signal) => {
    try {
      if (page === "detail" && item && data) {
        const d = await send<Deployment>(path(item.name), { signal });
        if (!signal.aborted) select((old) => old && old.generation <= d.generation ? d : old);
      } else {
        const index = await send<Index>(base + "?summary=true", { signal });
        if (!signal.aborted) setData(index);
      }
    } catch (e) { if (!signal.aborted) fail((e as Error).message); }
  }, !busy && (page === "home" || page === "detail" || !data), page + refresh + item?.name);

  function open(next: Page, extra: Record<string,string> = {}) { show(""); fail(""); select(undefined); setSpec(undefined); go(next, extra); }
  function choose(id: string, connection = false) {
    const r = data!.catalog.find((t) => t.id === id)!;
    open("form", { recipe: id, ...(connection ? {external:"1"} : {}) });
    rename(connection || !r.private ? "" : id);
    setSpec({ ...start(r, data?.executionEngine), existing: connection ? "" : undefined });
  }
  async function request<T,>(fn: () => Promise<T>, ok: (value:T) => void) {
    setBusy(true); fail(""); show("");
    try { ok(await fn()); } catch (e) { fail((e as Error).message); } finally { setBusy(false); }
  }
  function detail(d: Deployment) { select(d); go("detail", {name:d.name}, page === "form"); setSpec(undefined); }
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
  const quick = page === "form" && params().get("task") === "proxy";
  const records = data?.deployments || [];
  const related = (data?.related || []).filter((r) => filter === "All" ||
    (filter === "External" ? r.type === "discover" : filter === "Applications" && (r.type === "projects" || r.type === "stacks") || filter === "Websites" && r.type === "sites"));
  const hasInventory = records.length > 0 || !!data?.related.length;
  const visible = records.filter((d) => filter === "All" || (filter === "Infrastructure" ? d.template.private :
    filter === "Applications" ? !d.template.private && !d.spec.existing : filter === "External" && !!d.spec.existing));
  const actions = <div className="release-grid">
    <Choice label="Connect existing service" icon="branch" hint="Running endpoint or containers" click={() => open("connect")} />
    <Choice label="Deploy application" icon="box" hint="Image, worker or native process" click={() => open("app")} />
    <Choice label="Publish website" icon="image" hint="Static build or pipeline" click={() => location.hash = "/sites"} />
    <Choice label="Create database or cache" icon="database" hint="Private network and persistent data" click={() => open("infra")} />
  </div>;

  return <div className="releases">
    <header className="top">
      {quick ? <div><h1>Add reverse proxy</h1><p className="lede">Your app keeps running under its current owner. Pinghub manages its route.</p></div> :
      <div><h1>Deployments</h1><p className="lede">{data?.executionEngine ? "Managed engine · " + (data.executionEngine === "docker" ? "Docker" : "Podman") : "Connect services or export Compose"}</p></div>}
      {quick ? <a className="btn ghost" href="#/routes"><Icon name="back" /> Routes</a> : page === "home" ? <button className="btn" onClick={() => open("new")}><Icon name="add" /> New deployment</button> :
        <button className="btn ghost" disabled={busy} onClick={() => open("home")}><Icon name="back" /> All deployments</button>}
    </header>
    {error && <p role="alert" className="error">{error}</p>}
    {!data ? <p role="status">Reading inventory…</p> : <>
      {page === "home" && <>
        {data.unreadable > 0 && <p role="alert" className="error">Unreadable deployment records · {data.unreadable}. Check the data directory. The original files are unchanged.</p>}
        {!hasInventory && actions}
        {hasInventory && <article className="card">
          <div className="job-heading"><h2>Releases</h2>
            <select aria-label="Filter deployments" value={filter} onChange={(e) => setFilter(e.target.value)}>
              {["All","Applications","Infrastructure","External","Websites"].map((f) => <option key={f}>{f}</option>)}
            </select>
          </div>
          <ul className="job-list">{visible.map((d) => <li key={d.name}>
            <button className="release-row" disabled={busy} onClick={() => load(d)}>
              <span><strong>{d.name}</strong><small>{owner(d)} · {d.spec.existing ? "HTTP endpoint" : d.template.title}</small></span>
              <span>{d.spec.hostname || d.spec.existing || (d.template.private ? "Private" : "No public route")}</span>
              <span><b>{PHASES[d.runtime]}</b><small data-state={d.phase}>{PHASES[d.phase]}{d.updated && " · " + new Date(d.updated*1000).toLocaleDateString()}</small></span>
              <Icon name="next" />
            </button>
          </li>)}{related.map((r) => <li key={r.type + ":" + r.name}>
            <button className="release-row" onClick={() => {
              if (r.type === "discover") open("discover");
              else if (r.type === "stacks") { setGroup(r.name); open("group", {name:r.name}); }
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
        </nav>
      </>}
      {page === "new" && actions}
      {page === "connect" && <div className="release-grid">
        <Choice icon="branch" label="HTTP or HTTPS" hint="Route a running application" click={() => choose("image",true)} />
        <Choice icon="box" label="Container discovery" hint="Docker or Podman · preview routes" click={() => open("discover")} />
        <Choice icon="branch" label="Existing Compose project" hint="Connect selected services" click={() => open("compose")} />
      </div>}
      {page === "app" && <p className="hint">Already running the app? <a href="#/deployments?task=proxy">Connect it without moving it</a>. Use Processes for a prepared working directory or an image for containers.</p>}
      {page === "app" && <div className="release-grid">
        <Choice icon="box" label="Container image" hint="Any HTTP app · registry digest" click={() => choose("image")} />
        <Choice icon="terminal" label="Background worker" hint="Image without a route" click={() => choose("worker")} />
        <Choice icon="branch" label="Service group" hint="Native or Docker Compose services" click={() => { setGroup(""); open("group"); }} />
        <Choice icon="terminal" label="Framework commands" hint="FastAPI, Node.js or other prepared source" click={() => location.hash = "/projects?task=template"} />
        <Choice icon="rocket" label="Native process" hint="Run a prepared command" click={() => location.hash = "/projects"} />
      </div>}
      {page === "infra" && <>
        <div className="release-grid">{data.catalog.filter((r) => r.private && r.id !== "pgvector").map((r) =>
          <Choice key={r.id} label={r.title} hint={r.id === "postgres" ? "SQL · optional pgvector" : r.summary} icon="database" click={() => choose(r.id)} />)}</div>
      </>}
      {page === "group" && <Suspense fallback={<p>Loading group…</p>}><ServiceGroup name={group} close={() => open("home")} /></Suspense>}
      {page === "compose" && <ComposeRoute discover={() => open("discover")} />}
      {page === "discover" && <Suspense fallback={<p>Loading discovery…</p>}><DockerDiscovery /></Suspense>}
      {page === "form" && spec && <Plan key={name + ":" + (item?.generation || 0) + ":" + spec.recipe + String(spec.existing)} data={data} initial={spec} name={name} item={item}
        done={detail} cancel={() => quick ? location.hash = "/routes" : item ? detail(item) : open("home")} />}
      {page === "detail" && item && <Release item={item} data={data} busy={busy} result={result} action={action}
        reload={() => reload((i) => i+1)} edit={() => { fail(""); rename(item.name); setSpec(item.spec); go("form", {name:item.name}); }} />}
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
  const direct = params().get("task") === "proxy";
  const baseName = (spec.hostname || "").toLowerCase().replace(/[^a-z0-9-]+/g,"-").replace(/^[^a-z]+/,"").slice(0,40);
  let suggested = baseName;
  if (direct && baseName) {
    const taken = new Set(data.deployments.map(d => d.name));
    for (let i = 2; taken.has(suggested); i++) suggested = baseName.slice(0, 39 - String(i).length) + "-" + i;
  }
  const [manual, setManual] = useState(false);
  const planName = manual || !direct ? name : suggested;
  useEffect(() => {
    const back = () => { preview(undefined); fail(""); };
    window.addEventListener("popstate", back);
    return () => window.removeEventListener("popstate", back);
  }, []);
  const [busy, setBusy] = useState(false);
  const [error, fail] = useState("");
  const recipe = data.catalog.find((r) => r.id === spec.recipe) || item!.template;
  const external = item ? !!initial.existing : initial.existing !== undefined;
  const http = !recipe.private && spec.recipe !== "worker";
  const pg = ["postgres","pgvector"].includes(spec.recipe);
  const app = !external && !recipe.private;
  const engine = spec.engine === "docker" ? "Docker" : "Podman";
  const update = (fields: Partial<Spec>) => change((s) => ({ ...s, ...fields }));
  const pick = (id: string) => {
    const next = data.catalog.find((r) => r.id === id)!;
    change({ ...spec, ...start(next, spec.engine), image: undefined });
    if (!external && pg && (name === "postgres" || name === "pgvector")) rename(id);
  };
  const field = (title:string, key: "memoryMib" | "cpus" | "hostPort" | "containerPort" | "graceSeconds", fallback: number, min: number, max: number, step = 1) =>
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
      if (!external && config.engine !== data.executionEngine) { config.certificateResolver = ""; config.acmeEmail = ""; }
      const body = { name: planName, reviewedRevision: review?.revision, spec: config, generation: item?.generation, createOnly: !item };
      if (!review) {
        const target = location.hash;
        const result = await send<Preview>(base + "/preview-plan", { method: "POST", body: JSON.stringify(body) });
        if (location.hash === target) {
          history.pushState({ review:true }, "", location.href);
          preview(result);
        }
      } else {
        const launch = !item && (external || (!review.exportOnly && !!(recipe.repository || config.image)));
        done(await send<Deployment>(base, { method: "POST", body: JSON.stringify({ ...body, start:launch }) }));
      }
    } catch (e) { fail((e as Error).message); } finally { setBusy(false); }
  }
  return <form className="card job-form release-plan" onSubmit={submit}>
    {!direct && <h2>{external ? "Connect existing service" : recipe.title}</h2>}
    <fieldset disabled={busy || !!review} hidden={!!review}>
      {!direct && <div className="form-pair">
        <label><span>Name</span><input required pattern="[a-z][a-z0-9\-]*" maxLength={40} value={name} readOnly={!!item} onChange={(e) => rename(e.target.value)} /></label>
        {!item && pg && <label><span>PostgreSQL variant</span>
          <select value={spec.recipe} onChange={(e) => pick(e.target.value)}>{data.catalog.filter((r) => ["postgres","pgvector"].includes(r.id))
            .map((r) => <option value={r.id} key={r.id}>{r.title}</option>)}</select></label>}
        {recipe.private && <label><span>Version</span><select disabled={!!item?.current} value={spec.version} onChange={(e)=>update({version:e.target.value})}>
          {recipe.versions.map((v) => <option key={v} value={v}>{versionLabel(recipe.id, v)}</option>)}</select></label>}
      </div>}
      {external ? <>
        <label><span>Service URL</span><input required value={spec.existing || ""} placeholder="http://127.0.0.1:8000"
          onChange={(e) => update({existing:e.target.value})} /></label>
        <p className="hint">Use an address Pinghub can reach. In a container, 127.0.0.1 points to that container.</p>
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
      </>}
      {http && <>
        <div className="form-pair">
          <label><span>Route hostname</span><input required={direct} value={spec.hostname || ""} placeholder={direct ? "app.example.com" : "Optional · app.example.com"}
            onChange={(e) => update({hostname:e.target.value, ...(!e.target.value ? {certificateResolver:"", acmeEmail:""} : {})})} /></label>
          <label><span>Readiness path</span><input required value={spec.readiness ?? "/"} onChange={(e) => update({readiness:e.target.value})} /></label>
        </div>
        <p className="hint">Use /health if / returns 404. Pinghub checks for a 2xx or 3xx response before routing.</p>
        {(external || spec.engine === data.executionEngine) && (direct || spec.hostname) && <div className="form-pair">
          <label><span>HTTPS issuer</span>
            <select disabled={!spec.hostname} value={spec.certificateResolver || ""} onChange={(e) => update({certificateResolver:e.target.value, acmeEmail:""})}>
              <option value="">{item ? "Keep route settings" : data.issuers?.length ? "Default · " + issuerLabel(data.issuers[0].ca) : "Listener default"}</option>
              {data.issuers?.map((r) => <option key={r.name} value={r.name}>{r.name} · {issuerLabel(r.ca)}</option>)}
              {(!data.issuers?.some((r) => r.ca === "letsencrypt") || spec.certificateResolver === "@public") && <option value="@public">Set up Let’s Encrypt · public HTTPS</option>}
            </select>
          </label>
          {spec.certificateResolver === "@public" && <label><span>ACME account email</span><input type="email" required value={spec.acmeEmail || ""} onChange={(e) => update({acmeEmail:e.target.value})} />
            <small className="hint">Requires public DNS and inbound port 80. Applying requests issuance under the Let’s Encrypt terms.</small></label>}
        {direct && <label><span>Name</span><input required pattern="[a-z][a-z0-9\-]*" maxLength={40} value={planName} onChange={(e) => { setManual(true); rename(e.target.value); }} /></label>}
        </div>}
      </>}
      {!external && <details className="job-advanced"><summary>Advanced settings</summary>
        <div className="form-pair">
          {field("Memory limit (MiB)","memoryMib",recipe.memory,64,32768)}
          {field("CPU limit (cores)","cpus",1,0.25,32,0.25)}
          {http && !data.network && field("Loopback port","hostPort",Math.min(65535, recipe.port+10000),1024,65535)}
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
    {!external && <p className="hint">{engine} · {spec.memoryMib || recipe.memory} MiB · {spec.cpus || 1} CPU
      {spec.engine !== data.executionEngine && " · Export only"}</p>}
    {review && <section aria-label="Deployment preview">
      <h3>Review {planName}</h3>
      <dl className="job-summary">
        <dt>Owner</dt><dd>{external ? "External · Pinghub will not start or stop this service" : review.exportOnly ? "External · Compose export" : "Pinghub"}</dd>
        {!external && review.exportOnly && <><dt>Routing</dt><dd>Run the bundle with your own pipeline. Connect its endpoint or use discovery to add a route.</dd></>}
        <dt>Target</dt><dd>{spec.existing || spec.image || (recipe.repository ? recipe.repository + ":" + spec.version : "Draft · supply an image before deployment")}</dd>
        <dt>Traffic</dt><dd>{review.exportOnly ? "No route will be added" : review.listener ? [spec.hostname, review.listener.entry.join(", "),review.listener.tls ? "HTTPS" : "HTTP", review.listener.policy ? "Access policy" : "No access policy"].join(" · ") : "No public route"}</dd>
        {!review.exportOnly && review.listener?.tls && <Trust listener={review.listener} />}
        {http && !review.exportOnly && <><dt>Readiness</dt><dd>{spec.readiness}</dd></>}
        {!external && !review.exportOnly && <><dt>Updates</dt><dd>{review.inPlace ? "In place · interruption possible" : "Separate candidate · switch after readiness"}</dd></>}
      </dl>
    </section>}
    {error && <p role="alert" className="error">{error}</p>}
    <div className="job-actions">
      <button className="btn" disabled={busy}>{busy ? "Working…" : !review ? direct ? "Review route" : "Review deployment" : item ? "Save plan" : external ? "Connect service" :
        review.exportOnly ? "Prepare Compose" : app && !spec.image ? "Save draft" : "Deploy"}</button>
      {review && <button className="btn ghost" type="button" disabled={busy} onClick={() => history.back()}>Back to settings</button>}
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
  const exported = !active && !external && !managed && !!d.compose && (!!d.template.repository || !!d.spec.image);
  const recover = d.phase === "recoveryRequired";
  const enabled = (external || managed) && (external || !!d.template.repository || !!d.spec.image);
  const command = (id: string, label: string, style = "ghost") =>
    <button className={"btn " + style} type="button" disabled={locked} onClick={() => action(id)}>{label}</button>;
  return <div className="job-layout">
    <article className="card">
      <div className="job-heading"><h2>{d.name}</h2><span className="state-tag" data-state={d.runtime}>{exported ? "Compose ready" : PHASES[d.runtime]}</span></div>
      <dl className="job-summary">
        <dt>Ownership</dt><dd>{external ? "External · connection only" : active ? "Pinghub · " + owner(d) : owner(d) + " plan"}</dd>
        <dt>Service</dt><dd>{external ? "HTTP endpoint" : d.template.title}{!external && d.template.private && " · " + d.spec.version}</dd>
        {external && <><dt>Endpoint</dt><dd>{d.current?.existing || d.spec.existing}</dd></>}
        {d.current?.hostname && <><dt>Route</dt><dd>{d.current.hostname}{stopped || d.retired ? " · detached" : ""}</dd></>}
        {d.listener?.tls && <Trust listener={d.listener} />}
        {d.connection && <><dt>Network</dt><dd>{d.connection.network}</dd><dt>Service address</dt><dd>{d.connection.address}</dd></>}
        {d.healthy && <><dt>{stopped || d.retired ? "Saved image" : "Active image"}</dt><dd className="mono">{d.healthy}</dd></>}
        {d.pendingChanges && <><dt>Saved draft</dt><dd>{d.spec.existing || d.spec.image || d.spec.version} · {d.spec.hostname || "No public route"}</dd></>}
        {!external && d.imagePolicy && <><dt>Image policy</dt><dd>{d.imagePolicy}</dd></>}
        {!external && !!d.secrets?.length && <><dt>Secret names</dt><dd>{d.secrets.join(", ")}</dd></>}
        <dt>Last action</dt><dd data-state={d.lastAction?.phase}>{d.lastAction?.message || (exported ? "Export only · nothing started" : "Awaiting deployment")}</dd>
      </dl>
      {exported && <p className="hint">Review Compose, supply the listed credentials and run it with your own engine. No container or route was created here.</p>}
      {d.current?.hostname && !stopped && <a href="#/routes">View routing and TLS</a>}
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
