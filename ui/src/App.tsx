import { ListenerProtection, ProtectionSettings } from "./pages/ProtectionControls";
import { Children, lazy, Suspense, useEffect, useId, useRef, useState, type ReactNode } from "react";
import {
  api,
  type AccessEvent,
  type Certificate,
  type ConfigDiff,
  type ConfigView,
  type ExplainView,
  type EntryPoint,
  type HistoryItem,
  type Middleware,
  type PingConfig,
  type Router,
  type Service,
  type Session,
  type SourceOverride,
} from "./api";
const FilesPage = lazy(() => import("./pages/Files").then((page) => ({ default: page.FilesPage })));
const ImagesPage = lazy(() => import("./pages/Images").then((page) => ({ default: page.ImagesPage })));
import { SystemPage } from "./pages/System";
import { useLiveEvents } from "./live";
import { Icon, IconButton } from "./icons";
const ProjectsPage = lazy(() => import("./pages/Projects").then((page) => ({ default: page.ProjectsPage })));
const QuotasPage = lazy(() => import("./pages/Quotas").then((page) => ({ default: page.QuotasPage })));
const SitesPage = lazy(() => import("./pages/Sites").then((page) => ({ default: page.SitesPage })));
const StoragePage = lazy(() => import("./pages/Storage").then((page) => ({ default: page.StoragePage })));

const InsightsPage = lazy(() => import("./pages/Insights").then((page) => ({ default: page.InsightsPage })));
const PipelinesPage = lazy(() => import("./pages/Pipelines").then((page) => ({ default: page.PipelinesPage })));
const MigrationPage = lazy(() => import("./pages/Migration").then((page) => ({ default: page.MigrationPage })));
const DeploymentsPage = lazy(() => import("./pages/Deployments").then((page) => ({ default: page.DeploymentsPage })));
const WorkloadsPage = lazy(() => import("./pages/Workloads").then((page) => ({ default: page.WorkloadsPage })));
const PluginsPage = lazy(() => import("./pages/Plugins"));
const DiagnosticsPage = lazy(() => import("./pages/Diagnostics"));
const RouteAccess = lazy(() => import("./pages/RouteAccess"));

const RoutesPage = lazy(() => import("./pages/Routes"));
const Security = lazy(() => import("./pages/Security"));
const Setup = lazy(() => import("./pages/Security").then(m => ({default:m.Setup})));
const Guide = lazy(() => import("./pages/Guide"));

const RUN = [
  ["overview", "System", "System instruments"],
  ["routes", "Routes", "Domains and destinations"],
  ["workloads", "Workloads", "Workload metrics"],
  ["deployments", "Deployments", "Deployment catalog"],
  ["migration", "Migration", "Migration jobs"],
  ["projects", "Processes", "Native services"],
  ["insights", "Insights", "Cockpit"],
] as const;

const DELIVER = [
  ["sites", "Sites", "Static"],
  ["images", "Image CDN", "Library"],
  ["files", "File CDN", "Versions"],
  ["storage", "Storage", "Buckets"],
] as const;

const OPERATE = [
  ["quotas", "Quotas", "Caps"],
  ["logs", "Logs", "Access"],
  ["plugins", "Plugins", "Optional monitors"],
  ["security", "Account security", "Sign-in and sessions"],
  ["diagnostics", "About & Diagnostics", "Build and health"],
] as const;

const SHIP = [
  ["pipelines", "Pipelines", "Workflows"],
] as const;

const PROXY = [
  ["topology", "Topology", "Map"],
  ["entrypoints", "Entrypoints", "Listen"],
  ["routers", "Routers", "Rules"],
  ["services", "Services", "Upstreams"],
  ["middlewares", "Middlewares", "Chain"],
  ["certificates", "Certificates", "TLS"],
  ["config", "Config", "YAML"],
] as const;

const PRIMARY = new Set(["overview", "routes", "workloads", "deployments"]);

const NAV = [...RUN, ...DELIVER, ...OPERATE, ...SHIP, ...PROXY];

function readRoute() {
  const hash = window.location.hash.replace(/^#\/?/, "");
  const page = hash.split("?")[0];
  return NAV.some(([id]) => id === page) ? page : "overview";
}

export function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [identity, setIdentity] = useState<Session>();
  const user = identity?.user ?? "";
  const viewer = !!identity?.viewer;
  const [guide, setGuide] = useState(false);
  const [alerts, setAlerts] = useState(0);
  useEffect(() => {
    if (!authed) return;
    const notify = (e: Event) => {
      const count = (e as CustomEvent<number>).detail;
      if (count > alerts && typeof Notification !== "undefined" && Notification.permission==="granted"
        && localStorage.getItem("pinghub-notify-"+user)==="1") {
        try { new Notification("Pinghub security alert", {body:"Review recent sign-ins in Account security.", tag:"pinghub-security"}); } catch { /* In-app notice remains available. */ }
      }
      setAlerts(count);
    };
    window.addEventListener("pinghub-alerts",notify);
    return ()=>window.removeEventListener("pinghub-alerts",notify);
  },[authed,alerts,user]);
  const [verify, setVerify] = useState<((success: boolean) => void) | null>(null);
  const [hash, setHash] = useState(window.location.hash);
  function signedIn(session: Session) {
    setIdentity(session);
    setAlerts(session.alerts ?? 0);
    setAuthed(session.authenticated);
    setPipelines(session.cicdEnabled);
  }
  const [pipelines, setPipelines] = useState(false);
  const [route, setRoute] = useState(readRoute);
  const [navGroup, setNavGroup] = useState("");
  const main = useRef<HTMLElement>(null);
  const management = useRef<HTMLElement>(null);
  const primary = useRef<HTMLElement>(null);
  const groupTrigger = useRef<HTMLButtonElement>(null);
  const navPrefix = useId();
  const [view, setView] = useState<ConfigView | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.session().then(signedIn).catch(() => setAuthed(false));
    const expire = () => {
      setVerify((pending: ((success: boolean) => void) | null) => { pending?.(false); return null; });
      setGuide(false);
      setView(null);
      setError("");
      setAuthed(false);
      setAlerts(0);
      sessionStorage.removeItem("pinghub-explain");
    };
    const challenge = (event: Event) => setVerify(() => (event as CustomEvent).detail);
    window.addEventListener("pinghub-expired", expire);
    window.addEventListener("pinghub-verify", challenge);
    const reset = (event: StorageEvent) => {
      if (event.key === "pinghub-auth") {
        expire();
        api.session().then(signedIn).catch(() => setAuthed(false));
      }
    };
    window.addEventListener("storage", reset);
    return () => {
      window.removeEventListener("pinghub-expired", expire);
      window.removeEventListener("pinghub-verify", challenge);
      window.removeEventListener("storage", reset);
    };
  }, []);

  useEffect(() => {
    if (!authed) return;
    // Only real input can extend a quiet editor session. There is no background keepalive.
    let last = Date.now();
    let lock: number;
    const activity = () => {
      if (document.hidden) return;
      window.clearTimeout(lock);
      lock = window.setTimeout(() => window.dispatchEvent(new Event("pinghub-expired")), 30 * 60 * 1000);
      if (Date.now() - last < 5 * 60 * 1000) return;
      last = Date.now();
      api.session().then((s) => {
        if (!s.authenticated || s.user !== user) window.dispatchEvent(new Event("pinghub-expired"));
      }).catch(() => undefined);
    };
    activity();
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "?" && !(e.target as Element)?.closest("input, textarea, select, [contenteditable], dialog")) setGuide(true);
    };
    document.addEventListener("keydown", handleKey);
    const actions = ["pointerdown", "keydown", "wheel"];
    for (const type of actions) document.addEventListener(type, activity, {passive:true});
    return () => {
      window.clearTimeout(lock);
      for (const type of actions) document.removeEventListener(type, activity);
      document.removeEventListener("keydown", handleKey);
    };
  }, [authed, user]);

  useEffect(() => {
    const onHash = () => {
      if (location.hash === hash && readRoute() === route) return;
      if (document.querySelector("[data-unsaved=true]") && !window.confirm("Discard the unsaved configuration draft?")) {
        window.history.replaceState(null, "", `#/${route}`);
        return;
      }
      if (route !== readRoute()) setView(null);
      setError("");
      setHash(window.location.hash);
      setGuide(false);
      setRoute(readRoute());
      setNavGroup("");
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [route, hash]);

  useEffect(() => {
    if (!authed || viewer || !["config", "routers", "services", "entrypoints", "middlewares", "topology", "routes"].includes(route)) return;
    setError("");
    let active = true;
    api.config().then((next) => { if (active) setView(next); }).catch((reason: Error) => { if (active) setError(reason.message); });
    return () => { active = false; };
  }, [authed, viewer, route, hash]);

  useEffect(() => {
    if (!navGroup) return;
    const closeOutside = (event: PointerEvent) => {
      if (event.target instanceof Node && !management.current?.contains(event.target)) setNavGroup("");
    };
    document.addEventListener("pointerdown", closeOutside);
    return () => document.removeEventListener("pointerdown", closeOutside);
  }, [navGroup]);

  useEffect(() => {
    const strip = primary.current;
    if (!strip) return;
    const align = () => {
      const link = strip.querySelector<HTMLElement>('[aria-current="page"]');
      if (!link || strip.scrollWidth <= strip.clientWidth) return;
      const bounds = strip.getBoundingClientRect();
      const item = link.getBoundingClientRect();
      if (item.right > bounds.right) strip.scrollLeft += item.right - bounds.right;
      else if (item.left < bounds.left) strip.scrollLeft += item.left - bounds.left;
    };
    const resize = new ResizeObserver(align);
    resize.observe(strip);
    align();
    return () => resize.disconnect();
  }, [authed, route, pipelines]);

  if (authed === null) return <main className="login"><p className="sub">Opening the console…</p></main>;
  const enter = (session: Session) => {
    localStorage.setItem("pinghub-auth", String(Date.now()));
    signedIn(session);
  };
  if (identity && ((!authed && identity.setup) || (authed && identity.changePassword))) {
    return <Suspense fallback={<main className="login">Opening setup…</main>}>
      {verify && <Verify session={identity} done={(ok) => { verify(ok); setVerify(null); }} />}
      <Setup initial={identity} onIn={enter} />
    </Suspense>;
  }
  if (!authed) return <Login codeAvailable={!!identity?.codeAvailable} passkeys={identity?.passkeys} onIn={enter} />;

  const active = viewer && route !== "security" ? "overview" : route;
  const groups = [
    { name: "Runtime", items: [...RUN.filter(([id]) => !PRIMARY.has(id) && id !== "migration"), ...SHIP, ...OPERATE] },
    { name: "Hosting", items: DELIVER },
    { name: "Proxy", items: PROXY },
  ] as const;
  const navigationLink = ([id, label]: readonly [string, string, string]) =>
    <a key={id} title={id === "pipelines" ? (pipelines ? "CI/CD enabled" : "CI/CD disabled") : undefined} href={"#/" + id} aria-current={active === id ? "page" : undefined}>{label}</a>;

  return (
    <div className="shell">
      <a className="skip-link" href="#main" onClick={(event) => { event.preventDefault(); main.current?.focus(); }}>Skip to content</a>
      <header className="console-bar">
        <a href="#/overview" className="brand" aria-label="Pinghub System"><BrandGlyph /><strong>Pinghub<small>by Phzyx</small></strong></a>
        <nav className="console-nav" ref={primary} aria-label="Console">{viewer ? <><span className="sub">Monitor only</span>{navigationLink(RUN[0])}<a href="#/security" aria-current={active==="security" ? "page":undefined}>Account security</a></> : RUN.filter(([id]) => PRIMARY.has(id)).map(navigationLink)}

        </nav>
        <div className="console-controls">
          <button className="tool-button" title="Help (?)" aria-label="Help" onClick={() => setGuide(true)}><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><circle cx="12" cy="12" r="9" /><path d="M9 9a3 3 0 1 1 4.5 2.6Q12 12.5 12 14M12 16v1.5"/></svg></button>
          {import.meta.env.VITE_PINGHUB_PUBLIC_SOURCE === "1" && (
            <a className="tool-button" href="https://github.com/phzyxyz/pinghub" target="_blank"
              rel="noopener noreferrer" aria-label="Pinghub on GitHub" title="Pinghub on GitHub">
              <svg viewBox="0 0 24 24" width="19" height="19" fill="currentColor" aria-hidden="true"><path d="M10.226 17.284c-2.965-.36-5.054-2.493-5.054-5.256 0-1.123.404-2.336 1.078-3.144-.292-.741-.247-2.314.09-2.965.898-.112 2.111.36 2.83 1.01.853-.269 1.752-.404 2.853-.404 1.1 0 1.999.135 2.807.382.696-.629 1.932-1.1 2.83-.988.315.606.36 2.179.067 2.942.72.854 1.101 2 1.101 3.167 0 2.763-2.089 4.852-5.098 5.234.763.494 1.28 1.572 1.28 2.807v2.336c0 .674.561 1.056 1.235.786 4.066-1.55 7.255-5.615 7.255-10.646C23.5 6.188 18.334 1 11.978 1 5.62 1 .5 6.188.5 12.545c0 4.986 3.167 9.12 7.435 10.669.606.225 1.19-.18 1.19-.786V20.63a2.9 2.9 0 0 1-1.078.224c-1.483 0-2.359-.808-2.987-2.313-.247-.607-.517-.966-1.034-1.033-.27-.023-.359-.135-.359-.27 0-.27.45-.471.898-.471.652 0 1.213.404 1.797 1.235.45.651.921.943 1.483.943.561 0 .92-.202 1.437-.719.382-.381.674-.718.944-.943" /></svg>
            </a>
          )}
          <ThemeSwitch />
          <IconButton className="sign-out" icon="signOut" label="Sign out" title={"Sign out " + user} onClick={() => api.logout().then(() => { localStorage.setItem("pinghub-auth", String(Date.now())); window.dispatchEvent(new Event("pinghub-expired")); }).catch((e: Error) => setError(e.message))} />
        </div>
      </header>
      {!viewer && <nav className="console-tools" aria-label="Management" ref={management}
        onBlur={(event) => { if (!event.currentTarget.contains(event.relatedTarget)) setNavGroup(""); }}
        onKeyDown={(event) => {
          if (event.key !== "Escape" || !navGroup) return;
          event.preventDefault();
          groupTrigger.current?.focus();
          setNavGroup("");
        }}>
        {groups.map(({ name, items }) => {
          const open = navGroup === name;
          const id = navPrefix + name;
          const current = items.some(([routeId]) => routeId === active) || (name === "Proxy" && active === "migration");
          return <div key={name} className="menu-group">
            <button type="button" ref={open ? groupTrigger : undefined} className="menu-trigger" data-current={current}
              aria-expanded={open} aria-controls={id} onClick={() => setNavGroup(open ? "" : name)}>
              {name}<Icon name="down" />
            </button>
            <div className="menu-links" id={id} hidden={!open} onClick={() => setNavGroup("")}>
              {name === "Proxy" && <a href="#/deployments?task=proxy">Add reverse proxy</a>}
              {items.map(navigationLink)}
              {name === "Proxy" && <a href="#/migration">Migration</a>}
            </div>
          </div>;
        })}
      </nav>}
      {guide && <Suspense fallback={null}><Guide route={active} viewer={viewer} onClose={() => setGuide(false)} /></Suspense>}
      {verify && identity && <Verify session={identity} done={(ok) => { verify(ok); setVerify(null); }} />}
      <main className="main" id="main" ref={main} tabIndex={-1}>
        <Suspense fallback={<p className="sub" role="status">Opening view…</p>}>
        {error && <p className="error" role="alert">{error}</p>}
        {view?.warnings?.length ? <div className="warn">{view.warnings.join(" ")}</div> : null}
        {alerts>0 && active!=="security" && <div className="warn" role="status"><a href="#/security?tab=alerts">{alerts} unread security {alerts===1?"alert":"alerts"} · Review sign-ins</a></div>}
        {active === "overview" && <SystemPage viewer={viewer} />}
        {active === "routes" && <RoutesPage view={view} />}
        {active === "workloads" && <WorkloadsPage key={hash} />}
        {active === "deployments" && <DeploymentsPage />}
        {active === "migration" && <MigrationPage />}
        {active === "projects" && <ProjectsPage />}
        {active === "sites" && <SitesPage />}
        {active === "files" && <FilesPage />}
        {active === "insights" && <InsightsPage />}
        {active === "images" && <ImagesPage />}
        {active === "storage" && <StoragePage />}
        {active === "quotas" && <QuotasPage />}
        {active === "pipelines" && <PipelinesPage onExecutionChange={setPipelines} />}
        {active === "topology" && <Topology config={view?.config} />}
        {active === "entrypoints" && <Entrypoints key={hash} view={view} setView={setView} />}
        {active === "routers" && <Routers key={hash} view={view} setView={setView} />}
        {active === "services" && <Services key={hash} view={view} setView={setView} />}
        {active === "middlewares" && <Middlewares key={hash} view={view} setView={setView} />}
        {active === "certificates" && <Certificates />}
        {active === "logs" && <Logs />}
        {active === "plugins" && <PluginsPage />}
        {active === "security" && <Security key={user+hash} onIdentity={signedIn} />}
        {active === "diagnostics" && <DiagnosticsPage session={identity} />}
        {active === "config" && view && <ConfigPage view={view} setView={setView} />}
        </Suspense>
      </main>
    </div>
  );
}

function BrandGlyph() {
  return <span className="brand-glyph" aria-hidden="true" />;
}

function ThemeSwitch() {
  const [theme, setTheme] = useState(document.documentElement.dataset.theme === "aurora" ? "aurora" : "clean");
  const dark = theme === "aurora";
  const next = dark ? "clean" : "aurora";
  return <IconButton icon={dark ? "sun" : "moon"}
    label={dark ? "Switch to light theme" : "Switch to dark theme"}
    onClick={() => {
      document.documentElement.dataset.theme = next;
      localStorage.setItem("pinghub-theme", next);
      setTheme(next);
    }} />;
}

function Verify({ session, done }: { session: Session; done: (ok: boolean) => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { const dialog = ref.current!; dialog.showModal(); return () => dialog.close(); }, []);
  return <dialog ref={ref} className="ph-dialog verify" aria-label="Confirm identity" onCancel={() => done(false)}>
    <Login renew={session.user} passkeys={session.hasPasskey} codeAvailable={session.mfa} onIn={() => done(true)} />
    <button className="btn ghost" onClick={() => done(false)}>Cancel</button>
  </dialog>;
}

function Login({ onIn, codeAvailable, renew, passkeys }: { onIn: (session: Session) => void; codeAvailable: boolean; renew?: string; passkeys?: boolean }) {
  const [recovery, setRecovery] = useState(false);
  const [code, setCode] = useState("");
  const [user, setUser] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <main className="login">
      <form
        className="login-card"
        onSubmit={(event) => {
          event.preventDefault();
          setBusy(true);
          setError("");
          api.login(renew ?? user, password, code.trim(), !!renew).then(onIn).catch((reason: Error) => setError(reason.message)).finally(() => setBusy(false));
        }}
      >
        <div className="mark"><BrandGlyph /> Pinghub</div>
        <h1>{renew ? "Confirm identity" : "Sign in"}</h1>
        {renew ? <p className="sub">Confirm as {renew} to continue the pending action.</p> : <label><span>User</span><input value={user} onChange={(event) => setUser(event.target.value)} autoComplete="username" /></label>}
        <label><span>Password</span><input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" autoFocus /></label>
        {codeAvailable && <div>
          <label><span>{recovery ? "Recovery code" : "Authenticator code" + (renew ? "" : " if configured")}</span>
            <input autoComplete="one-time-code" type={recovery ? "password" : "text"} inputMode={recovery ? "text" : "numeric"}
              pattern={recovery ? undefined : "[0-9]{6}"} maxLength={recovery ? 48 : 6} value={code} onChange={e => setCode(e.target.value)} /></label>
          <button type="button" className="btn ghost" onClick={() => {setRecovery(!recovery); setCode("");setError("");}}>
            {recovery ? "Use authenticator" : "Use recovery code"}</button>
        </div>}
        {error && <p className="error" role="alert">{error}</p>}
        <button className="btn" disabled={busy}>{busy ? "Checking…" : renew ? "Confirm and continue" : "Enter"}</button>
        {passkeys && <button type="button" className="btn ghost" disabled={busy} onClick={async () => {
          setBusy(true); setError("");
          try { onIn(await (await import("./passkeys")).authenticate(renew ?? user, !!renew)); }
          catch (e) { setError((e as Error).message); }
          finally { setBusy(false); }
        }}>Use a passkey</button>}
      </form>
    </main>
  );
}

function Topology({ config }: { config?: PingConfig }) {
  if (!config) return <p className="sub">Loading the map…</p>;
  return (
    <>
      <header className="top"><div><h1>Topology</h1></div></header>
      <div className="topology-flow">
        <article className="card">
          <h2>Entrypoints</h2>
          {Object.entries(config.entryPoints).map(([name, entry]) => (
            <div key={name} className="flow-item">
              <strong>{name}</strong>
              <div className="mono">{entry.address}{entry.tcp ? ` · tunnel → ${entry.tcp.target}` : entry.http.tls ? " · tls" : ""}</div>
              {entry.http.redirections?.entryPoint && <div className="sub">redirect → {entry.http.redirections.entryPoint.to}</div>}
            </div>
          ))}
        </article>
        <article className="card">
          <h2>Routers</h2>
          {Object.entries(config.http.routers).map(([name, router]) => (
            <div key={name} className="flow-item">
              <strong>{name}</strong>
              <div className="mono">{router.rule}</div>
              <div className="sub">→ {router.service}</div>
            </div>
          ))}
        </article>
        <article className="card">
          <h2>Services</h2>
          {Object.entries(config.http.services).map(([name, service]) => (
            <div key={name} className="flow-item">
              <strong>{name}</strong>
              <div>{service.weighted ? service.weighted.services.map((item) => <span className="pill" key={item.name}>{item.name} {item.weight}</span>) : service.loadBalancer.servers.map((server) => <span className="pill" key={server.url}>{server.url}</span>)}</div>
            </div>
          ))}
        </article>
      </div>
    </>
  );
}

const SourceOverrides = lazy(() => import("./pages/SourceOverrides"));

// Undefined means we have not loaded a selection yet. The empty string is a real New draft.
function useSelection(names: string[]) {
  const [choice, choose] = useState<string>();
  const linked = new URLSearchParams(location.hash.split("?")[1]).get("name");
  const selected = choice ?? (linked && names.includes(linked) ? linked : names[0] ?? "");
  return [selected, choose] as const;
}

function Entrypoints({ view, setView }: { view: ConfigView | null; setView: (view: ConfigView) => void }) {
  const names = Object.keys(view?.config.entryPoints ?? {});
  const [selected, setSelected] = useSelection(names);
  const current = view?.config.entryPoints[selected];
  const [draft, setDraft] = useState<EntryPoint | null>(current ?? null);
  const [name, setName] = useState(selected);
  const [error, setError] = useState("");
  useEffect(() => {
    const next = view?.config.entryPoints[selected];
    setError("");
    if (next) { setDraft(structuredClone(next)); setName(selected); }

  }, [selected, view]);
  if (!view) return <p className="sub">Reading listeners…</p>;
  if (!draft) return <Editor title="Entrypoints" lede="HTTP, HTTPS, and TCP listeners." names={names} selected={selected} onSelect={setSelected} onCreate={() => {
    setSelected(""); setName("web"); setDraft({ address: "127.0.0.1:8080", http: { maxBodyBytes: 32 * 1024 * 1024 } });
  }}>{null}</Editor>;
  const save = () => {
    setError("");
    api.putEntrypoint(view?.revision ?? "", name, draft, !selected).then((next) => { setView(next); setSelected(name); }).catch((reason: Error) => setError(reason.message));
  };
  return (
    <Editor title="Entrypoints" lede="HTTP, HTTPS, and TCP listeners." names={names} selected={selected} onSelect={setSelected} onCreate={() => { setError(""); setSelected(""); setName("web"); setDraft({ address: "127.0.0.1:8080", tcp: null, proxyProtocol: null, http: { maxBodyBytes: 32 * 1024 * 1024, tls: null, redirections: null } }); }}>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="form-grid">
        <label><span>Name</span><input readOnly={!!selected} value={name} onChange={(event) => setName(event.target.value)} /></label>
        <label><span>Address</span><input value={draft.address} onChange={(event) => setDraft({ ...draft, address: event.target.value })} /></label>
      </div>
      <label className="check"><input type="checkbox" checked={!!draft.http.tls} onChange={(event) => setDraft({ ...draft, http: { ...draft.http, tls: event.target.checked ? { clientCaPem: draft.http.tls?.clientCaPem ?? "" } : null } })} /> TLS listener</label>
      <label className="check"><input type="checkbox" checked={!!draft.tcp} onChange={(event) => setDraft({ ...draft, tcp: event.target.checked ? { target: draft.tcp?.target || "127.0.0.1:5432" } : null, http: { ...draft.http, tls: event.target.checked ? { clientCaPem: draft.http.tls?.clientCaPem ?? "" } : draft.http.tls, redirections: event.target.checked ? null : draft.http.redirections } })} /> TLS byte tunnel</label>
      {draft.http.tls && <label><span>Client CA</span><textarea value={draft.http.tls.clientCaPem ?? ""} onChange={(event) => setDraft({ ...draft, http: { ...draft.http, tls: { clientCaPem: event.target.value } } })} placeholder="PEM certificate. When set, clients must present a certificate this CA signed." /></label>}
      {draft.tcp && (
        <div className="form-grid">
          <label><span>Database address</span><input value={draft.tcp.target} onChange={(event) => setDraft({ ...draft, tcp: { target: event.target.value } })} /></label>
        </div>
      )}
      <details className="tune" key={selected + "-trust"}><summary>Trusted proxies and redirects{(draft.proxyProtocol || draft.http.redirections) ? " · configured" : ""}</summary>
      <label><span>PROXY protocol</span><input value={(draft.proxyProtocol?.trusted ?? []).join(", ")} onChange={(event) => { const trusted = event.target.value.split(",").map((item) => item.trim()).filter(Boolean); setDraft({ ...draft, proxyProtocol: trusted.length ? { trusted } : null }); }} placeholder="10.0.0.0/8, 127.0.0.1/32" /></label>
      {!draft.tcp && <label className="check"><input type="checkbox" checked={!!draft.http.redirections?.entryPoint} onChange={(event) => setDraft({ ...draft, http: { ...draft.http, redirections: event.target.checked ? { entryPoint: { to: "websecure", scheme: "https", permanent: true } } : null } })} /> Redirect this entrypoint</label>}
      {!draft.tcp && draft.http.redirections?.entryPoint && (
        <div className="form-grid">
          <label><span>To</span><input value={draft.http.redirections.entryPoint.to} onChange={(event) => setDraft({ ...draft, http: { ...draft.http, redirections: { entryPoint: { ...draft.http.redirections!.entryPoint!, to: event.target.value } } } })} /></label>
          <label><span>Scheme</span><input value={draft.http.redirections.entryPoint.scheme} onChange={(event) => setDraft({ ...draft, http: { ...draft.http, redirections: { entryPoint: { ...draft.http.redirections!.entryPoint!, scheme: event.target.value } } } })} /></label>
        </div>
      )}
      </details>
      <ListenerProtection key={selected} entry={draft} onChange={setDraft} policy={{
        ...view.config.trafficProtection, defaultInFlightPerClient: view.config.observe?.maxInFlightPerClient,
      }} />
      <div className="row">
        <button className="btn" onClick={save}>Save</button>
        {selected && <button className="btn danger" onClick={() => { if (window.confirm(`Delete entrypoint ${selected}?`)) api.deleteEntrypoint(view?.revision ?? "", selected).then((next) => { setView(next); setDraft(null); setName(""); setSelected(Object.keys(next.config.entryPoints)[0] ?? ""); }).catch((reason: Error) => setError(reason.message)); }}>Delete</button>}
      </div>
    </Editor>
  );
}

function Routers({ view, setView }: { view: ConfigView | null; setView: (view: ConfigView) => void }) {
  const config = view?.config;
  const names = Object.keys(config?.http.routers ?? {});
  const [selected, setSelected] = useSelection(names);
  const [name, setName] = useState(selected);
  const [draft, setDraft] = useState<Router | null>(null);
  const [accessOpen, setAccessOpen] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    const next = config?.http.routers[selected];
    setError("");
    if (next) { setDraft(structuredClone(next)); setName(selected); }

  }, [selected, config]);
  if (!config) return null;
  const blank = (): Router => ({ rule: "Host(`localhost`)", entryPoints: [], middlewares: [], service: Object.keys(config.http.services)[0] ?? "", priority: null, tls: null });
  return (
    <div className="cluster">
    {names.length > 0 && <ExplainBox entries={Object.keys(config.entryPoints)} />}
    <Editor title="Routers" lede="Match requests to upstream services." names={names} selected={selected} detail={config.http.routers[selected]?.rule} onSelect={(route) => { setSelected(route); setAccessOpen(false); }} onCreate={() => { setError(""); setSelected(""); setAccessOpen(false); setName("app"); setDraft(blank()); }}>
      {error && <p className="error" role="alert">{error}</p>}
      {draft && (
        <>
          <div className="form-grid">
            <label><span>Name</span><input readOnly={!!selected} value={name} onChange={(event) => setName(event.target.value)} /></label>
            <label><span>Service</span>
              <select value={draft.service} onChange={(event) => setDraft({ ...draft, service: event.target.value })}>
                {Object.keys(config.http.services).map((service) => <option key={service}>{service}</option>)}
              </select>
            </label>
          </div>
          <label><span>Rule</span><input className="mono" value={draft.rule} onChange={(event) => setDraft({ ...draft, rule: event.target.value })} /></label>
          <div className="form-grid">
            <SelectionList label="Entrypoints" options={Object.keys(config.entryPoints)} selected={draft.entryPoints}
              onChange={(entryPoints) => setDraft({ ...draft, entryPoints })} />
            <SelectionList label="Middlewares" options={Object.keys(config.http.middlewares)} selected={draft.middlewares} ordered
              onChange={(middlewares) => setDraft({ ...draft, middlewares })} />
          </div>
          <label><span>Certificate resolver</span>
            <select value={draft.tls?.certResolver ?? ""} onChange={(event) => setDraft({ ...draft, tls: event.target.value ? { certResolver: event.target.value } : null })}>
              <option value="">none</option>
              {Object.keys(config.certificatesResolvers).map((item) => <option key={item}>{item}</option>)}
            </select>
          </label>
          <div className="row">
            <button className="btn" onClick={() => api.putRouter(view?.revision ?? "", name, draft, !selected).then((next) => { setView(next); setSelected(name); }).catch((reason: Error) => setError(reason.message))}>Save</button>
            {selected && config.http.routers[selected] && <button className="btn" aria-expanded={accessOpen} onClick={() => setAccessOpen(!accessOpen)}>Access policy{config.http.routers[selected].accessPolicy ? " · On" : ""}</button>}
            {selected && <button className="btn danger" onClick={() => { if (window.confirm(`Delete router ${selected}?`)) api.deleteRouter(view?.revision ?? "", selected).then((next) => { setView(next); setDraft(null); setName(""); setSelected(Object.keys(next.config.http.routers)[0] ?? ""); }).catch((reason: Error) => setError(reason.message)); }}>Delete</button>}
          </div>
          {accessOpen && view && config.http.routers[selected] && <Suspense fallback={<p role="status">Opening access policy…</p>}>
            <RouteAccess key={selected} name={selected} version={view.version} initial={config.http.routers[selected].accessPolicy} onSave={setView} />
          </Suspense>}
        </>
      )}
    </Editor>
    </div>
  );
}

function ExplainBox({ entries }: { entries: string[] }) {
  const [method, setMethod] = useState("GET");
  const [host, setHost] = useState("localhost");
  const [path, setPath] = useState("/");
  const [entry, setEntry] = useState("");
  const [clientIp, setClientIp] = useState("");
  const [headers, setHeaders] = useState("");
  const [recorded, setRecorded] = useState("");
  const sequence = useRef(0);
  const [result, setResult] = useState<ExplainView | null>(null);
  const [error, setError] = useState("");
  function explain(input: Parameters<typeof api.explain>[0]) {
    const request = ++sequence.current;
    setResult(null);
    setError("");
    api.explain(input)
      .then((value) => { if (request === sequence.current) setResult(value); })
      .catch((reason: Error) => { if (request === sequence.current) setError(reason.message); });
  }
  useEffect(() => {
    const raw = sessionStorage.getItem("pinghub-explain");
    if (!raw) return;
    sessionStorage.removeItem("pinghub-explain");
    try {
      const parsed = JSON.parse(raw) as { method?: string; host?: string; path?: string; entryPoint?: string; clientIp?: string; status?: number; router?: string };
      const method = parsed.method || "GET";
      const host = parsed.host || "";
      const path = parsed.path || "/";
      const entryPoint = parsed.entryPoint || "";
      setMethod(method);
      setHost(host);
      setPath(path);
      setEntry(entryPoint);
      setClientIp(parsed.clientIp || "");
      setRecorded("Access log · " + parsed.status + " · " + (parsed.router || "no recorded route") + " · listener and headers unavailable");
      explain({ method, host, path, entryPoint, clientIp: parsed.clientIp || undefined });
    } catch {
      setError("Could not read the log line.");
    }
  }, []);
  return (
    <article className="card">
      <div className="explain-head">
        <h2>Why this request</h2>
        <p className="hint">Simulates current routing rules. Defaults to loopback and no headers.</p>
      </div>
      <div className="cluster">
      {recorded && <p className="hint">{recorded}</p>}
      <form onChange={() => { sequence.current++; setResult(null); setError(""); }} onSubmit={(event) => {
        event.preventDefault();
        const sample: Record<string,string> = Object.create(null);
        for (const line of headers.split("\n").filter((line) => line.trim())) {
          const at = line.indexOf(":");
          const key = line.slice(0, at).trim().toLowerCase();
          if (at < 1 || !key || key in sample) return setError("Use a unique name and value per header line.");
          sample[key] = line.slice(at + 1).trim();
        }
        explain({ method, host, path, entryPoint: entry, clientIp: clientIp.trim() || undefined, headers: sample });
      }}>
        <div className="form-grid explain-form">
        <label><span>Method</span><input value={method} onChange={(event) => setMethod(event.target.value)} /></label>
        <label><span>Host</span><input value={host} onChange={(event) => setHost(event.target.value)} /></label>
        <label><span>Path</span><input value={path} onChange={(event) => setPath(event.target.value)} /></label>
        <label><span>Entrypoint</span>
          <select value={entry} onChange={(event) => setEntry(event.target.value)}>
            <option value="">any</option>
            {entries.map((item) => <option key={item}>{item}</option>)}
          </select>
        </label>
        <button className="btn" type="submit">Explain</button>
        </div>
        <details>
          <summary>Client IP and example headers</summary>
          <div className="form-grid">
            <label>Client IP<input placeholder="127.0.0.1" value={clientIp} onChange={(e) => setClientIp(e.target.value)} /></label>
            <label>Example headers · use dummy values<textarea placeholder="X-Region: west" value={headers} onChange={(e) => setHeaders(e.target.value)} /></label>
          </div>
        </details>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      {result && (
        <div>
          <p className="hint">{result.winner ? `Winner: ${result.winner}` : "No router matches these inputs."}</p>
          {result.routers.map((router) => (
            <div key={router.name} className="svc">
              <strong>{router.name}</strong> <span className={`tag ${router.winner ? "online" : router.matched ? "launching" : "stopped"}`}>{!router.onEntry ? "other listener" : router.winner ? "wins" : router.matched ? "also matches" : "miss"}</span>
              <div className="mono">{router.rule}</div>
              {router.clauses.map((clause) => (
                <div key={clause.text} className="hint">{clause.matched ? "yes" : "no"} · {clause.text}</div>
              ))}
            </div>
          ))}
        </div>
      )}
      </div>
    </article>
  );
}

function Services({ view, setView }: { view: ConfigView | null; setView: (view: ConfigView) => void }) {
  const config = view?.config;
  const names = Object.keys(config?.http.services ?? {});
  const [selected, setSelected] = useSelection(names);
  const [name, setName] = useState(selected);
  const [draft, setDraft] = useState<Service | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const next = config?.http.services[selected];
    setError("");
    if (next) { setDraft(structuredClone(next)); setName(selected); }

  }, [selected, config]);
  if (!config) return null;
  const blank = (): Service => ({
    loadBalancer: { strategy: "roundRobin", passHostHeader: true, retries: 1, responseTimeout: "60s", streamTimeout: "1h", dialTimeout: "3s", maxConnections: 128, maxResponseBytes: 0, proxyProtocol: false, servers: [{ url: "http://127.0.0.1:3000", weight: 1 }], healthCheck: null, sticky: null, tls: null },
  });
  const lb = draft?.loadBalancer;
  return (
    <Editor title="Services" lede="A router sends traffic to one of these destinations." names={names} selected={selected} onSelect={setSelected} onCreate={() => { setError(""); setSelected(""); setName("app"); setDraft(blank()); }}>
      {error && <p className="error" role="alert">{error}</p>}
      {draft && lb && (
        <div className="cluster">
          <div>
            <label><span>Name</span><input readOnly={!!selected} value={name} onChange={(event) => setName(event.target.value)} /></label>
          {!draft.weighted && <h2>Destination URL</h2>}
          {!draft.weighted && lb.servers.map((server, index) => (
            <div className={lb.strategy === "weighted" ? "server" : "server simple"} key={index}>
              <input aria-label={"Server URL " + (index + 1)} value={server.url} onChange={(event) => {
                const servers = lb.servers.slice();
                servers[index] = { ...server, url: event.target.value };
                setDraft({ ...draft, loadBalancer: { ...lb, servers } });
              }} />
              {lb.strategy === "weighted" && <input aria-label={"Weight " + (index + 1)} type="number" min={1} value={server.weight} onChange={(event) => {
                const servers = lb.servers.slice();
                servers[index] = { ...server, weight: Number(event.target.value) };
                setDraft({ ...draft, loadBalancer: { ...lb, servers } });
              }} />}
              <button className="btn ghost" onClick={() => setDraft({ ...draft, loadBalancer: { ...lb, servers: lb.servers.filter((_, item) => item !== index) } })}>Remove</button>
            </div>
          ))}
          {!draft.weighted && <button className="btn ghost" onClick={() => setDraft({ ...draft, loadBalancer: { ...lb, servers: [...lb.servers, { url: "http://127.0.0.1:3000", weight: 1 }] } })}>Add server</button>}
          {!draft.weighted && (lb.servers.length > 1 || lb.strategy !== "roundRobin") && (
            <label><span>Strategy</span>
              <select value={lb.strategy} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, strategy: event.target.value } })}>
                {["roundRobin", "leastConnections", "weighted", "cookie", "random", "ipHash", "first"].map((item) => <option value={item} key={item}>{item.replace(/([A-Z])/g, " $1").replace(/^./, c => c.toUpperCase())}</option>)}
              </select>
            </label>
          )}
          <details key={selected + "-split"} className="tune" open={!!draft.weighted}>
            <summary>Split traffic across services{draft.weighted ? " · on" : ""}</summary>
          <label className="check"><input type="checkbox" checked={!!draft.weighted} onChange={(event) => {
            if (event.target.checked) setDraft({ ...draft, weighted: { services: [{ name: names.find((item) => item !== name) || "", weight: 1 }], pin: null } });
            else setDraft({ ...draft, weighted: null, loadBalancer: { ...lb, servers: lb.servers.length ? lb.servers : [{ url: "http://127.0.0.1:3000", weight: 1 }] } });
          }} /> Split across services</label>
          {draft.weighted && (
            <>
              <h2>Services</h2>
              {draft.weighted.services.map((member, index) => (
                <div className="server" key={index}>
                  <input aria-label={"Member " + (index + 1)} value={member.name} onChange={(event) => {
                    const services = draft.weighted!.services.slice();
                    services[index] = { ...member, name: event.target.value };
                    setDraft({ ...draft, weighted: { ...draft.weighted!, services } });
                  }} />
                  <input type="number" aria-label={"Weight " + (index + 1)} value={member.weight} onChange={(event) => {
                    const services = draft.weighted!.services.slice();
                    services[index] = { ...member, weight: Number(event.target.value) };
                    setDraft({ ...draft, weighted: { ...draft.weighted!, services } });
                  }} />
                  <button className="btn ghost" type="button" onClick={() => setDraft({ ...draft, weighted: { ...draft.weighted!, services: draft.weighted!.services.filter((_, item) => item !== index) } })}>Remove</button>
                </div>
              ))}
              <button className="btn ghost" type="button" onClick={() => setDraft({ ...draft, weighted: { ...draft.weighted!, services: [...draft.weighted!.services, { name: "", weight: 1 }] } })}>Add service</button>
              <div className="form-grid">
                <label><span>Pin header</span><input value={draft.weighted.pin?.header ?? ""} onChange={(event) => setDraft({ ...draft, weighted: { ...draft.weighted!, pin: { header: event.target.value, value: draft.weighted!.pin?.value ?? "yes", service: draft.weighted!.pin?.service ?? "" } } })} /></label>
                <label><span>Pin value</span><input value={draft.weighted.pin?.value ?? ""} onChange={(event) => setDraft({ ...draft, weighted: { ...draft.weighted!, pin: { header: draft.weighted!.pin?.header ?? "X-Canary", value: event.target.value, service: draft.weighted!.pin?.service ?? "" } } })} /></label>
                <label><span>Pin service</span><input value={draft.weighted.pin?.service ?? ""} onChange={(event) => setDraft({ ...draft, weighted: { ...draft.weighted!, pin: { header: draft.weighted!.pin?.header ?? "X-Canary", value: draft.weighted!.pin?.value ?? "yes", service: event.target.value } } })} /></label>
              </div>
              <p className="hint">Leave the pin header empty for weights only. A matching header sends every request to the pin service.</p>
            </>
          )}
          </details>
          {!draft.weighted && <div key={selected} className="cluster">
          <details className="tune"><summary>Health checks{lb.healthCheck ? " · " + lb.healthCheck.path : " · off"}</summary>
          {!draft.weighted && <label className="check"><input type="checkbox" checked={!!lb.healthCheck} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, healthCheck: event.target.checked ? { path: "/", interval: "10s", timeout: "2s", fails: 2 } : null } })} /> Active health check</label>}
          {!draft.weighted && lb.healthCheck && (
            <div className="form-grid">
              <label><span>Path</span><input value={lb.healthCheck.path} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, healthCheck: { ...lb.healthCheck!, path: event.target.value } } })} /></label>
              <label><span>Interval</span><input value={lb.healthCheck.interval} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, healthCheck: { ...lb.healthCheck!, interval: event.target.value } } })} /></label>
            </div>
          )}
          </details>
          <details className="tune"><summary>Timeouts, retries and limits{Object.entries(blank().loadBalancer).some(([key, value]) => ["retries","responseTimeout","streamTimeout","dialTimeout","maxConnections","maxResponseBytes"].includes(key) && (lb[key as keyof typeof lb] ?? value) !== value) ? " · customized" : " · defaults"}</summary>
          <div className="form-grid">
            <label><span>Retries</span><input type="number" value={lb.retries} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, retries: Number(event.target.value) } })} /></label>
            <label><span>Response timeout</span><input value={lb.responseTimeout} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, responseTimeout: event.target.value } })} /></label>
            <label><span>WebSocket timeout</span><input value={lb.streamTimeout ?? "1h"} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, streamTimeout: event.target.value } })} /></label>
            <label><span title="dialTimeout">Connection timeout</span><input value={lb.dialTimeout ?? "3s"} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, dialTimeout: event.target.value } })} /></label>
            <label><span>Connections per server</span><input type="number" min={1} value={lb.maxConnections ?? 128} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, maxConnections: Number(event.target.value) } })} /></label>
            <label><span>Max response bytes · 0 means unlimited</span><input type="number" min={0} value={lb.maxResponseBytes ?? 0} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, maxResponseBytes: Number(event.target.value) } })} /></label>
          </div>
          <p className="hint">An idle WebSocket stays up for the WebSocket timeout. Ordinary HTTP still uses the response timeout. Max response bytes is 0 for no cap. WebSocket, SSE, and gRPC are not capped.</p>
          </details>
          <details className="tune"><summary>Headers and backend TLS{lb.tls || !lb.passHostHeader || lb.proxyProtocol ? " · configured" : ""}</summary>
          <label className="check"><input type="checkbox" checked={lb.passHostHeader} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, passHostHeader: event.target.checked } })} /> Pass the client Host header</label>
          {!draft.weighted && <label className="check"><input type="checkbox" checked={!!lb.proxyProtocol} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, proxyProtocol: event.target.checked } })} /> Send the client address with PROXY protocol</label>}
          {!draft.weighted && <label className="check"><input type="checkbox" checked={!!lb.tls} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, tls: event.target.checked ? { caPem: "", certPem: "", keyPem: "", serverName: "" } : null } })} /> Client certificate for HTTPS backends</label>}
          {!draft.weighted && lb.tls && (
            <div className="form-grid">
              <label><span>Server name</span><input value={lb.tls.serverName} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, tls: { ...lb.tls!, serverName: event.target.value } } })} placeholder="backend.internal" /></label>
              <label><span>CA</span><textarea value={lb.tls.caPem} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, tls: { ...lb.tls!, caPem: event.target.value } } })} placeholder="PEM certificate" /></label>
              <label><span>Client certificate</span><textarea value={lb.tls.certPem} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, tls: { ...lb.tls!, certPem: event.target.value } } })} placeholder="PEM certificate, leaf first" /></label>
              <label><span>Client key</span><textarea value={lb.tls.keyPem} onChange={(event) => setDraft({ ...draft, loadBalancer: { ...lb, tls: { ...lb.tls!, keyPem: event.target.value } } })} placeholder="PEM private key" /></label>
            </div>
          )}
          {!draft.weighted && lb.tls && <p className="hint">These credentials identify Pinghub to the upstream. Visitors see the certificate configured on the route. Saved keys appear as ***.</p>}
          </details>
          </div>}
          </div>
          <div className="row">
            <button className="btn" onClick={() => {
              const weighted = draft.weighted && !draft.weighted.pin?.header ? { ...draft.weighted, pin: null } : draft.weighted;
              api.putService(view?.revision ?? "", name, { ...draft, weighted, loadBalancer: weighted ? { ...lb, servers: [] } : lb }, !selected).then((next) => { setView(next); setSelected(name); }).catch((reason: Error) => setError(reason.message));
            }}>Save</button>
            {selected && <button className="btn danger" onClick={() => {
              if (window.confirm("Delete service " + selected + "?")) api.deleteService(view?.revision ?? "", selected).then((next) => {
                setView(next); setDraft(null); setName(""); setSelected(Object.keys(next.config.http.services)[0] ?? "");
              }).catch((reason: Error) => setError(reason.message));
            }}>Delete</button>}
          </div>
        </div>
      )}
    </Editor>
  );
}

const KINDS = ["stripPrefix", "addPrefix", "replacePath", "redirectScheme", "redirectRegex", "headers", "compress", "basicAuth", "apiKey", "forwardAuth", "ipAllowList", "ipDenyList", "rateLimit", "inFlightReq", "maxBody", "responseCache", "errors", "mirror", "maintenance", "retry", "chain"];

function blankMiddleware(kind: string): Middleware {
  switch (kind) {
    case "stripPrefix": return { stripPrefix: { prefixes: ["/api"] } };
    case "addPrefix": return { addPrefix: { prefix: "/api" } };
    case "replacePath": return { replacePath: { path: "/" } };
    case "redirectScheme": return { redirectScheme: { scheme: "https", permanent: true, port: null } };
    case "redirectRegex": return { redirectRegex: { pattern: "^/old/(.*)$", replacement: "/new/$1", permanent: true } };
    case "maintenance": return { maintenance: { retryAfter: 60, body: "" } };
    case "headers": return { headers: { customRequestHeaders: {}, customResponseHeaders: {}, contentTypeNosniff: true, frameDeny: false, accessControlAllowOriginList: [], accessControlAllowMethods: [], accessControlAllowHeaders: [] } };
    case "basicAuth": return { basicAuth: { users: ["ada:secret"] } };
    case "forwardAuth": return { forwardAuth: { address: "http://127.0.0.1:9091/verify", authResponseHeaders: ["remote-user"] } };
    case "apiKey": return { apiKey: { header: "x-api-key", keys: ["replace-me"] } };
    case "responseCache": return { responseCache: { ttlSeconds: 30, maxObjectBytes: 262144, maxEntries: 128 } };
    case "errors": return { errors: { status: ["502", "503", "504"], body: "" } };
    case "mirror": return { mirror: { address: "http://127.0.0.1:4000/shadow", percent: 10, includeBody: false } };
    case "ipAllowList": return { ipAllowList: { sourceRange: ["127.0.0.1/32"] } };
    case "rateLimit": return { rateLimit: { average: 10, burst: 20 } };
    case "ipDenyList": return { ipDenyList: { sourceRange: [] } };
    case "maxBody": return { maxBody: { bytes: 32 * 1024 * 1024 } };
    case "inFlightReq": return { inFlightReq: { amount: 20 } };
    case "retry": return { retry: { attempts: 2 } };
    case "chain": return { chain: { middlewares: [] } };
    default: return { compress: {} };
  }
}

function Middlewares({ view, setView }: { view: ConfigView | null; setView: (view: ConfigView) => void }) {
  const config = view?.config;
  const names = Object.keys(config?.http.middlewares ?? {});
  const [selected, setSelected] = useSelection(names);
  const [name, setName] = useState(selected);
  const [draft, setDraft] = useState<Middleware | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const next = config?.http.middlewares[selected];
    setError("");
    if (next) { setDraft(structuredClone(next)); setName(selected); }

  }, [selected, config]);
  if (!config) return null;
  const kind = draft ? Object.keys(draft)[0] : "compress";
  return (
    <Editor title="Middlewares" lede="Ordered request and response policies." names={names} selected={selected} detail={selected ? Object.keys(config.http.middlewares[selected] ?? {})[0] : undefined} onSelect={setSelected} onCreate={() => { setError(""); setSelected(""); setName("secure"); setDraft(blankMiddleware("headers")); }}>
      {error && <p className="error" role="alert">{error}</p>}
      {draft && (
        <>
          <div className="form-grid">
            <label><span>Name</span><input readOnly={!!selected} value={name} onChange={(event) => setName(event.target.value)} /></label>
            <label><span>Kind</span>
              <select value={kind} onChange={(event) => setDraft(blankMiddleware(event.target.value))}>
                {KINDS.map((item) => <option key={item}>{item}</option>)}
              </select>
            </label>
          </div>
          <MiddlewareFields key={selected || kind} draft={draft} setDraft={setDraft} names={Object.keys(config.http.middlewares)}
            current={selected} entryPoints={config.entryPoints} />
          <div className="row">
            <button className="btn" onClick={() => api.putMiddleware(view?.revision ?? "", name, draft, !selected).then((next) => { setView(next); setSelected(name); }).catch((reason: Error) => setError(reason.message))}>Save</button>
            {selected && <button className="btn danger" onClick={() => {
              if (window.confirm("Delete middleware " + selected + "?")) api.deleteMiddleware(view?.revision ?? "", selected).then((next) => {
                setView(next); setDraft(null); setName(""); setSelected(Object.keys(next.config.http.middlewares)[0] ?? "");
              }).catch((reason: Error) => setError(reason.message));
            }}>Delete</button>}
          </div>
        </>
      )}
    </Editor>
  );
}

function MiddlewareFields({ draft, setDraft, names, current, entryPoints }: {
  draft: Middleware;
  setDraft: (next: Middleware) => void;
  names: string[];
  current: string;
  entryPoints: PingConfig["entryPoints"];
}) {
  const kind = Object.keys(draft)[0];
  const body = (draft[kind] ?? {}) as Record<string, unknown>;
  const set = (next: Record<string, unknown>) => setDraft({ [kind]: next });
  if (kind === "stripPrefix") return <label><span>Prefixes</span><input value={((body.prefixes as string[]) ?? []).join(", ")} onChange={(event) => set({ prefixes: event.target.value.split(",").map((item) => item.trim()).filter(Boolean) })} /></label>;
  if (kind === "addPrefix") return <label><span>Prefix</span><input value={String(body.prefix ?? "")} onChange={(event) => set({ prefix: event.target.value })} /></label>;
  if (kind === "replacePath") return <label><span>Path</span><input value={String(body.path ?? "")} onChange={(event) => set({ path: event.target.value })} /></label>;
  if (kind === "redirectScheme") return <div className="form-grid"><label><span>Scheme</span><input value={String(body.scheme ?? "https")} onChange={(event) => set({ ...body, scheme: event.target.value })} /></label><label><span>Port</span><input value={body.port == null ? "" : String(body.port)} onChange={(event) => set({ ...body, port: event.target.value ? Number(event.target.value) : null })} /></label></div>;
  if (kind === "redirectRegex") return <div className="form-grid"><label><span>Pattern</span><input value={String(body.pattern ?? "")} onChange={(event) => set({ ...body, pattern: event.target.value })} /></label><label><span>Replacement</span><input value={String(body.replacement ?? "")} onChange={(event) => set({ ...body, replacement: event.target.value })} /></label><label className="check"><input type="checkbox" checked={body.permanent !== false} onChange={(event) => set({ ...body, permanent: event.target.checked })} /> Permanent</label></div>;
  if (kind === "maintenance") return <div className="form-grid"><label><span>Retry after seconds</span><input type="number" value={Number(body.retryAfter ?? 60)} onChange={(event) => set({ ...body, retryAfter: Number(event.target.value) })} /></label><label><span>Page</span><textarea value={String(body.body ?? "")} onChange={(event) => set({ ...body, body: event.target.value })} /></label><p className="hint">Answers 503 with Retry-After and Cache-Control: no-store. {"{retry}"} is the delay. Put this step first.</p></div>;
  if (kind === "basicAuth") return <label><span>Users</span><textarea value={((body.users as string[]) ?? []).join("\n")} onChange={(event) => set({ users: event.target.value.split("\n").map((item) => item.trim()).filter(Boolean) })} /></label>;
  if (kind === "forwardAuth") return <div className="form-grid"><label><span>Auth URL</span><input value={String(body.address ?? "")} onChange={(event) => set({ ...body, address: event.target.value })} /></label><label><span>Headers to trust from the auth response</span><input value={((body.authResponseHeaders as string[]) ?? []).join(", ")} onChange={(event) => set({ ...body, authResponseHeaders: event.target.value.split(",").map((item) => item.trim()).filter(Boolean) })} /></label></div>;
  if (kind === "apiKey") return <div className="form-grid"><label><span>Header</span><input value={String(body.header ?? "x-api-key")} onChange={(event) => set({ ...body, header: event.target.value })} /></label><label><span>Keys</span><textarea value={((body.keys as string[]) ?? []).join("\n")} onChange={(event) => set({ ...body, keys: event.target.value.split("\n").map((item) => item.trim()).filter(Boolean) })} /></label><p className="hint">Use header authorization to accept Bearer tokens. A saved key comes back as its first four characters.</p></div>;
  if (kind === "responseCache") return <div className="form-grid"><label><span>TTL seconds</span><input type="number" value={Number(body.ttlSeconds ?? 30)} onChange={(event) => set({ ...body, ttlSeconds: Number(event.target.value) })} /></label><label><span>Max object bytes</span><input type="number" value={Number(body.maxObjectBytes ?? 262144)} onChange={(event) => set({ ...body, maxObjectBytes: Number(event.target.value) })} /></label><label><span>Max entries</span><input type="number" value={Number(body.maxEntries ?? 128)} onChange={(event) => set({ ...body, maxEntries: Number(event.target.value) })} /></label><p className="hint">GET and HEAD only. A Cookie or Authorization header is not cached. private, no-store, no-cache, and Set-Cookie stay uncached. Only status 200 is stored. The response says X-Cache HIT or MISS.</p><button className="btn ghost" type="button" disabled={!current} onClick={() => api.purgeMiddleware(current).catch(() => undefined)}>Purge this cache</button></div>;
  if (kind === "errors") return <div className="form-grid"><label><span>Statuses</span><textarea value={((body.status as string[]) ?? []).join("\n")} onChange={(event) => set({ ...body, status: event.target.value.split("\n").map((item) => item.trim()).filter(Boolean) })} /></label><label><span>Page</span><textarea value={String(body.body ?? "")} onChange={(event) => set({ ...body, body: event.target.value })} /></label><p className="hint">The status in the logs stays the origin status. The page is not stored by caches. {"{status}"} is replaced. Put this step before the ones that answer.</p></div>;
  if (kind === "mirror") return <div className="form-grid"><label><span>Address</span><input value={String(body.address ?? "")} onChange={(event) => set({ ...body, address: event.target.value })} /></label><label><span>Percent</span><input type="number" value={Number(body.percent ?? 100)} onChange={(event) => set({ ...body, percent: Number(event.target.value) })} /></label><label className="check"><input type="checkbox" checked={!!body.includeBody} onChange={(event) => set({ ...body, includeBody: event.target.checked })} /> Include a body when the request has none</label><p className="hint">The client still sees the primary response. The copy opens its own connection. A request that already has a body is not copied.</p></div>;
  if (kind === "ipAllowList" || kind === "ipDenyList") return <label><span>Source ranges</span><textarea value={((body.sourceRange as string[]) ?? []).join("\n")} onChange={(event) => set({ sourceRange: event.target.value.split("\n").map((item) => item.trim()).filter(Boolean) })} /></label>;
  if (kind === "rateLimit") return <>
    <div className="form-grid">
      <label><span>Average / s</span><input type="number" value={Number(body.average ?? 0)} onChange={(event) => set({ ...body, average: Number(event.target.value) })} /></label>
      <label><span>Burst</span><input type="number" value={Number(body.burst ?? 0)} onChange={(event) => set({ ...body, burst: Number(event.target.value) })} /></label>
      <label><span>Rejection status</span><input type="number" min="400" max="599" value={Number(body.status ?? 429)} onChange={(event) => set({ ...body, status: Number(event.target.value) })} /></label>
    </div>
    <Suspense fallback={<p className="sub" role="status">Loading source overrides…</p>}>
      <SourceOverrides scope="rate" rules={body.sourceOverrides as SourceOverride[] | undefined}
        perIp={Number(body.average) || 1}
        previewEntryPoints={Object.entries(entryPoints).filter(([, item]) => !item.tcp)
          .map(([name, item]) => ({ name, trusted: item.proxyProtocol?.trusted ?? [] }))}
        onChange={(sourceOverrides) => set({ ...body, sourceOverrides })} />
    </Suspense>
  </>;
  if (kind === "maxBody") return <label><span>Maximum request bytes</span><input type="number" min="1" value={Number(body.bytes ?? 0)} onChange={(event) => set({ bytes: Number(event.target.value) })} /></label>;
  if (kind === "inFlightReq") return <label><span>Amount</span><input type="number" value={Number(body.amount ?? 1)} onChange={(event) => set({ amount: Number(event.target.value) })} /></label>;
  if (kind === "retry") return <label><span>Attempts</span><input type="number" value={Number(body.attempts ?? 1)} onChange={(event) => set({ attempts: Number(event.target.value) })} /></label>;
  if (kind === "chain") return <SelectionList label="Middlewares" options={names} selected={(body.middlewares as string[]) ?? []}
    onChange={(middlewares) => set({ middlewares })} ordered />;
  if (kind === "headers") {
    const response = (body.customResponseHeaders as Record<string, string>) ?? {};
    return (
      <>
        <label className="check"><input type="checkbox" checked={!!body.contentTypeNosniff} onChange={(event) => set({ ...body, contentTypeNosniff: event.target.checked })} /> X-Content-Type-Options: nosniff</label>
        <label className="check"><input type="checkbox" checked={!!body.frameDeny} onChange={(event) => set({ ...body, frameDeny: event.target.checked })} /> X-Frame-Options: DENY</label>
        <label><span>HSTS seconds</span><input value={body.stsSeconds == null ? "" : String(body.stsSeconds)} onChange={(event) => set({ ...body, stsSeconds: event.target.value ? Number(event.target.value) : null })} /></label>
        <label><span>Response headers</span><textarea value={Object.entries(response).map(([key, value]) => `${key}: ${value}`).join("\n")} onChange={(event) => {
          const customResponseHeaders: Record<string, string> = {};
          for (const line of event.target.value.split("\n")) {
            const split = line.indexOf(":");
            if (split > 0) customResponseHeaders[line.slice(0, split).trim()] = line.slice(split + 1).trim();
          }
          set({ ...body, customResponseHeaders });
        }} /></label>
      </>
    );
  }
  return <p className="sub">No extra fields.</p>;
}

function SelectionList({ label, options, selected, onChange, ordered }: {
  label: string;
  options: string[];
  selected: string[];
  onChange: (names: string[]) => void;
  ordered?: boolean;
}) {
  function move(index: number, by: number) {
    const next = selected.slice();
    [next[index], next[index + by]] = [next[index + by], next[index]];
    onChange(next);
  }
  const items = ordered ? [...selected, ...options.filter((item) => !selected.includes(item))] : options;
  return <fieldset className="selection-list">
    <legend>{label}</legend>
    {items.length ? <ul>{items.map((item) => {
      const index = selected.indexOf(item);
      return <li key={item}>
        <label className="check"><input type="checkbox" checked={index !== -1} onChange={(event) => onChange(event.target.checked
          ? [...selected, item] : selected.filter((value) => value !== item))} />{item}</label>
        {ordered && index !== -1 && <div className="selection-order">
          <IconButton icon="arrowUp" label={"Move " + item + " earlier"} disabled={index === 0} onClick={() => move(index, -1)} />
          <IconButton icon="down" label={"Move " + item + " later"} disabled={index === selected.length - 1} onClick={() => move(index, 1)} />
        </div>}
      </li>;
    })}</ul> : <p className="hint">None configured.</p>}
  </fieldset>;
}

function Certificates() {
  const [rows, setRows] = useState<Certificate[]>([]);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");
  const [busy, setBusy] = useState(false);
  const load = () => api.certificates().then(setRows).catch((reason: Error) => setError(reason.message));
  useEffect(() => { load(); }, []);
  const readFile = (file: File | undefined, set: (text: string) => void) => {
    if (!file) return;
    file.text().then(set).catch((reason: Error) => setError(reason.message));
  };
  return (
    <>
      <header className="top">
        <div><h1>Certificates</h1><p className="lede">Managed TLS and uploaded certificates.</p></div>
        <a className="btn ghost" href="/api/ca">Download CA</a>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <details className="sheet tune">
          <summary>Install your certificate</summary>
          <p className="hint">The name is the hostname on the router. Extra names inside the certificate are served too. The key must match the certificate.</p>
          <div className="form-grid">
            <label><span>Hostname</span><input value={name} onChange={(event) => setName(event.target.value)} placeholder="app.example.com" /></label>
            <label><span>Certificate file</span><input type="file" accept=".pem,.crt,.cer" onChange={(event) => readFile(event.target.files?.[0], setCertPem)} /></label>
            <label><span>Certificate PEM</span><textarea value={certPem} onChange={(event) => setCertPem(event.target.value)} placeholder="-----BEGIN CERTIFICATE-----" /></label>
            <label><span>Private key file</span><input type="file" accept=".pem,.key" onChange={(event) => readFile(event.target.files?.[0], setKeyPem)} /></label>
            <label><span>Private key PEM</span><textarea value={keyPem} onChange={(event) => setKeyPem(event.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" /></label>
          </div>
          <button className="btn" type="button" disabled={busy} onClick={() => {
            setBusy(true);
            setError("");
            api.installCertificate(name.trim(), certPem, keyPem)
              .then((next) => { setRows(next); setCertPem(""); setKeyPem(""); })
              .catch((reason: Error) => setError(reason.message))
              .finally(() => setBusy(false));
          }}>{busy ? "Installing…" : "Install"}</button>
        </details>
        <article className="card">
          <table>
            <thead><tr><th>Name</th><th>Issuer</th><th>Status</th><th>Expires</th><th></th></tr></thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.name}>
                  <td>{row.name}<div className="mono">{row.error ?? ""}</div></td>
                  <td>{row.issuer === "provided" ? "Your certificate" : row.issuer === "internal" ? "Private CA · local trust only" : row.issuer === "letsencrypt-staging" ? "Staging · test only" : row.issuer}</td>
                  <td>{row.status}</td>
                  <td>{row.notAfterUnix ? new Date(row.notAfterUnix * 1000).toLocaleString() : "—"}</td>
                  <td>{row.issuer === "provided"
                    ? <span className="hint">Upload a replacement</span>
                    : <button className="btn ghost" onClick={() => api.renew(row.name).then(load).catch((reason: Error) => setError(reason.message))}>Renew</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!rows.length && <p className="sub">Nothing issued yet. A router with a certificate resolver will request one, or install a certificate you already have.</p>}
        </article>
      </div>
    </>
  );
}

function Logs() {
  const [lines, setLines] = useState<{ key: number; line: AccessEvent }[]>([]);
  const nextKey = useRef(0);
  const [paused, setPaused] = useState(false);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  useLiveEvents(paused ? "" : "/api/logs", "message", (raw) => {
    const line = JSON.parse(raw) as AccessEvent;
    const key = nextKey.current++;
    setLines((current) => [{ key, line }, ...current].slice(0, 200));
  });
  const filter = query.trim().toLowerCase();
  const matches = lines.filter(({ line }) => (
    (!status || Math.floor(line.status / 100).toString() === status)
    && (!filter || [line.method, line.host, line.path, line.router, line.upstream, line.requestId]
      .join(" ").toLowerCase().includes(filter))
  ));
  return (
    <>
      <header className="top">
        <div><h1>Logs</h1><p className="lede">Last 200 access events.</p></div>
        <IconButton icon={paused ? "play" : "pause"} label={paused ? "Resume" : "Pause"} aria-pressed={paused} onClick={() => setPaused((value) => !value)} />
      </header>
      <div className="log-filters">
        <label><span>Search requests</span><input type="search" value={query} onChange={(event) => setQuery(event.target.value)} /></label>
        <label><span>Status</span><select value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="">All statuses</option><option value="2">2xx</option><option value="3">3xx</option><option value="4">4xx</option><option value="5">5xx</option>
        </select></label>
        <IconButton icon="trash" label="Clear view" disabled={!lines.length} onClick={() => setLines([])} />
      </div>
      <div className="log" aria-label="Access log" tabIndex={0}>
        {matches.map(({ key, line }) => (
          <div key={key} className={line.status >= 500 ? "st5" : line.status >= 400 ? "st4" : line.status >= 300 ? "st3" : "st2"}>
            {new Date(line.atUnixMs).toLocaleTimeString()} {line.requestId} {line.status} {line.durationMs}ms {line.method} {line.host}{line.path} {line.router} {line.upstream} {line.clientIp} <IconButton icon="help" label="Why" onClick={() => { sessionStorage.setItem("pinghub-explain", JSON.stringify({ method: line.method, host: line.host, path: line.path, entryPoint: "", clientIp: line.clientIp, status: line.status, router: line.router })); window.location.hash = "#/routers"; }} />
          </div>
        ))}
        {!matches.length && <div>{lines.length ? "No requests match the filter." : "Waiting for traffic."}</div>}
      </div>
    </>
  );
}

function ConfigPage({ view, setView }: { view: ConfigView | null; setView: (view: ConfigView) => void }) {
  const [mode, setMode] = useState<"yaml" | "nginx">("yaml");
  const [yaml, setYaml] = useState(view?.yaml ?? "");
  const [nginx, setNginx] = useState("");
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [diff, setDiff] = useState<ConfigDiff | null>(null);
  const [dirty, setDirty] = useState(false);
  const [base, setBase] = useState("");
  const [restore, setRestore] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  const edited = () => {
    generation.current++;
    setDirty(true);
    setNote("");
    setError("");
    setDiff(null);
    setRestore(null);
  };
  useEffect(() => {
    if (!dirty) return;
    const guard = (event: BeforeUnloadEvent) => { event.preventDefault(); event.returnValue = ""; };
    window.addEventListener("beforeunload", guard);
    return () => window.removeEventListener("beforeunload", guard);
  }, [dirty]);
  useEffect(() => {
    generation.current++;
    setDiff(null);
    setRestore(null);
    if (!view || dirty) return;
    setBase(view.revision);
    setYaml(view.yaml);
    if (mode !== "nginx") return;
    let active = true;
    setNginx("");
    api.nginx().then((body) => {
      if (!active) return;
      if (body.revision !== view.revision) throw new Error("Configuration changed. Reload the current version.");
      setNginx(body.nginx);
    }).catch((reason: Error) => { if (active) setError(reason.message); });
    return () => { active = false; };
  }, [mode, view, dirty]);
  useEffect(() => {
    let active = true;
    api.history().then((items) => { if (active) setHistory(items); }).catch(() => undefined);
    return () => { active = false; };
  }, [view]);
  const preview = async (id: number | null) => {
    const request = ++generation.current;
    setError("");
    setDiff(null);
    try {
      const result = id !== null ? await api.restoreDiff(base, id)
        : mode === "yaml" ? await api.diff(base, yaml) : await api.diffNginx(base, nginx);
      if (generation.current === request) {
        setRestore(id);
        setNote(id !== null ? `Review snapshot #${id} before restoring.` : "Review the changes below.");
        setDiff(result);
      }
    } catch (err) { if (generation.current === request) setError((err as Error).message); }
  };
  const accept = (next: ConfigView) => {
    setDirty(false);
    setError("");
    setView(next);
  };
  const apply = async () => {
    if (!diff || busy) return;
    if (restore !== null && !window.confirm(`Replace the live configuration with snapshot #${restore}?`)) return;
    setBusy(true);
    setError("");
    try {
      const next = restore !== null ? await api.restore(base, restore)
        : mode === "yaml" ? await api.apply(base, yaml) : await api.applyNginx(base, nginx);
      accept(next);
      setNote(restore !== null ? `Restored #${restore}.` : "Applied.");
    } catch (err) { setError((err as Error).message); }
    finally { setBusy(false); }
  };
  const stale = base !== view?.revision;
  const unavailable = !view || stale || busy || (mode === "nginx" && !nginx && !dirty);
  return (
    <>
      <header className="top">
        <div>
          <h1>Config</h1>
          <p className="lede">Live revision {view?.version ?? "—"}{dirty ? " · Unsaved draft" : ""}. Keep masked passwords as ***.</p>
        </div>
        <div className="themes" role="group" aria-label="Config format">
          <button className={mode === "yaml" ? "on" : ""} aria-pressed={mode === "yaml"} type="button" disabled={dirty || busy} onClick={() => setMode("yaml")}>YAML</button>
          <button className={mode === "nginx" ? "on" : ""} aria-pressed={mode === "nginx"} type="button" disabled={dirty || busy} onClick={() => setMode("nginx")}>nginx</button>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      {note && <p className="sub" role="status">{note}</p>}
      <div className="cluster" data-unsaved={dirty}>
      <div className="row">
        <h2>Configuration draft</h2>
        <button className="btn ghost" disabled={busy} onClick={() => {
          if (!dirty || window.confirm("Discard your draft and load the latest version?")) {
            api.config().then((next) => { accept(next); setNote(""); }).catch((err: Error) => setError(err.message));
          }
        }}>Reload live</button>
      </div>
      {dirty && stale && <p className="error">The live version changed. Copy your draft before reloading.</p>}
      {mode === "yaml" ? (
        <textarea className="yaml" disabled={unavailable && !dirty || busy} aria-label="yaml draft" value={yaml} onChange={(event) => { edited(); setYaml(event.target.value); }} spellCheck={false} />
      ) : (
        <textarea className="yaml" disabled={unavailable && !dirty || busy} aria-label="nginx draft" value={nginx} onChange={(event) => { edited(); setNginx(event.target.value); }} spellCheck={false} />
      )}
      <div className="row">
        <button className="btn ghost" onClick={() => {
          setError("");
          const work = mode === "yaml" ? api.validate(yaml) : api.validateNginx(nginx);
          work.then(() => setNote("Valid.")).catch((reason: Error) => setError(reason.message));
        }}>Validate</button>
        <button disabled={unavailable} className="btn ghost" onClick={() => preview(null)}>What will change</button>
        <button disabled={unavailable || !diff} className="btn" onClick={apply}>{restore !== null ? `Restore #${restore}` : "Apply"}</button>
      </div>
      {diff && (
        <article className="card">
          <h2>Changes</h2>
          {!diff.added.length && !diff.removed.length && !diff.changed.length && <p className="hint">No configuration changes.</p>}
          {diff.added.map((item) => <p key={`a-${item}`}>add {item}</p>)}
          {diff.removed.map((item) => <p key={`r-${item}`}>remove {item}</p>)}
          {diff.changed.map((item) => <p key={`c-${item}`}>change {item}</p>)}
        </article>
      )}
      <article className="card">
        <h2>Live settings</h2>
        <p className="hint">These changes take effect immediately. Finish your draft first.</p>
        <div className="form-grid">
          <label><span>Traces endpoint</span><input key={view?.revision} disabled={dirty || !view || busy} defaultValue={view?.config.observe?.traces ?? ""} placeholder="http://127.0.0.1:4318/v1/traces" onBlur={(event) => { if (event.target.value !== (view?.config.observe?.traces ?? "")) api.setTraces(view?.revision ?? "", event.target.value).then(setView).catch((reason: Error) => setError(reason.message)); }} /></label>
          <label className="check"><input type="checkbox" disabled={dirty || !view || busy} checked={!!view?.config.observe?.accessLog} onChange={(event) => api.setAccessLog(view?.revision ?? "", event.target.checked).then(setView).catch((reason: Error) => setError(reason.message))} /> JSON access log</label>
        </div>
      </article>
      {view && <fieldset style={{padding:0,border:0,margin:0,minWidth:0}} disabled={dirty || busy}><ProtectionSettings view={view} onApply={setView} /></fieldset>}
      <article className="card">
        <h2>History</h2>
        <table>
          <tbody>
            {history.slice().reverse().map((item) => (
              <tr key={item.id}>
                <td className="mono">#{item.id}</td>
                <td>{item.savedAtUnix ? new Date(item.savedAtUnix * 1000).toLocaleString() : ""}
                  {item.audit && <div className="sub" title={item.audit.sourceScopes.join(", ")}>Source overrides edited by {item.audit.actor}</div>}
                </td>
                <td><button className="btn ghost" disabled={dirty || unavailable} onClick={() => preview(item.id)}>Preview restore</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </article>
      </div>
    </>
  );
}

function Editor({ title, lede, names, selected, detail, onSelect, onCreate, children }: {
  title: string;
  lede: string;
  names: string[];
  selected: string;
  detail?: string;
  onSelect: (name: string) => void;
  onCreate: () => void;
  children: ReactNode;
}) {
  return (
    <div>
      <header className="top">
        <div><h1>{title}</h1><p className="lede">{lede}</p></div>
        <button className="btn" onClick={onCreate}>New</button>
      </header>
      <div className="split">
        <div className="list card">
          {names.map((name) => (
            <button key={name} className={name === selected ? "item on" : "item"} onClick={() => onSelect(name)}>
              <span className="item-name" title={name}>{name}</span>
              {detail && name === selected ? <small title={detail}>{detail}</small> : null}
            </button>
          ))}
          {!names.length && <p className="sub">Nothing here yet.</p>}
        </div>
        <div className="card">
          {!selected && Children.toArray(children).some(Boolean) && <p className="hint">New item · Choose an unused name. Save applies immediately.</p>}
          {Children.toArray(children).some(Boolean) ? children : <p className="sub">Nothing selected. Press New to add one.</p>}
        </div>
      </div>
    </div>
  );
}
