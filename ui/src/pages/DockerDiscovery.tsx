import { useState, type FormEvent } from "react";
import { send } from "../api";
import { useLive } from "../live";
import "./docker-discovery.css";

const ENDPOINT = "/api/docker-discovery";
type Listener = { entryPoint: string; certResolver?: string };
type Entry = { name: string; tls: boolean };
type Engine = "docker" | "podman";
type Route = { service: string; hostname?: string; engine: Engine; network?: string; targets: string[] };
type Managed = Route & { entryPoint: string; warning?: string };
type Candidate = Route & { containerPort?: number; managed: boolean; blocked?: string };
type Status = {
  enabled: boolean;
  phase: "disabled" | "idle" | "connected" | "disconnected";
  issue?: string;
  engine?: Engine;
  networks?: string[];
  managed: Managed[];
  entryPoints: Entry[];
  certResolvers: string[];
};
type Preview = { id: number; listener: Listener; candidates: Candidate[]; ignored: number };
const PHASE: Record<Status["phase"], string> = {
  disabled: "Disabled", idle: "Ready to scan", connected: "Connected", disconnected: "Disconnected",
};

const ENGINE: Record<Engine, string> = { docker: "Docker", podman: "Podman" };

export default function DockerDiscovery() {
  const [status, setStatus] = useState<Status>();
  const [entryPoint, setEntryPoint] = useState("");
  const [certResolver, setResolver] = useState("");
  const [review, setReview] = useState<Preview>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useLive(async signal => {
    try {
      const next = await send<Status>(ENDPOINT, { signal });
      if (!signal.aborted) setStatus(next);
    } catch (reason) {
      if (!signal.aborted) setError((reason as Error).message);
    }
  }, status?.enabled !== false);

  const selected = status?.entryPoints.find(entry => entry.name === entryPoint) ?? status?.entryPoints[0];
  const selectedResolver = status?.certResolvers.includes(certResolver) ? certResolver : status?.certResolvers[0] ?? "";

  async function preview(event: FormEvent) {
    event.preventDefault();
    if (!selected) return;
    setBusy(true);
    setError("");
    setNotice("");
    setReview(undefined);
    const listener: Listener = { entryPoint: selected.name, certResolver: selected.tls ? selectedResolver : undefined };
    try {
      setReview(await send<Preview>(ENDPOINT + "/preview", { method: "POST", body: JSON.stringify(listener) }));
      setStatus(await send<Status>(ENDPOINT));
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function authorize(service: string, action: "approve" | "release") {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const body = action === "approve" ? { service, previewId: review?.id } : { service };
      const response = await send<{ message: string }>(ENDPOINT + "/" + action, { method: "POST", body: JSON.stringify(body) });
      setNotice(response.message);
      setStatus(await send<Status>(ENDPOINT));
      if (action === "release") setReview(undefined);
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <section className="cluster discovery">
    <article className="card">
      <div className="job-heading">
        <h2>Container discovery</h2>
        {status && <span className="state-tag" data-state={status.phase === "connected" ? "healthy" : status.phase === "disconnected" ? "failed" : "draft"}>{PHASE[status.phase]}</span>}
      </div>
      {status?.engine && <p className="sub">{ENGINE[status.engine]}{status.networks?.length ? " · " + status.networks.join(", ") : ""}</p>}
      {status?.issue && <p className="sub">{status.issue}</p>}
      {status?.enabled === false && <p className="sub">Set <code>PINGHUB_DISCOVERY_HOST</code> to a local engine socket and restart Pinghub.</p>}
      {status?.enabled && <form className="discovery-controls" onSubmit={preview}>
        <label><span>Entrypoint</span>
          <select aria-label="Entrypoint" value={selected?.name ?? ""} disabled={busy} onChange={e => { setEntryPoint(e.target.value); setReview(undefined); }}>
            {status.entryPoints.map(entry => <option key={entry.name} value={entry.name}>{entry.name} · {entry.tls ? "HTTPS" : "HTTP"}</option>)}
          </select>
        </label>
        {selected?.tls && <label><span>Certificate resolver</span>
          <select aria-label="Certificate resolver" value={selectedResolver} disabled={busy} onChange={e => { setResolver(e.target.value); setReview(undefined); }}>
            {status.certResolvers.map(name => <option key={name}>{name}</option>)}
          </select>
        </label>}
        <button className="btn" type="submit" disabled={busy || !selected || (selected.tls && !selectedResolver)}>Preview routes</button>
      </form>}
      {notice && <p className="sub" role="status">{notice}</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </article>

    {review && <article className="card">
      <h2>Route preview</h2>
      <p className="sub">{review.listener.entryPoint} · {review.listener.certResolver ? "HTTPS · " + review.listener.certResolver : "HTTP"}. Review valid for 60 seconds.</p>
      {review.ignored > 0 && <p className="sub">{review.ignored} labeled container(s) need a valid service name.</p>}
      {review.candidates.length === 0 && <p className="sub">No running containers opted in.</p>}
      {review.candidates.length > 0 && <ul className="discovery-list">{review.candidates.map(route => {
        const managed = route.managed || status?.managed.some(item => item.service === route.service);
        return <li key={route.service} className="discovery-route">
          <div><strong>{route.service}</strong><span className="mono">{route.hostname ?? "Invalid hostname"}</span></div>
          <div><Targets route={route} />{route.containerPort ? <small>Container port {route.containerPort}</small> : null}</div>
          <div>{managed ? <span className="sub">Managed</span> :
            route.blocked ? <span className="sub">{route.blocked}</span> :
            <button type="button" className="btn ghost" disabled={busy || status?.phase === "disconnected"} aria-label={"Approve " + route.service} onClick={() => void authorize(route.service, "approve")}>Approve route</button>}
          </div>
        </li>;
      })}</ul>}
    </article>}

    {!!status?.managed.length && <article className="card">
      <h2>Managed routes</h2>
      <ul className="discovery-list">{status.managed.map(route => <li key={route.service} className="discovery-route">
        <div><strong>{route.service}</strong><span className="mono">{route.hostname}</span><small>{route.entryPoint}</small></div>
        <div><Targets route={route} />{route.warning && <small>{route.warning}</small>}</div>
        <button type="button" className="btn ghost" disabled={busy} aria-label={"Release management of " + route.service}
          onClick={() => void authorize(route.service, "release")}>Release management</button>
      </li>)}</ul>
    </article>}
  </section>;
}

function Targets({ route }: { route: Route }) {
  return <>
    <small>{ENGINE[route.engine]} · {route.network ?? "Loopback"}</small>
    <span className="mono">{route.targets.length ? route.targets.join(", ") : "No active upstreams"}</span>
  </>;
}
