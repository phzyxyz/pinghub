import { useEffect, useState } from "react";
import { api, type ConfigView, type Certificate, type PingConfig } from "../api";
import "./routes.css";

function owner(name: string, config: PingConfig) {
  const discovery = name.replace(/^docker-discovery-/, "");
  if (name !== discovery && config.dockerDiscovery?.[discovery]) return ["Discovery", "#/deployments?task=discover"];
  if (!config.managedRoutes?.[name]) return ["Configuration", "#/routers?name=" + encodeURIComponent(name)];
  if (name.startsWith("deployment-")) return ["Deployment", "#/deployments?task=detail&name=" + encodeURIComponent(name.slice(11))];
  if (name.startsWith("site-")) return ["Site", "#/sites"];
  if (name.startsWith("file-")) return ["File CDN", "#/files"];
  if (name.startsWith("img-")) return ["Image CDN", "#/images"];
  return ["Managed", "#/deployments"];
}

export default function RoutesPage({view}: {view: ConfigView | null}) {
  const [search, setSearch] = useState("");
  const [certs, setCerts] = useState<Certificate[]>();
  const [error, setError] = useState(false);
  useEffect(() => {
    let active = true;
    api.certificates().then((rows) => { if (active) setCerts(rows); }).catch(() => { if (active) setError(true); });
    return () => { active = false; };
  }, []);
  const config = view?.config;
  if (!config) return <p role="status">Reading routes…</p>;
  const routes = Object.entries(config.http.routers);
  const query = search.trim().toLowerCase();
  return <div className="route-index">
    <header className="top">
      <div><h1>Routes</h1><p className="lede">Follow a request from its matching rule to its destination.</p></div>
      <a className="btn" href="#/deployments?task=proxy">Add reverse proxy</a>
    </header>
    <nav className="first-steps" aria-label="Routing tools">
      <input type="search" aria-label="Filter routes" placeholder="Find domain, service or address" value={search} onChange={(e) => setSearch(e.target.value)} />
      <a href="#/routers">Rules</a><a href="#/services">Services</a><a href="#/certificates">Certificates</a>
      <a href="#/topology">Topology</a><a href="#/config">YAML</a>
    </nav>
    <section className="card route-rows" aria-label="HTTP routes">
      {routes.map(([name,route]) => {
        const service = config.http.services[route.service];
        const targets = service?.weighted?.services.map((m) => m.name) ?? service?.loadBalancer.servers.map((s) => s.url) ?? [];
        const [managedBy, href] = owner(name, config);
        if (query && ![name, route.rule, route.service, managedBy, ...targets].join(" ").toLowerCase().includes(query)) return null;
        const host = config.managedRoutes?.[name]?.host ?? /^Host\([`"']([^`"']+)[`"']\)$/.exec(route.rule)?.[1];
        const record = host && certs?.find((c) => c.name === host || c.names?.includes(host));
        const https = route.entryPoints.length ? route.entryPoints.some((id) => config.entryPoints[id]?.http.tls) : Object.values(config.entryPoints).some((e) => e.http.tls && !e.tcp);
        const status = !https ? "HTTP" : error ? "Certificate unavailable" : !host ? "Check host rules" : !certs ? "Checking…" :
          !record ? "No exact record" : record.status === "failed" || record.error ? "Check issuance" : record.notAfterUnix * 1000 <= Date.now() ? "Expired" :
          record.issuer === "internal" ? "Private CA" : record.issuer === "letsencrypt-staging" ? "Staging" : record.issuer === "provided" ? "Provided" : "ACME · " + record.status;
        return <article key={name}>
          <div><small>Match</small><a href={"#/routers?name=" + encodeURIComponent(name)}>{host || route.rule}</a>
            <small>{name} · {route.entryPoints.join(", ") || "All listeners"}</small></div>
          <span className="route-arrow" aria-hidden="true">→</span>
          <div><small>Destination</small><a href={"#/services?name=" + encodeURIComponent(route.service)}>{route.service}</a>
            <code>{targets[0] ?? "No destination"}{targets.length > 1 && " +" + (targets.length - 1)}</code></div>
          <div><small>Transport</small><a href="#/certificates">{status}</a>
            <small>{route.accessPolicy && "Access policy · "}{route.middlewares.length || "No"} filters</small></div>
          <div><small>Managed by</small><a href={href}>{managedBy}</a></div>
        </article>;
      })}
      <p className="hint">{routes.length ? "No matching routes. Try a different domain or service." : "No HTTP routes yet. Add a reverse proxy for an existing app or import a configuration from Migration."}</p>
    </section>
  </div>;
}
