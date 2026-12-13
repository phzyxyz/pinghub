import { useLayoutEffect, useRef, useState } from "react";
import "./guide.css";

const topics: Record<string, [string,string,string,string[]]> = {
  overview: ["System", "Watch host CPU, memory, traffic and degraded upstreams. Requests counts completed requests. Transfer shows bytes per second.", "Already running FastAPI on port 8000? Choose Add reverse proxy, enter the app URL and domain, then review the certificate and health path.", ["routes","deployments","workloads","diagnostics","migration"]],
  routes: ["Routes", "Find which rule handles a domain, the service it uses and who controls it. Add reverse proxy connects a running app without taking over its process.", "For api.example.com → http://127.0.0.1:8000 use /health if the app returns 404 at /. Check the certificate after connecting. Disconnect from the owning deployment.", ["deployments?task=proxy","routers","services","certificates","config"]],
  deployments: ["Deployments", "Connect an existing endpoint, deploy an image, run prepared code or create a private database. A Compose export leaves the engine under your control.", "For Docker or Podman choose a pinned image and its internal port. For PostgreSQL choose Create database or cache. Keep its volume backed up. Private data services need no public HTTP route.", ["deployments?task=proxy","deployments?task=app","deployments?task=infra","projects?task=template&framework=fastapi","sites"]],
  workloads: ["Workloads", "Inspect resource use and traffic for running services. A worker gets request counts only when Pinghub knows which worker handled them.", "Select an app, open Logs, narrow the time range, then follow new entries. History depends on the configured log source and retention.", ["logs","insights","projects"]],
  migration: ["Migration", "Preview an existing proxy configuration. Resolve unsupported behavior and conflicts before starting any cutover.", "Review the source service, listeners and certificates first. Keep the original configuration. If recovery is required, check actual traffic before retrying.", ["routes","entrypoints","certificates"]],
  projects: ["Processes", "Run prepared code directly on this machine. Create a project and add a service, or use Framework template to preview commands. You supply the environment and dependencies.", "For FastAPI prepare a virtual environment and set the working directory. Start Uvicorn with your module and port. Verify /health before connecting a route.", ["deployments?task=proxy","workloads","logs"]],
  insights: ["Insights", "Review traffic and protection counters before changing a limit.", "If clients see 429 responses, check which policy limited them before adding an exception.", ["logs","entrypoints","config"]],
  sites: ["Sites", "Publish built static files. Applications requiring a running server belong in Processes or Deployments.", "For Vite, build first and publish the generated dist directory. Check direct links to nested pages.", ["files","routes"]],
  images: ["Image CDN", "Serve image assets for a project. Use the delivery URL in your application.", "Keep original uploads backed up separately and check the generated URL before switching clients.", ["files","storage"]],
  files: ["File CDN", "Publish versioned files for download. Use Storage for application objects.", "Upload a new version and verify the download before replacing links to the older version.", ["storage","sites"]],
  storage: ["Storage", "Organize objects in buckets. Control sharing separately from serving a website.", "Use a private bucket for application files and review access before sharing. Keep independent backups.", ["files","quotas"]],
  quotas: ["Quotas", "Set resource limits per project after measuring ordinary usage.", "Compare recent disk and transfer use with the proposed cap before applying it.", ["workloads","storage"]],
  logs: ["Logs", "See requests reaching Pinghub. Application output is in Workloads. Some records require access logging to be enabled.", "Match a failing request by time, path or request ID. Check its upstream and response status.", ["workloads","routers","config"]],
  plugins: ["Plugins", "Optional monitors add provider data to System. Review permissions and credentials before enabling a package.", "Use a dedicated read-only provider credential where available. Disable the monitor to stop its collection.", ["overview","diagnostics"]],
  diagnostics: ["About & Diagnostics", "Identify this build and run local checks. Review a redacted report before sharing it.", "Keep administration private. Use an SSH tunnel for remote access. Configure a separate viewer and an authenticator file at startup for additional protection.", ["overview","certificates","config"]],
  pipelines: ["Pipelines", "Optional CI/CD runs trusted build and release steps. You can continue using your existing pipeline.", "Disabling execution blocks new runs and preserves history. Let an active run finish or cancel it.", ["deployments","workloads"]],
  topology: ["Topology", "Trace how listeners, rules and destinations connect.", "Follow a domain through the router to its service. Inspect that pool if only some requests fail.", ["routes","services"]],
  entrypoints: ["Entrypoints", "A listener accepts traffic at an address and port. Changing one can change exposure for several routes.", "Use a loopback address for a local test. Verify redirects and certificate settings before opening a public listener. Only trust proxy headers from known peers.", ["routes","certificates","config"]],
  routers: ["Routers", "A rule matches a host or path and selects a service. Ordered middleware can modify the request. Use Why this request to check the current rules.", "Select a service, set a host rule and select listeners. Use Access policy to review caller restrictions. Save applies changes immediately.", ["routes","services","middlewares","entrypoints"]],
  services: ["Services", "A service is a destination or pool. A router directs traffic to it. Keep connection defaults unless the app has specific requirements.", "Use http://127.0.0.1:8000 for a local app. Add another URL for balancing. Enable health checks only for a path that answers reliably. Split traffic when you already have separate services.", ["deployments?task=proxy","routers","workloads"]],
  middlewares: ["Middlewares", "Apply reusable behavior to matching requests. Create a policy here, then attach it to a router in the intended order.", "Set a request limit for a busy API. Monitor normal users before tightening it or adding exceptions.", ["routers","insights"]],
  certificates: ["Certificates", "A private CA requires client trust. Staging is for tests. For a public certificate verify issuance and test the domain from outside.", "Point DNS at your server and make port 80 reachable for HTTP-01. Wildcards need DNS-01. Uploaded certificates need a matching key and manual replacement.", ["routes","entrypoints","diagnostics"]],
  security: ["Account security", "Manage your sign-in methods and see recent access. Administrators can manage users and review Activity. Owners can preview rules in Protection.", "Use a private connection. Review Alerts and use Sessions to sign out everywhere. Save recovery codes offline. Use localhost or your configured HTTPS name for passkeys. End sessions you no longer use.", ["diagnostics","config"]],
  config: ["Config", "Use YAML for the complete proxy configuration. Validate and review the diff before applying. Redacted values keep their stored secrets.", "If the revision changes, reload and reconcile your edits. Review history before restoring. Changes to the admin listener require a restart.", ["routes","entrypoints","diagnostics"]],
};
const shortcuts: Record<string,string> = { "projects?task=template&framework=fastapi":"FastAPI commands", "deployments?task=proxy":"Add reverse proxy", "deployments?task=app":"Start an app", "deployments?task=infra":"Database or cache" };

export default function Guide({route, viewer, onClose}: {route:string; viewer:boolean; onClose:()=>void}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, search] = useState("");
  useLayoutEffect(() => {
    const previous = document.activeElement;
    const el = dialog.current!;
    el.showModal();
    return () => { el.close(); if (previous instanceof HTMLElement) previous.focus(); };
  }, []);
  const aliases: Record<string,string> = { routes: "nginx proxy_pass caddyfile ssl", migration: "nginx caddyfile traefik apache tomcat", certificates: "ssl acme renew", services: "dialTimeout responseTimeout loadBalancer", deployments: "postgres mysql qdrant valkey fastapi docker podman", diagnostics: "2fa mfa login viewer totp" };
  const results = query.trim() ? Object.keys(topics).filter((key) => (topics[key].join(" ") + " " + (aliases[key] || "")).toLowerCase().includes(query.trim().toLowerCase())) : [route];
  return <dialog className="ph-dialog guide" ref={dialog} aria-labelledby="guide-title" onCancel={onClose} onKeyDown={(event) => {
    if (event.key === "Escape") { event.preventDefault(); onClose(); }
  }}>
    <header><h2 id="guide-title">Console guide</h2><button className="btn ghost" onClick={onClose}>Close</button></header>
    {viewer ? <p>{route === "security" ? topics.security[2] : topics.overview[1]} Your account can monitor System and manage its own sign-in settings.</p> : <>
      <input type="search" aria-label="Search help" autoFocus placeholder="Find a task, menu or setting" value={query} onChange={(e) => search(e.target.value)} />
      {!results.length && <p role="status">No matches. Try domain, certificate, FastAPI or logs.</p>}
      {results.map((id) => {
        const [title, what, example, related] = topics[id] || topics.overview;
        return <section key={id}>
          <h3>{title}</h3><p>{what}</p>
          <p className="hint">{example}</p>
          <nav aria-label={"Related to " + title}>
            {(id === route ? related : [id]).map((key) => <a key={key} href={"#/" + key} onClick={onClose}>{shortcuts[key] || topics[key][0]} →</a>)}
          </nav>
        </section>;
      })}
    </>}
  </dialog>;
}
