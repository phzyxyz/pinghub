import { useEffect, useState } from "react";
import { Publisher } from "./Publisher";
import { api, send, type SiteView } from "../api";
import { formatBytes } from "../charts";

export function SitesPage() {
  const [sites, setSites] = useState<SiteView[]>([]);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [project, setProject] = useState("");
  const [spa, setSpa] = useState(true);

  const load = () => api.sites().then(setSites).catch((reason: Error) => setError(reason.message));
  useEffect(() => { load(); }, []);

  return (
    <>
      <header className="top"><div><h1>Sites</h1><p className="lede">Upload a complete build as a ZIP or use your pipeline. Each release keeps one rollback.</p></div></header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <article className="sheet">
          <h2>New site</h2>
          <form className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            api.saveSite({ name: name.trim(), host: host.trim(), project: project.trim(), spa, note: "" }).then(() => { setName(""); setHost(""); load(); }).catch((reason: Error) => setError(reason.message));
          }}>
            <label><span>Name</span><input required value={name} onChange={(event) => setName(event.target.value)} placeholder="web" /></label>
            <label><span>Hostname</span><input value={host} onChange={(event) => setHost(event.target.value)} placeholder="app.example.com" /></label>
            <label><span>Project quota</span><input value={project} onChange={(event) => setProject(event.target.value)} placeholder="same as the name if empty" /></label>
            <label className="check"><input type="checkbox" checked={spa} onChange={(event) => setSpa(event.target.checked)} /><span>Single-page fallback to index.html</span></label>
            <button className="btn" type="submit">Create</button>
          </form>
        </article>
        {sites.map((site) => <SiteCard key={site.name} site={site} onChange={load} onError={setError} />)}
      </div>
    </>
  );
}

function SiteCard({ site, onChange, onError }: { site: SiteView; onChange: () => void; onError: (message: string) => void }) {
  const [path, setPath] = useState("index.html");
  return (
    <article className="card">
      <div className="svc-head">
        <div>
          <h2>{site.name}</h2>
          <p className="hint">{site.files} files · {formatBytes(site.bytes)}{site.host ? ` · ${site.host}` : ""}{site.spa ? " · spa" : ""}</p>
        </div>
        <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete site ${site.name}?`)) api.deleteSite(site.name).then(onChange).catch((reason: Error) => onError(reason.message)); }}>Delete</button>
      </div>
      <div className="form-grid">
        <label><span>Path inside the site</span><input value={path} onChange={(event) => setPath(event.target.value)} /></label>
        <label><span>File</span><input type="file" onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (!file) return;
          file.arrayBuffer().then((body) => api.uploadSiteFile(site.name, path || file.name, body, file.type)).then(onChange).catch((reason: Error) => onError(reason.message));
        }} /></label>
        <label><span>Publish ZIP · replaces all files</span><input type="file" accept=".zip" onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (!file) return;
          if (site.files && !window.confirm("Replace all files on " + site.name + " with this release?")) return;
          file.arrayBuffer().then((body) => api.uploadSiteZip(site.name, body)).then(onChange).catch((reason: Error) => onError(reason.message));
        }} /></label>
      </div>
      {site.canRollback && <button className="btn ghost" onClick={() => {
        if (window.confirm("Restore the previous files for " + site.name + "?")) {
          send("/api/sites/" + encodeURIComponent(site.name) + "/rollback", { method: "POST" }).then(onChange).catch((e: Error) => onError(e.message));
        }
      }}>Roll back files</button>}
      <Publisher name={site.name} kind="sites" enabled={!!site.publisherEnabled} reload={onChange} />
    </article>
  );
}
