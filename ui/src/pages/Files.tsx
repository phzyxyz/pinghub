import { useEffect, useState } from "react";
import { api, type FileCdnView } from "../api";
import { formatBytes } from "../charts";

export function FilesPage() {
  const [cdns, setCdns] = useState<FileCdnView[]>([]);
  const [base, setBase] = useState("http://127.0.0.1:9081");
  const [open, setOpen] = useState("");
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [project, setProject] = useState(() => sessionStorage.getItem("pinghub-cdn-project") ?? "");
  const [host, setHost] = useState("");
  const [priv, setPriv] = useState(false);

  const load = () => api.fileCdns().then((body) => {
    setCdns(body.cdns);
    setBase(body.base);
    const wanted = sessionStorage.getItem("pinghub-cdn-project");
    if (wanted) {
      sessionStorage.removeItem("pinghub-cdn-project");
      const match = body.cdns.find((cdn) => cdn.project === wanted);
      if (match) setOpen(match.name);
    }
  }).catch((reason: Error) => setError(reason.message));
  useEffect(() => { load(); }, []);
  const current = cdns.find((cdn) => cdn.name === open) ?? null;

  return (
    <>
      <header className="top">
        <div>
          <h1>File CDN</h1>
          <p className="lede">Each file CDN belongs to a project. It stores many paths, keeps the previous version when you replace a file, and can require a signed link.</p>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      {!current && (
        <div className="cluster">
          <article className="sheet">
            <h2>New file CDN</h2>
            <form className="form-grid" onSubmit={(event) => {
              event.preventDefault();
              api.saveFileCdn({
                name: name.trim(), project: project.trim() || name.trim(), host: host.trim(), note: "",
                private: priv, listing: !priv, cacheSeconds: 3600, referrers: [],
              }).then(() => { setOpen(name.trim()); setName(""); load(); }).catch((reason: Error) => setError(reason.message));
            }}>
              <label><span>CDN name</span><input value={name} onChange={(event) => setName(event.target.value)} placeholder="docs" /></label>
              <label><span>Project</span><input value={project} onChange={(event) => setProject(event.target.value)} placeholder="shop" /></label>
              <label><span>Public host</span><input value={host} onChange={(event) => setHost(event.target.value)} placeholder="files.example.com" /></label>
              <label className="check"><input type="checkbox" checked={priv} onChange={(event) => setPriv(event.target.checked)} /><span>Private, signed URLs only</span></label>
              <button className="btn" type="submit">Create CDN</button>
            </form>
          </article>
          {cdns.length > 0 && (
            <article className="sheet">
              <h2>Libraries</h2>
              <div className="list">
                {cdns.map((cdn) => (
                  <button className="item" key={cdn.name} type="button" onClick={() => setOpen(cdn.name)}>
                    {cdn.name}
                    <small>{cdn.project} · {cdn.assets.length} files · {cdn.hits} downloads</small>
                  </button>
                ))}
              </div>
            </article>
          )}
          {!cdns.length && <p className="sub">No file CDN yet. Create one under the project that should own it.</p>}
        </div>
      )}
      {current && <FileDesk cdn={current} base={base} onBack={() => setOpen("")} onReload={load} onError={setError} />}
    </>
  );
}

function FileDesk({ cdn, base, onBack, onReload, onError }: { cdn: FileCdnView; base: string; onBack: () => void; onReload: () => void; onError: (message: string) => void }) {
  const [folder, setFolder] = useState("");
  const [copied, setCopied] = useState("");
  async function copy(path: string, address: string) {
    try {
      await navigator.clipboard.writeText(address);
      setCopied(path);
    } catch (reason) {
      onError((reason as Error).message);
    }
  }
  const upload = (files: FileList | null) => {
    if (!files?.length) return;
    Promise.all(Array.from(files).map((file) => file.arrayBuffer().then((body) => api.uploadCdnFile(cdn.name, folder ? `${folder}/${file.name}` : file.name, body, file.type))))
      .then(onReload).catch((reason: Error) => onError(reason.message));
  };
  return (
    <div className="cluster">
      <article className="sheet">
        <div className="svc-head">
          <div>
            <h2>{cdn.name}</h2>
            <p className="hint">project {cdn.project} · {cdn.assets.length} files · {cdn.hits} downloads · {formatBytes(cdn.bytesOut)} · {cdn.private ? "private" : "public"}</p>
          </div>
          <div className="actions">
            <button className="btn ghost" type="button" onClick={onBack}>All CDNs</button>
            <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete file CDN ${cdn.name}?`)) api.deleteFileCdn(cdn.name).then(() => { onBack(); onReload(); }).catch((reason: Error) => onError(reason.message)); }}>Delete</button>
          </div>
        </div>
        <div className="form-grid">
          <label><span>Folder prefix</span><input value={folder} onChange={(event) => setFolder(event.target.value)} placeholder="guide" /></label>
          <label><span>Add many files</span><input type="file" multiple onChange={(event) => { upload(event.currentTarget.files); event.currentTarget.value = ""; }} /></label>
          <label><span>Or a zip</span><input type="file" accept=".zip" onChange={(event) => {
            const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
            if (!file) return;
            file.arrayBuffer().then((body) => api.uploadCdnFileZip(cdn.name, body)).then(onReload).catch((reason: Error) => onError(reason.message));
          }} /></label>
        </div>
        <p className="hint">Replacing a path keeps the previous bytes as a version. Private CDNs need a signed link. Downloads accept Range: bytes=.</p>
      </article>
      {cdn.assets.map((asset) => {
        const url = `${base}/cdn/f/${cdn.name}/${asset.path}`;
        return (
          <article className="card" key={asset.path}>
            <div className="svc-head">
              <div>
                <strong>{asset.path}</strong>
                <p className="hint">v{asset.version} · previous {asset.versions.join(", ") || "none"} · {formatBytes(asset.bytes)} · {asset.downloads} downloads</p>
                <p className="mono">{asset.sha256.slice(0, 16)} · {url}</p>
              </div>
              <div className="actions">
                <button className="btn ghost" type="button" onClick={() => void copy(asset.path, url)}>{copied === asset.path ? "Copied" : "Copy"}</button>
                <button className="btn ghost" type="button" onClick={() => api.signCdnFile(cdn.name, asset.path, 3600).then((body) => navigator.clipboard.writeText(body.url)).catch((reason: Error) => onError(reason.message))}>Sign 1h</button>
                <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete ${asset.path}?`)) api.deleteCdnFile(cdn.name, asset.path).then(onReload).catch((reason: Error) => onError(reason.message)); }}>Delete</button>
              </div>
            </div>
          </article>
        );
      })}
      {!cdn.assets.length && <p className="sub">This CDN has no files yet.</p>}
    </div>
  );
}
