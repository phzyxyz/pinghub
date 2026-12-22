import { cdnUrl } from "../cdnUrl";
import { IconButton } from "../icons";
import { useEffect, useMemo, useState } from "react";
import { api, type ImageCdnView } from "../api";
import { formatBytes } from "../charts";

export function ImagesPage() {
  const [cdns, setCdns] = useState<ImageCdnView[]>([]);
  const [base, setBase] = useState("http://127.0.0.1:9081");
  const [open, setOpen] = useState("");
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [project, setProject] = useState(() => sessionStorage.getItem("pinghub-cdn-project") ?? "");
  const [host, setHost] = useState("");

  const load = () => api.imageCdns().then((body) => {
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
          <h1>Image CDN</h1>
          <p className="lede">Original images, presets, and cache.</p>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      {!current && (
        <div className="cluster">
          <article className="sheet">
            <h2>New image CDN</h2>
            <form className="form-grid" onSubmit={(event) => {
              event.preventDefault();
              api.saveImageCdn({
                name: name.trim(), project: project.trim() || name.trim(), host: host.trim(), note: "", sign: false,
                cacheSeconds: 86400, referrers: [], presets: {},
              }).then(() => { setOpen(name.trim()); setName(""); load(); }).catch((reason: Error) => setError(reason.message));
            }}>
              <label><span>CDN name</span><input value={name} onChange={(event) => setName(event.target.value)} placeholder="photos" /></label>
              <label><span>Project</span><input value={project} onChange={(event) => setProject(event.target.value)} placeholder="shop" /></label>
              <label><span>Public host</span><input value={host} onChange={(event) => setHost(event.target.value)} placeholder="images.example.com" /></label>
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
                    <small>{cdn.project} · {cdn.assets.length} images · {cdn.hits} hits</small>
                  </button>
                ))}
              </div>
            </article>
          )}
          {!cdns.length && <p className="sub">No image CDN yet. Create one under the project that should own it.</p>}
        </div>
      )}
      {current && <CdnDesk cdn={current} base={base} onBack={() => setOpen("")} onReload={load} onError={setError} />}
    </>
  );
}

function CdnDesk({ cdn, base, onBack, onReload, onError }: { cdn: ImageCdnView; base: string; onBack: () => void; onReload: () => void; onError: (message: string) => void }) {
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
  const presets = Object.keys(cdn.presets);
  const [selection, setPreset] = useState("thumb");
  const preset = presets.includes(selection) ? selection : "";
  const folders = useMemo(() => Array.from(new Set(cdn.assets.map((asset) => asset.path.includes("/") ? asset.path.slice(0, asset.path.lastIndexOf("/")) : ""))), [cdn.assets]);
  const shown = cdn.assets.filter((asset) => !folder || asset.path.startsWith(`${folder}/`) || asset.path.startsWith(folder));
  const hitRate = cdn.hits + cdn.misses === 0 ? "—" : `${Math.round((cdn.hits / (cdn.hits + cdn.misses)) * 100)}%`;
  const upload = (files: FileList | null) => {
    if (!files?.length) return;
    const queue = Array.from(files);
    Promise.all(queue.map((file) => file.arrayBuffer().then((body) => api.uploadCdnImage(cdn.name, folder ? `${folder}/${file.name}` : file.name, body))))
      .then(onReload).catch((reason: Error) => onError(reason.message));
  };
  return (
    <div className="cluster">
      <article className="sheet">
        <div className="svc-head">
          <div>
            <h2>{cdn.name}</h2>
            <p className="hint">project {cdn.project} · {cdn.assets.length} originals · cache {hitRate} · {cdn.cacheFiles} cached renders · {formatBytes(cdn.bytesOut)} out</p>
          </div>
          <div className="actions">
            <IconButton icon="back" label="All CDNs" onClick={onBack} />
            <button className="btn ghost" type="button" onClick={() => api.purgeCdnImages(cdn.name).then(onReload).catch((reason: Error) => onError(reason.message))}>Purge cache</button>
            <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete image CDN ${cdn.name}?`)) api.deleteImageCdn(cdn.name).then(() => { onBack(); onReload(); }).catch((reason: Error) => onError(reason.message)); }}>Delete</button>
          </div>
        </div>
        <div className="form-grid">
          <label><span>Folder prefix</span><input value={folder} onChange={(event) => setFolder(event.target.value)} placeholder="blog/2026" /></label>
          <label><span>Preset for copied URLs</span>
            <select value={preset} onChange={(event) => setPreset(presets[event.currentTarget.selectedIndex] ?? "")}>
              {presets.map((name) => <option key={name}>{name}</option>)}
              <option value="">original</option>
            </select>
          </label>
          <label><span>Add many images</span><input type="file" accept="image/*" multiple onChange={(event) => { upload(event.currentTarget.files); event.currentTarget.value = ""; }} /></label>
          <label><span>Or a zip of images</span><input type="file" accept=".zip" onChange={(event) => {
            const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
            if (!file) return;
            file.arrayBuffer().then((body) => api.uploadCdnImageZip(cdn.name, body)).then(onReload).catch((reason: Error) => onError(reason.message));
          }} /></label>
        </div>
        <p className="hint">Presets: {Object.entries(cdn.presets).map(([key, item]) => `${key} ${item.width}×${item.height} ${item.fit} ${item.format}`).join(" · ")}</p>
        <p className="hint">Live overrides: ?w=&h=&fit=cover|contain|fill&fmt=webp|jpeg|png|auto&q=&grav=center|north|south|east|west&blur=&sharpen=1&rot=90</p>
        {folders.some(Boolean) && (
          <div className="actions">
            {folders.filter(Boolean).map((item) => <button key={item} className="btn ghost" type="button" onClick={() => setFolder(item)}>{item}</button>)}
          </div>
        )}
      </article>
      {shown.map((asset) => {
        const url = cdnUrl(base, "i", cdn.name, asset.path, preset);
        return (
          <article className="card" key={asset.path}>
            <div className="svc-head">
              <div>
                <strong>{asset.path}</strong>
                <p className="hint">{asset.width}×{asset.height} · {formatBytes(asset.bytes)} · {asset.contentType}</p>
                <p className="mono">{url ?? "Invalid asset URL"}</p>
              </div>
              <div className="actions">
                {url && <IconButton icon={copied === asset.path ? "check" : "copy"} label={copied === asset.path ? "Copied" : "Copy"} onClick={() => void copy(asset.path, url)} />}
                <button className="btn ghost" type="button" onClick={() => api.signCdnImage(cdn.name, asset.path, 3600).then((body) => navigator.clipboard.writeText(body.url)).catch((reason: Error) => onError(reason.message))}>Sign 1h</button>
                <button className="btn ghost" type="button" onClick={() => api.purgeCdnImages(cdn.name, asset.path).then(onReload).catch((reason: Error) => onError(reason.message))}>Purge</button>
                <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete ${asset.path}?`)) api.deleteCdnImage(cdn.name, asset.path).then(onReload).catch((reason: Error) => onError(reason.message)); }}>Delete</button>
              </div>
            </div>
            {url && <img alt="" className="frame" src={url} referrerPolicy="strict-origin" />}
          </article>
        );
      })}
      {!shown.length && <p className="sub">This CDN has no images in that folder. Add a batch or a zip.</p>}
    </div>
  );
}
