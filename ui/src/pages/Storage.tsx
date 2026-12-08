import { useEffect, useState } from "react";
import { api, type BucketView } from "../api";
import { formatBytes } from "../charts";

export function StoragePage() {
  const [buckets, setBuckets] = useState<BucketView[]>([]);
  const [endpoint, setEndpoint] = useState("");
  const [accessKey, setAccessKey] = useState("");
  const [secret, setSecret] = useState("");
  const [secretBusy, setSecretBusy] = useState(false);
  const [secretCopied, setSecretCopied] = useState(false);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [isPublic, setPublic] = useState(false);
  const [project, setProject] = useState("");

  const load = () => {
    api.buckets().then((body) => { setBuckets(body.buckets); setEndpoint(body.endpoint); setAccessKey(body.accessKey); }).catch((reason: Error) => setError(reason.message));
  };
  useEffect(() => { load(); }, []);

  return (
    <>
      <header className="top"><div><h1>Storage</h1><p className="lede">Buckets and objects on this machine. The same files answer a small S3 API: list, put, get, head, and delete, with a bearer token or Signature Version 4.</p></div></header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <article className="sheet">
          <p className="mono">endpoint {endpoint || "http://127.0.0.1:9081/s3"}</p>
          <p className="mono">access {accessKey || "pinghub"}</p>
          <div className="actions secret-controls">
            {secret && <code className="storage-secret" aria-label="Storage secret">{secret}</code>}
            <button className="btn ghost" type="button" disabled={secretBusy} aria-expanded={!!secret} onClick={() => {
              setSecretCopied(false);
              if (secret) { setSecret(""); return; }
              setSecretBusy(true);
              api.storageKeys().then((body) => setSecret(body.secretKey)).catch((reason: Error) => setError(reason.message)).finally(() => setSecretBusy(false));
            }}>{secret ? "Hide secret" : "Show secret"}</button>
            {secret && <button className="btn ghost" type="button" onClick={() =>
              navigator.clipboard.writeText(secret).then(() => setSecretCopied(true)).catch((reason: Error) => setError(reason.message))
            }>{secretCopied ? "Copied" : "Copy secret"}</button>}
            <button className="btn ghost" type="button" disabled={secretBusy} onClick={() => {
              if (!window.confirm("Rotate the storage secret? Clients using the current secret will need the new one.")) return;
              setSecretBusy(true);
              api.rotateKeys().then((body) => { setSecret(body.secretKey); setSecretCopied(false); })
                .catch((reason: Error) => setError(reason.message)).finally(() => setSecretBusy(false));
            }}>Rotate secret</button>
          </div>
          <form className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            api.saveBucket({ name: name.trim(), public: isPublic, project: project.trim() }).then(() => { setName(""); load(); }).catch((reason: Error) => setError(reason.message));
          }}>
            <label><span>Bucket</span><input required value={name} onChange={(event) => setName(event.target.value)} /></label>
            <label><span>Project quota</span><input value={project} onChange={(event) => setProject(event.target.value)} /></label>
            <label className="check"><input type="checkbox" checked={isPublic} onChange={(event) => setPublic(event.target.checked)} /><span>Public reads at /o/bucket/key</span></label>
            <button className="btn" type="submit">Create bucket</button>
          </form>
        </article>
        {!buckets.length && <p className="hint">No buckets yet.</p>}
        {buckets.map((bucket) => (
          <article className="card" key={bucket.name}>
            <div className="svc-head">
              <h2>{bucket.name}{bucket.public ? " · public" : ""}</h2>
              <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete bucket ${bucket.name}?`)) api.deleteBucket(bucket.name).then(load).catch((reason: Error) => setError(reason.message)); }}>Delete</button>
            </div>
            <label><span>Upload object</span><input type="file" onChange={(event) => {
              const file = event.currentTarget.files?.[0];
              event.currentTarget.value = "";
              if (!file) return;
              file.arrayBuffer().then((body) => api.uploadObject(bucket.name, file.name, body, file.type)).then(load).catch((reason: Error) => setError(reason.message));
            }} /></label>
            {!bucket.objects.length && <p className="hint">No objects in this bucket.</p>}
            <ul className="storage-objects">
              {bucket.objects.map((object) => (
                <li key={object.key}><code>{object.key}</code><span>{formatBytes(object.bytes)}</span> <button className="btn ghost" type="button" onClick={() => { if (window.confirm(`Remove ${object.key}?`)) api.deleteObject(bucket.name, object.key).then(load).catch((reason: Error) => setError(reason.message)); }}>Remove</button></li>
              ))}
            </ul>
          </article>
        ))}
      </div>
    </>
  );
}
