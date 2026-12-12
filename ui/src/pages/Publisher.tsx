import { useState } from "react";
import { send } from "../api";

export function Publisher({ kind, name, enabled, reload }: {
  kind: "apps" | "sites"; name: string; enabled: boolean; reload: () => void;
}) {
  const [secret, setSecret] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const target = kind + "/" + encodeURIComponent(name);
  async function change(remove: boolean) {
    if ((remove || enabled || secret) && !window.confirm("Invalidate the current pipeline credential for " + name + "?")) return;
    setBusy(true);
    setError("");
    try {
      const value = await send<{ token: string }>("/api/publishers/" + target, { method: remove ? "DELETE" : "POST" });
      setSecret(value.token);
      reload();
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  return <details className="job-advanced" onToggle={(e) => { if (!e.currentTarget.open) setSecret(""); }}>
    <summary>External pipeline · {enabled || secret ? "Enabled" : "Off"}</summary>
    <p className="hint">{kind === "apps" ? "Publish a digest from the active image repository." : "Publish a complete ZIP release."} Use the scoped token with scripts/publish.py over HTTPS or a local tunnel.</p>
    <code style={{ overflowWrap: "anywhere" }}>/api/releases/{target}</code>
    <div className="job-actions">
      <button className="btn ghost" disabled={busy} onClick={() => void change(false)}>{enabled || secret ? "Rotate token" : "Create token"}</button>
      {(enabled || secret) && <button className="btn danger" disabled={busy} onClick={() => void change(true)}>Revoke</button>}
    </div>
    {secret && <label>Save once as PINGHUB_PUBLISH_TOKEN<input readOnly value={secret} onFocus={(e) => e.target.select()} /></label>}
    {error && <p role="alert" className="error">{error}</p>}
  </details>;
}
