import { useState } from "react";

export default function LocalTrust() {
  const [identity, setIdentity] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const inspect = async () => {
    setBusy(true);
    setError("");
    setIdentity("");
    try {
      const response = await fetch("/api/ca", { cache: "no-store", redirect: "error" });
      if (!response.ok) throw new Error();
      const pin = response.headers.get("X-Pinghub-CA-SHA256");
      if (!pin || !/^[a-f0-9]{64}$/.test(pin)) throw new Error();
      setIdentity(pin);
    } catch {
      setError("Could not read this CA. Check the server with pinghubctl trust --status.");
    } finally {
      setBusy(false);
    }
  };
  return <details className="sheet tune">
    <summary>Local HTTPS</summary>
    <p>Run <code>pinghubctl trust</code> from the demo folder on the computer where you browse.</p>
    <p className="hint">Using Docker or another device? Download the public CA. In your downloads folder, run <code>pinghubctl trust --ca pinghub-local-ca.pem</code>.</p>
    <p className="hint">Only trust a CA you control. It can authenticate other sites too. Compare the fingerprint with a trusted server terminal before approving.</p>
    <div className="actions">
      <button className="btn ghost" type="button" disabled={busy} onClick={inspect}>{busy ? "Checking…" : "Show fingerprint"}</button>
      <a className="btn ghost" href="/api/ca">Download CA</a>
    </div>
    {identity && <p role="status">SHA-256 <code style={{overflowWrap: "anywhere"}}>{identity}</code></p>}
    {error && <p className="error" role="alert">{error}</p>}
    <p className="hint">Review with <code>pinghubctl trust --list</code>. Undo with <code>pinghubctl untrust</code> from the demo folder or use <code>--fingerprint</code> with the full SHA-256.</p>
  </details>;
}
