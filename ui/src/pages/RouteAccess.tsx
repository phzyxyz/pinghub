import { useEffect, useRef, useState } from "react";
import { api, type ConfigView, type JwtAccess, type RouteAccessDraft, type RouteAccessPolicy, type RouteAccessPreview } from "../api";
import "./route-access.css";

const newJwt: JwtAccess = { issuer: "", audience: "", jwksUrl: "", tokenType: "at+jwt" };
const newLimit = { requestsPerSecond: 10, burst: 20 };

function scopeList(text: string): string[] {
  return text.trim().split(/\s+/).filter(Boolean);
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export default function RouteAccess({ name, version, initial, onSave }: {
  name: string; version: number; initial?: RouteAccessPolicy; onSave: (view: ConfigView) => void;
}) {
  const [policy, setPolicy] = useState<RouteAccessPolicy | null>(initial ?? null);
  const [required, setRequired] = useState(initial?.requiredScopes?.join(" ") ?? "");
  const [keyName, setKeyName] = useState("");
  const [keyScopes, setKeyScopes] = useState("");
  const [revealed, setRevealed] = useState<{ name: string; value: string }>();
  const [review, setReview] = useState<{ sent: RouteAccessDraft; result: RouteAccessPreview }>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const reviewTitle = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    setPolicy(initial ?? null);
    setRequired(initial?.requiredScopes?.join(" ") ?? "");
    setReview(undefined);
  }, [initial, version]);

  useEffect(() => { if (review) reviewTitle.current?.focus(); }, [review]);

  function edit(next: RouteAccessPolicy | null) {
    setPolicy(next);
    setReview(undefined);
    setError("");
    setMessage("");
  }

  const keys = policy?.apiKeys ?? {};
  const normalizedName = keyName.trim();
  const rotates = Object.hasOwn(keys, normalizedName);

  async function generate() {
    if (!policy || !/^[A-Za-z0-9._-]{1,64}$/.test(normalizedName)) {
      setError("Use letters, digits, dots, underscores, or hyphens for the key name.");
      return;
    }
    if (!globalThis.crypto?.subtle) {
      setError("Open the console over HTTPS or localhost to generate a key.");
      return;
    }
    setBusy(true);
    try {
      const value = `phk_${base64url(crypto.getRandomValues(new Uint8Array(32)))}`;
      const sha256 = base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
      edit({ ...policy, apiKeys: { ...keys, [normalizedName]: { sha256, scopes: scopeList(keyScopes) } } });
      setRevealed({ name: normalizedName, value });
      setKeyName("");
      setKeyScopes("");
    } catch {
      setError("Could not generate the key.");
    } finally { setBusy(false); }
  }

  async function preview() {
    const sent = { version, policy: policy && { ...policy, requiredScopes: scopeList(required) } };
    setBusy(true);
    setError("");
    setMessage("");
    setReview(undefined);
    try {
      setReview({ sent, result: await api.previewRouteAccess(name, sent) });
    } catch (reason) { setError((reason as Error).message); }
    finally { setBusy(false); }
  }

  async function apply() {
    if (!review || review.sent.version !== version) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      onSave(await api.applyRouteAccess(name, review.sent));
      setReview(undefined);
      setMessage(review.result.enabled ? "Access policy applied." : "Access policy disabled.");
    } catch (reason) { setError((reason as Error).message); }
    finally { setBusy(false); }
  }

  return <section className="route-access" aria-label="Route access policy">
    <fieldset className="route-access-fields" disabled={busy}>
      <legend className="sr-only">Route access settings</legend>
      <label className="route-access-toggle"><input type="checkbox" checked={policy !== null} onChange={(event) => {
        edit(event.target.checked ? initial ?? {} : null);
        setRequired(initial?.requiredScopes?.join(" ") ?? "");
        setRevealed(undefined);
      }} /> Require credentials</label>
      {policy && <>
        <label className="route-access-toggle"><input type="checkbox" checked={Boolean(policy.jwt)} onChange={(event) =>
          edit({ ...policy, jwt: event.target.checked ? newJwt : undefined })
        } /> Accept JWTs</label>
        {policy.jwt && <div className="form-grid">
          {([["issuer", "Issuer"], ["audience", "Audience"], ["jwksUrl", "Signing key URL"], ["tokenType", "Token type"]] as const)
            .map(([field, label]) => <label key={field}><span>{label}</span>
              <input autoComplete="off" spellCheck={false} value={policy.jwt![field]} onChange={(event) =>
                edit({ ...policy, jwt: { ...policy.jwt!, [field]: event.target.value } })
              } />
            </label>)}
        </div>}
        <label><span>Required scopes</span><input value={required} placeholder="read write" onChange={(event) => {
          setRequired(event.target.value);
          setReview(undefined);
          setMessage("");
          setError("");
        }} /></label>
        <fieldset className="route-access-keys">
          <legend>API keys</legend>
          {Object.entries(keys).map(([id, key]) => <div className="route-access-key" key={id}>
            <span><strong>{id}</strong>{key.scopes?.length ? <small>{key.scopes.join(" ")}</small> : null}</span>
            <button type="button" className="btn danger" aria-label={`Revoke ${id}`} onClick={() => {
              const remaining = { ...keys };
              delete remaining[id];
              edit({ ...policy, apiKeys: remaining });
              if (revealed?.name === id) setRevealed(undefined);
            }}>Revoke</button>
          </div>)}
          <div className="form-grid">
            <label><span>Key name</span><input autoComplete="off" value={keyName} onChange={(event) => setKeyName(event.target.value)} /></label>
            <label><span>Key scopes</span><input autoComplete="off" value={keyScopes} onChange={(event) => setKeyScopes(event.target.value)} /></label>
          </div>
          <button type="button" className="btn" disabled={!normalizedName} onClick={generate}>{rotates ? "Rotate key" : "Generate key"}</button>
          {revealed && <div className="route-access-reveal">
            <label><span>Copy the key for {revealed.name}</span>
              <input className="mono" value={revealed.value} readOnly onFocus={(event) => event.currentTarget.select()} />
            </label>
            <div className="row">
              <button type="button" className="btn" onClick={async () => {
                try { await navigator.clipboard.writeText(revealed.value); setMessage("Key copied."); }
                catch { setMessage("Select the key and copy it manually."); }
              }}>Copy key</button>
              <button type="button" className="btn" onClick={() => setRevealed(undefined)}>Hide key</button>
            </div>
          </div>}
        </fieldset>
        <label className="route-access-toggle"><input type="checkbox" checked={Boolean(policy.callerLimit)} onChange={(event) =>
          edit({ ...policy, callerLimit: event.target.checked ? newLimit : undefined })
        } /> Limit each caller</label>
        {policy.callerLimit && <div className="form-grid">
          {([["requestsPerSecond", "Requests per second"], ["burst", "Burst"]] as const).map(([field, label]) =>
            <label key={field}><span>{label}</span><input type="number" min={1} max={100000} value={policy.callerLimit![field] || ""}
              onChange={(event) => edit({ ...policy, callerLimit: { ...policy.callerLimit!, [field]: Number(event.target.value) } })} /></label>
          )}
        </div>}
      </>}
    </fieldset>
    {review && <div className="route-access-review">
      <h3 tabIndex={-1} ref={reviewTitle}>Review access</h3>
      <dl>
        <dt>Route</dt><dd>{review.result.route} <code>{review.result.rule}</code></dd>
        <dt>Service</dt><dd>{review.result.service}</dd>
        <dt>Listeners</dt><dd>{review.result.listeners.join(", ")}</dd>
        {review.result.otherRoutes.length > 0 && <><dt>Other routes to this service</dt><dd>{review.result.otherRoutes.join(", ")}</dd></>}
        <dt>Credentials</dt><dd>{review.result.enabled
          ? [review.result.jwt && "JWT", review.result.keys.length > 0 && `API keys (${review.result.keys.length})`].filter(Boolean).join(" and ") || "No callers allowed"
          : "Any caller matching this route"}</dd>
        {review.result.jwt && <><dt>JWT audience</dt><dd>{review.result.jwt.audience}</dd><dt>Signing keys</dt><dd>{review.result.signingKeysReady ? "Verified" : "Unavailable"}</dd></>}
        {review.result.requiredScopes.length > 0 && <><dt>Required scopes</dt><dd>{review.result.requiredScopes.join(" ")}</dd></>}
        {review.result.changedKeys.length > 0 && <><dt>Keys changed or revoked</dt><dd>{review.result.changedKeys.join(", ")}</dd></>}
        {review.result.callerLimit && <><dt>Per caller</dt><dd>{review.result.callerLimit.requestsPerSecond} req/s · Burst {review.result.callerLimit.burst}</dd></>}
      </dl>
    </div>}
    {error && <p className="error" role="alert">{error}</p>}
    {message && <p className="muted" role="status">{message}</p>}
    <div className="row">
      <button className="btn" type="button" disabled={busy} onClick={preview}>Preview policy</button>
      {review && <button className="btn" type="button" disabled={busy || review.sent.version !== version} onClick={apply}>Apply policy</button>}
      {busy && <span className="muted" role="status">Working…</span>}
    </div>
  </section>;
}
