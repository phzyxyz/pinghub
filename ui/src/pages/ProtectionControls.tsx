import { lazy, Suspense, useEffect, useState } from "react";
import { api, type ConfigView, type EntryPoint, type TrafficLimit, type TrafficProtection } from "../api";

const SourceOverrides = lazy(() => import("./SourceOverrides"));

const LOGIN_DEFAULTS = { enabled: true, failedAttempts: 5, lockSeconds: 300 };

type LimitKey = Exclude<keyof TrafficProtection, "loginLockout">;

function LimitField({ label, value, defaultLabel, defaultValue, onChange }: {
  label: string;
  value?: TrafficLimit;
  defaultLabel: string;
  defaultValue: number;
  onChange: (value?: TrafficLimit) => void;
}) {
  const custom = typeof value === "number";
  return <fieldset className="protection-limit">
    <legend>{label}</legend>
    <label><span className="sr-only">Policy</span>
      <select value={custom ? "custom" : value ?? "default"} onChange={(event) => {
        const mode = event.target.value;
        onChange(mode === "custom" ? defaultValue : mode === "off" ? "off" : undefined);
      }}>
        <option value="default">{defaultLabel}</option>
        <option value="custom">Custom</option>
        <option value="off">Off</option>
      </select>
    </label>
    {custom && <label><span className="sr-only">Limit</span>
      <input type="number" min="1" max={4294967295} required value={value || ""} onChange={(event) => onChange(Number(event.target.value))} />
    </label>}
  </fieldset>;
}

export function ListenerProtection({ entry, policy, onChange }: {
  entry: EntryPoint;
  policy: TrafficProtection & { defaultInFlightPerClient?: number };
  onChange: (entry: EntryPoint) => void;
}) {
  const [open, setOpen] = useState(false);
  const limits = entry.connectionLimits ?? {};
  const setLimit = (key: "total" | "perIp", value?: TrafficLimit) => onChange({ ...entry, connectionLimits: { ...limits, [key]: value } });
  const setHttp = (http: EntryPoint["http"]) => onChange({ ...entry, http });
  return <details className="protection-details" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Traffic protection</summary>
    <div className="form-grid">
      <LimitField label="Total connections on this listener" value={limits.total} defaultLabel="Transport limit only" defaultValue={4096}
        onChange={(value) => setLimit("total", value)} />
      <LimitField label="Connections per IP on this listener" value={limits.perIp} defaultLabel="Inherit process policy" defaultValue={64}
        onChange={(value) => setLimit("perIp", value)} />
    </div>
    {open && <Suspense fallback={<p className="sub" role="status">Loading source overrides…</p>}>
      <SourceOverrides scope="connection" rules={limits.sourceOverrides}
        perIp={Number(limits.perIp ?? policy.connectionsPerIp) || 64}
        trustedPeers={entry.proxyProtocol?.trusted} tunnel={!!entry.tcp}
        onChange={(sourceOverrides) => onChange({ ...entry, connectionLimits: { ...limits, sourceOverrides } })} />
      {(!entry.tcp || !!entry.http.concurrencyOverrides?.length) && <SourceOverrides scope="request"
        rules={entry.http.concurrencyOverrides} perIp={Number(policy.inFlightRequestsPerIp) || policy.defaultInFlightPerClient || 256}
        trustedPeers={entry.proxyProtocol?.trusted}
        onChange={(concurrencyOverrides) => setHttp({ ...entry.http, concurrencyOverrides })} />}
    </Suspense>}
    {!entry.tcp && <div className="form-grid">
      <label className="check">
        <input type="checkbox" checked={!entry.http.disableBodyLimit}
          onChange={(event) => setHttp({ ...entry.http, disableBodyLimit: !event.target.checked })} />
        Limit HTTP request bodies on this listener
      </label>
      {!entry.http.disableBodyLimit && <label><span>Maximum request bytes</span>
        <input type="number" min="0" value={entry.http.maxBodyBytes} onChange={(event) => setHttp({ ...entry.http, maxBodyBytes: Number(event.target.value) })} />
      </label>}
    </div>}
  </details>;
}

export function ProtectionSettings({ view, onApply }: { view: ConfigView; onApply: (view: ConfigView) => void }) {
  const saved = view.config.trafficProtection;
  const [draft, setDraft] = useState<TrafficProtection>(saved ?? {});
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const login = draft.loginLockout ?? LOGIN_DEFAULTS;
  const limits: [LimitKey, string, number][] = [
    ["tcpConnections", "HTTP connections over TCP", 16384],
    ["quicConnections", "HTTP/3 connections per listener", 4096],
    ["quicRequests", "Concurrent HTTP/3 requests per listener", 4096],
    ["tunnelConnections", "TLS tunnel connections", 4096],
    ["connectionsPerIp", "Connections per IP", 64],
    ["inFlightRequests", "Concurrent HTTP requests", view.config.observe?.maxInFlight ?? 4096],
    ["inFlightRequestsPerIp", "Concurrent HTTP requests per IP", view.config.observe?.maxInFlightPerClient ?? 256],
  ];
  const savedJson = JSON.stringify(saved ?? {});
  const changed = savedJson !== JSON.stringify(draft);
  useEffect(() => setDraft(JSON.parse(savedJson) as TrafficProtection), [savedJson]);
  return <details className="card protection-details">
    <summary>Traffic protection</summary>
    <form onSubmit={async (event) => {
      event.preventDefault();
      setError("");
      setNote("");
      setPending(true);
      try {
        const next = await api.setTrafficProtection(view.revision, draft);
        onApply(next);
        setDraft(next.config.trafficProtection ?? {});
        setNote("Traffic protection updated.");
      } catch (reason) {
        setError((reason as Error).message);
      } finally {
        setPending(false);
      }
    }}>
      <p className="hint">Lowering a limit leaves open connections and requests to finish. Configure listener overrides in Entrypoints.</p>
      <div className="form-grid">
        {limits.map(([key, label, value]) => <LimitField key={key} label={label} value={draft[key]}
          defaultLabel={"Default (" + value.toLocaleString() + ")"} defaultValue={value}
          onChange={(setting) => setDraft({ ...draft, [key]: setting })} />)}
      </div>
      <label className="check"><input type="checkbox" checked={login.enabled}
        onChange={(event) => setDraft({ ...draft, loginLockout: { ...login, enabled: event.target.checked } })} />
        Limit repeated failed dashboard sign-ins
      </label>
      {login.enabled && <div className="form-grid">
        <label><span>Failed attempts per IP</span><input required type="number" min="1" max={4294967295}
          value={login.failedAttempts || ""} onChange={(event) => setDraft({ ...draft, loginLockout: { ...login, failedAttempts: Number(event.target.value) } })} /></label>
        <label><span>Lockout seconds</span><input required type="number" min="1" max={Number.MAX_SAFE_INTEGER}
          value={login.lockSeconds || ""} onChange={(event) => setDraft({ ...draft, loginLockout: { ...login, lockSeconds: Number(event.target.value) } })} /></label>
      </div>}
      {error && <p className="error" role="alert">{error}</p>}
      {note && <p className="sub" role="status">{note}</p>}
      <button type="submit" className="btn" disabled={pending || !changed}>{pending ? "Applying…" : "Apply traffic protection"}</button>
    </form>
  </details>;
}
