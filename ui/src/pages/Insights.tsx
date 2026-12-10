import { useLive } from "../live";
import { lazy, Suspense, useMemo, useState } from "react";
import { api, type Insights, type ProtectionCount } from "../api";
import { formatBytes, Gauge, Meter, StatusChart, TransferChart, type Sample } from "../charts";

const OverrideActivity = lazy(() => import("./SourceOverrides").then((module) => ({ default: module.OverrideActivity })));

export function InsightsPage() {
  const [data, setData] = useState<Insights | null>(null);
  const [span, setSpan] = useState<"live" | "day">("live");
  const [cursor, setCursor] = useState<number | null>(null);
  const [error, setError] = useState("");

  const [connections, setConnections] = useState(false);
  useLive(async (signal) => {
    try {
      setData(await api.insights(signal, span === "day", connections));
      setError("");
    } catch (reason) {
      if (!signal.aborted) setError((reason as Error).message);
    }
  }, true, span + String(connections));

  const samples = useMemo<Sample[]>(() => {
    if (!data) return [];
    if (span === "live") {
      return data.series.slice(-180).map((point) => ({
        t: point.t, s2: point.s2xx, s3: point.s3xx, s4: point.s4xx, s5: point.s5xx, inn: point.bytesIn, out: point.bytesOut,
      }));
    }
    return data.history.map((point) => ({
      t: point.t, s2: Math.max(0, point.requests - point.errors), s3: 0, s4: 0, s5: point.errors, inn: point.bytesIn, out: point.bytesOut,
    }));
  }, [data, span]);

  const focus = cursor != null ? samples[cursor] : samples.at(-1);
  const memPct = data && data.system.memoryTotal ? data.system.memoryUsed / data.system.memoryTotal : 0;

  return (
    <>
      <header className="top">
        <div>
          <h1>Insights</h1>
          <p className="lede">Request rates, status codes, and connections for this proxy.</p>
        </div>
        <div className="themes" role="group" aria-label="Time span">
          <button className={span === "live" ? "on" : ""} aria-pressed={span === "live"} type="button" onClick={() => { setSpan("live"); setCursor(null); }}>Live 3 min</button>
          <button className={span === "day" ? "on" : ""} aria-pressed={span === "day"} type="button" onClick={() => { setSpan("day"); setCursor(null); }}>24 h</button>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      <section className="instruments">
        <Gauge label="Req / s" value={data ? data.rps.toFixed(1) : "—"} tone="var(--copper)" />
        <Gauge label="p95" value={data ? `${data.p95Ms}` : "—"} unit="ms" tone="var(--info)" />
        <Gauge label="Errors" value={data ? (data.errorRatio * 100).toFixed(1) : "—"} unit={data ? "%" : undefined} pct={data?.errorRatio ?? 0} tone="var(--bad)" />
        <Gauge label="Ingress" value={data ? formatBytes(data.bytesIn) : "—"} pct={share(data?.bytesIn ?? 0, (data?.bytesIn ?? 0) + (data?.bytesOut ?? 0))} tone="var(--copper)" />
        <Gauge label="Egress" value={data ? formatBytes(data.bytesOut) : "—"} pct={share(data?.bytesOut ?? 0, (data?.bytesIn ?? 0) + (data?.bytesOut ?? 0))} tone="var(--copper-2)" />
        <Gauge label="Host CPU" value={data ? data.system.cpuPercent.toFixed(0) : "—"} unit={data ? "%" : undefined} pct={data ? data.system.cpuPercent / 100 : undefined} tone="var(--ok)" />
      </section>
      <div className="cluster">
        <section className="cockpit">
          <article className="card">
            <h2>Status mix</h2>
            <p className="readout">
              <span>{focus ? new Date(focus.t * 1000).toLocaleTimeString() : "—"}</span>
              <span className="key ok">2xx {focus?.s2 ?? 0}</span>
              <span className="key info">3xx {focus?.s3 ?? 0}</span>
              <span className="key copper">4xx {focus?.s4 ?? 0}</span>
              <span className="key bad">5xx {focus?.s5 ?? 0}</span>
            </p>
            <StatusChart samples={samples} cursor={cursor} onCursor={setCursor} />
          </article>
          <article className="card">
            <h2>Transfer</h2>
            <p className="readout">
              <span className="key copper">in {focus ? formatBytes(focus.inn) : "—"}</span>
              <span className="key teal">out {focus ? formatBytes(focus.out) : "—"}</span>
            </p>
            <TransferChart samples={samples} cursor={cursor} onCursor={setCursor} />
          </article>
        </section>
        <section className="cockpit">
          <article className="card">
            <h2>Failure tape</h2>
            {(data?.failures ?? []).length === 0 && <p className="sub">No 5xx responses in this process.</p>}
            <ul className="tape">
              {(data?.failures ?? []).slice().reverse().map((item, index) => (
                <li key={`${item.t}-${index}`}>
                  <time>{new Date(item.t * 1000).toLocaleTimeString()}</time>
                  <span>{item.router}</span>
                  <b className={item.status >= 500 ? "st5" : "st4"}>{item.status}</b>
                </li>
              ))}
            </ul>
          </article>
          <article className="card">
            <h2>Host</h2>
            <Meter label="CPU" value={data ? `${data.system.cpuPercent.toFixed(0)}%` : "—"} pct={data ? data.system.cpuPercent / 100 : 0} tone="var(--ok)" />
            <Meter
              label="Memory"
              value={data ? `${Math.round(memPct * 100)}%` : "—"}
              hint={data ? `${formatBytes(data.system.memoryUsed)} of ${formatBytes(data.system.memoryTotal)}` : undefined}
              pct={memPct}
              tone="var(--info)"
            />
          </article>
        </section>
        {data?.protections && <ProtectionSummary items={data.protections} />}
        <article className="card">
          <h2>Open connections</h2>
          <button className="btn ghost" aria-expanded={connections} onClick={() => setConnections(!connections)}>{connections ? "Hide session rows" : "Show session rows"}</button>
          <p className="readout">
            <span className="key copper">http {data?.open?.http ?? 0}</span>
            <span className="key teal">sse {data?.open?.sse ?? 0}</span>
            <span className="key info">websocket {data?.open?.websocket ?? 0}</span>
            <span className="key ok">grpc {data?.open?.grpc ?? 0}</span>
            <span className="key">tcp {data?.open?.tcp ?? 0}</span>
          </p>
          {connections && (data?.connections ?? []).length === 0 && <p className="sub">No long-lived sessions are open.</p>}
          {connections && (data?.connections ?? []).length > 0 && (
            <table>
              <thead>
                <tr><th>Lane</th><th>Name</th><th>Peer</th><th>Age</th><th>In</th><th>Out</th></tr>
              </thead>
              <tbody>
                {(data?.connections ?? []).map((row) => (
                  <tr key={row.id}>
                    <td>{row.lane}</td>
                    <td>{row.router}</td>
                    <td className="mono">{row.peer}</td>
                    <td className="mono">{formatAge(row.ageMs)}</td>
                    <td className="mono">{formatBytes(row.bytesIn)}</td>
                    <td className="mono">{formatBytes(row.bytesOut)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </article>
      </div>
    </>
  );
}

const PROTECTION_LABELS: Record<string, string> = {
  tcp_capacity: "HTTP TCP capacity",
  quic_capacity: "HTTP/3 connection capacity",
  quic_requests: "HTTP/3 request capacity",
  tunnel_capacity: "TLS tunnel capacity",
  listener_capacity: "Listener capacity",
  connections_per_ip: "Connections per IP",
  client_table_full: "Client tracking capacity",
  in_flight_requests: "Concurrent HTTP requests",
  in_flight_requests_per_ip: "Concurrent HTTP requests per IP",
  route_in_flight_requests: "Route concurrency",
  rate_limit: "Route rate limit",
  ip_policy: "IP allow or deny rule",
  request_body: "Request body size",
  login_lockout: "Dashboard sign-in limit",
  source_override_capacity: "Shared source limit",
};

function ProtectionSummary({ items }: { items: ProtectionCount[] }) {
  const events = items.filter((item) => item.count > 0);
  const [details, setDetails] = useState(false);
  return <article className="card protection-summary">
    <h2>Traffic protection</h2>
    {!events.length ? <p className="hint">No limits reached since restart.</p> : <>
      <p className="hint">Counts since restart. Connection capacity events can include waiting for a slot.</p>
      <table>
        <thead><tr><th>Policy</th><th>Scope</th><th>Events</th></tr></thead>
        <tbody>{events.map(({ reason, scope, count }) => <tr key={JSON.stringify([reason, scope])}>
          <td>{PROTECTION_LABELS[reason] ?? reason}</td><td>{scope || "All"}</td><td className="mono">{count.toLocaleString()}</td>
        </tr>)}</tbody>
      </table>
    </>}
    <details className="protection-details" onToggle={(event) => setDetails(event.currentTarget.open)}>
      <summary>Source override activity</summary>
      {details && <Suspense fallback={<p className="sub" role="status">Loading override activity…</p>}><OverrideActivity /></Suspense>}
    </details>
  </article>;
}

function formatAge(ms: number) {
  const seconds = Math.max(0, Math.round(ms / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function share(part: number, total: number) {
  return total > 0 ? part / total : 0;
}
