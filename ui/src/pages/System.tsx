import { useId, useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent } from "react";
import { api, type Overview } from "../api";
import { curve, formatByteAmount, formatBytes } from "../charts";
import { MonitorStrip } from "./MonitorStrip";
import { useLive } from "../live";

type Point = Overview["series"][number];
type ScopeMode = "requests" | "transfer";
const TICKS = Array.from({ length: 32 }, (_, index) => index);
const count = (point: Point) => point.s2xx + point.s3xx + point.s4xx + point.s5xx;
const axisCount = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });

export function SystemPage({ viewer }: { viewer: boolean }) {
  const [data, setData] = useState<Overview>();
  const [error, setError] = useState("");
  const capacity = useRef<number | undefined>(undefined);
  const [cpuTrail, setCpuTrail] = useState<number[]>([]);
  const [mode, setMode] = useState<ScopeMode>("requests");

  useLive(async (signal) => {
    try {
      const next = await api.overview(signal);
      if (signal.aborted) return;
      setData(next);
      setError("");
      const sample = next.system;
      const changed = capacity.current !== sample?.cpuCapacity;
      capacity.current = sample?.cpuCapacity;
      if (!sample || sample.cpuWarming) setCpuTrail([]);
      else setCpuTrail((history) => changed ? [sample.cpuPercent] : [...history.slice(-31), sample.cpuPercent]);
    } catch (failure) {
      if (signal.aborted) return;
      setData(undefined);
      setCpuTrail([]);
      setError((failure as Error).message);
    }
  });

  // The current second is still accumulating and would show a false dip at the edge.
  const points = data?.series.slice(-91, -1) ?? [];
  const transfer = mode === "transfer";
  const ingressRate = (data?.bytesIn ?? 0) / 60;
  const egressRate = (data?.bytesOut ?? 0) / 60;
  let headline = { amount: "—", unit: "" };
  if (data && transfer) {
    const { amount, unit } = formatByteAmount(ingressRate + egressRate);
    headline = { amount, unit: unit + "/s" };
  } else if (data) {
    headline = { amount: data.rps.toFixed(1), unit: "req/s" };
  }
  const cpu = data?.system?.cpuWarming ? undefined : data?.system?.cpuPercent;
  const cores = data?.system?.cpuCapacity;
  const scope = data?.system?.memoryScope;
  const memory = data?.system?.memoryTotal ? 100 * data.system.memoryUsed / data.system.memoryTotal : undefined;
  const certificates = data?.certificates ?? [];
  const certificateFaults = data?.certificateAlerts ?? certificates.filter((record) => record.attention).length;
  const upstreamFaults = data?.degraded ?? 0;
  const faultCount = upstreamFaults + certificateFaults;
  const total = data?.upstreamCount ?? data?.upstreams.length ?? 0;
  const passive = data?.unchecked ?? data?.upstreams.filter((peer) => !peer.activeCheck).length ?? 0;
  const waiting = data?.checking ?? 0;
  const summary = !data ? "—" : upstreamFaults ? upstreamFaults + " alerts" : !total ? "None"
    : waiting ? waiting + " checking" : passive === total ? "Passive only"
    : passive ? (total - passive) + " checked · " + passive + " passive" : "Healthy";
  const loss = data?.telemetryLoss;
  const status = error ? "Telemetry unavailable" : !data ? "Connecting" : faultCount ? "Attention needed" : "Telemetry online";

  return <div className="system-screen">
    <header className="system-hero">
      <h1>System</h1>
      {!viewer && <a className="btn proxy-start" href="#/deployments?task=proxy">Add reverse proxy</a>}
      <div className="system-signal" data-tone={error || faultCount ? "fault" : data ? "online" : "idle"}>
        <span className="signal-light" aria-hidden="true" />
        {faultCount && !error && !viewer ? <>
          {upstreamFaults > 0 && <a href="#/services">{upstreamFaults} upstream {upstreamFaults === 1 ? "alert" : "alerts"}</a>}
          {certificateFaults > 0 && <a href="#/certificates">{certificateFaults} certificate {certificateFaults === 1 ? "alert" : "alerts"}</a>}
        </> : status}
      </div>
    </header>
    {error && <p className="error" role="alert">{error}</p>}

    {data?.routeCount === 0 && !viewer && <nav className="first-steps" aria-label="First deployment">
      <span>Already running an app? Add a reverse proxy to give it a domain.</span>
      <a href="#/deployments?task=app">Start an app</a>
      <a href="#/sites">Publish a site</a>
      <a href="#/deployments?task=infra">Database or cache</a>
    </nav>}
    {!error && <MonitorStrip items={data?.plugins} />}
    <section className="system-instruments" aria-label="System instruments">
      <div className="hardware-stack">
        <article className="instrument cpu-panel">
          <header className="instrument-label"><HardwareIcon kind="cpu" /><h2>{cores ? "Cgroup CPU" : "Host CPU"}</h2></header>
          <div className="meter-number">{cpu == null ? "—" : Math.round(cpu)}<span>{cpu == null ? "" : "%"}</span></div>
          <div className="cpu-history" aria-hidden="true">
            {TICKS.map((index) => {
              const value = cpuTrail[index - (TICKS.length - cpuTrail.length)];
              return <i key={index} data-known={value != null} data-latest={index === 31} style={{ "--level": (value ?? 0) + "%" } as CSSProperties} />;
            })}
          </div>
          <footer className="meter-caption"><span>{cores ? Number(cores.toPrecision(3)) + (cores === 1 ? " core" : " cores") : "Recent load"}</span><span>0–100%</span></footer>
        </article>
        <article className="instrument memory-panel">
          <header className="instrument-label"><HardwareIcon kind="memory" /><h2>{scope ? "Cgroup memory" : "Host memory"}</h2></header>
          <div className="meter-number">{memory == null ? "—" : Math.round(memory)}<span>{memory == null ? "" : "%"}</span></div>
          <div className="memory-gauge" aria-hidden="true" style={{ "--level": Math.min(100, memory ?? 0) + "%" } as CSSProperties}>
            <div className="memory-track"><div /></div><span className="memory-marker" />
          </div>
          <footer className="meter-caption">
            <span>{data?.system ? formatBytes(data.system.memoryUsed) + " used" : "Used"}</span>
            <span>{data?.system?.memoryTotal ? formatBytes(data.system.memoryTotal) + (scope === "limit" ? " limit" : scope ? " shared" : " total") : "Total"}</span>
          </footer>
        </article>
      </div>

      <article className="instrument traffic-panel">
        <header className="instrument-heading">
          <div><span className="instrument-label"><HardwareIcon kind="traffic" /><h2>Edge traffic</h2></span>
          <p>Last 90 seconds</p></div>
          <div className="scope-toggle" role="group" aria-label="Traffic view">
            <button type="button" aria-pressed={mode === "requests"} onClick={() => setMode("requests")}>Requests</button>
            <button type="button" aria-pressed={mode === "transfer"} onClick={() => setMode("transfer")}>Transfer</button>
          </div>
        </header>
        <div className="traffic-readouts">
          <div>
            <div className="meter-number">{headline.amount}{headline.unit && <span>{headline.unit}</span>}</div>
            <span className="rate-caption">{transfer ? "Total · 60-second average" : "60-second average"}</span>
          </div>
          <div className="traffic-indicators">
            {transfer ? <>
              <div><b>{data ? formatBytes(ingressRate) + "/s" : "—"}</b><span>Ingress rate</span></div>
              <div><b>{data ? formatBytes(egressRate) + "/s" : "—"}</b><span>Egress rate</span></div>
            </> : <>
              <div><b>{data ? data.p95Ms : "—"}<small> ms</small></b><span>p95 latency</span></div>
              <div><b>{data ? (data.errorRatio * 100).toFixed(1) : "—"}<small> %</small></b><span>Error rate</span></div>
            </>}
          </div>
        </div>
        <TrafficScope key={mode} mode={mode} points={points} />
        <footer className="transfer-strip">
          <div><span className="transfer-dot ingress" />Ingress <b>{data ? formatBytes(data.bytesIn) : "—"}</b></div>
          <div><span className="transfer-dot egress" />Egress <b>{data ? formatBytes(data.bytesOut) : "—"}</b></div>
          <span>Past minute</span>
        </footer>
      </article>

      <article className="instrument health-panel">
        <header className="instrument-label"><HardwareIcon kind="health" /><h2>Health</h2></header>
        <div className="health-overview" data-fault={faultCount > 0}>
          <div className="meter-number">{data ? faultCount : "—"}</div>
          <p>{data ? faultCount ? "Issues to review" : waiting ? "Checks in progress" : "No alerts" : error ? "Telemetry unavailable" : "Awaiting telemetry"}</p>
        </div>
        <dl className="health-summary">
          <div><dt>Upstreams</dt><dd><span className="signal-light" data-fault={upstreamFaults > 0}
            data-muted={!upstreamFaults && (!total || !!waiting || !!passive)} />{summary}</dd></div>
          <div><dt>Certificates</dt><dd><span className="signal-light" data-fault={certificateFaults > 0}
            data-muted={!certificateFaults && !(data?.certificateCount || certificates.length)} />
            {certificateFaults ? certificateFaults + " need review" : data?.certificateCount || certificates.length || "—"}</dd></div>
        </dl>
        {!!certificateFaults && <ul className="certificate-notices">{certificates.filter((record) => record.attention).slice(0, 4).map((record) =>
          <li key={record.name}>{record.name} <strong>{record.daysLeft < 0 ? "Expired" : record.daysLeft + " d"}</strong></li>
        )}</ul>}
        {!viewer && <a className="instrument-link" href={certificateFaults ? "#/certificates" : "#/workloads"}>
          {certificateFaults ? "View certificates" : "Inspect workloads"} <span aria-hidden="true">→</span>
        </a>}
      </article>
    </section>

    {!viewer && loss && Object.values(loss).some((value) => value > 0) && <aside className="telemetry-loss">
      <strong>Since startup</strong>
      {!!(loss.logDrops || loss.logErrors) && <span>Logs · {loss.logDrops} dropped · {loss.logErrors} write errors</span>}
      {!!(loss.traceDrops || loss.traceFailures) && <span>Spans · {loss.traceDrops} dropped · {loss.traceFailures} failed to export</span>}
      <a href="#/diagnostics">Diagnostics →</a>
    </aside>}
    {!viewer && <section className="instrument upstream-ledger">
      <header className="instrument-heading"><span className="instrument-label"><HardwareIcon kind="network" /><h2>Upstreams</h2></span>
        <a href="#/services" className="instrument-link">Manage services <span aria-hidden="true">→</span></a></header>
      <div className="upstream-scroll" tabIndex={0} aria-label="Upstream table">
        <table><thead><tr><th>Service</th><th>Endpoint</th><th>Health</th><th>In flight</th><th>Transport failures</th></tr></thead>
          <tbody>{data?.upstreams.map((item) => <tr key={item.service + item.url}>
            <td>{item.service}</td><td className="mono">{item.url}</td>
            <td><Readiness peer={item} now={data?.sampledAt} /></td>
            <td>{item.inFlight}</td><td>{item.fails}</td>
          </tr>)}</tbody></table>
      </div>
      {data && total > data.upstreams.length && <p className="sub">Showing {data.upstreams.length} of {total} endpoints, alerts first.</p>}
      {!data?.upstreams.length && <p className="sub">{data ? "No upstream samples." : error ? "Upstream data unavailable." : "Waiting for upstream data."}</p>}
    </section>}
  </div>;
}

const probeErrors: Record<string, string> = {
  timeout: "Timed out", connect: "Connection failed", proxy: "PROXY failed", tls: "TLS failed",
  write: "Write failed", response: "Invalid response",
};

function Readiness({ peer, now }: { peer: Overview["upstreams"][number]; now?: number }) {
  const probe = peer.probe;
  const stale = probe && now != null && (now > probe.staleAfter || now < probe.checkedAt);
  const reason = probe?.failure;
  const label = stale ? "Overdue" : reason === "status" ? "HTTP " + probe?.status
    : reason ? probeErrors[reason] ?? "Check failed" : !peer.healthy ? "Transport fault"
    : probe ? "Ready" : peer.activeCheck ? "Checking" : "Passive";
  const fault = !!(stale || reason || !peer.healthy);
  return <span className="probe-result" title={probe?.lastFailureAt
    ? "Last failed check " + new Date(probe.lastFailureAt * 1000).toLocaleString() : undefined}>
    <span className="signal-light" data-fault={fault} data-muted={!fault && !probe} /> {label}{probe?.blocked && " · Out of rotation"}
    {probe && <small>{probe.elapsedMs} ms{now != null && now >= probe.checkedAt && " · " + (now - probe.checkedAt) + "s ago"}
      {probe.consecutiveFailures > 0 && " · " + probe.consecutiveFailures + " failed"}</small>}
  </span>;
}

function TrafficScope({ mode, points }: { mode: ScopeMode; points: Point[] }) {
  const [cursor, setCursor] = useState<number | null>(null);
  const [showSample, setShowSample] = useState(false);
  const gradient = useId();
  const selected = cursor == null ? null : Math.min(cursor, points.length - 1);
  const sample = selected == null ? points.at(-1) : points[selected];
  const width = 640;
  const height = 190;
  const left = 1;
  const right = width - 1;
  const top = 10;
  const bottom = height - 10;
  const series = points.map(mode === "requests" ? count : (point) => point.bytesOut);
  const alternate = mode === "transfer" ? points.map((point) => point.bytesIn) : [];
  const max = Math.max(mode === "requests" ? 4 : 1024, ...series, ...alternate);
  const base = 10 ** Math.floor(Math.log10(max));
  const peak = Math.ceil(max / base / 2) * base * 2;
  const x = (index: number) => left + (right - left) * index / Math.max(1, points.length - 1);
  const y = (value: number) => bottom - (bottom - top) * value / peak;
  const trace = (values: number[]) => curve(values.map((value, index) => ({ x: x(index), y: y(value) })));
  const line = trace(series);
  const area = series.length > 1 ? line + " L" + right + " " + bottom + " L" + left + " " + bottom + "Z" : "";
  const formatTick = mode === "requests" ? (value: number) => axisCount.format(value) : formatBytes;
  const time = sample ? new Date(sample.t * 1000).toLocaleTimeString(undefined, { hour12: false }) : "";
  const reading = sample ? mode === "requests" ? count(sample).toLocaleString() + " requests"
    : formatBytes(sample.bytesIn) + "/s in · " + formatBytes(sample.bytesOut) + "/s out" : "";

  function move(event: PointerEvent<HTMLDivElement>) {
    if (!points.length) return;
    const bounds = event.currentTarget.getBoundingClientRect();
    const index = Math.round((event.clientX - bounds.left) / bounds.width * (points.length - 1));
    setCursor(Math.max(0, Math.min(points.length - 1, index)));
    setShowSample(true);
  }

  function onKey(event: KeyboardEvent<HTMLDivElement>) {
    if (!points.length) return;
    let next = selected ?? points.length - 1;
    if (event.key === "ArrowLeft") next--;
    else if (event.key === "ArrowRight") next++;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = points.length - 1;
    else if (event.key === "Escape") { setCursor(null); setShowSample(false); return; }
    else return;
    event.preventDefault();
    setCursor(Math.max(0, Math.min(points.length - 1, next)));
    setShowSample(true);
  }

  return <figure className="traffic-scope">
    <div className="scope-context"><span>{mode === "requests" ? "Requests / second" : "Bytes / second"}</span>
      <output aria-live="polite">{showSample && sample ? time + " · " + reading : !points.length ? "Waiting for samples" : series.some(Boolean) || alternate.some(Boolean) ? "Live" : "No traffic"}</output>
    </div>
    <div className="scope-layout">
      <div className="scope-scale" aria-hidden="true">{[1, .75, .5, .25, 0].map((part) => <span key={part}>{formatTick(peak * part)}</span>)}</div>
      <div className="scope-window" tabIndex={0} role="group" aria-label="Traffic history chart. Use arrow keys to inspect samples."
        onKeyDown={onKey} onPointerMove={(event) => { if (event.pointerType !== "touch") move(event); }}
        onPointerDown={(event) => { if (event.pointerType === "touch") move(event); }}
        onPointerLeave={(event) => { if (event.pointerType !== "touch") { setCursor(null); setShowSample(false); } }}
        onBlur={() => { setCursor(null); setShowSample(false); }}>
        <svg viewBox={"0 0 " + width + " " + height} preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id={gradient + "-line"} gradientUnits="userSpaceOnUse" x1={left} x2={right} y1={top} y2={top}>
              <stop offset="0%" stopColor="var(--aurora-lilac)" />
              <stop offset="65%" stopColor="var(--aurora-cyan)" />
              <stop offset="91%" stopColor="var(--aurora-lime)" />
              <stop offset="100%" stopColor="var(--aurora-cyan)" />
            </linearGradient>
            <linearGradient id={gradient + "-fade"} gradientUnits="userSpaceOnUse" x1="0" x2="0" y1={top} y2={bottom}>
              <stop offset="0%" stopColor="white" stopOpacity=".51" />
              <stop offset="50%" stopColor="white" stopOpacity=".29" />
              <stop offset="100%" stopColor="white" stopOpacity="0" />
            </linearGradient>
            <mask id={gradient + "-area"} x="0" y="0" width={width} height={height} maskUnits="userSpaceOnUse">
              <rect width={width} height={height} fill={`url(#${gradient}-fade)`} />
            </mask>
          </defs>
          {[0, 1 / 3, 2 / 3, 1].map((part) => <line className="scope-grid scope-grid-time" key={part} x1={left + (right - left) * part} x2={left + (right - left) * part} y1={top} y2={bottom} />)}
          {[1, .75, .5, .25, 0].map((part) => <line className="scope-grid" key={part} x1={left} x2={right} y1={y(peak * part)} y2={y(peak * part)} />)}
          {area && <path d={area} fill={`url(#${gradient}-line)`} mask={`url(#${gradient}-area)`} />}
          {!!alternate.length && <path d={trace(alternate)} className="scope-trace" stroke="var(--aurora-lilac)" strokeWidth="1.6" />}
          {line && <>
            <path d={line} className="scope-trace" stroke={`url(#${gradient}-line)`} strokeWidth="7" opacity=".11" />
            <path d={line} className="scope-trace" stroke={`url(#${gradient}-line)`} strokeWidth="2.2" />
          </>}
          {selected != null && selected >= 0 && (
            <line x1={x(selected)} x2={x(selected)} y1={top} y2={bottom} className="scope-cursor" />
          )}
        </svg>
        {selected != null && selected >= 0 && (
          <span className="scope-dot" aria-hidden="true" style={{ left: `${(x(selected) / width) * 100}%`, top: `${(y(series[selected]) / height) * 100}%` }} />
        )}
      </div>
      <figcaption className="scope-time"><span>−90 s</span><span>−60 s</span><span>−30 s</span><span>Now</span></figcaption>
    </div>
  </figure>;
}

function HardwareIcon({ kind }: { kind: "cpu" | "memory" | "traffic" | "health" | "network" }) {
  const paths = {
    cpu: "M5 5h10v10H5z M2 7h3m-3 6h3m10-6h3m-3 6h3M7 2v3m6-3v3M7 15v3m6-3v3M8 8h4v4H8z",
    memory: "M2 5h16v10H2zM5 8v4m3-4v4m4-4v4m3-4v4m-9 3v2m3-2v2m3-2v2",
    traffic: "M2 15h16M2 11h3l3-7 3 10 2-5h5",
    health: "M10 2l7 4v5c0 3-3 6-7 7-4-1-7-4-7-7V6l7-4zM7 10l2 2 4-4",
    network: "M7 2h6v5H7zM2 13h6v5H2zm10 0h6v5h-6zM10 7v3M5 13v-3h10v3",
  };
  return <svg viewBox="0 0 20 20" aria-hidden="true"><path d={paths[kind]} stroke="currentColor" strokeWidth="1.25" fill="none" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}
