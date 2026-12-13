import { IconButton } from "../icons";
import { lazy, Suspense, useState } from "react";
import { send, type ProtocolView, type SessionRow } from "../api";
import { ProtocolTelemetry, SessionTable } from "./ProtocolTelemetry";
import { formatBytes } from "../charts";
import { MonitorStrip } from "./MonitorStrip";
import type { MonitorSummary } from "../api";
import { useLive } from "../live";

type Profile = "http" | "grpc" | "static" | "database" | "stream" | "tcp" | "worker";
type Workload = { id: string; name: string; group: string; profile: Profile; state: string; routes: string[] };
const WorkloadLogs = lazy(() => import("./WorkloadLogs"));
type Process = { pid: number; parent?: number; cpu?: number; memory: number; ready?: boolean; restarts?: number; status?: string };
type Detail = {
  plugins?: MonitorSummary[];
  workload: Workload;
  http?: { requests: number; errors: number; p95Ms?: number; bytesOut: number };
  database?: { connections: number; transactions: number; transactionsPerSecond?: number };
  assetCache?: { hits: number; misses: number; bytesOut: number; files: number };
  connections: { sse: number; websocket: number; grpc: number; tcp: number };
  sessionTotals: { opened: number; closed: number; bytesIn: number; bytesOut: number };
  sessions: SessionRow[];
  protocols?: ProtocolView;
  processes: Process[];
  exported?: {
    connections?: number; operationsPerSecond?: number; requestsPerSecond?: number;
    workers: { pid: number; requestRate?: number }[];
  };
  lastExit?: number;
  inspector?: boolean;
};
const LABELS = { http: "HTTP", grpc: "gRPC", static: "Static delivery", database: "Database", stream: "Stream", tcp: "TCP tunnel", worker: "Worker" };
const ALL = Object.keys(LABELS) as Profile[];

export function WorkloadsPage() {
  const [plugins, setPlugins] = useState<MonitorSummary[]>();
  const [offset, setOffset] = useState(0);
  const [updated, setUpdated] = useState("");
  const [total, setTotal] = useState(0);
  const [rows, setRows] = useState<Workload[]>([]);
  const [filter, setFilter] = useState<Profile | "">("");
  const target = new URLSearchParams(location.hash.split("?")[1]).get("deployment");
  const [current, setCurrent] = useState<Workload | undefined>(() => target ? {
    id: "deployment:" + target, name: target, group: "Deployment", profile: "http", state: "", routes: []
  } : undefined);
  const [detail, setDetail] = useState<Detail>();
  const [logs, setLogs] = useState(false);
  const [error, setError] = useState("");

  useLive(async (signal) => {
    try {
      if (current) {
        const next = await send<Detail>("/api/workloads/" + encodeURIComponent(current.id), { signal });
        if (signal.aborted) return;
        setPlugins(next.plugins);
        setDetail(next);
        setCurrent(next.workload);
      } else {
        const page = await send<{rows: Workload[]; total: number; plugins?: MonitorSummary[]}>("/api/workloads?offset=" + offset + "&profile=" + filter, { signal });
        if (signal.aborted) return;
        setPlugins(page.plugins);
        setRows(page.rows);
        setTotal(page.total);
        if (offset && !page.rows.length) setOffset(0);
      }
      setUpdated(new Date().toLocaleTimeString());
      setError("");
    } catch (failure) {
      if (!signal.aborted) setError((failure as Error).message);
    }
  }, !logs, current?.id ?? filter + offset);
  const hasLogs = !!current && (current.id.startsWith("process:") || (current.profile !== "tcp" && current.routes.length > 0));

  return <>
    <header className="top"><div>
      <h1>{current ? current.name : "Workloads"}</h1>
      <p className="lede">{current ? current.group + " · " + LABELS[current.profile] : "Routes, processes, deployments, and tunnels"}{!logs && updated && (error ? " · Last received " : " · Updated ") + updated}</p>
    </div>{current && <IconButton icon="back" label="All workloads" onClick={() => { setLogs(false); setUpdated(""); setCurrent(undefined); setDetail(undefined); }} />}</header>
    {current && <nav className="first-steps" aria-label="Workload owner">
      {current.id.startsWith("deployment:") && <a href={"#/deployments?task=detail&name=" + encodeURIComponent(current.id.slice(11))}>Deployment</a>}
      {current.id.startsWith("process:") && <a href="#/projects">Manage process</a>}
      {current.routes.length > 0 && <a href="#/routes">Inspect routes</a>}
    </nav>}
    {error && !logs && <p className="error" role="alert">{error}{updated && " Showing the last received data."}</p>}
    {!logs && !error && <MonitorStrip items={plugins} />}
    {hasLogs && <div className="themes workload-views" role="group" aria-label="Workload view">
      <button type="button" className={logs ? "" : "on"} aria-pressed={!logs} onClick={() => setLogs(false)}>Overview</button>
      <button type="button" className={logs ? "on" : ""} aria-pressed={logs} onClick={() => setLogs(true)}>Logs</button>
    </div>}
    {current ? logs ? <Suspense fallback={<p className="sub" role="status">Opening logs…</p>}>
      <WorkloadLogs key={current.id} id={current.id} project={current.group} service={current.name}
        process={current.id.startsWith("process:")} access={current.profile !== "tcp" && current.routes.length > 0} />
    </Suspense> : detail ? <WorkloadDetail detail={detail} /> : <p className="sub" role="status">Reading workload metrics…</p> :
      <article className="card">
        <label className="workload-filter"><span>Workload type</span><select value={filter} onChange={(event) => { setOffset(0); setFilter(event.target.value as Profile | ""); }}>
          <option value="">All types</option>
          {ALL.map((profile) => <option key={profile} value={profile}>{LABELS[profile]}</option>)}
        </select></label>
        {total > 200 && <div className="row">
          <button className="btn ghost" disabled={!offset} onClick={() => setOffset(offset - 200)}>Previous</button>
          {offset + 1}–{offset + rows.length} of {total}
          <button className="btn ghost" disabled={offset + rows.length >= total} onClick={() => setOffset(offset + 200)}>Next</button>
        </div>}
        <ul className="job-list">{rows.filter((row) => !filter || row.profile === filter).map((row) =>
          <li key={row.id}><button className="job-row" onClick={() => { setUpdated(""); setError(""); setCurrent(row); setDetail(undefined); }}>
            <span>{row.name}<small>{row.group} · {LABELS[row.profile]}</small></span>
            <span className="state-tag" data-state={row.state}>{row.state}</span>
          </button></li>
        )}</ul>
        {!rows.some((row) => !filter || row.profile === filter) && <p className="sub">No workloads in this view.</p>}
      </article>}
  </>;
}

type RequestSummary = { atMs: number; route: string; status: number; durationMs: number; protocol: string; httpVersion?: string; grpcStatus?: string; bytesOut: number };

function WorkloadDetail({ detail }: { detail: Detail }) {
  const [requests, setRequests] = useState<RequestSummary[]>();
  const [requestError, setRequestError] = useState("");
  async function inspect() {
    try {
      setRequests(await send<RequestSummary[]>("/api/workloads/" + encodeURIComponent(detail.workload.id) + "/requests"));
      setRequestError("");
    } catch (reason) { setRequestError((reason as Error).message); }
  }
  const { workload, http, processes, connections, sessions, database, exported, assetCache } = detail;
  const active = connections.tcp + connections.grpc + connections.sse + connections.websocket;
  return <div className="cluster">
    <section className="system-deck workload-deck" aria-label={LABELS[workload.profile] + " metrics"}>
      {workload.profile === "database" ? <>
        <Readout label="Database connections" value={n(exported?.connections ?? database?.connections, 0)} />
        <Readout label={exported ? "Operations / s" : "Transactions / s"} value={n(exported?.operationsPerSecond ?? database?.transactionsPerSecond, 2)} />
        {database && <Readout label="Transactions since reset" value={n(database.transactions, 0)} />}
      </> : (workload.profile === "tcp" || workload.profile === "stream") ? <>
        <Readout label="Open sessions" value={n(active, 0)} />
        <Readout label="Closed since startup" value={n(detail.sessionTotals.closed, 0)} />
        <Readout label="Oldest displayed session" value={sessions.length ? Math.floor(Math.max(...sessions.map((item) => item.ageMs)) / 1000) + " s" : "—"} />
      </> : workload.profile === "worker" ? <>
        <Readout label="Processes" value={String(processes.length)} />
        <Readout label="Ready instances" value={String(processes.filter((item) => item.ready).length)} />
        <Readout label="Last exit code" value={n(detail.lastExit, 0)} />
      </> : <>
        <Readout label={workload.profile === "static" ? "Deliveries / s" : "Requests / s"} value={n(http ? http.requests / 60 : undefined, 2)} />
        <Readout label={workload.profile === "static" ? "Bytes served · last minute" : "Recent p95 latency"} value={workload.profile === "static"
          ? http ? formatBytes(http.bytesOut) : "—" : http?.p95Ms != null ? http.p95Ms + " ms" : "—"} />
        <Readout label={workload.profile === "static" ? "Cache hits" : "Error responses · last minute"} value={n(workload.profile === "static" ? assetCache?.hits : http?.errors, 0)} />
      </>}
    </section>
    {workload.profile === "database" && !database && !exported && <p className="sub">Engine statistics are unavailable for this connection.</p>}
    {workload.profile !== "database" && exported?.requestsPerSecond != null && <article className="card">
      <h2>Application metrics</h2>
      <dl className="job-summary"><dt>Instrumented requests / s</dt><dd>{n(exported.requestsPerSecond, 2)}</dd></dl>
    </article>}
    {workload.profile === "static" && assetCache && <article className="card"><h2>Asset cache</h2><dl className="job-summary">
      <dt>Misses</dt><dd>{assetCache.misses}</dd><dt>Cached variants</dt><dd>{assetCache.files}</dd>
    </dl></article>}
    {(workload.id.startsWith("process:") || processes.length > 0) && <article className="card">
      <h2>Process tree</h2>
      {processes.length > 0 ? <table><thead><tr><th>PID</th><th>Parent</th><th>CPU</th><th>Memory</th><th>Readiness</th><th>Restarts</th>{!!exported?.workers.length && <th>Requests / s</th>}</tr></thead>
        <tbody>{processes.map((item) => <tr key={item.pid}>
          <td className="mono">{item.pid}</td><td>{item.parent ?? "—"}</td><td>{item.cpu == null ? "—" : item.cpu.toFixed(1) + "%"}</td>
          <td>{formatBytes(item.memory)}</td><td>{item.ready == null ? "—" : item.ready ? "Ready" : item.status || "Starting"}</td><td>{item.restarts ?? "—"}</td>
          {!!exported?.workers.length && <td>{n(exported.workers.find((worker) => worker.pid === item.pid)?.requestRate, 2)}</td>}
        </tr>)}</tbody>
      </table> : <p className="sub">No running processes.</p>}
      {workload.profile === "http" && <p className="sub">Request metrics are attributed to routes with a known upstream association.</p>}
    </article>}
    {detail.protocols && workload.routes.length > 0 && workload.profile !== "tcp" && <ProtocolTelemetry protocols={detail.protocols} />}
    {(workload.profile === "tcp" || workload.profile === "grpc" || workload.profile === "stream" || active > 0) && <article className="card">
      <h2>Live sessions <span className="mono">{active}</span></h2>
      {sessions.length ? <SessionTable rows={sessions} /> : <p className="sub">No active sessions.</p>}
    </article>}
    {detail.inspector && <article className="card">
      <div className="job-heading"><h2>Recent requests</h2><IconButton icon={requests ? "refresh" : "log"} label={requests ? "Refresh requests" : "Inspect requests"} onClick={() => void inspect()} /></div>
      {requestError && <p className="error" role="alert">{requestError}</p>}
      {requests && (requests.length ? <div className="protocol-scroll" role="region" aria-label="Request samples" tabIndex={0}><table><thead><tr><th>Time</th><th>Route</th><th>Protocol</th><th>HTTP status</th><th>gRPC outcome</th><th>Duration</th><th>Out</th></tr></thead>
        <tbody>{requests.map((event, index) => <tr key={event.atMs + "-" + index}><td>{new Date(event.atMs).toLocaleTimeString()}</td><td>{event.route}</td><td>{event.protocol}{event.httpVersion ? " · " + event.httpVersion : ""}</td><td>{event.status}</td><td>{event.grpcStatus ?? "—"}</td><td>{event.durationMs} ms</td><td>{formatBytes(event.bytesOut)}</td></tr>)}</tbody>
      </table></div> : <p className="sub">No requests in the current five-minute window.</p>)}
    </article>}
  </div>;
}

function Readout({ label, value }: { label: string; value: string }) { return <article className="system-stat"><h2>{label}</h2><strong>{value}</strong></article>; }
function n(value: number | null | undefined, precision: number) { return value == null ? "—" : value.toFixed(precision); }
