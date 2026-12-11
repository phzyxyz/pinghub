import { useEffect, useState } from "react";
import type { ProtocolCount, ProtocolView, SessionRow } from "../api";
import { formatBytes } from "../charts";
import "./protocol-telemetry.css";

const LANES: Record<string, string> = {
  http: "HTTP", sse: "SSE", websocket: "WebSocket", grpc: "gRPC", tcp: "TLS tunnel", connect: "CONNECT",
};

const CONNECT: Record<string, string> = {
  established: "Established", closed: "Closed", rejected: "Rejected", upstream_failed: "Upstream failed",
  invalid_preface: "Invalid preface", client_disconnected: "Client disconnected",
};

export function ProtocolTelemetry({ protocols, connect }: { protocols: ProtocolView; connect?: ProtocolCount[] }) {
  const http = protocols.http.filter(({ label, count }) => label !== "other" || count > 0);
  return <article className="card">
    <h2>Protocol activity</h2>
    <p className="hint">Cumulative counts in this view.</p>
    <div className="protocol-metrics">
      <Counters title="Downstream HTTP version" items={http} />
      <Counters title="gRPC outcomes" items={protocols.grpc} empty="No completed gRPC calls." />
      {connect && <Counters title="HTTP CONNECT" items={connect.filter(({ count, label }) =>
        count > 0 || label === "established" || label === "closed")} names={CONNECT} />}
    </div>
  </article>;
}

function Counters({ title, items, names, empty }: {
  title: string;
  items: ProtocolCount[];
  names?: Record<string, string>;
  empty?: string;
}) {
  return <section className="protocol-counts">
    <h3>{title}</h3>
    {items.length ? <dl>{items.map(({ label, count }) => <div key={label}>
      <dt>{names?.[label] ?? label}</dt>
      <dd>{count.toLocaleString()}</dd>
    </div>)}</dl> : <p className="sub">{empty}</p>}
  </section>;
}

interface RateSample {
  row: SessionRow;
  ingress?: number;
  egress?: number;
}

export function SessionTable({ rows, showPeer = false }: { rows: SessionRow[]; showPeer?: boolean }) {
  const [samples, setSamples] = useState(() => new Map<number, RateSample>());
  useEffect(() => {
    setSamples((previous) => {
      const next = new Map<number, RateSample>();
      for (const row of rows) {
        const sample: RateSample = { row };
        const last = previous.get(row.id);
        if (last && row.openedAtMs === last.row.openedAtMs) {
          const elapsed = row.sampledAtMs - last.row.sampledAtMs;
          if (elapsed === 0) {
            sample.ingress = last.ingress;
            sample.egress = last.egress;
          } else if (elapsed > 0 && elapsed <= 10_000 && row.bytesIn >= last.row.bytesIn && row.bytesOut >= last.row.bytesOut) {
            sample.ingress = (row.bytesIn - last.row.bytesIn) * 1000 / elapsed;
            sample.egress = (row.bytesOut - last.row.bytesOut) * 1000 / elapsed;
          }
        }
        next.set(row.id, sample);
      }
      return next;
    });
  }, [rows]);

  return <div className="protocol-scroll" role="region" aria-label="Session traffic" tabIndex={0}>
    <table>
      <thead><tr><th scope="col">Protocol</th>
        {showPeer && <><th scope="col">Name</th><th scope="col">Peer</th></>}
        <th scope="col">Age</th><th scope="col">Ingress</th><th scope="col">Egress</th></tr></thead>
      <tbody>{rows.map((row) => {
        const current = samples.get(row.id);
        const rate = current?.row.sampledAtMs === row.sampledAtMs ? current : undefined;
        return <tr key={row.id}>
          <td>{LANES[row.lane] ?? row.lane}</td>
          {showPeer && <><td>{row.router}</td><td className="mono">{row.peer}</td></>}
          <td className="mono">{formatAge(row.ageMs)}</td>
          <Direction rate={rate?.ingress} total={row.bytesIn} />
          <Direction rate={rate?.egress} total={row.bytesOut} />
        </tr>;
      })}</tbody>
    </table>
  </div>;
}

function Direction({ rate, total }: { rate?: number; total: number }) {
  const speed = rate === undefined ? "—" : rate > 0 && rate < 1 ? "<1 B/s" : formatBytes(rate) + "/s";
  return <td className="protocol-direction mono">
    <strong>{speed}</strong>
    <small>{formatBytes(total)} total</small>
  </td>;
}

function formatAge(ms: number) {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}
