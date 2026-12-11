import { useEffect, useRef, useState } from "react";
import { api, send, type AccessEvent, type LogLine } from "../api";
import { IconButton } from "../icons";
import { useLiveEvents } from "../live";
import "./workload-logs.css";

type Source = "process" | "stdout" | "stderr" | "access";
type Stream = "out" | "err" | "access";
type Entry = { atUnixMs: number; stream: Stream; instance?: number; text: string };
type LiveEntry = Entry & { key: string };
type History = {
  lines: Entry[];
  more: boolean;
  scanLimited: boolean;
  unreadable: boolean;
  untimestamped: boolean;
  customPaths: boolean;
  sharedNames: boolean;
  accessRecording: boolean | null;
};
type Range = { from: number; to: number };
type Props = { id: string; project: string; service: string; process: boolean; access: boolean };
const LIVE_ROWS = 250;
const FORMATS: Record<Stream, string> = { out: "Stdout", err: "Stderr", access: "Proxy" };
const LOCAL_TIME = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "medium" });

export default function WorkloadLogs({ id, project, service, process, access }: Props) {
  const [source, setSource] = useState<Source>(process ? "process" : "access");
  const [mode, setMode] = useState<"live" | "history">("live");
  const endpoint = "/api/workloads/" + encodeURIComponent(id) + "/logs";

  return <article className="card workload-log-card">
    <div className="workload-log-toolbar">
      <h2>Logs</h2>
      <div className="themes" role="group" aria-label="Log mode">
        <button type="button" className={mode === "live" ? "on" : ""} aria-pressed={mode === "live"} onClick={() => setMode("live")}>Live</button>
        <button type="button" className={mode === "history" ? "on" : ""} aria-pressed={mode === "history"} onClick={() => setMode("history")}>Time range</button>
      </div>
      <label className="workload-log-field">Source
        <select aria-label="Source" value={source} onChange={event => setSource(event.target.value as Source)}>
          {process && <><option value="process">Process output</option><option value="stdout">Stdout</option><option value="stderr">Stderr</option></>}
          {access && <option value="access">Proxy access</option>}
        </select>
      </label>
    </div>
    {mode === "live" ? <LiveLog key={source} endpoint={endpoint} source={source} project={project} service={service} /> :
      <LogHistory endpoint={endpoint} source={source} />}
  </article>;
}

function LiveLog({ endpoint, source, project, service }: {
  endpoint: string;
  source: Source;
  project: string;
  service: string;
}) {
  const [rows, setRows] = useState<LiveEntry[]>([]);
  const [paused, setPaused] = useState(false);
  const [connected, setConnected] = useState<boolean>();
  const [gap, setGap] = useState(false);
  const [notice, setNotice] = useState("");
  const pending = useRef<LiveEntry[]>([]);
  const batch = useRef<number | undefined>(undefined);
  const tailRequest = useRef<AbortController | undefined>(undefined);
  const sequence = useRef(0);
  const access = source === "access";
  const processUrl = "/api/projects/" + encodeURIComponent(project) + "/services/" + encodeURIComponent(service) + "/logs";

  function queue(incoming: LiveEntry[]) {
    if (!incoming.length) return;
    pending.current.push(...incoming);
    if (pending.current.length > LIVE_ROWS) {
      pending.current = pending.current.slice(-LIVE_ROWS);
      setGap(true);
    }
    if (batch.current !== undefined) return;
    batch.current = window.setTimeout(() => {
      batch.current = undefined;
      const batchRows = pending.current;
      pending.current = [];
      setRows(previous => {
        const merged = new Map(previous.map(row => [row.key, row]));
        for (const row of batchRows) merged.set(row.key, row);
        return [...merged.values()].sort((left, right) => left.atUnixMs - right.atUnixMs).slice(-LIVE_ROWS);
      });
    }, 125);
  }
  function addProcess(lines: LogLine[]) {
    queue(lines.filter(line => source === "process" || (source === "stdout" ? line.stream === "out" : line.stream === "err"))
      .slice(-LIVE_ROWS).map(line => ({ ...line, stream: line.stream === "err" ? "err" : "out", key: line.atUnixMs + ":" + line.id })));
  }
  function stopPending() {
    tailRequest.current?.abort();
    window.clearTimeout(batch.current);
    batch.current = undefined;
    pending.current = [];
  }
  useEffect(() => {
    const visibility = () => { if (document.hidden) stopPending(); };
    document.addEventListener("visibilitychange", visibility);
    return () => {
      document.removeEventListener("visibilitychange", visibility);
      stopPending();
    };
  }, []);

  function backfill() {
    tailRequest.current?.abort();
    const request = new AbortController();
    tailRequest.current = request;
    api.serviceLogs(project, service, 400, request.signal).then(body => {
      if (!request.signal.aborted) {
        addProcess(body.lines);
        setNotice("");
      }
    }).catch((error: Error) => {
      if (!request.signal.aborted) setNotice(error.message);
    });
  }
  useLiveEvents(paused ? "" : (access ? endpoint : processUrl) + "/stream", "message", raw => {
    try {
      if (access) {
        const event: AccessEvent = JSON.parse(raw);
        queue([{
          key: "access:" + sequence.current++,
          atUnixMs: event.atUnixMs,
          stream: "access",
          text: `${event.status} ${event.method} ${event.path} · ${event.durationMs} ms · ${event.requestId}`,
        }]);
      } else {
        addProcess([JSON.parse(raw) as LogLine]);
      }
    } catch {
      setGap(true);
    }
  }, online => {
    setConnected(online);
    if (online && !access) backfill();
  }, () => {
    setGap(true);
    if (!access) backfill();
  });

  return <>
    <div className="workload-log-actions">
      <output>{paused ? "Paused" : connected ? "Following" : connected === false ? "Reconnecting…" : "Connecting…"}</output>
      <IconButton icon={paused ? "play" : "pause"} label={paused ? "Resume logs" : "Pause logs"} onClick={() => {
        if (!paused) stopPending();
        setPaused(!paused);
        if (paused) setConnected(undefined);
      }} />
    </div>
    {gap && <p className="sub" role="status">Some live entries may have been missed. Open Time range for retained logs.</p>}
    {notice && <p className="error" role="alert">{notice}</p>}
    <LogTable rows={rows} live empty={paused ? "Log stream paused." : "Waiting for log entries."} />
  </>;
}

function LogHistory({ endpoint, source }: { endpoint: string; source: Source }) {
  const [preset, setPreset] = useState("15");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [range, setRange] = useState<Range>(() => minutesAgo(15));
  const [result, setResult] = useState<History>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const request = new AbortController();
    setResult(undefined);
    setLoading(true);
    setError("");
    const params = new URLSearchParams({ source, from: String(range.from), to: String(range.to) });
    send<History>(endpoint + "?" + params, { signal: request.signal }).then(result => {
      if (!request.signal.aborted) setResult(result);
    }).catch((error: Error) => {
      if (!request.signal.aborted) setError(error.message);
    }).finally(() => {
      if (!request.signal.aborted) setLoading(false);
    });
    return () => request.abort();
  }, [endpoint, range, source]);

  return <>
    <form className="workload-log-range" onSubmit={event => {
      event.preventDefault();
      const next = preset === "custom" ? { from: new Date(start).getTime(), to: new Date(end).getTime() } : minutesAgo(Number(preset));
      if (!Number.isFinite(next.from) || !Number.isFinite(next.to) || next.from < 0 || next.from >= next.to) {
        setError("Choose an end time after the start time.");
        return;
      }
      setRange(next);
    }}>
      <label className="workload-log-field">Range
        <select aria-label="Range" value={preset} onChange={event => setPreset(event.target.value)}>
          <option value="15">Last 15 minutes</option><option value="60">Last hour</option>
          <option value="1440">Last 24 hours</option><option value="custom">Custom</option>
        </select>
      </label>
      {preset === "custom" && <>
        <label className="workload-log-field">From (local)<input type="datetime-local" step={1} required value={start} onChange={event => setStart(event.target.value)} /></label>
        <label className="workload-log-field">To (local)<input type="datetime-local" step={1} required value={end} onChange={event => setEnd(event.target.value)} /></label>
      </>}
      <button type="submit" className="btn ghost" disabled={loading}>Apply</button>
    </form>
    {error && <p className="error" role="alert">{error}</p>}
    {result && <>
      {result.accessRecording === false && <p className="sub">Proxy disk logging is off. Live access logs are available.</p>}
      {result.more && <p className="sub">Showing the latest {result.lines.length} matches. Narrow the time range to see older entries.</p>}
      {result.scanLimited && <p className="sub">The search reached its read limit. Results may be incomplete.</p>}
      {result.untimestamped && <p className="sub">Files without timestamps are searchable only while their entries remain in memory.</p>}
      {result.customPaths && <p className="sub">Custom destinations use recent in-memory history.</p>}
      {result.sharedNames && <p className="sub">Shared file names use recent in-memory history.</p>}
      {result.unreadable && <p className="sub">Some retained log files could not be read.</p>}
    </>}
    <LogTable rows={result?.lines ?? []} empty={loading ? "Reading retained logs…" : error ? "Log history unavailable." : "No retained entries match this range."} />
  </>;
}

function LogTable({ rows, empty, live = false }: { rows: Entry[]; empty: string; live?: boolean }) {
  const view = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  useEffect(() => {
    if (live && follow.current && view.current) view.current.scrollTop = view.current.scrollHeight;
  }, [rows, live]);
  return <div ref={view} className="workload-log-view" role="region" aria-label="Log entries" tabIndex={0}
    onScroll={event => {
      const element = event.currentTarget;
      follow.current = element.scrollHeight - element.clientHeight - element.scrollTop < 24;
    }}>
    {rows.length ? <table>
      <thead><tr><th scope="col">Local time</th><th scope="col">Source</th><th scope="col">Message</th></tr></thead>
      <tbody>{rows.map((row, index) => <tr key={"key" in row ? String(row.key) : index}>
        <td><time dateTime={new Date(row.atUnixMs).toISOString()}>{LOCAL_TIME.format(row.atUnixMs)}</time></td>
        <td><span className={row.stream === "err" ? "st5" : ""}>{FORMATS[row.stream]}</span>{row.instance !== undefined && <small> #{row.instance}</small>}</td>
        <td>{row.text}</td>
      </tr>)}</tbody>
    </table> : <p className="sub" role="status">{empty}</p>}
  </div>;
}

function minutesAgo(minutes: number): Range {
  const to = Date.now();
  return { from: to - minutes * 60_000, to };
}
