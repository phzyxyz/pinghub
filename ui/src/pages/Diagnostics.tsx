import { useEffect, useState } from "react";
import { send } from "../api";
import "./diagnostics.css";

type Build = { revision: string; pinghub: string; pingora: string; platform: string; architecture: string };
type Check = { name: string; status: "pass" | "warning" | "fail" | "skipped"; detail: string };
type Report = { build: Build; atUnix: number; checks: Check[] };

const STATUS = { pass: "Passed", warning: "Attention", fail: "Failed", skipped: "Skipped" };
const TONE = { pass: "healthy", warning: "checking", fail: "failed", skipped: "draft" };

export default function Diagnostics() {
  const [build, setBuild] = useState<Build>();
  const [report, setReport] = useState<Report>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const request = new AbortController();
    send<Build>("/api/about", { signal: request.signal }).then(setBuild).catch((failure: Error) => {
      if (!request.signal.aborted) setError(failure.message);
    });
    return () => request.abort();
  }, []);

  async function run() {
    setBusy(true);
    setError("");
    try {
      const result = await send<Report>("/api/diagnostics", { method: "POST" });
      setBuild(result.build);
      setReport(result);
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function download() {
    if (!report) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    const save = document.createElement("a");
    save.href = url;
    save.download = "pinghub-diagnostics.json";
    save.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return <>
    <header className="top">
      <div><h1>About &amp; Diagnostics</h1><p className="lede">Build information and on-demand health checks.</p></div>
      <button type="button" className="btn" disabled={busy} onClick={() => void run()}>{busy ? "Running checks…" : "Run checks"}</button>
    </header>
    <div className="cluster">
      <article className="card">
        <h2>Build</h2>
        <dl className="job-summary">
          <dt>Pinghub</dt><dd className="mono">{build?.pinghub ?? "—"}</dd>
          <dt>Revision</dt><dd className="mono">{build?.revision ?? "—"}</dd>
          <dt>Pingora</dt><dd className="mono">{build?.pingora ?? "—"}</dd>
          <dt>Platform</dt><dd className="mono">{build ? build.platform + " · " + build.architecture : "—"}</dd>
        </dl>
      </article>
      <article className="card" aria-busy={busy}>
        <div className="job-heading">
          <h2>Health checks</h2>
          {report && <button type="button" className="btn ghost" onClick={download}>Export redacted report</button>}
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        <p className="sub" role="status">{busy ? "Checking this instance…" : report ? "Checked " + new Date(report.atUnix * 1000).toLocaleString() : "Run checks to sample the current instance."}</p>
        {report && <ul className="diagnostic-list">{report.checks.map(check => <li key={check.name}>
          <div><strong>{check.name}</strong><p className="sub">{check.detail}</p></div>
          <span className="state-tag" data-state={TONE[check.status]}>{STATUS[check.status]}</span>
        </li>)}</ul>}
      </article>
    </div>
  </>;
}
