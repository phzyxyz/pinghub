import { useLive } from "../live";
import { useEffect, useState } from "react";
import { api, type ContextView, type PipelineJob, type PipelineRun, type PipelineSummary } from "../api";

export function PipelinesPage() {
  const [pipelines, setPipelines] = useState<PipelineSummary[]>([]);
  const [contexts, setContexts] = useState<ContextView[]>([]);
  const [selected, setSelected] = useState("");
  const [yaml, setYaml] = useState("");
  const [runId, setRunId] = useState("");
  const [run, setRun] = useState<PipelineRun | null>(null);
  const [job, setJob] = useState("");
  const [log, setLog] = useState("");
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [kind, setKind] = useState("path");
  const [path, setPath] = useState("");
  const [url, setUrl] = useState("");
  const [branch, setBranch] = useState("main");
  const [project, setProject] = useState("");
  const [service, setService] = useState("");
  const [contextName, setContextName] = useState("");
  const [contextEnv, setContextEnv] = useState("");

  const refresh = () => {
    api.pipelines().then(setPipelines).catch((reason: Error) => setError(reason.message));
    api.contexts().then(setContexts).catch((reason: Error) => setError(reason.message));
  };

  useEffect(() => {
    if (!selected) return;
    api.pipelineYaml(selected).then((body) => setYaml(body.yaml)).catch((reason: Error) => setError(reason.message));
    api.pipelineRuns(selected).then((rows) => {
      if (!runId && rows[0]) setRunId(rows[0].id);
    }).catch((reason: Error) => setError(reason.message));
  }, [selected]);

  useLive(async (signal) => {
    try {
      setPipelines(await api.pipelines(signal));
      if (runId) {
        setRun(await api.pipelineRun(runId, signal));
        if (job) setLog((await api.jobLog(runId, job, signal)).log);
      } else {
        setContexts(await api.contexts(signal));
      }
    } catch (reason) {
      if (!signal.aborted) setError((reason as Error).message);
    }
  }, true, runId + ":" + job);

  const act = (work: Promise<unknown>) => {
    setError("");
    work.catch((reason: Error) => setError(reason.message));
  };

  const open = (next: string) => {
    setSelected(next);
    setRun(null);
    setRunId("");
    setJob("");
    setLog("");
  };

  return (
    <>
      <header className="top">
        <div>
          <h1>Pipelines</h1>
          <p className="lede">A pipeline is a workflow on this machine. Jobs wait on the jobs they require. An approval holds the rest until you let it through. A signed webhook or a schedule can start the same workflow.</p>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <article className="sheet">
          <h2>New pipeline</h2>
          <form className="cluster" onSubmit={(event) => {
            event.preventDefault();
            act(api.createPipeline({
              name: name.trim(),
              source: kind === "git" ? { kind, url: url.trim(), branch: branch.trim() || "main" } : { kind: "path", path: path.trim() },
              project: project.trim(),
              service: service.trim(),
            }).then(() => { setName(""); open(name.trim()); refresh(); }));
          }}>
            <div className="form-grid">
              <label><span>Name</span><input required placeholder="app-ci" value={name} onChange={(event) => setName(event.target.value)} /></label>
              <label><span>Source type</span><select value={kind} onChange={(event) => setKind(event.target.value)}>
                <option value="path">Directory</option>
                <option value="git">Git</option>
              </select></label>
              {kind === "path"
                ? <label><span>Directory</span><input placeholder="/var/app" value={path} onChange={(event) => setPath(event.target.value)} /></label>
                : <>
                    <label><span>Repository URL</span><input placeholder="https://example.com/app.git" value={url} onChange={(event) => setUrl(event.target.value)} /></label>
                    <label><span>Branch</span><input placeholder="main" value={branch} onChange={(event) => setBranch(event.target.value)} /></label>
                  </>}
              <label><span>Project</span><input placeholder="optional" value={project} onChange={(event) => setProject(event.target.value)} /></label>
              <label><span>Service</span><input placeholder="optional" value={service} onChange={(event) => setService(event.target.value)} /></label>
            </div>
            <div className="actions"><button className="btn" type="submit">Create</button></div>
          </form>
          <p className="hint">The starter runs checkout, a test command, a build command, then an approval named hold. Fill both project and service to add a promote step that starts that process after the workflow succeeds. Edit the commands in the YAML before you rely on them.</p>
        </article>

        <div className="projects cluster">
          {!pipelines.length && <article className="card"><h2>Empty</h2><p className="lede">Create a pipeline, then run it. The status badge for a pipeline is <span className="mono">/api/pipelines/name/badge.svg</span>.</p></article>}
          {pipelines.map((pipeline) => (
            <article key={pipeline.name} className="card">
              <header className="row">
                <h2>{pipeline.name}</h2>
                <span className={`chip ${pipeline.latest?.status ?? "none"}`}>{pipeline.latest?.status ?? "none"}</span>
              </header>
              <p className="hint">{pipeline.source} · {pipeline.detail}</p>
              <div className="row">
                <button className="btn" type="button" onClick={() => act(api.runPipeline(pipeline.name).then((body) => { open(pipeline.name); setRunId(body.id); }))}>Run</button>
                <button className="btn ghost" type="button" onClick={() => open(pipeline.name)}>Edit</button>
                <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete pipeline ${pipeline.name}?`)) act(api.deletePipeline(pipeline.name).then(() => { if (selected === pipeline.name) open(""); refresh(); })); }}>Delete</button>
              </div>
            </article>
          ))}
        </div>

        {selected && (
          <article className="sheet">
            <h2>{selected}</h2>
            <textarea className="yaml" value={yaml} onChange={(event) => setYaml(event.target.value)} spellCheck={false} />
            <div className="row">
              <button className="btn" type="button" onClick={() => act(api.savePipelineYaml(selected, yaml).then(refresh))}>Save</button>
              <p className="hint">A webhook secret saved as *** keeps the stored secret. Schedules use five cron fields, or @hourly and the other shortcuts.</p>
            </div>
          </article>
        )}

        {run && (
          <article className="sheet">
            <header className="row">
              <h2>{run.id}</h2>
              <span className={`chip ${run.status}`}>{run.status}</span>
              {run.branch && <span className="hint">{run.branch}</span>}
            </header>
            <div className="row">
              <button className="btn ghost" type="button" onClick={() => act(api.cancelRun(run.id).then(setRun))}>Cancel</button>
              <button className="btn ghost" type="button" onClick={() => act(api.rerun(run.id, false).then((body) => setRunId(body.id)))}>Rerun</button>
              <button className="btn ghost" type="button" onClick={() => act(api.rerun(run.id, true).then((body) => setRunId(body.id)))}>Rerun from failed</button>
            </div>
            <div className="pipeline-flow">
              {columns(run.jobs).map((column, index) => (
                <div className="flow-col" key={index}>
                  {column.map((item) => (
                    <button key={item.name} type="button" className={job === item.name ? "job on" : "job"} onClick={() => setJob(item.name)}>
                      <strong>{item.name}</strong>
                      <span className={`chip ${item.status}`}>{item.status}</span>
                      {item.tests?.tests ? <small>{item.tests.tests} tests, {item.tests.failures} failed</small> : null}
                    </button>
                  ))}
                </div>
              ))}
            </div>
            {run.jobs.filter((item) => item.status === "holding").map((item) => (
              <button key={item.name} className="btn" type="button" onClick={() => act(api.approveJob(run.id, item.name).then(setRun))}>Approve {item.name}</button>
            ))}
            {job && (
              <>
                <pre className="log">{log || "No log yet."}</pre>
                <div className="row">
                  {(run.jobs.find((item) => item.name === job)?.artifacts ?? []).map((path) => (
                    <a key={path} href={`/api/runs/${encodeURIComponent(run.id)}/artifacts/${encodeURIComponent(job)}/${path.split("/").map(encodeURIComponent).join("/")}`}>{path}</a>
                  ))}
                </div>
              </>
            )}
            {run.promotion && <p className="hint">After success, {run.promotion.project}/{run.promotion.service} is started.{run.promotion.error ? ` ${run.promotion.error}` : ""}</p>}
          </article>
        )}

        <article className="sheet">
          <h2>Contexts</h2>
          <p className="hint">A context is a bag of environment variables for a pipeline. Stored values come back as ***. Saving *** keeps the stored value.</p>
          <form className="cluster" onSubmit={(event) => {
            event.preventDefault();
            const env: Record<string, string> = {};
            for (const line of contextEnv.split("\n")) {
              const trimmed = line.trim();
              if (!trimmed) continue;
              const cut = trimmed.indexOf("=");
              if (cut <= 0) {
                setError("each context line is KEY=value");
                return;
              }
              env[trimmed.slice(0, cut)] = trimmed.slice(cut + 1);
            }
            act(api.saveContext(contextName.trim(), env).then(() => { setContextName(""); setContextEnv(""); refresh(); }));
          }}>
            <label><span>Context name</span><input required placeholder="prod" value={contextName} onChange={(event) => setContextName(event.target.value)} /></label>
            <label><span>Environment variables (KEY=value)</span><textarea placeholder={"TOKEN=***"} value={contextEnv} onChange={(event) => setContextEnv(event.target.value)} /></label>
            <div><button className="btn" type="submit">Save context</button></div>
          </form>
          {contexts.map((context) => (
            <div className="row" key={context.name}>
              <strong>{context.name}</strong>
              <span className="hint">{Object.keys(context.env).join(", ") || "empty"}</span>
              <button className="btn ghost" type="button" onClick={() => { setContextName(context.name); setContextEnv(Object.entries(context.env).map(([key, value]) => `${key}=${value}`).join("\n")); }}>Edit</button>
              <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete context ${context.name}?`)) act(api.deleteContext(context.name).then(refresh)); }}>Delete</button>
            </div>
          ))}
        </article>
      </div>
    </>
  );
}

function columns(jobs: PipelineJob[]) {
  const depth = new Map<string, number>();
  const visiting = new Set<string>();
  const of = (name: string): number => {
    const known = depth.get(name);
    if (known !== undefined) return known;
    if (visiting.has(name)) return 0;
    visiting.add(name);
    const job = jobs.find((item) => item.name === name);
    const needs = job?.requires ?? [];
    const value = needs.length ? Math.max(...needs.map(of)) + 1 : 0;
    visiting.delete(name);
    depth.set(name, value);
    return value;
  };
  const grouped = new Map<number, PipelineJob[]>();
  for (const job of jobs) {
    const column = of(job.name);
    const list = grouped.get(column) ?? [];
    list.push(job);
    grouped.set(column, list);
  }
  return [...grouped.keys()].sort((a, b) => a - b).map((key) => grouped.get(key) ?? []);
}
