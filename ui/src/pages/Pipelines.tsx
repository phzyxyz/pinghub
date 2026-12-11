import { useLive } from "../live";
import { useEffect, useId, useRef, useState } from "react";
import { api, type ContextView, type PipelineDefinition, type PipelineExecution, type PipelineRun, type PipelineSummary, type RunSummary } from "../api";
import { Icon, IconButton } from "../icons";
import { PipelineEditor } from "./PipelineEditor";
import { runLabel, WorkflowGraph } from "./WorkflowGraph";
import "../flow.css";
import { PipelineWizard } from "./PipelineWizard";

export function PipelinesPage({ onExecutionChange }: { onExecutionChange: (enabled: boolean) => void }) {
  const [execution, setExecution] = useState<PipelineExecution>();
  const [savingExecution, setSavingExecution] = useState(false);
  const executionRevision = useRef(0);
  const executionDetail = useId();
  const canStart = execution?.enabled === true && !savingExecution;
  const [pipelines, setPipelines] = useState<PipelineSummary[]>([]);
  const [contexts, setContexts] = useState<ContextView[]>([]);
  const [creating, setCreating] = useState(false);
  const [selected, setSelected] = useState("");
  const [history, setHistory] = useState<RunSummary[]>([]);
  const [runId, setRunId] = useState("");
  const [run, setRun] = useState<PipelineRun | null>(null);
  const [job, setJob] = useState("");
  const [pending, setPending] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [log, setLog] = useState("");
  const [error, setError] = useState("");
  const [contextName, setContextName] = useState("");
  const [contextEnv, setContextEnv] = useState("");
  const addButton = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);
  const runHeading = useRef<HTMLHeadingElement>(null);

  const refresh = () => {
    api.pipelines().then(setPipelines).catch((reason: Error) => setError(reason.message));
    api.contexts().then(setContexts).catch((reason: Error) => setError(reason.message));
  };

  useEffect(() => {
    if (!runId || !selected) return;
    const controller = new AbortController();
    api.pipelineRuns(selected, controller.signal).then(setHistory)
      .catch((reason: Error) => { if (!controller.signal.aborted) setError(reason.message); });
    return () => controller.abort();
  }, [selected, runId]);

  useEffect(() => {
    if (!runId) return;
    runHeading.current?.focus({ preventScroll: true });
    runHeading.current?.closest("article")?.scrollIntoView({ block: "nearest" });
  }, [runId]);

  useLive(async (signal) => {
    try {
      const revision = executionRevision.current;
      const current = await api.pipelineExecution(signal);
      if (signal.aborted) return;
      if (!savingExecution && revision === executionRevision.current) {
        setExecution(current);
        onExecutionChange(current.enabled);
      }
      if (!current.available) { setLoaded(true); return; }
      setPipelines(await api.pipelines(signal));
      setLoaded(true);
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
    setHistory([]);
    setError("");
  };

  // Closing the wizard hands focus back to the button that opened it.
  useEffect(() => {
    if (!creating && returnFocus.current) {
      returnFocus.current = false;
      addButton.current?.focus();
    }
  }, [creating]);
  const closeWizard = () => {
    returnFocus.current = true;
    setCreating(false);
  };

  async function toggleExecution() {
    if (!execution?.available || savingExecution) return;
    executionRevision.current += 1;
    setSavingExecution(true);
    setError("");
    try {
      const next = await api.setPipelineExecution(!execution.enabled);
      setExecution(next);
      onExecutionChange(next.enabled);
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      executionRevision.current += 1;
      setSavingExecution(false);
    }
  }

  async function startRun(name: string, workflow = "") {
    if (pending || !canStart) return;
    setPending(name);
    setError("");
    try {
      // A run that starts a service changes what is running, so name it before the run begins.
      const target = startedService((await api.pipelineYaml(name)).definition, workflow);
      if (target && !window.confirm(`Run ${name}? It starts ${target} when the workflow succeeds.`)) return;
      const next = await api.runPipeline(name, "", workflow);
      open(name);
      setRunId(next.id);
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setPending("");
    }
  }

  function showRun(name: string, id: string) {
    open(name);
    setRunId(id);
  }

  const current = runId && run?.id === runId ? run : null;
  const activeRun = current?.status === "queued" || current?.status === "running";
  const selectedJob = current?.jobs.find((item) => item.name === job);
  const jobs = current?.jobs ?? [];
  const statuses = new Map(jobs.map((item) => [item.name, item.status]));
  const needsApproval = current?.status === "running" && jobs.some((item) => item.status === "holding")
    && !jobs.some((item) => item.status === "running" || (item.status === "queued" &&
      (item.requires ?? []).every((name) => ["success", "skipped"].includes(statuses.get(name) ?? ""))));

  return (
    <div className="pipeline-page">
      <header className="top">
        <div>
          <h1>Pipelines</h1>
        </div>
        {!creating && <button ref={addButton} className="btn" type="button" disabled={!execution?.available} onClick={() => setCreating(true)}><Icon name="add" /> New pipeline</button>}
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <section className="card pipeline-execution">
          <div>
            <p id={executionDetail} className="hint" aria-live="polite">
              {savingExecution ? "Saving CI/CD setting…" : !execution ? "Loading CI/CD setting…" : !execution.available
                ? "Pipeline storage is unavailable. Check the daemon logs."
                : execution.enabled
                  ? `${execution.activeRuns} active · ${execution.queuedRuns} queued`
                  : `${execution.activeRuns} active · ${execution.queuedRuns} queued. Active runs can finish. Queued runs wait until enabled.`}
            </p>
          </div>
          <button type="button" className="btn ghost pipeline-execution-switch" role="switch"
            aria-checked={execution?.enabled ?? false} aria-describedby={executionDetail}
            disabled={!execution?.available || savingExecution} onClick={() => void toggleExecution()}>
            CI/CD execution <span className="pipeline-switch-track" aria-hidden="true" />
          </button>
        </section>
        {creating && (
          <PipelineWizard
            existing={pipelines.map((pipeline) => pipeline.name)}
            onClose={closeWizard}
            onCreated={refresh}
            onOpen={(name) => { setCreating(false); open(name); }}
          />
        )}

        {!creating && <div className="pipeline-list">
          {!pipelines.length && !creating && <article className="card"><h2>{loaded ? "No pipelines" : "Loading pipelines…"}</h2>
            {loaded && <p className="hint">Create a pipeline to set up a workflow for your code.</p>}
          </article>}
          {pipelines.map((pipeline) => (
            <article key={pipeline.name} className="card pipeline-card" data-selected={selected === pipeline.name}>
              <header className="row">
                <h2>{pipeline.name}</h2>
                <span className={`chip ${pipeline.latest?.status ?? "none"}`}>{pipeline.latest ? runListLabel(pipeline.latest.status) : "Never run"}</span>
              </header>
              <p className="pipeline-origin"><Icon name={pipeline.source === "git" ? "branch" : "folder"} /><code>{pipeline.detail}</code></p>
              <div className="actions">
                <button className="btn" type="button" disabled={creating || !!pending || !canStart} onClick={() => void startRun(pipeline.name)}><Icon name="play" />{pending === pipeline.name ? "Starting…" : "Run"}</button>
                <IconButton icon="edit" label="Edit" disabled={creating} onClick={() => open(pipeline.name)} />
                {pipeline.latest && <IconButton icon="history" label="Latest run" disabled={creating}
                  onClick={() => showRun(pipeline.name, pipeline.latest!.id)} />}
                <button className="btn danger" type="button" disabled={creating} onClick={() => {
                  if (window.confirm(`Delete pipeline ${pipeline.name}?`)) act(api.deletePipeline(pipeline.name).then(() => {
                    if (selected === pipeline.name) open("");
                    refresh();
                  }));
                }}>Delete</button>
              </div>
            </article>
          ))}
        </div>}

        {selected && !runId && !creating && <PipelineEditor key={selected} name={selected} onSaved={refresh}
          onClose={() => open("")} canRun={canStart} onRun={(workflow) => void startRun(selected, workflow)} />}

        {!!runId && !creating && <article className="sheet pipeline-run">
          <header className="pipeline-editor-head">
            <div>
              <p className="pipeline-kicker">{selected}</p>
              <h2 ref={runHeading} tabIndex={-1}>{runId}</h2>
              {current && <span className={`chip ${needsApproval ? "holding" : current.status}`} data-status={current.status}>{needsApproval ? "Awaiting approval" : runLabel(current.status)}</span>}
              {current?.definition && <span className="hint">{current.sourceLabel} · Definition {current.definition.slice(0, 12)}</span>}
              {current?.contextName && <span className="hint">Context {current.contextName}</span>}
              {current?.targets?.map((target) => <span className="hint" key={target}>Deploy to {target}</span>)}
              {current?.jobs.filter((gate) => gate.reviewedSource).map((gate) =>
                <span className="hint" key={gate.name} title={gate.reviewedSource}>Source {gate.reviewedSource!.split(" ").map((id) => id.slice(0, 12)).join(" · ")}</span>)}
              {current?.branch && <span className="run-branch"><Icon name="branch" />{current.branch}</span>}
            </div>
            <button type="button" className="btn ghost" onClick={() => open(selected)}><Icon name="back" /> Workflow</button>
          </header>
          {history.length > 1 && <label className="run-history"><span>Run history</span><select value={runId} onChange={(event) => showRun(selected, event.target.value)}>
            {history.map((item) => <option key={item.id} value={item.id}>{item.id} · {runListLabel(item.status)}</option>)}
          </select></label>}
          {!current ? <p className="sub" role="status">Loading run…</p> : <>
            <div className="actions">
              {activeRun ? <button className="btn ghost" type="button" disabled={current.promotion?.attempting}
                onClick={() => {
                  if (window.confirm(`Cancel run ${current.id}?`)) act(api.cancelRun(current.id).then(setRun));
                }}>Cancel run</button> : <>
                <button className="btn ghost" type="button" disabled={!canStart} onClick={() => act(api.rerun(current.id, false).then((body) => showRun(selected, body.id)))}>Rerun</button>
                {current.status !== "success" && <button className="btn ghost" type="button" disabled={!canStart}
                  onClick={() => act(api.rerun(current.id, true).then((body) => showRun(selected, body.id)))}>Rerun from failed</button>}
              </>}
              {current.jobs.filter((item) => item.status === "holding").map((item) => (
                <button key={item.name} className="btn" type="button" onClick={() => {
                  if (window.confirm(`Approve ${item.name} for run ${current.id}?`)) act(api.approveJob(current.id, item.name).then(setRun));
                }}>Approve {item.name}</button>
              ))}
            </div>
            <WorkflowGraph jobs={current.jobs} selected={job} label="Live run dependencies"
              onSelect={(next) => { setJob(next); setLog(""); }} />
            {selectedJob && <div className="workflow-job-detail">
              <h3>{job} log</h3>
              {selectedJob.tests?.tests > 0 && <p className="hint">{selectedJob.tests.tests} tests · {selectedJob.tests.failures} failed · {selectedJob.tests.errors} errors</p>}
              <pre className="log" tabIndex={0} aria-label={`${job} log`}>{log || "No log yet."}</pre>
              {selectedJob.artifacts.length > 0 && <div className="row">
                {selectedJob.artifacts.map((path) => <a key={path} href={`/api/runs/${encodeURIComponent(current.id)}/artifacts/${encodeURIComponent(job)}/${path.split("/").map(encodeURIComponent).join("/")}`}>{path}</a>)}
              </div>}
            </div>}
            {current.promotion && <p className={current.promotion.error ? "error" : "hint"}>
              {current.promotion.applied ? "Started" : current.promotion.attempting ? "Promoting" : "Promotion"} {current.promotion.project}/{current.promotion.service}
              {current.promotion.error ? ` · ${current.promotion.error}` : ""}
            </p>}
          </>}
        </article>}
        {!creating && execution?.available && <article className="sheet pipeline-contexts">
          <h2>Contexts</h2>
          <p className="hint">Share environment variables across pipelines. Leave masked values as <code>***</code> to keep them.</p>
          <form className="context-form" onSubmit={(event) => {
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
            <label><span>Context name</span><input required placeholder="name" value={contextName} onChange={(event) => setContextName(event.target.value)} /></label>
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
        </article>}
      </div>
    </div>
  );
}

// The service a run of this workflow starts, if any. An empty name runs the first workflow.
function startedService(definition: PipelineDefinition | undefined, workflow: string) {
  const jobs = (definition?.workflows.find((item) => item.name === workflow) ?? definition?.workflows[0])?.jobs ?? [];
  return jobs.flatMap((job) => job.steps ?? [])
    .flatMap((step) => typeof step === "object" && "promote" in step ? [`${step.promote.project}/${step.promote.service}`] : []).join(", ");
}

function runListLabel(status: string) {
  return status === "running" ? "Active" : runLabel(status);
}
