import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, type PipelineDefinition, type PipelineStep } from "../api";
import { Icon } from "../icons";
import { stepDetails, WorkflowGraph } from "./WorkflowGraph";

export function PipelineEditor({ name, onSaved, onClose, onRun, canRun }: {
  name: string;
  onSaved: () => void;
  onClose: () => void;
  onRun: (workflow: string) => void;
  canRun: boolean;
}) {
  const [definition, setDefinition] = useState<PipelineDefinition>();
  const [yaml, setYaml] = useState("");
  const [persisted, setPersisted] = useState("");
  const [mode, setMode] = useState<"workflow" | "yaml">("workflow");
  const [workflowName, setWorkflowName] = useState("");
  const [jobName, setJobName] = useState("");
  const [editing, setEditing] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [retry, setRetry] = useState(0);
  const [scroll, setScroll] = useState(0);
  const [sourceMissing, setSourceMissing] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const yamlId = useId();

  useEffect(() => {
    heading.current?.focus({ preventScroll: true });
    heading.current?.closest("article")?.scrollIntoView({ block: "nearest" });
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    api.pipelineYaml(name, controller.signal).then((result) => {
      setDefinition(result.definition);
      setYaml(result.yaml);
      setPersisted(result.yaml);
      if (!result.definition) setMode("yaml");
    }).catch((reason: Error) => {
      if (!controller.signal.aborted) setError(reason.message);
    }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [name, retry]);

  // A folder that was moved or deleted only fails once a run starts, so say so here.
  useEffect(() => {
    setSourceMissing(false);
    const source = definition?.source;
    if (source?.kind !== "path") return;
    const controller = new AbortController();
    api.directories(source.path, controller.signal).catch((reason: Error) => {
      if (!controller.signal.aborted && !/busy/i.test(reason.message)) setSourceMissing(true);
    });
    return () => controller.abort();
  }, [definition?.source]);

  const workflow = definition?.workflows.find((item) => item.name === workflowName) ?? definition?.workflows[0];
  const job = workflow?.jobs.find((item) => item.name === jobName) ?? workflow?.jobs[0];
  const dirty = yaml !== persisted;
  const guard = () => !dirty || window.confirm("Discard unsaved YAML changes?");
  const switchMode = (next: "workflow" | "yaml") => {
    if (next === mode || !guard()) return;
    setMode(next);
    setYaml(persisted);
    setEditing(null);
    setError("");
    setNotice("");
  };

  async function save(next: string, visual: boolean) {
    if (busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.savePipelineYaml(name, next);
      const result = await api.pipelineYaml(name);
      setDefinition(result.definition);
      setYaml(result.yaml);
      setPersisted(result.yaml);
      setEditing(null);
      setNotice(visual ? "Command saved." : "Pipeline saved.");
      onSaved();
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function saveCommand(index: number, command: string, cwd: string) {
    if (!definition || !workflow || !job) return;
    const next = {
      ...definition, workflows: definition.workflows.map((item) => item !== workflow ? item : {
        ...item, jobs: item.jobs.map((candidate) => candidate !== job ? candidate : {
          ...candidate, steps: candidate.steps?.map((step, position) => position !== index || typeof step === "string" || !("run" in step)
            ? step : { run: { ...step.run, command, cwd } }),
        }),
      }),
    };
    // A JSON document is valid YAML. Save through the same migration,
    // validation and masked-secret handling as the YAML editor.
    void save(JSON.stringify(next), true);
  }

  return <article className="sheet pipeline-editor">
    <header className="pipeline-editor-head">
      <div><p className="pipeline-kicker">Pipeline</p><h2 ref={heading} tabIndex={-1}>{name}</h2></div>
      <div className="pipeline-tools">
        <div className="themes" role="group" aria-label="Pipeline view">
          <button type="button" disabled={!definition || busy} aria-pressed={mode === "workflow"} className={mode === "workflow" ? "on" : ""} onClick={() => switchMode("workflow")}>Workflow</button>
          <button type="button" disabled={busy} aria-pressed={mode === "yaml"} className={mode === "yaml" ? "on" : ""} onClick={() => switchMode("yaml")}>YAML</button>
        </div>
        <button type="button" className="icon-btn" aria-label="Close pipeline" disabled={busy} onClick={() => { if (guard()) onClose(); }}><Icon name="close" /></button>
      </div>
    </header>
    {notice && <p className="saved-note" role="status"><Icon name="check" />{notice}</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {loading ? <p className="sub" role="status">Loading pipeline…</p>
      : !definition && !persisted ? <button className="btn ghost" type="button" onClick={() => {
        setLoading(true);
        setError("");
        setRetry(retry + 1);
      }}>Retry</button>
      : mode === "yaml" ? <>
          <label htmlFor={yamlId} className="yaml-label">Pipeline YAML</label>
          <div className="yaml-editor">
            <div className="yaml-gutter" aria-hidden="true">
              <pre style={{ transform: `translateY(${-scroll}px)` }}>{yaml.split("\n").map((_, index) => index + 1).join("\n")}</pre>
            </div>
            <textarea id={yamlId} className="yaml" value={yaml} onChange={(event) => setYaml(event.target.value)}
              onScroll={(event) => setScroll(event.currentTarget.scrollTop)} spellCheck={false} wrap="off" />
          </div>
          <div className="row yaml-actions">
            <button className="btn" type="button" disabled={busy || !dirty} onClick={() => void save(yaml, false)}>{busy ? "Saving…" : "Save"}</button>
            {dirty && <button className="btn ghost" type="button" disabled={busy} onClick={() => { setYaml(persisted); setError(""); }}>Discard edits</button>}
            <p className="hint">Keep a masked webhook secret as <code>***</code> to preserve it.</p>
          </div>
        </>
      : definition && workflow && <>
          <dl className="pipeline-facts">
            <div><dt><Icon name={definition.source.kind === "git" ? "branch" : "folder"} />Source</dt>
              <dd><code>{definition.source.kind === "git" ? definition.source.url : definition.source.path}</code></dd>
              {definition.source.kind === "git" && <dd className="fact-note">Branch <code>{definition.source.branch}</code></dd>}
              {sourceMissing && <dd className="fact-problem"><Icon name="alert" />This folder is missing or cannot be read on this host, so runs will fail at checkout.</dd>}
            </div>
            <div><dt><Icon name="play" />Triggers</dt>
              {definition.triggers.map((trigger, index) => <dd key={index}>
                {trigger === "manual" ? "Manual" : "schedule" in trigger ? <>Schedule <code>{trigger.schedule.cron}</code></> : "Signed webhook"}
              </dd>)}
            </div>
            <div><dt><Icon name="tag" />Context</dt><dd>{definition.context || "No context"}</dd>
              <dd className="fact-note">Up to {definition.concurrency ?? 1} concurrent {(definition.concurrency ?? 1) === 1 ? "run" : "runs"}</dd>
            </div>
          </dl>
          {definition.description && <p className="pipeline-description">{definition.description}</p>}
          <div className="workflow-heading">
            {definition.workflows.length > 1
              ? <label>Workflow<select value={workflow.name} onChange={(event) => { setWorkflowName(event.target.value); setJobName(""); setEditing(null); }}>
                  {definition.workflows.map((item) => <option key={item.name}>{item.name}</option>)}
                </select></label>
              : <h3>{workflow.name}</h3>}
            <button className="btn ghost" type="button" disabled={busy || !canRun} onClick={() => onRun(workflow.name)}><Icon name="play" /> Run workflow</button>
          </div>
          <WorkflowGraph jobs={workflow.jobs} selected={job?.name}
            onSelect={(next) => { setJobName(next); setEditing(null); setError(""); setNotice(""); }} />
          {job && <div className="workflow-job-detail">
            <h3>{job.name}</h3>
            {job.kind === "approval" ? <p className="hint">Waits for manual approval before dependent jobs can run.</p> : <ol className="workflow-steps">
              {(job.steps ?? []).map((step, index) => {
                const details = stepDetails(step);
                return <li key={index}>
                  <div className="workflow-step-meta">
                    <span>{details.title}</span>
                    {details.command && editing !== index && <button
                      className="btn ghost" type="button" disabled={busy} onClick={() => { setEditing(index); setError(""); setNotice(""); }}>Edit command</button>}
                  </div>
                  {editing === index && typeof step !== "string" && "run" in step
                    ? <CommandForm value={step} busy={busy} onCancel={() => setEditing(null)} onSave={(command, cwd) => saveCommand(index, command, cwd)} />
                    : details.value && <code>{details.value}</code>}
                  {editing !== index && details.cwd && <small>Directory <code>{details.cwd}</code></small>}
                </li>;
              })}
            </ol>}
          </div>}
        </>}
  </article>;
}

function CommandForm({ value, busy, onCancel, onSave }: {
  value: Extract<PipelineStep, { run: unknown }>;
  busy: boolean;
  onCancel: () => void;
  onSave: (command: string, cwd: string) => void;
}) {
  const [command, setCommand] = useState(value.run.command);
  const [cwd, setCwd] = useState(value.run.cwd ?? "");
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!busy && command.trim()) onSave(command, cwd.trim());
  }
  return <form className="command-form" onSubmit={submit}>
    <label><span>Command</span><textarea autoFocus value={command} spellCheck={false} onChange={(event) => setCommand(event.target.value)} required /></label>
    <label><span>Working directory relative to source</span><input value={cwd} placeholder="." onChange={(event) => setCwd(event.target.value)} spellCheck={false} /></label>
    <div className="row">
      <button type="submit" className="btn" disabled={busy || !command.trim()}>{busy ? "Saving…" : "Save command"}</button>
      <button type="button" className="btn ghost" disabled={busy} onClick={onCancel}>Cancel</button>
    </div>
  </form>;
}
