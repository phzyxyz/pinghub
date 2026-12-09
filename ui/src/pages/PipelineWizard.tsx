import { Fragment, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, type DirectoryView, type PipelineSource, type ProjectView } from "../api";
import { Choices, Help, Stepper, type StepState } from "../flow";
import { Icon, IconButton } from "../icons";
import { WorkflowGraph } from "./WorkflowGraph";

const STEPS = ["Name", "Source", "Deploy", "Review"] as const;
const TITLES = ["Name the pipeline", "Choose the source", "Choose what runs after approval", "Review the starter workflow"];
// Mirrors validate_name in the pipeline engine.
const NAME_RULE = /^[A-Za-z][A-Za-z0-9_-]{0,62}$/;
const NAME_MESSAGE = "Start with a letter. Use letters, numbers, dashes, or underscores, up to 63 characters.";

export function PipelineWizard({ existing, onClose, onCreated, onOpen }: {
  existing: string[];
  onClose: () => void;
  onCreated: () => void;
  onOpen: (name: string) => void;
}) {
  const [step, setStep] = useState(0);
  const [furthest, setFurthest] = useState(0);
  const [created, setCreated] = useState(false);
  const [name, setName] = useState("");
  const [nameTouched, setNameTouched] = useState(false);
  const [nameAttempted, setNameAttempted] = useState(false);
  const [sourceKind, setSourceKind] = useState<"path" | "git">("path");
  const [folder, setFolder] = useState("");
  const [url, setUrl] = useState("");
  const [branch, setBranch] = useState("");
  const [sourceTouched, setSourceTouched] = useState(false);
  const [folderError, setFolderError] = useState(false);
  const [deploy, setDeploy] = useState(false);
  const [project, setProject] = useState("");
  const [service, setService] = useState("");
  const [deployTouched, setDeployTouched] = useState(false);
  const [projects, setProjects] = useState<ProjectView[] | null>(null);
  const [projectsError, setProjectsError] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const headingId = useId();
  const nameInput = useId();
  const nameError = useId();
  const sourceError = useId();
  const deployError = useId();
  const urlInput = useId();
  const branchInput = useId();
  const projectInput = useId();
  const serviceInput = useId();
  const title = useRef<HTMLHeadingElement>(null);
  const done = useRef<HTMLHeadingElement>(null);
  const nameField = useRef<HTMLInputElement>(null);
  const sourceSummary = useRef<HTMLParagraphElement>(null);
  const deploySummary = useRef<HTMLParagraphElement>(null);
  const errorSummary = useRef<HTMLParagraphElement>(null);
  const shownStep = useRef(step);
  const last = step === STEPS.length - 1;

  const key = name.trim();
  const nameProblem = !key ? "Give the pipeline a name."
    : !NAME_RULE.test(key) ? NAME_MESSAGE
    : existing.includes(key) ? "A pipeline already uses that name." : "";
  const showNameError = !!nameProblem && (nameAttempted || (nameTouched && !!key));
  const invalidRepository = !url.trim() || /^-|\s/.test(url.trim());
  const gitBranch = branch.trim();
  const invalidBranch = !!gitBranch && (!/^[A-Za-z0-9._/-]{1,200}$/.test(gitBranch) || /^-|\.\./.test(gitBranch));
  const sourceProblem = sourceKind === "path"
    ? folderError ? "Open a valid path before continuing." : folder ? "" : "Choose a folder."
    : invalidRepository ? "Enter a repository address without spaces."
    : invalidBranch ? "Enter a valid branch name." : "";
  const deployProblem = deploy && (!project || !service) ? "Choose a project and service." : "";
  const problems = [nameProblem, sourceProblem, deployProblem];
  const warnings = [showNameError, !!sourceProblem && (sourceTouched || folderError), !!deployProblem && deployTouched, !!failure];

  useEffect(() => {
    if (step !== 2 || projects) return;
    const controller = new AbortController();
    api.projects(controller.signal).then((rows) => { setProjects(rows); setProjectsError(""); })
      .catch((reason: Error) => { if (!controller.signal.aborted) setProjectsError(reason.message); });
    return () => controller.abort();
  }, [step, projects]);

  // Each new step announces itself by taking focus on its title.
  // On first show the name field keeps the focus, so compare against the step.
  useEffect(() => {
    if (shownStep.current === step) return;
    shownStep.current = step;
    title.current?.focus();
  }, [step]);
  useEffect(() => {
    if (created) done.current?.focus();
  }, [created]);

  async function create() {
    if (busy) return;
    setBusy(true);
    setFailure("");
    const source: PipelineSource = sourceKind === "path"
      ? { kind: "path", path: folder }
      : { kind: "git", url: url.trim(), branch: branch.trim() || "main" };
    try {
      await api.createPipeline({ name: key, source, project: deploy ? project : "", service: deploy ? service : "" });
      onCreated();
      setCreated(true);
    } catch (reason) {
      setFailure((reason as Error).message);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (failure) errorSummary.current?.focus();
  }, [failure]);

  function go(index: number) {
    setStep(index);
    setFailure("");
  }

  function next(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    if (step === 0 && nameProblem) {
      setNameAttempted(true);
      nameField.current?.focus();
      return;
    }
    if (step === 1 && sourceProblem) {
      setSourceTouched(true);
      requestAnimationFrame(() => sourceSummary.current?.focus());
      return;
    }
    if (step === 2 && deployProblem) {
      setDeployTouched(true);
      requestAnimationFrame(() => deploySummary.current?.focus());
      return;
    }
    if (last) {
      void create();
      return;
    }
    setFurthest(Math.max(furthest, step + 1));
    go(step + 1);
  }

  const steps = STEPS.map((label, index) => {
    const state: StepState = created ? "complete"
      : warnings[index] ? "invalid"
      : index < STEPS.length - 1 && index <= furthest && !problems[index] && (index !== 2 || step > 2 || furthest > 2 || deploy)
        ? "complete" : index === step ? "active" : "upcoming";
    return {
      label, state, reachable: !created && !busy && index <= furthest && (index < step || !problems.slice(0, index).some(Boolean)),
    };
  });
  const starter = [
    { name: "test", detail: "Placeholder command" },
    { name: "build", requires: ["test"], detail: "Placeholder command" },
    { name: "hold", requires: ["build"], kind: "approval", detail: "Manual gate" },
    ...(deploy ? [{ name: "ship", requires: ["hold"], detail: project + " / " + service }] : []),
  ];
  const services = projects?.find((item) => item.name === project)?.services ?? [];
  const submitLabel = !last ? "Continue" : busy ? "Creating…" : "Create pipeline";

  return (
    <section className="wizard" aria-labelledby={headingId}>
      <header className="wizard-head">
        <h2 id={headingId}>New pipeline</h2>
        <IconButton icon="close" label="Close setup" disabled={busy} onClick={onClose} />
      </header>
      <Stepper steps={steps} current={created ? -1 : step} onSelect={go} />
      {created ? (
        <div className="wizard-body">
          <h3 ref={done} tabIndex={-1}><Icon name="check" /> Pipeline {key} is ready</h3>
          <p>Replace the starter commands before running on your code.</p>
          <div className="wizard-foot">
            <span className="spacer" />
            <button type="button" className="btn ghost" onClick={onClose}>Close</button>
            <button type="button" className="btn" onClick={() => onOpen(key)}>Open workflow</button>
          </div>
        </div>
      ) : (
        <form className="wizard-body" key={step} onSubmit={next}>
          <h3 ref={title} tabIndex={-1}>{TITLES[step]}</h3>

          {step === 0 && (
            <div className="field">
              <div className="field-label">
                <label htmlFor={nameInput}>Pipeline name</label>
                <Help>The name identifies this pipeline. It appears in the badge and webhook addresses, for example /api/pipelines/name/badge.svg. It must start with a letter and can use letters, numbers, dashes, and underscores, up to 63 characters.</Help>
              </div>
              <input
                id={nameInput}
                ref={nameField}
                autoFocus
                value={name}
                autoComplete="off"
                spellCheck={false}
                placeholder="app-ci"
                aria-invalid={showNameError}
                aria-describedby={showNameError ? nameError : undefined}
                onChange={(event) => setName(event.target.value)}
                onBlur={() => setNameTouched(true)}
              />
              {showNameError
                ? <p className="field-error" id={nameError}><Icon name="alert" />{nameProblem}</p>
                : <p className="badge-path">Badge address <b>/api/pipelines/{key || "name"}/badge.svg</b></p>}
            </div>
          )}

          {step === 1 && (
            <>
              <Choices<"path" | "git">
                label="Where does the code live?"
                value={sourceKind}
                onChange={(kind) => { setSourceKind(kind); setFolderError(false); }}
                options={[
                  { id: "path", title: "On this machine", note: "Use a folder on this server.", icon: "folder" },
                  { id: "git", title: "In a Git repository", note: "Clone a fresh copy for each run.", icon: "branch" },
                ]}
              />
              {sourceKind === "path" ? (
                <div className="panel" key="path">
                  <DirectoryPicker selected={folder} onSelect={setFolder} onError={setFolderError} />
                </div>
              ) : (
                <div className="panel" key="git">
                  <div className="field">
                    <div className="field-label">
                      <label htmlFor={urlInput}>Repository address</label>
                      <Help>The repository each run copies into its own folder.</Help>
                    </div>
                    <div className="path-field">
                      <Icon name="terminal" />
                      <input id={urlInput} aria-invalid={sourceTouched && invalidRepository}
                        aria-describedby={sourceTouched && invalidRepository ? sourceError : undefined}
                        value={url} autoComplete="off" spellCheck={false} placeholder="https://host/team/app.git"
                        onChange={(event) => setUrl(event.target.value)} />
                    </div>
                  </div>
                  <div className="field">
                    <div className="field-label">
                      <label htmlFor={branchInput}>Branch</label>
                      <Help>The branch each run checks out. Leave it empty to use main.</Help>
                    </div>
                    <div className="path-field">
                      <Icon name="branch" />
                      <input id={branchInput} aria-invalid={sourceTouched && invalidBranch}
                        aria-describedby={sourceTouched && invalidBranch ? sourceError : undefined}
                        value={branch} autoComplete="off" spellCheck={false} placeholder="main"
                        onChange={(event) => setBranch(event.target.value)} />
                    </div>
                  </div>
                </div>
              )}
              {sourceTouched && sourceProblem && <p id={sourceError} ref={sourceSummary} className="field-error" role="alert" tabIndex={-1}><Icon name="alert" />{sourceProblem}</p>}
            </>
          )}

          {step === 2 && (
            <>
              <Choices<"skip" | "ship">
                label="After approval"
                value={deploy ? "ship" : "skip"}
                onChange={(id) => setDeploy(id === "ship")}
                options={[
                  { id: "skip", title: "Finish at approval", note: "Leave services as they are.", icon: "pause" },
                  { id: "ship", title: "Start a process", note: "Pick a service for the final job.", icon: "rocket", disabled: !projects?.some((item) => item.services.length) },
                ]}
              />
              {projectsError && <p className="field-error"><Icon name="alert" />Projects could not be read: {projectsError}</p>}
              {projects?.length === 0 && <p className="field-hint panel">No projects yet. <a href="#/projects">Add a project</a> first, then start this wizard again.</p>}
              {deploy && (
                <div className="panel" key="ship">
                  <div className="field">
                    <div className="field-label">
                      <label htmlFor={projectInput}>Project</label>
                      <Help>A project owns a group of processes. Pick the one that holds the service to start.</Help>
                    </div>
                    <select id={projectInput} aria-invalid={deployTouched && !project} aria-describedby={deployTouched && deployProblem ? deployError : undefined} value={project} onChange={(event) => { setProject(event.target.value); setService(""); }}>
                      <option value="">{projects ? "Choose a project" : "Reading projects…"}</option>
                      {projects?.filter((item) => item.services.length).map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}
                    </select>
                  </div>
                  <div className="field">
                    <div className="field-label">
                      <label htmlFor={serviceInput}>Service</label>
                      <Help>The process the ship job starts after the workflow succeeds.</Help>
                    </div>
                    <select id={serviceInput} aria-invalid={deployTouched && !service} aria-describedby={deployTouched && deployProblem ? deployError : undefined} value={service} disabled={!project} onChange={(event) => setService(event.target.value)}>
                      <option value="">{project ? "Choose a service" : "Choose a project first"}</option>
                      {services.map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}
                    </select>
                  </div>
                </div>
              )}
              {deployTouched && deployProblem && <p id={deployError} ref={deploySummary} className="field-error" role="alert" tabIndex={-1}><Icon name="alert" />{deployProblem}</p>}
            </>
          )}

          {last && (
            <>
              <dl className="review-list">
                <dt><Icon name="tag" /> Name</dt><dd>{key}</dd>
                <dt><Icon name={sourceKind === "path" ? "folder" : "branch"} /> Source</dt>
                <dd>{sourceKind === "path" ? folder : <>{url.trim()}<br />branch {branch.trim() || "main"}</>}</dd>
                <dt><Icon name="rocket" /> Deploy</dt>
                <dd>{deploy ? <>Start {service} in {project} after success</> : "None. The workflow ends at the approval step."}</dd>
              </dl>
              <WorkflowGraph jobs={starter} label="Starter workflow" />
              <p className="wizard-note"><Icon name="alert" /><span>Replace the placeholder test and build commands before running.</span></p>
            </>
          )}

          {failure && <p className="error" ref={errorSummary} role="alert" tabIndex={-1}>{failure}</p>}
          <div className="wizard-foot">
            {step > 0
              ? <button type="button" className="btn ghost" disabled={busy} onClick={() => go(step - 1)}>Back</button>
              : <button type="button" className="btn ghost" onClick={onClose}>Cancel</button>}
            <span className="spacer" />
            <button type="submit" className="btn" disabled={busy}>{submitLabel}</button>
          </div>
        </form>
      )}
    </section>
  );
}

function DirectoryPicker({ selected, onSelect, onError }: {
  selected: string;
  onSelect: (path: string) => void;
  onError: (error: boolean) => void;
}) {
  const [view, setView] = useState<DirectoryView | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [typed, setTyped] = useState(selected);
  const [showFolders, setShowFolders] = useState(false);
  const input = useId();
  const listing = useId();
  const errorId = useId();
  const active = useRef<AbortController | null>(null);
  const typedByUser = useRef(false);

  async function open(path: string, select = false) {
    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    setLoading(true);
    setError("");
    onError(false);
    try {
      const next = await api.directories(path, controller.signal);
      if (controller.signal.aborted) return;
      setView(next);
      if (select || !typedByUser.current) setTyped(next.path);
      if (select) onSelect(next.path);
    } catch (reason) {
      if (controller.signal.aborted) return;
      setError((reason as Error).message);
      onError(true);
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  useEffect(() => () => active.current?.abort(), []);

  function toggleFolders() {
    if (!showFolders && !view && !loading) void open(selected);
    setShowFolders(!showFolders);
  }

  const currentIsSelected = !!view && view.path === selected;
  const browse = () => { if (typed.trim()) void open(typed, true); };
  const foldersToggle = <button type="button" className="btn ghost" aria-expanded={showFolders} aria-controls={listing} onClick={toggleFolders}>
    <Icon name="folder" />{showFolders ? "Hide folders" : "Browse folders"}
  </button>;
  return <div className="picker">
    <div className="picker-caption">
      <label htmlFor={input} className="picker-label">Folder path</label>
      <Help label="Help choosing a folder">Use path checks and selects the address you type. Browse folders opens the host filesystem. Use this folder selects the open folder.</Help>
      {selected && <p className="picker-here" role="status"><Icon name="check" /> <span>Selected <code>{selected}</code></span></p>}
    </div>
    <div className="picker-path">
      <div className="path-field">
        <Icon name="folder" />
        <input id={input} value={typed} autoComplete="off" spellCheck={false} placeholder="/srv/apps/my-app"
          aria-invalid={!!error} aria-describedby={error ? errorId : undefined}
          onChange={(event) => { typedByUser.current = true; setTyped(event.target.value); setError(""); onError(false); }}
          onKeyDown={(event) => {
            if (event.key !== "Enter") return;
            event.preventDefault();
            browse();
          }} />
      </div>
      <button type="button" className="btn ghost" disabled={!typed.trim()} onClick={browse}>Use path</button>
    </div>
    {error && <p className="picker-error" id={errorId} role="alert"><Icon name="alert" />{error}</p>}
    {/* The toggle sits beside the path until the browser is open, then moves into its bar. */}
    {!showFolders && <div className="picker-toolbar">{foldersToggle}</div>}
    <div className="picker-browser" id={listing} hidden={!showFolders} aria-busy={loading}>
      <div className="picker-bar">
        <IconButton icon="arrowUp" label="Go up one folder" disabled={!view?.parent || loading}
          onClick={() => { typedByUser.current = false; if (view?.parent) void open(view.parent); }} />
        <nav className="crumbs" aria-label="Folder breadcrumbs">
          {view?.breadcrumbs.map((crumb, index) => index < view.breadcrumbs.length - 1
            ? <Fragment key={crumb.path}>
                <button type="button" onClick={() => { typedByUser.current = false; void open(crumb.path); }} disabled={loading}>{crumb.name}</button>
                <Icon name="arrowRight" />
              </Fragment>
            : <span key={crumb.path} className="here" aria-current="location">{crumb.name}</span>)}
        </nav>
        <div className="picker-actions">
          {foldersToggle}
          <button type="button" className="btn ghost" disabled={!view || loading || !!error || currentIsSelected}
            onClick={() => view && onSelect(view.path)}>
            {currentIsSelected ? "Folder selected" : "Use this folder"}
          </button>
        </div>
      </div>
      {!view ? <p className="picker-status" role="status">{loading ? "Reading folder…" : "Folder unavailable."}</p>
        : view.entries.length ? <ul className="dir-list" aria-label="Subfolders">
          {view.entries.map((entry) => <li key={entry.path}>
            <button type="button" disabled={loading} onClick={() => { typedByUser.current = false; void open(entry.path); }}><Icon name="folder" />{entry.name}</button>
          </li>)}
        </ul> : <p className="picker-status">No subfolders.</p>}
      {view?.truncated && <p className="picker-status">More folders available by path.</p>}
    </div>
  </div>;
}
