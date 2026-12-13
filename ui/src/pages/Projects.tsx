import { Icon, IconButton } from "../icons";
import { useLive, useLiveEvents } from "../live";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  type ExecMode,
  type Kind,
  type LogLine,
  type ProjectView,
  type ServiceSpec,
  type ServiceView,
} from "../api";
import { TEMPLATES, languages } from "../templates";

const KINDS: { id: Kind; label: string }[] = [
  { id: "frontend", label: "Frontend" },
  { id: "backend", label: "Backend" },
  { id: "database", label: "Database" },
  { id: "worker", label: "Workers" },
  { id: "cron", label: "Cron" },
];

const PRESETS: { kind: Kind; label: string; note: string }[] = [
  { kind: "frontend", label: "Frontend", note: "npm run dev" },
  { kind: "backend", label: "Backend", note: "npm run start" },
  { kind: "database", label: "Database", note: "the command that starts the database" },
  { kind: "worker", label: "Worker", note: "node worker.js" },
  { kind: "cron", label: "Cron", note: "hourly, skipped if the last run is still going" },
];

export function ProjectsPage() {
  const [projects, setProjects] = useState<ProjectView[]>([]);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [editor, setEditor] = useState<{ project: string; service: string; spec: ServiceSpec; creating: boolean } | null>(null);
  const [logsFor, setLogsFor] = useState<{ project: string; service: string } | null>(null);

  useLive(async (signal) => {
    try { setProjects(await api.projects(signal)); }
    catch (reason) { if (!signal.aborted) setError((reason as Error).message); }
  });

  const run = (work: Promise<unknown>) => {
    setError("");
    work.catch((reason: Error) => setError(reason.message));
  };

  return (
    <>
      <header className="top">
        <div>
          <h1>Processes</h1>
          <p className="lede">Supervise prepared applications, workers and scheduled jobs.</p>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <article className="sheet">
          <h2>New project</h2>
          <form
            className="project-create"
            onSubmit={(event) => {
              event.preventDefault();
              const next = name.trim();
              run(api.saveProject(next, description.trim()).then(() => { setName(""); setDescription(""); }));
            }}
          >
            <input className="grow" aria-label="Project name" required placeholder="name" value={name} onChange={(event) => setName(event.target.value)} />
            <input className="grow" aria-label="Project description" placeholder="Description" value={description} onChange={(event) => setDescription(event.target.value)} />
            <button className="btn" type="submit">Create</button>
          </form>
        </article>
        <TemplateCard projects={projects} onError={setError} />
        <div className="projects cluster">
          {!projects.length && (
            <article className="card">
              <h2>No projects</h2>
              <p className="hint">Create a project to add services.</p>
            </article>
          )}
          {projects.map((project) => (
            <ProjectCard
              key={project.name}
              project={project}
              onError={setError}
              onEdit={(service, spec, creating) => setEditor({ project: project.name, service, spec, creating })}
              onLogs={(service) => setLogsFor({ project: project.name, service })}
            />
          ))}
        </div>

        {editor && (
          <ServiceForm
            project={editor.project}
            service={editor.service}
            spec={editor.spec}
            creating={editor.creating}
            onClose={() => setEditor(null)}
            onError={setError}
          />
        )}
        {logsFor && <LogDrawer project={logsFor.project} service={logsFor.service} onClose={() => setLogsFor(null)} />}
      </div>
    </>
  );
}

function ProjectCard({
  project,
  onError,
  onEdit,
  onLogs,
}: {
  project: ProjectView;
  onError: (message: string) => void;
  onEdit: (service: string, spec: ServiceSpec, creating: boolean) => void;
  onLogs: (service: string) => void;
}) {
  const [note, setNote] = useState(project.description);
  useEffect(() => setNote(project.description), [project.description]);
  const run = (work: Promise<unknown>) => work.catch((reason: Error) => onError(reason.message));
  const grouped = useMemo(() => KINDS.map((kind) => ({ ...kind, services: project.services.filter((service) => service.kind === kind.id) })), [project.services]);

  return (
    <article className="card">
      <div className="cluster">
        <div className="svc-head">
          <div>
            <h2>{project.name}</h2>
            <div className="row">
              <input className="grow" aria-label={`Description for ${project.name}`} value={note} onChange={(event) => setNote(event.target.value)} placeholder="description" />
              <IconButton icon="save" label="Save note" disabled={note === project.description} onClick={() => run(api.saveProject(project.name, note))} />
            </div>
          </div>
          <div className="actions">
            <button className="btn" type="button" onClick={() => run(api.projectAction(project.name, "start"))}>Start all</button>
            <button className="btn ghost" type="button" onClick={() => run(api.projectAction(project.name, "stop"))}>Stop all</button>
            <details className="action-disclosure more-actions">
              <summary className="tool-button" aria-label="More project actions" title="More project actions"><Icon name="more" /></summary>
              <div className="action-disclosure-list">
                <button className="btn ghost" type="button" onClick={() => run(api.projectAction(project.name, "restart"))}>
                  <Icon name="refresh" /> Restart all
                </button>
                <button className="btn danger" type="button" onClick={() => {
                  if (window.confirm("Delete project " + project.name + "? Its processes stop.")) run(api.deleteProject(project.name));
                }}>Delete</button>
              </div>
            </details>
          </div>
        </div>
        <div className="actions project-shortcuts">
          <details className="action-disclosure">
            <summary className="btn ghost"><Icon name="add" /> Add service</summary>
            <div className="action-disclosure-list">
              {PRESETS.map((preset) => (
                <button key={preset.kind} className="btn ghost" type="button" title={preset.note} onClick={(event) => {
                  event.currentTarget.closest("details")?.removeAttribute("open");
                  onEdit("", blank(preset.kind), true);
                }}>{preset.label}</button>
              ))}
            </div>
          </details>
          <button className="btn ghost" type="button" onClick={() => openCdn("images", project.name)}><Icon name="image" />Image CDN</button>
          <button className="btn ghost" type="button" onClick={() => openCdn("files", project.name)}><Icon name="folder" />File CDN</button>
        </div>
      </div>
      {grouped.map((group) => group.services.length ? (
        <div key={group.id}>
          <div className="kind-label">{group.label}</div>
          {group.services.map((service) => (
            <ServiceRow key={service.name} project={project.name} service={service} onError={onError} onEdit={() => onEdit(service.name, toSpec(service), false)} onLogs={() => onLogs(service.name)} />
          ))}
        </div>
      ) : null)}
    </article>
  );
}

function TemplateCard({ projects, onError }: { projects: ProjectView[]; onError: (message: string) => void }) {
  const requested = new URLSearchParams(location.hash.split("?")[1]).get("framework");
  const [language, setLanguage] = useState(TEMPLATES.find(t => t.id === requested)?.language ?? languages()[0] ?? "");
  const choices = TEMPLATES.filter((item) => item.language === language);
  const [preview, setPreview] = useState<string[]>([]);
  const [include, setInclude] = useState<string[]>([]);
  const [templateId, setTemplateId] = useState(choices[0]?.id ?? "");
  const [project, setProject] = useState("");
  const [directory, setDirectory] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  useEffect(() => { setPreview([]); }, [templateId, project, directory, include]);
  useEffect(() => { setInclude([]); }, [templateId]);
  const template = choices.find((item) => item.id === templateId) ?? choices[0];

  useEffect(() => {
    const first = choices.find((item) => item.id === requested) ?? choices[0];
    setTemplateId(first?.id ?? "");
  }, [language, requested]);

  const apply = () => {
    if (!template) return;
    const name = project.trim();
    const cwd = directory.trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/.test(name)) {
      onError("Project name must be letters, numbers, dashes, or underscores.");
      return;
    }
    if (!cwd) {
      onError("Set the directory that contains the built app.");
      return;
    }
    const existing = projects.find((item) => item.name === name);
    const clash = template.services.filter((service) => existing?.services.some((item) => item.name === service.name)).map((service) => service.name);
    if (clash.some((id) => id === "web" || include.includes(id))) { onError("This process already exists. Edit it in its project."); return; }
    setBusy(true);
    setNotice("");
    onError("");
    api.applyTemplate(name, template.id, cwd, !preview.length, include)
      .then((saved) => {
        const lines = saved.services.map((service) => `${service.name}: ${service.script} ${service.args.join(" ")}`).join(" · ");
        if (!preview.length) { setPreview([lines]); return; }
        setPreview([]);
        setNotice(`Added to ${name}, stopped. ${lines}`);
      })
      .catch((reason: Error) => onError(reason.message))
      .finally(() => setBusy(false));
  };

  return (
    <details className="sheet template-disclosure" open={location.hash.includes("task=template")}>
      <summary><Icon name="box" /> Framework template <Icon name="down" /></summary>
      <div className="cluster">
        <div>
          <p className="hint">Use an already built app with dependencies installed. Review the resolved command before registering. Start processes separately.</p>
          <div className="form-grid">
            <label><span>Language</span>
              <select value={language} onChange={(event) => setLanguage(event.target.value)}>
                {languages().map((item) => <option key={item}>{item}</option>)}
              </select>
            </label>
            <label><span>Framework</span>
              <select value={template?.id ?? ""} onChange={(event) => setTemplateId(event.target.value)}>
                {choices.map((item) => <option key={item.id} value={item.id}>{item.framework}</option>)}
              </select>
            </label>
            <label><span>Project</span><input value={project} onChange={(event) => setProject(event.target.value)} placeholder="shop" /></label>
            <label><span>App directory</span><input value={directory} onChange={(event) => setDirectory(event.target.value)} placeholder="/var/app/shop" /></label>
          </div>
          {template && <>
            <p className="hint">{template.build}</p>
            {template.services.filter((s) => s.name !== "web" && template.id !== "django").map((s) =>
              <label key={s.name} className="check"><input type="checkbox" checked={include.includes(s.name)}
                onChange={(e) => setInclude(e.target.checked ? [...include, s.name] : include.filter((id) => id !== s.name))} />Include {s.name}</label>)}
            {preview.length > 0 && <pre className="code job-code">{preview[0]}</pre>}
          </>}
          </div><div className="actions">
          <button className="btn" type="button" disabled={busy || !template} onClick={apply}>{busy ? "Working…" : preview.length ? "Add stopped processes" : "Preview commands"}</button>
        </div>
      </div>
      {notice && <p className="hint">{notice}</p>}
    </details>
  );
}

function openCdn(page: "images" | "files", project: string) {
  sessionStorage.setItem("pinghub-cdn-project", project);
  window.location.hash = `#/${page}`;
}

function ServiceRow({
  project,
  service,
  onError,
  onEdit,
  onLogs,
}: {
  project: string;
  service: ServiceView;
  onError: (message: string) => void;
  onEdit: () => void;
  onLogs: () => void;
}) {
  const run = (action: string) => api.serviceAction(project, service.name, action).catch((reason: Error) => onError(reason.message));
  const command = [service.interpreter, service.script, ...service.args].filter(Boolean).join(" ");
  return (
    <div className="svc">
      <div className="svc-head">
        <div>
          <div><span className={`tag ${service.status}`}>{service.status}</span><strong>{service.name}</strong></div>
          <div className="mono">{command}{service.cwd ? ` · ${service.cwd}` : ""}</div>
          <div className="hint">
            {service.kind === "cron" ? `schedule ${service.schedule || "—"}` : `${service.execMode} · ${instanceLabel(service.instances)}`}
            {service.cronRestart ? ` · cron restart ${service.cronRestart}` : ""}
            {(service.status === "stopping" || service.running.some((item) => item.status === "stopping")) ? ` · waiting up to ${Math.max(1, Math.round(service.killTimeoutMs / 1000))}s` : ""}
            {service.restarts ? ` · ${service.restarts} restarts` : ""}
            {service.unstable ? ` · ${service.unstable} unstable` : ""}
            {service.lastExit != null ? ` · exit ${service.lastExit}` : ""}
            {service.nextRunUnixMs ? ` · next ${new Date(service.nextRunUnixMs).toLocaleString()}` : ""}
          </div>
          {service.running.filter((item) => item.pid !== 0 || item.status === "launching" || item.status === "stopping").map((item) => (
            <div key={item.instance} className="mono">
              #{item.instance} pid {item.pid || "—"} · {item.cpu.toFixed(1)}% · {formatMemory(item.memory)} · {formatUptime(item.uptimeMs)}
              {item.ready ? " · ready" : ""} · {item.status}
            </div>
          ))}
        </div>
        <div className="actions service-tools">
          {service.desired === "online" && service.status !== "errored"
            ? <button className="btn ghost" type="button" onClick={() => run("stop")}><Icon name="stop" /> Stop</button>
            : <button className="btn" type="button" onClick={() => run("start")}><Icon name="play" /> Start</button>}
          <IconButton icon="log" label="Logs" onClick={onLogs} />
          <IconButton icon="edit" label="Edit" onClick={onEdit} />
          <details className="action-disclosure more-actions">
            <summary className="tool-button" aria-label="More service actions" title="More service actions"><Icon name="more" /></summary>
            <div className="action-disclosure-list">
              <button className="btn ghost" type="button" onClick={() => run("restart")}><Icon name="refresh" /> Restart</button>
              <button className="btn ghost" type="button" onClick={() => run("reload")}>Reload</button>
              <button className="btn danger" type="button" onClick={() => {
                if (window.confirm("Delete " + service.name + "?")) {
                  api.removeService(project, service.name).catch((reason: Error) => onError(reason.message));
                }
              }}>Delete</button>
            </div>
          </details>
        </div>
      </div>
    </div>
  );
}

function ServiceForm({
  project,
  service,
  spec,
  creating,
  onClose,
  onError,
}: {
  project: string;
  service: string;
  spec: ServiceSpec;
  creating: boolean;
  onClose: () => void;
  onError: (message: string) => void;
}) {
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    title.current?.focus({ preventScroll: true });
    title.current?.scrollIntoView({ block: "nearest" });
  }, [project, service]);
  const [draftName, setDraftName] = useState(service);
  const [draft, setDraft] = useState(spec);
  const [args, setArgs] = useState(spec.args.join("\n"));
  const [envText, setEnvText] = useState(formatEnv(spec.env));
  const [profileText, setProfileText] = useState(formatEnv(spec.envs[spec.envName] ?? {}));
  const [interpreterArgs, setInterpreterArgs] = useState(spec.interpreterArgs.join("\n"));
  const [watchPaths, setWatchPaths] = useState(spec.watchPaths.join("\n"));
  const [ignoreWatch, setIgnoreWatch] = useState(spec.ignoreWatch.join("\n"));
  const [filterEnv, setFilterEnv] = useState(spec.filterEnv.join("\n"));
  const [instances, setInstances] = useState(instanceLabel(spec.instances));
  const [busy, setBusy] = useState(false);

  const set = <K extends keyof ServiceSpec>(key: K, value: ServiceSpec[K]) => setDraft((current) => ({ ...current, [key]: value }));

  const save = (restart: boolean) => {
    setBusy(true);
    onError("");
    let body: ServiceSpec;
    try {
      const env = parseEnv(envText);
      const profile = parseEnv(profileText);
      const envs = { ...draft.envs };
      if (draft.envName.trim()) envs[draft.envName.trim()] = profile;
      body = {
        ...draft,
        env,
        envs,
        envName: draft.envName.trim(),
        args: lines(args),
        interpreterArgs: lines(interpreterArgs),
        watchPaths: lines(watchPaths),
        ignoreWatch: lines(ignoreWatch),
        filterEnv: lines(filterEnv),
        instances: parseInstances(instances),
        schedule: draft.kind === "cron" ? draft.schedule : draft.schedule,
      };
    } catch (reason) {
      setBusy(false);
      onError(reason instanceof Error ? reason.message : "check the form");
      return;
    }
    const target = (creating ? draftName : service).trim();
    const work = api.saveService(project, target, body).then(() => {
      if (restart) return api.serviceAction(project, target, draft.kind === "cron" ? "start" : "restart");
      return undefined;
    });
    work.then(() => onClose()).catch((reason: Error) => onError(reason.message)).finally(() => setBusy(false));
  };

  return (
    <article className="sheet">
      <h2 ref={title} tabIndex={-1}>{creating ? "New service" : `Edit ${service}`}</h2>
      {draft.kind === "database" && <p className="hint">This command starts the database on this machine. Pinghub does not install one. Expose its loopback port with a TLS byte tunnel entrypoint.</p>}
      {draft.kind === "cron" && <p className="hint">The command runs and exits. A tick is skipped while the previous run is still going. Start runs it once now.</p>}
      <div className="cluster">
        <div className="form-grid">
          <label><span>Name</span><input value={draftName} disabled={!creating} onChange={(event) => setDraftName(event.target.value)} /></label>
          <label>
            <span>Kind</span>
            <select value={draft.kind} onChange={(event) => set("kind", event.target.value as Kind)}>
              {KINDS.map((kind) => <option key={kind.id} value={kind.id}>{kind.label}</option>)}
            </select>
          </label>
          <label><span>Script</span><input value={draft.script} onChange={(event) => set("script", event.target.value)} placeholder="npm" /></label>
          <label><span>Working directory</span><input value={draft.cwd} onChange={(event) => set("cwd", event.target.value)} /></label>
          <label><span>Arguments, one per line</span><textarea value={args} onChange={(event) => setArgs(event.target.value)} /></label>
          <label><span>Environment, KEY=VALUE</span><textarea value={envText} onChange={(event) => setEnvText(event.target.value)} /></label>
          {draft.kind === "cron" && (
            <label><span>Schedule</span><input value={draft.schedule} onChange={(event) => set("schedule", event.target.value)} placeholder="0 * * * *" /></label>
          )}
        </div>
        <details>
          <summary>Advanced</summary>
          <div className="form-grid">
            <label><span>Interpreter</span><input value={draft.interpreter} onChange={(event) => set("interpreter", event.target.value)} /></label>
            <label><span>Interpreter arguments</span><textarea value={interpreterArgs} onChange={(event) => setInterpreterArgs(event.target.value)} /></label>
            <label><span>Instances (1, max, or -1)</span><input value={instances} onChange={(event) => setInstances(event.target.value)} /></label>
            <label>
              <span>Exec mode</span>
              <select value={draft.execMode} onChange={(event) => set("execMode", event.target.value as ExecMode)}>
                <option value="fork">fork</option>
                <option value="cluster">cluster</option>
              </select>
            </label>
            <label><span>Restart delay (ms)</span><input type="number" value={draft.restartDelayMs} onChange={(event) => set("restartDelayMs", Number(event.target.value))} /></label>
            <label><span>Min uptime (ms)</span><input type="number" value={draft.minUptimeMs} onChange={(event) => set("minUptimeMs", Number(event.target.value))} /></label>
            <label><span>Max restarts</span><input type="number" value={draft.maxRestarts} onChange={(event) => set("maxRestarts", Number(event.target.value))} /></label>
            <label><span>Max memory</span><input value={draft.maxMemory} onChange={(event) => set("maxMemory", event.target.value)} placeholder="300M" /></label>
            <label><span>Stop wait (seconds)</span><input type="number" value={Math.round(draft.killTimeoutMs / 1000)} onChange={(event) => set("killTimeoutMs", Math.max(1, Number(event.target.value)) * 1000)} /></label>
            <p className="hint">Reload and stop wait this long, then force-kill the process tree.</p>
            <label><span>Cron restart</span><input value={draft.cronRestart} onChange={(event) => set("cronRestart", event.target.value)} placeholder="0 3 * * *" /></label>
            <label><span>Env profile name</span><input value={draft.envName} onChange={(event) => set("envName", event.target.value)} /></label>
            <label><span>Profile environment</span><textarea value={profileText} onChange={(event) => setProfileText(event.target.value)} /></label>
            <label><span>Watch paths</span><textarea value={watchPaths} onChange={(event) => setWatchPaths(event.target.value)} /></label>
            <label><span>Ignore watch</span><textarea value={ignoreWatch} onChange={(event) => setIgnoreWatch(event.target.value)} /></label>
            <label><span>Drop these env names</span><textarea value={filterEnv} onChange={(event) => setFilterEnv(event.target.value)} /></label>
            <label><span>Increment variable</span><input value={draft.incrementVar} onChange={(event) => set("incrementVar", event.target.value)} /></label>
            <label><span>Listen timeout (ms)</span><input type="number" value={draft.listenTimeoutMs} onChange={(event) => set("listenTimeoutMs", Number(event.target.value))} /></label>
            <label><span>Stdout file</span><input value={draft.outLog} onChange={(event) => set("outLog", event.target.value)} /></label>
            <label><span>Stderr file</span><input value={draft.errorLog} onChange={(event) => set("errorLog", event.target.value)} /></label>
            <label><span>Log file size (MiB)</span><input type="number" min={1} max={64} step={1} value={draft.logRetention?.fileMib ?? 10} onChange={(event) => set("logRetention", { fileMib: Number(event.target.value), backups: draft.logRetention?.backups ?? 5 })} /></label>
            <label><span>Rotated files to keep</span><input type="number" min={0} max={20} step={1} value={draft.logRetention?.backups ?? 5} onChange={(event) => set("logRetention", { fileMib: draft.logRetention?.fileMib ?? 10, backups: Number(event.target.value) })} /></label>
          </div>
          <label className="check"><input type="checkbox" checked={draft.autorestart} onChange={(event) => set("autorestart", event.target.checked)} /><span>Autorestart</span></label>
          <label className="check"><input type="checkbox" checked={draft.expBackoff} onChange={(event) => set("expBackoff", event.target.checked)} /><span>Exponential backoff</span></label>
          <label className="check"><input type="checkbox" checked={draft.watch} onChange={(event) => set("watch", event.target.checked)} /><span>Watch and reload</span></label>
          <label className="check"><input type="checkbox" checked={draft.waitReady} onChange={(event) => set("waitReady", event.target.checked)} /><span>Wait until stdout contains ready</span></label>
          <label className="check"><input type="checkbox" checked={draft.autostart} onChange={(event) => set("autostart", event.target.checked)} /><span>Autostart on boot</span></label>
          <label className="check"><input type="checkbox" checked={draft.mergeLogs} onChange={(event) => set("mergeLogs", event.target.checked)} /><span>Merge instance logs</span></label>
          <label className="check"><input type="checkbox" checked={draft.timePrefix} onChange={(event) => set("timePrefix", event.target.checked)} /><span>Prefix log lines with the time</span></label>
        </details>
        <div className="actions">
          <button className="btn" type="button" disabled={busy} onClick={() => save(false)}>Save</button>
          <button className="btn ghost" type="button" disabled={busy} onClick={() => save(true)}>{draft.kind === "cron" ? "Save and run" : "Save and restart"}</button>
          <button className="btn ghost" type="button" onClick={onClose}>Close</button>
        </div>
      </div>
      <p className="hint">Save keeps a running process on the previous command until you restart it.</p>
    </article>
  );
}

function LogDrawer({ project, service, onClose }: { project: string; service: string; onClose: () => void }) {
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    title.current?.focus({ preventScroll: true });
    title.current?.scrollIntoView({ block: "nearest" });
  }, [project, service]);
  const [lines, setLines] = useState<LogLine[]>([]);
  const [error, setError] = useState("");
  function merge(incoming: LogLine[]) {
    setLines((current) => {
      const seen = new Set(current.map((line) => line.id));
      return current.concat(incoming.filter((line) => !seen.has(line.id))).slice(-400);
    });
  }
  const path = "/api/projects/" + encodeURIComponent(project) + "/services/" + encodeURIComponent(service) + "/logs/stream";
  useLiveEvents(path, "message", (raw) => {
    try { merge([JSON.parse(raw) as LogLine]); } catch { /* Ignore invalid log frames. */ }
  }, (connected) => {
    if (connected) api.serviceLogs(project, service, 200).then((body) => merge(body.lines)).catch((reason: Error) => setError(reason.message));
    else setError("Log connection interrupted.");
  });

  return (
    <article className="sheet">
      <div className="cluster">
        <div className="svc-head">
          <h2 ref={title} tabIndex={-1}>{project} / {service}</h2>
          <IconButton icon="close" label="Close logs" onClick={onClose} />
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="log">
          {lines.map((line) => (
            <div key={line.id} className={line.stream === "err" ? "st5" : ""}>
              {new Date(line.atUnixMs).toLocaleTimeString()} #{line.instance} {line.text}
            </div>
          ))}
          {!lines.length && <div className="sub">No lines yet.</div>}
        </div>
      </div>
    </article>
  );
}

function blank(kind: Kind): ServiceSpec {
  const spec: ServiceSpec = {
    kind,
    script: "node",
    args: [],
    interpreter: "",
    interpreterArgs: [],
    cwd: "",
    env: {},
    envName: "",
    envs: {},
    instances: 1,
    execMode: "fork",
    autorestart: kind !== "cron",
    minUptimeMs: 1000,
    maxRestarts: 16,
    restartDelayMs: 0,
    expBackoff: false,
    maxMemory: "",
    killTimeoutMs: 10000,
    cronRestart: "",
    schedule: "",
    watch: false,
    watchPaths: [],
    ignoreWatch: [],
    autostart: true,
    desired: "online",
    mergeLogs: true,
    timePrefix: true,
    filterEnv: [],
    incrementVar: "",
    waitReady: false,
    listenTimeoutMs: 3000,
    outLog: "",
    errorLog: "",
  };
  if (kind === "frontend") {
    spec.script = "npm";
    spec.args = ["run", "dev"];
  } else if (kind === "backend") {
    spec.script = "npm";
    spec.args = ["run", "start"];
  } else if (kind === "database") {
    spec.script = "postgres";
  } else if (kind === "worker") {
    spec.args = ["worker.js"];
  } else {
    spec.args = ["job.js"];
    spec.schedule = "0 * * * *";
  }
  return spec;
}

function toSpec(service: ServiceView): ServiceSpec {
  const { name: _name, status: _status, restarts: _restarts, unstable: _unstable, lastExit: _lastExit, nextRunUnixMs: _nextRun, nextRestartUnixMs: _nextRestart, running: _running, ...spec } = service;
  return spec;
}

function instanceLabel(value: ServiceSpec["instances"]) {
  return String(value);
}

function parseInstances(text: string): ServiceSpec["instances"] {
  const raw = text.trim();
  if (raw === "max" || raw === "-1") return raw;
  const count = Number(raw);
  if (!Number.isInteger(count) || count < 1 || count > 32) throw new Error("instances must be 1..32, max, or -1");
  return count;
}

function lines(text: string) {
  return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function parseEnv(text: string) {
  const env: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) throw new Error(`environment line needs KEY=VALUE: ${trimmed}`);
    env[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1);
  }
  return env;
}

function formatEnv(env: Record<string, string>) {
  return Object.entries(env).map(([key, value]) => `${key}=${value}`).join("\n");
}

function formatMemory(bytes: number) {
  if (!bytes) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} K`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} M`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} G`;
}

function formatUptime(ms: number) {
  if (!ms) return "—";
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m`;
}
