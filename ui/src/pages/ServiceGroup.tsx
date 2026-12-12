import { useEffect, useState } from "react";
import { api, type RuntimeInfo, type StackSpec, type StackView } from "../api";

const blank = (): StackSpec => ({
  project: "",
  runtime: "native",
  description: "",
  workloads: [{ name: "web", image: "", script: "", args: [], cwd: "", env: {}, replicas: 1, port: 0, host: "", memoryMb: 0, cpuPercent: 0 }],
});

export default function ServiceGroup({ name, close }: { name: string; close: () => void }) {
  const [stack, setStack] = useState<StackView>();
  const [runtimes, setRuntimes] = useState<RuntimeInfo>();
  const [draft, setDraft] = useState<StackSpec | null>(() => name ? null : blank());
  const [stackName, setStackName] = useState(name);
  const [plan, setPlan] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function load(selected: string) {
    setPlan([]);
    const current = (await api.stacks()).find((item) => item.name === selected);
    setStack(current);
    if (!current) throw new Error("This service group is no longer available.");
    setPlan((await api.planStack(selected)).lines);
  }
  useEffect(() => {
    if (name) void load(name).catch((reason: Error) => setError(reason.message));
    void api.runtimes().then(setRuntimes).catch((reason: Error) => setError(reason.message));
  }, [name]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try { await action(); }
    catch (reason) {
      setError((reason as Error).message);
      if (stack && !draft) await load(stack.name).catch(() => undefined);
    } finally { setBusy(false); }
  }
  const available = !!stack && !!runtimes?.[stack.runtime];
  return (
    <>
      <h2>{stack?.name || name || "New service group"}</h2>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <article className="sheet">
          <div className="cluster">
            {draft && (
              <form className="cluster" onSubmit={(event) => {
                event.preventDefault();
                const selected = stackName.trim();
                void run(async () => {
                  if (!selected) throw new Error("Enter a group name.");
                  const saved = await api.saveStack(selected, {
                    ...draft, project: draft.runtime === "docker" && !stack?.revisions ? "" : draft.project.trim(), workloads: draft.workloads.map((w) => draft.runtime === "native"
                      ? { ...w, image: "" } : { ...w, script: "", args: [], cwd: "" }),
                  }, !stack);
                  setPlan([]);
                  setStack(saved.find((item) => item.name === selected));
                  setDraft(null);
                  setPlan((await api.planStack(selected)).lines);
                });
              }}>
                <fieldset className="cluster group-fields" disabled={busy}>
                <div className="form-grid group-meta">
                  <label><span>Group name</span><input required readOnly={!!stack} value={stackName} onChange={(event) => setStackName(event.target.value)} /></label>
                  {draft.runtime === "native" && <label><span>Project</span><input placeholder={stackName || "Group name"} readOnly={!!stack?.revisions} value={draft.project} onChange={(event) => setDraft({ ...draft, project: event.target.value })} /></label>}
                  <label><span>Runtime</span>
                    <select disabled={!!stack?.revisions} value={draft.runtime} onChange={(event) => setDraft({ ...draft, runtime: event.target.value as StackSpec["runtime"] })}>
                      <option value="native">Native process</option>
                      <option disabled={!runtimes?.docker} value="docker">Docker Compose{runtimes && !runtimes.docker ? " (unavailable)" : ""}</option>
                    </select>
                  </label>
                </div>
                {draft.workloads.map((w, index) => {
                  const patch = (fields: Partial<typeof w>) => setDraft({ ...draft, workloads: draft.workloads.map((v,i) => i === index ? {...v,...fields} : v) });
                  return <fieldset key={index} className="service-fields">
                    <legend>Service {index + 1}</legend>
                    <div className="form-grid service-entry">
                      <label>Name<input required value={w.name} onChange={(e) => patch({name:e.target.value})} /></label>
                      {draft.runtime === "native"
                        ? <label>Command<input required value={w.script} onChange={(e) => patch({script:e.target.value})} /></label>
                        : <label>Image<input required value={w.image} onChange={(e) => patch({image:e.target.value})} /></label>}
                      <label>Replicas<input required type="number" min={1} max={draft.runtime === "docker" && w.port ? 1 : 32} value={w.replicas} onChange={(e) => patch({replicas:Number(e.target.value)})} /></label>
                      <label>Port · 0 for none<input type="number" required min={w.host ? 1 : 0} max={65535} value={w.port} onChange={(e) => patch({port:Number(e.target.value)})} /></label>
                      <label>Public host<input placeholder="Optional" value={w.host} onChange={(e) => patch({host:e.target.value})} /></label>
                    </div>
                    <div className="service-options">
                      {draft.runtime === "native" && <details open={!!stack && (!!w.cwd || w.args.length > 0)}>
                        <summary>Arguments and working directory</summary>
                        <div className="form-grid">
                          <label>Arguments · one per line<textarea rows={2} value={w.args.join("\n")} onChange={(e) => patch({args:e.target.value ? e.target.value.split("\n") : []})} /></label>
                          <label>Working directory<input value={w.cwd} onChange={(e) => patch({cwd:e.target.value})} /></label>
                        </div>
                      </details>}
                      {draft.workloads.length > 1 && <button type="button" className="btn ghost" onClick={() => setDraft({...draft, workloads:draft.workloads.filter((_,i) => i !== index)})}>Remove service</button>}
                    </div>
                  </fieldset>;
                })}
                <div className="actions">
                  <button className="btn ghost" type="button" disabled={draft.workloads.length>=16} onClick={() => setDraft({...draft,workloads:[...draft.workloads, {...blank().workloads[0], name: ""}]})}>Add service</button>
                  <button className="btn" type="submit">Save and plan</button>
                  <button className="btn ghost" type="button" onClick={() => stack ? setDraft(null) : close()}>Cancel</button>
                </div>
                </fieldset>
              </form>
            )}
            {!draft && plan.length > 0 && (
              <div className="log plan">{plan.map((line, index) => <div key={index}>{line}</div>)}</div>
            )}
          </div>
        </article>
        {stack && !draft && (
          <article className="card">
            {stack.recoveryRequired && <p role="alert">Interrupted change. Roll back to recover the last healthy revision.</p>}
            <p className="hint">{stack.revisions ? stack.revisions + (stack.revisions === 1 ? " healthy revision" : " healthy revisions") : "Saved plan · no services started"}</p>
            {runtimes && !available && <p role="alert">Docker Compose is unavailable or disabled.</p>}
            <div className="actions">
              <button className="btn ghost" disabled={busy || stack.recoveryRequired} onClick={() => {
                setDraft({ workloads: stack.workloads, runtime: stack.runtime, description: stack.description, project: stack.project });
                setStackName(stack.name);
              }}>Edit</button>
              <button className="btn" disabled={busy || stack.recoveryRequired || !available || !plan.length} onClick={() => void run(async () => {
                const result = await api.applyStack(stack.name);
                await load(stack.name);
                setPlan(result.lines);
              })}>Apply</button>
              <button className="btn ghost" disabled={busy || !available || (!stack.recoveryRequired && stack.revisions < 2)}
                onClick={() => void run(async () => {
                  const result = await api.rollbackStack(stack.name);
                  await load(stack.name);
                  setPlan(result.lines);
                })}>Roll back</button>
              <button className="btn danger" disabled={busy || stack.recoveryRequired || (!!stack.revisions && !available)}
                onClick={() => {
                  if (window.confirm(`Delete service group ${stack.name} and stop its managed services?`)) {
                    void run(async () => { await api.deleteStack(stack.name); close(); });
                  }
                }}>Delete</button>
            </div>
          </article>
        )}
      </div>
    </>
  );
}
