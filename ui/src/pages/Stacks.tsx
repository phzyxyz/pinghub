import { useEffect, useState } from "react";
import { api, type RuntimeInfo, type StackSpec, type StackView } from "../api";

const blank = (): StackSpec => ({
  project: "",
  runtime: "native",
  description: "",
  workloads: [{ name: "web", image: "", script: "", args: [], cwd: "", env: {}, replicas: 1, port: 0, host: "", memoryMb: 0, cpuPercent: 0 }],
});

export function StacksPage() {
  const [stacks, setStacks] = useState<StackView[]>([]);
  const [runtimes, setRuntimes] = useState<RuntimeInfo | null>(null);
  const [draft, setDraft] = useState<StackSpec | null>(null);
  const [stackName, setStackName] = useState("");
  const [plan, setPlan] = useState<string[]>([]);
  const [error, setError] = useState("");

  const load = () => {
    api.stacks().then(setStacks).catch((reason: Error) => setError(reason.message));
    api.runtimes().then(setRuntimes).catch(() => undefined);
  };
  useEffect(() => { load(); }, []);

  return (
    <>
      <header className="top">
        <div>
          <h1>Stacks</h1>
          <p className="lede">Advanced multi-service deployments. Manage existing Compose projects through discovery.</p>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <article className="sheet">
          <p className="hint">Native processes · Docker Compose {runtimes?.docker ? "available" : "unavailable or disabled"}.</p>
          <div className="cluster">
            {!draft && <div><button className="btn" type="button" onClick={() => { setDraft(blank()); setStackName(""); setPlan([]); }}>New stack</button></div>}
            {draft && (
              <form className="cluster" onSubmit={(event) => {
                event.preventDefault();
                api.saveStack(stackName.trim(), { ...draft, workloads: draft.workloads.map((w) => ({
                  ...w, args: draft.runtime === "native" ? w.args : [],
                })) })
                  .then(() => api.planStack(stackName.trim()))
                  .then((body) => { setPlan(body.lines); load(); })
                  .catch((reason: Error) => setError(reason.message));
              }}>
                <div className="form-grid">
                  <label><span>Stack name</span><input value={stackName} onChange={(event) => setStackName(event.target.value)} /></label>
                  <label><span>Project</span><input value={draft.project} onChange={(event) => setDraft({ ...draft, project: event.target.value })} /></label>
                  <label><span>Runtime</span>
                    <select value={draft.runtime} onChange={(event) => setDraft({ ...draft, runtime: event.target.value as StackSpec["runtime"] })}>
                      <option value="native">Native process</option>
                      <option disabled={!runtimes?.docker} value="docker">Docker Compose</option>

                    </select>
                  </label>
                </div>
                {draft.workloads.map((w, index) => {
                  const patch = (fields: Partial<typeof w>) => setDraft({ ...draft, workloads: draft.workloads.map((v,i) => i === index ? {...v,...fields} : v) });
                  return <fieldset key={index} className="form-grid">
                    <legend>Service {index + 1}</legend>
                    <label>Name<input required value={w.name} onChange={(e) => patch({name:e.target.value})} /></label>
                    {draft.runtime === "native" ? <>
                      <label>Command<input required value={w.script} onChange={(e) => patch({script:e.target.value})} /></label>
                      <label>Arguments · one per line<textarea value={w.args.join("\n")} onChange={(e) => patch({args:e.target.value ? e.target.value.split("\n") : []})} /></label>
                      <label>Working directory<input value={w.cwd} onChange={(e) => patch({cwd:e.target.value})} /></label>
                    </> : <label>Image<input required value={w.image} onChange={(e) => patch({image:e.target.value})} /></label>}
                    <label>Replicas<input type="number" min={1} max={32} value={w.replicas} onChange={(e) => patch({replicas:Number(e.target.value)})} /></label>
                    <label>Port · zero for none<input type="number" min={0} max={65535} value={w.port} onChange={(e) => patch({port:Number(e.target.value)})} /></label>
                    <label>Public host<input value={w.host} onChange={(e) => patch({host:e.target.value})} /></label>
                    {draft.workloads.length > 1 && <button type="button" className="btn ghost" onClick={() => setDraft({...draft, workloads:draft.workloads.filter((_,i) => i !== index)})}>Remove service</button>}
                  </fieldset>;
                })}
                <div className="actions">
                  <button className="btn ghost" type="button" disabled={draft.workloads.length>=16} onClick={() => setDraft({...draft,workloads:[...draft.workloads, blank().workloads[0]]})}>Add service</button>
                  <button className="btn" type="submit">Save and plan</button>
                  <button className="btn ghost" type="button" onClick={() => setDraft(null)}>Close</button>
                </div>
              </form>
            )}
            {plan.length > 0 && (
              <div className="log plan">{plan.map((line) => <div key={line}>{line}</div>)}</div>
            )}
          </div>
        </article>
        {stacks.map((stack) => (
          <article className="card" key={stack.name}>
            <div className="svc-head">
              <div><h2>{stack.name}</h2>{stack.recoveryRequired && <p role="alert">Interrupted change. Roll back to the last healthy revision.</p>}<p className="hint">{stack.runtime} · {stack.workloads.map((item) => item.name).join(", ") || "no workloads"} · {stack.revisions} revisions</p></div>
              <div className="actions">
                {stack.runtime !== "kubernetes" && <button className="btn ghost" disabled={stack.recoveryRequired} onClick={() => {
                  setDraft({workloads:stack.workloads,runtime:stack.runtime,description:stack.description,project:stack.project});
                  setStackName(stack.name); setPlan([]); window.scrollTo(0,0);
                }}>Edit</button>}
                <button className="btn" type="button" disabled={stack.recoveryRequired || !runtimes?.[stack.runtime]} onClick={() => api.applyStack(stack.name).then((body) => { setPlan(body.lines); load(); }).catch((reason: Error) => setError(reason.message))}>Apply</button>
                <button className="btn ghost" type="button" disabled={!runtimes?.[stack.runtime] || (!stack.recoveryRequired && stack.revisions < 2)} onClick={() => api.rollbackStack(stack.name).then((body) => { setPlan(body.lines); load(); }).catch((reason: Error) => setError(reason.message))}>Rollback</button>
                <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete stack ${stack.name}?`)) api.deleteStack(stack.name).then(load).catch((reason: Error) => setError(reason.message)); }}>Delete</button>
              </div>
            </div>
          </article>
        ))}
      </div>
    </>
  );
}
