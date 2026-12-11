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
          <p className="lede">Plan and apply workloads.</p>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <article className="sheet">
          <p className="hint">Native is ready. Docker {runtimes?.docker ? "is installed" : "is not installed"}. Kubernetes {runtimes?.kubernetes ? "is installed" : "is not installed"}.</p>
          <div className="cluster">
            {!draft && <div><button className="btn" type="button" onClick={() => { setDraft(blank()); setStackName(""); setPlan([]); }}>New stack</button></div>}
            {draft && (
              <form className="cluster" onSubmit={(event) => {
                event.preventDefault();
                const workload = draft.workloads[0];
                api.saveStack(stackName.trim(), { ...draft, workloads: [{ ...workload, args: workload.script ? workload.args : [] }] })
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
                      <option value="docker">Docker Compose</option>
                      <option value="kubernetes">Kubernetes</option>
                    </select>
                  </label>
                  <label><span>Service name</span><input value={draft.workloads[0].name} onChange={(event) => setDraft({ ...draft, workloads: [{ ...draft.workloads[0], name: event.target.value }] })} /></label>
                  {draft.runtime === "native" ? (
                    <label><span>Command</span><input value={draft.workloads[0].script} placeholder="node" onChange={(event) => setDraft({ ...draft, workloads: [{ ...draft.workloads[0], script: event.target.value }] })} /></label>
                  ) : (
                    <label><span>Image</span><input value={draft.workloads[0].image} placeholder="nginx:1.27" onChange={(event) => setDraft({ ...draft, workloads: [{ ...draft.workloads[0], image: event.target.value }] })} /></label>
                  )}
                  <label><span>Arguments</span><input value={draft.workloads[0].args.join(" ")} onChange={(event) => setDraft({ ...draft, workloads: [{ ...draft.workloads[0], args: event.target.value.split(" ").filter(Boolean) }] })} /></label>
                  <label><span>Replicas</span><input type="number" value={draft.workloads[0].replicas} onChange={(event) => setDraft({ ...draft, workloads: [{ ...draft.workloads[0], replicas: Number(event.target.value) }] })} /></label>
                  <label><span>Published port</span><input type="number" value={draft.workloads[0].port} onChange={(event) => setDraft({ ...draft, workloads: [{ ...draft.workloads[0], port: Number(event.target.value) }] })} /></label>
                  <label><span>Public host</span><input value={draft.workloads[0].host} placeholder="optional" onChange={(event) => setDraft({ ...draft, workloads: [{ ...draft.workloads[0], host: event.target.value }] })} /></label>
                </div>
                <div className="actions">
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
                <button className="btn" type="button" disabled={stack.recoveryRequired} onClick={() => api.applyStack(stack.name).then((body) => { setPlan(body.lines); load(); }).catch((reason: Error) => setError(reason.message))}>Apply</button>
                <button className="btn ghost" type="button" disabled={!stack.recoveryRequired && stack.revisions < 2} onClick={() => api.rollbackStack(stack.name).then((body) => { setPlan(body.lines); load(); }).catch((reason: Error) => setError(reason.message))}>Rollback</button>
                <button className="btn danger" type="button" onClick={() => { if (window.confirm(`Delete stack ${stack.name}?`)) api.deleteStack(stack.name).then(load).catch((reason: Error) => setError(reason.message)); }}>Delete</button>
              </div>
            </div>
          </article>
        ))}
      </div>
    </>
  );
}
