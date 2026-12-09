import { useEffect, useState } from "react";
import { api, type QuotaView } from "../api";
import { formatBytes } from "../charts";

const empty = { project: "", memoryMb: 512, cpuPercent: 100, diskMb: 1024, bandwidthMb: 256, processes: 4, mode: "ceiling" as "ceiling" | "hard" };

export function QuotasPage() {
  const [rows, setRows] = useState<QuotaView[]>([]);
  const [form, setForm] = useState(empty);
  const [error, setError] = useState("");
  const load = () => api.quotas().then(setRows).catch((reason: Error) => setError(reason.message));
  useEffect(() => { load(); }, []);

  return (
    <>
      <header className="top"><div><h1>Quotas</h1><p className="lede">Resource limits by project. Zero is unlimited.</p></div></header>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="cluster">
        <article className="sheet">
          <form className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            api.saveQuota(form).then(() => { setForm(empty); load(); }).catch((reason: Error) => setError(reason.message));
          }}>
            <label><span>Project</span><input required value={form.project} onChange={(event) => setForm({ ...form, project: event.target.value })} placeholder="shop or *" /></label>
            <label><span>Mode</span>
              <select value={form.mode} onChange={(event) => setForm({ ...form, mode: event.target.value as "hard" | "ceiling" })}>
                <option value="ceiling">Ceiling</option>
                <option value="hard">Hard</option>
              </select>
              {form.mode === "hard" && <small className="hint">Hard caps can stop processes above CPU or memory limits.</small>}
            </label>
            <label><span>Memory MB</span><input type="number" min={0} value={form.memoryMb} onChange={(event) => setForm({ ...form, memoryMb: Number(event.target.value) })} /></label>
            <label><span>CPU percent</span><input type="number" min={0} value={form.cpuPercent} onChange={(event) => setForm({ ...form, cpuPercent: Number(event.target.value) })} /></label>
            <label><span>Disk MB</span><input type="number" min={0} value={form.diskMb} onChange={(event) => setForm({ ...form, diskMb: Number(event.target.value) })} /></label>
            <label><span>Bandwidth MB / minute</span><input type="number" min={0} value={form.bandwidthMb} onChange={(event) => setForm({ ...form, bandwidthMb: Number(event.target.value) })} /></label>
            <label><span>Processes</span><input type="number" min={0} value={form.processes} onChange={(event) => setForm({ ...form, processes: Number(event.target.value) })} /></label>
            <button className="btn" type="submit">Save cap</button>
          </form>
        </article>
        <article className="card">
          <table>
            <thead><tr><th>Project</th><th>Mode</th><th>Processes</th><th>Disk</th><th>Bandwidth</th></tr></thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.project}>
                  <td>{row.project}</td>
                  <td>{row.mode}</td>
                  <td className="mono">{row.processesUsed} / {row.processes || "∞"}</td>
                  <td className="mono">{formatBytes(row.diskBytes)} / {row.diskMb ? `${row.diskMb} MB` : "∞"}</td>
                  <td className="mono">{formatBytes(row.bandwidthBytes)} / {row.bandwidthMb ? `${row.bandwidthMb} MB` : "∞"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!rows.length && <p className="sub">No caps yet. Projects run without a limit until you add one.</p>}
        </article>
      </div>
    </>
  );
}
