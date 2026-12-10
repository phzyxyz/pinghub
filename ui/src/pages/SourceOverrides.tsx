import { useEffect, useId, useRef, useState } from "react";
import {
  api, type AddressSource, type OverrideMode, type OverridePreview, type OverrideScope,
  type OverrideStatsPage, type SourceOverride,
} from "../api";
import { IconButton } from "../icons";
import "./source-overrides.css";

const SOURCE_LABEL: Record<AddressSource, string> = {
  peer: "Socket peer",
  proxyClient: "PROXY client",
  forwardedClient: "Forwarded client",
};
const MODE_LABEL: Record<OverrideMode, string> = { observe: "Observe", enforce: "Enforce", disabled: "Disabled" };
const SCOPE_LABEL: Record<OverrideScope, string> = { connection: "Connections", request: "Concurrent requests", rate: "Request rate" };
const OVERRIDE_LABEL: Record<OverrideScope, string> = {
  connection: "Connection overrides", request: "Concurrent request overrides", rate: "Request rate overrides",
};
const MAX_LIMIT = 4294967295;

interface Props {
  scope: OverrideScope;
  rules?: SourceOverride[];
  onChange: (rules: SourceOverride[]) => void;
  perIp: number;
  trustedPeers?: string[];
  tunnel?: boolean;
  previewEntryPoints?: { name: string; trusted: string[] }[];
}

const EMPTY: SourceOverride[] = [];

function numbers(limits: SourceOverride["limits"]): string {
  if ("perIp" in limits) {
    const perIp = limits.perIp === "off" ? "Per IP off" : `${limits.perIp.toLocaleString()} per IP`;
    return `${perIp} · ${limits.total.toLocaleString()} shared`;
  }
  const average = limits.average === "off" ? "Per IP off" : `${limits.average.toLocaleString()}/s per IP`;
  return `${average} · ${limits.totalAverage.toLocaleString()}/s shared`;
}

export default function SourceOverrides({
  scope, rules = EMPTY, onChange, perIp, trustedPeers, tunnel, previewEntryPoints,
}: Props) {
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<{ index: number; rule: SourceOverride }>();
  const [ranges, setRanges] = useState("");
  const [peer, setPeer] = useState("");
  const [proxy, setProxy] = useState("");
  const [xff, setXff] = useState("");
  const [entry, setEntry] = useState("");
  const [result, setResult] = useState<OverridePreview>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const errors = useRef<HTMLParagraphElement>(null);
  const nameField = useRef<HTMLInputElement>(null);
  const active = useRef(0);
  const id = useId();
  const isRate = scope === "rate";
  const allowProxy = isRate || (!tunnel && !!trustedPeers?.length);
  const provider = isRate ? previewEntryPoints?.find((item) => item.name === entry)?.trusted : trustedPeers;

  useEffect(() => {
    if (error) errors.current?.focus();
  }, [error]);

  function clearResult() {
    active.current += 1;
    setResult(undefined);
    setError("");
    setPending(false);
  }

  function edit(index: number, rule: SourceOverride) {
    clearResult();
    setEditing({ index, rule });
    setRanges(rule.sourceRange.join("\n"));
    requestAnimationFrame(() => nameField.current?.focus());
  }

  function add() {
    const limit = Math.max(1, Math.min(MAX_LIMIT, perIp)) || 1;
    const shared = Math.min(MAX_LIMIT, limit * 2);
    edit(rules.length, {
      name: "", source: "peer", mode: "observe", sourceRange: [],
      limits: isRate ? { average: limit, totalAverage: shared } : { perIp: limit, total: shared },
    });
  }

  function update(rule: SourceOverride) {
    clearResult();
    if (editing) setEditing({ index: editing.index, rule });
  }

  function proposed() {
    const next = [...rules];
    if (editing) next[editing.index] = { ...editing.rule, name: editing.rule.name.trim(), reason: editing.rule.reason?.trim() };
    return next;
  }

  async function check(save: boolean) {
    const rules = proposed();
    if (editing) {
      const values = Object.values(editing.rule.limits);
      if (values.some((value) => typeof value === "number" && (!Number.isInteger(value) || value < 1 || value > MAX_LIMIT))) {
        setError("Enter a positive whole number for each limit.");
        return;
      }
    }
    const attempt = ++active.current;
    setPending(true);
    setError("");
    try {
      const preview = await api.previewOverrides({
        draft: { scope, rules, trustedPeers: provider, tunnel },
        peer: save ? undefined : peer.trim() || undefined,
        proxyClient: save ? undefined : provider?.length ? proxy.trim() || undefined : undefined,
        forwardedFor: save || scope === "connection" ? undefined : xff.trim() || undefined,
      });
      if (active.current !== attempt) return;
      if (save) {
        onChange(rules);
        setEditing(undefined);
        setResult(undefined);
      } else {
        setResult(preview);
      }
    } catch (reason) {
      if (active.current === attempt) setError((reason as Error).message);
    } finally {
      if (active.current === attempt) setPending(false);
    }
  }

  const limits = editing?.rule.limits;
  return <details className="override-panel" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary><span>{OVERRIDE_LABEL[scope]}</span>{rules.length > 0 && <span className="override-count">{rules.length}</span>}</summary>
    {open && <div className="override-body">
      <p className="hint">{scope === "connection" ? "New TCP connections only. HTTP/3 keeps the listener policy."
        : scope === "rate" ? "Shared across routes that use this middleware. Give each route its own middleware for separate budgets."
        : "Applies to the per-IP request limit on this entrypoint. Process and route totals still apply."}</p>
      {rules.length > 0 && <ul className="override-list" aria-label="Source overrides">
        {rules.map((rule, index) => <li className="override-row" key={rule.name}>
          <div className="override-rule">
            <strong>{rule.name}</strong>
            <span className="sub">{SOURCE_LABEL[rule.source]} · {numbers(rule.limits)}</span>
          </div>
          <span className="override-status" data-mode={rule.mode}>
            {rule.expiresAtUnix && rule.expiresAtUnix * 1000 <= Date.now() ? "Expired" : MODE_LABEL[rule.mode]}
          </span>
          <IconButton icon="edit" label={`Edit ${rule.name}`} onClick={() => edit(index, rule)} />
        </li>)}
      </ul>}
      {editing && limits ? <section className="override-editor" aria-labelledby={id}>
        <h3 id={id}>{editing.index === rules.length ? "Add source override" : `Edit ${editing.rule.name || "source override"}`}</h3>
        <div className="override-grid">
          <label><span>Name</span><input ref={nameField} value={editing.rule.name} maxLength={48} placeholder="office-egress"
            onChange={(event) => update({ ...editing.rule, name: event.target.value })} /></label>
          <label><span>Mode</span>
            <select value={editing.rule.mode} onChange={(event) => update({ ...editing.rule, mode: event.target.value as OverrideMode })}>
              <option value="observe">Observe</option><option value="enforce">Enforce</option><option value="disabled">Disabled</option>
            </select>
          </label>
          <label><span>Address source</span>
            <select value={editing.rule.source} onChange={(event) => update({ ...editing.rule, source: event.target.value as AddressSource })}>
              <option value="peer">Socket peer</option>
              {(allowProxy || editing.rule.source === "proxyClient") && <option value="proxyClient" disabled={!allowProxy}>PROXY client</option>}
              {scope !== "connection" && <option value="forwardedClient">Forwarded client</option>}
            </select>
          </label>
          <label className="override-addresses"><span>IP addresses or CIDRs</span>
            <textarea spellCheck={false} rows={2} placeholder={"192.0.2.10\n2001:db8:12::/64"}
              value={ranges} onChange={(event) => {
                setRanges(event.target.value);
                update({ ...editing.rule, sourceRange: event.target.value.split(/[\n,]/).map((item) => item.trim()).filter(Boolean) });
              }} />
          </label>
        </div>
        {editing.rule.mode === "observe" && <p className="hint">Count what would change on live traffic. Ordinary limits stay active.</p>}
        <div className="override-grid">
          {"perIp" in limits ? <>
            <Ceiling label="Per IP" value={limits.perIp} fallback={perIp} onChange={(perIp) => update({ ...editing.rule, limits: { ...limits, perIp } })} />
            <NumberField label="Shared total" value={limits.total} onChange={(total) => update({ ...editing.rule, limits: { ...limits, total: total ?? 0 } })} />
          </> : <>
            <Ceiling label="Per IP / s" value={limits.average} fallback={perIp} onChange={(average) => update({
              ...editing.rule, limits: { ...limits, average, burst: average === "off" ? undefined : limits.burst },
            })} />
            <NumberField label="Shared / s" value={limits.totalAverage} onChange={(totalAverage) => update({ ...editing.rule, limits: { ...limits, totalAverage: totalAverage ?? 0 } })} />
            {limits.average !== "off" && <NumberField label="Per-IP burst" value={limits.burst} placeholder="Use per-IP rate"
              onChange={(burst) => update({ ...editing.rule, limits: { ...limits, burst } })} />}
            <NumberField label="Shared burst" value={limits.totalBurst} placeholder="Use shared rate"
              onChange={(totalBurst) => update({ ...editing.rule, limits: { ...limits, totalBurst } })} />
          </>}
        </div>
        <div className="override-grid">
          <label><span>Expires in local time</span><input type="datetime-local" value={localDate(editing.rule.expiresAtUnix)}
            onChange={(event) => update({ ...editing.rule, expiresAtUnix: event.target.value ? Math.floor(new Date(event.target.value).getTime() / 1000) : undefined })} /></label>
          <label><span>Reason</span><input value={editing.rule.reason ?? ""} maxLength={256} placeholder="Optional"
            onChange={(event) => update({ ...editing.rule, reason: event.target.value })} /></label>
        </div>
        <div className="override-actions">
          <button className="btn" type="button" disabled={pending} onClick={() => void check(true)}>{editing.index === rules.length ? "Add to draft" : "Update draft"}</button>
          <button className="btn ghost" type="button" onClick={() => { clearResult(); setEditing(undefined); }}>Cancel</button>
          {editing.index < rules.length && <IconButton icon="trash" label={`Remove ${rules[editing.index].name} from draft`} onClick={() => {
            onChange(rules.filter((_, index) => index !== editing.index));
            setEditing(undefined);
            clearResult();
          }} />}
        </div>
      </section> : <button className="btn ghost" type="button" disabled={rules.length >= 64} onClick={add}>Add override</button>}

      {(rules.length > 0 || editing) && <details className="override-preview">
        <summary>Check a sample address</summary>
        <div className="override-grid">
          {isRate && <label><span>Entrypoint</span><select value={entry} onChange={(event) => { setEntry(event.target.value); clearResult(); }}>
            <option value="">Direct connection</option>
            {previewEntryPoints?.map(({ name }) => <option key={name} value={name}>{name}</option>)}
          </select></label>}
          <label><span>Socket peer</span><input value={peer} placeholder="192.0.2.10" onChange={(event) => { setPeer(event.target.value); clearResult(); }} /></label>
          {!!provider?.length && <label><span>PROXY client</span><input value={proxy} placeholder="Optional" onChange={(event) => { setProxy(event.target.value); clearResult(); }} /></label>}
          {scope !== "connection" && <label><span>X-Forwarded-For</span><input value={xff} placeholder="Optional" onChange={(event) => { setXff(event.target.value); clearResult(); }} /></label>}
        </div>
        <button className="btn ghost" type="button" disabled={pending || !peer.trim()} onClick={() => void check(false)}>Check match</button>
        {result && <div className="override-result" role="status">
          <strong>{result.blocked ? "Socket peer rejected by PROXY trust policy" : result.enforce ? `${result.enforce.name} applies` : "Uses the ordinary limit"}</strong>
          {result.enforce && <span>{SOURCE_LABEL[result.enforce.source]} · {numbers(result.enforce.limits)}</span>}
          {result.observe && <span>{result.observe.name} observes this traffic</span>}
          {xff && scope !== "connection" && !result.addresses.forwardedClient && <span>Forwarded client unavailable from the configured trusted proxies.</span>}
        </div>}
      </details>}
      {error && <p className="error override-error" tabIndex={-1} ref={errors} role="alert">{error}</p>}
    </div>}
  </details>;
}

function localDate(value?: number) {
  if (!value) return "";
  const date = new Date(value * 1000);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

function NumberField({ label, value, placeholder, onChange }: {
  label: string;
  value?: number;
  placeholder?: string;
  onChange: (value?: number) => void;
}) {
  return <label><span>{label}</span><input type="number" min={1} max={MAX_LIMIT} value={value || ""} placeholder={placeholder}
    onChange={(event) => onChange(event.target.value ? Number(event.target.value) : undefined)} /></label>;
}

function Ceiling({ label, value, fallback, onChange }: {
  label: string;
  value: number | "off";
  fallback: number;
  onChange: (value: number | "off") => void;
}) {
  return <>
    <label><span>{label} policy</span><select value={value === "off" ? "off" : "custom"}
      onChange={(event) => onChange(event.target.value === "off" ? "off" : Math.max(fallback, 1))}>
      <option value="custom">Use a limit</option><option value="off">Off</option>
    </select></label>
    {value !== "off" && <NumberField label={label} value={value} onChange={(next) => onChange(next ?? 0)} />}
  </>;
}

export function OverrideActivity() {
  const [page, setPage] = useState<OverrideStatsPage>();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const abort = new AbortController();
    setPending(true);
    setError("");
    api.overrideStats(offset, abort.signal).then(setPage).catch((reason: Error) => {
      if (!abort.signal.aborted) setError(reason.message);
    }).finally(() => {
      if (!abort.signal.aborted) setPending(false);
    });
    return () => abort.abort();
  }, [offset, revision]);
  return <div className="override-activity">
    {error && <p className="error" role="alert">{error}</p>}
    {page && !page.total && <p className="hint">No source overrides are configured.</p>}
    {page && page.total > 0 && <ul className="override-list">
      {page.items.map((item) => <li className="override-row override-activity-row" key={JSON.stringify([item.scope, item.scopeName, item.name])}>
        <div className="override-rule"><strong>{item.name}</strong>
          <span className="sub">{item.scopeName} · {SCOPE_LABEL[item.scope]} · {SOURCE_LABEL[item.source]}</span>
        </div>
        <span className="override-status" data-mode={item.mode}>{item.expired ? "Expired" : MODE_LABEL[item.mode]}</span>
        <div className="override-counters">
          {item.mode === "observe" ? <>
            <span><b>{item.stats.observed.toLocaleString()}</b> observed</span>
            <span><b>{item.stats.wouldAdmit.toLocaleString()}</b> would admit</span>
            <span><b>{item.stats.wouldLimit.toLocaleString()}</b> would limit</span>
          </> : <>
            <span><b>{item.stats.admitted.toLocaleString()}</b> admitted</span>
            <span><b>{item.stats.limited.toLocaleString()}</b> limited</span>
            {item.scope !== "rate" && <span><b>{item.stats.active.toLocaleString()}</b> active</span>}
          </>}
        </div>
      </li>)}
    </ul>}
    <div className="override-actions">
      {offset > 0 && <button className="btn ghost" type="button" disabled={pending} onClick={() => setOffset(Math.max(0, offset - 64))}>Previous</button>}
      {page?.nextOffset != null && <button className="btn ghost" type="button" disabled={pending} onClick={() => setOffset(page.nextOffset!)}>Next</button>}
      <button className="btn ghost" type="button" disabled={pending} onClick={() => setRevision(revision + 1)}>{pending ? "Loading…" : "Refresh counters"}</button>
    </div>
  </div>;
}
