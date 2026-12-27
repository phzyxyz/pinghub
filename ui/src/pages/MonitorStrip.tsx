import type { MonitorSummary } from "../api";
import { formatBytes } from "../charts";

export const stateLabel = (s: string) => ({
  incident: "Threshold reached", throttled: "Throttling observed", limited: "CPU limit below 100%", incomplete: "Partial sample",
  noThrottling: "No throttling observed", current: "Collecting", stale: "Stale sample",
  paused: "Monitoring paused", unavailable: "Collection failed", disabled: "Off", waiting: "Awaiting data"
} as Record<string, string>)[s] ?? s;

export function reading(v: number | null | undefined, unit: string) {
  if (v == null) return "—";
  if (unit === "bytes" && v >= 0) return formatBytes(v);
  if (unit === "seconds" && v >= 3600) return Math.floor(v / 3600) + "h " + Math.floor(v % 3600 / 60) + "m";
  return v.toLocaleString(undefined, { maximumFractionDigits: 2 }) + (unit === "%" ? "" : " ") + unit;
}

export function MonitorStrip({ items }: { items?: MonitorSummary[] }) {
  if (!items?.length) return null;
  return <div className="monitor-strip" aria-label="Host monitors">{items.map(p =>
    <a key={p.id} href={"#/plugins?id=" + p.id} data-alert={p.alert}>
      <strong>{p.name}</strong> {stateLabel(p.state)}
      {p.state === "current" && <span>{p.label} {reading(p.first, p.unit)}</span>}
      {p.source === "hostinger" && !["unavailable", "stale", "paused"].includes(p.state) && <span>CPU {reading(p.cpu, "%")}</span>}
    </a>)}</div>;
}
