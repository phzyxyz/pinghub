import { useId } from "react";

export type Sample = { t: number; s2: number; s3: number; s4: number; s5: number; inn: number; out: number };

export function Gauge({ label, value, unit, pct, tone }: { label: string; value: string; unit?: string; pct?: number; tone: string }) {
  const width = Math.max(0, Math.min(1, pct || 0)) * 100 + "%";
  return <article className="card compact-instrument">
    <h2>{label}</h2>
    <div><strong>{value}</strong>{unit && <small>{unit}</small>}</div>
    {pct != null && <div className="compact-meter" aria-hidden="true"><i style={{ width, background: tone }} /></div>}
  </article>;
}

export function StatusChart({
  samples,
  cursor,
  onCursor,
}: {
  samples: Sample[];
  cursor: number | null;
  onCursor?: (index: number | null) => void;
}) {
  const bands = [
    { key: "s2", color: "var(--ok)", at: (sample: Sample) => sample.s2 },
    { key: "s3", color: "var(--info)", at: (sample: Sample) => sample.s3 },
    { key: "s4", color: "var(--copper)", at: (sample: Sample) => sample.s4 },
    { key: "s5", color: "var(--bad)", at: (sample: Sample) => sample.s5 },
  ];
  return (
    <Plot
      samples={samples}
      cursor={cursor}
      onCursor={onCursor}
      peakOf={(sample) => sample.s2 + sample.s3 + sample.s4 + sample.s5}
      format={formatCount}
      series={bands.map((band, index) => ({
        key: band.key,
        color: band.color,
        top: (sample) => bands.slice(0, index + 1).reduce((sum, item) => sum + item.at(sample), 0),
        bottom: (sample) => bands.slice(0, index).reduce((sum, item) => sum + item.at(sample), 0),
      }))}
    />
  );
}

export function TransferChart({
  samples,
  cursor,
  onCursor,
}: {
  samples: Sample[];
  cursor: number | null;
  onCursor?: (index: number | null) => void;
}) {
  return (
    <Plot
      samples={samples}
      cursor={cursor}
      onCursor={onCursor}
      peakOf={(sample) => Math.max(sample.inn, sample.out)}
      format={formatBytes}
      smooth
      series={[
        { key: "in", color: "var(--copper)", top: (sample) => sample.inn, bottom: () => 0 },
        { key: "out", color: "var(--copper-2)", top: (sample) => sample.out, bottom: () => 0 },
      ]}
    />
  );
}

export function Sparkline({ values, tone = "var(--copper)" }: { values: number[]; tone?: string }) {
  const id = safeId(useId());
  const width = 160;
  const height = 40;
  const pad = 3;
  const peak = Math.max(1, ...values, 0);
  const points = values.map((value, index) => ({
    x: pad + (values.length <= 1 ? (width - pad * 2) / 2 : (index / (values.length - 1)) * (width - pad * 2)),
    y: height - pad - (value / peak) * (height - pad * 2 - 6),
  }));
  return (
    <svg className="sparkline" preserveAspectRatio="none" viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={tone} stopOpacity="0.38" />
          <stop offset="100%" stopColor={tone} stopOpacity="0" />
        </linearGradient>
      </defs>
      {points.length > 1 && <path d={closed(points, height - pad)} fill={`url(#${id})`} />}
      {points.length > 1 && <path d={curve(points)} fill="none" stroke={tone} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" />}
      {points.length > 0 && <circle cx={points.at(-1)!.x} cy={points.at(-1)!.y} r="2.2" fill={tone} />}
    </svg>
  );
}

export function Meter({ label, value, hint, pct, tone }: { label: string; value: string; hint?: string; pct: number; tone: string }) {
  const width = `${Math.max(0, Math.min(1, pct || 0)) * 100}%`;
  return (
    <div className="meter" style={{ ["--tone" as string]: tone }}>
      <div className="meter-top">
        <span>{label}</span>
        <b>{value}</b>
      </div>
      <div className="meter-track"><i style={{ width }} /></div>
      {hint ? <small>{hint}</small> : null}
    </div>
  );
}

function Plot({
  samples,
  cursor,
  onCursor,
  peakOf,
  format,
  series,
  smooth = false,
}: {
  samples: Sample[];
  cursor: number | null;
  onCursor?: (index: number | null) => void;
  peakOf: (sample: Sample) => number;
  format: (value: number) => string;
  series: { key: string; color: string; top: (sample: Sample) => number; bottom: (sample: Sample) => number }[];
  smooth?: boolean;
}) {
  const rawId = safeId(useId());
  const width = 680;
  const height = 248;
  const pad = { l: 52, r: 14, t: 16, b: 28 };
  const innerW = width - pad.l - pad.r;
  const innerH = height - pad.t - pad.b;
  const peak = Math.max(1, ...samples.map(peakOf));
  const xAt = (index: number) => pad.l + (samples.length <= 1 ? innerW / 2 : (index / (samples.length - 1)) * innerW);
  const yAt = (value: number) => pad.t + innerH - (value / peak) * innerH;
  const base = yAt(0);
  const ticks = [1, 0.5, 0].map((mark) => ({ y: yAt(peak * mark), label: format(peak * mark) }));
  const first = samples[0];
  const last = samples.at(-1);
  const focus = cursor != null ? cursor : samples.length - 1;

  return (
    <svg
      className="chart"
      viewBox={`0 0 ${width} ${height}`}
      role={onCursor ? "group" : "img"}
      aria-label={onCursor ? "Traffic chart. Use arrow keys to inspect samples." : "Traffic chart"}
      tabIndex={onCursor ? 0 : undefined}
      onKeyDown={(event) => {
        if (!onCursor || !samples.length) return;
        let index = focus;
        if (event.key === "ArrowLeft") index--;
        else if (event.key === "ArrowRight") index++;
        else if (event.key === "Home") index = 0;
        else if (event.key === "End") index = samples.length - 1;
        else if (event.key === "Escape") { onCursor(null); return; }
        else return;
        event.preventDefault();
        onCursor(Math.max(0, Math.min(samples.length - 1, index)));
      }}
      onMouseLeave={() => onCursor?.(null)}
      onMouseMove={(event) => {
        if (!samples.length || !onCursor) return;
        const rect = event.currentTarget.getBoundingClientRect();
        const viewX = ((event.clientX - rect.left) / rect.width) * width;
        const ratio = (viewX - pad.l) / innerW;
        onCursor(Math.max(0, Math.min(samples.length - 1, Math.round(ratio * (samples.length - 1)))));
      }}
    >
      <defs>
        {series.map((item) => (
          <linearGradient key={item.key} id={rawId + "-" + item.key} x1="0" y1="0" x2="0.17" y2="1">
            <stop offset="0%" stopColor={item.color} stopOpacity="0.52" />
            <stop offset="56%" stopColor={item.color} stopOpacity="0.19" />
            <stop offset="100%" stopColor="var(--aurora-violet)" stopOpacity="0.04" />
          </linearGradient>
        ))}
      </defs>
      <rect x={pad.l} y={pad.t} width={innerW} height={innerH} rx="10" fill="color-mix(in srgb, var(--panel-2) 72%, transparent)" />
      {ticks.map((tick, index) => (
        <g key={index}>
          <line x1={pad.l} x2={width - pad.r} y1={tick.y} y2={tick.y} stroke="var(--line)" strokeDasharray={index === 2 ? "0" : "2 5"} />
          <text x={pad.l - 8} y={tick.y + 3} textAnchor="end">{tick.label}</text>
        </g>
      ))}
      {series.map((item) => {
        const upper = samples.map((sample, index) => ({ x: xAt(index), y: yAt(item.top(sample)) }));
        const lower = samples.map((sample, index) => ({ x: xAt(index), y: yAt(item.bottom(sample)) }));
        const fill = smooth ? ribbon(upper, lower, base) : polygon(upper, lower);
        return <path key={`${item.key}-fill`} d={fill} fill={`url(#${rawId}-${item.key})`} />;
      })}
      {series.map((item) => {
        const upper = samples.map((sample, index) => ({ x: xAt(index), y: yAt(item.top(sample)) }));
        const edge = smooth ? curve(upper) : join(upper);
        return <path key={`${item.key}-line`} d={edge} fill="none" stroke={item.color} strokeWidth="1.7" strokeLinejoin="round" strokeLinecap="round" />;
      })}
      {samples[focus] && (
        <g>
          <line x1={xAt(focus)} x2={xAt(focus)} y1={pad.t} y2={base} stroke="color-mix(in srgb, var(--copper) 70%, var(--ink))" strokeWidth="1" />
          {series.map((item) => (
            <circle key={item.key} cx={xAt(focus)} cy={yAt(item.top(samples[focus]))} r="3.2" fill="var(--panel)" stroke={item.color} strokeWidth="1.7" />
          ))}
        </g>
      )}
      {first && <text x={pad.l} y={height - 8}>{new Date(first.t * 1000).toLocaleTimeString()}</text>}
      {last && <text x={width - pad.r} y={height - 8} textAnchor="end">{new Date(last.t * 1000).toLocaleTimeString()}</text>}
    </svg>
  );
}

function polygon(upper: { x: number; y: number }[], lower: { x: number; y: number }[]) {
  if (!upper.length) return "";
  return `${join(upper)} L ${[...lower].reverse().map((point) => pair(point)).join(" L ")} Z`;
}

function ribbon(upper: { x: number; y: number }[], lower: { x: number; y: number }[], base: number) {
  if (upper.length < 2) return "";
  const floor = lower.every((point) => Math.abs(point.y - base) < 0.4);
  if (floor) return `${curve(upper)} L ${upper.at(-1)!.x} ${base} L ${upper[0].x} ${base} Z`;
  return `${curve(upper)} L ${[...lower].reverse().map((point) => pair(point)).join(" L ")} Z`;
}

export function curve(points: { x: number; y: number }[]) {
  if (!points.length) return "";
  let path = `M ${pair(points[0])}`;
  for (let index = 0; index < points.length - 1; index += 1) {
    const from = points[index];
    const to = points[index + 1];
    const mid = (from.x + to.x) / 2;
    path += ` C ${mid.toFixed(1)} ${from.y.toFixed(1)}, ${mid.toFixed(1)} ${to.y.toFixed(1)}, ${pair(to)}`;
  }
  return path;
}

function join(points: { x: number; y: number }[]) {
  return points.map((point, index) => `${index === 0 ? "M" : "L"} ${pair(point)}`).join(" ");
}

function pair(point: { x: number; y: number }) {
  return `${point.x.toFixed(1)} ${point.y.toFixed(1)}`;
}

function closed(points: { x: number; y: number }[], base: number) {
  return `${curve(points)} L ${points.at(-1)!.x.toFixed(1)} ${base} L ${points[0].x.toFixed(1)} ${base} Z`;
}

function safeId(value: string) {
  return `c${value.replace(/[^a-zA-Z0-9]/g, "")}`;
}

function formatCount(value: number) {
  if (value <= 0) return "0";
  if (value >= 1000) return `${(value / 1000).toFixed(1)}k`;
  if (value >= 10) return String(Math.round(value));
  return value.toFixed(value < 1 ? 1 : 0);
}

export function formatBytes(bytes: number) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const unit = Math.min(units.length - 1, Math.max(0, Math.floor(Math.log(bytes) / Math.log(1024))));
  const value = bytes / 1024 ** unit;
  return value.toLocaleString(undefined, { maximumFractionDigits: unit === 0 || value >= 100 ? 0 : 1 }) + " " + units[unit];
}
