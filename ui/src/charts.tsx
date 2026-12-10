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
      label="Status mix chart"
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
      label="Transfer chart"
      peakOf={(sample) => Math.max(sample.inn, sample.out)}
      minimumPeak={2}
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
  label,
  peakOf,
  minimumPeak = 1,
  format,
  series,
  smooth = false,
}: {
  samples: Sample[];
  cursor: number | null;
  onCursor?: (index: number | null) => void;
  label: string;
  peakOf: (sample: Sample) => number;
  minimumPeak?: number;
  format: (value: number) => string;
  series: { key: string; color: string; top: (sample: Sample) => number; bottom: (sample: Sample) => number }[];
  smooth?: boolean;
}) {
  const rawId = safeId(useId());
  const width = 680;
  const height = 200;
  const peak = Math.max(minimumPeak, ...samples.map(peakOf));
  const xAt = (index: number) => width * (samples.length <= 1 ? 0.5 : index / (samples.length - 1));
  const yAt = (value: number) => height * (1 - value / peak);
  const ticks = [peak, peak / 2, 0].map((value) => ({ y: yAt(value), label: format(value) }));
  const first = samples[0];
  const last = samples.at(-1);
  const focus = Math.min(cursor ?? samples.length - 1, samples.length - 1);
  const selected = samples[focus];

  return (
    <div className="chart">
      <div className="chart-scale" aria-hidden="true">
        {ticks.map((tick) => <span key={tick.y}>{tick.label}</span>)}
      </div>
      <div
        className="chart-plot"
        role={onCursor ? "group" : "img"}
        aria-label={onCursor ? `${label}. Use arrow keys to inspect samples.` : label}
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
          const ratio = (event.clientX - rect.left) / rect.width;
          onCursor(Math.max(0, Math.min(samples.length - 1, Math.round(ratio * (samples.length - 1)))));
        }}
      >
        <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden="true">
          <defs>
            {series.map((item) => (
              <linearGradient key={item.key} id={rawId + "-" + item.key} x1="0" y1="0" x2="0.17" y2="1">
                <stop offset="0%" stopColor={item.color} stopOpacity="0.52" />
                <stop offset="56%" stopColor={item.color} stopOpacity="0.19" />
                <stop offset="100%" stopColor="var(--aurora-violet)" stopOpacity="0.04" />
              </linearGradient>
            ))}
          </defs>
          {ticks.map((tick) => (
            <line key={tick.y} x1={0} x2={width} y1={tick.y} y2={tick.y} stroke="var(--line)"
              strokeDasharray={tick.y === height ? undefined : "2 5"} vectorEffect="non-scaling-stroke" />
          ))}
          {series.map((item) => {
            const upper = samples.map((sample, index) => ({ x: xAt(index), y: yAt(item.top(sample)) }));
            const lower = samples.map((sample, index) => ({ x: xAt(index), y: yAt(item.bottom(sample)) }));
            const fill = smooth ? ribbon(upper, lower, height) : polygon(upper, lower);
            return <path key={`${item.key}-fill`} d={fill} fill={`url(#${rawId}-${item.key})`} />;
          })}
          {series.map((item) => {
            const upper = samples.map((sample, index) => ({ x: xAt(index), y: yAt(item.top(sample)) }));
            const edge = smooth ? curve(upper) : join(upper);
            return <path key={`${item.key}-line`} d={edge} fill="none" stroke={item.color} strokeWidth="1.7"
              strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />;
          })}
          {selected && (
            <line x1={xAt(focus)} x2={xAt(focus)} y1={0} y2={height} stroke="color-mix(in srgb, var(--copper) 70%, var(--ink))"
              vectorEffect="non-scaling-stroke" />
          )}
        </svg>
        {selected && series.map((item) => (
          <span key={item.key} className="chart-point" aria-hidden="true" style={{
            left: `${xAt(focus) / width * 100}%`,
            top: `${yAt(item.top(selected)) / height * 100}%`,
            borderColor: item.color,
          }} />
        ))}
      </div>
      {first && (
        <div className="chart-time">
          <span>{new Date(first.t * 1000).toLocaleTimeString()}</span>
          {last && last.t !== first.t && <span>{new Date(last.t * 1000).toLocaleTimeString()}</span>}
        </div>
      )}
    </div>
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
  const { amount, unit } = formatByteAmount(bytes);
  return amount + " " + unit;
}

export function formatByteAmount(bytes: number) {
  if (!Number.isFinite(bytes) || bytes <= 0) return { amount: "0", unit: "B" };
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const unit = Math.min(units.length - 1, Math.max(0, Math.floor(Math.log(bytes) / Math.log(1024))));
  const value = bytes / 1024 ** unit;
  const amount = value.toLocaleString(undefined, { maximumFractionDigits: unit === 0 || value >= 100 ? 0 : 1 });
  return { amount, unit: units[unit] };
}
