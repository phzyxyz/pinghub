import { useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { Icon } from "../icons";
import type { PipelineStep } from "../api";

export type GraphJob = {
  name: string;
  requires?: string[];
  kind?: string;
  status?: string;
  detail?: string;
};

const labels: Record<string, string> = {
  queued: "Queued", running: "Running", holding: "Awaiting approval", success: "Succeeded",
  failed: "Failed", blocked: "Blocked", canceled: "Canceled", interrupted: "Interrupted", skipped: "Skipped",
};

export function runLabel(status: string) {
  return labels[status] ?? status;
}

function laneJobs(jobs: GraphJob[]) {
  const byName = new Map(jobs.map((job) => [job.name, job]));
  const ranks = new Map<string, number>();
  const visiting = new Set<string>();
  function rank(name: string): number {
    const known = ranks.get(name);
    if (known !== undefined) return known;
    const job = byName.get(name);
    if (!job || visiting.has(name)) return -1;
    visiting.add(name);
    const value = (job.requires ?? []).reduce((depth, need) => Math.max(depth, rank(need) + 1), 0);
    visiting.delete(name);
    ranks.set(name, value);
    return value;
  }
  const lanes: GraphJob[][] = [];
  jobs.forEach((job) => (lanes[rank(job.name)] ??= []).push(job));
  return lanes.filter(Boolean);
}

interface Edge {
  from: string;
  to: string;
  d: string;
  // Places the arrowhead at the end of the line, pointing along it.
  head: string;
}

export function WorkflowGraph({ jobs, selected, onSelect, label = "Workflow dependencies" }: {
  jobs: GraphJob[];
  selected?: string;
  onSelect?: (name: string) => void;
  label?: string;
}) {
  const board = useRef<HTMLDivElement>(null);
  const lanes = useMemo(() => laneJobs(jobs), [jobs]);
  const [edges, setEdges] = useState<Edge[]>([]);

  useLayoutEffect(() => {
    const element = board.current;
    if (!element) return;
    const nodes = Array.from(element.querySelectorAll<HTMLElement>("[data-graph-node]"));
    const positions = new Map(nodes.map((node) => [node.dataset.graphNode, node]));
    let frame = 0;

    function measure() {
      const root = element!.getBoundingClientRect();
      const scale = root.width / element!.offsetWidth || 1;
      const vertical = getComputedStyle(element!).getPropertyValue("--graph-direction").trim() === "vertical";
      const next = jobs.flatMap(({ name, requires }) => {
        const target = positions.get(name)?.getBoundingClientRect();
        if (!target) return [];
        return (requires ?? []).flatMap((from) => {
          const source = positions.get(from)?.getBoundingClientRect();
          if (!source) return [];
          const x = ((vertical ? source.left + source.width / 2 : source.right) - root.left) / scale;
          const y = ((vertical ? source.bottom : source.top + source.height / 2) - root.top) / scale;
          const endX = ((vertical ? target.left + target.width / 2 : target.left) - root.left) / scale - (vertical ? 0 : 3);
          const endY = ((vertical ? target.top : target.top + target.height / 2) - root.top) / scale - (vertical ? 3 : 0);
          const middle = vertical ? (y + endY) / 2 : (x + endX) / 2;
          const curve = vertical ? `${x} ${middle}, ${endX} ${middle}` : `${middle} ${y}, ${middle} ${endY}`;
          // The arrowhead points from the last control point to the end of the line.
          const [controlX, controlY] = vertical ? [endX, middle] : [middle, endY];
          const angle = Math.atan2(endY - controlY, endX - controlX) * 180 / Math.PI;
          return [{ from, to: name, d: `M ${x} ${y} C ${curve}, ${endX} ${endY}`, head: `translate(${endX} ${endY}) rotate(${angle}) scale(.857)` }];
        });
      });
      setEdges(next);
    }

    const observer = new ResizeObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(measure);
    });
    observer.observe(element);
    nodes.forEach((node) => observer.observe(node));
    measure();
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, [jobs]);

  const status = new Map(jobs.map((job) => [job.name, job.status]));
  return <div className="workflow-scroller" role="group" aria-label={label} tabIndex={0}>
    <div className="workflow-board" ref={board} style={{ "--lanes": lanes.length } as CSSProperties}>
      <svg className="workflow-edges" aria-hidden="true">
        {edges.map((edge, index) => {
          const state = status.get(edge.to) || "planned";
          const connected = selected && (edge.from === selected || edge.to === selected);
          return <g key={index} data-state={state} data-connected={!!connected}>
            <path d={edge.d} className="workflow-edge" />
            {/* Drawn rather than a marker, so the head takes the edge colour in every browser. */}
            <path d="M-5 -3 L0 0 L-5 3" className="workflow-edge workflow-head" transform={edge.head} />
            {state === "running" && <path d={edge.d} className="workflow-signal" pathLength="100" />}
          </g>;
        })}
      </svg>
      {lanes.map((lane, index) => <ul key={index} className="workflow-lane">
        {lane.map((job) => {
          const badge = job.status ? runLabel(job.status) : job.kind === "approval" ? "Approval" : "Job";
          const glyph = job.status === "success" ? "check" : job.status === "failed" || job.status === "blocked"
            ? "alert" : job.kind === "approval" ? "pause" : "play";
          const content = <>
            <span className="workflow-node-head"><Icon name={glyph} /><strong>{job.name}</strong></span>
            <span className="workflow-node-status">{badge}</span>
            {job.detail && <span className="workflow-node-detail">{job.detail}</span>}
          </>;
          const attributes = {
            className: "workflow-node job", "data-graph-node": job.name, "data-state": job.status ?? job.kind ?? "planned",
          };
          return <li key={job.name}>
            {onSelect
              ? <button type="button" {...attributes} aria-pressed={selected === job.name} onClick={() => onSelect(job.name)}>{content}</button>
              : <div {...attributes}>{content}</div>}
            {!!job.requires?.length && <span className="sr-only">Requires {job.requires.join(", ")}</span>}
          </li>;
        })}
      </ul>)}
    </div>
  </div>;
}

export function stepDetails(step: PipelineStep): { title: string; value?: string; command?: boolean; cwd?: string } {
  if (step === "checkout") return { title: "Check out source" };
  if (step === "attachWorkspace") return { title: "Attach workspace" };
  if ("run" in step) return { title: step.run.name || "Run command", value: step.run.command, command: true, cwd: step.run.cwd };
  if ("promote" in step) return { title: "Start service", value: step.promote.project + " / " + step.promote.service };
  if ("restoreCache" in step) return { title: "Restore cache", value: step.restoreCache.key + " · " + step.restoreCache.paths.join(", ") };
  if ("saveCache" in step) return { title: "Save cache", value: step.saveCache.key + " · " + step.saveCache.paths.join(", ") };
  if ("storeArtifacts" in step) return { title: "Store artifacts", value: step.storeArtifacts.path };
  if ("storeTestResults" in step) return { title: "Store test results", value: step.storeTestResults.path };
  return { title: "Persist to workspace", value: step.persistToWorkspace.paths.join(", ") };
}
