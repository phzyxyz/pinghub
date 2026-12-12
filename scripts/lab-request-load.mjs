import http from "node:http";
import { performance } from "node:perf_hooks";

const [port, seconds, rate, mix] = process.argv.slice(2);
const target = Number(rate);
const maxPending = 128;
// A late timer can dispatch a whole batch at once. Keep its queueing time
// in the latency histogram without opening a socket for every pending item.
// Use 128 to repeat the original single-client connection stress profile.
const maxSockets = Number(process.env.PINGHUB_LAB_SOCKETS ?? 48);
if (!Number.isInteger(maxSockets) || maxSockets < 1 || maxSockets > maxPending) {
  throw new RangeError("PINGHUB_LAB_SOCKETS must be an integer from 1 to 128");
}
const agent = new http.Agent({ keepAlive: true, maxSockets });
const histogram = new Uint32Array(20001);
const schedule = new Uint32Array(20001);
let issued = 0;
let pending = 0;
let peakPending = 0;
let maxDispatchDelayMs = 0;
let errors = 0;
let shed = 0;
let bytes = 0;
let closing = false;
const tally = {};
const duration = Number(seconds) * 1000;
const start = performance.now();

function request(index, dispatchLate) {
  pending++;
  peakPending = Math.max(peakPending, pending);
  maxDispatchDelayMs = Math.max(maxDispatchDelayMs, dispatchLate);
  const stream = mix === "mixed" && index % 1000 === 0;
  const large = !stream && index % 20 === 0;
  const path = stream ? "/stream" : large ? "/large" : "/small";
  const expected = stream ? 18 : large ? 32768 : 256;
  const opened = performance.now();
  let completed = false;
  function finish(status, size) {
    if (completed) return;
    completed = true;
    pending--;
    const elapsed = performance.now() - opened;
    histogram[Math.min(histogram.length - 1, Math.floor(elapsed * 20))]++;
    schedule[Math.min(schedule.length - 1, Math.floor((elapsed + dispatchLate) * 20))]++;
    if (status !== 200 || size !== expected) {
      errors++;
      const key = String(status) + "/" + String(size);
      tally[key] = (tally[key] || 0) + 1;
    }
    bytes += size;
    if (closing && pending === 0) finishRun();
  }
  const sent = http.get({
    hostname: "127.0.0.1", port: Number(port), path, agent, timeout: 4500,
    headers: { host: "pinghub-bench.test", ...(stream ? { accept: "text/event-stream" } : {}) },
  }, (response) => {
    let count = 0;
    response.on("data", (chunk) => { count += chunk.length; });
    response.on("end", () => finish(response.statusCode, count));
    response.on("error", () => finish("response", count));
  });
  sent.on("error", (error) => finish(error.code || "error", 0));
  sent.on("timeout", () => { finish("timeout", 0); sent.destroy(); });
}

function percentile(counts, p) {
  let wanted = Math.max(1, Math.ceil((issued - shed) * p));
  for (let index = 0; index < counts.length; index++) {
    wanted -= counts[index];
    if (wanted <= 0) return (index + 1) / 20;
  }
  return null;
}

let finished = false;
function finishRun() {
  if (finished) return;
  finished = true;
  agent.destroy();
  console.log(JSON.stringify({
    n: issued - shed, offered: issued, shed, errors, bytes, rate: target,
    maxPending, maxSockets, peakPending, maxDispatchDelayMs,
    throughput: (issued - shed - errors) / Number(seconds),
    p50Ms: percentile(histogram, .5), p95Ms: percentile(histogram, .95), p99Ms: percentile(histogram, .99),
    scheduledP99Ms: percentile(schedule, .99), errorTypes: tally,
  }));
}

function tick() {
  const elapsed = performance.now() - start;
  const due = Math.floor(Math.min(duration, elapsed) * target / 1000);
  for (; issued < due; issued++) {
    if (pending >= maxPending) shed++;
    else request(issued, Math.max(0, elapsed - issued * 1000 / target));
  }
  if (elapsed >= duration) {
    closing = true;
    if (!pending) finishRun();
    return;
  }
  setTimeout(tick, 4);
}

tick();
