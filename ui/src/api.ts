export type TrafficLimit = number | "off";

export interface TrafficProtection {
  tcpConnections?: TrafficLimit;
  quicConnections?: TrafficLimit;
  quicRequests?: TrafficLimit;
  tunnelConnections?: TrafficLimit;
  connectionsPerIp?: TrafficLimit;
  inFlightRequests?: TrafficLimit;
  inFlightRequestsPerIp?: TrafficLimit;
  loginLockout?: { enabled: boolean; failedAttempts: number; lockSeconds: number };
}

export type AddressSource = "peer" | "proxyClient" | "forwardedClient";
export type OverrideMode = "enforce" | "observe" | "disabled";
export type OverrideScope = "connection" | "request" | "rate";

export interface SourceOverride {
  name: string;
  source: AddressSource;
  mode: OverrideMode;
  sourceRange: string[];
  expiresAtUnix?: number;
  reason?: string;
  limits: { perIp: TrafficLimit; total: number } | {
    average: TrafficLimit; burst?: number; totalAverage: number; totalBurst?: number;
  };
}

export interface OverrideDraft {
  scope: OverrideScope;
  rules: SourceOverride[];
  trustedPeers?: string[];
  tunnel?: boolean;
}

interface OverrideMatch {
  name: string;
  source: AddressSource;
  address: string;
  limits: SourceOverride["limits"];
}

export interface OverridePreview {
  blocked: boolean;
  enforce: OverrideMatch | null;
  observe: OverrideMatch | null;
  addresses: Record<AddressSource, string | null>;
}

export interface OverrideStats {
  scope: OverrideScope;
  scopeName: string;
  name: string;
  source: AddressSource;
  mode: OverrideMode;
  expired: boolean;
  stats: {
    active: number;
    admitted: number;
    limited: number;
    observed: number;
    wouldAdmit: number;
    wouldLimit: number;
  };
}

export interface OverrideStatsPage {
  items: OverrideStats[];
  total: number;
  nextOffset: number | null;
}

export interface ProtectionCount {
  scope?: string;
  reason: string;
  count: number;
}

export interface EntryPoint {
  address: string;
  connectionLimits?: { total?: TrafficLimit; perIp?: TrafficLimit; sourceOverrides?: SourceOverride[] };
  http: {
    redirections?: {
      entryPoint?: { to: string; scheme: string; permanent: boolean } | null;
    } | null;
    tls?: { clientCaPem?: string } | null;
    maxBodyBytes: number;
    disableBodyLimit?: boolean;
    concurrencyOverrides?: SourceOverride[];
  };
  tcp?: { target: string } | null;
  proxyProtocol?: { trusted: string[] } | null;
}

export interface JwtAccess {
  issuer: string;
  audience: string;
  jwksUrl: string;
  tokenType: string;
}

export interface RouteAccessPolicy {
  jwt?: JwtAccess;
  apiKeys?: Record<string, { sha256: string; scopes: string[] }>;
  requiredScopes?: string[];
  callerLimit?: { requestsPerSecond: number; burst: number };
}

export interface RouteAccessDraft {
  version: number;
  policy: RouteAccessPolicy | null;
}

export interface RouteAccessPreview {
  version: number;
  route: string;
  rule: string;
  service: string;
  listeners: string[];
  otherRoutes: string[];
  enabled: boolean;
  jwt: Omit<JwtAccess, "jwksUrl"> | null;
  signingKeysReady: boolean | null;
  keys: string[];
  changedKeys: string[];
  requiredScopes: string[];
  callerLimit: RouteAccessPolicy["callerLimit"] | null;
}

export interface Router {
  rule: string;
  entryPoints: string[];
  middlewares: string[];
  service: string;
  priority?: number | null;
  tls?: { certResolver?: string | null } | null;
  accessPolicy?: RouteAccessPolicy;
}

export interface Server {
  url: string;
  weight: number;
}

export interface Service {
  loadBalancer: {
    strategy: string;
    passHostHeader: boolean;
    healthCheck?: { path: string; interval: string; timeout: string; fails: number } | null;
    sticky?: { cookie: { name: string } } | null;
    retries: number;
    responseTimeout: string;
    streamTimeout?: string;
    dialTimeout: string;
    maxConnections?: number;
    maxResponseBytes?: number;
    proxyProtocol?: boolean;
    tls?: { caPem: string; certPem: string; keyPem: string; serverName: string } | null;
    servers: Server[];
  };
  weighted?: {
    services: { name: string; weight: number }[];
    pin?: { header: string; value: string; service: string } | null;
  } | null;
}

export type Middleware = Record<string, unknown>;

export interface PingConfig {
  managedRoutes?: Record<string, { host: string; upstream: string }>;
  dockerDiscovery?: Record<string, { hostname: string }>;
  entryPoints: Record<string, EntryPoint>;
  certificatesResolvers: Record<string, { acme: { email: string; ca: string; storage: string; httpChallenge?: { entryPoint: string } | null; dnsChallenge?: { hookEnv: string } } }>;
  http: {
    routers: Record<string, Router>;
    services: Record<string, Service>;
    middlewares: Record<string, Middleware>;
  };
  admin: { address: string };
  trustedProxies: string[];
  trafficProtection?: TrafficProtection;
  observe?: { accessLog: boolean; maxInFlight?: number; maxInFlightPerClient?: number; traces?: string };
}

export interface ConfigView {
  revision: string;
  version: number;
  yaml: string;
  config: PingConfig;
  warnings: string[];
}

export interface MonitorSummary {
  id: string; name: string; source: string; state: string; timestamp?: number;
  alert: boolean; cpu: number | null; limit: number | null; throttled: number | null;
  first: number | null; label: string; unit: string;
}

export type SystemSample = {
  cpuPercent: number;
  cpuCapacity?: number;
  cpuWarming?: boolean;
  memoryUsed: number;
  memoryTotal: number;
  memoryScope?: "shared" | "limit";
};

export interface Overview {
  routeCount?: number;
  upstreamCount?: number;
  sampledAt?: number;
  checking?: number;
  unchecked?: number;
  telemetryLoss?: { logDrops: number; logErrors: number; traceDrops: number; traceFailures: number };
  certificateCount?: number;
  plugins?: MonitorSummary[];
  system?: SystemSample;
  degraded?: number;
  certificateAlerts?: number;
  rps: number;
  p95Ms: number;
  errorRatio: number;
  bytesIn: number;
  bytesOut: number;
  series: { t: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number; bytesIn: number; bytesOut: number }[];
  routers: { name: string; spark: number[] }[];
  upstreams: {
    service: string; url: string; healthy: boolean; inFlight: number; fails: number;
    activeCheck?: boolean;
    probe?: {
      checkedAt: number; elapsedMs: number; status: number | null; failure: string | null;
      consecutiveFailures: number; blocked: boolean; lastFailureAt: number | null; staleAfter: number;
    };
  }[];
  certificates?: { name: string; daysLeft: number; status: string; error?: string | null; attention: boolean }[];
}

export interface Certificate {
  name: string;
  names: string[];
  notAfterUnix: number;
  issuer: string;
  status: string;
  error?: string | null;
}

export interface ConfigDiff {
  added: string[];
  removed: string[];
  changed: string[];
}

export interface HistoryItem {
  id: number;
  savedAtUnix: number;
  audit?: { actor: string; sourceScopes: string[] };
}

export interface AccessEvent {
  atUnixMs: number;
  router: string;
  service: string;
  host: string;
  method: string;
  path: string;
  status: number;
  durationMs: number;
  clientIp: string;
  upstream: string;
  requestId: string;
}

export type Session = {
  user: string; authenticated: boolean; viewer: boolean; mfa: boolean;
  cicdEnabled: boolean; secureCookie: boolean;
  alerts?: number; setup: boolean; changePassword: boolean; passkeys: boolean; hasPasskey: boolean;
};

export type LoginChallenge = { authenticated: false; challenge: string; recovery: boolean };
type LoginProof = { step: "password"; password: string }
  | { step: "verify"; challenge: string; code: string };

export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message); }
}

let interacted = false;
if (typeof window !== "undefined") {
  for (const type of ["keydown", "pointerdown", "wheel"]) {
    window.addEventListener(type, () => { interacted = true; }, { passive: true, capture: true });
  }
}
let confirmIdentity: Promise<boolean> | undefined;
export async function send<T>(path: string, init?: RequestInit, retried = false): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  if (interacted && !document.hidden) { headers.set("X-Pinghub-Activity", "1"); interacted = false; }
  const response = await fetch(path, { ...init, headers, credentials: "same-origin" });
  const alerts=response.headers.get("x-pinghub-alerts");
  if (response.ok && alerts!==null) window.dispatchEvent(new CustomEvent("pinghub-alerts",{detail:Number(alerts)}));
  const text = await response.text();
  const data = text ? JSON.parse(text) : null;
  if (response.status === 428 && data?.reauth === true && !retried) {
    confirmIdentity ??= new Promise<boolean>((resolve) => {
      window.dispatchEvent(new CustomEvent("pinghub-verify", { detail: resolve }));
    }).finally(() => { confirmIdentity = undefined; });
    if (await confirmIdentity && !init?.signal?.aborted) return send<T>(path, init, true);
    throw new Error("Confirmation cancelled. No changes applied.");
  }
  if (response.status === 401 && !["/api/login", "/api/reauth", "/api/passkey"].includes(path)) {
    window.dispatchEvent(new Event("pinghub-expired"));
  }
  if (!response.ok) {
    const message =
      data?.message ||
      data?.errors?.map((item: { path?: string; message: string }) =>
        item.path ? `${item.path}: ${item.message}` : item.message,
      ).join("\n") ||
      response.statusText;
    throw new ApiError(message, response.status);
  }
  return data as T;
}

const matchRevision = (revision: string) => ({ "If-Match": JSON.stringify(revision) });

export const api = {
  session: () => send<Session>("/api/session"),
  login: (user: string, proof: LoginProof, renew: boolean) =>
    send<Session | LoginChallenge>(renew ? "/api/reauth" : "/api/login", {
      method: "POST", body: JSON.stringify({ user, ...proof }),
    }),
  cancelLogin: (user: string, challenge: string, renew: boolean) =>
    send(renew ? "/api/reauth" : "/api/login", {
      method: "POST", body: JSON.stringify({ user, step: "cancel", challenge }),
    }),
  logout: () => send("/api/logout", { method: "POST" }),
  overview: (signal?: AbortSignal) => send<Overview>("/api/overview", { signal }),
  config: () => send<ConfigView>("/api/config"),
  validate: (yaml: string) => send<{ ok: boolean; errors: { path: string; message: string }[] }>("/api/config/validate", { method: "POST", body: JSON.stringify({ yaml }) }),
  diff: (revision: string, yaml: string) => send<ConfigDiff>("/api/config/diff", { headers: matchRevision(revision), method: "POST", body: JSON.stringify({ yaml }) }),
  diffNginx: (revision: string, nginx: string) => send<ConfigDiff>("/api/config/nginx/diff", { headers: matchRevision(revision), method: "POST", body: JSON.stringify({ nginx }) }),
  apply: (revision: string, yaml: string) => send<ConfigView>("/api/config/apply", { headers: matchRevision(revision), method: "POST", body: JSON.stringify({ yaml }) }),
  nginx: () => send<{ revision: string; nginx: string }>("/api/config/nginx"),
  validateNginx: (nginx: string) => send<{ ok: boolean }>("/api/config/nginx/validate", { method: "POST", body: JSON.stringify({ nginx }) }),
  applyNginx: (revision: string, nginx: string) => send<ConfigView>("/api/config/nginx/apply", { headers: matchRevision(revision), method: "POST", body: JSON.stringify({ nginx }) }),
  explain: (body: { method: string; host: string; path: string; entryPoint?: string; clientIp?: string; headers?: Record<string,string> }) =>
    send<ExplainView>("/api/explain", { method: "POST", body: JSON.stringify(body) }),
  previewOverrides: (body: { draft: OverrideDraft; peer?: string; proxyClient?: string; forwardedFor?: string }) =>
    send<OverridePreview>("/api/protection/preview", { method: "POST", body: JSON.stringify(body) }),
  overrideStats: (offset = 0, signal?: AbortSignal) =>
    send<OverrideStatsPage>(`/api/protection/overrides?offset=${offset}`, { signal }),
  history: () => send<HistoryItem[]>("/api/history"),
  restoreDiff: (revision: string, id: number) => send<ConfigDiff>(`/api/history/${id}/diff`, { headers: matchRevision(revision), method: "POST" }),
  restore: (revision: string, id: number) => send<ConfigView>(`/api/history/${id}/restore`, { headers: matchRevision(revision), method: "POST" }),
  previewRouteAccess: (name: string, body: RouteAccessDraft) => send<RouteAccessPreview>(
    `/api/routers/${encodeURIComponent(name)}/access-policy/preview`, { method: "POST", body: JSON.stringify(body) }),
  applyRouteAccess: (name: string, body: RouteAccessDraft) => send<ConfigView>(
    `/api/routers/${encodeURIComponent(name)}/access-policy`, { method: "PUT", body: JSON.stringify(body) }),
  putRouter: (revision: string, name: string, body: Router, create = false) => send<ConfigView>(`/api/routers/${encodeURIComponent(name)}`, { headers: { ...matchRevision(revision), ...(create ? { "If-None-Match": "*" } : {}) }, method: "PUT", body: JSON.stringify(body) }),
  deleteRouter: (revision: string, name: string) => send<ConfigView>(`/api/routers/${encodeURIComponent(name)}`, { headers: matchRevision(revision), method: "DELETE" }),
  putService: (revision: string, name: string, body: Service, create = false) => send<ConfigView>(`/api/services/${encodeURIComponent(name)}`, { headers: { ...matchRevision(revision), ...(create ? { "If-None-Match": "*" } : {}) }, method: "PUT", body: JSON.stringify(body) }),
  deleteService: (revision: string, name: string) => send<ConfigView>(`/api/services/${encodeURIComponent(name)}`, { headers: matchRevision(revision), method: "DELETE" }),
  putMiddleware: (revision: string, name: string, body: Middleware, create = false) => send<ConfigView>(`/api/middlewares/${encodeURIComponent(name)}`, { headers: { ...matchRevision(revision), ...(create ? { "If-None-Match": "*" } : {}) }, method: "PUT", body: JSON.stringify(body) }),
  purgeMiddleware: (name: string, host = "", path = "") =>
    send<{ removed: number }>(`/api/middlewares/${encodeURIComponent(name)}/purge`, { method: "POST", body: JSON.stringify({ host, path }) }),
  setAccessLog: (revision: string, enabled: boolean) => send<ConfigView>("/api/config/access-log", { headers: matchRevision(revision), method: "POST", body: JSON.stringify({ enabled }) }),
  setTrafficProtection: (revision: string, policy: TrafficProtection) => send<ConfigView>("/api/config/traffic-protection", { headers: matchRevision(revision), method: "POST", body: JSON.stringify(policy) }),
  setTraces: (revision: string, endpoint: string) => send<ConfigView>("/api/config/traces", { headers: matchRevision(revision), method: "POST", body: JSON.stringify({ endpoint }) }),
  deleteMiddleware: (revision: string, name: string) => send<ConfigView>(`/api/middlewares/${encodeURIComponent(name)}`, { headers: matchRevision(revision), method: "DELETE" }),
  putEntrypoint: (revision: string, name: string, body: EntryPoint, create = false) => send<ConfigView>(`/api/entrypoints/${encodeURIComponent(name)}`, { headers: { ...matchRevision(revision), ...(create ? { "If-None-Match": "*" } : {}) }, method: "PUT", body: JSON.stringify(body) }),
  deleteEntrypoint: (revision: string, name: string) => send<ConfigView>(`/api/entrypoints/${encodeURIComponent(name)}`, { headers: matchRevision(revision), method: "DELETE" }),
  certificates: () => send<Certificate[]>("/api/certificates"),
  installCertificate: (name: string, certPem: string, keyPem: string) =>
    send<Certificate[]>("/api/certificates", { method: "POST", body: JSON.stringify({ name, certPem, keyPem }) }),
  renew: (name: string) => send(`/api/certificates/${encodeURIComponent(name)}/renew`, { method: "POST" }),
  projects: (signal?: AbortSignal) => send<ProjectView[]>("/api/projects", { signal }),
  saveProject: (name: string, description: string) =>
    send<ProjectView[]>("/api/projects", { method: "POST", body: JSON.stringify({ name, description }) }),
  applyTemplate: (name: string, id: string, directory: string, preview = false, include: string[] = []) =>
    send<{ services: { name: string; script: string; args: string[]; cwd: string }[] }>(`/api/projects/${encodeURIComponent(name)}/template`, {
      method: "POST",
      body: JSON.stringify({ id, directory, preview, include }),
    }),
  deleteProject: (name: string) => send<ProjectView[]>(`/api/projects/${encodeURIComponent(name)}`, { method: "DELETE" }),
  projectAction: (name: string, action: string) =>
    send<ProjectView[]>(`/api/projects/${encodeURIComponent(name)}/action`, { method: "POST", body: JSON.stringify({ action }) }),
  saveService: (project: string, service: string, body: ServiceSpec) =>
    send<ProjectView[]>(`/api/projects/${encodeURIComponent(project)}/services/${encodeURIComponent(service)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  removeService: (project: string, service: string) =>
    send<ProjectView[]>(`/api/projects/${encodeURIComponent(project)}/services/${encodeURIComponent(service)}`, { method: "DELETE" }),
  serviceAction: (project: string, service: string, action: string, extra?: { instances?: number | string; env?: string }) =>
    send<ProjectView[]>(`/api/projects/${encodeURIComponent(project)}/services/${encodeURIComponent(service)}/action`, {
      method: "POST",
      body: JSON.stringify({ action, ...extra }),
    }),
  serviceLogs: (project: string, service: string, tail = 200, signal?: AbortSignal) =>
    send<{ lines: LogLine[] }>(`/api/projects/${encodeURIComponent(project)}/services/${encodeURIComponent(service)}/logs?tail=${tail}`, { signal }),
  insights: (signal?: AbortSignal, history = false, connections = false) =>
    send<Insights>("/api/insights?history=" + history + "&connections=" + connections, { signal }),
  sites: () => send<SiteView[]>("/api/sites"),
  saveSite: (body: { name: string; host?: string; spa?: boolean; project?: string; note?: string }) =>
    send<SiteView[]>("/api/sites", { method: "POST", body: JSON.stringify(body) }),
  deleteSite: (name: string) => send<SiteView[]>(`/api/sites/${encodeURIComponent(name)}`, { method: "DELETE" }),
  uploadSiteFile: (name: string, path: string, body: ArrayBuffer, type: string) =>
    send<SiteView[]>(`/api/sites/${encodeURIComponent(name)}/file?path=${encodeURIComponent(path)}`, { method: "PUT", body, headers: { "content-type": type || "application/octet-stream" } }),
  uploadSiteZip: (name: string, body: ArrayBuffer) =>
    send<{ files: number }>(`/api/sites/${encodeURIComponent(name)}/archive`, { method: "POST", body, headers: { "content-type": "application/zip" } }),
  shares: () => send<ShareView[]>("/api/shares"),
  saveShare: (body: { name: string; project?: string; note?: string }) =>
    send<ShareView[]>("/api/shares", { method: "POST", body: JSON.stringify(body) }),
  deleteShare: (name: string) => send<ShareView[]>(`/api/shares/${encodeURIComponent(name)}`, { method: "DELETE" }),
  uploadShareFile: (name: string, path: string, body: ArrayBuffer, type: string) =>
    send<ShareView[]>(`/api/shares/${encodeURIComponent(name)}/file?path=${encodeURIComponent(path)}`, { method: "PUT", body, headers: { "content-type": type || "application/octet-stream" } }),
  images: () => send<{ images: ImageView[]; base: string }>("/api/images"),
  uploadImage: (name: string, project: string, body: ArrayBuffer, type: string) =>
    send<ImageView[]>(`/api/images/${encodeURIComponent(name)}?project=${encodeURIComponent(project)}`, { method: "PUT", body, headers: { "content-type": type || "application/octet-stream" } }),
  deleteImage: (name: string) => send<ImageView[]>(`/api/images/${encodeURIComponent(name)}`, { method: "DELETE" }),
  buckets: () => send<{ buckets: BucketView[]; accessKey: string; endpoint: string }>("/api/buckets"),
  saveBucket: (body: { name: string; public?: boolean; project?: string }) =>
    send<BucketView[]>("/api/buckets", { method: "POST", body: JSON.stringify(body) }),
  deleteBucket: (name: string) => send<BucketView[]>(`/api/buckets/${encodeURIComponent(name)}`, { method: "DELETE" }),
  uploadObject: (bucket: string, path: string, body: ArrayBuffer, type: string) =>
    send<BucketView[]>(`/api/buckets/${encodeURIComponent(bucket)}/object?path=${encodeURIComponent(path)}`, { method: "PUT", body, headers: { "content-type": type || "application/octet-stream" } }),
  deleteObject: (bucket: string, path: string) =>
    send<BucketView[]>(`/api/buckets/${encodeURIComponent(bucket)}/object?path=${encodeURIComponent(path)}`, { method: "DELETE" }),
  storageKeys: () => send<{ accessKey: string; secretKey: string; endpoint: string }>("/api/storage/keys"),
  rotateKeys: () => send<{ accessKey: string; secretKey: string }>("/api/storage/keys", { method: "POST" }),
  quotas: () => send<QuotaView[]>("/api/quotas"),
  saveQuota: (body: Quota & { project: string }) => send<QuotaView[]>("/api/quotas", { method: "PUT", body: JSON.stringify(body) }),
  stacks: () => send<StackView[]>("/api/stacks"),
  runtimes: () => send<RuntimeInfo>("/api/stacks/runtimes"),
  saveStack: (name: string, body: StackSpec, create: boolean) => send<StackView[]>(`/api/stacks/${encodeURIComponent(name)}`, { method: "PUT", headers: create ? {"If-None-Match":"*"} : {}, body: JSON.stringify(body) }),
  deleteStack: (name: string) => send<StackView[]>(`/api/stacks/${encodeURIComponent(name)}`, { method: "DELETE" }),
  planStack: (name: string) => send<{ lines: string[] }>(`/api/stacks/${encodeURIComponent(name)}/plan`, { method: "POST" }),
  applyStack: (name: string) => send<{ lines: string[] }>(`/api/stacks/${encodeURIComponent(name)}/apply`, { method: "POST" }),
  rollbackStack: (name: string) => send<{ lines: string[] }>(`/api/stacks/${encodeURIComponent(name)}/rollback`, { method: "POST" }),
  imageCdns: () => send<{ cdns: ImageCdnView[]; base: string }>("/api/image-cdns"),
  saveImageCdn: (body: { name: string } & ImageCdnSpec) => send<ImageCdnView[]>("/api/image-cdns", { method: "POST", body: JSON.stringify(body) }),
  deleteImageCdn: (name: string) => send<ImageCdnView[]>(`/api/image-cdns/${encodeURIComponent(name)}`, { method: "DELETE" }),
  uploadCdnImage: (name: string, path: string, body: ArrayBuffer) =>
    send(`/api/image-cdns/${encodeURIComponent(name)}/asset?path=${encodeURIComponent(path)}`, { method: "PUT", body, headers: { "content-type": "application/octet-stream" } }),
  uploadCdnImageZip: (name: string, body: ArrayBuffer) =>
    send<{ files: number }>(`/api/image-cdns/${encodeURIComponent(name)}/archive`, { method: "POST", body, headers: { "content-type": "application/zip" } }),
  deleteCdnImage: (name: string, path: string) =>
    send(`/api/image-cdns/${encodeURIComponent(name)}/asset?path=${encodeURIComponent(path)}`, { method: "DELETE" }),
  purgeCdnImages: (name: string, path?: string) =>
    send<{ removed: number }>(`/api/image-cdns/${encodeURIComponent(name)}/purge${path ? `?path=${encodeURIComponent(path)}` : ""}`, { method: "POST" }),
  signCdnImage: (name: string, path: string, seconds: number) =>
    send<{ url: string }>(`/api/image-cdns/${encodeURIComponent(name)}/sign`, { method: "POST", body: JSON.stringify({ path, seconds }) }),
  fileCdns: () => send<{ cdns: FileCdnView[]; base: string }>("/api/file-cdns"),
  saveFileCdn: (body: { name: string } & FileCdnSpec) => send<FileCdnView[]>("/api/file-cdns", { method: "POST", body: JSON.stringify(body) }),
  deleteFileCdn: (name: string) => send<FileCdnView[]>(`/api/file-cdns/${encodeURIComponent(name)}`, { method: "DELETE" }),
  uploadCdnFile: (name: string, path: string, body: ArrayBuffer, type: string) =>
    send(`/api/file-cdns/${encodeURIComponent(name)}/asset?path=${encodeURIComponent(path)}`, { method: "PUT", body, headers: { "content-type": type || "application/octet-stream" } }),
  uploadCdnFileZip: (name: string, body: ArrayBuffer) =>
    send<{ files: number }>(`/api/file-cdns/${encodeURIComponent(name)}/archive`, { method: "POST", body, headers: { "content-type": "application/zip" } }),
  deleteCdnFile: (name: string, path: string) =>
    send(`/api/file-cdns/${encodeURIComponent(name)}/asset?path=${encodeURIComponent(path)}`, { method: "DELETE" }),
  signCdnFile: (name: string, path: string, seconds: number) =>
    send<{ url: string }>(`/api/file-cdns/${encodeURIComponent(name)}/sign`, { method: "POST", body: JSON.stringify({ path, seconds }) }),
  pipelineExecution: (signal?: AbortSignal) => send<PipelineExecution>("/api/cicd", { signal }),
  setPipelineExecution: (enabled: boolean) => send<PipelineExecution>("/api/cicd", {
    method: "PUT", body: JSON.stringify({ enabled }),
  }),
  pipelines: (signal?: AbortSignal) => send<PipelineSummary[]>("/api/pipelines", { signal }),
  pipelineYaml: (name: string, signal?: AbortSignal) => send<{ yaml: string; definition?: PipelineDefinition }>(`/api/pipelines/${encodeURIComponent(name)}`, { signal }),
  savePipelineYaml: (name: string, yaml: string) =>
    send<PipelineSummary[]>(`/api/pipelines/${encodeURIComponent(name)}`, { method: "PUT", body: JSON.stringify({ yaml }) }),
  createPipeline: (body: { name: string; description?: string; source: { kind: string; path?: string; url?: string; branch?: string }; project?: string; service?: string }) =>
    send<PipelineSummary[]>("/api/pipelines", { method: "POST", body: JSON.stringify(body) }),
  directories: (path: string, signal?: AbortSignal) =>
    send<DirectoryView>("/api/directories" + (path ? "?path=" + encodeURIComponent(path) : ""), { signal }),
  deletePipeline: (name: string) => send<PipelineSummary[]>(`/api/pipelines/${encodeURIComponent(name)}`, { method: "DELETE" }),
  runPipeline: (name: string, branch = "", workflow = "") =>
    send<{ id: string }>(`/api/pipelines/${encodeURIComponent(name)}/run`, { method: "POST", body: JSON.stringify({ branch, workflow }) }),
  pipelineRuns: (name: string, signal?: AbortSignal) => send<RunSummary[]>(`/api/runs?pipeline=${encodeURIComponent(name)}`, { signal }),
  pipelineRun: (id: string, signal?: AbortSignal) => send<PipelineRun>(`/api/runs/${encodeURIComponent(id)}`, { signal }),
  cancelRun: (id: string) => send<PipelineRun>(`/api/runs/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
  rerun: (id: string, fromFailed: boolean) =>
    send<{ id: string }>(`/api/runs/${encodeURIComponent(id)}/rerun`, { method: "POST", body: JSON.stringify({ fromFailed }) }),
  approveJob: (id: string, job: string) =>
    send<PipelineRun>(`/api/runs/${encodeURIComponent(id)}/jobs/${encodeURIComponent(job)}/approve`, { method: "POST" }),
  jobLog: (id: string, job: string, signal?: AbortSignal) =>
    send<{ log: string }>(`/api/runs/${encodeURIComponent(id)}/jobs/${encodeURIComponent(job)}/log?tail=200`, { signal }),
  contexts: (signal?: AbortSignal) => send<ContextView[]>("/api/contexts", { signal }),
  saveContext: (name: string, env: Record<string, string>) =>
    send<ContextView[]>(`/api/contexts/${encodeURIComponent(name)}`, { method: "PUT", body: JSON.stringify({ env }) }),
  deleteContext: (name: string) => send<ContextView[]>(`/api/contexts/${encodeURIComponent(name)}`, { method: "DELETE" }),
};

export type PipelineSource =
  | { kind: "path"; path: string }
  | { kind: "git"; url: string; branch: string };

export type PipelineStep =
  | "checkout" | "attachWorkspace"
  | { run: { command: string; name?: string; cwd?: string } }
  | { restoreCache: { key: string; paths: string[] } }
  | { saveCache: { key: string; paths: string[] } }
  | { storeArtifacts: { path: string } }
  | { storeTestResults: { path: string } }
  | { persistToWorkspace: { paths: string[] } }
  | { promote: { project: string; service: string } };

export interface PipelineDefinitionJob {
  name: string;
  requires?: string[];
  kind?: "run" | "approval";
  timeoutSecs?: number;
  steps?: PipelineStep[];
}

export interface PipelineDefinition {
  description?: string;
  source: PipelineSource;
  triggers: ("manual" | { schedule: { cron: string } } | { webhook: { secret: string } })[];
  project?: string;
  context?: string;
  concurrency?: number;
  workflows: { name: string; jobs: PipelineDefinitionJob[] }[];
}

export interface PipelineExecution {
  available: boolean;
  enabled: boolean;
  activeRuns: number;
  queuedRuns: number;
}

export interface PipelineSummary {
  name: string;
  description: string;
  source: string;
  detail: string;
  latest?: RunSummary | null;
}

export interface RunSummary {
  id: string;
  pipeline: string;
  workflow: string;
  status: string;
  branch: string;
  createdUnix: number;
}

export interface PipelineRun {
  definition?: string;
  sourceLabel?: string;
  contextName?: string;
  targets?: string[];
  id: string;
  pipeline: string;
  workflow: string;
  status: string;
  branch: string;
  createdUnix: number;
  jobs: PipelineJob[];
  promotion?: { project: string; service: string; applied: boolean; attempting?: boolean; error?: string };
}

export interface PipelineJob {
  reviewedSource?: string;
  name: string;
  status: string;
  requires?: string[];
  kind: string;
  steps: { status: string; detail?: string }[];
  tests: { tests: number; failures: number; errors: number };
  artifacts: string[];
}

export interface ContextView {
  name: string;
  env: Record<string, string>;
}

export type Kind = "frontend" | "backend" | "database" | "worker" | "cron";
export type ExecMode = "fork" | "cluster";
export type Desired = "online" | "stopped";

export interface ServiceSpec {
  kind: Kind;
  script: string;
  args: string[];
  interpreter: string;
  interpreterArgs: string[];
  cwd: string;
  env: Record<string, string>;
  envName: string;
  envs: Record<string, Record<string, string>>;
  instances: number | "max" | "-1";
  execMode: ExecMode;
  autorestart: boolean;
  minUptimeMs: number;
  maxRestarts: number;
  restartDelayMs: number;
  expBackoff: boolean;
  maxMemory: string;
  killTimeoutMs: number;
  cronRestart: string;
  schedule: string;
  watch: boolean;
  watchPaths: string[];
  ignoreWatch: string[];
  autostart: boolean;
  desired: Desired;
  mergeLogs: boolean;
  timePrefix: boolean;
  logRetention?: { fileMib: number; backups: number };
  filterEnv: string[];
  incrementVar: string;
  waitReady: boolean;
  listenTimeoutMs: number;
  outLog: string;
  errorLog: string;
}

export interface InstanceView {
  pmId: number;
  instance: number;
  pid: number;
  status: string;
  cpu: number;
  memory: number;
  uptimeMs: number;
  restarts: number;
  ready: boolean;
}

export interface ServiceView extends ServiceSpec {
  name: string;
  status: string;
  restarts: number;
  unstable: number;
  lastExit: number | null;
  nextRunUnixMs: number | null;
  nextRestartUnixMs: number | null;
  running: InstanceView[];
}

export interface ProjectView {
  name: string;
  description: string;
  services: ServiceView[];
}

export interface DirectoryView {
  path: string;
  parent: string | null;
  breadcrumbs: { name: string; path: string }[];
  entries: { name: string; path: string }[];
  truncated: boolean;
}

export interface LogLine {
  id: number;
  atUnixMs: number;
  project: string;
  service: string;
  instance: number;
  stream: string;
  text: string;
}

export interface ProtocolCount {
  label: string;
  count: number;
}

export interface ProtocolView {
  http: ProtocolCount[];
  grpc: ProtocolCount[];
}

export interface SessionRow {
  id: number;
  lane: string;
  router: string;
  peer: string;
  ageMs: number;
  openedAtMs: number;
  sampledAtMs: number;
  bytesIn: number;
  bytesOut: number;
}

export interface Insights {
  rps: number;
  p95Ms: number;
  errorRatio: number;
  bytesIn: number;
  bytesOut: number;
  host: string;
  system: SystemSample;
  series: { t: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number; bytesIn: number; bytesOut: number }[];
  history: { t: number; requests: number; errors: number; bytesIn: number; bytesOut: number }[];
  failures: { t: number; router: string; status: number }[];
  protections?: ProtectionCount[];
  open?: { http: number; sse: number; websocket: number; grpc: number; tcp: number; connect?: number };
  protocols?: ProtocolView;
  connect?: ProtocolCount[];
  connections?: SessionRow[];
}

export interface SiteView {
  revision?: string;
  canRollback?: boolean;
  publisherEnabled?: boolean;
  name: string;
  host: string;
  spa: boolean;
  project: string;
  note: string;
  files: number;
  bytes: number;
}

export interface ShareView {
  name: string;
  project: string;
  note: string;
  files: string[];
}

export interface ImageView {
  name: string;
  project: string;
  contentType: string;
  bytes: number;
  cacheFiles: number;
}

export interface BucketView {
  name: string;
  public: boolean;
  project: string;
  objects: { key: string; bytes: number; contentType: string }[];
}

export interface Quota {
  memoryMb: number;
  cpuPercent: number;
  diskMb: number;
  bandwidthMb: number;
  processes: number;
  mode: "hard" | "ceiling";
}

export interface QuotaView extends Quota {
  project: string;
  processesUsed: number;
  diskBytes: number;
  bandwidthBytes: number;
}

export interface StackWorkload {
  name: string;
  image: string;
  script: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
  replicas: number;
  port: number;
  host: string;
  memoryMb: number;
  cpuPercent: number;
}

export interface StackSpec {
  project: string;
  runtime: "native" | "docker";
  description: string;
  workloads: StackWorkload[];
}

export interface StackView extends StackSpec {
  recoveryRequired?: boolean;
  name: string;
  applied: string[];
  revisions: number;
}

export interface ExplainView {
  winner: string | null;
  routers: { name: string; rule: string; service: string; onEntry: boolean; matched: boolean; winner: boolean; clauses: { text: string; matched: boolean }[] }[];
}

export interface RuntimeInfo {
  native: boolean;
  docker: boolean;
}

export interface ImagePreset {
  width: number;
  height: number;
  fit: string;
  format: string;
  quality: number;
  gravity: string;
  blur: number;
  sharpen: boolean;
  rotate: number;
}

export interface ImageCdnSpec {
  project: string;
  host: string;
  note: string;
  sign: boolean;
  cacheSeconds: number;
  referrers: string[];
  presets: Record<string, ImagePreset>;
}

export interface ImageAsset {
  path: string;
  bytes: number;
  width: number;
  height: number;
  contentType: string;
}

export interface ImageCdnView extends ImageCdnSpec {
  name: string;
  hits: number;
  misses: number;
  bytesOut: number;
  assets: ImageAsset[];
  cacheFiles: number;
}

export interface FileCdnSpec {
  project: string;
  host: string;
  note: string;
  private: boolean;
  listing: boolean;
  cacheSeconds: number;
  referrers: string[];
}

export interface FileAsset {
  path: string;
  bytes: number;
  sha256: string;
  contentType: string;
  downloads: number;
  version: number;
  versions: number[];
}

export interface FileCdnView extends FileCdnSpec {
  name: string;
  hits: number;
  bytesOut: number;
  assets: FileAsset[];
}
