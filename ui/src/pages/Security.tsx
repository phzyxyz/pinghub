import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, send, type Session } from "../api";
import { register, supportsPasskeys } from "../passkeys";
import "./security.css";

type QR = { id: string; size: number; path: string; secret: string };
type Policy = {
  requireMfa: boolean;
  restrict: boolean;
  networks: string[];
  newDevice: boolean;
  suspicious: boolean;
  failures: number;
  minutes: number;
  hostEvents: boolean;
  confirmLogout: boolean;
  auditLimit: number;
};
type Preview = { id: string; policy: Policy; peer: string; ending: number; backup: boolean };
type Access = {
  policy: Policy | null;
  peer: string;
  confirmLogout: boolean;
  required: boolean;
  recoveryMode: boolean;
  auditIssue: boolean;
  alerts: { id: number; at: number; ip: string; kind: string; user: string }[];
  seen: number;
  user: string;
  owner: boolean;
  viewer: boolean;
  external: boolean;
  mfa: boolean;
  fileFactor: boolean;
  remaining: number;
  origin?: string;
  canRegister: boolean;
  passkeys: { id: string; label: string; created: number; origin: string }[];
  accounts: {
    name: string;
    owner: boolean;
    viewer: boolean;
    external: boolean;
    mfa: boolean;
    keyCount: number;
    temporary: boolean;
  }[];
  sessions: {
    id: string;
    user: string;
    current: boolean;
    ip: string;
    device: string;
    started: number;
    active: number;
    method: string;
  }[];
  history: { user: string; at: number; method: string; ip: string; result: string }[];
};
type Result = { codes?: string[]; temporary?: string };
type Action = { action: string; [key: string]: unknown };
type OnIn = (s: Session) => void;
const time = (s: number) => new Date(s * 1000).toLocaleString();
const submit = <T,>(body: unknown, path = "/api/security") =>
  send<T>(path, { method: "POST", body: JSON.stringify(body) });

function Codes({ value, done }: { value: Result; done: () => void }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [copied, copy] = useState("");
  useEffect(() => {
    heading.current?.focus();
  }, []);
  const list = value.codes ?? [value.temporary!];
  return (
    <section className="access-secrets">
      <h2 tabIndex={-1} ref={heading}>
        {value.codes ? "Save your recovery codes" : "Temporary password"}
      </h2>
      <p>
        {value.codes
          ? "Store these offline. Each code works once with your password. You won’t see these codes again."
          : "Share this once using a private channel. The recipient must choose a new password on first sign-in."}
      </p>
      <div className="access-list">
        {list.map((c, i) => (
          <code key={i}>{c}</code>
        ))}
      </div>
      <div className="access-actions">
        <button
          className="btn ghost"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(list.join("\n"));
              copy("Copied");
            } catch {
              copy("Select the text to copy it manually.");
            }
          }}
        >
          Copy
        </button>
        <button className="btn" onClick={done}>
          {value.codes ? "I saved the codes" : "Done"}
        </button>
        <span role="status">{copied}</span>
      </div>
    </section>
  );
}

function Authenticator({ qr }: { qr: QR }) {
  return (
    <div className="access-qr">
      <svg
        role="img"
        aria-label="Authenticator QR code"
        shapeRendering="crispEdges"
        viewBox={"0 0 " + qr.size + " " + qr.size}
      >
        <rect width={qr.size} height={qr.size} fill="white" />
        <path d={qr.path} fill="black" />
      </svg>
      <div>
        <p>Scan with your authenticator app, then enter its code.</p>
        <details>
          <summary>Enter a setup key instead</summary>
          <code>{qr.secret}</code>
        </details>
        <label>
          Six-digit code
          <input
            name="otp"
            autoComplete="one-time-code"
            inputMode="numeric"
            required
            pattern="[0-9]{6}"
            maxLength={6}
          />
        </label>
      </div>
    </div>
  );
}

function PasswordFields() {
  return (
    <>
      <label>
        New password
        <input
          type="password"
          autoComplete="new-password"
          name="password"
          minLength={15}
          required
          aria-describedby="password-length"
        />
      </label>
      <small id="password-length">Use at least 15 characters. A password manager can generate one.</small>
      <label>
        Confirm password
        <input type="password" name="confirm" autoComplete="new-password" required />
      </label>
    </>
  );
}
function readPassword(fields: FormData) {
  const password = String(fields.get("password"));
  if (password !== fields.get("confirm")) throw new Error("The passwords don’t match.");
  return password;
}

export function Setup({ initial, onIn }: { initial: Session; onIn: OnIn }) {
  const [qr, setQR] = useState<QR>();
  const [complete, setComplete] = useState<{ session: Session; codes: string[] }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const fresh = initial.setup;
  const [factor, wantFactor] = useState(false);
  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields = new FormData(e.currentTarget);
    setError("");
    setBusy(true);
    try {
      const password = readPassword(fields);
      if (!fresh) {
        await submit({ action: "password", password });
        onIn(await api.session());
        return;
      }
      const token = String(fields.get("token") ?? "").trim();
      if (!/^[0-9a-f]{64}$/.test(token)) {
        throw new Error("Paste the 64-character setup code from Pinghub’s startup output. Six-digit codes are for sign-in or authenticator verification.");
      }
      const setup = { user: fields.get("user"), token };
      if (factor && !qr) {
        setQR(await submit<QR>({ ...setup, enroll: true }, "/api/setup"));
        return;
      }
      const { codes, ...session } = await submit<Session & Result>(
        { ...setup, password, id: qr?.id, code: fields.get("otp") ?? "" },
        "/api/setup",
      );
      if (codes) setComplete({ session, codes });
      else onIn(session);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <main className="login access-setup">
      <div className="login-card">
        <div className="mark">
          <span className="brand-glyph" aria-hidden="true" />
          Pinghub
        </div>
        {complete ? (
          <Codes value={{ codes: complete.codes }} done={() => onIn(complete.session)} />
        ) : (
          <form onSubmit={save}>
            <h1>{!fresh ? "Choose your password" : qr ? "Add an authenticator" : "Create administrator"}</h1>
            <div hidden={!!qr}>
              {fresh ? (
                <>
                  <p className="sub">Create a Pinghub account with a new password. Your server login stays separate.</p>
                  <details className="setup-help">
                    <summary>Where do I find the setup code?</summary>
                    <p>Copy the 64 characters after <code>setup code</code> in the latest Pinghub startup output. An email or authenticator code won’t work here.</p>
                    <p>For a systemd service named pinghub, run this on the server in a private terminal:</p>
                    <code>sudo journalctl -b -u pinghub -o cat | grep 'setup code' | tail -1</code>
                    <p>For Docker, open the container logs. Restarting Pinghub replaces an unused code. If someone else manages this server, ask them to complete setup.</p>
                  </details>
                  <label>
                    Setup code
                    <input name="token" type="password" placeholder="64-character server setup code" autoComplete="off" required />
                  </label>
                  <label>
                    Username
                    <input name="user" autoComplete="username" defaultValue="admin" maxLength={48} required />
                  </label>
                </>
              ) : (
                <p>
                  Replace the temporary password for <strong>{initial.user}</strong> to continue.
                </p>
              )}
              <PasswordFields />
              {fresh && (
                <label className="check">
                  <input type="checkbox" checked={factor} onChange={(e) => wantFactor(e.target.checked)} />
                  Set up an authenticator now
                </label>
              )}
            </div>
            {qr && <Authenticator qr={qr} />}
            {error && (
              <p className="error" role="alert">
                {error}
              </p>
            )}
            <div className="access-actions">
              <button className="btn" disabled={busy}>
                {!fresh ? "Save password" : factor && !qr ? "Continue" : "Create account"}
              </button>
              {qr && (
                <button
                  type="button"
                  className="btn ghost"
                  disabled={busy}
                  onClick={() => {
                    setQR(undefined);
                    setError("");
                  }}
                >
                  Back
                </button>
              )}
              {!fresh && (
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => api.logout().then(() => location.reload())}
                >
                  Sign out
                </button>
              )}
            </div>
          </form>
        )}
      </div>
    </main>
  );
}

const tabs = ["Sign-in methods", "Sessions", "Login history", "Users", "Alerts", "Activity", "Protection"];
const shortDevice = (ua: string) =>
  [
    ua.match(/(Edg|Firefox|Chrome|Safari)\/[\d.]+/)?.[1]?.replace("Edg", "Edge") ??
      (ua.startsWith("Mozilla") ? "Browser" : ua.slice(0, 42)),
    ua.match(/Windows|Android|iPhone|iPad|Macintosh|Linux/)?.[0]?.replace("Macintosh", "Mac"),
  ]
    .filter(Boolean)
    .join(" · ");

export default function Security({ onIdentity }: { onIdentity: OnIn }) {
  const [data, show] = useState<Access>();
  const [message, note] = useState("");
  const [error, fail] = useState("");
  const [busy, setBusy] = useState(false);
  const [tab, select] = useState(location.hash.endsWith("?tab=alerts") ? 4 : 0);
  const [revision, refreshed] = useState(0);
  const [qr, setQR] = useState<QR>();
  const [secret, reveal] = useState<Result>();
  const [filter, setFilter] = useState("All");
  const [limit, more] = useState(25);
  const [keyForm, setKeyForm] = useState(false);
  const [passwordForm, setPasswordForm] = useState(false);
  const [newUser, setNewUser] = useState(false);
  const [device, setDevice] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState("viewer");
  async function load() {
    show(await send<Access>("/api/security"));
  }
  useEffect(() => {
    const ctrl = new AbortController();
    send<Access>("/api/security", { signal: ctrl.signal })
      .then(show)
      .catch((e) => {
        if (!ctrl.signal.aborted) fail(e.message);
      });
    return () => ctrl.abort();
  }, []);
  function clear() {
    note("");
    fail("");
    setQR(undefined);
    setKeyForm(false);
    setNewUser(false);
    setPasswordForm(false);
  }
  async function run(job: Action | (() => Promise<void>) | null, success: string, ask?: string) {
    if (busy || (ask && !window.confirm(ask))) return;
    setBusy(true);
    fail("");
    note("");
    try {
      if (typeof job === "function") await job();
      else if (job?.action === "enroll") {
        setQR(await submit<QR>(job));
        return;
      } else if (job) {
        const result = await submit<Result>(job);
        if (result.codes || result.temporary) reveal(result);
      }
      clear();
      note(success);
      setName("");
      setDevice("");
      setRole("viewer");
      await load();
      refreshed((v) => v + 1);
      onIdentity(await api.session());
    } catch (e) {
      fail((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const events = data?.history.filter((e) => filter === "All" || e.result === filter) ?? [];
  const unread = data?.alerts.filter((a) => a.id > data.seen).length ?? 0;
  const count = data?.sessions.filter((s) => s.user === data.user).length ?? 0;
  const button = (title: string, job: Action, msg: string, confirm?: string) => (
    <button className="btn ghost" type="button" onClick={() => run(job, msg, confirm)}>
      {title}
    </button>
  );
  return (
    <div className="account">
      <header className="top">
        <div>
          <h1>Account security</h1>
          {data && (
            <p className="sub">
              {data.user} · {data.owner ? "Owner" : data.viewer ? "Viewer" : "Administrator"}
            </p>
          )}
        </div>
        {!secret && (
          <button className="btn ghost" disabled={busy} onClick={() => run(null, "Updated")}>
            Refresh
          </button>
        )}
      </header>
      {data?.recoveryMode && (
        <p className="warn" role="status">
          Local recovery is active. Repair the address list, then remove PINGHUB_CONSOLE_RECOVERY and restart.
        </p>
      )}
      {data?.auditIssue && (
        <p className="warn" role="status">
          Activity records could not be read or saved. Check storage and permissions on the host.
        </p>
      )}
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      {message && !secret && (
        <p role="status" className="access-status">
          {message}
        </p>
      )}
      {secret ? (
        <article className="card">
          <Codes value={secret} done={() => reveal(undefined)} />
        </article>
      ) : (
        data && (
          <fieldset disabled={busy} className="access-body">
            <nav aria-label="Account settings">
              {tabs.map((label, i) =>
                (data.viewer && (i === 3 || i === 5)) || (i === 6 && !data.owner) ? null : (
                  <button
                    key={label}
                    type="button"
                    className="btn ghost"
                    aria-pressed={tab === i}
                    onClick={() => {
                      clear();
                      select(i);
                    }}
                  >
                    {label}
                    {i === 4 && unread > 0 && <span className="notice-count">{unread}</span>}
                  </button>
                ),
              )}
            </nav>
            {tab === 0 && (
              <article className="card">
                <div className="access-row">
                  <div>
                    <h2>Authenticator</h2>
                    <p>
                      {data.fileFactor
                        ? "Managed on the host"
                        : data.mfa
                          ? "Enabled · " + data.remaining + " recovery codes left"
                          : "Add a six-digit code to password sign-in."}
                    </p>
                  </div>
                  {!data.fileFactor && !qr && (
                    <div className="access-actions">
                      {data.mfa &&
                        button(
                          "Replace codes",
                          { action: "regenerate" },
                          "Recovery codes replaced.",
                          "Replace all unused recovery codes and end your other sessions?",
                        )}
                      {button(data.mfa ? "Replace app" : "Set up authenticator", { action: "enroll" }, "")}
                      {data.mfa &&
                        (!data.required || data.viewer) &&
                        button(
                          "Disable",
                          { action: "disable" },
                          "Authenticator disabled.",
                          "Remove the authenticator and recovery codes and end your other sessions?",
                        )}
                    </div>
                  )}
                </div>
                {qr && (
                  <form
                    className="access-form"
                    onSubmit={(e) => {
                      e.preventDefault();
                      run(
                        { action: "confirm", id: qr.id, code: new FormData(e.currentTarget).get("otp") },
                        "Authenticator verified.",
                      );
                    }}
                  >
                    <Authenticator qr={qr} />
                    <div className="access-actions">
                      <button className="btn">Verify code</button>
                      <button type="button" className="btn ghost" onClick={clear}>
                        Cancel
                      </button>
                    </div>
                    <small>Verifying ends other sessions and replaces your previous codes.</small>
                  </form>
                )}
                <div className="access-row">
                  <div>
                    <h2>Passkeys</h2>
                    <p>
                      {!data.canRegister
                        ? "Open " +
                          (data.origin ?? "the console on localhost or a configured HTTPS domain") +
                          " to enroll."
                        : supportsPasskeys()
                          ? "Use your device’s PIN or biometrics instead of a password."
                          : "Use a newer browser with passkey support."}
                    </p>
                  </div>
                  {data.canRegister && supportsPasskeys() && !keyForm && (
                    <button
                      className="btn ghost"
                      onClick={() => {
                        clear();
                        setKeyForm(true);
                      }}
                    >
                      Add passkey
                    </button>
                  )}
                </div>
                {keyForm && (
                  <form
                    className="access-form"
                    onSubmit={(e) => {
                      e.preventDefault();
                      run(() => register(device), "Passkey added. Other sessions ended.");
                    }}
                  >
                    <label>
                      Device name
                      <input
                        autoFocus
                        required
                        maxLength={60}
                        placeholder="Work laptop"
                        value={device}
                        onChange={(e) => setDevice(e.target.value)}
                      />
                    </label>
                    <div className="access-actions">
                      <button className="btn">Register passkey</button>
                      <button type="button" className="btn ghost" onClick={clear}>
                        Cancel
                      </button>
                    </div>
                  </form>
                )}
                {data.passkeys.map((k) => (
                  <div className="access-row" key={k.id}>
                    <div>
                      <strong>{k.label}</strong>
                      <p>
                        {k.origin} · {time(k.created)}
                      </p>
                    </div>
                    {button(
                      "Remove",
                      { action: "removeKey", id: k.id },
                      "Passkey removed.",
                      "Remove " + k.label + " and end your other sessions?",
                    )}
                  </div>
                ))}
                <div className="access-row">
                  <div>
                    <h2>Password</h2>
                    <p>
                      {data.external
                        ? "Managed on the host"
                        : "Changing your password ends your other sessions."}
                    </p>
                  </div>
                  {!data.external && !passwordForm && (
                    <button
                      className="btn ghost"
                      onClick={() => {
                        clear();
                        setPasswordForm(true);
                      }}
                    >
                      Change password
                    </button>
                  )}
                </div>
                {passwordForm && (
                  <form
                    className="access-form"
                    onSubmit={(e) => {
                      e.preventDefault();
                      try {
                        run(
                          { action: "password", password: readPassword(new FormData(e.currentTarget)) },
                          "Password updated.",
                        );
                      } catch (e) {
                        fail((e as Error).message);
                      }
                    }}
                  >
                    <PasswordFields />
                    <div className="access-actions">
                      <button className="btn">Save password</button>
                      <button type="button" className="btn ghost" onClick={clear}>
                        Cancel
                      </button>
                    </div>
                  </form>
                )}
              </article>
            )}
            {tab === 1 && (
              <article className="card">
                <div className="access-row">
                  <div>
                    <h2>Active sessions</h2>
                    <p>
                      {data.viewer ? "Your signed-in devices" : "All accounts · last activity in local time"}
                    </p>
                  </div>
                  <div className="access-actions">
                    <button
                      className="btn ghost"
                      type="button"
                      onClick={async () => {
                        if (
                          data.confirmLogout &&
                          !window.confirm(
                            "Sign out of every session for " + data.user + ", including this browser?",
                          )
                        )
                          return;
                        setBusy(true);
                        try {
                          await send("/api/logout/all", { method: "POST", body: "{}" });
                          window.dispatchEvent(new Event("pinghub-expired"));
                          localStorage.setItem("pinghub-auth", String(Date.now()));
                        } catch (e) {
                          fail((e as Error).message);
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      Sign out everywhere
                    </button>
                    {count > 1 &&
                      button(
                        "End my other sessions",
                        { action: "endOthers" },
                        "Other sessions ended.",
                        "Sign out your other devices?",
                      )}
                  </div>
                </div>
                {data.sessions.map((s) => (
                  <div key={s.id} className="access-row">
                    <div>
                      <strong>
                        {s.user} · {shortDevice(s.device)}
                      </strong>
                      <p>
                        {s.ip} · {s.method} · Active {time(s.active)}
                      </p>
                      <small>Signed in {time(s.started)}</small>
                    </div>
                    {s.current ? (
                      <strong className="access-status">This browser</strong>
                    ) : (
                      button(
                        "Revoke",
                        { action: "revoke", id: s.id },
                        "Session ended.",
                        "End this session for " + s.user + "?",
                      )
                    )}
                  </div>
                ))}
              </article>
            )}
            {tab === 2 && (
              <article className="card">
                <div className="access-row">
                  <div>
                    <h2>Recent sign-ins</h2>
                    <p>Last 256 events across Pinghub · peer address and local time</p>
                  </div>
                  <select
                    aria-label="Filter sign-ins"
                    value={filter}
                    onChange={(e) => {
                      setFilter(e.target.value);
                      more(25);
                    }}
                  >
                    {["All", "Signed in", "Confirmed", "Failed"].map((label) => (
                      <option key={label}>{label}</option>
                    ))}
                  </select>
                </div>
                {!events.length && <p>No matching sign-ins.</p>}
                {events.slice(0, limit).map((e, i) => (
                  <div className="access-event" key={i}>
                    <span>{time(e.at)}</span>
                    <strong>{e.user}</strong>
                    <span>{e.ip}</span>
                    <span>{e.method}</span>
                    <strong className={e.result === "Failed" ? "access-fail" : "access-status"}>
                      {e.result}
                    </strong>
                  </div>
                ))}
                {events.length > limit && (
                  <button className="btn ghost" onClick={() => more(limit + 25)}>
                    Show more
                  </button>
                )}
              </article>
            )}
            {tab === 3 && !data.viewer && (
              <article className="card">
                <div className="access-row">
                  <div>
                    <h2>Users</h2>
                    <p>
                      {data.required
                        ? "Add a viewer first. They must set up an authenticator before promotion. To reset an administrator, make them a viewer first."
                        : "Viewers can monitor System and manage their own security."}
                    </p>
                  </div>
                  {!newUser && (
                    <button className="btn" onClick={() => setNewUser(true)}>
                      Add user
                    </button>
                  )}
                </div>
                {newUser && (
                  <form
                    className="access-form"
                    onSubmit={(e) => {
                      e.preventDefault();
                      run(
                        { action: "create", user: name, viewer: role === "viewer" },
                        "User added.",
                        role === "admin" ? "Grant full administrative control to " + name + "?" : undefined,
                      );
                    }}
                  >
                    <label>
                      Username
                      <input
                        required
                        autoFocus
                        maxLength={48}
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                      />
                    </label>
                    <label>
                      Role
                      <select value={role} onChange={(e) => setRole(e.target.value)}>
                        <option value="viewer">Viewer</option>
                        {!data.required && <option value="admin">Administrator</option>}
                      </select>
                    </label>
                    <div className="access-actions">
                      <button className="btn">Create user</button>
                      <button type="button" className="btn ghost" onClick={clear}>
                        Cancel
                      </button>
                    </div>
                  </form>
                )}
                {data.accounts.map((u) => (
                  <div key={u.name} className="access-row">
                    <div>
                      <strong>
                        {u.name} · {u.owner ? "Owner" : u.viewer ? "Viewer" : "Administrator"}
                      </strong>
                      <p>
                        {u.external
                          ? "Host password"
                          : u.temporary
                            ? "Password change required"
                            : "Local password"}{" "}
                        · {u.mfa ? "Authenticator on" : "Authenticator off"} · {u.keyCount}{" "}
                        {u.keyCount === 1 ? "passkey" : "passkeys"}
                      </p>
                    </div>
                    {!u.external && !u.owner && u.name !== data.user && (
                      <div className="access-actions">
                        {data.required && u.viewer && !u.mfa ? (
                          <small>Awaiting authenticator</small>
                        ) : (
                          button(
                            u.viewer ? "Make admin" : "Make viewer",
                            { action: "role", user: u.name, viewer: !u.viewer },
                            "Role updated.",
                            (u.viewer ? "Grant full control to " : "Restrict to monitoring for ") +
                              u.name +
                              " and end their sessions?",
                          )
                        )}
                        {(!data.required || u.viewer) &&
                          button(
                            "Reset access",
                            { action: "reset", user: u.name },
                            "Access reset.",
                            "Replace the password, remove all factors and end all sessions for " +
                              u.name +
                              "?",
                          )}
                        {button(
                          "Delete",
                          { action: "delete", user: u.name },
                          "User deleted.",
                          "Delete " + u.name + " and end their sessions?",
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </article>
            )}
            {tab === 4 && (
              <Notices
                data={data}
                mark={(through) => run({ action: "acknowledge", through }, "Alerts marked as read.")}
              />
            )}
            {tab === 5 && !data.viewer && <Activity key={revision} />}
            {tab === 6 && data.policy && (
              <Protection
                key={revision}
                current={data.policy}
                data={data}
                apply={(id, backup) =>
                  run({ action: "applyPolicy", id, backup }, "Protection settings saved.")
                }
              />
            )}
          </fieldset>
        )
      )}
    </div>
  );
}

function Notices({ data, mark }: { data: Access; mark: (through: number) => void }) {
  const key = "pinghub-notify-" + data.user;
  const supported = typeof Notification !== "undefined" && window.isSecureContext;
  const [enabled, toggle] = useState(
    () => supported && Notification.permission === "granted" && localStorage.getItem(key) === "1",
  );
  const [info, setInfo] = useState("");
  const [limit, more] = useState(25);
  const latest = data.alerts[0]?.id ?? 0;
  return (
    <article className="card">
      <div className="access-row">
        <div>
          <h2>Security alerts</h2>
          <p>
            {data.owner ? "All accounts" : "Your account"} · Private browsing and cleared cookies can look
            like new devices.
          </p>
        </div>
        {latest > data.seen && (
          <button className="btn ghost" onClick={() => mark(latest)}>
            Mark all read
          </button>
        )}
      </div>
      <div className="access-row">
        <div>
          <strong>Browser notifications</strong>
          <p>
            On this browser while the console is open and receiving updates. No sign-in details appear on the
            lock screen.
          </p>
          {info && <p role="status">{info}</p>}
        </div>
        {supported ? (
          <button
            className="btn ghost"
            onClick={async () => {
              try {
                if (!enabled && (await Notification.requestPermission()) !== "granted") {
                  setInfo("Allow notifications for this site in your browser settings.");
                  return;
                }
                localStorage.setItem(key, enabled ? "0" : "1");
                toggle(!enabled);
                setInfo("");
              } catch {
                setInfo("Notifications are unavailable. Use this inbox instead.");
              }
            }}
          >
            {enabled ? "Turn notifications off" : "Enable notifications"}
          </button>
        ) : (
          <small>Requires browser support on HTTPS or localhost.</small>
        )}
      </div>
      {data.alerts.length === 0 && <p>No security alerts yet.</p>}
      {data.alerts.slice(0, limit).map((a) => (
        <div className="access-row" key={a.id}>
          <div>
            <strong>{a.kind}</strong>
            <p>
              {a.user} · {a.ip} · {time(a.at)}
            </p>
          </div>
          {a.id > data.seen && <span className="notice-count">Unread</span>}
        </div>
      ))}
      {limit < data.alerts.length && (
        <button className="btn ghost" onClick={() => more(limit + 25)}>
          Show more
        </button>
      )}
    </article>
  );
}

type Logbook = {
  entries: { at: number; user: string; ip: string; action: string; status: number }[];
  healthy: boolean;
  limit: number;
};
function Activity() {
  const [log, show] = useState<Logbook>();
  const [error, fail] = useState("");
  const [query, search] = useState("");
  const [onlyErrors, filter] = useState(false);
  const [size, more] = useState(25);
  useEffect(() => {
    const ctrl = new AbortController();
    send<Logbook>("/api/security/activity", { signal: ctrl.signal })
      .then(show)
      .catch((e) => {
        if (!ctrl.signal.aborted) fail(e.message);
      });
    return () => ctrl.abort();
  }, []);
  const rows =
    log?.entries.filter(
      (r) =>
        (!onlyErrors || r.status >= 400) &&
        [r.user, r.ip, r.action, String(r.status)].some((v) =>
          v.toLowerCase().includes(query.trim().toLowerCase()),
        ),
    ) ?? [];
  return (
    <article className="card">
      <div className="access-row">
        <div>
          <h2>Administrative activity</h2>
          <p>
            {log ? (log.limit ? "Last " + log.limit + " requests" : "Recording paused") : "Loading…"} · Status
            reflects the request. Check the job for its final outcome.
          </p>
        </div>
      </div>
      {error && <p role="alert">{error}</p>}
      {log && !log.healthy && (
        <p role="alert">Check the activity file on the host. Some entries may be missing.</p>
      )}
      <div className="access-row">
        <label>
          Search activity
          <input
            value={query}
            type="search"
            placeholder="Account, address, action or status"
            onChange={(e) => {
              search(e.target.value);
              more(25);
            }}
          />
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={onlyErrors}
            onChange={(e) => {
              filter(e.target.checked);
              more(25);
            }}
          />
          Errors only
        </label>
      </div>
      {log && rows.length === 0 && <p>No matching activity.</p>}
      {rows.slice(0, size).map((a, i) => (
        <div className="access-row" key={i}>
          <div>
            <strong>{a.action}</strong>
            <p>
              {a.user} · {a.ip} · {time(a.at)}
            </p>
          </div>
          <strong className={a.status >= 400 ? "access-fail" : "access-status"}>{a.status}</strong>
        </div>
      ))}
      {rows.length > size && (
        <button className="btn ghost" onClick={() => more(size + 25)}>
          Show more
        </button>
      )}
    </article>
  );
}

function Protection({
  data,
  current,
  apply,
}: {
  data: Access;
  current: Policy;
  apply: (id: string, backup: boolean) => void;
}) {
  const [draft, edit] = useState(current);
  const [list, setList] = useState(current.networks.join("\n"));
  const [preview, setPreview] = useState<Preview>();
  const [backup, ack] = useState(false);
  const [busy, wait] = useState(false);
  const [error, fail] = useState("");
  const missing = data.accounts.filter((a) => !a.viewer && !a.mfa).map((a) => a.name);
  const update = (change: Partial<Policy>) => {
    edit({ ...draft, ...change });
    fail("");
    setPreview(undefined);
    ack(false);
  };
  const check = (
    label: string,
    key: "restrict" | "requireMfa" | "newDevice" | "suspicious" | "confirmLogout" | "hostEvents",
  ) => (
    <label className="check">
      <input type="checkbox" checked={draft[key]} onChange={(e) => update({ [key]: e.target.checked })} />
      {label}
    </label>
  );
  const addresses = () =>
    list
      .split(/[\n,]/)
      .map((x) => x.trim())
      .filter(Boolean);
  return (
    <article className="card guard-form">
      <div className="access-row">
        <div>
          <h2>Dashboard protection</h2>
          <p>Owner only · Applies to this console. Public application traffic is unchanged.</p>
        </div>
      </div>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (busy) return;
          wait(true);
          fail("");
          setPreview(undefined);
          ack(false);
          try {
            setPreview(
              await submit<Preview>({ action: "previewPolicy", policy: { ...draft, networks: addresses() } }),
            );
          } catch (e) {
            fail((e as Error).message);
          } finally {
            wait(false);
          }
        }}
      >
        <fieldset disabled={busy}>
          <details open>
            <summary>
              Administrator sign-in <small>{draft.requireMfa ? "MFA required" : "MFA optional"}</small>
            </summary>
            {check("Require MFA for administrators", "requireMfa")}
            <p>
              Every administrator needs a verified authenticator. Device-verified passkeys remain available.
            </p>
            {draft.requireMfa && missing.length > 0 && (
              <p className="access-fail">Set up an authenticator first for {missing.join(", ")}.</p>
            )}
            {check("Confirm before signing out everywhere", "confirmLogout")}
          </details>
          <details>
            <summary>
              Allowed addresses{" "}
              <small>{draft.restrict ? addresses().length + " listed" : "Unrestricted"}</small>
            </summary>
            <p>
              Current peer <code>{data.peer}</code>. A proxy or tunnel may make several users share one
              address. Forwarded headers are ignored.
            </p>
            {check("Restrict dashboard access by IP", "restrict")}
            {draft.restrict && (
              <>
                <label>
                  Allowed IPs or CIDR networks
                  <textarea
                    value={list}
                    rows={4}
                    placeholder="One address or network per line"
                    onChange={(e) => {
                      setList(e.target.value);
                      update({});
                    }}
                  />
                </label>
                <button
                  className="btn ghost"
                  type="button"
                  onClick={() => {
                    setList([...new Set([...addresses(), data.peer])].join("\n"));
                    update({});
                  }}
                >
                  Add my address
                </button>
                <p>
                  Keep a stable management address. If it changes, use the documented loopback recovery mode
                  on the host.
                </p>
              </>
            )}
          </details>
          <details>
            <summary>
              Sign-in alerts <small>{draft.newDevice || draft.suspicious ? "Active" : "Off"}</small>
            </summary>
            {check("Notify on a new browser", "newDevice")}
            {check("Notify on repeated failures and recovery code use", "suspicious")}
            {draft.suspicious && (
              <div className="access-actions">
                <label>
                  Failed attempts
                  <input
                    type="number"
                    min="2"
                    max="20"
                    required
                    value={draft.failures || ""}
                    onChange={(e) => update({ failures: Number(e.target.value) })}
                  />
                </label>
                <label>
                  Within minutes
                  <input
                    type="number"
                    min="1"
                    max="60"
                    required
                    value={draft.minutes || ""}
                    onChange={(e) => update({ minutes: Number(e.target.value) })}
                  />
                </label>
              </div>
            )}
            {check("Also send alerts to the host log", "hostEvents")}
            <p>
              The host log includes the account and peer IP. Browser notification permission is separate under
              Alerts.
            </p>
          </details>
          <details>
            <summary>
              Activity retention <small>{draft.auditLimit ? draft.auditLimit + " records" : "Paused"}</small>
            </summary>
            <label>
              Activity records
              <input
                type="number"
                min="0"
                max="1024"
                required
                value={draft.auditLimit}
                onChange={(e) => update({ auditLimit: Number(e.target.value) })}
              />
            </label>
            <p>
              Keep 32–1,024 events. Set 0 to pause recording and retain previous events. Reducing a positive
              limit discards older records.
            </p>
          </details>
          <div className="access-actions">
            <button className="btn ghost" type="submit">
              Review settings
            </button>
          </div>
        </fieldset>
      </form>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {preview && (
        <div className="access-form" role="region" aria-label="Protection preview">
          <h2>Review changes</h2>
          <p>
            Current address {preview.peer} stays allowed. {preview.ending} other sessions would end.
          </p>
          <p>
            {preview.policy.requireMfa ? "MFA required for administrators" : "Optional MFA"} ·{" "}
            {preview.policy.restrict ? preview.policy.networks.join(", ") : "No address restriction"}
          </p>
          <p>
            New browser alerts {draft.newDevice ? "on" : "off"} ·{" "}
            {draft.suspicious
              ? draft.failures + " failures in " + draft.minutes + " min and recovery use"
              : "Suspicious sign-in alerts off"}{" "}
            · Host log {draft.hostEvents ? "on" : "off"}
          </p>
          <p>
            {draft.auditLimit ? "Keep " + draft.auditLimit + " activity entries" : "Pause activity recording"}{" "}
            · Sign-out confirmation {draft.confirmLogout ? "on" : "off"}
          </p>
          {preview.backup && (
            <label className="check">
              <input type="checkbox" checked={backup} onChange={(e) => ack(e.target.checked)} />I have saved
              my recovery codes or verified host recovery.
            </label>
          )}
          <div className="access-actions">
            <button
              className="btn"
              disabled={preview.backup && !backup}
              onClick={() => {
                apply(preview.id, backup);
                setPreview(undefined);
              }}
            >
              Apply protection
            </button>
            <button className="btn ghost" onClick={() => setPreview(undefined)}>
              Cancel
            </button>
          </div>
        </div>
      )}
    </article>
  );
}
