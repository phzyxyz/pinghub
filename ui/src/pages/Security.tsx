import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, send, type Session } from "../api";
import { register, supportsPasskeys } from "../passkeys";
import "./security.css";

type QR = { id: string; size: number; path: string; secret: string };
type Access = {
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
      const setup = { user: fields.get("user"), token: fields.get("token") };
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
                  <p className="sub">Use the private setup code from the server’s startup output.</p>
                  <label>
                    Setup code
                    <input name="token" type="password" autoComplete="off" required />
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

const tabs = ["Sign-in methods", "Sessions", "Login history", "Users"];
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
  const [tab, select] = useState(0);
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
      onIdentity(await api.session());
    } catch (e) {
      fail((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const events = data?.history.filter((e) => filter === "All" || e.result === filter) ?? [];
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
              {tabs.slice(0, data.viewer ? 3 : 4).map((label, i) => (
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
                </button>
              ))}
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
                  {count > 1 &&
                    button(
                      "End my other sessions",
                      { action: "endOthers" },
                      "Other sessions ended.",
                      "Sign out your other devices?",
                    )}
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
                    <p>Viewers can monitor System and manage their own security.</p>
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
                        <option value="admin">Administrator</option>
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
                        {button(
                          u.viewer ? "Make admin" : "Make viewer",
                          { action: "role", user: u.name, viewer: !u.viewer },
                          "Role updated.",
                          (u.viewer ? "Grant full control to " : "Restrict to monitoring for ") +
                            u.name +
                            " and end their sessions?",
                        )}
                        {button(
                          "Reset access",
                          { action: "reset", user: u.name },
                          "Access reset.",
                          "Replace the password, remove all factors and end all sessions for " + u.name + "?",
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
          </fieldset>
        )
      )}
    </div>
  );
}
