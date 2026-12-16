import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, send, type Session } from "../api";
import { AuthFrame, CodeInput, Continue, SecretField } from "./AuthFields";
import { Icon } from "../icons";
import "./security.css";

export type QR = { id: string; size: number; path: string; secret: string };
export type Result = { codes?: string[]; temporary?: string };
export type OnIn = (s: Session) => void;

export const submit = <T,>(body: unknown, path = "/api/security") =>
  send<T>(path, { method: "POST", body: JSON.stringify(body) });

export function Codes({ value, done }: { value: Result; done: () => void }) {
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
          ? "Store these offline. Each code works once with your password if you lose access to your authenticator. You won’t see them again."
          : "Share this once using a private channel. The recipient must choose a new password on first sign-in."}
      </p>
      <div className="access-list">
        {list.map((c, i) => (
          <code key={i}>{c}</code>
        ))}
      </div>
      <div className="auth-actions">
        <button
          className="auth-secondary"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(list.join("\n"));
              copy("Copied");
            } catch {
              copy("Select the text to copy it manually.");
            }
          }}
        >
          {value.codes ? "Copy codes" : "Copy"}
        </button>
        <button className="auth-primary" onClick={done}>
          {value.codes ? "I saved the codes" : "Done"}<Icon name="arrowRight" />
        </button>
      </div>
      <span role="status">{copied}</span>
    </section>
  );
}

export function Authenticator({ qr, busy, back, setup = false, error }: {
  qr: QR; busy: boolean; back: () => void; setup?: boolean; error?: string;
}) {
  return (
    <div className="access-qr">
      <div className="auth-scan">
        <svg role="img" aria-label="Authenticator QR code" shapeRendering="crispEdges"
          viewBox={"0 0 " + qr.size + " " + qr.size}>
          <rect width={qr.size} height={qr.size} fill="white" />
          <path d={qr.path} fill="black" />
        </svg>
        <details>
          <summary>Enter a setup key instead</summary>
          <code>{qr.secret}</code>
        </details>
      </div>
      <div>
        <h2>Scan the QR code</h2>
        <p>Open your authenticator app, add an account and scan this code.</p>
        <div className="auth-caption">Six-digit code</div>
        <CodeInput />
        {error && <p className="error" role="alert">{error}</p>}
        {!setup && <small>Verifying ends other sessions and replaces your previous codes.</small>}
        <div className="auth-actions">
          <button type="button" className="auth-back" disabled={busy} onClick={back}>
            <Icon name="back" />{setup ? "Back" : "Cancel"}
          </button>
          <Continue busy={busy}>{setup ? "Create account" : "Verify code"}</Continue>
        </div>
      </div>
    </div>
  );
}

export function PasswordFields() {
  return (
    <>
      <div className="auth-passwords">
        <SecretField label="New password" autoComplete="new-password" name="password"
          minLength={15} aria-describedby="password-length" />
        <SecretField label="Confirm password" name="confirm" autoComplete="new-password" />
      </div>
      <small id="password-length">Use at least 15 characters.</small>
    </>
  );
}
export function readPassword(fields: FormData) {
  const password = String(fields.get("password"));
  if (password !== fields.get("confirm")) throw new Error("The passwords don’t match.");
  return password;
}

export default function Setup({ initial, onIn }: { initial: Session; onIn: OnIn }) {
  const [qr, setQR] = useState<QR>();
  const [complete, setComplete] = useState<{ session: Session; codes: string[] }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const fresh = initial.setup;
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => { title.current?.focus(); }, [qr]);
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
    <AuthFrame size={complete || qr ? "wide" : "owner"}>
      {complete ? (
        <Codes value={{ codes: complete.codes }} done={() => onIn(complete.session)} />
      ) : (
        <form onSubmit={save}>
          <h1 ref={title} tabIndex={-1}>{!fresh ? "Choose your password" : qr ? "Add an authenticator" : "Create administrator"}</h1>
          <div hidden={!!qr} className="auth-owner">
            {fresh ? (
              <>
                <p>This account is for the Pinghub dashboard. Your server login stays separate.</p>
                <details className="setup-help">
                  <summary>Where do I find the setup code?</summary>
                  <p>Copy the 64 characters after <code>setup code</code> in the latest Pinghub startup output. An email or authenticator code won’t work here.</p>
                  <p>For a systemd service named pinghub, run this on the server in a private terminal:</p>
                  <code>sudo journalctl -b -u pinghub -o cat | grep 'setup code' | tail -1</code>
                  <p>For Docker, open the container logs. Restarting Pinghub replaces an unused code. If someone else manages this server, ask them to complete setup.</p>
                </details>
                <SecretField label="Setup code" name="token" placeholder="64 characters" autoComplete="off" />
                <label className="auth-field">
                  Username
                  <input name="user" autoComplete="username" autoCapitalize="none" spellCheck={false} defaultValue="admin" maxLength={48} required />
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
          {qr ? (
            <Authenticator qr={qr} setup busy={busy} error={error}
              back={() => { setQR(undefined); setError(""); }} />
          ) : (
            <>
              {error && <p className="error" role="alert">{error}</p>}
              <Continue busy={busy}>{!fresh ? "Save password" : factor ? "Continue" : "Create account"}</Continue>
              {!fresh && (
                <button type="button" className="auth-secondary" disabled={busy}
                  onClick={() => api.logout().then(() => location.reload())}>
                  Sign out
                </button>
              )}
            </>
          )}
        </form>
      )}
    </AuthFrame>
  );
}
