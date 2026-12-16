import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError, type LoginChallenge, type Session } from "../api";
import { Icon } from "../icons";
import { authenticate, supportsPasskeys } from "../passkeys";
import { AuthFrame, CodeInput, Continue, SecretField } from "./AuthFields";

type Props = {
  passkeys?: boolean;
  renew?: string;
  onIn: (session: Session) => void;
  cancel?: () => void;
};

export function Verify({ session, done }: { session: Session; done: (ok: boolean) => void }) {
  return <Login renew={session.user} passkeys={session.hasPasskey}
    onIn={() => done(true)} cancel={() => done(false)} />;
}

export default function Login({ onIn, passkeys, renew, cancel }: Props) {
  const [challenge, setChallenge] = useState<LoginChallenge>();
  const [recovery, setRecovery] = useState(false);
  const [user, setUser] = useState(renew ?? "");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { dialog.current?.showModal(); }, []);
  function leave(close = false) {
    if (busy) return;
    if (challenge) void api.cancelLogin(user, challenge.challenge, !!renew).catch(() => {});
    if (close) return cancel?.();
    setChallenge(undefined);
    setRecovery(false);
    setError("");
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    const fields = new FormData(event.currentTarget);
    const name = renew ?? String(fields.get("user") ?? user).trim();
    try {
      const result = await api.login(name, challenge ? {
        step: "verify", challenge: challenge.challenge, code: String(fields.get("otp")).trim(),
      } : { step: "password", password: String(fields.get("password")) }, !!renew);
      if ("challenge" in result) {
        setUser(name);
        setChallenge(result);
      } else if (result.authenticated) onIn(result);
      else setError("Sign in again.");
    } catch (e) {
      if (e instanceof ApiError && e.status === 410) {
        setChallenge(undefined);
        setRecovery(false);
      }
      if (e instanceof ApiError && e.status === 401) {
        if (renew && e.message === "Sign in again.") {
          window.dispatchEvent(new Event("pinghub-expired"));
          return;
        }
        setError(challenge
          ? recovery ? "Check your recovery code or try another unused code." : "Enter a fresh six-digit code from your app."
          : renew ? "Check your password." : "Check your username and password.");
        const input = form.current?.elements.namedItem(challenge ? "otp" : "password") as HTMLInputElement | null;
        input?.focus();
        input?.select();
      } else setError((e as Error).message);
    } finally { setBusy(false); }
  }
  async function useKey() {
    const name = renew ?? String(new FormData(form.current!).get("user")).trim();
    setError("");
    setBusy(true);
    try { onIn(await authenticate(name, !!renew)); }
    catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  const content = <AuthFrame close={cancel && (() => leave(true))}>
    <form ref={form} onSubmit={submit} aria-busy={busy}>
      {challenge ? <>
        <h1>{recovery ? "Use a recovery code" : "Verify your identity"}</h1>
        {recovery ? <>
          <p>Enter one of the single-use codes you saved when setting up your authenticator.</p>
          <SecretField key="recovery" label="Recovery code" name="otp" autoComplete="off" maxLength={48} autoFocus />
        </> : <>
          <p>Enter the six-digit code from your authenticator app.</p>
          <CodeInput autoFocus label="Authenticator code" />
        </>}
      </> : <>
        <h1>{renew ? "Confirm identity" : "Sign in"}</h1>
        {renew ? <p>Confirm as <strong>{renew}</strong> to continue.</p> :
          <label className="auth-field">Username
            <input name="user" defaultValue={user} autoComplete="username" autoCapitalize="none"
              autoCorrect="off" spellCheck={false} autoFocus={!user} required maxLength={48} />
          </label>}
        <SecretField key="password" name="password" label="Password" autoComplete="current-password" autoFocus={!!user} />
      </>}
      {error && <p className="error" role="alert">{error}</p>}
      <Continue busy={busy}>{challenge ? "Verify" : renew ? "Confirm and continue" : "Sign in"}</Continue>
      {challenge ? <footer className="auth-options">
        <button type="button" disabled={busy} onClick={() => leave()}><Icon name="back" />Back</button>
        {challenge.recovery && <button type="button" disabled={busy} className="auth-link"
          onClick={() => { setError(""); setRecovery(!recovery); }}>
          {recovery ? "Use authenticator app" : "Use a recovery code"}
        </button>}
      </footer> : passkeys && supportsPasskeys() &&
        <button className="auth-secondary" type="button" disabled={busy} onClick={useKey}>
          <Icon name="passkey" />Use a passkey
        </button>}
    </form>
  </AuthFrame>;
  return cancel ? <dialog ref={dialog} className="ph-dialog auth-dialog" aria-label="Confirm identity"
    onCancel={e => { e.preventDefault(); leave(true); }}>{content}</dialog> : content;
}
