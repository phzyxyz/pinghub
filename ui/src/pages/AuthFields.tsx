import { useEffect, useId, useState, type ComponentProps, type ReactNode } from "react";
import { Icon, IconButton, ThemeSwitch } from "../icons";
import "./auth.css";

function Traces() {
  return <svg className="auth-traces" viewBox="0 0 600 440" fill="none" aria-hidden="true">
    {Array.from({ length: 14 }, (_, i) => {
      const x = 75 + i * 17, y = 185 + i * 13;
      return <g key={i} stroke={i === 3 || i === 9 ? "var(--copper-2)" : "var(--faint)"}>
        <path opacity={i === 3 ? .38 : i === 9 ? .19 : .085}
          d={`M-5 ${y} H${x}q10 0 18 -8l93 -93q8 -8 18 -8H640`} />
        {[0, 3, 7, 9, 13].includes(i) &&
          <circle cx={x + 18} cy={y - 8} r="3" fill="var(--bg)" opacity=".6" />}
      </g>;
    })}
  </svg>;
}

export function AuthFrame({ children, size = "", close }: {
  children: ReactNode; size?: "" | "owner" | "wide"; close?: () => void;
}) {
  const card = <div className={`auth-card ${size}`}>
    <header className="auth-brand">
      <strong><span className="brand-glyph" aria-hidden="true" />Pinghub</strong>
      {close ? <IconButton icon="close" label="Cancel" onClick={close} /> : <ThemeSwitch />}
    </header>
    {children}
  </div>;
  return close ? card : <main className="login auth-page"><Traces /><Traces />{card}</main>;
}

export function SecretField({ label, ...props }: ComponentProps<"input"> & { label: string }) {
  const [visible, show] = useState(false);
  const id = useId();
  useEffect(() => {
    if (!visible) return;
    const hide = () => show(false);
    document.addEventListener("visibilitychange", hide);
    return () => document.removeEventListener("visibilitychange", hide);
  }, [visible]);
  return <div className="auth-field">
    <label htmlFor={id}>{label}</label>
    <div className="auth-secret">
      <input id={id} {...props} type={visible ? "text" : "password"} required
        spellCheck={false} autoCapitalize="none" autoCorrect="off" />
      <IconButton icon={visible ? "eyeOff" : "eye"}
        label={(visible ? "Hide " : "Show ") + label.toLowerCase()}
        aria-controls={id} onClick={() => show(!visible)} />
    </div>
  </div>;
}

// One real text input keeps autofill, paste, selection and screen reader
// navigation native. The six decorative slots mirror its value and selection.
export function CodeInput({ autoFocus = false, label = "Six-digit code" }: {
  autoFocus?: boolean; label?: string;
}) {
  const [digits, setDigits] = useState("");
  const [[start, end], select] = useState([0, 0]);
  function sync(field: HTMLInputElement) {
    select([field.selectionStart ?? 0, field.selectionEnd ?? 0]);
  }
  return <div className="auth-slots">
    {Array.from({ length: 6 }, (_, i) =>
      <span key={i} aria-hidden="true" data-filled={!!digits[i]}
        data-active={i === Math.min(start, 5) && start === end}
        data-selected={i >= start && i < end}>{digits[i]}</span>)}
    <input name="otp" aria-label={label} autoFocus={autoFocus} required pattern="[0-9]{6}"
      title="Enter all six digits." inputMode="numeric" autoComplete="one-time-code"
      value={digits}
      onPaste={event => {
        // Let the browser insert a complete paste over any partial entry.
        if (/^\d{6}$/.test(event.clipboardData.getData("text").replace(/[\s-]/g, ""))) {
          event.currentTarget.select();
        }
      }}
      onChange={({ currentTarget: field }) => {
        const cleaned = field.value.replace(/[\s-]/g, "");
        if (!/^\d{0,6}$/.test(cleaned)) {
          field.value = digits;
        } else {
          if (field.value !== cleaned) field.value = cleaned;
          setDigits(cleaned);
        }
        sync(field);
      }}
      onKeyDown={e => {
        if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
        if (e.key === "Home" || e.key === "End") {
          e.preventDefault();
          const position = e.key === "Home" ? 0 : digits.length;
          e.currentTarget.setSelectionRange(position, position);
          sync(e.currentTarget);
        }
      }}
      onSelect={e => sync(e.currentTarget)} onFocus={e => sync(e.currentTarget)}
      onClick={e => {
        if (!e.detail) return;
        const field = e.currentTarget;
        const cells = field.parentElement!.querySelectorAll("span");
        const index = Array.from(cells).findIndex(cell => cell.getBoundingClientRect().right >= e.clientX);
        const position = index < 0 ? digits.length : Math.min(index, digits.length);
        field.setSelectionRange(position, position + 1);
        sync(field);
      }} />
  </div>;
}

export function Continue({ busy, children }: { busy: boolean; children: ReactNode }) {
  return <button className="auth-primary" type="submit" disabled={busy}>
    {busy ? "Checking…" : children}<Icon name="arrowRight" />
  </button>;
}
