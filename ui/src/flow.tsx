import { useId, useRef, useState, type CSSProperties, type FocusEvent, type KeyboardEvent, type ReactNode } from "react";

// Line icons drawn on the same 20 by 20 grid as the instrument icons on the
// System page: 1.25 stroke, rounded caps.
const ICONS = {
  check: <path d="M4.5 10.5l3.5 3.5 7.5-8" />,
  help: <>
    <circle cx="10" cy="10" r="7.25" />
    <path d="M7.9 7.9a2.2 2.2 0 1 1 3.1 2c-.6.3-.9.7-.9 1.4v.3" />
    <path d="M10 14.1h.01" />
  </>,
  folder: <path d="M3 5.5a1 1 0 0 1 1-1h3.6l1.7 2H16a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z" />,
  branch: <>
    <path d="M6 5.4v9.2M14 6.4c0 2.3-1.7 3.3-4 4S6.5 12 6.2 14" />
    <circle cx="6" cy="3.6" r="1.7" />
    <circle cx="6" cy="16.4" r="1.7" />
    <circle cx="14" cy="4.6" r="1.7" />
  </>,
  rocket: <>
    <path d="M10 2.6c2.5 1.3 3.9 3.7 3.9 6.8v3.3l-1.9 2.4H8l-1.9-2.4V9.4c0-3.1 1.4-5.5 3.9-6.8z" />
    <circle cx="10" cy="8.4" r="1.4" />
    <path d="M8 14.9 6.6 17.6l2.5-.9M12 14.9l1.4 2.7-2.5-.9" />
  </>,
  arrowUp: <path d="M10 16V4.5M5.5 9 10 4.5 14.5 9" />,
  arrowRight: <path d="M3.5 10h13M11.5 5 16.5 10l-5 5" />,
  pause: <path d="M7 4.5v11M13 4.5v11" />,
  play: <path d="M6.5 4.5v11l9-5.5z" />,
  tag: <>
    <path d="M3 9.2V4a1 1 0 0 1 1-1h5.2a1 1 0 0 1 .7.3l7 7a1 1 0 0 1 0 1.4l-5.2 5.2a1 1 0 0 1-1.4 0l-7-7a1 1 0 0 1-.3-.7z" />
    <path d="M7 7h.01" />
  </>,
  eye: <>
    <path d="M2 10s3-5.5 8-5.5S18 10 18 10s-3 5.5-8 5.5S2 10 2 10z" />
    <circle cx="10" cy="10" r="2.4" />
  </>,
  alert: <>
    <path d="M10 3 2.5 16.5h15z" />
    <path d="M10 8v4M10 14.4h.01" />
  </>,
  close: <path d="M5 5l10 10M15 5 5 15" />,
} as const;

export type IconName = keyof typeof ICONS;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 20 20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" strokeLinejoin="round">
      {ICONS[name]}
    </svg>
  );
}

/** A "?" beside a label that explains the field on hover, focus, or tap. */
export function Help({ children }: { children: ReactNode }) {
  const id = useId();
  const button = useRef<HTMLButtonElement>(null);
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [pinned, setPinned] = useState(false);
  // Escape hides the tip until the pointer or focus returns (WCAG 1.4.13).
  const [dismissed, setDismissed] = useState(false);
  const open = (hovered || focused || pinned) && !dismissed;
  const leave = () => {
    setHovered(false);
    setDismissed(false);
  };
  const blur = (event: FocusEvent<HTMLSpanElement>) => {
    if (!event.currentTarget.contains(event.relatedTarget)) {
      setFocused(false);
      setDismissed(false);
    }
  };
  return (
    <span
      className="help"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={leave}
      onFocus={() => setFocused(true)}
      onBlur={blur}
      onKeyDown={(event) => {
        if (event.key !== "Escape") return;
        event.preventDefault();
        setPinned(false);
        setDismissed(true);
      }}
    >
      <button
        ref={button}
        type="button"
        className="help-btn"
        aria-label="What is this?"
        aria-describedby={id}
        aria-expanded={open}
        onClick={() => {
          setPinned(!open);
          setDismissed(false);
        }}
      >
        <Icon name="help" />
      </button>
      {open && (
        <span role="tooltip" id={id} className="help-tip">
          {children}
        </span>
      )}
    </span>
  );
}

/** Radio cards: one clear choice per card, arrow keys move between them. */
export function Choices<T extends string>({ label, options, value, onChange }: {
  label: string;
  options: { id: T; title: string; note: string; icon: IconName; disabled?: boolean }[];
  value: T;
  onChange: (id: T) => void;
}) {
  const enabled = options.filter((option) => !option.disabled);
  const arrows = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let next = index;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") next = (index + 1) % enabled.length;
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = (index - 1 + enabled.length) % enabled.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = enabled.length - 1;
    else return;
    event.preventDefault();
    onChange(enabled[next].id);
    event.currentTarget.parentElement?.querySelector<HTMLElement>(`[data-choice="${enabled[next].id}"]`)?.focus();
  };
  return (
    <div className="choices" role="radiogroup" aria-label={label}>
      {options.map((option) => {
        const checked = option.id === value;
        return (
          <button
            key={option.id}
            type="button"
            role="radio"
            aria-checked={checked}
            tabIndex={checked ? 0 : -1}
            disabled={option.disabled}
            data-choice={option.id}
            className="choice"
            onClick={() => onChange(option.id)}
            onKeyDown={(event) => arrows(event, enabled.findIndex((item) => item.id === option.id))}
          >
            <Icon name={option.icon} />
            <strong>{option.title}</strong>
            <span>{option.note}</span>
            {checked && <Icon name="check" />}
          </button>
        );
      })}
    </div>
  );
}

export type StepState = "complete" | "active" | "invalid" | "upcoming";

export function Stepper({ steps, current, onSelect }: {
  steps: { label: string; state: StepState; reachable: boolean }[];
  current: number;
  onSelect: (index: number) => void;
}) {
  return <ol className="stepper" style={{ "--steps": steps.length } as CSSProperties} aria-label="Pipeline setup steps">
    {steps.map(({ label, state, reachable }, index) => {
      const next = steps[index + 1];
      const detail = state === "complete" ? "Ready" : state === "invalid" ? "Needs attention" : state === "active" ? "In progress" : "Pending";
      const content = <>
        <span className="step-node" aria-hidden="true">
          {state === "complete" ? <Icon name="check" /> : state === "invalid" ? <Icon name="alert" /> : index + 1}
        </span>
        <span className="step-label">{label}</span>
        <span className="step-detail">{detail}</span>
      </>;
      return <li key={label} className="step" data-state={state} aria-current={index === current ? "step" : undefined}>
        {next && <svg className="step-link" data-state={state === "complete" ? next.state : "upcoming"}
          viewBox="0 0 100 9" preserveAspectRatio="none" aria-hidden="true">
          <path className="step-track" d="M0 4.5H100" vectorEffect="non-scaling-stroke" />
          <path className="step-pulse" d="M0 4.5H100" pathLength="100" vectorEffect="non-scaling-stroke" />
        </svg>}
        {reachable && index !== current
          ? <button type="button" className="step-back" onClick={() => onSelect(index)} aria-label={label + ", " + detail}>{content}</button>
          : <span className="step-readout">{content}</span>}
      </li>;
    })}
  </ol>;
}
