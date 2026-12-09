import { useId, useRef, useState, type CSSProperties, type FocusEvent, type KeyboardEvent, type ReactNode } from "react";

import { Icon, type IconName } from "./icons";

/** A "?" beside a label that explains the field on hover, focus, or tap. */
export function Help({ children, label = "What is this?" }: { children: ReactNode; label?: string }) {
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
        aria-label={label}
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
      const handoff = index === current && state === "complete" && next?.state === "upcoming";
      const detail = state === "complete" ? "Ready" : state === "invalid" ? "Needs input" : state === "active" ? "In progress" : "Pending";
      const content = <>
        <span className="step-node" aria-hidden="true">
          {state === "complete" ? <Icon name="check" /> : state === "invalid" ? <Icon name="alert" /> : index + 1}
        </span>
        <span className="step-label">{label}</span>
        <span className="step-detail">{detail}</span>
      </>;
      return <li key={label} className="step" data-state={state} aria-current={index === current ? "step" : undefined}>
        {next && <svg className="step-link" data-state={handoff ? "handoff" : state === "complete" ? next.state : "upcoming"}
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
