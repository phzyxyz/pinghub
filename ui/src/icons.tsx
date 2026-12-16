import { useState } from "react";
import type { ComponentPropsWithoutRef } from "react";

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
  eyeOff: <path d="m2.5 2.5 15 15M4 6.7 2 10s3 5.5 8 5.5q1.7 0 3.1-.6M7 5.1Q8.4 4.5 10 4.5c5 0 8 5.5 8 5.5l-2 2.8M8.2 8.2a2.55 2.55 0 0 0 3.6 3.6" />,
  passkey: <><circle cx="7" cy="6" r="3.3"/><path d="M1.5 17v-.6a5.6 5 0 0 1 9.3-3.8M15.5 12.5V18m0-2h1.8"/><circle cx="15.5" cy="10" r="2.5"/></>,
  eye: <>
    <path d="M2 10s3-5.5 8-5.5S18 10 18 10s-3 5.5-8 5.5S2 10 2 10z" />
    <circle cx="10" cy="10" r="2.4" />
  </>,
  alert: <>
    <path d="M10 3 2.5 16.5h15z" />
    <path d="M10 8v4M10 14.4h.01" />
  </>,
  close: <path d="M5 5l10 10M15 5 5 15" />,
  back: <path d="M16 10H4m5-5-5 5 5 5" />,
  next: <path d="m8 5 5 5-5 5" />,
  down: <path d="m5 8 5 5 5-5" />,
  add: <path d="M10 4v12M4 10h12" />,
  edit: <path d="m12.5 4.5 3 3M4 16l3.5-.7L16 6.8a1.6 1.6 0 0 0 0-2.3l-.5-.5a1.6 1.6 0 0 0-2.3 0l-8.5 8.5z" />,
  history: <path d="M3 9a7 7 0 1 1 1.5 5.3M3 5v4h4m3-3v4l3 1.5" />,
  refresh: <path d="M16.5 7.8A6.8 6.8 0 0 0 4.7 5.3L3 7m0-4v4h4m-3.5 5.2a6.8 6.8 0 0 0 11.8 2.5L17 13m0 4v-4h-4" />,
  stop: <rect x="5" y="5" width="10" height="10" rx="1" />,
  log: <path d="M5 3.5h8.5L16 6v10.5H5zM8 8h5m-5 3h5m-5 3h3" />,
  trash: <path d="M3.5 5.5h13M7 5.5V3.8h6v1.7M5.5 5.5l.8 10.7h7.4l.8-10.7M8.5 8.5v4.5m3-4.5v4.5" />,
  save: <path d="M4 3.5h10l2 2v11H4zM7 3.5v5h6v-5m-6 13v-4h6v4" />,
  copy: <path d="M7 7h9v9H7zM13 7V4H4v9h3" />,
  download: <path d="M10 3.5v9m-3.5-3.5 3.5 3.5L13.5 9M4 14v2.5h12V14" />,
  image: <path d="M3.5 4.5h13v11h-13zM4 13l4-4 3 3 2-2 3 3M12.5 8h.01" />,
  box: <path d="m3.8 7 6.2-3.4L16.2 7v6L10 16.4 3.8 13zM4 7l6 3.4L16 7m-6 3.4v6" />,
  database: <path d="M4 5.7c0-3 12-3 12 0v8.6c0 3-12 3-12 0zm0 .2c0 3 12 3 12 0m-12 4c0 3 12 3 12 0" />,
  terminal: <path d="M3 4.5h14v11H3zM6 8l2.3 2L6 12m4 0h4" />,
  sun: <><circle cx="10" cy="10" r="3.3" /><path d="M10 2.7v2m0 10.6v2M2.7 10h2m10.6 0h2M5 5l1.4 1.4m7.2 7.2L15 15m0-10-1.4 1.4m-7.2 7.2L5 15" /></>,
  moon: <path d="M15.8 11.3a6.5 6.5 0 0 1-7.1-7.1 6.2 6.2 0 1 0 7.1 7.1z" />,
  signOut: <path d="M9 4H4v12h5M8 10h9m-3.3-3.3L17 10l-3.3 3.3" />,
  more: <path d="M4.5 10h.1m5.4 0h.1m5.4 0h.1" strokeWidth="2.3" />,
  clock: <><circle cx="10" cy="10" r="6.5" /><path d="M10 6v4l2.6 1.5" /></>,
} as const;

export type IconName = keyof typeof ICONS;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 20 20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" strokeLinejoin="round">
      {ICONS[name]}
    </svg>
  );
}

export function IconButton({ icon, label, className = "", type = "button", ...props }:
  Omit<ComponentPropsWithoutRef<"button">, "aria-label" | "children"> & { icon: IconName; label: string }) {
  return <button {...props} type={type} className={("tool-button " + className).trim()} aria-label={label} title={label}>
    <Icon name={icon} />
  </button>;
}

export function ThemeSwitch() {
  const [theme, setTheme] = useState(document.documentElement.dataset.theme === "aurora" ? "aurora" : "clean");
  const dark = theme === "aurora";
  const next = dark ? "clean" : "aurora";
  return <IconButton icon={dark ? "sun" : "moon"}
    label={dark ? "Switch to light theme" : "Switch to dark theme"}
    onClick={() => {
      document.documentElement.dataset.theme = next;
      localStorage.setItem("pinghub-theme", next);
      setTheme(next);
    }} />;
}
