import { useEffect, useRef } from "react";

export function useLive(pull: (signal: AbortSignal) => Promise<unknown>, enabled = true, key?: string) {
  const latest = useRef(pull);
  latest.current = pull;
  useEffect(() => {
    if (!enabled) return;
    let running: AbortController | undefined;
    let timer: number | undefined;
    let disposed = false;
    const tick = async () => {
      if (disposed || document.hidden || running) return;
      const request = new AbortController();
      running = request;
      try {
        await latest.current(request.signal);
      } catch (error) {
        if (!request.signal.aborted) console.error(error);
      } finally {
        running = undefined;
        if (!disposed && !document.hidden) {
          timer = window.setTimeout(tick, request.signal.aborted ? 0 : 3000);
        }
      }
    };
    const visibility = () => {
      window.clearTimeout(timer);
      if (document.hidden) running?.abort();
      else void tick();
    };
    document.addEventListener("visibilitychange", visibility);
    void tick();
    return () => {
      disposed = true;
      window.clearTimeout(timer);
      running?.abort();
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [enabled, key]);
}

export function useLiveEvents(
  url: string,
  event: string,
  onMessage: (raw: string) => void,
  onState?: (connected: boolean) => void,
  onGap?: () => void,
) {
  const handler = useRef(onMessage);
  const state = useRef(onState);
  const gap = useRef(onGap);
  handler.current = onMessage;
  state.current = onState;
  gap.current = onGap;
  useEffect(() => {
    let source: EventSource | undefined;
    const stop = () => {
      source?.close();
      source = undefined;
    };
    const sync = () => {
      if (!url || document.hidden) {
        stop();
        return;
      }
      if (source) return;
      source = new EventSource(url);
      source.onopen = () => state.current?.(true);
      source.onerror = () => state.current?.(false);
      source.addEventListener(event, (message) => handler.current((message as MessageEvent<string>).data));
      source.addEventListener("gap", () => gap.current?.());
    };
    document.addEventListener("visibilitychange", sync);
    if (url) sync();
    return () => {
      stop();
      document.removeEventListener("visibilitychange", sync);
    };
  }, [url, event]);
}
