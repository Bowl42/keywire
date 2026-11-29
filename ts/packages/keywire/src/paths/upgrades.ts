// One round per Node at a time; failed or declined upgrades leave its live
// connection alone. Browser events use this same scheduler as the timer.
// The first round comes soon after the connection, the rest every 30 s.
export function probePaths(round: (signal: AbortSignal) => Promise<void>): {
  run: () => void;
  stop: () => void;
} {
  let stopped = false;
  let attempt: AbortController | undefined;
  let timer: ReturnType<typeof setTimeout>;
  const schedule = (after = 30_000) => {
    timer = setTimeout(run, after * (0.9 + Math.random() * 0.2));
  };
  const run = () => {
    if (stopped || attempt) return;
    clearTimeout(timer);
    const current = new AbortController();
    attempt = current;
    void round(current.signal)
      .catch(() => {})
      .finally(() => {
        attempt = undefined;
        if (!stopped) schedule();
      });
  };
  const stop = () => {
    stopped = true;
    clearTimeout(timer);
    attempt?.abort();
  };
  schedule(2_000);
  return { run, stop };
}

// NetworkEvents are where a page hears its network may have changed: it came
// back online, was shown again or brought back from the browser's cache, or
// its connection changed.
export interface NetworkEvents {
  window?: EventTarget;
  document?: EventTarget & { visibilityState: string };
  connection?: EventTarget;
}

const pageEvents = (): NetworkEvents => ({
  ...(typeof window !== "undefined" && { window }),
  ...(typeof document !== "undefined" && { document }),
  ...(typeof navigator !== "undefined" && {
    connection: (navigator as Navigator & { connection?: EventTarget }).connection,
  }),
});

export function watchNetwork(check: () => void, events: NetworkEvents = pageEvents()): () => void {
  const { window: page, document: doc, connection } = events;
  const visible = () => {
    if (doc?.visibilityState === "visible") check();
  };
  page?.addEventListener("online", check);
  // A page brought back from the browser's cache changes no visibility.
  page?.addEventListener("pageshow", check);
  doc?.addEventListener("visibilitychange", visible);
  connection?.addEventListener("change", check);
  return () => {
    page?.removeEventListener("online", check);
    page?.removeEventListener("pageshow", check);
    doc?.removeEventListener("visibilitychange", visible);
    connection?.removeEventListener("change", check);
  };
}
