"use client";

import { useEffect, useState } from "react";

/**
 * Polls a fetcher on an interval, with the abort plumbing done once.
 *
 * Device and finding lists are polled rather than streamed: they change slowly,
 * and a second SSE connection per tab would cost more than it saves.
 */
export function usePolled<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  intervalMs = 3000,
): { data: T | null; error: string | null } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    const controller = new AbortController();

    const tick = async () => {
      try {
        const next = await fetcher(controller.signal);
        if (live) {
          setData(next);
          setError(null);
        }
      } catch (e) {
        if (live && !controller.signal.aborted) {
          setError(e instanceof Error ? e.message : String(e));
        }
      }
    };

    void tick();
    const id = setInterval(() => void tick(), intervalMs);
    return () => {
      live = false;
      controller.abort();
      clearInterval(id);
    };
  }, [fetcher, intervalMs]);

  return { data, error };
}
