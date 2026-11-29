"use client";

import { useCallback, useEffect, useRef, useState } from "react";

/** Load once, then reload every `ms` while `shouldPoll(data)` is true. */
export function usePoll<T>(load: () => Promise<T>, shouldPoll: (data: T) => boolean, ms = 2500) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loadRef = useRef(load);
  const pollRef = useRef(shouldPoll);
  loadRef.current = load;
  pollRef.current = shouldPoll;

  const refresh = useCallback(async () => {
    try {
      const next = await loadRef.current();
      setData(next);
      setError(null);
      return next;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
      return null;
    }
  }, []);

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let active = true;
    const tick = async () => {
      const next = await refresh();
      if (active && next !== null && pollRef.current(next)) timer = setTimeout(tick, ms);
    };
    tick();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [refresh, ms]);

  return { data, error, refresh, setData };
}
