import { useCallback, useEffect, useState } from "react";

export interface Loaded<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  reload: () => void;
}

interface State<T> {
  key: string;
  data: T | null;
  error: string | null;
}

/** Load `fn` whenever `key` changes; while `shouldPoll(data)` is true, reload every 1.5 s. */
export function useLoad<T>(fn: () => Promise<T>, key: string, shouldPoll?: (data: T) => boolean): Loaded<T> {
  const [state, setState] = useState<State<T> | null>(null);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  const current = state && state.key === key ? state : null; // results of an older key are never shown
  const polling = current?.data != null && shouldPoll?.(current.data) === true;

  useEffect(() => {
    let cancelled = false;
    fn().then(
      (data) => {
        if (!cancelled) setState({ key, data, error: null });
      },
      (e: Error) => {
        if (!cancelled) setState((s) => ({ key, data: s && s.key === key ? s.data : null, error: e.message }));
      },
    );
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick]);

  useEffect(() => {
    if (!polling) return;
    const timer = setInterval(reload, 1500);
    return () => clearInterval(timer);
  }, [polling, reload]);

  return { data: current?.data ?? null, error: current?.error ?? null, loading: current === null, reload };
}
