import { useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../api";

/**
 * Shared generation-guarded, unmount-safe async task runner (Invariant I30).
 * Ensures overlapping requests for the same task key never overwrite newer
 * results or prematurely clear another in-flight request's loading indicator.
 */
export function useAsyncTasks(onNotify?: (msg: string) => void) {
  const [loading, setLoading] = useState<Record<string, boolean>>({});
  const tokensRef = useRef<Map<string, symbol>>(new Map());
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const tokens = tokensRef.current;
    return () => {
      mountedRef.current = false;
      tokens.clear();
    };
  }, []);

  const runTask = useCallback(
    async <T,>(
      key: string,
      fn: () => Promise<T>,
      onSuccess?: (res: T) => void,
    ): Promise<T | null> => {
      const token = Symbol(key);
      tokensRef.current.set(key, token);
      if (mountedRef.current) {
        setLoading(prev => (prev[key] ? prev : { ...prev, [key]: true }));
      }
      try {
        const res = await fn();
        if (mountedRef.current && tokensRef.current.get(key) === token) {
          onSuccess?.(res);
          return res;
        }
        return null;
      } catch (e) {
        if (mountedRef.current && tokensRef.current.get(key) === token) {
          onNotify?.(formatError(e));
        }
        return null;
      } finally {
        if (mountedRef.current && tokensRef.current.get(key) === token) {
          setLoading(prev => (prev[key] ? { ...prev, [key]: false } : prev));
        }
      }
    },
    [onNotify],
  );

  return { loading, runTask };
}
