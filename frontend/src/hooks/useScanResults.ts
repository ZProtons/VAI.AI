import { useCallback, useEffect, useState } from "react";
import { getResults } from "../api/client";
import type { Results } from "../api/types";

/**
 * Loads and refreshes the REST results for a scan.
 * Re-polls while the scan is running, then settles once completed.
 */
export function useScanResults(
  scanId: string | null,
  autoRefresh = true
): { data: Results | null; loading: boolean; refetch: () => void } {
  const [data, setData] = useState<Results | null>(null);
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);

  const refetch = useCallback(() => setTick((t) => t + 1), []);

  useEffect(() => {
    if (!scanId) {
      setData(null);
      return;
    }
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;

    const load = async () => {
      setLoading(true);
      try {
        const res = await getResults(scanId);
        if (!cancelled) setData(res);
      } catch {
        /* ignore transient errors */
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    load();
    if (autoRefresh) {
      timer = setInterval(load, 2500);
    }
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [scanId, autoRefresh, tick]);

  return { data, loading, refetch };
}
