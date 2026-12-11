import { useCallback, useEffect, useState } from "react";

import {
  fetchLiveHealth,
  fetchSystemInfo,
  type HealthResponse,
  type SystemInfoResponse,
} from "@/lib/api/system";

export interface SystemTelemetryState {
  health: HealthResponse | null;
  systemInfo: SystemInfoResponse | null;
  isLoading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
}

export function useSystemHealth(): SystemTelemetryState {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [systemInfo, setSystemInfo] = useState<SystemInfoResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const [liveHealth, info] = await Promise.all([
        fetchLiveHealth(),
        fetchSystemInfo(),
      ]);
      setHealth(liveHealth);
      setSystemInfo(info);
    } catch (err) {
      setHealth(null);
      setSystemInfo(null);
      setError(err instanceof Error ? err.message : "Failed to connect to backend API.");
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { health, systemInfo, isLoading, error, refresh };
}
