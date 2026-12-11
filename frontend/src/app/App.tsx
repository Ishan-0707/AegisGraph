import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { AppShell } from "@/app/layout/AppShell";
import { PLATFORM_NAV_ITEMS } from "@/app/navigation";
import { ErrorBoundary } from "@/design-system/components";
import { FoundationDashboardPage } from "@/features/dashboard/FoundationDashboardPage";
import { FutureModulePlaceholderPage } from "@/features/system/FutureModulePlaceholderPage";
import { SystemHealthPage } from "@/features/system/SystemHealthPage";
import { useSystemHealth } from "@/features/system/useSystemHealth";

export function AppRoutes() {
  const telemetry = useSystemHealth();
  const futureModules = PLATFORM_NAV_ITEMS.filter((item) => !item.implemented);

  return (
    <AppShell
      health={telemetry.health}
      healthLoading={telemetry.isLoading}
      healthError={telemetry.error}
      onRefreshHealth={() => void telemetry.refresh()}
    >
      <Routes>
        <Route path="/" element={<FoundationDashboardPage telemetry={telemetry} />} />
        <Route path="/system/health" element={<SystemHealthPage telemetry={telemetry} />} />
        {futureModules.map((mod) => (
          <Route
            key={mod.id}
            path={mod.path}
            element={<FutureModulePlaceholderPage module={mod} />}
          />
        ))}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppShell>
  );
}

export function App() {
  return (
    <ErrorBoundary>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </ErrorBoundary>
  );
}
