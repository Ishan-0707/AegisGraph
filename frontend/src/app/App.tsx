import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { AppShell } from "@/app/layout/AppShell";
import { PLATFORM_NAV_ITEMS } from "@/app/navigation";
import { ErrorBoundary } from "@/design-system/components";
import { AiAnalystPage } from "@/features/analyst/AiAnalystPage";
import { AssetDetailPage } from "@/features/assets/AssetDetailPage";
import { AssetsPage } from "@/features/assets/AssetsPage";
import { AttackPathDetailPage } from "@/features/attackPaths/AttackPathDetailPage";
import { AttackPathsPage } from "@/features/attackPaths/AttackPathsPage";
import { AuditLogsPage } from "@/features/audit/AuditLogsPage";
import { AuthProvider } from "@/features/auth/AuthContext";
import { LoginPage } from "@/features/auth/LoginPage";
import { ProtectedRoute } from "@/features/auth/ProtectedRoute";
import { RegisterPage } from "@/features/auth/RegisterPage";
import { FoundationDashboardPage } from "@/features/dashboard/FoundationDashboardPage";
import { EvidencePage } from "@/features/evidence/EvidencePage";
import { FindingDetailPage } from "@/features/findings/FindingDetailPage";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { GraphExplorerPage } from "@/features/graph/GraphExplorerPage";
import { ThreatIntelligencePage } from "@/features/intelligence/ThreatIntelligencePage";
import { InvestigationDetailPage } from "@/features/investigations/InvestigationDetailPage";
import { InvestigationsPage } from "@/features/investigations/InvestigationsPage";
import { DetectionDetailPage } from "@/features/mlAnalytics/DetectionDetailPage";
import { MlAnalyticsPage } from "@/features/mlAnalytics/MlAnalyticsPage";
import { ReportsPage } from "@/features/reports/ReportsPage";
import { ScansPage } from "@/features/scans/ScansPage";
import { SimulationsPage } from "@/features/simulations/SimulationsPage";
import { FutureModulePlaceholderPage } from "@/features/system/FutureModulePlaceholderPage";
import { SystemHealthPage } from "@/features/system/SystemHealthPage";
import { useSystemHealth } from "@/features/system/useSystemHealth";
import { VulnerabilitiesPage } from "@/features/vulnerabilities/VulnerabilitiesPage";
import { VulnerabilityDetailPage } from "@/features/vulnerabilities/VulnerabilityDetailPage";
import { WorkspaceMembersPage } from "@/features/workspaces/WorkspaceMembersPage";
import { WorkspaceSettingsPage } from "@/features/workspaces/WorkspaceSettingsPage";
import { WorkspacesPage } from "@/features/workspaces/WorkspacesPage";

function ProtectedShellRoutes() {
  const telemetry = useSystemHealth();
  const futureModules = PLATFORM_NAV_ITEMS.filter((item) => !item.implemented);

  return (
    <ProtectedRoute>
      <AppShell
        health={telemetry.health}
        healthLoading={telemetry.isLoading}
        healthError={telemetry.error}
        onRefreshHealth={() => void telemetry.refresh()}
      >
        <Routes>
          <Route path="/" element={<FoundationDashboardPage telemetry={telemetry} />} />
          <Route path="/system/health" element={<SystemHealthPage telemetry={telemetry} />} />
          <Route path="/assets" element={<AssetsPage />} />
          <Route path="/assets/:assetId" element={<AssetDetailPage />} />
          <Route path="/workspaces" element={<WorkspacesPage />} />
          <Route path="/workspaces/members" element={<WorkspaceMembersPage />} />
          <Route path="/workspaces/settings" element={<WorkspaceSettingsPage />} />
          <Route path="/audit-logs" element={<AuditLogsPage />} />
          <Route path="/scans" element={<ScansPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/findings/:findingId" element={<FindingDetailPage />} />
          <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="/vulnerabilities/:vulnId" element={<VulnerabilityDetailPage />} />
          <Route path="/graph" element={<GraphExplorerPage />} />
          <Route path="/attack-paths" element={<AttackPathsPage />} />
          <Route path="/attack-paths/:pathId" element={<AttackPathDetailPage />} />
          <Route path="/ml-analytics" element={<MlAnalyticsPage />} />
          <Route path="/ml-analytics/:detectionId" element={<DetectionDetailPage />} />
          <Route path="/intelligence" element={<ThreatIntelligencePage />} />
          <Route path="/analyst" element={<AiAnalystPage />} />
          <Route path="/simulations" element={<SimulationsPage />} />
          <Route path="/investigations" element={<InvestigationsPage />} />
          <Route path="/investigations/:investigationId" element={<InvestigationDetailPage />} />
          <Route path="/evidence" element={<EvidencePage />} />
          <Route path="/reports" element={<ReportsPage />} />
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
    </ProtectedRoute>
  );
}

export function App() {
  return (
    <ErrorBoundary>
      <BrowserRouter>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/*" element={<ProtectedShellRoutes />} />
          </Routes>
        </AuthProvider>
      </BrowserRouter>
    </ErrorBoundary>
  );
}
