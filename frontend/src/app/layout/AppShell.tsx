import { useEffect, useState, type ReactNode } from "react";
import { useLocation } from "react-router-dom";

import type { HealthResponse } from "@/lib/api/system";
import { cn } from "@/lib/utils";

import { CommandPalette } from "./CommandPalette";
import { NotificationDrawer } from "./NotificationDrawer";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";

export interface AppShellProps {
  children: ReactNode;
  health: HealthResponse | null;
  healthLoading: boolean;
  healthError: string | null;
  onRefreshHealth: () => void;
}

export function AppShell({
  children,
  health,
  healthLoading,
  healthError,
  onRefreshHealth,
}: AppShellProps) {
  const location = useLocation();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  return (
    <div className="min-h-screen bg-canvas text-text-primary">
      <Sidebar
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div
        className={cn("aegis-grid-backdrop flex min-h-screen flex-col lg:ml-[240px]")}
      >
        <TopBar
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onToggleNotifications={() => setNotificationsOpen((prev) => !prev)}
          onOpenCommandPalette={() => setCommandOpen(true)}
          onRefreshHealth={onRefreshHealth}
          health={health}
          isLoading={healthLoading}
          error={healthError}
        />

        <NotificationDrawer
          open={notificationsOpen}
          onClose={() => setNotificationsOpen(false)}
          health={health}
          error={healthError}
        />

        <CommandPalette open={commandOpen} onClose={() => setCommandOpen(false)} />

        <main className="mx-auto w-full max-w-[1600px] flex-1 px-4 py-5 sm:px-6 lg:px-8 lg:py-6">
          <div key={location.pathname} className="aegis-page-transition">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
