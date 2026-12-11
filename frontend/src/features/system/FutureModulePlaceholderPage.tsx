import { ArrowLeft, Layers } from "lucide-react";
import { Link } from "react-router-dom";

import type { NavItem } from "@/app/navigation";
import { EmptyState, PageHeader, SurfaceCard } from "@/design-system/components";

export function FutureModulePlaceholderPage({ module }: { module: NavItem }) {
  return (
    <div>
      <PageHeader
        title={module.label}
        description={module.summary}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: module.label },
        ]}
        badge={{ label: `Scheduled · Phase ${module.phase}`, tone: "neutral" }}
      />

      <SurfaceCard>
        <EmptyState
          icon={<Layers className="h-4 w-4" />}
          title={`${module.label} Is Not Yet Implemented`}
          description={`This capability is scoped to Phase ${module.phase} of the AegisGraph implementation roadmap. During Phase 1 (Project Foundation & Design System), only platform connectivity, core layout, and runtime diagnostics are active.`}
          action={
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 rounded-md border border-border-strong bg-elevated px-3 py-1.5 text-xs font-medium text-text-primary transition-colors hover:bg-interactive"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Return to Foundation Preview
            </Link>
          }
        />
      </SurfaceCard>
    </div>
  );
}
