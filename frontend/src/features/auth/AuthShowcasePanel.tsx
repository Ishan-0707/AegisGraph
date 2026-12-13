import { Activity, Bot, GitBranch, ShieldCheck } from "lucide-react";

import { BrandMark } from "@/design-system/components";

const CAPABILITIES = [
  {
    icon: GitBranch,
    title: "Multi-Hop Attack Path Engine",
    detail: "Bounded NetworkX exploit chaining with chokepoint scoring across assets & identities.",
  },
  {
    icon: Activity,
    title: "Dual-Framework ML/DL Behavioral Detection",
    detail: "Scikit-learn anomaly scoring + CPU PyTorch autoencoders trained chronologically.",
  },
  {
    icon: Bot,
    title: "pgvector Grounded AI Security Analyst",
    detail: "Citation-audited RAG investigations across NVD, CISA KEV, EPSS, and ATT&CK feeds.",
  },
];

export function AuthShowcasePanel() {
  return (
    <div className="relative hidden flex-col justify-between overflow-hidden border-r border-border-subtle bg-[#0d1511] p-12 xl:p-14 lg:flex">
      <div className="absolute inset-0 opacity-[0.3]" aria-hidden="true" style={{ backgroundImage: "linear-gradient(rgba(67,200,148,.08) 1px, transparent 1px), linear-gradient(90deg,rgba(67,200,148,.08) 1px,transparent 1px)", backgroundSize: "32px 32px" }} />
      <div className="pointer-events-none absolute -right-36 top-1/4 h-96 w-96 rounded-full bg-emerald-400/[0.06] blur-3xl" />

      <div className="relative z-10 flex items-center gap-3">
        <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-emerald-300/20 bg-emerald-400/10 text-emerald-300">
          <BrandMark className="h-6 w-6" />
        </div>
        <div>
          <div className="font-display text-lg font-bold tracking-tight text-text-primary">AegisGraph</div>
          <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-text-muted">
            Cybersecurity Intelligence Platform
          </div>
        </div>
      </div>

      <div className="relative z-10 my-10 space-y-6">
        <div className="space-y-3">
          <span className="inline-flex items-center gap-2 rounded-full border border-emerald-300/20 bg-emerald-400/[0.06] px-3 py-1 text-[10px] font-semibold uppercase tracking-widest text-emerald-200">
            Evidence-Grounded Security Graph
          </span>
          <h2 className="max-w-lg font-display text-4xl font-semibold leading-[1.08] tracking-[-0.03em] text-text-primary">
            Map exposure chains from edge ingress to crown jewels.
          </h2>
          <p className="max-w-md text-sm leading-relaxed text-text-muted">
            Unify Semgrep, OSV-Scanner, and Trivy assessments with NVD, CISA KEV, FIRST EPSS,
            behavioral ML analytics, non-destructive what-if simulations, and audited case reports.
          </p>
        </div>

        <div className="space-y-3">
          {CAPABILITIES.map((cap) => {
            const Icon = cap.icon;
            return (
              <div
                key={cap.title}
                className="flex items-start gap-3 rounded-lg border border-white/[0.06] bg-white/[0.025] p-3.5"
              >
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-accent-primary/30 bg-accent-primary/10 text-accent-primary">
                  <Icon className="h-4 w-4" />
                </span>
                <div>
                  <div className="text-xs font-semibold text-text-primary">{cap.title}</div>
                  <div className="mt-0.5 text-xs text-text-muted">{cap.detail}</div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      <div className="relative z-10 flex items-center gap-2 border-t border-border-subtle pt-4 font-mono text-[11px] text-text-muted">
        <ShieldCheck className="h-4 w-4 text-status-healthy" />
        <span>Argon2id · Memory-only JWT · Workspace-Isolated RBAC · Full Audit Trail</span>
      </div>
    </div>
  );
}
