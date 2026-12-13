import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";
import type { VulnerabilityFinding } from "@/lib/api/vulnIntel";

const MOCK_SESSION = {
  access_token: "phase4-access-token",
  token_type: "bearer",
  expires_in: 900,
  user: {
    id: "u-owner",
    email: "owner@aegis.local",
    full_name: "Alex Owner",
    is_active: true,
    default_workspace_id: "ws-1",
    created_at: "2026-12-12T00:00:00Z",
  },
};

const MOCK_VULN: VulnerabilityFinding = {
  id: "v-log4j",
  workspace_id: "ws-1",
  asset_id: "a-1",
  asset_name: "public-api",
  asset_criticality: "critical",
  fingerprint: "abc123fingerprint456",
  title: "CVE-2021-44228: Apache Log4j2 JNDI RCE",
  description: "Remote code execution via JNDI lookup in Log4j2.",
  primary_scanner: "trivy",
  rule_id: "CVE-2021-44228",
  scanner_severity: "critical",
  file_path: "pom.xml",
  line_start: null,
  package_name: "log4j-core",
  package_version: "2.14.1",
  fixed_version: "2.17.1",
  cve_ids: ["CVE-2021-44228"],
  primary_cve_id: "CVE-2021-44228",
  cwe_ids: ["CWE-502"],
  remediation: "Upgrade log4j-core to 2.17.1",
  enrichment_status: "partial",
  cvss_score: 10.0,
  cvss_severity: "critical",
  cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
  epss_probability: 0.974,
  epss_percentile: 0.999,
  epss_score_date: "2026-12-11",
  is_kev: true,
  kev_date_added: "2021-12-10",
  kev_due_date: "2021-12-24",
  mitre_technique_ids: ["T1190"],
  enrichment_sources: {
    nvd: { status: "available", fetched_at: "2026-12-12T00:05:00Z" },
    epss: { status: "available", score_date: "2026-12-11" },
  },
  last_enriched_at: "2026-12-12T00:05:00Z",
  priority_score: 97.35,
  priority_level: "critical",
  priority_explanation: {
    formula_version: "v1.0",
    notice: "Derived AegisGraph priority score (0-100); not an official CVSS, EPSS, or CISA score.",
    factors: [
      {
        signal: "cisa_kev",
        weight_max: 20,
        points: 20,
        raw_value: true,
        reason: "Listed in CISA KEV catalog (active wild exploitation; does not prove local exploit).",
      },
    ],
    missing_signals: [],
  },
  triage_status: "new",
  assigned_to_user_id: null,
  assigned_to_email: null,
  remediation_notes: null,
  accepted_risk_justification: null,
  accepted_risk_expires_at: null,
  triaged_at: null,
  observation_count: 2,
  first_seen_at: "2026-12-12T00:00:00Z",
  last_seen_at: "2026-12-12T00:04:00Z",
  created_at: "2026-12-12T00:00:00Z",
  updated_at: "2026-12-12T00:05:00Z",
};

describe("Phase 4 Vulnerability & Threat Intelligence UI", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders dashboard metrics, explorer, partial outage notice, detail workbench, and triage update", async () => {
    let currentVuln = { ...MOCK_VULN };
    let historyList: unknown[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const method = (init?.method || "GET").toUpperCase();

      if (url.endsWith("/api/v1/auth/refresh")) {
        return Promise.resolve(
          new Response(JSON.stringify(MOCK_SESSION), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/api/v1/workspaces?include_archived")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "ws-1",
                name: "SecOps Prod",
                slug: "secops-prod",
                is_archived: false,
                my_role: "owner",
                is_default: true,
                member_count: 1,
                asset_count: 1,
              },
            ]),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/members")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "m-1",
                workspace_id: "ws-1",
                user_id: "u-owner",
                email: "owner@aegis.local",
                full_name: "Alex Owner",
                role: "owner",
              },
            ]),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/workspaces/ws-1/assets")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [{ id: "a-1", name: "public-api" }],
              total: 1,
              page: 1,
              page_size: 100,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/vulnerabilities/summary")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_vulnerabilities: 1,
              kev_count: 1,
              outstanding_triage_count: currentVuln.triage_status === "new" ? 1 : 0,
              by_priority: { critical: 1, high: 0, medium: 0, low: 0, unrated: 0 },
              by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
              by_triage_status: { new: 1, acknowledged: 0, in_progress: 0, resolved: 0, accepted_risk: 0, false_positive: 0 },
              by_enrichment_status: { pending: 0, enriched: 0, partial: 1, not_applicable: 0, unavailable: 0 },
              epss_distribution: { high_ge_0_7: 1, medium_0_3_to_0_7: 0, low_lt_0_3: 0, unavailable: 0 },
              latest_sync_run: {
                id: "sync-1",
                workspace_id: "ws-1",
                provider: "all",
                status: "partial",
                requested_cve_ids: ["CVE-2021-44228"],
                records_updated: 2,
                provider_statuses: {
                  nvd: { status: "ok", fetched: 1 },
                  attack: { status: "baseline_fallback", error: "STIX endpoint timeout" },
                },
                created_at: "2026-12-12T00:05:00Z",
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/vulnerabilities/v-log4j/triage") && method === "PATCH") {
        currentVuln = { ...currentVuln, triage_status: "accepted_risk", accepted_risk_justification: "WAF virtual patch enforced pending reboot" };
        historyList = [
          {
            id: "ev-1",
            vulnerability_id: "v-log4j",
            actor_email: "owner@aegis.local",
            event_type: "risk_acceptance",
            from_status: "new",
            to_status: "accepted_risk",
            comment: "WAF virtual patch enforced pending reboot",
            metadata_json: {},
            created_at: "2026-12-12T00:10:00Z",
          },
        ];
        return Promise.resolve(
          new Response(JSON.stringify(currentVuln), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/vulnerabilities/v-log4j")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              vulnerability: currentVuln,
              asset: { id: "a-1", name: "public-api", asset_type: "application", environment: "production", criticality: "critical" },
              cve_catalog: {
                cve_id: "CVE-2021-44228",
                description: "Apache Log4j2 JNDI lookup allows remote code execution.",
                cvss_v3_score: 10.0,
                cvss_v3_severity: "critical",
                cvss_v3_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                weakness_cwe_ids: ["CWE-502"],
                affected_cpes: ["cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"],
                reference_urls: ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
                source_status: "available",
                fetched_at: "2026-12-12T00:05:00Z",
              },
              kev_entry: {
                cve_id: "CVE-2021-44228",
                vulnerability_name: "Apache Log4j2 RCE",
                date_added: "2021-12-10",
                due_date: "2021-12-24",
                required_action: "Apply Log4j 2.17.1+",
                reference_urls: ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                fetched_at: "2026-12-12T00:05:00Z",
              },
              epss_score: {
                cve_id: "CVE-2021-44228",
                epss_probability: 0.974,
                epss_percentile: 0.999,
                score_date: "2026-12-11",
                fetched_at: "2026-12-12T00:05:00Z",
              },
              epss_history: [],
              attack_techniques: [
                {
                  technique_id: "T1190",
                  name: "Exploit Public-Facing Application",
                  tactic_names: ["initial-access"],
                  description: "Exploit public app",
                  reference_urls: ["https://attack.mitre.org/techniques/T1190/"],
                  mapping_source: "cwe_attack_crosswalk",
                  confidence_basis: "Verified CWE association (CWE-502)",
                  rationale: "CWE-502: Unsafe deserialization permits remote payload exploitation.",
                },
              ],
              observations: [
                {
                  id: "obs-1",
                  security_finding_id: "sf-1",
                  scan_job_id: "sj-1",
                  scanner_execution_id: "se-1",
                  source_scanner: "trivy",
                  rule_id: "CVE-2021-44228",
                  raw_severity: "critical",
                  evidence_json: { installed: "2.14.1" },
                  raw_source_ref: {},
                  observed_at: "2026-12-12T00:00:00Z",
                },
              ],
              triage_history: historyList,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/workspaces/ws-1/vulnerabilities")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ items: [currentVuln], total: 1, page: 1, page_size: 15 }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "healthy",
              version: "0.1.0",
              environment: "test",
              timestamp: "2026-12-12T00:00:00Z",
              services: {
                database: { status: "healthy", latency_ms: 1.0, pgvector_enabled: true },
                redis: { status: "healthy", latency_ms: 0.8 },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            name: "AegisGraph",
            version: "0.1.0",
            environment: "test",
            api_version: "v1",
            current_phase: 4,
            phase_name: "Vulnerability & Threat Intelligence",
            timestamp: "2026-12-12T00:00:00Z",
            runtime: {
              python_version: "3.12.16",
              fastapi_version: "0.167.0",
              sqlalchemy_version: "2.1.10",
            },
            modules: [],
            services: {
              database: { status: "healthy", latency_ms: 1.0, pgvector_enabled: true },
              redis: { status: "healthy", latency_ms: 0.8 },
            },
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        ),
      );
    });

    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Overview" })).toBeInTheDocument();
    });

    await user.click(screen.getByRole("link", { name: /^Vulnerability Intel$/i }));

    await waitFor(() => {
      expect(screen.getByText("Vulnerability & Threat Intelligence")).toBeInTheDocument();
    });
    expect(screen.getByText("CVE-2021-44228: Apache Log4j2 JNDI RCE")).toBeInTheDocument();
    expect(screen.getByText("CISA KEV")).toBeInTheDocument();
    expect(screen.getByText(/degraded availability/i)).toBeInTheDocument();

    // Open detail & triage workbench
    await user.click(screen.getByRole("link", { name: /Apache Log4j2 JNDI RCE/i }));

    await waitFor(() => {
      expect(screen.getByText("Official Threat Intelligence")).toBeInTheDocument();
    });
    expect(screen.getByText("T1190")).toBeInTheDocument();
    expect(screen.getByText(/Exploit Public-Facing Application/i)).toBeInTheDocument();
    expect(screen.getByText(/Raw Finding sf-1/i)).toBeInTheDocument();

    // Transition to accepted_risk with justification
    await user.selectOptions(screen.getByLabelText(/triage status/i), "accepted_risk");
    await user.type(
      screen.getByLabelText(/risk acceptance justification/i),
      "WAF virtual patch enforced pending reboot",
    );
    await user.click(screen.getByRole("button", { name: /save triage state/i }));

    await waitFor(() => {
      expect(
        screen.getByText("Triage status updated and recorded in audit trail."),
      ).toBeInTheDocument();
    });
  });
});
