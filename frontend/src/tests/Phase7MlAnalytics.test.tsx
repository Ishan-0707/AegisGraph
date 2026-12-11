import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthProvider } from "@/features/auth/AuthContext";
import { DetectionDetailPage } from "@/features/mlAnalytics/DetectionDetailPage";
import { MlAnalyticsPage } from "@/features/mlAnalytics/MlAnalyticsPage";

const MOCK_USER = {
  id: "u-1",
  email: "owner@aegisgraph.example",
  full_name: "Demo Owner",
  is_active: true,
  is_verified: true,
  default_workspace_id: "ws-1",
  created_at: "2026-12-01T00:00:00Z",
};

const MOCK_WORKSPACES = [
  {
    id: "ws-1",
    name: "AegisGraph Demo Environment",
    slug: "aegisgraph-demo",
    description: null,
    is_archived: false,
    archived_at: null,
    created_by: "u-1",
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    my_role: "owner",
    member_count: 1,
    asset_count: 3,
  },
];

const MOCK_ANALYTICS = {
  workspace_id: "ws-1",
  total_events: 36,
  synthetic_events_count: 36,
  failed_auth_count: 12,
  failed_auth_ratio: 0.3333,
  off_hours_ratio: 0.3333,
  insufficient_data: false,
  data_status_notice: "Showing synthetic demo telemetry.",
  top_anomalous_actors: [
    {
      actor_identifier: "svc-untrusted-ext",
      total_events: 12,
      failed_events: 12,
      failed_ratio: 1.0,
      distinct_ips: 4,
      off_hours_events: 12,
    },
  ],
  asset_activity: [
    {
      asset_id: "asset-1",
      asset_name: "Edge API Gateway",
      total_events: 16,
      failed_events: 4,
      high_severity_events: 4,
    },
  ],
  hourly_distribution: Array.from({ length: 24 }, (_, h) => ({
    hour_utc: h,
    total_events: h === 2 ? 12 : 2,
    failed_events: h === 2 ? 12 : 0,
  })),
  timeline: [
    {
      bucket: "2026-12-02",
      total_events: 10,
      failed_events: 3,
      detections_count: 1,
    },
  ],
  detection_severity_counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
  active_models_count: 3,
  total_detections_count: 1,
  open_detections_count: 1,
  methodology_note: "Distinct anomaly vs probability methodology.",
};

const MOCK_MODELS = [
  {
    id: "m-1",
    workspace_id: "ws-1",
    training_run_id: "run-1",
    model_name: "AegisGraph Calibrated Threat Classifier",
    model_family: "hist_gradient_boosting",
    version_tag: "hgbc-20261211",
    framework: "scikit-learn",
    scoring_kind: "calibrated_probability",
    feature_schema_version: "ml-feat-v1.0",
    is_active: true,
    is_synthetic_baseline: true,
    hyperparameters_json: { max_iter: 120 },
    metrics_json: { f1: 0.92, precision: 0.9, recall: 0.94, roc_auc: 0.97, pr_auc: 0.95 },
    training_samples_count: 24,
    trained_at: "2026-12-11T00:00:00Z",
  },
];

const MOCK_DETECTION = {
  id: "det-1",
  workspace_id: "ws-1",
  fingerprint: "fp-1",
  model_version_id: "m-1",
  asset_id: "asset-1",
  vulnerability_id: "vuln-1",
  attack_path_id: "ap-1",
  title: "Anomalous credential stuffing by svc-untrusted-ext on Edge API Gateway",
  description: "Detected via HistGradientBoostingClassifier",
  detection_source: "hist_gradient_boosting",
  signal_kind: "calibrated_probability",
  severity: "critical",
  anomaly_score: 0.93,
  calibrated_probability: 0.93,
  aegis_risk_score: 91.2,
  confidence: 0.94,
  triage_status: "new",
  assigned_to_user_id: null,
  investigation_notes: null,
  feature_attributions_json: [
    {
      feature: "failed_auth_ratio_24h",
      value: 1.0,
      contribution: 2.1,
      rationale: "failed_auth_ratio_24h=1.000",
    },
  ],
  evidence_json: { event_type: "auth.credential_stuffing" },
  correlated_cves_json: ["CVE-2021-44228"],
  is_synthetic_demo: true,
  occurrence_count: 3,
  first_detected_at: "2026-12-02T02:05:00Z",
  last_detected_at: "2026-12-02T02:15:00Z",
  created_at: "2026-12-02T02:15:00Z",
  updated_at: "2026-12-02T02:15:00Z",
  triage_history: [],
};

function setupFetchMock(options: { insufficient?: boolean } = {}) {
  const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const method = init?.method ?? "GET";

    if (url.endsWith("/api/v1/auth/refresh")) {
      return new Response(
        JSON.stringify({
          access_token: "tok",
          token_type: "bearer",
          expires_in: 900,
          user: MOCK_USER,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/workspaces") || url.includes("/api/v1/workspaces?include_archived")) {
      return new Response(JSON.stringify(MOCK_WORKSPACES), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.endsWith("/ml/analytics")) {
      return new Response(
        JSON.stringify(
          options.insufficient
            ? {
                ...MOCK_ANALYTICS,
                total_events: 2,
                insufficient_data: true,
                data_status_notice: "Insufficient telemetry (2/5 minimum events).",
              }
            : MOCK_ANALYTICS,
        ),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/ml/models")) {
      return new Response(JSON.stringify(MOCK_MODELS), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.endsWith("/ml/training-runs")) {
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.includes("/ml/detections/det-1/triage") && method === "PATCH") {
      return new Response(
        JSON.stringify({
          ...MOCK_DETECTION,
          triage_status: "investigating",
          triage_history: [
            {
              id: "th-1",
              detection_id: "det-1",
              actor_user_id: "u-1",
              from_status: "new",
              to_status: "investigating",
              note: "Confirmed burst",
              created_at: "2026-12-02T03:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.includes("/ml/detections/det-1")) {
      return new Response(JSON.stringify(MOCK_DETECTION), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.includes("/ml/detections")) {
      return new Response(
        JSON.stringify({ items: [MOCK_DETECTION], total: 1, page: 1, page_size: 20 }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ detail: "Not found" }), { status: 404 });
  });

  vi.stubGlobal("fetch", fetchSpy);
}

describe("Phase 7 ML/DL Threat Analytics & Detection UI", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStorage.clear();
  });

  it("renders detections, behavioral analytics, and model registry evaluation metrics", async () => {
    setupFetchMock();
    const user = userEvent.setup();

    render(
      <MemoryRouter initialEntries={["/ml-analytics"]}>
        <AuthProvider>
          <Routes>
            <Route path="/ml-analytics" element={<MlAnalyticsPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(
        screen.getByText(/Anomalous credential stuffing by svc-untrusted-ext/i),
      ).toBeInTheDocument();
    });
    expect(screen.getByText("Synthetic Demo")).toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: /Behavioral Analytics/i }));
    await waitFor(() => {
      expect(screen.getByText("svc-untrusted-ext")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("tab", { name: /Model Registry & Evaluation/i }));
    await waitFor(() => {
      expect(screen.getByText("AegisGraph Calibrated Threat Classifier")).toBeInTheDocument();
    });
    expect(screen.getByText(/0\.97/)).toBeInTheDocument();
  });

  it("displays explicit insufficient-data notice on sparse telemetry", async () => {
    setupFetchMock({ insufficient: true });

    render(
      <MemoryRouter initialEntries={["/ml-analytics"]}>
        <AuthProvider>
          <Routes>
            <Route path="/ml-analytics" element={<MlAnalyticsPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("Insufficient Behavioral Baseline")).toBeInTheDocument();
    });
  });

  it("renders detection detail attributions and executes triage updates", async () => {
    setupFetchMock();
    const user = userEvent.setup();

    render(
      <MemoryRouter initialEntries={["/ml-analytics/det-1"]}>
        <AuthProvider>
          <Routes>
            <Route path="/ml-analytics/:detectionId" element={<DetectionDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("Signal Provenance Notice:")).toBeInTheDocument();
    });

    await user.selectOptions(screen.getByLabelText("Triage Status"), "investigating");
    await user.type(screen.getByLabelText("Investigation Note"), "Confirmed burst");
    await user.click(screen.getByRole("button", { name: "Update Triage" }));

    await waitFor(() => {
      expect(screen.getByText("new → investigating")).toBeInTheDocument();
    });
  });
});
