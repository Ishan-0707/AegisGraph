"""Deterministic, leakage-free behavioral and contextual feature engineering."""

import math
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import numpy as np

from app.modules.assets.models import Asset
from app.modules.ml_detection.models import FEATURE_SCHEMA_VERSION, SecurityEvent
from app.modules.vuln_intel.models import VulnerabilityFinding

FEATURE_NAMES: tuple[str, ...] = (
    "failed_auth_ratio_24h",
    "actor_auth_freq_24h",
    "asset_event_burst_1h",
    "off_hours_activity_flag",
    "unique_source_ips_actor_24h",
    "unique_targets_actor_24h",
    "outcome_failure_or_denied",
    "is_auth_event",
    "is_network_or_process_event",
    "severity_hint_numeric",
    "asset_criticality_score",
    "asset_open_vuln_count",
    "asset_has_kev",
    "asset_max_priority_score",
)

CRITICALITY_SCORES = {
    "critical": 1.0,
    "high": 0.75,
    "medium": 0.5,
    "low": 0.25,
}

SEVERITY_HINT_SCORES = {
    "critical": 1.0,
    "high": 0.75,
    "medium": 0.5,
    "low": 0.25,
    "info": 0.1,
}


@dataclass(slots=True)
class ExtractedEventDataset:
    """Chronologically ordered feature matrix aligned with source SecurityEvent records."""

    events: list[SecurityEvent]
    matrix: np.ndarray
    labels: list[int | None]
    missing_ratios: list[float]
    schema_version: str = FEATURE_SCHEMA_VERSION


def _asset_context_map(
    assets: list[Asset],
    vulns: list[VulnerabilityFinding],
) -> dict[uuid.UUID, dict[str, float]]:
    open_vulns_by_asset: dict[uuid.UUID, list[VulnerabilityFinding]] = {}
    for v in vulns:
        if v.asset_id and v.triage_status not in ("resolved", "false_positive"):
            open_vulns_by_asset.setdefault(v.asset_id, []).append(v)

    ctx: dict[uuid.UUID, dict[str, float]] = {}
    for a in assets:
        v_list = open_vulns_by_asset.get(a.id, [])
        max_prio = max((float(v.priority_score or 0.0) for v in v_list), default=0.0) / 100.0
        has_kev = 1.0 if any(v.is_kev for v in v_list) else 0.0
        ctx[a.id] = {
            "criticality": CRITICALITY_SCORES.get(a.criticality, 0.25),
            "vuln_count": min(1.0, len(v_list) / 10.0),
            "has_kev": has_kev,
            "max_prio": min(1.0, max(0.0, max_prio)),
        }
    return ctx


def extract_event_features(
    events: list[SecurityEvent],
    *,
    assets: list[Asset],
    vulnerabilities: list[VulnerabilityFinding],
) -> ExtractedEventDataset:
    """Extract 14 behavioral + contextual features per event strictly chronologically.

    Trailing 24h and 1h rolling windows look exclusively backward (<= current event timestamp)
    to eliminate temporal leakage across train/validation/test splits.
    """
    ordered = sorted(events, key=lambda e: (e.event_timestamp, str(e.id)))
    if not ordered:
        return ExtractedEventDataset(
            events=[],
            matrix=np.zeros((0, len(FEATURE_NAMES)), dtype=np.float32),
            labels=[],
            missing_ratios=[],
        )

    asset_ctx = _asset_context_map(assets, vulnerabilities)
    actor_history: dict[str, deque[tuple[datetime, bool, str | None, str | None]]] = {}
    asset_history: dict[str, deque[datetime]] = {}

    rows: list[list[float]] = []
    labels: list[int | None] = []
    missing_ratios: list[float] = []

    for ev in ordered:
        ts = ev.event_timestamp
        actor_key = (ev.actor_identifier or "").strip().lower()
        asset_key = str(ev.asset_id) if ev.asset_id else ""

        is_failure = ev.outcome in ("failure", "denied", "blocked")
        is_auth = (
            ev.event_source == "auth"
            or "login" in ev.event_type.lower()
            or "auth" in ev.event_type.lower()
            or "token" in ev.event_type.lower()
        )
        is_net_proc = ev.event_source in ("network", "process", "container") or any(
            k in ev.event_type.lower()
            for k in ("scan", "exec", "priv", "escalation", "burst", "lateral")
        )

        # Update backward-only 24h actor window
        failed_ratio_24h = 1.0 if is_failure else 0.0
        actor_freq_24h = 0.0
        unique_ips_24h = 0.0
        unique_targets_24h = 0.0

        if actor_key:
            q = actor_history.setdefault(actor_key, deque())
            cutoff_24h = ts - timedelta(hours=24)
            while q and q[0][0] < cutoff_24h:
                q.popleft()
            q.append((ts, is_failure, ev.source_ip, ev.target_resource))
            total_a = len(q)
            fail_a = sum(1 for item in q if item[1])
            failed_ratio_24h = fail_a / max(1, total_a)
            actor_freq_24h = min(1.0, math.log1p(total_a) / math.log1p(50))
            ips = {item[2] for item in q if item[2]}
            tgts = {item[3] for item in q if item[3]}
            unique_ips_24h = min(1.0, len(ips) / 10.0)
            unique_targets_24h = min(1.0, len(tgts) / 10.0)

        # Update backward-only 1h asset burst window
        asset_burst_1h = 0.0
        if asset_key:
            aq = asset_history.setdefault(asset_key, deque())
            cutoff_1h = ts - timedelta(hours=1)
            while aq and aq[0] < cutoff_1h:
                aq.popleft()
            aq.append(ts)
            asset_burst_1h = min(1.0, math.log1p(len(aq)) / math.log1p(30))

        off_hours = 1.0 if (ts.hour < 6 or ts.hour >= 22) else 0.0
        sev_num = SEVERITY_HINT_SCORES.get(ev.severity_hint, 0.1)

        a_ctx = (
            asset_ctx.get(ev.asset_id)
            if ev.asset_id and ev.asset_id in asset_ctx
            else {"criticality": 0.25, "vuln_count": 0.0, "has_kev": 0.0, "max_prio": 0.0}
        )

        # Track explicit sparsity / missing metadata ratio
        optional_fields = (ev.actor_identifier, ev.source_ip, ev.target_resource, ev.asset_id)
        missing_count = sum(1 for f in optional_fields if f is None or f == "")
        missing_ratios.append(round(missing_count / len(optional_fields), 3))

        rows.append(
            [
                round(failed_ratio_24h, 4),
                round(actor_freq_24h, 4),
                round(asset_burst_1h, 4),
                off_hours,
                round(unique_ips_24h, 4),
                round(unique_targets_24h, 4),
                1.0 if is_failure else 0.0,
                1.0 if is_auth else 0.0,
                1.0 if is_net_proc else 0.0,
                sev_num,
                a_ctx["criticality"],
                a_ctx["vuln_count"],
                a_ctx["has_kev"],
                a_ctx["max_prio"],
            ]
        )
        labels.append(ev.label)

    return ExtractedEventDataset(
        events=ordered,
        matrix=np.asarray(rows, dtype=np.float32),
        labels=labels,
        missing_ratios=missing_ratios,
    )


def summarize_feature_attributions(
    *,
    feature_vector: np.ndarray,
    contributions: np.ndarray,
    top_k: int = 5,
) -> list[dict[str, Any]]:
    """Convert numeric feature contribution vector into readable attribution entries."""
    items: list[dict[str, Any]] = []
    for idx, name in enumerate(FEATURE_NAMES):
        contrib = float(contributions[idx])
        val = float(feature_vector[idx])
        items.append(
            {
                "feature": name,
                "value": round(val, 4),
                "contribution": round(contrib, 4),
                "rationale": f"{name}={val:.3f} (impact {contrib:.3f})",
            }
        )
    items.sort(key=lambda x: abs(float(x["contribution"])), reverse=True)
    return items[:top_k]
