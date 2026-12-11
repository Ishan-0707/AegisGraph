"""Workspace-scoped behavioral analytics over normalized security telemetry."""

import uuid
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.assets.models import Asset
from app.modules.ml_detection.models import (
    MLModelVersion,
    SecurityEvent,
    ThreatDetection,
)
from app.modules.ml_detection.schemas import (
    BehavioralActorSummary,
    BehavioralAnalyticsResponse,
    BehavioralAssetSummary,
    HourlyActivityPoint,
    TimelineTrendPoint,
)

MIN_ANALYTICS_EVENTS = 5


def _is_auth_event(ev: SecurityEvent) -> bool:
    etype = ev.event_type.lower()
    return ev.event_source == "auth" or "login" in etype or "auth" in etype or "token" in etype


def _is_failure(ev: SecurityEvent) -> bool:
    return ev.outcome in ("failure", "denied", "blocked")


def _is_off_hours(ev: SecurityEvent) -> bool:
    hour = ev.event_timestamp.hour
    return hour < 6 or hour >= 22


def compute_behavioral_analytics(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> BehavioralAnalyticsResponse:
    """Aggregate real authentication, asset-burst, and temporal behavioral metrics."""
    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.workspace_id == workspace_id)
            .order_by(SecurityEvent.event_timestamp.asc())
        ).all()
    )
    detections = list(
        db.scalars(
            select(ThreatDetection).where(ThreatDetection.workspace_id == workspace_id)
        ).all()
    )
    active_models = list(
        db.scalars(
            select(MLModelVersion).where(
                MLModelVersion.workspace_id == workspace_id,
                MLModelVersion.is_active.is_(True),
            )
        ).all()
    )
    assets_by_id = {
        a.id: a.name
        for a in db.scalars(select(Asset).where(Asset.workspace_id == workspace_id)).all()
    }

    total_events = len(events)
    synthetic_count = sum(1 for e in events if e.is_synthetic)
    auth_events = [e for e in events if _is_auth_event(e)]
    failed_auth_count = sum(1 for e in auth_events if _is_failure(e))
    failed_auth_ratio = (
        round(failed_auth_count / len(auth_events), 4) if auth_events else 0.0
    )
    off_hours_count = sum(1 for e in events if _is_off_hours(e))
    off_hours_ratio = round(off_hours_count / total_events, 4) if total_events else 0.0

    insufficient_data = total_events < MIN_ANALYTICS_EVENTS
    if total_events == 0:
        notice = (
            "No security telemetry has been ingested for this workspace yet. "
            "Ingest events or sync workspace audit logs to unlock behavioral analytics."
        )
    elif insufficient_data:
        notice = (
            f"Insufficient telemetry ({total_events}/{MIN_ANALYTICS_EVENTS} minimum events) "
            "for reliable behavioral baselines. Interpret metrics cautiously."
        )
    elif synthetic_count == total_events:
        notice = (
            f"Showing behavioral analytics across {total_events} explicitly labeled "
            "synthetic demonstration events."
        )
    elif synthetic_count > 0:
        notice = (
            f"Analyzing {total_events} workspace events ({total_events - synthetic_count} "
            f"observed, {synthetic_count} synthetic demo)."
        )
    else:
        notice = f"Analyzing {total_events} observed workspace security events."

    # Actor aggregation
    actor_stats: dict[str, dict] = defaultdict(
        lambda: {"total": 0, "failed": 0, "ips": set(), "off_hours": 0}
    )
    asset_stats: dict[uuid.UUID | None, dict] = defaultdict(
        lambda: {"total": 0, "failed": 0, "high_sev": 0}
    )
    hourly_buckets: dict[int, dict[str, int]] = {
        h: {"total": 0, "failed": 0} for h in range(24)
    }
    daily_buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "failed": 0, "detections": 0}
    )

    for ev in events:
        failed = _is_failure(ev)
        off_hr = _is_off_hours(ev)
        if ev.actor_identifier:
            a_rec = actor_stats[ev.actor_identifier]
            a_rec["total"] += 1
            if failed:
                a_rec["failed"] += 1
            if ev.source_ip:
                a_rec["ips"].add(ev.source_ip)
            if off_hr:
                a_rec["off_hours"] += 1

        as_rec = asset_stats[ev.asset_id]
        as_rec["total"] += 1
        if failed:
            as_rec["failed"] += 1
        if ev.severity_hint in ("critical", "high"):
            as_rec["high_sev"] += 1

        hr = ev.event_timestamp.hour
        hourly_buckets[hr]["total"] += 1
        if failed:
            hourly_buckets[hr]["failed"] += 1

        day_key = ev.event_timestamp.strftime("%Y-%m-%d")
        daily_buckets[day_key]["total"] += 1
        if failed:
            daily_buckets[day_key]["failed"] += 1

    for det in detections:
        day_key = det.last_detected_at.strftime("%Y-%m-%d")
        daily_buckets[day_key]["detections"] += 1

    actor_rows = [
        BehavioralActorSummary(
            actor_identifier=actor,
            total_events=rec["total"],
            failed_events=rec["failed"],
            failed_ratio=round(rec["failed"] / max(1, rec["total"]), 4),
            distinct_ips=len(rec["ips"]),
            off_hours_events=rec["off_hours"],
        )
        for actor, rec in actor_stats.items()
    ]
    actor_rows.sort(
        key=lambda r: (r.failed_events * r.failed_ratio + r.distinct_ips, r.total_events),
        reverse=True,
    )

    asset_rows = [
        BehavioralAssetSummary(
            asset_id=str(aid) if aid else None,
            asset_name=(
                assets_by_id.get(aid, "Unattributed / Workspace Scope") if aid else "Unattributed"
            ),
            total_events=rec["total"],
            failed_events=rec["failed"],
            high_severity_events=rec["high_sev"],
        )
        for aid, rec in asset_stats.items()
    ]
    asset_rows.sort(
        key=lambda r: (r.high_severity_events, r.failed_events, r.total_events),
        reverse=True,
    )

    hourly_points = [
        HourlyActivityPoint(
            hour_utc=h,
            total_events=hourly_buckets[h]["total"],
            failed_events=hourly_buckets[h]["failed"],
        )
        for h in range(24)
    ]

    sorted_days = sorted(daily_buckets.keys())[-14:]
    timeline_points = [
        TimelineTrendPoint(
            bucket=day,
            total_events=daily_buckets[day]["total"],
            failed_events=daily_buckets[day]["failed"],
            detections_count=daily_buckets[day]["detections"],
        )
        for day in sorted_days
    ]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    open_detections = 0
    for det in detections:
        sev_counts[det.severity] = sev_counts.get(det.severity, 0) + 1
        if det.triage_status not in ("resolved", "false_positive"):
            open_detections += 1

    return BehavioralAnalyticsResponse(
        workspace_id=workspace_id,
        total_events=total_events,
        synthetic_events_count=synthetic_count,
        failed_auth_count=failed_auth_count,
        failed_auth_ratio=failed_auth_ratio,
        off_hours_ratio=off_hours_ratio,
        insufficient_data=insufficient_data,
        data_status_notice=notice,
        top_anomalous_actors=actor_rows[:8],
        asset_activity=asset_rows[:8],
        hourly_distribution=hourly_points,
        timeline=timeline_points,
        detection_severity_counts=sev_counts,
        active_models_count=len(active_models),
        total_detections_count=len(detections),
        open_detections_count=open_detections,
        methodology_note=(
            "Behavioral analytics reflect observed/ingested telemetry grouped chronologically "
            "(UTC off-hours defined as <06:00 or >=22:00 UTC). Model anomaly scores remain "
            "statistically distinct from calibrated probabilities and verified security facts."
        ),
    )
