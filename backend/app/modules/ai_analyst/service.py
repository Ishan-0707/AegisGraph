"""Service layer for Phase 8 Threat Intelligence Correlation and AI Security Analyst."""

import json
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.config import Settings, get_settings
from app.core.exceptions import AppError
from app.modules.ai_analyst.correlator import (
    compute_intel_freshness,
    execute_workspace_correlation,
)
from app.modules.ai_analyst.llm_client import (
    LLMProviderError,
    build_llm_provider,
    check_analyst_rate_limit,
)
from app.modules.ai_analyst.models import (
    AnalystMessage,
    AnalystSession,
    CorrelationSyncRun,
    IntelThreatContext,
    KnowledgeEmbedding,
    ThreatCorrelation,
)
from app.modules.ai_analyst.prompts import (
    RetrievedChunk,
    build_analyst_messages,
    build_extractive_grounded_answer,
    verify_response_grounding,
)
from app.modules.ai_analyst.retriever import (
    reindex_workspace_knowledge,
    retrieve_workspace_evidence,
)
from app.modules.ai_analyst.sanitizer import sanitize_untrusted_text
from app.modules.ai_analyst.schemas import (
    AnalystAskResponse,
    AnalystCitation,
    AnalystMessageOut,
    AnalystSessionDetailOut,
    AnalystSessionOut,
    AskAnalystRequest,
    CorrelationRunRequest,
    CorrelationSyncRunOut,
    CreateAnalystSessionRequest,
    KnowledgeStatusResponse,
    ReindexKnowledgeRequest,
    ReindexKnowledgeResponse,
    ThreatCorrelationListResponse,
    ThreatCorrelationOut,
    ThreatCorrelationStatusUpdate,
    ThreatIntelOverviewResponse,
)
from app.modules.audit.service import record_audit_event
from app.modules.vuln_intel.models import VulnerabilityFinding


def _citation_from_chunk(chunk: RetrievedChunk) -> AnalystCitation:
    meta = chunk.metadata or {}
    return AnalystCitation(
        citation_id=chunk.citation_id,
        source_type=chunk.source_type,
        source_id=chunk.source_id,
        title=chunk.title,
        relevance_score=chunk.relevance_score,
        is_verified_fact=chunk.is_verified_fact,
        snippet=chunk.chunk_text[:280],
        route_path=meta.get("route_path"),
        injection_sanitized=bool(meta.get("injection_sanitized", False)),
    )


def get_threat_intel_overview(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> ThreatIntelOverviewResponse:
    settings = get_settings()
    corrs = list(
        db.scalars(
            select(ThreatCorrelation)
            .where(ThreatCorrelation.workspace_id == workspace_id)
            .order_by(ThreatCorrelation.confidence.desc(), ThreatCorrelation.last_seen_at.desc())
        ).all()
    )
    latest_run = db.scalar(
        select(CorrelationSyncRun)
        .where(CorrelationSyncRun.workspace_id == workspace_id)
        .order_by(CorrelationSyncRun.created_at.desc())
    )
    vulns = list(
        db.scalars(
            select(VulnerabilityFinding).where(VulnerabilityFinding.workspace_id == workspace_id)
        ).all()
    )
    freshness, _, _ = compute_intel_freshness(db, ttl_seconds=settings.intel_cache_ttl_seconds)
    ctx_count = int(db.scalar(select(func.count(IntelThreatContext.id))) or 0)

    cves = {v.primary_cve_id for v in vulns if v.primary_cve_id}
    mitre_ids = {t for v in vulns for t in (v.mitre_technique_ids or [])}
    active = [c for c in corrs if c.status in ("active", "acknowledged")]

    return ThreatIntelOverviewResponse(
        workspace_id=workspace_id,
        total_correlations=len(corrs),
        active_correlations=len(active),
        verified_count=sum(
            1 for c in corrs if c.evidence_classification == "verified_intelligence"
        ),
        inferred_count=sum(1 for c in corrs if c.evidence_classification == "inferred_association"),
        contextual_count=sum(
            1 for c in corrs if c.evidence_classification == "contextual_intelligence"
        ),
        critical_or_high_count=sum(1 for c in active if c.severity in ("critical", "high")),
        kev_correlated_count=sum(1 for c in corrs if c.correlation_type == "kev_on_attack_path"),
        unique_cves_count=len(cves),
        unique_mitre_techniques_count=len(mitre_ids),
        threat_context_catalog_count=ctx_count,
        latest_sync_run=CorrelationSyncRunOut.model_validate(latest_run) if latest_run else None,
        provider_freshness=freshness,
        top_correlations=[ThreatCorrelationOut.model_validate(c) for c in corrs[:8]],
    )


def trigger_correlation_run(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: CorrelationRunRequest,
    ip_address: str | None = None,
) -> CorrelationSyncRunOut:
    run = CorrelationSyncRun(
        workspace_id=workspace_id,
        triggered_by=actor_user_id,
        status="queued",
        include_external_refresh=payload.include_external_refresh,
    )
    db.add(run)
    db.flush()

    if payload.run_async:
        from app.modules.ai_analyst.tasks import run_intel_correlation_task

        try:
            task = run_intel_correlation_task.delay(
                str(run.id),
                str(workspace_id),
                payload.include_external_refresh,
            )
            run.celery_task_id = task.id
            db.commit()
            db.refresh(run)
        except Exception as exc:  # noqa: BLE001
            run.status = "failed"
            run.error_message = f"Failed to enqueue correlation task: {type(exc).__name__}"
            run.completed_at = datetime.now(UTC)
            record_audit_event(
                db,
                action="intel.correlation.dispatch_failed",
                resource_type="correlation_sync_run",
                resource_id=str(run.id),
                outcome="failure",
                workspace_id=workspace_id,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                metadata={"error_type": type(exc).__name__},
                ip_address=ip_address,
            )
            db.commit()
            raise AppError(
                "Unable to enqueue threat intelligence correlation task.",
                code="correlation_dispatch_failed",
                status_code=503,
            ) from exc
    else:
        run = execute_workspace_correlation(
            db,
            run=run,
            include_external_refresh=payload.include_external_refresh,
        )

    record_audit_event(
        db,
        action="intel.correlation.executed",
        resource_type="correlation_sync_run",
        resource_id=str(run.id),
        outcome="success" if run.status != "failed" else "failure",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={
            "include_external_refresh": payload.include_external_refresh,
            "run_async": payload.run_async,
            "status": run.status,
            "correlations_created": run.correlations_created,
            "correlations_updated": run.correlations_updated,
        },
        ip_address=ip_address,
        commit=True,
    )
    return CorrelationSyncRunOut.model_validate(run)


def list_correlation_sync_runs(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> list[CorrelationSyncRunOut]:
    rows = list(
        db.scalars(
            select(CorrelationSyncRun)
            .where(CorrelationSyncRun.workspace_id == workspace_id)
            .order_by(CorrelationSyncRun.created_at.desc())
            .limit(20)
        ).all()
    )
    return [CorrelationSyncRunOut.model_validate(r) for r in rows]


def list_correlations(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    severity: str | None = None,
    status_filter: str | None = None,
    classification: str | None = None,
    correlation_type: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> ThreatCorrelationListResponse:
    stmt = select(ThreatCorrelation).where(ThreatCorrelation.workspace_id == workspace_id)
    count_stmt = select(func.count(ThreatCorrelation.id)).where(
        ThreatCorrelation.workspace_id == workspace_id
    )
    if severity:
        stmt = stmt.where(ThreatCorrelation.severity == severity)
        count_stmt = count_stmt.where(ThreatCorrelation.severity == severity)
    if status_filter:
        stmt = stmt.where(ThreatCorrelation.status == status_filter)
        count_stmt = count_stmt.where(ThreatCorrelation.status == status_filter)
    if classification:
        stmt = stmt.where(ThreatCorrelation.evidence_classification == classification)
        count_stmt = count_stmt.where(ThreatCorrelation.evidence_classification == classification)
    if correlation_type:
        stmt = stmt.where(ThreatCorrelation.correlation_type == correlation_type)
        count_stmt = count_stmt.where(ThreatCorrelation.correlation_type == correlation_type)
    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(ThreatCorrelation.title.ilike(term))
        count_stmt = count_stmt.where(ThreatCorrelation.title.ilike(term))

    total = int(db.scalar(count_stmt) or 0)
    rows = list(
        db.scalars(
            stmt.order_by(
                ThreatCorrelation.confidence.desc(), ThreatCorrelation.last_seen_at.desc()
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return ThreatCorrelationListResponse(
        items=[ThreatCorrelationOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


def get_correlation_detail(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    correlation_id: uuid.UUID,
) -> ThreatCorrelationOut:
    rec = db.scalar(
        select(ThreatCorrelation).where(
            ThreatCorrelation.workspace_id == workspace_id,
            ThreatCorrelation.id == correlation_id,
        )
    )
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat correlation not found in workspace.",
        )
    return ThreatCorrelationOut.model_validate(rec)


def update_correlation_status(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    correlation_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: ThreatCorrelationStatusUpdate,
    ip_address: str | None = None,
) -> ThreatCorrelationOut:
    rec = db.scalar(
        select(ThreatCorrelation).where(
            ThreatCorrelation.workspace_id == workspace_id,
            ThreatCorrelation.id == correlation_id,
        )
    )
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat correlation not found in workspace.",
        )
    prev = rec.status
    rec.status = payload.status
    if payload.analyst_notes is not None:
        rec.analyst_notes = payload.analyst_notes.strip() or None
    db.flush()

    record_audit_event(
        db,
        action="intel.correlation.updated",
        resource_type="threat_correlation",
        resource_id=str(rec.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={"from_status": prev, "to_status": payload.status},
        ip_address=ip_address,
        commit=True,
    )
    db.refresh(rec)
    return ThreatCorrelationOut.model_validate(rec)


def get_knowledge_status(db: Session, *, workspace_id: uuid.UUID) -> KnowledgeStatusResponse:
    settings = get_settings()
    rows = db.execute(
        select(KnowledgeEmbedding.source_type, func.count(KnowledgeEmbedding.id))
        .where(KnowledgeEmbedding.workspace_id == workspace_id)
        .group_by(KnowledgeEmbedding.source_type)
    ).all()
    counts = {src: int(cnt) for src, cnt in rows}
    last_ts = db.scalar(
        select(func.max(KnowledgeEmbedding.indexed_at)).where(
            KnowledgeEmbedding.workspace_id == workspace_id
        )
    )
    provider = build_llm_provider(settings)
    return KnowledgeStatusResponse(
        workspace_id=workspace_id,
        embedding_model=settings.rag_embedding_model,
        total_indexed_chunks=sum(counts.values()),
        counts_by_type=counts,
        last_indexed_at=last_ts,
        llm_provider=provider.provider_name,
        llm_model=provider.model_name,
        llm_configured=provider.is_configured(),
    )


def trigger_knowledge_reindex(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: ReindexKnowledgeRequest,
    ip_address: str | None = None,
) -> ReindexKnowledgeResponse:
    settings = get_settings()
    if payload.run_async:
        from app.modules.ai_analyst.tasks import reindex_knowledge_task

        try:
            task = reindex_knowledge_task.delay(
                str(workspace_id),
                str(actor_user_id) if actor_user_id else None,
                actor_email,
                ip_address,
            )
        except Exception as exc:  # noqa: BLE001
            record_audit_event(
                db,
                action="analyst.knowledge.reindex.dispatch_failed",
                resource_type="knowledge_embedding",
                resource_id=str(workspace_id),
                outcome="failure",
                workspace_id=workspace_id,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                metadata={"error_type": type(exc).__name__, "run_async": True},
                ip_address=ip_address,
                commit=True,
            )
            raise AppError(
                "Unable to enqueue knowledge reindex task.",
                code="reindex_dispatch_failed",
                status_code=503,
            ) from exc

        record_audit_event(
            db,
            action="analyst.knowledge.reindex.initiated",
            resource_type="knowledge_embedding",
            resource_id=str(workspace_id),
            outcome="success",
            workspace_id=workspace_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            metadata={"run_async": True, "celery_task_id": str(task.id)},
            ip_address=ip_address,
            commit=True,
        )
        return ReindexKnowledgeResponse(
            workspace_id=workspace_id,
            embedding_model=settings.rag_embedding_model,
            documents_indexed=0,
            chunks_removed=0,
            sanitized_injection_count=0,
            indexed_by_type={},
            status="queued",
            celery_task_id=task.id,
        )

    res = reindex_workspace_knowledge(db, workspace_id=workspace_id)
    record_audit_event(
        db,
        action="analyst.knowledge.reindex.initiated",
        resource_type="knowledge_embedding",
        resource_id=str(workspace_id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={"run_async": False},
        ip_address=ip_address,
        commit=False,
    )
    record_audit_event(
        db,
        action="analyst.knowledge.reindexed",
        resource_type="knowledge_embedding",
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={
            "documents_indexed": res["documents_indexed"],
            "sanitized_injection_count": res["sanitized_injection_count"],
        },
        ip_address=ip_address,
        commit=True,
    )
    return ReindexKnowledgeResponse(**res)


def create_analyst_session(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: CreateAnalystSessionRequest,
    ip_address: str | None = None,
) -> AnalystSessionOut:
    safe_title, _ = sanitize_untrusted_text(payload.title, max_len=240)
    session_row = AnalystSession(
        workspace_id=workspace_id,
        created_by=actor_user_id,
        title=safe_title or "Security Investigation",
        focus_entity_type=payload.focus_entity_type,
        focus_entity_id=payload.focus_entity_id,
        status="active",
    )
    db.add(session_row)
    db.flush()

    record_audit_event(
        db,
        action="analyst.session.created",
        resource_type="analyst_session",
        resource_id=str(session_row.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        commit=True,
    )
    db.refresh(session_row)
    return AnalystSessionOut.model_validate(session_row)


def list_analyst_sessions(db: Session, *, workspace_id: uuid.UUID) -> list[AnalystSessionOut]:
    rows = list(
        db.scalars(
            select(AnalystSession)
            .where(AnalystSession.workspace_id == workspace_id)
            .order_by(AnalystSession.updated_at.desc())
            .limit(40)
        ).all()
    )
    return [AnalystSessionOut.model_validate(r) for r in rows]


def get_analyst_session_detail(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
) -> AnalystSessionDetailOut:
    sess = db.scalar(
        select(AnalystSession).where(
            AnalystSession.workspace_id == workspace_id,
            AnalystSession.id == session_id,
        )
    )
    if sess is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analyst session not found in workspace.",
        )
    msgs = list(
        db.scalars(
            select(AnalystMessage)
            .where(
                AnalystMessage.workspace_id == workspace_id,
                AnalystMessage.session_id == sess.id,
            )
            .order_by(AnalystMessage.created_at.asc())
        ).all()
    )
    base = AnalystSessionOut.model_validate(sess).model_dump()
    base["messages"] = msgs
    return AnalystSessionDetailOut.model_validate(base)


def export_session_markdown(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
) -> str:
    detail = get_analyst_session_detail(db, workspace_id=workspace_id, session_id=session_id)
    lines = [
        f"# AegisGraph Security Investigation: {detail.title}",
        f"- **Session ID:** `{detail.id}`",
        f"- **Workspace ID:** `{detail.workspace_id}`",
        f"- **Exported At:** `{datetime.now(UTC).isoformat()}`",
        "",
        "---",
        "",
    ]
    for msg in detail.messages:
        heading = (
            "### Analyst Question"
            if msg.role == "user"
            else f"### AI Security Analyst (`{msg.response_mode}`)"
        )
        lines.append(heading)
        lines.append(msg.content)
        if msg.role == "assistant" and msg.citations_json:
            lines.append("")
            lines.append("**Cited Evidence:**")
            for cit in msg.citations_json:
                lines.append(
                    f"- `[{cit.get('citation_id')}]` {cit.get('title')} "
                    f"(relevance {cit.get('relevance_score')})"
                )
        lines.append("")
    return "\n".join(lines)


def _extract_recommendations(text: str, chunks: list[RetrievedChunk]) -> list[dict[str, str]]:
    recs: list[dict[str, str]] = []
    for line in text.splitlines():
        clean = line.strip().lstrip("-*• ").strip()
        if (
            any(
                k in clean.lower()
                for k in (
                    "patch",
                    "upgrade",
                    "restrict",
                    "rotate",
                    "mitigate",
                    "investigate",
                    "review",
                )
            )
            and len(clean) >= 12
        ):
            recs.append({"title": clean[:240], "category": "advisory"})
        if len(recs) >= 4:
            break
    if not recs and chunks:
        recs.append(
            {
                "title": f"Review cited record [{chunks[0].citation_id}] {chunks[0].title}",
                "category": "advisory",
            }
        )
    return recs


def _prepare_analyst_question(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    payload: AskAnalystRequest,
    settings: Settings,
    skip_rate_limit: bool = False,
) -> tuple[
    AnalystSession | None,
    AnalystMessage | None,
    str,
    list[RetrievedChunk],
    list[AnalystCitation],
    list[dict[str, str]],
    str | None,
]:
    sess = db.scalar(
        select(AnalystSession).where(
            AnalystSession.workspace_id == workspace_id,
            AnalystSession.id == session_id,
        )
    )
    if sess is None:
        return None, None, "", [], [], [], "Analyst session not found in workspace."

    if not skip_rate_limit and not check_analyst_rate_limit(
        settings,
        workspace_id=str(workspace_id),
        user_id=str(actor_user_id or "anonymous"),
    ):
        return None, None, "", [], [], [], "Analyst query rate limit exceeded."

    safe_q, _ = sanitize_untrusted_text(payload.question, max_len=2000)
    user_msg = AnalystMessage(
        workspace_id=workspace_id,
        session_id=sess.id,
        role="user",
        content=safe_q,
        response_mode="llm",
    )
    db.add(user_msg)
    db.flush()

    indexed_count = int(
        db.scalar(
            select(func.count(KnowledgeEmbedding.id)).where(
                KnowledgeEmbedding.workspace_id == workspace_id
            )
        )
        or 0
    )
    if indexed_count == 0 and payload.auto_reindex_if_empty:
        reindex_workspace_knowledge(db, workspace_id=workspace_id)

    chunks = retrieve_workspace_evidence(
        db,
        workspace_id=workspace_id,
        query=safe_q,
        top_k=payload.top_k,
        min_relevance=payload.min_relevance,
        focus_entity_type=sess.focus_entity_type,
        focus_entity_id=sess.focus_entity_id,
    )
    citations = [_citation_from_chunk(c) for c in chunks]
    prompt_messages: list[dict[str, str]] = []
    if chunks:
        prior_msgs = list(
            db.scalars(
                select(AnalystMessage)
                .where(
                    AnalystMessage.session_id == sess.id,
                    AnalystMessage.id != user_msg.id,
                )
                .order_by(AnalystMessage.created_at.asc())
            ).all()
        )
        history_pairs = [(m.role, m.content) for m in prior_msgs[-6:]]
        prompt_messages = build_analyst_messages(
            question=safe_q,
            chunks=chunks,
            history=history_pairs,
        )
    return sess, user_msg, safe_q, chunks, citations, prompt_messages, None


def _finalize_analyst_answer(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    sess: AnalystSession,
    user_msg: AnalystMessage,
    safe_q: str,
    chunks: list[RetrievedChunk],
    citations: list[AnalystCitation],
    answer_text: str,
    mode: str,
    provider_name: str,
    model_name: str,
    grounding: dict[str, Any],
    recs: list[dict[str, str]],
    usage: dict[str, Any],
    started: float,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    ip_address: str | None,
    streaming: bool = False,
) -> tuple[AnalystSession, AnalystMessage, AnalystMessage]:
    confidence = (
        round(min(0.95, max(0.25, max(c.relevance_score for c in chunks))), 3) if chunks else 0.0
    )
    latency_ms = round((time.perf_counter() - started) * 1000)
    asst_msg = AnalystMessage(
        workspace_id=workspace_id,
        session_id=sess.id,
        role="assistant",
        content=answer_text,
        response_mode=mode,
        provider_name=provider_name,
        model_name=model_name,
        citations_json=[c.model_dump() for c in citations],
        grounding_summary_json=grounding,
        recommendations_json=recs,
        confidence=confidence,
        latency_ms=latency_ms,
        token_usage_json=usage,
    )
    db.add(asst_msg)
    sess.summary_text = f"Latest query: {safe_q[:140]} ({len(citations)} citation(s), {mode})"
    db.flush()

    meta: dict[str, Any] = {
        "response_mode": mode,
        "citations_count": len(citations),
        "grounding_passed": grounding.get("grounding_passed"),
    }
    if streaming:
        meta["streaming"] = True

    record_audit_event(
        db,
        action="analyst.question.answered",
        resource_type="analyst_session",
        resource_id=str(sess.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata=meta,
        ip_address=ip_address,
        commit=True,
    )
    db.refresh(sess)
    db.refresh(user_msg)
    db.refresh(asst_msg)
    return sess, user_msg, asst_msg


async def ask_analyst_question(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: AskAnalystRequest,
    llm_transport: httpx.AsyncBaseTransport | None = None,
    settings: Settings | None = None,
    ip_address: str | None = None,
) -> AnalystAskResponse:
    """Retrieve grounded workspace evidence and answer via OpenRouter or fallback."""
    settings = settings or get_settings()
    sess, user_msg, safe_q, chunks, citations, prompt_messages, prep_error = (
        await run_in_threadpool(
            _prepare_analyst_question,
            db,
            workspace_id=workspace_id,
            session_id=session_id,
            actor_user_id=actor_user_id,
            payload=payload,
            settings=settings,
            skip_rate_limit=False,
        )
    )
    if prep_error == "Analyst session not found in workspace.":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=prep_error)
    if prep_error == "Analyst query rate limit exceeded.":
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Analyst query rate limit exceeded. Wait a moment before asking again.",
        )
    assert sess is not None and user_msg is not None

    started = time.perf_counter()
    provider = build_llm_provider(settings, transport=llm_transport)

    if not chunks:
        answer_text = (
            "### Insufficient Workspace Evidence\n\n"
            "No indexed assets, vulnerabilities, attack paths, ML detections, or threat "
            "correlations in this workspace matched your query above the relevance threshold.\n\n"
            "Try ingesting security scans, running vulnerability enrichment or ML detection, "
            "or clicking **Reindex Knowledge Base** before re-asking."
        )
        mode = "insufficient_evidence"
        provider_name = "grounding_guard"
        model_name = "deterministic"
        grounding: dict[str, Any] = {
            "valid_citation_ids": [],
            "unknown_citation_ids": [],
            "ungrounded_cves": [],
            "ungrounded_attack_techniques": [],
            "grounding_passed": True,
        }
        recs: list[dict[str, str]] = []
        usage: dict[str, Any] = {}
    else:
        if provider.is_configured():
            try:
                llm_res = await provider.generate(
                    prompt_messages,
                    max_tokens=settings.llm_max_tokens,
                    temperature=settings.llm_temperature,
                )
                audited_text, grounding = verify_response_grounding(llm_res.content, chunks)
                answer_text = audited_text
                mode = "llm"
                provider_name = llm_res.provider_name
                model_name = llm_res.model_name
                recs = _extract_recommendations(audited_text, chunks)
                usage = llm_res.token_usage
            except LLMProviderError as exc:
                answer_text, recs = build_extractive_grounded_answer(
                    question=safe_q,
                    chunks=chunks,
                    provider_reason=f"Provider fallback: {exc}",
                )
                _, grounding = verify_response_grounding(answer_text, chunks)
                mode = "extractive_fallback"
                provider_name = provider.provider_name
                model_name = "extractive-grounded-v1"
                usage = {}
        else:
            answer_text, recs = build_extractive_grounded_answer(
                question=safe_q,
                chunks=chunks,
                provider_reason="OpenRouter API key not configured; extractive grounded synthesis",
            )
            _, grounding = verify_response_grounding(answer_text, chunks)
            mode = "extractive_fallback"
            provider_name = provider.provider_name
            model_name = "extractive-grounded-v1"
            usage = {}

    sess, user_msg, asst_msg = await run_in_threadpool(
        _finalize_analyst_answer,
        db,
        workspace_id=workspace_id,
        sess=sess,
        user_msg=user_msg,
        safe_q=safe_q,
        chunks=chunks,
        citations=citations,
        answer_text=answer_text,
        mode=mode,
        provider_name=provider_name,
        model_name=model_name,
        grounding=grounding,
        recs=recs,
        usage=usage,
        started=started,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        streaming=False,
    )
    return AnalystAskResponse(
        session=AnalystSessionOut.model_validate(sess),
        user_message=AnalystMessageOut.model_validate(user_msg),
        assistant_message=AnalystMessageOut.model_validate(asst_msg),
        retrieved_citations=citations,
    )


async def stream_analyst_question(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: AskAnalystRequest,
    llm_transport: httpx.AsyncBaseTransport | None = None,
    settings: Settings | None = None,
    skip_rate_limit: bool = False,
    ip_address: str | None = None,
    is_disconnected: Any = None,
) -> AsyncIterator[str]:
    """Stream provider tokens and persist one grounded assistant message at completion."""
    settings = settings or get_settings()
    sess, user_msg, safe_q, chunks, citations, prompt_messages, prep_error = (
        await run_in_threadpool(
            _prepare_analyst_question,
            db,
            workspace_id=workspace_id,
            session_id=session_id,
            actor_user_id=actor_user_id,
            payload=payload,
            settings=settings,
            skip_rate_limit=skip_rate_limit,
        )
    )
    if prep_error is not None or sess is None or user_msg is None:
        yield f"event: error\ndata: {json.dumps({'message': prep_error or 'Invalid session.'})}\n\n"
        return

    yield f"event: citations\ndata: {json.dumps([c.model_dump() for c in citations])}\n\n"

    started = time.perf_counter()
    provider = build_llm_provider(settings, transport=llm_transport)
    accumulated = ""
    mode = "llm"
    provider_name = provider.provider_name
    model_name = provider.model_name
    usage: dict[str, Any] = {}
    grounding: dict[str, Any] = {
        "valid_citation_ids": [],
        "unknown_citation_ids": [],
        "ungrounded_cves": [],
        "ungrounded_attack_techniques": [],
        "grounding_passed": True,
    }
    recs: list[dict[str, str]] = []
    accumulated_was_streamed = False

    if not chunks:
        accumulated = (
            "### Insufficient Workspace Evidence\n\n"
            "No indexed workspace evidence matched this query above the relevance threshold."
        )
        mode = "insufficient_evidence"
        provider_name = "grounding_guard"
        model_name = "deterministic"
        grounding["grounding_passed"] = True
    elif not provider.is_configured():
        accumulated, recs = build_extractive_grounded_answer(
            question=safe_q,
            chunks=chunks,
            provider_reason="OpenRouter API key not configured; extractive grounded synthesis",
        )
        _, grounding = verify_response_grounding(accumulated, chunks)
        mode = "extractive_fallback"
        model_name = "extractive-grounded-v1"
        accumulated_was_streamed = False
    else:
        try:
            sentence_buffer = ""
            async for token in provider.stream_generate(
                prompt_messages,
                max_tokens=settings.llm_max_tokens,
                temperature=settings.llm_temperature,
            ):
                if is_disconnected is not None:
                    try:
                        if await is_disconnected():
                            yield 'event: cancelled\ndata: {"cancelled":true}\n\n'
                            break
                    except TypeError:
                        if is_disconnected():
                            yield 'event: cancelled\ndata: {"cancelled":true}\n\n'
                            break
                sentence_buffer += token
                while any(marker in sentence_buffer for marker in ("\n", ".", "!", "?")):
                    cut_positions = [
                        sentence_buffer.find(marker)
                        for marker in ("\n", ".", "!", "?")
                        if marker in sentence_buffer
                    ]
                    cut = min(cut_positions) + 1
                    segment = sentence_buffer[:cut]
                    sentence_buffer = sentence_buffer[cut:]
                    audited_segment, segment_grounding = verify_response_grounding(segment, chunks)
                    if segment_grounding.get("grounding_passed"):
                        accumulated += audited_segment
                        yield f"event: token\ndata: {json.dumps({'delta': audited_segment})}\n\n"
                    else:
                        accumulated += audited_segment
            if sentence_buffer:
                audited_tail, tail_grounding = verify_response_grounding(sentence_buffer, chunks)
                if tail_grounding.get("grounding_passed"):
                    accumulated += audited_tail
                    yield f"event: token\ndata: {json.dumps({'delta': audited_tail})}\n\n"
                else:
                    accumulated += audited_tail
        except LLMProviderError as exc:
            accumulated, recs = build_extractive_grounded_answer(
                question=safe_q,
                chunks=chunks,
                provider_reason=f"Provider fallback: {exc}",
            )
            _, grounding = verify_response_grounding(accumulated, chunks)
            mode = "extractive_fallback"
            model_name = "extractive-grounded-v1"
            yield f"event: fallback\ndata: {json.dumps({'message': str(exc)})}\n\n"
            for idx in range(0, len(accumulated), 180):
                delta = accumulated[idx : idx + 180]
                yield f"event: token\ndata: {json.dumps({'delta': delta})}\n\n"
            accumulated_was_streamed = True

    if mode in ("insufficient_evidence", "extractive_fallback") and not accumulated_was_streamed:
        for idx in range(0, len(accumulated), 180):
            yield f"event: token\ndata: {json.dumps({'delta': accumulated[idx : idx + 180]})}\n\n"

    if accumulated:
        audited_text, grounding = verify_response_grounding(accumulated, chunks)
        accumulated = audited_text

    recs = recs or _extract_recommendations(accumulated, chunks)
    sess, _, asst_msg = await run_in_threadpool(
        _finalize_analyst_answer,
        db,
        workspace_id=workspace_id,
        sess=sess,
        user_msg=user_msg,
        safe_q=safe_q,
        chunks=chunks,
        citations=citations,
        answer_text=accumulated,
        mode=mode,
        provider_name=provider_name,
        model_name=model_name,
        grounding=grounding,
        recs=recs,
        usage=usage,
        started=started,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        streaming=True,
    )
    done_payload = {
        "session": AnalystSessionOut.model_validate(sess).model_dump(mode="json"),
        "assistant_message": AnalystMessageOut.model_validate(asst_msg).model_dump(mode="json"),
        "retrieved_citations": [c.model_dump() for c in citations],
    }
    yield f"event: done\ndata: {json.dumps(done_payload)}\n\n"
