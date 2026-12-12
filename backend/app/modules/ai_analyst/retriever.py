"""Workspace-scoped pgvector indexer and hybrid RAG evidence retriever."""

import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.modules.ai_analyst.embedder import embed_query, embed_texts
from app.modules.ai_analyst.models import (
    IntelThreatContext,
    KnowledgeEmbedding,
    ThreatCorrelation,
)
from app.modules.ai_analyst.prompts import RetrievedChunk
from app.modules.ai_analyst.sanitizer import sanitize_untrusted_text
from app.modules.assets.models import Asset
from app.modules.attack_paths.models import AttackPath, AttackPathAnalysisRun
from app.modules.ingestion.models import SecurityFinding
from app.modules.ml_detection.models import ThreatDetection
from app.modules.vuln_intel.models import MitreTechnique, VulnerabilityFinding

EXACT_TOKEN_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,7}|T1\d{3}(?:\.\d{3})?|(?:AST|VUL|FND|PAT|DET|COR|ATT)-[A-Za-z0-9_.-]+)\b",
    re.IGNORECASE,
)


def _short_id(raw_id: Any) -> str:
    return str(raw_id).replace("-", "")[:8]


def _doc_fp(workspace_id: uuid.UUID, source_type: str, source_id: str, chunk_index: int) -> str:
    raw = f"{workspace_id}|{source_type}|{source_id}|{chunk_index}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


def _route_for_source(source_type: str, source_id: str) -> str | None:
    routes = {
        "asset": f"/assets/{source_id}",
        "vulnerability": f"/vulnerabilities/{source_id}",
        "finding": f"/findings/{source_id}",
        "attack_path": f"/attack-paths/{source_id}",
        "detection": f"/ml-analytics/{source_id}",
        "correlation": "/intelligence",
    }
    return routes.get(source_type)


def reindex_workspace_knowledge(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> dict[str, Any]:
    """Chunk, sanitize, embed (`all-MiniLM-L6-v2`), and index workspace knowledge in pgvector."""
    settings = get_settings()
    now = datetime.now(UTC)
    docs: list[dict[str, Any]] = []
    injection_hits = 0

    def _add_doc(
        *,
        source_type: str,
        source_id: str,
        citation_id: str,
        title: str,
        raw_text: str,
        is_verified_fact: bool,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        nonlocal injection_hits
        safe_title, inj_t = sanitize_untrusted_text(title, max_len=300)
        safe_body, inj_b = sanitize_untrusted_text(raw_text, max_len=1100)
        flagged = inj_t or inj_b
        if flagged:
            injection_hits += 1
        meta = dict(metadata or {})
        meta["injection_sanitized"] = flagged
        meta["route_path"] = _route_for_source(source_type, source_id)
        docs.append(
            {
                "doc_fingerprint": _doc_fp(workspace_id, source_type, source_id, 0),
                "source_type": source_type,
                "source_id": source_id,
                "citation_id": citation_id,
                "chunk_index": 0,
                "title": safe_title,
                "chunk_text": safe_body,
                "is_verified_fact": is_verified_fact,
                "metadata_json": meta,
            }
        )

    assets = list(
        db.scalars(
            select(Asset).where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
        ).all()
    )
    asset_names = {a.id: a.name for a in assets}
    for a in assets:
        _add_doc(
            source_type="asset",
            source_id=str(a.id),
            citation_id=f"AST-{_short_id(a.id)}",
            title=f"Asset {a.name} ({a.asset_type}, {a.criticality})",
            raw_text=(
                f"Asset '{a.name}' type={a.asset_type} environment={a.environment} "
                f"criticality={a.criticality} hostname={a.hostname or 'n/a'} "
                f"ip={a.ip_address or 'n/a'} os={a.operating_system or 'n/a'} "
                f"tags={', '.join(a.tags or [])}. {a.description or ''}"
            ),
            is_verified_fact=True,
            metadata={"asset_id": str(a.id), "criticality": a.criticality},
        )

    vulns = list(
        db.scalars(
            select(VulnerabilityFinding).where(VulnerabilityFinding.workspace_id == workspace_id)
        ).all()
    )
    referenced_techs: set[str] = set()
    for v in vulns:
        for t in v.mitre_technique_ids or []:
            referenced_techs.add(t)
        asset_label = asset_names.get(v.asset_id, str(v.asset_id)) if v.asset_id else "unassigned"
        _add_doc(
            source_type="vulnerability",
            source_id=str(v.id),
            citation_id=f"VUL-{_short_id(v.id)}",
            title=f"{v.primary_cve_id or v.title} ({v.priority_level})",
            raw_text=(
                f"Canonical vulnerability '{v.title}' on asset '{asset_label}' package="
                f"{v.package_name or 'n/a'}@{v.package_version or 'n/a'} "
                f"fixed_version={v.fixed_version or 'n/a'} CVE={v.primary_cve_id or 'none'} "
                f"KEV={v.is_kev} CVSS={v.cvss_score} EPSS={v.epss_probability} "
                f"priority={v.priority_level}({v.priority_score}) triage={v.triage_status} "
                f"ATT&CK={','.join(v.mitre_technique_ids or [])}. "
                f"Remediation: {v.remediation or v.description or ''}"
            ),
            is_verified_fact=True,
            metadata={
                "asset_id": str(v.asset_id) if v.asset_id else None,
                "cve": v.primary_cve_id,
                "is_kev": v.is_kev,
            },
        )

    findings = list(
        db.scalars(
            select(SecurityFinding)
            .where(SecurityFinding.workspace_id == workspace_id)
            .order_by(SecurityFinding.detected_at.desc())
            .limit(100)
        ).all()
    )
    for sf in findings:
        _add_doc(
            source_type="finding",
            source_id=str(sf.id),
            citation_id=f"FND-{_short_id(sf.id)}",
            title=f"[{sf.source_scanner}] {sf.title}",
            raw_text=(
                f"Scanner {sf.source_scanner} rule={sf.rule_id or 'n/a'} severity={sf.severity} "
                f"file={sf.file_path or 'n/a'}:{sf.line_start or '-'} "
                f"pkg={sf.package_name or 'n/a'} cves={','.join(sf.cve_ids or [])} "
                f"cwes={','.join(sf.cwe_ids or [])}. {sf.description or ''} {sf.remediation or ''}"
            ),
            is_verified_fact=True,
        )

    latest_ap = db.scalar(
        select(AttackPathAnalysisRun)
        .where(
            AttackPathAnalysisRun.workspace_id == workspace_id,
            AttackPathAnalysisRun.status == "completed",
        )
        .order_by(AttackPathAnalysisRun.completed_at.desc())
    )
    if latest_ap is not None:
        paths = list(
            db.scalars(
                select(AttackPath)
                .where(AttackPath.analysis_run_id == latest_ap.id)
                .order_by(AttackPath.overall_risk_score.desc())
                .limit(50)
            ).all()
        )
        for ap in paths:
            narrative = str((ap.explanation_json or {}).get("narrative") or "")
            _add_doc(
                source_type="attack_path",
                source_id=str(ap.id),
                citation_id=f"PAT-{_short_id(ap.id)}",
                title=f"Attack Path: {ap.title} ({ap.risk_level})",
                raw_text=(
                    f"Candidate attack path '{ap.title}' from entry '{ap.entry_display_name}' to "
                    f"crown jewel '{ap.target_display_name}' hops={ap.hop_count} "
                    f"risk_score={ap.overall_risk_score}/100 ({ap.risk_level}) "
                    f"classification={ap.path_classification} confidence={ap.confidence_score} "
                    f"evidence_coverage={ap.evidence_coverage_pct}%. {narrative}"
                ),
                is_verified_fact=ap.path_classification == "evidence_supported",
                metadata={"risk_level": ap.risk_level, "classification": ap.path_classification},
            )

    detections = list(
        db.scalars(
            select(ThreatDetection)
            .where(ThreatDetection.workspace_id == workspace_id)
            .order_by(ThreatDetection.aegis_risk_score.desc())
            .limit(80)
        ).all()
    )
    for det in detections:
        top_feats = ", ".join(
            f"{a.get('feature')}={a.get('value')}"
            for a in (det.feature_attributions_json or [])[:3]
            if isinstance(a, dict)
        )
        _add_doc(
            source_type="detection",
            source_id=str(det.id),
            citation_id=f"DET-{_short_id(det.id)}",
            title=f"ML Detection: {det.title}",
            raw_text=(
                f"Detection model={det.detection_source} signal_kind={det.signal_kind} "
                f"severity={det.severity} aegis_risk={det.aegis_risk_score}/100 "
                f"anomaly_score={det.anomaly_score} calibrated_prob={det.calibrated_probability} "
                f"triage={det.triage_status} synthetic_demo={det.is_synthetic_demo} "
                f"linked_cves={','.join(det.correlated_cves_json or [])} "
                f"top_features=[{top_feats}]. {det.description}"
            ),
            is_verified_fact=False,
            metadata={"is_synthetic_demo": det.is_synthetic_demo, "signal_kind": det.signal_kind},
        )

    correlations = list(
        db.scalars(
            select(ThreatCorrelation).where(ThreatCorrelation.workspace_id == workspace_id)
        ).all()
    )
    for cor in correlations:
        _add_doc(
            source_type="correlation",
            source_id=str(cor.id),
            citation_id=f"COR-{_short_id(cor.id)}",
            title=f"Correlation ({cor.correlation_type}): {cor.title}",
            raw_text=(
                f"Correlation classification={cor.evidence_classification} "
                f"confidence={cor.confidence} severity={cor.severity} status={cor.status} "
                f"cves={','.join(cor.cve_ids_json or [])} "
                f"mitre={','.join(cor.mitre_technique_ids_json or [])}. {cor.summary}"
            ),
            is_verified_fact=cor.evidence_classification == "verified_intelligence",
            metadata={"evidence_classification": cor.evidence_classification},
        )

    if referenced_techs:
        tech_rows = list(
            db.scalars(
                select(MitreTechnique).where(MitreTechnique.technique_id.in_(referenced_techs))
            ).all()
        )
        ctx_rows = list(
            db.scalars(
                select(IntelThreatContext).where(
                    IntelThreatContext.technique_id.in_(referenced_techs)
                )
            ).all()
        )
        ctx_names_by_tech: dict[str, list[str]] = {}
        for ctx in ctx_rows:
            ctx_names_by_tech.setdefault(ctx.technique_id, []).append(
                f"{ctx.name} ({ctx.external_id})"
            )
        for tech in tech_rows:
            groups_str = ", ".join(ctx_names_by_tech.get(tech.technique_id, [])[:5])
            _add_doc(
                source_type="mitre_technique",
                source_id=tech.technique_id,
                citation_id=f"ATT-{tech.technique_id}",
                title=f"MITRE ATT&CK {tech.technique_id}: {tech.name}",
                raw_text=(
                    f"Technique {tech.technique_id} ({tech.name}) tactics="
                    f"{','.join(tech.tactic_names or [])}. {tech.description or ''} "
                    + (f"Reference STIX actors/campaigns: {groups_str}." if groups_str else "")
                ),
                is_verified_fact=True,
            )

    if docs:
        vectors = embed_texts(
            [f"{d['title']}\n{d['chunk_text']}" for d in docs],
            model_name=settings.rag_embedding_model,
        )
        for doc, vec in zip(docs, vectors, strict=True):
            stmt = (
                pg_insert(KnowledgeEmbedding)
                .values(
                    id=uuid.uuid4(),
                    workspace_id=workspace_id,
                    embedding=vec,
                    indexed_at=now,
                    **doc,
                )
                .on_conflict_do_update(
                    constraint="uq_knowledge_embeddings_ws_fp",
                    set_={
                        "source_type": doc["source_type"],
                        "source_id": doc["source_id"],
                        "citation_id": doc["citation_id"],
                        "title": doc["title"],
                        "chunk_text": doc["chunk_text"],
                        "is_verified_fact": doc["is_verified_fact"],
                        "metadata_json": doc["metadata_json"],
                        "embedding": vec,
                        "indexed_at": now,
                    },
                )
            )
            db.execute(stmt)

    # Remove stale embeddings no longer belonging to active workspace records
    valid_fps = [d["doc_fingerprint"] for d in docs]
    del_stmt = delete(KnowledgeEmbedding).where(KnowledgeEmbedding.workspace_id == workspace_id)
    if valid_fps:
        del_stmt = del_stmt.where(KnowledgeEmbedding.doc_fingerprint.not_in(valid_fps))
    res = db.execute(del_stmt)
    removed = int(res.rowcount or 0)
    db.commit()

    by_type: dict[str, int] = {}
    for d in docs:
        by_type[d["source_type"]] = by_type.get(d["source_type"], 0) + 1

    return {
        "workspace_id": workspace_id,
        "embedding_model": settings.rag_embedding_model,
        "documents_indexed": len(docs),
        "chunks_removed": removed,
        "sanitized_injection_count": injection_hits,
        "indexed_by_type": by_type,
        "status": "completed",
    }


def retrieve_workspace_evidence(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    query: str,
    top_k: int | None = None,
    min_relevance: float | None = None,
    focus_entity_type: str | None = None,
    focus_entity_id: str | None = None,
) -> list[RetrievedChunk]:
    """Hybrid pgvector cosine + exact identifier retrieval strictly isolated per workspace."""
    settings = get_settings()
    k = top_k or settings.rag_top_k
    threshold = min_relevance if min_relevance is not None else settings.rag_min_relevance

    q_vec = embed_query(query, model_name=settings.rag_embedding_model)
    dist_col = KnowledgeEmbedding.embedding.cosine_distance(q_vec).label("distance")

    candidate_limit = min(60, max(k * 4, 24))
    rows = db.execute(
        select(KnowledgeEmbedding, dist_col)
        .where(KnowledgeEmbedding.workspace_id == workspace_id)
        .order_by(dist_col.asc())
        .limit(candidate_limit)
    ).all()

    exact_tokens = [tok.upper() for tok in EXACT_TOKEN_RE.findall(query)]
    stop_terms = {"the", "and", "for", "with", "what", "which"}
    query_terms = [
        t for t in re.findall(r"[a-z0-9_.-]{3,}", query.lower()) if t not in stop_terms
    ]

    # Also ensure any explicitly focused entity row in this workspace is considered
    seen_ids: set[uuid.UUID] = {row.id for row, _ in rows}
    if focus_entity_id:
        extra = db.scalars(
            select(KnowledgeEmbedding).where(
                KnowledgeEmbedding.workspace_id == workspace_id,
                KnowledgeEmbedding.source_id == focus_entity_id,
            )
        ).all()
        for row in extra:
            if row.id not in seen_ids:
                rows.append((row, 0.35))
                seen_ids.add(row.id)

    scored: list[RetrievedChunk] = []
    for row, distance in rows:
        cosine_sim = max(0.0, 1.0 - float(distance))
        haystack = f"{row.citation_id} {row.title} {row.chunk_text}".upper()
        exact_hits = sum(1 for tok in exact_tokens if tok in haystack)
        term_hits = sum(1 for term in query_terms if term in haystack.lower())
        kw_boost = min(0.28, exact_hits * 0.16 + term_hits * 0.03)
        focus_boost = (
            0.22
            if focus_entity_id and row.source_id == focus_entity_id
            and (not focus_entity_type or row.source_type == focus_entity_type)
            else 0.0
        )
        combined = round(min(1.0, cosine_sim + kw_boost + focus_boost), 4)
        if combined < threshold and not (focus_entity_id and row.source_id == focus_entity_id):
            continue
        scored.append(
            RetrievedChunk(
                citation_id=row.citation_id,
                source_type=row.source_type,
                source_id=row.source_id,
                title=row.title,
                chunk_text=row.chunk_text,
                relevance_score=combined,
                is_verified_fact=row.is_verified_fact,
                metadata=row.metadata_json,
            )
        )

    scored.sort(key=lambda item: item.relevance_score, reverse=True)
    return scored[:k]
