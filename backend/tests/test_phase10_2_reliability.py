"""Stage 10.2 regression tests for reliability, async safety, queries, and streaming."""

from __future__ import annotations

import asyncio
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import (
    DatabaseHealthResult,
    build_engine,
    celery_db_session,
    get_db,
)
from app.core.exceptions import AppError
from app.core.redis_client import RedisHealthResult
from app.core.streaming import iter_file_chunks
from app.main import create_app
from app.modules.ai_analyst import correlator as ai_correlator_mod
from app.modules.ai_analyst import service as ai_service_mod
from app.modules.ai_analyst import tasks as ai_tasks_mod
from app.modules.ai_analyst.schemas import (
    AskAnalystRequest,
    CorrelationRunRequest,
    ReindexKnowledgeRequest,
)
from app.modules.attack_paths import service as ap_service_mod
from app.modules.attack_paths import tasks as ap_tasks_mod
from app.modules.attack_paths.schemas import AttackPathAnalyzeRequest
from app.modules.evidence import router as evidence_router_mod
from app.modules.graph import sync as graph_sync_mod
from app.modules.graph import tasks as graph_tasks_mod
from app.modules.ingestion import scanners as ing_scanners_mod
from app.modules.ingestion import service as ing_service_mod
from app.modules.ingestion import tasks as ingestion_tasks_mod
from app.modules.investigations import service as inv_service_mod
from app.modules.ml_detection import service as ml_service_mod
from app.modules.ml_detection import tasks as ml_tasks_mod
from app.modules.ml_detection.schemas import RunDetectionRequest, TrainModelsRequest
from app.modules.reports import generator as report_gen_mod
from app.modules.reports import router as report_router_mod
from app.modules.reports.models import GeneratedReport
from app.modules.vuln_intel import dedup as vuln_dedup_mod
from app.modules.vuln_intel import service as vuln_service_mod
from app.modules.vuln_intel import tasks as vuln_tasks_mod
from app.modules.workspaces import service as ws_service_mod


class _RetryRequested(Exception):
    def __init__(self, exc: Exception, countdown: int) -> None:
        super().__init__(str(exc))
        self.exc = exc
        self.countdown = countdown


class _FakeScalarResult:
    def __init__(self, items: list[object]) -> None:
        self._items = items

    def all(self) -> list[object]:
        return list(self._items)

    def first(self) -> object | None:
        return self._items[0] if self._items else None


class _FakeDbSession:
    def __init__(self, target_obj: object | None = None) -> None:
        self.target_obj = target_obj
        self.committed = 0
        self.rolled_back = 0
        self.closed = 0
        self.added: list[object] = []

    def get(self, _model: object, _pk: object) -> object | None:
        return self.target_obj

    def scalar(self, stmt: object) -> object | None:
        if "count(" in str(stmt).lower():
            return 0
        return self.target_obj

    def scalars(self, _stmt: object) -> _FakeScalarResult:
        return _FakeScalarResult([])

    def add(self, obj: object) -> None:
        self.added.append(obj)

    def flush(self) -> None:
        return None

    def refresh(self, _obj: object) -> None:
        return None

    def commit(self) -> None:
        self.committed += 1

    def rollback(self) -> None:
        self.rolled_back += 1

    def close(self) -> None:
        self.closed += 1


# ---------------------------------------------------------------------------
# 1. Database pooling, statement timeouts, get_db rollback, celery_db_session
# ---------------------------------------------------------------------------


def test_build_engine_postgres_pool_and_null_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[tuple[str, dict[str, object]]] = []

    def _fake_create_engine(url: str, **kwargs: object) -> str:
        captured.append((url, dict(kwargs)))
        return "fake-engine"

    monkeypatch.setattr("app.core.database.create_engine", _fake_create_engine)
    settings = Settings(
        app_env="test",
        db_pool_size=12,
        db_max_overflow=6,
        db_pool_recycle_seconds=900,
        db_pool_timeout_seconds=10,
        db_statement_timeout_ms=25000,
        worker_db_statement_timeout_ms=90000,
    )

    build_engine("postgresql+psycopg://user:pass@localhost:5434/db", settings=settings)
    assert len(captured) == 1
    _, pg_kwargs = captured[0]
    assert pg_kwargs["pool_pre_ping"] is True
    assert pg_kwargs["pool_size"] == 12
    assert pg_kwargs["max_overflow"] == 6
    assert pg_kwargs["pool_recycle"] == 900
    assert pg_kwargs["pool_timeout"] == 10
    assert pg_kwargs["connect_args"] == {
        "connect_timeout": 2,
        "options": "-c statement_timeout=25000",
    }

    build_engine(
        "postgresql+psycopg://user:pass@localhost:5434/db",
        settings=settings,
        statement_timeout_ms=90000,
        use_null_pool=True,
    )
    _, worker_kwargs = captured[1]
    assert "pool_size" not in worker_kwargs
    assert "max_overflow" not in worker_kwargs
    assert worker_kwargs["poolclass"].__name__ == "NullPool"
    assert worker_kwargs["connect_args"] == {
        "connect_timeout": 2,
        "options": "-c statement_timeout=90000",
    }


def test_get_db_rolls_back_on_exception_and_always_closes() -> None:
    fake_db = _FakeDbSession()
    req = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(db_session_factory=lambda: fake_db))
    )

    gen = get_db(req)  # type: ignore[arg-type]
    yielded = next(gen)
    assert yielded is fake_db
    with pytest.raises(RuntimeError):
        gen.throw(RuntimeError("handler crash"))
    assert fake_db.rolled_back == 1
    assert fake_db.closed == 1


def test_celery_db_session_disposes_engine_and_rolls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_db = _FakeDbSession()
    disposed = {"count": 0}
    captured_args: dict[str, object] = {}

    class _EngineStub:
        def dispose(self) -> None:
            disposed["count"] += 1

    def _fake_build_engine(url: str, **kwargs: object) -> _EngineStub:
        captured_args["url"] = url
        captured_args.update(kwargs)
        return _EngineStub()

    monkeypatch.setattr("app.core.database.build_engine", _fake_build_engine)
    monkeypatch.setattr("app.core.database.build_session_factory", lambda _eng: lambda: fake_db)

    settings = Settings(app_env="test", worker_db_statement_timeout_ms=77000)
    with pytest.raises(RuntimeError):
        with celery_db_session(settings) as db:
            assert db is fake_db
            raise RuntimeError("task boom")

    assert captured_args["use_null_pool"] is True
    assert captured_args["statement_timeout_ms"] == 77000
    assert fake_db.rolled_back == 1
    assert fake_db.closed == 1
    assert disposed["count"] == 1


# ---------------------------------------------------------------------------
# 2. Liveness (/health/live) vs Readiness (/health, /health/ready)
# ---------------------------------------------------------------------------


def test_liveness_probe_does_not_hit_db_or_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail_probe(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("Liveness probe must not query DB or Redis")

    monkeypatch.setattr("app.modules.system.service.check_database_health", _fail_probe)
    monkeypatch.setattr("app.modules.system.service.check_redis_health", _fail_probe)

    app = create_app(
        settings_override=Settings(
            app_env="test",
            trusted_hosts=["api.example.com"],
            database_url=(
                "postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph"
            ),
        )
    )
    with TestClient(app) as client:
        # Even with arbitrary Host header (container probe IP), /health/live succeeds cleanly.
        resp = client.get("/health/live", headers={"Host": "10.0.0.42:8000"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "alive"
        assert body["environment"] == "test"


def test_readiness_alias_reports_probe_status(
    monkeypatch: pytest.MonkeyPatch, test_client: TestClient
) -> None:
    monkeypatch.setattr(
        "app.modules.system.service.check_database_health",
        lambda _eng: DatabaseHealthResult(
            status="healthy", latency_ms=1.0, pgvector_enabled=True, pgvector_version="0.8.0"
        ),
    )
    monkeypatch.setattr(
        "app.modules.system.service.check_redis_health",
        lambda _url: RedisHealthResult(status="healthy", latency_ms=0.5),
    )
    ok_resp = test_client.get("/health/ready")
    assert ok_resp.status_code == 200
    assert ok_resp.json()["status"] == "healthy"

    monkeypatch.setattr(
        "app.modules.system.service.check_redis_health",
        lambda _url: RedisHealthResult(status="unhealthy", latency_ms=2000.0, error="timeout"),
    )
    fail_resp = test_client.get("/health/ready")
    assert fail_resp.status_code == 503
    assert fail_resp.json()["status"] == "degraded"


# ---------------------------------------------------------------------------
# 3. Celery retry, backoff, permanent failures, exhaustion & idempotency
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mod", "task_attr", "exec_attr", "audit_action", "expected_countdown_0"),
    [
        (
            ap_tasks_mod,
            "run_attack_path_analysis_task",
            "execute_attack_path_analysis",
            "attack_path.analysis.failed",
            30,
        ),
        (ml_tasks_mod, "run_ml_training_task", "execute_training_run", "ml.training.failed", 30),
        (
            ai_tasks_mod,
            "run_intel_correlation_task",
            "execute_workspace_correlation",
            "intel.correlation.failed",
            30,
        ),
    ],
)
def test_phase6_to_8_run_tasks_retry_backoff_exhaustion_and_idempotency(
    monkeypatch: pytest.MonkeyPatch,
    mod: object,
    task_attr: str,
    exec_attr: str,
    audit_action: str,
    expected_countdown_0: int,
) -> None:
    run_id = str(uuid.uuid4())
    ws_id = uuid.uuid4()
    run_obj = SimpleNamespace(
        id=uuid.UUID(run_id),
        workspace_id=ws_id,
        status="queued",
        error_message=None,
        completed_at=None,
    )
    fake_db = _FakeDbSession(run_obj)
    audit_events: list[dict[str, object]] = []

    @contextmanager
    def _fake_celery_db(_settings: object = None):
        yield fake_db

    monkeypatch.setattr(mod, "celery_db_session", _fake_celery_db)
    monkeypatch.setattr(mod, "record_audit_event", lambda *_a, **kw: audit_events.append(dict(kw)))

    task = getattr(mod, task_attr)
    monkeypatch.setattr(
        task,
        "retry",
        lambda exc, countdown: (_ for _ in ()).throw(_RetryRequested(exc, countdown)),
    )

    # 1. Transient failure retries with exponential backoff
    monkeypatch.setattr(
        mod,
        exec_attr,
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("transient db blip")),
    )
    task.push_request(retries=0)
    try:
        with pytest.raises(_RetryRequested) as r0:
            task.run(run_id, str(ws_id))
        assert r0.value.countdown == expected_countdown_0
    finally:
        task.pop_request()

    # 2. Retry exhaustion persists terminal failed status + audit metadata
    task.push_request(retries=2)
    try:
        with pytest.raises(RuntimeError):
            task.run(run_id, str(ws_id))
        assert run_obj.status == "failed"
        assert audit_events and audit_events[-1]["action"] == audit_action
        assert audit_events[-1]["metadata"]["attempts_exhausted"] is True  # type: ignore[index]
    finally:
        task.pop_request()

    # 3. Permanent ValueError does NOT retry
    audit_events.clear()
    run_obj.status = "queued"
    monkeypatch.setattr(
        mod, exec_attr, lambda *_a, **_kw: (_ for _ in ()).throw(ValueError("bad input"))
    )
    task.push_request(retries=0)
    try:
        with pytest.raises(ValueError):
            task.run(run_id, str(ws_id))
        assert run_obj.status == "failed"
        assert audit_events[-1]["metadata"]["permanent_failure"] is True  # type: ignore[index]
    finally:
        task.pop_request()

    # 4. Already completed task skips re-execution
    run_obj.status = "completed"
    monkeypatch.setattr(
        mod, exec_attr, lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("Must not re-run"))
    )
    assert task.run(run_id, str(ws_id))["status"] == "completed"


def test_phase3_to_5_sync_tasks_retry_exhaustion_and_idempotency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_id = str(uuid.uuid4())
    ws_id = uuid.uuid4()
    audit_events: list[dict[str, object]] = []

    def _check_task(
        mod: object,
        task_attr: str,
        target_obj: object,
        fail_attr: str,
        audit_action: str,
    ) -> None:
        fake_db = _FakeDbSession(target_obj)

        @contextmanager
        def _fake_db_ctx(_settings: object = None):
            yield fake_db

        monkeypatch.setattr(mod, "celery_db_session", _fake_db_ctx)
        monkeypatch.setattr(
            mod, "record_audit_event", lambda *_a, **kw: audit_events.append(dict(kw))
        )
        task = getattr(mod, task_attr)
        monkeypatch.setattr(
            task,
            "retry",
            lambda exc, countdown: (_ for _ in ()).throw(_RetryRequested(exc, countdown)),
        )

        # Transient error triggers backoff retry=15s
        monkeypatch.setattr(
            mod, fail_attr, lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("blip"))
        )
        task.push_request(retries=0)
        try:
            with pytest.raises(_RetryRequested) as r0:
                task.run(run_id)
            assert r0.value.countdown == 15
        finally:
            task.pop_request()

        # Exhausted retries set failed status + audit event
        task.push_request(retries=2)
        try:
            with pytest.raises(RuntimeError):
                task.run(run_id)
            assert target_obj.status == "failed"  # type: ignore[attr-defined]
            assert audit_events[-1]["action"] == audit_action
        finally:
            task.pop_request()

        # Permanent AppError does not retry
        target_obj.status = "queued"  # type: ignore[attr-defined]
        monkeypatch.setattr(
            mod,
            fail_attr,
            lambda *_a, **_kw: (_ for _ in ()).throw(AppError("invalid state", status_code=422)),
        )
        task.push_request(retries=0)
        try:
            with pytest.raises(AppError):
                task.run(run_id)
            assert target_obj.status == "failed"  # type: ignore[attr-defined]
            assert audit_events[-1]["metadata"]["permanent_failure"] is True  # type: ignore[index]
        finally:
            task.pop_request()

    scan_job = SimpleNamespace(
        id=uuid.UUID(run_id),
        workspace_id=ws_id,
        created_by=None,
        status="queued",
        error_message=None,
        completed_at=None,
    )
    _check_task(
        ingestion_tasks_mod,
        "run_scan_job",
        scan_job,
        "execute_scan_job_sync",
        "scan.failed",
    )

    intel_run = SimpleNamespace(
        id=uuid.UUID(run_id),
        workspace_id=ws_id,
        triggered_by=None,
        status="queued",
        error_message=None,
        completed_at=None,
        requested_cve_ids=[],
    )
    _check_task(
        vuln_tasks_mod,
        "run_intel_sync_task",
        intel_run,
        "run_intel_sync_for_workspace",
        "intel.sync.failed",
    )

    graph_run = SimpleNamespace(
        id=uuid.UUID(run_id),
        workspace_id=ws_id,
        triggered_by=None,
        status="queued",
        error_message=None,
        completed_at=None,
    )
    _check_task(
        graph_tasks_mod,
        "run_graph_sync_task",
        graph_run,
        "sync_workspace_graph",
        "graph.sync.failed",
    )


# ---------------------------------------------------------------------------
# 4. Broker dispatch failures return 503 and persist failed state
# ---------------------------------------------------------------------------


def test_broker_dispatch_failures_return_503_and_mark_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_id = uuid.uuid4()
    actor = SimpleNamespace(id=uuid.uuid4(), email="sec@aegis.local")
    fake_db = _FakeDbSession()

    # Attack paths
    monkeypatch.setattr(ap_service_mod, "record_audit_event", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        ap_tasks_mod.run_attack_path_analysis_task,
        "delay",
        lambda *_a, **_kw: (_ for _ in ()).throw(ConnectionError("redis down")),
    )
    with pytest.raises(AppError) as ap_err:
        ap_service_mod.trigger_attack_path_analysis(
            fake_db,  # type: ignore[arg-type]
            workspace_id=ws_id,
            actor=actor,  # type: ignore[arg-type]
            payload=AttackPathAnalyzeRequest(run_async=True),
        )
    assert ap_err.value.status_code == 503
    assert fake_db.added[-1].status == "failed"  # type: ignore[attr-defined]

    # ML training & detection
    fake_db_ml = _FakeDbSession()
    monkeypatch.setattr(ml_service_mod, "record_audit_event", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        ml_tasks_mod.run_ml_training_task,
        "delay",
        lambda *_a, **_kw: (_ for _ in ()).throw(ConnectionError("redis down")),
    )
    monkeypatch.setattr(
        ml_tasks_mod.run_ml_detection_task,
        "delay",
        lambda *_a, **_kw: (_ for _ in ()).throw(ConnectionError("redis down")),
    )
    with pytest.raises(AppError) as ml_train_err:
        ml_service_mod.trigger_ml_training(
            fake_db_ml,  # type: ignore[arg-type]
            workspace_id=ws_id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            request=TrainModelsRequest(run_async=True),
        )
    assert ml_train_err.value.status_code == 503
    assert fake_db_ml.added[-1].status == "failed"  # type: ignore[attr-defined]

    with pytest.raises(AppError) as ml_det_err:
        ml_service_mod.trigger_threat_detection(
            fake_db_ml,  # type: ignore[arg-type]
            workspace_id=ws_id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            request=RunDetectionRequest(run_async=True),
        )
    assert ml_det_err.value.status_code == 503

    # AI Analyst correlation & reindex
    fake_db_ai = _FakeDbSession()
    monkeypatch.setattr(ai_service_mod, "record_audit_event", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        ai_tasks_mod.run_intel_correlation_task,
        "delay",
        lambda *_a, **_kw: (_ for _ in ()).throw(ConnectionError("redis down")),
    )
    monkeypatch.setattr(
        ai_tasks_mod.reindex_knowledge_task,
        "delay",
        lambda *_a, **_kw: (_ for _ in ()).throw(ConnectionError("redis down")),
    )
    with pytest.raises(AppError) as corr_err:
        ai_service_mod.trigger_correlation_run(
            fake_db_ai,  # type: ignore[arg-type]
            workspace_id=ws_id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            payload=CorrelationRunRequest(run_async=True),
        )
    assert corr_err.value.status_code == 503
    assert fake_db_ai.added[-1].status == "failed"  # type: ignore[attr-defined]

    with pytest.raises(AppError) as reidx_err:
        ai_service_mod.trigger_knowledge_reindex(
            fake_db_ai,  # type: ignore[arg-type]
            workspace_id=ws_id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            payload=ReindexKnowledgeRequest(run_async=True),
        )
    assert reidx_err.value.status_code == 503


# ---------------------------------------------------------------------------
# 5. Event-loop offloading via run_in_threadpool in async services
# ---------------------------------------------------------------------------


def test_async_services_offload_sync_db_and_cpu_to_threadpool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    async def _tracked_threadpool(fn, *args, **kwargs):
        calls.append(getattr(fn, "__name__", repr(fn)))
        return fn(*args, **kwargs)

    monkeypatch.setattr(inv_service_mod, "run_in_threadpool", _tracked_threadpool)
    monkeypatch.setattr(
        inv_service_mod,
        "_prepare_investigation_summary_context",
        lambda *_a, **_kw: ("Case A", "open", "high", [], []),
    )
    monkeypatch.setattr(
        inv_service_mod,
        "_persist_investigation_ai_summary",
        lambda *_a, **_kw: SimpleNamespace(
            investigation_id=uuid.uuid4(),
            response_mode="insufficient_evidence",
            provider="openrouter",
            summary="insufficient",
            generated_at=datetime.now(UTC),
        ),
    )

    actor = SimpleNamespace(id=uuid.uuid4(), email="sec@aegis.local")
    asyncio.run(
        inv_service_mod.generate_investigation_ai_summary_service(
            _FakeDbSession(),  # type: ignore[arg-type]
            workspace_id=uuid.uuid4(),
            investigation_id=uuid.uuid4(),
            actor=actor,  # type: ignore[arg-type]
            settings=Settings(app_env="test"),
        )
    )
    assert calls == ["<lambda>", "<lambda>"] or len(calls) == 2

    # Verify ai_analyst stream + ask offload pre/post work and avoid UnboundLocalError
    ai_calls: list[str] = []

    async def _tracked_ai_pool(fn, *args, **kwargs):
        ai_calls.append(getattr(fn, "__name__", repr(fn)))
        return fn(*args, **kwargs)

    sess_obj = SimpleNamespace(
        id=uuid.uuid4(),
        workspace_id=uuid.uuid4(),
        focus_entity_type=None,
        focus_entity_id=None,
        summary_text=None,
    )
    fake_db = _FakeDbSession(sess_obj)
    monkeypatch.setattr(ai_service_mod, "run_in_threadpool", _tracked_ai_pool)
    monkeypatch.setattr(ai_service_mod, "check_analyst_rate_limit", lambda *_a, **_kw: True)
    monkeypatch.setattr(ai_service_mod, "retrieve_workspace_evidence", lambda *_a, **_kw: [])
    monkeypatch.setattr(ai_service_mod, "record_audit_event", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        ai_service_mod.AnalystSessionOut,
        "model_validate",
        classmethod(
            lambda _cls, obj: SimpleNamespace(model_dump=lambda **_kw: {"id": str(obj.id)})
        ),
    )
    monkeypatch.setattr(
        ai_service_mod.AnalystMessageOut,
        "model_validate",
        classmethod(
            lambda _cls, _obj: SimpleNamespace(model_dump=lambda **_kw: {"role": "assistant"})
        ),
    )

    async def _collect_stream() -> list[str]:
        chunks = []
        async for ev in ai_service_mod.stream_analyst_question(
            fake_db,  # type: ignore[arg-type]
            workspace_id=sess_obj.workspace_id,
            session_id=sess_obj.id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            payload=AskAnalystRequest(
                question="What risks affect prod?", auto_reindex_if_empty=False
            ),
            settings=Settings(app_env="test"),
        ):
            chunks.append(ev)
        return chunks

    events = asyncio.run(_collect_stream())
    assert ai_calls == ["_prepare_analyst_question", "_finalize_analyst_answer"]
    assert any("event: done" in e for e in events)


# ---------------------------------------------------------------------------
# 6. Hot-path queries, SQL pagination, and report generator provenance
# ---------------------------------------------------------------------------


def test_list_user_workspaces_uses_batch_count_queries() -> None:
    uid = uuid.uuid4()
    ws1, ws2, ws3 = (
        SimpleNamespace(
            id=uuid.uuid4(),
            name=f"WS{i}",
            slug=f"ws-{i}",
            description=None,
            is_archived=False,
            archived_at=None,
            created_by=uid,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        for i in range(3)
    )
    m1, m2, m3 = (
        SimpleNamespace(role="owner"),
        SimpleNamespace(role="admin"),
        SimpleNamespace(role="viewer"),
    )
    execute_calls = {"n": 0}

    class _BatchDb:
        def execute(self, _stmt: object):
            execute_calls["n"] += 1
            idx = execute_calls["n"]
            res = MagicMock()
            if idx == 1:
                res.all.return_value = [(ws1, m1), (ws2, m2), (ws3, m3)]
            elif idx == 2:
                res.all.return_value = [(ws1.id, 4), (ws2.id, 2)]
            else:
                res.all.return_value = [(ws1.id, 10), (ws3.id, 7)]
            return res

    user = SimpleNamespace(id=uid, default_workspace_id=ws2.id)
    out = ws_service_mod.list_user_workspaces(_BatchDb(), user=user)  # type: ignore[arg-type]
    assert execute_calls["n"] == 3  # Fixed O(1) queries regardless of workspace count
    assert [w.member_count for w in out] == [4, 2, 0]
    assert [w.asset_count for w in out] == [10, 0, 7]
    assert [w.is_default for w in out] == [False, True, False]


def test_report_generator_uses_primary_scanner_and_selective_queries() -> None:
    ws_id = uuid.uuid4()
    report = GeneratedReport(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        report_type="vulnerability_remediation",
        title="Vuln Report",
        report_format="json",
        scope_summary="Full",
        status="running",
    )
    vuln = SimpleNamespace(
        primary_scanner="trivy",
        primary_cve_id="CVE-2025-1234",
        title="OpenSSL flaw",
        package_name="openssl",
        package_version="1.1.1",
        cvss_score=9.8,
        epss_probability=0.82,
        is_kev=True,
        priority_level="critical",
        priority_score=95.0,
        triage_status="new",
    )
    queried_sql_text: list[str] = []

    class _SelectiveDb:
        def scalar(self, stmt: object):
            text_sql = str(stmt)
            queried_sql_text.append(text_sql)
            if "FROM workspaces" in text_sql:
                return SimpleNamespace(id=ws_id, name="SecOps")
            if "FROM assets" in text_sql:
                return 5
            return None

        def scalars(self, stmt: object):
            text_sql = str(stmt)
            queried_sql_text.append(text_sql)
            return _FakeScalarResult([vuln] if "FROM vulnerability_findings" in text_sql else [])

    payload, _meth, _lim = report_gen_mod.build_report_payload(_SelectiveDb(), report=report)  # type: ignore[arg-type]
    assert "trivy" in payload["provenance_sources"]
    assert "CISA KEV" in payload["provenance_sources"]
    assert not any("FROM attack_paths" in q for q in queried_sql_text)
    assert not any("FROM threat_detections" in q for q in queried_sql_text)
    assert not any("FROM threat_correlations" in q for q in queried_sql_text)
    assert payload["verified_facts"]["summary_metrics"]["total_vulnerabilities"] == 1


# ---------------------------------------------------------------------------
# 7. Chunked streaming file downloads & descriptor closure
# ---------------------------------------------------------------------------


def test_iter_file_chunks_streams_and_closes_handle_on_early_abort(tmp_path: Path) -> None:
    target = tmp_path / "artifact.bin"
    payload = b"0123456789ABCDEF" * 4
    target.write_bytes(payload)

    stream = iter_file_chunks(target, chunk_size=16)
    first = next(stream)
    assert first == payload[:16]
    stream.close()  # Must close underlying descriptor so unlink succeeds immediately on Windows
    target.unlink()
    assert not target.exists()


def test_evidence_and_report_download_routes_stream_with_content_length(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ev_file = tmp_path / "ev.log"
    ev_data = b"line1\nline2\n" * 100
    ev_file.write_bytes(ev_data)

    monkeypatch.setattr(
        evidence_router_mod,
        "prepare_evidence_download_stream_service",
        lambda *_a, **_kw: (ev_file, None, len(ev_data), "ev.log", "text/plain"),
    )
    req = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(settings=Settings(app_env="test"))),
        headers={},
        client=None,
    )
    ctx = SimpleNamespace(
        workspace=SimpleNamespace(id=uuid.uuid4()),
        user=SimpleNamespace(id=uuid.uuid4()),
    )

    ev_resp = evidence_router_mod.download_evidence_route(
        workspace_id=ctx.workspace.id,
        evidence_id=uuid.uuid4(),
        request=req,  # type: ignore[arg-type]
        db=_FakeDbSession(),  # type: ignore[arg-type]
        ctx=ctx,  # type: ignore[arg-type]
    )
    assert isinstance(ev_resp, StreamingResponse)
    assert ev_resp.headers["Content-Length"] == str(len(ev_data))
    assert ev_resp.headers["X-Content-Type-Options"] == "nosniff"

    rep_file = tmp_path / "report.pdf"
    rep_data = b"%PDF-1.4\n..."
    rep_file.write_bytes(rep_data)
    monkeypatch.setattr(
        report_router_mod,
        "prepare_report_download_stream_service",
        lambda *_a, **_kw: (rep_file, None, len(rep_data), "rep.pdf", "application/pdf"),
    )
    rep_resp = report_router_mod.download_report_route(
        workspace_id=ctx.workspace.id,
        report_id=uuid.uuid4(),
        request=req,  # type: ignore[arg-type]
        db=_FakeDbSession(),  # type: ignore[arg-type]
        ctx=ctx,  # type: ignore[arg-type]
    )
    assert isinstance(rep_resp, StreamingResponse)
    assert rep_resp.headers["Content-Length"] == str(len(rep_data))
    assert rep_resp.headers["X-Content-Type-Options"] == "nosniff"


# ---------------------------------------------------------------------------
# 8. SQL pagination, scalar projection, asset pre-load, and artifact bounds
# ---------------------------------------------------------------------------


def test_attack_paths_list_uses_sql_count_offset_and_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_id = uuid.uuid4()
    run_obj = SimpleNamespace(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        triggered_by=None,
        celery_task_id=None,
        status="completed",
        methodology_version="ap-risk-v1.0",
        max_hops=5,
        max_paths_per_pair=5,
        include_inferred=True,
        entry_point_count=1,
        crown_jewel_count=1,
        candidate_path_count=12,
        critical_path_count=2,
        high_path_count=3,
        chokepoint_count=1,
        summary_json={},
        error_message=None,
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        duration_ms=50,
        created_at=datetime.now(UTC),
    )
    executed_stmts: list[str] = []

    class _PagedDb:
        def scalar(self, stmt: object):
            sql = str(stmt)
            executed_stmts.append(sql)
            if "count(" in sql.lower():
                return 25
            return None

        def scalars(self, stmt: object):
            executed_stmts.append(str(stmt))
            return _FakeScalarResult([])

    monkeypatch.setattr(ap_service_mod, "_latest_completed_run", lambda *_a, **_kw: run_obj)
    res = ap_service_mod.list_candidate_paths(
        _PagedDb(),  # type: ignore[arg-type]
        workspace_id=ws_id,
        page=3,
        page_size=5,
    )
    assert res.total == 25
    assert res.page == 3
    assert res.page_size == 5
    assert any("OFFSET" in s.upper() and "LIMIT" in s.upper() for s in executed_stmts)


def test_vuln_summary_uses_scalar_projection_and_dedup_preloads_assets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_id = uuid.uuid4()
    asset_id = uuid.uuid4()
    asset_obj = SimpleNamespace(id=asset_id, name="prod-web-01")
    captured_execute_sql: list[str] = []

    class _VulnDb:
        def execute(self, stmt: object):
            sql = str(stmt)
            captured_execute_sql.append(sql)
            res = MagicMock()
            res.all.return_value = [
                ("critical", "critical", "new", "enriched", True, 0.85),
                ("medium", "medium", "resolved", "partial", False, None),
            ]
            return res

        def scalar(self, _stmt: object):
            return None

    summary = vuln_service_mod.get_vulnerability_summary(_VulnDb(), workspace_id=ws_id)  # type: ignore[arg-type]
    assert summary.total_vulnerabilities == 2
    assert summary.kev_count == 1
    assert summary.outstanding_triage_count == 1
    assert "vulnerability_findings.priority_level" in captured_execute_sql[0]
    assert "vulnerability_findings.raw_payload" not in captured_execute_sql[0]

    # Verify sync_workspace_findings_to_canonical pre-loads assets into asset_cache
    finding = SimpleNamespace(
        asset_id=asset_id,
        detected_at=datetime.now(UTC),
    )
    observed_caches: list[dict[uuid.UUID, object]] = []

    class _DedupDb:
        def scalars(self, stmt: object):
            sql = str(stmt)
            if "FROM assets" in sql:
                return _FakeScalarResult([asset_obj])
            return _FakeScalarResult([finding])

    def _fake_upsert(_db: object, *, finding: object, asset_cache: dict):
        observed_caches.append(dict(asset_cache))
        return SimpleNamespace(id=uuid.uuid4()), True

    monkeypatch.setattr(vuln_dedup_mod, "upsert_canonical_from_security_finding", _fake_upsert)
    vulns, created = vuln_dedup_mod.sync_workspace_findings_to_canonical(
        _DedupDb(),  # type: ignore[arg-type]
        workspace_id=ws_id,
    )
    assert created == 1
    assert len(vulns) == 1
    assert observed_caches == [{asset_id: asset_obj}]


def test_list_artifacts_applies_bounded_offset_and_limit() -> None:
    captured_sql: list[str] = []

    class _ArtDb:
        def scalars(self, stmt: object):
            captured_sql.append(str(stmt))
            return _FakeScalarResult([])

    ing_service_mod.list_artifacts(_ArtDb(), workspace_id=uuid.uuid4(), limit=999, offset=-5)  # type: ignore[arg-type]
    assert "LIMIT" in captured_sql[0].upper()
    assert "OFFSET" in captured_sql[0].upper()
    assert "ingestion_artifacts.id ASC" in captured_sql[0]


# ---------------------------------------------------------------------------
# 9. Stage 10.2 review regression tests: raise_on_error & partial-retry safety
# ---------------------------------------------------------------------------


def test_real_execute_functions_propagate_errors_when_raise_on_error_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_id = uuid.uuid4()
    fake_db = _FakeDbSession()

    # 1. Attack path execution propagates when raise_on_error=True
    ap_run = SimpleNamespace(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        triggered_by=None,
        status="queued",
        max_hops=5,
        max_paths_per_pair=5,
        include_inferred=True,
    )
    monkeypatch.setattr(
        ap_service_mod,
        "discover_candidate_attack_paths",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("graph db timeout")),
    )
    monkeypatch.setattr(
        ap_service_mod, "sync_workspace_graph", lambda *_a, **_kw: None
    )
    monkeypatch.setattr(
        ap_service_mod, "detect_workspace_entry_points", lambda *_a, **_kw: []
    )
    monkeypatch.setattr(
        ap_service_mod, "sync_crown_jewel_node_links", lambda *_a, **_kw: []
    )
    with pytest.raises(RuntimeError, match="graph db timeout"):
        ap_service_mod.execute_attack_path_analysis(
            fake_db,  # type: ignore[arg-type]
            run=ap_run,  # type: ignore[arg-type]
            raise_on_error=True,
        )

    # 2. ML training execution propagates when raise_on_error=True
    ml_run = SimpleNamespace(id=uuid.uuid4(), workspace_id=ws_id, status="queued")
    monkeypatch.setattr(
        ml_service_mod,
        "extract_event_features",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("ml transient err")),
    )
    with pytest.raises(RuntimeError, match="ml transient err"):
        ml_service_mod.execute_training_run(
            fake_db,  # type: ignore[arg-type]
            run=ml_run,  # type: ignore[arg-type]
            raise_on_error=True,
        )

    # 3. Correlation execution propagates when raise_on_error=True
    corr_run = SimpleNamespace(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        triggered_by=None,
        status="queued",
    )
    fake_corr_db = MagicMock()
    fake_corr_db.scalars.side_effect = RuntimeError("corr db failure")
    with pytest.raises(RuntimeError, match="corr db failure"):
        ai_correlator_mod.execute_workspace_correlation(
            fake_corr_db,
            run=corr_run,  # type: ignore[arg-type]
            raise_on_error=True,
        )

    # 4. Graph sync propagates when raise_on_error=True
    gs_run = SimpleNamespace(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        triggered_by=None,
        status="queued",
    )
    fake_gs_db = MagicMock()
    fake_gs_db.execute.side_effect = RuntimeError("graph upsert timeout")
    with pytest.raises(RuntimeError, match="graph upsert timeout"):
        graph_sync_mod.sync_workspace_graph(
            fake_gs_db,
            workspace_id=ws_id,
            sync_run=gs_run,  # type: ignore[arg-type]
            raise_on_error=True,
        )

    # 5. Scan execution propagates when raise_on_error=True
    job_obj = SimpleNamespace(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        artifact_id=uuid.uuid4(),
        created_by=None,
        status="queued",
        scanners_requested=["semgrep"],
    )
    art_obj = SimpleNamespace(id=job_obj.artifact_id, source_type="single_file")

    class _ScanErrDb(_FakeDbSession):
        def scalar(self, stmt: object):
            sql = str(stmt)
            if "FROM scan_jobs" in sql:
                return job_obj
            if "FROM ingestion_artifacts" in sql:
                return art_obj
            return None

    monkeypatch.setattr(
        ingestion_tasks_mod,
        "_prepare_target",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("worker disk glitch")),
    )
    with pytest.raises(RuntimeError, match="worker disk glitch"):
        ingestion_tasks_mod.execute_scan_job_sync(
            _ScanErrDb(),
            scan_job_id=job_obj.id,
            settings=Settings(app_env="test"),
            raise_on_error=True,
        )


def test_task_terminal_idempotency_and_partial_scan_retry_no_duplication(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ws_id = uuid.uuid4()
    run_id = str(uuid.uuid4())

    # 1. ML insufficient_data & AI partial runs skip duplicate execution
    for mod, task_attr, exec_attr, status_val in [
        (ml_tasks_mod, "run_ml_training_task", "execute_training_run", "insufficient_data"),
        (
            ai_tasks_mod,
            "run_intel_correlation_task",
            "execute_workspace_correlation",
            "partial",
        ),
    ]:
        run_obj = SimpleNamespace(id=uuid.UUID(run_id), workspace_id=ws_id, status=status_val)

        @contextmanager
        def _fake_db_ctx(_settings: object = None, obj: object = run_obj):
            yield _FakeDbSession(obj)

        monkeypatch.setattr(mod, "celery_db_session", _fake_db_ctx)
        monkeypatch.setattr(
            mod,
            exec_attr,
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("Must skip terminal run")),
        )
        assert getattr(mod, task_attr).run(run_id, str(ws_id))["status"] == status_val

    # 2. Multi-scanner scan retry skips already-succeeded scanner without duplicating findings
    sem_exec = SimpleNamespace(
        id=uuid.uuid4(),
        scanner_name="semgrep",
        status="succeeded",
        findings_count=3,
        completed_at=None,
    )
    trivy_exec = SimpleNamespace(
        id=uuid.uuid4(),
        scanner_name="trivy",
        status="running",
        findings_count=0,
        completed_at=None,
    )
    job_obj = SimpleNamespace(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        artifact_id=uuid.uuid4(),
        created_by=None,
        status="running",
        scanners_requested=["semgrep", "trivy"],
        total_findings=0,
        completed_at=None,
        duration_ms=None,
        error_message=None,
    )
    art_obj = SimpleNamespace(
        id=job_obj.artifact_id,
        source_type="single_file",
        sbom_format=None,
    )

    class _RetryScanDb(_FakeDbSession):
        def scalar(self, stmt: object):
            sql = str(stmt)
            if "FROM scan_jobs" in sql:
                return job_obj
            if "FROM ingestion_artifacts" in sql:
                return art_obj
            return None

        def scalars(self, _stmt: object):
            return _FakeScalarResult([sem_exec, trivy_exec])

    target_dir = tmp_path / "code"
    target_dir.mkdir()
    monkeypatch.setattr(
        ingestion_tasks_mod, "_prepare_target", lambda *_a, **_kw: (target_dir, False)
    )
    monkeypatch.setattr(
        ingestion_tasks_mod,
        "run_semgrep",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("Already-succeeded semgrep must not re-run")
        ),
    )
    monkeypatch.setattr(
        ingestion_tasks_mod,
        "run_trivy",
        lambda *_a, **_kw: ing_scanners_mod.ScannerRunOutput(
            scanner_name="trivy",
            scanner_version="0.77.0",
            status="succeeded",
            exit_code=0,
            command_summary="trivy fs",
            stdout_excerpt="",
            stderr_excerpt="",
            parsed_json={},
            duration_ms=10,
        ),
    )
    monkeypatch.setattr(ingestion_tasks_mod, "parse_trivy_output", lambda _j: ([], []))
    monkeypatch.setattr(
        ingestion_tasks_mod, "_persist_findings_and_packages", lambda *_a, **_kw: 2
    )
    monkeypatch.setattr(ingestion_tasks_mod, "record_audit_event", lambda *_a, **_kw: None)

    final_status = ingestion_tasks_mod.execute_scan_job_sync(
        _RetryScanDb(),
        scan_job_id=job_obj.id,
        settings=Settings(app_env="test"),
        raise_on_error=True,
    )
    assert final_status == "completed"
    assert job_obj.total_findings == 5
    assert trivy_exec.findings_count == 2
