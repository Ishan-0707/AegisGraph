"""Unit tests for Phase 9 Simulations, Evidence Management, and PDF/JSON Reporting."""

import asyncio
import copy
import hashlib
import uuid
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.celery_app import celery_app
from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.evidence.storage import (
    EVIDENCE_INTEGRITY_DISCLAIMER,
    finalize_temp_evidence_file,
    persist_evidence_bytes,
    resolve_evidence_path,
    stream_evidence_to_temp,
    validate_evidence_file,
)
from app.modules.reports import tasks as report_tasks_mod
from app.modules.reports.generator import _normalize_utc, _period_filters
from app.modules.reports.pdf_renderer import render_report_markdown, render_report_pdf_bytes
from app.modules.reports.schemas import GenerateReportRequest
from app.modules.simulations import tasks as sim_tasks_mod
from app.modules.simulations.engine import (
    WorkspaceGraphSnapshot,
    _SimEdge,
    _SimEntry,
    _SimJewel,
    _SimNode,
    _SimVuln,
    apply_changes_to_snapshot,
    evaluate_snapshot_posture,
)


def _sample_snapshot() -> WorkspaceGraphSnapshot:
    gw_id = str(uuid.uuid4())
    pkg_id = str(uuid.uuid4())
    vuln_id = str(uuid.uuid4())
    vuln_src = str(uuid.uuid4())
    db_id = str(uuid.uuid4())
    gw_src = str(uuid.uuid4())
    db_src = str(uuid.uuid4())
    user_id = str(uuid.uuid4())

    nodes = {
        gw_id: _SimNode(gw_id, f"asset:{gw_src}", "asset", gw_src, "edge-gateway"),
        pkg_id: _SimNode(pkg_id, "pkg:log4j-core", "software_package", "pkg1", "log4j-core"),
        vuln_id: _SimNode(
            vuln_id, "cve:CVE-2021-44228", "vulnerability", vuln_src, "CVE-2021-44228"
        ),
        db_id: _SimNode(db_id, f"asset:{db_src}", "asset", db_src, "customer-db"),
        user_id: _SimNode(user_id, "user:svc-admin", "identity", "u1", "svc-admin"),
    }
    edges = [
        _SimEdge(
            str(uuid.uuid4()), gw_id, pkg_id, "RUNS_PACKAGE", "observed", 0.95, "trivy", "sbom"
        ),
        _SimEdge(
            str(uuid.uuid4()), pkg_id, vuln_id, "HAS_VULNERABILITY", "observed", 0.95, "nvd", "cve"
        ),
        _SimEdge(
            str(uuid.uuid4()), vuln_id, db_id, "CONNECTS_TO", "inferred", 0.8, "network", "net1"
        ),
        _SimEdge(
            str(uuid.uuid4()), gw_id, user_id, "AUTHENTICATES_TO", "observed", 0.9, "iam", "iam1"
        ),
        _SimEdge(
            str(uuid.uuid4()), user_id, db_id, "HAS_PERMISSION", "observed", 0.9, "iam", "iam2"
        ),
    ]
    vulns = {
        vuln_src: _SimVuln(
            id=vuln_src,
            title="Log4Shell RCE",
            primary_cve_id="CVE-2021-44228",
            is_kev=True,
            cvss_score=10.0,
            epss_probability=0.97,
            priority_level="critical",
            triage_status="new",
            asset_id=gw_src,
        )
    }
    entries = [
        _SimEntry(
            node_key=f"asset:{gw_src}",
            display_name="edge-gateway",
            exposure_type="internet_facing",
            confidence=0.95,
            reason="Public ingress gateway",
            is_entry_point=True,
            evidence_json={"asset_id": gw_src},
        )
    ]
    jewels = [
        _SimJewel(
            node_key=f"asset:{db_src}",
            display_name="customer-db",
            sensitivity_tier="tier_1",
            is_crown_jewel=True,
            business_impact_note="Primary customer database",
        )
    ]
    return WorkspaceGraphSnapshot(
        nodes_by_id=nodes,
        nodes_by_key={n.node_key: n for n in nodes.values()},
        edges=edges,
        vulns_by_id=vulns,
        asset_criticality={gw_src: "high", db_src: "critical"},
        asset_names={gw_src: "edge-gateway", db_src: "customer-db"},
        entry_points=entries,
        crown_jewels=jewels,
    )


def test_simulation_remediate_cve_and_isolate_preserve_baseline() -> None:
    baseline = _sample_snapshot()
    baseline_copy_before = copy.deepcopy(baseline)
    base_eval = evaluate_snapshot_posture(baseline, max_hops=5, include_inferred=True)
    assert base_eval["total_paths"] >= 2

    # 1. Patch CVE-2021-44228: eliminates CVE path, preserves IAM path!
    sim_vuln, assumptions, limitations, affected = apply_changes_to_snapshot(
        baseline,
        scenario_type="remediate_vulnerabilities",
        changes={"cve_ids": ["CVE-2021-44228"]},
    )
    sim_eval = evaluate_snapshot_posture(sim_vuln, max_hops=5, include_inferred=True)
    assert sim_eval["total_paths"] < base_eval["total_paths"]
    assert "CVE-2021-44228" in affected
    assert len(assumptions) >= 1 and len(limitations) >= 2

    # 2. Remove permission edges -> combined with CVE leaves 0 paths
    sim_perm, _, _, _ = apply_changes_to_snapshot(
        sim_vuln,
        scenario_type="remove_permission_edge",
        changes={},
    )
    perm_eval = evaluate_snapshot_posture(sim_perm, max_hops=5, include_inferred=True)
    assert perm_eval["total_paths"] == 0

    # Baseline snapshot must be completely unaltered
    assert len(baseline.edges) == len(baseline_copy_before.edges)
    assert len(baseline.nodes_by_id) == len(baseline_copy_before.nodes_by_id)


def test_evidence_validation_blocks_executables_and_traversal(tmp_path: Path) -> None:
    settings = Settings(app_env="test", evidence_storage_dir=str(tmp_path))

    for bad_name in ("payload.exe", "run.ps1", "exploit.sh"):
        with pytest.raises(AppError) as exc:
            validate_evidence_file(filename=bad_name, raw_bytes=b"hello", settings=settings)
        assert exc.value.code == "executable_evidence_blocked"

    with pytest.raises(AppError) as exc_elf:
        validate_evidence_file(
            filename="disguised.txt",
            raw_bytes=b"\x7fELF\x02\x01\x01\x00",
            settings=settings,
        )
    assert exc_elf.value.code == "executable_evidence_blocked"

    safe_name, sha, sz = validate_evidence_file(
        filename="../../weird path/audit.json",
        raw_bytes=b'{"finding": "ok"}',
        settings=settings,
    )
    assert safe_name == "audit.json"
    assert len(sha) == 64 and sz == 17

    ws_id = uuid.uuid4()
    ev_id = uuid.uuid4()
    rel = persist_evidence_bytes(
        base_dir=str(tmp_path),
        workspace_id=ws_id,
        evidence_id=ev_id,
        safe_filename=safe_name,
        raw_bytes=b'{"finding": "ok"}',
    )
    resolved = resolve_evidence_path(base_dir=str(tmp_path), storage_rel_path=rel)
    assert resolved.exists()

    with pytest.raises(AppError):
        resolve_evidence_path(base_dir=str(tmp_path), storage_rel_path="../../etc/passwd")

    assert "no third-party legal forensic certification is claimed" in EVIDENCE_INTEGRITY_DISCLAIMER


def test_pdf_and_markdown_renderers_produce_valid_output() -> None:
    sample_content = {
        "metadata": {
            "report_id": str(uuid.uuid4()),
            "report_type": "workspace_posture",
            "title": "Workspace Security Posture Report",
            "workspace_id": str(uuid.uuid4()),
            "workspace_name": "Demo Workspace",
            "generated_at": "2026-12-13T00:00:00Z",
            "scope_summary": "Full workspace",
        },
        "executive_summary": "Verified 2 assets and 1 KEV vulnerability.",
        "verified_facts": {"active_assets": 2, "kev_count": 1},
        "inferred_signals": {"ml_detections": 1},
        "simulated_results": {"latest": "Projected -50% risk"},
        "recommendations": ["Patch CVE-2021-44228"],
        "provenance_sources": ["PostgreSQL Asset Inventory", "CISA KEV"],
        "methodology_and_limitations": {
            "methodology": "Live workspace queries",
            "limitations": ["Point-in-time snapshot"],
        },
    }
    pdf_bytes = render_report_pdf_bytes(sample_content)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 800

    md = render_report_markdown(sample_content)
    assert "# Workspace Security Posture Report" in md
    assert "Patch CVE-2021-44228" in md


def test_phase9_celery_tasks_registered() -> None:
    celery_app.loader.import_default_modules()
    assert "aegisgraph.run_security_simulation" in celery_app.tasks
    assert "aegisgraph.generate_security_report" in celery_app.tasks

    from app.modules.reports.tasks import generate_security_report_task
    from app.modules.simulations.tasks import run_security_simulation_task

    assert getattr(run_security_simulation_task, "max_retries", 0) >= 2
    assert getattr(generate_security_report_task, "max_retries", 0) >= 2


class _ChunkStream:
    """Deterministic async chunk reader for testing streaming limits and interruptions."""

    def __init__(
        self,
        chunks: list[bytes],
        fail_on_read_index: int | None = None,
        exc: BaseException | None = None,
    ):
        self._chunks = list(chunks)
        self._idx = 0
        self._fail_idx = fail_on_read_index
        self._exc = exc
        self.reads_attempted = 0

    async def read(self, size: int = -1) -> bytes:
        self.reads_attempted += 1
        if self._fail_idx is not None and self._idx == self._fail_idx:
            assert self._exc is not None
            raise self._exc
        if self._idx >= len(self._chunks):
            return b""
        chunk = self._chunks[self._idx]
        self._idx += 1
        return chunk


def test_evidence_disk_streaming_hashes_enforces_limit_and_cleans_temp_files(
    tmp_path: Path,
) -> None:
    settings = Settings(
        app_env="test",
        evidence_storage_dir=str(tmp_path),
        max_evidence_upload_bytes=1024,
    )
    tmp_dir = tmp_path / ".tmp"

    # 1. Valid multi-chunk upload below limit
    part_a = b'{"event":"login",'
    part_b = b'"status":"ok",'
    part_c = b'"count":42}'
    payload = part_a + part_b + part_c
    streamed = asyncio.run(
        stream_evidence_to_temp(
            _ChunkStream([part_a, part_b, part_c]),
            filename="../../nested/events.json",
            settings=settings,
            chunk_size=16,
        )
    )
    assert streamed.safe_filename == "events.json"
    assert streamed.size_bytes == len(payload)
    assert streamed.sha256_hex == hashlib.sha256(payload).hexdigest()
    assert streamed.temp_path.exists()
    assert streamed.temp_path.parent == tmp_dir.resolve()

    ws_id = uuid.uuid4()
    ev_id = uuid.uuid4()
    rel = finalize_temp_evidence_file(
        temp_path=streamed.temp_path,
        base_dir=settings.evidence_storage_dir,
        workspace_id=ws_id,
        evidence_id=ev_id,
        safe_filename=streamed.safe_filename,
    )
    assert not streamed.temp_path.exists()
    assert list(tmp_dir.glob("*.part")) == []
    stored_path = resolve_evidence_path(base_dir=str(tmp_path), storage_rel_path=rel)
    assert stored_path.read_bytes() == payload

    # 2. Oversized stream stops mid-read at chunk boundary and cleans up .part temp file
    oversized = _ChunkStream([b"a" * 600, b"b" * 600, b"c" * 600])
    with pytest.raises(AppError) as exc_big:
        asyncio.run(
            stream_evidence_to_temp(
                oversized,
                filename="large.log",
                settings=settings,
                chunk_size=600,
            )
        )
    assert exc_big.value.status_code == 413
    assert exc_big.value.code == "evidence_size_exceeded"
    assert oversized.reads_attempted == 2  # Never read chunk 3
    assert list(tmp_dir.glob("*.part")) == []

    # 3. Interrupted stream (network disconnect) & cancellation clean up partial temp files
    with pytest.raises(ConnectionResetError):
        asyncio.run(
            stream_evidence_to_temp(
                _ChunkStream([b"partial"], fail_on_read_index=1, exc=ConnectionResetError("reset")),
                filename="interrupted.log",
                settings=settings,
            )
        )
    assert list(tmp_dir.glob("*.part")) == []

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            stream_evidence_to_temp(
                _ChunkStream([b"partial"], fail_on_read_index=1, exc=asyncio.CancelledError()),
                filename="cancelled.log",
                settings=settings,
            )
        )
    assert list(tmp_dir.glob("*.part")) == []

    # 4. Binary executable magic split across chunks is blocked and temp cleaned up
    with pytest.raises(AppError) as exc_split:
        asyncio.run(
            stream_evidence_to_temp(
                _ChunkStream([b"M", b"Z\x90\x00test"]),
                filename="innocent.txt",
                settings=settings,
            )
        )
    assert exc_split.value.code == "executable_evidence_blocked"
    assert list(tmp_dir.glob("*.part")) == []

    # 5. Empty stream is rejected and cleans up temp file
    with pytest.raises(AppError) as exc_empty:
        asyncio.run(
            stream_evidence_to_temp(_ChunkStream([]), filename="empty.txt", settings=settings)
        )
    assert exc_empty.value.code == "empty_evidence_upload"
    assert list(tmp_dir.glob("*.part")) == []


class _FakeTaskSession:
    def __init__(self, row: object | None) -> None:
        self.row = row
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    def scalar(self, *_args: object, **_kwargs: object) -> object | None:
        return self.row

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def close(self) -> None:
        self.closed = True


class _FakeTaskEngine:
    def dispose(self) -> None:
        return None


class _RetryRequested(Exception):
    def __init__(self, exc: Exception, countdown: int) -> None:
        super().__init__(str(exc))
        self.exc = exc
        self.countdown = countdown


def test_simulation_task_retry_backoff_exhaustion_permanent_and_idempotency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sim_id = str(uuid.uuid4())
    ws_id = uuid.uuid4()
    run_obj = SimpleNamespace(
        id=uuid.UUID(sim_id),
        workspace_id=ws_id,
        status="queued",
        error_message=None,
    )
    audit_events: list[dict] = []

    def _fake_audit(*_args: object, **kwargs: object) -> None:
        audit_events.append(dict(kwargs))

    monkeypatch.setattr(sim_tasks_mod, "build_engine", lambda _url: _FakeTaskEngine())
    monkeypatch.setattr(
        sim_tasks_mod, "build_session_factory", lambda _eng: lambda: _FakeTaskSession(run_obj)
    )
    monkeypatch.setattr(sim_tasks_mod, "record_audit_event", _fake_audit)

    def _raise_retry(exc: Exception, countdown: int) -> None:
        raise _RetryRequested(exc, countdown)

    monkeypatch.setattr(sim_tasks_mod.run_security_simulation_task, "retry", _raise_retry)

    # 1. Transient failure at retry=0 retries with 30s backoff, then succeeds on retry=1
    calls = {"n": 0}

    def _flaky_exec(
        _db: object, *, run: SimpleNamespace, raise_on_error: bool = False
    ) -> SimpleNamespace:
        assert raise_on_error is True
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient db blip")
        run.status = "completed"
        run.error_message = None
        return run

    monkeypatch.setattr(sim_tasks_mod, "execute_simulation_run", _flaky_exec)

    sim_tasks_mod.run_security_simulation_task.push_request(retries=0)
    try:
        with pytest.raises(_RetryRequested) as retry_0:
            sim_tasks_mod.run_security_simulation_task.run(sim_id)
        assert retry_0.value.countdown == 30
    finally:
        sim_tasks_mod.run_security_simulation_task.pop_request()

    sim_tasks_mod.run_security_simulation_task.push_request(retries=1)
    try:
        res = sim_tasks_mod.run_security_simulation_task.run(sim_id)
        assert res == {"status": "completed", "simulation_id": sim_id}
        assert run_obj.status == "completed"
        assert audit_events == []
    finally:
        sim_tasks_mod.run_security_simulation_task.pop_request()

    # 2. Duplicate/replayed delivery when already completed is strictly idempotent
    def _must_not_run(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("Completed simulation must not execute twice")

    monkeypatch.setattr(sim_tasks_mod, "execute_simulation_run", _must_not_run)
    sim_tasks_mod.run_security_simulation_task.push_request(retries=0)
    try:
        assert sim_tasks_mod.run_security_simulation_task.run(sim_id) == {
            "status": "completed",
            "simulation_id": sim_id,
        }
    finally:
        sim_tasks_mod.run_security_simulation_task.pop_request()

    # 3. Exponential backoff (countdown=60 at retries=1) and terminal failure after exhaustion
    run_obj.status = "queued"

    def _always_transient(
        _db: object, *, run: SimpleNamespace, raise_on_error: bool = False
    ) -> None:
        raise RuntimeError("transient outage")

    monkeypatch.setattr(sim_tasks_mod, "execute_simulation_run", _always_transient)

    sim_tasks_mod.run_security_simulation_task.push_request(retries=1)
    try:
        with pytest.raises(_RetryRequested) as retry_1:
            sim_tasks_mod.run_security_simulation_task.run(sim_id)
        assert retry_1.value.countdown == 60
        assert audit_events == []
    finally:
        sim_tasks_mod.run_security_simulation_task.pop_request()

    sim_tasks_mod.run_security_simulation_task.push_request(retries=2)
    try:
        with pytest.raises(RuntimeError, match="transient outage"):
            sim_tasks_mod.run_security_simulation_task.run(sim_id)
        assert run_obj.status == "failed"
        assert "transient outage" in (run_obj.error_message or "")
        assert len(audit_events) == 1
        assert audit_events[0]["action"] == "simulation.run.failed"
        assert audit_events[0]["metadata"]["attempts_exhausted"] is True
        assert audit_events[0]["metadata"]["permanent_failure"] is False
        assert audit_events[0]["metadata"]["attempt"] == 3
    finally:
        sim_tasks_mod.run_security_simulation_task.pop_request()

    # 4. Permanent AppError validation failure must NEVER retry
    audit_events.clear()
    run_obj.status = "queued"

    def _permanent_err(_db: object, *, run: SimpleNamespace, raise_on_error: bool = False) -> None:
        raise AppError("Invalid scenario config", code="invalid_scenario", status_code=422)

    monkeypatch.setattr(sim_tasks_mod, "execute_simulation_run", _permanent_err)
    sim_tasks_mod.run_security_simulation_task.push_request(retries=0)
    try:
        with pytest.raises(AppError):
            sim_tasks_mod.run_security_simulation_task.run(sim_id)
        assert run_obj.status == "failed"
        assert len(audit_events) == 1
        assert audit_events[0]["metadata"]["permanent_failure"] is True
        assert audit_events[0]["metadata"]["attempts_exhausted"] is False
        assert audit_events[0]["metadata"]["attempt"] == 1
    finally:
        sim_tasks_mod.run_security_simulation_task.pop_request()


def test_report_task_retry_backoff_exhaustion_permanent_and_idempotency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report_id = str(uuid.uuid4())
    ws_id = uuid.uuid4()
    rep_obj = SimpleNamespace(
        id=uuid.UUID(report_id),
        workspace_id=ws_id,
        status="queued",
        file_rel_path=None,
        error_message=None,
    )
    audit_events: list[dict] = []

    def _fake_audit(*_args: object, **kwargs: object) -> None:
        audit_events.append(dict(kwargs))

    monkeypatch.setattr(report_tasks_mod, "build_engine", lambda _url: _FakeTaskEngine())
    monkeypatch.setattr(
        report_tasks_mod, "build_session_factory", lambda _eng: lambda: _FakeTaskSession(rep_obj)
    )
    monkeypatch.setattr(report_tasks_mod, "record_audit_event", _fake_audit)

    def _raise_retry(exc: Exception, countdown: int) -> None:
        raise _RetryRequested(exc, countdown)

    monkeypatch.setattr(report_tasks_mod.generate_security_report_task, "retry", _raise_retry)

    # 1. Transient failure -> retry(30s) -> success
    calls = {"n": 0}

    def _flaky_report(
        _db: object,
        *,
        report: SimpleNamespace,
        settings: Settings,
        raise_on_error: bool = False,
    ) -> SimpleNamespace:
        assert raise_on_error is True
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("temporary storage hiccup")
        report.status = "completed"
        report.file_rel_path = f"{ws_id}/{report_id}.pdf"
        report.error_message = None
        return report

    monkeypatch.setattr(report_tasks_mod, "execute_report_generation", _flaky_report)

    report_tasks_mod.generate_security_report_task.push_request(retries=0)
    try:
        with pytest.raises(_RetryRequested) as r0:
            report_tasks_mod.generate_security_report_task.run(report_id)
        assert r0.value.countdown == 30
    finally:
        report_tasks_mod.generate_security_report_task.pop_request()

    report_tasks_mod.generate_security_report_task.push_request(retries=1)
    try:
        assert report_tasks_mod.generate_security_report_task.run(report_id) == {
            "status": "completed",
            "report_id": report_id,
        }
        assert audit_events == []
    finally:
        report_tasks_mod.generate_security_report_task.pop_request()

    # 2. Idempotent skip on duplicate delivery
    monkeypatch.setattr(
        report_tasks_mod,
        "execute_report_generation",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not re-run completed report")),
    )
    report_tasks_mod.generate_security_report_task.push_request(retries=0)
    try:
        assert report_tasks_mod.generate_security_report_task.run(report_id) == {
            "status": "completed",
            "report_id": report_id,
        }
    finally:
        report_tasks_mod.generate_security_report_task.pop_request()

    # 3. Exhausted retries -> terminal failed + audit metadata
    rep_obj.status = "queued"
    rep_obj.file_rel_path = None
    monkeypatch.setattr(
        report_tasks_mod,
        "execute_report_generation",
        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("renderer crashed")),
    )
    report_tasks_mod.generate_security_report_task.push_request(retries=1)
    try:
        with pytest.raises(_RetryRequested) as r1:
            report_tasks_mod.generate_security_report_task.run(report_id)
        assert r1.value.countdown == 60
    finally:
        report_tasks_mod.generate_security_report_task.pop_request()

    report_tasks_mod.generate_security_report_task.push_request(retries=2)
    try:
        with pytest.raises(RuntimeError, match="renderer crashed"):
            report_tasks_mod.generate_security_report_task.run(report_id)
        assert rep_obj.status == "failed"
        assert len(audit_events) == 1
        assert audit_events[0]["action"] == "report.generation.failed"
        assert audit_events[0]["metadata"]["attempts_exhausted"] is True
        assert audit_events[0]["metadata"]["permanent_failure"] is False
    finally:
        report_tasks_mod.generate_security_report_task.pop_request()

    # 4. Permanent AppError -> immediate failed, zero retries
    audit_events.clear()
    rep_obj.status = "queued"
    monkeypatch.setattr(
        report_tasks_mod,
        "execute_report_generation",
        lambda *_a, **_k: (_ for _ in ()).throw(
            AppError("Missing inv", code="not_found", status_code=404)
        ),
    )
    report_tasks_mod.generate_security_report_task.push_request(retries=0)
    try:
        with pytest.raises(AppError):
            report_tasks_mod.generate_security_report_task.run(report_id)
        assert rep_obj.status == "failed"
        assert len(audit_events) == 1
        assert audit_events[0]["metadata"]["permanent_failure"] is True
        assert audit_events[0]["metadata"]["attempts_exhausted"] is False
    finally:
        report_tasks_mod.generate_security_report_task.pop_request()


def test_report_period_schema_and_utc_normalization() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    req_utc = GenerateReportRequest(
        report_type="workspace_posture",
        period_start=datetime(2026, 12, 10, 0, 0, 0, tzinfo=UTC),
        period_end=datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC),
    )
    req_offset = GenerateReportRequest(
        report_type="workspace_posture",
        period_start=datetime(2026, 12, 10, 5, 30, 0, tzinfo=ist),
        period_end=datetime(2026, 12, 11, 5, 30, 0, tzinfo=ist),
    )
    req_naive = GenerateReportRequest(
        report_type="workspace_posture",
        period_start=datetime(2026, 12, 10, 0, 0, 0),
        period_end=None,
    )
    assert req_utc.period_start == req_offset.period_start == req_naive.period_start
    assert req_utc.period_end == req_offset.period_end
    assert req_naive.period_end is None
    assert _normalize_utc(datetime(2026, 12, 10, 5, 30, 0, tzinfo=ist)) == datetime(
        2026, 12, 10, 0, 0, 0, tzinfo=UTC
    )
    assert _period_filters(object(), None, None) == []
