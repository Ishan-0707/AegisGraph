"""Version 1 API router aggregating domain module routers."""

from fastapi import APIRouter

from app.modules.ai_analyst.router import router as ai_analyst_router
from app.modules.assets.router import router as assets_router
from app.modules.attack_paths.router import router as attack_paths_router
from app.modules.audit.router import router as audit_router
from app.modules.auth.router import router as auth_router
from app.modules.evidence.router import router as evidence_router
from app.modules.graph.router import router as graph_router
from app.modules.ingestion.router import router as ingestion_router
from app.modules.investigations.router import router as investigations_router
from app.modules.ml_detection.router import router as ml_detection_router
from app.modules.reports.router import router as reports_router
from app.modules.simulations.router import router as simulations_router
from app.modules.system.router import router as system_router
from app.modules.vuln_intel.router import router as vuln_intel_router
from app.modules.workspaces.router import router as workspaces_router

api_v1_router = APIRouter()
api_v1_router.include_router(system_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(workspaces_router)
api_v1_router.include_router(assets_router)
api_v1_router.include_router(audit_router)
api_v1_router.include_router(ingestion_router)
api_v1_router.include_router(vuln_intel_router)
api_v1_router.include_router(graph_router)
api_v1_router.include_router(attack_paths_router)
api_v1_router.include_router(ml_detection_router)
api_v1_router.include_router(ai_analyst_router)
api_v1_router.include_router(simulations_router)
api_v1_router.include_router(investigations_router)
api_v1_router.include_router(evidence_router)
api_v1_router.include_router(reports_router)
