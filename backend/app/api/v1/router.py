"""Version 1 API router aggregating domain module routers."""

from fastapi import APIRouter

from app.modules.system.router import router as system_router

api_v1_router = APIRouter()
api_v1_router.include_router(system_router)
