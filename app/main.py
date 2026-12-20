from fastapi import APIRouter, FastAPI

from app.api.v1.admin_auth import router as admin_auth_router
from app.api.v1.contributor_auth import router as contributor_auth_router
from app.api.v1.health import router as health_router
from app.core.config import get_settings

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Canonical API for KDA Android, KD Website, and KDA Admin Panel.",
    docs_url="/docs" if settings.app_env != "production" else None,
    redoc_url="/redoc" if settings.app_env != "production" else None,
)

v1_router = APIRouter(prefix=settings.api_v1_prefix)
v1_router.include_router(health_router)
v1_router.include_router(admin_auth_router)
v1_router.include_router(contributor_auth_router)
app.include_router(v1_router)


@app.get("/", tags=["service"], include_in_schema=False)
def root() -> dict[str, str]:
    return {"service": settings.app_name, "api": settings.api_v1_prefix}
