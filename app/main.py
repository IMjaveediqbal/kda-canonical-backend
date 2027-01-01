from fastapi import APIRouter, FastAPI

from app.api.errors import install_error_handling
from app.api.openapi import install_openapi, operation_id
from app.api.v1.admin_accounts import router as admin_accounts_router
from app.api.v1.admin_auth import router as admin_auth_router
from app.api.v1.health import router as health_router
from app.api.v1.mfa import router as mfa_router
from app.api.v1.shared_auth import router as shared_auth_router
from app.core.config import get_settings
from app.schemas.errors import ERROR_RESPONSES

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Canonical API for KDA Android, KD Website, and KDA Admin Panel.",
    docs_url="/docs" if settings.app_env != "production" else None,
    redoc_url="/redoc" if settings.app_env != "production" else None,
    generate_unique_id_function=operation_id,
)

install_error_handling(app)
install_openapi(app)

v1_router = APIRouter(prefix=settings.api_v1_prefix, responses=ERROR_RESPONSES)
v1_router.include_router(health_router)
v1_router.include_router(admin_auth_router)
v1_router.include_router(admin_accounts_router)
v1_router.include_router(shared_auth_router)
v1_router.include_router(mfa_router)
app.include_router(v1_router)


@app.get("/", tags=["service"], include_in_schema=False)
def root() -> dict[str, str]:
    return {"service": settings.app_name, "api": settings.api_v1_prefix}
