from pathlib import Path
import os
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    PROJECT_NAME: str = "Sentinel Security Backend"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Database
    DATABASE_URL: str = "postgresql+asyncpg://sva-test:XQeHyE8QCZe6RqII@sva-dev-pgbouncer.2r0-livetrust-dev.svc:5432/sva-test"
    DATABASE_USE_PGBOUNCER: bool = bool(os.getenv("DATABASE_USE_PGBOUNCER", False))
    
    # Security
    SECRET_KEY: str = "YOUR_SUPER_SECRET_KEY_CHANGE_IN_PRODUCTION"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 8 # 8 days

    # Repository & VCS Workspace Settings (Isolated outside project tree & OneDrive to prevent uvicorn auto-reload triggers)
    WORKSPACE_BASE_DIR: str = str(Path.home() / ".sentinel_workspace")
    REPO_WORKSPACE_DIR: str = str(Path.home() / ".sentinel_workspace" / "repos")
    TEMP_SCANS_DIR: str = str(Path.home() / ".sentinel_workspace" / "temp_scans")
    GITLAB_API_URL: str = "https://gitlab.sentinel.local/"
    GITLAB_DEFAULT_TOKEN: str | None = None
    GIT_CLONE_TIMEOUT_SECONDS: int = 180

    model_config = SettingsConfigDict(env_file=".env", case_sensitive=True)

settings = Settings()
