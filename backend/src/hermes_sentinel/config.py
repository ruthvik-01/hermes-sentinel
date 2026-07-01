"""
Configuration - Pydantic settings.
"""

from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Project
    PROJECT_NAME: str = "Hermes Sentinel"
    VERSION: str = "0.1.0"
    DESCRIPTION: str = "AI-Powered Security Assessment Platform"

    # API
    API_V1_STR: str = "/api/v1"
    DEBUG: bool = False

    # Security
    SECRET_KEY: str = Field(default="dev-secret-key-change-in-production")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 8  # 8 days
    ALGORITHM: str = "HS256"

    # Database
    DATABASE_URL: str = Field(default="postgresql+asyncpg://hermes:hermes@localhost/hermes")

    # Redis
    REDIS_URL: str = Field(default="redis://localhost:6379/0")
    CELERY_BROKER_URL: str = Field(default="redis://localhost:6379/1")
    CELERY_RESULT_BACKEND: str = Field(default="redis://localhost:6379/2")

    # CORS
    ALLOWED_HOSTS: List[str] = Field(default=["*"])

    # AI
    OPENAI_API_KEY: str = Field(default="")
    ANTHROPIC_API_KEY: str = Field(default="")
    DEFAULT_AI_MODEL: str = Field(default="claude-3-5-sonnet-20241022")

    # Security Tools
    MAX_SCAN_DURATION: int = Field(default=3600)  # 1 hour
    SCAN_TIMEOUT: int = Field(default=300)  # 5 minutes
    MAX_CONCURRENT_SCANS: int = Field(default=5)


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings."""
    return Settings()


settings = get_settings()
