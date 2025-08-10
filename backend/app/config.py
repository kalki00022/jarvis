from pydantic_settings import BaseSettings
from pydantic import field_validator
from typing import List
import os


class Settings(BaseSettings):
    openai_api_key: str = ""
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4o")
    # Default to SQLite for local dev; override via env in Docker Compose
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./aegis.db")
    # Empty by default to allow Celery-less local runs
    redis_url: str = os.getenv("REDIS_URL", "")
    allowed_target_domains: List[str] = []
    robots_respect: bool = True
    enabled_scanners: List[str] = ["nuclei", "zap", "nmap"]
    max_concurrent_tools: int = 2
    requests_timeout_seconds: int = 20
    crawl_max_pages: int = 100
    crawl_max_depth: int = 3
    rate_limit_rps: int = 2
    zap_api_key: str = ""
    zap_api_url: str = os.getenv("ZAP_API_URL", "")
    nuclei_cmd: str = "nuclei"
    nmap_cmd: str = "nmap"
    reports_dir: str = os.getenv("REPORTS_DIR", "./reports")

    @field_validator("allowed_target_domains", mode="before")
    @classmethod
    def split_domains(cls, v):
        if isinstance(v, str):
            return [d.strip() for d in v.split(",") if d.strip()]
        return v

    class Config:
        env_file = ".env"
        env_prefix = ""
        case_sensitive = False


settings = Settings()