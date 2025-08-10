import os
from typing import Optional
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    # Application settings
    app_name: str = "AI Bug Hunter"
    app_version: str = "1.0.0"
    debug: bool = Field(default=False, env="DEBUG")
    host: str = Field(default="0.0.0.0", env="HOST")
    port: int = Field(default=8000, env="PORT")
    
    # Database settings
    database_url: str = Field(env="DATABASE_URL")
    database_host: str = Field(default="localhost", env="DB_HOST")
    database_port: int = Field(default=5432, env="DB_PORT")
    database_name: str = Field(default="ai_bug_hunter", env="DB_NAME")
    database_user: str = Field(env="DB_USER")
    database_password: str = Field(env="DB_PASSWORD")
    
    # Redis settings
    redis_host: str = Field(default="localhost", env="REDIS_HOST")
    redis_port: int = Field(default=6379, env="REDIS_PORT")
    redis_password: Optional[str] = Field(default=None, env="REDIS_PASSWORD")
    
    # OpenAI/GPT-5 settings
    openai_api_key: str = Field(env="OPENAI_API_KEY")
    openai_model: str = Field(default="gpt-4", env="OPENAI_MODEL")  # Will update to GPT-5 when available
    max_tokens: int = Field(default=4000, env="MAX_TOKENS")
    
    # Security settings
    secret_key: str = Field(env="SECRET_KEY")
    algorithm: str = Field(default="HS256", env="ALGORITHM")
    access_token_expire_minutes: int = Field(default=30, env="ACCESS_TOKEN_EXPIRE_MINUTES")
    
    # Scanning settings
    max_concurrent_scans: int = Field(default=5, env="MAX_CONCURRENT_SCANS")
    scan_timeout_minutes: int = Field(default=60, env="SCAN_TIMEOUT_MINUTES")
    rate_limit_requests_per_second: int = Field(default=10, env="RATE_LIMIT_RPS")
    
    # Authorized domains (for security)
    authorized_domains: str = Field(default="", env="AUTHORIZED_DOMAINS")  # Comma-separated list
    
    # CORS settings
    cors_origins: str = Field(default="http://localhost:3000", env="CORS_ORIGINS")
    
    class Config:
        env_file = ".env"
        case_sensitive = False

    @property
    def database_url_sync(self) -> str:
        """Synchronous database URL for SQLAlchemy"""
        if hasattr(self, '_database_url_sync'):
            return self._database_url_sync
        
        if self.database_url:
            return self.database_url.replace('postgresql+asyncpg://', 'postgresql://')
        
        return f"postgresql://{self.database_user}:{self.database_password}@{self.database_host}:{self.database_port}/{self.database_name}"
    
    @property
    def database_url_async(self) -> str:
        """Asynchronous database URL for async SQLAlchemy"""
        if self.database_url and 'asyncpg' in self.database_url:
            return self.database_url
        
        if self.database_url:
            return self.database_url.replace('postgresql://', 'postgresql+asyncpg://')
        
        return f"postgresql+asyncpg://{self.database_user}:{self.database_password}@{self.database_host}:{self.database_port}/{self.database_name}"
    
    @property
    def redis_url(self) -> str:
        """Redis connection URL"""
        if self.redis_password:
            return f"redis://:{self.redis_password}@{self.redis_host}:{self.redis_port}/0"
        return f"redis://{self.redis_host}:{self.redis_port}/0"
    
    @property
    def authorized_domains_list(self) -> list[str]:
        """Parse authorized domains into a list"""
        if not self.authorized_domains:
            return []
        return [domain.strip() for domain in self.authorized_domains.split(',') if domain.strip()]
    
    @property
    def cors_origins_list(self) -> list[str]:
        """Parse CORS origins into a list"""
        return [origin.strip() for origin in self.cors_origins.split(',') if origin.strip()]


settings = Settings()