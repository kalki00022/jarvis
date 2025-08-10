from sqlalchemy import String, Boolean, Text, JSON, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from .base import Base
from typing import Optional, Dict, Any


class Target(Base):
    __tablename__ = "targets"
    
    name: Mapped[str] = mapped_column(String(100), index=True)
    url: Mapped[str] = mapped_column(String(500), index=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    
    # Target type (web, api, mobile, etc.)
    target_type: Mapped[str] = mapped_column(String(50), default="web")
    
    # Authorization and scope
    is_authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    authorization_proof: Mapped[Optional[str]] = mapped_column(Text)  # Bug bounty program info, pentest authorization, etc.
    scope_includes: Mapped[Optional[str]] = mapped_column(Text)  # What's included in scope
    scope_excludes: Mapped[Optional[str]] = mapped_column(Text)  # What's excluded from scope
    
    # Technical details
    authentication_required: Mapped[bool] = mapped_column(Boolean, default=False)
    authentication_details: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON)
    headers: Mapped[Optional[Dict[str, str]]] = mapped_column(JSON)
    cookies: Mapped[Optional[Dict[str, str]]] = mapped_column(JSON)
    
    # Scanning preferences
    max_depth: Mapped[int] = mapped_column(default=3)
    rate_limit: Mapped[int] = mapped_column(default=10)  # requests per second
    scan_timeout: Mapped[int] = mapped_column(default=3600)  # seconds
    
    # Technology stack (detected or provided)
    technologies: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON)
    
    # Status
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    
    # Relationships
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    user = relationship("User", back_populates="targets")
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")
    
    def __repr__(self):
        return f"<Target(name={self.name}, url={self.url}, type={self.target_type})>"