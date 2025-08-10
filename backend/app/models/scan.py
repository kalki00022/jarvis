from sqlalchemy import String, Boolean, Text, JSON, ForeignKey, Integer, Float, Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship
from .base import Base
from typing import Optional, Dict, Any, List
from enum import Enum


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    PAUSED = "paused"


class ScanType(str, Enum):
    FULL = "full"
    QUICK = "quick"
    TARGETED = "targeted"
    CONTINUOUS = "continuous"


class VulnerabilitySeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnerabilityCategory(str, Enum):
    INJECTION = "injection"
    BROKEN_AUTH = "broken_authentication"
    SENSITIVE_DATA = "sensitive_data_exposure"
    XXE = "xml_external_entities"
    BROKEN_ACCESS = "broken_access_control"
    SECURITY_MISCONFIG = "security_misconfiguration"
    XSS = "cross_site_scripting"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    VULNERABLE_COMPONENTS = "vulnerable_components"
    INSUFFICIENT_LOGGING = "insufficient_logging"
    CSRF = "csrf"
    SSRF = "ssrf"
    OPEN_REDIRECT = "open_redirect"
    BUSINESS_LOGIC = "business_logic"
    OTHER = "other"


class Scan(Base):
    __tablename__ = "scans"
    
    name: Mapped[str] = mapped_column(String(100), index=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    
    # Scan configuration
    scan_type: Mapped[ScanType] = mapped_column(SqlEnum(ScanType), default=ScanType.FULL)
    status: Mapped[ScanStatus] = mapped_column(SqlEnum(ScanStatus), default=ScanStatus.PENDING, index=True)
    
    # Progress tracking
    progress_percentage: Mapped[float] = mapped_column(Float, default=0.0)
    current_phase: Mapped[Optional[str]] = mapped_column(String(100))
    estimated_time_remaining: Mapped[Optional[int]] = mapped_column(Integer)  # seconds
    
    # Results summary
    total_vulnerabilities: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, default=0)
    low_count: Mapped[int] = mapped_column(Integer, default=0)
    info_count: Mapped[int] = mapped_column(Integer, default=0)
    
    # Scan metrics
    pages_scanned: Mapped[int] = mapped_column(Integer, default=0)
    requests_made: Mapped[int] = mapped_column(Integer, default=0)
    scan_duration: Mapped[Optional[int]] = mapped_column(Integer)  # seconds
    
    # AI analysis
    ai_analysis: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON)
    ai_recommendations: Mapped[Optional[List[str]]] = mapped_column(JSON)
    
    # Scan configuration and options
    scan_options: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON)
    
    # Error tracking
    error_message: Mapped[Optional[str]] = mapped_column(Text)
    
    # Relationships
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"))
    
    user = relationship("User", back_populates="scans")
    target = relationship("Target", back_populates="scans")
    results = relationship("ScanResult", back_populates="scan", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")
    
    def __repr__(self):
        return f"<Scan(name={self.name}, status={self.status}, target_id={self.target_id})>"


class ScanResult(Base):
    __tablename__ = "scan_results"
    
    phase: Mapped[str] = mapped_column(String(100), index=True)  # e.g., "crawling", "security_scan", "ai_analysis"
    module: Mapped[str] = mapped_column(String(100))  # e.g., "web_crawler", "nmap", "custom_scanner"
    
    # Result data
    result_data: Mapped[Dict[str, Any]] = mapped_column(JSON)
    raw_output: Mapped[Optional[str]] = mapped_column(Text)
    
    # Status and timing
    status: Mapped[str] = mapped_column(String(50), default="completed")
    execution_time: Mapped[Optional[float]] = mapped_column(Float)  # seconds
    
    # Relationships
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"))
    scan = relationship("Scan", back_populates="results")
    
    def __repr__(self):
        return f"<ScanResult(phase={self.phase}, module={self.module}, scan_id={self.scan_id})>"


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    
    title: Mapped[str] = mapped_column(String(200), index=True)
    description: Mapped[str] = mapped_column(Text)
    
    # Classification
    severity: Mapped[VulnerabilitySeverity] = mapped_column(SqlEnum(VulnerabilitySeverity), index=True)
    category: Mapped[VulnerabilityCategory] = mapped_column(SqlEnum(VulnerabilityCategory), index=True)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(20))  # CWE identifier
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    
    # Location and technical details
    url: Mapped[str] = mapped_column(String(500))
    method: Mapped[Optional[str]] = mapped_column(String(10))  # HTTP method
    parameter: Mapped[Optional[str]] = mapped_column(String(100))
    payload: Mapped[Optional[str]] = mapped_column(Text)
    
    # Evidence
    request: Mapped[Optional[str]] = mapped_column(Text)
    response: Mapped[Optional[str]] = mapped_column(Text)
    evidence: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON)
    
    # AI insights
    ai_analysis: Mapped[Optional[str]] = mapped_column(Text)
    ai_confidence: Mapped[Optional[float]] = mapped_column(Float)  # 0.0 to 1.0
    
    # Remediation
    remediation: Mapped[Optional[str]] = mapped_column(Text)
    references: Mapped[Optional[List[str]]] = mapped_column(JSON)
    
    # Status
    is_false_positive: Mapped[bool] = mapped_column(Boolean, default=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(50), default="open")  # open, fixed, investigating, etc.
    
    # Relationships
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"))
    scan = relationship("Scan", back_populates="vulnerabilities")
    
    def __repr__(self):
        return f"<Vulnerability(title={self.title}, severity={self.severity}, url={self.url})>"