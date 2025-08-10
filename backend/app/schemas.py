from pydantic import BaseModel, AnyHttpUrl
from typing import List, Optional
from datetime import datetime


class TargetCreate(BaseModel):
    url: AnyHttpUrl
    authorization_note: str


class ScanOut(BaseModel):
    id: int
    target_url: str
    status: str
    started_at: Optional[datetime]
    finished_at: Optional[datetime]
    summary: str

    class Config:
        from_attributes = True


class FindingOut(BaseModel):
    id: int
    scan_id: int
    title: str
    description: str
    severity: str
    cvss: str
    tool: str
    rule_id: str

    class Config:
        from_attributes = True