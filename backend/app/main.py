from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from typing import List
from threading import Thread
from .db import Base, engine, get_db
from .models import Target, Scan, Finding
from .schemas import TargetCreate, ScanOut, FindingOut
from .config import settings
from .worker import run_scan_task, execute_scan, has_celery

app = FastAPI(title="Aegis Hunter API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/scans", response_model=ScanOut)
def create_scan(payload: TargetCreate, db: Session = Depends(get_db)):
    # Safety: allowlist
    allowed = settings.allowed_target_domains
    if allowed:
        from urllib.parse import urlparse
        hostname = urlparse(str(payload.url)).hostname or ""
        if not any(hostname.endswith(d) for d in allowed):
            raise HTTPException(status_code=400, detail="Target not in allowed domains")

    target = Target(url=str(payload.url), authorization_note=payload.authorization_note)
    db.add(target)
    db.commit()
    db.refresh(target)

    scan = Scan(target_id=target.id, status="queued")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Queue via Celery if available; otherwise run in a background thread
    if has_celery:
        try:
            run_scan_task.delay(scan.id)
        except Exception:
            Thread(target=execute_scan, args=(scan.id,), daemon=True).start()
    else:
        Thread(target=execute_scan, args=(scan.id,), daemon=True).start()

    return ScanOut(
        id=scan.id,
        target_url=target.url,
        status=scan.status,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        summary=scan.summary,
    )


@app.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanOut(
        id=scan.id,
        target_url=scan.target.url,
        status=scan.status,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        summary=scan.summary,
    )


@app.get("/scans/{scan_id}/findings", response_model=List[FindingOut])
def list_findings(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    return [FindingOut.model_validate(f) for f in findings]