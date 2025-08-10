from datetime import datetime
from sqlalchemy.orm import Session
from slugify import slugify
import os

from .config import settings
from .db import SessionLocal
from .models import Scan, Finding
from .ai.reasoner import AIReasoner
from .scanners.base import registry
from .scanners.nmap import NmapScanner
from .scanners.nuclei import NucleiScanner
from .scanners.zap import ZAPScanner
from .orchestrator import plan_targets

# Optional Celery setup
celery_app = None
has_celery = False
try:
    if settings.redis_url:
        from celery import Celery  # import lazily
        celery_app = Celery(__name__, broker=settings.redis_url, backend=settings.redis_url)
        has_celery = True
except Exception:
    celery_app = None
    has_celery = False

# Register scanners
registry.register(NmapScanner(settings))
registry.register(NucleiScanner(settings))
registry.register(ZAPScanner(settings))


def execute_scan(scan_id: int):
    db: Session = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if not scan:
            return
        scan.status = "running"
        scan.started_at = datetime.utcnow()
        db.commit()
        db.refresh(scan)

        base_target_url = scan.target.url
        urls_to_scan = plan_targets(base_target_url)

        # Execute scanners per URL
        for url in urls_to_scan:
            for scanner in registry.get_enabled(settings.enabled_scanners):
                findings = scanner.scan(url)
                for f in findings:
                    title_with_url = f"[{url}] {f.get('title', '')}" if url != base_target_url else f.get("title", "")
                    description = f"URL: {url}\n\n" + f.get("description", "")
                    db.add(Finding(
                        scan_id=scan.id,
                        title=title_with_url,
                        description=description,
                        severity=f.get("severity", "info"),
                        cvss=f.get("cvss", ""),
                        evidence=f.get("evidence", ""),
                        tool=f.get("tool", ""),
                        rule_id=f.get("rule_id", ""),
                        dedup_key=slugify(title_with_url + f.get("rule_id", ""))[:250],
                    ))
            db.commit()

        # AI summarization
        reasoner = AIReasoner()
        summary = reasoner.summarize(base_target_url, [
            {
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "tool": f.tool,
                "rule_id": f.rule_id,
            } for f in db.query(Finding).filter(Finding.scan_id == scan.id).all()
        ])
        scan.summary = summary.get("ai_summary") or summary.get("executive_summary", "Scan completed")

        # Write report
        reports_dir = settings.reports_dir
        os.makedirs(reports_dir, exist_ok=True)
        report_path = os.path.join(reports_dir, f"scan-{scan.id}.md")
        with open(report_path, "w", encoding="utf-8") as fp:
            fp.write(f"# Scan Report for {base_target_url}\n\n")
            fp.write(scan.summary + "\n\n")
            fp.write("## Findings\n\n")
            for f in db.query(Finding).filter(Finding.scan_id == scan.id).all():
                fp.write(f"### {f.title} ({f.severity})\n\n")
                fp.write(f"Tool: {f.tool} | Rule: {f.rule_id}\n\n")
                fp.write(f"{f.description}\n\n")
                if f.evidence:
                    fp.write("Evidence:\n\n")
                    fp.write("````\n" + f.evidence[:4000] + "\n````\n\n")

        scan.status = "completed"
        scan.finished_at = datetime.utcnow()
        db.commit()
    except Exception as exc:
        scan = db.get(Scan, scan_id)
        if scan:
            scan.status = "failed"
            scan.summary = f"Scan failed: {exc}"
            scan.finished_at = datetime.utcnow()
            db.commit()
    finally:
        db.close()


# Celery task wrapper if Celery is available
if has_celery and celery_app is not None:
    @celery_app.task(name="run_scan_task")
    def run_scan_task(scan_id: int):
        execute_scan(scan_id)
else:
    # Placeholder for import parity
    def run_scan_task(*args, **kwargs):  # type: ignore
        raise RuntimeError("Celery broker not configured")