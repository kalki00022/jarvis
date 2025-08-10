from typing import List, Dict
import httpx
from .base import ScannerAdapter


class ZAPScanner(ScannerAdapter):
    name = "zap"
    capabilities = ["http", "dast"]

    def is_available(self) -> bool:
        return bool(self.settings.zap_api_url)

    def scan(self, target_url: str) -> List[Dict]:
        try:
            client = httpx.Client(timeout=60)
            base = self.settings.zap_api_url.rstrip("/") + "/JSON"
            key_param = f"?apikey={self.settings.zap_api_key}" if self.settings.zap_api_key else ""
            # Start spider
            client.get(f"{base}/spider/action/scan/{key_param}&url={target_url}")
            # Poll spider status
            status = "0"
            while status != "100":
                r = client.get(f"{base}/spider/view/status/{key_param}")
                status = r.json().get("status", "0")
            # Active scan
            client.get(f"{base}/ascan/action/scan/{key_param}&url={target_url}")
            # Wait for completion
            while True:
                r = client.get(f"{base}/ascan/view/status/{key_param}")
                s = r.json().get("status", "0")
                if s == "100":
                    break
            # Fetch alerts
            alerts = client.get(f"{base}/core/view/alerts/{key_param}").json().get("alerts", [])
            findings: List[Dict] = []
            for a in alerts:
                findings.append({
                    "title": a.get("alert", "ZAP Alert"),
                    "description": a.get("desc", ""),
                    "severity": a.get("risk", "info").lower(),
                    "tool": "zap",
                    "rule_id": str(a.get("pluginId", "")),
                    "evidence": a.get("evidence", ""),
                })
            return findings
        except Exception as exc:
            return [{
                "title": "ZAP scan error",
                "description": str(exc),
                "severity": "info",
                "tool": "zap",
                "rule_id": "error",
            }]