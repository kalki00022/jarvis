import subprocess
import json
import shutil
from typing import List, Dict
from .base import ScannerAdapter


class NucleiScanner(ScannerAdapter):
    name = "nuclei"
    capabilities = ["http", "dast"]

    def is_available(self) -> bool:
        return shutil.which(self.settings.nuclei_cmd) is not None

    def scan(self, target_url: str) -> List[Dict]:
        try:
            cmd = [self.settings.nuclei_cmd, "-u", target_url, "-json"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
            findings: List[Dict] = []
            for line in result.stdout.splitlines():
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                findings.append({
                    "title": data.get("info", {}).get("name", "Nuclei finding"),
                    "description": data.get("matcher-status", "") + "\n" + data.get("extracted-results", ""),
                    "severity": data.get("severity", "info"),
                    "tool": "nuclei",
                    "rule_id": data.get("template-id", ""),
                    "evidence": data.get("matched-at", ""),
                })
            return findings
        except Exception as exc:
            return [{
                "title": "Nuclei scan error",
                "description": str(exc),
                "severity": "info",
                "tool": "nuclei",
                "rule_id": "error",
            }]