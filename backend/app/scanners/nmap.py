import subprocess
import json
import shutil
from typing import List, Dict
from .base import ScannerAdapter


class NmapScanner(ScannerAdapter):
    name = "nmap"
    capabilities = ["network", "ports"]

    def is_available(self) -> bool:
        return shutil.which(self.settings.nmap_cmd) is not None

    def scan(self, target_url: str) -> List[Dict]:
        try:
            cmd = [self.settings.nmap_cmd, "-Pn", "-T4", "--top-ports", "100", target_url]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            output = result.stdout + "\n" + result.stderr
            findings = []
            for line in output.splitlines():
                if "/tcp" in line and "open" in line:
                    findings.append({
                        "title": f"Open port detected: {line.strip()}",
                        "description": output[:2000],
                        "severity": "low",
                        "tool": "nmap",
                        "rule_id": "open_port",
                    })
            return findings
        except Exception as exc:
            return [{
                "title": "Nmap scan error",
                "description": str(exc),
                "severity": "info",
                "tool": "nmap",
                "rule_id": "error",
            }]