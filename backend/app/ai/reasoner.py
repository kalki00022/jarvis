from typing import List
from openai import OpenAI
from tenacity import retry, wait_exponential, stop_after_attempt
from ..config import settings


class AIReasoner:
    def __init__(self):
        self.client = OpenAI(api_key=settings.openai_api_key) if settings.openai_api_key else None
        self.model = settings.openai_model

    def is_configured(self) -> bool:
        return self.client is not None

    @retry(wait=wait_exponential(multiplier=1, min=2, max=20), stop=stop_after_attempt(3))
    def summarize(self, target_url: str, raw_findings: List[dict]) -> dict:
        if not self.is_configured():
            # Fallback to a simple heuristic summary
            severities = [f.get("severity", "info").lower() for f in raw_findings]
            severity_counts = {s: severities.count(s) for s in set(severities)}
            return {
                "executive_summary": f"Automated scan completed for {target_url}. Findings by severity: {severity_counts}",
                "prioritized": sorted(raw_findings, key=lambda f: f.get("severity", "info"), reverse=True),
            }
        messages = [
            {
                "role": "system",
                "content": (
                    "You are a senior application security engineer."
                    " Deduplicate and prioritize findings, provide clear remediation guidance,"
                    " and assign realistic severity (crit/high/med/low/info)."
                    " Only include concise, actionable content."
                ),
            },
            {
                "role": "user",
                "content": (
                    "Target: " + target_url + "\n\n"
                    "Raw findings (JSON):\n" + str(raw_findings)
                ),
            },
        ]
        response = self.client.chat.completions.create(model=self.model, messages=messages, temperature=0.2)
        content = response.choices[0].message.content
        return {"ai_summary": content}