import asyncio
import json
import logging
from typing import Dict, List, Optional, Any, Tuple
from openai import AsyncOpenAI
import re
from dataclasses import dataclass

from ..config import settings
from ..models.scan import VulnerabilitySeverity, VulnerabilityCategory
from .prompts import PromptTemplates

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityAnalysis:
    """Structured vulnerability analysis result"""
    title: str
    description: str
    severity: VulnerabilitySeverity
    category: VulnerabilityCategory
    confidence: float
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    remediation: Optional[str] = None
    references: List[str] = None
    evidence: Dict[str, Any] = None


class AIAnalyzer:
    """Core AI analyzer using GPT-5 for vulnerability detection and code analysis"""
    
    def __init__(self):
        self.client = AsyncOpenAI(api_key=settings.openai_api_key)
        self.model = settings.openai_model
        self.max_tokens = settings.max_tokens
        self.prompt_templates = PromptTemplates()
        
    async def analyze_code(self, code: str, language: str = "auto", context: str = "") -> Dict[str, Any]:
        """Analyze code for vulnerabilities using AI"""
        try:
            prompt = self.prompt_templates.get_code_analysis_prompt(code, language, context)
            
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": self.prompt_templates.SECURITY_EXPERT_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=self.max_tokens,
                temperature=0.1,  # Low temperature for consistent security analysis
                response_format={"type": "json_object"}
            )
            
            result = json.loads(response.choices[0].message.content)
            logger.info(f"AI code analysis completed for {len(code)} characters of {language} code")
            return result
            
        except Exception as e:
            logger.error(f"AI code analysis failed: {e}")
            return {"error": str(e), "vulnerabilities": []}
    
    async def analyze_http_traffic(self, request: str, response: str, url: str) -> List[VulnerabilityAnalysis]:
        """Analyze HTTP request/response for vulnerabilities"""
        try:
            prompt = self.prompt_templates.get_http_analysis_prompt(request, response, url)
            
            response_obj = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": self.prompt_templates.PENTEST_EXPERT_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=self.max_tokens,
                temperature=0.1,
                response_format={"type": "json_object"}
            )
            
            result = json.loads(response_obj.choices[0].message.content)
            vulnerabilities = []
            
            for vuln_data in result.get("vulnerabilities", []):
                vuln = self._parse_vulnerability_data(vuln_data)
                if vuln:
                    vulnerabilities.append(vuln)
            
            return vulnerabilities
            
        except Exception as e:
            logger.error(f"AI HTTP traffic analysis failed: {e}")
            return []
    
    async def analyze_api_behavior(self, api_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze API behavior and endpoints for security issues"""
        try:
            prompt = self.prompt_templates.get_api_analysis_prompt(api_data)
            
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": self.prompt_templates.API_SECURITY_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=self.max_tokens,
                temperature=0.1,
                response_format={"type": "json_object"}
            )
            
            result = json.loads(response.choices[0].message.content)
            logger.info(f"AI API analysis completed for {len(api_data.get('endpoints', []))} endpoints")
            return result
            
        except Exception as e:
            logger.error(f"AI API analysis failed: {e}")
            return {"error": str(e), "findings": []}
    
    async def generate_scan_strategy(self, target_info: Dict[str, Any]) -> Dict[str, Any]:
        """Generate intelligent scanning strategy based on target analysis"""
        try:
            prompt = self.prompt_templates.get_scan_strategy_prompt(target_info)
            
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": self.prompt_templates.STRATEGIC_PLANNER_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=self.max_tokens,
                temperature=0.3,  # Slightly higher for creative strategy generation
                response_format={"type": "json_object"}
            )
            
            result = json.loads(response.choices[0].message.content)
            logger.info(f"AI scan strategy generated for target: {target_info.get('url', 'unknown')}")
            return result
            
        except Exception as e:
            logger.error(f"AI scan strategy generation failed: {e}")
            return {"error": str(e), "strategy": {}}
    
    async def generate_exploit_suggestions(self, vulnerability: Dict[str, Any]) -> Dict[str, Any]:
        """Generate ethical exploit suggestions for vulnerability validation"""
        try:
            prompt = self.prompt_templates.get_exploit_suggestion_prompt(vulnerability)
            
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": self.prompt_templates.ETHICAL_HACKER_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=self.max_tokens,
                temperature=0.2,
                response_format={"type": "json_object"}
            )
            
            result = json.loads(response.choices[0].message.content)
            logger.info(f"AI exploit suggestions generated for vulnerability: {vulnerability.get('title', 'unknown')}")
            return result
            
        except Exception as e:
            logger.error(f"AI exploit suggestion failed: {e}")
            return {"error": str(e), "suggestions": []}
    
    async def generate_comprehensive_report(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate comprehensive vulnerability report with AI insights"""
        try:
            prompt = self.prompt_templates.get_report_generation_prompt(scan_data)
            
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": self.prompt_templates.REPORT_WRITER_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=self.max_tokens * 2,  # Longer for comprehensive reports
                temperature=0.3,
                response_format={"type": "json_object"}
            )
            
            result = json.loads(response.choices[0].message.content)
            logger.info(f"AI comprehensive report generated for scan: {scan_data.get('scan_id', 'unknown')}")
            return result
            
        except Exception as e:
            logger.error(f"AI report generation failed: {e}")
            return {"error": str(e), "report": {}}
    
    async def validate_vulnerability(self, vulnerability: Dict[str, Any], evidence: Dict[str, Any]) -> Tuple[bool, float, str]:
        """Validate and score vulnerability confidence using AI"""
        try:
            prompt = self.prompt_templates.get_validation_prompt(vulnerability, evidence)
            
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": self.prompt_templates.VALIDATOR_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=1000,
                temperature=0.1,
                response_format={"type": "json_object"}
            )
            
            result = json.loads(response.choices[0].message.content)
            is_valid = result.get("is_valid", False)
            confidence = float(result.get("confidence", 0.0))
            reasoning = result.get("reasoning", "No reasoning provided")
            
            return is_valid, confidence, reasoning
            
        except Exception as e:
            logger.error(f"AI vulnerability validation failed: {e}")
            return False, 0.0, f"Validation error: {str(e)}"
    
    def _parse_vulnerability_data(self, vuln_data: Dict[str, Any]) -> Optional[VulnerabilityAnalysis]:
        """Parse vulnerability data from AI response"""
        try:
            # Map severity strings to enum
            severity_map = {
                "critical": VulnerabilitySeverity.CRITICAL,
                "high": VulnerabilitySeverity.HIGH,
                "medium": VulnerabilitySeverity.MEDIUM,
                "low": VulnerabilitySeverity.LOW,
                "info": VulnerabilitySeverity.INFO
            }
            
            # Map category strings to enum
            category_map = {
                "injection": VulnerabilityCategory.INJECTION,
                "broken_authentication": VulnerabilityCategory.BROKEN_AUTH,
                "sensitive_data_exposure": VulnerabilityCategory.SENSITIVE_DATA,
                "xml_external_entities": VulnerabilityCategory.XXE,
                "broken_access_control": VulnerabilityCategory.BROKEN_ACCESS,
                "security_misconfiguration": VulnerabilityCategory.SECURITY_MISCONFIG,
                "cross_site_scripting": VulnerabilityCategory.XSS,
                "insecure_deserialization": VulnerabilityCategory.INSECURE_DESERIALIZATION,
                "vulnerable_components": VulnerabilityCategory.VULNERABLE_COMPONENTS,
                "insufficient_logging": VulnerabilityCategory.INSUFFICIENT_LOGGING,
                "csrf": VulnerabilityCategory.CSRF,
                "ssrf": VulnerabilityCategory.SSRF,
                "open_redirect": VulnerabilityCategory.OPEN_REDIRECT,
                "business_logic": VulnerabilityCategory.BUSINESS_LOGIC,
                "other": VulnerabilityCategory.OTHER
            }
            
            severity = severity_map.get(vuln_data.get("severity", "low").lower(), VulnerabilitySeverity.LOW)
            category = category_map.get(vuln_data.get("category", "other").lower(), VulnerabilityCategory.OTHER)
            
            return VulnerabilityAnalysis(
                title=vuln_data.get("title", "Unknown Vulnerability"),
                description=vuln_data.get("description", "No description provided"),
                severity=severity,
                category=category,
                confidence=float(vuln_data.get("confidence", 0.5)),
                cwe_id=vuln_data.get("cwe_id"),
                cvss_score=vuln_data.get("cvss_score"),
                remediation=vuln_data.get("remediation"),
                references=vuln_data.get("references", []),
                evidence=vuln_data.get("evidence", {})
            )
            
        except Exception as e:
            logger.error(f"Error parsing vulnerability data: {e}")
            return None
    
    async def batch_analyze(self, analysis_tasks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Process multiple analysis tasks concurrently"""
        results = []
        
        # Process in batches to avoid rate limits
        batch_size = 5
        for i in range(0, len(analysis_tasks), batch_size):
            batch = analysis_tasks[i:i + batch_size]
            batch_results = await asyncio.gather(
                *[self._process_analysis_task(task) for task in batch],
                return_exceptions=True
            )
            results.extend(batch_results)
            
            # Small delay between batches
            await asyncio.sleep(1)
        
        return results
    
    async def _process_analysis_task(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """Process a single analysis task"""
        task_type = task.get("type")
        
        if task_type == "code":
            return await self.analyze_code(
                task.get("code", ""),
                task.get("language", "auto"),
                task.get("context", "")
            )
        elif task_type == "http":
            vulns = await self.analyze_http_traffic(
                task.get("request", ""),
                task.get("response", ""),
                task.get("url", "")
            )
            return {"vulnerabilities": [v.__dict__ for v in vulns]}
        elif task_type == "api":
            return await self.analyze_api_behavior(task.get("api_data", {}))
        else:
            return {"error": f"Unknown task type: {task_type}"}