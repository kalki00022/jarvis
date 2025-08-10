import asyncio
import logging
from typing import Dict, List, Any, Optional
from datetime import datetime
import uuid

from ..models.scan import Scan, ScanStatus, ScanResult, Vulnerability
from ..models.target import Target
from ..ai.analyzer import AIAnalyzer
from ..services.websocket import WebSocketManager
from ..utils.logging import log_scan_event, log_vulnerability_found
from .web_crawler import WebCrawler
from .security_scanner import SecurityScanner
from .vulnerability_scanner import VulnerabilityScanner

logger = logging.getLogger(__name__)


class ScanOrchestrator:
    """Main orchestrator for coordinating all scanning activities with AI analysis"""
    
    def __init__(self, websocket_manager: WebSocketManager):
        self.websocket_manager = websocket_manager
        self.ai_analyzer = AIAnalyzer()
        self.web_crawler = WebCrawler()
        self.security_scanner = SecurityScanner()
        self.vulnerability_scanner = VulnerabilityScanner()
        
        # Active scans tracking
        self.active_scans: Dict[str, Dict[str, Any]] = {}
        
    async def start_comprehensive_scan(self, scan: Scan, target: Target, user_id: str) -> None:
        """Start a comprehensive security scan with AI-powered analysis"""
        scan_id = scan.id
        
        try:
            # Initialize scan tracking
            self.active_scans[scan_id] = {
                "scan": scan,
                "target": target,
                "user_id": user_id,
                "start_time": datetime.utcnow(),
                "current_phase": "initialization",
                "progress": 0.0,
                "vulnerabilities": [],
                "ai_insights": {}
            }
            
            log_scan_event(scan_id, "scan_started", {"target_url": target.url})
            await self.update_scan_progress(scan_id, 0.0, "Starting comprehensive scan...")
            
            # Phase 1: AI-Powered Scan Strategy Generation
            await self.update_scan_progress(scan_id, 5.0, "Generating AI scan strategy...")
            strategy = await self.generate_scan_strategy(target)
            
            # Phase 2: Web Crawling and Discovery
            await self.update_scan_progress(scan_id, 10.0, "Web crawling and discovery...")
            crawl_results = await self.web_crawler.crawl_target(target, strategy.get("crawl_config", {}))
            
            # Phase 3: Technology Detection and Fingerprinting
            await self.update_scan_progress(scan_id, 20.0, "Technology detection...")
            tech_info = await self.detect_technologies(crawl_results)
            
            # Phase 4: Security Scanning
            await self.update_scan_progress(scan_id, 30.0, "Security vulnerability scanning...")
            security_results = await self.security_scanner.scan_target(target, crawl_results, tech_info)
            
            # Phase 5: Specialized Vulnerability Testing
            await self.update_scan_progress(scan_id, 50.0, "Specialized vulnerability testing...")
            vuln_results = await self.vulnerability_scanner.scan_vulnerabilities(target, crawl_results, security_results)
            
            # Phase 6: AI Analysis of Results
            await self.update_scan_progress(scan_id, 70.0, "AI analysis of findings...")
            ai_analysis = await self.analyze_results_with_ai(scan_id, crawl_results, security_results, vuln_results)
            
            # Phase 7: Vulnerability Validation
            await self.update_scan_progress(scan_id, 85.0, "Validating vulnerabilities...")
            validated_vulns = await self.validate_vulnerabilities(ai_analysis.get("vulnerabilities", []))
            
            # Phase 8: Report Generation
            await self.update_scan_progress(scan_id, 95.0, "Generating comprehensive report...")
            final_report = await self.generate_final_report(scan_id, validated_vulns, ai_analysis)
            
            # Phase 9: Completion
            await self.update_scan_progress(scan_id, 100.0, "Scan completed successfully")
            await self.complete_scan(scan_id, final_report)
            
        except Exception as e:
            logger.error(f"Scan {scan_id} failed: {e}", exc_info=True)
            await self.fail_scan(scan_id, str(e))
    
    async def generate_scan_strategy(self, target: Target) -> Dict[str, Any]:
        """Generate AI-powered scan strategy based on target analysis"""
        target_info = {
            "url": target.url,
            "target_type": target.target_type,
            "technologies": target.technologies or {},
            "authentication_required": target.authentication_required,
            "scope_includes": target.scope_includes,
            "scope_excludes": target.scope_excludes,
            "max_depth": target.max_depth,
            "rate_limit": target.rate_limit
        }
        
        try:
            strategy = await self.ai_analyzer.generate_scan_strategy(target_info)
            logger.info(f"AI scan strategy generated for target: {target.url}")
            return strategy.get("strategy", {})
        except Exception as e:
            logger.error(f"Failed to generate AI scan strategy: {e}")
            return self.get_default_strategy()
    
    async def detect_technologies(self, crawl_results: Dict[str, Any]) -> Dict[str, Any]:
        """Detect and analyze target technologies"""
        tech_info = {
            "web_server": None,
            "programming_languages": [],
            "frameworks": [],
            "cms": None,
            "javascript_frameworks": [],
            "databases": [],
            "security_headers": {},
            "cookies": {},
            "forms": []
        }
        
        # Analyze HTTP headers
        for page_data in crawl_results.get("pages", []):
            headers = page_data.get("headers", {})
            
            # Web server detection
            if "server" in headers:
                tech_info["web_server"] = headers["server"]
            
            # Security headers analysis
            security_headers = ["x-frame-options", "content-security-policy", "x-xss-protection", 
                              "x-content-type-options", "strict-transport-security"]
            for header in security_headers:
                if header in headers:
                    tech_info["security_headers"][header] = headers[header]
        
        # AI-powered technology detection
        try:
            ai_tech_analysis = await self.ai_analyzer.analyze_code(
                str(crawl_results), 
                "html", 
                "Analyze this crawled web data to identify technologies, frameworks, and potential security issues"
            )
            
            if "technologies" in ai_tech_analysis:
                tech_info.update(ai_tech_analysis["technologies"])
                
        except Exception as e:
            logger.error(f"AI technology detection failed: {e}")
        
        return tech_info
    
    async def analyze_results_with_ai(self, scan_id: str, crawl_results: Dict[str, Any], 
                                    security_results: Dict[str, Any], vuln_results: Dict[str, Any]) -> Dict[str, Any]:
        """Comprehensive AI analysis of all scan results"""
        
        all_results = {
            "scan_id": scan_id,
            "crawl_data": crawl_results,
            "security_findings": security_results,
            "vulnerability_findings": vuln_results,
            "timestamp": datetime.utcnow().isoformat()
        }
        
        analysis_tasks = []
        
        # Analyze HTTP traffic patterns
        for page_data in crawl_results.get("pages", []):
            if page_data.get("request") and page_data.get("response"):
                analysis_tasks.append({
                    "type": "http",
                    "request": page_data["request"],
                    "response": page_data["response"],
                    "url": page_data.get("url", "")
                })
        
        # Analyze discovered code/scripts
        for script_data in crawl_results.get("scripts", []):
            analysis_tasks.append({
                "type": "code",
                "code": script_data.get("content", ""),
                "language": script_data.get("type", "javascript"),
                "context": f"Script from {script_data.get('url', 'unknown')}"
            })
        
        # Analyze API endpoints
        if crawl_results.get("api_endpoints"):
            analysis_tasks.append({
                "type": "api",
                "api_data": {
                    "endpoints": crawl_results["api_endpoints"],
                    "authentication": crawl_results.get("auth_info", {}),
                    "methods": crawl_results.get("http_methods", [])
                }
            })
        
        # Process AI analysis in batches
        try:
            ai_results = await self.ai_analyzer.batch_analyze(analysis_tasks)
            
            # Consolidate results
            consolidated_analysis = {
                "vulnerabilities": [],
                "insights": [],
                "recommendations": [],
                "confidence_scores": [],
                "ai_analysis_summary": {}
            }
            
            for result in ai_results:
                if isinstance(result, dict) and "vulnerabilities" in result:
                    consolidated_analysis["vulnerabilities"].extend(result["vulnerabilities"])
                
                if isinstance(result, dict) and "recommendations" in result:
                    consolidated_analysis["recommendations"].extend(result["recommendations"])
            
            # Generate overall AI insights
            comprehensive_report = await self.ai_analyzer.generate_comprehensive_report(all_results)
            consolidated_analysis["ai_analysis_summary"] = comprehensive_report
            
            return consolidated_analysis
            
        except Exception as e:
            logger.error(f"AI analysis failed for scan {scan_id}: {e}")
            return {"error": str(e), "vulnerabilities": [], "insights": []}
    
    async def validate_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Validate discovered vulnerabilities using AI"""
        validated_vulns = []
        
        for vuln in vulnerabilities:
            try:
                evidence = vuln.get("evidence", {})
                is_valid, confidence, reasoning = await self.ai_analyzer.validate_vulnerability(vuln, evidence)
                
                if is_valid and confidence > 0.6:  # Threshold for validity
                    vuln["validated"] = True
                    vuln["validation_confidence"] = confidence
                    vuln["validation_reasoning"] = reasoning
                    validated_vulns.append(vuln)
                    
                    # Generate exploit suggestions for high-confidence vulnerabilities
                    if confidence > 0.8 and vuln.get("severity") in ["critical", "high"]:
                        exploit_suggestions = await self.ai_analyzer.generate_exploit_suggestions(vuln)
                        vuln["exploit_suggestions"] = exploit_suggestions
                else:
                    vuln["validated"] = False
                    vuln["validation_confidence"] = confidence
                    vuln["validation_reasoning"] = reasoning
                    
            except Exception as e:
                logger.error(f"Vulnerability validation failed: {e}")
                vuln["validated"] = False
                vuln["validation_error"] = str(e)
        
        return validated_vulns
    
    async def generate_final_report(self, scan_id: str, vulnerabilities: List[Dict[str, Any]], 
                                  ai_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Generate comprehensive final report"""
        
        scan_data = {
            "scan_id": scan_id,
            "vulnerabilities": vulnerabilities,
            "ai_analysis": ai_analysis,
            "scan_metadata": self.active_scans.get(scan_id, {}),
            "timestamp": datetime.utcnow().isoformat()
        }
        
        try:
            comprehensive_report = await self.ai_analyzer.generate_comprehensive_report(scan_data)
            
            # Add summary statistics
            vuln_stats = {
                "total": len(vulnerabilities),
                "critical": len([v for v in vulnerabilities if v.get("severity") == "critical"]),
                "high": len([v for v in vulnerabilities if v.get("severity") == "high"]),
                "medium": len([v for v in vulnerabilities if v.get("severity") == "medium"]),
                "low": len([v for v in vulnerabilities if v.get("severity") == "low"]),
                "info": len([v for v in vulnerabilities if v.get("severity") == "info"])
            }
            
            final_report = {
                "scan_summary": {
                    "scan_id": scan_id,
                    "timestamp": datetime.utcnow().isoformat(),
                    "vulnerability_statistics": vuln_stats,
                    "scan_duration": self.get_scan_duration(scan_id)
                },
                "vulnerabilities": vulnerabilities,
                "ai_insights": ai_analysis,
                "comprehensive_analysis": comprehensive_report,
                "recommendations": ai_analysis.get("recommendations", [])
            }
            
            return final_report
            
        except Exception as e:
            logger.error(f"Final report generation failed: {e}")
            return {
                "scan_id": scan_id,
                "error": str(e),
                "vulnerabilities": vulnerabilities,
                "ai_insights": ai_analysis
            }
    
    async def update_scan_progress(self, scan_id: str, progress: float, message: str):
        """Update scan progress and notify via WebSocket"""
        if scan_id in self.active_scans:
            self.active_scans[scan_id]["progress"] = progress
            self.active_scans[scan_id]["current_phase"] = message
            
            user_id = self.active_scans[scan_id]["user_id"]
            await self.websocket_manager.send_scan_update(scan_id, user_id, {
                "progress": progress,
                "message": message,
                "timestamp": datetime.utcnow().isoformat()
            })
            
            log_scan_event(scan_id, "progress_update", {"progress": progress, "message": message})
    
    async def complete_scan(self, scan_id: str, final_report: Dict[str, Any]):
        """Complete the scan and send notifications"""
        if scan_id in self.active_scans:
            scan_info = self.active_scans[scan_id]
            user_id = scan_info["user_id"]
            
            # Send completion notification
            await self.websocket_manager.send_scan_completed(scan_id, user_id, {
                "status": "completed",
                "total_vulnerabilities": len(final_report.get("vulnerabilities", [])),
                "critical_count": final_report.get("scan_summary", {}).get("vulnerability_statistics", {}).get("critical", 0),
                "report_available": True
            })
            
            # Store final results
            scan_info["final_report"] = final_report
            scan_info["status"] = "completed"
            scan_info["end_time"] = datetime.utcnow()
            
            log_scan_event(scan_id, "scan_completed", {"duration": self.get_scan_duration(scan_id)})
    
    async def fail_scan(self, scan_id: str, error_message: str):
        """Handle scan failure"""
        if scan_id in self.active_scans:
            scan_info = self.active_scans[scan_id]
            user_id = scan_info["user_id"]
            
            # Send failure notification
            await self.websocket_manager.send_system_notification(user_id, {
                "type": "scan_failed",
                "scan_id": scan_id,
                "error": error_message
            })
            
            scan_info["status"] = "failed"
            scan_info["error"] = error_message
            scan_info["end_time"] = datetime.utcnow()
            
            log_scan_event(scan_id, "scan_failed", {"error": error_message})
    
    def get_scan_duration(self, scan_id: str) -> Optional[float]:
        """Get scan duration in seconds"""
        if scan_id in self.active_scans:
            start_time = self.active_scans[scan_id].get("start_time")
            end_time = self.active_scans[scan_id].get("end_time", datetime.utcnow())
            if start_time:
                return (end_time - start_time).total_seconds()
        return None
    
    def get_default_strategy(self) -> Dict[str, Any]:
        """Get default scanning strategy"""
        return {
            "phases": [
                {
                    "name": "Discovery",
                    "tools": ["web_crawler", "technology_detector"],
                    "duration_estimate": "10-15 minutes"
                },
                {
                    "name": "Security_Testing",
                    "tools": ["security_scanner", "vulnerability_scanner"],
                    "duration_estimate": "20-30 minutes"
                },
                {
                    "name": "AI_Analysis",
                    "tools": ["ai_analyzer"],
                    "duration_estimate": "5-10 minutes"
                }
            ],
            "crawl_config": {
                "max_depth": 3,
                "rate_limit": 10,
                "follow_redirects": True,
                "analyze_forms": True,
                "extract_apis": True
            }
        }
    
    async def get_scan_status(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Get current status of a scan"""
        if scan_id in self.active_scans:
            scan_info = self.active_scans[scan_id]
            return {
                "scan_id": scan_id,
                "status": scan_info.get("status", "running"),
                "progress": scan_info.get("progress", 0.0),
                "current_phase": scan_info.get("current_phase", "Unknown"),
                "start_time": scan_info.get("start_time"),
                "duration": self.get_scan_duration(scan_id),
                "vulnerabilities_found": len(scan_info.get("vulnerabilities", [])),
                "error": scan_info.get("error")
            }
        return None
    
    async def cancel_scan(self, scan_id: str):
        """Cancel an active scan"""
        if scan_id in self.active_scans:
            scan_info = self.active_scans[scan_id]
            user_id = scan_info["user_id"]
            
            scan_info["status"] = "cancelled"
            scan_info["end_time"] = datetime.utcnow()
            
            await self.websocket_manager.send_system_notification(user_id, {
                "type": "scan_cancelled",
                "scan_id": scan_id
            })
            
            log_scan_event(scan_id, "scan_cancelled", {})