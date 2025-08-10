from typing import Dict, Any, List


class PromptTemplates:
    """Comprehensive prompt templates for AI-powered security analysis"""
    
    # System prompts for different AI roles
    SECURITY_EXPERT_SYSTEM = """You are an expert cybersecurity researcher and vulnerability assessor with deep knowledge of:
- OWASP Top 10 vulnerabilities
- Common Web Vulnerabilities and Exposures (CWE)
- Secure coding practices across multiple programming languages
- Advanced attack vectors and exploitation techniques
- Security frameworks and compliance standards

Your role is to analyze code, identify potential security vulnerabilities, and provide detailed, actionable security assessments. Always respond with structured JSON output and provide practical remediation advice."""

    PENTEST_EXPERT_SYSTEM = """You are a professional penetration tester and ethical hacker with expertise in:
- Web application security testing
- Network penetration testing
- API security assessment
- Mobile application security
- Infrastructure security analysis
- Social engineering and phishing detection

Analyze HTTP traffic, identify attack vectors, and provide detailed vulnerability assessments. Focus on practical exploitation scenarios while maintaining ethical guidelines."""

    API_SECURITY_SYSTEM = """You are an API security specialist with deep knowledge of:
- REST and GraphQL API security
- OAuth, JWT, and authentication mechanisms
- API rate limiting and abuse prevention
- Data validation and input sanitization
- API versioning and endpoint security
- Microservices security patterns

Analyze API behaviors, identify security flaws, and provide comprehensive security recommendations."""

    STRATEGIC_PLANNER_SYSTEM = """You are a strategic cybersecurity consultant specializing in:
- Security assessment planning and methodology
- Risk-based vulnerability prioritization
- Compliance and regulatory requirements
- Enterprise security architecture
- Threat modeling and attack surface analysis
- Security testing automation

Generate intelligent, efficient scanning strategies based on target analysis and business context."""

    ETHICAL_HACKER_SYSTEM = """You are an ethical hacker and security researcher focused on:
- Responsible vulnerability disclosure
- Proof-of-concept development
- Exploit development for validation purposes
- Bug bounty hunting methodologies
- Red team tactics and techniques
- Security awareness and education

Provide ethical exploitation guidance for vulnerability validation while emphasizing responsible practices."""

    REPORT_WRITER_SYSTEM = """You are a cybersecurity report writer and technical communicator specializing in:
- Executive-level security summaries
- Technical vulnerability documentation
- Risk assessment and business impact analysis
- Compliance reporting and audit documentation
- Security metrics and KPI development
- Remediation planning and prioritization

Generate comprehensive, professional security reports that effectively communicate findings to both technical and business stakeholders."""

    VALIDATOR_SYSTEM = """You are a vulnerability validation specialist with expertise in:
- False positive identification and reduction
- Evidence-based vulnerability confirmation
- Security tool output analysis
- Risk scoring and CVSS calculation
- Vulnerability lifecycle management
- Quality assurance for security findings

Validate vulnerabilities using rigorous analysis of evidence and provide confidence scoring."""

    def get_code_analysis_prompt(self, code: str, language: str, context: str = "") -> str:
        """Generate prompt for code vulnerability analysis"""
        return f"""Analyze the following {language} code for security vulnerabilities:

CODE TO ANALYZE:
```{language}
{code}
```

CONTEXT: {context if context else "No additional context provided"}

Perform a comprehensive security analysis and identify:
1. Security vulnerabilities (SQL injection, XSS, CSRF, etc.)
2. Authentication and authorization flaws
3. Input validation issues
4. Cryptographic vulnerabilities
5. Business logic flaws
6. Information disclosure risks
7. Denial of service vulnerabilities
8. Insecure dependencies or configurations

For each vulnerability found, provide:
- Title and description
- Severity level (critical/high/medium/low/info)
- CWE identifier
- CVSS score estimate
- Affected code lines
- Exploitation scenario
- Remediation recommendations
- References for further reading

Return your analysis as a JSON object with this structure:
{{
    "summary": "Brief analysis summary",
    "vulnerabilities": [
        {{
            "title": "Vulnerability title",
            "description": "Detailed description",
            "severity": "critical|high|medium|low|info",
            "category": "vulnerability category",
            "cwe_id": "CWE-XXX",
            "cvss_score": 0.0,
            "affected_lines": [1, 2, 3],
            "code_snippet": "relevant code",
            "exploitation": "How this can be exploited",
            "remediation": "How to fix this issue",
            "references": ["URL1", "URL2"],
            "confidence": 0.95
        }}
    ],
    "security_score": 0.0,
    "recommendations": ["General security recommendations"]
}}"""

    def get_http_analysis_prompt(self, request: str, response: str, url: str) -> str:
        """Generate prompt for HTTP traffic analysis"""
        return f"""Analyze the following HTTP request/response for security vulnerabilities:

URL: {url}

HTTP REQUEST:
{request}

HTTP RESPONSE:
{response}

Identify potential security issues including:
1. SQL injection vulnerabilities
2. Cross-site scripting (XSS)
3. Cross-site request forgery (CSRF)
4. Authentication bypass
5. Authorization flaws
6. Information disclosure
7. Server-side request forgery (SSRF)
8. XML external entity (XXE) attacks
9. Insecure direct object references
10. Security misconfiguration

Analyze:
- Request parameters and headers
- Response headers and content
- Error messages and information leakage
- Authentication mechanisms
- Session management
- Input validation
- Output encoding

Return analysis as JSON:
{{
    "vulnerabilities": [
        {{
            "title": "Vulnerability name",
            "description": "Detailed description",
            "severity": "critical|high|medium|low|info",
            "category": "vulnerability type",
            "cwe_id": "CWE-XXX",
            "evidence": {{
                "request_evidence": "relevant request data",
                "response_evidence": "relevant response data"
            }},
            "exploitation": "exploitation details",
            "remediation": "fix recommendations",
            "confidence": 0.95
        }}
    ],
    "security_headers": {{
        "missing": ["header1", "header2"],
        "insecure": ["header3: value"]
    }},
    "recommendations": ["security recommendations"]
}}"""

    def get_api_analysis_prompt(self, api_data: Dict[str, Any]) -> str:
        """Generate prompt for API security analysis"""
        endpoints = api_data.get("endpoints", [])
        auth_info = api_data.get("authentication", {})
        
        return f"""Analyze the following API for security vulnerabilities:

API ENDPOINTS:
{endpoints}

AUTHENTICATION INFO:
{auth_info}

API DATA:
{api_data}

Perform comprehensive API security analysis:

1. Authentication and Authorization:
   - Weak authentication mechanisms
   - Missing authorization checks
   - Privilege escalation possibilities
   - Token security issues

2. Input Validation:
   - Parameter injection vulnerabilities
   - Mass assignment attacks
   - File upload security
   - Data type validation

3. Business Logic:
   - Rate limiting issues
   - Business flow bypasses
   - Resource consumption attacks
   - Logic flaws

4. Data Security:
   - Sensitive data exposure
   - Insufficient data encryption
   - Data validation errors
   - PII handling issues

5. API Design Issues:
   - Verbose error messages
   - Information disclosure
   - Insecure HTTP methods
   - CORS misconfigurations

Return analysis as JSON:
{{
    "findings": [
        {{
            "title": "Finding title",
            "description": "Detailed description",
            "severity": "critical|high|medium|low|info",
            "category": "API security category",
            "affected_endpoints": ["endpoint1", "endpoint2"],
            "exploitation": "How to exploit",
            "remediation": "How to fix",
            "references": ["URL1", "URL2"]
        }}
    ],
    "authentication_analysis": {{
        "strengths": ["strength1", "strength2"],
        "weaknesses": ["weakness1", "weakness2"],
        "recommendations": ["rec1", "rec2"]
    }},
    "overall_security_score": 0.0,
    "critical_issues": 0,
    "recommendations": ["General API security recommendations"]
}}"""

    def get_scan_strategy_prompt(self, target_info: Dict[str, Any]) -> str:
        """Generate prompt for intelligent scan strategy planning"""
        return f"""Generate an intelligent vulnerability scanning strategy for the following target:

TARGET INFORMATION:
{target_info}

Create a comprehensive scanning strategy that includes:

1. Reconnaissance Phase:
   - Information gathering techniques
   - Technology stack identification
   - Attack surface enumeration
   - Entry point discovery

2. Vulnerability Assessment:
   - Appropriate scanning tools
   - Test case prioritization
   - Payload customization
   - False positive mitigation

3. Exploitation Strategy:
   - Vulnerability chaining opportunities
   - Privilege escalation paths
   - Lateral movement possibilities
   - Data exfiltration scenarios

4. Risk Prioritization:
   - Business impact assessment
   - Exploitability analysis
   - Asset criticality evaluation
   - Threat landscape consideration

Consider:
- Target technology stack
- Application complexity
- Security controls in place
- Time and resource constraints
- Compliance requirements

Return strategy as JSON:
{{
    "strategy": {{
        "phases": [
            {{
                "name": "Phase name",
                "description": "Phase description",
                "duration_estimate": "time estimate",
                "tools": ["tool1", "tool2"],
                "techniques": ["technique1", "technique2"],
                "expected_findings": ["finding1", "finding2"]
            }}
        ],
        "prioritized_tests": [
            {{
                "test_name": "Test name",
                "priority": "high|medium|low",
                "rationale": "Why this test is important",
                "tools": ["required tools"],
                "expected_vulnerabilities": ["vuln types"]
            }}
        ],
        "resource_requirements": {{
            "estimated_time": "time needed",
            "required_tools": ["tool list"],
            "skill_level": "required expertise"
        }},
        "success_criteria": ["criterion1", "criterion2"]
    }},
    "risk_assessment": {{
        "attack_surface": "assessment",
        "threat_level": "high|medium|low",
        "critical_assets": ["asset1", "asset2"]
    }},
    "recommendations": ["strategic recommendations"]
}}"""

    def get_exploit_suggestion_prompt(self, vulnerability: Dict[str, Any]) -> str:
        """Generate prompt for ethical exploit suggestions"""
        return f"""Generate ethical exploitation guidance for vulnerability validation:

VULNERABILITY DETAILS:
{vulnerability}

Provide responsible exploitation guidance including:

1. Proof of Concept Development:
   - Safe exploitation methods
   - Minimal impact techniques
   - Evidence collection strategies
   - Cleanup procedures

2. Validation Techniques:
   - Confirmation methods
   - False positive elimination
   - Impact demonstration
   - Risk quantification

3. Ethical Considerations:
   - Scope limitations
   - Authorization requirements
   - Data protection measures
   - Disclosure protocols

4. Technical Guidance:
   - Exploitation tools and techniques
   - Payload development
   - Attack vector optimization
   - Defense evasion (ethical)

IMPORTANT: All suggestions must be:
- Ethical and responsible
- Within authorized scope
- Designed for validation only
- Minimally invasive
- Properly documented

Return suggestions as JSON:
{{
    "suggestions": [
        {{
            "technique": "Exploitation technique",
            "description": "Detailed description",
            "risk_level": "low|medium|high",
            "tools_required": ["tool1", "tool2"],
            "steps": ["step1", "step2", "step3"],
            "evidence_collection": "How to collect evidence",
            "cleanup_required": "Cleanup procedures",
            "ethical_considerations": "Important ethical notes"
        }}
    ],
    "validation_methods": [
        {{
            "method": "Validation method",
            "description": "How to validate",
            "tools": ["validation tools"],
            "expected_results": "What to expect"
        }}
    ],
    "safety_measures": ["safety measure 1", "safety measure 2"],
    "legal_considerations": ["legal consideration 1", "legal consideration 2"],
    "disclosure_guidance": "Responsible disclosure recommendations"
}}"""

    def get_report_generation_prompt(self, scan_data: Dict[str, Any]) -> str:
        """Generate prompt for comprehensive report generation"""
        return f"""Generate a comprehensive vulnerability assessment report based on the following scan data:

SCAN DATA:
{scan_data}

Create a professional security assessment report including:

1. Executive Summary:
   - High-level findings overview
   - Business risk assessment
   - Key recommendations
   - Compliance implications

2. Technical Analysis:
   - Detailed vulnerability descriptions
   - Exploitation scenarios
   - Evidence and proof of concepts
   - Risk scoring methodology

3. Risk Assessment:
   - Business impact analysis
   - Likelihood assessment
   - Risk matrix and prioritization
   - Asset criticality evaluation

4. Remediation Guidance:
   - Detailed fix recommendations
   - Implementation timelines
   - Cost-benefit analysis
   - Alternative solutions

5. Appendices:
   - Technical details
   - Tool outputs
   - References and standards
   - Methodology explanation

Return report as JSON:
{{
    "report": {{
        "executive_summary": {{
            "overview": "High-level summary",
            "key_findings": ["finding1", "finding2"],
            "business_risk": "risk assessment",
            "recommendations": ["rec1", "rec2"]
        }},
        "vulnerability_analysis": [
            {{
                "vulnerability": "vulnerability name",
                "severity": "critical|high|medium|low|info",
                "business_impact": "impact description",
                "technical_details": "technical analysis",
                "exploitation_scenario": "how it can be exploited",
                "remediation": "detailed fix guidance",
                "timeline": "recommended fix timeline"
            }}
        ],
        "risk_matrix": {{
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0
        }},
        "compliance_analysis": {{
            "frameworks": ["framework1", "framework2"],
            "violations": ["violation1", "violation2"],
            "recommendations": ["rec1", "rec2"]
        }},
        "remediation_roadmap": [
            {{
                "priority": "immediate|short-term|long-term",
                "actions": ["action1", "action2"],
                "estimated_effort": "effort estimate",
                "business_justification": "why this is important"
            }}
        ]
    }},
    "metrics": {{
        "total_vulnerabilities": 0,
        "severity_distribution": {{}},
        "coverage_percentage": 0.0,
        "false_positive_rate": 0.0
    }}
}}"""

    def get_validation_prompt(self, vulnerability: Dict[str, Any], evidence: Dict[str, Any]) -> str:
        """Generate prompt for vulnerability validation"""
        return f"""Validate the following vulnerability and assess its legitimacy:

VULNERABILITY:
{vulnerability}

EVIDENCE:
{evidence}

Perform rigorous validation analysis:

1. Evidence Assessment:
   - Quality and completeness of evidence
   - Reproducibility factors
   - False positive indicators
   - Confidence scoring

2. Technical Validation:
   - Exploitation feasibility
   - Impact verification
   - Attack vector analysis
   - Defense bypass confirmation

3. Context Analysis:
   - Environmental factors
   - Configuration dependencies
   - Version-specific issues
   - Scope limitations

4. Risk Evaluation:
   - Actual vs theoretical impact
   - Exploitability assessment
   - Business context consideration
   - Threat landscape relevance

Return validation as JSON:
{{
    "is_valid": true/false,
    "confidence": 0.95,
    "reasoning": "Detailed reasoning for validation decision",
    "evidence_quality": {{
        "completeness": 0.95,
        "reliability": 0.90,
        "reproducibility": 0.85
    }},
    "false_positive_indicators": ["indicator1", "indicator2"],
    "validation_tests": [
        {{
            "test": "validation test",
            "result": "pass|fail|inconclusive",
            "details": "test details"
        }}
    ],
    "recommended_actions": [
        "action1: description",
        "action2: description"
    ]
}}"""