"""
AI Explain Engine

Audience-adaptive explanations for any finding.

Beginner → Developer → Cloud Engineer → Security Engineer → Business → Architecture

Hermes adapts explanations based on audience.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4


class AudienceType(str, Enum):
    """Target audience for explanation."""
    BEGINNER = "beginner"
    DEVELOPER = "developer"
    CLOUD_ENGINEER = "cloud_engineer"
    SECURITY_ENGINEER = "security_engineer"
    BUSINESS = "business"
    ARCHITECT = "architect"
    EXECUTIVE = "executive"


class ExplanationType(str, Enum):
    """Type of explanation."""
    WHAT = "what"
    WHY = "why"
    HOW = "how"
    IMPACT = "impact"
    FIX = "fix"
    PREVENTION = "prevention"


@dataclass
class Explanation:
    """Explanation for specific audience."""
    audience: AudienceType
    explanation_type: ExplanationType
    title: str
    content: str
    complexity_level: int = 3  # 1-10
    estimated_reading_time: int = 1  # minutes
    code_examples: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=datetime.utcnow)


@dataclass
class ExplanationPackage:
    """Complete explanation package for a finding."""
    finding_id: UUID
    finding_title: str
    explanations: Dict[AudienceType, Dict[ExplanationType, Explanation]] = field(default_factory=dict)
    learning_resources: List[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=datetime.utcnow)


class AIExplainEngine:
    """
    AI Explain Engine.
    
    Generates audience-appropriate explanations
    for security findings.
    """
    
    EXPLANATION_TEMPLATES = {
        AudienceType.BEGINNER: {
            "style": "simple, non-technical",
            "max_complexity": 2,
        },
        AudienceType.DEVELOPER: {
            "style": "technical with code examples",
            "max_complexity": 6,
        },
        AudienceType.CLOUD_ENGINEER: {
            "style": "cloud infrastructure focused",
            "max_complexity": 7,
        },
        AudienceType.SECURITY_ENGINEER: {
            "style": "security technical deep-dive",
            "max_complexity": 9,
        },
        AudienceType.BUSINESS: {
            "style": "risk and impact focused",
            "max_complexity": 3,
        },
        AudienceType.EXECUTIVE: {
            "style": "high-level strategic",
            "max_complexity": 2,
        },
    }
    
    def __init__(self, llm_client=None):
        self.llm_client = llm_client
    
    async def generate_explanations(
        self,
        finding_id: UUID,
        finding_title: str,
        finding_description: str,
        severity: str,
        category: str,
    ) -> ExplanationPackage:
        """Generate complete explanation package."""
        package = ExplanationPackage(
            finding_id=finding_id,
            finding_title=finding_title,
        )
        
        # Generate for each audience
        for audience in AudienceType:
            package.explanations[audience] = {}
            
            # Generate each explanation type
            for exp_type in ExplanationType:
                explanation = await self._generate_explanation(
                    finding_title,
                    finding_description,
                    severity,
                    category,
                    audience,
                    exp_type,
                )
                
                if explanation:
                    package.explanations[audience][exp_type] = explanation
        
        # Add learning resources
        package.learning_resources = self._get_learning_resources(category)
        
        return package
    
    async def _generate_explanation(
        self,
        title: str,
        description: str,
        severity: str,
        category: str,
        audience: AudienceType,
        exp_type: ExplanationType,
    ) -> Optional[Explanation]:
        """Generate single explanation."""
        template = self.EXPLANATION_TEMPLATES[audience]
        
        # Generate based on type
        generators = {
            ExplanationType.WHAT: self._explain_what,
            ExplanationType.WHY: self._explain_why,
            ExplanationType.HOW: self._explain_how,
            ExplanationType.IMPACT: self._explain_impact,
            ExplanationType.FIX: self._explain_fix,
            ExplanationType.PREVENTION: self._explain_prevention,
        }
        
        generator = generators.get(exp_type)
        if not generator:
            return None
        
        content, code_examples = generator(
            title, description, severity, category, audience
        )
        
        return Explanation(
            audience=audience,
            explanation_type=exp_type,
            title=f"{exp_type.value.title()}: {title}",
            content=content,
            complexity_level=template["max_complexity"],
            code_examples=code_examples,
            references=self._get_references(category),
        )
    
    def _explain_what(
        self,
        title: str,
        description: str,
        severity: str,
        category: str,
        audience: AudienceType,
    ) -> tuple[str, List[str]]:
        """Explain what the finding is."""
        
        if audience == AudienceType.BEGINNER:
            content = f"""
            **{title}**
            
            In simple terms: This is a security issue that could allow
            attackers to access your system.
            
            Think of it like leaving a window open in your house. 
            Someone could climb through and take things or cause damage.
            
            This finding is rated as **{severity}**, which means
            it should be addressed {self._get_urgency(severity)}.
            """
            return content.strip(), []
        
        elif audience == AudienceType.DEVELOPER:
            content = f"""
            **Technical Description**
            
            {description}
            
            **Category**: {category}
            **Severity**: {severity}
            
            The application contains a security misconfiguration
            that violates secure coding practices.
            
            **Root Cause**: Implementation oversight or lack of
            security review during development.
            """
            
            code_examples = self._get_fix_code(category)
            return content.strip(), code_examples
        
        elif audience == AudienceType.CLOUD_ENGINEER:
            content = f"""
            **Infrastructure Component Affected**
            
            {description}
            
            **Infrastructure Impact**: This finding affects cloud
            resource configuration and may impact compliance posture.
            
            **Remediation**: Update infrastructure-as-code templates
            and redeploy affected resources.
            """
            
            code_examples = self._get_terraform_fix(category)
            return content.strip(), code_examples
        
        elif audience == AudienceType.SECURITY_ENGINEER:
            content = f"""
            **Security Assessment Technical Details**
            
            **Finding**: {title}
            **Description**: {description}
            **Category**: {category}
            **Severity**: {severity}
            
            **Security Analysis**:
            This finding represents a violation of security controls
            that could be exploited to compromise confidentiality,
            integrity, or availability of the system.
            
            **Risk Factors**:
            - Exploitation complexity: Likely low
            - Attack prerequisites: Network access
            - CVSS estimate: Based on severity {severity}
            
            **Detection Method**: Automated security scanning
            **Confidence**: High
            """
            return content.strip(), []
        
        elif audience == AudienceType.BUSINESS:
            content = f"""
            **Business Risk Summary**
            
            This security issue could impact business operations.
            
            **Risk Level**: {severity}
            **Business Impact**: Potential data exposure, downtime, 
            or compliance violations.
            
            **Recommended Action**: Schedule remediation
            {self._get_business_timeline(severity)}.
            
            **Cost of Inaction**: Continued exposure to security
            incidents and potential regulatory penalties.
            """
            return content.strip(), []
        
        elif audience == AudienceType.EXECUTIVE:
            content = f"""
            **Executive Summary**
            
            A {severity.lower()} security issue has been identified
            that requires attention.
            
            **Strategic Impact**: Security posture weakness that
            could affect business continuity.
            
            **Recommendation**: Allocate resources for remediation
            to maintain security standards and compliance.
            """
            return content.strip(), []
        
        return "", []
    
    def _explain_why(
        self,
        title: str,
        description: str,
        severity: str,
        category: str,
        audience: AudienceType,
    ) -> tuple[str, List[str]]:
        """Explain why this matters."""
        
        if audience == AudienceType.BEGINNER:
            return f"""
            **Why This Matters**
            
            This issue matters because attackers actively look for
            exactly this type of weakness.
            
            If someone finds this opening, they could:
            - Steal sensitive information
            - Access user accounts
            - Damage your systems
            
            Fixing it keeps your data and your users safe.
            """.strip(), []
        
        elif audience == AudienceType.DEVELOPER:
            return f"""
            **Why This Is A Problem**
            
            1. **Security Principle Violation**: This finding violates
            the principle of least privilege and defense in depth.
            
            2. **Attack Surface**: Each unprotected endpoint or
            configuration weakness adds to the attack surface.
            
            3. **Chain of Exploitation**: Attackers often chain
            multiple small issues into major compromises.
            
            4. **Best Practices**: Modern applications should not
            have this type of configuration in production.
            
            Left unaddressed, this provides a foothold for attackers.
            """.strip(), []
        
        elif audience == AudienceType.BUSINESS:
            return f"""
            **Business Impact Analysis**
            
            **Regulatory**: May violate security compliance requirements
            (SOC 2, ISO 27001, PCI-DSS depending on scope).
            
            **Financial**: Potential costs include:
            - Breach notification costs
            - Regulatory fines
            - Incident response
            - Reputation damage
            
            **Operational**: Risk of service disruption affecting
            customer operations.
            
            **Customer Trust**: Security issues can erode customer
            confidence in your platform.
            
            **Competitive**: Security posture is increasingly a
            competitive differentiator.
            """.strip(), []
        
        return "", []
    
    def _explain_how(
        self,
        title: str,
        description: str,
        severity: str,
        category: str,
        audience: AudienceType,
    ) -> tuple[str, List[str]]:
        """Explain how attackers exploit this."""
        
        if audience == AudienceType.DEVELOPER:
            return f"""
            **How Attackers Exploit This**
            
            **Step 1: Discovery**
            Attackers use automated scanners to identify this vulnerability.
            Tools like nmap, nikto, or custom scripts can detect this issue.
            
            **Step 2: Validation**
            The attacker confirms the vulnerability exists and can be exploited.
            This may involve sending test requests to verify behavior.
            
            **Step 3: Exploitation**
            Depending on the exact issue, exploitation might involve:
            - Crafting malicious requests
            - Bypassing authentication
            - Extracting sensitive data
            
            **Real World Example**:
            Similar issues have been exploited in major breaches including
            {self._get_real_world_example(category)}.
            """.strip(), []
        
        elif audience == AudienceType.SECURITY_ENGINEER:
            return f"""
            **Threat Actor Exploitation Path**
            
            **Reconnaissance**: Automated scanning (OWASP ZAP, Burp Suite)
            **Weaponization**: Payload development for this specific vulnerability
            **Delivery**: Network-based attack vector
            **Exploitation**: Direct exploitation via HTTP/TCP
            **Installation**: Possible persistence mechanism
            **Actions on Objectives**: Data exfiltration, lateral movement
            
            **MITRE ATT&CK Mapping**:
            - Initial Access: Exploit Public-Facing Application
            - Execution: Command and Scripting Interpreter
            - Persistence: Various techniques depending on access gained
            
            **Indicators of Compromise**:
            - Unusual request patterns
            - Anomalous network traffic
            - Failed authentication attempts
            """.strip(), []
        
        return "", []
    
    def _explain_impact(
        self,
        title: str,
        description: str,
        severity: str,
        category: str,
        audience: AudienceType,
    ) -> tuple[str, List[str]]:
        """Explain the impact."""
        
        if audience == AudienceType.BEGINNER:
            return f"""
            **What Could Happen**
            
            If this isn't fixed:
            
            * Bad people could access your data
            * Your website might go down
            * Your users' information could be stolen
            * You might lose money or reputation
            
            The risk is {severity.lower()}, which means
            {self._get_beginner_impact(severity)}.
            """.strip(), []
        
        elif audience == AudienceType.BUSINESS:
            return f"""
            **Business Impact Assessment**
            
            **Immediate Impact**:
            {self._get_business_impact(severity)}
            
            **Extended Impact**:
            - Customer notification requirements
            - Compliance audit triggers
            - Media attention potential
            - Contractual obligations impact
            
            **Recovery Time**: {self._get_recovery_estimate(severity)}
            """.strip(), []
        
        return "", []
    
    def _explain_fix(
        self,
        title: str,
        description: str,
        severity: str,
        category: str,
        audience: AudienceType,
    ) -> tuple[str, List[str]]:
        """Explain how to fix it."""
        
        if audience == AudienceType.DEVELOPER:
            content = f"""
            **How To Fix This**
            
            **Step 1: Understand the Issue**
            Review the finding details and understand exactly what
            configuration or code needs to change.
            
            **Step 2: Make the Change**
            Update the application code or configuration to address
            the security issue.
            
            **Step 3: Test the Fix**
            Verify the fix works and doesn't break functionality:
            - Run unit tests
            - Run integration tests
            - Re-run security scan
            
            **Step 4: Deploy**
            Deploy the fix and monitor for any issues.
            
            **Estimated Time**: {self._get_fix_time(severity)}
            """
            
            code_examples = self._get_fix_code(category)
            return content.strip(), code_examples
        
        elif audience == AudienceType.CLOUD_ENGINEER:
            content = f"""
            **Infrastructure Fix Instructions**
            
            **Step 1**: Update Infrastructure as Code templates
            **Step 2**: Run terraform plan to preview changes
            **Step 3**: Apply changes with terraform apply
            **Step 4**: Verify resources updated correctly
            **Step 5**: Run compliance scan to confirm fix
            
            **Rollback Plan**: 
            Keep previous terraform state for rollback if needed.
            """
            
            code_examples = self._get_terraform_fix(category)
            return content.strip(), code_examples
        
        return "", []
    
    def _explain_prevention(
        self,
        title: str,
        description: str,
        severity: str,
        category: str,
        audience: AudienceType,
    ) -> tuple[str, List[str]]:
        """Explain prevention."""
        
        if audience == AudienceType.DEVELOPER:
            return f"""
            **How To Prevent This**
            
            **Development Phase**:
            - Security review in code reviews
            - SAST tools in CI/CD pipeline
            - Secure coding training for team
            
            **Testing Phase**:
            - DAST scanning before deployment
            - Penetration testing for major releases
            - Security regression tests
            
            **Production Phase**:
            - Continuous security monitoring
            - Regular security assessments
            - Automated vulnerability scanning
            
            **Process**:
            - Security requirements in user stories
            - Security acceptance criteria
            - Post-deployment security verification
            """.strip(), []
        
        return "", []
    
    def _get_fix_code(self, category: str) -> List[str]:
        """Get code examples for fix."""
        examples = {
            "missing_security_headers": [
                '# Express.js\napp.use((req, res, next) => {',
                '  res.setHeader("Content-Security-Policy", "default-src \'self\'");',
                '  next();',
                '});',
                '',
                '# Python Flask',
                '@app.after_request',
                'def add_security_headers(response):',
                '    response.headers["X-Frame-Options"] = "DENY"',
                '    return response',
            ],
            "authentication": [
                '# Implement MFA',
                'from django.contrib.auth.decorators import login_required',
                '',
                '@login_required',
                'def secure_view(request):',
                '    return render(request, "secure.html")',
            ],
        }
        return examples.get(category, ["# See security documentation for implementation"])
    
    def _get_terraform_fix(self, category: str) -> List[str]:
        """Get Terraform examples."""
        examples = {
            "encryption": [
                'resource "aws_db_instance" "secure" {',
                '  storage_encrypted = true',
                '  kms_key_id = aws_kms_key.db.arn',
                '}',
            ],
            "networking": [
                'resource "aws_security_group" "strict" {',
                '  ingress {',
                '    from_port   = 443',
                '    to_port     = 443',
                '    protocol    = "tcp"',
                '    cidr_blocks = ["10.0.0.0/8"]',
                '  }',
                '}',
            ],
        }
        return examples.get(category, ["# Update terraform configuration"])
    
    def _get_urgency(self, severity: str) -> str:
        """Get urgency text."""
        mapping = {
            "CRITICAL": "immediately",
            "HIGH": "as soon as possible",
            "MEDIUM": "in the next sprint",
            "LOW": "when convenient",
        }
        return mapping.get(severity.upper(), "soon")
    
    def _get_business_timeline(self, severity: str) -> str:
        """Get business timeline."""
        mapping = {
            "CRITICAL": "within 24 hours",
            "HIGH": "within one week",
            "MEDIUM": "within 30 days",
            "LOW": "within 90 days",
        }
        return mapping.get(severity.upper(), "as scheduled")
    
    def _get_beginner_impact(self, severity: str) -> str:
        """Get beginner-friendly impact description."""
        mapping = {
            "CRITICAL": "attackers can cause serious damage right now",
            "HIGH": "attackers can probably exploit this soon",
            "MEDIUM": "attackers might be able to use this",
            "LOW": "this is a smaller issue but worth fixing",
        }
        return mapping.get(severity.upper(), "you should fix this")
    
    def _get_business_impact(self, severity: str) -> str:
        """Get business impact."""
        mapping = {
            "CRITICAL": "Immediate business disruption possible",
            "HIGH": "Significant business impact likely",
            "MEDIUM": "Moderate business impact",
            "LOW": "Limited business impact",
        }
        return mapping.get(severity.upper(), "Business impact unknown")
    
    def _get_recovery_estimate(self, severity: str) -> str:
        """Get recovery time estimate."""
        mapping = {
            "CRITICAL": "Days to weeks",
            "HIGH": "Days",
            "MEDIUM": "Hours to days",
            "LOW": "Hours",
        }
        return mapping.get(severity.upper(), "Unknown")
    
    def _get_fix_time(self, severity: str) -> str:
        """Get estimated fix time."""
        mapping = {
            "CRITICAL": "1-4 hours",
            "HIGH": "2-8 hours",
            "MEDIUM": "1 day",
            "LOW": "1-2 days",
        }
        return mapping.get(severity.upper(), "varies")
    
    def _get_learning_resources(self, category: str) -> List[str]:
        """Get learning resources for category."""
        resources = {
            "authentication": [
                "OWASP Authentication Cheat Sheet",
                "NIST Digital Identity Guidelines",
                "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
            ],
            "encryption": [
                "OWASP Cryptographic Storage Cheat Sheet",
                "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
            ],
        }
        return resources.get(category, [
            "OWASP Top 10",
            "OWASP Cheat Sheets",
        ])
    
    def _get_references(self, category: str) -> List[str]:
        """Get references for category."""
        return self._get_learning_resources(category)
    
    def _get_real_world_example(self, category: str) -> str:
        """Get real world breach example."""
        examples = {
            "authentication": "2012 LinkedIn password breach",
            "encryption": "various data exposure incidents",
            "networking": "Capital One 2019 breach",
        }
        return examples.get(category, "various security incidents")
