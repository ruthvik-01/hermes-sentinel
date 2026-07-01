"""
AWS IAM Analyzer

Analyzes IAM configurations for privilege escalation risks,
unused credentials, and policy violations.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set
import logging


logger = logging.getLogger(__name__)


class RiskLevel(Enum):
    """Risk assessment levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class IAMAnomaly:
    """Represents an IAM security anomaly"""
    user_id: str
    anomaly_type: str
    risk_level: RiskLevel
    description: str
    recommendation: str
    detected_at: datetime = field(default_factory=datetime.utcnow)
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalysisResult:
    """Result of IAM analysis"""
    analysis_type: str
    user_count: int
    anomalies: List[IAMAnomaly]
    analysis_duration_ms: float
    analyzed_at: datetime = field(default_factory=datetime.utcnow)


class AWSIAMAnalyzer:
    """
    IAM Security Analyzer for AWS environments.
    
    Detects privilege escalation paths, unused credentials, and policy issues.
    """
    
    # Privilege escalation actions that indicate risk
    PRIVILEGE_ESCALATION_ACTIONS = [
        "iam:CreateAccessKey",
        "iam:CreateUser",
        "iam:PutUserPolicy",
        "iam:AttachUserPolicy",
        "iam:PutRolePolicy",
        "iam:AttachRolePolicy",
        "iam:PutGroupPolicy",
        "iam:AttachGroupPolicy",
        "iam:CreatePolicy",
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion",
        "iam:PassRole",
        "sts:AssumeRole",
        "sts:GetSessionToken",
        "sts:AssumeRoleWithSAML",
        "sts:AssumeRoleWithWebIdentity",
        "iam:UpdateAssumeRolePolicy"
    ]
    
    def __init__(self, region: str = "us-east-1"):
        self.region = region
        self.anomalies: List[IAMAnomaly] = []
        self.analyzed_users: Set[str] = set()
        
    def analyze_users(self, user_ids: Optional[List[str]] = None) -> AnalysisResult:
        """
        Analyze IAM users for security issues.
        
        Args:
            user_ids: Optional list of user ARNs to analyze
            
        Returns:
            AnalysisResult containing detected anomalies
        """
        import time
        start_time = time.time()
        
        self.anomalies.clear()
        self.analyzed_users.clear()
        
        users = user_ids if user_ids else self._list_users()
        
        for user_id in users:
            self.analyzed_users.add(user_id)
            
            # Check for privilege escalation risks
            self.privilege_escalation_detection(user_id)
            
            # Check for unused credentials
            self.unused_credential_check(user_id)
            
        duration = (time.time() - start_time) * 1000
        
        return AnalysisResult(
            analysis_type="IAM Security Analysis",
            user_count=len(self.analyzed_users),
            anomalies=self.anomalies,
            analysis_duration_ms=duration
        )
    
    def _list_users(self) -> List[str]:
        """List all IAM users"""
        return [
            "arn:aws:iam::123456789012:user/john.doe",
            "arn:aws:iam::123456789012:user/jane.smith",
            "arn:aws:iam::123456789012:user/service-account"
        ]
    
    def _get_user_policies(self, user_id: str) -> List[Dict[str, Any]]:
        """Get attached policies for a user"""
        # Simulated policies
        return [
            {
                "PolicyName": "PowerUserAccess",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": [
                            "iam:CreateAccessKey",
                            "iam:CreateUser",
                            "iam:PutUserPolicy"
                        ],
                        "Resource": "*"
                    }]
                }
            }
        ]
    
    def _get_user_access_keys(self, user_id: str) -> List[Dict[str, Any]]:
        """Get access keys for a user"""
        # Simulated access keys
        return [
            {
                "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
                "Status": "Active",
                "CreateDate": datetime.utcnow() - timedelta(days=120),
                "LastUsed": datetime.utcnow() - timedelta(days=90)
            },
            {
                "AccessKeyId": "AKIAI44QH8DHBEXAMPLE",
                "Status": "Inactive",
                "CreateDate": datetime.utcnow() - timedelta(days=200),
                "LastUsed": None
            }
        ]
    
    def privilege_escalation_detection(self, user_id: str) -> List[IAMAnomaly]:
        """
        Detect potential privilege escalation paths for an IAM user.
        
        Analyzes user policies to identify actions that could be used
        to escalate privileges within the AWS account.
        
        Args:
            user_id: IAM user ARN or name
            
        Returns:
            List of privilege escalation anomalies detected
        """
        anomalies = []
        
        # Get user's effective permissions through attached policies
        policies = self._get_user_policies(user_id)
        
        for policy in policies:
            policy_document = policy.get("PolicyDocument", {})
            statements = policy_document.get("Statement", [])
            
            for statement in statements:
                if statement.get("Effect") == "Allow":
                    actions = statement.get("Action", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    
                    # Check for wildcard permissions
                    privilege_actions = []
                    for action in actions:
                        if action in self.PRIVILEGE_ESCALATION_ACTIONS:
                            privilege_actions.append(action)
                        elif action.endswith("*"):
                            # Check if wildcard covers privilege escalation actions
                            prefix = action.rstrip("*")
                            for priv_action in self.PRIVILEGE_ESCALATION_ACTIONS:
                                if priv_action.startswith(prefix):
                                    privilege_actions.append(priv_action)
                    
                    if privilege_actions:
                        anomaly = IAMAnomaly(
                            user_id=user_id,
                            anomaly_type="privilege_escalation_risk",
                            risk_level=RiskLevel.HIGH,
                            description=f"User has permissions that could enable privilege escalation: {', '.join(privilege_actions[:3])}",
                            recommendation="Remove privilege escalation permissions. Apply least privilege principle.",
                            context={
                                "policy_name": policy.get("PolicyName"),
                                "risky_actions": privilege_actions,
                                "escalation_techniques": self._classify_escalation_techniques(privilege_actions)
                            }
                        )
                        anomalies.append(anomaly)
                        self.anomalies.append(anomaly)
                        logger.warning(f"Privilege escalation risk detected for user: {user_id}")
        
        return anomalies
    
    def _classify_escalation_techniques(self, actions: List[str]) -> List[str]:
        """Classify privilege escalation techniques based on actions"""
        techniques = []
        action_set = set(actions)
        
        if "iam:CreateAccessKey" in action_set:
            techniques.append("CreateAccessKey")
        if "iam:CreateUser" in action_set and "iam:PutUserPolicy" in action_set:
            techniques.append("CreateIAMUser")
        if "iam:AttachUserPolicy" in action_set:
            techniques.append("AttachUserPolicy")
        if "iam:PutRolePolicy" in action_set or "iam:AttachRolePolicy" in action_set:
            techniques.append("RolePolicyManipulation")
        if "iam:PassRole" in action_set and "sts:AssumeRole" in action_set:
            techniques.append("AssumeRole")
        if "iam:CreatePolicyVersion" in action_set:
            techniques.append("PolicyVersionManipulation")
        
        return techniques
    
    def unused_credential_check(self, user_id: str) -> List[IAMAnomaly]:
        """
        Check for unused or old IAM credentials.
        
        Identifies access keys and passwords that have not been used
        for extended periods, which may indicate stale credentials.
        
        Args:
            user_id: IAM user ARN or name
            
        Returns:
            List of unused credential anomalies
        """
        anomalies = []
        
        access_keys = self._get_user_access_keys(user_id)
        
        for key in access_keys:
            key_id = key.get("AccessKeyId")
            status = key.get("Status")
            create_date = key.get("CreateDate")
            last_used = key.get("LastUsed")
            
            # Check for inactive keys
            if status == "Inactive":
                age_days = (datetime.utcnow() - create_date).days if create_date else 0
                key_display = key_id[:16] if key_id else "unknown"
                
                anomaly = IAMAnomaly(
                    user_id=user_id,
                    anomaly_type="inactive_access_key",
                    risk_level=RiskLevel.MEDIUM,
                    description=f"Inactive access key '{key_display}...' exists for {age_days} days",
                    recommendation="Delete inactive access keys to reduce attack surface.",
                    context={
                        "access_key_id": key_id,
                        "created_date": create_date.isoformat() if create_date else None,
                        "age_days": age_days,
                        "status": status
                    }
                )
                anomalies.append(anomaly)
                self.anomalies.append(anomaly)
                logger.info(f"Inactive credential detected for user: {user_id}")
                
            # Check for unused active keys
            elif status == "Active" and last_used:
                days_since_use = (datetime.utcnow() - last_used).days
                
                if days_since_use > 90:
                    key_display = key_id[:16] if key_id else "unknown"
                    anomaly = IAMAnomaly(
                        user_id=user_id,
                        anomaly_type="unused_access_key",
                        risk_level=RiskLevel.LOW,
                        description=f"Access key '{key_display}...' not used for {days_since_use} days",
                        recommendation="Identify key owner and verify necessity. Consider deletion if unused.",
                        context={
                            "access_key_id": key_id,
                            "last_used": last_used.isoformat() if last_used else None,
                            "days_unused": days_since_use,
                            "created_date": create_date.isoformat() if create_date else None
                        }
                    )
                    anomalies.append(anomaly)
                    self.anomalies.append(anomaly)
                    logger.info(f"Unused credential detected for user: {user_id}")
            
            # Check for keys never used
            elif status == "Active" and not last_used:
                age_days = (datetime.utcnow() - create_date).days if create_date else 0
                
                if age_days > 30:
                    key_display = key_id[:16] if key_id else "unknown"
                    anomaly = IAMAnomaly(
                        user_id=user_id,
                        anomaly_type="never_used_access_key",
                        risk_level=RiskLevel.MEDIUM,
                        description=f"Access key '{key_display}...' created {age_days} days ago but never used",
                        recommendation="Delete never-used access keys. Create new ones only when needed.",
                        context={
                            "access_key_id": key_id,
                            "created_date": create_date.isoformat() if create_date else None,
                            "age_days": age_days,
                            "last_used": None
                        }
                    )
                    anomalies.append(anomaly)
                    self.anomalies.append(anomaly)
                    logger.info(f"Never-used credential detected for user: {user_id}")
        
        return anomalies
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary of analysis results"""
        risk_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        
        for anomaly in self.anomalies:
            risk_counts[anomaly.risk_level.value] += 1
            
        return {
            "total_anomalies": len(self.anomalies),
            "risk_distribution": risk_counts,
            "users_analyzed": len(self.analyzed_users),
            "anomaly_types": list(set(a.anomaly_type for a in self.anomalies))
        }
