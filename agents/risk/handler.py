"""
IAM Role Cleanup Platform - Risk Assessment Agent

This agent assesses the risk level of deleting an IAM role using multiple factors:
1. Role age and last activity patterns
2. Policy complexity (attached policies, permissions)
3. Trust policy breadth (who can assume)
4. CloudFormation/Terraform ownership
5. Cross-account access patterns
6. Service criticality indicators

The agent is READ-ONLY and provides advisory information only.
"""

import re
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from base import (
    BaseAgent,
    AgentResponse,
    Confidence,
    calculate_days_since,
    parse_tags,
    extract_service_from_role_name,
)


class RiskLevel(Enum):
    """Risk levels for role deletion."""
    CRITICAL = "critical"  # Do not delete without thorough review
    HIGH = "high"          # Requires careful review
    MEDIUM = "medium"      # Standard review
    LOW = "low"            # Safe to proceed
    MINIMAL = "minimal"    # Very safe to delete


@dataclass
class RiskFactor:
    """Individual risk factor assessment."""
    name: str
    score: int  # 0-100
    weight: float  # 0.0-1.0
    reason: str
    mitigations: List[str]


class RiskAgent(BaseAgent):
    """
    Agent that assesses deletion risk for IAM roles.
    
    Risk factors considered:
    1. Usage recency (when was it last used)
    2. Policy complexity (number and breadth of permissions)
    3. Cross-account access (roles that can be assumed from other accounts)
    4. Infrastructure ownership (CFN/TF managed roles)
    5. Service criticality (production indicators)
    6. Blast radius (what resources could be affected)
    """
    
    def __init__(self):
        super().__init__('risk-agent')
        
        # High-risk service patterns
        self.critical_services = [
            'production', 'prod', 'prd',
            'critical', 'core',
            'payment', 'billing',
            'security', 'auth', 'identity',
            'database', 'rds', 'dynamodb',
        ]
        
        # High-privilege actions
        self.dangerous_actions = [
            'iam:*', 'iam:CreateUser', 'iam:CreateRole',
            's3:*', 's3:DeleteBucket',
            'ec2:*', 'ec2:TerminateInstances',
            'kms:*', 'kms:ScheduleKeyDeletion',
            'organizations:*',
            'sts:AssumeRole',
        ]
    
    def analyze(self, event: Dict[str, Any]) -> AgentResponse:
        """
        Analyze deletion risk for a role.
        
        Event parameters:
            account_id: AWS account ID
            role_name: Name of the role to analyze
            include_evidence: Whether to fetch S3 evidence (default: False)
        """
        account_id = event.get('account_id')
        role_name = event.get('role_name')
        include_evidence = event.get('include_evidence', False)
        
        if not account_id or not role_name:
            return AgentResponse(
                agent_name=self.agent_name,
                success=False,
                data={'error': 'account_id and role_name are required'},
                confidence='unknown'
            )
        
        role = self.get_role(account_id, role_name)
        
        if not role:
            return AgentResponse(
                agent_name=self.agent_name,
                success=False,
                data={'error': f'Role {role_name} not found'},
                confidence='unknown'
            )
        
        # Optionally fetch evidence from S3
        evidence = {}
        if include_evidence:
            evidence = {
                'role_config': self.get_evidence(account_id, role_name, 'role-config'),
                'trust_policy': self.get_evidence(account_id, role_name, 'trust-policy'),
                'inline_policies': self.get_evidence(account_id, role_name, 'inline-policies'),
                'attached_policies': self.get_evidence(account_id, role_name, 'attached-policies'),
            }
        
        # Assess risk factors
        risk_factors = self._assess_all_factors(role, evidence)
        
        # Calculate overall risk
        overall_risk, overall_score = self._calculate_overall_risk(risk_factors)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(role, risk_factors, overall_risk)
        warnings = self._generate_warnings(role, risk_factors, overall_risk)
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'account_id': account_id,
                'role_name': role_name,
                'risk_level': overall_risk.value,
                'risk_score': overall_score,
                'risk_factors': [
                    {
                        'name': rf.name,
                        'score': rf.score,
                        'weight': rf.weight,
                        'reason': rf.reason
                    }
                    for rf in risk_factors
                ],
                'mitigations': self._collect_mitigations(risk_factors)
            },
            confidence=self._risk_to_confidence(overall_risk),
            reasoning=self._generate_reasoning(role, risk_factors, overall_risk, overall_score),
            recommendations=recommendations,
            warnings=warnings,
            metadata={
                'lane': role.get('lane'),
                'state': role.get('state'),
                'days_unused': role.get('days_unused', 0)
            }
        )
    
    def _assess_all_factors(
        self,
        role: Dict[str, Any],
        evidence: Dict[str, Any]
    ) -> List[RiskFactor]:
        """Assess all risk factors for the role."""
        factors = []
        
        # Factor 1: Usage recency
        factors.append(self._assess_usage_recency(role))
        
        # Factor 2: Service criticality
        factors.append(self._assess_criticality(role))
        
        # Factor 3: Infrastructure ownership
        factors.append(self._assess_infrastructure(role))
        
        # Factor 4: Environment (production vs non-production)
        factors.append(self._assess_environment(role))
        
        # Factor 5: Policy complexity (if evidence available)
        if evidence.get('attached_policies') or evidence.get('inline_policies'):
            factors.append(self._assess_policy_complexity(evidence))
        
        # Factor 6: Cross-account access
        if evidence.get('trust_policy'):
            factors.append(self._assess_cross_account(evidence))
        
        return factors
    
    def _assess_usage_recency(self, role: Dict[str, Any]) -> RiskFactor:
        """Assess risk based on how long the role has been unused."""
        days_unused = role.get('days_unused', 0)
        
        if days_unused >= 365:
            return RiskFactor(
                name='usage_recency',
                score=10,  # Low risk
                weight=0.3,
                reason=f"Role unused for {days_unused} days (>1 year)",
                mitigations=[]
            )
        elif days_unused >= 180:
            return RiskFactor(
                name='usage_recency',
                score=30,
                weight=0.3,
                reason=f"Role unused for {days_unused} days (6+ months)",
                mitigations=["Consider extending monitoring period"]
            )
        elif days_unused >= 90:
            return RiskFactor(
                name='usage_recency',
                score=60,
                weight=0.3,
                reason=f"Role unused for {days_unused} days (3+ months)",
                mitigations=["Verify no seasonal usage patterns"]
            )
        else:
            return RiskFactor(
                name='usage_recency',
                score=90,
                weight=0.3,
                reason=f"Role used recently ({days_unused} days ago)",
                mitigations=["Do not delete - role is actively used"]
            )
    
    def _assess_criticality(self, role: Dict[str, Any]) -> RiskFactor:
        """Assess risk based on role criticality indicators."""
        role_name = role.get('role_name', '').lower()
        tags = role.get('tags', [])
        if isinstance(tags, list):
            tags = parse_tags(tags)
        
        # Check for critical service indicators
        is_critical = any(svc in role_name for svc in self.critical_services)
        
        # Check tags for criticality
        criticality_tag = tags.get('Criticality', tags.get('criticality', '')).lower()
        if criticality_tag in ['high', 'critical']:
            is_critical = True
        
        if is_critical:
            return RiskFactor(
                name='service_criticality',
                score=80,
                weight=0.25,
                reason="Role name or tags indicate critical service",
                mitigations=[
                    "Verify with service owner before deletion",
                    "Ensure restore capability is tested"
                ]
            )
        else:
            return RiskFactor(
                name='service_criticality',
                score=20,
                weight=0.25,
                reason="No critical service indicators found",
                mitigations=[]
            )
    
    def _assess_infrastructure(self, role: Dict[str, Any]) -> RiskFactor:
        """Assess risk based on infrastructure ownership."""
        lane = role.get('lane', 'A')
        cfn_stack = role.get('cfn_stack_name')
        cfn_strategy = role.get('cfn_delete_strategy')
        
        if lane == 'A':
            return RiskFactor(
                name='infrastructure_ownership',
                score=20,
                weight=0.2,
                reason="Manually created role - simple deletion",
                mitigations=[]
            )
        elif lane in ['B', 'C']:
            if cfn_strategy == 'QUARANTINE_ONLY':
                return RiskFactor(
                    name='infrastructure_ownership',
                    score=70,
                    weight=0.2,
                    reason=f"CFN stack {cfn_stack} has partial unused roles",
                    mitigations=[
                        "Cannot delete via automation",
                        "Requires stack refactoring"
                    ]
                )
            else:
                return RiskFactor(
                    name='infrastructure_ownership',
                    score=40,
                    weight=0.2,
                    reason=f"CFN stack {cfn_stack} can be fully deleted",
                    mitigations=["Verify all stack resources are unused"]
                )
        elif lane == 'D':
            return RiskFactor(
                name='infrastructure_ownership',
                score=50,
                weight=0.2,
                reason="Terraform-managed role - state cleanup required",
                mitigations=[
                    "Update Terraform state after deletion",
                    "Run terraform plan to verify"
                ]
            )
        
        return RiskFactor(
            name='infrastructure_ownership',
            score=30,
            weight=0.2,
            reason="Unknown infrastructure ownership",
            mitigations=[]
        )
    
    def _assess_environment(self, role: Dict[str, Any]) -> RiskFactor:
        """Assess risk based on environment."""
        account_id = role.get('account_id', '')
        role_name = role.get('role_name', '').lower()
        
        # Check for production indicators
        prod_indicators = ['prod', 'prd', 'production', 'live']
        is_prod = any(ind in role_name for ind in prod_indicators)
        
        # Could also check account mapping
        
        if is_prod:
            return RiskFactor(
                name='environment',
                score=70,
                weight=0.15,
                reason="Production environment indicators detected",
                mitigations=[
                    "Extended quarantine period (30 days)",
                    "Additional verification recommended"
                ]
            )
        else:
            return RiskFactor(
                name='environment',
                score=20,
                weight=0.15,
                reason="Non-production environment",
                mitigations=[]
            )
    
    def _assess_policy_complexity(self, evidence: Dict[str, Any]) -> RiskFactor:
        """Assess risk based on policy complexity."""
        attached = evidence.get('attached_policies', [])
        inline = evidence.get('inline_policies', {})
        
        attached_count = len(attached) if isinstance(attached, list) else 0
        inline_count = len(inline) if isinstance(inline, dict) else 0
        
        total_policies = attached_count + inline_count
        
        # Check for admin policies
        has_admin = False
        if isinstance(attached, list):
            for policy in attached:
                if 'Admin' in policy.get('PolicyName', '') or \
                   'FullAccess' in policy.get('PolicyName', ''):
                    has_admin = True
                    break
        
        if has_admin:
            return RiskFactor(
                name='policy_complexity',
                score=80,
                weight=0.1,
                reason=f"Role has admin/full-access policies ({total_policies} total)",
                mitigations=["Review permissions before deletion"]
            )
        elif total_policies > 10:
            return RiskFactor(
                name='policy_complexity',
                score=50,
                weight=0.1,
                reason=f"Role has many policies ({total_policies})",
                mitigations=["Complex role - verify all permissions captured"]
            )
        else:
            return RiskFactor(
                name='policy_complexity',
                score=20,
                weight=0.1,
                reason=f"Simple role with {total_policies} policies",
                mitigations=[]
            )
    
    def _assess_cross_account(self, evidence: Dict[str, Any]) -> RiskFactor:
        """Assess risk for cross-account access roles."""
        trust_policy = evidence.get('trust_policy', {})
        statements = trust_policy.get('Statement', [])
        
        external_accounts = []
        
        for statement in statements:
            principal = statement.get('Principal', {})
            
            if 'AWS' in principal:
                aws_principals = principal['AWS']
                if isinstance(aws_principals, str):
                    aws_principals = [aws_principals]
                
                for arn in aws_principals:
                    # Check for external account references
                    if ':root' in arn or ':role/' in arn:
                        match = re.search(r':(\d{12}):', arn)
                        if match:
                            external_accounts.append(match.group(1))
        
        if external_accounts:
            return RiskFactor(
                name='cross_account_access',
                score=60,
                weight=0.1,
                reason=f"Role trusts {len(external_accounts)} external account(s)",
                mitigations=[
                    "Notify trusted account owners",
                    "Verify no active cross-account usage"
                ]
            )
        
        return RiskFactor(
            name='cross_account_access',
            score=10,
            weight=0.1,
            reason="No cross-account trust detected",
            mitigations=[]
        )
    
    def _calculate_overall_risk(
        self,
        factors: List[RiskFactor]
    ) -> Tuple[RiskLevel, int]:
        """Calculate overall risk score and level."""
        if not factors:
            return RiskLevel.MEDIUM, 50
        
        # Weighted average
        total_weight = sum(f.weight for f in factors)
        weighted_score = sum(f.score * f.weight for f in factors) / total_weight
        
        overall_score = int(weighted_score)
        
        # Map score to risk level
        if overall_score >= 80:
            return RiskLevel.CRITICAL, overall_score
        elif overall_score >= 60:
            return RiskLevel.HIGH, overall_score
        elif overall_score >= 40:
            return RiskLevel.MEDIUM, overall_score
        elif overall_score >= 20:
            return RiskLevel.LOW, overall_score
        else:
            return RiskLevel.MINIMAL, overall_score
    
    def _risk_to_confidence(self, risk: RiskLevel) -> str:
        """Map risk level to confidence level."""
        mapping = {
            RiskLevel.MINIMAL: Confidence.HIGH.value,
            RiskLevel.LOW: Confidence.HIGH.value,
            RiskLevel.MEDIUM: Confidence.MEDIUM.value,
            RiskLevel.HIGH: Confidence.MEDIUM.value,
            RiskLevel.CRITICAL: Confidence.LOW.value,
        }
        return mapping.get(risk, Confidence.MEDIUM.value)
    
    def _generate_reasoning(
        self,
        role: Dict[str, Any],
        factors: List[RiskFactor],
        risk: RiskLevel,
        score: int
    ) -> str:
        """Generate human-readable reasoning."""
        lines = [
            f"Risk assessment for {role.get('role_name')}: {risk.value.upper()} (score: {score}/100)",
            "",
            "Risk factors analyzed:"
        ]
        
        for factor in sorted(factors, key=lambda f: f.score, reverse=True):
            lines.append(f"  • {factor.name}: {factor.score}/100 - {factor.reason}")
        
        return '\n'.join(lines)
    
    def _generate_recommendations(
        self,
        role: Dict[str, Any],
        factors: List[RiskFactor],
        risk: RiskLevel
    ) -> List[str]:
        """Generate actionable recommendations."""
        recommendations = []
        
        if risk == RiskLevel.CRITICAL:
            recommendations.append("⚠️ CRITICAL RISK: Do not delete without thorough manual review")
            recommendations.append("Schedule review meeting with service owner")
        elif risk == RiskLevel.HIGH:
            recommendations.append("HIGH RISK: Extended verification recommended")
            recommendations.append("Consider extending quarantine period")
        elif risk in [RiskLevel.LOW, RiskLevel.MINIMAL]:
            recommendations.append("✅ Low risk - safe to proceed with deletion")
        
        return recommendations
    
    def _generate_warnings(
        self,
        role: Dict[str, Any],
        factors: List[RiskFactor],
        risk: RiskLevel
    ) -> List[str]:
        """Generate warnings for high-risk factors."""
        warnings = []
        
        for factor in factors:
            if factor.score >= 70:
                warnings.append(f"{factor.name}: {factor.reason}")
        
        return warnings
    
    def _collect_mitigations(self, factors: List[RiskFactor]) -> List[str]:
        """Collect all mitigations from risk factors."""
        mitigations = []
        for factor in factors:
            mitigations.extend(factor.mitigations)
        return list(set(mitigations))  # Remove duplicates


# Lambda handler
agent = RiskAgent()

def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    return agent.lambda_handler(event, context)
