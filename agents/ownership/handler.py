"""
IAM Role Cleanup Platform - Ownership Agent

This agent identifies the likely owner of an IAM role using multiple signals:
1. Tags (Owner, Team, Application, CostCenter)
2. CloudFormation stack ownership
3. Role naming patterns
4. Trust policy principals
5. Attached policy patterns

The agent is READ-ONLY and provides advisory information only.
"""

import re
from typing import Dict, Any, List, Optional, Tuple
from collections import Counter

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from base import (
    BaseAgent,
    AgentResponse,
    Confidence,
    extract_team_from_role_name,
    extract_service_from_role_name,
    parse_tags,
)


class OwnershipAgent(BaseAgent):
    """
    Agent that identifies role owners from multiple signals.
    
    Signals used (in priority order):
    1. Explicit owner tags (Owner, Team, Application)
    2. CloudFormation stack owner
    3. Trust policy principals (which services/accounts can assume)
    4. Role naming conventions
    5. Attached policies (may indicate team/service)
    """
    
    def __init__(self):
        super().__init__('ownership-agent')
        
        # Tag keys that indicate ownership (priority order)
        self.owner_tag_keys = [
            'Owner', 'owner',
            'Team', 'team',
            'Application', 'application', 'app',
            'Project', 'project',
            'CostCenter', 'cost-center', 'costcenter',
            'Department', 'department',
            'CreatedBy', 'created-by', 'createdby',
        ]
    
    def analyze(self, event: Dict[str, Any]) -> AgentResponse:
        """
        Analyze role ownership.
        
        Event parameters:
            account_id: AWS account ID
            role_name: Name of the role to analyze
            - OR -
            roles: List of roles to analyze in batch
        """
        # Handle batch analysis
        if 'roles' in event:
            return self._analyze_batch(event['roles'])
        
        account_id = event.get('account_id')
        role_name = event.get('role_name')
        
        if not account_id or not role_name:
            return AgentResponse(
                agent_name=self.agent_name,
                success=False,
                data={'error': 'account_id and role_name are required'},
                confidence='unknown'
            )
        
        return self._analyze_single(account_id, role_name)
    
    def _analyze_single(self, account_id: str, role_name: str) -> AgentResponse:
        """Analyze ownership of a single role."""
        role = self.get_role(account_id, role_name)
        
        if not role:
            return AgentResponse(
                agent_name=self.agent_name,
                success=False,
                data={'error': f'Role {role_name} not found in account {account_id}'},
                confidence='unknown'
            )
        
        # Collect ownership signals
        signals = []
        owners = []
        
        # Signal 1: Check tags
        tag_owner, tag_confidence = self._check_tags(role)
        if tag_owner:
            signals.append({
                'source': 'tags',
                'owner': tag_owner,
                'confidence': tag_confidence
            })
            owners.append(tag_owner)
        
        # Signal 2: Check CloudFormation
        cfn_owner, cfn_confidence = self._check_cfn(role)
        if cfn_owner:
            signals.append({
                'source': 'cloudformation',
                'owner': cfn_owner,
                'confidence': cfn_confidence
            })
            owners.append(cfn_owner)
        
        # Signal 3: Check role name pattern
        name_owner, name_confidence = self._check_role_name(role_name)
        if name_owner:
            signals.append({
                'source': 'role_name',
                'owner': name_owner,
                'confidence': name_confidence
            })
            owners.append(name_owner)
        
        # Signal 4: Check trust policy
        trust_owner, trust_confidence = self._check_trust_policy(role)
        if trust_owner:
            signals.append({
                'source': 'trust_policy',
                'owner': trust_owner,
                'confidence': trust_confidence
            })
            owners.append(trust_owner)
        
        # Determine primary owner
        primary_owner, overall_confidence = self._determine_primary_owner(signals, owners)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(role, signals, primary_owner)
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'account_id': account_id,
                'role_name': role_name,
                'primary_owner': primary_owner,
                'signals': signals,
                'signal_count': len(signals)
            },
            confidence=overall_confidence,
            reasoning=self._generate_reasoning(signals, primary_owner),
            recommendations=recommendations,
            metadata={
                'lane': role.get('lane'),
                'state': role.get('state'),
                'cfn_stack_name': role.get('cfn_stack_name')
            }
        )
    
    def _analyze_batch(self, roles: List[Dict[str, Any]]) -> AgentResponse:
        """Analyze ownership of multiple roles."""
        results = []
        owner_counts = Counter()
        
        for role_ref in roles:
            account_id = role_ref.get('account_id')
            role_name = role_ref.get('role_name')
            
            if account_id and role_name:
                result = self._analyze_single(account_id, role_name)
                results.append({
                    'account_id': account_id,
                    'role_name': role_name,
                    'owner': result.data.get('primary_owner'),
                    'confidence': result.confidence
                })
                
                if result.data.get('primary_owner'):
                    owner_counts[result.data['primary_owner']] += 1
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'roles_analyzed': len(results),
                'results': results,
                'owner_distribution': dict(owner_counts.most_common(10))
            },
            confidence='medium',
            reasoning=f"Analyzed {len(results)} roles, found {len(owner_counts)} unique owners",
            recommendations=[
                f"Most common owner: {owner_counts.most_common(1)[0][0] if owner_counts else 'Unknown'}"
            ]
        )
    
    def _check_tags(self, role: Dict[str, Any]) -> Tuple[Optional[str], str]:
        """Check role tags for ownership information."""
        tags = role.get('tags', [])
        if isinstance(tags, list):
            tags = parse_tags(tags)
        
        for key in self.owner_tag_keys:
            if key in tags:
                value = tags[key]
                # Higher confidence for explicit owner tags
                if key.lower() in ['owner', 'team']:
                    return value, Confidence.HIGH.value
                return value, Confidence.MEDIUM.value
        
        return None, Confidence.UNKNOWN.value
    
    def _check_cfn(self, role: Dict[str, Any]) -> Tuple[Optional[str], str]:
        """Check CloudFormation stack for ownership."""
        stack_name = role.get('cfn_stack_name')
        
        if not stack_name:
            return None, Confidence.UNKNOWN.value
        
        # Try to extract team from stack name
        # Common patterns: team-service-stack, TeamServiceStack
        team = extract_team_from_role_name(stack_name)
        
        if team:
            return team, Confidence.MEDIUM.value
        
        # Return stack name as fallback
        return f"cfn:{stack_name}", Confidence.LOW.value
    
    def _check_role_name(self, role_name: str) -> Tuple[Optional[str], str]:
        """Extract ownership from role name patterns."""
        team = extract_team_from_role_name(role_name)
        if team:
            return team, Confidence.LOW.value
        
        service = extract_service_from_role_name(role_name)
        if service:
            return f"aws:{service}", Confidence.LOW.value
        
        return None, Confidence.UNKNOWN.value
    
    def _check_trust_policy(self, role: Dict[str, Any]) -> Tuple[Optional[str], str]:
        """Analyze trust policy for ownership signals."""
        # This would need the actual trust policy from evidence
        trust_policy = role.get('trust_policy', {})
        
        if not trust_policy:
            return None, Confidence.UNKNOWN.value
        
        statements = trust_policy.get('Statement', [])
        
        for statement in statements:
            principal = statement.get('Principal', {})
            
            # Check for service principal
            if 'Service' in principal:
                service = principal['Service']
                if isinstance(service, str):
                    # Extract service name
                    match = re.match(r'([a-z0-9]+)\.amazonaws\.com', service)
                    if match:
                        return f"aws:{match.group(1)}", Confidence.MEDIUM.value
        
        return None, Confidence.UNKNOWN.value
    
    def _determine_primary_owner(
        self,
        signals: List[Dict[str, Any]],
        owners: List[str]
    ) -> Tuple[str, str]:
        """Determine the primary owner from all signals."""
        if not signals:
            return 'Unknown', Confidence.UNKNOWN.value
        
        # Priority: HIGH confidence signals first
        for signal in signals:
            if signal['confidence'] == Confidence.HIGH.value:
                return signal['owner'], Confidence.HIGH.value
        
        # Then MEDIUM confidence
        for signal in signals:
            if signal['confidence'] == Confidence.MEDIUM.value:
                return signal['owner'], Confidence.MEDIUM.value
        
        # Fall back to first signal
        return signals[0]['owner'], Confidence.LOW.value
    
    def _generate_reasoning(
        self,
        signals: List[Dict[str, Any]],
        primary_owner: str
    ) -> str:
        """Generate human-readable reasoning."""
        if not signals:
            return "No ownership signals found. Role lacks tags and naming conventions."
        
        parts = [f"Identified {primary_owner} as likely owner based on:"]
        
        for signal in signals:
            source = signal['source']
            confidence = signal['confidence']
            parts.append(f"  - {source}: {signal['owner']} ({confidence} confidence)")
        
        return '\n'.join(parts)
    
    def _generate_recommendations(
        self,
        role: Dict[str, Any],
        signals: List[Dict[str, Any]],
        primary_owner: str
    ) -> List[str]:
        """Generate actionable recommendations."""
        recommendations = []
        
        # Check for missing owner tag
        tags = role.get('tags', [])
        if isinstance(tags, list):
            tags = parse_tags(tags)
        
        if 'Owner' not in tags and 'owner' not in tags:
            recommendations.append(
                f"Add 'Owner' tag with value '{primary_owner}' for explicit ownership"
            )
        
        if not signals:
            recommendations.append(
                "Consider implementing naming conventions for roles (team-service-role)"
            )
        
        low_confidence_count = sum(1 for s in signals if s['confidence'] == Confidence.LOW.value)
        if low_confidence_count > 0:
            recommendations.append(
                "Ownership confidence is low. Verify owner before taking action."
            )
        
        return recommendations


# Lambda handler
agent = OwnershipAgent()

def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    return agent.lambda_handler(event, context)
