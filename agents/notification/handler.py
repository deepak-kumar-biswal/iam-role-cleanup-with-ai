"""
IAM Role Cleanup Platform - Smart Notification Agent

This agent generates intelligent, contextual notifications about cleanup operations.
It provides rich context, recommendations, and actionable insights.

Notification types:
- Quarantine notifications with owner context
- Deletion warnings with risk assessment
- Expiry reminders with urgency levels
- Summary digests with trends

The agent is READ-ONLY and provides advisory information only.
"""

import re
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
from collections import Counter

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from base import (
    BaseAgent,
    AgentResponse,
    Confidence,
    calculate_days_since,
    parse_tags,
    extract_team_from_role_name,
)


class NotificationType:
    """Types of notifications."""
    QUARANTINE = "quarantine"
    DELETION = "deletion"
    EXPIRY_WARNING = "expiry_warning"
    RESTORE = "restore"
    SUMMARY = "summary"
    ANOMALY = "anomaly"


class NotificationAgent(BaseAgent):
    """
    Agent that generates smart, contextual notifications.
    
    Features:
    - Rich context about roles and owners
    - Risk-aware messaging
    - Actionable recommendations
    - Team-specific routing suggestions
    - Trend analysis in summaries
    """
    
    def __init__(self):
        super().__init__('notification-agent')
        
        # Urgency thresholds (days until deletion)
        self.urgency_levels = {
            'critical': 1,    # 1 day or less
            'high': 3,        # 3 days or less
            'medium': 7,      # 7 days or less
            'low': float('inf')
        }
    
    def analyze(self, event: Dict[str, Any]) -> AgentResponse:
        """
        Generate a smart notification.
        
        Event parameters:
            notification_type: Type of notification to generate
            roles: List of roles to include
            env: Environment (nprd/prd)
            additional_context: Any additional context
        """
        notification_type = event.get('notification_type')
        roles = event.get('roles', [])
        env = event.get('env', 'nprd')
        context = event.get('additional_context', {})
        
        if not notification_type:
            return AgentResponse(
                agent_name=self.agent_name,
                success=False,
                data={'error': 'notification_type is required'},
                confidence='unknown'
            )
        
        # Route to appropriate generator
        generators = {
            NotificationType.QUARANTINE: self._generate_quarantine_notification,
            NotificationType.DELETION: self._generate_deletion_notification,
            NotificationType.EXPIRY_WARNING: self._generate_expiry_notification,
            NotificationType.RESTORE: self._generate_restore_notification,
            NotificationType.SUMMARY: self._generate_summary_notification,
            NotificationType.ANOMALY: self._generate_anomaly_notification,
        }
        
        generator = generators.get(notification_type)
        if not generator:
            return AgentResponse(
                agent_name=self.agent_name,
                success=False,
                data={'error': f'Unknown notification type: {notification_type}'},
                confidence='unknown'
            )
        
        return generator(roles, env, context)
    
    def _generate_quarantine_notification(
        self,
        roles: List[Dict[str, Any]],
        env: str,
        context: Dict[str, Any]
    ) -> AgentResponse:
        """Generate quarantine notification with rich context."""
        
        # Enrich roles with additional context
        enriched_roles = []
        teams_affected = Counter()
        accounts_affected = Counter()
        
        for role_ref in roles:
            account_id = role_ref.get('account_id')
            role_name = role_ref.get('role_name')
            
            # Fetch full role data
            role = self.get_role(account_id, role_name) if account_id and role_name else role_ref
            
            if role:
                # Identify owner
                owner = self._identify_owner(role)
                teams_affected[owner] += 1
                accounts_affected[account_id] += 1
                
                enriched_roles.append({
                    'account_id': account_id,
                    'role_name': role_name,
                    'owner': owner,
                    'lane': role.get('lane', 'A'),
                    'days_unused': role.get('days_unused', 0)
                })
        
        # Determine quarantine period
        quarantine_days = 30 if env == 'prd' else 7
        deletion_date = datetime.now(timezone.utc) + timedelta(days=quarantine_days)
        
        # Generate notification content
        subject = self._generate_subject(
            'quarantine',
            len(enriched_roles),
            env
        )
        
        body = self._format_quarantine_body(
            enriched_roles,
            teams_affected,
            accounts_affected,
            env,
            quarantine_days,
            deletion_date
        )
        
        # Generate routing suggestions
        routing = self._suggest_routing(teams_affected)
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'notification_type': NotificationType.QUARANTINE,
                'subject': subject,
                'body': body,
                'roles_count': len(enriched_roles),
                'teams_affected': dict(teams_affected),
                'accounts_affected': dict(accounts_affected),
                'routing_suggestions': routing,
                'deletion_date': deletion_date.isoformat()
            },
            confidence=Confidence.HIGH.value,
            reasoning=f"Generated quarantine notification for {len(enriched_roles)} roles",
            recommendations=[
                f"Send to: {', '.join(routing[:3])}",
                f"Roles will be deleted on {deletion_date.strftime('%Y-%m-%d')}"
            ]
        )
    
    def _generate_deletion_notification(
        self,
        roles: List[Dict[str, Any]],
        env: str,
        context: Dict[str, Any]
    ) -> AgentResponse:
        """Generate deletion notification with impact summary."""
        
        # Categorize by lane for different messaging
        by_lane = {'A': [], 'B': [], 'C': [], 'D': []}
        
        for role_ref in roles:
            lane = role_ref.get('lane', 'A')
            by_lane.get(lane, by_lane['A']).append(role_ref)
        
        subject = self._generate_subject('deletion', len(roles), env)
        
        body_parts = [
            f"🗑️ **IAM Role Deletion Complete**",
            f"",
            f"**Environment:** {env.upper()}",
            f"**Total Deleted:** {len(roles)} roles",
            f"**Timestamp:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            f"",
        ]
        
        # Add lane-specific summaries
        if by_lane['A']:
            body_parts.append(f"**Lane A (Manual):** {len(by_lane['A'])} roles deleted directly")
        
        if by_lane['B'] or by_lane['C']:
            cfn_count = len(by_lane['B']) + len(by_lane['C'])
            body_parts.append(f"**Lane B/C (CloudFormation):** {cfn_count} roles via stack deletion")
        
        if by_lane['D']:
            body_parts.append(f"**Lane D (Terraform):** {len(by_lane['D'])} roles - state cleanup required")
            body_parts.append("")
            body_parts.append("⚠️ **Action Required:** Update Terraform state for deleted resources")
        
        body_parts.extend([
            "",
            "---",
            "All role configurations have been archived to S3 and can be restored if needed.",
            "To restore a role, use the restore workflow with the role name."
        ])
        
        body = '\n'.join(body_parts)
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'notification_type': NotificationType.DELETION,
                'subject': subject,
                'body': body,
                'roles_count': len(roles),
                'by_lane': {k: len(v) for k, v in by_lane.items()},
                'terraform_action_required': len(by_lane['D']) > 0
            },
            confidence=Confidence.HIGH.value,
            reasoning=f"Generated deletion notification for {len(roles)} roles",
            recommendations=[
                "Terraform teams should update state" if by_lane['D'] else "No additional actions required"
            ]
        )
    
    def _generate_expiry_notification(
        self,
        roles: List[Dict[str, Any]],
        env: str,
        context: Dict[str, Any]
    ) -> AgentResponse:
        """Generate expiry warning notification with urgency levels."""
        
        # Calculate days until expiry for each role
        roles_by_urgency = {'critical': [], 'high': [], 'medium': [], 'low': []}
        
        for role_ref in roles:
            quarantined_at = role_ref.get('quarantined_at')
            if not quarantined_at:
                continue
            
            # Calculate days remaining
            quarantine_days = 30 if env == 'prd' else 7
            days_elapsed = calculate_days_since(quarantined_at)
            days_remaining = max(0, quarantine_days - days_elapsed)
            
            # Assign urgency
            urgency = 'low'
            for level, threshold in sorted(self.urgency_levels.items(), key=lambda x: x[1]):
                if days_remaining <= threshold:
                    urgency = level
                    break
            
            role_ref['days_remaining'] = days_remaining
            role_ref['urgency'] = urgency
            roles_by_urgency[urgency].append(role_ref)
        
        # Determine overall urgency for notification
        if roles_by_urgency['critical']:
            overall_urgency = 'critical'
            emoji = '🚨'
        elif roles_by_urgency['high']:
            overall_urgency = 'high'
            emoji = '⚠️'
        else:
            overall_urgency = 'medium'
            emoji = '⏰'
        
        subject = f"{emoji} IAM Cleanup: {len(roles)} Role(s) Expiring Soon [{env.upper()}]"
        
        body_parts = [
            f"{emoji} **Quarantine Expiry Warning**",
            "",
            f"**Environment:** {env.upper()}",
            f"**Total Roles Expiring:** {len(roles)}",
            "",
        ]
        
        # Add urgency sections
        if roles_by_urgency['critical']:
            body_parts.append("🚨 **CRITICAL - Expiring within 24 hours:**")
            for role in roles_by_urgency['critical'][:10]:
                body_parts.append(f"  • {role.get('role_name')} ({role.get('account_id')})")
            body_parts.append("")
        
        if roles_by_urgency['high']:
            body_parts.append("⚠️ **HIGH - Expiring within 3 days:**")
            for role in roles_by_urgency['high'][:10]:
                body_parts.append(f"  • {role.get('role_name')} ({role.get('account_id')})")
            body_parts.append("")
        
        body_parts.extend([
            "---",
            "**To prevent deletion:** Initiate a restore before the expiry date.",
            "**To proceed with deletion:** No action required."
        ])
        
        body = '\n'.join(body_parts)
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'notification_type': NotificationType.EXPIRY_WARNING,
                'subject': subject,
                'body': body,
                'overall_urgency': overall_urgency,
                'by_urgency': {k: len(v) for k, v in roles_by_urgency.items()}
            },
            confidence=Confidence.HIGH.value,
            reasoning=f"Generated expiry warning for {len(roles)} roles with {overall_urgency} urgency",
            recommendations=[
                "Review critical/high urgency roles immediately",
                "Initiate restore for any needed roles"
            ]
        )
    
    def _generate_restore_notification(
        self,
        roles: List[Dict[str, Any]],
        env: str,
        context: Dict[str, Any]
    ) -> AgentResponse:
        """Generate restore notification."""
        
        subject = f"✅ IAM Role Restored [{env.upper()}]"
        
        body_parts = [
            "✅ **IAM Role Restored Successfully**",
            "",
            f"**Environment:** {env.upper()}",
            f"**Roles Restored:** {len(roles)}",
            f"**Timestamp:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            "",
            "**Restored Roles:**"
        ]
        
        for role in roles:
            body_parts.append(f"  • {role.get('role_name')} ({role.get('account_id')})")
        
        body_parts.extend([
            "",
            "---",
            "The role(s) have been restored with their original configuration.",
            "Please verify the roles are functioning as expected."
        ])
        
        body = '\n'.join(body_parts)
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'notification_type': NotificationType.RESTORE,
                'subject': subject,
                'body': body,
                'roles_count': len(roles)
            },
            confidence=Confidence.HIGH.value,
            reasoning=f"Generated restore notification for {len(roles)} roles",
            recommendations=["Verify restored roles are working correctly"]
        )
    
    def _generate_summary_notification(
        self,
        roles: List[Dict[str, Any]],
        env: str,
        context: Dict[str, Any]
    ) -> AgentResponse:
        """Generate weekly/daily summary with trends."""
        
        # Get all roles for analysis
        all_roles = self.scan_all_roles(limit=5000)
        
        # Calculate statistics
        state_counts = Counter(r.get('state', 'UNKNOWN') for r in all_roles)
        lane_counts = Counter(r.get('lane', 'UNKNOWN') for r in all_roles)
        account_counts = Counter(r.get('account_id') for r in all_roles)
        
        # Period stats from context
        period = context.get('period', 'weekly')
        discovered = context.get('discovered', 0)
        quarantined = context.get('quarantined', 0)
        deleted = context.get('deleted', 0)
        restored = context.get('restored', 0)
        
        subject = f"📊 IAM Cleanup {period.title()} Summary [{env.upper()}]"
        
        body_parts = [
            f"📊 **IAM Role Cleanup - {period.title()} Summary**",
            "",
            f"**Environment:** {env.upper()}",
            f"**Period:** {context.get('start_date', 'N/A')} to {context.get('end_date', 'N/A')}",
            "",
            "### This Period",
            f"  • Roles Discovered: {discovered}",
            f"  • Roles Quarantined: {quarantined}",
            f"  • Roles Deleted: {deleted}",
            f"  • Roles Restored: {restored}",
            "",
            "### Current State",
            f"  • Total Tracked: {len(all_roles)}",
            f"  • Quarantined: {state_counts.get('QUARANTINED', 0)}",
            f"  • Pending Delete: {state_counts.get('PENDING_DELETE', 0)}",
            "",
            "### By Lane",
            f"  • Lane A (Manual): {lane_counts.get('A', 0)}",
            f"  • Lane B (CFN Manual): {lane_counts.get('B', 0)}",
            f"  • Lane C (CFN Auto): {lane_counts.get('C', 0)}",
            f"  • Lane D (Terraform): {lane_counts.get('D', 0)}",
            "",
            "### Top Accounts",
        ]
        
        for account, count in account_counts.most_common(5):
            body_parts.append(f"  • {account}: {count} roles")
        
        body = '\n'.join(body_parts)
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'notification_type': NotificationType.SUMMARY,
                'subject': subject,
                'body': body,
                'stats': {
                    'total_roles': len(all_roles),
                    'by_state': dict(state_counts),
                    'by_lane': dict(lane_counts),
                    'period_discovered': discovered,
                    'period_quarantined': quarantined,
                    'period_deleted': deleted,
                    'period_restored': restored
                }
            },
            confidence=Confidence.HIGH.value,
            reasoning=f"Generated {period} summary for {env.upper()} environment",
            recommendations=[]
        )
    
    def _generate_anomaly_notification(
        self,
        roles: List[Dict[str, Any]],
        env: str,
        context: Dict[str, Any]
    ) -> AgentResponse:
        """Generate anomaly/alert notification."""
        
        anomaly_type = context.get('anomaly_type', 'unknown')
        severity = context.get('severity', 'medium')
        
        emoji = {'high': '🚨', 'medium': '⚠️', 'low': 'ℹ️'}.get(severity, '⚠️')
        
        subject = f"{emoji} IAM Cleanup Anomaly Detected [{env.upper()}]"
        
        body_parts = [
            f"{emoji} **Anomaly Detected**",
            "",
            f"**Type:** {anomaly_type}",
            f"**Severity:** {severity.upper()}",
            f"**Environment:** {env.upper()}",
            "",
            f"**Details:**",
            context.get('description', 'No description provided'),
            "",
            "**Affected Roles:**"
        ]
        
        for role in roles[:20]:
            body_parts.append(f"  • {role.get('role_name')} ({role.get('account_id')})")
        
        if len(roles) > 20:
            body_parts.append(f"  ... and {len(roles) - 20} more")
        
        body = '\n'.join(body_parts)
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'notification_type': NotificationType.ANOMALY,
                'subject': subject,
                'body': body,
                'anomaly_type': anomaly_type,
                'severity': severity,
                'roles_count': len(roles)
            },
            confidence=Confidence.MEDIUM.value,
            reasoning=f"Generated anomaly notification: {anomaly_type}",
            recommendations=context.get('recommended_actions', [])
        )
    
    def _identify_owner(self, role: Dict[str, Any]) -> str:
        """Identify role owner from available signals."""
        # Check tags first
        tags = role.get('tags', [])
        if isinstance(tags, list):
            tags = parse_tags(tags)
        
        for key in ['Owner', 'owner', 'Team', 'team']:
            if key in tags:
                return tags[key]
        
        # Try role name pattern
        team = extract_team_from_role_name(role.get('role_name', ''))
        if team:
            return team
        
        return 'Unknown'
    
    def _generate_subject(self, notification_type: str, count: int, env: str) -> str:
        """Generate notification subject line."""
        emoji_map = {
            'quarantine': '🔒',
            'deletion': '🗑️',
            'expiry': '⏰',
            'restore': '✅',
            'summary': '📊'
        }
        
        emoji = emoji_map.get(notification_type, '📌')
        
        return f"{emoji} IAM Cleanup: {count} Role(s) {notification_type.title()} [{env.upper()}]"
    
    def _format_quarantine_body(
        self,
        roles: List[Dict[str, Any]],
        teams: Counter,
        accounts: Counter,
        env: str,
        quarantine_days: int,
        deletion_date: datetime
    ) -> str:
        """Format quarantine notification body."""
        lines = [
            "🔒 **IAM Role Quarantine Notification**",
            "",
            f"**Environment:** {env.upper()}",
            f"**Roles Quarantined:** {len(roles)}",
            f"**Quarantine Period:** {quarantine_days} days",
            f"**Scheduled Deletion:** {deletion_date.strftime('%Y-%m-%d')}",
            "",
            "### Affected Roles",
        ]
        
        # Group by owner for cleaner display
        by_owner = {}
        for role in roles:
            owner = role.get('owner', 'Unknown')
            if owner not in by_owner:
                by_owner[owner] = []
            by_owner[owner].append(role)
        
        for owner, owner_roles in by_owner.items():
            lines.append(f"")
            lines.append(f"**{owner}:**")
            for role in owner_roles[:10]:
                lines.append(f"  • {role['role_name']} ({role['account_id']}) - Lane {role['lane']}")
            if len(owner_roles) > 10:
                lines.append(f"  ... and {len(owner_roles) - 10} more")
        
        lines.extend([
            "",
            "---",
            "### What This Means",
            "• These roles have been unused for 365+ days",
            "• A deny-all trust policy has been applied",
            "• No one can assume these roles during quarantine",
            "• Roles will be permanently deleted after the quarantine period",
            "",
            "### If You Need a Role",
            "Initiate a restore before the deletion date to recover the role.",
            "",
            "### Questions?",
            "Contact the Platform team or check the cleanup dashboard."
        ])
        
        return '\n'.join(lines)
    
    def _suggest_routing(self, teams: Counter) -> List[str]:
        """Suggest notification routing based on affected teams."""
        routing = []
        
        for team, count in teams.most_common():
            if team and team != 'Unknown':
                routing.append(f"#{team.lower()}-team")
        
        # Always include platform team
        routing.append("#platform-team")
        
        return routing[:5]  # Limit to 5 channels


# Lambda handler
agent = NotificationAgent()

def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    return agent.lambda_handler(event, context)
