"""
IAM Role Cleanup Platform - Reporting Agent

This agent generates comprehensive reports and dashboards about IAM cleanup operations.

Report types:
- Executive summary (high-level metrics)
- Detailed inventory report
- Trend analysis
- Compliance report
- Account-level breakdown

The agent is READ-ONLY and provides advisory information only.
"""

import json
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
from collections import Counter, defaultdict
from dataclasses import dataclass

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from base import (
    BaseAgent,
    AgentResponse,
    Confidence,
    calculate_days_since,
    parse_tags,
)


class ReportType:
    """Types of reports."""
    EXECUTIVE = "executive"
    INVENTORY = "inventory"
    TRENDS = "trends"
    COMPLIANCE = "compliance"
    ACCOUNT = "account"
    LANE = "lane"


@dataclass
class Metric:
    """A single metric with trend."""
    name: str
    value: Any
    previous_value: Optional[Any] = None
    unit: str = ""
    trend: str = "stable"  # up, down, stable
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'name': self.name,
            'value': self.value,
            'previous_value': self.previous_value,
            'unit': self.unit,
            'trend': self.trend
        }


class ReportingAgent(BaseAgent):
    """
    Agent that generates reports and dashboards.
    
    Capabilities:
    - Executive summaries for leadership
    - Detailed inventory reports
    - Trend analysis over time
    - Compliance metrics
    - Account/Lane breakdowns
    """
    
    def __init__(self):
        super().__init__('reporting-agent')
    
    def analyze(self, event: Dict[str, Any]) -> AgentResponse:
        """
        Generate a report.
        
        Event parameters:
            report_type: Type of report to generate
            env: Environment (nprd/prd/all)
            period: Time period (daily/weekly/monthly)
            account_id: Specific account (for account reports)
            format: Output format (json/markdown/html)
        """
        report_type = event.get('report_type', ReportType.EXECUTIVE)
        env = event.get('env', 'all')
        period = event.get('period', 'weekly')
        output_format = event.get('format', 'markdown')
        
        # Route to appropriate generator
        generators = {
            ReportType.EXECUTIVE: self._generate_executive_report,
            ReportType.INVENTORY: self._generate_inventory_report,
            ReportType.TRENDS: self._generate_trends_report,
            ReportType.COMPLIANCE: self._generate_compliance_report,
            ReportType.ACCOUNT: self._generate_account_report,
            ReportType.LANE: self._generate_lane_report,
        }
        
        generator = generators.get(report_type, self._generate_executive_report)
        
        try:
            report_data = generator(event)
            
            # Format output
            if output_format == 'markdown':
                formatted = self._format_as_markdown(report_type, report_data)
            elif output_format == 'html':
                formatted = self._format_as_html(report_type, report_data)
            else:
                formatted = report_data
            
            return AgentResponse(
                agent_name=self.agent_name,
                success=True,
                data={
                    'report_type': report_type,
                    'period': period,
                    'env': env,
                    'generated_at': datetime.now(timezone.utc).isoformat(),
                    'report': report_data,
                    'formatted': formatted if output_format != 'json' else None
                },
                confidence=Confidence.HIGH.value,
                reasoning=f"Generated {report_type} report for {env} environment",
                recommendations=report_data.get('recommendations', [])
            )
        
        except Exception as e:
            self.logger.error(f"Failed to generate report: {e}", exc_info=True)
            return AgentResponse(
                agent_name=self.agent_name,
                success=False,
                data={'error': str(e)},
                confidence='unknown'
            )
    
    def _generate_executive_report(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Generate executive summary report."""
        all_roles = self.scan_all_roles(limit=10000)
        
        # Calculate key metrics
        total_roles = len(all_roles)
        
        state_counts = Counter(r.get('state', 'UNKNOWN') for r in all_roles)
        lane_counts = Counter(r.get('lane', 'UNKNOWN') for r in all_roles)
        account_counts = Counter(r.get('account_id') for r in all_roles)
        
        # Calculate cleanup progress
        deleted = state_counts.get('DELETED', 0)
        quarantined = state_counts.get('QUARANTINED', 0)
        discovered = state_counts.get('DISCOVERED', 0)
        
        cleanup_rate = (deleted / total_roles * 100) if total_roles > 0 else 0
        
        # Calculate risk distribution
        risk_counts = Counter(r.get('risk_level', 'unknown') for r in all_roles)
        
        metrics = [
            Metric("Total Unused Roles", total_roles, unit="roles"),
            Metric("Roles Deleted", deleted, unit="roles"),
            Metric("Roles Quarantined", quarantined, unit="roles"),
            Metric("Cleanup Rate", round(cleanup_rate, 1), unit="%"),
            Metric("Accounts Affected", len(account_counts), unit="accounts"),
        ]
        
        # Generate recommendations
        recommendations = []
        
        if quarantined > 50:
            recommendations.append(f"High quarantine count ({quarantined}). Consider reviewing pending deletions.")
        
        if lane_counts.get('D', 0) > 10:
            recommendations.append(f"{lane_counts['D']} Terraform roles pending. Coordinate with TF teams.")
        
        cfn_quarantine_only = sum(
            1 for r in all_roles 
            if r.get('cfn_delete_strategy') == 'QUARANTINE_ONLY'
        )
        if cfn_quarantine_only > 0:
            recommendations.append(f"{cfn_quarantine_only} CFN stacks need manual refactoring.")
        
        return {
            'title': 'IAM Role Cleanup - Executive Summary',
            'metrics': [m.to_dict() for m in metrics],
            'state_distribution': dict(state_counts),
            'lane_distribution': dict(lane_counts),
            'top_accounts': dict(account_counts.most_common(5)),
            'recommendations': recommendations,
            'summary': self._generate_executive_summary_text(metrics, state_counts, lane_counts)
        }
    
    def _generate_inventory_report(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Generate detailed inventory report."""
        all_roles = self.scan_all_roles(limit=10000)
        
        # Filter by environment if specified
        env = event.get('env')
        if env and env != 'all':
            # Would filter by account mapping here
            pass
        
        # Organize by state
        by_state = defaultdict(list)
        for role in all_roles:
            state = role.get('state', 'UNKNOWN')
            by_state[state].append({
                'account_id': role.get('account_id'),
                'role_name': role.get('role_name'),
                'lane': role.get('lane'),
                'days_unused': role.get('days_unused'),
                'cfn_stack': role.get('cfn_stack_name'),
                'owner': self._get_owner(role)
            })
        
        return {
            'title': 'IAM Role Cleanup - Inventory Report',
            'total_roles': len(all_roles),
            'by_state': {state: roles for state, roles in by_state.items()},
            'state_counts': {state: len(roles) for state, roles in by_state.items()},
            'generated_at': datetime.now(timezone.utc).isoformat()
        }
    
    def _generate_trends_report(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Generate trends analysis report."""
        all_roles = self.scan_all_roles(limit=10000)
        
        period = event.get('period', 'weekly')
        
        # Calculate trends based on timestamps
        now = datetime.now(timezone.utc)
        
        if period == 'daily':
            periods = [(now - timedelta(days=i), now - timedelta(days=i-1)) for i in range(7, 0, -1)]
        elif period == 'weekly':
            periods = [(now - timedelta(weeks=i), now - timedelta(weeks=i-1)) for i in range(4, 0, -1)]
        else:  # monthly
            periods = [(now - timedelta(days=30*i), now - timedelta(days=30*(i-1))) for i in range(6, 0, -1)]
        
        # Count actions per period
        trends = {
            'quarantined': [],
            'deleted': [],
            'restored': []
        }
        
        for start, end in periods:
            period_counts = {'quarantined': 0, 'deleted': 0, 'restored': 0}
            
            for role in all_roles:
                for action, field in [('quarantined', 'quarantined_at'), 
                                       ('deleted', 'deleted_at'),
                                       ('restored', 'restored_at')]:
                    if field in role:
                        try:
                            ts = datetime.fromisoformat(role[field].replace('Z', '+00:00'))
                            if start <= ts < end:
                                period_counts[action] += 1
                        except (ValueError, TypeError):
                            continue
            
            for action in trends:
                trends[action].append({
                    'period_start': start.isoformat(),
                    'period_end': end.isoformat(),
                    'count': period_counts[action]
                })
        
        # Calculate velocity
        recent_deleted = sum(t['count'] for t in trends['deleted'][-2:])
        earlier_deleted = sum(t['count'] for t in trends['deleted'][:2])
        
        if earlier_deleted > 0:
            velocity_change = ((recent_deleted - earlier_deleted) / earlier_deleted) * 100
        else:
            velocity_change = 0
        
        return {
            'title': 'IAM Role Cleanup - Trends Report',
            'period': period,
            'trends': trends,
            'velocity': {
                'current': recent_deleted,
                'previous': earlier_deleted,
                'change_percent': round(velocity_change, 1)
            },
            'recommendations': self._generate_trend_recommendations(trends, velocity_change)
        }
    
    def _generate_compliance_report(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Generate compliance-focused report."""
        all_roles = self.scan_all_roles(limit=10000)
        
        # Compliance metrics
        total = len(all_roles)
        
        # Roles with evidence stored
        with_evidence = sum(1 for r in all_roles if r.get('evidence_s3_key'))
        
        # Roles with restore capability
        with_restore = sum(1 for r in all_roles if r.get('snapshot_at'))
        
        # Roles older than policy threshold (365 days)
        over_threshold = sum(1 for r in all_roles if r.get('days_unused', 0) >= 365)
        
        # Roles with proper tagging
        with_tags = sum(1 for r in all_roles if r.get('tags'))
        
        compliance_score = 0
        if total > 0:
            evidence_pct = (with_evidence / total) * 25
            restore_pct = (with_restore / total) * 25
            policy_pct = (over_threshold / total) * 25 if over_threshold else 25
            tag_pct = (with_tags / total) * 25
            compliance_score = round(evidence_pct + restore_pct + policy_pct + tag_pct)
        
        return {
            'title': 'IAM Role Cleanup - Compliance Report',
            'compliance_score': compliance_score,
            'metrics': {
                'total_roles': total,
                'with_evidence': with_evidence,
                'with_restore_capability': with_restore,
                'over_threshold': over_threshold,
                'with_proper_tagging': with_tags
            },
            'percentages': {
                'evidence_stored': round((with_evidence / total * 100) if total else 0, 1),
                'restore_ready': round((with_restore / total * 100) if total else 0, 1),
                'properly_tagged': round((with_tags / total * 100) if total else 0, 1)
            },
            'audit_ready': compliance_score >= 80,
            'recommendations': [
                "Ensure all roles have evidence stored before deletion",
                "Verify restore capability is tested regularly",
                "Improve tagging for better ownership tracking"
            ] if compliance_score < 80 else ["Compliance score is healthy"]
        }
    
    def _generate_account_report(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Generate account-level breakdown report."""
        all_roles = self.scan_all_roles(limit=10000)
        
        account_id = event.get('account_id')
        
        # Group by account
        by_account = defaultdict(list)
        for role in all_roles:
            by_account[role.get('account_id', 'UNKNOWN')].append(role)
        
        # If specific account requested
        if account_id:
            if account_id not in by_account:
                return {
                    'title': f'Account Report - {account_id}',
                    'error': f'No roles found for account {account_id}'
                }
            
            account_roles = by_account[account_id]
            state_counts = Counter(r.get('state') for r in account_roles)
            lane_counts = Counter(r.get('lane') for r in account_roles)
            
            return {
                'title': f'IAM Role Cleanup - Account {account_id}',
                'account_id': account_id,
                'total_roles': len(account_roles),
                'by_state': dict(state_counts),
                'by_lane': dict(lane_counts),
                'roles': [
                    {
                        'role_name': r.get('role_name'),
                        'state': r.get('state'),
                        'lane': r.get('lane'),
                        'days_unused': r.get('days_unused')
                    }
                    for r in account_roles
                ]
            }
        
        # All accounts summary
        account_summaries = []
        for acc_id, roles in sorted(by_account.items(), key=lambda x: len(x[1]), reverse=True):
            state_counts = Counter(r.get('state') for r in roles)
            account_summaries.append({
                'account_id': acc_id,
                'total_roles': len(roles),
                'quarantined': state_counts.get('QUARANTINED', 0),
                'deleted': state_counts.get('DELETED', 0),
                'discovered': state_counts.get('DISCOVERED', 0)
            })
        
        return {
            'title': 'IAM Role Cleanup - Account Breakdown',
            'total_accounts': len(by_account),
            'accounts': account_summaries[:50],  # Top 50
            'recommendations': [
                f"Focus on account {account_summaries[0]['account_id']} ({account_summaries[0]['total_roles']} roles)"
            ] if account_summaries else []
        }
    
    def _generate_lane_report(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Generate lane-specific breakdown report."""
        all_roles = self.scan_all_roles(limit=10000)
        
        # Group by lane
        by_lane = defaultdict(list)
        for role in all_roles:
            by_lane[role.get('lane', 'UNKNOWN')].append(role)
        
        lane_descriptions = {
            'A': 'Manual (Direct IAM)',
            'B': 'CloudFormation Manual',
            'C': 'CloudFormation Automation',
            'D': 'Terraform'
        }
        
        lane_summaries = []
        for lane in ['A', 'B', 'C', 'D']:
            roles = by_lane.get(lane, [])
            state_counts = Counter(r.get('state') for r in roles)
            
            # Lane-specific metrics
            cfn_delete_stack = sum(
                1 for r in roles 
                if r.get('cfn_delete_strategy') == 'DELETE_STACK'
            )
            cfn_quarantine_only = sum(
                1 for r in roles 
                if r.get('cfn_delete_strategy') == 'QUARANTINE_ONLY'
            )
            
            lane_summaries.append({
                'lane': lane,
                'description': lane_descriptions.get(lane, 'Unknown'),
                'total_roles': len(roles),
                'by_state': dict(state_counts),
                'cfn_delete_stack': cfn_delete_stack if lane in ['B', 'C'] else None,
                'cfn_quarantine_only': cfn_quarantine_only if lane in ['B', 'C'] else None
            })
        
        return {
            'title': 'IAM Role Cleanup - Lane Breakdown',
            'lanes': lane_summaries,
            'recommendations': self._generate_lane_recommendations(lane_summaries)
        }
    
    def _get_owner(self, role: Dict[str, Any]) -> str:
        """Extract owner from role."""
        tags = role.get('tags', [])
        if isinstance(tags, list):
            tags = parse_tags(tags)
        
        for key in ['Owner', 'owner', 'Team', 'team']:
            if key in tags:
                return tags[key]
        
        return 'Unknown'
    
    def _generate_executive_summary_text(
        self,
        metrics: List[Metric],
        states: Counter,
        lanes: Counter
    ) -> str:
        """Generate executive summary text."""
        total = sum(states.values())
        deleted = states.get('DELETED', 0)
        quarantined = states.get('QUARANTINED', 0)
        
        lines = [
            f"The IAM cleanup platform is tracking {total} unused roles across the organization.",
            f"",
            f"**Progress:**",
            f"• {deleted} roles have been safely deleted ({(deleted/total*100):.1f}% of total)" if total else "",
            f"• {quarantined} roles are currently in quarantine awaiting deletion",
            f"",
            f"**Distribution by management type:**",
            f"• {lanes.get('A', 0)} manually created roles",
            f"• {lanes.get('B', 0) + lanes.get('C', 0)} CloudFormation-managed roles",
            f"• {lanes.get('D', 0)} Terraform-managed roles"
        ]
        
        return '\n'.join(lines)
    
    def _generate_trend_recommendations(
        self,
        trends: Dict[str, List],
        velocity_change: float
    ) -> List[str]:
        """Generate recommendations based on trends."""
        recommendations = []
        
        if velocity_change > 20:
            recommendations.append("✅ Cleanup velocity is increasing - good progress!")
        elif velocity_change < -20:
            recommendations.append("⚠️ Cleanup velocity is decreasing - investigate blockers")
        
        # Check for restore trend
        recent_restores = sum(t['count'] for t in trends['restored'][-2:])
        if recent_restores > 5:
            recommendations.append(f"⚠️ {recent_restores} recent restores - review cleanup criteria")
        
        return recommendations
    
    def _generate_lane_recommendations(
        self,
        lane_summaries: List[Dict[str, Any]]
    ) -> List[str]:
        """Generate recommendations based on lane distribution."""
        recommendations = []
        
        for summary in lane_summaries:
            if summary['lane'] in ['B', 'C'] and summary.get('cfn_quarantine_only', 0) > 0:
                recommendations.append(
                    f"Lane {summary['lane']}: {summary['cfn_quarantine_only']} stacks need manual refactoring"
                )
            
            if summary['lane'] == 'D' and summary['total_roles'] > 0:
                recommendations.append(
                    f"Lane D: Coordinate with Terraform teams for {summary['total_roles']} roles"
                )
        
        return recommendations
    
    def _format_as_markdown(self, report_type: str, data: Dict[str, Any]) -> str:
        """Format report as Markdown."""
        lines = [
            f"# {data.get('title', 'IAM Cleanup Report')}",
            f"",
            f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            f"",
        ]
        
        if 'summary' in data:
            lines.append(data['summary'])
            lines.append("")
        
        if 'metrics' in data:
            lines.append("## Key Metrics")
            lines.append("")
            lines.append("| Metric | Value |")
            lines.append("|--------|-------|")
            for metric in data['metrics']:
                lines.append(f"| {metric['name']} | {metric['value']} {metric.get('unit', '')} |")
            lines.append("")
        
        if 'state_distribution' in data:
            lines.append("## State Distribution")
            lines.append("")
            for state, count in data['state_distribution'].items():
                lines.append(f"- **{state}**: {count}")
            lines.append("")
        
        if 'recommendations' in data and data['recommendations']:
            lines.append("## Recommendations")
            lines.append("")
            for rec in data['recommendations']:
                lines.append(f"- {rec}")
            lines.append("")
        
        return '\n'.join(lines)
    
    def _format_as_html(self, report_type: str, data: Dict[str, Any]) -> str:
        """Format report as HTML."""
        # Basic HTML formatting
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>{data.get('title', 'IAM Cleanup Report')}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        h1 {{ color: #333; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #4CAF50; color: white; }}
        .metric {{ font-size: 24px; font-weight: bold; }}
    </style>
</head>
<body>
    <h1>{data.get('title', 'IAM Cleanup Report')}</h1>
    <p>Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</p>
"""
        
        if 'metrics' in data:
            html += "<h2>Key Metrics</h2><table><tr><th>Metric</th><th>Value</th></tr>"
            for metric in data['metrics']:
                html += f"<tr><td>{metric['name']}</td><td class='metric'>{metric['value']} {metric.get('unit', '')}</td></tr>"
            html += "</table>"
        
        html += "</body></html>"
        return html


# Lambda handler
agent = ReportingAgent()

def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    return agent.lambda_handler(event, context)
