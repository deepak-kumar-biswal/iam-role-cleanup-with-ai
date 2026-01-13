"""
IAM Role Cleanup Platform - Query Agent

This agent handles natural language queries about IAM roles and cleanup status.
It provides a conversational interface to the cleanup inventory.

Query types supported:
- Status queries: "How many roles are quarantined?"
- Search queries: "Show me roles in account 123456789012"
- Analysis queries: "Which accounts have the most unused roles?"
- History queries: "What was deleted last week?"

The agent is READ-ONLY and provides advisory information only.
"""

import re
from typing import Dict, Any, List, Optional, Tuple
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
)


class QueryType:
    """Types of queries the agent can handle."""
    STATUS = "status"
    SEARCH = "search"
    ANALYSIS = "analysis"
    HISTORY = "history"
    HELP = "help"
    UNKNOWN = "unknown"


class QueryAgent(BaseAgent):
    """
    Agent that handles natural language queries about the cleanup inventory.
    
    Capabilities:
    - Parse natural language queries
    - Search and filter roles
    - Aggregate statistics
    - Provide contextual answers
    """
    
    def __init__(self):
        super().__init__('query-agent')
        
        # Query patterns for classification
        self.patterns = {
            QueryType.STATUS: [
                r'how many',
                r'count',
                r'status',
                r'summary',
                r'overview',
                r'statistics',
                r'stats',
            ],
            QueryType.SEARCH: [
                r'show me',
                r'list',
                r'find',
                r'search',
                r'get',
                r'which roles',
                r'roles in',
                r'roles for',
            ],
            QueryType.ANALYSIS: [
                r'which accounts',
                r'top',
                r'most',
                r'least',
                r'breakdown',
                r'distribution',
                r'by lane',
                r'by state',
            ],
            QueryType.HISTORY: [
                r'deleted',
                r'last week',
                r'yesterday',
                r'today',
                r'recently',
                r'history',
                r'when was',
            ],
            QueryType.HELP: [
                r'help',
                r'what can you',
                r'how do i',
                r'commands',
                r'examples',
            ],
        }
    
    def analyze(self, event: Dict[str, Any]) -> AgentResponse:
        """
        Process a natural language query.
        
        Event parameters:
            query: Natural language query string
            context: Optional context (account_id, lane, etc.)
        """
        query = event.get('query', '')
        context = event.get('context', {})
        
        if not query:
            return self._help_response()
        
        # Classify the query
        query_type = self._classify_query(query)
        
        # Route to appropriate handler
        handlers = {
            QueryType.STATUS: self._handle_status_query,
            QueryType.SEARCH: self._handle_search_query,
            QueryType.ANALYSIS: self._handle_analysis_query,
            QueryType.HISTORY: self._handle_history_query,
            QueryType.HELP: lambda q, c: self._help_response(),
        }
        
        handler = handlers.get(query_type, self._handle_unknown_query)
        return handler(query, context)
    
    def _classify_query(self, query: str) -> str:
        """Classify the query type based on patterns."""
        query_lower = query.lower()
        
        for query_type, patterns in self.patterns.items():
            for pattern in patterns:
                if re.search(pattern, query_lower):
                    return query_type
        
        return QueryType.UNKNOWN
    
    def _handle_status_query(self, query: str, context: Dict[str, Any]) -> AgentResponse:
        """Handle status/count queries."""
        query_lower = query.lower()
        
        # Determine what to count
        all_roles = self.scan_all_roles(limit=5000)
        
        # Count by state
        state_counts = Counter(r.get('state', 'UNKNOWN') for r in all_roles)
        
        # Count by lane
        lane_counts = Counter(r.get('lane', 'UNKNOWN') for r in all_roles)
        
        # Count by account
        account_counts = Counter(r.get('account_id', 'UNKNOWN') for r in all_roles)
        
        # Check for specific state in query
        specific_state = None
        for state in ['discovered', 'quarantined', 'deleted', 'restored']:
            if state in query_lower:
                specific_state = state.upper()
                break
        
        if specific_state:
            count = state_counts.get(specific_state, 0)
            answer = f"There are **{count}** roles in {specific_state} state."
        else:
            answer = f"Total roles tracked: **{len(all_roles)}**"
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'total_roles': len(all_roles),
                'by_state': dict(state_counts),
                'by_lane': dict(lane_counts),
                'accounts_count': len(account_counts)
            },
            confidence=Confidence.HIGH.value,
            reasoning=answer,
            recommendations=[
                f"Use 'show me [state] roles' to see specific roles",
                f"Use 'which accounts have the most roles' for breakdown"
            ]
        )
    
    def _handle_search_query(self, query: str, context: Dict[str, Any]) -> AgentResponse:
        """Handle search queries."""
        query_lower = query.lower()
        
        # Parse filters from query
        filters = self._parse_filters(query_lower, context)
        
        # Fetch roles based on filters
        roles = []
        
        if filters.get('account_id'):
            roles = self.query_roles_by_account(filters['account_id'])
        elif filters.get('state'):
            roles = self.query_roles_by_state(filters['state'])
        else:
            roles = self.scan_all_roles(limit=100)
        
        # Apply additional filters
        if filters.get('lane'):
            roles = [r for r in roles if r.get('lane') == filters['lane']]
        
        if filters.get('role_name_contains'):
            pattern = filters['role_name_contains'].lower()
            roles = [r for r in roles if pattern in r.get('role_name', '').lower()]
        
        # Limit results
        max_results = filters.get('limit', 20)
        total_count = len(roles)
        roles = roles[:max_results]
        
        # Format results
        results = [
            {
                'account_id': r.get('account_id'),
                'role_name': r.get('role_name'),
                'state': r.get('state'),
                'lane': r.get('lane'),
                'days_unused': r.get('days_unused')
            }
            for r in roles
        ]
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'results': results,
                'count': len(results),
                'total_matching': total_count,
                'filters_applied': filters
            },
            confidence=Confidence.HIGH.value,
            reasoning=f"Found **{total_count}** roles matching your query (showing {len(results)})",
            recommendations=[
                "Add filters to narrow results: 'in account X', 'in lane A', 'quarantined'"
            ]
        )
    
    def _handle_analysis_query(self, query: str, context: Dict[str, Any]) -> AgentResponse:
        """Handle analysis queries."""
        query_lower = query.lower()
        
        all_roles = self.scan_all_roles(limit=5000)
        
        # Determine analysis type
        if 'account' in query_lower:
            # Account breakdown
            account_counts = Counter(r.get('account_id') for r in all_roles)
            top_accounts = account_counts.most_common(10)
            
            return AgentResponse(
                agent_name=self.agent_name,
                success=True,
                data={
                    'analysis_type': 'by_account',
                    'top_accounts': [
                        {'account_id': acc, 'role_count': count}
                        for acc, count in top_accounts
                    ]
                },
                confidence=Confidence.HIGH.value,
                reasoning=self._format_account_analysis(top_accounts),
                recommendations=[
                    "Focus cleanup efforts on accounts with most unused roles"
                ]
            )
        
        elif 'lane' in query_lower:
            # Lane breakdown
            lane_counts = Counter(r.get('lane', 'UNKNOWN') for r in all_roles)
            
            lane_descriptions = {
                'A': 'Manual roles',
                'B': 'CFN Manual roles',
                'C': 'CFN Automation roles',
                'D': 'Terraform roles'
            }
            
            breakdown = [
                {
                    'lane': lane,
                    'count': count,
                    'description': lane_descriptions.get(lane, 'Unknown')
                }
                for lane, count in lane_counts.most_common()
            ]
            
            return AgentResponse(
                agent_name=self.agent_name,
                success=True,
                data={
                    'analysis_type': 'by_lane',
                    'breakdown': breakdown
                },
                confidence=Confidence.HIGH.value,
                reasoning=self._format_lane_analysis(breakdown),
                recommendations=[]
            )
        
        elif 'state' in query_lower:
            # State breakdown
            state_counts = Counter(r.get('state', 'UNKNOWN') for r in all_roles)
            
            return AgentResponse(
                agent_name=self.agent_name,
                success=True,
                data={
                    'analysis_type': 'by_state',
                    'breakdown': dict(state_counts)
                },
                confidence=Confidence.HIGH.value,
                reasoning=self._format_state_analysis(state_counts),
                recommendations=[]
            )
        
        # Default: overall analysis
        return self._handle_status_query(query, context)
    
    def _handle_history_query(self, query: str, context: Dict[str, Any]) -> AgentResponse:
        """Handle history queries."""
        query_lower = query.lower()
        
        # Determine time range
        now = datetime.now(timezone.utc)
        
        if 'today' in query_lower:
            start_date = now.replace(hour=0, minute=0, second=0, microsecond=0)
        elif 'yesterday' in query_lower:
            start_date = (now - timedelta(days=1)).replace(hour=0, minute=0, second=0)
        elif 'last week' in query_lower or 'past week' in query_lower:
            start_date = now - timedelta(days=7)
        elif 'last month' in query_lower:
            start_date = now - timedelta(days=30)
        else:
            start_date = now - timedelta(days=7)  # Default to last week
        
        # Determine state to look for
        state_filter = None
        if 'deleted' in query_lower:
            state_filter = 'DELETED'
        elif 'quarantine' in query_lower:
            state_filter = 'QUARANTINED'
        elif 'restored' in query_lower:
            state_filter = 'RESTORED'
        
        # Query roles
        if state_filter:
            roles = self.query_roles_by_state(state_filter)
        else:
            roles = self.scan_all_roles(limit=1000)
        
        # Filter by date (check relevant timestamp field)
        timestamp_fields = ['deleted_at', 'quarantined_at', 'restored_at', 'discovered_at']
        
        filtered_roles = []
        for role in roles:
            for field in timestamp_fields:
                if field in role:
                    try:
                        ts = datetime.fromisoformat(role[field].replace('Z', '+00:00'))
                        if ts >= start_date:
                            filtered_roles.append(role)
                            break
                    except (ValueError, TypeError):
                        continue
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={
                'time_range': {
                    'start': start_date.isoformat(),
                    'end': now.isoformat()
                },
                'state_filter': state_filter,
                'count': len(filtered_roles),
                'roles': [
                    {
                        'account_id': r.get('account_id'),
                        'role_name': r.get('role_name'),
                        'state': r.get('state')
                    }
                    for r in filtered_roles[:50]
                ]
            },
            confidence=Confidence.MEDIUM.value,
            reasoning=f"Found **{len(filtered_roles)}** roles matching your history query",
            recommendations=[]
        )
    
    def _handle_unknown_query(self, query: str, context: Dict[str, Any]) -> AgentResponse:
        """Handle queries that couldn't be classified."""
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={'original_query': query},
            confidence=Confidence.LOW.value,
            reasoning="I'm not sure how to interpret that query. Here are some examples of what I can do:",
            recommendations=[
                "Try: 'How many roles are quarantined?'",
                "Try: 'Show me roles in account 123456789012'",
                "Try: 'Which accounts have the most unused roles?'",
                "Try: 'What was deleted last week?'",
                "Try: 'help' for more examples"
            ]
        )
    
    def _help_response(self) -> AgentResponse:
        """Generate help response."""
        examples = [
            "**Status queries:**",
            "  • 'How many roles are quarantined?'",
            "  • 'Give me a summary of cleanup status'",
            "  • 'What's the current statistics?'",
            "",
            "**Search queries:**",
            "  • 'Show me roles in account 123456789012'",
            "  • 'List quarantined roles in Lane A'",
            "  • 'Find roles with name containing lambda'",
            "",
            "**Analysis queries:**",
            "  • 'Which accounts have the most unused roles?'",
            "  • 'Show me breakdown by lane'",
            "  • 'Distribution by state'",
            "",
            "**History queries:**",
            "  • 'What was deleted last week?'",
            "  • 'Show me roles quarantined today'",
            "  • 'What was restored yesterday?'",
        ]
        
        return AgentResponse(
            agent_name=self.agent_name,
            success=True,
            data={'help': True},
            confidence=Confidence.HIGH.value,
            reasoning='\n'.join(examples),
            recommendations=["Ask me any of the example queries above!"]
        )
    
    def _parse_filters(self, query: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Parse query string to extract filters."""
        filters = {}
        
        # Check for account ID
        account_match = re.search(r'account\s+(\d{12})', query)
        if account_match:
            filters['account_id'] = account_match.group(1)
        
        # Check for lane
        lane_match = re.search(r'lane\s+([abcdABCD])', query)
        if lane_match:
            filters['lane'] = lane_match.group(1).upper()
        
        # Check for state
        for state in ['discovered', 'quarantined', 'deleted', 'restored']:
            if state in query:
                filters['state'] = state.upper()
                break
        
        # Check for name pattern
        name_match = re.search(r'(?:named?|containing?)\s+["\']?(\w+)["\']?', query)
        if name_match:
            filters['role_name_contains'] = name_match.group(1)
        
        # Merge with context
        filters.update(context)
        
        return filters
    
    def _format_account_analysis(self, top_accounts: List[Tuple[str, int]]) -> str:
        """Format account analysis as readable text."""
        lines = ["**Top accounts by unused role count:**", ""]
        for i, (account, count) in enumerate(top_accounts, 1):
            lines.append(f"{i}. Account `{account}`: {count} roles")
        return '\n'.join(lines)
    
    def _format_lane_analysis(self, breakdown: List[Dict[str, Any]]) -> str:
        """Format lane analysis as readable text."""
        lines = ["**Role distribution by lane:**", ""]
        for item in breakdown:
            lines.append(f"• Lane {item['lane']} ({item['description']}): {item['count']} roles")
        return '\n'.join(lines)
    
    def _format_state_analysis(self, state_counts: Counter) -> str:
        """Format state analysis as readable text."""
        lines = ["**Role distribution by state:**", ""]
        for state, count in state_counts.most_common():
            lines.append(f"• {state}: {count} roles")
        return '\n'.join(lines)


# Lambda handler
agent = QueryAgent()

def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    return agent.lambda_handler(event, context)
