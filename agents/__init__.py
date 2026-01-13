"""
IAM Role Cleanup Platform - AI Agents

This package contains read-only advisory AI agents that provide
intelligent insights about IAM role cleanup operations.

Agents:
- Ownership: Identifies role owners from tags, CFN stacks, naming patterns
- Risk: Assesses deletion risk using heuristics and usage patterns
- Query: Natural language queries about roles and cleanup status
- Notification: Smart contextual notifications with recommendations
- Reporting: Generates cleanup reports and dashboards

All agents are READ-ONLY and do not modify any resources.
"""

from .base import BaseAgent, AgentResponse

__all__ = ['BaseAgent', 'AgentResponse']
