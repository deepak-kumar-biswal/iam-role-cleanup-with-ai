"""
IAM Role Cleanup Platform - AI Agent Base Classes

This module provides base classes and utilities for all AI agents.
All agents are READ-ONLY and provide advisory information only.
"""

import os
import json
import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from enum import Enum

import boto3
from botocore.exceptions import ClientError


# Configure logging
def setup_agent_logging(agent_name: str) -> logging.Logger:
    """Setup structured logging for an agent."""
    logger = logging.getLogger(agent_name)
    logger.setLevel(logging.INFO)
    
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            f'[%(asctime)s] [{agent_name}] [%(levelname)s] %(message)s'
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    
    return logger


class Confidence(Enum):
    """Confidence levels for agent predictions."""
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


@dataclass
class AgentResponse:
    """Standard response structure for all agents."""
    agent_name: str
    success: bool
    data: Dict[str, Any] = field(default_factory=dict)
    confidence: str = "medium"
    reasoning: str = ""
    recommendations: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert response to dictionary."""
        return asdict(self)
    
    def to_json(self) -> str:
        """Convert response to JSON string."""
        return json.dumps(self.to_dict(), indent=2, default=str)


class BaseAgent(ABC):
    """
    Base class for all AI agents.
    
    All agents are READ-ONLY and provide advisory information only.
    They do not modify any AWS resources.
    """
    
    def __init__(self, agent_name: str):
        self.agent_name = agent_name
        self.logger = setup_agent_logging(agent_name)
        self._dynamodb = None
        self._s3 = None
        
        # Environment configuration
        self.table_name = os.environ.get('DYNAMODB_TABLE', 'iam-cleanup-inventory')
        self.bucket_name = os.environ.get('S3_BUCKET', 'iam-cleanup-evidence')
    
    @property
    def dynamodb(self):
        """Lazy-load DynamoDB resource."""
        if self._dynamodb is None:
            self._dynamodb = boto3.resource('dynamodb')
        return self._dynamodb
    
    @property
    def s3(self):
        """Lazy-load S3 client."""
        if self._s3 is None:
            self._s3 = boto3.client('s3')
        return self._s3
    
    @property
    def table(self):
        """Get DynamoDB table."""
        return self.dynamodb.Table(self.table_name)
    
    @abstractmethod
    def analyze(self, event: Dict[str, Any]) -> AgentResponse:
        """
        Main analysis method. Must be implemented by each agent.
        
        Args:
            event: Input event with query parameters
            
        Returns:
            AgentResponse with analysis results
        """
        pass
    
    def lambda_handler(self, event: Dict[str, Any], context: Any) -> Dict[str, Any]:
        """
        Lambda handler wrapper for agents.
        
        Args:
            event: Lambda event
            context: Lambda context
            
        Returns:
            API Gateway compatible response
        """
        self.logger.info(f"Agent invoked with event: {json.dumps(event)}")
        
        try:
            response = self.analyze(event)
            
            return {
                'statusCode': 200 if response.success else 500,
                'headers': {'Content-Type': 'application/json'},
                'body': response.to_json()
            }
        
        except Exception as e:
            self.logger.error(f"Agent error: {str(e)}", exc_info=True)
            
            error_response = AgentResponse(
                agent_name=self.agent_name,
                success=False,
                data={'error': str(e)},
                confidence='unknown'
            )
            
            return {
                'statusCode': 500,
                'headers': {'Content-Type': 'application/json'},
                'body': error_response.to_json()
            }
    
    # Common query methods (READ-ONLY)
    
    def get_role(self, account_id: str, role_name: str) -> Optional[Dict[str, Any]]:
        """Get a single role from DynamoDB."""
        try:
            response = self.table.get_item(
                Key={
                    'account_id': account_id,
                    'role_name': role_name
                }
            )
            return response.get('Item')
        except ClientError as e:
            self.logger.error(f"Failed to get role: {e}")
            return None
    
    def query_roles_by_state(self, state: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Query roles by state using GSI."""
        try:
            response = self.table.query(
                IndexName='state-index',
                KeyConditionExpression='#state = :state',
                ExpressionAttributeNames={'#state': 'state'},
                ExpressionAttributeValues={':state': state},
                Limit=limit
            )
            return response.get('Items', [])
        except ClientError as e:
            self.logger.error(f"Failed to query roles by state: {e}")
            return []
    
    def query_roles_by_account(self, account_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Query roles by account using GSI."""
        try:
            response = self.table.query(
                IndexName='account-index',
                KeyConditionExpression='account_id = :account_id',
                ExpressionAttributeValues={':account_id': account_id},
                Limit=limit
            )
            return response.get('Items', [])
        except ClientError as e:
            self.logger.error(f"Failed to query roles by account: {e}")
            return []
    
    def scan_all_roles(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """Scan all roles (use sparingly)."""
        try:
            response = self.table.scan(Limit=limit)
            return response.get('Items', [])
        except ClientError as e:
            self.logger.error(f"Failed to scan roles: {e}")
            return []
    
    def get_evidence(self, account_id: str, role_name: str, evidence_type: str) -> Optional[Dict[str, Any]]:
        """Get evidence from S3."""
        try:
            key = f"{account_id}/{role_name}/{evidence_type}.json"
            response = self.s3.get_object(Bucket=self.bucket_name, Key=key)
            content = response['Body'].read().decode('utf-8')
            return json.loads(content)
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchKey':
                return None
            self.logger.error(f"Failed to get evidence: {e}")
            return None


# Utility functions for agents

def extract_team_from_role_name(role_name: str) -> Optional[str]:
    """
    Extract team name from role naming patterns.
    
    Common patterns:
    - team-service-role
    - ServiceTeamRole
    - role-for-team-service
    """
    patterns = [
        r'^([a-z]+)-[a-z]+-role$',  # team-service-role
        r'^role-for-([a-z]+)-',      # role-for-team-service
        r'^([A-Z][a-z]+)Team',        # TeamNameService
    ]
    
    for pattern in patterns:
        match = re.search(pattern, role_name, re.IGNORECASE)
        if match:
            return match.group(1).lower()
    
    return None


def extract_service_from_role_name(role_name: str) -> Optional[str]:
    """Extract AWS service from role name."""
    aws_services = [
        'lambda', 'ec2', 'ecs', 'eks', 'sagemaker', 'glue',
        'stepfunctions', 'codebuild', 'codepipeline', 'cloudformation',
        'apigateway', 'dynamodb', 's3', 'rds', 'redshift'
    ]
    
    role_lower = role_name.lower()
    for service in aws_services:
        if service in role_lower:
            return service
    
    return None


def calculate_days_since(iso_date: str) -> int:
    """Calculate days since a given ISO date."""
    try:
        dt = datetime.fromisoformat(iso_date.replace('Z', '+00:00'))
        now = datetime.now(timezone.utc)
        return (now - dt).days
    except (ValueError, TypeError):
        return -1


def parse_tags(tags: List[Dict[str, str]]) -> Dict[str, str]:
    """Convert tag list to dictionary."""
    return {tag['Key']: tag['Value'] for tag in tags if 'Key' in tag and 'Value' in tag}
