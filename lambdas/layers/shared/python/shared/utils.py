"""
IAM Role Cleanup Platform - Shared Utilities

This module provides common functionality used across all Lambda functions:
- Cross-account role assumption
- DynamoDB operations
- S3 operations
- Account configuration loading
- Logging setup
"""

import os
import json
import logging
import boto3
from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
from botocore.exceptions import ClientError

# Configure logging
def setup_logging(name: str = __name__) -> logging.Logger:
    """Setup logging with appropriate level from environment."""
    log_level = os.environ.get('LOG_LEVEL', 'INFO').upper()
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, log_level, logging.INFO))
    
    # Remove existing handlers
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
    
    # Add console handler
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    ))
    logger.addHandler(handler)
    
    return logger

logger = setup_logging('shared')


# =============================================================================
# Cross-Account Role Assumption
# =============================================================================

def assume_role(
    account_id: str,
    role_name: str = None,
    session_name: str = 'iam-cleanup',
    duration_seconds: int = 3600
) -> boto3.Session:
    """
    Assume a role in a target account and return a boto3 session.
    
    Args:
        account_id: Target AWS account ID
        role_name: Name of the role to assume (default from env)
        session_name: Session name for CloudTrail
        duration_seconds: Session duration
    
    Returns:
        boto3.Session: Session with assumed role credentials
    """
    role_name = role_name or os.environ.get('CROSS_ACCOUNT_ROLE', 'iam-manager-role')
    role_arn = f'arn:aws:iam::{account_id}:role/{role_name}'
    external_id = f'iam-cleanup-{account_id}'
    
    logger.info(f"Assuming role {role_arn}")
    
    sts_client = boto3.client('sts')
    
    try:
        response = sts_client.assume_role(
            RoleArn=role_arn,
            RoleSessionName=session_name,
            ExternalId=external_id,
            DurationSeconds=duration_seconds
        )
        
        credentials = response['Credentials']
        
        return boto3.Session(
            aws_access_key_id=credentials['AccessKeyId'],
            aws_secret_access_key=credentials['SecretAccessKey'],
            aws_session_token=credentials['SessionToken']
        )
    except ClientError as e:
        logger.error(f"Failed to assume role {role_arn}: {e}")
        raise


def get_iam_client(account_id: str) -> boto3.client:
    """Get an IAM client for a target account."""
    session = assume_role(account_id)
    return session.client('iam')


def get_cfn_client(account_id: str) -> boto3.client:
    """Get a CloudFormation client for a target account."""
    session = assume_role(account_id)
    return session.client('cloudformation')


# =============================================================================
# DynamoDB Operations
# =============================================================================

class InventoryDB:
    """DynamoDB operations for the inventory table."""
    
    def __init__(self, table_name: str = None):
        self.table_name = table_name or os.environ.get('DYNAMODB_TABLE')
        self.dynamodb = boto3.resource('dynamodb')
        self.table = self.dynamodb.Table(self.table_name)
    
    def _make_pk(self, account_id: str, role_name: str) -> str:
        """Generate partition key."""
        return f"ROLE#{account_id}#{role_name}"
    
    def put_role(self, role_data: Dict[str, Any]) -> None:
        """Insert or update a role record."""
        pk = self._make_pk(role_data['account_id'], role_data['role_name'])
        
        item = {
            'pk': pk,
            'sk': 'METADATA',
            **role_data,
            'updated_at': datetime.now(timezone.utc).isoformat()
        }
        
        self.table.put_item(Item=item)
        logger.info(f"Stored role: {pk}")
    
    def get_role(self, account_id: str, role_name: str) -> Optional[Dict[str, Any]]:
        """Get a role by account ID and role name."""
        pk = self._make_pk(account_id, role_name)
        
        response = self.table.get_item(
            Key={'pk': pk, 'sk': 'METADATA'}
        )
        
        return response.get('Item')
    
    def update_state(
        self,
        account_id: str,
        role_name: str,
        new_state: str,
        additional_attrs: Dict[str, Any] = None
    ) -> None:
        """Update role state and optionally other attributes."""
        pk = self._make_pk(account_id, role_name)
        
        update_expr = "SET #state = :state, updated_at = :updated_at"
        expr_names = {'#state': 'state'}
        expr_values = {
            ':state': new_state,
            ':updated_at': datetime.now(timezone.utc).isoformat()
        }
        
        if additional_attrs:
            for key, value in additional_attrs.items():
                update_expr += f", {key} = :{key.replace('.', '_')}"
                expr_values[f":{key.replace('.', '_')}"] = value
        
        self.table.update_item(
            Key={'pk': pk, 'sk': 'METADATA'},
            UpdateExpression=update_expr,
            ExpressionAttributeNames=expr_names,
            ExpressionAttributeValues=expr_values
        )
        
        logger.info(f"Updated state for {pk} to {new_state}")
    
    def query_by_state(
        self,
        state: str,
        env: str = None,
        lane: str = None,
        limit: int = None
    ) -> List[Dict[str, Any]]:
        """Query roles by state."""
        key_condition = "#state = :state"
        expr_names = {'#state': 'state'}
        expr_values = {':state': state}
        
        filter_expr_parts = []
        if env:
            filter_expr_parts.append("env = :env")
            expr_values[':env'] = env
        if lane and lane != 'ALL':
            filter_expr_parts.append("lane = :lane")
            expr_values[':lane'] = lane
        
        query_params = {
            'IndexName': 'state-index',
            'KeyConditionExpression': key_condition,
            'ExpressionAttributeNames': expr_names,
            'ExpressionAttributeValues': expr_values
        }
        
        if filter_expr_parts:
            query_params['FilterExpression'] = ' AND '.join(filter_expr_parts)
        
        if limit:
            query_params['Limit'] = limit
        
        response = self.table.query(**query_params)
        return response.get('Items', [])
    
    def query_by_account(
        self,
        account_id: str,
        state: str = None
    ) -> List[Dict[str, Any]]:
        """Query roles by account ID."""
        key_condition = "account_id = :account_id"
        expr_values = {':account_id': account_id}
        
        if state:
            key_condition += " AND #state = :state"
            expr_values[':state'] = state
            expr_names = {'#state': 'state'}
        else:
            expr_names = None
        
        query_params = {
            'IndexName': 'account-index',
            'KeyConditionExpression': key_condition,
            'ExpressionAttributeValues': expr_values
        }
        
        if expr_names:
            query_params['ExpressionAttributeNames'] = expr_names
        
        response = self.table.query(**query_params)
        return response.get('Items', [])
    
    def query_by_cfn_stack(
        self,
        cfn_stack_name: str,
        account_id: str = None
    ) -> List[Dict[str, Any]]:
        """Query all roles belonging to a CFN stack."""
        key_condition = "cfn_stack_name = :stack_name"
        expr_values = {':stack_name': cfn_stack_name}
        
        if account_id:
            key_condition += " AND account_id = :account_id"
            expr_values[':account_id'] = account_id
        
        response = self.table.query(
            IndexName='cfn-stack-index',
            KeyConditionExpression=key_condition,
            ExpressionAttributeValues=expr_values
        )
        
        return response.get('Items', [])
    
    def get_expired_quarantine(
        self,
        env: str = None,
        lane: str = None,
        limit: int = None
    ) -> List[Dict[str, Any]]:
        """Get roles with expired quarantine period."""
        now = int(datetime.now(timezone.utc).timestamp())
        
        # Query QUARANTINED state with expired quarantine
        key_condition = "#state = :state AND quarantine_expires_at <= :now"
        expr_names = {'#state': 'state'}
        expr_values = {
            ':state': 'QUARANTINED',
            ':now': now
        }
        
        filter_expr_parts = []
        if env:
            filter_expr_parts.append("env = :env")
            expr_values[':env'] = env
        if lane and lane != 'ALL':
            filter_expr_parts.append("lane = :lane")
            expr_values[':lane'] = lane
        
        query_params = {
            'IndexName': 'state-index',
            'KeyConditionExpression': key_condition,
            'ExpressionAttributeNames': expr_names,
            'ExpressionAttributeValues': expr_values
        }
        
        if filter_expr_parts:
            query_params['FilterExpression'] = ' AND '.join(filter_expr_parts)
        
        if limit:
            query_params['Limit'] = limit
        
        response = self.table.query(**query_params)
        return response.get('Items', [])


# =============================================================================
# S3 Evidence Operations
# =============================================================================

class EvidenceStore:
    """S3 operations for the evidence bucket."""
    
    def __init__(self, bucket_name: str = None):
        self.bucket_name = bucket_name or os.environ.get('EVIDENCE_BUCKET')
        self.s3 = boto3.client('s3')
    
    def _make_prefix(self, account_id: str, role_name: str, timestamp: str = None) -> str:
        """Generate S3 prefix for role evidence."""
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        return f"{account_id}/{role_name}/{timestamp}"
    
    def store_evidence(
        self,
        account_id: str,
        role_name: str,
        evidence_type: str,
        data: Dict[str, Any]
    ) -> str:
        """Store evidence JSON in S3."""
        timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        prefix = self._make_prefix(account_id, role_name, timestamp)
        key = f"{prefix}/{evidence_type}.json"
        
        self.s3.put_object(
            Bucket=self.bucket_name,
            Key=key,
            Body=json.dumps(data, indent=2, default=str),
            ContentType='application/json'
        )
        
        logger.info(f"Stored evidence: s3://{self.bucket_name}/{key}")
        return f"s3://{self.bucket_name}/{prefix}"
    
    def get_evidence(
        self,
        account_id: str,
        role_name: str,
        evidence_type: str,
        timestamp: str = None
    ) -> Optional[Dict[str, Any]]:
        """Retrieve evidence JSON from S3."""
        if timestamp:
            prefix = self._make_prefix(account_id, role_name, timestamp)
            key = f"{prefix}/{evidence_type}.json"
        else:
            # Get latest
            prefix = f"{account_id}/{role_name}/"
            response = self.s3.list_objects_v2(
                Bucket=self.bucket_name,
                Prefix=prefix,
                Delimiter='/'
            )
            
            if 'CommonPrefixes' not in response:
                return None
            
            # Get the latest timestamp folder
            folders = sorted([p['Prefix'] for p in response['CommonPrefixes']], reverse=True)
            if not folders:
                return None
            
            key = f"{folders[0]}{evidence_type}.json"
        
        try:
            response = self.s3.get_object(Bucket=self.bucket_name, Key=key)
            return json.loads(response['Body'].read().decode('utf-8'))
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchKey':
                return None
            raise
    
    def get_all_evidence(self, account_id: str, role_name: str, timestamp: str = None) -> Dict[str, Any]:
        """Get all evidence files for a role."""
        evidence = {}
        evidence_types = [
            'role-config',
            'trust-policy',
            'inline-policies',
            'attached-policies',
            'instance-profile',
            'restore-recipe'
        ]
        
        for evidence_type in evidence_types:
            data = self.get_evidence(account_id, role_name, evidence_type, timestamp)
            if data:
                evidence[evidence_type] = data
        
        return evidence


# =============================================================================
# Account Configuration
# =============================================================================

def load_account_config() -> Dict[str, Dict[str, Any]]:
    """
    Load account configuration from YAML files.
    Returns a dict mapping account_id -> {env, name, ...}
    """
    import yaml
    
    config_dir = os.environ.get('CONFIG_DIR', '/var/task/config')
    accounts = {}
    
    for env_file in ['accounts-nprd.yaml', 'accounts-prd.yaml']:
        file_path = os.path.join(config_dir, env_file)
        
        if not os.path.exists(file_path):
            logger.warning(f"Config file not found: {file_path}")
            continue
        
        with open(file_path, 'r') as f:
            config = yaml.safe_load(f)
        
        env = config.get('metadata', {}).get('environment', 'unknown')
        quarantine_days = config.get('metadata', {}).get('quarantine_days', 7)
        
        for account in config.get('accounts', []):
            account_id = account['id']
            
            # Check for duplicate accounts
            if account_id in accounts:
                raise ValueError(
                    f"Account {account_id} appears in multiple config files. "
                    "Each account must appear in exactly one file."
                )
            
            accounts[account_id] = {
                'env': env,
                'name': account.get('name', ''),
                'description': account.get('description', ''),
                'owner': account.get('owner', ''),
                'quarantine_days': quarantine_days
            }
    
    return accounts


def get_quarantine_days(env: str) -> int:
    """Get quarantine duration for an environment."""
    if env == 'prd':
        return int(os.environ.get('PRD_QUARANTINE_DAYS', 30))
    return int(os.environ.get('NPRD_QUARANTINE_DAYS', 7))


# =============================================================================
# Lane Classification
# =============================================================================

def classify_role(role: Dict[str, Any], cfn_resources: Dict[str, str] = None) -> str:
    """
    Classify a role into a lane (A/B/C/D).
    
    Lane D: Terraform automation - has `iam_tf_hash` tag
    Lane C: CFN via automation - has `S3BucketKey` tag
    Lane B: CloudFormation (manual CFN) - owned by CFN stack
    Lane A: Manual / UI-created - none of the above
    """
    tags = {t['Key']: t['Value'] for t in role.get('Tags', [])}
    role_name = role.get('RoleName', '')
    
    # Lane D: Terraform
    if 'iam_tf_hash' in tags:
        return 'D'
    
    # Lane C: CFN automation
    if 'S3BucketKey' in tags:
        return 'C'
    
    # Lane B: CFN manual (check if role is owned by a CFN stack)
    if cfn_resources and role_name in cfn_resources:
        return 'B'
    
    # Check for CFN ownership via resource metadata
    # This requires querying CFN for stack resources
    
    # Lane A: Manual
    return 'A'


# =============================================================================
# Deny-All Trust Policy
# =============================================================================

DENY_ALL_TRUST_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DenyAll",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "sts:AssumeRole"
        }
    ]
}


def get_deny_all_trust_policy() -> str:
    """Get the deny-all trust policy JSON string."""
    return json.dumps(DENY_ALL_TRUST_POLICY)


# =============================================================================
# Cleanup Tags
# =============================================================================

def get_cleanup_tags(state: str, quarantine_date: str = None, expires_at: str = None) -> List[Dict[str, str]]:
    """Get tags to apply for cleanup tracking."""
    tags = [
        {'Key': 'iam-cleanup:state', 'Value': state},
        {'Key': 'iam-cleanup:managed-by', 'Value': 'iam-cleanup-platform'}
    ]
    
    if quarantine_date:
        tags.append({'Key': 'iam-cleanup:quarantine-date', 'Value': quarantine_date})
    
    if expires_at:
        tags.append({'Key': 'iam-cleanup:expires-at', 'Value': expires_at})
    
    return tags
