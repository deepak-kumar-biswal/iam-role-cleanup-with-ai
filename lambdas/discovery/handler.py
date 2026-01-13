"""
IAM Role Cleanup Platform - Discovery Lambda

This Lambda discovers unused IAM roles from IAM Access Analyzer
and stores them in the DynamoDB inventory.
"""

import os
import json
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional
import boto3
from botocore.exceptions import ClientError

from shared import (
    setup_logging,
    InventoryDB,
    load_account_config,
    assume_role,
)

logger = setup_logging('discovery')


def get_access_analyzer_findings(env: str, account_scope: str) -> List[Dict[str, Any]]:
    """
    Get unused role findings from IAM Access Analyzer.
    
    Args:
        env: Environment filter (nprd/prd)
        account_scope: 'ALL' or comma-separated account IDs
    
    Returns:
        List of unused role findings
    """
    analyzer_client = boto3.client('accessanalyzer')
    
    # Get the analyzer ARN
    analyzers = analyzer_client.list_analyzers(type='ACCOUNT_UNUSED_ACCESS')
    if not analyzers.get('analyzers'):
        logger.warning("No unused access analyzer found")
        return []
    
    analyzer_arn = analyzers['analyzers'][0]['arn']
    logger.info(f"Using analyzer: {analyzer_arn}")
    
    # Load account config to filter by environment
    account_config = load_account_config()
    
    # Filter accounts by environment and scope
    target_accounts = set()
    for account_id, config in account_config.items():
        if config['env'] == env:
            if account_scope == 'ALL' or account_id in account_scope.split(','):
                target_accounts.add(account_id)
    
    logger.info(f"Target accounts for {env}: {target_accounts}")
    
    # Query findings
    findings = []
    paginator = analyzer_client.get_paginator('list_findings_v2')
    
    filter_criteria = {
        'findingType': {
            'eq': ['UnusedIAMRole']
        },
        'status': {
            'eq': ['ACTIVE']
        }
    }
    
    for page in paginator.paginate(analyzerArn=analyzer_arn, filter=filter_criteria):
        for finding in page.get('findings', []):
            # Extract account ID from resource ARN
            resource_arn = finding.get('resource', '')
            account_id = resource_arn.split(':')[4] if ':' in resource_arn else None
            
            if account_id in target_accounts:
                findings.append({
                    'finding_id': finding.get('id'),
                    'resource_arn': resource_arn,
                    'account_id': account_id,
                    'role_name': resource_arn.split('/')[-1] if '/' in resource_arn else '',
                    'finding_type': finding.get('findingType'),
                    'status': finding.get('status'),
                    'created_at': finding.get('createdAt'),
                    'updated_at': finding.get('updatedAt'),
                    'resource_owner_account': finding.get('resourceOwnerAccount'),
                })
    
    logger.info(f"Found {len(findings)} unused role findings")
    return findings


def get_roles_for_quarantine(
    env: str,
    lane: str,
    account_scope: str,
    max_roles: int = None
) -> List[Dict[str, Any]]:
    """Get roles in DISCOVERED state ready for quarantine."""
    db = InventoryDB()
    
    roles = db.query_by_state(
        state='DISCOVERED',
        env=env,
        lane=lane if lane != 'ALL' else None,
        limit=max_roles
    )
    
    # Filter by account scope if not ALL
    if account_scope != 'ALL':
        target_accounts = set(account_scope.split(','))
        roles = [r for r in roles if r.get('account_id') in target_accounts]
    
    logger.info(f"Found {len(roles)} roles for quarantine")
    return roles


def get_roles_for_deletion(
    env: str,
    lane: str,
    account_scope: str,
    max_roles: int = None
) -> List[Dict[str, Any]]:
    """Get roles with expired quarantine ready for deletion."""
    db = InventoryDB()
    
    roles = db.get_expired_quarantine(
        env=env,
        lane=lane if lane != 'ALL' else None,
        limit=max_roles
    )
    
    # Filter by account scope if not ALL
    if account_scope != 'ALL':
        target_accounts = set(account_scope.split(','))
        roles = [r for r in roles if r.get('account_id') in target_accounts]
    
    # Exclude Lane D (Terraform) roles
    roles = [r for r in roles if r.get('lane') != 'D']
    
    logger.info(f"Found {len(roles)} roles for deletion")
    return roles


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for discovery operations.
    
    Event parameters:
        action: 'discover' | 'get_for_quarantine' | 'get_for_deletion'
        env: 'nprd' | 'prd'
        account_scope: 'ALL' or comma-separated account IDs
        lane: 'A' | 'B' | 'C' | 'D' | 'ALL' (for get_for_* actions)
        max_roles: Maximum number of roles to process (optional)
        dry_run: If True, don't store in DynamoDB (optional)
    """
    logger.info(f"Discovery event: {json.dumps(event)}")
    
    action = event.get('action', 'discover')
    env = event.get('env')
    account_scope = event.get('account_scope', 'ALL')
    lane = event.get('lane', 'ALL')
    max_roles = event.get('max_roles')
    dry_run = event.get('dry_run', False)
    
    if not env:
        raise ValueError("'env' parameter is required")
    
    if env not in ['nprd', 'prd']:
        raise ValueError("'env' must be 'nprd' or 'prd'")
    
    if action == 'discover':
        # Discover unused roles from Access Analyzer
        findings = get_access_analyzer_findings(env, account_scope)
        
        if max_roles:
            findings = findings[:max_roles]
        
        if not dry_run:
            # Store findings in DynamoDB
            db = InventoryDB()
            account_config = load_account_config()
            
            for finding in findings:
                account_id = finding['account_id']
                account_info = account_config.get(account_id, {})
                
                role_data = {
                    'account_id': account_id,
                    'role_name': finding['role_name'],
                    'role_arn': finding['resource_arn'],
                    'env': env,
                    'state': 'DISCOVERED',
                    'discovered_at': datetime.now(timezone.utc).isoformat(),
                    'last_used_date': finding.get('updated_at', ''),
                    'account_name': account_info.get('name', ''),
                    'finding_id': finding['finding_id'],
                }
                
                db.put_role(role_data)
        
        return {
            'statusCode': 200,
            'action': 'discover',
            'env': env,
            'roles_found': len(findings),
            'dry_run': dry_run,
            'roles': findings
        }
    
    elif action == 'get_for_quarantine':
        roles = get_roles_for_quarantine(env, lane, account_scope, max_roles)
        
        return {
            'statusCode': 200,
            'action': 'get_for_quarantine',
            'env': env,
            'lane': lane,
            'roles_count': len(roles),
            'roles': roles
        }
    
    elif action == 'get_for_deletion':
        roles = get_roles_for_deletion(env, lane, account_scope, max_roles)
        
        return {
            'statusCode': 200,
            'action': 'get_for_deletion',
            'env': env,
            'lane': lane,
            'roles_count': len(roles),
            'roles': roles
        }
    
    else:
        raise ValueError(f"Unknown action: {action}")
