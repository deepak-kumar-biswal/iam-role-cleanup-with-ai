"""
IAM Role Cleanup Platform - Quarantine Lambda

This Lambda quarantines an IAM role by:
1. Replacing the trust policy with a deny-all policy
2. Tagging the role with quarantine metadata
3. Updating the DynamoDB state to QUARANTINED

The role remains intact but cannot be assumed by anyone.
"""

import os
import json
from datetime import datetime, timezone
from typing import Dict, Any
import boto3
from botocore.exceptions import ClientError

from shared import (
    setup_logging,
    InventoryDB,
    EvidenceStore,
    get_iam_client,
    get_deny_all_trust_policy,
)

logger = setup_logging('quarantine')


def backup_trust_policy(iam_client, role_name: str, evidence_store: EvidenceStore, account_id: str) -> str:
    """Backup the current trust policy before quarantine."""
    try:
        response = iam_client.get_role(RoleName=role_name)
        trust_policy = response['Role'].get('AssumeRolePolicyDocument', {})
        
        # Store the original trust policy
        s3_key = evidence_store.store_evidence(
            account_id=account_id,
            role_name=role_name,
            evidence_type='original-trust-policy',
            data=trust_policy
        )
        
        return s3_key
    
    except ClientError as e:
        logger.error(f"Failed to backup trust policy: {e}")
        raise


def apply_deny_all_policy(iam_client, role_name: str) -> bool:
    """Replace the trust policy with a deny-all policy."""
    try:
        deny_policy = get_deny_all_trust_policy()
        
        iam_client.update_assume_role_policy(
            RoleName=role_name,
            PolicyDocument=json.dumps(deny_policy)
        )
        
        logger.info(f"Applied deny-all trust policy to {role_name}")
        return True
    
    except ClientError as e:
        logger.error(f"Failed to apply deny-all policy: {e}")
        raise


def tag_quarantined_role(iam_client, role_name: str, account_id: str, lane: str) -> bool:
    """Tag the role with quarantine metadata."""
    try:
        quarantine_date = datetime.now(timezone.utc).isoformat()
        
        tags = [
            {'Key': 'iam-cleanup:quarantined', 'Value': 'true'},
            {'Key': 'iam-cleanup:quarantine-date', 'Value': quarantine_date},
            {'Key': 'iam-cleanup:lane', 'Value': lane},
            {'Key': 'iam-cleanup:original-account', 'Value': account_id},
        ]
        
        iam_client.tag_role(RoleName=role_name, Tags=tags)
        logger.info(f"Tagged {role_name} with quarantine metadata")
        return True
    
    except ClientError as e:
        logger.error(f"Failed to tag role: {e}")
        raise


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for role quarantine.
    
    Event parameters:
        role: Role data from classification step
        env: Environment (nprd/prd)
        dry_run: If true, only log actions without executing
    """
    logger.info(f"Quarantine event: {json.dumps(event)}")
    
    role_data = event.get('role', {})
    env = event.get('env')
    dry_run = event.get('dry_run', False)
    
    account_id = role_data.get('account_id')
    role_name = role_data.get('role_name')
    lane = role_data.get('lane', 'A')
    
    if not account_id or not role_name:
        raise ValueError("'account_id' and 'role_name' are required")
    
    # Initialize clients
    iam_client = get_iam_client(account_id)
    evidence_store = EvidenceStore()
    db = InventoryDB()
    
    if dry_run:
        logger.info(f"DRY RUN: Would quarantine {role_name} in {account_id}")
        return {
            'statusCode': 200,
            'dry_run': True,
            'account_id': account_id,
            'role_name': role_name,
            'action': 'quarantine',
            'would_execute': True
        }
    
    # Step 1: Backup current trust policy
    logger.info(f"Backing up trust policy for {role_name}")
    backup_key = backup_trust_policy(iam_client, role_name, evidence_store, account_id)
    
    # Step 2: Apply deny-all policy
    logger.info(f"Applying deny-all policy to {role_name}")
    apply_deny_all_policy(iam_client, role_name)
    
    # Step 3: Tag the role
    logger.info(f"Tagging {role_name} with quarantine metadata")
    tag_quarantined_role(iam_client, role_name, account_id, lane)
    
    # Step 4: Update DynamoDB state
    quarantine_date = datetime.now(timezone.utc).isoformat()
    db.update_state(
        account_id=account_id,
        role_name=role_name,
        new_state='QUARANTINED',
        additional_attrs={
            'quarantined_at': quarantine_date,
            'original_trust_policy_key': backup_key,
            'lane': lane
        }
    )
    
    logger.info(f"Successfully quarantined {role_name} in {account_id}")
    
    return {
        'statusCode': 200,
        'account_id': account_id,
        'role_name': role_name,
        'state': 'QUARANTINED',
        'quarantined_at': quarantine_date,
        'original_trust_policy_key': backup_key,
        'lane': lane
    }
