"""
IAM Role Cleanup Platform - Restore Lambda

This Lambda restores a deleted or quarantined IAM role
from the S3 snapshot.

Restore capabilities:
- Full role recreation from stored configuration
- Trust policy restoration
- Inline and managed policy reattachment
- Instance profile recreation
- Tag restoration
"""

import os
import json
from datetime import datetime, timezone
from typing import Dict, Any, List
import boto3
from botocore.exceptions import ClientError

from shared import (
    setup_logging,
    InventoryDB,
    EvidenceStore,
    get_iam_client,
    get_sns_client,
)

logger = setup_logging('restore')

SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN', '')


def get_restore_recipe(evidence_store: EvidenceStore, account_id: str, role_name: str) -> Dict[str, Any]:
    """Retrieve the restore recipe from S3."""
    recipe = evidence_store.get_evidence(account_id, role_name, 'restore-recipe')
    
    if not recipe:
        raise ValueError(f"No restore recipe found for {role_name} in {account_id}")
    
    return recipe


def execute_create_role(iam_client, params: Dict[str, Any]) -> bool:
    """Execute the create_role step."""
    try:
        iam_client.create_role(
            RoleName=params['RoleName'],
            AssumeRolePolicyDocument=params['AssumeRolePolicyDocument'],
            Description=params.get('Description', ''),
            MaxSessionDuration=params.get('MaxSessionDuration', 3600),
            Path=params.get('Path', '/'),
            PermissionsBoundary=params.get('PermissionsBoundary')
        )
        logger.info(f"Created role {params['RoleName']}")
        return True
    
    except ClientError as e:
        if e.response['Error']['Code'] == 'EntityAlreadyExists':
            logger.warning(f"Role {params['RoleName']} already exists")
            return True
        raise


def execute_put_inline_policy(iam_client, params: Dict[str, Any]) -> bool:
    """Execute the put_inline_policy step."""
    iam_client.put_role_policy(
        RoleName=params['RoleName'],
        PolicyName=params['PolicyName'],
        PolicyDocument=params['PolicyDocument']
    )
    logger.info(f"Added inline policy {params['PolicyName']} to {params['RoleName']}")
    return True


def execute_attach_policy(iam_client, params: Dict[str, Any]) -> bool:
    """Execute the attach_policy step."""
    iam_client.attach_role_policy(
        RoleName=params['RoleName'],
        PolicyArn=params['PolicyArn']
    )
    logger.info(f"Attached policy {params['PolicyArn']} to {params['RoleName']}")
    return True


def execute_tag_role(iam_client, params: Dict[str, Any]) -> bool:
    """Execute the tag_role step."""
    iam_client.tag_role(
        RoleName=params['RoleName'],
        Tags=params['Tags']
    )
    logger.info(f"Tagged role {params['RoleName']}")
    return True


def execute_create_instance_profile(iam_client, params: Dict[str, Any]) -> bool:
    """Execute the create_instance_profile step."""
    try:
        iam_client.create_instance_profile(
            InstanceProfileName=params['InstanceProfileName']
        )
        logger.info(f"Created instance profile {params['InstanceProfileName']}")
        return True
    
    except ClientError as e:
        if e.response['Error']['Code'] == 'EntityAlreadyExists':
            logger.warning(f"Instance profile {params['InstanceProfileName']} already exists")
            return True
        raise


def execute_add_role_to_instance_profile(iam_client, params: Dict[str, Any]) -> bool:
    """Execute the add_role_to_instance_profile step."""
    iam_client.add_role_to_instance_profile(
        InstanceProfileName=params['InstanceProfileName'],
        RoleName=params['RoleName']
    )
    logger.info(f"Added {params['RoleName']} to instance profile {params['InstanceProfileName']}")
    return True


def restore_quarantined_role(iam_client, evidence_store: EvidenceStore, account_id: str, role_name: str) -> bool:
    """Restore trust policy for a quarantined (but not deleted) role."""
    original_policy = evidence_store.get_evidence(account_id, role_name, 'original-trust-policy')
    
    if not original_policy:
        raise ValueError(f"No original trust policy found for {role_name}")
    
    iam_client.update_assume_role_policy(
        RoleName=role_name,
        PolicyDocument=json.dumps(original_policy)
    )
    
    # Remove quarantine tags
    iam_client.untag_role(
        RoleName=role_name,
        TagKeys=[
            'iam-cleanup:quarantined',
            'iam-cleanup:quarantine-date',
            'iam-cleanup:lane',
            'iam-cleanup:original-account'
        ]
    )
    
    logger.info(f"Restored trust policy for quarantined role {role_name}")
    return True


def execute_restore_recipe(iam_client, recipe: Dict[str, Any]) -> Dict[str, Any]:
    """Execute all steps in the restore recipe."""
    results = {
        'success': True,
        'steps_executed': 0,
        'errors': []
    }
    
    # Sort steps by order
    steps = sorted(recipe.get('steps', []), key=lambda x: x.get('order', 0))
    
    action_handlers = {
        'create_role': execute_create_role,
        'put_inline_policy': execute_put_inline_policy,
        'attach_policy': execute_attach_policy,
        'tag_role': execute_tag_role,
        'create_instance_profile': execute_create_instance_profile,
        'add_role_to_instance_profile': execute_add_role_to_instance_profile
    }
    
    for step in steps:
        action = step.get('action')
        params = step.get('parameters', {})
        
        handler = action_handlers.get(action)
        if not handler:
            logger.warning(f"Unknown action: {action}")
            continue
        
        try:
            handler(iam_client, params)
            results['steps_executed'] += 1
        
        except ClientError as e:
            error_msg = f"Step {action} failed: {str(e)}"
            results['errors'].append(error_msg)
            results['success'] = False
            logger.error(error_msg)
    
    return results


def send_notification(message: str, subject: str) -> bool:
    """Send SNS notification."""
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN not configured")
        return False
    
    try:
        sns = get_sns_client()
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Message=message,
            Subject=subject
        )
        return True
    except ClientError as e:
        logger.error(f"Failed to send notification: {e}")
        return False


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for role restoration.
    
    Event parameters:
        account_id: Target AWS account ID
        role_name: Name of the role to restore
        restore_type: 'full' (deleted role) or 'quarantine' (quarantined role)
        env: Environment (nprd/prd)
        dry_run: If true, only log actions without executing
    """
    logger.info(f"Restore event: {json.dumps(event)}")
    
    account_id = event.get('account_id')
    role_name = event.get('role_name')
    restore_type = event.get('restore_type', 'full')
    env = event.get('env')
    dry_run = event.get('dry_run', False)
    
    if not account_id or not role_name:
        raise ValueError("'account_id' and 'role_name' are required")
    
    # Initialize clients
    iam_client = get_iam_client(account_id)
    evidence_store = EvidenceStore()
    db = InventoryDB()
    
    if dry_run:
        # Verify recipe exists
        recipe = get_restore_recipe(evidence_store, account_id, role_name)
        steps_count = len(recipe.get('steps', []))
        
        logger.info(f"DRY RUN: Would restore {role_name} with {steps_count} steps")
        return {
            'statusCode': 200,
            'dry_run': True,
            'account_id': account_id,
            'role_name': role_name,
            'restore_type': restore_type,
            'steps_count': steps_count,
            'would_execute': True
        }
    
    result = {
        'account_id': account_id,
        'role_name': role_name,
        'restore_type': restore_type
    }
    
    if restore_type == 'quarantine':
        # Role still exists, just restore trust policy
        restore_quarantined_role(iam_client, evidence_store, account_id, role_name)
        result['status'] = 'RESTORED'
        result['method'] = 'trust_policy_restore'
    
    else:
        # Full restore from recipe
        recipe = get_restore_recipe(evidence_store, account_id, role_name)
        restore_result = execute_restore_recipe(iam_client, recipe)
        
        result['status'] = 'RESTORED' if restore_result['success'] else 'RESTORE_FAILED'
        result['method'] = 'full_restore'
        result['steps_executed'] = restore_result['steps_executed']
        result['errors'] = restore_result['errors']
    
    # Update DynamoDB
    db.update_state(
        account_id=account_id,
        role_name=role_name,
        new_state=result['status'],
        additional_attrs={
            'restored_at': datetime.now(timezone.utc).isoformat(),
            'restore_method': result['method']
        }
    )
    
    # Send notification
    message = f"""
IAM Role Restored

Role: {role_name}
Account: {account_id}
Restore Type: {restore_type}
Status: {result['status']}

The role has been restored and is now active.
    """
    send_notification(
        message=message,
        subject=f"IAM Cleanup: Role Restored - {role_name}"
    )
    
    logger.info(f"Restore complete for {role_name}: {result}")
    
    return {
        'statusCode': 200,
        **result
    }
