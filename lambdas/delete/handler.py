"""
IAM Role Cleanup Platform - Delete Lambda

This Lambda permanently deletes an IAM role after quarantine period.

Delete strategies by lane:
- Lane A (Manual): Delete role directly via IAM API
- Lane B (CFN Manual): 
  - DELETE_STACK: Delete CFN stack
  - QUARANTINE_ONLY: Keep quarantined, notify team
- Lane C (CFN Automation):
  - DELETE_STACK: Delete CFN stack
  - QUARANTINE_ONLY: Keep quarantined, notify team
- Lane D (Terraform): Delete role directly, notify for TF state cleanup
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
    get_cfn_client,
    get_sns_client,
)

logger = setup_logging('delete')

SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN', '')


def detach_instance_profiles(iam_client, role_name: str) -> List[str]:
    """Remove role from any instance profiles before deletion."""
    profiles = []
    
    try:
        response = iam_client.list_instance_profiles_for_role(RoleName=role_name)
        
        for profile in response.get('InstanceProfiles', []):
            profile_name = profile['InstanceProfileName']
            iam_client.remove_role_from_instance_profile(
                InstanceProfileName=profile_name,
                RoleName=role_name
            )
            profiles.append(profile_name)
            logger.info(f"Removed {role_name} from instance profile {profile_name}")
    
    except ClientError as e:
        logger.warning(f"Error detaching instance profiles: {e}")
    
    return profiles


def detach_managed_policies(iam_client, role_name: str) -> List[str]:
    """Detach all managed policies from the role."""
    policies = []
    
    try:
        response = iam_client.list_attached_role_policies(RoleName=role_name)
        
        for policy in response.get('AttachedPolicies', []):
            policy_arn = policy['PolicyArn']
            iam_client.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
            policies.append(policy_arn)
            logger.info(f"Detached policy {policy_arn} from {role_name}")
    
    except ClientError as e:
        logger.warning(f"Error detaching managed policies: {e}")
    
    return policies


def delete_inline_policies(iam_client, role_name: str) -> List[str]:
    """Delete all inline policies from the role."""
    policies = []
    
    try:
        response = iam_client.list_role_policies(RoleName=role_name)
        
        for policy_name in response.get('PolicyNames', []):
            iam_client.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
            policies.append(policy_name)
            logger.info(f"Deleted inline policy {policy_name} from {role_name}")
    
    except ClientError as e:
        logger.warning(f"Error deleting inline policies: {e}")
    
    return policies


def delete_role_directly(iam_client, role_name: str) -> bool:
    """Delete an IAM role after removing all dependencies."""
    try:
        # Step 1: Detach from instance profiles
        detach_instance_profiles(iam_client, role_name)
        
        # Step 2: Detach managed policies
        detach_managed_policies(iam_client, role_name)
        
        # Step 3: Delete inline policies
        delete_inline_policies(iam_client, role_name)
        
        # Step 4: Delete the role
        iam_client.delete_role(RoleName=role_name)
        logger.info(f"Successfully deleted role {role_name}")
        return True
    
    except ClientError as e:
        logger.error(f"Failed to delete role {role_name}: {e}")
        raise


def delete_cfn_stack(cfn_client, stack_name: str, account_id: str) -> Dict[str, Any]:
    """Delete a CloudFormation stack."""
    try:
        cfn_client.delete_stack(StackName=stack_name)
        logger.info(f"Initiated stack deletion for {stack_name} in {account_id}")
        
        return {
            'status': 'DELETE_IN_PROGRESS',
            'stack_name': stack_name,
            'message': f"Stack {stack_name} deletion initiated"
        }
    
    except ClientError as e:
        logger.error(f"Failed to delete stack {stack_name}: {e}")
        raise


def send_notification(message: str, subject: str) -> bool:
    """Send SNS notification."""
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN not configured, skipping notification")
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


def handle_quarantine_only(role_data: Dict[str, Any], db: InventoryDB) -> Dict[str, Any]:
    """Handle roles that cannot be deleted (CFN partial unused)."""
    account_id = role_data['account_id']
    role_name = role_data['role_name']
    stack_name = role_data.get('cfn_stack_name', 'unknown')
    
    # Update state to indicate permanent quarantine
    db.update_state(
        account_id=account_id,
        role_name=role_name,
        new_state='QUARANTINE_PERMANENT',
        additional_attrs={
            'quarantine_reason': 'cfn_partial_unused',
            'cfn_stack_name': stack_name,
            'action_required': 'manual_stack_refactoring'
        }
    )
    
    # Send notification
    message = f"""
IAM Role Cleanup - Manual Action Required

Role: {role_name}
Account: {account_id}
CloudFormation Stack: {stack_name}

This role is part of a CloudFormation stack that contains other 
roles that are still in use. The role has been quarantined 
(deny-all trust policy applied) but cannot be deleted automatically.

Required Actions:
1. Review the CloudFormation stack
2. Consider refactoring to separate unused roles
3. Delete or update the stack manually

The role will remain quarantined until manual action is taken.
    """
    
    send_notification(
        message=message,
        subject=f"IAM Cleanup: Manual Action Required - {role_name}"
    )
    
    return {
        'status': 'QUARANTINE_PERMANENT',
        'reason': 'cfn_partial_unused',
        'action_required': 'manual_stack_refactoring'
    }


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for role deletion.
    
    Event parameters:
        role: Role data from quarantine step
        env: Environment (nprd/prd)
        dry_run: If true, only log actions without executing
    """
    logger.info(f"Delete event: {json.dumps(event)}")
    
    role_data = event.get('role', {})
    env = event.get('env')
    dry_run = event.get('dry_run', False)
    
    account_id = role_data.get('account_id')
    role_name = role_data.get('role_name')
    lane = role_data.get('lane', 'A')
    cfn_delete_strategy = role_data.get('cfn_delete_strategy')
    cfn_stack_name = role_data.get('cfn_stack_name')
    
    if not account_id or not role_name:
        raise ValueError("'account_id' and 'role_name' are required")
    
    # Initialize clients
    iam_client = get_iam_client(account_id)
    db = InventoryDB()
    
    if dry_run:
        logger.info(f"DRY RUN: Would delete {role_name} in {account_id} using lane {lane} strategy")
        return {
            'statusCode': 200,
            'dry_run': True,
            'account_id': account_id,
            'role_name': role_name,
            'lane': lane,
            'action': 'delete',
            'would_execute': True
        }
    
    result = {
        'account_id': account_id,
        'role_name': role_name,
        'lane': lane
    }
    
    # Handle deletion based on lane
    if lane == 'A':
        # Lane A: Manual roles - delete directly
        delete_role_directly(iam_client, role_name)
        result['status'] = 'DELETED'
        result['method'] = 'direct_iam_delete'
    
    elif lane in ['B', 'C']:
        # Lane B/C: CFN roles
        if cfn_delete_strategy == 'DELETE_STACK':
            cfn_client = get_cfn_client(account_id)
            stack_result = delete_cfn_stack(cfn_client, cfn_stack_name, account_id)
            result['status'] = 'DELETE_IN_PROGRESS'
            result['method'] = 'cfn_stack_delete'
            result['stack_result'] = stack_result
        
        elif cfn_delete_strategy == 'QUARANTINE_ONLY':
            quarantine_result = handle_quarantine_only(role_data, db)
            result['status'] = quarantine_result['status']
            result['method'] = 'quarantine_only'
            result['action_required'] = quarantine_result['action_required']
        
        else:
            raise ValueError(f"Unknown CFN delete strategy: {cfn_delete_strategy}")
    
    elif lane == 'D':
        # Lane D: Terraform roles - delete directly, notify for state cleanup
        delete_role_directly(iam_client, role_name)
        result['status'] = 'DELETED'
        result['method'] = 'direct_iam_delete'
        
        # Notify about Terraform state cleanup
        message = f"""
IAM Role Cleanup - Terraform State Update Required

Role: {role_name}
Account: {account_id}

This Terraform-managed role has been deleted. Please update 
your Terraform state to reflect this change.

Run: terraform state rm <resource_address>

Or update your Terraform configuration and run terraform plan 
to verify the state is consistent.
        """
        send_notification(
            message=message,
            subject=f"IAM Cleanup: Terraform State Update - {role_name}"
        )
    
    # Update DynamoDB
    db.update_state(
        account_id=account_id,
        role_name=role_name,
        new_state=result['status'],
        additional_attrs={
            'deleted_at': datetime.now(timezone.utc).isoformat(),
            'delete_method': result.get('method')
        }
    )
    
    logger.info(f"Delete complete for {role_name}: {result}")
    
    return {
        'statusCode': 200,
        **result
    }
