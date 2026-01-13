"""
IAM Role Cleanup Platform - Snapshot Lambda

This Lambda captures a full snapshot of an IAM role configuration
and stores it in S3 for restore capability.

Snapshot includes:
- Role configuration (GetRole)
- Trust policy (AssumeRolePolicyDocument)
- Inline policies
- Attached managed policies
- Instance profile (if any)
- Restore recipe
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
)

logger = setup_logging('snapshot')


def get_role_config(iam_client, role_name: str) -> Dict[str, Any]:
    """Get role configuration."""
    response = iam_client.get_role(RoleName=role_name)
    role = response['Role']
    
    # Convert datetime objects to strings
    if 'CreateDate' in role:
        role['CreateDate'] = role['CreateDate'].isoformat()
    if 'RoleLastUsed' in role and 'LastUsedDate' in role['RoleLastUsed']:
        role['RoleLastUsed']['LastUsedDate'] = role['RoleLastUsed']['LastUsedDate'].isoformat()
    
    return role


def get_trust_policy(iam_client, role_name: str) -> Dict[str, Any]:
    """Get role trust policy."""
    response = iam_client.get_role(RoleName=role_name)
    return response['Role'].get('AssumeRolePolicyDocument', {})


def get_inline_policies(iam_client, role_name: str) -> Dict[str, Any]:
    """Get all inline policies for a role."""
    policies = {}
    
    try:
        response = iam_client.list_role_policies(RoleName=role_name)
        
        for policy_name in response.get('PolicyNames', []):
            policy_response = iam_client.get_role_policy(
                RoleName=role_name,
                PolicyName=policy_name
            )
            policies[policy_name] = policy_response.get('PolicyDocument', {})
    
    except ClientError as e:
        logger.error(f"Failed to get inline policies for {role_name}: {e}")
    
    return policies


def get_attached_policies(iam_client, role_name: str) -> List[Dict[str, str]]:
    """Get all attached managed policies for a role."""
    policies = []
    
    try:
        response = iam_client.list_attached_role_policies(RoleName=role_name)
        policies = response.get('AttachedPolicies', [])
    
    except ClientError as e:
        logger.error(f"Failed to get attached policies for {role_name}: {e}")
    
    return policies


def get_instance_profile(iam_client, role_name: str) -> Dict[str, Any]:
    """Get instance profile associated with the role."""
    try:
        response = iam_client.list_instance_profiles_for_role(RoleName=role_name)
        profiles = response.get('InstanceProfiles', [])
        
        if profiles:
            profile = profiles[0]
            # Convert datetime
            if 'CreateDate' in profile:
                profile['CreateDate'] = profile['CreateDate'].isoformat()
            return profile
    
    except ClientError as e:
        logger.warning(f"Failed to get instance profile for {role_name}: {e}")
    
    return {}


def get_role_tags(iam_client, role_name: str) -> List[Dict[str, str]]:
    """Get role tags."""
    try:
        response = iam_client.list_role_tags(RoleName=role_name)
        return response.get('Tags', [])
    except ClientError:
        return []


def generate_restore_recipe(
    account_id: str,
    role_config: Dict[str, Any],
    trust_policy: Dict[str, Any],
    inline_policies: Dict[str, Any],
    attached_policies: List[Dict[str, str]],
    instance_profile: Dict[str, Any],
    tags: List[Dict[str, str]]
) -> Dict[str, Any]:
    """Generate a restore recipe for the role."""
    
    role_name = role_config.get('RoleName', '')
    
    recipe = {
        'version': '1.0',
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'account_id': account_id,
        'role_name': role_name,
        'steps': []
    }
    
    # Step 1: Create role
    create_role_params = {
        'RoleName': role_name,
        'AssumeRolePolicyDocument': json.dumps(trust_policy),
        'Description': role_config.get('Description', ''),
        'MaxSessionDuration': role_config.get('MaxSessionDuration', 3600),
    }
    
    if role_config.get('Path') and role_config['Path'] != '/':
        create_role_params['Path'] = role_config['Path']
    
    if role_config.get('PermissionsBoundary'):
        create_role_params['PermissionsBoundary'] = role_config['PermissionsBoundary']['PermissionsBoundaryArn']
    
    recipe['steps'].append({
        'order': 1,
        'action': 'create_role',
        'api': 'iam:CreateRole',
        'parameters': create_role_params
    })
    
    # Step 2: Add inline policies
    for policy_name, policy_doc in inline_policies.items():
        recipe['steps'].append({
            'order': 2,
            'action': 'put_inline_policy',
            'api': 'iam:PutRolePolicy',
            'parameters': {
                'RoleName': role_name,
                'PolicyName': policy_name,
                'PolicyDocument': json.dumps(policy_doc)
            }
        })
    
    # Step 3: Attach managed policies
    for policy in attached_policies:
        recipe['steps'].append({
            'order': 3,
            'action': 'attach_policy',
            'api': 'iam:AttachRolePolicy',
            'parameters': {
                'RoleName': role_name,
                'PolicyArn': policy['PolicyArn']
            }
        })
    
    # Step 4: Add tags
    if tags:
        # Filter out cleanup tags
        restore_tags = [t for t in tags if not t['Key'].startswith('iam-cleanup:')]
        if restore_tags:
            recipe['steps'].append({
                'order': 4,
                'action': 'tag_role',
                'api': 'iam:TagRole',
                'parameters': {
                    'RoleName': role_name,
                    'Tags': restore_tags
                }
            })
    
    # Step 5: Create instance profile (if applicable)
    if instance_profile:
        profile_name = instance_profile.get('InstanceProfileName', '')
        recipe['steps'].append({
            'order': 5,
            'action': 'create_instance_profile',
            'api': 'iam:CreateInstanceProfile',
            'parameters': {
                'InstanceProfileName': profile_name
            }
        })
        recipe['steps'].append({
            'order': 6,
            'action': 'add_role_to_instance_profile',
            'api': 'iam:AddRoleToInstanceProfile',
            'parameters': {
                'InstanceProfileName': profile_name,
                'RoleName': role_name
            }
        })
    
    return recipe


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for role snapshot.
    
    Event parameters:
        role: Role data (account_id, role_name)
        env: Environment (nprd/prd)
    """
    logger.info(f"Snapshot event: {json.dumps(event)}")
    
    role_data = event.get('role', {})
    env = event.get('env')
    
    account_id = role_data.get('account_id')
    role_name = role_data.get('role_name')
    
    if not account_id or not role_name:
        raise ValueError("'account_id' and 'role_name' are required")
    
    # Get IAM client for target account
    iam_client = get_iam_client(account_id)
    
    # Collect all role data
    role_config = get_role_config(iam_client, role_name)
    trust_policy = get_trust_policy(iam_client, role_name)
    inline_policies = get_inline_policies(iam_client, role_name)
    attached_policies = get_attached_policies(iam_client, role_name)
    instance_profile = get_instance_profile(iam_client, role_name)
    tags = get_role_tags(iam_client, role_name)
    
    # Generate restore recipe
    restore_recipe = generate_restore_recipe(
        account_id=account_id,
        role_config=role_config,
        trust_policy=trust_policy,
        inline_policies=inline_policies,
        attached_policies=attached_policies,
        instance_profile=instance_profile,
        tags=tags
    )
    
    # Store evidence in S3
    evidence_store = EvidenceStore()
    
    evidence_store.store_evidence(account_id, role_name, 'role-config', role_config)
    evidence_store.store_evidence(account_id, role_name, 'trust-policy', trust_policy)
    evidence_store.store_evidence(account_id, role_name, 'inline-policies', inline_policies)
    evidence_store.store_evidence(account_id, role_name, 'attached-policies', attached_policies)
    evidence_store.store_evidence(account_id, role_name, 'instance-profile', instance_profile)
    evidence_s3_key = evidence_store.store_evidence(account_id, role_name, 'restore-recipe', restore_recipe)
    
    # Update DynamoDB with evidence location
    db = InventoryDB()
    db.update_state(
        account_id=account_id,
        role_name=role_name,
        new_state=role_data.get('state', 'DISCOVERED'),
        additional_attrs={
            'evidence_s3_key': evidence_s3_key,
            'snapshot_at': datetime.now(timezone.utc).isoformat()
        }
    )
    
    logger.info(f"Snapshot complete for {role_name} in {account_id}")
    
    return {
        'statusCode': 200,
        'account_id': account_id,
        'role_name': role_name,
        'evidence_s3_key': evidence_s3_key,
        'inline_policies_count': len(inline_policies),
        'attached_policies_count': len(attached_policies),
        'has_instance_profile': bool(instance_profile)
    }
