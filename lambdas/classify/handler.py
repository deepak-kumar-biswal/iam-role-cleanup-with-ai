"""
IAM Role Cleanup Platform - Classify Lambda

This Lambda classifies IAM roles into lanes (A/B/C/D) based on their
ownership indicators (tags, CloudFormation ownership).
"""

import os
import json
from typing import Dict, Any
import boto3
from botocore.exceptions import ClientError

from shared import (
    setup_logging,
    InventoryDB,
    get_iam_client,
    get_cfn_client,
    classify_role,
)

logger = setup_logging('classify')


def get_cfn_iam_resources(account_id: str) -> Dict[str, str]:
    """
    Get a mapping of IAM role names to their owning CFN stacks.
    
    Returns:
        Dict mapping role_name -> stack_name
    """
    cfn_client = get_cfn_client(account_id)
    role_to_stack = {}
    
    try:
        paginator = cfn_client.get_paginator('list_stacks')
        
        for page in paginator.paginate(StackStatusFilter=[
            'CREATE_COMPLETE', 'UPDATE_COMPLETE', 'UPDATE_ROLLBACK_COMPLETE'
        ]):
            for stack in page.get('StackSummaries', []):
                stack_name = stack['StackName']
                
                try:
                    resources = cfn_client.list_stack_resources(StackName=stack_name)
                    
                    for resource in resources.get('StackResourceSummaries', []):
                        if resource['ResourceType'] == 'AWS::IAM::Role':
                            physical_id = resource.get('PhysicalResourceId', '')
                            if physical_id:
                                # Physical ID is the role name
                                role_to_stack[physical_id] = stack_name
                except ClientError as e:
                    logger.warning(f"Failed to get resources for stack {stack_name}: {e}")
                    continue
    
    except ClientError as e:
        logger.error(f"Failed to list stacks in account {account_id}: {e}")
    
    return role_to_stack


def get_role_details(account_id: str, role_name: str) -> Dict[str, Any]:
    """Get full role details from IAM."""
    iam_client = get_iam_client(account_id)
    
    try:
        response = iam_client.get_role(RoleName=role_name)
        role = response['Role']
        
        # Get tags
        try:
            tags_response = iam_client.list_role_tags(RoleName=role_name)
            role['Tags'] = tags_response.get('Tags', [])
        except ClientError:
            role['Tags'] = []
        
        return role
    
    except ClientError as e:
        logger.error(f"Failed to get role {role_name} in account {account_id}: {e}")
        raise


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for role classification.
    
    Event parameters:
        role: Role data from discovery (account_id, role_name, role_arn)
        env: Environment (nprd/prd)
    """
    logger.info(f"Classify event: {json.dumps(event)}")
    
    role_data = event.get('role', {})
    env = event.get('env')
    
    account_id = role_data.get('account_id')
    role_name = role_data.get('role_name')
    
    if not account_id or not role_name:
        raise ValueError("'account_id' and 'role_name' are required")
    
    # Get full role details
    role = get_role_details(account_id, role_name)
    
    # Get CFN resources for this account
    cfn_resources = get_cfn_iam_resources(account_id)
    
    # Classify the role
    lane = classify_role(role, cfn_resources)
    
    # Get CFN stack name if applicable
    cfn_stack_name = cfn_resources.get(role_name) if lane in ['B', 'C'] else None
    
    # Extract tag values
    tags = {t['Key']: t['Value'] for t in role.get('Tags', [])}
    
    # Update DynamoDB
    db = InventoryDB()
    
    additional_attrs = {
        'lane': lane,
        'cfn_stack_name': cfn_stack_name or '',
        'terraform_hash': tags.get('iam_tf_hash', ''),
        's3_bucket_key': tags.get('S3BucketKey', ''),
    }
    
    # If this is a CFN role, we need to analyze the stack later
    if lane in ['B', 'C'] and cfn_stack_name:
        additional_attrs['needs_cfn_analysis'] = True
    
    db.update_state(
        account_id=account_id,
        role_name=role_name,
        new_state='DISCOVERED',  # Keep state, just update classification
        additional_attrs=additional_attrs
    )
    
    result = {
        'account_id': account_id,
        'role_name': role_name,
        'role_arn': role.get('Arn'),
        'lane': lane,
        'cfn_stack_name': cfn_stack_name,
        'terraform_hash': tags.get('iam_tf_hash'),
        's3_bucket_key': tags.get('S3BucketKey'),
        'env': env,
    }
    
    logger.info(f"Classified role: {json.dumps(result)}")
    
    return {
        'statusCode': 200,
        **result
    }
