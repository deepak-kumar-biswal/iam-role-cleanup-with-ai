"""
IAM Role Cleanup Platform - CFN Analysis Lambda

This Lambda analyzes CloudFormation stacks to determine the delete strategy
for roles that belong to CFN stacks (Lane B/C).

Strategy:
- DELETE_STACK: All roles in the stack are unused -> delete entire stack
- QUARANTINE_ONLY: Some roles still used -> quarantine only, notify team
"""

import os
import json
from typing import Dict, List, Any
import boto3
from botocore.exceptions import ClientError

from shared import (
    setup_logging,
    InventoryDB,
    get_cfn_client,
)

logger = setup_logging('cfn_analysis')


def get_stack_iam_roles(account_id: str, stack_name: str) -> List[str]:
    """Get all IAM roles created by a CloudFormation stack."""
    cfn_client = get_cfn_client(account_id)
    roles = []
    
    try:
        response = cfn_client.list_stack_resources(StackName=stack_name)
        
        for resource in response.get('StackResourceSummaries', []):
            if resource['ResourceType'] == 'AWS::IAM::Role':
                physical_id = resource.get('PhysicalResourceId', '')
                if physical_id:
                    roles.append(physical_id)
    
    except ClientError as e:
        logger.error(f"Failed to get stack resources for {stack_name}: {e}")
    
    return roles


def determine_delete_strategy(
    stack_roles: List[str],
    unused_roles: List[str]
) -> str:
    """
    Determine the delete strategy for a CFN stack.
    
    Args:
        stack_roles: All IAM roles in the stack
        unused_roles: Roles identified as unused by Access Analyzer
    
    Returns:
        'DELETE_STACK' or 'QUARANTINE_ONLY'
    """
    stack_roles_set = set(stack_roles)
    unused_roles_set = set(unused_roles)
    
    # Check if all stack roles are unused
    used_roles = stack_roles_set - unused_roles_set
    
    if len(used_roles) == 0:
        # All roles are unused -> safe to delete entire stack
        return 'DELETE_STACK'
    else:
        # Some roles are still used -> quarantine only
        return 'QUARANTINE_ONLY'


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for CFN stack analysis.
    
    Event parameters:
        roles: List of classified roles with lane and cfn_stack_name
        env: Environment (nprd/prd)
    """
    logger.info(f"CFN Analysis event: {json.dumps(event)}")
    
    roles = event.get('roles', [])
    env = event.get('env')
    
    if not roles:
        return {
            'statusCode': 200,
            'message': 'No roles to analyze',
            'stacks_analyzed': 0
        }
    
    # Group roles by (account_id, cfn_stack_name)
    stacks_to_analyze = {}
    
    for role in roles:
        # Handle nested role data from Step Functions
        role_data = role.get('role', role)
        
        lane = role_data.get('lane') or role.get('lane')
        cfn_stack_name = role_data.get('cfn_stack_name') or role.get('cfn_stack_name')
        account_id = role_data.get('account_id') or role.get('account_id')
        role_name = role_data.get('role_name') or role.get('role_name')
        
        # Only analyze Lane B and C roles with CFN stacks
        if lane in ['B', 'C'] and cfn_stack_name:
            key = (account_id, cfn_stack_name)
            if key not in stacks_to_analyze:
                stacks_to_analyze[key] = {
                    'account_id': account_id,
                    'stack_name': cfn_stack_name,
                    'unused_roles': []
                }
            stacks_to_analyze[key]['unused_roles'].append(role_name)
    
    logger.info(f"Analyzing {len(stacks_to_analyze)} CFN stacks")
    
    db = InventoryDB()
    analysis_results = []
    
    for (account_id, stack_name), stack_info in stacks_to_analyze.items():
        # Get all roles in the stack
        stack_roles = get_stack_iam_roles(account_id, stack_name)
        
        # Determine delete strategy
        strategy = determine_delete_strategy(
            stack_roles=stack_roles,
            unused_roles=stack_info['unused_roles']
        )
        
        used_roles = set(stack_roles) - set(stack_info['unused_roles'])
        
        result = {
            'account_id': account_id,
            'stack_name': stack_name,
            'total_roles': len(stack_roles),
            'unused_roles': len(stack_info['unused_roles']),
            'used_roles': len(used_roles),
            'strategy': strategy,
            'used_role_names': list(used_roles),
            'unused_role_names': stack_info['unused_roles']
        }
        
        analysis_results.append(result)
        
        # Update DynamoDB for each role in this stack
        for role_name in stack_info['unused_roles']:
            db.update_state(
                account_id=account_id,
                role_name=role_name,
                new_state='DISCOVERED',
                additional_attrs={
                    'cfn_delete_strategy': strategy,
                    'cfn_stack_role_count': len(stack_roles),
                    'cfn_stack_unused_count': len(stack_info['unused_roles']),
                }
            )
        
        logger.info(f"Stack {stack_name} in {account_id}: strategy={strategy}, "
                   f"unused={len(stack_info['unused_roles'])}/{len(stack_roles)}")
    
    return {
        'statusCode': 200,
        'stacks_analyzed': len(analysis_results),
        'results': analysis_results
    }
