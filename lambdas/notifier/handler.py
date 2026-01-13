"""
IAM Role Cleanup Platform - Notifier Lambda

This Lambda sends notifications at key workflow stages:
- Quarantine started
- Quarantine ending soon (reminder)
- Deletion complete
- Restore complete
- Errors and failures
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
)

logger = setup_logging('notifier')

SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN', '')


def get_sns_client():
    """Get SNS client."""
    return boto3.client('sns')


def format_role_summary(roles: List[Dict[str, Any]]) -> str:
    """Format a summary of roles for notification."""
    if not roles:
        return "No roles"
    
    lines = []
    for role in roles[:20]:  # Limit to 20 roles per notification
        account = role.get('account_id', 'unknown')
        name = role.get('role_name', 'unknown')
        lane = role.get('lane', 'unknown')
        lines.append(f"  - {name} ({account}) [Lane {lane}]")
    
    if len(roles) > 20:
        lines.append(f"  ... and {len(roles) - 20} more roles")
    
    return '\n'.join(lines)


def send_quarantine_notification(roles: List[Dict[str, Any]], env: str) -> Dict[str, Any]:
    """Send notification when roles are quarantined."""
    count = len(roles)
    
    subject = f"IAM Cleanup: {count} Role(s) Quarantined [{env.upper()}]"
    
    message = f"""
IAM Role Cleanup - Quarantine Notification

Environment: {env.upper()}
Timestamp: {datetime.now(timezone.utc).isoformat()}
Roles Quarantined: {count}

The following roles have been quarantined (deny-all trust policy applied):

{format_role_summary(roles)}

These roles will be permanently deleted after the quarantine period:
- NPRD: 7 days
- PRD: 30 days

If any of these roles are needed, please initiate a restore before the 
quarantine period expires.

To restore a role:
1. Run the restore workflow with the role name
2. The original trust policy will be restored

---
IAM Role Cleanup Platform
    """
    
    return send_sns_message(subject, message)


def send_deletion_notification(roles: List[Dict[str, Any]], env: str) -> Dict[str, Any]:
    """Send notification when roles are deleted."""
    count = len(roles)
    
    subject = f"IAM Cleanup: {count} Role(s) Deleted [{env.upper()}]"
    
    message = f"""
IAM Role Cleanup - Deletion Notification

Environment: {env.upper()}
Timestamp: {datetime.now(timezone.utc).isoformat()}
Roles Deleted: {count}

The following roles have been permanently deleted:

{format_role_summary(roles)}

These roles have completed their quarantine period without any 
restoration requests.

Role configurations and policies have been archived in S3 for 
compliance and audit purposes. If needed, roles can still be 
restored from the archive.

---
IAM Role Cleanup Platform
    """
    
    return send_sns_message(subject, message)


def send_expiry_reminder(roles: List[Dict[str, Any]], env: str, days_remaining: int) -> Dict[str, Any]:
    """Send reminder notification before quarantine expires."""
    count = len(roles)
    
    subject = f"IAM Cleanup: {count} Role(s) Expiring in {days_remaining} Days [{env.upper()}]"
    
    message = f"""
IAM Role Cleanup - Expiry Reminder

Environment: {env.upper()}
Timestamp: {datetime.now(timezone.utc).isoformat()}
Roles Expiring: {count}
Days Until Deletion: {days_remaining}

The following roles will be permanently deleted in {days_remaining} days:

{format_role_summary(roles)}

This is a reminder that these quarantined roles will be permanently 
deleted unless a restore is initiated.

To prevent deletion:
1. Review the roles above
2. Initiate a restore for any roles that are still needed
3. No action is required if the roles should be deleted

---
IAM Role Cleanup Platform
    """
    
    return send_sns_message(subject, message)


def send_error_notification(error: str, context: Dict[str, Any], env: str) -> Dict[str, Any]:
    """Send notification for workflow errors."""
    subject = f"IAM Cleanup: Error Occurred [{env.upper()}]"
    
    message = f"""
IAM Role Cleanup - Error Notification

Environment: {env.upper()}
Timestamp: {datetime.now(timezone.utc).isoformat()}

An error occurred during the IAM cleanup workflow:

Error: {error}

Context:
{json.dumps(context, indent=2, default=str)}

Please investigate and take corrective action if necessary.

---
IAM Role Cleanup Platform
    """
    
    return send_sns_message(subject, message)


def send_summary_notification(summary: Dict[str, Any], env: str) -> Dict[str, Any]:
    """Send workflow summary notification."""
    subject = f"IAM Cleanup: Workflow Summary [{env.upper()}]"
    
    message = f"""
IAM Role Cleanup - Workflow Summary

Environment: {env.upper()}
Timestamp: {datetime.now(timezone.utc).isoformat()}
Workflow: {summary.get('workflow', 'unknown')}

Summary:
- Total Roles Processed: {summary.get('total_roles', 0)}
- Roles Discovered: {summary.get('discovered', 0)}
- Roles Quarantined: {summary.get('quarantined', 0)}
- Roles Deleted: {summary.get('deleted', 0)}
- Roles Skipped: {summary.get('skipped', 0)}
- Errors: {summary.get('errors', 0)}

Lane Breakdown:
- Lane A (Manual): {summary.get('lane_a', 0)}
- Lane B (CFN Manual): {summary.get('lane_b', 0)}
- Lane C (CFN Automation): {summary.get('lane_c', 0)}
- Lane D (Terraform): {summary.get('lane_d', 0)}

Duration: {summary.get('duration', 'N/A')}

---
IAM Role Cleanup Platform
    """
    
    return send_sns_message(subject, message)


def send_sns_message(subject: str, message: str) -> Dict[str, Any]:
    """Send message to SNS topic."""
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN not configured")
        return {'success': False, 'error': 'SNS_TOPIC_ARN not configured'}
    
    try:
        sns = get_sns_client()
        response = sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Message=message,
            Subject=subject[:100]  # SNS subject limit
        )
        
        logger.info(f"Sent notification: {subject}")
        return {
            'success': True,
            'message_id': response.get('MessageId')
        }
    
    except ClientError as e:
        logger.error(f"Failed to send notification: {e}")
        return {
            'success': False,
            'error': str(e)
        }


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for notifications.
    
    Event parameters:
        notification_type: Type of notification (quarantine, delete, reminder, error, summary)
        roles: List of roles (for quarantine, delete, reminder)
        error: Error message (for error notifications)
        summary: Summary data (for summary notifications)
        context: Additional context
        env: Environment (nprd/prd)
    """
    logger.info(f"Notifier event: {json.dumps(event)}")
    
    notification_type = event.get('notification_type')
    env = event.get('env', 'unknown')
    roles = event.get('roles', [])
    
    if not notification_type:
        raise ValueError("'notification_type' is required")
    
    result = {
        'notification_type': notification_type,
        'env': env
    }
    
    if notification_type == 'quarantine':
        send_result = send_quarantine_notification(roles, env)
    
    elif notification_type == 'delete':
        send_result = send_deletion_notification(roles, env)
    
    elif notification_type == 'reminder':
        days_remaining = event.get('days_remaining', 1)
        send_result = send_expiry_reminder(roles, env, days_remaining)
    
    elif notification_type == 'error':
        error = event.get('error', 'Unknown error')
        error_context = event.get('context', {})
        send_result = send_error_notification(error, error_context, env)
    
    elif notification_type == 'summary':
        summary = event.get('summary', {})
        send_result = send_summary_notification(summary, env)
    
    else:
        raise ValueError(f"Unknown notification type: {notification_type}")
    
    result.update(send_result)
    
    return {
        'statusCode': 200 if send_result.get('success') else 500,
        **result
    }
