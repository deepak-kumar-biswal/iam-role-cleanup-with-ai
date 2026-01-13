"""
IAM Role Cleanup Platform - Shared Module

This module provides common utilities for all Lambda functions.
"""

from shared.utils import (
    # Logging
    setup_logging,
    
    # Cross-account
    assume_role,
    get_iam_client,
    get_cfn_client,
    
    # DynamoDB
    InventoryDB,
    
    # S3
    EvidenceStore,
    
    # Configuration
    load_account_config,
    get_quarantine_days,
    
    # Classification
    classify_role,
    
    # Trust Policy
    DENY_ALL_TRUST_POLICY,
    get_deny_all_trust_policy,
    
    # Tags
    get_cleanup_tags,
)

__all__ = [
    'setup_logging',
    'assume_role',
    'get_iam_client',
    'get_cfn_client',
    'InventoryDB',
    'EvidenceStore',
    'load_account_config',
    'get_quarantine_days',
    'classify_role',
    'DENY_ALL_TRUST_POLICY',
    'get_deny_all_trust_policy',
    'get_cleanup_tags',
]
