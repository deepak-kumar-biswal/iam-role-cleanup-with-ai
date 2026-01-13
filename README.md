# IAM Role Cleanup Platform  
**Approval-Free • Auditable • Restorable • Multi-Account**

[![AWS](https://img.shields.io/badge/AWS-IAM%20Cleanup-orange?logo=amazon-aws)](https://aws.amazon.com/)
[![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python)](https://python.org/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

---

## Quick Links

- [Architecture Diagram](#architecture-diagram)
- [Workflow](#workflow-diagram)
- [Getting Started](#17-next-steps)
- [Design Document](design.md)

---

## 1. Overview

This repository defines the **architecture, design, and operating model** for a **production-grade IAM role cleanup platform**.

The platform safely cleans up **unused IAM roles (unused ≥ 365 days)** across **~50 AWS accounts** using:

- **IAM Access Analyzer** as the authoritative unused-role signal
- **No approval workflows**
- **Strong deterministic guardrails**
- **Environment-based quarantine**
- **Immutable evidence collection**
- **Guaranteed restore capability**

This design is intentionally detailed so you can **use GitHub Copilot in VS Code to implement directly**.

---

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                            OPERATORS                                                    │
│                                     (GitHub Actions Workflow)                                           │
└─────────────────────────────────────────────┬───────────────────────────────────────────────────────────┘
                                              │
                                              ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                      CONTROL PLANE ACCOUNT                                              │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────────────┐ │
│  │                                      STEP FUNCTIONS                                                │ │
│  │                                   (Workflow Orchestration)                                         │ │
│  └────────────────────────────────────────────┬───────────────────────────────────────────────────────┘ │
│                                               │                                                         │
│     ┌─────────────────────────────────────────┼─────────────────────────────────────────┐               │
│     │                                         │                                         │               │
│     ▼                                         ▼                                         ▼               │
│  ┌──────────────────────────────────────────────────────────────────────────────────────────────────┐  │
│  │                                     LAMBDA FUNCTIONS                                             │  │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐     │  │
│  │  │Discovery │ │ Classify │ │CFN Stack │ │ Snapshot │ │Quarantine│ │  Delete  │ │ Restore  │     │  │
│  │  │          │ │  (Lane)  │ │ Analysis │ │          │ │          │ │          │ │          │     │  │
│  │  └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘     │  │
│  └───────┼────────────┼────────────┼────────────┼────────────┼────────────┼────────────┼───────────┘  │
│          │            │            │            │            │            │            │              │
│          ▼            │            │            ▼            │            │            ▼              │
│  ┌───────────────┐    │            │    ┌───────────────┐    │            │    ┌───────────────┐      │
│  │ IAM Access    │    │            │    │ S3 Evidence   │    │            │    │ S3 Evidence   │      │
│  │ Analyzer      │    │            │    │ Bucket        │    │            │    │ (Restore)     │      │
│  └───────────────┘    │            │    └───────────────┘    │            │    └───────────────┘      │
│                       ▼            ▼                         ▼            ▼                           │
│               ┌─────────────────────────────────────────────────────────────────┐                     │
│               │                       DYNAMODB                                  │                     │
│               │                  (iam-cleanup-inventory)                        │                     │
│               │   ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌──────────┐ │                     │
│               │   │ state-index │ │account-index│ │ risk-index  │ │cfn-stack │ │                     │
│               │   └─────────────┘ └─────────────┘ └─────────────┘ └──────────┘ │                     │
│               └─────────────────────────────────────────────────────────────────┘                     │
│                                                                                                       │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────────┐  │
│  │                              AI AGENT LAYER (Read-Only Advisory)                               │  │
│  │  ┌───────────┐ ┌───────────┐ ┌───────────┐ ┌─────────────┐ ┌───────────┐                      │  │
│  │  │ Ownership │ │   Risk    │ │   Query   │ │Notification │ │ Reporting │                      │  │
│  │  │   Agent   │ │   Agent   │ │   Agent   │ │    Agent    │ │   Agent   │                      │  │
│  │  └─────┬─────┘ └─────┬─────┘ └─────┬─────┘ └──────┬──────┘ └─────┬─────┘                      │  │
│  │        │             │             │              │              │                             │  │
│  │        └─────────────┴──────┬──────┴──────────────┴──────────────┘                             │  │
│  │                             ▼                                                                  │  │
│  │                    ┌─────────────────┐                                                         │  │
│  │                    │   Slack Bot     │                                                         │  │
│  │                    └─────────────────┘                                                         │  │
│  └────────────────────────────────────────────────────────────────────────────────────────────────┘  │
│                                                                                                       │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────────┐  │
│  │                                    OBSERVABILITY                                               │  │
│  │            ┌───────────────┐     ┌───────────────┐     ┌───────────────┐                      │  │
│  │            │  CloudWatch   │     │ CloudWatch    │     │     SNS       │                      │  │
│  │            │   Metrics     │     │   Alarms      │     │ Notifications │                      │  │
│  │            └───────────────┘     └───────────────┘     └───────────────┘                      │  │
│  └────────────────────────────────────────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────────────────────────────────────────────────┘
                                              │
                                              │ Assume Role
                                              ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                       SPOKE ACCOUNTS (~50)                                              │
│                                                                                                         │
│  ┌────────────────────┐   ┌────────────────────┐   ┌────────────────────┐   ┌────────────────────┐     │
│  │    Account 1       │   │    Account 2       │   │    Account 3       │   │    Account N       │     │
│  │    (nprd)          │   │    (nprd)          │   │    (prd)           │   │    (prd)           │     │
│  │                    │   │                    │   │                    │   │                    │     │
│  │ ┌────────────────┐ │   │ ┌────────────────┐ │   │ ┌────────────────┐ │   │ ┌────────────────┐ │     │
│  │ │iam-manager-role│ │   │ │iam-manager-role│ │   │ │iam-manager-role│ │   │ │iam-manager-role│ │     │
│  │ └────────────────┘ │   │ └────────────────┘ │   │ └────────────────┘ │   │ └────────────────┘ │     │
│  │                    │   │                    │   │                    │   │                    │     │
│  │ ┌──────┐ ┌──────┐  │   │ ┌──────┐ ┌──────┐  │   │ ┌──────┐ ┌──────┐  │   │ ┌──────┐ ┌──────┐  │     │
│  │ │Role A│ │Role B│  │   │ │Role C│ │Role D│  │   │ │Role E│ │Role F│  │   │ │Role G│ │Role H│  │     │
│  │ │unused│ │unused│  │   │ │unused│ │unused│  │   │ │unused│ │unused│  │   │ │unused│ │unused│  │     │
│  │ └──────┘ └──────┘  │   │ └──────┘ └──────┘  │   │ └──────┘ └──────┘  │   │ └──────┘ └──────┘  │     │
│  └────────────────────┘   └────────────────────┘   └────────────────────┘   └────────────────────┘     │
└─────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Workflow Diagram

```mermaid
flowchart TB
    subgraph Trigger["🎯 Trigger"]
        GH[GitHub Actions]
    end
    
    subgraph Discovery["🔍 Discovery Phase"]
        AA[IAM Access Analyzer]
        DISC[Discovery Lambda]
        CLASS[Lane Classification]
    end
    
    subgraph Analysis["📊 Analysis Phase"]
        CFN_CHECK{CFN Stack<br/>Analysis}
        ALL_UNUSED[All Roles Unused]
        PARTIAL[Some Roles Used]
    end
    
    subgraph Quarantine["🔒 Quarantine Phase"]
        SNAP[Snapshot to S3]
        QUAR[Apply Deny-All<br/>Trust Policy]
        WAIT_NPRD[Wait 7 Days<br/>nprd]
        WAIT_PRD[Wait 30 Days<br/>prd]
    end
    
    subgraph Delete["🗑️ Delete Phase"]
        DEL_ROLE[Delete IAM Role<br/>Lane A]
        DEL_STACK[Delete CFN Stack<br/>Lane B/C]
        NOTIFY[Notify Team<br/>Quarantine Only]
        SKIP[Skip - Inventory Only<br/>Lane D]
    end
    
    subgraph Restore["♻️ Restore"]
        REST[Restore from S3<br/>Snapshot]
    end
    
    GH --> DISC
    AA --> DISC
    DISC --> CLASS
    
    CLASS -->|Lane A| SNAP
    CLASS -->|Lane B/C| CFN_CHECK
    CLASS -->|Lane D| SKIP
    
    CFN_CHECK -->|All unused| ALL_UNUSED
    CFN_CHECK -->|Partial| PARTIAL
    
    ALL_UNUSED --> SNAP
    PARTIAL --> SNAP
    
    SNAP --> QUAR
    QUAR -->|nprd| WAIT_NPRD
    QUAR -->|prd| WAIT_PRD
    
    WAIT_NPRD --> DEL_ROLE
    WAIT_PRD --> DEL_ROLE
    
    ALL_UNUSED -.->|After quarantine| DEL_STACK
    PARTIAL -.->|Team action| NOTIFY
    
    DEL_ROLE --> REST
    DEL_STACK --> REST
```

---

## Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> DISCOVERED: Access Analyzer<br/>identifies unused role
    
    DISCOVERED --> QUARANTINED: Snapshot + Deny-all
    DISCOVERED --> SKIPPED_LANE_D: Terraform role
    
    QUARANTINED --> DELETED: Quarantine expired<br/>(Lane A)
    QUARANTINED --> STACK_DELETED: All CFN roles unused<br/>(Lane B/C)
    QUARANTINED --> QUARANTINE_ONLY: Partial CFN unused<br/>(Lane B/C)
    
    QUARANTINE_ONLY --> DELETED: Team updates CFN
    
    DELETED --> RESTORED: Manual restore
    STACK_DELETED --> RESTORED: Stack recreated
    
    QUARANTINED --> FAILED_DELETE: Error
    DISCOVERED --> FAILED_QUARANTINE: Error
    
    FAILED_DELETE --> [*]: Investigation
    FAILED_QUARANTINE --> [*]: Investigation
    RESTORED --> [*]: Role active
```

---

## Lane Classification

```mermaid
flowchart LR
    ROLE[IAM Role] --> CHECK{Check<br/>Identifiers}
    
    CHECK -->|Has iam_tf_hash tag| D[Lane D<br/>Terraform]
    CHECK -->|Has S3BucketKey tag| C[Lane C<br/>CFN Automation]
    CHECK -->|CFN Stack Owner| B[Lane B<br/>CFN Manual]
    CHECK -->|None of above| A[Lane A<br/>Manual]
    
    D --> INV[Inventory Only]
    C --> STACK_ANALYSIS[CFN Stack Analysis]
    B --> STACK_ANALYSIS
    A --> DIRECT[Direct Quarantine/Delete]
    
    style D fill:#e1bee7
    style C fill:#bbdefb
    style B fill:#c8e6c9
    style A fill:#fff9c4
```

---

## CFN Stack Decision Flow

```mermaid
flowchart TD
    START[CFN Role Identified] --> QUERY[Query all roles<br/>in same stack]
    QUERY --> CHECK{All roles<br/>unused?}
    
    CHECK -->|Yes| SAFE[✅ Safe to delete<br/>entire stack]
    CHECK -->|No| PARTIAL[⚠️ Partial unused]
    
    SAFE --> Q1[Quarantine all roles]
    Q1 --> WAIT1[Wait for expiry]
    WAIT1 --> DEL_STACK[Delete CFN Stack]
    DEL_STACK --> DONE1[STACK_DELETED]
    
    PARTIAL --> Q2[Quarantine unused only]
    Q2 --> NOTIFY[Notify team]
    NOTIFY --> DONE2[QUARANTINE_ONLY]
    DONE2 --> TEAM[Team updates CFN]
    TEAM --> DRIFT_FREE[No CFN drift]
    
    style SAFE fill:#c8e6c9
    style PARTIAL fill:#fff9c4
    style DONE1 fill:#c8e6c9
    style DONE2 fill:#bbdefb
```

---

## 2. Design Goals

### Primary Goals
- Safely delete unused IAM roles **without human approvals**
- Maintain **full auditability**
- Provide **one-command restore** for every deleted role
- Support **Terraform, CloudFormation, and manually created roles**
- Scale across **50+ AWS accounts**
- Be suitable as a **management showcase project**

### Non-Goals
- Replacing IAM Access Analyzer
- Real-time role usage detection
- Ticketing or approval workflows
- Bulk delete without quarantine

---

## 3. Source of Truth

### IAM Access Analyzer
- Roles **not used in the last 365 days** are candidates
- Findings aggregated into a **central control-plane account**
- **Authoritative signal** — all roles identified are processed (no allow/deny lists)

### Account Environment Mapping (GitOps)

Two explicit mapping files define which accounts belong to which environment:

**`accounts-nprd.yaml`**
```yaml
accounts:
  - id: "123456789012"
    name: "dev-workloads"
  - id: "234567890123"
    name: "staging-workloads"
```

**`accounts-prd.yaml`**
```yaml
accounts:
  - id: "345678901234"
    name: "prod-workloads"
  - id: "456789012345"
    name: "prod-data"
```

**Rules:**
- An account **must appear in exactly one file**
- If an account appears in both → **run fails with error**
- If an account is not in either file → **skipped (not processed)**
- Environment determines **quarantine duration**

---

## 4. Role Classification (Lanes)

| Lane | Description | Identifier |
|----|----|----|
| **A** | Manual / UI-created | No CFN ownership, no special tags |
| **B** | CloudFormation (manual CFN) | Role owned by CFN stack |
| **C** | CFN via automation | Tag `S3BucketKey` |
| **D** | Terraform automation | Tag `iam_tf_hash` |

### Classification Rules
- Each role belongs to **exactly one lane** based on its identifiers
- Classification is **mutually exclusive** — no precedence logic needed
- Lane determines the **delete strategy** and **inventory tracking**

---

## 5. Environment-Based Quarantine Policy

| Environment | Quarantine Duration |
|-----------|---------------------|
| **nprd** | **7 days** |
| **prd** | **30 days** |

Quarantine is **mandatory** before deletion.

---

## 6. Safety Model (Approval-Free)

This system has **no approvals** and **no protected role lists**. All roles identified as unused by IAM Access Analyzer are candidates for cleanup.

### Compensating Controls
- **Two-step lifecycle:** Quarantine → Delete (no direct delete)
- **Environment-aware quarantine:** Longer hold for production
- **Immutable evidence:** Full role snapshot before any change
- **Guaranteed restore:** One-command recovery for any deleted role
- **Operator intent:** Explicit CLI flags required for every run

### Live Binding Detection: Not Implemented

**Rationale:**
- IAM Access Analyzer's 365-day unused signal is authoritative
- Binding checks would require scanning many resource types (EC2, Lambda, ECS, EKS, Glue, Step Functions, etc.)
- Adds significant complexity with marginal benefit

**Operational Safeguards Instead:**
- CloudWatch Alarms on `AssumeRole` failures post-quarantine
- SNS notifications when roles enter quarantine
- Restore capability provides rapid recovery if issues occur

---

## 7. Lifecycle States

```
DISCOVERED → QUARANTINED → DELETED
                  ↓
              RESTORED
```

| State | Description |
|-------|-------------|
| `DISCOVERED` | Role identified by Access Analyzer, classified, stored in inventory |
| `QUARANTINED` | Trust policy replaced with deny-all, awaiting expiry |
| `QUARANTINE_ONLY` | CFN role quarantined but not auto-deleted (partial stack) |
| `DELETED` | Role permanently removed from AWS |
| `STACK_DELETED` | Entire CFN stack deleted (all roles unused) |
| `RESTORED` | Role recreated from S3 snapshot |
| `SKIPPED_LANE_D` | Terraform role — recorded but not processed |
| `FAILED_QUARANTINE` | Error during quarantine (requires investigation) |
| `FAILED_DELETE` | Error during deletion (requires investigation) |

---

## 8. Quarantine Implementation

Steps:
1. Snapshot full role configuration to S3
2. Replace trust policy with deny-all
3. Apply cleanup metadata tags

---

## 9. Delete Strategy (Lane-Aware)

| Lane | Condition | Delete Method | Automation |
|------|-----------|---------------|------------|
| **A** (Manual) | — | Direct IAM delete | ✅ Fully automated |
| **B/C** (CFN) | All stack roles unused | Delete entire CFN stack | ✅ Fully automated |
| **B/C** (CFN) | Some stack roles used | **Quarantine only** | ⚠️ Team handoff |
| **D** (Terraform) | — | Out of scope | ❌ Inventory only |

### Lane A (Manual) Handling
- Quarantine → Delete after expiry
- No IaC considerations
- Full automation

### Lane B/C (CloudFormation) Handling

**Problem:** A single CFN stack may create multiple roles. Deleting individual roles causes CFN drift and potential recreation on next stack update.

**Solution: Stack-Level Analysis**

```
┌─────────────────────────────────────────────────────────────┐
│                    CFN STACK ANALYSIS                       │
│                                                             │
│  Stack: my-app-stack                                        │
│  ├── RoleA (unused 400 days) ──► QUARANTINE                │
│  ├── RoleB (unused 380 days) ──► QUARANTINE                │
│  ├── RoleC (used 10 days ago) ─► SKIP (in use)             │
│  └── RoleD (used 5 days ago) ──► SKIP (in use)             │
│                                                             │
│  Result: PARTIAL UNUSED → Quarantine only, notify team     │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                    CFN STACK ANALYSIS                       │
│                                                             │
│  Stack: legacy-batch-stack                                  │
│  ├── BatchRole (unused 500 days) ──► QUARANTINE            │
│  └── LogRole (unused 450 days) ────► QUARANTINE            │
│                                                             │
│  Result: ALL UNUSED → Delete entire CFN stack              │
└─────────────────────────────────────────────────────────────┘
```

**Decision Logic:**

```python
def determine_cfn_delete_strategy(stack_name, account_id):
    # Get all IAM roles created by this stack
    stack_roles = get_roles_by_cfn_stack(stack_name, account_id)
    
    # Check unused status from Access Analyzer
    unused_roles = [r for r in stack_roles if r.unused_days >= 365]
    used_roles = [r for r in stack_roles if r.unused_days < 365]
    
    if len(used_roles) == 0:
        # All roles unused → safe to delete entire stack
        return "DELETE_STACK"
    else:
        # Some roles still used → quarantine only, team must update CFN
        return "QUARANTINE_ONLY"
```

**Workflow by Outcome:**

| Outcome | Actions |
|---------|--------|
| `DELETE_STACK` | 1. Quarantine all roles<br>2. Wait for quarantine expiry<br>3. Delete CFN stack<br>4. Record as `STACK_DELETED` |
| `QUARANTINE_ONLY` | 1. Quarantine unused roles only<br>2. Record as `QUARANTINE_ONLY`<br>3. Notify team via Notification Agent<br>4. Team updates CFN template to remove unused roles |

**Team Notification (QUARANTINE_ONLY):**
```
⚠️ Partial CFN Stack Cleanup Required

Stack: my-app-stack
Account: 123456789012 (prod-workloads)

Unused roles (quarantined):
  • RoleA (unused 400 days)
  • RoleB (unused 380 days)

Active roles (not touched):
  • RoleC (used 10 days ago)
  • RoleD (used 5 days ago)

Action Required:
1. Remove unused roles from your CFN template
2. Deploy updated stack
3. Platform will mark roles as DELETED after stack update

Quarantined roles have deny-all trust policy until resolved.
```

### Lane D (Terraform) Handling
- Roles are **discovered, classified, and recorded** in inventory
- Quarantine and delete are **not performed** by this platform
- Teams must delete via their Terraform pipelines
- Inventory provides the list of Terraform-managed roles requiring cleanup

---

## 10. Restore Capability

- Manual roles restored from snapshots
- IaC roles restored via re-apply
- Restore recipe stored with evidence

---

## 11. Architecture

### Components

| Component | Purpose |
|-----------|---------|
| **Control Plane Account** | Hosts Step Functions, DynamoDB, S3, Lambda |
| **Spoke Accounts (~50)** | Target accounts with IAM roles to clean |
| **Cross-Account Role** | `iam-manager-role` (pre-existing in all accounts) |
| **GitHub Actions** | Triggers Step Functions with operator inputs |

### Trigger Flow
```
GitHub Actions → Step Functions → Lambda → Assume iam-manager-role → Execute in Spoke
```

### DynamoDB Schema

**Table: `iam-cleanup-inventory`**

| Attribute | Type | Description |
|-----------|------|-------------|
| `pk` | String (PK) | `ROLE#<account_id>#<role_name>` |
| `sk` | String (SK) | `METADATA` or `STATE#<timestamp>` |
| `account_id` | String | AWS Account ID |
| `role_name` | String | IAM Role name |
| `role_arn` | String | Full ARN |
| `lane` | String | `A`, `B`, `C`, or `D` |
| `env` | String | `nprd` or `prd` |
| `state` | String | Current lifecycle state |
| `discovered_at` | String | ISO timestamp |
| `quarantined_at` | String | ISO timestamp (if applicable) |
| `quarantine_expires_at` | Number | Epoch seconds |
| `deleted_at` | String | ISO timestamp (if applicable) |
| `evidence_s3_key` | String | S3 path to snapshot |
| `last_used_date` | String | From Access Analyzer |
| `cfn_stack_name` | String | CloudFormation stack (Lane B/C) |
| `cfn_stack_id` | String | CloudFormation stack ARN |
| `cfn_delete_strategy` | String | `DELETE_STACK` or `QUARANTINE_ONLY` |
| `cfn_stack_role_count` | Number | Total roles in CFN stack |
| `cfn_stack_unused_count` | Number | Unused roles in CFN stack |
| `terraform_hash` | String | `iam_tf_hash` tag value (Lane D) |
| `s3_bucket_key` | String | `S3BucketKey` tag value (Lane C) |
| | | |
| **AI Enrichment** | | |
| `owner_team` | String | Inferred team ownership |
| `owner_confidence` | Number | Confidence score (0-1) |
| `owner_contact` | String | Slack channel or email |
| `owner_reasoning` | String | How ownership was determined |
| `risk_score` | Number | Risk score (0-10) |
| `risk_level` | String | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `risk_factors` | List | List of risk indicators |
| `risk_summary` | String | Human-readable risk summary |
| `ai_enriched_at` | String | ISO timestamp of AI processing |

**GSI: `state-index`**
- Partition Key: `state`
- Sort Key: `quarantine_expires_at`
- Use case: Query all roles ready for deletion

**GSI: `account-index`**
- Partition Key: `account_id`
- Sort Key: `state`
- Use case: Query all roles in a specific account

**GSI: `risk-index`**
- Partition Key: `risk_level`
- Sort Key: `quarantine_expires_at`
- Use case: Query high-risk roles approaching deletion

**GSI: `cfn-stack-index`**
- Partition Key: `cfn_stack_name`
- Sort Key: `account_id`
- Use case: Query all roles belonging to a CFN stack (for stack-level analysis)

### S3 Evidence Structure

```
s3://iam-cleanup-evidence-{control-account}/
  └── {account_id}/
      └── {role_name}/
          └── {timestamp}/
              ├── role-config.json       # GetRole response
              ├── trust-policy.json      # AssumeRolePolicyDocument
              ├── inline-policies.json   # All inline policies
              ├── attached-policies.json # Attached managed policy ARNs
              ├── instance-profile.json  # Associated instance profile (if any)
              └── restore-recipe.json    # Commands/steps to restore
```

---

## 12. Operator Interface

### GitHub Actions Workflow

The platform is triggered via GitHub Actions, which invokes Step Functions with operator-provided inputs.

**Workflow Inputs:**

| Input | Required | Description |
|-------|----------|-------------|
| `env` | Yes | `nprd` or `prd` |
| `lane` | Yes | `A`, `B`, `C`, `D`, or `ALL` |
| `action` | Yes | `discover`, `quarantine`, `delete`, `restore` |
| `account_scope` | Yes | `ALL` or comma-separated account IDs |
| `max_roles` | No | Limit number of roles processed (safety) |
| `dry_run` | No | `true` to simulate without changes |
| `role_name` | No | Specific role for `restore` action |

### Example Invocations

**Discover all unused roles in non-prod:**
```yaml
env: nprd
lane: ALL
action: discover
account_scope: ALL
dry_run: true
```

**Quarantine manual roles in specific accounts:**
```yaml
env: nprd
lane: A
action: quarantine
account_scope: "123456789012,234567890123"
max_roles: 10
```

**Delete quarantine-expired roles in production:**
```yaml
env: prd
lane: A
action: delete
account_scope: ALL
```

**Restore a specific role:**
```yaml
env: prd
lane: A
action: restore
account_scope: "123456789012"
role_name: "MyDeletedRole"
```

---

## 13. Security & Audit

- Least-privilege execution roles
- Immutable S3 evidence
- Versioned snapshots
- Deterministic workflows

---

## 14. Observability

- Metrics: discovered, quarantined, deleted, restored
- Dashboards by env/account/lane

---

## 15. AI Agent Layer

An **AI Agent Layer** operates as a **read-only advisory system** that enriches inventory data but **never executes IAM changes**.

### Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        OPERATOR                                 │
│                   (GitHub Actions / Slack)                      │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                     AI AGENT LAYER                              │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌───────────┐ │
│  │ Ownership   │ │ Risk        │ │ Query       │ │ Reporting │ │
│  │ Agent       │ │ Agent       │ │ Agent       │ │ Agent     │ │
│  └─────────────┘ └─────────────┘ └─────────────┘ └───────────┘ │
│         │               │               │               │       │
│         └───────────────┴───────────────┴───────────────┘       │
│                              │                                  │
│                              ▼                                  │
│              ENRICHMENT → DynamoDB (owner, risk, summary)       │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   EXECUTION LAYER                               │
│         Step Functions → Lambda → IAM Operations                │
│              (Deterministic, No AI decisions)                   │
└─────────────────────────────────────────────────────────────────┘
```

### 15.1 Ownership Discovery Agent

**Trigger:** After role enters `DISCOVERED` state

**Inputs:**
- Role name, ARN, tags
- CloudTrail: `CreateRole` event (creator identity)
- Internal CMDB/Service Catalog (if available)

**Process:**
1. Parse role name for patterns (`team-service-role` → team, service)
2. Extract tags: `Owner`, `Team`, `Project`, `Application`
3. Query CloudTrail for creator identity
4. LLM synthesizes findings into owner recommendation

**Output → DynamoDB:**
```json
{
  "owner_team": "platform-engineering",
  "owner_confidence": 0.85,
  "owner_reasoning": "Role name contains 'platform-', created by user@platform-team.com",
  "owner_contact": "#platform-engineering-slack"
}
```

### 15.2 Risk Scoring Agent

**Trigger:** After role enters `DISCOVERED` state

**Inputs:**
- Attached policies (managed + inline)
- Trust policy (who can assume)
- Account environment (nprd/prd)

**Risk Factors Analyzed:**
- `*` wildcard actions
- High-privilege services: `iam:*`, `sts:*`, `organizations:*`
- Destructive actions: `s3:DeleteBucket`, `ec2:TerminateInstances`
- Cross-account trust relationships
- Production environment weight

**Output → DynamoDB:**
```json
{
  "risk_score": 8.5,
  "risk_level": "HIGH",
  "risk_factors": [
    "Has iam:* permissions",
    "Can be assumed cross-account",
    "Production environment"
  ],
  "risk_summary": "High-privilege role with IAM admin access. Cross-account trust configured."
}
```

### 15.3 Query Agent (Conversational Interface)

**Interface:** Slack bot or CLI

**Example Queries:**
```
User: "What roles are being deleted in prod this week?"
Agent: "12 roles scheduled for deletion in prd:
        - 3 high-risk (review recommended)
        - 9 low-risk
        Highest risk: AdminLegacyRole (score 9.2)"

User: "Who owns DataPipelineRole in account 123456789012?"
Agent: "Likely owner: data-engineering (85% confidence)
        Created by jane.doe@data-team.com on 2023-01-15"

User: "Why was MyServiceRole deleted?"
Agent: "Deleted on 2026-01-10:
        - Unused for 412 days
        - Quarantined 2025-12-11
        - No activity during quarantine
        - Evidence: s3://bucket/123.../MyServiceRole/..."
```

### 15.4 Notification Agent

**Trigger:** State transitions (`QUARANTINED`, `DELETED`)

**Capabilities:**
- Route to correct Slack channel based on `owner_team`
- Batch notifications (avoid spam)
- Include risk context and restore instructions
- Escalate high-risk deletions

**Example Notification:**
```
🔒 IAM Role Quarantined in Production

Role: AdminLegacyRole
Account: 123456789012 (prod-workloads)
Risk: HIGH (8.5/10)
Owner: platform-engineering (inferred)
Quarantine expires: 2026-02-11

⚠️ This role has iam:* permissions.

Restore if needed:
> /iam-cleanup restore --role AdminLegacyRole --account 123456789012
```

### 15.5 Reporting Agent

**Trigger:** Weekly schedule or on-demand

**Example Executive Report:**
```markdown
## IAM Cleanup Weekly Report (Jan 5-12, 2026)

### Summary
| Metric           | Count |
|------------------|-------|
| Roles Discovered | 47    |
| Roles Quarantined| 23    |
| Roles Deleted    | 18    |
| Roles Restored   | 1     |

### Risk Reduction
- High-risk roles removed: 4
- Policy statements cleaned: 847

### By Environment
| Env  | Discovered | Deleted |
|------|------------|---------|
| nprd | 31         | 15      |
| prd  | 16         | 3       |

### Attention Required
- 2 Terraform roles (Lane D) awaiting manual cleanup
- 1 restore requested by data-engineering
```

### 15.6 Technology Stack

| Component | Technology |
|-----------|------------|
| LLM Backend | Amazon Bedrock (Claude) |
| Agent Framework | LangChain or Bedrock Agents |
| Agent Trigger | Lambda (post-Discovery) |
| Conversational UI | Slack bot via API Gateway |
| Reporting | Scheduled Lambda → S3 → Slack |

### 15.7 Safety Guardrails

- AI agents have **read-only** access to IAM
- Agents can **write enrichment data** to DynamoDB only
- All **IAM mutations** go through deterministic Step Functions
- Agent recommendations are **advisory**, never auto-executed

---

## 16. Why This Is Production-Grade

- No approvals but strong safety
- Environment-aware risk handling
- Full audit and restore
- Multi-account scale

---

## 17. Next Steps

### Phase 1: Core Platform

1. **Account mapping files** — Create `accounts-nprd.yaml` and `accounts-prd.yaml`
2. **DynamoDB table** — Deploy inventory table with GSIs
3. **S3 evidence bucket** — Create with versioning and lifecycle rules
4. **Lane classification Lambda** — Determine lane for each role
5. **Discovery Lambda** — Query Access Analyzer, classify, store in DynamoDB
6. **CFN Stack Analysis Lambda** — Determine delete strategy for CFN roles
7. **Snapshot Lambda** — Capture full role config to S3
8. **Quarantine Lambda** — Apply deny-all trust policy, tag role
9. **Delete Lambda** — Remove role (Lane A) or CFN stack (Lane B/C if all unused)
10. **Restore Lambda** — Recreate role from S3 snapshot
11. **Step Functions workflow** — Orchestrate the above
12. **GitHub Actions workflow** — Trigger Step Functions with inputs
13. **CloudWatch Alarms** — Monitor `AssumeRole` failures
14. **SNS Notifications** — Alert on quarantine/delete events

### Phase 2: AI Agent Layer ✅

14. **Ownership Agent** — Infer team ownership from role metadata, tags, CFN stacks, naming patterns
15. **Risk Agent** — Score roles by usage recency, policy complexity, environment, cross-account access
16. **Notification Agent** — Smart contextual notifications with team routing
17. **Query Agent** — Natural language queries about roles and cleanup status
18. **Reporting Agent** — Executive summaries, trends, compliance reports

### Out of Scope (Future)
- Lane D (Terraform) automated deletion
- Integration with internal CMDB/Service Catalog
- Auto-remediation recommendations

---

## 18. Project Structure

```
iam-cleanup/
├── README.md                          # This file - project overview & diagrams
├── design.md                          # Detailed design document
├── Makefile                           # Build and deployment commands
├── requirements-dev.txt               # Development dependencies
│
├── config/
│   ├── accounts-nprd.yaml             # Non-production account mapping
│   └── accounts-prd.yaml              # Production account mapping
│
├── diagrams/
│   ├── README.md                      # Diagram generation instructions
│   ├── architecture.py                # Full architecture diagram (diagrams-as-code)
│   └── workflow.py                    # Workflow diagram (diagrams-as-code)
│
├── infrastructure/
│   └── cloudformation/                # Control plane infrastructure (nested stacks)
│       ├── main.yaml                  # Parent stack - orchestrates all resources
│       ├── storage.yaml               # DynamoDB + S3 bucket
│       ├── iam.yaml                   # IAM roles + OIDC for GitHub Actions
│       ├── notifications.yaml         # SNS topics and subscriptions
│       ├── lambda.yaml                # Lambda functions configuration
│       ├── stepfunctions.yaml         # Step Functions workflow definition
│       ├── agents.yaml                # AI Agents infrastructure
│       └── spoke-role.yaml            # Cross-account iam-manager-role template
│
├── lambdas/
│   ├── layers/
│   │   └── shared/                    # Shared Lambda layer
│   │       ├── requirements.txt
│   │       └── python/
│   │           └── shared/
│   │               ├── __init__.py
│   │               └── utils.py       # Common utilities (assume_role, InventoryDB, etc.)
│   ├── discovery/                     # Discover unused roles from Access Analyzer
│   │   ├── handler.py
│   │   └── requirements.txt
│   ├── classify/                      # Classify roles into lanes A/B/C/D
│   │   ├── handler.py
│   │   └── requirements.txt
│   ├── cfn_analysis/                  # Analyze CFN stacks for delete strategy
│   │   ├── handler.py
│   │   └── requirements.txt
│   ├── snapshot/                      # Capture full role config to S3
│   │   ├── handler.py
│   │   └── requirements.txt
│   ├── quarantine/                    # Apply deny-all trust policy
│   │   ├── handler.py
│   │   └── requirements.txt
│   ├── delete/                        # Delete roles or CFN stacks
│   │   ├── handler.py
│   │   └── requirements.txt
│   ├── restore/                       # Restore roles from S3 snapshot
│   │   ├── handler.py
│   │   └── requirements.txt
│   └── notifier/                      # SNS notifications at workflow stages
│       ├── handler.py
│       └── requirements.txt
│
├── agents/                            # AI Agents (Read-Only Advisory)
│   ├── __init__.py                    # Package init
│   ├── base.py                        # Base agent class and utilities
│   ├── ownership/                     # Identifies role owners
│   │   ├── __init__.py
│   │   └── handler.py
│   ├── risk/                          # Assesses deletion risk
│   │   ├── __init__.py
│   │   └── handler.py
│   ├── query/                         # Natural language queries
│   │   ├── __init__.py
│   │   └── handler.py
│   ├── notification/                  # Smart contextual notifications
│   │   ├── __init__.py
│   │   └── handler.py
│   └── reporting/                     # Reports and dashboards
│       ├── __init__.py
│       └── handler.py
│
├── scripts/
│   └── build.sh                       # Build and package Lambda functions
│
├── .github/
│   └── workflows/
│       └── iam-cleanup.yml            # GitHub Actions workflow
│
└── tests/                             # Unit and integration tests (TODO)
    ├── unit/
    └── integration/
```

---

## 19. AI Agents

The AI Agent Layer provides intelligent, **read-only advisory** capabilities for the cleanup platform.

### Agent Overview

| Agent | Purpose | Key Features |
|-------|---------|--------------|
| **Ownership** | Identifies role owners | Tags, CFN stacks, naming patterns, trust policy analysis |
| **Risk** | Assesses deletion risk | Usage recency, policy complexity, environment detection |
| **Query** | Natural language interface | Status queries, search, analysis, history |
| **Notification** | Smart notifications | Context-rich messages, team routing, urgency levels |
| **Reporting** | Reports & dashboards | Executive summaries, trends, compliance metrics |

### Example Usage

#### Ownership Agent
```json
{
  "account_id": "123456789012",
  "role_name": "my-unused-role"
}
```

Response:
```json
{
  "primary_owner": "platform-team",
  "confidence": "high",
  "signals": [
    {"source": "tags", "owner": "platform-team", "confidence": "high"},
    {"source": "role_name", "owner": "platform", "confidence": "low"}
  ]
}
```

#### Query Agent
```json
{
  "query": "How many roles are quarantined in Lane A?"
}
```

#### Risk Agent
```json
{
  "account_id": "123456789012",
  "role_name": "critical-service-role",
  "include_evidence": true
}
```

Response:
```json
{
  "risk_level": "high",
  "risk_score": 72,
  "risk_factors": [
    {"name": "service_criticality", "score": 80, "reason": "Role name indicates critical service"}
  ],
  "recommendations": ["Extended verification recommended"]
}
```

#### Reporting Agent
```json
{
  "report_type": "executive",
  "env": "nprd",
  "format": "markdown"
}
```

### API Endpoints

All agents are exposed via API Gateway at:
```
https://{api-id}.execute-api.{region}.amazonaws.com/{env}/agents/
```

| Endpoint | Method | Agent |
|----------|--------|-------|
| `/agents/ownership` | POST | Ownership Agent |
| `/agents/risk` | POST | Risk Agent |
| `/agents/query` | POST | Query Agent |
| `/agents/report` | POST | Reporting Agent |

---

## 20. Prerequisites

### AWS Requirements
- Control plane account with Step Functions, Lambda, DynamoDB, S3
- IAM Access Analyzer configured with delegated admin
- `iam-manager-role` deployed in all spoke accounts (~50)
- Cross-account trust from spoke accounts to control plane

### Development Requirements
```bash
# Python 3.11+
python --version

# AWS CLI configured
aws sts get-caller-identity

# Install development dependencies
pip install -r requirements-dev.txt

# Diagrams library (for architecture diagrams)
pip install diagrams
```

### Permissions Required
| Component | Permissions |
|-----------|-------------|
| Control Plane Lambda | `iam:*`, `sts:AssumeRole`, `dynamodb:*`, `s3:*`, `cloudformation:*` |
| Spoke `iam-manager-role` | `iam:*`, `cloudformation:DeleteStack`, `cloudformation:DescribeStacks` |
| AI Agents | Read-only: `dynamodb:Query`, `dynamodb:Scan`, `s3:GetObject` |

---

## 20. Quick Start

### 1. Generate Architecture Diagrams
```bash
cd diagrams
pip install diagrams
python architecture.py
python workflow.py
```

### 2. Build Lambda Packages
```bash
# Build all Lambda functions and shared layer
make build

# Or use the build script directly
./scripts/build.sh all
```

### 3. Deploy to S3
```bash
# Upload artifacts to S3 (update bucket name)
S3_BUCKET=your-deployment-bucket make upload
```

### 4. Deploy CloudFormation Stack
```bash
# Deploy to non-production
aws cloudformation deploy \
  --template-file dist/cloudformation/main.yaml \
  --stack-name iam-cleanup-nprd \
  --parameter-overrides \
    Environment=nprd \
    S3DeploymentBucket=your-deployment-bucket \
    NotificationEmail=team@example.com \
    GitHubOrg=your-org \
    GitHubRepo=iam-cleanup \
  --capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
  --region us-east-1
```

### 5. Deploy Spoke Role
Deploy `infrastructure/cloudformation/spoke-role.yaml` to each spoke account as a StackSet or individually:

```bash
aws cloudformation deploy \
  --template-file infrastructure/cloudformation/spoke-role.yaml \
  --stack-name iam-manager-role \
  --parameter-overrides ControlPlaneAccountId=123456789012 \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1
```

### 6. Trigger Cleanup Workflow
```bash
# Via GitHub Actions UI or CLI:
gh workflow run iam-cleanup.yml \
  -f env=nprd \
  -f lane=all \
  -f action=discover \
  -f account_scope=all \
  -f dry_run=true
```

---

## 21. Makefile Commands

```bash
make help          # Show available commands
make clean         # Clean build artifacts
make build         # Build all Lambda packages and layer
make test          # Run unit tests
make lint          # Run linting checks
make format        # Format Python code
make validate-cfn  # Validate CloudFormation templates
make deploy-nprd   # Deploy to non-production
make deploy-prd    # Deploy to production
make diagrams      # Generate architecture diagrams
```

---

**This README.md is the authoritative design reference for implementation.**
