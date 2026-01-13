# IAM Role Cleanup Platform  
**Approval-Free • Auditable • Restorable • Multi-Account**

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

### Phase 2: AI Agent Layer

14. **Ownership Agent** — Infer team ownership from role metadata + CloudTrail
15. **Risk Agent** — Score roles by permission severity and environment
16. **Notification Agent** — Smart routing to owner channels
17. **Query Agent** — Slack bot for natural language queries
18. **Reporting Agent** — Weekly executive summaries

### Out of Scope (Future)
- Lane D (Terraform) automated deletion
- Integration with internal CMDB/Service Catalog
- Auto-remediation recommendations

---

**This README.md is the authoritative design reference for implementation.**

