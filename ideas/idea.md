# AI-Driven IAM Governance Platform

## Terraform Role Factory + IAM Graph Schema (Neo4j)

------------------------------------------------------------------------

# 1. Overview

This document defines:

1.  Terraform Role Factory Architecture
2.  Policy Template Strategy
3.  Per-Account Deployment Model
4.  IAM Governance Graph Schema (Neo4j-style)
5.  Drift & Risk Modeling
6.  Implementation Roadmap

Designed for: - 1000+ IAM roles - 50 AWS accounts - Naming
convention--driven resource scoping (appid + project + env) -
Terraform-managed IAM - AI-assisted governance (analysis only, not
mutation)

------------------------------------------------------------------------

# 2. Terraform Role Factory Architecture

## 2.1 Design Principles

-   One Terraform root per account (or OU/env)
-   One module invocation per account
-   All roles provisioned via `for_each`
-   Policy templates centralized
-   Deterministic JSON rendering
-   No per-role module file sprawl
-   AI provides recommendations; Terraform enforces

------------------------------------------------------------------------

## 2.2 Repository Structure

iac/ modules/ role_factory/ main.tf variables.tf locals.tf outputs.tf
policy_map.tf trust_map.tf README.md

      templates/
        trust/
          ec2.json.tftpl
          lambda.json.tftpl
          ecs_tasks.json.tftpl
          github_oidc.json.tftpl

        policy_sets/
          logs_write.json.tftpl
          s3_project_rw.json.tftpl
          secrets_project_ro.json.tftpl
          kms_project_decrypt.json.tftpl

live/ accounts/ 111111111111/ main.tf providers.tf versions.tf
variables.tf role_catalog.auto.tfvars.json

------------------------------------------------------------------------

## 2.3 Root Module Example

module "role_factory" { source = "../../../modules/role_factory"

global = { account_id = "111111111111" env = var.env region = var.region
partition = "aws" }

roles = var.roles }

------------------------------------------------------------------------

## 2.4 Roles Variable Schema

roles = { "`<role_key>`{=html}" = { name = string appid = string project
= string env = string role_class = string trust_type = string trust_vars
= map(string) policy_sets = set(string) managed_policy_arns =
set(string) inline_policy_sets = set(string) extra_statements =
list(object) permissions_boundary_arn = string tags = map(string) } }

Stable role key example: appid123:orders:prod:ecs_runtime

------------------------------------------------------------------------

## 2.5 Policy Template Strategy

Policy templates use `templatefile()` with variables:

-   account_id
-   region
-   env
-   appid
-   project
-   partition

Example inside template:

arn:${partition}:s3:::${project}-\${env}-data/\*

------------------------------------------------------------------------

## 2.6 Trust Template Strategy

trust_type maps to template:

-   ec2
-   lambda
-   ecs_tasks
-   github_oidc

------------------------------------------------------------------------

## 2.7 Policy Attachment Patterns

Pattern A (Recommended Initially): - Inline policy per policy_set -
Deterministic JSON - Easier diffing and dedupe detection

Pattern B (Advanced): - Customer-managed policies per policy_set variant

------------------------------------------------------------------------

## 2.8 ABAC Upgrade (Recommended)

Tag roles and resources:

-   appid
-   project
-   env

Use condition-based policies:

"Condition": { "StringEquals": { "aws:ResourceTag/project":
"\${project}" } }

------------------------------------------------------------------------

# 3. IAM Governance Graph Schema (Neo4j)

## 3.1 Node Labels

Account - accountId (unique) - name - env - ou

Role - roleId (unique: accountId:roleName) - roleName - arn - appid -
project - env - roleClass - riskScore

TrustPolicy - trustId (hash) - docHash - type

ManagedPolicy - policyArn (unique) - name - scope

PolicyVersion - versionId (unique) - isDefault

PolicyDoc - policyDocId (hash unique) - docHash - statementCount -
wildcardAction (bool) - wildcardResource (bool)

PolicySet - policySetName (unique) - templatePath

Drift - driftId - type - severity - detectedAt

Scan - scanId - timestamp

------------------------------------------------------------------------

## 3.2 Relationships

(Account)-\[:HAS_ROLE\]-\>(Role) (Role)-\[:TRUSTS\]-\>(TrustPolicy)

(Role)-\[:ATTACHED_MANAGED\]-\>(ManagedPolicy)
(ManagedPolicy)-\[:HAS_VERSION\]-\>(PolicyVersion)
(PolicyVersion)-\[:HAS_DOC\]-\>(PolicyDoc)

(Role)-\[:HAS_INLINE_POLICY\]-\>(PolicyDoc)

(Role)-\[:USES_POLICY_SET\]-\>(PolicySet)
(PolicySet)-\[:RENDERS_TO\]-\>(PolicyDoc)

(Drift)-\[:ON_ROLE\]-\>(Role) (Drift)-\[:EXPECTED\]-\>(PolicyDoc)
(Drift)-\[:ACTUAL\]-\>(PolicyDoc) (Drift)-\[:IN_SCAN\]-\>(Scan)

------------------------------------------------------------------------

# 4. Example Cypher Queries

Duplicate Policies:

MATCH (r:Role)-\[:HAS_INLINE_POLICY\]-\>(d:PolicyDoc) WITH d,
count(DISTINCT r) AS roleCount WHERE roleCount \> 10 RETURN
d.policyDocId, roleCount ORDER BY roleCount DESC;

High-Risk Roles:

MATCH (r:Role)-\[:HAS_INLINE_POLICY\]-\>(d:PolicyDoc) WHERE
d.wildcardAction = true OR d.wildcardResource = true RETURN r.roleName,
r.riskScore;

Drift Detection:

MATCH (dr:Drift)-\[:ON_ROLE\]-\>(r:Role) RETURN dr.type, dr.severity,
r.roleName ORDER BY dr.detectedAt DESC;

------------------------------------------------------------------------

# 5. AI Integration Points

AI must never mutate IAM directly.

AI responsibilities:

-   Policy similarity clustering
-   Role classification
-   Policy template suggestion
-   Risk scoring
-   Drift explanation
-   PR review comments

Terraform remains enforcement layer.

------------------------------------------------------------------------

# 6. Implementation Phases

Phase 1: - Build Role Factory module - Convert top 20 patterns

Phase 2: - Inventory + normalize IAM state - Store PolicyDoc hashes

Phase 3: - Load Neo4j graph - Detect duplicates + wildcards

Phase 4: - Integrate AI clustering + template suggestions

Phase 5: - PR review AI - Risk dashboard

------------------------------------------------------------------------

# 7. Strategic Outcomes

-   Eliminates role file sprawl
-   Standardizes policy logic
-   Enables dedupe at scale
-   Enables risk heatmaps
-   Enables drift automation
-   Enables AI governance without breaking IaC determinism
-   Scales to 10k+ roles
