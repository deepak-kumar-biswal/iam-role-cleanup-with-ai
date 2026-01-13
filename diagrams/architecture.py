"""
IAM Role Cleanup Platform - Architecture Diagram
Generates architecture diagram using the 'diagrams' library.

Prerequisites:
    pip install diagrams

Usage:
    python architecture.py

Output:
    iam_cleanup_architecture.png
"""

from diagrams import Diagram, Cluster, Edge
from diagrams.aws.compute import Lambda
from diagrams.aws.integration import StepFunctions, SNS
from diagrams.aws.database import Dynamodb
from diagrams.aws.storage import S3
from diagrams.aws.security import IAM, IAMAccessAnalyzer
from diagrams.aws.management import Cloudwatch, CloudwatchAlarm
from diagrams.aws.general import GenericOfficeBuilding
from diagrams.onprem.vcs import Github
from diagrams.onprem.client import Users
from diagrams.custom import Custom
from diagrams.aws.network import APIGateway
from diagrams.saas.chat import Slack

# Graph attributes for better layout
graph_attr = {
    "fontsize": "24",
    "bgcolor": "white",
    "pad": "0.5",
    "splines": "ortho",
    "nodesep": "0.8",
    "ranksep": "1.2"
}

with Diagram(
    "IAM Role Cleanup Platform",
    filename="iam_cleanup_architecture",
    show=False,
    direction="TB",
    graph_attr=graph_attr
):
    
    # Operators
    operator = Users("Operators")
    github = Github("GitHub Actions")
    
    # Control Plane Account
    with Cluster("Control Plane Account"):
        
        # Orchestration
        with Cluster("Orchestration"):
            step_fn = StepFunctions("Step Functions\nWorkflow")
        
        # Lambda Functions
        with Cluster("Lambda Functions"):
            discovery_lambda = Lambda("Discovery")
            classify_lambda = Lambda("Lane\nClassification")
            cfn_analysis = Lambda("CFN Stack\nAnalysis")
            snapshot_lambda = Lambda("Snapshot")
            quarantine_lambda = Lambda("Quarantine")
            delete_lambda = Lambda("Delete")
            restore_lambda = Lambda("Restore")
        
        # Data Stores
        with Cluster("Data Stores"):
            dynamodb = Dynamodb("iam-cleanup-inventory\n(DynamoDB)")
            s3_evidence = S3("Evidence Bucket\n(S3)")
        
        # IAM Access Analyzer (Central)
        access_analyzer = IAMAccessAnalyzer("IAM Access\nAnalyzer")
        
        # Observability
        with Cluster("Observability"):
            cloudwatch = Cloudwatch("CloudWatch\nMetrics")
            alarms = CloudwatchAlarm("AssumeRole\nFailure Alarms")
            sns = SNS("SNS\nNotifications")
    
    # AI Agent Layer
    with Cluster("AI Agent Layer (Read-Only)"):
        with Cluster("Agents"):
            ownership_agent = Lambda("Ownership\nAgent")
            risk_agent = Lambda("Risk\nAgent")
            query_agent = Lambda("Query\nAgent")
            notification_agent = Lambda("Notification\nAgent")
            reporting_agent = Lambda("Reporting\nAgent")
        
        api_gw = APIGateway("API Gateway")
        slack = Slack("Slack Bot")
    
    # Spoke Accounts
    with Cluster("Spoke Accounts (~50)"):
        with Cluster("Account 1"):
            iam_role_1 = IAM("iam-manager-role")
            unused_roles_1 = IAM("Unused Roles")
        
        with Cluster("Account 2"):
            iam_role_2 = IAM("iam-manager-role")
            unused_roles_2 = IAM("Unused Roles")
        
        with Cluster("Account N..."):
            iam_role_n = IAM("iam-manager-role")
            unused_roles_n = IAM("Unused Roles")
    
    # Flow connections
    
    # Operator triggers
    operator >> Edge(label="Trigger") >> github
    github >> Edge(label="Invoke") >> step_fn
    
    # Step Functions orchestrates Lambdas
    step_fn >> discovery_lambda
    step_fn >> classify_lambda
    step_fn >> cfn_analysis
    step_fn >> snapshot_lambda
    step_fn >> quarantine_lambda
    step_fn >> delete_lambda
    step_fn >> restore_lambda
    
    # Discovery flow
    discovery_lambda >> Edge(label="Query") >> access_analyzer
    discovery_lambda >> Edge(label="Store") >> dynamodb
    
    # Classification
    classify_lambda >> dynamodb
    cfn_analysis >> dynamodb
    
    # Snapshot
    snapshot_lambda >> s3_evidence
    
    # Quarantine/Delete updates
    quarantine_lambda >> dynamodb
    delete_lambda >> dynamodb
    restore_lambda >> s3_evidence
    
    # Cross-account execution
    quarantine_lambda >> Edge(label="Assume") >> iam_role_1
    quarantine_lambda >> Edge(label="Assume") >> iam_role_2
    delete_lambda >> Edge(label="Assume") >> iam_role_n
    
    # Observability
    step_fn >> cloudwatch
    alarms >> sns
    
    # AI Agents
    dynamodb >> ownership_agent
    dynamodb >> risk_agent
    ownership_agent >> dynamodb
    risk_agent >> dynamodb
    
    # Slack integration
    slack >> api_gw >> query_agent
    notification_agent >> slack
    reporting_agent >> slack


if __name__ == "__main__":
    print("Architecture diagram generated: iam_cleanup_architecture.png")
