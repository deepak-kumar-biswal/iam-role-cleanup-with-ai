"""
IAM Role Cleanup Platform - Workflow Diagram
Generates a simplified workflow diagram.

Prerequisites:
    pip install diagrams

Usage:
    python workflow.py

Output:
    iam_cleanup_workflow.png
"""

from diagrams import Diagram, Cluster, Edge
from diagrams.aws.compute import Lambda
from diagrams.aws.integration import StepFunctions
from diagrams.aws.database import Dynamodb
from diagrams.aws.storage import S3
from diagrams.aws.security import IAM, IAMAccessAnalyzer
from diagrams.onprem.vcs import Github

graph_attr = {
    "fontsize": "20",
    "bgcolor": "white",
    "pad": "0.5",
    "splines": "spline",
    "nodesep": "1.0",
    "ranksep": "1.5"
}

with Diagram(
    "IAM Cleanup Workflow",
    filename="iam_cleanup_workflow",
    show=False,
    direction="LR",
    graph_attr=graph_attr
):
    
    github = Github("GitHub\nActions")
    
    with Cluster("Control Plane"):
        step_fn = StepFunctions("Step\nFunctions")
        
        with Cluster("Processing"):
            discover = Lambda("Discover")
            classify = Lambda("Classify")
            snapshot = Lambda("Snapshot")
            quarantine = Lambda("Quarantine")
            delete = Lambda("Delete")
        
        dynamodb = Dynamodb("Inventory")
        s3 = S3("Evidence")
        analyzer = IAMAccessAnalyzer("Access\nAnalyzer")
    
    with Cluster("Spoke Account"):
        cross_role = IAM("iam-manager\n-role")
        target_role = IAM("Target\nRole")
    
    # Main flow
    github >> step_fn
    step_fn >> discover >> classify >> snapshot >> quarantine >> delete
    
    # Data connections
    discover >> Edge(style="dashed") >> analyzer
    discover >> Edge(style="dashed") >> dynamodb
    snapshot >> Edge(style="dashed") >> s3
    
    # Cross-account
    quarantine >> Edge(label="Assume", color="orange") >> cross_role
    cross_role >> Edge(color="orange") >> target_role


if __name__ == "__main__":
    print("Workflow diagram generated: iam_cleanup_workflow.png")
