#!/bin/bash
# IAM Role Cleanup Platform - Build and Package Script
#
# This script builds Lambda deployment packages and prepares
# CloudFormation templates for deployment.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$PROJECT_ROOT/build"
DIST_DIR="$PROJECT_ROOT/dist"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Clean previous builds
clean() {
    log_info "Cleaning previous builds..."
    rm -rf "$BUILD_DIR" "$DIST_DIR"
    mkdir -p "$BUILD_DIR" "$DIST_DIR"
}

# Build shared layer
build_layer() {
    log_info "Building shared Lambda layer..."
    
    LAYER_DIR="$BUILD_DIR/layer/python"
    mkdir -p "$LAYER_DIR"
    
    # Copy shared module
    cp -r "$PROJECT_ROOT/lambdas/layers/shared/python/shared" "$LAYER_DIR/"
    
    # Install dependencies
    pip install -r "$PROJECT_ROOT/lambdas/layers/shared/requirements.txt" \
        -t "$LAYER_DIR" \
        --upgrade \
        --quiet
    
    # Remove unnecessary files
    find "$LAYER_DIR" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
    find "$LAYER_DIR" -type d -name "*.dist-info" -exec rm -rf {} + 2>/dev/null || true
    find "$LAYER_DIR" -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
    
    # Create layer zip
    cd "$BUILD_DIR/layer"
    zip -r "$DIST_DIR/shared-layer.zip" python -q
    
    log_info "Shared layer built: $DIST_DIR/shared-layer.zip"
}

# Build a single Lambda function
build_lambda() {
    local FUNCTION_NAME=$1
    log_info "Building Lambda function: $FUNCTION_NAME..."
    
    LAMBDA_SRC="$PROJECT_ROOT/lambdas/$FUNCTION_NAME"
    LAMBDA_BUILD="$BUILD_DIR/lambdas/$FUNCTION_NAME"
    
    mkdir -p "$LAMBDA_BUILD"
    
    # Copy handler
    cp "$LAMBDA_SRC/handler.py" "$LAMBDA_BUILD/"
    
    # Install function-specific requirements if any exist beyond shared layer
    if [ -s "$LAMBDA_SRC/requirements.txt" ]; then
        # Check if requirements file has actual packages (not just comments)
        if grep -v '^#' "$LAMBDA_SRC/requirements.txt" | grep -v '^$' | grep -q .; then
            pip install -r "$LAMBDA_SRC/requirements.txt" \
                -t "$LAMBDA_BUILD" \
                --upgrade \
                --quiet
        fi
    fi
    
    # Remove unnecessary files
    find "$LAMBDA_BUILD" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
    
    # Create function zip
    cd "$LAMBDA_BUILD"
    zip -r "$DIST_DIR/$FUNCTION_NAME.zip" . -q
    
    log_info "Lambda built: $DIST_DIR/$FUNCTION_NAME.zip"
}

# Build all Lambda functions
build_all_lambdas() {
    log_info "Building all Lambda functions..."
    
    FUNCTIONS=(
        "discovery"
        "classify"
        "cfn_analysis"
        "snapshot"
        "quarantine"
        "delete"
        "restore"
        "notifier"
    )
    
    for func in "${FUNCTIONS[@]}"; do
        build_lambda "$func"
    done
}

# Copy CloudFormation templates
copy_templates() {
    log_info "Copying CloudFormation templates..."
    
    mkdir -p "$DIST_DIR/cloudformation"
    cp -r "$PROJECT_ROOT/infrastructure/cloudformation/"* "$DIST_DIR/cloudformation/"
    
    log_info "Templates copied to: $DIST_DIR/cloudformation/"
}

# Upload to S3 (requires AWS CLI configured)
upload_to_s3() {
    local S3_BUCKET=$1
    local S3_PREFIX=${2:-"iam-cleanup"}
    
    if [ -z "$S3_BUCKET" ]; then
        log_error "S3 bucket name required"
        exit 1
    fi
    
    log_info "Uploading artifacts to s3://$S3_BUCKET/$S3_PREFIX/..."
    
    # Upload Lambda packages
    aws s3 sync "$DIST_DIR" "s3://$S3_BUCKET/$S3_PREFIX/" \
        --exclude "cloudformation/*"
    
    # Upload CloudFormation templates
    aws s3 sync "$DIST_DIR/cloudformation" "s3://$S3_BUCKET/$S3_PREFIX/cloudformation/"
    
    log_info "Upload complete!"
    log_info "Template URL: https://$S3_BUCKET.s3.amazonaws.com/$S3_PREFIX/cloudformation/main.yaml"
}

# Print usage
usage() {
    echo "Usage: $0 [command] [options]"
    echo ""
    echo "Commands:"
    echo "  clean           Clean build directories"
    echo "  layer           Build shared Lambda layer"
    echo "  lambda <name>   Build specific Lambda function"
    echo "  lambdas         Build all Lambda functions"
    echo "  templates       Copy CloudFormation templates"
    echo "  all             Build everything"
    echo "  upload <bucket> Upload artifacts to S3"
    echo ""
    echo "Examples:"
    echo "  $0 all"
    echo "  $0 upload my-deployment-bucket"
    echo "  $0 lambda discovery"
}

# Main
main() {
    local COMMAND=${1:-"all"}
    
    case "$COMMAND" in
        clean)
            clean
            ;;
        layer)
            clean
            build_layer
            ;;
        lambda)
            if [ -z "$2" ]; then
                log_error "Lambda function name required"
                exit 1
            fi
            mkdir -p "$BUILD_DIR" "$DIST_DIR"
            build_lambda "$2"
            ;;
        lambdas)
            clean
            build_all_lambdas
            ;;
        templates)
            mkdir -p "$DIST_DIR"
            copy_templates
            ;;
        all)
            clean
            build_layer
            build_all_lambdas
            copy_templates
            log_info "Build complete! Artifacts in: $DIST_DIR"
            ;;
        upload)
            upload_to_s3 "$2" "$3"
            ;;
        help|--help|-h)
            usage
            ;;
        *)
            log_error "Unknown command: $COMMAND"
            usage
            exit 1
            ;;
    esac
}

main "$@"
