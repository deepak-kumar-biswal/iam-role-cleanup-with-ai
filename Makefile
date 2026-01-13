# IAM Role Cleanup Platform - Makefile
#
# Common development and deployment commands

.PHONY: help clean build test deploy lint format

# Default target
help:
	@echo "IAM Role Cleanup Platform - Available Commands"
	@echo ""
	@echo "Development:"
	@echo "  make clean      - Clean build artifacts"
	@echo "  make build      - Build all Lambda packages and layer"
	@echo "  make test       - Run unit tests"
	@echo "  make lint       - Run linting checks"
	@echo "  make format     - Format Python code"
	@echo ""
	@echo "Deployment:"
	@echo "  make deploy-nprd - Deploy to non-production"
	@echo "  make deploy-prd  - Deploy to production"
	@echo "  make upload      - Upload artifacts to S3"
	@echo ""
	@echo "Local Development:"
	@echo "  make venv        - Create virtual environment"
	@echo "  make install     - Install development dependencies"
	@echo "  make diagrams    - Generate architecture diagrams"

# Configuration
PYTHON := python3
PIP := pip3
AWS := aws
S3_BUCKET ?= your-deployment-bucket
STACK_NAME := iam-cleanup
REGION := us-east-1

# Directories
BUILD_DIR := build
DIST_DIR := dist
LAMBDAS_DIR := lambdas
CFN_DIR := infrastructure/cloudformation

# Virtual environment
VENV_DIR := .venv
VENV_ACTIVATE := $(VENV_DIR)/Scripts/activate

# Create virtual environment
venv:
	$(PYTHON) -m venv $(VENV_DIR)
	@echo "Virtual environment created. Activate with: source $(VENV_ACTIVATE)"

# Install development dependencies
install: venv
	$(PIP) install -r requirements-dev.txt

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR) $(DIST_DIR)
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true

# Build all artifacts
build: clean
	./scripts/build.sh all

# Build shared layer only
build-layer:
	./scripts/build.sh layer

# Build Lambda functions only
build-lambdas:
	./scripts/build.sh lambdas

# Run unit tests
test:
	$(PYTHON) -m pytest tests/ -v --cov=$(LAMBDAS_DIR) --cov-report=term-missing

# Run linting
lint:
	$(PYTHON) -m flake8 $(LAMBDAS_DIR) --max-line-length=120
	$(PYTHON) -m mypy $(LAMBDAS_DIR) --ignore-missing-imports

# Format code
format:
	$(PYTHON) -m black $(LAMBDAS_DIR) --line-length=120
	$(PYTHON) -m isort $(LAMBDAS_DIR)

# Generate diagrams
diagrams:
	cd diagrams && $(PYTHON) architecture.py
	cd diagrams && $(PYTHON) workflow.py
	@echo "Diagrams generated in diagrams/ directory"

# Upload to S3
upload: build
	./scripts/build.sh upload $(S3_BUCKET)

# Validate CloudFormation templates
validate-cfn:
	@for template in $(CFN_DIR)/*.yaml; do \
		echo "Validating $$template..."; \
		$(AWS) cloudformation validate-template --template-body file://$$template; \
	done

# Deploy to non-production
deploy-nprd: build upload validate-cfn
	$(AWS) cloudformation deploy \
		--template-file $(DIST_DIR)/cloudformation/main.yaml \
		--stack-name $(STACK_NAME)-nprd \
		--parameter-overrides \
			Environment=nprd \
			S3DeploymentBucket=$(S3_BUCKET) \
		--capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
		--region $(REGION)

# Deploy to production
deploy-prd: build upload validate-cfn
	$(AWS) cloudformation deploy \
		--template-file $(DIST_DIR)/cloudformation/main.yaml \
		--stack-name $(STACK_NAME)-prd \
		--parameter-overrides \
			Environment=prd \
			S3DeploymentBucket=$(S3_BUCKET) \
		--capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
		--region $(REGION)

# Delete stack (use with caution)
delete-stack:
	@read -p "Are you sure you want to delete $(STACK_NAME)? [y/N] " confirm; \
	if [ "$$confirm" = "y" ]; then \
		$(AWS) cloudformation delete-stack --stack-name $(STACK_NAME) --region $(REGION); \
		$(AWS) cloudformation wait stack-delete-complete --stack-name $(STACK_NAME) --region $(REGION); \
	fi

# Local testing with SAM (if using AWS SAM)
local-invoke:
	sam local invoke DiscoveryFunction --event tests/events/discovery.json

# Watch for changes and rebuild
watch:
	@echo "Watching for changes..."
	@while true; do \
		inotifywait -r -e modify $(LAMBDAS_DIR) 2>/dev/null && make build-lambdas; \
	done
