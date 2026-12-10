#!/usr/bin/env bash
# Build the updater image and push it to ECR. Prints the image URI to pass to the stack.
# Usage: ./build_and_push.sh [region] [repo-name]
set -euo pipefail
REGION="${1:-$(aws configure get region)}"
REPO="${2:-role-broker-code-updater}"
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
REGISTRY="$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"
cd "$(dirname "$0")"
ls trusted_keys/*.asc >/dev/null 2>&1 || { echo "Add contributors' public keys to trusted_keys/*.asc first"; exit 1; }

aws ecr describe-repositories --repository-names "$REPO" --region "$REGION" >/dev/null 2>&1 \
  || aws ecr create-repository --repository-name "$REPO" --region "$REGION" \
       --image-scanning-configuration scanOnPush=true --image-tag-mutability IMMUTABLE >/dev/null
aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$REGISTRY"

TAG="$(date +%Y%m%d%H%M%S)"
# Lambda needs a single-arch Docker v2 manifest, not an OCI index with attestations
docker build --platform linux/amd64 --provenance=false -t "$REGISTRY/$REPO:$TAG" .
docker push "$REGISTRY/$REPO:$TAG"
echo "IMAGE_URI=$REGISTRY/$REPO:$TAG"
