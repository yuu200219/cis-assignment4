#!/usr/bin/env bash
# Verify Part 1: as the locked-down user, try to assume an Assignment 2 role.
# Expected: "An error occurred (AccessDenied) when calling the AssumeRole operation:
#            User: arn:aws:iam::...:user/<you> is not authorized to perform: sts:AssumeRole on resource: ..."
#
# Usage: ./verify_denied.sh <role-arn> [aws-profile-of-the-user]
set -uo pipefail
ROLE_ARN="${1:?usage: $0 <role-arn> [profile]}"
PROFILE="${2:-default}"
echo "Caller: $(aws sts get-caller-identity --profile "$PROFILE" --query Arn --output text)"
if aws sts assume-role --profile "$PROFILE" --role-arn "$ROLE_ARN" \
     --role-session-name assignment4-verify --query 'AssumedRoleUser.Arn' --output text; then
  echo "UNEXPECTED: assume-role succeeded — permission is still granted somewhere (group? trust policy naming the user?)"
  exit 1
else
  echo "OK: AccessDenied as expected."
fi
