#!/usr/bin/env bash
# IMPORTANT GOTCHA for Part 1:
# Within the same account, if a role's TRUST policy names your IAM user ARN directly
#   "Principal": {"AWS": "arn:aws:iam::123456789012:user/alice"}
# then the trust policy ALONE is enough to allow AssumeRole — removing the user's
# identity policy changes nothing. Part 1 only works if the trust policy trusts the
# account root ("arn:aws:iam::123456789012:root"), which delegates the decision to
# the user's identity policies.
#
# Usage: ./check_trust_policies.sh <role-name> [<role-name> ...]
set -euo pipefail
for role in "$@"; do
  echo "== $role"
  aws iam get-role --role-name "$role" --query 'Role.AssumeRolePolicyDocument.Statement[].Principal' --output json
done
