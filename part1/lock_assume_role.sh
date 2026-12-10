#!/usr/bin/env bash
# Part 1 — take away the user's ability to assume ANY role.
#
# Our sts:AssumeRole comes from the shared "Students" group (AdministratorAccess = "Action": "*").
# We must not touch a group the whole class uses, so instead we add an explicit DENY on our own
# user. In IAM an explicit Deny always wins over any Allow (group, managed or inline).
#
# The broker Lambda (Part 2) later rewrites this same policy to open a 1-hour window.
#
# Usage:  ./lock_assume_role.sh <iam-user-name>
set -euo pipefail
USER_NAME="${1:?usage: $0 <iam-user-name>}"

aws iam put-user-policy --user-name "$USER_NAME" --policy-name DenyAssumeRole \
  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Sid": "DenyAllAssumeRole",
      "Effect": "Deny",
      "Action": "sts:AssumeRole",
      "Resource": "*"
    }]
  }'
echo "Locked: inline policy DenyAssumeRole put on $USER_NAME. Wait ~10s for IAM to propagate, then run verify_denied.sh."
echo "Undo (e.g. after the course): aws iam delete-user-policy --user-name $USER_NAME --policy-name DenyAssumeRole"
