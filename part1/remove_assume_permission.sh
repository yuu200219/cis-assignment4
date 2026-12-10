#!/usr/bin/env bash
# Part 1 (diagnostic) — show where the user's "may assume roles" permission comes from.
# If it comes from the user's OWN inline/managed policies, --apply removes them.
# If it comes from a shared group (e.g. Students -> AdministratorAccess), don't edit the group:
# use lock_assume_role.sh (explicit Deny) instead.
#
# Usage:  ./remove_assume_permission.sh <iam-user-name> [--apply]
# Without --apply it only shows what it would remove (dry run).
#
# Run this with an ADMIN profile, not with the user you're locking down.
set -euo pipefail
USER_NAME="${1:?usage: $0 <iam-user-name> [--apply]}"
APPLY="${2:-}"

grants_assume() {  # reads a policy document (JSON) on stdin
  python3 -c '
import json, sys
doc = json.load(sys.stdin)
st = doc.get("Statement", [])
st = st if isinstance(st, list) else [st]
for s in st:
    if s.get("Effect") != "Allow": continue
    acts = s.get("Action", [])
    acts = acts if isinstance(acts, list) else [acts]
    if any(a.lower() in ("sts:assumerole", "sts:*", "*") or a.lower().startswith("sts:assume") for a in acts):
        sys.exit(0)
sys.exit(1)'
}

echo "== Inline policies on $USER_NAME"
for p in $(aws iam list-user-policies --user-name "$USER_NAME" --query 'PolicyNames[]' --output text); do
  if aws iam get-user-policy --user-name "$USER_NAME" --policy-name "$p" \
       --query PolicyDocument --output json | grants_assume; then
    echo "  [grants sts:AssumeRole] $p"
    [[ "$APPLY" == "--apply" ]] && aws iam delete-user-policy --user-name "$USER_NAME" --policy-name "$p" && echo "    -> deleted"
  else
    echo "  [ok] $p"
  fi
done

echo "== Managed policies attached to $USER_NAME"
for arn in $(aws iam list-attached-user-policies --user-name "$USER_NAME" --query 'AttachedPolicies[].PolicyArn' --output text); do
  ver=$(aws iam get-policy --policy-arn "$arn" --query Policy.DefaultVersionId --output text)
  if aws iam get-policy-version --policy-arn "$arn" --version-id "$ver" \
       --query PolicyVersion.Document --output json | grants_assume; then
    echo "  [grants sts:AssumeRole] $arn"
    [[ "$APPLY" == "--apply" ]] && aws iam detach-user-policy --user-name "$USER_NAME" --policy-arn "$arn" && echo "    -> detached"
  else
    echo "  [ok] $arn"
  fi
done

echo "== Groups (policies inherited through groups also count!)"
aws iam list-groups-for-user --user-name "$USER_NAME" --query 'Groups[].GroupName' --output text | tr '\t' '\n' | sed 's/^/  /'
for g in $(aws iam list-groups-for-user --user-name "$USER_NAME" --query 'Groups[].GroupName' --output text); do
  for arn in $(aws iam list-attached-group-policies --group-name "$g" --query 'AttachedPolicies[].PolicyArn' --output text); do
    ver=$(aws iam get-policy --policy-arn "$arn" --query Policy.DefaultVersionId --output text)
    aws iam get-policy-version --policy-arn "$arn" --version-id "$ver" --query PolicyVersion.Document --output json \
      | grants_assume && echo "  [grants sts:AssumeRole via group $g] $arn"
  done
done
echo "   -> shared group: don't modify it, use ./lock_assume_role.sh <user> (explicit Deny)."

[[ "$APPLY" == "--apply" ]] || echo -e "\nDry run only. Re-run with --apply to remove the permissions listed above."
