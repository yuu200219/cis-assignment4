#!/usr/bin/env bash
# Deploy the stack and push the broker code.
# Run with an ADMIN profile (not the user you are locking down).
#
#   export TARGET_USER=alice
#   export ROLE_ARNS=arn:aws:iam::123456789012:role/a2-reader,arn:aws:iam::123456789012:role/a2-writer
#   export EMAIL=you@example.com
#   export APPROVAL_MODE=email          # or auto
#   # optional Bonus 1:
#   export UPDATER_IMAGE_URI=...  REPO_URL=https://github.com/you/repo.git
#   ./infra/deploy.sh
set -euo pipefail
STACK="${STACK:-role-broker}"
: "${TARGET_USER:?}" "${ROLE_ARNS:?}" "${EMAIL:?}"
EMAIL_FROM="${EMAIL_FROM:-$EMAIL}"
HERE="$(cd "$(dirname "$0")" && pwd)"

# SES sandbox: both sender and recipient must be verified. Click the link AWS emails you.
for addr in "$EMAIL_FROM" "$EMAIL"; do
  status=$(aws ses get-identity-verification-attributes --identities "$addr" \
           --query "VerificationAttributes.\"$addr\".VerificationStatus" --output text)
  if [[ "$status" != "Success" ]]; then
    aws ses verify-email-identity --email-address "$addr"
    echo ">> Verification mail sent to $addr — click the link, then re-run this script."
    exit 0
  fi
done

aws cloudformation deploy --stack-name "$STACK" --template-file "$HERE/template.yaml" \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset \
  --parameter-overrides \
    TargetUserName="$TARGET_USER" RoleArns="$ROLE_ARNS" \
    EmailFrom="$EMAIL_FROM" EmailTo="$EMAIL" ApprovalMode="${APPROVAL_MODE:-email}" \
    UpdaterImageUri="${UPDATER_IMAGE_URI:-}" RepoUrl="${REPO_URL:-}" \
    RequiredSigners="${REQUIRED_SIGNERS:-2}"

if [[ -z "${UPDATER_IMAGE_URI:-}" || "${FORCE_CODE_PUSH:-}" == "1" ]]; then
  # Without the updater (or for the very first deploy) push the code directly.
  TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
  (cd "$HERE/../lambda/access_broker" && zip -q -r "$TMP/broker.zip" app.py)
  aws lambda update-function-code --function-name "$STACK" --zip-file "fileb://$TMP/broker.zip" \
    --publish --query '{Version:Version,Sha:CodeSha256}' --output table
else
  echo ">> Updater present: deploy broker code with"
  echo "   aws lambda invoke --function-name $STACK-updater --cli-binary-format raw-in-base64-out --payload '{\"ref\":\"main\"}' out.json && cat out.json"
fi
aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].Outputs' --output table
