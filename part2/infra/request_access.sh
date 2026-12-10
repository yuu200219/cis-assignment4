#!/usr/bin/env bash
# Run as YOUR (locked-down) user: ask the broker for one hour of AssumeRole.
# Usage: ./request_access.sh "why I need it" [profile]
set -euo pipefail
REASON="${1:-assignment 4 test}"; PROFILE="${2:-default}"; STACK="${STACK:-role-broker}"
PAYLOAD=$(python3 -c 'import json,sys; print(json.dumps({"reason": sys.argv[1]}))' "$REASON")
aws lambda invoke --profile "$PROFILE" --function-name "$STACK" \
  --cli-binary-format raw-in-base64-out --payload "$PAYLOAD" /dev/stdout
echo
