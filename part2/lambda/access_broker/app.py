"""
Assignment 4 — "One Lambda to Role them all!"

One function, two entry points:

1. Direct invocation (`aws lambda invoke --function-name role-broker ...`)
   -> an access REQUEST.
      * APPROVAL_MODE=auto  : grant immediately for GRANT_MINUTES and email a notification.
      * APPROVAL_MODE=email : store a pending request and email Allow / Deny buttons (Bonus #2).

2. HTTPS request via the Lambda Function URL (the buttons in the email)
   -> GET  shows a confirmation page (so mail scanners that pre-fetch links can't approve anything)
   -> POST performs the Allow / Deny decision, exactly once.

How the permission is "given back for one hour":
   The user gets sts:AssumeRole from a shared group (AdministratorAccess), which we can't
   change. Part 1 therefore puts an explicit DENY on the user (inline policy "DenyAssumeRole").
   An explicit Deny always beats an Allow, so the broker cannot "add" permission — instead it
   rewrites that Deny so that, for the listed roles, it only applies AFTER now + 1h:

     Deny sts:AssumeRole  NotResource=<roles>                       (other roles: always denied)
     Deny sts:AssumeRole  Resource=<roles>  if aws:CurrentTime > T   (listed roles: denied after T)

   Before T the group's Allow works again; after T IAM re-applies the Deny by itself, even if
   nothing ever cleans up.
"""

import base64
import hashlib
import hmac
import html
import secrets
import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlencode

import boto3

TARGET_USER = os.environ["TARGET_USER"]                    # IAM user to grant to
ROLE_ARNS = [a.strip() for a in os.environ["ROLE_ARNS"].split(",") if a.strip()]  # Assignment 2 roles
EMAIL_FROM = os.environ["EMAIL_FROM"]                      # SES-verified sender
EMAIL_TO = os.environ["EMAIL_TO"]                          # you
APPROVAL_MODE = os.environ.get("APPROVAL_MODE", "email")   # "auto" | "email"
GRANT_MINUTES = int(os.environ.get("GRANT_MINUTES", "60"))
LINK_TTL_MINUTES = int(os.environ.get("LINK_TTL_MINUTES", "15"))
POLICY_NAME = os.environ.get("POLICY_NAME", "DenyAssumeRole")
TABLE_NAME = os.environ.get("TABLE_NAME", "")              # DynamoDB table (email mode)
URL_PARAM = os.environ.get("URL_PARAM", "")                # SSM parameter holding the Function URL

iam = boto3.client("iam")
ses = boto3.client("ses")
ssm = boto3.client("ssm")
ddb = boto3.client("dynamodb")

_url_cache = None


# --------------------------------------------------------------------------- helpers
def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def function_url() -> str:
    """The Function URL lives in SSM (CloudFormation writes it) to avoid a circular reference."""
    global _url_cache
    if _url_cache is None:
        _url_cache = ssm.get_parameter(Name=URL_PARAM)["Parameter"]["Value"].rstrip("/")
    return _url_cache


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def build_policy(expires_at: datetime) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AlwaysDenyOtherRoles",
                "Effect": "Deny",
                "Action": "sts:AssumeRole",
                "NotResource": ROLE_ARNS,
            },
            {
                "Sid": "DenyListedRolesAfterGrantExpires",
                "Effect": "Deny",
                "Action": "sts:AssumeRole",
                "Resource": ROLE_ARNS,
                "Condition": {"DateGreaterThan": {"aws:CurrentTime": _iso(expires_at)}},
            },
        ],
    }


def grant(minutes: int = GRANT_MINUTES) -> datetime:
    expires_at = _now() + timedelta(minutes=minutes)
    iam.put_user_policy(
        UserName=TARGET_USER,
        PolicyName=POLICY_NAME,
        PolicyDocument=json.dumps(build_policy(expires_at)),
    )
    return expires_at


def send_email(subject: str, text: str, html_body: str):
    ses.send_email(
        Source=EMAIL_FROM,
        Destination={"ToAddresses": [EMAIL_TO]},
        Message={
            "Subject": {"Data": subject},
            "Body": {"Text": {"Data": text}, "Html": {"Data": html_body}},
        },
    )


def _button(url: str, label: str, color: str) -> str:
    return (
        f'<a href="{html.escape(url)}" style="display:inline-block;padding:12px 28px;'
        f"margin-right:12px;border-radius:6px;background:{color};color:#fff;"
        f'text-decoration:none;font-weight:600;font-family:sans-serif">{label}</a>'
    )


def _page(title: str, body: str, status: int = 200) -> dict:
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)}</title></head>"
        "<body style='font-family:sans-serif;max-width:560px;margin:48px auto;padding:0 16px'>"
        f"<h2>{html.escape(title)}</h2>{body}</body></html>"
    )
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
        },
        "body": doc,
    }


# --------------------------------------------------------------------------- request path
def lock() -> None:
    """Same as part1/lock_assume_role.sh: deny every AssumeRole, no time window."""
    iam.put_user_policy(
        UserName=TARGET_USER,
        PolicyName=POLICY_NAME,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Sid": "DenyAllAssumeRole", "Effect": "Deny",
                           "Action": "sts:AssumeRole", "Resource": "*"}],
        }),
    )


def handle_request(event: dict, context) -> dict:
    event = event or {}
    if event.get("action") == "lock":
        # The user may not edit its own Deny (see template), so re-locking early goes through here.
        lock()
        return {"status": "LOCKED", "user": TARGET_USER}
    reason = str(event.get("reason", "no reason given"))[:300]

    if APPROVAL_MODE == "auto":
        expires_at = grant()
        send_email(
            subject=f"[AWS] AssumeRole access granted to {TARGET_USER} until {_iso(expires_at)}",
            text=(
                f"{TARGET_USER} may assume {', '.join(ROLE_ARNS)} until {_iso(expires_at)}.\n"
                f"Reason: {reason}\n\nIf this wasn't you, re-lock immediately: invoke the "
                f"broker with {{\"action\": \"lock\"}}"
            ),
            html_body=(
                f"<p><b>{html.escape(TARGET_USER)}</b> may assume the roles below until "
                f"<b>{_iso(expires_at)}</b>.</p><ul>"
                + "".join(f"<li><code>{html.escape(a)}</code></li>" for a in ROLE_ARNS)
                + f"</ul><p>Reason: {html.escape(reason)}</p>"
                "<p>If this wasn't you, re-lock now: invoke the broker with "
                '<code>{"action": "lock"}</code></p>'
            ),
        )
        return {"status": "GRANTED", "user": TARGET_USER, "expires_at": _iso(expires_at)}

    # ---- Bonus #2: approval by email
    request_id = uuid.uuid4().hex
    # One random 256-bit token per button. Only their hashes are stored, so even someone
    # who can read the table can't forge a working link.
    tokens = {"allow": secrets.token_urlsafe(32), "deny": secrets.token_urlsafe(32)}
    link_expires = int(time.time()) + LINK_TTL_MINUTES * 60
    ddb.put_item(
        TableName=TABLE_NAME,
        Item={
            "request_id": {"S": request_id},
            "status": {"S": "PENDING"},
            "reason": {"S": reason},
            "created_at": {"S": _iso(_now())},
            "link_expires": {"N": str(link_expires)},
            "allow_hash": {"S": _hash(tokens["allow"])},
            "deny_hash": {"S": _hash(tokens["deny"])},
            # DynamoDB TTL cleans the row up a day later
            "ttl": {"N": str(link_expires + 86400)},
        },
        ConditionExpression="attribute_not_exists(request_id)",
    )

    def link(action):
        return f"{function_url()}/?" + urlencode(
            {"id": request_id, "action": action, "token": tokens[action]}
        )

    allow_url, deny_url = link("allow"), link("deny")
    send_email(
        subject=f"[AWS] Approve AssumeRole access for {TARGET_USER}?",
        text=(
            f"Access request {request_id}\nUser: {TARGET_USER}\nRoles: {', '.join(ROLE_ARNS)}\n"
            f"Duration: {GRANT_MINUTES} min\nReason: {reason}\n\n"
            f"ALLOW: {allow_url}\nDENY:  {deny_url}\n\n"
            f"Links expire in {LINK_TTL_MINUTES} minutes and can be used once."
        ),
        html_body=(
            "<div style='font-family:sans-serif'>"
            f"<p>Someone requested <b>{GRANT_MINUTES} minutes</b> of AssumeRole access for "
            f"<b>{html.escape(TARGET_USER)}</b>.</p><ul>"
            + "".join(f"<li><code>{html.escape(a)}</code></li>" for a in ROLE_ARNS)
            + f"</ul><p>Reason: {html.escape(reason)}</p><p>"
            + _button(allow_url, "Allow", "#1a7f37")
            + _button(deny_url, "Deny", "#cf222e")
            + f"</p><p style='color:#666;font-size:12px'>Request {request_id}. "
            f"Links expire in {LINK_TTL_MINUTES} minutes and work once.</p></div>"
        ),
    )
    return {"status": "PENDING", "request_id": request_id, "expires_link_in_min": LINK_TTL_MINUTES}


# --------------------------------------------------------------------------- decision path
def handle_http(event: dict) -> dict:
    method = event["requestContext"]["http"]["method"].upper()
    if method == "GET":
        params = {k: v for k, v in (event.get("queryStringParameters") or {}).items()}
    elif method == "POST":
        body = event.get("body") or ""
        if event.get("isBase64Encoded"):
            body = base64.b64decode(body).decode()
        params = {k: v[0] for k, v in parse_qs(body).items()}
    else:
        return _page("Method not allowed", "", 405)

    request_id = params.get("id", "")
    action = params.get("action", "")
    token = params.get("token", "")
    if action not in ("allow", "deny") or not request_id or not token:
        return _page("Invalid link", "<p>This link is not valid.</p>", 403)

    item = ddb.get_item(TableName=TABLE_NAME, Key={"request_id": {"S": request_id}}).get("Item")
    # Same response for "no such request" and "wrong token" -> no oracle for guessing IDs.
    if not item or not hmac.compare_digest(item[f"{action}_hash"]["S"], _hash(token)):
        return _page("Invalid link", "<p>This link is not valid.</p>", 403)
    status = item["status"]["S"]
    if status != "PENDING":
        return _page("Already decided", f"<p>This request was already <b>{status}</b>.</p>", 409)
    if int(item["link_expires"]["N"]) < time.time():
        return _page("Link expired", "<p>Ask for access again.</p>", 410)

    if method == "GET":
        # Confirmation step: link scanners (Outlook Safe Links, Gmail, etc.) only GET.
        verb = "Allow" if action == "allow" else "Deny"
        color = "#1a7f37" if action == "allow" else "#cf222e"
        form = (
            "<form method='post'>"
            + "".join(
                f"<input type='hidden' name='{k}' value='{html.escape(v)}'>"
                for k, v in (("id", request_id), ("action", action), ("token", token))
            )
            + f"<p>Reason given: {html.escape(item['reason']['S'])}</p>"
            f"<button style='padding:12px 28px;border:0;border-radius:6px;background:{color};"
            f"color:#fff;font-weight:600;font-size:16px'>Confirm: {verb}</button></form>"
        )
        return _page(f"{verb} access for {TARGET_USER}?", form)

    # POST: atomically flip PENDING -> APPROVED/DENIED so a link works exactly once.
    new_status = "APPROVED" if action == "allow" else "DENIED"
    try:
        ddb.update_item(
            TableName=TABLE_NAME,
            Key={"request_id": {"S": request_id}},
            UpdateExpression="SET #s = :new, decided_at = :t",
            ConditionExpression="#s = :pending",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":new": {"S": new_status},
                ":pending": {"S": "PENDING"},
                ":t": {"S": _iso(_now())},
            },
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        return _page("Already decided", "<p>This request was already decided.</p>", 409)

    if action == "deny":
        return _page("Denied", "<p>No permissions were changed.</p>")

    expires_at = grant()
    return _page(
        "Access granted",
        f"<p><b>{html.escape(TARGET_USER)}</b> may assume the roles until "
        f"<b>{_iso(expires_at)}</b>. IAM changes can take a few seconds to propagate.</p>",
    )


# --------------------------------------------------------------------------- entry point
def handler(event, context):
    if isinstance(event, dict) and "requestContext" in event and "http" in event["requestContext"]:
        return handle_http(event)
    return handle_request(event, context)
