"""Tests for the role broker against moto-mocked IAM / SES / DynamoDB / SSM."""
import importlib, importlib.util, json, os, re, sys
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlparse, parse_qs, urlencode

import boto3, pytest
from moto import mock_aws

ROOT = Path(__file__).resolve().parents[1]
ROLE = "arn:aws:iam::123456789012:role/a2-reader"


@pytest.fixture
def broker(monkeypatch):
    env = dict(AWS_DEFAULT_REGION="eu-central-1", AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x",
               TARGET_USER="alice", ROLE_ARNS=f"{ROLE},arn:aws:iam::123456789012:role/a2-writer",
               EMAIL_FROM="me@example.com", EMAIL_TO="me@example.com", TABLE_NAME="reqs",
               URL_PARAM="/role-broker/function-url", APPROVAL_MODE="email")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        boto3.client("iam").create_user(UserName="alice")
        boto3.client("ses").verify_email_identity(EmailAddress="me@example.com")
        boto3.client("ssm").put_parameter(Name=env["URL_PARAM"], Type="String",
                                          Value="https://abc.lambda-url.eu-central-1.on.aws/")
        boto3.client("dynamodb").create_table(
            TableName="reqs", BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}])
        spec = importlib.util.spec_from_file_location("broker_app", ROOT / "lambda/access_broker/app.py")
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        yield mod


def sent_emails():
    from moto.core import DEFAULT_ACCOUNT_ID
    from moto.ses.models import ses_backends
    return ses_backends[DEFAULT_ACCOUNT_ID]["eu-central-1"].sent_messages


def inline_policy():
    doc = boto3.client("iam").get_user_policy(UserName="alice", PolicyName="DenyAssumeRole")["PolicyDocument"]
    return doc if isinstance(doc, dict) else json.loads(doc)


def http(method, params):
    ev = {"requestContext": {"http": {"method": method}}}
    if method == "GET":
        ev["queryStringParameters"] = params
    else:
        ev["body"], ev["isBase64Encoded"] = urlencode(params), False
    return ev


def links_from_last_email():
    import html
    body = sent_emails()[-1].body  # moto keeps the HTML part
    out = {}
    for href in re.findall(r'href="([^"]+)"', body):
        q = {a: b[0] for a, b in parse_qs(urlparse(html.unescape(href)).query).items()}
        assert href.startswith("https://abc.lambda-url.eu-central-1.on.aws/?")
        out[q["action"]] = q
    return out


def test_auto_mode_grants_one_hour_and_emails(broker, monkeypatch):
    monkeypatch.setattr(broker, "APPROVAL_MODE", "auto")
    out = broker.handler({"reason": "lab"}, None)
    assert out["status"] == "GRANTED"
    other, listed = inline_policy()["Statement"]
    assert other["Effect"] == listed["Effect"] == "Deny"          # only Denies: group admin can't override
    assert ROLE in other["NotResource"] and "Condition" not in other  # other roles stay blocked
    assert ROLE in listed["Resource"]
    exp = datetime.strptime(listed["Condition"]["DateGreaterThan"]["aws:CurrentTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert timedelta(minutes=59) < exp - datetime.now(timezone.utc) <= timedelta(minutes=60)
    assert "granted" in sent_emails()[-1].subject


def test_email_mode_full_allow_flow(broker):
    out = broker.handler({"reason": "need to debug <script>"}, None)
    assert out["status"] == "PENDING"
    with pytest.raises(Exception):          # nothing granted yet
        inline_policy()
    links = links_from_last_email()
    assert set(links) == {"allow", "deny"}
    assert "<script>" not in sent_emails()[-1].body  # reason is escaped in the HTML mail

    # GET only renders a confirmation page (mail scanners pre-fetch links)
    page = broker.handler(http("GET", links["allow"]), None)
    assert page["statusCode"] == 200 and "method='post'" in page["body"]
    with pytest.raises(Exception):
        inline_policy()

    # POST performs the decision
    page = broker.handler(http("POST", links["allow"]), None)
    assert page["statusCode"] == 200 and "Access granted" in page["body"]
    assert "DateGreaterThan" in inline_policy()["Statement"][1]["Condition"]

    # replay / clicking Deny afterwards does nothing
    assert broker.handler(http("POST", links["allow"]), None)["statusCode"] == 409
    assert broker.handler(http("POST", links["deny"]), None)["statusCode"] == 409


def test_deny_flow_grants_nothing(broker):
    broker.handler({}, None)
    links = links_from_last_email()
    assert "Denied" in broker.handler(http("POST", links["deny"]), None)["body"]
    with pytest.raises(Exception):
        inline_policy()
    assert broker.handler(http("POST", links["allow"]), None)["statusCode"] == 409


def test_forged_or_swapped_tokens_rejected(broker):
    broker.handler({}, None)
    links = links_from_last_email()
    forged = dict(links["allow"], token="A" * 43)
    assert broker.handler(http("POST", forged), None)["statusCode"] == 403
    swapped = dict(links["deny"], action="allow")      # deny token can't approve
    assert broker.handler(http("POST", swapped), None)["statusCode"] == 403
    unknown = dict(links["allow"], id="0" * 32)
    assert broker.handler(http("POST", unknown), None)["statusCode"] == 403
    with pytest.raises(Exception):
        inline_policy()


def test_expired_link(broker, monkeypatch):
    broker.handler({}, None)
    links = links_from_last_email()
    import time
    real = time.time
    monkeypatch.setattr(broker.time, "time", lambda: real() + 16 * 60)
    assert broker.handler(http("POST", links["allow"]), None)["statusCode"] == 410


def test_lock_action_denies_everything(broker, monkeypatch):
    monkeypatch.setattr(broker, "APPROVAL_MODE", "auto")
    broker.handler({}, None)                       # open a window
    assert broker.handler({"action": "lock"}, None)["status"] == "LOCKED"
    (st,) = inline_policy()["Statement"]
    assert st == {"Sid": "DenyAllAssumeRole", "Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"}


def evaluate(policy, role_arn, now):
    """Tiny model of IAM evaluation for our Deny policy + the group's AdministratorAccess Allow."""
    for st in policy["Statement"]:
        if "NotResource" in st and role_arn in st["NotResource"]:
            continue
        if "Resource" in st and st["Resource"] != "*" and role_arn not in st["Resource"]:
            continue
        cond = st.get("Condition", {}).get("DateGreaterThan", {}).get("aws:CurrentTime")
        if cond and not now > datetime.strptime(cond, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc):
            continue
        return "DENY"
    return "ALLOW (via group AdministratorAccess)"


def test_window_semantics(broker, monkeypatch):
    monkeypatch.setattr(broker, "APPROVAL_MODE", "auto")
    broker.handler({}, None)
    pol, now = inline_policy(), datetime.now(timezone.utc)
    assert evaluate(pol, ROLE, now).startswith("ALLOW")
    assert evaluate(pol, ROLE, now + timedelta(minutes=61)) == "DENY"
    assert evaluate(pol, "arn:aws:iam::123456789012:role/something-else", now) == "DENY"
