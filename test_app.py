import os, tempfile, re
from cryptography.fernet import Fernet

tmp = tempfile.TemporaryDirectory()
os.environ.update(
    DATA_KEY=Fernet.generate_key().decode(),
    SECRET_KEY="ephemeral-test",
    DATABASE_URL="sqlite:///" + tmp.name + "/test.db",
    ENVIRONMENT="testing",
    SMTP_HOST="",
)
import app as a
import pytest


@pytest.fixture(autouse=True)
def database():
    with a.app.app_context():
        a.db.create_all()
        a.lim.reset()
        yield
        a.db.session.remove()
        a.db.drop_all()


def post(c, path, **args):
    return c.post("/api/" + path, json=args, headers={"X-CloudAegis": "1"})


def state(c):
    return c.get("/api/state").json


pw = "example-test-pass"


def signup(capsys, name):
    c = a.app.test_client()
    email = name + "@example.org"
    assert (
        post(c, "register", email=email, name=name, password=pw, confirm=pw).status_code
        == 200
    )
    token = capsys.readouterr().out.strip().split("=")[-1]
    assert post(c, "verify", token=token).status_code == 200
    assert post(c, "verify", token=token).status_code == 400
    assert post(c, "login", email=email, password=pw).status_code == 200
    return c


event = dict(
    provider="AWS", time="2026-01-01T00:00:00Z", action="StopLogging", actor="Private-A"
)


def test_import_and_isolation(capsys):
    c = signup(capsys, "alice")
    b = signup(capsys, "bob")
    result = post(c, "import", records=[event, event, {}, None]).json
    assert [result[k] for k in ["accepted", "duplicates", "rejected"]] == [1, 1, 2]
    assert post(c, "rerun").json["created"] == 0
    x = state(c)["alerts"][0]
    assert not state(b)["events"] and not state(b)["alerts"]
    assert post(b, "incident", id=x["id"], status="Resolved").status_code == 404
    assert post(b, "revoke", id=state(c)["sessions"][0]["id"]).status_code == 404
    assert (
        post(
            c, "incident", id=x["id"], status="Investigating", version=x["version"]
        ).status_code
        == 200
    )
    assert (
        post(
            c, "incident", id=x["id"], status="Resolved", version=x["version"]
        ).status_code
        == 409
    )
    assert post(c, "delete", password=pw).status_code == 200
    assert c.get("/api/report").status_code == 401


def test_demo():
    c = a.app.test_client()
    b = a.app.test_client()
    assert c.post("/api/demo").status_code == 403
    assert post(c, "demo").status_code == 200
    assert (
        post(
            b, "login", email="demo@cloudaegis.example", password="CloudDemo!2026"
        ).status_code
        == 200
    )
    assert state(c)["alerts"][0]["id"] != state(b)["alerts"][0]["id"]
    assert post(c, "connect", provider="AWS").status_code == 403
    assert c.get("/api/report").data.startswith(b"%PDF")
    assert post(c, "logout").status_code == 200
    assert c.get("/api/state").status_code == 401


def test_worker(capsys, monkeypatch):
    c = signup(capsys, "alice")
    b = signup(capsys, "bob")
    assert (
        post(
            c, "connect", provider="Cloudflare", token="private-token", zone_id="a" * 32
        ).status_code
        == 200
    )
    assert "private-token" not in str(state(c))
    cid = state(c)["connections"][0]["id"]
    assert post(b, "sync", id=cid).status_code == 404
    assert post(b, "disconnect", id=cid).status_code == 404
    monkeypatch.setattr(
        a.clouds,
        "fetch",
        lambda p, c: (
            [dict(event, provider=p, action="block")],
            [dict(name="fixture", kind="Zone", status="Readable")],
        ),
    )
    a.work()
    assert state(c)["connections"][0]["status"] == "Synced"
    assert not state(b)["inventory"] and state(c)["inventory"]
    assert post(c, "disconnect", id=cid).status_code == 200
    assert not state(c)["inventory"]


def test_reset_and_mfa(capsys):
    c = signup(capsys, "mel")
    secret = post(c, "mfa-start", password=pw).json["secret"]
    assert post(c, "mfa", code=a.pyotp.TOTP(secret).now()).status_code == 200
    post(c, "forgot", email="mel@example.org")
    token = capsys.readouterr().out.strip().split("=")[-1]
    assert post(c, "reset", password=pw + "1", token=token).status_code == 200
    assert c.get("/api/state").status_code == 401
    assert (
        post(c, "login", email="mel@example.org", password=pw + "1").status_code != 200
    )


def test_cloudflare(monkeypatch):
    from unittest.mock import Mock

    response = Mock()
    response.json.return_value = {
        "data": {
            "viewer": {
                "zones": [
                    {
                        "firewallEventsAdaptive": [
                            dict(
                                rayName="ray",
                                source="waf",
                                action="block",
                                datetime=event["time"],
                                clientIP="192.0.2.2",
                                clientRequestHTTPHost="test.example",
                            )
                        ]
                    }
                ]
            }
        }
    }
    monkeypatch.setattr(a.clouds.requests, "post", Mock(return_value=response))
    rows, assets = a.clouds.fetch("Cloudflare", dict(token="fixture", zone_id="a" * 32))
    assert rows[0]["action"] == "block" and assets[0]["kind"] == "Zone"
    response.json.return_value = {"errors": [{"message": "Denied"}]}
    with pytest.raises(ValueError):
        a.clouds.fetch("Cloudflare", dict(token="fixture", zone_id="a" * 32))


def test_aws(monkeypatch):
    import boto3
    from unittest.mock import Mock
    from datetime import datetime, timezone

    client = Mock()
    client.assume_role.return_value = {
        "Credentials": dict(AccessKeyId="a", SecretAccessKey="b", SessionToken="c")
    }
    client.lookup_events.return_value = {
        "Events": [
            dict(
                CloudTrailEvent="{}",
                EventId="abc",
                EventTime=datetime.now(timezone.utc),
                EventName="StopLogging",
            )
        ]
    }
    client.list_agents.return_value = {"agentSummaries": [dict(agentName="test")]}
    session = Mock()
    session.get_available_regions.return_value = ["us-east-1"]
    session.client.return_value = client
    monkeypatch.setattr(boto3, "Session", Mock(return_value=session))
    monkeypatch.setattr(boto3, "client", Mock(return_value=client))
    rows, assets = a.clouds.fetch(
        "AWS", dict(role_arn="fixture", region="us-east-1", external_id="tenant")
    )
    assert client.assume_role.call_args.kwargs["ExternalId"] == "tenant"
    assert rows[0]["action"] == "StopLogging" and assets[0]["status"] == "Unknown"


def test_azure(monkeypatch):
    from unittest.mock import MagicMock
    from types import SimpleNamespace as NS
    from datetime import datetime, timezone

    client = MagicMock()
    client.return_value.__enter__.return_value = client
    client.activity_logs.list.return_value = [
        NS(
            event_data_id="a",
            event_timestamp=datetime.now(timezone.utc),
            operation_name=NS(value="read"),
            caller="user",
            resource_id="id",
            status=None,
        )
    ]
    client.resources.list.return_value = [NS(name="demo", type="vm")]
    for path in [
        "azure.identity.ClientSecretCredential",
        "azure.mgmt.monitor.MonitorManagementClient",
        "azure.mgmt.resource.ResourceManagementClient",
    ]:
        monkeypatch.setattr(path, client)
    rows, assets = a.clouds.fetch(
        "Azure",
        dict(tenant_id="t", client_id="c", client_secret="s", subscription_id="i"),
    )
    assert rows[0]["action"] == "read" and assets[0]["status"] == "Unknown"


def test_terminal_login_recovery(monkeypatch, capsys):
    monkeypatch.setenv("ENVIRONMENT", "development")
    c = a.app.test_client()
    pw = "abc12"
    data = dict(email="local@example.org", password=pw)
    assert (
        post(
            c,
            "register",
            name="Test",
            email=data["email"],
            password="1234567",
            confirm="1234567",
        ).status_code
        == 400
    )
    assert "No account" in post(c, "login", **data).json["error"]
    assert (
        "terminal"
        in post(c, "register", name="Test", confirm=pw, **data).json["message"]
    )
    old = capsys.readouterr().out.strip().split("=")[-1]
    assert post(c, "login", **data).status_code == 403
    fresh = capsys.readouterr().out.strip().split("=")[-1]
    assert post(c, "verify", token=old).status_code == 400
    assert post(c, "verify", token=fresh).status_code == 200
    assert post(c, "login", **data).status_code == 200
    post(c, "logout")
    assert "terminal" in post(c, "forgot", email=data["email"]).json["message"]
    reset = capsys.readouterr().out.strip().split("=")[-1]
    assert post(c, "reset", password=pw + "2", token=reset).status_code == 200
    assert post(c, "login", **data).status_code == 401
    assert post(c, "login", email=data["email"], password=pw + "2").status_code == 200


def test_old_local_password(capsys, monkeypatch):
    c = signup(capsys, "retained")
    post(c, "logout")
    monkeypatch.setenv("ENVIRONMENT", "development")
    assert (
        post(c, "login", email="retained@example.org", password=pw).status_code == 200
    )
