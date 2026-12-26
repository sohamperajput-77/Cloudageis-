"""Bounded, read-only snapshots. No user-supplied endpoint URLs."""

from datetime import datetime, timezone, timedelta
from itertools import islice
import requests


def fetch(provider, c):
    since = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(microsecond=0)
    start = since.strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = []
    assets = []

    def record(id, time, action, actor, resource, outcome):
        rows.append(
            dict(
                provider=provider,
                id=id,
                time=time,
                action=action,
                actor=actor,
                resource=resource,
                outcome=outcome,
            )
        )

    if provider == "AWS":
        import boto3, json

        region = c["region"]
        if region not in boto3.Session().get_available_regions("cloudtrail"):
            raise ValueError("region")
        creds = boto3.client("sts", region_name=region).assume_role(
            RoleArn=c["role_arn"],
            ExternalId=c["external_id"],
            RoleSessionName="CloudAegis",
            DurationSeconds=900,
        )["Credentials"]
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        )
        for e in session.client("cloudtrail").lookup_events(
            StartTime=since, MaxResults=50
        )["Events"]:
            raw = json.loads(e["CloudTrailEvent"])
            resource = (e.get("Resources") or [{}])[0].get("ResourceName")
            outcome = (
                (raw.get("responseElements") or {}).get("ConsoleLogin")
                if isinstance(raw.get("responseElements"), dict)
                else None
            )
            record(
                e["EventId"],
                e["EventTime"].isoformat(),
                e["EventName"],
                e.get("Username"),
                resource,
                outcome or ("Failed" if raw.get("errorCode") else "Unknown"),
            )
        for a in session.client("bedrock-agent").list_agents(maxResults=50)[
            "agentSummaries"
        ]:
            assets.append(
                dict(
                    name=a["agentName"],
                    kind="Bedrock agent",
                    status=a.get("agentStatus") or "Unknown",
                )
            )
    elif provider == "Azure":
        from azure.identity import ClientSecretCredential
        from azure.mgmt.monitor import MonitorManagementClient
        from azure.mgmt.resource import ResourceManagementClient

        cred = ClientSecretCredential(
            c["tenant_id"], c["client_id"], c["client_secret"]
        )
        with cred, MonitorManagementClient(
            cred, c["subscription_id"]
        ) as monitor, ResourceManagementClient(cred, c["subscription_id"]) as resources:
            for e in islice(
                monitor.activity_logs.list(filter=f"eventTimestamp ge '{start}'"), 200
            ):
                record(
                    e.event_data_id,
                    e.event_timestamp.isoformat(),
                    getattr(e.operation_name, "value", None),
                    e.caller,
                    e.resource_id,
                    getattr(e.status, "value", None),
                )
            for a in islice(resources.resources.list(), 200):
                assets.append(
                    dict(
                        name=a.name,
                        kind=a.type,
                        status=getattr(a, "provisioning_state", None) or "Unknown",
                    )
                )
    elif provider == "Cloudflare":
        query = """query Edge($zone: String!, $start: Time!) {
  viewer { zones(filter:{zoneTag:$zone}) {
   firewallEventsAdaptive(filter:{datetime_geq:$start},limit:200,orderBy:[datetime_DESC]) { datetime action rayName clientIP clientRequestHTTPHost source }
  } } }"""
        r = requests.post(
            "https://api.cloudflare.com/client/v4/graphql",
            json={"query": query, "variables": {"zone": c["zone_id"], "start": start}},
            headers={"Authorization": "Bearer " + c["token"]},
            timeout=20,
            allow_redirects=False,
        )
        r.raise_for_status()
        result = r.json()
        if result.get("errors"):
            raise ValueError("GraphQL")
        for e in result["data"]["viewer"]["zones"][0]["firewallEventsAdaptive"]:
            record(
                e["rayName"] + ":" + e["source"] + ":" + e["action"],
                e["datetime"],
                e["action"],
                e["clientIP"],
                e["clientRequestHTTPHost"],
                e["action"],
            )
        assets.append(dict(name=c["zone_id"], kind="Zone", status="Readable"))
    else:
        raise ValueError("provider")
    return rows, assets
