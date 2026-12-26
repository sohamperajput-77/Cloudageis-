// Retain only fields required by the detection engine for native exports.
type Row = Record<string, unknown>;
const obj = (x: unknown): Row =>
  x && typeof x === "object" && !Array.isArray(x) ? (x as Row) : {};
function timestamp(x: unknown) {
  if (typeof x !== "number") return x;
  const t = new Date(x > 1e15 ? x / 1e6 : x > 1e12 ? x : x * 1000);
  return Number.isFinite(t.getTime()) ? t.toISOString() : null;
}
export function extractRows(data: unknown): unknown[] {
  if (Array.isArray(data)) return data;
  const d = obj(data);
  for (const key of ["Records", "value", "result", "firewallEventsAdaptive"])
    if (Array.isArray(d[key])) return d[key];
  const zones = obj(obj(d.data).viewer).zones;
  if (Array.isArray(zones))
    return zones.flatMap((z) =>
      Array.isArray(obj(z).firewallEventsAdaptive)
        ? (obj(z).firewallEventsAdaptive as unknown[])
        : [],
    );
  if (d.eventName || d.operationName || d.RayID || d.rayName || d.provider)
    return [d];
  throw new Error("Expected an array or an AWS, Azure or Cloudflare export.");
}
export function normalize(record: unknown): unknown {
  let r = obj(record);
  if (typeof r.CloudTrailEvent === "string" && r.CloudTrailEvent.trim()) {
    try {
      r = { ...r, ...obj(JSON.parse(r.CloudTrailEvent)) };
    } catch {
      return null;
    }
  }
  if (r.eventName || r["Event name"])
    return {
      provider: "AWS",
      id: r.eventID ?? r["Event ID"],
      time: r.eventTime ?? r["Event time"],
      action: r.eventName ?? r["Event name"],
      actor:
        obj(r.userIdentity).arn ??
        obj(r.userIdentity).userName ??
        r.Username ??
        r["User name"],
      resource:
        obj(Array.isArray(r.resources) ? r.resources[0] : null).ARN ??
        r["Resource name"],
      outcome:
        obj(r.responseElements).ConsoleLogin ??
        (r.errorCode || r["Error code"] ? "Failed" : "Unknown"),
    };
  if (r.operationName)
    return {
      provider: "Azure",
      id: r.eventDataId,
      time: r.eventTimestamp ?? r.time,
      action: obj(r.operationName).value ?? r.operationName,
      actor: r.caller,
      resource: r.resourceId,
      outcome: obj(r.status).value ?? r.status,
    };
  if (r.rayName || r.RayID || r.clientIP || r.ClientIP)
    return {
      provider: "Cloudflare",
      id: [
        r.rayName ?? r.RayID ?? r.clientIP ?? r.ClientIP,
        r.datetime ?? r.Datetime,
        r.source ?? r.Source,
        r.action ?? r.Action,
      ].join(":"),
      time: timestamp(r.datetime ?? r.Datetime),
      action: r.action ?? r.Action,
      actor: r.clientIP ?? r.ClientIP,
      resource: r.clientRequestHTTPHost ?? r.ClientRequestHost,
      outcome: r.action ?? r.Action,
    };
  return record;
}
