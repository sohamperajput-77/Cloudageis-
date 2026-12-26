import { normalize, extractRows } from "./exports";
import Papa from "papaparse";
import { analyze, ALERT_THRESHOLD } from "./lib/detection";

export const FLASK_ENABLED = (import.meta.env["VITE_FLASK_ENABLED"] ?? (import.meta.env.MODE === "test" ? "false" : "true")) === "true";
export const providers = ["AWS", "Azure", "Cloudflare"] as const;
export type Provider = (typeof providers)[number];
export const statuses = [
  "Open",
  "Investigating",
  "Contained",
  "Resolved",
] as const;
export type Status = (typeof statuses)[number];
export interface EventRecord {
  id: string;
  provider: Provider;
  time: string;
  action: string;
  actor: string;
  resource: string;
  outcome: string;
  raw: unknown;
}
export interface AlertRecord {
  version?: number;
  id: string;
  event_id: string;
  title: string;
  severity: "High" | "Critical" | "Medium" | "Low";
  score: number;
  reason: string;
  status: Status;
  history: { time: string; status: Status; note: string }[];
}
export interface Workspace {
  external_id?: string;
  name: string;
  email: string;
  demo: boolean;
  mfa: boolean;
  events: EventRecord[];
  alerts: AlertRecord[];
  inventory: {
    provider: Provider;
    name: string;
    kind: string;
    status: string;
  }[];
  connections: {
    id: string;
    provider: Provider;
    status: string;
    checked?: number;
    accepted?: number;
    duplicates?: number;
    rejected?: number;
  }[];
  sessions: { id: string; current: boolean }[];
  batches: {
    accepted: number;
    rejected: number;
    duplicates: number;
    issues: string[];
  }[];
}
export function eventAlert(e: EventRecord): AlertRecord | null {
  const raw =
    e.raw && typeof e.raw === "object"
      ? (e.raw as Record<string, unknown>)
      : {};
  const result = analyze({
    provider: e.provider,
    source: e.provider,
    event_type: e.action,
    user_name: e.actor,
    ip_address: String(raw["ip_address"] ?? "192.0.2.10"),
    country: String(raw["country"] ?? "USA"),
    resource: e.resource,
    status: e.outcome.toLowerCase(),
    created_at: e.time,
  });
  if (result.score < ALERT_THRESHOLD) return null;
  return {
    id: `alert-${e.id}`,
    event_id: e.id,
    title: `${e.action} · ${e.actor}`,
    severity: (result.severity[0]!.toUpperCase() +
      result.severity.slice(1)) as AlertRecord["severity"],
    score: result.score,
    reason: result.rules.join(" · "),
    status: "Open",
    history: [
      {
        time: e.time,
        status: "Open",
        note: `Detected by rules engine. ${result.mitre}`,
      },
    ],
  };
}
export function syntheticEvents(offset = 0, count = 24): EventRecord[] {
  return Array.from({ length: count }, (_, i) => {
    const n = offset + i;
    return {
      id: `synthetic-${n}`,
      provider: providers[n % 3]!,
      time: new Date(Date.now() - (count - i) * 120000).toISOString(),
      action: [
        "GetObject",
        "DeleteBucket",
        "ConsoleLogin",
        "SetIamPolicy",
        "StopLogging",
        "PutObject",
      ][n % 6]!,
      actor:
        n % 6 === 1 || n % 6 === 4
          ? "root"
          : ["svc-deploy", "analyst", "edge-agent"][n % 3]!,
      resource: ["prod-backups", "identity-tenant", "edge-gateway"][n % 3]!,
      outcome: n % 6 === 2 ? "failure" : "success",
      raw: {
        synthetic: true,
        country: n % 6 === 1 || n % 6 === 3 ? "Russia" : "USA",
        ip_address: "192.0.2.10",
      },
    };
  });
}
export function createDemo(): Workspace {
  const events = syntheticEvents();
  return {
    name: "Demo Analyst",
    email: "demo@cloudaegis.example",
    demo: true,
    mfa: false,
    events,
    alerts: events.flatMap((e) => {
      const a = eventAlert(e);
      return a ? [a] : [];
    }),
    inventory: providers.map((provider) => ({
      provider,
      name: `${provider.toLowerCase()}-collector-01`,
      kind: "Synthetic agent",
      status: "Healthy",
    })),
    connections: providers.map((provider) => ({
      id: provider,
      provider,
      status: "Simulated",
    })),
    sessions: [{ id: "demo-session", current: true }],
    batches: [],
  };
}
export function transition(
  s: Workspace,
  id: string,
  status: Status,
  note: string,
): Workspace {
  if (!note.trim())
    throw new Error("Add an investigation note before updating the incident.");
  if (!statuses.includes(status)) throw new Error("Invalid incident status.");
  if (!s.alerts.some((a) => a.id === id))
    throw new Error("Incident not found.");
  return {
    ...s,
    alerts: s.alerts.map((a) =>
      a.id === id
        ? {
            ...a,
            status,
            history: [
              ...a.history,
              { time: new Date().toISOString(), status, note: note.trim() },
            ],
          }
        : a,
    ),
  };
}
export function importRecords(s: Workspace, records: unknown[]): Workspace {
  if (records.length > 2000)
    throw new Error("Import up to 2,000 records at a time.");
  const existing = new Set(s.events.map((e) => e.id));
  const events: EventRecord[] = [];
  const issues: string[] = [];
  let duplicates = 0;
  records.forEach((r, index) => {
    if (!r || typeof r !== "object" || Array.isArray(r)) {
      issues.push(`Row ${index + 1}: expected an object.`);
      return;
    }
    const v = r as Record<string, unknown>;
    const required = [
      "id",
      "provider",
      "time",
      "action",
      "actor",
      "resource",
      "outcome",
    ];
    if (
      required.some((k) => typeof v[k] !== "string" || !String(v[k]).trim()) ||
      !providers.includes(v["provider"] as Provider) ||
      !Number.isFinite(Date.parse(String(v["time"])))
    ) {
      issues.push(
        `Row ${index + 1}: invalid provider, timestamp or missing required field.`,
      );
      return;
    }
    const e = {
      ...v,
      raw: v["raw"] ?? { synthetic: true },
    } as unknown as EventRecord;
    if (existing.has(e.id)) {
      duplicates++;
      return;
    }
    existing.add(e.id);
    events.push(e);
  });
  return {
    ...s,
    events: [...s.events, ...events],
    alerts: [
      ...s.alerts,
      ...events.flatMap((e) => {
        const a = eventAlert(e);
        return a ? [a] : [];
      }),
    ],
    batches: [
      { accepted: events.length, rejected: issues.length, duplicates, issues },
      ...s.batches,
    ],
  };
}
export function parseImport(text: string, json: boolean): unknown[] {
  text = text.replace(/^\uFEFF/, "");
  if (json) return extractRows(JSON.parse(text)).map(normalize);
  const parsed = Papa.parse<Record<string, string>>(text, {
    header: true,
    skipEmptyLines: true,
  });
  if (parsed.errors.length)
    throw new Error(parsed.errors[0]?.message ?? "Invalid CSV.");
  return parsed.data.map(normalize);
}
export async function api(
  path: string,
  body?: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  if (!FLASK_ENABLED)
    throw new Error(
      "Personal accounts are disabled. Connect your Flask server first.",
    );
  const response = await fetch(`/api/${path}`, {
    method: body ? "POST" : "GET",
    credentials: "same-origin",
    headers: body
      ? { "Content-Type": "application/json", "X-CloudAegis": "1" }
      : { Accept: "application/json" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json"))
    throw new Error(
      "Flask is unavailable: expected a JSON response from /api.",
    );
  const data = (await response.json()) as Record<string, unknown>;
  if (!response.ok || typeof data["error"] === "string")
    throw new Error(String(data["error"] ?? "The request failed."));
  return data;
}
export function asWorkspace(data: Record<string, unknown>): Workspace {
  if (
    typeof data["name"] !== "string" ||
    typeof data["email"] !== "string" ||
    typeof data["demo"] !== "boolean" ||
    typeof data["mfa"] !== "boolean" ||
    [
      "events",
      "alerts",
      "inventory",
      "connections",
      "sessions",
      "batches",
    ].some((k) => !Array.isArray(data[k]))
  )
    throw new Error("Flask returned an invalid workspace response.");
  return data as unknown as Workspace;
}
export async function savePdf(s: Workspace) {
  const { jsPDF } = await import("jspdf");
  const doc = new jsPDF();
  let y = 24;
  const line = (text: string, size = 11) => {
    doc.setFontSize(size);
    const lines = doc.splitTextToSize(text, 174) as string[];
    for (const t of lines) {
      if (y > 275) {
        doc.addPage();
        y = 24;
      }
      doc.text(t, 18, y);
      y += size * 0.48 + 3;
    }
  };
  line("CloudAegis | Security Operations Report", 18);
  line(
    s.demo
      ? "SYNTHETIC DEMO ONLY - not evidence of a real attack"
      : "Security workspace report",
  );
  line(`Generated: ${new Date().toISOString()}`);
  line(
    `Events: ${s.events.length} | Alerts: ${s.alerts.length} | Resolved: ${s.alerts.filter((a) => a.status === "Resolved").length}`,
  );
  y += 8;
  for (const a of s.alerts) {
    line(`${a.severity} ${a.score}/100 | ${a.title}`, 12);
    line(`Status: ${a.status} | ${a.reason}`);
    for (const h of a.history) line(`${h.time} | ${h.status} | ${h.note}`);
    y += 6;
  }
  doc.save("CloudAegis-security-report.pdf");
}
