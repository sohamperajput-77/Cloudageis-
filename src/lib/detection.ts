export type Severity = "low" | "medium" | "high" | "critical";

export interface LogInput {
  provider: string;
  source: string;
  event_type: string;
  user_name: string;
  ip_address: string;
  country: string;
  resource: string;
  status: string;
  created_at?: string;
}

export const TRUSTED_COUNTRIES = ["India", "USA", "United Kingdom"];
export const ALERT_THRESHOLD = 60;

const DESTRUCTIVE = /^(Delete|Terminate|Destroy|Drop|Purge)/i;
const PRIV = [
  "SetIamPolicy",
  "AttachUserPolicy",
  "CreateAccessKey",
  "AddRoleAssignment",
  "PutUserPolicy",
];
const RECON = ["PortScan", "DescribeInstances", "ListBuckets"];

const MITRE: Record<string, string> = {
  "Root account usage": "T1078 Valid Accounts",
  "Failed authentication": "T1110 Brute Force",
  "Suspicious geo-location": "T1078 Valid Accounts",
  "Destructive action on storage": "T1485 Data Destruction",
  "Privilege escalation": "T1098 Account Manipulation",
  "Network reconnaissance": "T1046 Network Service Discovery",
  "Off-hours activity": "T1078 Valid Accounts",
  "Logging tampering": "T1562 Impair Defenses",
};

export interface Detection {
  score: number;
  severity: Severity;
  rules: string[];
  mitre: string;
}

export function severityFor(score: number): Severity {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 30) return "medium";
  return "low";
}

export function analyze(log: LogInput): Detection {
  const hits: [string, number][] = [];
  if (log.user_name.toLowerCase() === "root")
    hits.push(["Root account usage", 30]);
  if (log.status === "failure") hits.push(["Failed authentication", 15]);
  if (!TRUSTED_COUNTRIES.includes(log.country))
    hits.push(["Suspicious geo-location", 25]);
  if (DESTRUCTIVE.test(log.event_type))
    hits.push(["Destructive action on storage", 35]);
  if (PRIV.includes(log.event_type)) hits.push(["Privilege escalation", 30]);
  if (RECON.includes(log.event_type)) hits.push(["Network reconnaissance", 30]);
  if (/StopLogging|DeleteTrail/i.test(log.event_type))
    hits.push(["Logging tampering", 40]);
  if (log.created_at) {
    const h = new Date(log.created_at).getUTCHours();
    if (h < 5) hits.push(["Off-hours activity", 10]);
  }
  const score = Math.min(
    100,
    hits.reduce((s, [, w]) => s + w, 0),
  );
  const top = [...hits].sort((a, b) => b[1] - a[1])[0];
  return {
    score,
    severity: severityFor(score),
    rules: hits.map(([r]) => r),
    mitre: top ? (MITRE[top[0]] ?? "") : "",
  };
}

const pick = <T>(a: T[]): T => a[Math.floor(Math.random() * a.length)] as T;

export function simulateLog(): LogInput {
  const provider = pick(["AWS", "Azure", "GCP"]);
  const source = { AWS: "CloudTrail", Azure: "Activity Log", GCP: "Audit Log" }[
    provider
  ]!;
  const malicious = Math.random() < 0.35;
  return {
    provider,
    source,
    event_type: malicious
      ? pick([
          "ConsoleLogin",
          "DeleteBucket",
          "SetIamPolicy",
          "CreateAccessKey",
          "PortScan",
          "StopLogging",
          "TerminateInstances",
        ])
      : pick([
          "ConsoleLogin",
          "GetObject",
          "PutObject",
          "ListUsers",
          "DescribeVolumes",
        ]),
    user_name: malicious
      ? pick(["root", "svc-deploy", "unknown", "bob"])
      : pick(["alice", "carol", "dev-ops", "analyst1"]),
    ip_address: `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
    country: malicious
      ? pick(["Russia", "China", "North Korea", "Brazil", "Iran", "India"])
      : pick(TRUSTED_COUNTRIES),
    resource: pick([
      "prod-backups",
      "s3://reports",
      "vm-web-01",
      "project-iam",
      "sg-web",
      "kv-secrets",
    ]),
    status: malicious ? pick(["failure", "success", "blocked"]) : "success",
    created_at: new Date().toISOString(),
  };
}
