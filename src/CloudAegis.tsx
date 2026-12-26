"use client";
import { normalize } from "./exports";
import { useEffect, useState, type FormEvent } from "react";
import { motion, MotionConfig } from "framer-motion";
import {
  Activity,
  ArrowRight,
  Bell,
  Check,
  ChevronRight,
  Cloud,
  Database,
  Download,
  FileText,
  Fingerprint,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Sun,
  Upload,
  X,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  Pie,
  PieChart,
  Cell,
} from "recharts";
import { toast } from "sonner";
import { Button } from "./components/ui/button";
import { Input } from "./components/ui/input";
import { Label } from "./components/ui/label";
import { Textarea } from "./components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "./components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "./components/ui/select";
import { Skeleton } from "./components/ui/skeleton";
import {
  FLASK_ENABLED,
  api,
  asWorkspace,
  createDemo,
  eventAlert,
  importRecords,
  parseImport,
  providers,
  savePdf,
  statuses,
  syntheticEvents,
  transition,
  type AlertRecord,
  type Provider,
  type Status,
  type Workspace,
} from "./CloudAegis.model";

export function CloudAegisLogo({ small = false }: { small?: boolean }) {
  return (
    <span className="flex items-center gap-2.5">
      <svg
        viewBox="0 0 64 64"
        className={small ? "h-9 w-9 text-primary" : "h-11 w-11 text-primary"}
        fill="none"
        aria-hidden="true"
      >
        <path
          d="M32 5 55 15v19c0 13-13 22-23 26C22 56 9 47 9 34V15L32 5Z"
          fill="currentColor"
          opacity=".12"
        />
        <path
          d="M32 5 55 15v19c0 13-13 22-23 26C22 56 9 47 9 34V15L32 5Z"
          stroke="currentColor"
          strokeWidth="3"
        />
        <path
          d="M21 36a7 7 0 0 1 0-14 11 11 0 0 1 21 0 7 7 0 0 1 1 14H21Z"
          stroke="currentColor"
          strokeWidth="3"
        />
        <path
          d="m26 39 5 5 10-11"
          stroke="currentColor"
          strokeWidth="3"
          strokeLinecap="round"
        />
      </svg>
      <span className="font-display text-xl font-semibold tracking-tight">
        CloudAegis
        <span className="block font-sans text-[9px] font-normal uppercase tracking-[.24em] text-muted-foreground">
          Intelligent cloud defense
        </span>
      </span>
    </span>
  );
}
const sections = [
  { name: "Overview", icon: LayoutDashboard },
  { name: "Log collection", icon: Database },
  { name: "Threat detection", icon: Radar },
  { name: "Incident response", icon: ShieldCheck },
  { name: "Agents & connections", icon: Server },
  { name: "Reports", icon: FileText },
  { name: "Settings", icon: Settings },
];
const fieldMap: Record<string, string[]> = {
  login: ["email", "password", "code"],
  register: ["name", "email", "password", "confirm"],
  forgot: ["email"],
  reset: ["password"],
  profile: ["name"],
  delete: ["password"],
  "mfa-start": ["password"],
  mfa: ["code"],
  connect: [],
};
const titles: Record<string, string> = {
  login: "Analyst sign in",
  register: "Create your account",
  forgot: "Recover your account",
  reset: "Set a new password",
  profile: "Update profile",
  delete: "Delete account permanently",
  "mfa-start": "Set up authenticator",
  mfa: "Verify authenticator code",
  connect: "Connect cloud provider",
};
function Filter({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: readonly string[];
  onChange: (v: string) => void;
}) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger aria-label={label} className="w-full sm:w-44">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {options.map((o) => (
          <SelectItem key={o} value={o}>
            {o}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
function Badge({ value }: { value: string }) {
  const color =
    value === "Critical"
      ? "text-critical bg-critical/10"
      : value === "High"
        ? "text-high bg-high/10"
        : value === "Medium"
          ? "text-medium bg-medium/10"
          : value === "Resolved" || value === "Healthy"
            ? "text-low bg-low/10"
            : "text-primary bg-primary/10";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-[11px] font-medium ${color}`}
    >
      <span className="h-1 w-1 rounded-full bg-current" />
      {value}
    </span>
  );
}

export default function CloudAegis() {
  const [workspace, setWorkspace] = useState<Workspace | null>(null);
  const [tab, setTab] = useState("Overview");
  const [collapsed, setCollapsed] = useState(false);
  const [mobile, setMobile] = useState(false);
  const [light, setLight] = useState(false);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [provider, setProvider] = useState("All providers");
  const [severity, setSeverity] = useState("All severities");
  const [status, setStatus] = useState("All statuses");
  const [form, changeForm] = useState<string | null>(null);
  const [shortLocal, setShortLocal] = useState(false);
  const [notice, setNotice] = useState("");
  function setForm(value: string | null) {
    setNotice("");
    changeForm(value);
  }
  const [selected, setSelected] = useState<AlertRecord | null>(null);
  const [note, setNote] = useState("");
  const [nextStatus, setNextStatus] = useState<Status>("Investigating");
  const [connectProvider, setConnectProvider] = useState<Provider>("AWS");
  const [secret, setSecret] = useState("");
  const [token, setToken] = useState("");
  async function refresh() {
    const s = asWorkspace(await api("state"));
    setWorkspace(s);
  }
  async function perform(
    path: string,
    body: Record<string, unknown>,
    refetch = true,
  ) {
    setBusy(true);
    try {
      const r = await api(path, body);
      if (refetch) await refresh();
      toast.success(String(r["message"] ?? "Request completed."));
      return r;
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Request failed.";
      if (form) setNotice(msg);
      toast.error(msg);
      return null;
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    setReady(true);
    if (!FLASK_ENABLED) return;
    void api("health")
      .then((h) => setShortLocal(h.localPasswords === true))
      .catch(() => {});
    const params = new URLSearchParams(window.location.search);
    const verify = params.get("verify");
    const reset = params.get("reset");
    if (reset) {
      setToken(reset);
      setForm("reset");
    } else if (verify) {
      void perform("verify", { token: verify }, false).then((r) => {
        if (r) {
          window.history.replaceState({}, "", "/");
          setNotice("Account verified. Please sign in.");
        }
      });
    } else {
      void api("state")
        .then(asWorkspace)
        .then(setWorkspace)
        .catch(() => {
          /* Signed-out landing is intentional. */
        });
    }
  }, []);
  useEffect(() => {
    document.documentElement.classList.toggle("aegis-light", light);
    return () => document.documentElement.classList.remove("aegis-light");
  }, [light]);
  const polling =
    !busy && workspace && !workspace.demo && workspace.connections.length > 0;
  const pendingSync = workspace?.connections.some((c) =>
    ["Queued", "Running"].includes(c.status),
  );
  useEffect(() => {
    if (!polling || !workspace) return;
    const active = workspace;
    let cancelled = false;
    const timer = window.setTimeout(
      async () => {
        if (cancelled) return;
        try {
          const next = asWorkspace(await api("state"));
          if (!cancelled && next.email === active.email)
            setWorkspace((old) => (old === active ? next : old));
        } catch {
          if (!cancelled)
            toast.error("Could not refresh. Reload to check your session.");
        }
      },
      pendingSync ? 5000 : 60000,
    );
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [workspace, polling, pendingSync]);
  const demo = () => {
    setWorkspace(createDemo());
    setTab("Overview");
    setForm(null);
    toast.success(
      "Isolated demo started. Nothing is saved or sent to cloud services.",
    );
  };
  const changeTab = (name: string) => {
    setTab(name);
    setQuery("");
    setProvider("All providers");
    setSeverity("All severities");
    setStatus("All statuses");
    setMobile(false);
  };
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!form) return;
    setNotice("");
    const values = Object.fromEntries(
      new FormData(e.currentTarget).entries(),
    ) as Record<string, string>;
    if (
      form === "login" &&
      values["email"] === "demo@cloudaegis.example" &&
      values["password"] === "CloudDemo!2026"
    ) {
      demo();
      return;
    }
    if (!FLASK_ENABLED) {
      toast.error("Personal accounts are disabled. Use Try Live Demo.");
      return;
    }
    if (
      shortLocal &&
      (form === "register" || form === "reset") &&
      Array.from(values.password ?? "").length > 6
    ) {
      setNotice("Use up to 6 characters for a local password.");
      return;
    }
    if (form === "register" && values["password"] !== values["confirm"]) {
      toast.error("Passwords must match.");
      return;
    }
    const body: Record<string, unknown> = { ...values };
    if (form === "connect") body["provider"] = connectProvider;
    if (form === "reset") body["token"] = token;
    const r = await perform(
      form,
      body,
      ["login", "profile", "mfa", "connect"].includes(form),
    );
    if (r) {
      if (["register", "forgot", "reset"].includes(form)) {
        if (form === "reset") {
          window.history.replaceState({}, "", "/");
          setToken("");
        }
        setForm("login");
        setNotice(
          form === "reset"
            ? "Password changed. Sign in with your new password."
            : String(r.message),
        );
        return;
      }
      if (form === "mfa-start") {
        setSecret(String(r["secret"] ?? ""));
        setForm("mfa");
      } else {
        setSecret("");
        if (form === "delete") setWorkspace(null);
        if (form === "reset") window.history.replaceState({}, "", "/");
        setForm(null);
      }
    }
  }
  async function simulate() {
    if (!workspace) return;
    if (!workspace.demo) {
      await perform("rerun", {});
      return;
    }
    const events = syntheticEvents(workspace.events.length, 9);
    setWorkspace({
      ...workspace,
      events: [...workspace.events, ...events],
      alerts: [
        ...workspace.alerts,
        ...events.flatMap((e) => {
          const a = eventAlert(e);
          return a ? [a] : [];
        }),
      ],
    });
    toast.success("9 synthetic events collected and analyzed.");
  }
  async function report() {
    if (!workspace) return;
    setBusy(true);
    try {
      if (workspace.demo) await savePdf(workspace);
      else {
        const r = await fetch("/api/report", {
          credentials: "same-origin",
          headers: { Accept: "application/pdf" },
        });
        if (
          !r.ok ||
          !r.headers.get("content-type")?.includes("application/pdf")
        )
          throw new Error("The server could not generate a PDF report.");
        const url = URL.createObjectURL(await r.blob());
        const a = document.createElement("a");
        a.href = url;
        a.download = "CloudAegis-security-report.pdf";
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
      toast.success("Security report downloaded.");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Export failed.");
    } finally {
      setBusy(false);
    }
  }
  async function upload(file: File | undefined) {
    if (!file || !workspace) return;
    setBusy(true);
    try {
      if (file.size > 1900000)
        throw new Error("Choose a file smaller than 1.9 MB.");
      const content = await file.text();
      const records = /\.(jsonl|ndjson)$/i.test(file.name)
        ? content
            .split(/\r?\n/)
            .filter((x) => x.trim())
            .map((line) => {
              try {
                return normalize(JSON.parse(line));
              } catch {
                return null;
              }
            })
        : parseImport(content, /\.json$/i.test(file.name));
      if (!records.length || records.length > 1000)
        throw new Error("Select 1 to 1,000 records per import.");
      if (workspace.demo) {
        const result = importRecords(workspace, records);
        setWorkspace(result);
        toast.success(
          `Import complete: ${result.batches[0]?.accepted} accepted, ${result.batches[0]?.rejected} rejected, ${result.batches[0]?.duplicates} duplicates.`,
        );
      } else {
        const result = await perform("import", { records });
        if (result)
          toast.info(
            result.accepted +
              " new · " +
              result.duplicates +
              " duplicates · " +
              result.rejected +
              " rejected",
          );
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Import failed.");
    } finally {
      setBusy(false);
    }
  }
  const events =
    workspace?.events.filter(
      (e) =>
        (provider === "All providers" || e.provider === provider) &&
        `${e.action} ${e.actor} ${e.resource}`
          .toLowerCase()
          .includes(query.toLowerCase()),
    ) ?? [];
  const alerts =
    workspace?.alerts.filter(
      (a) =>
        (severity === "All severities" || a.severity === severity) &&
        (status === "All statuses" || a.status === status) &&
        `${a.id} ${a.title} ${a.reason}`
          .toLowerCase()
          .includes(query.toLowerCase()),
    ) ?? [];
  const active =
    workspace?.alerts.filter((a) => a.status !== "Resolved").length ?? 0;
  const trend = Array.from({ length: 8 }, (_, i) => {
    const start = Date.now() - (8 - i) * 3600000;
    const within = (t: string) =>
      Date.parse(t) >= start && Date.parse(t) < start + 3600000;
    return {
      name: new Date(start).toISOString().slice(11, 16),
      events: workspace?.events.filter((e) => within(e.time)).length ?? 0,
      threats:
        workspace?.alerts.filter((a) => within(a.history[0].time)).length ?? 0,
    };
  });
  const chartColors = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)"];
  const filters = (
    <div className="mb-5 flex flex-wrap gap-3">
      <div className="relative min-w-48 flex-1">
        <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
        <Input
          aria-label="Search records"
          placeholder="Search actions, identities, resources…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="pl-9"
        />
      </div>
      {tab === "Log collection" ? (
        <Filter
          label="Provider filter"
          value={provider}
          options={["All providers", ...providers]}
          onChange={setProvider}
        />
      ) : (
        <>
          <Filter
            label="Severity filter"
            value={severity}
            options={["All severities", "Critical", "High", "Medium", "Low"]}
            onChange={setSeverity}
          />
          <Filter
            label="Status filter"
            value={status}
            options={["All statuses", ...statuses]}
            onChange={setStatus}
          />
        </>
      )}
    </div>
  );
  const alertTable = (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[600px] text-left text-sm">
        <thead className="border-b text-[10px] uppercase tracking-wider text-muted-foreground">
          <tr>
            <th className="p-4">Detection / identity</th>
            <th className="p-4">Severity</th>
            <th className="p-4">Risk score</th>
            <th className="p-4">Status</th>
            <th className="p-4">Action</th>
          </tr>
        </thead>
        <tbody>
          {(tab === "Overview" ? alerts.slice(0, 5) : alerts).map((a) => (
            <tr key={a.id} className="border-b border-border/60">
              <td className="max-w-64 p-4">
                <div className="font-medium">{a.title}</div>
                <div className="mt-1 truncate text-xs text-muted-foreground">
                  {a.reason}
                </div>
              </td>
              <td className="p-4">
                <Badge value={a.severity} />
              </td>
              <td className="p-4 font-mono">
                <span className="text-primary">{a.score}</span>
                <span className="text-muted-foreground"> / 100</span>
              </td>
              <td className="p-4">
                <Badge value={a.status} />
              </td>
              <td className="p-4">
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setSelected(a);
                    setNextStatus(
                      a.status === "Open"
                        ? "Investigating"
                        : a.status === "Resolved"
                          ? "Open"
                          : "Resolved",
                    );
                    setNote("");
                  }}
                >
                  Investigate
                  <ChevronRight className="h-3 w-3" />
                </Button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!alerts.length && (
        <p className="p-8 text-center text-muted-foreground">
          No alerts match these filters.
        </p>
      )}
    </div>
  );
  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen bg-background text-foreground">
        {!workspace ? (
          <>
            <header className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-5 py-6 sm:px-10">
              <CloudAegisLogo />
              <div className="flex items-center gap-2">
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label={light ? "Use dark mode" : "Use light mode"}
                  onClick={() => setLight(!light)}
                >
                  {light ? <Moon /> : <Sun />}
                </Button>
                <Button variant="outline" onClick={() => setForm("login")}>
                  Sign in
                </Button>
              </div>
            </header>
            <main className="mx-auto max-w-7xl px-5 sm:px-10">
              <div className="grid items-center gap-12 py-16 lg:grid-cols-[1.2fr_1fr] lg:py-24">
                <motion.div
                  initial={{ opacity: 0, y: 12 }}
                  animate={{ opacity: 1, y: 0 }}
                >
                  <div className="mb-7 inline-flex items-center gap-2 rounded-full border border-primary/25 bg-primary/5 px-3 py-1.5 font-mono text-[10px] uppercase tracking-widest text-primary">
                    <span className="h-1.5 w-1.5 rounded-full bg-primary" />{" "}
                    Security operations, unified
                  </div>
                  <h1 className="max-w-xl text-5xl font-semibold leading-[1.12] tracking-tight sm:text-6xl">
                    Your cloud.
                    <br />
                    Your visibility.
                    <br />
                    <span className="text-primary">Your defense.</span>
                  </h1>
                  <p className="mt-6 max-w-lg text-base leading-7 text-muted-foreground">
                    From the first suspicious event to the final response.
                    Collect, detect, and investigate across your cloud — in one
                    intelligent security workspace.
                  </p>
                  <div className="mt-8 flex flex-wrap gap-3">
                    <Button size="lg" onClick={demo} disabled={!ready}>
                      Try Live Demo
                      <ArrowRight className="h-4 w-4" />
                    </Button>
                    <Button
                      size="lg"
                      variant="outline"
                      onClick={() => setForm("register")}
                    >
                      Create account
                    </Button>
                  </div>
                  <p className="mt-4 flex items-center gap-2 text-xs text-muted-foreground">
                    <ShieldCheck className="h-3.5 w-3.5 text-primary" />
                    No cloud credentials. No setup. Synthetic data only.
                  </p>
                </motion.div>
                <div className="relative">
                  <div className="pointer-events-none absolute inset-8 rounded-full bg-primary/10 blur-3xl" />
                  <div className="panel relative overflow-hidden">
                    <div className="flex items-center justify-between border-b px-5 py-4">
                      <span className="flex items-center gap-2 text-xs font-medium">
                        <Activity className="h-4 w-4 text-primary" />
                        Cloud defense telemetry
                      </span>
                      <Badge value="Demo preview" />
                    </div>
                    <div className="p-6">
                      <div className="flex justify-between">
                        <div>
                          <p className="text-xs text-muted-foreground">
                            Monitoring coverage
                          </p>
                          <p className="mt-2 font-display text-4xl">
                            3{" "}
                            <span className="text-sm text-muted-foreground">
                              cloud providers
                            </span>
                          </p>
                        </div>
                        <ShieldCheck className="h-10 w-10 text-primary" />
                      </div>
                      <div
                        className="my-8 flex h-24 items-end gap-2"
                        aria-hidden="true"
                      >
                        {[
                          25, 38, 30, 55, 45, 62, 40, 76, 58, 88, 64, 94, 78,
                          100, 80, 92,
                        ].map((h, i) => (
                          <div
                            key={i}
                            className="flex-1 rounded-t-sm bg-primary/50"
                            style={{ height: `${h}%` }}
                          />
                        ))}
                      </div>
                      {providers.map((p) => (
                        <div
                          key={p}
                          className="flex items-center justify-between border-t py-3 text-sm"
                        >
                          <span className="flex items-center gap-3">
                            <Cloud className="h-4 w-4 text-muted-foreground" />
                            {p}
                          </span>
                          <span className="flex items-center gap-1.5 text-xs text-primary">
                            <Check className="h-3 w-3" />
                            Simulated collector
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
              <div className="grid gap-4 border-t pt-10 md:grid-cols-3">
                {[
                  {
                    n: "01",
                    icon: Database,
                    title: "Collect every signal",
                    desc: "Unified AWS, Azure and Cloudflare activity. Search, filter and import structured logs.",
                  },
                  {
                    n: "02",
                    icon: Radar,
                    title: "Find what matters",
                    desc: "Explainable risk scores and weighted detection rules turn noise into actionable threats.",
                  },
                  {
                    n: "03",
                    icon: ShieldCheck,
                    title: "Respond with confidence",
                    desc: "Investigate incidents, record your decisions and export a complete security report.",
                  },
                ].map(({ n, icon: Icon, title, desc }) => (
                  <div key={n} className="rounded-xl border bg-card p-6">
                    <div className="flex justify-between">
                      <Icon className="h-5 w-5 text-primary" />
                      <span className="font-mono text-xs text-muted-foreground">
                        {n}
                      </span>
                    </div>
                    <h2 className="mt-6 text-lg font-medium">{title}</h2>
                    <p className="mt-3 text-sm leading-6 text-muted-foreground">
                      {desc}
                    </p>
                  </div>
                ))}
              </div>
              <div className="my-10 rounded-lg border border-primary/20 bg-primary/5 p-4 text-sm text-muted-foreground">
                <strong className="text-foreground">
                  Built for a cybersecurity viva.
                </strong>{" "}
                The public demo runs only in memory and resets on reload.{" "}
                {FLASK_ENABLED
                  ? "Flask integration is enabled for personal accounts."
                  : "Personal accounts and real provider credentials are disabled until your Flask server is configured."}
              </div>
            </main>
            <footer className="mx-auto flex max-w-7xl flex-wrap justify-between gap-3 border-t px-5 py-6 text-xs text-muted-foreground sm:px-10">
              <span>CloudAegis · Intelligent cloud security</span>
              <span>
                B.Sc. Cybersecurity & Digital Forensics · Viva Edition
              </span>
            </footer>
          </>
        ) : (
          <div className="flex min-h-screen">
            <aside
              className={`${mobile ? "fixed inset-y-0 left-0 z-40 flex shadow-xl" : "hidden md:flex"} ${collapsed ? "w-20" : "w-64"} shrink-0 flex-col border-r bg-sidebar transition-[width]`}
            >
              <div className="flex h-24 items-center justify-between px-5">
                {collapsed ? (
                  <Cloud className="h-7 w-7 text-primary" />
                ) : (
                  <CloudAegisLogo small />
                )}
                <Button
                  className="md:hidden"
                  variant="ghost"
                  size="icon"
                  aria-label="Close navigation"
                  onClick={() => setMobile(false)}
                >
                  <X />
                </Button>
              </div>
              <div className="px-4 pb-4 text-[9px] uppercase tracking-[.2em] text-muted-foreground">
                {collapsed ? "SOC" : "Security workspace"}
              </div>
              <nav
                aria-label="Security navigation"
                className="flex-1 space-y-1 px-3"
              >
                {sections.map(({ name, icon: Icon }, i) => (
                  <div key={name}>
                    {i === 4 && !collapsed && (
                      <p className="px-3 pb-3 pt-8 text-[9px] uppercase tracking-[.2em] text-muted-foreground">
                        Workspace
                      </p>
                    )}
                    <button
                      title={collapsed ? name : undefined}
                      aria-label={name}
                      aria-current={tab === name ? "page" : undefined}
                      onClick={() => changeTab(name)}
                      className={`flex w-full items-center gap-3 rounded-lg px-3 py-3 text-sm transition-colors ${tab === name ? "bg-primary/10 text-primary" : "text-muted-foreground hover:bg-sidebar-accent hover:text-foreground"}`}
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      {!collapsed && name}
                    </button>
                  </div>
                ))}
              </nav>
              {!collapsed && (
                <div className="m-4 rounded-lg border border-primary/20 bg-primary/5 p-4">
                  <div className="flex items-center gap-2 text-xs text-primary">
                    <ShieldCheck className="h-4 w-4" />
                    {workspace.demo ? "Isolated demo" : "Personal workspace"}
                  </div>
                  <p className="mt-2 text-[11px] leading-5 text-muted-foreground">
                    {workspace.demo
                      ? "Synthetic telemetry. No real infrastructure is connected."
                      : "Session secured by your Flask server."}
                  </p>
                </div>
              )}
              <Button
                variant="ghost"
                className="m-3"
                aria-label="Sign out"
                onClick={async () => {
                  if (!workspace.demo) {
                    const r = await perform("logout", {}, false);
                    if (!r) return;
                  }
                  setWorkspace(null);
                  setSelected(null);
                  setForm(null);
                }}
              >
                <LogOut className="h-4 w-4" />
                {!collapsed && "Sign out"}
              </Button>
            </aside>
            {mobile && (
              <button
                className="fixed inset-0 z-30 bg-background/80 md:hidden"
                aria-label="Dismiss navigation"
                onClick={() => setMobile(false)}
              />
            )}
            <main className="min-w-0 flex-1">
              <header className="flex h-20 items-center justify-between gap-3 border-b px-5 lg:px-8">
                <div className="flex min-w-0 items-center gap-3">
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label="Toggle navigation"
                    aria-expanded={mobile || !collapsed}
                    onClick={() => {
                      if (window.innerWidth < 768) setMobile(!mobile);
                      else setCollapsed(!collapsed);
                    }}
                  >
                    <Menu className="h-5 w-5" />
                  </Button>
                  <span className="truncate text-xs text-muted-foreground">
                    Workspace <span className="mx-2">/</span>
                    <span className="text-foreground">{tab}</span>
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <span className="hidden rounded border border-primary/30 bg-primary/5 px-2 py-1 font-mono text-[10px] text-primary sm:block">
                    {workspace.demo ? "DEMO MODE" : "PERSONAL"}
                  </span>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={light ? "Use dark mode" : "Use light mode"}
                    onClick={() => setLight(!light)}
                  >
                    {light ? (
                      <Moon className="h-4 w-4" />
                    ) : (
                      <Sun className="h-4 w-4" />
                    )}
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label="View open alerts"
                    onClick={() => {
                      changeTab("Incident response");
                      setStatus("Open");
                    }}
                  >
                    <Bell className="h-4 w-4" />
                  </Button>
                  <div className="flex h-8 w-8 items-center justify-center rounded-full bg-primary/10 text-xs text-primary">
                    {workspace.name.slice(0, 2).toUpperCase()}
                  </div>
                </div>
              </header>
              <div className="mx-auto max-w-[1500px] p-5 lg:p-8">
                <div className="mb-7 flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <p className="mb-2 font-mono text-[10px] uppercase tracking-[.18em] text-primary">
                      {workspace.demo
                        ? "Synthetic security operations"
                        : "Security operations"}
                    </p>
                    <h1 className="text-2xl font-semibold">
                      {tab === "Overview" ? "Security overview" : tab}
                    </h1>
                    <p className="mt-2 text-sm text-muted-foreground">
                      {tab === "Overview"
                        ? `Welcome back, ${workspace.name}. Here’s your cloud security posture.`
                        : "Collect signals. Understand threats. Take decisive action."}
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <Button variant="outline" onClick={report} disabled={busy}>
                      <Download className="h-4 w-4" />
                      <span className="hidden sm:inline">Export report</span>
                    </Button>
                    <Button onClick={simulate} disabled={busy}>
                      <RefreshCw className="h-4 w-4" />
                      {workspace.demo ? "Simulate events" : "Run detection"}
                    </Button>
                  </div>
                </div>
                <div className="mb-6 flex items-center gap-3 rounded-lg border border-primary/20 bg-primary/5 px-4 py-3 text-xs">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-primary" />
                  <span>
                    {workspace.demo
                      ? "Demo environment — all activity is synthetic, kept in memory and cleared on reload. No real cloud access."
                      : "Connect a provider or import an export under Log collection. Scans run automatically when events arrive."}
                  </span>
                </div>
                {busy && (
                  <div
                    role="status"
                    aria-label="Loading workspace"
                    className="mb-4 grid grid-cols-3 gap-3"
                  >
                    <Skeleton className="h-16" />
                    <Skeleton className="h-16" />
                    <Skeleton className="h-16" />
                  </div>
                )}
                <motion.div
                  key={tab}
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.18 }}
                >
                  {tab === "Overview" && (
                    <>
                      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                        {[
                          {
                            label: "Events collected",
                            value: workspace.events.length,
                            icon: Database,
                            detail: "Across 3 cloud providers",
                          },
                          {
                            label: "Active threats",
                            value: active,
                            icon: Radar,
                            detail: "Awaiting analyst response",
                          },
                          {
                            label: "Critical alerts",
                            value: workspace.alerts.filter(
                              (a) =>
                                a.severity === "Critical" &&
                                a.status !== "Resolved",
                            ).length,
                            icon: Activity,
                            detail: "Priority investigation",
                          },
                          {
                            label: "Resolved incidents",
                            value: workspace.alerts.filter(
                              (a) => a.status === "Resolved",
                            ).length,
                            icon: ShieldCheck,
                            detail: "Response completed",
                          },
                        ].map(({ label, value, icon: Icon, detail }) => (
                          <div
                            key={label}
                            className="rounded-xl border bg-card p-5"
                          >
                            <div className="flex justify-between text-xs text-muted-foreground">
                              <span>{label}</span>
                              <Icon className="h-4 w-4 text-primary" />
                            </div>
                            <p className="mt-4 font-display text-3xl font-semibold">
                              {value.toLocaleString()}
                            </p>
                            <p className="mt-3 text-[11px] text-muted-foreground">
                              {detail}
                            </p>
                          </div>
                        ))}
                      </div>
                      <div className="my-6 grid gap-5 xl:grid-cols-[1.8fr_1fr]">
                        <section className="rounded-xl border bg-card p-5">
                          <div className="flex flex-wrap justify-between gap-2">
                            <h2 className="text-sm font-medium">
                              Event & threat activity
                            </h2>
                            <div className="flex gap-3 text-[10px] text-muted-foreground">
                              <span>● Events</span>
                              <span className="text-chart-2">● Threats</span>
                            </div>
                          </div>
                          <p className="mt-1 text-[11px] text-muted-foreground">
                            Distribution by collection batch · synthetic
                            telemetry
                          </p>
                          <div
                            className="mt-6 h-64"
                            role="img"
                            aria-label={`${workspace.events.length} events and ${workspace.alerts.length} alerts distributed across eight hours · UTC`}
                          >
                            <ResponsiveContainer width="100%" height="100%">
                              <AreaChart data={trend}>
                                <CartesianGrid
                                  stroke="var(--border)"
                                  vertical={false}
                                />
                                <XAxis
                                  dataKey="name"
                                  tick={{
                                    fill: "var(--muted-foreground)",
                                    fontSize: 10,
                                  }}
                                  axisLine={false}
                                  tickLine={false}
                                />
                                <YAxis
                                  allowDecimals={false}
                                  tick={{
                                    fill: "var(--muted-foreground)",
                                    fontSize: 10,
                                  }}
                                  axisLine={false}
                                  tickLine={false}
                                  width={25}
                                />
                                <Tooltip
                                  contentStyle={{
                                    background: "var(--popover)",
                                    borderColor: "var(--border)",
                                    color: "var(--foreground)",
                                  }}
                                />
                                <Area
                                  isAnimationActive={false}
                                  type="monotone"
                                  dataKey="events"
                                  stroke="var(--primary)"
                                  fill="var(--primary)"
                                  fillOpacity={0.1}
                                  strokeWidth={2}
                                />
                                <Area
                                  isAnimationActive={false}
                                  type="monotone"
                                  dataKey="threats"
                                  stroke="var(--chart-2)"
                                  fill="var(--chart-2)"
                                  fillOpacity={0.05}
                                  strokeWidth={2}
                                />
                              </AreaChart>
                            </ResponsiveContainer>
                          </div>
                        </section>
                        <section className="rounded-xl border bg-card p-5">
                          <h2 className="text-sm font-medium">
                            Cloud coverage
                          </h2>
                          <p className="mt-1 text-[11px] text-muted-foreground">
                            Events by provider
                          </p>
                          <div
                            className="h-48"
                            role="img"
                            aria-label="Provider event distribution"
                          >
                            <ResponsiveContainer width="100%" height="100%">
                              <PieChart>
                                <Pie
                                  data={providers.map((name) => ({
                                    name,
                                    value: workspace.events.filter(
                                      (e) => e.provider === name,
                                    ).length,
                                  }))}
                                  dataKey="value"
                                  innerRadius={52}
                                  outerRadius={70}
                                  paddingAngle={5}
                                  stroke="none"
                                  isAnimationActive={false}
                                >
                                  {providers.map((p, i) => (
                                    <Cell key={p} fill={chartColors[i]} />
                                  ))}
                                </Pie>
                                <Tooltip
                                  contentStyle={{
                                    background: "var(--popover)",
                                    borderColor: "var(--border)",
                                    color: "var(--foreground)",
                                  }}
                                />
                              </PieChart>
                            </ResponsiveContainer>
                          </div>
                          {providers.map((p, i) => (
                            <div
                              key={p}
                              className="flex justify-between py-1.5 text-xs"
                            >
                              <span className="flex items-center gap-2">
                                <span
                                  className="h-2 w-2 rounded-sm"
                                  style={{ background: chartColors[i] }}
                                />
                                {p}
                              </span>
                              <span className="font-mono">
                                {
                                  workspace.events.filter(
                                    (e) => e.provider === p,
                                  ).length
                                }
                              </span>
                            </div>
                          ))}
                        </section>
                      </div>
                      <section className="overflow-hidden rounded-xl border bg-card">
                        <div className="flex items-center justify-between border-b p-5">
                          <h2 className="text-sm font-medium">
                            Priority alerts{" "}
                            <span className="ml-2 text-muted-foreground">
                              {active} active
                            </span>
                          </h2>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => changeTab("Incident response")}
                          >
                            View all
                            <ArrowRight className="h-3 w-3" />
                          </Button>
                        </div>
                        {alertTable}
                      </section>
                    </>
                  )}
                  {tab === "Log collection" && (
                    <section className="rounded-xl border bg-card p-5">
                      <div className="mb-5 flex flex-wrap justify-between gap-3">
                        <div>
                          <h2 className="text-sm font-medium">
                            Cloud event stream
                          </h2>
                          <p className="mt-2 text-xs text-muted-foreground">
                            AWS CloudTrail, Azure Activity Log or Cloudflare
                            firewall exports. Up to 1,000 records, 1.9 MB.
                            Normalized fields: id, provider, time (ISO), action,
                            actor, resource, outcome, raw (optional).
                          </p>
                        </div>
                        <Button variant="outline" asChild>
                          <label className="cursor-pointer">
                            <Upload className="h-4 w-4" />
                            Import CSV / JSON
                            <input
                              aria-label="Import event file"
                              type="file"
                              accept=".csv,.json,.jsonl,.ndjson"
                              className="sr-only"
                              disabled={busy}
                              onChange={(e) => {
                                void upload(e.target.files?.[0]);
                                e.target.value = "";
                              }}
                            />
                          </label>
                        </Button>
                      </div>
                      {filters}
                      <div className="overflow-x-auto">
                        <table className="w-full min-w-[700px] text-left text-xs">
                          <thead className="border-b uppercase tracking-wider text-muted-foreground">
                            <tr>
                              {[
                                "Time",
                                "Provider",
                                "Action",
                                "Actor",
                                "Resource",
                                "Outcome",
                                "Raw",
                              ].map((k) => (
                                <th className="py-3 pr-4" key={k}>
                                  {k}
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {events
                              .slice(-200)
                              .reverse()
                              .map((e) => (
                                <tr key={e.id} className="border-b">
                                  <td className="py-4 pr-4 font-mono">
                                    {new Date(e.time).toLocaleTimeString()}
                                  </td>
                                  <td className="pr-4">
                                    <Badge value={e.provider} />
                                  </td>
                                  <td className="pr-4 font-medium">
                                    {e.action}
                                  </td>
                                  <td className="pr-4">{e.actor}</td>
                                  <td className="pr-4 text-muted-foreground">
                                    {e.resource}
                                  </td>
                                  <td className="pr-4">{e.outcome}</td>
                                  <td>
                                    <details>
                                      <summary className="cursor-pointer text-primary">
                                        View JSON
                                      </summary>
                                      <pre className="max-w-48 whitespace-pre-wrap break-all py-2">
                                        {JSON.stringify(e.raw, null, 2)}
                                      </pre>
                                    </details>
                                  </td>
                                </tr>
                              ))}
                          </tbody>
                        </table>
                      </div>
                      <p className="mt-4 text-xs text-muted-foreground">
                        {events.length} matching events. Showing the latest 200.
                      </p>
                      {workspace.batches.map((b, i) => (
                        <div
                          key={i}
                          className="mt-4 rounded border p-3 text-xs"
                        >
                          Batch: {b.accepted} accepted · {b.rejected} rejected ·{" "}
                          {b.duplicates} duplicates
                          {b.issues.map((issue, n) => (
                            <p key={n} className="mt-1 text-high">
                              {issue}
                            </p>
                          ))}
                        </div>
                      ))}
                    </section>
                  )}
                  {(tab === "Threat detection" ||
                    tab === "Incident response") && (
                    <>
                      <section className="rounded-xl border bg-card p-5">
                        {filters}
                        {alertTable}
                      </section>
                      {tab === "Threat detection" && (
                        <div className="mt-5 rounded-xl border bg-card p-5">
                          <h2 className="text-sm font-medium">
                            Detection rules
                          </h2>
                          <p className="mt-3 text-sm leading-6 text-muted-foreground">
                            {workspace.demo ? (
                              <>
                                Eight weighted rules inspect root usage, failed
                                authentication, geography, destructive actions,
                                privilege escalation, reconnaissance, logging
                                tampering and off-hours activity. Scores are
                                capped at 100. Scores of 60+ raise alerts; 80+
                                are Critical. Demo rules are illustrative and
                                not a production detection service.
                              </>
                            ) : (
                              <>
                                Version 1 flags logging changes (95), access
                                changes (80), edge blocks or challenges (50),
                                and failed console logins (25). Scores express
                                review priority. The workspace shows up to 500
                                records per section.
                              </>
                            )}
                          </p>
                        </div>
                      )}
                    </>
                  )}
                  {tab === "Agents & connections" && (
                    <>
                      <div className="mb-5 flex justify-between gap-3">
                        <h2 className="text-lg">Cloud collectors</h2>
                        <Button
                          onClick={() => setForm("connect")}
                          disabled={workspace.demo || !FLASK_ENABLED}
                        >
                          <Plus className="h-4 w-4" />
                          Connect provider
                        </Button>
                      </div>
                      <div className="grid gap-4 lg:grid-cols-3">
                        {workspace.connections.map((c) => (
                          <div
                            key={c.id}
                            className="rounded-xl border bg-card p-5"
                          >
                            <Cloud className="h-7 w-7 text-primary" />
                            <h3 className="mt-4 text-lg">{c.provider}</h3>
                            <div className="mt-3">
                              <Badge value={c.status} />
                            </div>
                            <p className="my-4 text-xs leading-6 text-muted-foreground">
                              {workspace.demo
                                ? "Synthetic collector. No provider credentials are stored or transmitted."
                                : "Read-only · Checks the previous hour every 15 minutes."}
                            </p>
                            {c.checked && (
                              <p className="mb-3 text-xs">
                                Last attempt{" "}
                                {new Date(c.checked * 1000).toLocaleString()}
                                <br />
                                {c.status === "Failed"
                                  ? "Check credentials, region, and read permissions before retrying."
                                  : c.status === "Synced"
                                    ? [
                                        c.accepted ?? 0,
                                        "new ·",
                                        c.duplicates ?? 0,
                                        "duplicates ·",
                                        c.rejected ?? 0,
                                        "rejected",
                                      ].join(" ")
                                    : ""}
                              </p>
                            )}
                            <div className="flex gap-2">
                              <Button
                                variant="outline"
                                size="sm"
                                disabled={
                                  busy ||
                                  ["Queued", "Running"].includes(c.status)
                                }
                                onClick={async () => {
                                  if (workspace.demo) await simulate();
                                  else await perform("sync", { id: c.id });
                                }}
                              >
                                Sync now
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                disabled={busy}
                                onClick={async () => {
                                  if (workspace.demo) {
                                    setWorkspace({
                                      ...workspace,
                                      connections: workspace.connections.filter(
                                        (x) => x.id !== c.id,
                                      ),
                                      inventory: workspace.inventory.filter(
                                        (x) => x.provider !== c.provider,
                                      ),
                                    });
                                    toast.success(
                                      "Synthetic connection removed. Reset the demo to restore it.",
                                    );
                                  } else
                                    await perform("disconnect", { id: c.id });
                                }}
                              >
                                Disconnect
                              </Button>
                            </div>
                          </div>
                        ))}
                      </div>
                      <h2 className="mb-4 mt-8 text-lg">Agent inventory</h2>
                      {workspace.inventory.map((i, n) => (
                        <div
                          key={n}
                          className="mb-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-card p-4"
                        >
                          <span className="flex items-center gap-3">
                            <Server className="h-4 w-4 text-primary" />
                            <span className="text-sm">
                              {i.name}
                              <span className="mt-1 block text-xs text-muted-foreground">
                                {i.provider} · {i.kind}
                              </span>
                            </span>
                          </span>
                          <Badge value={i.status} />
                        </div>
                      ))}
                    </>
                  )}
                  {tab === "Reports" && (
                    <section className="rounded-xl border bg-card p-8">
                      <FileText className="h-10 w-10 text-primary" />
                      <h2 className="mt-5 text-xl">
                        Security operations report
                      </h2>
                      <p className="my-4 max-w-2xl text-sm leading-7 text-muted-foreground">
                        Download a real, paginated PDF with event counts, alert
                        scores, detection reasons, incident status and
                        timestamped investigation history. Synthetic reports are
                        clearly marked as demo data.
                      </p>
                      <Button onClick={report} disabled={busy}>
                        <Download className="h-4 w-4" />
                        Download PDF
                      </Button>
                      <div className="mt-8 grid gap-4 sm:grid-cols-3">
                        {[
                          ["Events analyzed", workspace.events.length],
                          ["Alerts raised", workspace.alerts.length],
                          [
                            "Resolved",
                            workspace.alerts.filter(
                              (a) => a.status === "Resolved",
                            ).length,
                          ],
                        ].map(([k, v]) => (
                          <div key={k} className="rounded-lg border p-4">
                            <p className="text-xs text-muted-foreground">{k}</p>
                            <p className="mt-3 text-2xl">{v}</p>
                          </div>
                        ))}
                      </div>
                    </section>
                  )}
                  {tab === "Settings" && (
                    <div className="space-y-5">
                      <section className="rounded-xl border bg-card p-6">
                        <h2 className="text-lg">Analyst profile</h2>
                        <p className="mt-3 text-sm">{workspace.name}</p>
                        <p className="mt-1 text-sm text-muted-foreground">
                          {workspace.email}
                        </p>
                        <div className="mt-5 flex flex-wrap gap-3">
                          <Button
                            variant="outline"
                            disabled={workspace.demo || !FLASK_ENABLED}
                            onClick={() => setForm("profile")}
                          >
                            Edit profile
                          </Button>
                          <Button
                            variant="outline"
                            onClick={() => setLight(!light)}
                          >
                            {light ? (
                              <Moon className="h-4 w-4" />
                            ) : (
                              <Sun className="h-4 w-4" />
                            )}
                            Switch appearance
                          </Button>
                          {workspace.demo && (
                            <Button variant="outline" onClick={demo}>
                              <RefreshCw className="h-4 w-4" />
                              Reset synthetic demo
                            </Button>
                          )}
                        </div>
                      </section>
                      <section className="rounded-xl border bg-card p-6">
                        <h2 className="flex items-center gap-2 text-lg">
                          <Fingerprint className="h-5 w-5 text-primary" />
                          Account security
                        </h2>
                        <p className="my-4 text-sm text-muted-foreground">
                          {workspace.demo
                            ? "Personal profile, MFA, provider secrets and account deletion are disabled in the isolated demo."
                            : `Authenticator MFA: ${workspace.mfa ? "Enabled" : "Not enabled"}`}
                        </p>
                        <div className="flex flex-wrap gap-3">
                          <Button
                            variant="outline"
                            disabled={workspace.demo || !FLASK_ENABLED}
                            onClick={() => setForm("mfa-start")}
                          >
                            Set up MFA
                          </Button>
                          <Button
                            variant="destructive"
                            disabled={workspace.demo || !FLASK_ENABLED}
                            onClick={() => setForm("delete")}
                          >
                            Delete account
                          </Button>
                        </div>
                        <h3 className="mt-6 text-sm">Active sessions</h3>
                        {workspace.sessions.map((s) => (
                          <div
                            key={s.id}
                            className="mt-3 flex items-center justify-between border-t pt-3 text-xs"
                          >
                            <span>
                              {s.current ? "Current session" : "Other session"}
                            </span>
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={s.current || workspace.demo || busy}
                              onClick={() => perform("revoke", { id: s.id })}
                            >
                              Revoke
                            </Button>
                          </div>
                        ))}
                      </section>
                    </div>
                  )}
                </motion.div>
                <footer className="mt-8 flex flex-wrap justify-between gap-2 text-[10px] text-muted-foreground">
                  <span>CloudAegis · Viva Edition</span>
                  <span>
                    {workspace.demo
                      ? "Memory-only sandbox · reload resets all changes"
                      : "Same-origin Flask integration"}
                  </span>
                </footer>
              </div>
            </main>
          </div>
        )}
        <Dialog
          open={!!form}
          onOpenChange={(open) => {
            if (!open) {
              setForm(null);
              setSecret("");
            }
          }}
        >
          <DialogContent className="max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{titles[form ?? ""] ?? "Account"}</DialogTitle>
              <DialogDescription>
                {FLASK_ENABLED
                  ? shortLocal
                    ? "New local passwords can have up to 6 characters. Verification and reset links appear in your VS Code terminal."
                    : "Use at least 12 characters for a new password."
                  : "Personal accounts are disabled until VITE_FLASK_ENABLED=true and your same-origin Flask server is running."}
              </DialogDescription>
            </DialogHeader>
            {form === "login" && (
              <div className="rounded-lg border border-primary/20 bg-primary/5 p-3 text-xs">
                <p>Demo access: demo@cloudaegis.example / CloudDemo!2026</p>
                <Button className="mt-3 w-full" onClick={demo}>
                  Enter isolated demo
                </Button>
              </div>
            )}
            {secret && (
              <div className="rounded border p-3 text-sm">
                <p>
                  Add this secret to your authenticator, then enter its code. It
                  is not stored in this browser.
                </p>
                <code className="mt-2 block break-all">{secret}</code>
              </div>
            )}
            {notice && (
              <p
                role="status"
                className="rounded-md border border-primary/40 bg-primary/10 p-3 text-sm"
              >
                {notice}
              </p>
            )}
            <form key={form} onSubmit={submit} className="space-y-4">
              {form === "connect" && (
                <p className="text-sm text-muted-foreground">
                  {connectProvider === "AWS"
                    ? "Use a read-only role with CloudTrail LookupEvents and Bedrock ListAgents. Copy the external ID below into the role trust policy. The worker needs AWS credentials to assume that role."
                    : connectProvider === "Azure"
                      ? "Use a service principal authorized to read Activity Logs and resources in the selected subscription."
                      : "Use a zone-scoped token with Zone Analytics Read. Never use your global API key."}
                </p>
              )}
              {form === "connect" && (
                <Filter
                  label="Cloud provider"
                  value={connectProvider}
                  options={providers}
                  onChange={(v) => setConnectProvider(v as Provider)}
                />
              )}
              {(form === "connect"
                ? connectProvider === "AWS"
                  ? ["role_arn", "region", "external_id"]
                  : connectProvider === "Azure"
                    ? [
                        "tenant_id",
                        "client_id",
                        "client_secret",
                        "subscription_id",
                      ]
                    : ["zone_id", "token"]
                : (fieldMap[form ?? ""] ?? [])
              ).map((k) => (
                <div key={k} className="space-y-2">
                  <Label htmlFor={`account-${k}`}>
                    {k
                      .replaceAll("_", " ")
                      .replace(/^./, (c) => c.toUpperCase())}
                    {k === "code" && form === "login" ? " (optional MFA)" : ""}
                  </Label>
                  <Input
                    id={`account-${k}`}
                    name={k}
                    readOnly={k === "external_id"}
                    defaultValue={
                      k === "external_id" ? workspace?.external_id : undefined
                    }
                    type={
                      [
                        "password",
                        "confirm",
                        "client_secret",
                        "token",
                      ].includes(k)
                        ? "password"
                        : k === "email"
                          ? "email"
                          : "text"
                    }
                    autoComplete={
                      k === "password"
                        ? form === "login"
                          ? "current-password"
                          : "new-password"
                        : k === "email"
                          ? "email"
                          : "off"
                    }
                    required={!(k === "code" && form === "login")}
                    disabled={!FLASK_ENABLED && form !== "login"}
                    minLength={
                      ["password", "confirm"].includes(k) &&
                      (form === "register" || form === "reset") &&
                      !shortLocal
                        ? 12
                        : undefined
                    }
                  />
                </div>
              ))}
              <Button
                type="submit"
                className="w-full"
                disabled={busy || (!FLASK_ENABLED && form !== "login")}
              >
                {form === "delete" ? "Confirm permanent deletion" : "Continue"}
              </Button>
            </form>
            {form === "login" && (
              <div className="flex justify-between">
                <Button variant="link" onClick={() => setForm("forgot")}>
                  Forgot password?
                </Button>
                <Button variant="link" onClick={() => setForm("register")}>
                  Register
                </Button>
              </div>
            )}
          </DialogContent>
        </Dialog>
        <Dialog
          open={!!selected}
          onOpenChange={(open) => {
            if (!open) setSelected(null);
          }}
        >
          <DialogContent className="max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Investigate incident</DialogTitle>
              <DialogDescription>{selected?.title}</DialogDescription>
            </DialogHeader>
            {selected && (
              <>
                <div className="flex gap-3">
                  <Badge value={selected.severity} />
                  <Badge value={selected.status} />
                  <span className="text-sm">{selected.score}/100</span>
                </div>
                <p className="text-sm text-muted-foreground">
                  {selected.reason}
                </p>
                <details>
                  <summary>Evidence · {selected.id}</summary>
                  <pre className="whitespace-pre-wrap break-all text-xs">
                    {JSON.stringify(
                      workspace?.events.find((e) => e.id === selected.event_id)
                        ?.raw ?? selected.event_id,
                      null,
                      2,
                    )}
                  </pre>
                </details>
                <div className="space-y-3 rounded-lg border p-4">
                  {selected.history.map((h, i) => (
                    <div key={i} className="border-l-2 border-primary/40 pl-3">
                      <p className="text-xs font-medium">
                        {h.status}{" "}
                        <span className="text-muted-foreground">
                          · {new Date(h.time).toLocaleString()}
                        </span>
                      </p>
                      <p className="mt-1 text-xs text-muted-foreground">
                        {h.note}
                      </p>
                    </div>
                  ))}
                </div>
                <Label>Incident status</Label>
                <Filter
                  label="Incident status"
                  value={nextStatus}
                  options={
                    {
                      Open: ["Investigating", "Resolved"],
                      Investigating: ["Contained", "Resolved"],
                      Contained: ["Resolved"],
                      Resolved: ["Open"],
                    }[selected.status]
                  }
                  onChange={(v) => setNextStatus(v as Status)}
                />
                <Label htmlFor="investigation-note">Investigation note</Label>
                <Textarea
                  id="investigation-note"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="Evidence reviewed, action taken, or resolution…"
                />
                <Button
                  disabled={busy || !note.trim()}
                  onClick={async () => {
                    if (!workspace) return;
                    if (workspace.demo) {
                      try {
                        setWorkspace(
                          transition(workspace, selected.id, nextStatus, note),
                        );
                        setSelected(null);
                        toast.success(
                          "Incident updated with a timestamped note.",
                        );
                      } catch (e) {
                        toast.error(
                          e instanceof Error ? e.message : "Update failed.",
                        );
                      }
                    } else {
                      const r = await perform("incident", {
                        id: selected.id,
                        version: selected.version,
                        status: nextStatus,
                        note,
                      });
                      if (r) setSelected(null);
                    }
                  }}
                >
                  Save incident update
                </Button>
              </>
            )}
          </DialogContent>
        </Dialog>
      </div>
    </MotionConfig>
  );
}
