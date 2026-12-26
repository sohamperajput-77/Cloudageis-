# CloudAegis for VS Code

CloudAegis is a local cloud security monitoring project built with React, TypeScript, Flask and SQLite. It imports AWS, Azure and Cloudflare events, applies explainable detection rules and exports PDF incident reports.

## First run from GitHub

Open the repository root in VS Code. Install Python 3.12 and Node.js 24, then run these commands in the integrated terminal before using the launcher.

```sh
npm ci
npm run build
```

This creates the frontend in `dist/`. The repository contains only synthetic examples. Keep real cloud exports outside the repository. Never commit the instance directory or credentials. The short local password policy is for isolated development only. Use synthetic or sanitized input for demonstrations.

## Start on Windows

1. Install Python 3.12 with the Python launcher. Allow internet access on first launch for pip.
2. Press Ctrl+Shift+B to run the default CloudAegis task. Alternatively double-click Start-CloudAegis.cmd. Use one method at a time.
3. Wait for the browser to open http://127.0.0.1:5000. Keep the terminal running. Ctrl+C stops the app and the collector.
4. Try Live Demo uses only synthetic data. For a private workspace click Create account and choose a local password of up to 6 characters (use only for local testing). Open the verification link printed in the VS Code terminal, then sign in. Recovery links also appear there. Never share terminal screenshots containing links.
5. Open Log collection and import sample.json or your own authorized AWS CloudTrail, Azure Activity Log or Cloudflare firewall export. Use JSON, JSONL, CSV or normalized rows. Limit each file to 1,000 records and 1.9 MB. Use timestamps with UTC offsets. Normalized rows may include raw data, so remove secrets first. Native exports are reduced to the fields needed for analysis. Review Threat detection, Incident response and Reports.
6. For read-only API collection go to Agents & connections and select Connect provider. Provision permissions first using the instructions below. The server polls the queue every 15 seconds. A successful run shows new and duplicate counts. Manual Sync now queues an immediate retry.

The launch script creates .venv automatically. If installation fails, check your Python version with py -3.12 -V, then run .\Start-CloudAegis.cmd --repair from the VS Code terminal. Stop any earlier copy using port 5000. On macOS or Linux run python3 setup_local.py.

## Edit in VS Code

- After the initial build, the launcher serves the compiled frontend without starting Node.
- For Python debugging install the recommended Microsoft Python and Python Debugger extensions and press F5 instead of Ctrl+Shift+B. Backend changes require restarting. The API is in app.py and cloud readers in clouds.py.
- For UI edits install Node 24. Run Terminal > Run Task > CloudAegis: Rebuild UI to install dependencies and rebuild dist. Run this task before starting a fresh source checkout without dist. Edit src/CloudAegis.tsx and src/exports.ts. For live changes run the default task, then CloudAegis: Live UI in a second terminal and use the Vite URL. Verification links open the Flask URL. Rebuild to update the version served by Flask.
- Keep instance private. It contains SQLite data and encryption keys. Only move this folder between compatible versions when the app is stopped and backed up. Do not copy an old .venv.
- This is a local development server. Other Internet users cannot reach it. Do not expose it via a public tunnel. Hosted deployment requires production email, secrets, a database, HTTPS and a separate worker.

## Five-minute demonstration

1. Enter the demo. Filter logs by provider, investigate an alert, add a note, export a PDF and reload to reset.
2. Create a personal account with a unique email and a password of at least 12 characters. Open the verification URL from the terminal in your browser and sign in.
3. Under Log collection import sample.json. Expect three accepted events. Repeat to get three duplicates. CSV headers are id,provider,time,actor,action,resource,outcome. Time requires a UTC offset. Limits are 1,000 rows and 2 MB of request JSON. Valid rows commit together even when others fail validation. Inspect the batch issues. Keep raw imports free of secrets.
4. Open Threat detection and inspect evidence. Move an incident from Open to Investigating to Contained to Resolved. Export a report. Notes are excerpted in PDFs. Sign out and create another account to demonstrate isolation.
5. Settings supports profile edits, authenticator enrollment, session revocation and deletion. Keep access to your authenticator. There is no automated MFA recovery.

## Architecture and limits

React + Vite + Tailwind + shadcn/ui call same-origin Flask endpoints. SQLAlchemy stores accounts and owner-scoped versioned records. Flask-Migrate manages SQLite and PostgreSQL schemas. A single polling worker reads queued connections every 15 seconds and retries snapshots after 15 minutes. The dashboard refreshes after syncing. Removing a connection removes its encrypted configuration and inventory. Historical events remain until account deletion. ReportLab renders authenticated PDFs. The demo uses jsPDF. Server demo sessions created via POST /api/demo expire after one hour.

The Flask engine checks four versioned single-event rules. Audit changes score 95, permission changes 80, edge actions 50 and failed console login 25. Scores prioritize review and do not measure compromise probability. A blocked request may indicate a successful defense. No automated remediation is performed. Each event and rule version produces at most one alert. Rules and run counts are in GET /api/state. The UI returns up to 500 rows per category. The report endpoint accepts severity and status query parameters. Browser filters do not automatically change the report. Repeated-failure correlation, rule toggles and complete pagination are future work.

## Authorized cloud sandbox setup

Use dedicated test tenants. The adapters collect normalized fields, not full forensic archives. They look back one hour. Busy accounts can exceed snapshot limits. Missing permissions can fail a whole snapshot. Data from live accounts has not been verified.

- AWS requires the worker's Boto3 credential chain with sts:AssumeRole on the designated read role. Trust only that worker principal and require the account-specific sts:ExternalId displayed in the AWS connection form. Grant the target role cloudtrail:LookupEvents and bedrock:ListAgents in a region supporting both. The worker requests up to 50 events and 50 Bedrock agents. [CloudTrail](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/cloudtrail/client/lookup_events.html) · [External IDs](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html)
- Azure uses an application service principal with subscription read access to Activity Logs and resource inventory. Supply tenant, application and subscription GUIDs plus the client secret through the integrated UI. Up to 200 events and 200 resources. [Activity logs](https://learn.microsoft.com/en-us/python/api/azure-mgmt-monitor/azure.mgmt.monitor.operations.activitylogsoperations?view=azure-python)
- Cloudflare uses a zone-scoped Zone Analytics Read token and zone ID. GraphQL returns up to 200 sampled firewall events. Inventory represents the zone. [Dataset limitations](https://developers.cloudflare.com/observability/logs/datasets/)

## Deployment review

This is an academic implementation. Complete independent security review and sandbox testing before onboarding real customers. [Review deployment on Render](https://render.com/deploy?repo=https://github.com/sohamperajput-77/Cloudageis-). Production infrastructure is not provisioned by this repository. The Render blueprint requests paid resources. Review prices and settings before approving any deployment.

1. Push source to a private GitHub repo. Import render.yaml through [Render Blueprints](https://render.com/docs/infrastructure-as-code). The Docker build serves the client and API together over the web service HTTPS address. Run one worker. The web process migrates the database on startup.
2. Set identical DATA_KEY on both services. The web service uses RENDER_EXTERNAL_URL unless PUBLIC_URL is set. Set SMTP_HOST on the web service. Generate DATA_KEY once with python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())". Store it in a secret manager. Set SMTP_USER, SMTP_FROM, SMTP_PASSWORD on the web service and use STARTTLS port 587. Configure any worker AWS identity separately. Never put secrets in VITE variables. Render generates the cookie key via a shared environment group.
3. Check /api/health, email delivery, role permissions, job status, tenant isolation and deletion. Before scaling, configure trusted proxy client addressing, shared rate limits via LIMITER_URI with its storage driver, access-log redaction for query tokens, retention limits and backup recovery. The default limiter is per process. Do not expose local email links or log personal data.
4. Run npm ci, npm run build, npm test, python -m pip install pytest playwright, python -m pytest -q, python -m playwright install chromium and python smoke.py. Smoke uses a temporary SQLite database and test mailbox. CHROME_PATH can specify a compatible browser executable.

## Verified locally

Nine Python tests including provider fixtures, seven frontend tests and the Chromium workflow passed. The browser test on Linux covers registration, verification, login, file import, incident update, PDF download, logout and a 390 px demo layout check. SQLite upgrade and TypeScript production build passed. Windows-specific launch commands have not been executed on Windows. Vite warned about a large main bundle. Live provider authorization, SMTP delivery, Docker hosting and managed PostgreSQL still require verification.
