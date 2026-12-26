from sqlalchemy.orm.exc import StaleDataError
import os, time, secrets, re, json, hashlib, ssl, smtplib
from email.message import EmailMessage
from datetime import datetime, timezone, timedelta
from io import BytesIO
from flask import Flask, request, session, g, abort, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
import pyotp
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.pagesizes import A4
import clouds

env = os.environ
prod = env.get("ENVIRONMENT") == "production"
base = (
    env.get("PUBLIC_URL") or env.get("RENDER_EXTERNAL_URL", "http://127.0.0.1:5000")
).rstrip("/")
if prod and (
    (
        env.get("SERVICE_ROLE") != "worker"
        and (
            not base.startswith("https://")
            or not all(
                env.get(k)
                for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM")
            )
        )
    )
    or not env.get("DATABASE_URL")
):
    raise RuntimeError("Configure HTTPS PUBLIC_URL, DATABASE_URL and SMTP_HOST")
app = Flask(__name__, static_folder="dist", static_url_path="/static")
app.config.update(
    SECRET_KEY=env["SECRET_KEY"],
    SQLALCHEMY_DATABASE_URI=env.get("DATABASE_URL", "sqlite:///aegis.db")
    .replace("postgres://", "postgresql+psycopg://")
    .replace("postgresql://", "postgresql+psycopg://"),
    SESSION_COOKIE_SECURE=prod,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=2000000,
)
box = Fernet(env["DATA_KEY"])
db = SQLAlchemy(app)
Migrate(app, db)
lim = Limiter(
    get_remote_address,
    app=app,
    default_limits=["300/minute"],
    storage_uri=env.get("LIMITER_URI", "memory://"),
)


def uid():
    return secrets.token_hex(16)


def now():
    return int(time.time())


def stamp():
    return datetime.now(timezone.utc).isoformat()


def digest(x):
    return hashlib.sha256(x.encode()).hexdigest()


class User(db.Model):
    __tablename__ = "accounts"
    id = db.Column(db.String(32), primary_key=True, default=uid)
    email = db.Column(db.String(254), unique=True, nullable=False)
    name = db.Column(db.Text, nullable=False)
    password = db.Column(db.Text)
    demo = db.Column(db.Boolean, default=False)
    verified = db.Column(db.Boolean, default=False)
    otp = db.Column(db.Text)
    pending = db.Column(db.Text)
    last_step = db.Column(db.BigInteger, default=0)
    expires = db.Column(db.BigInteger, default=0)


class Item(db.Model):
    id = db.Column(db.String(32), primary_key=True, default=uid)
    owner = db.Column(
        db.String(32), db.ForeignKey("accounts.id"), index=True, nullable=False
    )
    kind = db.Column(db.String(20), nullable=False)
    key = db.Column(db.String(128), default=uid)
    data = db.Column(db.JSON, nullable=False)
    secret = db.Column(db.Text)
    created = db.Column(db.BigInteger, default=now)
    version = db.Column(db.Integer, nullable=False, default=1)
    __mapper_args__ = {"version_id_col": version}
    __table_args__ = (db.UniqueConstraint("owner", "kind", "key"),)


def items(owner, kind):
    return Item.query.filter_by(owner=owner, kind=kind)


def add(owner, kind, data, **kw):
    row = Item(owner=owner, kind=kind, data=data, **kw)
    db.session.add(row)
    return row


def ok(message="Saved", **kw):
    db.session.commit()
    return dict(message=message, **kw)


def require(test, message="Invalid request", code=400):
    if not test:
        abort(code, description=message)


def field(key, minimum=1, limit=256):
    v = g.body.get(key, "")
    require(
        isinstance(v, str)
        and minimum <= len(v) <= limit
        and (not minimum or v.strip()),
        "Check " + key,
    )
    return v


def owner():
    return g.user.id


def one(kind):
    return items(owner(), kind).filter_by(id=field("id")).first_or_404()


def encrypt(x):
    return box.encrypt(x.encode()).decode()


def decrypt(x):
    return box.decrypt(x.encode()).decode()


@app.errorhandler(IntegrityError)
@app.errorhandler(StaleDataError)
def conflict(e):
    db.session.rollback()
    return {"error": "Data changed. Refresh and retry."}, 409


@app.errorhandler(Exception)
def error(e):
    db.session.rollback()
    if hasattr(e, "code") and isinstance(e.code, int):
        return {"error": e.description}, e.code
    app.logger.error("Request failed: %s", type(e).__name__)
    return {"error": "Operation failed. Check server configuration."}, 500


@app.before_request
def auth():
    if not request.path.startswith("/api/"):
        return
    if request.method == "POST":
        require(
            request.headers.get("X-CloudAegis") == "1", "Missing request header", 403
        )
        g.body = request.get_json(silent=True) or {}
        require(isinstance(g.body, dict))
    if request.endpoint in (
        "demo",
        "login",
        "register",
        "forgot",
        "verify",
        "reset",
        "health",
    ):
        return
    u = db.session.get(User, session.get("u", ""))
    require(u and (not u.demo or u.expires > now()), "Sign in again", 401)
    s = items(u.id, "sessions").filter_by(key=digest(session.get("s", ""))).first()
    require(s and s.created + 43200 > now(), "Session expired", 401)
    g.user = u
    g.sid = s.id
    if u.demo:
        require(
            request.endpoint in ("state", "incident", "logout", "report", "rerun"),
            "Demo workspace is restricted",
            403,
        )


@app.after_request
def headers(r):
    r.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
        }
    )
    return r


@app.get("/")
def home():
    return app.send_static_file("index.html")


@app.get("/assets/<path:path>")
def assets(path):
    return app.send_static_file("assets/" + path)


@app.get("/api/health")
def health():
    db.session.execute(db.select(User.id).limit(1))
    return {"ok": True, "localPasswords": terminal_mode()}


def start(u):
    session.clear()
    session.update(u=u.id, s=secrets.token_urlsafe())
    add(u.id, "sessions", {}, key=digest(session["s"]))
    return ok("Signed in")


def terminal_mode():
    return (
        not prod
        and not env.get("SMTP_HOST")
        and env.get("ENVIRONMENT") == "development"
        and request.remote_addr in ("127.0.0.1", "::1")
    )


def new_password():
    password = field("password")
    if terminal_mode():
        require(len(password) <= 6, "Use up to 6 characters for a local password.")
    else:
        require(len(password) >= 12, "Use at least 12 characters.")
    return password


def mail(u, kind):
    token = secrets.token_urlsafe()
    items(u.id, kind).delete()
    add(u.id, kind, {}, key=digest(token))
    link = f"{base}/?{kind}={token}"
    if not prod and not env.get("SMTP_HOST"):
        print(link, flush=True)
        return
    msg = EmailMessage()
    msg["From"] = env["SMTP_FROM"]
    msg["To"] = u.email
    msg["Subject"] = "CloudAegis • " + kind
    msg.set_content(
        "This single-use link expires in 30 minutes. Ignore if unsolicited.\n" + link
    )
    with smtplib.SMTP(
        env["SMTP_HOST"], int(env.get("SMTP_PORT", "587")), timeout=12
    ) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.login(env["SMTP_USER"], env["SMTP_PASSWORD"])
        smtp.send_message(msg)


def lookup():
    email = field("email", 5, 254).strip().lower()
    require(
        re.fullmatch(r"[a-z0-9._+%-]+@[a-z0-9.-]+\.[a-z]{2,}", email), "Invalid email"
    )
    return email, User.query.filter_by(email=email).first()


@app.post("/api/register")
@lim.limit("8/minute")
def register():
    email, u = lookup()
    pw = new_password()
    require(pw == field("confirm"), "Passwords differ")
    require(email != "demo@cloudaegis.example")
    if u and terminal_mode():
        require(
            False,
            "This account already exists here. Sign in or use Forgot password.",
            409,
        )
    if not u:
        u = User(
            email=email, name=field("name", 1, 80), password=generate_password_hash(pw)
        )
        db.session.add(u)
        db.session.flush()
        mail(u, "verify")
    if terminal_mode():
        return ok(
            "Open the verification link in your VS Code terminal, then sign in. No email was sent."
        )
    return ok("Check email if eligible")


@app.post("/api/forgot")
@lim.limit("5/minute")
def forgot():
    _, u = lookup()
    if terminal_mode():
        require(
            u and not u.demo,
            "No personal account found in this local database. Check the project folder or register.",
            404,
        )
    if u and not u.demo:
        mail(u, "reset")
    if terminal_mode():
        return ok(
            "Open the reset link in the VS Code terminal within 30 minutes. No email was sent."
        )
    return ok("Check email if eligible")


@app.post("/api/reset")
@app.post("/api/verify")
@lim.limit("12/minute")
def verify():
    kind = request.path.split("/")[-1]
    t = (
        Item.query.filter_by(kind=kind, key=digest(field("token")))
        .with_for_update()
        .first()
    )
    require(t and t.created + 1800 > now(), "Link invalid or expired")
    u = db.session.get(User, t.owner)
    u.verified = True
    if kind == "reset":
        u.password = generate_password_hash(new_password())
        items(u.id, "sessions").delete()
        u.pending = None
    items(u.id, kind).delete()
    return ok("Account verified. Sign in.")


def otp(u, secret):
    step = now() // 30
    require(
        pyotp.TOTP(decrypt(secret)).verify(field("code", 6, 6)) and step > u.last_step,
        "Enter a fresh authenticator code",
        401,
    )
    u.last_step = step


@app.post("/api/login")
@lim.limit("12/minute")
def login():
    email, u = lookup()
    pw = field("password")
    if email == "demo@cloudaegis.example" and pw == "CloudDemo!2026":
        return demo()
    if terminal_mode():
        require(
            u and not u.demo,
            "No account here. Start the original project folder or register in this copy.",
            401,
        )
        require(
            check_password_hash(u.password, pw),
            "Password incorrect. Use Forgot password to get a reset link in your VS Code terminal.",
            401,
        )
        if not u.verified:
            mail(u, "verify")
            db.session.commit()
            return {
                "error": "Verification required. Open the latest ?verify= link in your VS Code terminal, then sign in. It expires in 30 minutes."
            }, 403
    else:
        require(
            u and not u.demo and u.verified and check_password_hash(u.password, pw),
            "Check credentials and email verification",
            401,
        )
    if u.otp:
        require(
            g.body.get("code"),
            "Enter the six-digit code from your authenticator app.",
            401,
        )
        u = User.query.filter_by(id=u.id).with_for_update().populate_existing().one()
        otp(u, u.otp)
    return start(u)


@app.post("/api/mfa-start")
def setup():
    u = g.user
    require(not u.otp and check_password_hash(u.password, field("password")))
    secret = pyotp.random_base32()
    u.pending = encrypt(secret)
    return ok(secret=secret)


@app.post("/api/mfa")
@lim.limit("6/minute")
def enable():
    u = g.user
    require(u.pending)
    otp(u, u.pending)
    u.otp = u.pending
    u.pending = None
    items(u.id, "sessions").filter(Item.id != g.sid).delete()
    return ok()


@app.post("/api/profile")
def profile():
    g.user.name = field("name", 1, 80)
    return ok()


def erase(u):
    Item.query.filter_by(owner=u.id).delete()
    db.session.delete(u)


@app.post("/api/delete")
def delete():
    require(check_password_hash(g.user.password, field("password")))
    erase(g.user)
    session.clear()
    return ok("Account deleted")


@app.post("/api/revoke")
def revoke():
    db.session.delete(one("sessions"))
    return ok()


@app.post("/api/logout")
def logout():
    if g.user.demo:
        erase(g.user)
    else:
        items(owner(), "sessions").filter_by(id=g.sid).delete()
    session.clear()
    return ok("Signed out")


RULES = [
    (
        "T01",
        "Audit logging changed",
        "Critical",
        95,
        ["StopLogging", "DeleteTrail", "Microsoft.Insights/diagnosticSettings/delete"],
    ),
    (
        "I01",
        "Access rights changed",
        "High",
        80,
        [
            "AttachUserPolicy",
            "CreateAccessKey",
            "Microsoft.Authorization/roleAssignments/write",
        ],
    ),
    (
        "N01",
        "Edge security action",
        "Medium",
        50,
        ["block", "managed_challenge", "challenge"],
    ),
    ("A01", "Failed console login", "Low", 25, ["ConsoleLogin"]),
]


def detect(user, events):
    existing = {r.key for r in items(user, "alerts")}
    stats = dict(evaluated=0, matched=0, skipped=0, failed=0, created=0)
    for e in events:
        d = e.data
        for code, title, severity, score, actions in RULES:
            login = code == "A01"
            if login and d["action"] == "ConsoleLogin" and d["outcome"] == "Unknown":
                stats["skipped"] += 1
                continue
            stats["evaluated"] += 1
            if d["action"].lower() not in [a.lower() for a in actions] or (
                login and d["outcome"].lower() not in ["failure", "failed", "denied"]
            ):
                continue
            stats["matched"] += 1
            key = e.id + code + "-v1"
            if key in existing:
                continue
            stats["created"] += 1
            add(
                user,
                "alerts",
                dict(
                    event_id=e.id,
                    title=title,
                    severity=severity,
                    score=score,
                    status="Open",
                    reason=f"{code} v1 matched {d['action']} on {d['resource']} ({d['outcome']}). Verify the actor and authorization.",
                    history=[
                        dict(
                            time=d["time"],
                            status="Open",
                            actor="Engine",
                            note="Rule matched",
                        )
                    ],
                ),
                key=key,
            )
    add(user, "runs", stats)
    return stats


def ingest(user, records, source):
    require(
        isinstance(records, list) and len(records) <= 1000, "Expected up to 1000 rows"
    )
    result = dict(
        accepted=0, rejected=0, duplicates=0, issues=[], source=source, time=stamp()
    )
    events = []
    seen = set()
    for i, r in enumerate(records, 1):
        fieldname = "record"
        try:
            if not isinstance(r, dict):
                raise ValueError
            d = {}
            for fieldname in [
                "provider",
                "action",
                "time",
                "actor",
                "resource",
                "outcome",
            ]:
                val = r.get(fieldname)
                if not val and fieldname in ("actor", "resource", "outcome"):
                    val = "Unknown"
                if not isinstance(val, str) or not val.strip() or len(val) > 1024:
                    raise ValueError
                d[fieldname] = val.strip()
            fieldname = "provider"
            if d["provider"] not in ("AWS", "Azure", "Cloudflare"):
                raise ValueError
            fieldname = "time"
            dt = datetime.fromisoformat(d["time"])
            if not dt.tzinfo:
                raise ValueError
            d["time"] = dt.astimezone(timezone.utc).isoformat()
            fieldname = "id"
            rid = r.get("id") or digest(json.dumps(d, sort_keys=True))
            if not isinstance(rid, str) or len(rid) > 512:
                raise ValueError
            key = digest(json.dumps([source, d["provider"], rid]))
            fieldname = "record"
            if len(json.dumps(r, allow_nan=False)) > 40000:
                raise ValueError
        except (ValueError, OverflowError, TypeError):
            result["issues"].append(f"Row {i}: invalid {fieldname}")
            result["rejected"] += 1
            continue
        if key in seen or items(user, "events").filter_by(key=key).first():
            result["duplicates"] += 1
            continue
        seen.add(key)
        result["accepted"] += 1
        events.append(
            add(user, "events", dict(**d, source_id=rid, source=source, raw=r), key=key)
        )
    db.session.flush()
    detect(user, events)
    add(user, "batches", result)
    return result


@app.post("/api/import")
@lim.limit("10/minute")
def upload():
    result = ingest(owner(), g.body.get("records"), "File")
    return ok("Import complete", **result)


@app.post("/api/rerun")
@lim.limit("5/minute")
def rerun():
    return ok("Detection complete", **detect(owner(), items(owner(), "events").all()))


@app.post("/api/incident")
def incident():
    row = one("alerts")
    d = row.data
    status = field("status")
    require(
        g.body.get("version", row.version) == row.version
        and status
        in {
            "Open": ["Investigating", "Resolved"],
            "Investigating": ["Contained", "Resolved"],
            "Contained": ["Resolved"],
            "Resolved": ["Open"],
        }[d["status"]],
        "Refresh and choose a valid transition",
        409,
    )
    row.data = {
        **d,
        "status": status,
        "history": d["history"]
        + [
            dict(
                time=stamp(),
                previous=d["status"],
                status=status,
                actor=g.user.name,
                note=field("note", 0, 500),
            )
        ],
    }
    return ok("Incident updated")


@app.post("/api/demo")
@lim.limit("10/minute")
def demo():
    u = User(
        email=uid() + "@demo.invalid",
        name="Demo analyst",
        demo=True,
        expires=now() + 3600,
    )
    db.session.add(u)
    db.session.flush()
    rows = []
    for i in range(84):
        provider, action, resource = [
            ("AWS", "StopLogging", "audit-trail"),
            ("Azure", "Microsoft.Authorization/roleAssignments/write", "payments-rg"),
            ("Cloudflare", "block", "shop.example"),
            ("AWS", "ConsoleLogin", "console"),
            ("Azure", "Microsoft.Compute/virtualMachines/read", "worker"),
            ("Cloudflare", "allow", "app.example"),
            ("AWS", "ListBuckets", "storage"),
        ][i % 7]
        if i % 12 > 3 and i % 7 < 4:
            continue
        rows.append(
            dict(
                provider=provider,
                action=action,
                resource=resource,
                time=(datetime.now(timezone.utc) - timedelta(hours=i * 2)).isoformat(),
                actor="analyst-" + str(i % 5),
                outcome="Failed" if action == "ConsoleLogin" else "Success",
            )
        )
    ingest(u.id, rows, "Synthetic")
    for i, a in enumerate(items(u.id, "alerts").all()):
        if i % 3:
            status = "Resolved" if i % 3 == 1 else "Investigating"
            a.data = {
                **a.data,
                "status": status,
                "history": a.data["history"]
                + [
                    dict(
                        previous="Open",
                        time=stamp(),
                        actor="Demo analyst",
                        status=status,
                        note="Reviewed synthetic evidence",
                    )
                ],
            }
    for p, n, k in [
        ("AWS", "support-assistant", "Bedrock agent"),
        ("Azure", "invoice-worker", "Virtual machine"),
        ("Cloudflare", "shop.example", "Zone"),
    ]:
        add(u.id, "inventory", dict(provider=p, name=n, kind=k, status="Demo"))
    return start(u)


@app.get("/api/state")
def state():
    u = g.user
    result = dict(
        name=u.name,
        email="demo@cloudaegis.example" if u.demo else u.email,
        demo=u.demo,
        mfa=bool(u.otp),
        external_id=u.id,
        rules=RULES,
    )
    for kind in (
        "sessions",
        "connections",
        "alerts",
        "events",
        "inventory",
        "runs",
        "batches",
    ):
        q = items(u.id, kind)
        if kind == "sessions":
            q = q.filter(Item.created > now() - 43200)
        result[kind] = [
            dict(**r.data, id=r.id, version=r.version, current=r.id == g.sid)
            for r in q.order_by(Item.created.desc(), Item.id).limit(500)
        ]
    return result


@app.get("/api/report")
def report():
    buf = BytesIO()
    pdf = Canvas(buf, pagesize=A4)
    event_count = items(owner(), "events").count()
    pdf.setTitle("CloudAegis | Incident review")
    rows = []
    for r in items(owner(), "alerts").order_by(Item.created.desc(), Item.id).limit(500):
        d = r.data
        if all(
            not request.args.get(k) or request.args[k] == d[k]
            for k in ("status", "severity")
        ):
            rows.append(d)

    def header():
        pdf.setFillColorRGB(0.04, 0.1, 0.19)
        pdf.rect(0, 750, 600, 100, fill=1, stroke=0)
        pdf.setFillColorRGB(1, 1, 1)
        pdf.setFont("Helvetica-Bold", 18)
        pdf.drawString(35, 804, "CloudAegis   /   Incident review")
        pdf.setFont("Helvetica", 10)
        pdf.drawString(
            35,
            778,
            ("SYNTHETIC DEMO" if g.user.demo else g.user.email[:50])
            + "   |   "
            + stamp()[:19]
            + " UTC",
        )
        pdf.setFillColorRGB(0.05, 0.24, 0.32)
        pdf.drawString(
            35,
            726,
            f"{len(rows)} findings    /    {sum(d['status']!='Resolved' for d in rows)} active    /    latest 500 findings before filters    /    scores indicate priority",
        )
        pdf.drawString(
            35,
            25,
            f"CloudAegis     /     {event_count} stored events     /     page {pdf.getPageNumber()}",
        )

    header()
    y = 690
    for d in rows:
        if y < 110:
            pdf.showPage()
            header()
            y = 690
        pdf.setFont("Helvetica-Bold", 12)
        pdf.drawString(
            35,
            y,
            f"{d['score']}   {d['severity']}    /    {d['title']}    /    {d['status']}",
        )
        pdf.setFont("Helvetica", 9)
        pdf.drawString(35, y - 16, d["reason"][:100])
        pdf.drawString(
            35,
            y - 30,
            "Evidence " + d["event_id"] + "   |   " + d["history"][0]["time"][:19],
        )
        y -= 46
        for h in d["history"]:
            if y < 55:
                pdf.showPage()
                header()
                y = 690
            pdf.setFont("Helvetica", 8)
            pdf.drawString(
                35,
                y,
                f"{h['time'][:19]}  {h['status']}  {h.get('actor','')[:18]}  {h['note'][:54]}",
            )
            y -= 13
        y -= 18
    pdf.save()
    buf.seek(0)
    return send_file(
        buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="CloudAegis.pdf",
    )


@app.post("/api/connect")
def connect():
    p = field("provider")
    names = {
        "AWS": ["region", "role_arn"],
        "Azure": ["tenant_id", "client_id", "client_secret", "subscription_id"],
        "Cloudflare": ["zone_id", "token"],
    }
    require(p in names)
    config = {name: field(name, 1, 2048) for name in names[p]}
    if p == "AWS":
        require(
            re.fullmatch(
                r"arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+", config["role_arn"]
            )
            and re.fullmatch("[a-z]{2}-[a-z]+-[0-9]", config["region"])
        )
        config["external_id"] = owner()
    if p == "Azure":
        require(
            all(
                re.fullmatch("[0-9a-fA-F-]{36}", config[k])
                for k in names[p]
                if k != "client_secret"
            )
        )
    if p == "Cloudflare":
        require(re.fullmatch("[0-9a-fA-F]{32}", config["zone_id"]))
    require(items(owner(), "connections").count() < 10)
    add(
        owner(),
        "connections",
        dict(provider=p, status="Queued"),
        secret=encrypt(json.dumps(config)),
    )
    return ok("Queued")


@app.post("/api/sync")
@lim.limit("10/minute")
def sync():
    r = one("connections")
    require(r.data["status"] != "Running")
    r.data = {**r.data, "status": "Queued"}
    return ok("Queued")


@app.post("/api/disconnect")
def disconnect():
    r = one("connections")
    items(owner(), "inventory").filter(Item.key.startswith(r.id)).delete()
    db.session.delete(r)
    return ok("Disconnected. Historical events retained.")


def work():
    for u in User.query.filter_by(demo=True).filter(User.expires <= now()).all():
        erase(u)
    db.session.commit()
    for tenant, connection in (
        db.session.query(Item.owner, Item.id).filter_by(kind="connections").all()
    ):
        row = items(tenant, "connections").filter_by(id=connection).first()
        if not row:
            continue
        if row.data["status"] != "Queued" and now() - row.data.get("checked", 0) < 900:
            continue
        user, cid, p = row.owner, row.id, row.data["provider"]
        row.data = dict(provider=p, status="Running", checked=now())
        db.session.commit()
        try:
            config = json.loads(decrypt(row.secret))
            db.session.remove()
            records, inventory = clouds.fetch(p, config)
            row = items(user, "connections").filter_by(id=cid).first()
            if not row:
                continue
            counts = ingest(user, records, cid)
            items(user, "inventory").filter(Item.key.startswith(cid)).delete()
            for asset in inventory:
                add(user, "inventory", dict(provider=p, **asset), key=cid + uid())
            row.data = dict(
                provider=p,
                status="Synced",
                checked=now(),
                accepted=counts["accepted"],
                duplicates=counts["duplicates"],
                rejected=counts["rejected"],
            )
            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            app.logger.warning("Sync failed: %s", type(exc).__name__)
            row = items(user, "connections").filter_by(id=cid).first()
            if row:
                row.data = dict(provider=p, status="Failed", checked=now())
                db.session.commit()


@app.cli.command("worker")
def worker():
    while True:
        try:
            work()
        except Exception as e:
            app.logger.error("Job failure: %s", type(e).__name__)
        finally:
            db.session.remove()
        time.sleep(15)
