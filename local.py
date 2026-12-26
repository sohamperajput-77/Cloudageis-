"""Launch locally after installing requirements and building the web client."""

import os, json, secrets, subprocess, sys, webbrowser, threading
from pathlib import Path
from cryptography.fernet import Fernet

if __name__ == "__main__":
    os.chdir(Path(__file__).resolve().parent)
    path = Path("instance/local.json")
    path.parent.mkdir(exist_ok=True)
    if not path.exists():
        with path.open("x") as f:
            path.chmod(0o600)
            json.dump(
                dict(
                    SECRET_KEY=secrets.token_hex(32),
                    DATA_KEY=Fernet.generate_key().decode(),
                ),
                f,
            )
    os.environ.update(
        json.loads(path.read_text()),
        ENVIRONMENT="development",
        DATABASE_URL="sqlite:///aegis.db",
        PUBLIC_URL="http://127.0.0.1:5000",
        SMTP_HOST="",
    )
    subprocess.check_call([sys.executable, "-m", "flask", "db", "upgrade"])
    from app import app, work, db
    from werkzeug.serving import make_server

    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
    server = make_server("127.0.0.1", 5000, app, threaded=True)
    stop = threading.Event()

    def monitor():
        while not stop.is_set():
            with app.app_context():
                try:
                    work()
                except Exception as error:
                    app.logger.error("Sync failed: %s", type(error).__name__)
                finally:
                    db.session.remove()
            stop.wait(15)

    threading.Thread(target=monitor, daemon=True).start()
    print("CloudAegis is running at http://127.0.0.1:5000", flush=True)
    print(
        "Verification and reset links appear here. Keep this terminal private.",
        flush=True,
    )
    if not os.environ.get("CLOUDAEGIS_NO_BROWSER"):
        threading.Thread(
            target=webbrowser.open, args=(os.environ["PUBLIC_URL"],), daemon=True
        ).start()
    try:
        server.serve_forever()
    finally:
        stop.set()
        server.server_close()
