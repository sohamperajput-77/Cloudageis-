"""Launch locally after installing requirements and building the web client."""

import os, json, secrets, subprocess, sys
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
    job = subprocess.Popen([sys.executable, "-m", "flask", "worker"])
    try:
        from app import app

        app.run(host="127.0.0.1", port=5000)
    finally:
        job.terminate()
        job.wait()
