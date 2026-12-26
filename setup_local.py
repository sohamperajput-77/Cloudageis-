"""Create an isolated runtime without requiring PowerShell activation."""

import hashlib, os, subprocess, sys, venv
from pathlib import Path

root = Path(__file__).resolve().parent
os.chdir(root)
if sys.version_info < (3, 11):
    raise SystemExit("Install Python 3.12 and try again.")
python = root / (".venv/Scripts/python.exe" if os.name == "nt" else ".venv/bin/python")
if not python.is_file():
    print("Creating the CloudAegis Python environment...", flush=True)
    venv.EnvBuilder(with_pip=True).create(root / ".venv")
stamp = root / ".venv/cloud-requirements.txt"
signature = hashlib.sha256(Path("requirements.txt").read_bytes()).hexdigest()
if not stamp.exists() or stamp.read_text() != signature or "--repair" in sys.argv:
    subprocess.check_call(
        [str(python), "-m", "pip", "install", "-r", "requirements.txt"]
    )
    stamp.write_text(signature)
if "--setup" not in sys.argv:
    if not Path("dist/index.html").is_file():
        raise SystemExit("Build the website first using npm ci and npm run build.")
    sys.exit(subprocess.call([str(python), "local.py"]))
