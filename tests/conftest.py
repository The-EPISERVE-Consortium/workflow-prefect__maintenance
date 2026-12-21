import os
from pathlib import Path

LOCAL_BIN = Path(__file__).resolve().parents[1] / ".venv" / "bin"
os.environ["PATH"] = f"{LOCAL_BIN}{os.pathsep}{os.environ['PATH']}"
