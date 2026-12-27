"""scripts/qlever.sh serve, natively (as in a Hugging Face Job): it must return at once, with the server left
running alone, and a second serve on the same name must replace the first (two jobs hung here; ADR 0039)."""

import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_native_serve_returns_and_replaces_the_earlier_server(tmp_path):
    qbin, data = tmp_path / "bin", tmp_path / "data"
    qbin.mkdir(), data.mkdir()
    server = qbin / "qlever-server"
    server.write_text("#!/bin/bash\nsleep 300\n")
    server.chmod(0o755)
    env = {**os.environ, "QLEVER_BIN": str(qbin), "ENGINE": "native"}
    try:
        for _ in range(2):
            t = time.time()
            r = subprocess.run(["bash", str(ROOT / "scripts/qlever.sh"), "serve", str(data), "full", "7999"],
                               capture_output=True, text=True, timeout=45, env=env)
            assert r.returncode == 0 and time.time() - t < 40
        running = subprocess.run(["pgrep", "-f", str(server)], capture_output=True, text=True).stdout.split()
        assert running == [(data / "full.pid").read_text().strip()]
    finally:
        subprocess.run(["pkill", "-f", str(server)])
