"""Check N2 outage recovery using one fresh synthetic batch."""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import Request, urlopen

APP = Path(__file__).resolve().parent
GENERATOR = APP.parent / "Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py"
DOCKER = ["sudo", "docker", "--host", "unix:///run/hk2026-lexar/docker.sock", "compose"]
BASE = "http://127.0.0.1:19443"


def api(path, data=None, headers=None):
    with urlopen(Request(BASE + path, data=data, headers=headers or {}), timeout=8) as response:
        return response.status, json.load(response)


def wait_for(label, check, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return round(timeout - (deadline - time.monotonic()), 2)
        time.sleep(1)
    raise RuntimeError(f"Timed out waiting for {label}")


def main():
    subprocess.run(["sudo", "-v"], check=True)
    subprocess.run([*DOCKER, "ps", "cold-n2"], cwd=APP, check=True)
    if not api("/storage/status")[1]["nodes"]["n2"]["healthy"]:
        raise RuntimeError("N2 must be healthy before the test")
    with tempfile.TemporaryDirectory(prefix="hk2026-recovery-", dir="/dev/shm") as temp:
        path = Path(temp) / "batch.json"
        env = {**os.environ, "PYTHONPATH": str(APP / ".python-deps"), "PYTHONDONTWRITEBYTECODE": "1"}
        subprocess.run([sys.executable, str(GENERATOR), "generate", "--count", "1", "--scenario", "normal",
                        "--seed", str(time.time_ns() % 1000000000), "--private-key",
                        str(Path(temp) / "dev-private.pem"), "--output", str(path)], check=True, env=env)
        payload = path.read_bytes()
        batch = json.loads(payload)
        log_id = batch["logs"][0]["log_id"]
        headers = {"X-HK-Role": "investigator", "X-HK-Case-ID": f"N2-{batch['batch_id']}",
                   "X-HK-Reason": "Verify synthetic batch replication after an archive outage"}

        def proof():
            return api("/forensics/search?q=" + log_id, headers=headers)[1]

        try:
            subprocess.run([*DOCKER, "stop", "cold-n2"], cwd=APP, check=True)
            wait_for("N2 to report unavailable", lambda: not api("/storage/status")[1]["nodes"]["n2"]["healthy"], 30)
            status, _ = api("/ingest/batch", payload, {"Content-Type": "application/json"})
            if status != 202:
                raise RuntimeError(f"Ingestion during N2 outage returned HTTP {status}")
            wait_for("replication to N1 and N3", lambda: proof()["custody"]["storage_nodes"] == ["n1", "n3"], 20)
        finally:
            subprocess.run([*DOCKER, "start", "cold-n2"], cwd=APP, check=True)

        seconds = wait_for("N2 recovery and replication", lambda: (
            api("/storage/status")[1]["nodes"]["n2"]["healthy"]
            and proof()["custody"]["storage_nodes"] == ["n1", "n2", "n3"]
        ), 120)
        evidence = proof()
        if not evidence["merkle_proof"]["valid"]:
            raise RuntimeError("Merkle proof failed after N2 recovery")
        print(json.dumps({"result": "PASS", "batch_id": batch["batch_id"], "accepted_during_outage": 202,
                          "replicas": evidence["custody"]["storage_nodes"], "catch_up_seconds": seconds,
                          "merkle_valid": True}, indent=2))


if __name__ == "__main__":
    main()
