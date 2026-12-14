"""Run the local archive repair and clean offline startup checks on Lexar."""
import argparse
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

APP = Path(__file__).resolve().parent
KIT = APP.parent / "Phase 1 HK_2026/KIT"
SOCKET = "unix:///run/hk2026-lexar/docker.sock"
DOCKER = ["sudo", "docker", "--host", SOCKET]
BASE = "http://127.0.0.1:19443"

# Executed inside the gateway with its existing development credentials.
CHECK_ARCHIVE = """
import io, json, sys, time
from app.adapters.archive import BUCKET
from app.main import MINIO_HOSTS, Settings
from minio import Minio

settings = Settings()
clients = {
    node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password,
                secure=False)
    for node in ("n1", "n2", "n3")
}
key = f"batches/{sys.argv[1]}.json"

def read(node):
    response = clients[node].get_object(BUCKET, key)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()

def write_fixture(body):
    clients["n1"].put_object(BUCKET, key, io.BytesIO(body), len(body), content_type="application/json")

good = read("n2")
assert good == read("n1") == read("n3"), "Fixture must be identical on all replicas before the check"
changed = good + b" "
try:
    write_fixture(changed)
    assert read("n1") == changed, "Could not confirm the temporary N1 fixture change"
    start = time.monotonic()
    while time.monotonic() - start < 15:
        if read("n1") == good:
            assert read("n2") == good and read("n3") == good
            print(json.dumps({"restored_exact_bytes": True, "seconds": round(time.monotonic()-start, 2)}))
            break
        time.sleep(0.25)
    else:
        raise RuntimeError("Automatic restoration did not finish within 15 seconds")
finally:
    if read("n1") != good:
        write_fixture(good)
"""


def run(command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def api(path, *, headers=None, payload=None):
    with urlopen(Request(BASE + path, data=payload, headers=headers or {}), timeout=8) as response:
        return response.status, json.load(response)


def live_repair():
    sys.path.insert(0, str(APP / ".python-deps"))
    generator = runpy.run_path(str(KIT / "generator-dev/hk2026_generator.py"))
    seed = time.time_ns() % 1_000_000_000
    batch = generator["generate_batch"](
        seed=seed, count=1, scenario="normal", difficulty=8, created_at=datetime.now(timezone.utc),
        private_key=generator["derive_dev_private_key"](),
    )
    status, _ = api("/ingest/batch", headers={"Content-Type": "application/json"},
                    payload=json.dumps(batch).encode())
    if status != 202:
        raise RuntimeError(f"Fixture ingestion returned {status}")
    headers = {"X-HK-Role": "investigator", "X-HK-Case-ID": f"REPAIR-{seed}",
               "X-HK-Reason": "Check restoration of an isolated synthetic archive fixture"}
    search = f"/forensics/search?q={batch['logs'][0]['log_id']}"
    deadline = time.monotonic() + 45
    while api(search, headers=headers)[1]["custody"]["storage_nodes"] != ["n1", "n2", "n3"]:
        if time.monotonic() >= deadline:
            raise RuntimeError("The test fixture did not reach all three replicas")
        time.sleep(1)
    result = run([*DOCKER, "compose", "exec", "-T", "api", "python", "-c", CHECK_ARCHIVE,
                  batch["batch_id"]], cwd=APP, text=True, capture_output=True, timeout=30)
    restored = json.loads(result.stdout)
    audit = api("/audit/access?action=restore&result=success",
                headers={"X-HK-Role": "investigator"})[1]
    matching = [entry for entry in audit["entries"] if entry["details"].get("batch_id") == batch["batch_id"]]
    proof = api(search, headers=headers)[1]
    if not matching or not proof["merkle_proof"]["valid"]:
        raise RuntimeError("Restoration was not audited or the Merkle proof became invalid")
    return {**restored, "batch_id": batch["batch_id"], "audit_found": True, "merkle_valid": True}


def offline_start(bundle):
    if not bundle.is_dir():
        raise FileNotFoundError(f"Official image bundle not found: {bundle}")
    loader = KIT / "offline-images/bundle_tool.py"
    # Check the contents first, then load into the dedicated Lexar Docker daemon.
    run([sys.executable, str(loader), "verify", "--bundle", str(bundle)])
    run(["sudo", "env", f"DOCKER_HOST={SOCKET}", sys.executable, str(loader),
         "load", "--bundle", str(bundle)])
    project = f"hk2026-offline-{os.getpid()}"
    with tempfile.TemporaryDirectory(prefix="hk2026-offline-", dir=APP.parents[1]) as folder:
        path = Path(folder)
        source = path / "app"
        ignore = shutil.ignore_patterns(".python-deps", ".venv", "__pycache__", "node_modules", "*.log",
                                       "*REPORT.json", "load-test-*.json", "get-docker.sh", "package*.json")
        shutil.copytree(APP, source, ignore=ignore)
        override = path / "offline.yml"
        override.write_text(
            "services:\n  api:\n    ports: !reset []\n  grafana:\n    ports: !reset []\n"
            "networks:\n  application:\n    internal: true\n"
        )
        compose = [*DOCKER, "compose", "--project-name", project, "-f", str(source / "docker-compose.yml"),
                   "-f", str(override)]
        try:
            run([*compose, "build", "--pull=false"], cwd=source)
            started = time.monotonic()
            run([*compose, "up", "-d", "--pull", "never", "--wait", "--wait-timeout", "300"], cwd=source)
            data = run([*compose, "exec", "-T", "api", "python", "-c",
                        "from urllib.request import urlopen; print(urlopen('http://127.0.0.1:8080/health').read().decode())"],
                       cwd=source, capture_output=True, text=True)
            health = json.loads(data.stdout)
            elapsed = time.monotonic() - started
            if health["status"] != "healthy" or elapsed > 300:
                raise RuntimeError(f"Isolated API did not become healthy in time: {health}")
            return {"healthy": True, "startup_seconds": round(elapsed, 2), "fresh_volumes": True,
                    "internal_networks": True, "official_bundle_verified": True}
        finally:
            run([*compose, "down", "-v"], cwd=source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("test", choices=("repair", "offline"))
    parser.add_argument("--bundle", type=Path)
    args = parser.parse_args()
    if args.test == "offline" and not args.bundle:
        parser.error("the offline test requires --bundle pointing to the organizer's bundle")
    run(["sudo", "-v"])
    result = live_repair() if args.test == "repair" else offline_start(args.bundle.resolve())
    report = APP / f"{args.test}-test-report.json"
    report.write_text(json.dumps(result, indent=2) + "\n")
    print(report)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
