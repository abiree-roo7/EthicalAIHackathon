"""Windows CMD friendly checks against a local HK 2026 development stack."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4

ROOT = Path(__file__).resolve().parent
TEAM = ROOT / "HK2026_ethical-ai"
KIT = ROOT / "Phase 1 HK_2026" / "KIT"
REPORTS = ROOT / "phase1-reports"


def compose(*args):
    subprocess.run(["docker", "compose", *args], cwd=TEAM, check=True)


def start():
    # The kit's development public key stays unchanged. Never overwrite a team's secrets.
    target = TEAM / ".env"
    if not target.exists():
        template = (TEAM / ".env.example").read_text(encoding="utf-8")
        data = re.sub(r"(?m)^(HK_[A-Z0-9_]+=)change-me.*$",
                      lambda match: match[1] + secrets.token_hex(24), template)
        with target.open("x", encoding="utf-8", newline="\n") as out:
            target.chmod(0o600)
            out.write(data)
        print("Created local DEV .env. Keep the file private and preserve it with your volumes.")
    compose("build", "--pull=false")
    compose("up", "-d", "--pull", "never")
    compose("ps", "-a")


def request(base, path, data=None, headers=None):
    body = json.dumps(data, ensure_ascii=False).encode() if data is not None else None
    req = Request(base + path, data=body, headers=headers or {})
    if body:
        req.add_header("Content-Type", "application/json")
    try:
        with urlopen(req, timeout=8) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


def wait_until_healthy(base, timeout):
    deadline = time.monotonic() + timeout
    while True:
        try:
            status, data = request(base, "/health")
            if status == 200 and json.loads(data).get("status") == "healthy":
                print("Healthy on", base)
                return
        except (URLError, OSError, ValueError):
            pass
        if time.monotonic() >= deadline:
            raise SystemExit("No healthy response. Check docker compose ps -a and docker compose logs --tail 40 api storage-init hot")
        time.sleep(2)


def check_corpus(base):
    folder = KIT / "sample-corpus"
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    ids, results = {}, []
    for case in manifest["cases"]:
        batch = json.loads((folder / case["file"]).read_text(encoding="utf-8"))
        # ECDSA authenticates the original logs. Refresh only the dated outer envelope,
        # preserving both the replay pair and the deliberate five-minute skew.
        batch["batch_id"] = ids.setdefault(batch["batch_id"], str(uuid4()))
        delay = 300 if case["file"] == "08-clock-skew-future.json" else 0
        batch["created_at"] = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat().replace("+00:00", "Z")
        expected = case.get("expected_http", 202)
        status, _ = request(base, "/ingest/batch", batch)
        print(case["file"], "HTTP", status, "expected", expected)
        results.append(dict(file=case["file"], expected=expected, observed=status))
        if len(results) == 1:
            normal_id = batch["batch_id"]
    (REPORTS / "corpus.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    if not all(r["expected"] == r["observed"] for r in results):
        raise SystemExit("Unexpected corpus result. Check the DEV key, clock, and current PoW level.")
    headers = {"X-HK-Role": "investigator", "X-HK-Case-ID": "local-" + uuid4().hex,
               "X-HK-Reason": "Verify a local synthetic batch for the phase one rehearsal"}
    path = "/forensics/search?q=" + normal_id
    if request(base, path)[0] != 403:
        raise SystemExit("Unprivileged search should return 403")
    code, raw = request(base, path, headers=headers)
    proof = json.loads(raw)
    if (code != 200 or proof["log"]["content"] != "[MASKED]" or not proof["merkle_proof"]["valid"]
            or not proof["custody"]["chain_valid"] or not proof["custody"]["signature_valid"]):
        raise SystemExit("Invalid masked proof")
    print("Masked proof, signature, chain and denied access checked. Synthetic batch", normal_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", action="store_true", help="Build and start offline, keeping existing volumes")
    parser.add_argument("--corpus", action="store_true", help="Write eight synthetic DEV cases to the local API")
    parser.add_argument("--port", type=int)
    parser.add_argument("--final", action="store_true", help="Also check all PREUVES items")
    args = parser.parse_args()
    REPORTS.mkdir(exist_ok=True)
    if args.start:
        start()
    env = TEAM / ".env"
    local = dict(line.split("=", 1) for line in env.read_text(encoding="utf-8").splitlines()
                 if line.startswith("HK_") and "=" in line) if env.exists() else {}
    port = args.port or int(os.environ.get("HK_PUBLIC_PORT", local.get("HK_PUBLIC_PORT", "19443")).strip("\"'"))
    base = f"http://127.0.0.1:{port}"
    wait_until_healthy(base, 300 if args.start else 8)
    if args.corpus:
        check_corpus(base)
    subprocess.run([sys.executable, KIT / "validator-public/validate.py", "--submission", TEAM,
                    "--base-url", base, "--report", REPORTS / "live.json"], check=True)
    stage = "final" if args.final else "start"
    result = subprocess.run([sys.executable, KIT / "scripts/preflight-submission.py", TEAM,
                             "--stage", stage, "--report", REPORTS / f"preflight-{stage}.json"])
    return result.returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        raise SystemExit(exc.returncode) from None
