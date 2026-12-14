"""Benchmark signed normal ingestion on the local HK API."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import runpy
import sys
import time
from urllib.request import urlopen

APP = Path(__file__).resolve().parent
KIT = APP.parent / "Phase 1 HK_2026/KIT"
API = "http://127.0.0.1:19443"
sys.path.insert(0, str(APP / ".python-deps"))


def metrics(name):
    with urlopen(API + "/metrics", timeout=10) as response:
        text = response.read().decode()
    pattern = re.compile(r"^" + re.escape(name) + r'\{(?:le|cause)="([^"]+)"\}\s+(\S+)', re.M)
    return {label: int(float(count)) for label, count in pattern.findall(text)}


def phase_metrics():
    with urlopen(API + "/metrics", timeout=10) as response:
        text = response.read().decode()
    measurements = {}
    for kind, phase, value in re.findall(
        r'^hk_ingestion_phase_seconds_(sum|count)\{phase="([^"]+)"\}\s+(\S+)', text, re.M
    ):
        measurements.setdefault(phase, {})[kind] = float(value)
    return measurements


def phase_summary(before, after):
    result = {}
    for name, values in after.items():
        previous = before.get(name, {})
        count = int(values.get("count", 0) - previous.get("count", 0))
        if count:
            seconds = values.get("sum", 0) - previous.get("sum", 0)
            result[name] = {"samples": count, "mean_ms": round(seconds * 1000 / count, 2)}
    return result


def main():
    global API
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=19443)
    parser.add_argument("--kit", type=Path, default=KIT)
    parser.add_argument("--rate", type=int, default=15000)
    parser.add_argument("--duration", type=float, default=60)
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--report", type=Path, default=APP.parent / "load-test-fresh.json")
    args = parser.parse_args()
    API = f"http://127.0.0.1:{args.port}"
    if not 500 <= args.rate <= 15000 or not 1 <= args.duration <= 60 or not 1 <= args.workers <= 32:
        parser.error("Choose 500–15,000 events/s, 1–60 seconds, and 1–32 workers")
    gen = runpy.run_path(str(args.kit / "generator-dev/hk2026_generator.py"))
    key = gen["derive_dev_private_key"]()
    rate = args.rate / 500
    total = int(rate * args.duration)
    seed = time.time_ns() % 1_000_000_000
    print(f"Preparing {total} signed batches", flush=True)
    prepared = []
    for i in range(total):
        batch = gen["generate_batch"](seed=seed+i, count=500, scenario="normal",
                                      created_at=datetime.now(timezone.utc), difficulty=8, private_key=key)
        # The protocol signs the logs array. Assign the envelope's timestamp at dispatch.
        batch.pop("created_at")
        prepared.append(json.dumps(batch, ensure_ascii=False, separators=(",", ":")).encode()[:-1])
    bucket_name = "hk_ingestion_seconds_bucket"
    cause_name = "hk_rejections_total"
    before, causes_before = metrics(bucket_name), metrics(cause_name)
    phases_before = phase_metrics()
    print("Dispatching signed batches", flush=True)
    start = time.perf_counter()

    def send(i):
        wait = start + i / rate - time.perf_counter()
        if wait > 0:
            time.sleep(wait)
        stamp = datetime.now(timezone.utc).isoformat()
        payload = prepared[i] + b',"created_at":' + json.dumps(stamp).encode() + b"}"
        return gen["_post"](API + "/ingest/batch", payload, 15)

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        results = list(executor.map(send, range(total)))
    elapsed = max(args.duration, time.perf_counter() - start)
    after, causes_after = metrics(bucket_name), metrics(cause_name)
    accepted = [latency for status, latency in results if status == 202]
    samples = after.get("+Inf", 0) - before.get("+Inf", 0)
    within = after.get("0.05", 0) - before.get("0.05", 0)
    throughput = len(accepted) * 500 / elapsed
    result = {
        "target_events_per_second": args.rate, "target_seconds": args.duration,
        "batches_sent": total, "elapsed_seconds": round(elapsed, 3),
        "accepted_events_per_second": round(throughput, 1),
        "http_statuses": dict(Counter(status for status, _ in results)),
        "rejection_causes": {name: count - causes_before.get(name, 0) for name, count in causes_after.items()},
        "accepted_client_p99_ms": round(gen["_percentile"](sorted(accepted), .99) * 1000, 2) if accepted else None,
        "ingestion_phase_latency": phase_summary(phases_before, phase_metrics()),
        "server_samples": samples, "server_samples_within_50ms": within,
        "server_p99_within_50ms": bool(samples and within >= samples * .99),
    }
    result["target_met"] = (len(accepted) == total and
                            throughput >= args.rate * .99 and result["server_p99_within_50ms"])
    serialized = json.dumps(result, indent=2) + "\n"
    args.report.write_text(serialized)
    print(serialized, end="")
    return 0 if result["target_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
