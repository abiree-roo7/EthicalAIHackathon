"""FastAPI entry point, configuration and monitoring."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg.conninfo import make_conninfo
from psycopg.errors import DeadlockDetected, SerializationFailure
from psycopg_pool import AsyncConnectionPool
from pydantic_core import from_json
from urllib3 import PoolManager, Timeout

from . import hklib
from .adapters.archive import Archive, BUCKET, NODES
from .adapters.database import now, stamp
from .domain.ingestion import CODES, RateWindow, validate
from .domain.privacy import Privacy
from .services.forensics import Forensics, authorization
from .services.ingest import Ingestion
from .services.storage import Storage

logger = logging.getLogger(__name__)


# --- configuration (noms imposés par le jury) -----------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: make_conninfo(
        host="hot", dbname=os.environ.get("HK_DB_NAME", "hk2026"),
        user=os.environ.get("HK_DB_USER", "hk2026"), password=os.environ.get("HK_DB_PASSWORD", "")))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))


MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


# --- les 14 métriques obligatoires (noms exacts, ne pas renommer) ----------------

class metrics:  # noqa: N801 - simple espace de noms
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds", "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
    ingestion_phase_seconds = Histogram(
        "hk_ingestion_phase_seconds", "Ingestion phase latency", ["phase"],
        buckets=(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
    )
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification")
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- métriques de tableau de bord (contracts/metrics-dashboard.txt) ---------------
    # Alimentées par le socle :
    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds", "Durée des requêtes HTTP par route", ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    # Application metrics:
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds", "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0))
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    metrics.restorations.labels(source="n2", target="n1")
    metrics.restorations.labels(source="n3", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    # Tableau de bord : les compteurs démarrent à 0. hk_chain_valid n'est PAS initialisé :
    # tant que l'équipe ne le calcule pas, Grafana affiche « pas de mesure » plutôt qu'un faux 1.
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "inconnue")).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)
    for action, result in (("forensic_search", "allowed"), ("forensic_decrypt", "allowed"),
                           ("export", "allowed"), ("forensic_denied", "denied"), ("erase", "success"),
                           ("erase", "denied"), ("restore", "success"), ("integrity_incident", "success")):
        metrics.audit_entries.labels(action=action, result=result)


# --- dépendances --------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.probes.connection(timeout=0.75) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        checks = await asyncio.gather(check_hot(app), *(check_minio(app, node) for node in NODES))
        app.state.health = dict(zip(("hot", *NODES), checks))
        await asyncio.sleep(2)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with app.state.background_db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(10)


async def expire_hot(pool, hours):
    # Drop entire expired chunks, then clean the partial chunk at the retention boundary.
    horizon = timedelta(hours=max(1, min(24, hours)))
    async with pool.connection() as conn:
        await conn.execute("SELECT drop_chunks('events', older_than => %s::interval)", (horizon,))
    async with pool.connection() as conn:
        await conn.execute("DELETE FROM events WHERE received_at < now() - %s::interval", (horizon,))


async def retention_watch(state):
    while True:
        try:
            await expire_hot(state.background_db, state.settings.hot_retention_hours)
        except Exception as exc:
            logger.warning("Hot retention retry in 60s (%s)", type(exc).__name__)
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    if not all((settings.hmac_key, settings.master_key, settings.generator_key_fingerprint,
                settings.jury_token, settings.approval_a, settings.approval_b)):
        raise RuntimeError("Incomplete HK security configuration")
    if hklib.key_fingerprint(settings.generator_public_key_b64) != settings.generator_key_fingerprint:
        raise RuntimeError("Generator public key and fingerprint disagree")
    app.state.trusted_key = hklib.load_public_key(settings.generator_public_key_b64)
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=10, open=False)
    await app.state.db.open(wait=False)
    app.state.minio = {
        node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password,
                    secure=False, http_client=PoolManager(maxsize=24, timeout=Timeout(connect=0.5, read=1.5),
                                                          retries=False))
        for node in NODES
    }
    _init_label_sets()
    state = app.state
    state.probes = AsyncConnectionPool(settings.db_dsn, min_size=1, max_size=1, open=False)
    await state.probes.open(wait=False)
    state.cpu = ThreadPoolExecutor(max_workers=2, thread_name_prefix="ingest")
    state.slots = asyncio.Semaphore(8)
    archive = Archive(state.minio)
    privacy = Privacy(settings)
    state.health = {node: {"status": "unhealthy"} for node in ("hot", *NODES)}
    state.window = RateWindow(metrics)
    state.ingestion = Ingestion(state.db, privacy, settings, metrics)
    state.background_db = AsyncConnectionPool(settings.db_dsn, min_size=1, max_size=4, open=False)
    await state.background_db.open(wait=False)
    state.storage = Storage(state.background_db, archive, metrics)
    state.forensics = Forensics(state.db, archive, privacy, settings, metrics)
    watchers = [
        asyncio.create_task(storage_watch(app)),
        asyncio.create_task(db_watch(app)),
        asyncio.create_task(retention_watch(state)),
        asyncio.create_task(window_watch(state.window)),
        asyncio.create_task(state.storage.watch(max(1, min(10, settings.integrity_interval_s)))),
        *(asyncio.create_task(state.storage.replicate(node)) for node in NODES),
    ]
    try:
        yield
    finally:
        for watcher in watchers:
            watcher.cancel()
        await asyncio.gather(*watchers, return_exceptions=True)
        state.cpu.shutdown(wait=True, cancel_futures=True)
        await state.probes.close()
        await state.background_db.close()
        await state.db.close()


async def window_watch(window):
    while True:
        window.update()
        await asyncio.sleep(0.1)


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    dependencies = request.app.state.health
    hot = dependencies["hot"]
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def admit(state, raw, difficulty, received_at):
    with metrics.ingestion_phase_seconds.labels(phase="admission").time():
        cause, leaves = validate(raw, difficulty, state.settings.generator_key_fingerprint, metrics,
                                 received_at, state.trusted_key)
    if cause:
        return cause, None
    with metrics.ingestion_phase_seconds.labels(phase="prepare").time():
        return None, state.ingestion.prepare(raw, leaves)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    state = request.app.state
    raw = None
    body = bytearray()
    try:
        async with asyncio.timeout(8):
            async for chunk in request.stream():
                if len(body) + len(chunk) > 20 * 1024 * 1024:
                    break
                body.extend(chunk)
            else:
                started = time.perf_counter()
                received_at = now()
                raw = from_json(body, allow_inf_nan=False, cache_strings="keys")
    except (ValueError, RecursionError, TimeoutError):
        pass
    del body
    logs = raw.get("logs") if isinstance(raw, dict) else None
    count = len(logs) if isinstance(logs, list) else 0
    metrics.logs_received.inc(count)
    # One event loop owns the sliding window, including refused events and this request.
    difficulty = state.window.update(count)
    cause = "structure"
    if isinstance(raw, dict):
        async with state.slots:
            if count >= 32:
                cause, prepared = await asyncio.get_running_loop().run_in_executor(
                    state.cpu, admit, state, raw, difficulty, received_at)
            else:
                cause, prepared = admit(state, raw, difficulty, received_at)
            if cause is None:
                for attempt in range(3):
                    try:
                        accepted = await state.ingestion.accept(raw, difficulty, prepared)
                        break
                    except (DeadlockDetected, SerializationFailure):
                        if attempt == 2:
                            raise
                        await asyncio.sleep(0.01 * (attempt + 1))
                if accepted:
                    metrics.ingestion_seconds.observe(time.perf_counter() - started)
                    return JSONResponse({"batch_id": raw["batch_id"], "accepted": count}, status_code=202)
                cause = "replay"
    await state.ingestion.reject(raw, request.client.host if request.client else "", cause)
    return JSONResponse({"detail": cause}, status_code=CODES[cause])


@app.get("/storage/status")
async def storage_status(request: Request):
    states = await asyncio.gather(*(request.app.state.storage.node_status(node) for node in NODES))
    return {"timestamp": stamp(now()), "nodes": dict(zip(NODES, states))}


@app.get("/integrity/status")
async def integrity_status(request: Request):
    return await request.app.state.storage.status()


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    state = request.app.state
    if not authorization(request.headers, state.settings):
        raise HTTPException(403, "Jury authorization required")
    await state.storage.verify(full=True)
    return await state.storage.status()


@app.get("/forensics/search")
async def forensics_search(request: Request, q: str = "", page: int = 1, limit: int = 100):
    return await request.app.state.forensics.search(request.headers, q, page, limit)


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(request: Request, subject_id: str):
    return await request.app.state.forensics.erase(subject_id, request.headers)


@app.get("/privacy/status/{subject_id}")
async def privacy_status(request: Request, subject_id: str):
    return await request.app.state.forensics.erasure_status(subject_id)


@app.get("/audit/access")
async def audit_access(request: Request, page: int = 1, action: str | None = None, result: str | None = None):
    if not 1 <= page <= 10_000:
        raise HTTPException(422, "Invalid page")
    return await request.app.state.forensics.access_log(request.headers, page, action, result)
