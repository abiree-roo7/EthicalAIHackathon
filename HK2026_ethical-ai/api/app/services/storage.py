"""Retryable replication and independent archive integrity checks."""

import asyncio
import logging
import time

from minio.error import S3Error
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .. import hklib
from ..adapters.database import audit, check_chain, now, stamp


logger = logging.getLogger(__name__)


class Storage:
    def __init__(self, pool, archive, metrics):
        self.pool = pool
        self.archive = archive
        self.metrics = metrics
        self.verification_lock = asyncio.Lock()
        self.last_verification = None

    async def replicate(self, node):
        while True:
            try:
                active = await self._replicate_once(node)
            except Exception as exc:
                logger.warning("Replication retry for %s (%s)", node, type(exc).__name__)
                await asyncio.sleep(1)
            else:
                await asyncio.sleep(0 if active else 0.05)

    async def _replicate_once(self, node):
        async with self.pool.connection() as conn:
            count, oldest = await (await conn.execute(
                "SELECT count(*),min(queued_at) FROM replication_jobs WHERE node=%s", (node,),
            )).fetchone()
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    """SELECT j.batch_id,j.queued_at,s.body,c.archive_sha256,
                              CASE WHEN j.node!='n1' THEN c.leaves END AS leaves,c.merkle_root,c.payload_hash
                       FROM replication_jobs j JOIN archive_stage s USING(batch_id) JOIN custody c USING(batch_id)
                       WHERE j.node=%s ORDER BY j.queued_at,j.batch_id LIMIT 16""", (node,),
                )
                jobs = await cur.fetchall()
        self.metrics.replication_pending.labels(node=node).set(count * (1 if node == "n1" else 2))
        self.metrics.replication_lag.labels(node=node).set((now() - oldest).total_seconds() if oldest else 0)
        if not jobs:
            return False
        results = await asyncio.gather(*(self._copy(node, job) for job in jobs))
        completed = [item for item in results if item is not None]
        if completed:
            await self._complete_replication(node, completed)
        elif jobs:
            await asyncio.sleep(0.5)
        return bool(completed and len(jobs) == 16)

    async def _copy(self, node, job):
        batch = job["batch_id"]
        key = f"batches/{batch}.json"
        body = bytes(job["body"])
        writes = self.metrics.replication_writes.labels
        try:
            if hklib.sha256_hex(body) != job["archive_sha256"]:
                raise ValueError("Invalid staged object")
            version = await self.archive.put(node, key, body)
            receipt = {"key": key, "version_id": version, "sha256": job["archive_sha256"]}
            writes(node=node, result="ok").inc()
            if node != "n1":
                manifest = {name: job[name] for name in ("leaves", "merkle_root", "payload_hash", "archive_sha256")}
                manifest["batch_id"] = str(batch)
                manifest["object_sha256"] = job["archive_sha256"]
                receipt["manifest_version_id"] = await self.archive.put(
                    node, f"manifests/{batch}.json", hklib.canonical_json(manifest))
                writes(node=node, result="ok").inc()
        except Exception:
            writes(node=node, result="failed").inc()
            return None
        receipt["synced_at"] = stamp(now())
        return batch, receipt

    async def _complete_replication(self, node, completed):
        # Update custody in a consistent order so workers can finalize overlapping replicas safely.
        ordered = sorted(completed)
        batches = [batch for batch, _ in ordered]
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.executemany(
                    "UPDATE custody SET storage=storage || %s WHERE batch_id=%s",
                    [(Jsonb({node: info}), batch) for batch, info in ordered],
                )
            await conn.execute("DELETE FROM replication_jobs WHERE node=%s AND batch_id=ANY(%s)", (node, batches))
            await conn.execute(
                """DELETE FROM archive_stage s WHERE s.batch_id=ANY(%s)
                   AND NOT EXISTS(SELECT 1 FROM replication_jobs j WHERE j.batch_id=s.batch_id)""", (batches,),
            )

    async def watch(self, interval):
        while True:
            started = time.monotonic()
            try:
                await self.verify()
            except Exception as exc:
                logger.warning("Integrity pass incomplete (%s)", type(exc).__name__)
            elapsed = time.monotonic() - started
            await asyncio.sleep(max(0.2, min(5, interval) - elapsed))

    async def verify(self, full=False):
        async with self.verification_lock:
            start = time.monotonic()
            async with self.pool.connection() as conn:
                async with conn.cursor(row_factory=dict_row) as cur:
                    await cur.execute(
                        """SELECT batch_id, archive_sha256, storage, last_verified_at, integrity_status
                           FROM custody WHERE storage ? 'n1' ORDER BY seq DESC"""
                    )
                    rows = await cur.fetchall()
            # Inventory prioritizes replacements. A rolling byte scan also checks unchanged versions.
            # Never use a digest or user metadata supplied by the warm node as evidence.
            if rows and not full:
                inventory = await self.archive.latest_versions()
                selected = {}
                for row in rows:
                    warm = row["storage"]["n1"]
                    if (row["integrity_status"] == "corrupt" or warm["key"] not in inventory
                            or inventory[warm["key"]] != warm.get("version_id")):
                        selected[row["batch_id"]] = row
                oldest = sorted(rows, key=lambda r: (r["last_verified_at"] is not None, r["last_verified_at"]))
                for row in rows[:16] + oldest[:32]:
                    selected[row["batch_id"]] = row
                rows = list(selected.values())
            complete = True
            for offset in range(0, len(rows), 12):
                verified = []
                results = await asyncio.gather(*(self._verify_one(row, verified) for row in rows[offset:offset + 12]))
                complete = complete and all(results)
                if verified:
                    await self._record_verified(verified)
            async with self.pool.connection() as conn:
                for chain in ("custody", "audit"):
                    self.metrics.chain_valid.labels(chain=chain).set(int(await check_chain(conn, chain)))
            if complete:
                self.last_verification = stamp(now())
                self.metrics.integrity_last_verification.set(time.time())
            self.metrics.integrity_verification_seconds.observe(time.monotonic() - start)

    async def _record_verified(self, batches):
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.executemany(
                    """UPDATE custody SET last_verified_at=now(),
                       integrity_status=CASE WHEN integrity_status='restored' THEN 'restored' ELSE 'valid' END
                       WHERE batch_id=%s""", [(batch,) for batch in sorted(batches)],
                )
            rows = await (await conn.execute(
                """SELECT batch_id FROM integrity_incidents
                   WHERE batch_id=ANY(%s) AND node='n1' AND status='open' ORDER BY batch_id""", (batches,),
            )).fetchall()
            for (batch,) in rows:
                await self._close_incident(conn, batch)

    async def _verify_one(self, row, verified):
        batch = row["batch_id"]
        key = row["storage"]["n1"]["key"]
        expected = row["archive_sha256"]
        try:
            found = hklib.sha256_hex(await self.archive.read("n1", key))
            self.metrics.integrity_objects_verified.inc()
        except S3Error as exc:
            if exc.code not in {"NoSuchKey", "NoSuchObject", "NotFound"}:
                return False
            found = None
        except Exception:
            return False
        if found == expected:
            verified.append(batch)
            return True
        async with self.pool.connection() as conn:
            incident = await (await conn.execute(
                """INSERT INTO integrity_incidents(batch_id,node,object_key,expected_sha256,found_sha256)
                   VALUES (%s,'n1',%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id""", (batch, key, expected, found),
            )).fetchone()
            if incident:
                await audit(conn, "integrity_incident", "success", details={"batch_id": str(batch), "node": "n1"})
            await conn.execute("UPDATE custody SET integrity_status='corrupt',last_verified_at=now() WHERE batch_id=%s",
                               (batch,))
        if incident:
            self.metrics.integrity_incidents.inc()
            self.metrics.audit_entries.labels(action="integrity_incident", result="success").inc()
        for source in ("n2", "n3"):
            receipt = row["storage"].get(source)
            if not receipt:
                continue
            try:
                healthy = await self.archive.read(source, receipt["key"], receipt.get("version_id"))
                if hklib.sha256_hex(healthy) == expected:
                    break
            except Exception:
                continue
        else:
            return True  # The mismatch was verified. Leave the incident open for another pass.
        version = await self.archive.put("n1", key, healthy, replace=True)
        info = {"key": key, "version_id": version, "sha256": expected, "synced_at": stamp(now())}
        async with self.pool.connection() as conn:
            await conn.execute(
                """UPDATE custody SET storage=storage || %s, integrity_status='restored', last_verified_at=now()
                   WHERE batch_id=%s""", (Jsonb({"n1": info}), batch),
            )
            await self._close_incident(conn, batch, source)
        self.metrics.restorations.labels(source=source, target="n1").inc()
        return True

    async def _close_incident(self, conn, batch, source="verified"):
        closed = await (await conn.execute(
            """UPDATE integrity_incidents SET status='restored',resolved_at=now()
               WHERE batch_id=%s AND node='n1' AND status='open' RETURNING id""", (batch,),
        )).fetchone()
        if closed:
            await audit(conn, "restore", "success", details={"batch_id": str(batch), "node": "n1", "source": source})
            self.metrics.audit_entries.labels(action="restore", result="success").inc()

    async def status(self):
        async with self.pool.connection() as conn:
            incidents, open_count, restored = await (await conn.execute(
                """SELECT count(*),count(*) FILTER(WHERE status='open'),
                   count(*) FILTER(WHERE status='restored') FROM integrity_incidents"""
            )).fetchone()
        return {"last_verification": self.last_verification, "incidents": incidents,
                "open_incidents": open_count, "restorations": restored}

    async def node_status(self, node):
        try:
            count, size, mode = await asyncio.wait_for(self.archive.statistics(node), timeout=2)
            healthy = node == "n1" or mode == "COMPLIANCE"
        except Exception:
            count = size = 0
            mode = None
            healthy = False
        async with self.pool.connection() as conn:
            oldest, synced = await (await conn.execute(
                """SELECT (SELECT min(queued_at) FROM replication_jobs WHERE node=%s),
                   (SELECT max((storage->%s)->>'synced_at') FROM custody)""", (node, node),
            )).fetchone()
        return {"healthy": healthy, "object_count": count, "size_bytes": size, "last_sync_at": synced,
                "replication_lag_seconds": max(0, (now() - oldest).total_seconds()) if oldest else 0,
                "object_lock_mode": mode if mode == "COMPLIANCE" else None}
