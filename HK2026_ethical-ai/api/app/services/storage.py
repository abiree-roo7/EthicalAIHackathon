"""Retryable replication and independent archive integrity checks."""

import asyncio
import time

from minio.error import S3Error
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .. import hklib
from ..adapters.archive import NODES
from ..adapters.database import audit, check_chain, now, stamp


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
                await self._replicate_once(node)
            except Exception:
                await asyncio.sleep(1)
            else:
                await asyncio.sleep(0.05)

    async def _replicate_once(self, node):
        async with self.pool.connection() as conn:
            count, oldest = await (await conn.execute(
                "SELECT count(*),min(queued_at) FROM replication_jobs WHERE node=%s", (node,),
            )).fetchone()
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    """SELECT j.batch_id,j.queued_at,s.body,c.archive_sha256,c.leaves,c.merkle_root,c.payload_hash
                       FROM replication_jobs j JOIN archive_stage s USING(batch_id) JOIN custody c USING(batch_id)
                       WHERE j.node=%s ORDER BY j.queued_at,j.batch_id LIMIT 96""", (node,),
                )
                jobs = await cur.fetchall()
        self.metrics.replication_pending.labels(node=node).set(count)
        self.metrics.replication_lag.labels(node=node).set((now() - oldest).total_seconds() if oldest else 0)
        for start in range(0, len(jobs), 16):
            results = await asyncio.gather(*(self._copy(node, job) for job in jobs[start:start + 16]))
            completed = [result for result in results if result is not None]
            if not completed:
                break
            await self._complete_replication(node, completed)

    async def _copy(self, node, job):
        batch = job["batch_id"]
        key = f"batches/{batch}.json"
        try:
            version = await self.archive.put(node, key, bytes(job["body"]))
            if node != "n1":
                manifest = {name: job[name] for name in ("leaves", "merkle_root", "payload_hash", "archive_sha256")}
                manifest["batch_id"] = str(batch)
                manifest["object_sha256"] = job["archive_sha256"]
                await self.archive.put(node, f"manifests/{batch}.json", hklib.canonical_json(manifest))
        except Exception:
            self.metrics.replication_writes.labels(node=node, result="failed").inc()
            return None
        return batch, {"key": key, "version_id": version, "sha256": job["archive_sha256"], "synced_at": stamp(now())}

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
        self.metrics.replication_writes.labels(node=node, result="ok").inc(len(ordered))

    async def watch(self, interval):
        while True:
            try:
                await self.verify()
            except Exception:
                pass
            await asyncio.sleep(interval)

    async def verify(self):
        async with self.verification_lock:
            start = time.monotonic()
            async with self.pool.connection() as conn:
                async with conn.cursor(row_factory=dict_row) as cur:
                    await cur.execute(
                        """SELECT batch_id, archive_sha256, storage FROM custody WHERE storage ? 'n1'
                           ORDER BY (integrity_status='corrupt') DESC,last_verified_at NULLS FIRST,seq LIMIT 512"""
                    )
                    rows = await cur.fetchall()
            for offset in range(0, len(rows), 16):
                verified = []
                await asyncio.gather(*(self._verify_one(row, verified) for row in rows[offset:offset + 16]))
                if verified:
                    await self._record_verified(verified)
            async with self.pool.connection() as conn:
                for chain in ("custody", "audit"):
                    self.metrics.chain_valid.labels(chain=chain).set(int(await check_chain(conn, chain)))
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

    async def _verify_one(self, row, verified=None):
        batch = row["batch_id"]
        key = row["storage"]["n1"]["key"]
        expected = row["archive_sha256"]
        try:
            found = hklib.sha256_hex(await self.archive.read("n1", key))
        except S3Error as exc:
            if exc.code not in {"NoSuchKey", "NoSuchObject", "NotFound"}:
                return
            found = None
        except Exception:
            return
        self.metrics.integrity_objects_verified.inc()
        if found == expected:
            if verified is None:
                await self._record_verified([batch])
            else:
                verified.append(batch)
            return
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
        try:
            healthy = await self.archive.read("n2", key)
            if hklib.sha256_hex(healthy) != expected:
                return
            version = await self.archive.put("n1", key, healthy, replace=True)
        except Exception:
            return
        info = {"key": key, "version_id": version, "sha256": expected, "synced_at": stamp(now())}
        async with self.pool.connection() as conn:
            await conn.execute(
                """UPDATE custody SET storage=storage || %s, integrity_status='restored', last_verified_at=now()
                   WHERE batch_id=%s""", (Jsonb({"n1": info}), batch),
            )
            await self._close_incident(conn, batch)
        self.metrics.restorations.labels(source="n2", target="n1").inc()

    async def _close_incident(self, conn, batch):
        closed = await (await conn.execute(
            """UPDATE integrity_incidents SET status='restored',resolved_at=now()
               WHERE batch_id=%s AND node='n1' AND status='open' RETURNING id""", (batch,),
        )).fetchone()
        if closed:
            await audit(conn, "restore", "success", details={"batch_id": str(batch), "node": "n1"})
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
            count, size = await asyncio.wait_for(self.archive.statistics(node), timeout=2)
            healthy = True
        except Exception:
            count = size = 0
            healthy = False
        async with self.pool.connection() as conn:
            oldest, synced = await (await conn.execute(
                """SELECT (SELECT min(queued_at) FROM replication_jobs WHERE node=%s),
                   (SELECT max((storage->%s)->>'synced_at') FROM custody)""", (node, node),
            )).fetchone()
        return {"healthy": healthy, "object_count": count, "size_bytes": size, "last_sync_at": synced,
                "replication_lag_seconds": max(0, (now() - oldest).total_seconds()) if oldest else 0,
                "object_lock_mode": "COMPLIANCE" if node in NODES[1:] else None}
