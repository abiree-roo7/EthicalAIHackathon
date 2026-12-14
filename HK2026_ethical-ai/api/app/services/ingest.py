"""Accept a batch and commission durable replication in one database transaction."""

from uuid import UUID

from psycopg.types.json import Jsonb

from .. import hklib
from ..adapters.database import CUSTODY_LOCK, GENESIS, lock
from ..domain.ingestion import CODES, UUID_PATTERN

EVENT_COPY = """COPY events(log_id,batch_id,event_ts,source_type,source_node,src_ip_pseudo,
dst_ip_pseudo,subject_pseudo,actor_pseudo,action,status,event_type,content_masked,leaf_index,leaf_hash)
FROM STDIN"""
INDEX_COPY = """COPY evidence_index(batch_id,leaf_index,log_id,src_ip_pseudo,dst_ip_pseudo,leaf_hash,subject_pseudo)
FROM STDIN"""


class Ingestion:
    def __init__(self, pool, privacy, settings, metrics):
        self.pool = pool
        self.privacy = privacy
        self.settings = settings
        self.metrics = metrics

    async def reject(self, batch, ip, cause):
        batch = batch if isinstance(batch, dict) else {}
        batch_id = batch.get("batch_id")
        if not isinstance(batch_id, str) or not UUID_PATTERN.fullmatch(batch_id):
            batch_id = None
        source = batch.get("source_module")
        source = source[:64].encode("utf-8", errors="replace").decode() if isinstance(source, str) else ""
        sender = self.privacy.pseudo(f"{source}|{ip}")
        async with self.pool.connection() as conn:
            await conn.execute(
                "INSERT INTO rejections(batch_id,sender_pseudo,cause,http_code) VALUES (%s,%s,%s,%s)",
                (batch_id, sender, cause, CODES[cause]),
            )
        self.metrics.rejections.labels(cause=cause).inc()
        self.metrics.batches.labels(result="rejected").inc()

    async def accept(self, batch, difficulty):
        events = batch["logs"]
        batch_id = UUID(batch["batch_id"])
        leaves = hklib.merkle_leaves(events)
        root = hklib.merkle_root(leaves)
        hashes = [leaf.hex() for leaf in leaves]
        subjects = [self.privacy.pseudo(event["subject_id"]) for event in events]
        async with self.pool.connection() as conn:
            # A per-batch lock protects the replay check without serializing the preparation work.
            await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 2026))", (str(batch_id),))
            replayed = await (await conn.execute("SELECT 1 FROM custody WHERE batch_id=%s", (batch_id,))).fetchone()
            if replayed:
                return False
            keys = await self._keys(conn, subjects)
            archived, hot, index = [], [], []
            for position, (event, subject, leaf) in enumerate(zip(events, subjects, hashes)):
                log_id = UUID(event["log_id"])
                context = f"{batch_id}:{position}".encode()
                masked, ciphertext = self.privacy.protect(event, keys[subject], context, self.metrics)
                src = self.privacy.pseudo(event["src_ip"])
                dst = self.privacy.pseudo(event["dst_ip"])
                actor = self.privacy.pseudo(event["actor"])
                source_node = self.privacy.pseudo(event["source_node"])
                action = self.privacy.pseudo(event["action"])
                archived.append({
                    "log_id": str(log_id), "timestamp": event["timestamp"], "source_type": event["source_type"],
                    "source_node": source_node, "src_ip": src, "dst_ip": dst, "actor": actor,
                    "action": action, "subject_id": subject, "status": event["status"],
                    "event_type": event["event_type"], "content_masked": masked, "ciphertext": ciphertext,
                })
                hot.append((str(log_id), str(batch_id), event["timestamp"], event["source_type"], source_node,
                            src, dst, subject, actor, action, event["status"], event["event_type"],
                            masked, position, leaf))
                index.append((str(batch_id), position, str(log_id), src, dst, leaf, subject))
            body = hklib.canonical_json({"batch_id": str(batch_id), "logs": archived})
            async with conn.cursor() as cur:
                async with cur.copy(EVENT_COPY) as copy:
                    for row in hot:
                        await copy.write_row(row)
            await lock(conn, CUSTODY_LOCK)
            head = await (await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")).fetchone()
            previous = head[0] if head else GENESIS
            current = hklib.custody_hash(previous, batch["batch_id"], batch["payload_hash"], root,
                                        batch["created_at"], batch["source_module"], batch["pow_nonce"], difficulty)
            await conn.execute(
                """INSERT INTO custody(batch_id,envelope_id,source_module,key_fingerprint,created_at,event_count,
                   payload_hash,merkle_root,previous_hash,current_hash,signature_valid,pow_nonce,pow_difficulty,
                   archive_sha256,archive_size,leaves)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,true,%s,%s,%s,%s,%s)""",
                (batch_id, batch["batch_id"], batch["source_module"], self.settings.generator_key_fingerprint,
                 batch["created_at"], len(events), batch["payload_hash"], root, previous, current, batch["pow_nonce"],
                 difficulty, hklib.sha256_hex(body), len(body), Jsonb(hashes)),
            )
            async with conn.cursor() as cur:
                async with cur.copy(INDEX_COPY) as copy:
                    for row in index:
                        await copy.write_row(row)
            await conn.execute("INSERT INTO archive_stage(batch_id,body) VALUES (%s,%s)", (batch_id, body))
            await conn.execute("INSERT INTO replication_jobs(batch_id,node) SELECT %s, unnest(ARRAY['n1','n2','n3'])",
                               (batch_id,))
        self.metrics.logs_accepted.inc(len(events))
        self.metrics.batches.labels(result="accepted").inc()
        return True

    async def _keys(self, conn, subjects):
        unique = sorted(set(subjects))
        existing = dict(await (await conn.execute(
            """SELECT subject_pseudo, wrapped_key FROM subject_keys
               WHERE subject_pseudo=ANY(%s) ORDER BY subject_pseudo FOR SHARE""", (unique,),
        )).fetchall())
        missing = [subject for subject in unique if subject not in existing]
        if missing:
            wrapped = [self.privacy.new_key(subject) for subject in missing]
            await conn.execute(
                """INSERT INTO subject_keys(subject_pseudo,wrapped_key)
                   SELECT * FROM unnest(%s::text[],%s::bytea[]) ON CONFLICT DO NOTHING""", (missing, wrapped),
            )
            existing.update(await (await conn.execute(
                """SELECT subject_pseudo,wrapped_key FROM subject_keys
                   WHERE subject_pseudo=ANY(%s) ORDER BY subject_pseudo FOR SHARE""", (missing,),
            )).fetchall())
        return {subject: self.privacy.subject_cipher(subject, value) if value else None
                for subject, value in existing.items()}
