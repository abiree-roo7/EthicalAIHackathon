"""Accept a batch and commission durable replication in one database transaction."""

from collections import Counter
from time import perf_counter
from uuid import UUID

from psycopg.types.json import Jsonb
from pydantic_core import to_json

from .. import hklib
from ..adapters.database import CUSTODY_LOCK, GENESIS, lock, stamp
from ..domain.ingestion import CODES, UUID_PATTERN, timestamp as parse_timestamp

EVENT_COPY = """COPY events(log_id,batch_id,event_ts,source_type,source_node,src_ip_pseudo,
dst_ip_pseudo,subject_pseudo,actor_pseudo,action,status,event_type,content_masked,leaf_index,leaf_hash)
FROM STDIN"""
# PostgreSQL can copy its own freshly inserted rows into the lasting proof index.
# Restrict the timeseries scan to this transaction's exact timestamp and batch.
INDEX_INSERT = """INSERT INTO evidence_index(batch_id,leaf_index,log_id,src_ip_pseudo,dst_ip_pseudo,
leaf_hash,subject_pseudo)
SELECT batch_id,leaf_index,log_id,src_ip_pseudo,dst_ip_pseudo,leaf_hash,subject_pseudo
FROM events WHERE batch_id=%s AND received_at=transaction_timestamp()"""


async def copy_rows(conn, statement, payload):
    async with conn.cursor() as cur:
        async with cur.copy(statement) as copy:
            await copy.write(payload)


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

    def prepare(self, batch, leaves):
        """CPU work and COPY formatting require neither a connection nor a chain lock."""
        batch_text = batch["batch_id"].lower()
        hashes = [leaf.hex() for leaf in leaves]
        redactions, pseudonyms, counts = {}, {}, Counter()

        def pseudo(value):
            item = pseudonyms.get(value)
            if item is None:
                item = pseudonyms[value] = self.privacy.pseudo(value)
            return item

        archived, hot, private = [], [], []
        for i, (event, leaf) in enumerate(zip(batch["logs"], hashes)):
            masked, plaintext = self.privacy.prepare(event, redactions, counts)
            subject = pseudo(event["subject_id"])
            log_id = event["log_id"].lower()
            src, dst = pseudo(event["src_ip"]), pseudo(event["dst_ip"])
            actor = pseudo(event["actor"])
            node = pseudo(event["source_node"])
            action = pseudo(event["action"])
            archived.append({
                "log_id": log_id, "timestamp": event["timestamp"], "source_type": event["source_type"],
                "source_node": node, "src_ip": src, "dst_ip": dst, "actor": actor, "action": action,
                "subject_id": subject, "status": event["status"], "event_type": event["event_type"],
                "content_masked": masked,
            })
            private.append((subject, plaintext, f"{batch_text}:{i}".encode()))
            timestamp = event["timestamp"].upper()
            if not timestamp.endswith("Z"):
                timestamp = stamp(parse_timestamp(timestamp))
            # Every column is a UUID, timestamp, hex digest, enum, integer or fixed mask.
            # No free text may enter the tab-delimited COPY stream.
            hot.append("\t".join((log_id, batch_text, timestamp, event["source_type"], node, src, dst,
                                  subject, actor, action, str(event["status"]), event["event_type"],
                                  masked, str(i), leaf)) + "\n")
        return (hklib.merkle_root(leaves), hashes, archived, private,
                "".join(hot).encode("ascii"), counts)

    async def accept(self, batch, difficulty, prepared):
        batch_id = UUID(batch["batch_id"])
        root, hashes, archived, private, hot, counts = prepared
        declared = batch["pow_difficulty"]
        phase = self.metrics.ingestion_phase_seconds.labels
        waiting = perf_counter()
        async with self.pool.connection() as conn:
            phase(phase="connection_wait").observe(perf_counter() - waiting)
            # Keep separate statements for a fresh snapshot after a concurrent writer commits.
            async with conn.pipeline():
                await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 2026))", (str(batch_id),))
                replay = await conn.execute("SELECT 1 FROM custody WHERE batch_id=%s", (batch_id,))
            if await replay.fetchone():
                return False
            with phase(phase="subject_keys").time():
                keys = await self._keys(conn, (item[0] for item in private))
            for row, (subject, plaintext, context) in zip(archived, private):
                row["ciphertext"] = self.privacy.encrypt(keys[subject], plaintext, context)
            # Keep admission policy distinct from the original envelope evidence.
            body = to_json({"batch_id": str(batch_id), "logs": archived, "required_bits": difficulty,
                            "signature": batch["signature"], "key_fingerprint": self.settings.generator_key_fingerprint})
            digest = hklib.sha256_hex(body)
            with phase(phase="event_copy").time():
                await copy_rows(conn, EVENT_COPY, hot)
            with phase(phase="evidence_copy").time():
                result = await conn.execute(INDEX_INSERT, (batch_id,))
                if result.rowcount != len(hashes):
                    raise RuntimeError("Incomplete evidence index")
            async with conn.pipeline():
                await conn.execute("INSERT INTO archive_stage(batch_id,body) VALUES (%s,%b)", (batch_id, body))
                await conn.execute("INSERT INTO replication_jobs(batch_id,node) SELECT %s, unnest(ARRAY['n1','n2','n3'])",
                                   (batch_id,))
            with phase(phase="custody_lock").time():
                async with conn.pipeline():
                    await lock(conn, CUSTODY_LOCK)
                    cursor = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
            head = await cursor.fetchone()
            previous = head[0] if head else GENESIS
            current = hklib.custody_hash(previous, batch["batch_id"], batch["payload_hash"], root,
                                        batch["created_at"], batch["source_module"], batch["pow_nonce"], declared)
            await conn.execute(
                """INSERT INTO custody(batch_id,envelope_id,source_module,key_fingerprint,created_at,event_count,
                   payload_hash,merkle_root,previous_hash,current_hash,signature_valid,pow_nonce,pow_difficulty,
                   archive_sha256,archive_size,leaves)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,true,%s,%s,%s,%s,%s)""",
                (batch_id, batch["batch_id"], batch["source_module"], self.settings.generator_key_fingerprint,
                 batch["created_at"], len(hashes), batch["payload_hash"], root, previous, current, batch["pow_nonce"],
                 declared, digest, len(body), Jsonb(hashes, dumps=to_json)),
            )
            with phase(phase="commit").time():
                await conn.commit()
        for kind, count in counts.items():
            self.metrics.secret_redactions.labels(kind=kind).inc(count)
        self.metrics.logs_accepted.inc(len(hashes))
        self.metrics.batches.labels(result="accepted").inc()
        return True

    async def _keys(self, conn, subjects):
        # In-flight ciphertext may become unreadable on erase. Ingestion never restores a destroyed key.
        unique = sorted(set(subjects))
        existing = dict(await (await conn.execute(
            """SELECT subject_pseudo, wrapped_key FROM subject_keys
               WHERE subject_pseudo=ANY(%s) ORDER BY subject_pseudo""", (unique,),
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
                   WHERE subject_pseudo=ANY(%s) ORDER BY subject_pseudo""", (missing,),
            )).fetchall())
        return {subject: self.privacy.subject_cipher(subject, value) if value else None
                for subject, value in existing.items()}
