"""Transactional persistence primitives shared by the application services."""

from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from .. import hklib

GENESIS = "0" * 64
CUSTODY_LOCK = 202601
AUDIT_LOCK = 202602


def now():
    return datetime.now(timezone.utc)


def stamp(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


async def lock(conn, number):
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (number,))


async def audit(conn, action, result, *, role=None, case_id=None, reason=None, details=None):
    await lock(conn, AUDIT_LOCK)
    head = await (await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")).fetchone()
    previous = head[0] if head else GENESIS
    at = now()
    details = details or {}
    content = [stamp(at), action, role, case_id, reason, result, details]
    current = hklib.sha256_hex(previous.encode() + hklib.canonical_json(content))
    await conn.execute(
        """INSERT INTO audit_log(at,action,role,case_id,reason,result,details,previous_hash,current_hash)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (at, action, role, case_id, reason, result, Jsonb(details), previous, current),
    )


async def check_chain(conn, chain):
    if chain == "custody":
        query = """SELECT batch_id, envelope_id, payload_hash, merkle_root, created_at,
                   source_module, pow_nonce, pow_difficulty, previous_hash, current_hash
                   FROM custody ORDER BY seq"""
    else:
        query = """SELECT at, action, role, case_id, reason, result, details, previous_hash, current_hash
                   FROM audit_log ORDER BY seq"""
    previous = GENESIS
    async with conn.cursor(name=f"verify_{chain}") as cur:
        await cur.execute(query)
        async for row in cur:
            parent, current = row[-2:]
            if parent != previous:
                return False
            if chain == "custody":
                batch, envelope, *fields = row[:-2]
                expected = hklib.custody_hash(parent, envelope or str(batch), *fields)
            else:
                content = [stamp(row[0]), *row[1:-2]]
                expected = hklib.sha256_hex(parent.encode() + hklib.canonical_json(content))
            if current != expected:
                return False
            previous = current
    return True
