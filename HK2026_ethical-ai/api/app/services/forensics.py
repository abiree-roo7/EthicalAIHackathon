"""Case-bound forensic access and subject-key destruction."""

import asyncio
import base64
import hmac
import json
import re
from uuid import UUID

from fastapi import HTTPException
from psycopg.rows import dict_row

from .. import hklib
from ..adapters.database import AUDIT_LOCK, audit, check_chain, lock, stamp
from ..domain.privacy import unseal

PAGE_SIZE = 100
EXPORT_LIMIT = 500
GLOBAL_EXPORT_LIMIT = 2500


def matches(value, secret):
    return bool(secret) and hmac.compare_digest(value.encode(), secret.encode())


def authorization(headers, settings):
    return matches(headers.get("authorization", ""), f"Bearer {settings.jury_token}") and bool(settings.jury_token)


def approved(headers, settings):
    return (matches(headers.get("x-hk-approval-a", ""), settings.approval_a)
            and matches(headers.get("x-hk-approval-b", ""), settings.approval_b))


class Forensics:
    def __init__(self, pool, archive, privacy, settings, metrics):
        self.pool = pool
        self.archive = archive
        self.privacy = privacy
        self.settings = settings
        self.metrics = metrics

    async def search(self, headers, query, page, limit=PAGE_SIZE):
        role = headers.get("x-hk-role")
        case = headers.get("x-hk-case-id", "").strip()
        reason = headers.get("x-hk-reason", "").strip()
        category = None
        if role != "investigator":
            category = "role"
        elif not case or len(case) > 300:
            category = "case"
        elif not 20 <= len(reason) <= 300:
            category = "reason"
        elif not 1 <= limit <= PAGE_SIZE or not 1 <= page <= EXPORT_LIMIT // limit:
            category = "export"
        case_ref = self.privacy.pseudo(case) if case else None
        reason_ref = self.privacy.pseudo(reason) if reason else None
        if category:
            await self._deny(category, case_ref, reason_ref)

        decrypt = approved(headers, self.settings)
        if not decrypt and ("x-hk-approval-a" in headers or "x-hk-approval-b" in headers):
            await self._record_denial("approval", case_ref, reason_ref)
        predicate, args = self._filter(query)
        async with self.pool.connection() as conn:
            await lock(conn, AUDIT_LOCK)
            case_used, global_used = await (await conn.execute(
                """SELECT coalesce(sum((details->>'count')::int) FILTER (WHERE case_id=%s),0),
                          coalesce(sum((details->>'count')::int),0)
                   FROM audit_log WHERE action='export' AND result='allowed'
                   AND at >= now()-interval '1 minute'""", (case_ref,),
            )).fetchone()
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    f"""SELECT c.*,e.log_id,e.leaf_index,e.leaf_hash,e.subject_pseudo
                        FROM evidence_index e JOIN custody c USING(batch_id)
                        WHERE {predicate} ORDER BY e.batch_id,e.leaf_index LIMIT %s OFFSET %s""",
                    (*args, limit, (page - 1) * limit),
                )
                rows = await cur.fetchall()
            exceeded = bool(rows) and (
                case_used + len(rows) > EXPORT_LIMIT or global_used + len(rows) > GLOBAL_EXPORT_LIMIT
            )
            if not exceeded:
                metadata = {"role": "investigator", "case_id": case_ref, "reason": reason_ref}
                await audit(conn, "forensic_search", "allowed", **metadata, details={"page": page})
                if rows:
                    await audit(conn, "export", "allowed", **metadata, details={"count": len(rows)})
        if exceeded:
            await self._deny("export", case_ref, reason_ref)
        self.metrics.forensic_access.labels(result="allowed").inc()
        self.metrics.audit_entries.labels(action="forensic_search", result="allowed").inc()
        if rows:
            self.metrics.audit_entries.labels(action="export", result="allowed").inc()
        if not rows:
            raise HTTPException(404, "No matching evidence")

        bodies = {}
        if decrypt:
            distinct = list({row["batch_id"]: row for row in rows}.values())
            for offset in range(0, len(distinct), 8):
                group = distinct[offset:offset + 8]
                data = await asyncio.gather(*(self._body(row) for row in group))
                bodies.update((row["batch_id"], body) for row, body in zip(group, data))
        results = []
        disclosed = 0
        async with self.pool.connection() as conn:
            valid = await check_chain(conn, "custody")
            for row in rows:
                content = "[MASKED]"
                if decrypt and (body := bodies.get(row["batch_id"])):
                    content = await self._decrypt(conn, row, body)
                    disclosed += content not in {"[MASKED]", "[ERASED]"}
                results.append(self._proof(query, row, content, valid))
            if disclosed:
                await audit(conn, "forensic_decrypt", "allowed", role="investigator", case_id=case_ref,
                            reason=reason_ref, details={"count": disclosed})
        if disclosed:
            self.metrics.audit_entries.labels(action="forensic_decrypt", result="allowed").inc()
        return {**results[0], "results": results, "page": page, "page_size": limit}

    @staticmethod
    def _filter(query):
        if re.fullmatch(r"[0-9a-fA-F-]{36}", query):
            try:
                uid = UUID(query)
            except ValueError:
                pass
            else:
                return "(e.log_id=%s OR e.batch_id=%s)", (uid, uid)
        if re.fullmatch(r"[0-9a-f]{16}", query):
            return "(e.src_ip_pseudo=%s OR e.dst_ip_pseudo=%s)", (query, query)
        if re.fullmatch(r"[0-9a-f]{64}", query):
            return ("(e.leaf_hash=%s OR c.payload_hash=%s OR c.merkle_root=%s OR c.archive_sha256=%s "
                    "OR c.current_hash=%s)"), (query,) * 5
        return "FALSE", ()

    async def _body(self, row):
        for node in ("n1", "n2", "n3"):
            if node not in row["storage"]:
                continue
            try:
                receipt = row["storage"][node]
                body = await self.archive.read(node, receipt["key"], receipt.get("version_id"))
                if hklib.sha256_hex(body) == row["archive_sha256"]:
                    return json.loads(body)["logs"]
            except Exception:
                continue
        async with self.pool.connection() as conn:
            staged = await (await conn.execute(
                "SELECT body FROM archive_stage WHERE batch_id=%s", (row["batch_id"],),
            )).fetchone()
        if staged and hklib.sha256_hex(bytes(staged[0])) == row["archive_sha256"]:
            return json.loads(staged[0])["logs"]
        return None

    async def _decrypt(self, conn, row, body):
        subject = row["subject_pseudo"]
        key = await (await conn.execute(
            "SELECT wrapped_key FROM subject_keys WHERE subject_pseudo=%s FOR SHARE", (subject,),
        )).fetchone()
        if not key or not key[0]:
            return "[ERASED]"
        index = row["leaf_index"]
        encrypted = body[index]["ciphertext"]
        if not encrypted:
            return "[ERASED]"
        cipher = self.privacy.subject_cipher(subject, key[0])
        context = f"{row['batch_id']}:{index}".encode()
        return unseal(cipher, base64.b64decode(encrypted), context).decode()

    @staticmethod
    def _proof(query, row, content, chain_valid):
        leaves = [bytes.fromhex(leaf) for leaf in row["leaves"]]
        siblings = hklib.merkle_proof(leaves, row["leaf_index"])
        root = row["merkle_root"]
        leaf = row["leaf_hash"]
        return {
            "query": query,
            "log": {"log_id": str(row["log_id"]), "content": content},
            "merkle_proof": {"leaf_hash": leaf, "siblings": siblings, "root": root,
                             "valid": hklib.verify_merkle_proof(leaf, siblings, root)},
            "custody": {"batch_id": str(row["batch_id"]), "source_module": row["source_module"],
                        "received_at": stamp(row["received_at"]), "storage_nodes": sorted(row["storage"]),
                        "chain_valid": chain_valid,
                        "signature_valid": row["signature_valid"], "integrity_status": row["integrity_status"]},
        }

    async def _record_denial(self, category, case, reason):
        async with self.pool.connection() as conn:
            await audit(conn, "forensic_denied", "denied", case_id=case, reason=reason,
                        details={"category": category})
        self.metrics.forensic_denials.labels(reason=category).inc()
        self.metrics.audit_entries.labels(action="forensic_denied", result="denied").inc()

    async def _deny(self, category, case, reason):
        await self._record_denial(category, case, reason)
        self.metrics.forensic_access.labels(result="denied").inc()
        raise HTTPException(429 if category == "export" else 403, category)

    async def erase(self, subject_id, headers):
        subject = self.privacy.pseudo(subject_id)
        if not authorization(headers, self.settings) or not approved(headers, self.settings):
            async with self.pool.connection() as conn:
                await audit(conn, "erase", "denied")
            self.metrics.privacy_erasure.labels(result="failed").inc()
            self.metrics.audit_entries.labels(action="erase", result="denied").inc()
            raise HTTPException(403, "Authorization and both approvals required")
        async with self.pool.connection() as conn:
            erased, = await (await conn.execute(
                """INSERT INTO subject_keys(subject_pseudo,wrapped_key,destroyed_at) VALUES (%s,NULL,now())
                   ON CONFLICT(subject_pseudo) DO UPDATE SET wrapped_key=NULL,
                   destroyed_at=coalesce(subject_keys.destroyed_at,excluded.destroyed_at) RETURNING destroyed_at""",
                (subject,),
            )).fetchone()
            proof = {"subject_pseudo": subject, "key_reference": f"subject_keys:{subject}",
                     "destroyed_at": stamp(erased)}
            await audit(conn, "erase", "success", details=proof)
        self.metrics.privacy_erasure.labels(result="success").inc()
        self.metrics.audit_entries.labels(action="erase", result="success").inc()
        return {"erased": True, **proof}

    async def erasure_status(self, subject_id):
        async with self.pool.connection() as conn:
            row = await (await conn.execute("SELECT destroyed_at FROM subject_keys WHERE subject_pseudo=%s",
                                            (self.privacy.pseudo(subject_id),))).fetchone()
        return {"erased": bool(row and row[0])}

    async def access_log(self, headers, page, action, result):
        if headers.get("x-hk-role") != "investigator":
            await self._deny("role", None, None)
        async with self.pool.connection() as conn:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    """SELECT * FROM audit_log WHERE (%s::text IS NULL OR action=%s)
                       AND (%s::text IS NULL OR result=%s) ORDER BY seq DESC LIMIT %s OFFSET %s""",
                    (action, action, result, result, PAGE_SIZE, (page - 1) * PAGE_SIZE),
                )
                rows = await cur.fetchall()
        return {"entries": rows, "page": page, "page_size": PAGE_SIZE}
