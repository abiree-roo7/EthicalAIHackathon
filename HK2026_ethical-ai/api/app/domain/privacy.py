"""Data minimization and authenticated encryption for subject data."""

import base64
import hashlib
import ipaddress
import os
import re

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..hklib import canonical_json, pseudonym

SECRET_PATTERNS = {
    "key": r"-----BEGIN [^\n-]*PRIVATE KEY-----|\b(?:api[ _-]?key|client[ _-]?secret|private[ _-]?key)\b|\b(?:sk_live_|sk_test_)",
    "cookie": r"\b(?:set-cookie|cookie|session[ _-]?(?:id|cookie))\b",
    "password": r"\b(?:password|passwd|pwd|passphrase)\b|\b\w+://[^/\s:]+:[^@\s]+@",
    "token": r"\b(?:bearer|token|authorization|access[ _-]?token|refresh[ _-]?token)\b|\beyJ[\w-]+\.[\w-]+\.[\w-]+",
}
SECRET_RULES = {kind: re.compile(pattern, re.I) for kind, pattern in SECRET_PATTERNS.items()}


def seal(key, plaintext, context):
    nonce = os.urandom(12)
    return nonce + key.encrypt(nonce, plaintext, context)


def unseal(key, blob, context):
    return key.decrypt(blob[:12], blob[12:], context)


class Privacy:
    def __init__(self, settings):
        self.secret = settings.hmac_key
        self.master = AESGCM(hashlib.sha256(settings.master_key.encode()).digest())

    def pseudo(self, value):
        return pseudonym(self.secret, value)

    def new_key(self, subject):
        key = AESGCM.generate_key(bit_length=256)
        return seal(self.master, key, subject.encode())

    def subject_cipher(self, subject, wrapped):
        return AESGCM(unseal(self.master, bytes(wrapped), subject.encode()))

    def protect(self, event, cipher, context, metrics, redactions):
        kinds = set()
        for field in ("free_text", "action", "source_node", "actor", "subject_id", "src_ip", "dst_ip"):
            value = event[field]
            findings = redactions.get(value)
            if findings is None:
                findings = redactions[value] = tuple(
                    (kind, count) for kind, rule in SECRET_RULES.items()
                    if (count := len(rule.findall(value)))
                )
            for kind, count in findings:
                kinds.add(kind)
                metrics.secret_redactions.labels(kind=kind).inc(count)
        # Unstructured input can hide a secret without a recognizable marker.
        # Retain only the structured, validated identifiers in the encrypted payload.
        personal = {}
        for name in ("src_ip", "dst_ip"):
            try:
                personal[name] = str(ipaddress.ip_address(event[name]))
            except ValueError:
                continue
        masked = " ".join(f"[SECRET:{kind}]" for kind in sorted(kinds)) or "[MASKED]"
        ciphertext = base64.b64encode(seal(cipher, canonical_json(personal), context)).decode() if cipher else None
        return masked, ciphertext
