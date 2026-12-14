"""Minimize before persistence. Only validated IPs enter the encrypted projection."""
import base64
import hashlib
import hmac
import html
import os
import re
import socket
import unicodedata
from urllib.parse import unquote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic_core import to_json

SECRET_PATTERNS = {
    "key": r"-----BEGIN [^\n-]*PRIVATE KEY-----|\b(?:api[ _-]?key|client[ _-]?secret|private[ _-]?key)\b|\b(?:sk_live_|sk_test_|AKIA[0-9A-Z]{16})",
    "cookie": r"\b(?:set-cookie|cookie|session[ _-]?(?:id|cookie))\b",
    "password": r"\b(?:password|passwd|pwd|passphrase)\b|\b\w+://[^/\s:]+:[^@\s]+@",
    "token": r"\b(?:bearer|token|authorization|access[ _-]?token|refresh[ _-]?token)\b|\beyJ[\w-]+\.[\w-]+\.[\w-]+",
}
SECRET_RULES = {kind: re.compile(pattern, re.I) for kind, pattern in SECRET_PATTERNS.items()}


def inspect_text(value):
    # Detection works on a normalized copy. No unstructured value is ever archived.
    if '%' in value:
        value = unquote(unquote(value))
    if '&' in value:
        value = html.unescape(value)
    if not value.isascii():
        value = ''.join(c for c in unicodedata.normalize('NFKC', value)
                        if unicodedata.category(c) != 'Cf')
    return tuple(kind for kind, rule in SECRET_RULES.items() if rule.search(value))


def is_ip(value):
    try:
        socket.inet_pton(socket.AF_INET6 if ':' in value else socket.AF_INET, value)
        return True
    except (ValueError, OSError, UnicodeError):
        return False


def seal(key, plaintext, context):
    nonce = os.urandom(12)
    return nonce + key.encrypt(nonce, plaintext, context)


def unseal(key, blob, context):
    return key.decrypt(blob[:12], blob[12:], context)


class Privacy:
    def __init__(self, settings):
        self.secret = settings.hmac_key
        self._template = hmac.new(self.secret.encode(), digestmod='sha256')
        self.master = AESGCM(hashlib.sha256(settings.master_key.encode()).digest())

    def pseudo(self, value):
        mac = self._template.copy()
        mac.update(value.encode())
        return mac.hexdigest()[:16]

    def new_key(self, subject):
        key = AESGCM.generate_key(bit_length=256)
        return seal(self.master, key, subject.encode())

    def subject_cipher(self, subject, wrapped):
        return AESGCM(unseal(self.master, bytes(wrapped), subject.encode()))

    @staticmethod
    def prepare(event, redactions, counts):
        kinds = set()
        personal = {}
        for field in ("free_text", "action", "source_node", "actor", "subject_id", "src_ip", "dst_ip"):
            value = event[field]
            if field in ("src_ip", "dst_ip") and is_ip(value):
                personal[field] = value
                continue
            findings = redactions.get(value)
            if findings is None:
                findings = redactions[value] = inspect_text(value)
            kinds.update(findings)
        counts.update(kinds)
        masked = " ".join(f"[REDACTED:{kind}]" for kind in sorted(kinds)) or "[MASKED]"
        return masked, to_json(personal)

    @staticmethod
    def encrypt(cipher, plaintext, context):
        return base64.b64encode(seal(cipher, plaintext, context)).decode() if cipher else None
