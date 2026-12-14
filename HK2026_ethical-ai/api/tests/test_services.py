"""Local regressions. No network, persistent credentials or external fixtures."""
import base64
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets
import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib
from app.domain.ingestion import RateWindow, validate
from app.domain.privacy import Privacy, inspect_text, unseal
from app.services.forensics import Forensics, approved
from app.services.ingest import Ingestion


@pytest.fixture
def signed():
    key = ec.generate_private_key(ec.SECP256R1())
    at = datetime.now(timezone.utc)
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    events = [
        dict(log_id=str(uuid4()), timestamp=at.isoformat(), source_type="db", source_node="node",
             src_ip="192.0.2.1", dst_ip="2001:db8::1", subject_id="person", actor="reader",
             action="review", status=200, free_text=text, event_type="normal")
        for text in ("Événement\n\t\"\\", "🔒\x00", "pa%73sword=synthetic")
    ]
    payload = hklib.canonical_json(events)
    digest = hklib.sha256_hex(payload)
    challenge = "fixture-challenge"
    nonce = next(n for n in range(100000) if hklib.pow_ok(challenge, digest, n, 8))
    batch = dict(batch_id=str(uuid4()), created_at=at.isoformat(), source_module="unit-tests",
                 public_key=base64.b64encode(pub).decode(), payload_hash=digest,
                 signature=base64.b64encode(key.sign(payload, ec.ECDSA(hashes.SHA256()))).decode(),
                 pow_challenge=challenge, pow_nonce=nonce, pow_difficulty=8, logs=events)
    return batch, at, hklib.sha256_hex(pub)


def test_canonical_admission_and_order(signed):
    batch, at, fingerprint = signed
    cause, leaves = validate(batch, 6, fingerprint, Mock(), at)
    assert cause is None and leaves == hklib.merkle_leaves(batch["logs"])
    assert validate(batch, 6, "0" * 64, Mock(), at)[0] == "key"
    batch["signature"] = base64.b64encode(b"x" * 70).decode()
    assert validate(batch, 6, fingerprint, Mock(), at + timedelta(minutes=3))[0] == "signature"
    batch["logs"][0]["status"] = 404
    assert validate(batch, 6, fingerprint, Mock(), at)[0] == "hash"
    batch["pow_nonce"] = next(n for n in range(1000) if not hklib.pow_ok(
        batch["pow_challenge"], batch["payload_hash"], n, 6))
    assert validate(batch, 6, fingerprint, Mock(), at)[0] == "pow"
    batch["logs"] = []
    assert validate(batch, 6, fingerprint, Mock(), at)[0] == "structure"


def test_strict_clock(signed):
    batch, at, fingerprint = signed
    for delta in (-120, -119, 119, 120):
        cause, _ = validate(batch, 6, fingerprint, Mock(), at + timedelta(seconds=delta))
        assert cause == ("clock" if abs(delta) == 120 else None)


def test_window_includes_current_batch_and_expires():
    window = RateWindow(Mock())
    with patch("app.domain.ingestion.time.monotonic", side_effect=[10, 10.1, 10.2, 11, 11.2]):
        assert window.update(19500) == 6
        assert window.update(500) == 6
        assert window.update(1) == 8
        assert window.update() == 6 and window.count == 501
        assert window.update() == 6 and window.count == 0


def test_privacy_before_copy(signed):
    batch, at, fingerprint = signed
    cfg = SimpleNamespace(hmac_key=secrets.token_hex(32), master_key=secrets.token_hex(32))
    privacy = Privacy(cfg)
    svc = Ingestion(None, privacy, cfg, Mock())
    _, leaves = validate(batch, 6, fingerprint, Mock(), at)
    root, _, archive, private, hot, counts = svc.prepare(batch, leaves)
    assert root == hklib.merkle_root(leaves)
    assert len(hot.splitlines()) == 3
    assert all(len(line.split(b"\t")) == 15 for line in hot.splitlines())
    assert counts == Counter(password=1)
    for value in ("person", "reader", "192.0.2.1", "synthetic", "2001:db8::1"):
        assert value.encode() not in hot + hklib.canonical_json(archive)
    subject, plaintext, context = private[0]
    assert subject == hklib.pseudonym(cfg.hmac_key, "person")
    cipher = privacy.subject_cipher(subject, privacy.new_key(subject))
    blob = base64.b64decode(privacy.encrypt(cipher, plaintext, context))
    assert unseal(cipher, blob, context) == plaintext
    with pytest.raises(InvalidTag):
        unseal(cipher, blob, private[1][2])
    assert privacy.encrypt(None, plaintext, context) is None


@pytest.mark.parametrize(("text", "kind"), [
    ("pa%2573sword=synthetic", "password"), ("ＡＰＩ＿ＫＥＹ=synthetic", "key"),
    ("Set-Cookie: foobar", "cookie"), ("Bea\u200brer synthetic", "token")
])
def test_encoded_secrets(text, kind):
    assert kind in inspect_text(text)


def test_approvals_and_custody_search():
    settings = SimpleNamespace(approval_a=secrets.token_hex(), approval_b=secrets.token_hex())
    headers = {"x-hk-approval-a": settings.approval_a}
    assert not approved(headers, settings)
    headers["x-hk-approval-b"] = settings.approval_b
    assert approved(headers, settings)
    predicate, args = Forensics._filter("b" * 64)
    assert "current_hash" in predicate and len(args) == predicate.count("%s")
