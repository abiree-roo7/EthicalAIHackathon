"""Public batch contract and ordered admission checks."""

import hashlib
import re
import time
from collections import deque
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pydantic_core import to_json

from .. import hklib
from .privacy import inspect_text, is_ip

B64 = r"^[A-Za-z0-9+/]+={0,2}$"
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$")
UUID_PATTERN = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$", re.I)
CODES = dict(structure=422, pow=429, hash=422, key=403, signature=403, clock=422, replay=409)


def timestamp(value):
    if not DATE.fullmatch(value):
        raise ValueError("invalid date")
    return datetime.fromisoformat(value.upper())


def identifier(value):
    if not UUID_PATTERN.fullmatch(value):
        raise ValueError("invalid identifier")
    return value


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    log_id: str
    timestamp: str
    source_type: Literal["http", "ssh", "db"]
    source_node: str = Field(min_length=1, max_length=64)
    src_ip: str = Field(min_length=2, max_length=45)
    dst_ip: str = Field(min_length=2, max_length=45)
    subject_id: str = Field(min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=512)
    status: int = Field(ge=0, le=599)
    free_text: str = Field(max_length=4096)
    event_type: Literal["normal", "ddos", "brute_force", "sqli", "secret_leak"]

    @field_validator("timestamp")
    @classmethod
    def check_timestamp(cls, value):
        timestamp(value)
        return value

    @field_validator("log_id")
    @classmethod
    def check_id(cls, value):
        return identifier(value)


EVENT_KEYS = tuple(sorted(Event.model_fields))


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    batch_id: str
    created_at: str
    source_module: str = Field(min_length=1, max_length=64)
    public_key: str = Field(min_length=80, max_length=1024, pattern=B64)
    payload_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(min_length=80, max_length=256, pattern=B64)
    pow_challenge: str = Field(min_length=8, max_length=128)
    pow_nonce: int = Field(ge=0)
    pow_difficulty: Literal[6, 8]
    logs: Annotated[list[Event], Field(min_length=1, max_length=500)]

    @field_validator("created_at")
    @classmethod
    def check_timestamp(cls, value):
        timestamp(value)
        return value

    @field_validator("batch_id")
    @classmethod
    def check_id(cls, value):
        return identifier(value)


class RateWindow:
    def __init__(self, metrics):
        self._samples = deque()
        self.count = 0
        self.metrics = metrics

    def update(self, count=0):
        now = time.monotonic()
        while self._samples and self._samples[0][0] <= now - 1:
            self.count -= self._samples.popleft()[1]
        if count:
            self._samples.append((now, count))
            self.count += count
        difficulty = 8 if self.count > 20_000 else 6
        self.metrics.pow_difficulty.set(difficulty)
        self.metrics.pow_window_events.set(self.count)
        return difficulty


def validate(raw, difficulty, fingerprint, metrics, received_at, public_key=None):
    try:
        batch = Batch.model_validate(raw)
    except ValidationError:
        return "structure", None
    try:
        for field in (batch.source_module, batch.pow_challenge):
            field.encode("utf-8")
        if (not batch.source_module.isprintable() or is_ip(batch.source_module)
                or inspect_text(batch.source_module)
                or any(batch.source_module in (e.subject_id, e.actor, e.src_ip, e.dst_ip) for e in batch.logs)):
            return "structure", None
        valid_pow = hklib.pow_ok(batch.pow_challenge, batch.payload_hash, batch.pow_nonce, difficulty)
    except (UnicodeError, ValueError):
        return "structure", None
    metrics.pow_validations.labels(result="accepted" if valid_pow else "rejected").inc()
    if not valid_pow:
        return "pow", None
    try:
        # The validated schema is flat and contains only strings and integers.
        # Use the same compact UTF-8 bytes for the array hash, signature and leaves.
        encoded_events = [to_json({name: event[name] for name in EVENT_KEYS}) for event in raw["logs"]]
        canonical_logs = b"[" + b",".join(encoded_events) + b"]"
        digest = hklib.sha256_hex(canonical_logs)
    except (UnicodeError, ValueError):
        return "structure", None
    if digest != batch.payload_hash:
        return "hash", None
    try:
        if hklib.key_fingerprint(batch.public_key) != fingerprint:
            return "key", None
        key = public_key or hklib.load_public_key(batch.public_key)
    except ValueError:
        return "key", None
    if not hklib.verify_canonical_signature(key, canonical_logs, batch.signature):
        return "signature", None
    if abs((received_at - timestamp(batch.created_at)).total_seconds()) >= 120:
        return "clock", None
    return None, [hashlib.sha256(event).digest() for event in encoded_events]
