"""Cryptographic identity: keys, signatures, lifecycle, delegation.

Roadmap phase 2 (ARCHITECTURE.md). Until now approval was a boolean
attestation recorded by whoever ran apply, and verdict signing was a
per-process HMAC whose signing function any gate importer could call.
This module replaces attestation with asymmetric signatures whose
verification needs no shared secret, plus the full key lifecycle:
registration with proof of possession, rotation, revocation (self or
designated recovery key), expiry, replay protection (nonce +
timestamp + domain separator on every signed payload), and scoped,
expiring, non-escalating delegation from a human identity to an
agent identity.

Ed25519 is implemented in pure Python (RFC 8032) because the runtime
is stdlib-only and the stdlib has no Ed25519. It is verified against
the RFC 8032 test vectors in tests/test_identity.py.

Honest limits, plainly:

- Pure-Python Ed25519 is NOT side-channel resistant. Timing and
  cache behaviour leak; do not use this where a co-located attacker
  measuring the signing process is in the threat model. It proves
  possession of the private key to a verifier, nothing more.
- A signature proves who approved what, never that the approval was
  correct, informed, or unmanipulated.
- Key custody is the operator's problem: private keys are files
  (mode 0600, symlink-refused) or in-memory seeds. There are no
  hardware keys, no passphrase encryption, and no recovery beyond a
  pre-designated recovery identity. Lose the key and the recovery
  key, lose the identity.
- Expiry and timestamp windows trust the local clock.
- The identity registry is an append-only hash-chained event log
  (register / rotate / revoke / delegate / revoke_delegation /
  nonce_use), replay-validated on load like memory/planning, with
  anchor() for external storage. Without an externally stored
  anchor, a full rewrite of the log is undetectable from the file
  alone, exactly like the receipt ledger. Blockchain anchoring is
  phase 4 and explicitly out of scope here.
- Registration is first-come: whoever registers an identity id with
  a key owns it in this registry. Binding an id to a real-world
  person is an out-of-band act this module cannot perform.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .gate import strict_json
from .schema import GENESIS, canonical, now_iso, sha256_hex
from .self_improve import _atomic_write

# ------------------------------------------------------------------
# Ed25519 (RFC 8032), pure Python, extended coordinates.
# ------------------------------------------------------------------

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("point is not on the curve")
    if x & 1:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
# Extended coordinates (X, Y, Z, T) with x = X/Z, y = Y/Z, T = XY/Z.
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY_POINT = (0, 1, 1, 0)


def _point_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_double(p1):
    x1, y1, z1, _t1 = p1
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    d = (-a) % _P
    e = ((x1 + y1) ** 2 - a - b) % _P
    g = (d + b) % _P
    f = (g - c) % _P
    h = (d - b) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(point, scalar: int):
    result = _IDENTITY_POINT
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        scalar >>= 1
    return result


def _encode_point(point) -> bytes:
    x, y, z, _t = point
    z_inv = pow(z, _P - 2, _P)
    ax, ay = (x * z_inv) % _P, (y * z_inv) % _P
    bits = ay | ((ax & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(data: bytes):
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        raise ValueError("encoded point must be 32 bytes")
    bits = int.from_bytes(bytes(data), "little")
    sign = bits >> 255
    y = bits & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("encoded point y out of range")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _P - x
    if x == 0 and sign:
        raise ValueError("invalid encoded point (negative zero)")
    # Curve equation check: -x^2 + y^2 = 1 + d x^2 y^2.
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        raise ValueError("point is not on the curve")
    return (x, y, 1, (x * y) % _P)


def _points_equal(p1, p2) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0
            and (y1 * z2 - y2 * z1) % _P == 0)


def _clamp(digest_half: bytes) -> int:
    a = int.from_bytes(digest_half, "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def ed25519_public_key(seed: bytes) -> bytes:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = hashlib.sha512(bytes(seed)).digest()
    return _encode_point(_scalar_mult(_B, _clamp(digest[:32])))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("message must be bytes")
    message = bytes(message)
    digest = hashlib.sha512(bytes(seed)).digest()
    a = _clamp(digest[:32])
    prefix = digest[32:]
    public = _encode_point(_scalar_mult(_B, a))
    r = int.from_bytes(
        hashlib.sha512(prefix + message).digest(), "little") % _L
    r_encoded = _encode_point(_scalar_mult(_B, r))
    k = int.from_bytes(hashlib.sha512(
        r_encoded + public + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_encoded + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes,
                   signature: bytes) -> bool:
    """Fail-closed: any malformed input is False, never an exception
    escaping as a crash and never a pass."""
    try:
        if not isinstance(public_key, (bytes, bytearray)) \
                or len(public_key) != 32:
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        if not isinstance(signature, (bytes, bytearray)) \
                or len(signature) != 64:
            return False
        public_key, message, signature = (
            bytes(public_key), bytes(message), bytes(signature))
        r_encoded, s_bytes = signature[:32], signature[32:]
        s = int.from_bytes(s_bytes, "little")
        if s >= _L:
            return False
        a_point = _decode_point(public_key)
        r_point = _decode_point(r_encoded)
        # Reject small-order public keys / R: [8]P == identity would
        # let forged signatures verify against degenerate keys.
        if _points_equal(_scalar_mult(a_point, 8), _IDENTITY_POINT):
            return False
        if _points_equal(_scalar_mult(r_point, 8), _IDENTITY_POINT):
            return False
        k = int.from_bytes(hashlib.sha512(
            r_encoded + public_key + message).digest(), "little") % _L
        # [S]B == R + [k]A  (RFC 8032 cofactorless verification)
        return _points_equal(
            _scalar_mult(_B, s),
            _point_add(r_point, _scalar_mult(a_point, k)))
    except (ValueError, TypeError):
        return False


def fingerprint(public_key: bytes) -> str:
    if not isinstance(public_key, (bytes, bytearray)) \
            or len(public_key) != 32:
        raise ValueError("public key must be 32 bytes")
    return sha256_hex(bytes(public_key))


@dataclass
class KeyPair:
    """An Ed25519 keypair. The private seed never appears in repr,
    artifacts, or logs; save_private() writes it mode 0600."""
    _seed: bytes

    def __post_init__(self):
        if not isinstance(self._seed, (bytes, bytearray)) \
                or len(self._seed) != 32:
            raise ValueError("private seed must be 32 bytes")
        self._seed = bytes(self._seed)

    def __repr__(self) -> str:  # never leak the seed
        return f"KeyPair(fingerprint={self.fingerprint[:16]}...)"

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(secrets.token_bytes(32))

    @classmethod
    def from_seed(cls, seed: bytes) -> "KeyPair":
        return cls(seed)

    @property
    def public_key(self) -> bytes:
        return ed25519_public_key(self._seed)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public_key)

    def sign(self, message: bytes) -> bytes:
        return ed25519_sign(self._seed, message)

    def save_private(self, path: str | Path) -> Path:
        """Write the seed hex to a new file, mode 0600.

        Refuses symlinks (file or parent dir) and refuses to
        overwrite an existing file: key files are created once, on
        purpose, by the operator."""
        if not isinstance(path, (str, Path)):
            raise ValueError("key path must be str/Path")
        path = Path(path)
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError(f"refusing symlinked key path: {path}")
        if path.exists():
            raise ValueError(
                f"refusing to overwrite existing key file: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.parent.is_symlink():
            raise ValueError(f"refusing symlinked key dir: {path.parent}")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(self._seed.hex() + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            try:
                path.unlink()
            except OSError:
                pass
            raise
        # O_EXCL create honours umask; force exactly 0600.
        os.chmod(path, 0o600)
        return path

    @classmethod
    def load_private(cls, path: str | Path) -> "KeyPair":
        if not isinstance(path, (str, Path)):
            raise ValueError("key path must be str/Path")
        path = Path(path)
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError(f"refusing symlinked key path: {path}")
        if not path.is_file():
            raise ValueError(f"key file not found: {path}")
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise ValueError(
                f"key file permissions {oct(mode)} are too open; "
                f"private keys must be mode 0600")
        raw = path.read_text(encoding="utf-8").strip()
        try:
            seed = bytes.fromhex(raw)
        except ValueError as exc:
            raise ValueError(f"key file is not hex seed: {exc}") from exc
        return cls(seed)

# ------------------------------------------------------------------
# Identity registry: hash-chained event log + lifecycle + delegation.
# ------------------------------------------------------------------

KNOWN_SCOPES = frozenset({
    "skill_apply", "plan_claim", "fact_assert", "verdict_sign",
    "identity_admin", "checkpoint_sign",
})
ROLES = frozenset({"human", "agent"})
MAX_EVENTS = 10_000
MAX_EVENT_BYTES = 262_144
MAX_STORE_BYTES = 16 * 1024 * 1024
MAX_FIELD_CHARS = 512
DEFAULT_WINDOW_SECONDS = 300
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_EVENT_KINDS = {"register", "rotate", "revoke", "delegate",
                "revoke_delegation", "nonce_use"}
_EVENT_KEYS = {"seq", "id", "kind", "recorded_at", "data", "signer_id",
               "signer_fingerprint", "signature", "nonce", "signed_at",
               "prev_hash", "hash"}

# Domain separators: a signature for one context can never be
# replayed as another. Every signed payload carries one.
CTX_REGISTER = "super-zyel/identity/register/v1"
CTX_ROTATE = "super-zyel/identity/rotate/v1"
CTX_REVOKE = "super-zyel/identity/revoke/v1"
CTX_DELEGATE = "super-zyel/identity/delegate/v1"
CTX_REVOKE_DELEGATION = "super-zyel/identity/revoke-delegation/v1"
CTX_APPROVAL = "super-zyel/skill-apply-approval/v1"
CTX_VERDICT = "super-zyel/verdict/v1"


def _parse_iso(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _check_text(name: str, value, cap: int = MAX_FIELD_CHARS) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    if len(value) > cap:
        raise ValueError(f"{name} exceeds {cap} characters")
    return value


def _check_id(name: str, value) -> str:
    _check_text(name, value, 128)
    if not _ID_RE.match(value) or ".." in value:
        raise ValueError(f"{name} is not a safe identifier: {value!r}")
    return value


def _check_scopes(value, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, (list, tuple)) or \
            any(not isinstance(s, str) for s in value):
        raise ValueError("scope must be a list of strings")
    scopes = list(value)
    if not scopes and not allow_empty:
        raise ValueError("scope must not be empty")
    if len(set(scopes)) != len(scopes):
        raise ValueError("scope contains duplicates")
    unknown = [s for s in scopes if s not in KNOWN_SCOPES]
    if unknown:
        raise ValueError(f"unknown scopes: {unknown}")
    return sorted(scopes)


def _check_timestamp(name: str, value) -> str:
    if _parse_iso(value) is None:
        raise ValueError(f"{name} must be an ISO timestamp with tz")
    return value


def _check_expiry(value, *, after: str | None = None) -> str | None:
    if value is None:
        return None
    _check_timestamp("expires_at", value)
    if after is not None and _parse_iso(value) <= _parse_iso(after):
        raise ValueError("expires_at must be after the event time")
    return value


def signed_payload_bytes(context: str, identity_id: str,
                         fp: str, fields: dict, nonce: str,
                         timestamp: str) -> bytes:
    """Canonical bytes a signature commits to. Domain separator
    first, then canonical JSON: context confusion and field
    reordering cannot produce a colliding payload."""
    body = {"context": context, "identity_id": identity_id,
            "fingerprint": fp, "fields": fields, "nonce": nonce,
            "timestamp": timestamp}
    return (context + "\n" + canonical(body)).encode("utf-8")


def make_signed_payload(keypair: KeyPair, identity_id: str,
                        context: str, fields: dict, *,
                        nonce: str | None = None,
                        timestamp: str | None = None) -> dict:
    """Sign a structured payload. Nonce defaults to 128 random bits;
    timestamp defaults to now. Both are inside the signature."""
    if not isinstance(keypair, KeyPair):
        raise ValueError("keypair must be a KeyPair")
    _check_id("identity_id", identity_id)
    _check_text("context", context)
    if not isinstance(fields, dict):
        raise ValueError("fields must be a dict")
    nonce = nonce if nonce is not None else secrets.token_hex(16)
    _check_text("nonce", nonce, 256)
    timestamp = timestamp or now_iso()
    _check_timestamp("timestamp", timestamp)
    fp = keypair.fingerprint
    message = signed_payload_bytes(context, identity_id, fp, fields,
                                   nonce, timestamp)
    return {"identity_id": identity_id, "fingerprint": fp,
            "context": context, "fields": fields, "nonce": nonce,
            "timestamp": timestamp,
            "signature": keypair.sign(message).hex()}


def _validate_signed_shape(signed) -> dict:
    if not isinstance(signed, dict) or set(signed) != {
            "identity_id", "fingerprint", "context", "fields",
            "nonce", "timestamp", "signature"}:
        raise ValueError("signed payload has the wrong shape")
    _check_id("identity_id", signed["identity_id"])
    if not isinstance(signed["fingerprint"], str) or \
            not _HASH_RE.match(signed["fingerprint"]):
        raise ValueError("fingerprint must be a sha256 hex digest")
    _check_text("context", signed["context"])
    if not isinstance(signed["fields"], dict):
        raise ValueError("fields must be a dict")
    _check_text("nonce", signed["nonce"], 256)
    _check_timestamp("timestamp", signed["timestamp"])
    if not isinstance(signed["signature"], str) or \
            not _HEX128_RE.match(signed["signature"]):
        raise ValueError("signature must be 64-byte hex")
    try:
        canonical(signed["fields"])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"fields are not canonical JSON: {exc}")
    return signed


@dataclass
class Identity:
    id: str
    role: str
    scopes: tuple
    created_at: str
    expires_at: str | None
    recovery_id: str | None
    status: str            # active | revoked
    keys: tuple            # tuple of key dicts, oldest first
    revoked_at: str | None = None

    @property
    def current_key(self) -> dict | None:
        for key in reversed(self.keys):
            if key["status"] == "active":
                return key
        return None

    @property
    def fingerprint(self) -> str | None:
        key = self.current_key
        return key["fingerprint"] if key else None


class IdentityRegistry:
    """Append-only identity event log with replay validation.

    path=None keeps events in memory. With a path, events persist
    as hash-chained JSONL (atomic O_EXCL writes, symlinked store
    refused); loading re-validates shape, hashes, signatures, and
    every lifecycle transition fail-closed. Live state and loaded
    state share the single replay path.
    """

    def __init__(self, path: str | Path | None = None):
        self.path: Path | None = None
        self._events: list[dict] = []
        self._state = self._empty_state()
        if path is not None:
            if not isinstance(path, (str, Path)):
                raise ValueError("identity store path must be str/Path")
            self.path = Path(path)
            self._guard_path()
            if self.path.exists():
                self._load()

    @staticmethod
    def _empty_state() -> dict:
        return {"identities": {}, "delegations": {}, "nonces": {}}

    # -- persistence -------------------------------------------------
    def _guard_path(self) -> None:
        assert self.path is not None
        if self.path.is_symlink():
            raise ValueError(
                f"refusing symlinked identity store: {self.path}")
        if self.path.parent.is_symlink():
            raise ValueError(
                f"refusing identity store under symlinked dir: "
                f"{self.path.parent}")
        if self.path.exists() and not self.path.is_file():
            raise ValueError(
                f"identity store is not a regular file: {self.path}")

    def _load(self) -> None:
        assert self.path is not None
        raw = self.path.read_bytes()
        if len(raw) > MAX_STORE_BYTES:
            raise ValueError("identity store exceeds size cap")
        events: list[dict] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > MAX_EVENT_BYTES:
                raise ValueError("identity event exceeds size cap")
            try:
                event = strict_json(line)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(f"malformed identity event: {exc}")
            events.append(event)
            if len(events) > MAX_EVENTS:
                raise ValueError("identity store exceeds event cap")
        self._state = self._replay(events)
        self._events = events

    def _save(self) -> None:
        if self.path is None:
            return
        self._guard_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.parent.is_symlink():
            raise ValueError("refusing identity store under symlinked dir")
        data = "".join(
            json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n"
            for e in self._events).encode("utf-8")
        if len(data) > MAX_STORE_BYTES:
            raise ValueError("identity store exceeds size cap")
        _atomic_write(self.path, data)

    def anchor(self) -> tuple[int, str]:
        head = self._events[-1]["hash"] if self._events else GENESIS
        return (len(self._events), head)

    def verify_chain(self, *, anchor=None, expected_head=None,
                     expected_length=None) -> bool:
        if anchor is not None:
            if not isinstance(anchor, (tuple, list)) or len(anchor) != 2:
                return False
            expected_length, expected_head = anchor
        if expected_length is not None and (
                type(expected_length) is not int or expected_length < 0):
            return False
        if expected_head is not None and (
                not isinstance(expected_head, str)
                or not _HASH_RE.match(expected_head)):
            return False
        length, head = self.anchor()
        if expected_length is not None and length != expected_length:
            return False
        if expected_head is not None and head != expected_head:
            return False
        try:
            self._replay(self._events)
        except (ValueError, TypeError, KeyError):
            return False
        return True

    # -- event append --------------------------------------------------
    def _append(self, kind: str, data: dict, signed: dict,
                recorded_at: str) -> dict:
        if len(self._events) >= MAX_EVENTS:
            raise ValueError("identity store event cap reached")
        seq = len(self._events) + 1
        event = {"seq": seq, "id": f"evt-{seq:06d}", "kind": kind,
                 "recorded_at": recorded_at, "data": data,
                 "signer_id": signed["identity_id"],
                 "signer_fingerprint": signed["fingerprint"],
                 "signature": signed["signature"],
                 "nonce": signed["nonce"],
                 "signed_at": signed["timestamp"],
                 "prev_hash": self._events[-1]["hash"]
                 if self._events else GENESIS}
        event["hash"] = sha256_hex(canonical(event))
        if len(canonical(event).encode("utf-8")) > MAX_EVENT_BYTES:
            raise ValueError("identity event exceeds size cap")
        # Replay-validate the extended log before committing: live
        # appends and loads share one validation path, so an event
        # that would fail load can never be written.
        new_state = self._replay(self._events + [event])
        old_events, old_state = self._events, self._state
        self._events = old_events + [event]
        self._state = new_state
        try:
            self._save()
        except BaseException:
            self._events, self._state = old_events, old_state
            raise
        return event

    # -- replay: the single state-derivation path --------------------
    def _replay(self, events: list[dict]) -> dict:
        state = self._empty_state()
        prev_hash = GENESIS
        for i, event in enumerate(events, start=1):
            if not isinstance(event, dict) or set(event) != _EVENT_KEYS:
                raise ValueError(
                    f"identity event must have exactly "
                    f"{sorted(_EVENT_KEYS)}")
            if type(event["seq"]) is not int or event["seq"] != i:
                raise ValueError("identity event seq is not contiguous")
            if event["id"] != f"evt-{i:06d}":
                raise ValueError("identity event id does not match seq")
            if event["kind"] not in _EVENT_KINDS:
                raise ValueError(
                    f"unknown identity event kind: {event['kind']!r}")
            recorded_at = _check_timestamp(
                "event.recorded_at", event["recorded_at"])
            if event["signed_at"] != recorded_at:
                raise ValueError(
                    "identity event signed_at must equal recorded_at")
            _check_text("event.nonce", event["nonce"], 256)
            _check_id("event.signer_id", event["signer_id"])
            if not isinstance(event["signer_fingerprint"], str) or \
                    not _HASH_RE.match(event["signer_fingerprint"]):
                raise ValueError("signer_fingerprint must be sha256 hex")
            if not isinstance(event["signature"], str) or \
                    not _HEX128_RE.match(event["signature"]):
                raise ValueError("event signature must be 64-byte hex")
            if not isinstance(event["data"], dict):
                raise ValueError("identity event data must be an object")
            if event["prev_hash"] != prev_hash:
                raise ValueError("identity chain prev_hash linkage broken")
            body = {k: v for k, v in event.items() if k != "hash"}
            if event["hash"] != sha256_hex(canonical(body)):
                raise ValueError("identity event hash does not recompute")
            handler = getattr(self, f"_replay_{event['kind']}")
            handler(state, event)
            prev_hash = event["hash"]
        return state

    def _verify_event_signature(self, event: dict, context: str,
                                public_key_hex: str) -> None:
        try:
            public_key = bytes.fromhex(public_key_hex)
        except (ValueError, TypeError):
            raise ValueError("event signer public key is not hex")
        if fingerprint(public_key) != event["signer_fingerprint"]:
            raise ValueError(
                "event signer fingerprint does not match signer key")
        message = signed_payload_bytes(
            context, event["signer_id"], event["signer_fingerprint"],
            event["data"], event["nonce"], event["signed_at"])
        if not ed25519_verify(
                public_key, message,
                bytes.fromhex(event["signature"])):
            raise ValueError(
                f"identity event {event['kind']} signature invalid")

    @staticmethod
    def _identity_or_raise(state, identity_id) -> dict:
        _check_id("identity_id", identity_id)
        identity = state["identities"].get(identity_id)
        if identity is None:
            raise ValueError(f"unknown identity: {identity_id}")
        return identity

    @staticmethod
    def _current_key(identity: dict) -> dict | None:
        for key in reversed(identity["keys"]):
            if key["status"] == "active":
                return key
        return None

    def _require_current_signer(self, state, event, identity_id):
        identity = self._identity_or_raise(state, identity_id)
        if identity["status"] != "active":
            raise ValueError(f"identity {identity_id} is not active")
        key = self._current_key(identity)
        if key is None or event["signer_id"] != identity_id or \
                event["signer_fingerprint"] != key["fingerprint"]:
            raise ValueError(
                "event signer is not the identity's current key")
        return identity, key

    def _replay_register(self, state, event):
        data = event["data"]
        if set(data) != {"identity_id", "public_key", "role", "scopes",
                         "expires_at", "recovery_id"}:
            raise ValueError("register event data has the wrong shape")
        identity_id = _check_id("identity_id", data["identity_id"])
        if identity_id in state["identities"]:
            raise ValueError(f"identity already registered: {identity_id}")
        if data["role"] not in ROLES:
            raise ValueError(f"unknown role: {data['role']!r}")
        scopes = _check_scopes(data["scopes"], allow_empty=True)
        if data["scopes"] != scopes:
            raise ValueError("register scopes must be sorted/unique")
        _check_expiry(data["expires_at"], after=event["recorded_at"])
        if data["recovery_id"] is not None:
            _check_id("recovery_id", data["recovery_id"])
            if data["recovery_id"] == identity_id:
                raise ValueError("recovery identity cannot be itself")
        public_key_hex = data["public_key"]
        if not isinstance(public_key_hex, str) or \
                not _HEX64_RE.match(public_key_hex):
            raise ValueError("public_key must be 32-byte hex")
        # Proof of possession: the new key signs its own registration.
        if event["signer_id"] != identity_id:
            raise ValueError("registration must be self-signed")
        self._verify_event_signature(event, CTX_REGISTER, public_key_hex)
        fp = fingerprint(bytes.fromhex(public_key_hex))
        for other in state["identities"].values():
            if any(k["fingerprint"] == fp for k in other["keys"]):
                raise ValueError(
                    "public key already registered to another identity")
        state["identities"][identity_id] = {
            "id": identity_id, "role": data["role"],
            "scopes": scopes, "created_at": event["recorded_at"],
            "expires_at": data["expires_at"],
            "recovery_id": data["recovery_id"], "status": "active",
            "revoked_at": None,
            "keys": [{"public_key": public_key_hex, "fingerprint": fp,
                      "status": "active",
                      "valid_from": event["recorded_at"],
                      "valid_until": None}]}

    def _replay_rotate(self, state, event):
        data = event["data"]
        if set(data) != {"identity_id", "new_public_key"}:
            raise ValueError("rotate event data has the wrong shape")
        identity, old_key = self._require_current_signer(
            state, event, data["identity_id"])
        self._verify_event_signature(
            event, CTX_ROTATE, old_key["public_key"])
        new_hex = data["new_public_key"]
        if not isinstance(new_hex, str) or not _HEX64_RE.match(new_hex):
            raise ValueError("new_public_key must be 32-byte hex")
        new_fp = fingerprint(bytes.fromhex(new_hex))
        for other in state["identities"].values():
            if any(k["fingerprint"] == new_fp for k in other["keys"]):
                raise ValueError(
                    "rotated-to key is already registered somewhere")
        old_key["status"] = "rotated"
        old_key["valid_until"] = event["recorded_at"]
        identity["keys"].append({
            "public_key": new_hex, "fingerprint": new_fp,
            "status": "active", "valid_from": event["recorded_at"],
            "valid_until": None})

    def _replay_revoke(self, state, event):
        data = event["data"]
        if set(data) != {"identity_id", "reason"}:
            raise ValueError("revoke event data has the wrong shape")
        if not isinstance(data["reason"], str) or \
                len(data["reason"]) > MAX_FIELD_CHARS:
            raise ValueError("revoke reason must be a short string")
        identity = self._identity_or_raise(state, data["identity_id"])
        if identity["status"] != "active":
            raise ValueError("identity is not active")
        signer_id = event["signer_id"]
        if signer_id == data["identity_id"]:
            signer = identity
        elif identity["recovery_id"] is not None and \
                signer_id == identity["recovery_id"]:
            signer = self._identity_or_raise(state, signer_id)
            if signer["status"] != "active":
                raise ValueError("recovery identity is not active")
        else:
            raise ValueError(
                "revocation must be signed by the identity itself or "
                "its designated recovery identity")
        key = self._current_key(signer)
        if key is None or \
                event["signer_fingerprint"] != key["fingerprint"]:
            raise ValueError("revoker is not signing with its current key")
        self._verify_event_signature(event, CTX_REVOKE, key["public_key"])
        identity["status"] = "revoked"
        identity["revoked_at"] = event["recorded_at"]

    def _grantable_scopes(self, state, identity_id: str,
                          at: datetime) -> set:
        """Scopes an identity may delegate at a moment: its direct
        scopes, plus delegated scopes whose delegation explicitly
        allows re-delegation. Anything else would be escalation."""
        identity = state["identities"][identity_id]
        grantable = set(identity["scopes"])
        for delegation in state["delegations"].values():
            if delegation["delegate_id"] != identity_id:
                continue
            if delegation["revoked"] or \
                    not delegation["can_redelegate"]:
                continue
            if _parse_iso(delegation["expires_at"]) <= at:
                continue
            if delegation["max_uses"] is not None \
                    and delegation["uses"] >= delegation["max_uses"]:
                continue
            delegator = state["identities"].get(
                delegation["delegator_id"])
            if delegator is None or delegator["status"] != "active":
                continue
            grantable.update(delegation["scope"])
        return grantable

    def _replay_delegate(self, state, event):
        data = event["data"]
        if set(data) != {"delegation_id", "delegator_id", "delegate_id",
                         "scope", "expires_at", "max_uses",
                         "can_redelegate"}:
            raise ValueError("delegate event data has the wrong shape")
        delegation_id = _check_id("delegation_id", data["delegation_id"])
        if delegation_id in state["delegations"]:
            raise ValueError(f"delegation already exists: {delegation_id}")
        delegator, key = self._require_current_signer(
            state, event, data["delegator_id"])
        delegate = self._identity_or_raise(state, data["delegate_id"])
        if delegate["status"] != "active":
            raise ValueError("delegate identity is not active")
        if data["delegator_id"] == data["delegate_id"]:
            raise ValueError("cannot delegate to yourself")
        scope = _check_scopes(data["scope"])
        if data["scope"] != scope:
            raise ValueError("delegation scope must be sorted/unique")
        at = _parse_iso(event["recorded_at"])
        if delegator["expires_at"] is not None and \
                _parse_iso(delegator["expires_at"]) <= at:
            raise ValueError("delegator identity is expired")
        _check_expiry(data["expires_at"], after=event["recorded_at"])
        if data["max_uses"] is not None and (
                type(data["max_uses"]) is not int
                or data["max_uses"] < 1):
            raise ValueError("max_uses must be a positive int or null")
        if type(data["can_redelegate"]) is not bool:
            raise ValueError("can_redelegate must be a bool")
        grantable = self._grantable_scopes(
            state, data["delegator_id"], at)
        if not set(scope) <= grantable:
            raise ValueError(
                f"delegation scope {scope} exceeds delegator's "
                f"grantable scope {sorted(grantable)} "
                f"(privilege escalation refused)")
        self._verify_event_signature(
            event, CTX_DELEGATE, key["public_key"])
        state["delegations"][delegation_id] = {
            "id": delegation_id,
            "delegator_id": data["delegator_id"],
            "delegate_id": data["delegate_id"], "scope": scope,
            "expires_at": data["expires_at"],
            "max_uses": data["max_uses"], "uses": 0,
            "can_redelegate": data["can_redelegate"],
            "created_at": event["recorded_at"], "revoked": False}

    def _replay_revoke_delegation(self, state, event):
        data = event["data"]
        if set(data) != {"delegation_id", "reason"}:
            raise ValueError(
                "revoke_delegation event data has the wrong shape")
        delegation = state["delegations"].get(data["delegation_id"])
        if delegation is None:
            raise ValueError("unknown delegation")
        if delegation["revoked"]:
            raise ValueError("delegation already revoked")
        _delegator, key = self._require_current_signer(
            state, event, delegation["delegator_id"])
        self._verify_event_signature(
            event, CTX_REVOKE_DELEGATION, key["public_key"])
        delegation["revoked"] = True

    def _replay_nonce_use(self, state, event):
        data = event["data"]
        if set(data) != {"identity_id", "nonce", "context",
                         "payload_hash", "delegation_id", "scope"}:
            raise ValueError("nonce_use event data has the wrong shape")
        self._identity_or_raise(state, data["identity_id"])
        if event["signer_id"] != data["identity_id"]:
            raise ValueError("nonce_use signer must be the identity")
        _check_text("nonce", data["nonce"], 256)
        _check_text("context", data["context"])
        if not isinstance(data["payload_hash"], str) or \
                not _HASH_RE.match(data["payload_hash"]):
            raise ValueError("payload_hash must be sha256 hex")
        if data["scope"] is not None and \
                data["scope"] not in KNOWN_SCOPES:
            raise ValueError("nonce_use scope is unknown")
        nonce_key = f"{data['identity_id']}\n{data['nonce']}"
        if nonce_key in state["nonces"]:
            raise ValueError("nonce already used (replay)")
        if data["delegation_id"] is not None:
            delegation = state["delegations"].get(data["delegation_id"])
            if delegation is None:
                raise ValueError("nonce_use names unknown delegation")
            if delegation["delegate_id"] != data["identity_id"]:
                raise ValueError(
                    "nonce_use delegation belongs to another identity")
            delegation["uses"] += 1
            if delegation["max_uses"] is not None and \
                    delegation["uses"] > delegation["max_uses"]:
                raise ValueError("delegation max_uses exceeded")
        state["nonces"][nonce_key] = {
            "payload_hash": data["payload_hash"],
            "context": data["context"],
            "delegation_id": data["delegation_id"],
            "scope": data["scope"],
            "recorded_at": event["recorded_at"]}

    # -- public lifecycle API ------------------------------------------
    def register(self, identity_id: str, keypair: KeyPair, *,
                 role: str, scopes, expires_at: str | None = None,
                 recovery_id: str | None = None,
                 timestamp: str | None = None) -> Identity:
        """Register an identity, self-signed by its key (proof of
        possession). First-come: binding the id to a real person is
        out-of-band."""
        if not isinstance(keypair, KeyPair):
            raise ValueError("keypair must be a KeyPair")
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        data = {"identity_id": _check_id("identity_id", identity_id),
                "public_key": keypair.public_key.hex(),
                "role": role, "scopes": _check_scopes(
                    scopes, allow_empty=True),
                "expires_at": _check_expiry(expires_at, after=timestamp),
                "recovery_id": recovery_id}
        if role not in ROLES:
            raise ValueError(f"unknown role: {role!r}")
        signed = make_signed_payload(
            keypair, identity_id, CTX_REGISTER, data,
            timestamp=timestamp)
        self._append("register", data, signed, timestamp)
        return self.get(identity_id)

    def rotate(self, identity_id: str, old_keypair: KeyPair,
               new_keypair: KeyPair, *,
               timestamp: str | None = None) -> Identity:
        """Rotate to a new key, signed by the old key. Signatures by
        the old key timestamped before rotation still verify
        historically; new approvals from it are rejected."""
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        data = {"identity_id": _check_id("identity_id", identity_id),
                "new_public_key": new_keypair.public_key.hex()}
        signed = make_signed_payload(
            old_keypair, identity_id, CTX_ROTATE, data,
            timestamp=timestamp)
        self._append("rotate", data, signed, timestamp)
        return self.get(identity_id)

    def revoke(self, identity_id: str, signer_keypair: KeyPair, *,
               signer_id: str | None = None, reason: str = "",
               timestamp: str | None = None) -> Identity:
        """Revoke an identity, signed by itself or its designated
        recovery identity."""
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        signer_id = signer_id or identity_id
        data = {"identity_id": _check_id("identity_id", identity_id),
                "reason": reason}
        signed = make_signed_payload(
            signer_keypair, signer_id, CTX_REVOKE, data,
            timestamp=timestamp)
        self._append("revoke", data, signed, timestamp)
        return self.get(identity_id)

    def delegate(self, delegation_id: str, delegator_id: str,
                 delegator_keypair: KeyPair, delegate_id: str,
                 scope, *, expires_at: str,
                 max_uses: int | None = None,
                 can_redelegate: bool = False,
                 timestamp: str | None = None) -> dict:
        """Delegate scoped authority, signed by the delegator.
        Scope can never exceed what the delegator itself holds
        (directly, or via a re-delegable delegation)."""
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        data = {"delegation_id": _check_id(
                    "delegation_id", delegation_id),
                "delegator_id": _check_id("delegator_id", delegator_id),
                "delegate_id": _check_id("delegate_id", delegate_id),
                "scope": _check_scopes(scope),
                "expires_at": _check_expiry(expires_at, after=timestamp),
                "max_uses": max_uses,
                "can_redelegate": can_redelegate}
        if data["expires_at"] is None:
            raise ValueError("delegation must expire")
        signed = make_signed_payload(
            delegator_keypair, delegator_id, CTX_DELEGATE, data,
            timestamp=timestamp)
        self._append("delegate", data, signed, timestamp)
        return dict(self._state["delegations"][delegation_id])

    def revoke_delegation(self, delegation_id: str,
                          delegator_keypair: KeyPair, *,
                          reason: str = "",
                          timestamp: str | None = None) -> dict:
        delegation = self._state["delegations"].get(delegation_id)
        if delegation is None:
            raise ValueError(f"unknown delegation: {delegation_id}")
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        data = {"delegation_id": delegation_id, "reason": reason}
        signed = make_signed_payload(
            delegator_keypair, delegation["delegator_id"],
            CTX_REVOKE_DELEGATION, data, timestamp=timestamp)
        self._append("revoke_delegation", data, signed, timestamp)
        return dict(self._state["delegations"][delegation_id])

    def get(self, identity_id) -> Identity | None:
        if not isinstance(identity_id, str):
            return None
        raw = self._state["identities"].get(identity_id)
        if raw is None:
            return None
        return Identity(
            id=raw["id"], role=raw["role"],
            scopes=tuple(raw["scopes"]), created_at=raw["created_at"],
            expires_at=raw["expires_at"],
            recovery_id=raw["recovery_id"], status=raw["status"],
            keys=tuple(dict(k) for k in raw["keys"]),
            revoked_at=raw["revoked_at"])

    def identities(self) -> list[Identity]:
        return [self.get(i) for i in sorted(self._state["identities"])]

    def delegation(self, delegation_id) -> dict | None:
        raw = self._state["delegations"].get(delegation_id) \
            if isinstance(delegation_id, str) else None
        return dict(raw) if raw else None

    # -- authorization + signed payload verification -------------------
    def _authorize(self, identity_id: str, scope: str,
                   at: datetime, *, ignore_uses: bool = False) -> str | None:
        """Delegation id used, or None for direct scope. Raises
        ValueError when the identity holds no such authority at `at`.
        Revoked/expired delegators kill their delegations."""
        state = self._state
        identity = state["identities"][identity_id]
        if scope in identity["scopes"]:
            return None
        for delegation in state["delegations"].values():
            if delegation["delegate_id"] != identity_id:
                continue
            if scope not in delegation["scope"] or delegation["revoked"]:
                continue
            if _parse_iso(delegation["expires_at"]) <= at:
                continue
            if not ignore_uses and delegation["max_uses"] is not None \
                    and delegation["uses"] >= delegation["max_uses"]:
                continue
            delegator = state["identities"].get(
                delegation["delegator_id"])
            if delegator is None or delegator["status"] != "active":
                continue
            if delegator["expires_at"] is not None and \
                    _parse_iso(delegator["expires_at"]) <= at:
                continue
            return delegation["id"]
        raise ValueError(
            f"identity {identity_id} holds no {scope!r} authority "
            f"(directly or by live delegation)")

    def verify_signed_payload(
            self, signed, *, expected_context: str,
            expected_fields: dict | None = None,
            scope: str | None = None,
            now: str | None = None,
            window_seconds: int = DEFAULT_WINDOW_SECONDS,
            historical: bool = False,
            consume_nonce: bool = False,
            recorded_nonce_ok: bool = False) -> dict:
        """Verify a signed payload against the registry.

        Checks shape, context, exact fields (when given), known
        identity + key, signature, timestamp window, key validity
        at signing time (rotated-out keys only verify signatures
        timestamped before rotation), revocation/expiry, scope
        authorization (direct or delegated), and nonce replay.
        consume_nonce records the nonce in the event log (and counts
        a delegation use); recorded_nonce_ok instead requires the
        nonce to already be recorded for this exact payload, which
        is how a committed cycle artifact is re-verified.
        historical=True verifies an old signature as of its own
        timestamp instead of demanding freshness. Returns
        {identity_id, fingerprint, delegation_id, scope}."""
        _validate_signed_shape(signed)
        if signed["context"] != expected_context:
            raise ValueError(
                f"signed payload context {signed['context']!r} != "
                f"expected {expected_context!r}")
        if expected_fields is not None and \
                signed["fields"] != expected_fields:
            raise ValueError(
                "signed payload fields do not match the expected "
                "fields (signature is for something else)")
        if scope is not None and scope not in KNOWN_SCOPES:
            raise ValueError(f"unknown scope: {scope!r}")
        if type(window_seconds) is not int or window_seconds < 0:
            raise ValueError("window_seconds must be a non-negative int")
        identity_id = signed["identity_id"]
        raw = self._state["identities"].get(identity_id)
        if raw is None:
            raise ValueError(f"unregistered identity: {identity_id}")
        key = next((k for k in raw["keys"]
                    if k["fingerprint"] == signed["fingerprint"]), None)
        if key is None:
            raise ValueError(
                "signing key is not registered to this identity")
        message = signed_payload_bytes(
            signed["context"], identity_id, signed["fingerprint"],
            signed["fields"], signed["nonce"], signed["timestamp"])
        if not ed25519_verify(bytes.fromhex(key["public_key"]),
                              message,
                              bytes.fromhex(signed["signature"])):
            raise ValueError("signature does not verify")
        signed_at = _parse_iso(signed["timestamp"])
        now_dt = _parse_iso(now) if now is not None else \
            datetime.now(timezone.utc)
        if now_dt is None:
            raise ValueError("now must be an ISO timestamp with tz")
        if not historical and abs(
                (now_dt - signed_at).total_seconds()) > window_seconds:
            raise ValueError(
                "signed payload timestamp is stale or too far in "
                "the future (replay window)")
        if signed_at < _parse_iso(key["valid_from"]):
            raise ValueError("signature predates the key's validity")
        if key["valid_until"] is not None and \
                signed_at >= _parse_iso(key["valid_until"]):
            raise ValueError(
                "signature by a rotated-out key at/after rotation")
        if raw["status"] == "revoked":
            if not historical or \
                    signed_at >= _parse_iso(raw["revoked_at"]):
                raise ValueError("identity is revoked")
        if raw["expires_at"] is not None and \
                signed_at >= _parse_iso(raw["expires_at"]):
            raise ValueError("identity was expired at signing time")
        if not historical and raw["expires_at"] is not None and \
                now_dt >= _parse_iso(raw["expires_at"]):
            raise ValueError("identity is expired")
        delegation_id = None
        if scope is not None:
            # Historical verification asks "was this authorized
            # when signed", so current use-counts (which include
            # this very use) must not retroactively exhaust it.
            delegation_id = self._authorize(
                identity_id, scope, signed_at,
                ignore_uses=historical or recorded_nonce_ok)
            if not historical and delegation_id is not None:
                # A delegation live at signing but dead now cannot
                # authorize a fresh action.
                self._authorize(identity_id, scope, now_dt)
        payload_hash = sha256_hex(message)
        nonce_key = f"{identity_id}\n{signed['nonce']}"
        recorded = self._state["nonces"].get(nonce_key)
        if recorded_nonce_ok:
            if recorded is None or \
                    recorded["payload_hash"] != payload_hash:
                raise ValueError(
                    "nonce was not recorded for this payload in the "
                    "identity log")
            delegation_id = recorded["delegation_id"]
        elif recorded is not None:
            raise ValueError("nonce already used (replay refused)")
        if consume_nonce:
            data = {"identity_id": identity_id,
                    "nonce": signed["nonce"],
                    "context": signed["context"],
                    "payload_hash": payload_hash,
                    "delegation_id": delegation_id, "scope": scope}
            # The nonce_use event carries the original signature;
            # replay checks uniqueness, not re-verification.
            event_signed = {
                "identity_id": identity_id,
                "fingerprint": signed["fingerprint"],
                "context": signed["context"], "fields": data,
                "nonce": signed["nonce"],
                "timestamp": signed["timestamp"],
                "signature": signed["signature"]}
            self._append("nonce_use", data, event_signed,
                         signed["timestamp"])
        return {"identity_id": identity_id,
                "fingerprint": signed["fingerprint"],
                "delegation_id": delegation_id, "scope": scope}


# ------------------------------------------------------------------
# Integration helpers: skill-apply approval + verdict signing.
# ------------------------------------------------------------------

def make_skill_approval(keypair: KeyPair, identity_id: str,
                        proposal_id: str, proposed_sha256: str, *,
                        nonce: str | None = None,
                        timestamp: str | None = None) -> dict:
    """Signed human approval for one exact skill patch. The
    signature commits to the proposal id AND the proposed content
    hash: approving one patch can never apply another."""
    _check_id("proposal_id", proposal_id)
    if not isinstance(proposed_sha256, str) or \
            not _HASH_RE.match(proposed_sha256):
        raise ValueError("proposed_sha256 must be a sha256 hex digest")
    return make_signed_payload(
        keypair, identity_id, CTX_APPROVAL,
        {"proposal_id": proposal_id,
         "proposed_sha256": proposed_sha256},
        nonce=nonce, timestamp=timestamp)


def sign_verdict_identity(verdict, keypair: KeyPair, identity_id: str,
                          *, nonce: str | None = None,
                          timestamp: str | None = None):
    """Sign a gate verdict with an agent identity key. Unlike the
    per-process HMAC, any third party with the identity registry
    can verify this without a shared secret; producing it requires
    possessing the private key, which is the point."""
    errors = verdict.validate()
    if errors:
        raise ValueError(f"refusing to sign invalid verdict: {errors}")
    verdict.identity_signature = make_signed_payload(
        keypair, identity_id, CTX_VERDICT,
        {"claim_id": verdict.claim_id,
         "claim_hash": verdict.claim_hash,
         "verdict_hash": verdict.reproducibility_hash(),
         "outcome": verdict.outcome.value},
        nonce=nonce, timestamp=timestamp)
    return verdict


def verdict_identity_fields(verdict) -> dict:
    return {"claim_id": verdict.claim_id,
            "claim_hash": verdict.claim_hash,
            "verdict_hash": verdict.reproducibility_hash(),
            "outcome": verdict.outcome.value}
