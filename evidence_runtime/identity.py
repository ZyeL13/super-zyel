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
- Registration grants NOTHING. The role/scopes in a register event
  are asserted/requested only; the identity starts ``unprivileged``
  with no scopes. Authority takes effect only via a ``grant`` event
  signed by an identity already holding the granted
  ``identity_admin`` scope (revoked via ``revoke_grant``). The one
  exception is genesis: the first registration in an empty registry
  may explicitly claim ``genesis=True`` and receives every scope +
  role ``human``; it is marked in the event and replay refuses a
  genesis claim anywhere else. Whoever creates the registry and
  registers first IS the trust anchor -- pin it with
  ``expected_genesis_fingerprint`` / ``expected_anchor`` (prefix
  anchor) in every consumer, or a substituted registry file with a
  substituted genesis is indistinguishable from the real one.
  Consumers therefore never report plain identity-grade success
  against an unpinned registry: results are labelled
  ``identity-anchored`` vs ``identity-unanchored`` (ledger
  provenance, cycle-artifact approval anchoring,
  ``PASS-UNANCHORED`` verify status), mirroring verify-bundle's
  anchored-only PASS. Pinning is the operator's explicit act;
  ``IdentityRegistry.anchored()`` is the single definition of
  whether a pin is in force.
- Event timestamps are signer-asserted. Replay enforces
  non-decreasing recorded_at (strict monotonicity, no skew
  allowance: a single registry is written by one operator clock;
  multi-writer clock skew will fail load rather than silently
  reorder authority), and authorization is evaluated as of the
  asserted signing time. Historical verification therefore proves
  "authorized at the signer-asserted time", never wall-clock truth.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import stat
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ._store_lock import atomic_write as _atomic_write
from ._store_lock import store_lock
from .gate import strict_json
from .schema import GENESIS, canonical, now_iso, sha256_hex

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
    # Where the key was loaded from / saved to, when known.
    # Always absolutized (audit ee34709 S2): a relative
    # spelling must not change meaning with the process cwd.
    # Never part of equality/repr; the seed still never leaks.
    # Note: consumers must NOT derive per-key state from this
    # location -- a copied key file is the same key at a second
    # location (see solana_anchor canonical pending state).
    source_path: Path | None = field(
        default=None, repr=False, compare=False)

    def __post_init__(self):
        if not isinstance(self._seed, (bytes, bytearray)) \
                or len(self._seed) != 32:
            raise ValueError("private seed must be 32 bytes")
        self._seed = bytes(self._seed)
        if self.source_path is not None:
            if not isinstance(self.source_path, (str, Path)):
                raise ValueError(
                    "source_path must be str/Path or None")
            self.source_path = Path(
                os.path.abspath(self.source_path))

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
        # Absolutize at save (S2): source_path/return value
        # must not depend on the caller's cwd afterwards.
        # abspath does not resolve symlinks, so the symlink
        # refusals below still see the spelled path.
        path = Path(os.path.abspath(path))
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
        self.source_path = path
        return path

    @classmethod
    def load_private(cls, path: str | Path) -> "KeyPair":
        if not isinstance(path, (str, Path)):
            raise ValueError("key path must be str/Path")
        path = Path(os.path.abspath(path))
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
        keypair = cls(seed)
        keypair.source_path = path
        return keypair

# ------------------------------------------------------------------
# Identity registry: hash-chained event log + lifecycle + delegation.
# ------------------------------------------------------------------

KNOWN_SCOPES = frozenset({
    "skill_apply", "plan_claim", "fact_assert", "verdict_sign",
    "identity_admin", "checkpoint_sign",
})
ROLES = frozenset({"human", "agent"})
# Effective role of an identity nobody has granted anything to.
UNPRIVILEGED = "unprivileged"
EFFECTIVE_ROLES = ROLES | {UNPRIVILEGED}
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
                "revoke_delegation", "nonce_use", "grant",
                "revoke_grant"}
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
CTX_GRANT = "super-zyel/identity/grant/v1"
CTX_REVOKE_GRANT = "super-zyel/identity/revoke-grant/v1"
CTX_NONCE_USE = "super-zyel/identity/nonce-use/v1"
CTX_ROTATE_NEW_KEY = "super-zyel/identity/rotate-new-key/v1"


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


def _check_public_key_hex(value) -> str:
    """32-byte hex encoding a real, non-small-order curve point.

    Registration/rotation accepting an identity-point or non-curve
    key creates an identity nobody can sign for (lockout) or that
    degenerate signatures verify against; refuse at admission."""
    if not isinstance(value, str) or not _HEX64_RE.match(value):
        raise ValueError("public_key must be 32-byte hex")
    try:
        point = _decode_point(bytes.fromhex(value))
    except ValueError as exc:
        raise ValueError(f"public_key is not a curve point: {exc}")
    if _points_equal(_scalar_mult(point, 8), _IDENTITY_POINT):
        raise ValueError("public_key is a small-order point")
    return value


@dataclass
class Identity:
    id: str
    role: str              # EFFECTIVE role (granted), not asserted
    scopes: tuple          # EFFECTIVE scopes (granted), not requested
    created_at: str
    expires_at: str | None
    recovery_id: str | None
    status: str            # active | revoked
    keys: tuple            # tuple of key dicts, oldest first
    revoked_at: str | None = None
    asserted_role: str = UNPRIVILEGED
    requested_scopes: tuple = ()
    genesis: bool = False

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

    def __init__(self, path: str | Path | None = None, *,
                 expected_anchor=None,
                 expected_genesis_fingerprint: str | None = None):
        """expected_anchor is a PREFIX anchor (length, head_hash as
        returned by anchor() at pin time): the loaded log must
        contain that exact event at that seq, and may have grown
        since. expected_genesis_fingerprint pins the genesis
        identity's key. Either mismatch raises (fail closed): a
        substituted registry is refused, not silently trusted."""
        self.path: Path | None = None
        self._events: list[dict] = []
        self._state = self._empty_state()
        # Serialises mutations on this instance; the cross-process
        # store lock (held across refresh + derive + save in every
        # mutator) serialises writers across instances/processes
        # so whole-file rewrites never clobber (audit C2 class).
        self._lock = threading.RLock()
        self.expected_anchor = expected_anchor
        self.expected_genesis_fingerprint = \
            expected_genesis_fingerprint
        if path is not None:
            if not isinstance(path, (str, Path)):
                raise ValueError("identity store path must be str/Path")
            self.path = Path(path)
            self._guard_path()
            if self.path.exists():
                self._load()
        self.check_expected()

    @property
    def genesis_fingerprint(self) -> str | None:
        for identity in self._state["identities"].values():
            if identity.get("genesis"):
                return identity["keys"][0]["fingerprint"]
        return None

    def anchored(self, *, expected_anchor=None,
                 expected_genesis_fingerprint: str | None = None
                 ) -> bool:
        """True iff a trust pin is in force for this registry:
        a genesis-fingerprint pin or a non-empty prefix-anchor
        pin, supplied either at construction or by the consumer
        asking. This only reports whether a pin EXISTS;
        check_expected() is what enforces that the registry
        actually matches it (consumers call both). An anchor of
        length 0 pins the empty prefix -- it anchors nothing and
        does not count. Without a pin, whoever wrote the registry
        file chose its genesis, so identity-grade results against
        it must be labelled unanchored, never plain."""
        if self.expected_genesis_fingerprint is not None or \
                expected_genesis_fingerprint is not None:
            return True
        for anchor in (self.expected_anchor, expected_anchor):
            if isinstance(anchor, (tuple, list)) \
                    and len(anchor) == 2 \
                    and type(anchor[0]) is int and anchor[0] >= 1:
                return True
        return False

    def anchoring_label(self, *, expected_anchor=None,
                        expected_genesis_fingerprint: str | None = None
                        ) -> str:
        """The shared provenance vocabulary: "identity-anchored"
        when pinned, "identity-unanchored" when not."""
        return "identity-anchored" if self.anchored(
            expected_anchor=expected_anchor,
            expected_genesis_fingerprint=
            expected_genesis_fingerprint) else "identity-unanchored"

    def check_expected(self, *, expected_anchor=None,
                       expected_genesis_fingerprint: str | None = None
                       ) -> None:
        """Raise ValueError unless the registry matches the pins
        (constructor pins when arguments are omitted). Consumers
        call this at use time so an in-memory swap/tamper after
        construction is also caught."""
        anchor = self.expected_anchor if expected_anchor is None \
            else expected_anchor
        genesis_fp = self.expected_genesis_fingerprint \
            if expected_genesis_fingerprint is None \
            else expected_genesis_fingerprint
        if genesis_fp is not None:
            if not isinstance(genesis_fp, str) or \
                    not _HASH_RE.match(genesis_fp):
                raise ValueError(
                    "expected_genesis_fingerprint must be sha256 hex")
            if self.genesis_fingerprint != genesis_fp:
                raise ValueError(
                    "identity registry genesis fingerprint does not "
                    "match the pinned expectation (substituted "
                    "registry refused)")
        if anchor is not None:
            if not isinstance(anchor, (tuple, list)) \
                    or len(anchor) != 2:
                raise ValueError("expected_anchor must be (length, head)")
            length, head = anchor
            if type(length) is not int or length < 0 or \
                    not isinstance(head, str) or \
                    not _HASH_RE.match(head):
                raise ValueError("expected_anchor is malformed")
            if length > len(self._events):
                raise ValueError(
                    "identity registry is shorter than the pinned "
                    "anchor (truncated/substituted registry refused)")
            actual = self._events[length - 1]["hash"] if length \
                else GENESIS
            if actual != head:
                raise ValueError(
                    "identity registry does not contain the pinned "
                    "anchor event (rewritten registry refused)")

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

    def _disk_events(self) -> list[dict] | None:
        """Events currently on disk, or None when no file.
        Malformed content raises: a whole-file rewrite must never
        silently clobber state it cannot read."""
        if self.path is None or not self.path.exists():
            return None
        raw = self.path.read_bytes()
        if len(raw) > MAX_STORE_BYTES:
            raise ValueError("identity store exceeds size cap")
        events = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > MAX_EVENT_BYTES:
                raise ValueError("identity event exceeds size cap")
            try:
                event = strict_json(line)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(
                    f"malformed identity event on disk: {exc}") \
                    from exc
            events.append(event)
            if len(events) > MAX_EVENTS:
                raise ValueError("identity store exceeds event cap")
        return events

    def _refresh_from_disk(self) -> None:
        """Incorporate events another instance/process landed
        before deriving new ones (C2 class): disk extending memory
        is reloaded (full replay, pins re-checked); memory
        extending disk (a prior save never landed) proceeds;
        diverged histories refuse rather than clobber either
        side. Call under the store lock."""
        if self.path is None:
            return
        self._guard_path()
        disk = self._disk_events()
        if disk is None or disk == self._events:
            return
        if len(disk) > len(self._events) \
                and disk[:len(self._events)] == self._events:
            state = self._replay(disk)
            self._events = disk
            self._state = state
            self.check_expected()
            return
        if len(self._events) > len(disk) \
                and self._events[:len(disk)] == disk:
            return
        raise ValueError(
            "identity store on disk has diverged from this "
            "instance's events; refusing to overwrite a concurrent "
            "writer's events -- reload the store and retry")

    @contextlib.contextmanager
    def _mutation(self):
        """One identity mutation as a cross-process critical
        section: instance lock + store lock + refresh, so the
        event (seq/prev_hash, delegation parent, nonce check) is
        derived from the true on-disk head and saved before any
        other writer can interleave."""
        with self._lock, store_lock(self.path, label="identity"):
            self._refresh_from_disk()
            yield

    def _save(self) -> None:
        if self.path is None:
            return
        self._guard_path()
        # CAS guard under the store lock: a writer bypassing the
        # lock still cannot be silently clobbered.
        disk = self._disk_events()
        if disk is not None and disk != self._events and not (
                len(disk) < len(self._events)
                and self._events[:len(disk)] == disk):
            raise ValueError(
                "identity store changed on disk under this "
                "instance; refusing to clobber concurrent events "
                "-- retry so the store refreshes")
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
        prev_recorded_at = None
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
            # Strict monotonicity (signer-asserted clock): a
            # backdated event appended after later authority changes
            # would rewrite who held what when. Fail load instead.
            if prev_recorded_at is not None and \
                    _parse_iso(recorded_at) < prev_recorded_at:
                raise ValueError(
                    "identity event timestamps are not monotonic "
                    "non-decreasing (backdated event refused)")
            prev_recorded_at = _parse_iso(recorded_at)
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

    # -- effective-authority intervals (grant history) -------------
    @staticmethod
    def _scope_at(identity: dict, scope: str, at: datetime) -> bool:
        return any(iv["scope"] == scope
                   and _parse_iso(iv["from"]) <= at
                   and (iv["to"] is None or at < _parse_iso(iv["to"]))
                   for iv in identity["scope_intervals"])

    @staticmethod
    def _role_at(identity: dict, at: datetime) -> str:
        for iv in identity["role_intervals"]:
            if _parse_iso(iv["from"]) <= at and \
                    (iv["to"] is None or at < _parse_iso(iv["to"])):
                return iv["role"]
        return UNPRIVILEGED

    @staticmethod
    def _live_at(identity: dict, at: datetime) -> bool:
        """Existed, unexpired, and not yet revoked at `at`
        (signer-asserted times). Historical use before a later
        revocation stays valid; use at/after it does not."""
        if _parse_iso(identity["created_at"]) > at:
            return False
        if identity["expires_at"] is not None and \
                at >= _parse_iso(identity["expires_at"]):
            return False
        if identity["revoked_at"] is not None and \
                at >= _parse_iso(identity["revoked_at"]):
            return False
        return True

    @staticmethod
    def _sync_effective(identity: dict) -> None:
        identity["scopes"] = sorted(
            iv["scope"] for iv in identity["scope_intervals"]
            if iv["to"] is None)
        open_role = [iv["role"] for iv in identity["role_intervals"]
                     if iv["to"] is None]
        identity["role"] = open_role[-1] if open_role else UNPRIVILEGED

    def _require_admin_signer(self, state, event):
        """Event signer must hold GRANTED identity_admin at the
        event time. This is the gate registration cannot pass:
        nobody self-issues a grant, because the first grant can
        only come from genesis (or an admin genesis created)."""
        identity, key = self._require_current_signer(
            state, event, event["signer_id"])
        at = _parse_iso(event["recorded_at"])
        if not self._live_at(identity, at):
            raise ValueError("grant signer is expired/revoked")
        if not self._scope_at(identity, "identity_admin", at):
            raise ValueError(
                "grant/revoke_grant must be signed by an identity "
                "holding granted identity_admin scope")
        return identity, key

    def _replay_register(self, state, event):
        data = event["data"]
        if set(data) != {"identity_id", "public_key", "role", "scopes",
                         "expires_at", "recovery_id", "genesis"}:
            raise ValueError("register event data has the wrong shape")
        identity_id = _check_id("identity_id", data["identity_id"])
        if identity_id in state["identities"]:
            raise ValueError(f"identity already registered: {identity_id}")
        # Casefold-unique: ZYEL cannot squat beside zyel.
        if any(existing.casefold() == identity_id.casefold()
               for existing in state["identities"]):
            raise ValueError(
                f"identity id case-variant already registered: "
                f"{identity_id}")
        if data["role"] not in ROLES:
            raise ValueError(f"unknown role: {data['role']!r}")
        # Asserted/requested only: validated for shape, NEVER
        # effective without a later admin-signed grant (genesis
        # excepted, below).
        requested = _check_scopes(data["scopes"], allow_empty=True)
        if data["scopes"] != requested:
            raise ValueError("register scopes must be sorted/unique")
        if type(data["genesis"]) is not bool:
            raise ValueError("register genesis must be a bool")
        genesis = data["genesis"]
        if genesis:
            if event["seq"] != 1 or state["identities"]:
                raise ValueError(
                    "genesis registration is only valid as the first "
                    "event in an empty registry")
            if data["role"] != "human":
                raise ValueError("genesis identity must assert human")
        _check_expiry(data["expires_at"], after=event["recorded_at"])
        if data["recovery_id"] is not None:
            _check_id("recovery_id", data["recovery_id"])
            if data["recovery_id"].casefold() == identity_id.casefold():
                raise ValueError("recovery identity cannot be itself")
        public_key_hex = _check_public_key_hex(data["public_key"])
        # Proof of possession: the new key signs its own registration.
        if event["signer_id"] != identity_id:
            raise ValueError("registration must be self-signed")
        self._verify_event_signature(event, CTX_REGISTER, public_key_hex)
        fp = fingerprint(bytes.fromhex(public_key_hex))
        for other in state["identities"].values():
            if any(k["fingerprint"] == fp for k in other["keys"]):
                raise ValueError(
                    "public key already registered to another identity")
        at = event["recorded_at"]
        identity = {
            "id": identity_id, "role": UNPRIVILEGED, "scopes": [],
            "asserted_role": data["role"],
            "requested_scopes": requested, "genesis": genesis,
            "created_at": at, "expires_at": data["expires_at"],
            "recovery_id": data["recovery_id"], "status": "active",
            "revoked_at": None,
            "scope_intervals": [],
            "role_intervals": [{"role": UNPRIVILEGED, "from": at,
                                "to": None}],
            "keys": [{"public_key": public_key_hex, "fingerprint": fp,
                      "status": "active", "valid_from": at,
                      "valid_until": None}]}
        if genesis:
            identity["scope_intervals"] = [
                {"scope": scope, "from": at, "to": None}
                for scope in sorted(KNOWN_SCOPES)]
            identity["role_intervals"] = [
                {"role": "human", "from": at, "to": None}]
            self._sync_effective(identity)
        state["identities"][identity_id] = identity

    def _replay_grant(self, state, event):
        data = event["data"]
        if set(data) != {"identity_id", "scopes", "role", "reason"}:
            raise ValueError("grant event data has the wrong shape")
        if not isinstance(data["reason"], str) or \
                len(data["reason"]) > MAX_FIELD_CHARS:
            raise ValueError("grant reason must be a short string")
        _admin, key = self._require_admin_signer(state, event)
        target = self._identity_or_raise(state, data["identity_id"])
        at = _parse_iso(event["recorded_at"])
        if target["status"] != "active" or \
                not self._live_at(target, at):
            raise ValueError("grant target is not a live identity")
        scopes = _check_scopes(data["scopes"], allow_empty=True)
        if data["scopes"] != scopes:
            raise ValueError("grant scopes must be sorted/unique")
        if data["role"] is not None and \
                data["role"] not in EFFECTIVE_ROLES:
            raise ValueError(f"unknown role: {data['role']!r}")
        if not scopes and data["role"] is None:
            raise ValueError("grant must grant scopes and/or a role")
        self._verify_event_signature(event, CTX_GRANT,
                                     key["public_key"])
        for scope in scopes:
            if not self._scope_at(target, scope, at):
                target["scope_intervals"].append(
                    {"scope": scope, "from": event["recorded_at"],
                     "to": None})
        if data["role"] is not None and \
                self._role_at(target, at) != data["role"]:
            for iv in target["role_intervals"]:
                if iv["to"] is None:
                    iv["to"] = event["recorded_at"]
            target["role_intervals"].append(
                {"role": data["role"], "from": event["recorded_at"],
                 "to": None})
        self._sync_effective(target)

    def _replay_revoke_grant(self, state, event):
        data = event["data"]
        if set(data) != {"identity_id", "scopes", "reset_role",
                         "reason"}:
            raise ValueError(
                "revoke_grant event data has the wrong shape")
        if not isinstance(data["reason"], str) or \
                len(data["reason"]) > MAX_FIELD_CHARS:
            raise ValueError("revoke_grant reason must be short")
        if type(data["reset_role"]) is not bool:
            raise ValueError("reset_role must be a bool")
        _admin, key = self._require_admin_signer(state, event)
        target = self._identity_or_raise(state, data["identity_id"])
        at = _parse_iso(event["recorded_at"])
        scopes = _check_scopes(data["scopes"], allow_empty=True)
        if data["scopes"] != scopes:
            raise ValueError("revoke_grant scopes sorted/unique")
        if not scopes and not data["reset_role"]:
            raise ValueError(
                "revoke_grant must revoke scopes and/or reset role")
        for scope in scopes:
            if not self._scope_at(target, scope, at):
                raise ValueError(
                    f"identity does not hold granted scope {scope!r}")
        if "identity_admin" in scopes:
            admins = [i for i in state["identities"].values()
                      if i["status"] == "active"
                      and self._scope_at(i, "identity_admin", at)]
            if len(admins) <= 1:
                raise ValueError(
                    "refusing to revoke the last identity_admin "
                    "(registry would become ungrantable)")
        self._verify_event_signature(event, CTX_REVOKE_GRANT,
                                     key["public_key"])
        for iv in target["scope_intervals"]:
            if iv["to"] is None and iv["scope"] in scopes:
                iv["to"] = event["recorded_at"]
        if data["reset_role"] and \
                self._role_at(target, at) != UNPRIVILEGED:
            for iv in target["role_intervals"]:
                if iv["to"] is None:
                    iv["to"] = event["recorded_at"]
            target["role_intervals"].append(
                {"role": UNPRIVILEGED, "from": event["recorded_at"],
                 "to": None})
        self._sync_effective(target)

    def _replay_rotate(self, state, event):
        data = event["data"]
        if set(data) != {"identity_id", "new_public_key",
                         "new_key_proof"}:
            raise ValueError("rotate event data has the wrong shape")
        identity, old_key = self._require_current_signer(
            state, event, data["identity_id"])
        new_hex = _check_public_key_hex(data["new_public_key"])
        self._verify_event_signature(
            event, CTX_ROTATE, old_key["public_key"])
        # Proof of possession by the NEW key over the rotation
        # payload: rotating to an unowned/degenerate key (lockout)
        # is refused even with a valid old-key signature.
        proof = data["new_key_proof"]
        if not isinstance(proof, dict) or set(proof) != {
                "nonce", "timestamp", "signature"}:
            raise ValueError("new_key_proof has the wrong shape")
        _check_text("new_key_proof.nonce", proof["nonce"], 256)
        if proof["timestamp"] != event["recorded_at"]:
            raise ValueError(
                "new_key_proof timestamp must equal event time")
        if not isinstance(proof["signature"], str) or \
                not _HEX128_RE.match(proof["signature"]):
            raise ValueError("new_key_proof signature must be hex")
        new_fp = fingerprint(bytes.fromhex(new_hex))
        proof_message = signed_payload_bytes(
            CTX_ROTATE_NEW_KEY, data["identity_id"], new_fp,
            {"identity_id": data["identity_id"],
             "old_fingerprint": old_key["fingerprint"],
             "new_public_key": new_hex},
            proof["nonce"], proof["timestamp"])
        if not ed25519_verify(bytes.fromhex(new_hex), proof_message,
                              bytes.fromhex(proof["signature"])):
            raise ValueError(
                "rotation lacks proof of possession by the new key")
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
            at = _parse_iso(event["recorded_at"])
            # Expired/revoked recovery cannot revoke, and the
            # recovery role must be GRANTED human (or the signer
            # holds identity_admin): an asserted role confers
            # nothing (H1/L2).
            if signer["status"] != "active" or \
                    not self._live_at(signer, at):
                raise ValueError(
                    "recovery identity is not active/live")
            if self._role_at(signer, at) != "human" and \
                    not self._scope_at(signer, "identity_admin", at):
                raise ValueError(
                    "recovery identity lacks granted human role / "
                    "identity_admin scope")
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

    def _chain_root(self, state, delegation: dict, scope: str,
                    at: datetime, *, ignore_uses: bool = False):
        """Walk a delegation chain to its root at time `at`.

        Every link must exist already (created_at <= at: a
        future/retroactive delegation authorizes nothing), be
        unexpired and unrevoked at `at`, have uses left, and have a
        live delegator; the root delegator must hold the scope as a
        GRANTED direct scope at `at`. Returns the root delegator
        id, or None when any link fails. Times are
        signer-asserted."""
        seen = set()
        link = delegation
        while True:
            if link["id"] in seen:
                return None
            seen.add(link["id"])
            if scope not in link["scope"]:
                return None
            if _parse_iso(link["created_at"]) > at:
                return None
            if _parse_iso(link["expires_at"]) <= at:
                return None
            if link["revoked_at"] is not None and \
                    at >= _parse_iso(link["revoked_at"]):
                return None
            if not ignore_uses and link["max_uses"] is not None \
                    and link["uses"] >= link["max_uses"]:
                return None
            delegator = state["identities"].get(link["delegator_id"])
            if delegator is None or \
                    not self._live_at(delegator, at):
                return None
            parent_id = link["parent_delegation_id"]
            if parent_id is None:
                if not self._scope_at(delegator, scope, at):
                    return None
                return link["delegator_id"]
            parent = state["delegations"].get(parent_id)
            if parent is None or \
                    parent["delegate_id"] != link["delegator_id"] or \
                    not parent["can_redelegate"]:
                return None
            if _parse_iso(link["expires_at"]) > \
                    _parse_iso(parent["expires_at"]):
                return None
            link = parent

    def _delegation_source(self, state, delegator_id: str,
                           scope: list, at: datetime):
        """Parent delegation id supplying `scope`, or None when the
        delegator holds every scope as granted direct scope.
        Mixed direct+delegated sourcing is refused: one authority
        source per delegation keeps the chain auditable."""
        delegator = state["identities"][delegator_id]
        if all(self._scope_at(delegator, s, at) for s in scope):
            return None
        for delegation in state["delegations"].values():
            if delegation["delegate_id"] != delegator_id or \
                    not delegation["can_redelegate"]:
                continue
            if not set(scope) <= set(delegation["scope"]):
                continue
            if all(self._chain_root(state, delegation, s, at)
                   is not None for s in scope):
                return delegation["id"]
        raise ValueError(
            f"delegation scope {scope} exceeds delegator's granted "
            f"scope / live re-delegable delegation "
            f"(privilege escalation refused)")

    def _replay_delegate(self, state, event):
        data = event["data"]
        if set(data) != {"delegation_id", "delegator_id", "delegate_id",
                         "scope", "expires_at", "max_uses",
                         "can_redelegate", "parent_delegation_id"}:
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
        if not self._live_at(delegator, at):
            raise ValueError("delegator identity is expired/revoked")
        if not self._live_at(delegate, at):
            raise ValueError("delegate identity is expired/revoked")
        _check_expiry(data["expires_at"], after=event["recorded_at"])
        if delegator["expires_at"] is not None and \
                _parse_iso(data["expires_at"]) > \
                _parse_iso(delegator["expires_at"]):
            raise ValueError(
                "delegation expiry exceeds delegator identity expiry")
        if data["max_uses"] is not None and (
                type(data["max_uses"]) is not int
                or data["max_uses"] < 1):
            raise ValueError("max_uses must be a positive int or null")
        if type(data["can_redelegate"]) is not bool:
            raise ValueError("can_redelegate must be a bool")
        # Authority source is recomputed, not trusted from the
        # event: direct granted scope, or one live re-delegable
        # parent delegation whose whole chain is valid now.
        parent_id = self._delegation_source(
            state, data["delegator_id"], scope, at)
        if data["parent_delegation_id"] != parent_id:
            raise ValueError(
                "delegation parent_delegation_id does not match "
                "the recomputed authority source")
        if parent_id is not None:
            parent = state["delegations"][parent_id]
            if _parse_iso(data["expires_at"]) > \
                    _parse_iso(parent["expires_at"]):
                raise ValueError(
                    "child delegation expiry exceeds parent expiry")
        self._verify_event_signature(
            event, CTX_DELEGATE, key["public_key"])
        state["delegations"][delegation_id] = {
            "id": delegation_id,
            "delegator_id": data["delegator_id"],
            "delegate_id": data["delegate_id"], "scope": scope,
            "expires_at": data["expires_at"],
            "max_uses": data["max_uses"], "uses": 0,
            "can_redelegate": data["can_redelegate"],
            "parent_delegation_id": parent_id,
            "created_at": event["recorded_at"], "revoked": False,
            "revoked_at": None}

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
        delegation["revoked_at"] = event["recorded_at"]

    def _authorize_state(self, state, identity_id: str, scope: str,
                         at: datetime, *, ignore_uses: bool = False):
        """(delegation_id|None, root_id) or raise. Direct granted
        scope first; skill_apply additionally requires granted
        human role directly, or a delegation chain rooted at a
        granted-human identity (explicit delegation from a human).
        An agent-role identity with a granted skill_apply scope
        still cannot approve on its own."""
        identity = state["identities"][identity_id]
        if not self._live_at(identity, at):
            raise ValueError(
                f"identity {identity_id} is not live at use time")
        if self._scope_at(identity, scope, at):
            if scope != "skill_apply" or \
                    self._role_at(identity, at) == "human":
                return None, identity_id
        for delegation in state["delegations"].values():
            if delegation["delegate_id"] != identity_id:
                continue
            root = self._chain_root(
                state, delegation, scope, at,
                ignore_uses=ignore_uses)
            if root is None:
                continue
            if scope == "skill_apply" and self._role_at(
                    state["identities"][root], at) != "human":
                continue
            return delegation["id"], root
        raise ValueError(
            f"identity {identity_id} holds no {scope!r} authority "
            f"(granted directly or by live delegation chain"
            + (", rooted at a granted human" if scope == "skill_apply"
               else "") + ")")

    def _replay_nonce_use(self, state, event):
        # Authenticated like every other event: signed by the
        # approver's own key (the key that signed the payload being
        # consumed) over all committed fields. A forged nonce_use
        # appended to the file fails load; it cannot burn nonces,
        # exhaust delegations, or fabricate recorded_nonce_ok.
        data = event["data"]
        if set(data) != {"identity_id", "nonce", "context",
                         "payload_hash", "delegation_id", "scope",
                         "signed_at", "signer_fingerprint"}:
            raise ValueError("nonce_use event data has the wrong shape")
        identity = self._identity_or_raise(state, data["identity_id"])
        if event["signer_id"] != data["identity_id"]:
            raise ValueError("nonce_use signer must be the identity")
        if data["signer_fingerprint"] != event["signer_fingerprint"]:
            raise ValueError(
                "nonce_use signer fingerprint mismatch")
        _check_text("nonce", data["nonce"], 256)
        _check_text("context", data["context"])
        _check_timestamp("signed_at", data["signed_at"])
        if not isinstance(data["payload_hash"], str) or \
                not _HASH_RE.match(data["payload_hash"]):
            raise ValueError("payload_hash must be sha256 hex")
        if data["scope"] is not None and \
                data["scope"] not in KNOWN_SCOPES:
            raise ValueError("nonce_use scope is unknown")
        recorded_at = _parse_iso(event["recorded_at"])
        signed_at = _parse_iso(data["signed_at"])
        if signed_at > recorded_at:
            raise ValueError(
                "nonce_use recorded before the payload was signed")
        if not self._live_at(identity, recorded_at):
            raise ValueError(
                "nonce_use identity is not live at record time")
        key = next((k for k in identity["keys"]
                    if k["fingerprint"]
                    == event["signer_fingerprint"]), None)
        if key is None:
            raise ValueError(
                "nonce_use signer key is not registered to the "
                "identity")
        if recorded_at < _parse_iso(key["valid_from"]) or \
                (key["valid_until"] is not None and
                 recorded_at >= _parse_iso(key["valid_until"])):
            raise ValueError(
                "nonce_use signer key was not valid at record time")
        self._verify_event_signature(
            event, CTX_NONCE_USE, key["public_key"])
        nonce_key = f"{data['identity_id']}\n{data['nonce']}"
        if nonce_key in state["nonces"]:
            raise ValueError("nonce already used (replay)")
        if data["scope"] is not None:
            # The recorded consumption must itself have been
            # authorized when signed AND when recorded, via exactly
            # the delegation it names (or direct scope).
            for at in (signed_at, recorded_at):
                if data["delegation_id"] is None:
                    if not self._scope_at(
                            identity, data["scope"], at) or (
                            data["scope"] == "skill_apply" and
                            self._role_at(identity, at) != "human"):
                        raise ValueError(
                            "nonce_use claims direct authority the "
                            "identity did not hold")
                else:
                    delegation = state["delegations"].get(
                        data["delegation_id"])
                    if delegation is None or \
                            delegation["delegate_id"] != \
                            data["identity_id"]:
                        raise ValueError(
                            "nonce_use names an unknown/foreign "
                            "delegation")
                    root = self._chain_root(
                        state, delegation, data["scope"], at)
                    if root is None or (
                            data["scope"] == "skill_apply" and
                            self._role_at(
                                state["identities"][root], at)
                            != "human"):
                        raise ValueError(
                            "nonce_use delegation chain was not "
                            "authorized at sign/record time")
        elif data["delegation_id"] is not None:
            raise ValueError(
                "nonce_use without scope cannot name a delegation")
        if data["delegation_id"] is not None:
            # Every link in the chain spends a use.
            link = state["delegations"][data["delegation_id"]]
            seen = set()
            while link is not None and link["id"] not in seen:
                seen.add(link["id"])
                link["uses"] += 1
                if link["max_uses"] is not None and \
                        link["uses"] > link["max_uses"]:
                    raise ValueError("delegation max_uses exceeded")
                parent_id = link["parent_delegation_id"]
                link = state["delegations"].get(parent_id) \
                    if parent_id else None
        state["nonces"][nonce_key] = {
            "payload_hash": data["payload_hash"],
            "context": data["context"],
            "delegation_id": data["delegation_id"],
            "scope": data["scope"], "signed_at": data["signed_at"],
            "signer_fingerprint": data["signer_fingerprint"],
            "recorded_at": event["recorded_at"]}

    # -- public lifecycle API ------------------------------------------
    def register(self, identity_id: str, keypair: KeyPair, *,
                 role: str, scopes, expires_at: str | None = None,
                 recovery_id: str | None = None,
                 timestamp: str | None = None,
                 genesis: bool = False) -> Identity:
        with self._mutation():
            return self._register_locked(
                identity_id, keypair, role=role, scopes=scopes,
                expires_at=expires_at, recovery_id=recovery_id,
                timestamp=timestamp, genesis=genesis)

    def _register_locked(self, identity_id: str, keypair: KeyPair, *,
                         role: str, scopes,
                         expires_at: str | None = None,
                         recovery_id: str | None = None,
                         timestamp: str | None = None,
                         genesis: bool = False) -> Identity:
        """Register an identity, self-signed by its key (proof of
        possession). First-come: binding the id to a real person is
        out-of-band.

        ``role``/``scopes`` are ASSERTED/REQUESTED only and confer
        no authority: the identity starts unprivileged with no
        scopes until an identity_admin holder signs a grant().
        ``genesis=True`` is valid only as the first registration in
        an empty registry and receives every scope + role human;
        that identity is the registry's trust anchor."""
        if not isinstance(keypair, KeyPair):
            raise ValueError("keypair must be a KeyPair")
        if type(genesis) is not bool:
            raise ValueError("genesis must be a bool")
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        data = {"identity_id": _check_id("identity_id", identity_id),
                "public_key": keypair.public_key.hex(),
                "role": role, "scopes": _check_scopes(
                    scopes, allow_empty=True),
                "expires_at": _check_expiry(expires_at, after=timestamp),
                "recovery_id": recovery_id, "genesis": genesis}
        if role not in ROLES:
            raise ValueError(f"unknown role: {role!r}")
        signed = make_signed_payload(
            keypair, identity_id, CTX_REGISTER, data,
            timestamp=timestamp)
        self._append("register", data, signed, timestamp)
        return self.get(identity_id)

    def grant(self, admin_id: str, admin_keypair: KeyPair,
              identity_id: str, scopes, *,
              role: str | None = None, reason: str = "",
              timestamp: str | None = None) -> Identity:
        with self._mutation():
            return self._grant_locked(
                admin_id, admin_keypair, identity_id, scopes,
                role=role, reason=reason, timestamp=timestamp)

    def _grant_locked(self, admin_id: str, admin_keypair: KeyPair,
                      identity_id: str, scopes, *,
                      role: str | None = None, reason: str = "",
                      timestamp: str | None = None) -> Identity:
        """Grant scopes and/or an effective role, signed by an
        identity holding GRANTED identity_admin. An admin may
        grant itself more (it is already the operator); a
        non-admin cannot self-grant. Granting is additive for
        scopes; role replaces the effective role."""
        if not isinstance(admin_keypair, KeyPair):
            raise ValueError("admin_keypair must be a KeyPair")
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        data = {"identity_id": _check_id("identity_id", identity_id),
                "scopes": _check_scopes(scopes, allow_empty=True),
                "role": role, "reason": reason}
        signed = make_signed_payload(
            admin_keypair, _check_id("admin_id", admin_id),
            CTX_GRANT, data, timestamp=timestamp)
        self._append("grant", data, signed, timestamp)
        return self.get(identity_id)

    def revoke_grant(self, admin_id: str, admin_keypair: KeyPair,
                     identity_id: str, scopes, *,
                     reset_role: bool = False, reason: str = "",
                     timestamp: str | None = None) -> Identity:
        with self._mutation():
            return self._revoke_grant_locked(
                admin_id, admin_keypair, identity_id, scopes,
                reset_role=reset_role, reason=reason,
                timestamp=timestamp)

    def _revoke_grant_locked(self, admin_id: str,
                             admin_keypair: KeyPair,
                             identity_id: str, scopes, *,
                             reset_role: bool = False,
                             reason: str = "",
                             timestamp: str | None = None
                             ) -> Identity:
        """Revoke granted scopes (and optionally reset the
        effective role to unprivileged), signed by an
        identity_admin holder. The last identity_admin cannot be
        revoked."""
        if not isinstance(admin_keypair, KeyPair):
            raise ValueError("admin_keypair must be a KeyPair")
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        data = {"identity_id": _check_id("identity_id", identity_id),
                "scopes": _check_scopes(scopes, allow_empty=True),
                "reset_role": reset_role, "reason": reason}
        signed = make_signed_payload(
            admin_keypair, _check_id("admin_id", admin_id),
            CTX_REVOKE_GRANT, data, timestamp=timestamp)
        self._append("revoke_grant", data, signed, timestamp)
        return self.get(identity_id)

    def rotate(self, identity_id: str, old_keypair: KeyPair,
               new_keypair: KeyPair, *,
               timestamp: str | None = None) -> Identity:
        with self._mutation():
            return self._rotate_locked(
                identity_id, old_keypair, new_keypair,
                timestamp=timestamp)

    def _rotate_locked(self, identity_id: str,
                       old_keypair: KeyPair,
                       new_keypair: KeyPair, *,
                       timestamp: str | None = None) -> Identity:
        """Rotate to a new key, signed by the old key AND by the
        new key (proof of possession). Signatures by the old key
        timestamped before rotation still verify historically; new
        approvals from it are rejected."""
        if not isinstance(old_keypair, KeyPair) or \
                not isinstance(new_keypair, KeyPair):
            raise ValueError("keypairs must be KeyPair")
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        _check_id("identity_id", identity_id)
        proof_nonce = secrets.token_hex(16)
        proof_message = signed_payload_bytes(
            CTX_ROTATE_NEW_KEY, identity_id, new_keypair.fingerprint,
            {"identity_id": identity_id,
             "old_fingerprint": old_keypair.fingerprint,
             "new_public_key": new_keypair.public_key.hex()},
            proof_nonce, timestamp)
        data = {"identity_id": identity_id,
                "new_public_key": new_keypair.public_key.hex(),
                "new_key_proof": {
                    "nonce": proof_nonce, "timestamp": timestamp,
                    "signature":
                        new_keypair.sign(proof_message).hex()}}
        signed = make_signed_payload(
            old_keypair, identity_id, CTX_ROTATE, data,
            timestamp=timestamp)
        self._append("rotate", data, signed, timestamp)
        return self.get(identity_id)

    def revoke(self, identity_id: str, signer_keypair: KeyPair, *,
               signer_id: str | None = None, reason: str = "",
               timestamp: str | None = None) -> Identity:
        with self._mutation():
            return self._revoke_locked(
                identity_id, signer_keypair, signer_id=signer_id,
                reason=reason, timestamp=timestamp)

    def _revoke_locked(self, identity_id: str,
                       signer_keypair: KeyPair, *,
                       signer_id: str | None = None,
                       reason: str = "",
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
        with self._mutation():
            return self._delegate_locked(
                delegation_id, delegator_id, delegator_keypair,
                delegate_id, scope, expires_at=expires_at,
                max_uses=max_uses, can_redelegate=can_redelegate,
                timestamp=timestamp)

    def _delegate_locked(self, delegation_id: str,
                         delegator_id: str,
                         delegator_keypair: KeyPair,
                         delegate_id: str, scope, *,
                         expires_at: str,
                         max_uses: int | None = None,
                         can_redelegate: bool = False,
                         timestamp: str | None = None) -> dict:
        """Delegate scoped authority, signed by the delegator.
        Scope can never exceed what the delegator itself holds as
        GRANTED direct scope, or via one live re-delegable
        delegation (recorded as the parent link; the whole chain
        is re-validated at every use). Child expiry may not exceed
        the parent delegation's expiry."""
        timestamp = timestamp or now_iso()
        _check_timestamp("timestamp", timestamp)
        _check_id("delegator_id", delegator_id)
        if delegator_id not in self._state["identities"]:
            raise ValueError(f"unknown identity: {delegator_id}")
        scope_list = _check_scopes(scope)
        parent_id = self._delegation_source(
            self._state, delegator_id, scope_list,
            _parse_iso(timestamp))
        data = {"delegation_id": _check_id(
                    "delegation_id", delegation_id),
                "delegator_id": delegator_id,
                "delegate_id": _check_id("delegate_id", delegate_id),
                "scope": scope_list,
                "expires_at": _check_expiry(expires_at, after=timestamp),
                "max_uses": max_uses,
                "can_redelegate": can_redelegate,
                "parent_delegation_id": parent_id}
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
        with self._mutation():
            return self._revoke_delegation_locked(
                delegation_id, delegator_keypair, reason=reason,
                timestamp=timestamp)

    def _revoke_delegation_locked(self, delegation_id: str,
                                  delegator_keypair: KeyPair, *,
                                  reason: str = "",
                                  timestamp: str | None = None
                                  ) -> dict:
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
            revoked_at=raw["revoked_at"],
            asserted_role=raw["asserted_role"],
            requested_scopes=tuple(raw["requested_scopes"]),
            genesis=raw["genesis"])

    def identities(self) -> list[Identity]:
        return [self.get(i) for i in sorted(self._state["identities"])]

    def delegation(self, delegation_id) -> dict | None:
        raw = self._state["delegations"].get(delegation_id) \
            if isinstance(delegation_id, str) else None
        return dict(raw) if raw else None

    # -- authorization + signed payload verification -------------------
    def _authorize(self, identity_id: str, scope: str,
                   at: datetime, *, ignore_uses: bool = False):
        """(delegation_id|None, root_id). Raises ValueError when
        the identity holds no such authority at `at`: granted
        direct scope, or a delegation whose FULL chain is live at
        `at` and rooted at a granted scope holder."""
        return self._authorize_state(
            self._state, identity_id, scope, at,
            ignore_uses=ignore_uses)

    def authorize(self, identity_id: str, scope: str, *,
                  at: str | None = None) -> dict:
        """Public authority check for consumers (e.g. checkpoint
        signing): granted scope directly or by live delegation
        chain at `at` (default now). Raises ValueError otherwise."""
        if scope not in KNOWN_SCOPES:
            raise ValueError(f"unknown scope: {scope!r}")
        if identity_id not in self._state["identities"]:
            raise ValueError(f"unregistered identity: {identity_id}")
        at_dt = _parse_iso(at) if at is not None else \
            datetime.now(timezone.utc)
        if at_dt is None:
            raise ValueError("at must be an ISO timestamp with tz")
        delegation_id, root = self._authorize(
            identity_id, scope, at_dt)
        return {"identity_id": identity_id, "scope": scope,
                "delegation_id": delegation_id, "root_id": root,
                "anchoring": self.anchoring_label()}

    def verify_signed_payload(
            self, signed, *, expected_context: str,
            expected_fields: dict | None = None,
            scope: str | None = None,
            now: str | None = None,
            window_seconds: int = DEFAULT_WINDOW_SECONDS,
            historical: bool = False,
            consume_nonce: bool = False,
            recorded_nonce_ok: bool = False,
            nonce_signer_keypair: KeyPair | None = None) -> dict:
        """See _verify_signed_payload_inner for the full contract.
        The consume_nonce form additionally runs under the store
        lock with a disk refresh (nonce check-then-append)."""
        if consume_nonce:
            # Nonce replay is check-then-append: refresh under the
            # store lock so two processes consuming the same nonce
            # cannot both pass the recorded check.
            with self._mutation():
                return self._verify_signed_payload_inner(
                    signed, expected_context=expected_context,
                    expected_fields=expected_fields, scope=scope,
                    now=now, window_seconds=window_seconds,
                    historical=historical, consume_nonce=True,
                    recorded_nonce_ok=recorded_nonce_ok,
                    nonce_signer_keypair=nonce_signer_keypair)
        return self._verify_signed_payload_inner(
            signed, expected_context=expected_context,
            expected_fields=expected_fields, scope=scope, now=now,
            window_seconds=window_seconds, historical=historical,
            consume_nonce=False,
            recorded_nonce_ok=recorded_nonce_ok,
            nonce_signer_keypair=nonce_signer_keypair)

    def _verify_signed_payload_inner(
            self, signed, *, expected_context: str,
            expected_fields: dict | None = None,
            scope: str | None = None,
            now: str | None = None,
            window_seconds: int = DEFAULT_WINDOW_SECONDS,
            historical: bool = False,
            consume_nonce: bool = False,
            recorded_nonce_ok: bool = False,
            nonce_signer_keypair: KeyPair | None = None) -> dict:
        """Verify a signed payload against the registry.

        Checks shape, context, exact fields (when given), known
        identity + key, signature, timestamp window, key validity
        at signing time (rotated-out keys only verify signatures
        timestamped before rotation), revocation/expiry, scope
        authorization (GRANTED direct scope, or a delegation chain
        live in full at signing time; skill_apply also requires
        granted human role or a human-rooted chain), and nonce
        replay. consume_nonce records an AUTHENTICATED nonce_use
        event signed by the approver's own key, so
        nonce_signer_keypair (the keypair that signed `signed`)
        is required with it; recorded_nonce_ok instead requires
        the nonce to already be recorded for this exact payload by
        such an authenticated event, which is how a committed
        cycle artifact is re-verified. historical=True verifies an
        old signature as of its signer-asserted timestamp instead
        of demanding freshness. Returns {identity_id, fingerprint,
        delegation_id, root_id, scope, timestamp_basis,
        anchoring}. anchoring is identity-anchored only when this
        registry carries a constructor pin; consumers supplying
        their own pins compute it via anchoring_label(...)."""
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
        root_id = identity_id
        if scope is not None:
            # Historical verification asks "was this authorized at
            # the signer-asserted signing time", so current
            # use-counts (which include this very use) must not
            # retroactively exhaust it. A delegation/grant created
            # after signing does not authorize it; a future-dated
            # one does not authorize use now.
            delegation_id, root_id = self._authorize(
                identity_id, scope, signed_at,
                ignore_uses=historical or recorded_nonce_ok)
            if not historical:
                # Authority live at signing but dead now cannot
                # authorize a fresh action.
                self._authorize(identity_id, scope, now_dt)
        payload_hash = sha256_hex(message)
        nonce_key = f"{identity_id}\n{signed['nonce']}"
        recorded = self._state["nonces"].get(nonce_key)
        if recorded_nonce_ok:
            # Recorded entries are authenticated by construction:
            # replay verified the approver-key signature over the
            # nonce_use event before this state existed.
            if recorded is None or \
                    recorded["payload_hash"] != payload_hash or \
                    recorded["context"] != signed["context"] or \
                    recorded["signer_fingerprint"] != \
                    signed["fingerprint"] or \
                    (scope is not None
                     and recorded["scope"] != scope):
                raise ValueError(
                    "nonce was not recorded for this payload in the "
                    "identity log")
            delegation_id = recorded["delegation_id"]
        elif recorded is not None:
            raise ValueError("nonce already used (replay refused)")
        if consume_nonce:
            if historical:
                raise ValueError(
                    "historical verification cannot consume a nonce")
            if not isinstance(nonce_signer_keypair, KeyPair) or \
                    nonce_signer_keypair.fingerprint != \
                    signed["fingerprint"]:
                raise ValueError(
                    "consume_nonce requires nonce_signer_keypair: "
                    "the approver keypair that signed the payload "
                    "(nonce_use events are authenticated)")
            recorded_at = now if now is not None else now_iso()
            if _parse_iso(recorded_at) < signed_at:
                recorded_at = signed["timestamp"]
            data = {"identity_id": identity_id,
                    "nonce": signed["nonce"],
                    "context": signed["context"],
                    "payload_hash": payload_hash,
                    "delegation_id": delegation_id, "scope": scope,
                    "signed_at": signed["timestamp"],
                    "signer_fingerprint": signed["fingerprint"]}
            event_signed = make_signed_payload(
                nonce_signer_keypair, identity_id, CTX_NONCE_USE,
                data, timestamp=recorded_at)
            self._append("nonce_use", data, event_signed,
                         recorded_at)
        return {"identity_id": identity_id,
                "fingerprint": signed["fingerprint"],
                "delegation_id": delegation_id, "root_id": root_id,
                "scope": scope,
                "timestamp_basis": "signer-asserted",
                "anchoring": self.anchoring_label()}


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
    """Sign a verdict with an agent identity key. Unlike the
    per-process HMAC, any third party with the identity registry
    can verify this without a shared secret; producing it requires
    possessing the private key, which is the point. Signing alone
    does not prove the gate produced the verdict -- a granted
    signer can sign a hand-made verdict object. ReceiptLedger is
    where that distinction is enforced: gate HMAC + identity
    signature records as identity-grade, identity signature alone
    is refused unless the ledger explicitly allows signer-minted
    verdicts, and then it is labelled signer-minted."""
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
