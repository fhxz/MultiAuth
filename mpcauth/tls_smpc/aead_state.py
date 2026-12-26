"""Private per-node key registry and durable GCM nonce reservations.

The caller holds native_backend.node_lock throughout access. Keys never leave
this node. This is not protection against state rollback or deliberate resharing.
"""

from contextlib import contextmanager
import os
import sqlite3
import stat

from .contracts import hex_digest
from .errors import ConfigurationError, ContractError


@contextmanager
def database(root):
    path = root / "aead-private.sqlite3"
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_mode & 0o077:
            raise ConfigurationError("AEAD state must be a private regular file (0600)")
    else:
        os.close(fd)
    db = sqlite3.connect(str(path), timeout=5)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS keys (id TEXT PRIMARY KEY, cluster TEXT NOT NULL, "
                   "participant TEXT NOT NULL, purpose TEXT NOT NULL, share BLOB NOT NULL UNIQUE)")
        db.execute("CREATE TABLE IF NOT EXISTS used_nonces (key_id TEXT NOT NULL REFERENCES keys(id), "
                   "nonce BLOB NOT NULL, operation_id TEXT NOT NULL, PRIMARY KEY(key_id, nonce))")
        yield db
    finally:
        db.close()


def import_key(root, cluster, participant_id, key_id, share, purpose):
    hex_digest(key_id, "key_id")
    if type(share) is not bytes or len(share) != 16 or purpose not in ("gcm", "aes-block"):
        raise ContractError("key import requires a 16-byte local share and purpose gcm/aes-block")
    expected = (cluster.cluster_digest, participant_id, purpose, share)
    with database(root) as db, db:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute("SELECT cluster, participant, purpose, share FROM keys WHERE id=?", (key_id,)).fetchone()
        if existing is not None:
            if existing != expected:
                raise ContractError("key context already exists with another binding or share")
            return key_id
        try:
            db.execute("INSERT INTO keys VALUES (?, ?, ?, ?, ?)", (key_id,) + expected)
        except sqlite3.IntegrityError as exc:
            raise ContractError("this local key share is already registered; use its existing key context") from exc
    return key_id


def load_key(root, cluster, participant_id, key_id, purpose):
    with database(root) as db:
        value = db.execute("SELECT cluster, participant, purpose, share FROM keys WHERE id=?", (key_id,)).fetchone()
    if value is None or value[:3] != (cluster.cluster_digest, participant_id, purpose):
        raise ContractError("key context missing or cluster/participant/purpose differs")
    return bytes(value[3])


def reserve_nonce(root, key_id, nonce, operation_id):
    # Commit before starting MPC. Failure/cancellation never releases the nonce.
    if type(nonce) is not bytes or len(nonce) != 12:
        raise ContractError("invalid GCM nonce reservation")
    with database(root) as db, db:
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("INSERT INTO used_nonces VALUES (?, ?, ?)", (key_id, nonce, operation_id))
        except sqlite3.IntegrityError as exc:
            raise ContractError("GCM nonce already consumed or key context is missing") from exc


def discard_keys(root, key_ids):
    """Remove finished session key contexts; session consumption records remain."""
    with database(root) as db, db:
        db.execute("PRAGMA secure_delete=ON")
        for key_id in key_ids:
            hex_digest(key_id, "key_id")
            db.execute("DELETE FROM used_nonces WHERE key_id=?", (key_id,))
            db.execute("DELETE FROM keys WHERE id=?", (key_id,))
