"""API-key authentication. Keys are shown once and stored only as SHA-256 hashes."""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass

from .db import Database


@dataclass(frozen=True)
class Principal:
    user_id: str
    role: str = "user"  # user | admin

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class AuthStore:
    def __init__(self, db: Database):
        self.db = db

    def create_key(self, user_id: str, role: str = "user", key: str | None = None) -> str:
        if role not in ("user", "admin"):
            raise ValueError("role must be 'user' or 'admin'")
        key = key or "ss_" + secrets.token_hex(24)
        self.db.execute(
            "INSERT OR REPLACE INTO api_keys(key_hash,user_id,role,created_at,revoked) VALUES(?,?,?,?,0)",
            (_hash(key), user_id, role, time.time()),
        )
        return key

    def verify(self, key: str) -> Principal | None:
        rows = self.db.query("SELECT user_id, role FROM api_keys WHERE key_hash=? AND revoked=0", (_hash(key),))
        return Principal(rows[0]["user_id"], rows[0]["role"]) if rows else None

    def revoke_user(self, user_id: str) -> int:
        return self.db.execute("UPDATE api_keys SET revoked=1 WHERE user_id=?", (user_id,)).rowcount
