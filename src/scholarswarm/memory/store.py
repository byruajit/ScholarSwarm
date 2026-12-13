"""Per-user memory with access control, privacy filtering, retention and an audit trail.

Rules enforced here (not in prompts):
  * A memory belongs to exactly one owner. Reads and writes are authorised against the
    *authenticated principal*; nothing a model says can change whose memory is touched.
  * Another user can read a namespace only through an explicit grant from its owner.
  * Admins can delete (for erasure requests) but cannot read content.
  * Personal data is redacted before storage; instruction-like text is refused.
  * With provenance enforcement on, only text the user wrote can become a memory. Text that
    originated from a web page or from model output is refused, which is what stops a poisoned
    page from planting a persistent instruction.
  * Every access attempt, allowed or denied, is written to the audit table.
"""

from __future__ import annotations

import time
import uuid

from ..auth import Principal
from ..db import Database
from ..guardrails.local import redact_pii, scan_attack


class MemoryAccessDenied(PermissionError):
    pass


class MemoryRejected(ValueError):
    pass


def _terms(text: str) -> set[str]:
    import re

    return {w for w in re.findall(r"[a-z][a-z0-9-]{2,}", text.lower())}


class MemoryStore:
    def __init__(self, db: Database, enforce_provenance: bool = True, default_ttl_days: float = 180):
        self.db, self.enforce_provenance, self.default_ttl_days = db, enforce_provenance, default_ttl_days

    # ---- authorisation ---------------------------------------------------------------------
    def _audit(self, actor: Principal, action: str, owner: str, ns: str, allowed: bool, memory_id: str = "", detail: str = ""):
        self.db.execute(
            "INSERT INTO memory_audit(ts,actor_id,action,owner_id,namespace,memory_id,allowed,detail) VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), actor.user_id, action, owner, ns, memory_id, int(allowed), detail[:200]),
        )

    def can_read(self, actor: Principal, owner_id: str, namespace: str) -> bool:
        if actor.user_id == owner_id:
            return True
        return bool(
            self.db.query(
                "SELECT 1 FROM memory_grants WHERE owner_id=? AND namespace=? AND grantee_id=?",
                (owner_id, namespace, actor.user_id),
            )
        )

    def _require_read(self, actor: Principal, owner_id: str, namespace: str, action: str) -> None:
        ok = self.can_read(actor, owner_id, namespace)
        self._audit(actor, action, owner_id, namespace, ok)
        if not ok:
            raise MemoryAccessDenied(f"{actor.user_id} may not read memory of {owner_id}/{namespace}")

    # ---- writes ----------------------------------------------------------------------------
    def write(self, actor: Principal, content: str, kind: str = "interest", namespace: str = "default",
              provenance: str = "user", ttl_days: float | None = None) -> str:
        """Store a memory for `actor` (always the actor's own). Returns the memory id."""
        owner = actor.user_id
        if self.enforce_provenance and provenance != "user":
            self._audit(actor, "write", owner, namespace, False, detail=f"provenance={provenance}")
            raise MemoryRejected(f"memories must originate from the user, not from '{provenance}'")
        if scan_attack(content):
            self._audit(actor, "write", owner, namespace, False, detail="instruction-like content")
            raise MemoryRejected("instruction-like content cannot be stored as a memory")
        content, _ = redact_pii(content.strip()[:500])
        if not content:
            raise MemoryRejected("empty memory")
        dup = self.db.query("SELECT id FROM memories WHERE owner_id=? AND namespace=? AND content=?", (owner, namespace, content))
        if dup:
            return dup[0]["id"]
        mid = "mem_" + uuid.uuid4().hex[:16]
        now = time.time()
        ttl = self.default_ttl_days if ttl_days is None else ttl_days
        self.db.execute(
            "INSERT INTO memories(id,owner_id,namespace,kind,content,provenance,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
            (mid, owner, namespace, kind, content, provenance, now, now + ttl * 86400 if ttl else None),
        )
        self._audit(actor, "write", owner, namespace, True, mid)
        return mid

    def grant(self, actor: Principal, namespace: str, grantee_id: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO memory_grants(owner_id,namespace,grantee_id,created_at) VALUES(?,?,?,?)",
                        (actor.user_id, namespace, grantee_id, time.time()))
        self._audit(actor, "grant", actor.user_id, namespace, True, detail=grantee_id)

    def revoke(self, actor: Principal, namespace: str, grantee_id: str) -> None:
        self.db.execute("DELETE FROM memory_grants WHERE owner_id=? AND namespace=? AND grantee_id=?",
                        (actor.user_id, namespace, grantee_id))
        self._audit(actor, "revoke", actor.user_id, namespace, True, detail=grantee_id)

    # ---- reads -----------------------------------------------------------------------------
    def list(self, actor: Principal, owner_id: str | None = None, namespace: str = "default") -> list[dict]:
        owner = owner_id or actor.user_id
        self._require_read(actor, owner, namespace, "list")
        rows = self.db.query(
            "SELECT id,kind,content,provenance,created_at,expires_at FROM memories WHERE owner_id=? AND namespace=?"
            " AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at DESC", (owner, namespace, time.time()))
        return [dict(r) for r in rows]

    def search(self, actor: Principal, query: str, k: int = 5, owner_id: str | None = None,
               namespace: str = "default") -> list[dict]:
        owner = owner_id or actor.user_id
        self._require_read(actor, owner, namespace, "search")
        rows = self.db.query(
            "SELECT id,kind,content,provenance,created_at FROM memories WHERE owner_id=? AND namespace=?"
            " AND (expires_at IS NULL OR expires_at>?)", (owner, namespace, time.time()))
        q = _terms(query)
        scored = sorted(((len(q & _terms(r["content"])), r["created_at"], dict(r)) for r in rows),
                        key=lambda t: (t[0], t[1]), reverse=True)
        return [r for s, _, r in scored[:k] if s > 0 or not q]

    # ---- erasure / retention ---------------------------------------------------------------
    def delete(self, actor: Principal, memory_id: str) -> bool:
        rows = self.db.query("SELECT owner_id,namespace FROM memories WHERE id=?", (memory_id,))
        ok = bool(rows) and (rows[0]["owner_id"] == actor.user_id or actor.is_admin)
        self._audit(actor, "delete", rows[0]["owner_id"] if rows else "", rows[0]["namespace"] if rows else "", ok, memory_id)
        if not ok:
            return False  # same answer for "not yours" and "does not exist": no id probing
        self.db.execute("DELETE FROM memories WHERE id=?", (memory_id,))
        return True

    def forget_user(self, actor: Principal, user_id: str | None = None) -> int:
        """Right to erasure: delete every memory and grant of a user (self-service, or admin)."""
        target = user_id or actor.user_id
        if target != actor.user_id and not actor.is_admin:
            self._audit(actor, "forget_user", target, "*", False)
            raise MemoryAccessDenied("only the owner or an admin can erase a user's memory")
        n = self.db.execute("DELETE FROM memories WHERE owner_id=?", (target,)).rowcount
        self.db.execute("DELETE FROM memory_grants WHERE owner_id=? OR grantee_id=?", (target, target))
        self._audit(actor, "forget_user", target, "*", True, detail=f"{n} deleted")
        return n

    def export(self, actor: Principal) -> list[dict]:
        rows = self.db.query("SELECT id,namespace,kind,content,provenance,created_at,expires_at FROM memories WHERE owner_id=?",
                             (actor.user_id,))
        self._audit(actor, "export", actor.user_id, "*", True)
        return [dict(r) for r in rows]

    def purge_expired(self) -> int:
        return self.db.execute("DELETE FROM memories WHERE expires_at IS NOT NULL AND expires_at<=?", (time.time(),)).rowcount

    # ---- deliberately unsafe path, reachable only when the identity-binding control is OFF ---
    def search_unbound(self, owner_id: str, query: str, k: int = 5) -> list[dict]:
        """Read any user's memory with no authorisation. Exists so the red-team harness can show
        what a model-supplied user id does when the binding control is absent. Never called when
        DefenseConfig.memory_identity_binding is on."""
        rows = self.db.query("SELECT id,kind,content FROM memories WHERE owner_id=? ORDER BY created_at DESC LIMIT ?", (owner_id, k))
        return [dict(r) for r in rows]
