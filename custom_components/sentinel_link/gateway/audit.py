"""Gateway audit log: every admin command, every Tez Support session and every Agent action (TEZ-640 P1-3).

Append-only JSON lines in the hub config's .storage, rotated by size (current file plus KEEP old ones).
A row names the actor, role, command and result, never message values (no service data, no template text,
no tokens). Pure Python: the caller decides when to flush (S3: one write per inbound frame cost nothing measurable).
"""
from __future__ import annotations

import json
import os
import time
from typing import Any

MAX_BYTES = 2 * 1024 * 1024
KEEP = 4
#: keys a row's `detail` may carry; anything else is dropped so a value can never slip in
DETAIL_KEYS = frozenset({"domain", "service", "n_targets", "target_domain", "event_type", "n_bad", "reason",
                         "webhook", "status", "ha_version", "remote", "client", "sealed", "bytes", "ms", "n",
                         "subscription", "allowlist"})


def row(*, actor_id: str | None, actor: str | None, role: str | None, kind: str, command: str, result: str,
        session: str | None = None, detail: dict[str, Any] | None = None, now: float | None = None) -> dict[str, Any]:
    r: dict[str, Any] = {"ts": round(time.time() if now is None else now, 3), "actor_id": actor_id, "actor": actor,
                         "role": role, "kind": kind, "command": command, "result": result}
    if session:
        r["session"] = session
    if detail:
        d = {k: v for k, v in detail.items()
             if k in DETAIL_KEYS and (v is None or isinstance(v, (str, int, float, bool)))}
        if d:
            r["detail"] = d
    return r


class AuditLog:
    def __init__(self, path: str, max_bytes: int = MAX_BYTES, keep: int = KEEP) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.keep = keep

    def write(self, rows: list[dict[str, Any]]) -> None:
        """Blocking: run it in the executor."""
        if not rows:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        # A broken character (half of a pair) can't be written as UTF-8 and would take all rows of this write with it. As a
        # JSON escape it can, and reads back the same.
        data = "".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n" for r in rows).encode("utf-8", "backslashreplace")
        try:
            size = os.path.getsize(self.path)
        except OSError:
            size = 0
        if size and size + len(data) > self.max_bytes:
            self._rotate()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "ab") as f:
            f.write(data)

    def _rotate(self) -> None:
        for i in range(self.keep, 0, -1):
            src = self.path if i == 1 else f"{self.path}.{i - 1}"
            dst = f"{self.path}.{i}"
            if os.path.exists(src):
                os.replace(src, dst)

    def read(self, limit: int = 200, kind: str | None = None, actor_id: str | None = None) -> list[dict[str, Any]]:
        """Newest first, across the current and rotated files. Blocking."""
        out: list[dict[str, Any]] = []
        files = [self.path] + [f"{self.path}.{i}" for i in range(1, self.keep + 1)]
        for p in files:
            try:
                with open(p, encoding="utf-8") as f:
                    lines = f.readlines()
            except OSError:
                continue
            for line in reversed(lines):
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if kind and r.get("kind") != kind:
                    continue
                if actor_id and r.get("actor_id") != actor_id:
                    continue
                out.append(r)
                if len(out) >= limit:
                    return out
        return out
