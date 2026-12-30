"""Persistence for the id-swap probe's object references (the ``authz_objects`` table).

One row per object a test account owns. Like the auth and plan layers, the probe builds its view
from the DB, so a run is never stale."""

from __future__ import annotations

from ..models.authz import ObjectRef
from .base import BaseRepository


class ObjectRepository(BaseRepository):
    table_name = "authz_objects"

    def upsert(self, obj: ObjectRef) -> None:
        self.db["authz_objects"].upsert({
            "id": obj.id,
            "target_id": obj.target_id,
            "owner": obj.owner,
            "url": obj.url,
            "label": obj.label,
            "method": obj.method,
            "discovered": int(obj.discovered),
        }, pk="id")

    def for_target(self, target_id: str) -> list[ObjectRef]:
        return [self._to_obj(dict(r))
                for r in self.db["authz_objects"].rows_where("target_id = ?", [target_id])]

    def owners(self, target_id: str) -> list[str]:
        """Distinct owner accounts with at least one object, in a stable order."""
        return sorted({o.owner for o in self.for_target(target_id)})

    def remove(self, target_id: str, owner: str | None = None, url: str | None = None) -> int:
        clause, params = "target_id = ?", [target_id]
        if owner is not None:
            clause += " AND owner = ?"
            params.append(owner)
        if url is not None:
            clause += " AND url = ?"
            params.append(url)
        before = self.db["authz_objects"].count_where(clause, params)
        self.db["authz_objects"].delete_where(clause, params)
        return before

    def _to_obj(self, row: dict) -> ObjectRef:
        return ObjectRef(
            id=row["id"], target_id=row["target_id"], owner=row["owner"], url=row["url"],
            label=row.get("label") or "", method=row.get("method") or "GET",
            discovered=bool(row.get("discovered")),
        )
