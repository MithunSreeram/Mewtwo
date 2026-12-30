"""Persistence for auth profiles (the login recipes). One JSON blob per profile, like the plan layer
keeps objectives — the model grows new fields without a schema migration each time."""

from __future__ import annotations

from ..models.auth import AuthProfile
from .base import BaseRepository


class AuthProfileRepository(BaseRepository):
    table_name = "auth_profiles"

    def upsert(self, profile: AuthProfile) -> None:
        self.db["auth_profiles"].upsert({
            "id": profile.id,
            "target_id": profile.target_id,
            "name": profile.name,
            "profile_json": profile.model_dump_json(),
        }, pk="id")

    def for_target(self, target_id: str) -> list[AuthProfile]:
        rows = self.db["auth_profiles"].rows_where("target_id = ?", [target_id])
        return [AuthProfile.model_validate_json(r["profile_json"]) for r in rows]

    def get_by_name(self, target_id: str, name: str) -> AuthProfile | None:
        rows = list(self.db["auth_profiles"].rows_where(
            "target_id = ? AND name = ?", [target_id, name]
        ))
        if not rows:
            return None
        return AuthProfile.model_validate_json(rows[0]["profile_json"])

    def remove(self, target_id: str, name: str) -> None:
        self.db["auth_profiles"].delete_where("target_id = ? AND name = ?", [target_id, name])
