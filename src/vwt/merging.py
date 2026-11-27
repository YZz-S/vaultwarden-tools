"""Field-level merging of two items that describe the same vault entry."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Optional

from .model import (
    LOGIN,
    canonical_uri,
    display_name,
    item_type,
    item_uri_entries,
    normalize_text,
    parse_datetime,
)

CARD_SECRET_KEYS = {"number", "code", "pin"}
IDENTITY_SECRET_KEYS = {"ssn", "passportNumber", "licenseNumber"}


@dataclass
class Conflict:
    """A scalar field where two versions disagree."""

    item: str
    field: str
    chosen: Any
    alternatives: list[Any] = field(default_factory=list)
    secret: bool = False

    def signature(self) -> tuple:
        return (self.item, self.field)


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _field_key(field: dict) -> tuple:
    return (normalize_text(field.get("name")), _as_int(field.get("type")))


def _merge_uris(winner: dict, loser: dict) -> list[dict]:
    result: list[dict] = []
    seen: set[str] = set()
    for source in (winner, loser):
        for entry in item_uri_entries(source):
            # Dedupe on the full canonical URI, not the site identity: two
            # paths on the same host are distinct stored URLs.
            key = canonical_uri(entry.get("uri"))
            if key and key not in seen:
                seen.add(key)
                result.append(entry)
    return result


def _pick_date(first: Any, second: Any, newest: bool) -> Optional[str]:
    first_dt = parse_datetime(first)
    second_dt = parse_datetime(second)
    if first_dt and second_dt:
        return first if (first_dt >= second_dt) == newest else second
    return first or second


def merge_item_pair(winner: dict, loser: dict) -> tuple[dict, list[Conflict]]:
    """Merge two items that describe the same entry.

    ``winner`` supplies scalar values; ``loser`` fills blanks and contributes
    additive data (URIs, custom fields). Disagreements are returned as
    conflicts instead of being silently dropped. The result never carries a
    ``deletedDate``; trash state is decided by the caller.
    """
    merged = copy.deepcopy(winner)
    conflicts: list[Conflict] = []
    label = display_name(winner)

    if not merged.get("name") and loser.get("name"):
        merged["name"] = loser["name"]

    winner_notes = str(winner.get("notes") or "").strip()
    loser_notes = str(loser.get("notes") or "").strip()
    if loser_notes and not winner_notes:
        merged["notes"] = loser.get("notes")
    elif loser_notes and winner_notes and loser_notes != winner_notes:
        if winner_notes in loser_notes:
            merged["notes"] = loser.get("notes")
        elif loser_notes in winner_notes:
            pass
        else:
            conflicts.append(
                Conflict(label, "notes", winner.get("notes"), [loser.get("notes")], secret=True)
            )

    merged["favorite"] = bool(winner.get("favorite")) or bool(loser.get("favorite"))
    merged["reprompt"] = max(_as_int(winner.get("reprompt")), _as_int(loser.get("reprompt")))

    if not merged.get("folderId") and loser.get("folderId"):
        merged["folderId"] = loser["folderId"]

    if item_type(winner) == LOGIN or item_type(loser) == LOGIN:
        winner_login = winner.get("login") if isinstance(winner.get("login"), dict) else {}
        loser_login = loser.get("login") if isinstance(loser.get("login"), dict) else {}
        login = copy.deepcopy(winner_login)
        uris = _merge_uris(winner, loser)
        if uris or "uris" in login:
            login["uris"] = uris
        for key in ("username", "password", "totp"):
            winner_value = login.get(key)
            loser_value = loser_login.get(key)
            if _blank(winner_value) and not _blank(loser_value):
                login[key] = loser_value
                if key == "password" and loser_login.get("passwordRevisionDate"):
                    login["passwordRevisionDate"] = loser_login["passwordRevisionDate"]
            elif (
                not _blank(winner_value)
                and not _blank(loser_value)
                and winner_value != loser_value
            ):
                conflicts.append(
                    Conflict(
                        label,
                        f"login.{key}",
                        winner_value,
                        [loser_value],
                        secret=key in ("password", "totp"),
                    )
                )
        for key, value in loser_login.items():
            if key not in login and not _blank(value):
                login[key] = value
        if login or item_type(winner) == LOGIN:
            merged["login"] = login

    winner_fields = [f for f in (winner.get("fields") or []) if isinstance(f, dict)]
    loser_fields = [f for f in (loser.get("fields") or []) if isinstance(f, dict)]
    if winner_fields or loser_fields:
        fields = copy.deepcopy(winner_fields)
        index = {_field_key(field): field for field in fields}
        for field in loser_fields:
            key = _field_key(field)
            existing = index.get(key)
            if existing is None:
                fields.append(copy.deepcopy(field))
                index[key] = fields[-1]
                continue
            current = existing.get("value")
            incoming = field.get("value")
            if _blank(current) and not _blank(incoming):
                existing["value"] = incoming
            elif not _blank(current) and not _blank(incoming) and current != incoming:
                conflicts.append(
                    Conflict(
                        label,
                        f"字段「{existing.get('name') or ''}」",
                        current,
                        [incoming],
                        secret=_as_int(existing.get("type")) == 1,
                    )
                )
        if fields:
            merged["fields"] = fields
        elif "fields" in merged:
            merged["fields"] = []

    for section in ("card", "identity"):
        winner_section = winner.get(section)
        loser_section = loser.get(section)
        if not isinstance(winner_section, dict) and isinstance(loser_section, dict):
            merged[section] = copy.deepcopy(loser_section)
            continue
        if not isinstance(winner_section, dict) or not isinstance(loser_section, dict):
            continue
        section_copy = copy.deepcopy(winner_section)
        secret_keys = CARD_SECRET_KEYS if section == "card" else IDENTITY_SECRET_KEYS
        for key, value in loser_section.items():
            if key not in section_copy or _blank(section_copy.get(key)):
                if not _blank(value):
                    section_copy[key] = value
            elif not _blank(value) and section_copy.get(key) != value:
                conflicts.append(
                    Conflict(
                        label,
                        f"{section}.{key}",
                        section_copy.get(key),
                        [value],
                        secret=key in secret_keys,
                    )
                )
        merged[section] = section_copy

    creation = _pick_date(winner.get("creationDate"), loser.get("creationDate"), newest=False)
    if creation:
        merged["creationDate"] = creation
    revision = _pick_date(winner.get("revisionDate"), loser.get("revisionDate"), newest=True)
    if revision:
        merged["revisionDate"] = revision

    merged.pop("deletedDate", None)
    return merged, conflicts
