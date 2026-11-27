"""Matching and field-level comparison of two vault exports."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .model import (
    LOGIN,
    content_hash,
    describe_item,
    is_trashed,
    item_type,
    item_uris,
    loose_identity_key,
    normalize_text,
    normalized_uri_set,
    uris_compatible,
)


@dataclass
class FieldChange:
    field: str
    old: Any
    new: Any
    secret: bool = False
    kind: str = "value"  # "value" | "text" | "list"


@dataclass
class ItemPair:
    a: dict
    b: dict
    changes: list[FieldChange] = field(default_factory=list)

    @property
    def identical(self) -> bool:
        return not self.changes

    @property
    def label(self) -> str:
        return describe_item(self.b)


@dataclass
class MatchResult:
    pairs: list[tuple[dict, dict]]
    only_a: list[dict]
    only_b: list[dict]
    ambiguous_a: list[dict]
    ambiguous_b: list[dict]


@dataclass
class DiffResult:
    pairs: list[ItemPair]
    only_a: list[dict]
    only_b: list[dict]
    ambiguous_a: list[dict]
    ambiguous_b: list[dict]
    folder_names_a: dict[str, str]
    folder_names_b: dict[str, str]

    @property
    def changed(self) -> list[ItemPair]:
        return [pair for pair in self.pairs if pair.changes]

    @property
    def identical(self) -> list[ItemPair]:
        return [pair for pair in self.pairs if not pair.changes]


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def match_items(a_items: list[dict], b_items: list[dict]) -> MatchResult:
    """Match items across two vaults.

    Tiers: identical id, identical content, then name/username buckets split by
    URI compatibility. Anything that would require guessing is reported as
    ambiguous instead of being paired.
    """
    used_a = [False] * len(a_items)
    used_b = [False] * len(b_items)
    pairs: list[tuple[int, int]] = []

    b_by_id: dict[str, list[int]] = defaultdict(list)
    for index, item in enumerate(b_items):
        item_id = str(item.get("id") or "")
        if item_id:
            b_by_id[item_id].append(index)

    for index, item in enumerate(a_items):
        item_id = str(item.get("id") or "")
        if not item_id:
            continue
        candidates = [j for j in b_by_id.get(item_id, []) if not used_b[j]]
        if not candidates:
            continue
        signature = content_hash(item)
        candidates.sort(key=lambda j: (content_hash(b_items[j]) != signature, j))
        pick = candidates[0]
        used_a[index] = True
        used_b[pick] = True
        pairs.append((index, pick))

    a_buckets: dict[tuple, list[int]] = defaultdict(list)
    for index, item in enumerate(a_items):
        if not used_a[index]:
            a_buckets[loose_identity_key(item)].append(index)
    b_buckets: dict[tuple, list[int]] = defaultdict(list)
    for index, item in enumerate(b_items):
        if not used_b[index]:
            b_buckets[loose_identity_key(item)].append(index)

    only_a: list[int] = []
    only_b: list[int] = []
    ambiguous_a: list[int] = []
    ambiguous_b: list[int] = []

    for key, a_indexes in a_buckets.items():
        b_indexes = b_buckets.get(key, [])
        remaining_a = list(a_indexes)
        remaining_b = list(b_indexes)

        b_by_signature: dict[str, list[int]] = defaultdict(list)
        for index in remaining_b:
            b_by_signature[content_hash(b_items[index])].append(index)
        for index in list(remaining_a):
            signature = content_hash(a_items[index])
            pool = b_by_signature.get(signature)
            if pool:
                match_index = pool.pop(0)
                pairs.append((index, match_index))
                remaining_a.remove(index)
                remaining_b.remove(match_index)

        # Unique URI-compatible pairing. Loop until no more unambiguous pairs
        # can be removed from the bucket.
        changed = True
        while changed and remaining_a and remaining_b:
            changed = False
            for index in list(remaining_a):
                a_uris = normalized_uri_set(a_items[index])
                candidate_bs = [
                    j
                    for j in remaining_b
                    if uris_compatible(a_uris, normalized_uri_set(b_items[j]))
                ]
                if len(candidate_bs) != 1:
                    continue
                match_index = candidate_bs[0]
                b_uris = normalized_uri_set(b_items[match_index])
                candidate_as = [
                    i
                    for i in remaining_a
                    if uris_compatible(b_uris, normalized_uri_set(a_items[i]))
                ]
                if len(candidate_as) != 1:
                    continue
                pairs.append((index, match_index))
                remaining_a.remove(index)
                remaining_b.remove(match_index)
                changed = True
                break

        if remaining_a and remaining_b:
            ambiguous_a.extend(remaining_a)
            ambiguous_b.extend(remaining_b)
        else:
            only_a.extend(remaining_a)
            only_b.extend(remaining_b)

    for key, b_indexes in b_buckets.items():
        if key in a_buckets:
            continue
        only_b.extend(b_indexes)

    return MatchResult(
        pairs=[(a_items[i], b_items[j]) for i, j in sorted(pairs)],
        only_a=[a_items[i] for i in sorted(only_a)],
        only_b=[b_items[i] for i in sorted(only_b)],
        ambiguous_a=[a_items[i] for i in sorted(ambiguous_a)],
        ambiguous_b=[b_items[i] for i in sorted(ambiguous_b)],
    )


def _fields_map(item: dict) -> dict[tuple, dict]:
    result: dict[tuple, dict] = {}
    for custom_field in item.get("fields") or []:
        if not isinstance(custom_field, dict):
            continue
        result[
            (normalize_text(custom_field.get("name")), _as_int(custom_field.get("type")))
        ] = custom_field
    return result


def compare_items(
    a: dict,
    b: dict,
    folder_names_a: dict[str, str],
    folder_names_b: dict[str, str],
) -> list[FieldChange]:
    changes: list[FieldChange] = []

    def add(
        field_name: str,
        old: Any,
        new: Any,
        *,
        secret: bool = False,
        kind: str = "value",
    ) -> None:
        if old != new:
            changes.append(FieldChange(field_name, old, new, secret=secret, kind=kind))

    add("名称", a.get("name") or "", b.get("name") or "")
    add("类型", item_type(a), item_type(b))
    add("收藏", bool(a.get("favorite")), bool(b.get("favorite")))
    add("重新验证", _as_int(a.get("reprompt")), _as_int(b.get("reprompt")))
    add(
        "文件夹",
        folder_names_a.get(str(a.get("folderId") or ""), ""),
        folder_names_b.get(str(b.get("folderId") or ""), ""),
    )
    add("备注", a.get("notes") or "", b.get("notes") or "", secret=True, kind="text")
    add("回收站", is_trashed(a), is_trashed(b))

    if item_type(a) == LOGIN or item_type(b) == LOGIN:
        login_a = a.get("login") if isinstance(a.get("login"), dict) else {}
        login_b = b.get("login") if isinstance(b.get("login"), dict) else {}
        add("login.username", login_a.get("username") or "", login_b.get("username") or "")
        add(
            "login.password",
            login_a.get("password") or "",
            login_b.get("password") or "",
            secret=True,
        )
        add("login.totp", login_a.get("totp") or "", login_b.get("totp") or "", secret=True)
        uris_a = sorted(item_uris(a))
        uris_b = sorted(item_uris(b))
        if uris_a != uris_b:
            changes.append(FieldChange("login.uris", uris_a, uris_b, kind="list"))

    fields_a = _fields_map(a)
    fields_b = _fields_map(b)
    for key in sorted(set(fields_a) | set(fields_b), key=lambda item: (item[0], item[1])):
        old_field = fields_a.get(key)
        new_field = fields_b.get(key)
        representative = new_field or old_field
        assert representative is not None
        display = str(representative.get("name") or key[0] or "(未命名)")
        old_value = old_field.get("value") if old_field else None
        new_value = new_field.get("value") if new_field else None
        if old_value != new_value or (old_field is None) != (new_field is None):
            changes.append(
                FieldChange(
                    f"字段「{display}」",
                    old_value,
                    new_value,
                    secret=_as_int(representative.get("type")) == 1,
                )
            )

    secret_sections = (
        ("card", {"number", "code", "pin"}),
        ("identity", {"ssn", "passportNumber", "licenseNumber"}),
    )
    for section, secret_keys in secret_sections:
        section_a = a.get(section) if isinstance(a.get(section), dict) else {}
        section_b = b.get(section) if isinstance(b.get(section), dict) else {}
        for key in sorted(set(section_a) | set(section_b)):
            if key == "id":
                continue
            old_value = section_a.get(key)
            new_value = section_b.get(key)
            if old_value != new_value:
                changes.append(
                    FieldChange(
                        f"{section}.{key}",
                        old_value,
                        new_value,
                        secret=key in secret_keys,
                    )
                )
    return changes


def diff_vaults(a, b) -> DiffResult:
    folder_names_a = {
        str(folder.get("id")): str(folder.get("name") or "") for folder in a.folders
    }
    folder_names_b = {
        str(folder.get("id")): str(folder.get("name") or "") for folder in b.folders
    }
    match = match_items(a.items, b.items)
    pairs = [
        ItemPair(a_item, b_item, compare_items(a_item, b_item, folder_names_a, folder_names_b))
        for a_item, b_item in match.pairs
    ]
    return DiffResult(
        pairs=pairs,
        only_a=match.only_a,
        only_b=match.only_b,
        ambiguous_a=match.ambiguous_a,
        ambiguous_b=match.ambiguous_b,
        folder_names_a=folder_names_a,
        folder_names_b=folder_names_b,
    )
