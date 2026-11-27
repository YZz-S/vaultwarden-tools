"""Two-way merge of two vault exports into one importable file."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field

from .dedupe import dedupe_items
from .diff import match_items
from .merging import Conflict, merge_item_pair
from .model import (
    content_hash,
    is_trashed,
    normalize_text,
    revision_value,
    stable_id,
)
from .vault import Vault


@dataclass
class SyncStats:
    a_items: int = 0
    b_items: int = 0
    matched: int = 0
    identical: int = 0
    changed: int = 0
    only_a: int = 0
    only_b: int = 0
    ambiguous: int = 0
    dropped_trash: int = 0
    dedupe_removed: int = 0
    potential_groups: int = 0
    potential_items: int = 0
    conflicts: int = 0
    output_items: int = 0


@dataclass
class SyncResult:
    items: list[dict]
    folders: list[dict]
    stats: SyncStats
    conflicts: list[Conflict] = field(default_factory=list)
    only_a: list[dict] = field(default_factory=list)
    only_b: list[dict] = field(default_factory=list)
    ambiguous: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _merge_folders(
    a_folders: list[dict], b_folders: list[dict]
) -> tuple[list[dict], dict[str, str], dict[str, str]]:
    folders: list[dict] = []
    mapping_a: dict[str, str] = {}
    mapping_b: dict[str, str] = {}
    by_name: dict[str, str] = {}

    def register(source_folders: list[dict], mapping: dict[str, str]) -> None:
        for folder in source_folders:
            name = str(folder.get("name") or "").strip()
            folder_id = str(folder.get("id") or "")
            if not name:
                continue
            normalized = normalize_text(name)
            if normalized in by_name:
                if folder_id:
                    mapping[folder_id] = by_name[normalized]
                continue
            new_id = stable_id("folder:" + normalized)
            by_name[normalized] = new_id
            if folder_id:
                mapping[folder_id] = new_id
            entry = {"id": new_id, "name": name}
            if folder.get("revisionDate"):
                entry["revisionDate"] = folder["revisionDate"]
            folders.append(entry)

    register(a_folders, mapping_a)
    register(b_folders, mapping_b)
    return folders, mapping_a, mapping_b


def _remap_folder(item: dict, mapping: dict[str, str]) -> dict:
    result = copy.deepcopy(item)
    folder_id = str(result.get("folderId") or "")
    if folder_id and folder_id in mapping:
        result["folderId"] = mapping[folder_id]
    return result


def _choose(a_item: dict, b_item: dict, prefer: str) -> tuple[dict, dict]:
    if prefer == "a":
        return a_item, b_item
    if prefer == "b":
        return b_item, a_item
    return (b_item, a_item) if revision_value(b_item) > revision_value(a_item) else (a_item, b_item)


def _ensure_unique_ids(items: list[dict]) -> None:
    seen: dict[str, str] = {}
    for item in items:
        signature = content_hash(item)
        item_id = str(item.get("id") or "")
        if not item_id:
            item["id"] = stable_id(signature)
            seen[item["id"]] = signature
        elif item_id in seen and seen[item_id] != signature:
            item["id"] = stable_id(signature)
            seen[item["id"]] = signature
        else:
            seen[item_id] = signature


def sync_vaults(
    a: Vault,
    b: Vault,
    *,
    prefer: str = "newest",
    merge_variants: bool = False,
    keep_trash: bool = False,
    trash_policy: str = "keep-live",
    dedupe_output: bool = True,
) -> SyncResult:
    """Merge two vaults.

    Conflicts never drop data silently: the chosen value stays in the item and
    the other value is returned in ``conflicts``. Trashed items are excluded
    from the output by default because importing a trashed item into
    Vaultwarden recreates it as a live item.
    """
    if prefer not in ("a", "b", "newest"):
        raise ValueError(f"unknown prefer policy: {prefer}")
    if trash_policy not in ("keep-live", "honor"):
        raise ValueError(f"unknown trash policy: {trash_policy}")

    folders, mapping_a, mapping_b = _merge_folders(a.folders, b.folders)
    a_items = [_remap_folder(item, mapping_a) for item in a.items]
    b_items = [_remap_folder(item, mapping_b) for item in b.items]
    match = match_items(a_items, b_items)

    stats = SyncStats(a_items=len(a.items), b_items=len(b.items))
    conflicts: list[Conflict] = []
    items: list[dict] = []
    only_a_out: list[dict] = []
    only_b_out: list[dict] = []
    ambiguous_out: list[dict] = []

    for a_item, b_item in match.pairs:
        stats.matched += 1
        winner, loser = _choose(a_item, b_item, prefer)
        merged, pair_conflicts = merge_item_pair(winner, loser)
        if content_hash(a_item) == content_hash(b_item):
            stats.identical += 1
        else:
            stats.changed += 1

        a_trashed = is_trashed(a_item)
        b_trashed = is_trashed(b_item)
        if a_trashed and b_trashed:
            stamps = [
                str(item.get("deletedDate"))
                for item in (a_item, b_item)
                if item.get("deletedDate")
            ]
            if stamps:
                merged["deletedDate"] = max(stamps)
        elif trash_policy == "honor" and (a_trashed or b_trashed):
            trashed_item = a_item if a_trashed else b_item
            merged["deletedDate"] = trashed_item.get("deletedDate")
        else:
            merged.pop("deletedDate", None)

        if merged.get("deletedDate") and not keep_trash:
            stats.dropped_trash += 1
            continue
        items.append(merged)
        conflicts.extend(pair_conflicts)
        stats.conflicts += len(pair_conflicts)

    for item in match.only_a:
        stats.only_a += 1
        if is_trashed(item) and not keep_trash:
            stats.dropped_trash += 1
            continue
        items.append(copy.deepcopy(item))
        only_a_out.append(item)

    for item in match.only_b:
        stats.only_b += 1
        if is_trashed(item) and not keep_trash:
            stats.dropped_trash += 1
            continue
        items.append(copy.deepcopy(item))
        only_b_out.append(item)

    for item in match.ambiguous_a + match.ambiguous_b:
        stats.ambiguous += 1
        if is_trashed(item) and not keep_trash:
            stats.dropped_trash += 1
            continue
        items.append(copy.deepcopy(item))
        ambiguous_out.append(item)

    if dedupe_output:
        dedupe_result = dedupe_items(items, keep="newest", merge_variants=merge_variants)
        items = dedupe_result.items
        stats.dedupe_removed = (
            dedupe_result.stats.exact_removed + dedupe_result.stats.variants_merged
        )
        stats.potential_groups = dedupe_result.stats.potential_groups
        stats.potential_items = dedupe_result.stats.potential_items
        stats.conflicts += len(dedupe_result.conflicts)
        conflicts.extend(dedupe_result.conflicts)

    _ensure_unique_ids(items)
    stats.output_items = len(items)

    warnings = list(a.warnings) + list(b.warnings)
    return SyncResult(
        items=items,
        folders=folders,
        stats=stats,
        conflicts=conflicts,
        only_a=only_a_out,
        only_b=only_b_out,
        ambiguous=ambiguous_out,
        warnings=warnings,
    )
