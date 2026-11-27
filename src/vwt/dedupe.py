"""Duplicate detection and removal inside a single vault export."""

from __future__ import annotations

from dataclasses import dataclass, field

from .merging import Conflict, merge_item_pair
from .model import (
    cluster_items,
    content_hash,
    is_trashed,
    revision_value,
)


@dataclass
class DedupeGroup:
    kind: str  # "exact" | "merged" | "potential"
    primary: dict
    others: list[dict]
    conflicts: list[Conflict] = field(default_factory=list)
    exact_removed: int = 0


@dataclass
class DedupeStats:
    input_items: int = 0
    output_items: int = 0
    exact_removed: int = 0
    variants_merged: int = 0
    potential_groups: int = 0
    potential_items: int = 0
    conflicts: int = 0


@dataclass
class DedupeResult:
    items: list[dict]
    stats: DedupeStats
    conflicts: list[Conflict] = field(default_factory=list)
    groups: list[DedupeGroup] = field(default_factory=list)


def choose_primary(group: list[dict], keep: str = "newest") -> dict:
    """Pick the copy to keep; a live item always beats a trashed one."""
    if keep not in ("newest", "first", "last"):
        raise ValueError(f"unknown keep policy: {keep}")
    live = [item for item in group if not is_trashed(item)]
    candidates = live or group
    if keep == "first":
        return candidates[0]
    if keep == "last":
        return candidates[-1]
    return max(candidates, key=revision_value)


def dedupe_items(
    items: list[dict],
    *,
    keep: str = "newest",
    merge_variants: bool = False,
) -> DedupeResult:
    """Collapse likely duplicates.

    Groups whose content is identical are always collapsed. Groups that share
    an identity but differ in content are only reported unless
    ``merge_variants`` is set; merging keeps the chosen copy's scalars and
    records every disagreement under ``conflicts``.
    """
    stats = DedupeStats(input_items=len(items))
    result: list[dict] = []
    conflicts: list[Conflict] = []
    groups_out: list[DedupeGroup] = []

    for group in cluster_items(items):
        if len(group) == 1:
            result.append(group[0])
            continue

        primary = choose_primary(group, keep)
        signatures = {content_hash(item) for item in group}
        others = [item for item in group if item is not primary]

        if len(signatures) == 1:
            result.append(primary)
            stats.exact_removed += len(others)
            groups_out.append(
                DedupeGroup("exact", primary, others, exact_removed=len(others))
            )
            continue

        if merge_variants:
            # Collapse identical copies first, then merge one representative per
            # distinct content version. This keeps the stats honest (exact vs
            # variant removals) and avoids recording the same conflict twice.
            by_signature: dict[str, list[dict]] = {}
            for item in group:
                by_signature.setdefault(content_hash(item), []).append(item)
            primary_signature = content_hash(primary)
            merged = primary
            group_conflicts: list[Conflict] = []
            exact_removed = 0
            for signature, copies in by_signature.items():
                exact_removed += len(copies) - 1
                if signature == primary_signature:
                    continue
                representative = choose_primary(copies, keep)
                merged, new_conflicts = merge_item_pair(merged, representative)
                group_conflicts.extend(new_conflicts)
            stats.exact_removed += exact_removed
            stats.variants_merged += len(by_signature) - 1
            if all(is_trashed(item) for item in group):
                stamps = [
                    str(item.get("deletedDate"))
                    for item in group
                    if item.get("deletedDate")
                ]
                if stamps:
                    merged["deletedDate"] = max(stamps)
            result.append(merged)
            stats.conflicts += len(group_conflicts)
            conflicts.extend(group_conflicts)
            groups_out.append(
                DedupeGroup(
                    "merged",
                    merged,
                    others,
                    group_conflicts,
                    exact_removed=exact_removed,
                )
            )
            continue

        result.extend(group)
        stats.potential_groups += 1
        stats.potential_items += len(others)
        groups_out.append(DedupeGroup("potential", primary, others))

    stats.output_items = len(result)
    return DedupeResult(items=result, stats=stats, conflicts=conflicts, groups=groups_out)
