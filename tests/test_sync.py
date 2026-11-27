from __future__ import annotations

from vwt.sync import sync_vaults
from vwt.vault import Vault

from .factories import login_item


def test_sync_unions_both_sides_and_prefers_newest():
    a_item = login_item(
        "GitHub",
        "me",
        "old",
        ["https://github.com"],
        id="a-id",
        revision="2024-01-01T00:00:00.000Z",
    )
    b_item = login_item(
        "GitHub",
        "me",
        "new",
        ["https://github.com"],
        id="b-id",
        revision="2025-01-01T00:00:00.000Z",
    )
    only_a = login_item("Bank", "me", "pw", ["https://bank.example.com"])
    only_b = login_item("AWS", "me", "pw", ["https://aws.example.com"])

    result = sync_vaults(Vault([a_item, only_a]), Vault([b_item, only_b]))
    names = {item["name"] for item in result.items}
    assert names == {"GitHub", "Bank", "AWS"}
    github = next(item for item in result.items if item["name"] == "GitHub")
    assert github["login"]["password"] == "new"
    assert result.stats.matched == 1
    assert result.stats.only_a == 1
    assert result.stats.only_b == 1
    assert result.stats.conflicts == 1


def test_prefer_a_and_b_override_timestamps():
    a_item = login_item(
        "Site", "me", "a-pw", ["https://site.example.com"], revision="2024-01-01T00:00:00.000Z"
    )
    b_item = login_item(
        "Site", "me", "b-pw", ["https://site.example.com"], revision="2025-01-01T00:00:00.000Z"
    )
    by_a = sync_vaults(Vault([a_item]), Vault([b_item]), prefer="a")
    by_b = sync_vaults(Vault([a_item]), Vault([b_item]), prefer="b")
    assert by_a.items[0]["login"]["password"] == "a-pw"
    assert by_b.items[0]["login"]["password"] == "b-pw"


def test_folders_are_unified_by_name():
    a_item = login_item("Site", "me", "pw", folder_id="folder-a")
    b_item = login_item("Other", "me", "pw", folder_id="folder-b")
    result = sync_vaults(
        Vault([a_item], [{"id": "folder-a", "name": "Work"}]),
        Vault([b_item], [{"id": "folder-b", "name": "Work"}]),
    )
    assert len(result.folders) == 1
    folder_id = result.folders[0]["id"]
    assert all(item["folderId"] == folder_id for item in result.items)


def test_trashed_only_item_is_dropped_unless_requested():
    trashed = login_item(
        "Old",
        "me",
        "pw",
        deleted="2025-01-01T00:00:00.000Z",
    )
    dropped = sync_vaults(Vault([trashed]), Vault([]))
    kept = sync_vaults(Vault([trashed]), Vault([]), keep_trash=True)
    assert dropped.stats.output_items == 0
    assert dropped.stats.dropped_trash == 1
    assert kept.stats.output_items == 1
    assert "deletedDate" in kept.items[0]


def test_trash_conflict_keep_live_by_default():
    live = login_item(
        "Site", "me", "live-pw", ["https://site.example.com"], revision="2024-01-01T00:00:00.000Z"
    )
    trashed = login_item(
        "Site",
        "me",
        "trashed-pw",
        ["https://site.example.com"],
        revision="2025-01-01T00:00:00.000Z",
        deleted="2025-02-01T00:00:00.000Z",
    )
    result = sync_vaults(Vault([live]), Vault([trashed]))
    assert result.stats.output_items == 1
    assert "deletedDate" not in result.items[0]
    assert result.items[0]["login"]["password"] == "trashed-pw"


def test_trash_conflict_honor_keeps_trash_marker():
    live = login_item("Site", "me", "live-pw", ["https://site.example.com"])
    trashed = login_item(
        "Site",
        "me",
        "trashed-pw",
        ["https://site.example.com"],
        deleted="2025-02-01T00:00:00.000Z",
    )
    result = sync_vaults(
        Vault([live]),
        Vault([trashed]),
        trash_policy="honor",
        keep_trash=True,
    )
    assert result.stats.output_items == 1
    assert result.items[0]["deletedDate"] == "2025-02-01T00:00:00.000Z"


def test_output_dedupes_exact_duplicates():
    first = login_item("Site", "me", "pw", ["https://site.example.com"])
    duplicate = login_item("Site", "me", "pw", ["https://site.example.com"])
    result = sync_vaults(Vault([first, duplicate]), Vault([]))
    assert result.stats.output_items == 1
    assert result.stats.dedupe_removed == 1


def test_no_dedupe_flag_keeps_duplicates():
    first = login_item("Site", "me", "pw")
    duplicate = login_item("Site", "me", "pw")
    result = sync_vaults(Vault([first, duplicate]), Vault([]), dedupe_output=False)
    assert result.stats.output_items == 2
    assert result.stats.dedupe_removed == 0


def test_colliding_ids_with_different_content_are_regenerated():
    first = login_item("First", "me", "pw", id="same-id")
    second = login_item("Second", "me", "pw", id="same-id")
    result = sync_vaults(Vault([first, second]), Vault([]), dedupe_output=False)
    assert len(result.items) == 2
    assert result.items[0]["id"] != result.items[1]["id"]


def test_output_reports_remaining_variants():
    old = login_item("Site", "me", "old", ["https://site.example.com"])
    new = login_item("Site", "me", "new", ["https://site.example.com"])
    result = sync_vaults(Vault([old, new]), Vault([]))
    assert result.stats.output_items == 2
    assert result.stats.potential_groups == 1
    assert result.stats.potential_items == 1


def test_output_items_have_unique_ids():
    a_item = login_item("A", "me", "pw")
    b_item = login_item("B", "me", "pw")
    result = sync_vaults(Vault([a_item]), Vault([b_item]))
    ids = [item["id"] for item in result.items]
    assert len(ids) == len(set(ids))
