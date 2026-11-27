from __future__ import annotations

from vwt.dedupe import dedupe_items

from .factories import login_item, note_item


def test_exact_duplicate_is_removed_and_newest_kept():
    old = login_item("GitHub", "me", "pw", ["https://github.com"], revision="2024-01-01T00:00:00.000Z")
    new = login_item("GitHub", "me", "pw", ["https://github.com"], revision="2024-06-01T00:00:00.000Z")
    result = dedupe_items([old, new])
    assert len(result.items) == 1
    assert result.items[0]["revisionDate"] == "2024-06-01T00:00:00.000Z"
    assert result.stats.exact_removed == 1
    assert result.stats.potential_groups == 0
    assert result.groups[0].kind == "exact"


def test_live_item_beats_trashed_duplicate():
    live = login_item(
        "GitHub", "me", "pw", ["https://github.com"], revision="2024-01-01T00:00:00.000Z"
    )
    trashed = login_item(
        "GitHub",
        "me",
        "pw",
        ["https://github.com"],
        revision="2025-01-01T00:00:00.000Z",
        deleted="2025-02-01T00:00:00.000Z",
    )
    result = dedupe_items([trashed, live])
    assert len(result.items) == 1
    assert "deletedDate" not in result.items[0]


def test_variants_are_kept_and_reported_by_default():
    old = login_item("GitHub", "me", "old", ["https://github.com"])
    new = login_item("GitHub", "me", "new", ["https://github.com"])
    result = dedupe_items([old, new])
    assert len(result.items) == 2
    assert result.stats.potential_groups == 1
    assert result.stats.potential_items == 1
    assert result.stats.exact_removed == 0
    assert result.groups[0].kind == "potential"


def test_merge_variants_keeps_newest_password_and_records_conflict():
    old = login_item(
        "GitHub",
        "me",
        "old",
        ["https://github.com"],
        revision="2024-01-01T00:00:00.000Z",
    )
    new = login_item(
        "GitHub",
        "me",
        "new",
        ["https://github.com"],
        revision="2025-01-01T00:00:00.000Z",
        notes="2FA enabled",
    )
    result = dedupe_items([old, new], merge_variants=True)
    assert len(result.items) == 1
    merged = result.items[0]
    assert merged["login"]["password"] == "new"
    assert merged["notes"] == "2FA enabled"
    assert result.stats.variants_merged == 1
    assert any(conflict.field == "login.password" for conflict in result.conflicts)
    assert result.conflicts[0].secret is True


def test_merge_variants_unions_uris_and_custom_fields():
    first = login_item(
        "Portal",
        "me",
        "pw",
        ["https://portal.example.com"],
        fields=[{"name": "PIN", "value": "1234", "type": 1}],
    )
    second = login_item(
        "Portal",
        "me",
        "pw",
        ["https://portal.example.com/admin"],
        fields=[{"name": "Team", "value": "infra", "type": 0}],
    )
    result = dedupe_items([first, second], merge_variants=True)
    assert len(result.items) == 1
    uris = [entry["uri"] for entry in result.items[0]["login"]["uris"]]
    assert "https://portal.example.com" in uris
    assert "https://portal.example.com/admin" in uris
    names = {field["name"] for field in result.items[0]["fields"]}
    assert names == {"PIN", "Team"}


def test_different_usernames_are_not_merged():
    first = login_item("Mail", "a@example.com", "pw")
    second = login_item("Mail", "b@example.com", "pw")
    result = dedupe_items([first, second], merge_variants=True)
    assert len(result.items) == 2
    assert result.stats.potential_groups == 0


def test_keep_first_and_last_policies():
    first = login_item("Site", "me", "pw", revision="2024-01-01T00:00:00.000Z")
    last = login_item("Site", "me", "pw", revision="2025-01-01T00:00:00.000Z")
    by_first = dedupe_items([first, last], keep="first")
    by_last = dedupe_items([first, last], keep="last")
    assert by_first.items[0] is first
    assert by_last.items[0] is last


def test_output_order_follows_first_occurrence():
    keep = login_item("A", "me", "pw")
    duplicate = login_item("A", "me", "pw")
    other = login_item("B", "me", "pw")
    result = dedupe_items([other, keep, duplicate])
    assert [item["name"] for item in result.items] == ["B", "A"]


def test_mixed_cluster_counts_exact_and_variant_removals_separately():
    old = login_item(
        "GitHub", "me", "old", ["https://github.com"], revision="2024-01-01T00:00:00.000Z"
    )
    old_copy = login_item(
        "GitHub", "me", "old", ["https://github.com"], revision="2024-02-01T00:00:00.000Z"
    )
    new = login_item(
        "GitHub", "me", "new", ["https://github.com"], revision="2025-01-01T00:00:00.000Z"
    )
    result = dedupe_items([old, old_copy, new], merge_variants=True)
    assert len(result.items) == 1
    assert result.stats.exact_removed == 1
    assert result.stats.variants_merged == 1
    assert len(result.conflicts) == 1


def test_same_name_different_sites_stay_separate():
    first = login_item("Admin", "me", "pw", ["https://site-a.example.com"])
    second = login_item("Admin", "me", "pw", ["https://site-b.example.com"])
    result = dedupe_items([first, second])
    assert len(result.items) == 2
    assert result.stats.potential_groups == 0


def test_notes_with_same_title_are_mergeable():
    first = note_item("Recovery", "codes 1")
    second = note_item("Recovery", "codes 2")
    result = dedupe_items([first, second], merge_variants=True)
    assert len(result.items) == 1
    assert result.items[0]["notes"] == "codes 1"
    assert any(conflict.field == "notes" for conflict in result.conflicts)
