from __future__ import annotations

from vwt.diff import diff_vaults
from vwt.vault import Vault

from .factories import login_item


def test_identical_entries_match_even_with_different_ids():
    first = login_item("GitHub", "me", "pw", ["https://github.com"], id="a")
    second = login_item("GitHub", "me", "pw", ["https://github.com"], id="b")
    result = diff_vaults(Vault([first]), Vault([second]))
    assert len(result.pairs) == 1
    assert result.pairs[0].identical
    assert not result.only_a and not result.only_b


def test_password_change_is_reported_as_secret_change():
    first = login_item("GitHub", "me", "old", ["https://github.com"])
    second = login_item("GitHub", "me", "new", ["https://github.com"])
    result = diff_vaults(Vault([first]), Vault([second]))
    assert len(result.changed) == 1
    change = result.changed[0].changes[0]
    assert change.field == "login.password"
    assert change.secret is True


def test_same_folder_name_with_different_ids_is_not_a_change():
    first = login_item("Site", "me", "pw", folder_id="folder-a")
    second = login_item("Site", "me", "pw", folder_id="folder-b")
    result = diff_vaults(
        Vault([first], [{"id": "folder-a", "name": "Work"}]),
        Vault([second], [{"id": "folder-b", "name": "Work"}]),
    )
    assert result.pairs[0].identical


def test_folder_rename_is_a_change():
    first = login_item("Site", "me", "pw", folder_id="folder-a")
    second = login_item("Site", "me", "pw", folder_id="folder-b")
    result = diff_vaults(
        Vault([first], [{"id": "folder-a", "name": "Work"}]),
        Vault([second], [{"id": "folder-b", "name": "Personal"}]),
    )
    assert [change.field for change in result.changed[0].changes] == ["文件夹"]


def test_only_in_one_side():
    first = login_item("Only A", "me", "pw")
    second = login_item("Only B", "me", "pw")
    result = diff_vaults(Vault([first]), Vault([second]))
    assert [item["name"] for item in result.only_a] == ["Only A"]
    assert [item["name"] for item in result.only_b] == ["Only B"]
    assert not result.ambiguous_a


def test_same_id_wins_over_identity_mismatch():
    first = login_item("Old name", "me", "pw", id="shared-id")
    second = login_item("New name", "me", "pw", id="shared-id")
    result = diff_vaults(Vault([first]), Vault([second]))
    assert len(result.pairs) == 1
    assert [change.field for change in result.changed[0].changes] == ["名称"]


def test_trash_state_is_reported():
    first = login_item("Site", "me", "pw")
    second = login_item("Site", "me", "pw", deleted="2025-01-01T00:00:00.000Z")
    result = diff_vaults(Vault([first]), Vault([second]))
    assert [change.field for change in result.changed[0].changes] == ["回收站"]


def test_ambiguous_group_is_not_forced_into_a_pair():
    first_a = login_item("Shared", "me", "x", ["https://a.example.com"])
    second_a = login_item("Shared", "me", "y", ["https://b.example.com"])
    first_b = login_item(
        "Shared", "me", "z", ["https://a.example.com", "https://b.example.com"]
    )
    result = diff_vaults(Vault([first_a, second_a]), Vault([first_b]))
    assert not result.pairs
    assert len(result.ambiguous_a) == 2
    assert len(result.ambiguous_b) == 1


def test_missing_uris_still_match_by_name_and_username():
    first = login_item("Intranet", "me", "old")
    second = login_item("Intranet", "me", "new")
    result = diff_vaults(Vault([first]), Vault([second]))
    assert len(result.pairs) == 1
    assert result.changed


def test_field_change_reports_removed_field():
    first = login_item(
        "Site", "me", "pw", fields=[{"name": "PIN", "value": "1234", "type": 1}]
    )
    second = login_item("Site", "me", "pw")
    result = diff_vaults(Vault([first]), Vault([second]))
    fields = [change for change in result.changed[0].changes if change.field.startswith("字段")]
    assert len(fields) == 1
    assert fields[0].secret is True
    assert fields[0].new is None
