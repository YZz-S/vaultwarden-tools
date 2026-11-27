from __future__ import annotations

from vwt.model import (
    cluster_items,
    content_hash,
    identity_key,
    items_related,
    loose_identity_key,
    normalize_uri,
    parse_datetime,
)

from .factories import login_item, note_item


def test_normalize_uri_reduces_scheme_www_path_and_default_port():
    assert normalize_uri("https://www.Example.com:443/login?x=1") == "example.com"
    assert normalize_uri("http://Example.com:80/") == "example.com"
    assert normalize_uri("HTTPS://EXAMPLE.COM/Path/") == "example.com"
    assert normalize_uri("https://example.com:8443/x") == "example.com:8443"
    assert normalize_uri("androidapp://com.example.app") == "androidapp://com.example.app"
    assert normalize_uri("") == ""


def test_content_hash_ignores_identity_bookkeeping_but_not_content():
    first = login_item(
        "GitHub", "me", "pw", ["https://github.com"], id="one", revision="2024-01-01T00:00:00.000Z"
    )
    second = login_item(
        "GitHub", "me", "pw", ["HTTPS://GitHub.com/"], id="two", revision="2025-01-01T00:00:00.000Z"
    )
    assert content_hash(first) == content_hash(second)

    changed = login_item("GitHub", "me", "other", ["https://github.com"])
    assert content_hash(first) != content_hash(changed)


def test_www_variant_is_not_treated_as_an_exact_duplicate():
    first = login_item("GitHub", "me", "pw", ["https://github.com"])
    second = login_item("GitHub", "me", "pw", ["https://www.github.com"])
    assert content_hash(first) != content_hash(second)


def test_content_hash_is_order_insensitive_for_uris_and_fields():
    first = login_item(
        "Site",
        "me",
        "pw",
        ["https://a.example.com", "https://b.example.com"],
        fields=[
            {"name": "B", "value": "2", "type": 0},
            {"name": "A", "value": "1", "type": 0},
        ],
    )
    second = login_item(
        "Site",
        "me",
        "pw",
        ["https://b.example.com", "https://a.example.com"],
        fields=[
            {"name": "A", "value": "1", "type": 0},
            {"name": "B", "value": "2", "type": 0},
        ],
    )
    assert content_hash(first) == content_hash(second)


def test_identity_ignores_password_but_keeps_username_and_uris():
    first = login_item("GitHub", "me", "old", ["https://github.com"])
    second = login_item("GitHub", "me", "new", ["https://github.com"])
    third = login_item("GitHub", "someone-else", "old", ["https://github.com"])
    fourth = login_item("GitHub", "me", "old", ["https://gitlab.com"])
    assert identity_key(first) == identity_key(second)
    assert identity_key(first) != identity_key(third)
    assert identity_key(first) != identity_key(fourth)


def test_notes_with_same_name_cluster_but_different_names_do_not():
    first = note_item("Recovery codes", "a")
    second = note_item("Recovery codes", "b")
    third = note_item("Other note", "a")
    clusters = cluster_items([first, second, third])
    assert [len(cluster) for cluster in clusters] == [2, 1]


def test_uri_disjoint_logins_are_not_related():
    first = login_item("VPN", "me", "pw", ["https://vpn.example.com"])
    second = login_item("VPN", "me", "pw", ["https://other.example.com"])
    assert not items_related(first, second)
    assert len(cluster_items([first, second])) == 2


def test_uri_overlap_links_transitively():
    first = login_item("Portal", "me", "pw", ["https://a.example.com"])
    second = login_item("Portal", "me", "pw", ["https://b.example.com"])
    bridge = login_item(
        "Portal",
        "me",
        "pw",
        ["https://a.example.com", "https://b.example.com"],
    )
    clusters = cluster_items([first, second, bridge])
    assert len(clusters) == 1
    assert len(clusters[0]) == 3


def test_missing_uri_on_one_side_is_compatible():
    first = login_item("Intranet", "me", "pw", [])
    second = login_item("Intranet", "me", "pw", ["https://intranet.example.com"])
    assert items_related(first, second)


def test_loose_identity_uses_username_but_not_password():
    first = login_item("Mail", "a@example.com", "old")
    second = login_item("Mail", "a@example.com", "new")
    third = login_item("Mail", "b@example.com", "old")
    assert loose_identity_key(first) == loose_identity_key(second)
    assert loose_identity_key(first) != loose_identity_key(third)


def test_parse_datetime_accepts_z_suffix_and_naive_values():
    assert parse_datetime("2024-01-02T03:04:05.000Z") is not None
    assert parse_datetime("2024-01-02T03:04:05") is not None
    assert parse_datetime("not a date") is None
    assert parse_datetime(None) is None
