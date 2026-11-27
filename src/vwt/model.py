"""Normalized view of a Bitwarden/Vaultwarden vault item.

The JSON export format is intentionally kept as plain dictionaries so that
unknown fields survive a round-trip. This module only adds the helpers needed
to decide whether two items describe the same vault entry and whether their
content is identical.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

LOGIN = 1
NOTE = 2
CARD = 3
IDENTITY = 4

TYPE_NAMES = {LOGIN: "login", NOTE: "note", CARD: "card", IDENTITY: "identity"}

CSV_TYPES = {
    "login": LOGIN,
    "note": NOTE,
    "securenote": NOTE,
    "secure note": NOTE,
    "card": CARD,
    "identity": IDENTITY,
}

# Fields that describe storage bookkeeping rather than item content. Two items
# with the same content but different ids/dates/folders are still duplicates.
VOLATILE_KEYS = frozenset(
    {
        "id",
        "folderId",
        "revisionDate",
        "creationDate",
        "deletedDate",
        "collectionIds",
        "organizationId",
    }
)

_ID_NAMESPACE = uuid.UUID("1d6f5a2e-6a1b-5c77-9d0e-3f2b8c4a7e11")

_WHITESPACE = re.compile(r"\s+")


def normalize_text(value: Any) -> str:
    """Case-fold and collapse whitespace for comparison purposes."""
    if value is None:
        return ""
    text = unicodedata.normalize("NFKC", str(value)).strip().lower()
    return _WHITESPACE.sub(" ", text)


def normalize_uri(uri: Any) -> str:
    """Reduce a URI to a comparable site identity (host, no www, no path)."""
    text = str(uri or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        scheme, rest = text.split("://", 1)
        if scheme in ("http", "https"):
            authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            host = authority.rsplit("@", 1)[-1]
            if scheme == "https" and host.endswith(":443"):
                host = host[:-4]
            elif scheme == "http" and host.endswith(":80"):
                host = host[:-3]
            if host.startswith("www."):
                host = host[4:]
            return host.rstrip(".")
        return text.rstrip("/")
    return text.rstrip("/")


def canonical_uri(uri: Any) -> str:
    """Canonical form used for content equality.

    Lower-cases the scheme/host, removes default ports and a trailing slash,
    but keeps ``www.`` and the path: treating those as equal would let a
    dedupe drop a genuinely different stored URL. Site identity for matching
    uses :func:`normalize_uri`, which is more aggressive.
    """
    text = str(uri or "").strip()
    if not text:
        return ""
    if "://" in text:
        scheme, rest = text.split("://", 1)
        lower_scheme = scheme.lower()
        if lower_scheme in ("http", "https"):
            authority, separator, tail = rest.partition("/")
            host = authority.lower()
            if lower_scheme == "https" and host.endswith(":443"):
                host = host[:-4]
            elif lower_scheme == "http" and host.endswith(":80"):
                host = host[:-3]
            path = ("/" + tail) if separator else ""
            if path == "/":
                path = ""
            return f"{lower_scheme}://{host}{path}"
        return text
    return text


def item_uris(item: dict) -> list[str]:
    result: list[str] = []
    login = item.get("login")
    if not isinstance(login, dict):
        return result
    for entry in login.get("uris") or []:
        uri: Any = None
        if isinstance(entry, dict):
            uri = entry.get("uri")
        elif isinstance(entry, str):
            uri = entry
        if isinstance(uri, str) and uri.strip():
            result.append(uri.strip())
    return result


def item_uri_entries(item: dict) -> list[dict]:
    entries: list[dict] = []
    login = item.get("login")
    if not isinstance(login, dict):
        return entries
    for entry in login.get("uris") or []:
        if isinstance(entry, dict):
            uri = entry.get("uri")
            if isinstance(uri, str) and uri.strip():
                entries.append({"match": entry.get("match"), "uri": uri.strip()})
        elif isinstance(entry, str) and entry.strip():
            entries.append({"match": None, "uri": entry.strip()})
    return entries


def normalized_uri_set(item: dict) -> frozenset[str]:
    return frozenset(uri for uri in (normalize_uri(u) for u in item_uris(item)) if uri)


def coerce_type(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value in TYPE_NAMES else None
    if isinstance(value, str):
        text = value.strip().lower()
        if text.isdigit():
            number = int(text)
            return number if number in TYPE_NAMES else None
        return CSV_TYPES.get(text)
    return None


def infer_type(item: dict) -> int:
    if isinstance(item.get("login"), dict):
        return LOGIN
    if isinstance(item.get("card"), dict):
        return CARD
    if isinstance(item.get("identity"), dict):
        return IDENTITY
    return NOTE


def item_type(item: dict) -> int:
    kind = coerce_type(item.get("type"))
    return kind if kind is not None else infer_type(item)


def _card_last4(item: dict) -> str:
    card = item.get("card") if isinstance(item.get("card"), dict) else {}
    return re.sub(r"\D", "", str(card.get("number") or ""))[-4:]


def _identity_person(item: dict) -> str:
    identity = item.get("identity") if isinstance(item.get("identity"), dict) else {}
    email = normalize_text(identity.get("email"))
    if email:
        return email
    return normalize_text(
        " ".join(
            str(identity.get(key) or "")
            for key in ("firstName", "middleName", "lastName")
        )
    )


def loose_identity_key(item: dict) -> tuple:
    """Bucket key used before checking URI compatibility.

    The bucket deliberately leaves out passwords and notes: those change
    without the entry becoming a different account.
    """
    kind = item_type(item)
    name = normalize_text(item.get("name"))
    if kind == LOGIN:
        login = item.get("login") if isinstance(item.get("login"), dict) else {}
        return ("login", name, normalize_text(login.get("username")))
    if kind == CARD:
        return ("card", name, _card_last4(item))
    if kind == IDENTITY:
        return ("identity", name, _identity_person(item))
    return ("note", name)


def identity_key(item: dict) -> tuple:
    """Strict identity used for display labels."""
    kind = item_type(item)
    key = loose_identity_key(item)
    if kind == LOGIN:
        login = item.get("login") if isinstance(item.get("login"), dict) else {}
        return (
            "login",
            key[1],
            normalize_text(login.get("username")),
            normalized_uri_set(item),
        )
    return key


def identity_label(key: tuple) -> str:
    kind = key[0]
    name = key[1] or "(未命名)"
    if kind == "login":
        parts = [name]
        if key[2]:
            parts.append(f"用户 {key[2]}")
        if len(key) > 3 and key[3]:
            parts.append(f"站点 {sorted(key[3])[0]}")
        return " · ".join(parts)
    if kind == "card":
        parts = [name]
        if len(key) > 2 and key[2]:
            parts.append(f"尾号 {key[2]}")
        return " · ".join(parts)
    if kind == "identity":
        parts = [name]
        if len(key) > 2 and key[2]:
            parts.append(key[2])
        return " · ".join(parts)
    return name


def display_name(item: dict) -> str:
    return str(item.get("name") or "").strip() or "(未命名)"


def describe_item(item: dict) -> str:
    """Human-readable identity that keeps the original casing."""
    kind = item_type(item)
    name = display_name(item)
    if kind == LOGIN:
        login = item.get("login") if isinstance(item.get("login"), dict) else {}
        parts = [name]
        username = str(login.get("username") or "").strip()
        if username:
            parts.append(f"用户 {username}")
        sites = sorted(normalized_uri_set(item))
        if sites:
            parts.append(f"站点 {sites[0]}")
        return " · ".join(parts)
    if kind == CARD:
        parts = [name]
        last4 = _card_last4(item)
        if last4:
            parts.append(f"尾号 {last4}")
        return " · ".join(parts)
    if kind == IDENTITY:
        identity = item.get("identity") if isinstance(item.get("identity"), dict) else {}
        person = str(identity.get("email") or "").strip()
        if not person:
            person = " ".join(
                str(identity.get(key) or "").strip()
                for key in ("firstName", "middleName", "lastName")
            ).strip()
        return f"{name} · {person}" if person else name
    return name


def uris_compatible(first: frozenset[str], second: frozenset[str]) -> bool:
    """Two login entries are compatible when either has no URI or hosts overlap."""
    if not first or not second:
        return True
    return not first.isdisjoint(second)


def items_related(first: dict, second: dict) -> bool:
    if loose_identity_key(first) != loose_identity_key(second):
        return False
    if item_type(first) != LOGIN:
        return True
    return uris_compatible(normalized_uri_set(first), normalized_uri_set(second))


def cluster_items(items: list[dict]) -> list[list[dict]]:
    """Group items that likely describe the same vault entry.

    Buckets are formed on name/username, then split by URI compatibility with
    union-find so that A{uri1}, B{uri2}, C{uri1,uri2} end up in one cluster.
    Cluster order follows the first occurrence in the input.
    """
    buckets: dict[tuple, list[int]] = {}
    order: list[tuple] = []
    for index, item in enumerate(items):
        key = loose_identity_key(item)
        if key not in buckets:
            buckets[key] = []
            order.append(key)
        buckets[key].append(index)

    clusters: list[list[int]] = []
    for key in order:
        indices = buckets[key]
        if len(indices) == 1:
            clusters.append(indices)
            continue
        parent = list(range(len(indices)))

        def find(node: int) -> int:
            while parent[node] != node:
                parent[node] = parent[parent[node]]
                node = parent[node]
            return node

        def union(left: int, right: int) -> None:
            root_left, root_right = find(left), find(right)
            if root_left != root_right:
                parent[root_right] = root_left

        if key[0] == "login":
            uri_sets = [normalized_uri_set(items[index]) for index in indices]
            for left in range(len(indices)):
                for right in range(left + 1, len(indices)):
                    if uris_compatible(uri_sets[left], uri_sets[right]):
                        union(left, right)
        else:
            for right in range(1, len(indices)):
                union(0, right)

        grouped: dict[int, list[int]] = {}
        for position in range(len(indices)):
            grouped.setdefault(find(position), []).append(indices[position])
        clusters.extend(grouped.values())

    clusters.sort(key=lambda cluster: cluster[0])
    return [[items[index] for index in cluster] for cluster in clusters]


def _prune(value: Any) -> Any:
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            pruned = _prune(item)
            if pruned is None or pruned == "" or pruned == [] or pruned == {}:
                continue
            result[key] = pruned
        return result
    if isinstance(value, list):
        return [_prune(item) for item in value]
    return value


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _canonical_copy(item: dict) -> dict:
    clone = json.loads(json.dumps(item, ensure_ascii=False, default=str))
    for key in VOLATILE_KEYS:
        clone.pop(key, None)
    if clone.get("favorite") is False:
        clone.pop("favorite", None)
    if _as_int(clone.get("reprompt")) == 0:
        clone.pop("reprompt", None)

    login = clone.get("login")
    if isinstance(login, dict):
        uris = login.get("uris")
        if isinstance(uris, list):
            normalized = []
            for entry in uris:
                if isinstance(entry, dict):
                    normalized.append(
                        {
                            "match": entry.get("match"),
                            "uri": canonical_uri(entry.get("uri")),
                        }
                    )
                else:
                    normalized.append({"match": None, "uri": canonical_uri(entry)})
            normalized.sort(
                key=lambda entry: (
                    str(entry.get("uri") or ""),
                    str(entry.get("match") or ""),
                )
            )
            login["uris"] = normalized

    fields = clone.get("fields")
    if isinstance(fields, list):
        fields.sort(
            key=lambda field: (
                normalize_text(field.get("name")),
                str(field.get("type") or 0),
                json.dumps(
                    field.get("value"), ensure_ascii=False, sort_keys=True, default=str
                ),
            )
        )

    return _prune(clone)


def canonical_content(item: dict) -> str:
    return json.dumps(
        _canonical_copy(item),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )


def content_hash(item: dict) -> str:
    return hashlib.sha256(canonical_content(item).encode("utf-8")).hexdigest()


def stable_id(seed: str) -> str:
    """Generate a deterministic id for items/folders that do not carry one."""
    return str(uuid.uuid5(_ID_NAMESPACE, seed))


def parse_datetime(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def revision_value(item: dict) -> float:
    stamp = parse_datetime(item.get("revisionDate")) or parse_datetime(
        item.get("creationDate")
    )
    return stamp.timestamp() if stamp else 0.0


def is_trashed(item: dict) -> bool:
    return bool(str(item.get("deletedDate") or "").strip())
