"""Reading and writing the Bitwarden/Vaultwarden CSV export format.

CSV is a lossy interchange format: cards and identities lose their structured
fields, only one URI per login is kept, and custom field types are not
preserved. ``dump_csv`` therefore refuses by default when a vault contains
content the CSV cannot represent.
"""

from __future__ import annotations

import csv
import io
from typing import Any, Optional

from .errors import LossyCsvError, VaultFormatError
from .model import (
    CARD,
    CSV_TYPES,
    IDENTITY,
    LOGIN,
    TYPE_NAMES,
    content_hash,
    item_type,
    item_uris,
    normalize_text,
    stable_id,
)

CSV_HEADERS = [
    "folder",
    "favorite",
    "type",
    "name",
    "notes",
    "fields",
    "reprompt",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
]


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_flag(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "y", "on")


def _parse_type(value: str) -> Optional[int]:
    text = value.strip().lower()
    if not text:
        return LOGIN
    if text.isdigit():
        number = int(text)
        return number if number in TYPE_NAMES else None
    return CSV_TYPES.get(text)


def _parse_fields(cell: str) -> list[dict]:
    if not cell or not cell.strip():
        return []
    fields: list[dict] = []
    for line in cell.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not line.strip():
            continue
        if ":" in line:
            name, _, value = line.partition(":")
            fields.append({"name": name.strip(), "value": value.lstrip(" "), "type": 0})
        else:
            fields.append({"name": line.strip(), "value": "", "type": 0})
    return fields


def load_csv(text: str) -> tuple[list[dict], list[dict], list[str]]:
    """Parse CSV text into ``(items, folders, warnings)``."""
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if reader.fieldnames is None:
        raise VaultFormatError("CSV 文件为空或缺少表头")
    headers = {
        str(name).strip().lower(): name for name in reader.fieldnames if name is not None
    }
    if "name" not in headers or "type" not in headers:
        raise VaultFormatError(
            "无法识别的 CSV 表头：需要 Bitwarden/Vaultwarden 导出的 name/type 列"
        )

    warnings: list[str] = []
    items: list[dict] = []
    folders: list[dict] = []
    folder_ids: dict[str, str] = {}

    for row_number, row in enumerate(reader, start=2):

        def cell(key: str) -> str:
            original = headers.get(key)
            if original is None:
                return ""
            return str(row.get(original) or "")

        name = cell("name").strip()
        type_text = cell("type").strip()
        if not name and not type_text and not cell("login_username").strip():
            continue

        kind = _parse_type(type_text)
        if kind is None:
            warnings.append(f"第 {row_number} 行类型 {type_text!r} 无法识别，已按登录项处理")
            kind = LOGIN

        folder_name = cell("folder").strip()
        folder_id = None
        if folder_name:
            normalized = normalize_text(folder_name)
            if normalized not in folder_ids:
                folder_ids[normalized] = stable_id("folder:" + normalized)
                folders.append({"id": folder_ids[normalized], "name": folder_name})
            folder_id = folder_ids[normalized]

        item: dict[str, Any] = {
            "type": kind,
            "name": name,
            "favorite": _parse_flag(cell("favorite")),
            "reprompt": 1 if _parse_flag(cell("reprompt")) else 0,
        }
        notes = cell("notes")
        if notes:
            item["notes"] = notes
        if folder_id:
            item["folderId"] = folder_id
        fields = _parse_fields(cell("fields"))
        if fields:
            item["fields"] = fields
        if kind == LOGIN:
            uri = cell("login_uri").strip()
            item["login"] = {
                "uris": [{"match": None, "uri": uri}] if uri else [],
                "username": cell("login_username"),
                "password": cell("login_password"),
                "totp": cell("login_totp") or None,
            }
        item["id"] = stable_id(content_hash(item))
        items.append(item)

    return items, folders, warnings


def _format_fields(fields: list[dict]) -> str:
    lines = []
    for field in fields:
        if not isinstance(field, dict):
            continue
        name = str(field.get("name") or "")
        value = str(field.get("value") or "")
        lines.append(f"{name}: {value}" if value else f"{name}:")
    return "\n".join(lines)


def _lossy_problems(items: list[dict]) -> dict[str, int]:
    problems: dict[str, int] = {}

    def note(problem: str) -> None:
        problems[problem] = problems.get(problem, 0) + 1

    for item in items:
        kind = item_type(item)
        if kind in (CARD, IDENTITY):
            note("银行卡/身份条目详情")
        for field in item.get("fields") or []:
            if not isinstance(field, dict):
                continue
            if _as_int(field.get("type")) != 0:
                note("隐藏/布尔自定义字段类型")
                break
            haystack = str(field.get("name") or "") + str(field.get("value") or "")
            if "\n" in haystack or "\r" in haystack:
                note("包含换行的自定义字段")
                break
        if kind == LOGIN and len(item_uris(item)) > 1:
            note("登录项的第 2 个及之后的 URI")
    return problems


def dump_csv(items: list[dict], folders: list[dict], allow_lossy: bool = False) -> str:
    problems = _lossy_problems(items)
    if problems and not allow_lossy:
        detail = "、".join(f"{name} × {count}" for name, count in problems.items())
        raise LossyCsvError(
            f"CSV 无法完整保存以下内容：{detail}。"
            "请改用 JSON 输出，或加 --allow-lossy-csv 强制导出（会丢失部分数据）"
        )

    folder_names = {
        str(folder.get("id")): str(folder.get("name") or "")
        for folder in folders
        if isinstance(folder, dict)
    }
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=CSV_HEADERS, lineterminator="\r\n")
    writer.writeheader()

    for item in items:
        kind = item_type(item)
        login = item.get("login") if isinstance(item.get("login"), dict) else {}
        uris = item_uris(item)
        writer.writerow(
            {
                "folder": folder_names.get(str(item.get("folderId") or ""), ""),
                "favorite": "1" if item.get("favorite") else "0",
                "type": TYPE_NAMES.get(kind, "note"),
                "name": str(item.get("name") or ""),
                "notes": str(item.get("notes") or ""),
                "fields": _format_fields(item.get("fields") or []),
                "reprompt": "1" if _as_int(item.get("reprompt")) else "0",
                "login_uri": uris[0] if uris else "",
                "login_username": "" if kind != LOGIN else str(login.get("username") or ""),
                "login_password": "" if kind != LOGIN else str(login.get("password") or ""),
                "login_totp": "" if kind != LOGIN else str(login.get("totp") or ""),
            }
        )
    return output.getvalue()
