"""Vault loading and export serialization."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import csvio
from .crypto import decrypt_export
from .errors import VaultFormatError, VwtError
from .model import (
    TYPE_NAMES,
    coerce_type,
    content_hash,
    infer_type,
    stable_id,
)


@dataclass
class Vault:
    items: list[dict]
    folders: list[dict] = field(default_factory=list)
    source: str = "<memory>"
    fmt: str = "json"
    encrypted: bool = False
    warnings: list[str] = field(default_factory=list)

    def folder_name(self, folder_id: Any) -> str:
        target = str(folder_id or "")
        if not target:
            return ""
        for folder in self.folders:
            if str(folder.get("id") or "") == target:
                return str(folder.get("name") or "")
        return ""


def load_vault(path: str | Path, password: Optional[str] = None) -> Vault:
    file_path = Path(path)
    try:
        raw_bytes = file_path.read_bytes()
    except OSError as exc:
        raise VwtError(f"无法读取 {file_path}：{exc}") from exc
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise VaultFormatError(
            f"{file_path} 不是 UTF-8 文本，可能不是 Bitwarden/Vaultwarden 的 JSON/CSV 导出"
        ) from exc

    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return _load_json(text, file_path, password)
    first_line = stripped.splitlines()[0] if stripped else ""
    if "," not in first_line:
        raise VaultFormatError(
            f"{file_path} 不是可识别的 Bitwarden/Vaultwarden JSON 或 CSV 导出"
        )
    return _load_csv(text, file_path)


def _load_json(text: str, path: Path, password: Optional[str]) -> Vault:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise VaultFormatError(f"{path} 不是有效的 JSON：{exc}") from exc

    encrypted = False
    if isinstance(parsed, list):
        parsed = {"encrypted": False, "items": parsed, "folders": []}
    if not isinstance(parsed, dict):
        raise VaultFormatError(f"{path} 不是 Bitwarden/Vaultwarden 导出文件")

    if parsed.get("encrypted"):
        encrypted = True
        parsed = decrypt_export(parsed, password)
        if not isinstance(parsed, dict):
            raise VaultFormatError("解密后的导出格式无效")

    raw_items = parsed.get("items")
    if not isinstance(raw_items, list):
        raise VaultFormatError(
            f"{path} 缺少 items 数组；这不是 Bitwarden/Vaultwarden 的 JSON 导出"
        )

    warnings: list[str] = []
    items: list[dict] = []
    for index, raw_item in enumerate(raw_items, start=1):
        if not isinstance(raw_item, dict):
            warnings.append(f"第 {index} 个条目不是对象，已跳过")
            continue
        item = dict(raw_item)
        kind = coerce_type(item.get("type"))
        if kind is None:
            kind = infer_type(item)
            warnings.append(
                f"条目 {item.get('name')!r} 缺少有效 type，已推断为 {TYPE_NAMES[kind]}"
            )
        item["type"] = kind
        item["name"] = str(item.get("name") or "")
        if not item.get("id"):
            item["id"] = stable_id(content_hash(item))
        items.append(item)

    folders = _normalize_folders(parsed.get("folders") or [], warnings)
    vault = Vault(
        items=items,
        folders=folders,
        source=str(path),
        fmt="json",
        encrypted=encrypted,
        warnings=warnings,
    )
    _check_folder_refs(vault)
    return vault


def _normalize_folders(raw_folders: Any, warnings: list[str]) -> list[dict]:
    if not isinstance(raw_folders, list):
        warnings.append("folders 字段不是数组，已忽略")
        return []
    folders: list[dict] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_folders, start=1):
        if not isinstance(raw, dict):
            warnings.append(f"第 {index} 个文件夹不是对象，已跳过")
            continue
        name = str(raw.get("name") or "")
        folder_id = str(raw.get("id") or stable_id("folder:" + name.strip().lower()))
        if folder_id in seen:
            continue
        seen.add(folder_id)
        folder = dict(raw)
        folder["id"] = folder_id
        folder["name"] = name
        folders.append(folder)
    return folders


def _load_csv(text: str, path: Path) -> Vault:
    items, folders, warnings = csvio.load_csv(text)
    vault = Vault(
        items=items,
        folders=folders,
        source=str(path),
        fmt="csv",
        warnings=warnings,
    )
    _check_folder_refs(vault)
    return vault


def _check_folder_refs(vault: Vault) -> None:
    referenced = {
        str(item.get("folderId")) for item in vault.items if item.get("folderId")
    }
    known = {str(folder.get("id")) for folder in vault.folders}
    missing = referenced - known
    if missing:
        vault.warnings.append(
            f"{len(missing)} 个条目引用了导出中不存在的文件夹 ID"
        )


def export_payload(items: list[dict], folders: list[dict]) -> dict:
    return {"encrypted": False, "folders": folders, "items": items}
