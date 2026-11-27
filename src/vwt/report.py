"""Markdown reports with secret masking."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .dedupe import DedupeResult
from .diff import DiffResult, FieldChange
from .merging import Conflict
from .model import describe_item, display_name, is_trashed
from .sync import SyncResult

FIELD_LABELS = {
    "notes": "备注",
    "login.username": "登录用户名",
    "login.password": "登录密码",
    "login.totp": "TOTP",
    "card.cardholderName": "持卡人",
    "card.brand": "卡品牌",
    "card.number": "卡号",
    "card.expMonth": "有效期（月）",
    "card.expYear": "有效期（年）",
    "card.code": "安全码",
    "card.pin": "PIN",
    "identity.firstName": "名",
    "identity.middleName": "中间名",
    "identity.lastName": "姓",
    "identity.email": "邮箱",
    "identity.phone": "电话",
    "identity.address1": "地址",
    "identity.ssn": "证件号",
    "identity.passportNumber": "护照号",
    "identity.licenseNumber": "证件号",
}


def field_label(field: str) -> str:
    return FIELD_LABELS.get(field, field)


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _md(text: Any) -> str:
    """Make text safe inside a Markdown table cell or a single line."""
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def mask_value(value: Any, secret: bool) -> str:
    if value is None:
        return "—"
    text = str(value)
    if not secret:
        return text
    if not text:
        return "（空）"
    return f"`••••••`（{len(text)} 字符）"


def mask_plain(value: Any, secret: bool) -> Any:
    if value is None or not secret:
        return value
    text = str(value)
    return f"{'•' * 8} ({len(text)})" if text else ""


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join(" --- " for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_md(cell) for cell in row) + " |")
    return lines


def _excerpt(value: Any, limit: int = 160) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + "…"


def format_change(change: FieldChange, show_secrets: bool = False) -> str:
    if change.kind == "text":
        if show_secrets:
            return (
                f"`{_excerpt(change.old)}` → `{_excerpt(change.new)}`"
            )
        old_len = len(str(change.old or ""))
        new_len = len(str(change.new or ""))
        return f"`{old_len}` 字符 → `{new_len}` 字符"
    if change.kind == "list":
        old_values = set(change.old or [])
        new_values = set(change.new or [])
        parts = []
        removed = sorted(old_values - new_values)
        added = sorted(new_values - old_values)
        if removed:
            parts.append("移除 " + "、".join(f"`{_md(uri)}`" for uri in removed))
        if added:
            parts.append("新增 " + "、".join(f"`{_md(uri)}`" for uri in added))
        return "；".join(parts) if parts else "顺序变化"
    if change.secret and not show_secrets:
        return mask_value(change.old, True) + " → " + mask_value(change.new, True)
    return (
        mask_value(change.old, False)
        + " → "
        + mask_value(change.new, False)
    )


def _conflict_values(
    conflict: Conflict, values: list[Any], show_secrets: bool
) -> str:
    rendered = [mask_value(value, conflict.secret and not show_secrets) for value in values]
    return "、".join(rendered) if rendered else "—"


def _only_section(items: list[dict], title: str) -> list[str]:
    lines = [f"## {title}（{len(items)}）", ""]
    if not items:
        lines.append("（无）")
        return lines
    for item in items:
        suffix = "（回收站）" if is_trashed(item) else ""
        lines.append(f"- {_md(describe_item(item))}{suffix}")
    return lines


def render_diff_report(
    diff: DiffResult,
    a_label: str,
    b_label: str,
    show_secrets: bool = False,
) -> str:
    lines = [
        "# 密码库对比报告",
        "",
        f"生成时间：{_now()}",
        "",
        f"- A：`{_md(a_label)}`",
        f"- B：`{_md(b_label)}`",
        "",
        "## 概览",
        "",
    ]
    lines += _table(
        ["指标", "数量"],
        [
            ["匹配条目", len(diff.pairs)],
            ["完全一致", len(diff.identical)],
            ["内容不同", len(diff.changed)],
            ["仅在 A", len(diff.only_a)],
            ["仅在 B", len(diff.only_b)],
            ["无法确定对应（A 侧）", len(diff.ambiguous_a)],
            ["无法确定对应（B 侧）", len(diff.ambiguous_b)],
        ],
    )

    lines += ["", f"## 内容不同（{len(diff.changed)}）", ""]
    if not diff.changed:
        lines.append("（无）")
    for pair in diff.changed:
        lines += [f"### {_md(display_name(pair.b))}", ""]
        lines.append(f"- 身份：{_md(describe_item(pair.b))}")
        flags = []
        if is_trashed(pair.a):
            flags.append("A 中在回收站")
        if is_trashed(pair.b):
            flags.append("B 中在回收站")
        if flags:
            lines.append(f"- 状态：{'，'.join(flags)}")
        lines.append("")
        rows = [
            [field_label(change.field), format_change(change, show_secrets)]
            for change in pair.changes
        ]
        lines += _table(["字段", "变化（A → B）"], rows)
        lines.append("")

    lines += [""]
    lines += _only_section(diff.only_a, "仅在 A")
    lines += [""]
    lines += _only_section(diff.only_b, "仅在 B")
    lines += [""]
    lines += _only_section(diff.ambiguous_a, "无法确定对应（A 侧）")
    lines += [""]
    lines += _only_section(diff.ambiguous_b, "无法确定对应（B 侧）")

    if not show_secrets:
        lines += ["", "---", "", "> 密码、TOTP、备注等敏感值已脱敏；加 `--show-secrets` 可显示明文。"]
    return "\n".join(lines) + "\n"


def render_dedupe_report(
    result: DedupeResult,
    source: str,
    keep: str,
    show_secrets: bool = False,
) -> str:
    stats = result.stats
    lines = [
        "# 密码库去重报告",
        "",
        f"生成时间：{_now()}",
        "",
        f"- 输入：`{_md(source)}`",
        f"- 保留策略：`{_md(keep)}`",
        "",
        "## 概览",
        "",
    ]
    lines += _table(
        ["指标", "数量"],
        [
            ["输入条目", stats.input_items],
            ["输出条目", stats.output_items],
            ["移除的完全重复", stats.exact_removed],
            ["合并的重复版本", stats.variants_merged],
            ["未处理的疑似重复组", stats.potential_groups],
            ["未处理的疑似重复条目", stats.potential_items],
            ["字段冲突", stats.conflicts],
        ],
    )

    exact_groups = [group for group in result.groups if group.exact_removed]
    lines += ["", f"## 已移除的完全重复（{len(exact_groups)} 组）", ""]
    if not exact_groups:
        lines.append("（无）")
    for group in exact_groups:
        lines.append(
            f"- {_md(display_name(group.primary))}：移除 {group.exact_removed} 条完全重复"
        )

    merged_groups = [group for group in result.groups if group.kind == "merged"]
    lines += ["", f"## 已合并的重复版本（{len(merged_groups)} 组）", ""]
    if not merged_groups:
        lines.append("（无）")
    for group in merged_groups:
        lines += [f"### {_md(display_name(group.primary))}", ""]
        detail = f"- 合并 {len(group.others)} 条重复记录"
        if group.exact_removed:
            detail += f"（其中 {group.exact_removed} 条完全重复）"
        lines.append(detail)
        for conflict in group.conflicts:
            lines.append(
                f"- 冲突字段 `{_md(field_label(conflict.field))}`：保留 "
                f"{_conflict_values(conflict, [conflict.chosen], show_secrets)}，"
                f"其他 {_conflict_values(conflict, conflict.alternatives, show_secrets)}"
            )
        lines.append("")

    potential_groups = [group for group in result.groups if group.kind == "potential"]
    lines += ["", f"## 未处理的疑似重复（{len(potential_groups)} 组）", ""]
    if not potential_groups:
        lines.append("（无）")
    else:
        lines.append(
            "以下分组中的条目同名、同账号，但内容不同；默认保留全部。"
            "确认后可用 `--merge-variants` 合并。"
        )
        lines.append("")
        for group in potential_groups:
            lines.append(
                f"- {_md(display_name(group.primary))}：{len(group.others) + 1} 条"
            )

    if not show_secrets:
        lines += ["", "---", "", "> 敏感值已脱敏；加 `--show-secrets` 可显示明文。"]
    return "\n".join(lines) + "\n"


def render_sync_report(
    result: SyncResult,
    a_label: str,
    b_label: str,
    out_label: str,
    prefer: str,
    show_secrets: bool = False,
) -> str:
    stats = result.stats
    lines = [
        "# 密码库同步报告",
        "",
        f"生成时间：{_now()}",
        "",
        f"- A：`{_md(a_label)}`",
        f"- B：`{_md(b_label)}`",
        f"- 输出：`{_md(out_label)}`",
        f"- 冲突策略：`{_md(prefer)}`",
        "",
        "## 概览",
        "",
    ]
    lines += _table(
        ["指标", "数量"],
        [
            ["A 条目", stats.a_items],
            ["B 条目", stats.b_items],
            ["匹配条目", stats.matched],
            ["其中完全一致", stats.identical],
            ["其中内容不同", stats.changed],
            ["仅在 A", stats.only_a],
            ["仅在 B", stats.only_b],
            ["无法确定对应", stats.ambiguous],
            ["丢弃的回收站条目", stats.dropped_trash],
            ["输出前再去重", stats.dedupe_removed],
            ["输出中疑似重复组", stats.potential_groups],
            ["输出中疑似重复条目", stats.potential_items],
            ["字段冲突", stats.conflicts],
            ["输出条目", stats.output_items],
        ],
    )

    lines += [""]
    lines += _only_section(result.only_a, "仅在 A（已并入输出）")
    lines += [""]
    lines += _only_section(result.only_b, "仅在 B（已并入输出）")
    lines += [""]
    lines += _only_section(result.ambiguous, "无法确定对应（两侧均保留）")

    lines += ["", f"## 字段冲突（{len(result.conflicts)}）", ""]
    if not result.conflicts:
        lines.append("（无）")
    else:
        lines.append("冲突时保留一个值，另一个值在下方列出，不会静默丢失。")
        lines.append("")
        rows = []
        for conflict in result.conflicts:
            rows.append(
                [
                    conflict.item,
                    field_label(conflict.field),
                    mask_value(conflict.chosen, conflict.secret and not show_secrets),
                    _conflict_values(conflict, conflict.alternatives, show_secrets),
                ]
            )
        lines += _table(["条目", "字段", "保留值", "其他值"], rows)

    if result.warnings:
        lines += ["", f"## 输入警告（{len(result.warnings)}）", ""]
        for warning in result.warnings:
            lines.append(f"- {_md(warning)}")

    if not show_secrets:
        lines += ["", "---", "", "> 敏感值已脱敏；加 `--show-secrets` 可显示明文。"]
    return "\n".join(lines) + "\n"
