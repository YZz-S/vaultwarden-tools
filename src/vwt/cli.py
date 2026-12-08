"""Command line interface for vwt."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional, Sequence

from . import __version__, csvio
from .crypto import decrypt_export
from .dedupe import dedupe_items
from .diff import diff_vaults
from .errors import PasswordRequired, VwtError
from .model import TYPE_NAMES, is_trashed, item_type
from .report import (
    mask_plain,
    render_dedupe_report,
    render_diff_report,
    render_sync_report,
)
from .sync import sync_vaults
from .vault import Vault, export_payload, load_vault

TYPE_LABELS = {1: "登录", 2: "安全笔记", 3: "银行卡", 4: "身份"}


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except Exception:  # pragma: no cover - platform specific
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vwt",
        description="Vaultwarden/Bitwarden 导出文件去重、对比与合并工具",
    )
    parser.add_argument("--version", action="version", version=f"vwt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(target: argparse.ArgumentParser, *, passwords: bool = True) -> None:
        if passwords:
            target.add_argument(
                "--password",
                help="导出文件密码；会出现在进程列表（ps）里，"
                "建议改用 --password-file、VWT_PASSWORD 或 '-' 从标准输入读取",
            )
            target.add_argument(
                "--password-file",
                dest="password_file",
                help="从文件读取导出密码",
            )
        target.add_argument(
            "--show-secrets",
            action="store_true",
            help="在报告和 JSON 摘要中显示明文密码/TOTP/备注",
        )
        target.add_argument("--json", action="store_true", help="以 JSON 输出摘要")
        target.add_argument("-q", "--quiet", action="store_true", help="不输出摘要")

    inspect_parser = sub.add_parser("inspect", help="查看导出文件概况")
    inspect_parser.add_argument("file", help="JSON/CSV 导出文件")
    add_common(inspect_parser)
    inspect_parser.set_defaults(handler=cmd_inspect)

    dedupe_parser = sub.add_parser("dedupe", help="去重并输出新的导出文件")
    dedupe_parser.add_argument("file", help="JSON/CSV 导出文件")
    dedupe_parser.add_argument("-o", "--output", help="输出文件（.json 或 .csv）")
    dedupe_parser.add_argument(
        "--keep",
        choices=("newest", "first", "last"),
        default="newest",
        help="保留哪一条重复项（默认 newest：revisionDate 最新）",
    )
    dedupe_parser.add_argument(
        "--merge-variants",
        action="store_true",
        help="合并「同名同账号但内容不同」的条目，并记录字段冲突",
    )
    dedupe_parser.add_argument("--report", help="Markdown 报告输出路径（'-' 表示标准输出）")
    dedupe_parser.add_argument("--dry-run", action="store_true", help="只计算，不写文件")
    dedupe_parser.add_argument("--force", action="store_true", help="覆盖已存在的输出文件")
    dedupe_parser.add_argument(
        "--format", choices=("json", "csv"), help="输出格式（默认按 -o 后缀推断）"
    )
    dedupe_parser.add_argument(
        "--allow-lossy-csv",
        action="store_true",
        help="允许导出会丢失数据的 CSV（银行卡/身份/多 URI 等）",
    )
    add_common(dedupe_parser)
    dedupe_parser.set_defaults(handler=cmd_dedupe)

    diff_parser = sub.add_parser("diff", help="对比两个导出文件")
    diff_parser.add_argument("a", help="A 导出文件")
    diff_parser.add_argument("b", help="B 导出文件")
    diff_parser.add_argument("--report", help="Markdown 报告输出路径（'-' 表示标准输出）")
    diff_parser.add_argument(
        "--fail-on-diff",
        action="store_true",
        help="存在差异时以退出码 2 结束（适合脚本/CI）",
    )
    add_common(diff_parser)
    diff_parser.set_defaults(handler=cmd_diff)

    sync_parser = sub.add_parser("sync", help="合并两个导出文件")
    sync_parser.add_argument("a", help="A 导出文件")
    sync_parser.add_argument("b", help="B 导出文件")
    sync_parser.add_argument("-o", "--output", help="输出文件（.json 或 .csv）")
    sync_parser.add_argument(
        "--prefer",
        choices=("newest", "a", "b"),
        default="newest",
        help="字段冲突时保留哪一侧（默认 newest：revisionDate 较新者）",
    )
    sync_parser.add_argument(
        "--merge-variants",
        action="store_true",
        help="输出前合并重复版本（默认只合并完全重复）",
    )
    sync_parser.add_argument(
        "--no-dedupe",
        action="store_true",
        help="输出前不执行去重",
    )
    sync_parser.add_argument(
        "--keep-trash",
        action="store_true",
        help="保留回收站条目（注意：导入 Vaultwarden 后可能变成正常条目）",
    )
    sync_parser.add_argument(
        "--trash-policy",
        choices=("keep-live", "honor"),
        default="keep-live",
        help="一端在回收站时的处理：keep-live 保留正常条目（默认），honor 尊重回收站状态",
    )
    sync_parser.add_argument("--report", help="Markdown 报告输出路径（'-' 表示标准输出）")
    sync_parser.add_argument("--dry-run", action="store_true", help="只计算，不写文件")
    sync_parser.add_argument("--force", action="store_true", help="覆盖已存在的输出文件")
    sync_parser.add_argument(
        "--format", choices=("json", "csv"), help="输出格式（默认按 -o 后缀推断）"
    )
    sync_parser.add_argument(
        "--allow-lossy-csv",
        action="store_true",
        help="允许导出会丢失数据的 CSV（银行卡/身份/多 URI 等）",
    )
    add_common(sync_parser)
    sync_parser.set_defaults(handler=cmd_sync)

    decrypt_parser = sub.add_parser("decrypt", help="解密密码保护的导出文件")
    decrypt_parser.add_argument("file", help="加密的 JSON 导出文件")
    decrypt_parser.add_argument("-o", "--output", required=True, help="输出明文 JSON 路径")
    decrypt_parser.add_argument("--force", action="store_true", help="覆盖已存在的输出文件")
    decrypt_parser.add_argument(
        "--password",
        help="导出文件密码；会出现在进程列表（ps）里，"
        "建议改用 --password-file、VWT_PASSWORD 或 '-' 从标准输入读取",
    )
    decrypt_parser.add_argument(
        "--password-file",
        dest="password_file",
        help="从文件读取导出密码",
    )
    decrypt_parser.add_argument("-q", "--quiet", action="store_true")
    decrypt_parser.set_defaults(handler=cmd_decrypt)

    return parser


def _password(args: argparse.Namespace) -> Optional[str]:
    value = getattr(args, "password", None)
    if value is not None:
        if value == "-":
            return sys.stdin.readline().rstrip("\r\n")
        return value
    password_file = getattr(args, "password_file", None)
    if password_file:
        try:
            return Path(password_file).read_text(encoding="utf-8").rstrip("\r\n")
        except OSError as exc:
            raise VwtError(f"无法读取密码文件 {password_file}：{exc}") from exc
    env = os.environ.get("VWT_PASSWORD")
    if env is not None:
        return env
    return None


def _load(path: str, password: Optional[str]) -> Vault:
    try:
        return load_vault(path, password)
    except PasswordRequired:
        if password is None and sys.stdin.isatty():
            typed = getpass.getpass(f"请输入 {path} 的导出密码: ")
            return load_vault(path, typed)
        raise


def _print_warnings(vaults: list[Vault]) -> None:
    for vault in vaults:
        for warning in vault.warnings:
            print(f"警告：{vault.source}：{warning}", file=sys.stderr)


def _atomic_write(path: Path, text: str) -> None:
    """Write ``text`` via a temp file, with owner-only permissions.

    Exports, decrypted vaults and reports contain plaintext secrets, so the
    file must not be readable by other local users even when the umask is
    permissive (the default 022 would produce 0644).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_name(path.name + ".vwt-tmp")
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        os.replace(temp_path, path)
    finally:
        if temp_path.exists():
            temp_path.unlink()


def _check_report_path(path: str, inputs: Sequence[str], output: Optional[str]) -> None:
    """Refuse a report path that would clobber an input or the output file."""
    if path == "-":
        return
    resolved = Path(path).resolve()
    for raw in [*inputs, output]:
        if raw and Path(raw).resolve() == resolved:
            raise VwtError(f"报告路径不能与输入/输出文件相同：{path}")


def _write_vault(
    output: str,
    folders: list[dict],
    items: list[dict],
    *,
    fmt: Optional[str],
    force: bool,
    allow_lossy: bool,
    inputs: list[str],
) -> None:
    out_path = Path(output)
    out_resolved = out_path.resolve()
    for raw_input in inputs:
        if raw_input and Path(raw_input).resolve() == out_resolved:
            raise VwtError("输出文件不能与输入文件相同")
    if out_path.exists() and out_path.is_dir():
        raise VwtError(f"{output} 是目录，无法作为输出文件")
    if out_path.exists() and not force:
        raise VwtError(f"{output} 已存在；使用 --force 覆盖")

    chosen = fmt or ("csv" if out_path.suffix.lower() == ".csv" else "json")
    if chosen == "csv":
        text = csvio.dump_csv(items, folders, allow_lossy=allow_lossy)
    else:
        text = json.dumps(export_payload(items, folders), ensure_ascii=False, indent=2) + "\n"

    try:
        _atomic_write(out_path, text)
    except OSError as exc:
        raise VwtError(f"无法写入 {output}：{exc}") from exc


def _write_report(
    path: str,
    text: str,
    *,
    inputs: Sequence[str] = (),
    output: Optional[str] = None,
) -> Optional[Path]:
    if path == "-":
        print(text)
        return None
    _check_report_path(path, list(inputs), output)
    target = Path(path)
    try:
        _atomic_write(target, text)
    except OSError as exc:
        raise VwtError(f"无法写入报告 {path}：{exc}") from exc
    return target


def _json_print(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def cmd_inspect(args: argparse.Namespace) -> int:
    vault = _load(args.file, _password(args))
    _print_warnings([vault])
    result = dedupe_items(vault.items, keep="newest")
    by_type = Counter(item_type(item) for item in vault.items)
    trashed = sum(1 for item in vault.items if is_trashed(item))
    summary = {
        "file": vault.source,
        "format": vault.fmt,
        "encrypted": vault.encrypted,
        "items": len(vault.items),
        "by_type": {
            TYPE_NAMES.get(kind, "unknown"): count
            for kind, count in sorted(by_type.items())
        },
        "folders": len(vault.folders),
        "trashed": trashed,
        "exact_duplicates": result.stats.exact_removed,
        "potential_duplicate_groups": result.stats.potential_groups,
        "potential_duplicate_items": result.stats.potential_items,
        "warnings": vault.warnings,
    }
    if args.json:
        _json_print(summary)
        return 0
    if args.quiet:
        return 0

    type_text = "、".join(
        f"{TYPE_LABELS.get(kind, '未知')} {count}"
        for kind, count in sorted(by_type.items())
    )
    print(f"文件：{vault.source}")
    print(f"格式：{vault.fmt}（{'加密' if vault.encrypted else '未加密'}）")
    print(f"条目：{len(vault.items)}（{type_text or '无'}）")
    print(f"文件夹：{len(vault.folders)}")
    print(f"回收站：{trashed}")
    print(f"完全重复：{result.stats.exact_removed} 条可移除")
    if result.stats.potential_groups:
        print(
            f"疑似重复：{result.stats.potential_groups} 组 / "
            f"{result.stats.potential_items} 条（可用 --merge-variants 合并）"
        )
    else:
        print("疑似重复：0 组")
    return 0


def cmd_dedupe(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.output:
        raise VwtError("缺少 -o/--output；如果只想查看结果请加 --dry-run")
    password = _password(args)
    vault = _load(args.file, password)
    _print_warnings([vault])
    result = dedupe_items(
        vault.items, keep=args.keep, merge_variants=args.merge_variants
    )
    stats = result.stats

    if args.report:
        _check_report_path(
            args.report, [args.file], None if args.dry_run else args.output
        )

    if not args.dry_run:
        assert args.output is not None
        _write_vault(
            args.output,
            vault.folders,
            result.items,
            fmt=args.format,
            force=args.force,
            allow_lossy=args.allow_lossy_csv,
            inputs=[args.file],
        )

    if args.report:
        report_text = render_dedupe_report(
            result, vault.source, args.keep, args.show_secrets
        )
        _write_report(
            args.report,
            report_text,
            inputs=[args.file],
            output=None if args.dry_run else args.output,
        )

    if args.json:
        _json_print(
            {
                "input": vault.source,
                "output": None if args.dry_run else args.output,
                "dry_run": args.dry_run,
                "stats": asdict(stats),
                "conflicts": [
                    {"item": conflict.item, "field": conflict.field}
                    for conflict in result.conflicts
                ],
            }
        )
    elif not args.quiet:
        print(f"输入：{vault.source}（{stats.input_items} 条）")
        if args.dry_run:
            print(f"dry-run：将输出 {stats.output_items} 条（未写入文件）")
        else:
            print(f"输出：{args.output}（{stats.output_items} 条）")
        print(f"移除完全重复：{stats.exact_removed}")
        print(f"合并重复版本：{stats.variants_merged}")
        print(
            f"未处理疑似重复：{stats.potential_groups} 组 / {stats.potential_items} 条"
        )
        print(f"字段冲突：{stats.conflicts}")
        if args.report:
            print(f"报告：{args.report}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    password = _password(args)
    vault_a = _load(args.a, password)
    vault_b = _load(args.b, password)
    _print_warnings([vault_a, vault_b])
    result = diff_vaults(vault_a, vault_b)

    if args.report:
        report_text = render_diff_report(
            result, vault_a.source, vault_b.source, args.show_secrets
        )
        _write_report(args.report, report_text, inputs=[args.a, args.b])

    if args.json:
        _json_print(
            {
                "a": vault_a.source,
                "b": vault_b.source,
                "pairs": len(result.pairs),
                "identical": len(result.identical),
                "changed": len(result.changed),
                "only_a": len(result.only_a),
                "only_b": len(result.only_b),
                "ambiguous_a": len(result.ambiguous_a),
                "ambiguous_b": len(result.ambiguous_b),
                "changes": [
                    {
                        "item": pair.label,
                        "fields": [
                            {
                                "field": change.field,
                                "old": mask_plain(change.old, change.secret)
                                if not args.show_secrets
                                else change.old,
                                "new": mask_plain(change.new, change.secret)
                                if not args.show_secrets
                                else change.new,
                            }
                            for change in pair.changes
                        ],
                    }
                    for pair in result.changed
                ],
            }
        )
    elif not args.quiet:
        print(f"A：{vault_a.source}（{len(vault_a.items)} 条）")
        print(f"B：{vault_b.source}（{len(vault_b.items)} 条）")
        print(
            f"匹配：{len(result.pairs)}（一致 {len(result.identical)}，"
            f"不同 {len(result.changed)}）"
        )
        print(f"仅 A：{len(result.only_a)}；仅 B：{len(result.only_b)}")
        print(
            f"无法确定对应：A {len(result.ambiguous_a)} / B {len(result.ambiguous_b)}"
        )
        if args.report:
            print(f"报告：{args.report}")

    has_diff = bool(
        result.changed
        or result.only_a
        or result.only_b
        or result.ambiguous_a
        or result.ambiguous_b
    )
    if args.fail_on_diff and has_diff:
        return 2
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.output:
        raise VwtError("缺少 -o/--output；如果只想查看结果请加 --dry-run")
    password = _password(args)
    vault_a = _load(args.a, password)
    vault_b = _load(args.b, password)
    _print_warnings([vault_a, vault_b])
    result = sync_vaults(
        vault_a,
        vault_b,
        prefer=args.prefer,
        merge_variants=args.merge_variants,
        keep_trash=args.keep_trash,
        trash_policy=args.trash_policy,
        dedupe_output=not args.no_dedupe,
    )

    if args.report:
        _check_report_path(
            args.report, [args.a, args.b], None if args.dry_run else args.output
        )

    if not args.dry_run:
        assert args.output is not None
        _write_vault(
            args.output,
            result.folders,
            result.items,
            fmt=args.format,
            force=args.force,
            allow_lossy=args.allow_lossy_csv,
            inputs=[args.a, args.b],
        )

    if args.report:
        report_text = render_sync_report(
            result,
            vault_a.source,
            vault_b.source,
            args.output or "(dry-run)",
            args.prefer,
            args.show_secrets,
        )
        _write_report(
            args.report,
            report_text,
            inputs=[args.a, args.b],
            output=None if args.dry_run else args.output,
        )

    stats = result.stats
    if args.json:
        _json_print(
            {
                "a": vault_a.source,
                "b": vault_b.source,
                "output": None if args.dry_run else args.output,
                "dry_run": args.dry_run,
                "stats": asdict(stats),
                "conflicts": [
                    {"item": conflict.item, "field": conflict.field}
                    for conflict in result.conflicts
                ],
                "warnings": result.warnings,
            }
        )
    elif not args.quiet:
        print(f"A：{vault_a.source}（{stats.a_items} 条）")
        print(f"B：{vault_b.source}（{stats.b_items} 条）")
        print(
            f"匹配：{stats.matched}（一致 {stats.identical}，不同 {stats.changed}）"
        )
        print(f"仅 A：{stats.only_a}；仅 B：{stats.only_b}；无法确定：{stats.ambiguous}")
        if stats.dropped_trash:
            print(f"丢弃回收站条目：{stats.dropped_trash}")
        if stats.dedupe_removed:
            print(f"输出前去重移除：{stats.dedupe_removed}")
        if stats.potential_groups:
            print(
                f"输出中疑似重复：{stats.potential_groups} 组 / "
                f"{stats.potential_items} 条（可用 --merge-variants 合并）"
            )
        print(f"字段冲突：{stats.conflicts}")
        if args.dry_run:
            print(f"dry-run：将输出 {stats.output_items} 条（未写入文件）")
        else:
            print(f"输出：{args.output}（{stats.output_items} 条）")
        if args.report:
            print(f"报告：{args.report}")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    source = Path(args.file)
    try:
        raw_text = source.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise VwtError(f"无法读取 {source}：{exc}") from exc
    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise VwtError(f"{source} 不是有效的 JSON：{exc}") from exc
    if not isinstance(raw, dict) or not raw.get("encrypted"):
        raise VwtError("该文件未加密（或不是密码保护的 JSON 导出），无需解密")

    password = _password(args)
    try:
        payload = decrypt_export(raw, password)
    except PasswordRequired:
        if password is None and sys.stdin.isatty():
            payload = decrypt_export(raw, getpass.getpass(f"请输入 {source} 的导出密码: "))
        else:
            raise

    output = Path(args.output)
    if output.resolve() == source.resolve():
        raise VwtError("输出文件不能与输入文件相同")
    if output.exists() and output.is_dir():
        raise VwtError(f"{output} 是目录，无法作为输出文件")
    if output.exists() and not args.force:
        raise VwtError(f"{output} 已存在；使用 --force 覆盖")
    try:
        _atomic_write(output, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    except OSError as exc:
        raise VwtError(f"无法写入 {output}：{exc}") from exc

    if not args.quiet:
        print(f"已解密：{source} → {output}")
        print("警告：输出文件包含明文密码，请妥善保管并在使用后删除。", file=sys.stderr)
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except VwtError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:  # pragma: no cover - shell pipeline behaviour
        return 1
    except OSError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
