from __future__ import annotations

import json
import os
import stat

import pytest

from vwt.cli import main

from .factories import (
    card_item,
    export_payload,
    login_item,
    make_encrypted_export,
    write_export,
)


def test_inspect_reports_counts_and_duplicates(tmp_path, capsys):
    items = [
        login_item("GitHub", "me", "pw", ["https://github.com"]),
        login_item("GitHub", "me", "pw", ["https://github.com"]),
        login_item("Bank", "me", "pw", ["https://bank.example.com"]),
    ]
    source = write_export(tmp_path / "vault.json", items)
    code = main(["inspect", str(source)])
    output = capsys.readouterr().out
    assert code == 0
    assert "条目：3" in output
    assert "完全重复：1" in output
    assert "疑似重复：0 组" in output


def test_inspect_json(tmp_path, capsys):
    source = write_export(
        tmp_path / "vault.json",
        [login_item("GitHub", "me", "pw"), login_item("GitHub", "me", "new")],
    )
    assert main(["inspect", str(source), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["items"] == 2
    assert payload["by_type"] == {"login": 2}
    assert payload["potential_duplicate_groups"] == 1


def test_dedupe_writes_output(tmp_path, capsys):
    items = [
        login_item("GitHub", "me", "pw", ["https://github.com"]),
        login_item("GitHub", "me", "pw", ["https://github.com"]),
    ]
    source = write_export(tmp_path / "vault.json", items)
    output = tmp_path / "out.json"
    assert main(["dedupe", str(source), "-o", str(output)]) == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["encrypted"] is False
    assert len(payload["items"]) == 1
    assert "移除完全重复：1" in capsys.readouterr().out


def test_dedupe_dry_run_needs_no_output(tmp_path, capsys):
    source = write_export(tmp_path / "vault.json", [login_item("A", "me", "pw")])
    assert main(["dedupe", str(source), "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "dry-run" in output
    assert not (tmp_path / "out.json").exists()


def test_dedupe_refuses_to_overwrite_without_force(tmp_path, capsys):
    source = write_export(tmp_path / "vault.json", [login_item("A", "me", "pw")])
    output = tmp_path / "out.json"
    output.write_text("existing", encoding="utf-8")
    assert main(["dedupe", str(source), "-o", str(output)]) == 1
    assert "已存在" in capsys.readouterr().err
    assert main(["dedupe", str(source), "-o", str(output), "--force"]) == 0


def test_dedupe_refuses_to_overwrite_input(tmp_path, capsys):
    source = write_export(tmp_path / "vault.json", [login_item("A", "me", "pw")])
    assert main(["dedupe", str(source), "-o", str(source)]) == 1
    assert "不能与输入文件相同" in capsys.readouterr().err


def test_diff_exit_codes(tmp_path):
    first = write_export(
        tmp_path / "a.json",
        [login_item("Site", "me", "old", ["https://site.example.com"])],
    )
    second = write_export(
        tmp_path / "b.json",
        [login_item("Site", "me", "new", ["https://site.example.com"])],
    )
    assert main(["diff", str(first), str(second)]) == 0
    assert main(["diff", str(first), str(second), "--fail-on-diff"]) == 2
    assert main(["diff", str(first), str(first), "--fail-on-diff"]) == 0


def test_diff_report_masks_secrets_unless_requested(tmp_path):
    first = write_export(
        tmp_path / "a.json",
        [login_item("Site", "me", "old-secret", ["https://site.example.com"])],
    )
    second = write_export(
        tmp_path / "b.json",
        [login_item("Site", "me", "new-secret", ["https://site.example.com"])],
    )
    masked_report = tmp_path / "masked.md"
    plain_report = tmp_path / "plain.md"
    assert main(["diff", str(first), str(second), "--report", str(masked_report)]) == 0
    assert main(
        [
            "diff",
            str(first),
            str(second),
            "--report",
            str(plain_report),
            "--show-secrets",
        ]
    ) == 0
    masked = masked_report.read_text(encoding="utf-8")
    plain = plain_report.read_text(encoding="utf-8")
    assert "new-secret" not in masked
    assert "new-secret" in plain
    assert "密码库对比报告" in masked


def test_sync_writes_merged_export(tmp_path):
    first = write_export(
        tmp_path / "a.json",
        [login_item("Site", "me", "old", ["https://site.example.com"])],
        folders=[{"id": "fa", "name": "Work"}],
    )
    second = write_export(
        tmp_path / "b.json",
        [
            login_item(
                "Site",
                "me",
                "new",
                ["https://site.example.com"],
                revision="2025-01-01T00:00:00.000Z",
            )
        ],
        folders=[{"id": "fb", "name": "Work"}],
    )
    output = tmp_path / "merged.json"
    report = tmp_path / "sync.md"
    assert (
        main(
            [
                "sync",
                str(first),
                str(second),
                "-o",
                str(output),
                "--report",
                str(report),
            ]
        )
        == 0
    )
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert len(payload["items"]) == 1
    assert payload["items"][0]["login"]["password"] == "new"
    assert len(payload["folders"]) == 1
    text = report.read_text(encoding="utf-8")
    assert "# 密码库同步报告" in text
    assert "> 敏感值已脱敏" in text


def test_sync_output_is_importable_shape(tmp_path):
    first = write_export(tmp_path / "a.json", [login_item("A", "me", "pw")])
    output = tmp_path / "out.json"
    assert main(["sync", str(first), str(first), "-o", str(output)]) == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["encrypted"] is False
    assert isinstance(payload["items"], list)
    assert isinstance(payload["folders"], list)
    assert payload["items"][0]["type"] == 1


def test_csv_output_refuses_lossy_vault(tmp_path, capsys):
    source = write_export(tmp_path / "vault.json", [card_item("Visa")])
    output = tmp_path / "out.csv"
    assert main(["dedupe", str(source), "-o", str(output)]) == 1
    assert "CSV 无法完整保存" in capsys.readouterr().err


def test_encrypted_input_requires_password(tmp_path, capsys):
    payload = export_payload([login_item("A", "me", "pw")])
    encrypted = make_encrypted_export(payload, "pw", iterations=1000)
    source = tmp_path / "encrypted.json"
    source.write_text(json.dumps(encrypted), encoding="utf-8")

    assert main(["inspect", str(source)]) == 1
    assert "已加密" in capsys.readouterr().err

    assert main(["inspect", str(source), "--password", "pw"]) == 0
    assert "条目：1" in capsys.readouterr().out


def test_decrypt_command_writes_plaintext_export(tmp_path, capsys):
    payload = export_payload([login_item("A", "me", "pw")])
    encrypted = make_encrypted_export(payload, "pw", iterations=1000)
    source = tmp_path / "encrypted.json"
    source.write_text(json.dumps(encrypted), encoding="utf-8")
    output = tmp_path / "plain.json"

    assert main(["decrypt", str(source), "-o", str(output), "--password", "pw"]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["items"][0]["name"] == "A"
    assert "警告" in capsys.readouterr().err


def test_decrypt_rejects_plaintext_input(tmp_path, capsys):
    source = write_export(tmp_path / "plain.json", [login_item("A", "me", "pw")])
    assert main(["decrypt", str(source), "-o", str(tmp_path / "out.json")]) == 1
    assert "无需解密" in capsys.readouterr().err


def test_report_path_cannot_overwrite_input(tmp_path, capsys):
    first = write_export(tmp_path / "a.json", [login_item("Site", "me", "pw")])
    second = write_export(tmp_path / "b.json", [login_item("Site", "me", "new")])
    before = first.read_text(encoding="utf-8")

    assert main(["diff", str(first), str(second), "--report", str(first)]) == 1
    assert "报告路径不能与输入/输出文件相同" in capsys.readouterr().err
    assert first.read_text(encoding="utf-8") == before


def test_report_path_cannot_overwrite_output(tmp_path, capsys):
    first = write_export(tmp_path / "a.json", [login_item("A", "me", "pw")])
    second = write_export(tmp_path / "b.json", [login_item("B", "me", "pw")])
    output = tmp_path / "merged.json"

    code = main(
        ["sync", str(first), str(second), "-o", str(output), "--report", str(output)]
    )
    assert code == 1
    assert "报告路径不能与输入/输出文件相同" in capsys.readouterr().err
    assert not output.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits only")
def test_written_files_are_owner_only(tmp_path):
    source = write_export(tmp_path / "vault.json", [login_item("A", "me", "pw")])
    output = tmp_path / "out.json"
    report = tmp_path / "report.md"

    code = main(["dedupe", str(source), "-o", str(output), "--report", str(report)])
    assert code == 0
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert stat.S_IMODE(report.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits only")
def test_decrypt_output_is_owner_only(tmp_path):
    payload = export_payload([login_item("A", "me", "pw")])
    encrypted = make_encrypted_export(payload, "pw", iterations=1000)
    source = tmp_path / "encrypted.json"
    source.write_text(json.dumps(encrypted), encoding="utf-8")
    output = tmp_path / "plain.json"

    assert main(["decrypt", str(source), "-o", str(output), "--password", "pw"]) == 0
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
