from __future__ import annotations

import pytest

from vwt.csvio import dump_csv, load_csv
from vwt.errors import LossyCsvError
from vwt.vault import load_vault

from .factories import card_item, login_item, write_csv

CSV_TEXT = (
    "folder,favorite,type,name,notes,fields,reprompt,login_uri,"
    "login_username,login_password,login_totp\r\n"
    'Work,1,login,GitHub,工作账号,"API Key: abc123\nTeam: infra",1,'
    "https://github.com/login,me@example.com,secret,JBSWY3DPEHPK3PXP\r\n"
    "Work,0,note,WiFi 密码,,,0,,,,\r\n"
)


def test_csv_parsing_maps_folders_fields_and_login():
    items, folders, warnings = load_csv(CSV_TEXT)
    assert not warnings
    assert [folder["name"] for folder in folders] == ["Work"]
    assert [item["name"] for item in items] == ["GitHub", "WiFi 密码"]

    github = items[0]
    assert github["type"] == 1
    assert github["folderId"] == folders[0]["id"]
    assert github["favorite"] is True
    assert github["reprompt"] == 1
    assert github["login"]["username"] == "me@example.com"
    assert github["login"]["password"] == "secret"
    assert github["login"]["totp"] == "JBSWY3DPEHPK3PXP"
    assert github["login"]["uris"][0]["uri"] == "https://github.com/login"
    assert {field["name"] for field in github["fields"]} == {"API Key", "Team"}
    assert items[1]["type"] == 2


def test_csv_round_trip_preserves_login_fields(tmp_path):
    source = tmp_path / "vault.csv"
    source.write_text(CSV_TEXT, encoding="utf-8")
    vault = load_vault(source)
    output = dump_csv(vault.items, vault.folders)
    items, folders, warnings = load_csv(output)
    assert not warnings
    assert [folder["name"] for folder in folders] == ["Work"]
    assert items[0]["login"]["password"] == "secret"
    assert items[0]["favorite"] is True
    assert items[0]["reprompt"] == 1
    assert items[0]["notes"] == "工作账号"
    assert len(items) == 2


def test_csv_dump_refuses_cards():
    items = [card_item("Visa")]
    with pytest.raises(LossyCsvError) as excinfo:
        dump_csv(items, [])
    assert "银行卡" in str(excinfo.value)


def test_csv_dump_refuses_extra_uris():
    items = [
        login_item(
            "Site", "me", "pw", ["https://a.example.com", "https://b.example.com"]
        )
    ]
    with pytest.raises(LossyCsvError):
        dump_csv(items, [])
    text = dump_csv(items, [], allow_lossy=True)
    assert "https://a.example.com" in text


def test_csv_dump_refuses_hidden_fields():
    items = [
        login_item(
            "Site", "me", "pw", fields=[{"name": "PIN", "value": "1", "type": 1}]
        )
    ]
    with pytest.raises(LossyCsvError):
        dump_csv(items, [])


def test_random_text_is_rejected_as_unknown_format(tmp_path):
    from vwt.errors import VaultFormatError

    path = tmp_path / "notes.txt"
    path.write_text("this is not a vault export\n", encoding="utf-8")
    with pytest.raises(VaultFormatError, match="不是可识别"):
        load_vault(path)


def test_csv_loads_through_vault_loader(tmp_path):
    path = write_csv(
        tmp_path / "vault.csv",
        [
            {
                "folder": "Personal",
                "favorite": "0",
                "type": "login",
                "name": "Mail",
                "notes": "",
                "fields": "",
                "reprompt": "0",
                "login_uri": "https://mail.example.com",
                "login_username": "me",
                "login_password": "pw",
                "login_totp": "",
            }
        ],
    )
    vault = load_vault(path)
    assert vault.fmt == "csv"
    assert len(vault.items) == 1
    assert vault.items[0]["folderId"] == vault.folders[0]["id"]
    assert vault.items[0]["login"]["totp"] is None
