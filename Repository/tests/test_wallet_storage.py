import json
import os
import stat
from pathlib import Path

import pytest

from crypto_workstation.wallet_storage import (
    load_wallet,
    save_wallet,
    update_wallet,
)


def make_wallet(addresses):
    return {
        "format_version": 1,
        "network": "mainnet",
        "derivation_path": "m/84'/0'/0'/0",
        "addresses": list(addresses),
        "next_address_index": 0,
    }


def test_save_and_load_wallet(tmp_path: Path, test_addresses):
    path = tmp_path / "wallet.json"
    wallet = make_wallet(test_addresses)

    save_wallet(path, wallet)

    assert load_wallet(path) == wallet


def test_new_wallet_cannot_overwrite(tmp_path: Path, test_addresses):
    path = tmp_path / "wallet.json"
    wallet = make_wallet(test_addresses)

    save_wallet(path, wallet)

    with pytest.raises(FileExistsError):
        save_wallet(path, wallet)


def test_update_wallet_index(tmp_path: Path, test_addresses):
    path = tmp_path / "wallet.json"
    wallet = make_wallet(test_addresses)

    save_wallet(path, wallet)

    wallet["next_address_index"] = 1
    update_wallet(path, wallet)

    assert load_wallet(path)["next_address_index"] == 1


def test_reject_extra_fields(tmp_path: Path, test_addresses):
    path = tmp_path / "wallet.json"
    wallet = make_wallet(test_addresses)
    wallet["mnemonic"] = "test only"

    path.write_text(
        json.dumps(wallet),
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        load_wallet(path)


def test_reject_invalid_checksum(tmp_path: Path, test_addresses):
    path = tmp_path / "wallet.json"
    wallet = make_wallet(test_addresses)

    address = wallet["addresses"][0]
    replacement = "q" if address[-1] != "q" else "p"
    wallet["addresses"][0] = address[:-1] + replacement

    with pytest.raises(ValueError):
        save_wallet(path, wallet)


def test_reject_duplicate_json_keys(tmp_path: Path):
    path = tmp_path / "wallet.json"

    path.write_text(
        '{"format_version":1,"format_version":1}',
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        load_wallet(path)


def test_wallet_file_permissions(tmp_path: Path, test_addresses):
    if os.name == "nt":
        pytest.skip("Windows ACL requires native Windows testing.")

    path = tmp_path / "wallet.json"

    save_wallet(path, make_wallet(test_addresses))

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_wallet_lock_prevents_second_instance(tmp_path):
    from crypto_workstation.wallet_storage import (
        WalletLockError,
        wallet_lock,
    )

    path = tmp_path / "wallet.json"

    with wallet_lock(path), pytest.raises(WalletLockError), wallet_lock(path):
        pass
