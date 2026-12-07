import pytest

from crypto_workstation.address_book import get_next_receive_address
from crypto_workstation.wallet_data import WalletData


def test_get_next_receive_address() -> None:
    wallet: WalletData = {
        "format_version": 1,
        "network": "mainnet",
        "derivation_path": "m/84'/0'/0'/0",
        "addresses": ["test-address-0", "test-address-1"],
        "next_address_index": 1,
    }

    assert get_next_receive_address(wallet) == "test-address-1"


def test_reject_invalid_address_index() -> None:
    wallet: WalletData = {
        "format_version": 1,
        "network": "mainnet",
        "derivation_path": "m/84'/0'/0'/0",
        "addresses": ["test-address-0"],
        "next_address_index": 1,
    }

    with pytest.raises(ValueError):
        get_next_receive_address(wallet)
