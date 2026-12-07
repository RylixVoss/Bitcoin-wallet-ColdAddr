from typing import TypedDict


class WalletData(TypedDict):
    format_version: int
    network: str
    derivation_path: str
    addresses: list[str]
    next_address_index: int
