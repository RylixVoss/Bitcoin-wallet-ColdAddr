from .wallet_data import WalletData


def get_next_receive_address(wallet: WalletData) -> str:
    """Return the next available receiving address."""

    index = wallet["next_address_index"]
    addresses = wallet["addresses"]

    if type(index) is not int or not 0 <= index < len(addresses):
        raise ValueError("No available address.")

    return addresses[index]
