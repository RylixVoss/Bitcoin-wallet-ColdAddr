import os

from .native_wallet import clear_terminal, generate_addresses
from .wallet_data import WalletData
from .wallet_storage import get_path, save_wallet, wallet_fingerprint


def _ask_backup(prompt: str = "Backup done? [Y/N]: ") -> bool:
    if os.name == "nt":
        input_name = "CONIN$"
        output_name = "CONOUT$"
    else:
        input_name = "/dev/tty"
        output_name = "/dev/tty"

    with (
        open(input_name, "r", encoding="utf-8") as terminal_in,
        open(
            output_name,
            "w",
            encoding="utf-8",
            buffering=1,
        ) as terminal_out,
    ):
        while True:
            terminal_out.write(prompt)
            terminal_out.flush()
            answer = terminal_in.readline()

            if not answer:
                raise EOFError("Terminal input unavailable.")

            answer = answer.strip().lower()

            if answer == "y":
                return True

            if answer == "n":
                return False

            terminal_out.write("Invalid.\n")


def new_wallet() -> None:
    path = get_path()

    if path.exists() or path.is_symlink():
        print("Wallet exists.")
        return

    try:
        addresses = generate_addresses(_ask_backup)

        if addresses is None:
            clear_terminal()
            print("Cancelled.")
            return

        wallet: WalletData = {
            "format_version": 1,
            "network": "mainnet",
            "derivation_path": "m/84'/0'/0'/0",
            "addresses": addresses,
            "next_address_index": 0,
        }

        fingerprint = wallet_fingerprint(wallet)

        clear_terminal()
        print("Wallet identity fingerprint (SHA-256).")
        print("Write this fingerprint down separately from the wallet file:")
        print()
        print(fingerprint)
        print()

        if not _ask_backup("Fingerprint backed up? [Y/N]: "):
            clear_terminal()
            print("Cancelled. Wallet file was not saved.")
            return

        save_wallet(path, wallet)

        clear_terminal()
        print("Wallet created.")
        print("Keep the fingerprint separately from the wallet file.")

    except KeyboardInterrupt:
        clear_terminal()
        print("Cancelled.")

    except Exception as error:  # noqa: BLE001
        clear_terminal()
        print("Failed:", type(error).__name__)
        raise SystemExit(1)
