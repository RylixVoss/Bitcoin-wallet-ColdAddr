import subprocess
import sys
from pathlib import Path

from .address_book import get_next_receive_address
from .crypto_worker import new_wallet
from .wallet_storage import (
    WalletLockError,
    get_path,
    load_wallet,
    update_wallet,
    verify_wallet_fingerprint,
    wallet_lock,
)

BIP44_GAP_LIMIT = 20


def ask_yes_no(prompt: str) -> bool:
    while True:
        answer = input(prompt).strip().lower()

        if answer == "y":
            return True

        if answer == "n":
            return False

        print("Invalid.")


def open_wallet(path: Path) -> None:
    try:
        wallet = load_wallet(path)
    except OSError, ValueError:
        print("Open failed.")
        return

    try:
        expected = input("Enter wallet identity fingerprint: ").strip()
    except EOFError, KeyboardInterrupt:
        print("Cancelled.")
        return

    if not verify_wallet_fingerprint(wallet, expected):
        print("Fingerprint mismatch. Wallet rejected.")
        return

    gap_warning_confirmed = False

    while True:
        index = wallet["next_address_index"]

        if index >= len(wallet["addresses"]):
            print("No addresses left.")
            return

        if index >= BIP44_GAP_LIMIT and not gap_warning_confirmed:
            print()
            print("BIP44 recovery warning.")
            print("Many recovery tools stop after 20 consecutive unused addresses.")
            print(
                "ColdAddr is offline and cannot determine "
                "which earlier addresses were used."
            )
            print(
                "If 20 consecutive earlier addresses are unused, "
                "later addresses may not be discovered during recovery."
            )

            if not ask_yes_no("Continue? [Y/N]: "):
                return

            gap_warning_confirmed = True

        address = get_next_receive_address(wallet)
        wallet["next_address_index"] = index + 1

        try:
            update_wallet(path, wallet)
        except OSError, ValueError:
            print("Save failed.")
            return

        print()
        print(f"Address #{index}")
        print(address)

        while True:
            answer = input("next / exit: ").strip().lower()

            if answer in ("next", "y"):
                break

            if answer in ("exit", "n"):
                print("exit")
                return

            print("Invalid.")


def start_worker() -> int:
    if getattr(sys, "frozen", False):
        command = [
            sys.executable,
            "--coldaddr-worker",
        ]
    else:
        command = [
            sys.executable,
            "-m",
            "crypto_workstation",
            "--coldaddr-worker",
        ]

    try:
        return subprocess.run(
            command,
            check=False,
        ).returncode
    except OSError:
        print("Start failed.")
        return 1


def _run_tui(path: Path) -> None:
    print("ColdAddr")

    if path.exists() or path.is_symlink():
        if ask_yes_no("Open wallet? [Y/N]: "):
            open_wallet(path)
        else:
            print("exit")
        return

    if not ask_yes_no("Get new wallet? [Y/N]: "):
        print("exit")
        return

    if start_worker() != 0:
        print("Worker failed.")
        return

    if path.exists() and not path.is_symlink():
        open_wallet(path)


def main() -> None:
    if sys.argv[1:] == ["--coldaddr-worker"]:
        new_wallet()
        return

    path = get_path()

    try:
        with wallet_lock(path):
            _run_tui(path)
    except WalletLockError:
        print("Wallet locked.")


if __name__ == "__main__":
    main()
