import hashlib
import hmac
import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from platformdirs import user_data_path

from .native_wallet import validate_address
from .wallet_data import WalletData

KEYS = {
    "format_version",
    "network",
    "derivation_path",
    "addresses",
    "next_address_index",
}

MAX_FILE_SIZE = 32768
FINGERPRINT_DOMAIN = b"ColdAddr wallet identity v1\x00"


class WalletLockError(RuntimeError):
    pass


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field.")
        result[key] = value
    return result


def _reject_constant(value: str):
    raise ValueError(f"Invalid JSON constant: {value}")


def get_path() -> Path:
    return (
        user_data_path(
            "ColdAddr",
            appauthor=False,
        )
        / "wallet.json"
    )


def _check_private_directory(path: Path) -> None:
    if os.name == "nt":
        return

    info = os.stat(path, follow_symlinks=False)

    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("Wallet directory is not a real directory.")

    if info.st_uid != os.geteuid():
        raise ValueError("Wallet directory has an unexpected owner.")

    if stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Wallet directory permissions are insecure.")


@contextmanager
def wallet_lock(path: Path):
    parent = path.parent
    parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    if parent.is_symlink():
        raise WalletLockError("Wallet directory is a symbolic link.")

    if os.name != "nt":
        try:
            os.chmod(parent, 0o700)
            _check_private_directory(parent)
        except (OSError, ValueError) as error:
            raise WalletLockError(
                "Wallet directory permissions are insecure."
            ) from error

    lock_path = path.with_name(path.name + ".lock")

    if lock_path.is_symlink():
        raise WalletLockError("Wallet lock is a symbolic link.")

    flags = os.O_CREAT | os.O_RDWR
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)

    fd = os.open(lock_path, flags, 0o600)
    acquired = False

    try:
        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            raise WalletLockError("Wallet lock is not a regular file.")

        if os.name != "nt":
            if info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise WalletLockError("Wallet lock ownership is invalid.")
            os.fchmod(fd, 0o600)

        if os.name == "nt":
            import msvcrt

            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
                os.fsync(fd)

            os.lseek(fd, 0, os.SEEK_SET)

            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise WalletLockError("Wallet is already open.") from error
        else:
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise WalletLockError("Wallet is already open.") from error

        acquired = True

    except BaseException:
        os.close(fd)
        raise

    try:
        yield
    finally:
        try:
            if acquired:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def check_wallet(data: object) -> WalletData:
    if type(data) is not dict or set(data) != KEYS:
        raise ValueError("Invalid wallet data.")

    if type(data["format_version"]) is not int or data["format_version"] != 1:
        raise ValueError("Unsupported wallet version.")

    if type(data["network"]) is not str or data["network"] != "mainnet":
        raise ValueError("Unsupported network.")

    if (
        type(data["derivation_path"]) is not str
        or data["derivation_path"] != "m/84'/0'/0'/0"
    ):
        raise ValueError("Invalid derivation path.")

    addresses = data["addresses"]

    if type(addresses) is not list or len(addresses) != 100:
        raise ValueError("Invalid address list.")

    if any(
        type(address) is not str or not validate_address(address)
        for address in addresses
    ):
        raise ValueError("Invalid Bitcoin address.")

    if len(set(addresses)) != 100:
        raise ValueError("Duplicate addresses.")

    index = data["next_address_index"]

    if type(index) is not int or not 0 <= index <= 100:
        raise ValueError("Invalid address index.")

    return data


def wallet_fingerprint(data: object) -> str:
    wallet = check_wallet(data)

    identity = {
        "format_version": wallet["format_version"],
        "network": wallet["network"],
        "derivation_path": wallet["derivation_path"],
        "addresses": wallet["addresses"],
    }

    encoded = json.dumps(
        identity,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")

    return hashlib.sha256(FINGERPRINT_DOMAIN + encoded).hexdigest()


def verify_wallet_fingerprint(data: object, expected: object) -> bool:
    if type(expected) is not str:
        return False

    candidate = expected.strip().lower()

    if len(candidate) != 64:
        return False

    if any(char not in "0123456789abcdef" for char in candidate):
        return False

    try:
        actual = wallet_fingerprint(data)
    except TypeError, ValueError:
        return False

    return hmac.compare_digest(actual, candidate)


def _sync_directory(path: Path) -> None:
    if os.name == "nt":
        return

    fd = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
    )

    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path: Path, wallet: WalletData, replace: bool) -> None:
    check_wallet(wallet)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError("Symbolic links are not accepted.")

    if replace and not path.is_file():
        raise FileNotFoundError("Wallet file not found.")

    if not replace and path.exists():
        raise FileExistsError("Wallet already exists.")

    if os.name != "nt":
        os.chmod(path.parent, 0o700)
        _check_private_directory(path.parent)

    fd, temp_name = tempfile.mkstemp(
        prefix=".coldaddr-",
        suffix=".tmp",
        dir=path.parent,
    )

    temp_path = Path(temp_name)

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(
                wallet,
                file,
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        if replace:
            os.replace(temp_path, path)
        else:
            os.link(temp_path, path)

        if os.name != "nt":
            os.chmod(path, 0o600)
            _sync_directory(path.parent)

    finally:
        temp_path.unlink(missing_ok=True)


def save_wallet(path: Path, wallet: WalletData) -> None:
    _write(path, wallet, replace=False)


def update_wallet(path: Path, wallet: WalletData) -> None:
    _write(path, wallet, replace=True)


def load_wallet(path: Path) -> WalletData:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("Invalid wallet file.")

    if os.name != "nt":
        _check_private_directory(path.parent)

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)

    fd = os.open(path, flags)

    with os.fdopen(fd, "r", encoding="utf-8") as file:
        info = os.fstat(file.fileno())

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Invalid wallet file.")

        if info.st_size > MAX_FILE_SIZE:
            raise ValueError("Wallet file is too large.")

        if os.name != "nt" and (
            info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("Wallet file permissions are insecure.")

        try:
            data = json.load(
                file,
                object_pairs_hook=_unique_object,
                parse_constant=_reject_constant,
            )
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
        ) as error:
            raise ValueError("Invalid wallet JSON.") from error

    return check_wallet(data)
