import ctypes
import os
import sys

import pytest

from crypto_workstation import cli
from crypto_workstation.native_wallet import (
    _ALLOCATIONS,
    _allocate,
    _check,
    _library,
    _wipe_free,
)
from crypto_workstation.wallet_storage import (
    load_wallet,
    save_wallet,
    verify_wallet_fingerprint,
    wallet_fingerprint,
)


def make_wallet(addresses, index=0):
    return {
        "format_version": 1,
        "network": "mainnet",
        "derivation_path": "m/84'/0'/0'/0",
        "addresses": list(addresses),
        "next_address_index": index,
    }


def test_wallet_fingerprint_is_stable(test_addresses):
    wallet = make_wallet(test_addresses)
    fingerprint = wallet_fingerprint(wallet)

    assert len(fingerprint) == 64
    assert fingerprint == wallet_fingerprint(wallet)
    assert verify_wallet_fingerprint(wallet, fingerprint)
    assert verify_wallet_fingerprint(wallet, fingerprint.upper())


def test_wallet_fingerprint_detects_address_changes(test_addresses):
    wallet = make_wallet(test_addresses)
    original = wallet_fingerprint(wallet)

    wallet["addresses"][0], wallet["addresses"][1] = (
        wallet["addresses"][1],
        wallet["addresses"][0],
    )

    assert wallet_fingerprint(wallet) != original
    assert not verify_wallet_fingerprint(wallet, original)


def test_wallet_fingerprint_excludes_mutable_counter(test_addresses):
    wallet = make_wallet(test_addresses)
    original = wallet_fingerprint(wallet)

    wallet["next_address_index"] = 25

    assert wallet_fingerprint(wallet) == original


@pytest.mark.parametrize(
    "candidate",
    ["", "0" * 63, "0" * 65, "g" * 64, None, 123],
)
def test_rejects_invalid_fingerprint_input(test_addresses, candidate):
    assert not verify_wallet_fingerprint(
        make_wallet(test_addresses),
        candidate,
    )


@pytest.mark.skipif(
    os.name == "nt", reason="POSIX mode-bit test; Windows ACLs are separate."
)
def test_load_rejects_insecure_wallet_file_permissions(
    tmp_path,
    test_addresses,
):
    path = tmp_path / "wallet.json"
    save_wallet(path, make_wallet(test_addresses))
    os.chmod(path, 0o640)

    with pytest.raises(ValueError):
        load_wallet(path)


@pytest.mark.skipif(
    os.name == "nt", reason="POSIX mode-bit test; Windows ACLs are separate."
)
def test_load_rejects_insecure_wallet_directory_permissions(
    tmp_path,
    test_addresses,
):
    path = tmp_path / "wallet.json"
    save_wallet(path, make_wallet(test_addresses))
    os.chmod(tmp_path, 0o755)

    with pytest.raises(ValueError):
        load_wallet(path)


def test_cli_rejects_wrong_wallet_fingerprint(
    monkeypatch,
    tmp_path,
    test_addresses,
):
    wallet = make_wallet(test_addresses)
    updates = []

    monkeypatch.setattr(cli, "load_wallet", lambda _path: wallet)
    monkeypatch.setattr(
        cli,
        "verify_wallet_fingerprint",
        lambda _wallet, _expected: False,
    )
    monkeypatch.setattr(
        cli,
        "update_wallet",
        lambda _path, data: updates.append(data),
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: "0" * 64)

    cli.open_wallet(tmp_path / "wallet.json")

    assert updates == []
    assert wallet["next_address_index"] == 0


def test_cli_reserves_address_before_display(
    monkeypatch,
    tmp_path,
    test_addresses,
):
    wallet = make_wallet(test_addresses)
    events = []
    answers = iter(["a" * 64, "exit"])

    monkeypatch.setattr(cli, "load_wallet", lambda _path: wallet)
    monkeypatch.setattr(
        cli,
        "verify_wallet_fingerprint",
        lambda _wallet, _expected: True,
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    def fake_update(_path, data):
        events.append(("save", data["next_address_index"]))

    def fake_print(*args, **kwargs):
        events.append(("print", " ".join(str(value) for value in args)))

    monkeypatch.setattr(cli, "update_wallet", fake_update)
    monkeypatch.setattr(cli, "print", fake_print, raising=False)

    cli.open_wallet(tmp_path / "wallet.json")

    assert events[0] == ("save", 1)
    assert any(
        event[0] == "print" and test_addresses[0] in event[1] for event in events
    )


def test_cli_warns_at_bip44_gap_limit(
    monkeypatch,
    tmp_path,
    test_addresses,
):
    wallet = make_wallet(test_addresses, index=20)
    updates = []
    messages = []

    monkeypatch.setattr(cli, "load_wallet", lambda _path: wallet)
    monkeypatch.setattr(
        cli,
        "verify_wallet_fingerprint",
        lambda _wallet, _expected: True,
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: "a" * 64)
    monkeypatch.setattr(cli, "ask_yes_no", lambda _prompt: False)
    monkeypatch.setattr(
        cli,
        "update_wallet",
        lambda _path, data: updates.append(data),
    )
    monkeypatch.setattr(
        cli,
        "print",
        lambda *args, **kwargs: messages.append(" ".join(str(value) for value in args)),
        raising=False,
    )

    cli.open_wallet(tmp_path / "wallet.json")

    assert updates == []
    assert wallet["next_address_index"] == 20
    assert any("20 consecutive unused" in message for message in messages)


def test_bip39_official_24_word_seed_vector():
    lib = _library()
    entropy = _allocate(lib, 32)
    seed = _allocate(lib, 64)
    mnemonic = ctypes.c_void_p()
    passphrase = ctypes.create_string_buffer(b"TREZOR")

    expected_phrase = b"abandon " * 23 + b"art"
    expected_seed = bytes.fromhex(
        "bda85446c68413707090a52022edd26a"
        "1c9462295029f2e60cd7c4f2bbd30971"
        "70af7a4d73245cafa9c3cca8d561a7c3"
        "de6f5d4a10be8ed2a5e608d68f92fcc8"
    )

    try:
        _check(
            lib.bip39_mnemonic_from_bytes(
                None,
                ctypes.c_void_p(entropy),
                32,
                ctypes.byref(mnemonic),
            )
        )

        assert mnemonic.value in _ALLOCATIONS
        assert ctypes.string_at(mnemonic.value) == expected_phrase

        _check(lib.bip39_mnemonic_validate(None, mnemonic))
        _check(
            lib.bip39_mnemonic_to_seed512(
                mnemonic,
                passphrase,
                ctypes.c_void_p(seed),
                64,
            )
        )

        assert ctypes.string_at(seed, 64) == expected_seed

    finally:
        if mnemonic.value and mnemonic.value in _ALLOCATIONS:
            _check(lib.wally_free_string(mnemonic))

        _wipe_free(lib, entropy, 32)
        _wipe_free(lib, seed, 64)


@pytest.mark.skipif(
    not hasattr(os, "fork"),
    reason="Fork memory test requires Linux.",
)
def test_sensitive_memory_is_wiped_in_fork_child():
    lib = _library()
    address = _allocate(lib, 64)
    mapping = _ALLOCATIONS[address][0]
    read_fd, write_fd = os.pipe()

    mapping[:8] = b"SECRET!!"
    pid = os.fork()

    if pid == 0:
        try:
            os.close(read_fd)
            child_value = ctypes.string_at(address, 8)
            result = b"\x00" if child_value == b"\x00" * 8 else b"\x01"
            os.write(write_fd, result)
            os.close(write_fd)
            os._exit(0)
        except OSError, ValueError, ctypes.ArgumentError:
            try:
                os.write(write_fd, b"E")
            finally:
                os._exit(1)

    os.close(write_fd)

    try:
        result = os.read(read_fd, 1)
    finally:
        os.close(read_fd)

    _, status = os.waitpid(pid, 0)

    try:
        assert os.WIFEXITED(status)
        assert os.WEXITSTATUS(status) == 0
        assert result == b"\x00"
        assert mapping[:8] == b"SECRET!!"
    finally:
        _wipe_free(lib, address, 64)


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or not hasattr(os, "fork"),
    reason="Linux prctl test.",
)
def test_no_new_privileges_is_enabled():
    import crypto_workstation.native_wallet as native

    read_fd, write_fd = os.pipe()
    pid = os.fork()

    if pid == 0:
        try:
            os.close(read_fd)
            native._harden_process()
            result = native._LIBC.prctl(39, 0, 0, 0, 0)
            os.write(write_fd, b"1" if result == 1 else b"0")
            os.close(write_fd)
            os._exit(0)
        except OSError, RuntimeError, ValueError:
            try:
                os.write(write_fd, b"E")
            finally:
                os._exit(1)

    os.close(write_fd)

    try:
        result = os.read(read_fd, 1)
    finally:
        os.close(read_fd)

    _, status = os.waitpid(pid, 0)

    assert os.WIFEXITED(status)
    assert os.WEXITSTATUS(status) == 0
    assert result == b"1"
