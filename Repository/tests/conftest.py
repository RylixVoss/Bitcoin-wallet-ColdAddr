import ctypes

import pytest

from crypto_workstation.native_wallet import (
    _allocate,
    _check,
    _derive_addresses,
    _library,
    _random_fill,
    _wipe_free,
)

# Public BIP39 test vector only. Never use it for real funds.
TEST_PHRASE = (
    b"abandon abandon abandon abandon abandon abandon "
    b"abandon abandon abandon abandon abandon about"
)


@pytest.fixture(scope="session")
def test_seed():
    lib = _library()

    phrase = ctypes.create_string_buffer(TEST_PHRASE)
    seed = _allocate(lib, 64)
    blind = _allocate(lib, 32)

    try:
        _random_fill(blind, 32)

        _check(
            lib.wally_secp_randomize(
                ctypes.c_void_p(blind),
                32,
            )
        )

        _check(
            lib.bip39_mnemonic_to_seed512(
                phrase,
                None,
                ctypes.c_void_p(seed),
                64,
            )
        )

        yield seed

    finally:
        _wipe_free(lib, blind, 32)
        _wipe_free(lib, seed, 64)


@pytest.fixture(scope="session")
def test_addresses(test_seed):
    return _derive_addresses(test_seed)
