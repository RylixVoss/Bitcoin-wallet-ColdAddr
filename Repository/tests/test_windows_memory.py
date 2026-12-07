import os
import sys

import pytest

from crypto_workstation import native_wallet as native

pytestmark = pytest.mark.skipif(
    os.name != "nt" or sys.platform != "win32",
    reason="Windows-native API test.",
)


def test_windows_secure_memory_lock_zero_random_and_unlock():
    native._harden_process()

    assert native._OS_READY
    assert native._KERNEL32 is not None

    address = native._secure_malloc(128)
    assert address is not None
    assert address in native._ALLOCATIONS

    mapping = native._ALLOCATIONS[address][0]
    length = native._ALLOCATIONS[address][2]

    try:
        mapping[128:137] = b"WINSECRET"

        # Verify that the entire locked allocation is cleared.
        native._zero(address, length)

        assert mapping[128:137] == b"\x00" * 9
        assert mapping[:] == b"\x00" * length

        # Verify Windows system-preferred cryptographic RNG.
        native._random_fill(address, 32)

        random_data = bytes(mapping[:32])

        assert len(random_data) == 32
        assert any(random_data)

    finally:
        if address in native._ALLOCATIONS:
            native._secure_free(address)

    assert address not in native._ALLOCATIONS
    assert mapping.closed
