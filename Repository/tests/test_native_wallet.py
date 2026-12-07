import ctypes

from crypto_workstation.native_wallet import (
    _ALLOCATIONS,
    _PAGE_SIZE,
    BIP32_MAIN_PRIVATE,
    _allocate,
    _check,
    _derive_addresses,
    _free_bip32_key,
    _library,
    _new_bip32_key,
    _wipe_free,
    check_secure_memory,
    validate_address,
)


def test_native_bip84_addresses(test_addresses):
    assert len(test_addresses) == 100
    assert len(set(test_addresses)) == 100

    assert test_addresses[0] == ("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")

    assert test_addresses[1] == ("bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g")

    assert all(validate_address(address) for address in test_addresses)


def test_invalid_address_checksum(test_addresses):
    address = test_addresses[0]
    replacement = "q" if address[-1] != "q" else "p"

    assert not validate_address(
        address[:-1] + replacement,
    )


def test_invalid_network_address(test_addresses):
    address = test_addresses[0]

    assert not validate_address(
        address.replace("bc1q", "tb1q", 1),
    )


def test_native_24_word_generation():
    lib = _library()
    entropy = _allocate(lib, 32)
    output = ctypes.c_void_p()

    try:
        _check(
            lib.bip39_mnemonic_from_bytes(
                None,
                ctypes.c_void_p(entropy),
                32,
                ctypes.byref(output),
            )
        )

        assert output.value in _ALLOCATIONS

        mapping = _ALLOCATIONS[output.value][0]

        _check(
            lib.bip39_mnemonic_validate(
                None,
                output,
            )
        )

        # Count words without creating a Python mnemonic string.
        word_count = 1
        position = 0

        while position < 256:
            value = ctypes.c_ubyte.from_address(
                output.value + position,
            ).value

            if value == 0:
                break

            if value == 32:
                word_count += 1

            position += 1

        assert word_count == 24

        _check(lib.wally_free_string(output))
        assert output.value not in _ALLOCATIONS
        assert mapping.closed

        output.value = None

    finally:
        if output.value and output.value in _ALLOCATIONS:
            _check(lib.wally_free_string(output))

        _wipe_free(lib, entropy, 32)


def test_bip32_key_uses_locked_allocator(test_seed):
    lib = _library()

    key = _new_bip32_key(
        lib,
        lib.bip32_key_from_seed_alloc,
        ctypes.c_void_p(test_seed),
        64,
        BIP32_MAIN_PRIVATE,
        0,
    )

    mapping = _ALLOCATIONS[key.value][0]

    _free_bip32_key(lib, key)

    assert key.value is None
    assert mapping.closed


def test_bip32_temporary_keys_are_released(test_seed):
    before = set(_ALLOCATIONS)

    addresses = _derive_addresses(test_seed)

    assert len(addresses) == 100
    assert set(_ALLOCATIONS) == before


def test_secure_memory_page_isolation():
    lib = _library()

    first = _allocate(lib, 64)
    second = _allocate(lib, 64)

    first_mapping = _ALLOCATIONS[first][0]
    second_mapping = _ALLOCATIONS[second][0]

    try:
        assert first != second
        assert first % _PAGE_SIZE == 0
        assert second % _PAGE_SIZE == 0

        assert _ALLOCATIONS[first][2] >= _PAGE_SIZE
        assert _ALLOCATIONS[second][2] >= _PAGE_SIZE

    finally:
        _wipe_free(lib, first, 64)
        _wipe_free(lib, second, 64)

    assert first_mapping.closed
    assert second_mapping.closed


def test_secure_memory_release():
    check_secure_memory()


def test_secure_allocator_zeroes_before_unlock(monkeypatch):
    import crypto_workstation.native_wallet as native

    lib = native._library()
    address = native._allocate(lib, 64)
    mapping = native._ALLOCATIONS[address][0]

    mapping[128:136] = b"WIPECHK!"

    observed = []
    original_unlock = native._unlock_memory

    def inspect_before_unlock(pointer, length):
        observed.append(mapping[128:136] == b"\x00" * 8)
        return original_unlock(pointer, length)

    monkeypatch.setattr(
        native,
        "_unlock_memory",
        inspect_before_unlock,
    )

    native._wipe_free(lib, address, 64)

    assert observed == [True]
    assert address not in native._ALLOCATIONS
    assert mapping.closed


def test_generation_wipes_all_secret_allocations(monkeypatch):
    import crypto_workstation.native_wallet as native

    before = set(native._ALLOCATIONS)

    # Suppress display in the test; the generated mnemonic is never emitted.
    monkeypatch.setattr(native, "_write_bytes", lambda _data: None)
    monkeypatch.setattr(
        native,
        "_write_mnemonic",
        lambda _address, _length: None,
    )

    result = native.generate_addresses(
        lambda: False,
    )

    assert result is None
    assert set(native._ALLOCATIONS) == before
