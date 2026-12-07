from __future__ import annotations

import atexit
import ctypes
import importlib.util
import mmap
import os
import sys

_LIB = None
_LIBC = None
_KERNEL32 = None
_INITIALIZED = False
_OS_READY = False

_ALLOCATIONS: dict[int, tuple[mmap.mmap, object, int]] = {}
_QUARANTINE: list[object] = []

_PAGE_SIZE = mmap.PAGESIZE
_MAX_ALLOCATION = 16 * 1024 * 1024
_BUILD_VERSION = 0x10506

_TTY_FD = None
_CONSOLE_HANDLE = None

BIP32_MAIN_PRIVATE = 0x0488ADE4
BIP32_KEY_PRIVATE = 0
BIP32_KEY_PUBLIC = 1


def _fatal_memory_error() -> None:
    try:
        os.write(2, b"ColdAddr: secure memory failure\n")
    finally:
        os._exit(70)


def _load_os_api() -> None:
    global _LIBC, _KERNEL32, _OS_READY

    if _OS_READY:
        return

    if sys.platform == "linux":
        _LIBC = ctypes.CDLL(None, use_errno=True)

        required = (
            "madvise",
            "mlock",
            "munlock",
            "explicit_bzero",
            "getrandom",
            "prctl",
            "write",
        )

        for name in required:
            if not hasattr(_LIBC, name):
                raise RuntimeError(f"Missing Linux API: {name}")

        _LIBC.madvise.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
        ]
        _LIBC.madvise.restype = ctypes.c_int

        for name in ("mlock", "munlock"):
            function = getattr(_LIBC, name)
            function.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
            ]
            function.restype = ctypes.c_int

        _LIBC.explicit_bzero.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        _LIBC.explicit_bzero.restype = None

        _LIBC.getrandom.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint,
        ]
        _LIBC.getrandom.restype = ctypes.c_ssize_t

        _LIBC.write.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        _LIBC.write.restype = ctypes.c_ssize_t

    elif os.name == "nt":
        _KERNEL32 = ctypes.WinDLL(
            "kernel32",
            use_last_error=True,
        )

        _KERNEL32.VirtualLock.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        _KERNEL32.VirtualLock.restype = ctypes.c_int

        _KERNEL32.VirtualUnlock.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        _KERNEL32.VirtualUnlock.restype = ctypes.c_int

        _KERNEL32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        _KERNEL32.CreateFileW.restype = ctypes.c_void_p

        _KERNEL32.WriteFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        _KERNEL32.WriteFile.restype = ctypes.c_int

        _KERNEL32.SetErrorMode.argtypes = [ctypes.c_uint32]
        _KERNEL32.SetErrorMode.restype = ctypes.c_uint32

    else:
        raise RuntimeError("Unsupported platform.")

    _OS_READY = True


def _zero(address: int, length: int) -> None:
    if not address or length <= 0:
        return

    if sys.platform == "linux":
        _LIBC.explicit_bzero(
            ctypes.c_void_p(address),
            ctypes.c_size_t(length),
        )
        return

    if os.name == "nt" and sys.platform == "win32":
        buffer = (ctypes.c_ubyte * length).from_address(address)

        for index in range(length):
            buffer[index] = 0

        del buffer
        return

    raise RuntimeError("Secure memory zeroing is unsupported on this OS.")


def _lock_memory(address: int, length: int) -> None:
    if sys.platform == "linux":
        if (
            _LIBC.madvise(
                ctypes.c_void_p(address),
                length,
                16,  # MADV_DONTDUMP
            )
            != 0
        ):
            raise OSError(
                ctypes.get_errno(),
                "MADV_DONTDUMP failed.",
            )

        if (
            _LIBC.madvise(
                ctypes.c_void_p(address),
                length,
                18,  # MADV_WIPEONFORK
            )
            != 0
        ):
            raise OSError(
                ctypes.get_errno(),
                "MADV_WIPEONFORK failed.",
            )

        if (
            _LIBC.mlock(
                ctypes.c_void_p(address),
                length,
            )
            != 0
        ):
            raise OSError(
                ctypes.get_errno(),
                "mlock failed.",
            )

        return

    if not _KERNEL32.VirtualLock(
        ctypes.c_void_p(address),
        length,
    ):
        raise OSError(
            ctypes.get_last_error(),
            "VirtualLock failed.",
        )


def _unlock_memory(address: int, length: int) -> None:
    if sys.platform == "linux":
        if (
            _LIBC.munlock(
                ctypes.c_void_p(address),
                length,
            )
            != 0
        ):
            raise OSError(
                ctypes.get_errno(),
                "munlock failed.",
            )

        return

    if not _KERNEL32.VirtualUnlock(
        ctypes.c_void_p(address),
        length,
    ):
        raise OSError(
            ctypes.get_last_error(),
            "VirtualUnlock failed.",
        )


def _secure_malloc(size: int):
    mapping = None
    view = None
    address = 0
    length = 0
    locked = False

    try:
        requested = max(int(size), 1)

        if requested > _MAX_ALLOCATION:
            return None

        length = ((requested + _PAGE_SIZE - 1) // _PAGE_SIZE) * _PAGE_SIZE

        if os.name == "nt":
            mapping = mmap.mmap(
                -1,
                length,
                access=mmap.ACCESS_WRITE,
            )
        else:
            mapping = mmap.mmap(
                -1,
                length,
                flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                prot=mmap.PROT_READ | mmap.PROT_WRITE,
            )

        view = (ctypes.c_ubyte * length).from_buffer(mapping)
        address = ctypes.addressof(view)

        _zero(address, length)
        _lock_memory(address, length)
        locked = True

        _ALLOCATIONS[address] = (
            mapping,
            view,
            length,
        )

        return address

    except BaseException:  # noqa: BLE001 - C callback must not leak exceptions
        if address:
            try:
                _zero(address, length)
            except BaseException:  # noqa: BLE001
                _fatal_memory_error()

        if locked and address:
            try:
                _unlock_memory(address, length)
            except BaseException:  # noqa: BLE001
                if mapping is not None:
                    _QUARANTINE.append((mapping, view))
                    return None

        if view is not None:
            del view

        if mapping is not None:
            try:
                mapping.close()
            except BufferError, OSError:
                _QUARANTINE.append(mapping)

        return None


def _secure_free(pointer) -> None:
    address = int(pointer or 0)

    if address == 0:
        return

    allocation = _ALLOCATIONS.get(address)

    if allocation is None:
        _fatal_memory_error()

    mapping, view, length = allocation

    try:
        _zero(address, length)
    except BaseException:  # noqa: BLE001
        _fatal_memory_error()

    try:
        _unlock_memory(address, length)
    except BaseException:  # noqa: BLE001
        # The memory is zeroed. Retain it rather than reuse it.
        return

    del _ALLOCATIONS[address]
    del view
    del allocation

    try:
        mapping.close()
    except BufferError, OSError:
        _QUARANTINE.append(mapping)


def _secure_bzero(pointer, length: int) -> None:
    try:
        _zero(
            int(pointer or 0),
            int(length),
        )
    except BaseException:  # noqa: BLE001
        _fatal_memory_error()


_MALLOC_CB = ctypes.CFUNCTYPE(
    ctypes.c_void_p,
    ctypes.c_size_t,
)
_FREE_CB = ctypes.CFUNCTYPE(
    None,
    ctypes.c_void_p,
)
_BZERO_CB = ctypes.CFUNCTYPE(
    None,
    ctypes.c_void_p,
    ctypes.c_size_t,
)


class _WallyOperations(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("malloc_fn", _MALLOC_CB),
        ("free_fn", _FREE_CB),
        ("bzero_fn", _BZERO_CB),
        ("ec_nonce_fn", ctypes.c_void_p),
        ("secp_context_fn", ctypes.c_void_p),
        ("get_error_fn", ctypes.c_void_p),
        ("set_error_fn", ctypes.c_void_p),
        ("reserved_3", ctypes.c_void_p),
        ("reserved_4", ctypes.c_void_p),
    ]


_CALLBACKS = (
    _MALLOC_CB(_secure_malloc),
    _FREE_CB(_secure_free),
    _BZERO_CB(_secure_bzero),
)

_OPERATIONS = _WallyOperations(
    ctypes.sizeof(_WallyOperations),
    _CALLBACKS[0],
    _CALLBACKS[1],
    _CALLBACKS[2],
    None,
    None,
    None,
    None,
    None,
    None,
)


def _check(status: int) -> None:
    if status != 0:
        raise RuntimeError(f"libwally error: {status}")


def _library():
    global _LIB, _INITIALIZED

    if _LIB is not None:
        return _LIB

    _load_os_api()

    spec = importlib.util.find_spec("_wallycore")

    if spec is None or not spec.origin:
        raise RuntimeError("libwally extension not found.")

    lib = ctypes.CDLL(
        spec.origin,
        use_errno=True,
    )

    pointer = ctypes.c_void_p
    size = ctypes.c_size_t
    uint32 = ctypes.c_uint32
    pointer_pointer = ctypes.POINTER(pointer)

    lib.wally_set_operations.argtypes = [
        ctypes.POINTER(_WallyOperations),
    ]
    lib.wally_set_operations.restype = ctypes.c_int

    lib.wally_init.argtypes = [uint32]
    lib.wally_init.restype = ctypes.c_int

    lib.wally_cleanup.argtypes = [uint32]
    lib.wally_cleanup.restype = ctypes.c_int

    lib.wally_get_build_version.argtypes = [
        ctypes.POINTER(uint32),
    ]
    lib.wally_get_build_version.restype = ctypes.c_int

    lib.wally_malloc.argtypes = [size]
    lib.wally_malloc.restype = pointer

    lib.wally_free.argtypes = [pointer]
    lib.wally_free.restype = None

    lib.wally_bzero.argtypes = [pointer, size]
    lib.wally_bzero.restype = ctypes.c_int

    lib.wally_free_string.argtypes = [pointer]
    lib.wally_free_string.restype = ctypes.c_int

    lib.wally_secp_randomize.argtypes = [pointer, size]
    lib.wally_secp_randomize.restype = ctypes.c_int

    lib.bip39_mnemonic_from_bytes.argtypes = [
        pointer,
        pointer,
        size,
        pointer_pointer,
    ]
    lib.bip39_mnemonic_from_bytes.restype = ctypes.c_int

    lib.bip39_mnemonic_validate.argtypes = [
        pointer,
        pointer,
    ]
    lib.bip39_mnemonic_validate.restype = ctypes.c_int

    lib.bip39_mnemonic_to_seed512.argtypes = [
        pointer,
        pointer,
        pointer,
        size,
    ]
    lib.bip39_mnemonic_to_seed512.restype = ctypes.c_int

    lib.bip32_key_from_seed_alloc.argtypes = [
        pointer,
        size,
        uint32,
        uint32,
        pointer_pointer,
    ]
    lib.bip32_key_from_seed_alloc.restype = ctypes.c_int

    lib.bip32_key_from_parent_alloc.argtypes = [
        pointer,
        uint32,
        uint32,
        pointer_pointer,
    ]
    lib.bip32_key_from_parent_alloc.restype = ctypes.c_int

    lib.bip32_key_strip_private_key.argtypes = [pointer]
    lib.bip32_key_strip_private_key.restype = ctypes.c_int

    lib.bip32_key_free.argtypes = [pointer]
    lib.bip32_key_free.restype = ctypes.c_int

    lib.wally_bip32_key_to_addr_segwit.argtypes = [
        pointer,
        ctypes.c_char_p,
        uint32,
        pointer_pointer,
    ]
    lib.wally_bip32_key_to_addr_segwit.restype = ctypes.c_int

    lib.wally_addr_segwit_to_bytes.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        uint32,
        pointer,
        size,
        ctypes.POINTER(size),
    ]
    lib.wally_addr_segwit_to_bytes.restype = ctypes.c_int

    lib.wally_addr_segwit_get_version.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        uint32,
        ctypes.POINTER(size),
    ]
    lib.wally_addr_segwit_get_version.restype = ctypes.c_int

    _check(
        lib.wally_set_operations(
            ctypes.byref(_OPERATIONS),
        )
    )

    _LIB = lib

    _check(lib.wally_init(0))
    _INITIALIZED = True

    atexit.register(_cleanup)

    version = uint32()
    _check(
        lib.wally_get_build_version(
            ctypes.byref(version),
        )
    )

    if version.value != _BUILD_VERSION:
        raise RuntimeError("Unexpected libwally version.")

    return lib


def _cleanup() -> None:
    global _INITIALIZED

    if _LIB is not None and _INITIALIZED:
        status = _LIB.wally_cleanup(0)
        _INITIALIZED = False

        if status != 0:
            try:
                os.write(2, b"ColdAddr: native cleanup warning\n")
            except OSError:
                pass

    # Clean any outstanding native allocations.
    for address in list(_ALLOCATIONS):
        _secure_free(ctypes.c_void_p(address))


def _harden_process() -> None:
    _load_os_api()

    if sys.platform == "linux":
        import resource

        os.umask(0o077)

        resource.setrlimit(
            resource.RLIMIT_CORE,
            (0, 0),
        )

        _LIBC.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        _LIBC.prctl.restype = ctypes.c_int

        if _LIBC.prctl(4, 0, 0, 0, 0) != 0:
            raise OSError(
                ctypes.get_errno(),
                "PR_SET_DUMPABLE failed.",
            )

        if _LIBC.prctl(38, 1, 0, 0, 0) != 0:
            raise OSError(
                ctypes.get_errno(),
                "PR_SET_NO_NEW_PRIVS failed.",
            )

        return

    if os.name == "nt" and sys.platform == "win32":
        # Suppress selected Windows error dialogs only.
        # This does not disable crash dumps or hibernation files.
        _KERNEL32.SetErrorMode(
            0x0001 | 0x0002 | 0x8000,
        )
        return

    raise RuntimeError("ColdAddr secure memory is unsupported on this OS.")


def _allocate(lib, length: int) -> int:
    pointer = lib.wally_malloc(length)

    if not pointer:
        raise MemoryError("Locked allocation failed.")

    address = int(pointer)

    if address not in _ALLOCATIONS:
        _fatal_memory_error()

    return address


def _wipe_free(lib, address: int, length: int) -> None:
    _check(
        lib.wally_bzero(
            ctypes.c_void_p(address),
            length,
        )
    )

    lib.wally_free(ctypes.c_void_p(address))

    if address in _ALLOCATIONS:
        _fatal_memory_error()


def _random_fill(address: int, length: int) -> None:
    if sys.platform == "linux":
        offset = 0

        while offset < length:
            result = _LIBC.getrandom(
                ctypes.c_void_p(address + offset),
                length - offset,
                0,
            )

            if result < 0:
                error = ctypes.get_errno()

                if error == 4:
                    continue

                raise OSError(error, "getrandom failed.")

            if result == 0:
                raise RuntimeError("Random generator returned no data.")

            offset += result

        return

    if os.name == "nt":
        bcrypt = ctypes.WinDLL("bcrypt.dll")

        bcrypt.BCryptGenRandom.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        bcrypt.BCryptGenRandom.restype = ctypes.c_long

        status = bcrypt.BCryptGenRandom(
            None,
            ctypes.c_void_p(address),
            length,
            0x00000002,
        )

        if status != 0:
            raise OSError(status, "BCryptGenRandom failed.")

        return

    raise RuntimeError("Unsupported random generator.")


def _new_bip32_key(lib, function, *args) -> ctypes.c_void_p:
    output = ctypes.c_void_p()

    _check(
        function(
            *args,
            ctypes.byref(output),
        )
    )

    if not output.value:
        raise RuntimeError("BIP32 key allocation failed.")

    if output.value not in _ALLOCATIONS:
        _fatal_memory_error()

    return output


def _free_bip32_key(lib, key: ctypes.c_void_p) -> None:
    if not key.value:
        return

    address = key.value

    if address not in _ALLOCATIONS:
        _fatal_memory_error()

    status = lib.bip32_key_free(key)

    # The custom allocator must receive the release callback.
    if status != 0 or address in _ALLOCATIONS:
        if address in _ALLOCATIONS:
            _secure_free(ctypes.c_void_p(address))

        key.value = None
        raise RuntimeError("BIP32 secure release failed.")

    key.value = None


def _free_string(lib, value: ctypes.c_void_p) -> None:
    if not value.value:
        return

    address = value.value

    if address not in _ALLOCATIONS:
        _fatal_memory_error()

    status = lib.wally_free_string(value)

    if status != 0 or address in _ALLOCATIONS:
        if address in _ALLOCATIONS:
            _secure_free(ctypes.c_void_p(address))

        value.value = None
        raise RuntimeError("Native string release failed.")

    value.value = None


def _terminal_fd() -> int:
    global _TTY_FD

    if os.name == "nt":
        raise RuntimeError("POSIX terminal unavailable.")

    if _TTY_FD is None:
        _TTY_FD = os.open(
            "/dev/tty",
            os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
        )

    return _TTY_FD


def _console_handle():
    global _CONSOLE_HANDLE

    if _CONSOLE_HANDLE is None:
        invalid = ctypes.c_void_p(-1).value

        handle = _KERNEL32.CreateFileW(
            "CONOUT$",
            0x40000000,
            3,
            None,
            3,
            0x80,
            None,
        )

        if handle is None or handle == invalid:
            raise OSError(
                ctypes.get_last_error(),
                "Windows console unavailable.",
            )

        _CONSOLE_HANDLE = handle

    return _CONSOLE_HANDLE


def _write_pointer(address: int, length: int) -> None:
    offset = 0

    if os.name == "nt":
        handle = _console_handle()

        while offset < length:
            written = ctypes.c_uint32()

            result = _KERNEL32.WriteFile(
                handle,
                ctypes.c_void_p(address + offset),
                length - offset,
                ctypes.byref(written),
                None,
            )

            if not result or written.value == 0:
                raise OSError(
                    ctypes.get_last_error(),
                    "Console write failed.",
                )

            offset += written.value

        return

    fd = _terminal_fd()

    while offset < length:
        result = _LIBC.write(
            fd,
            ctypes.c_void_p(address + offset),
            length - offset,
        )

        if result < 0:
            error = ctypes.get_errno()

            if error == 4:
                continue

            raise OSError(error, "Terminal write failed.")

        if result == 0:
            raise OSError("Terminal write returned no data.")

        offset += result


def _write_bytes(data: bytes) -> None:
    # Only fixed public labels and terminal control bytes use this path.
    buffer = ctypes.create_string_buffer(data)

    _write_pointer(
        ctypes.addressof(buffer),
        len(data),
    )


def _write_mnemonic(address: int, length: int) -> None:
    start = 0
    word_index = 1

    for position in range(length + 1):
        at_end = position == length

        at_space = (
            not at_end and ctypes.c_ubyte.from_address(address + position).value == 32
        )

        if at_end or at_space:
            _write_bytes(
                f"{word_index:02d}. ".encode("ascii"),
            )

            # The mnemonic word is written directly from native memory.
            _write_pointer(
                address + start,
                position - start,
            )

            _write_bytes(b"\n")

            word_index += 1
            start = position + 1

    if word_index != 25:
        raise RuntimeError("Invalid 24-word mnemonic.")


def clear_terminal() -> None:
    _write_bytes(b"\x1b[3J\x1b[2J\x1b[H")


def validate_address(address: str) -> bool:
    if (
        type(address) is not str
        or len(address) != 42
        or not address.startswith("bc1q")
        or not address.isascii()
        or not address.islower()
    ):
        return False

    lib = _library()
    encoded = address.encode("ascii")

    script = (ctypes.c_ubyte * 42)()
    written = ctypes.c_size_t()
    version = ctypes.c_size_t()

    if (
        lib.wally_addr_segwit_to_bytes(
            encoded,
            b"bc",
            0,
            ctypes.cast(script, ctypes.c_void_p),
            len(script),
            ctypes.byref(written),
        )
        != 0
    ):
        return False

    if (
        lib.wally_addr_segwit_get_version(
            encoded,
            b"bc",
            0,
            ctypes.byref(version),
        )
        != 0
    ):
        return False

    return (
        version.value == 0
        and written.value == 22
        and script[0] == 0
        and script[1] == 20
    )


def _derive_addresses(seed_address: int) -> list[str]:
    lib = _library()

    keys: list[ctypes.c_void_p] = []
    addresses: list[str] = []

    def derive(parent, child_num: int, flags: int):
        key = _new_bip32_key(
            lib,
            lib.bip32_key_from_parent_alloc,
            parent,
            child_num,
            flags,
        )

        keys.append(key)
        return key

    try:
        master = _new_bip32_key(
            lib,
            lib.bip32_key_from_seed_alloc,
            ctypes.c_void_p(seed_address),
            64,
            BIP32_MAIN_PRIVATE,
            0,
        )
        keys.append(master)

        purpose = derive(
            master,
            0x80000054,
            BIP32_KEY_PRIVATE,
        )

        coin = derive(
            purpose,
            0x80000000,
            BIP32_KEY_PRIVATE,
        )

        account = derive(
            coin,
            0x80000000,
            BIP32_KEY_PRIVATE,
        )

        # Convert the account node to public-only form.
        _check(lib.bip32_key_strip_private_key(account))

        external = derive(
            account,
            0,
            BIP32_KEY_PUBLIC,
        )

        # The hardened private hierarchy is no longer needed.
        for key in (
            account,
            coin,
            purpose,
            master,
        ):
            _free_bip32_key(lib, key)

        # Derive only normal public children after this point.
        for index in range(100):
            child = derive(
                external,
                index,
                BIP32_KEY_PUBLIC,
            )

            output = ctypes.c_void_p()

            try:
                _check(
                    lib.wally_bip32_key_to_addr_segwit(
                        child,
                        b"bc",
                        0,
                        ctypes.byref(output),
                    )
                )

                if not output.value or output.value not in _ALLOCATIONS:
                    _fatal_memory_error()

                # The address is public data.
                address = ctypes.string_at(
                    output.value,
                ).decode("ascii")

                if not validate_address(address):
                    raise RuntimeError("Generated address invalid.")

                addresses.append(address)

            finally:
                if output.value:
                    _free_string(lib, output)

                _free_bip32_key(lib, child)

        if len(addresses) != 100:
            raise RuntimeError("Invalid address count.")

        if len(set(addresses)) != 100:
            raise RuntimeError("Duplicate receiving addresses.")

        return addresses

    finally:
        # Any key still owned by this function is wiped and released.
        for key in reversed(keys):
            if key.value:
                _free_bip32_key(lib, key)


def generate_addresses(backup_prompt) -> list[str] | None:
    _harden_process()
    lib = _library()

    # Entropy (32), secp blinding data (32), BIP39 seed (64).
    work = _allocate(lib, 128)

    entropy = work
    blind = work + 32
    seed = work + 64

    phrase = ctypes.c_void_p()

    try:
        _random_fill(entropy, 32)
        _random_fill(blind, 32)

        _check(
            lib.wally_secp_randomize(
                ctypes.c_void_p(blind),
                32,
            )
        )

        _check(
            lib.bip39_mnemonic_from_bytes(
                None,
                ctypes.c_void_p(entropy),
                32,
                ctypes.byref(phrase),
            )
        )

        if not phrase.value or phrase.value not in _ALLOCATIONS:
            _fatal_memory_error()

        _check(
            lib.bip39_mnemonic_validate(
                None,
                phrase,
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

        addresses = _derive_addresses(seed)

        # Clear entropy, blinding bytes and Seed before displaying words.
        _wipe_free(lib, work, 128)
        work = 0

        # Count the words directly in the native mnemonic allocation.
        phrase_length = 0

        while phrase_length < 256:
            value = ctypes.c_ubyte.from_address(
                phrase.value + phrase_length,
            ).value

            if value == 0:
                break

            phrase_length += 1

        if not phrase_length or phrase_length >= 256:
            raise RuntimeError("Invalid mnemonic buffer.")

        _write_bytes(b"\nRecovery phrase\n")
        _write_mnemonic(
            phrase.value,
            phrase_length,
        )
        _write_bytes(b"\n")

        if backup_prompt():
            return addresses

        return None

    finally:
        if phrase.value:
            _free_string(lib, phrase)

        if work:
            _wipe_free(lib, work, 128)


def check_secure_memory() -> None:
    lib = _library()
    address = _allocate(lib, 64)

    # Keep only the mapping reference. Do not retain its exported view.
    mapping = _ALLOCATIONS[address][0]
    length = _ALLOCATIONS[address][2]

    if address % _PAGE_SIZE != 0:
        raise RuntimeError("Allocation is not page-aligned.")

    if length % _PAGE_SIZE != 0:
        raise RuntimeError("Allocation size is not page-aligned.")

    mapping[128:136] = b"WIPECHK!"

    _wipe_free(lib, address, 64)

    if address in _ALLOCATIONS:
        raise RuntimeError("Allocation was not removed.")

    if not mapping.closed:
        raise RuntimeError("Allocation mapping was not closed.")
