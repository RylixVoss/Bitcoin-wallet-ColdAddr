# ColdAddr

**Privacy-First Offline Bitcoin Wallet**

**Bitcoin Offline Receiving Address Generation and Management**

ColdAddr is a privacy-first, non-custodial offline Bitcoin wallet focused on receiving-address generation and management.

Built around offline operation, local data ownership, and security engineering, ColdAddr is designed to minimize reliance on third-party wallet services, centralized infrastructure, and cloud-based wallet platforms.

Users retain control of their local wallet environment and data. The Python source code is publicly available for inspection.

## Core Features

- Bitcoin Mainnet
- BIP39 English 24-word recovery phrase
- BIP32 hierarchical deterministic key derivation
- BIP84 Native SegWit receiving addresses
- Derivation path: `m/84'/0'/0'/0/i`
- 100 sequential receiving addresses
- Non-custodial architecture
- Offline operation without telemetry
- Local wallet data storage
- Cross-platform native security mechanisms
- Publicly reviewable Python source code

## Security Engineering

ColdAddr integrates operating-system-native memory protection, cryptographically secure random-number generation, sensitive-data destruction, process hardening, and minimal persistent wallet-data storage.

### Linux

The Linux implementation integrates:

- Native memory allocation and locking using `mmap` and `mlock`
- `MADV_DONTDUMP` memory protection
- Native sensitive-memory clearing using `explicit_bzero`
- Core-dump restrictions
- Process dumpability restrictions
- `PR_SET_NO_NEW_PRIVS`
- Restrictive file-creation permissions through `umask`

### Windows

The Windows implementation integrates:

- Native memory locking with `VirtualLock`
- Native memory unlocking with `VirtualUnlock`
- Cryptographically secure random-number generation with `BCryptGenRandom`
- Sensitive native-buffer overwriting
- Windows process error-mode configuration

### Cross-Platform Security Validation

Project records show 35 rounds of security testing and validation on Windows and 49 rounds on Linux.


Validation covers wallet creation, address management, native memory handling, sensitive-data destruction, wallet-file storage, wallet identity fingerprint verification, process security configuration, and platform-specific memory protection.


## Wallet Data Protection

The persistent wallet file stores wallet metadata and public receiving addresses.

It does not store the recovery phrase, mnemonic seed, or private keys.

The wallet identity fingerprint is calculated using SHA-256 over the wallet format version, network, derivation path, and ordered receiving-address list. The program displays this fingerprint and asks you to record it separately. ColdAddr does not save a separate fingerprint file.

## Operating Scope

ColdAddr is focused on offline receiving-address generation and management.

It does not connect to the Bitcoin network, query balances or transaction history, determine address usage, sign transactions, or broadcast transactions.

Incoming payments must be verified independently using a trusted Bitcoin network source.

## Supported Platforms

- Windows x86-64
- Linux x86-64

Each platform uses its corresponding native security mechanisms and separately built executable.

## Documentation

- [Chinese User Manual](docs/Chinese%20User%20Manual.rtf)
- [English User Manual](docs/English%20User%20Manual.rtf)
- [Security Policy](SECURITY.md)

## Development

Runtime requirements:


- Python 3.14
- `platformdirs`
- `wallycore`

Development tools:

- `pytest`

- `ruff`

Run tests:

```bash
python -m pytest -vv
```

Code quality:

```bash
ruff check src tests
ruff format --check src tests
```

## Downloads

Available release files:


- Windows x86-64: `ColdAddr.exe` or `ColdAddr-windows-x86_64.zip`
- Linux x86-64: `ColdAddr` or `ColdAddr-linux-x86_64.tar.gz`
- SHA-256 checksums: `SHA256SUMS.txt`

