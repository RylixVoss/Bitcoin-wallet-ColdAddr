# ColdAddr

# BACK UP. CONFIRM. COLDADDR DESTROYS THE RECOVERY DATA IT MANAGES.

**YOUR 24-WORD RECOVERY PHRASE. YOUR WALLET. YOUR CONTROL.**

**ADVANCED SECURITY ENGINEERING · NATIVE MEMORY PROTECTION · RECOVERY-DATA DESTRUCTION · OFFLINE PRIVACY**

ColdAddr is a security-engineered, privacy-preserving, non-custodial offline Bitcoin wallet application designed for Bitcoin Mainnet receiving-address generation and management.

**SECURITY AND PRIVACY ARE THE TWO HIGHEST-LEVEL AND EQUALLY IMPORTANT ENGINEERING PRIORITIES OF COLDADDR.**

They govern the application's complete architecture, including cryptographic operations, recovery phrase processing, sensitive-data destruction, native memory protection, operating-system process hardening, persistent storage, and offline operation.

ColdAddr integrates dedicated Windows and Linux security implementations, native operating-system memory-management facilities, cryptographically secure random-number generation, explicit sensitive-memory clearing, process-security restrictions, and minimal persistent wallet storage.

**SECURITY BY ENGINEERING. PRIVACY BY ARCHITECTURE. USER CONTROL BY DESIGN.**

---

# 1. RECOVERY PHRASE DESTRUCTION AND RECOVERY-DATA REMOVAL

## BACK UP. CONFIRM. IMMEDIATE RECOVERY-DATA CLEARING.

ColdAddr uses a BIP39 English 24-word recovery phrase generated through cryptographically secure random-number generation.

Recovery phrase protection and destruction are central components of ColdAddr's security architecture.

### RECOVERY PHRASE BACKUP AND DESTRUCTION LIFECYCLE

ColdAddr's recovery-material workflow:

1. Generate the 24-word recovery phrase locally.
2. Display the recovery phrase for independent recording.
3. Allow the user to confirm that the recovery phrase has been recorded.
4. Immediately initiate the recovery-data clearing procedure after confirmation.
5. Clear application-managed recovery material using explicit memory-clearing and native-buffer overwriting mechanisms.
6. Continue wallet management without retaining the recovery phrase in the persistent wallet file.

**AFTER BACKUP CONFIRMATION, COLDADDR INITIATES THE DESTRUCTION AND CLEARING OF THE RECOVERY DATA IT MANAGES.**

The clearing implementation addresses:

- BIP39 recovery phrase data.
- Mnemonic seed data.
- Derived private-key material.
- Other sensitive cryptographic information handled during wallet operations.

### LINUX RECOVERY-DATA DESTRUCTION

The Linux implementation uses:

- `explicit_bzero` for explicit sensitive-memory clearing.
- `mlock` for native memory locking.
- `MADV_DONTDUMP` for excluding designated memory regions from core dumps.
- Core-dump restrictions and process dumpability controls.

### WINDOWS RECOVERY-DATA DESTRUCTION

The Windows implementation uses:

- Native sensitive-buffer overwriting.
- `VirtualLock` for native memory locking.
- `VirtualUnlock` for memory unlocking.

These mechanisms form the foundation of ColdAddr's application-level recovery-data clearing and sensitive-memory protection.

### NO PERSISTENT RECOVERY COPY

ColdAddr's persistent wallet file does not contain:

- Recovery phrases.
- Mnemonic seeds.
- Private keys.

ColdAddr does not maintain:

- A persistent recovery copy.
- A centralized recovery database.
- Cloud-based wallet recovery.
- A custodial recovery service.
- A remote recovery account.

**COLDADDR DOES NOT KEEP A SECOND PERSISTENT RECOVERY COPY.**

After the application's recovery-data clearing procedure, wallet management continues using wallet metadata and public receiving addresses.

### YOUR RECOVERY PHRASE IS YOUR CONTROL

The independently recorded 24-word recovery phrase is the essential recovery credential for the wallet.

Its ownership and storage remain under the user's control.

**BACK IT UP. PROTECT IT. NEVER LOSE IT.**

A valid recovery phrase can be used to reconstruct the corresponding wallet in compatible software. Losing the recovery phrase without an independent backup may result in permanent loss of access to the wallet.

---

# 2. CROSS-PLATFORM SECURITY ENGINEERING, TESTING AND VALIDATION

84 RECORDED SECURITY TESTING AND VALIDATION ROUNDS

WINDOWS: 35 ROUNDS

LINUX: 49 ROUNDS

OTAL: 84 ROUNDS

ColdAddr's security engineering incorporates extensive, dedicated testing and validation across both supported operating systems.

Project records document:

| Platform | Security testing and validation |
|---|---:|
| Windows x86-64 | **35 rounds** |
| Linux x86-64 | **49 rounds** |
| Combined total | **84 rounds** |

**84 DOCUMENTED SECURITY TESTING AND VALIDATION ROUNDS ACROSS TWO NATIVE OPERATING-SYSTEM IMPLEMENTATIONS.**

These efforts cover the application's security architecture as an integrated system, from recovery phrase generation and cryptographic processing to native memory protection, sensitive-data destruction, process hardening, and persistent wallet storage and COMPREHENSIVE SECURITY VALIDATION COVERAGE

2.1 Recovery Phrase and Cryptographic Secret Security

Recovery phrases, mnemonic seeds, and private-key material represent the most sensitive information handled by a Bitcoin wallet.

Cross-platform validation covers:

- BIP39 recovery phrase generation and handling.
- Recovery phrase processing.
- Mnemonic seed handling.
- Derived private-key material handling.
- Recovery-data lifecycle management.
- Recovery-data clearing procedures.
- Sensitive-memory clearing.
- Native-buffer overwriting.
- Recovery-material exclusion from persistent wallet files.
- Private-key exclusion from persistent wallet files.

These areas address the handling, protection, clearing, and persistent-storage exclusion of cryptographic recovery material throughout wallet operations.

2.2 Native Memory Protection and Sensitive-Data Destruction

Native memory security is a central component of ColdAddr's engineering.

Cross-platform validation covers:

- Native memory allocation.
- Memory locking.
- Memory unlocking.
- Memory-dump exclusion.
- Core-dump restrictions.
- Sensitive-buffer clearing.
- Native memory overwriting.
- Memory lifecycle management.
- Platform-specific memory-protection behavior.

Linux integrates `mmap`, `mlock`, `MADV_DONTDUMP`, and `explicit_bzero`.

Windows integrates `VirtualLock`, `VirtualUnlock`, and sensitive native-buffer overwriting.

These mechanisms address different aspects of memory allocation, exposure reduction, and sensitive-data clearing.

2.3 Cryptographic Randomness and Deterministic Key Derivation

ColdAddr's cryptographic architecture is based on cryptographically secure random-number generation and standardized Bitcoin hierarchical deterministic derivation.

Validation covers:

- Cryptographically secure random-number generation.
- BIP39 mnemonic generation and processing.
- BIP32 hierarchical deterministic key derivation.
- BIP84 Native SegWit address derivation.
- Bitcoin Mainnet derivation-path handling.
- Receiving-address generation.
- Wallet initialization.
- Wallet creation and address-management behavior.

The Windows implementation integrates `BCryptGenRandom` for native cryptographically secure random-number generation.

The wallet architecture uses the derivation path `m/84'/0'/0'/0/i` to generate 100 sequential Bitcoin Mainnet receiving addresses.

2.4 Operating-System Process Security and Execution Hardening

The cross-platform validation covers native operating-system process-security mechanisms.

**Linux security areas:**

- Process dumpability restrictions.
- Core-dump restrictions.
- `PR_SET_NO_NEW_PRIVS`.
- Restrictive file-creation permissions through `umask`.
- Native memory-management behavior.

**Windows security areas:**

- Native virtual-memory management.
- Memory-locking behavior.
- Sensitive native-buffer handling.
- Cryptographic API integration.
- Windows process error-mode configuration.

These mechanisms address the local execution environment in which recovery material is generated and processed.
2.5 Persistent Wallet Storage and Data Minimization

ColdAddr deliberately limits the contents of persistent wallet files.

Cross-platform validation covers:

- Wallet-file creation.
- Wallet-file structure.
- Wallet metadata storage.
- Public receiving-address storage.
- Address-management information.
- Next-address index handling.
- Persistent sensitive-data minimization.
- Recovery phrase exclusion.
- Mnemonic seed exclusion.
- Private-key exclusion.
- File-creation permission behavior.

The persistent wallet file stores the information required for local receiving-address management without retaining recovery phrases, mnemonic seeds, or private keys.

2.6 Wallet Identity and SHA-256 Fingerprint Verification

Wallet identity verification is another component of ColdAddr's security validation.

Validation covers:

- SHA-256 fingerprint calculation.
- Wallet format version identification.
- Bitcoin network identification.
- Derivation-path identification.
- Ordered receiving-address list verification.
- Fingerprint consistency.
- Independent fingerprint recording behavior.

The fingerprint enables comparison of wallet identity information independently of the next receiving-address index.

2.7 Integrated Windows and Linux Security Validation

Windows and Linux are treated as two dedicated security environments.

The combined validation effort covers interactions between:

- Recovery phrase processing.
- Cryptographic operations.
- Native memory allocation.
- Memory locking and unlocking.
- Memory-dump and core-dump protections.
- Sensitive-data clearing and overwriting.
- Process-security configuration.
- Persistent wallet storage.
- Wallet identity verification.

Each platform uses its corresponding native operating-system facilities.

The Linux implementation integrates native Linux memory-management and process-security interfaces. The Windows implementation integrates native Windows memory-management and cryptographic interfaces.

**35 WINDOWS ROUNDS + 49 LINUX ROUNDS = 84 DOCUMENTED CROSS-PLATFORM SECURITY TESTING AND VALIDATION ROUNDS.**

This integrated security engineering effort spans the complete wallet workflow: recovery phrase generation, cryptographic processing, native memory protection, sensitive-data destruction, process hardening, and persistent wallet-data protection.

---

# 3. LINUX SECURITY ENGINEERING — NATIVE MEMORY AND PROCESS PROTECTION

## LINUX NATIVE OPERATING-SYSTEM SECURITY INTEGRATION

ColdAddr's Linux implementation integrates native Linux memory-management and process-security facilities.

These mechanisms provide multiple complementary layers of protection for designated sensitive memory regions and the application's local execution environment.

### 3.1 `mmap` — Native Memory Allocation

ColdAddr uses `mmap` for native memory allocation.

This enables the security implementation to manage designated memory regions through native operating-system memory facilities.

It supports controlled handling of sensitive information during cryptographic and wallet operations.

### 3.2 `mlock` — Memory Locking

ColdAddr integrates `mlock` to lock designated memory pages into physical memory.

This reduces exposure of those regions through ordinary memory paging and swapping.

It contributes to reducing unnecessary disk-backed exposure of sensitive recovery and cryptographic information during application execution.

### 3.3 `MADV_DONTDUMP` — Memory-Dump Exclusion

ColdAddr uses `MADV_DONTDUMP` to mark designated memory regions for exclusion from core dumps.

This reduces the possibility that sensitive contents in those regions will be included in ordinary core-dump output.

Memory-dump exclusion complements memory locking and sensitive-data clearing.

### 3.4 `explicit_bzero` — Explicit Sensitive-Memory Clearing

`explicit_bzero` explicitly overwrites memory contents with zeroes.

Unlike ordinary memory-clearing operations that a compiler might optimize away, this function is designed to ensure that the clearing operation is actually performed.

ColdAddr integrates this mechanism into its Linux recovery-data clearing and sensitive-memory destruction implementation.

It is particularly important for clearing application-managed recovery material and other sensitive cryptographic data after their intended use.

### 3.5 Core-Dump Restrictions

Core-dump restrictions reduce unnecessary exposure of process memory through diagnostic dump files.

Combined with `MADV_DONTDUMP`, these controls provide additional protection for designated sensitive memory regions.

### 3.6 Process Dumpability Restrictions

Linux process dumpability restrictions limit ordinary process memory-dumping behavior.

This complements memory locking, dump exclusion, and sensitive-memory clearing.

### 3.7 `PR_SET_NO_NEW_PRIVS` — Process Privilege Hardening

ColdAddr integrates `PR_SET_NO_NEW_PRIVS` as a Linux process-hardening mechanism.

It prevents a process from gaining additional privileges through subsequent execution.

This strengthens process-security configuration.

### 3.8 `umask` — Restrictive File-Creation Permissions

ColdAddr uses `umask` to apply restrictive default permissions to newly created files.

This reduces unnecessary default access to locally stored wallet information.

### LINUX SECURITY ARCHITECTURE

The Linux implementation brings together:

- Native memory allocation.
- Memory locking.
- Memory-dump exclusion.
- Explicit sensitive-memory clearing.
- Core-dump restrictions.
- Process dumpability restrictions.
- Process privilege hardening.
- Restrictive file-creation permissions.

**LINUX SECURITY COMBINES NATIVE MEMORY-MANAGEMENT CONTROLS, EXPLICIT SENSITIVE-DATA CLEARING, AND OPERATING-SYSTEM PROCESS HARDENING.**

---

# 4. WINDOWS SECURITY ENGINEERING — NATIVE MEMORY AND CRYPTOGRAPHIC PROTECTION

## WINDOWS NATIVE MEMORY-MANAGEMENT AND CRYPTOGRAPHIC INTEGRATION

The Windows implementation integrates native Windows memory-management and cryptographic facilities.

These mechanisms support sensitive-memory protection, native-buffer overwriting, cryptographically secure randomness, and process configuration.

### 4.1 `VirtualLock` — Native Memory Locking

ColdAddr integrates `VirtualLock` to lock designated virtual-memory pages into physical memory.

This reduces the risk that those pages will be written to the paging file through ordinary memory-management operations.

It contributes to reducing disk-backed exposure of sensitive information handled during wallet operations.

### 4.2 `VirtualUnlock` — Memory-Lock Management

`VirtualUnlock` releases memory locking after the protected region is no longer required.

It forms part of the native memory-management lifecycle.

### 4.3 Sensitive Native-Buffer Overwriting

ColdAddr incorporates sensitive native-buffer overwriting into its Windows security implementation.

This mechanism replaces designated sensitive memory contents after their intended use.

It contributes to recovery-material and cryptographic-data clearing within the application's native security implementation.

### 4.4 `BCryptGenRandom` — Cryptographically Secure Random-Number Generation

ColdAddr integrates Windows `BCryptGenRandom` for cryptographically secure random-number generation.

This is an important component of recovery phrase generation and cryptographic initialization.

It uses the Windows native cryptographic interface rather than ordinary non-cryptographic random-number generation.

### 4.5 Windows Process Error-Mode Configuration

ColdAddr integrates Windows process error-mode configuration as part of its platform-specific process setup.

### WINDOWS SECURITY ARCHITECTURE

The Windows implementation combines:

- Native virtual-memory locking.
- Native memory-lock management.
- Sensitive native-buffer overwriting.
- Cryptographically secure random-number generation.
- Windows-native process configuration.

**WINDOWS SECURITY COMBINES NATIVE MEMORY-MANAGEMENT AND CRYPTOGRAPHIC FACILITIES WITH DEDICATED SENSITIVE-BUFFER CLEARING MECHANISMS.**

---

# 5. DEFENSE IN DEPTH — COMPLETE SENSITIVE-DATA LIFECYCLE

ColdAddr treats recovery-material security as a complete lifecycle.

The objective is to reduce unnecessary exposure while sensitive information is generated, processed, handled in memory, and cleared after use.

| Lifecycle stage | Integrated security mechanism |
|---|---|
| Recovery phrase generation | Cryptographically secure random-number generation |
| Recovery phrase processing | Local application processing |
| Hierarchical key derivation | BIP32 |
| Native memory allocation | `mmap` and native Windows memory management |
| Memory locking | `mlock` and `VirtualLock` |
| Memory-dump exposure reduction | `MADV_DONTDUMP` and core-dump restrictions |
| Sensitive-data clearing | `explicit_bzero` and Windows native-buffer overwriting |
| Persistent wallet storage | Exclusion of recovery phrases, mnemonic seeds, and private keys |

Linux uses `explicit_bzero` for explicit memory clearing.

Windows uses sensitive native-buffer overwriting.

Memory locking and memory-dump exclusion complement these clearing operations by reducing other exposure paths during application execution.

**THE PROTECTION STRATEGY COMBINES CRYPTOGRAPHIC, MEMORY-MANAGEMENT, PROCESS-SECURITY, AND PERSISTENT-STORAGE MEASURES.**

---

# 6. CRYPTOGRAPHIC SECURITY AND BITCOIN WALLET STANDARDS

ColdAddr follows established Bitcoin wallet standards.

| Standard | Implementation |
|---|---|
| BIP39 | English 24-word recovery phrase |
| BIP32 | Hierarchical deterministic key derivation |
| BIP84 | Native SegWit receiving addresses |

**Bitcoin Mainnet derivation path:**

`m/84'/0'/0'/0/i`

ColdAddr generates 100 sequential receiving addresses.

Recovery phrase generation uses cryptographically secure random-number generation.

The wallet architecture uses standardized hierarchical deterministic derivation and structured receiving-address management.

Recovery phrases, mnemonic seeds, and private keys are not stored in persistent wallet files.

---

# 7. MINIMAL PERSISTENT WALLET STORAGE

## THE PERSISTENT WALLET FILE DOES NOT CONTAIN RECOVERY SECRETS.

ColdAddr deliberately minimizes the information retained in persistent wallet storage.

The wallet file contains:

- Wallet metadata.
- Public receiving addresses.
- Address-management information.
- The next receiving-address index.

It does not contain:

- BIP39 recovery phrases.
- Mnemonic seeds.
- Private keys.

This architecture minimizes sensitive cryptographic material retained in persistent wallet storage.

A copied wallet file alone does not contain the recovery phrase or private keys required to reconstruct the wallet's spending authority.

**PERSISTENT WALLET STORAGE IS LIMITED TO THE INFORMATION REQUIRED FOR LOCAL RECEIVING-ADDRESS MANAGEMENT.**

---

# 8. SHA-256 WALLET IDENTITY FINGERPRINT

ColdAddr calculates a wallet identity fingerprint using SHA-256.

The fingerprint covers:

- Wallet format version.
- Bitcoin network.
- Derivation path.
- Ordered receiving-address list.

The application displays this fingerprint and asks users to record it separately.

ColdAddr does not save a separate fingerprint file.

The fingerprint provides an independent value for comparing wallet identity information.

It excludes the next receiving-address index.

---

# 9. PRIVACY BY ARCHITECTURE — LOCAL DATA AND USER CONTROL

ColdAddr is designed to minimize unnecessary dependence on centralized wallet infrastructure.

Its intended receiving-address workflow does not require an online wallet account, custodial wallet provider, or cloud-based wallet service.

ColdAddr:

- Does not require an online wallet account.
- Does not operate a custodial wallet service.
- Does not maintain centralized wallet storage.
- Does not implement telemetry.
- Does not implement remote analytics.
- Does not upload recovery material to remote wallet services.
- Does not store recovery phrases in persistent wallet files.
- Does not store mnemonic seeds in persistent wallet files.
- Does not store private keys in persistent wallet files.

Wallet information remains in local storage.

The Python source code is publicly available for inspection.

**OFFLINE OPERATION, MINIMAL PERSISTENT STORAGE, AND THE ABSENCE OF TELEMETRY REDUCE UNNECESSARY EXTERNAL EXPOSURE.**

---

# 10. OFFLINE OPERATING SCOPE

ColdAddr is specifically designed for offline Bitcoin receiving-address generation and management.

The application:

- Does not connect to the Bitcoin network.
- Does not query Bitcoin balances.
- Does not retrieve transaction history.
- Does not determine whether receiving addresses have been used.
- Does not sign Bitcoin transactions.
- Does not broadcast Bitcoin transactions.
- Does not require an online wallet service for its intended operations.

ColdAddr is not a complete transaction-spending application.

When spending Bitcoin, users must restore their recovery phrase in another compatible wallet application supporting the relevant Bitcoin derivation standard.

Incoming payments and address activity must be verified independently through a trusted Bitcoin network source.

Bitcoin receiving addresses are public identifiers. Sharing addresses or payment information may reveal transaction relationships outside ColdAddr's local environment.

---

# 11. CORE FEATURES

- Bitcoin Mainnet.
- BIP39 English 24-word recovery phrase.
- BIP32 hierarchical deterministic key derivation.
- BIP84 Native SegWit receiving addresses.
- Derivation path: `m/84'/0'/0'/0/i`.
- 100 sequential receiving addresses.
- Non-custodial architecture.
- Offline receiving-address generation.
- Local wallet data storage.
- Native memory protection.
- Sensitive-data clearing and destruction mechanisms.
- Cryptographically secure random-number generation.
- SHA-256 wallet identity fingerprint.
- Dedicated Linux and Windows security implementations.
- Publicly available Python source code.

# 12. SUPPORTED PLATFORMS

- Windows x86-64.
- Linux x86-64.

Each platform uses its own native security mechanisms and separately built executable.

# 13. DOCUMENTATION

- [Chinese User Manual](Chinese%20User%20Manual.rtf)
- [English User Manual](English%20User%20Manual.rtf)
- [Security Policy](SECURITY.md)

# 14. DOWNLOADS

Standalone executables:

- Windows x86-64: `ColdAddr.exe`
- Linux x86-64: `ColdAddr`

Complete release packages and SHA-256 checksum files are available through the GitHub Releases section.

Release packages:

- `ColdAddr-windows-x86_64.zip`
- `ColdAddr-linux-x86_64.tar.gz`
- `SHA256SUMS.txt`

Verify downloaded release files using the accompanying SHA-256 checksum manifest before use.

# 15. DEVELOPMENT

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

---

# COLDADDR — SECURITY IS AN ENGINEERING REQUIREMENT

**SECURITY BY ENGINEERING.**

Native memory protection, explicit sensitive-memory clearing, cryptographically secure random-number generation, and operating-system-native process hardening are integrated into the application.

**PRIVACY BY ARCHITECTURE.**

Offline operation, minimal persistent storage, the absence of telemetry, and reduced reliance on centralized wallet infrastructure minimize unnecessary external exposure.

**USER CONTROL BY DESIGN.**

The application does not maintain a custodial recovery copy or centralized recovery service. Recovery material and wallet data remain outside centralized wallet infrastructure.

**35 WINDOWS SECURITY TESTING AND VALIDATION ROUNDS.**

**49 LINUX SECURITY TESTING AND VALIDATION ROUNDS.**

**84 DOCUMENTED ROUNDS IN TOTAL.**

**ENGINEERED FOR SECURITY. DESIGNED FOR PRIVACY. BUILT AROUND USER CONTROL.**
