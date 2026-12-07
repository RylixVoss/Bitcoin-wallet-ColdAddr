# ColdAddr

# BACK UP. CONFIRM. COLDADDR CLEARS THE RECOVERY DATA IT MANAGES.

**YOUR 24-WORD RECOVERY PHRASE. YOUR RESPONSIBILITY. YOUR CONTROL.**

**ADVANCED SECURITY ENGINEERING · COMPREHENSIVE MEMORY PROTECTION · SENSITIVE-DATA DESTRUCTION · OFFLINE PRIVACY**

ColdAddr is a security-engineered, privacy-preserving, non-custodial offline Bitcoin wallet application designed for Bitcoin Mainnet receiving-address generation and management.

**SECURITY AND PRIVACY ARE THE TWO HIGHEST-LEVEL AND EQUALLY IMPORTANT ENGINEERING PRIORITIES OF COLDADDR.**

They are fundamental architectural requirements governing cryptographic operations, recovery phrase handling, sensitive-data destruction, native memory protection, operating-system process hardening, persistent storage, and offline operation.

ColdAddr integrates dedicated Windows and Linux native security implementations, cryptographically secure random-number generation, explicit sensitive-memory clearing, process-security restrictions, and minimal persistent wallet storage.

The project is designed to reduce sensitive-data exposure throughout the wallet lifecycle while keeping recovery material and wallet ownership under the user's control.

---

# 1. RECOVERY PHRASE SECURITY — BACK UP, CONFIRM, CLEAR

## YOUR RECOVERY PHRASE IS YOUR MOST IMPORTANT WALLET CREDENTIAL.

ColdAddr uses a BIP39 English 24-word recovery phrase generated through cryptographically secure random-number generation.

Recovery-material protection is a central component of ColdAddr's security architecture.

### BACK UP YOUR RECOVERY PHRASE BEFORE CONFIRMING.

ColdAddr's intended recovery-material lifecycle is:

1. Generate the 24-word recovery phrase locally.
2. Display the recovery phrase for the user.
3. Allow the user to independently record and protect the recovery phrase.
4. Obtain the user's confirmation that the independent backup is complete.
5. Execute the application's sensitive-data clearing procedures for recovery material managed by ColdAddr.
6. Continue wallet management using wallet metadata and public receiving addresses rather than retaining the recovery phrase in the persistent wallet file.

**AFTER BACKUP CONFIRMATION, COLDADDR CLEARS THE RECOVERY DATA IT MANAGES AND DOES NOT RETAIN A PERSISTENT RECOVERY COPY.**

### SENSITIVE RECOVERY-DATA DESTRUCTION

ColdAddr integrates explicit sensitive-memory clearing and native buffer-overwriting mechanisms.

The security implementation includes:

**Linux**

- `explicit_bzero` — Explicitly clears sensitive memory contents.
- `mlock` — Locks designated memory regions to reduce exposure through memory paging.
- `MADV_DONTDUMP` — Excludes designated memory regions from core dumps.

**Windows**

- Sensitive native-buffer overwriting.
- `VirtualLock` — Locks designated memory regions.
- `VirtualUnlock` — Releases memory locking after use.

These mechanisms are intended to remove sensitive contents from the memory regions managed by ColdAddr's security implementation after they are no longer required.

Recovery phrases, mnemonic seeds, and private-key material are not stored in persistent wallet files.

ColdAddr does not maintain a centralized recovery copy, custodial backup, or remote recovery service.

### NO CENTRALIZED RECOVERY. NO SECOND WALLET COPY.

ColdAddr does not:

- Store recovery phrases in persistent wallet files.
- Store mnemonic seeds in persistent wallet files.
- Store private keys in persistent wallet files.
- Upload recovery phrases to remote wallet services.
- Maintain centralized recovery storage.
- Provide a custodial recovery service.
- Maintain a remote recovery copy for lost credentials.

**ColdAddr does not keep a second persistent recovery copy for you.**

Your independent recovery phrase backup remains under your responsibility and control.

### IMPORTANT — NEVER LOSE YOUR RECOVERY PHRASE

Your 24-word recovery phrase is the essential recovery credential for your wallet.

- Record all 24 words accurately.
- Maintain an independent offline backup.
- Protect the backup against unauthorized access.
- Never disclose the phrase to another person.
- Never enter it into an untrusted website or application.
- Never send it through messaging services or email.
- Never assume that ColdAddr can restore it.

**IF YOUR RECOVERY PHRASE IS LOST AND NO INDEPENDENT BACKUP EXISTS, YOUR WALLET MAY BECOME PERMANENTLY UNRECOVERABLE.**

Anyone obtaining a valid recovery phrase may be able to reconstruct the corresponding wallet in compatible software.

Sensitive-memory clearing applies to recovery material managed by ColdAddr's security implementation. It cannot guarantee the removal of every possible temporary copy created independently by the Python runtime, operating system, swap storage, hibernation files, clipboard, screenshots, or user-created backups.

---

# 2. CROSS-PLATFORM SECURITY ENGINEERING

## 84 DOCUMENTED SECURITY TESTING AND VALIDATION ROUNDS

**WINDOWS: 35 ROUNDS**

**LINUX: 49 ROUNDS**

**TOTAL: 84 ROUNDS**

ColdAddr's development incorporates dedicated security testing and validation efforts across both supported operating systems.

| Platform | Recorded security testing and validation |
|---|---:|
| Windows x86-64 | **35 rounds** |
| Linux x86-64 | **49 rounds** |
| Total | **84 rounds** |

Project records document 35 rounds of security testing and validation on Windows and 49 rounds on Linux.

These validation efforts cover multiple security-critical components, implementation details, and application behaviors.

### RECOVERY-MATERIAL SECURITY

- BIP39 recovery phrase generation and handling.
- Mnemonic seed processing.
- Sensitive-data lifecycle management.
- Sensitive-memory clearing and destruction.
- Persistent recovery-material exclusion.
- Private-key handling.

### CRYPTOGRAPHIC AND WALLET SECURITY

- Cryptographically secure random-number generation.
- Hierarchical deterministic key derivation.
- Receiving-address generation.
- Wallet creation and initialization.
- Wallet identity fingerprint verification.
- Wallet metadata integrity.

### NATIVE MEMORY SECURITY

- Native memory allocation.
- Memory locking.
- Memory-dump exclusion.
- Sensitive-buffer clearing.
- Memory-management behavior.
- Sensitive-data destruction.

### PERSISTENT STORAGE SECURITY

- Wallet-file structure.
- Persistent sensitive-data minimization.
- Recovery-material exclusion.
- Wallet metadata handling.
- Public receiving-address storage.
- File-creation permissions.

### OPERATING-SYSTEM SECURITY

- Linux process-security configuration.
- Linux core-dump restrictions.
- Linux native memory protection.
- Windows native memory management.
- Windows cryptographic facilities.
- Windows process configuration.
- Platform-specific security mechanisms.

Windows and Linux are treated as independent security environments.

Each platform incorporates its own native operating-system mechanisms and has its own recorded security testing and validation history.

**84 documented rounds represent sustained platform-specific security engineering and validation throughout ColdAddr's development.**

---

# 3. LINUX SECURITY — NATIVE MEMORY AND PROCESS PROTECTION

## LINUX SECURITY IS INTEGRATED WITH NATIVE OPERATING-SYSTEM FACILITIES.

The Linux implementation incorporates native memory-management and process-security mechanisms to protect designated sensitive memory regions and strengthen the application's local execution environment.

Rather than relying exclusively on application-level safeguards, ColdAddr integrates Linux-native facilities directly into its security implementation.

### 3.1 `mmap` — Native Memory Allocation

ColdAddr uses `mmap` for native memory allocation.

This provides direct management of designated memory regions used by the native security implementation.

It supports the controlled handling of sensitive information during cryptographic and wallet operations.

### 3.2 `mlock` — Memory Locking

ColdAddr integrates `mlock` to lock designated memory pages into physical memory.

This reduces exposure of those regions through ordinary memory paging and swapping.

It is particularly relevant to the handling of recovery material and derived cryptographic information.

### 3.3 `MADV_DONTDUMP` — Memory-Dump Exclusion

ColdAddr uses `MADV_DONTDUMP` to mark designated memory regions for exclusion from core dumps.

This reduces the possibility that sensitive information within those regions will be included in ordinary core-dump output.

### 3.4 `explicit_bzero` — Explicit Sensitive-Memory Destruction

`explicit_bzero` is a native memory-clearing function designed to explicitly overwrite memory contents with zeroes.

Unlike an ordinary memory-clearing operation that a compiler might optimize away, `explicit_bzero` is intended to ensure that the clearing operation is performed.

ColdAddr integrates this mechanism into its Linux sensitive-data destruction implementation.

It is particularly important for the clearing of application-managed sensitive cryptographic data after its intended use.

### 3.5 Core-Dump Restrictions

Core-dump restrictions reduce the possibility of sensitive process memory being unintentionally written into diagnostic dump files.

Combined with memory-dump exclusion, they provide additional protection for designated sensitive memory regions.

### 3.6 Process Dumpability Restrictions

Linux process dumpability restrictions reduce unnecessary exposure through ordinary process-memory dumping mechanisms.

These controls complement native memory locking and memory-dump exclusion.

### 3.7 `PR_SET_NO_NEW_PRIVS` — Process Privilege Hardening

ColdAddr integrates `PR_SET_NO_NEW_PRIVS` as a Linux process-hardening mechanism.

It prevents a process from gaining additional privileges through subsequent execution.

This strengthens the process-security configuration and reduces unnecessary privilege-escalation opportunities through execution.

### 3.8 `umask` — Restrictive File-Creation Permissions

ColdAddr uses `umask` to apply restrictive default permissions to newly created files.

This helps prevent unnecessary default access permissions for locally stored wallet information.

### LINUX SECURITY ARCHITECTURE SUMMARY

The Linux implementation combines:

- Native memory allocation.
- Memory locking.
- Core-dump exclusion.
- Explicit sensitive-memory clearing.
- Process dumpability restrictions.
- Process privilege hardening.
- Restrictive file-creation permissions.

**Linux recovery-material protection is supported by native memory-management and process-security facilities, including explicit sensitive-memory clearing through `explicit_bzero`.**

---

# 4. WINDOWS SECURITY — NATIVE MEMORY AND CRYPTOGRAPHIC PROTECTION

## WINDOWS SECURITY IS INTEGRATED WITH NATIVE WINDOWS FACILITIES.

The Windows implementation integrates native Windows memory-management and cryptographic mechanisms.

These facilities support sensitive-memory protection, native-buffer overwriting, and cryptographically secure random-number generation.

### 4.1 `VirtualLock` — Native Memory Locking

ColdAddr integrates `VirtualLock` to lock designated virtual-memory pages into physical memory.

This reduces the risk of those pages being written to the paging file through ordinary memory-management operations.

It contributes to reducing the exposure of sensitive information during wallet operations.

### 4.2 `VirtualUnlock` — Memory-Lock Management

`VirtualUnlock` releases memory locking after the protected region is no longer required.

It is part of the native memory-management lifecycle.

Memory unlocking is separate from sensitive-data destruction, which is performed through buffer-overwriting mechanisms.

### 4.3 Sensitive Native-Buffer Overwriting

ColdAddr incorporates native sensitive-buffer overwriting into its Windows security implementation.

This mechanism replaces the contents of designated sensitive memory buffers after their intended use.

It contributes to the application's recovery-material and cryptographic-data clearing procedures.

### 4.4 `BCryptGenRandom` — Cryptographically Secure Randomness

ColdAddr integrates Windows `BCryptGenRandom` for cryptographically secure random-number generation.

This is an important component of recovery phrase generation and cryptographic initialization.

It uses the Windows native cryptographic interface rather than ordinary non-cryptographic random-number generation.

### 4.5 Windows Process Error-Mode Configuration

ColdAddr also integrates Windows process error-mode configuration as part of its native process-security implementation.

### WINDOWS SECURITY ARCHITECTURE SUMMARY

The Windows implementation combines:

- Native virtual-memory locking.
- Native memory-lock management.
- Sensitive native-buffer overwriting.
- Cryptographically secure random-number generation.
- Windows-native process configuration.

**Windows recovery-material protection is supported by native Windows memory-management and cryptographic facilities, including dedicated sensitive-buffer overwriting mechanisms.**

---

# 5. DEFENSE IN DEPTH — COMPLETE SENSITIVE-DATA LIFECYCLE

ColdAddr approaches sensitive-data protection as a lifecycle rather than a single isolated memory-clearing operation.

The application incorporates multiple layers of protection across recovery phrase generation, cryptographic processing, memory management, and persistent storage.

| Lifecycle stage | Security mechanism |
|---|---|
| Recovery phrase generation | Cryptographically secure randomness |
| Recovery phrase processing | Local processing |
| Key derivation | BIP32 hierarchical deterministic derivation |
| Native memory allocation | `mmap` and platform-native memory management |
| Memory locking | `mlock` and `VirtualLock` |
| Memory-dump exposure reduction | `MADV_DONTDUMP` and core-dump restrictions |
| Sensitive-data clearing | `explicit_bzero` and Windows native-buffer overwriting |
| Persistent storage | Exclusion of recovery phrases, seeds, and private keys |

Linux uses `explicit_bzero` for explicit memory clearing.

Windows uses sensitive native-buffer overwriting.

Memory locking and memory-dump exclusion complement these clearing operations by reducing other exposure paths during application execution.

The result is a layered security approach in which different operating-system mechanisms address different categories of memory exposure and sensitive-data handling.

**No single API is treated as a substitute for the entire security architecture.**

---

# 6. CRYPTOGRAPHIC SECURITY AND BITCOIN STANDARDS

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

Hierarchical deterministic derivation provides a standardized structure for generating and managing the receiving-address sequence.

Recovery phrases and private keys are not retained in persistent wallet files.

---

# 7. MINIMAL PERSISTENT WALLET STORAGE

## THE PERSISTENT WALLET FILE DOES NOT CONTAIN THE RECOVERY PHRASE.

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

This separation substantially reduces the sensitive cryptographic material retained in persistent wallet storage.

A copied wallet file alone does not contain the recovery phrase or private keys required to reconstruct the wallet's spending authority.

**Persistent wallet storage is deliberately limited to the information required for receiving-address management.**

---

# 8. SHA-256 WALLET IDENTITY VERIFICATION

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

# 9. PRIVACY BY ARCHITECTURE — USER CONTROL BY DESIGN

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

Users retain control over:

- Recovery phrases.
- Independent offline recovery backups.
- Local wallet files.
- Public receiving addresses.
- Wallet identity fingerprints.

The Python source code is publicly available for inspection.

**The user, not a centralized provider, remains responsible for the recovery phrase and independent recovery backup.**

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
- Sensitive-data destruction mechanisms.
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

The user retains responsibility for recovery material, independent offline backups, and local wallet data. ColdAddr does not maintain a custodial recovery copy.

**35 WINDOWS SECURITY TESTING AND VALIDATION ROUNDS.**

**49 LINUX SECURITY TESTING AND VALIDATION ROUNDS.**

**84 DOCUMENTED ROUNDS IN TOTAL.**

**ENGINEERED FOR SECURITY. DESIGNED FOR PRIVACY. BUILT AROUND USER CONTROL.**
