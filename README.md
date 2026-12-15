# ColdAddr

An offline, non-custodial Bitcoin wallet for generating and managing receiving addresses.

Once the user confirms their seed phrase has been backed up, all private keys are completely destroyed and permanently deleted from the device.

## Security Engineering

**84 DOCUMENTED SECURITY TESTING AND VALIDATION ROUNDS**

| Platform | Rounds |
|---|---:|
| Windows x86-64 | 35 |
| Linux x86-64 | 49 |
| **Total** | **84** |

**Validation Scope:**

- BIP39 recovery phrase generation and processing.
- BIP32/BIP84 cryptographic derivation.
- Sensitive-data clearing and memory protection.
- Cryptographically secure random-number generation.
- Operating-system process hardening.
- Persistent storage and data minimization.
- SHA-256 wallet identity verification.
- Windows/Linux cross-platform security integration.

**Native Security Mechanisms:**

- Linux: `mmap`, `mlock`, `MADV_DONTDUMP`, `explicit_bzero`, `PR_SET_NO_NEW_PRIVS`.
- Windows: `VirtualLock`, `VirtualUnlock`, `BCryptGenRandom`, native buffer overwriting.

## Wallet Architecture

- BIP39 English 24-word recovery phrase.
- BIP84 Native SegWit.
- Bitcoin Mainnet.
- Derivation path: `m/84'/0'/0'/0/i`.
- 100 sequential receiving addresses.
- Recovery phrases, mnemonic seeds, and private keys are not stored in persistent wallet files.
- Local wallet storage.
- No network connections or telemetry.
- Application-managed recovery-data clearing.

## Supported Platforms

- Windows x86-64
- Linux x86-64
# 冷地址

离线、非托管比特币钱包，用于生成和管理接收地址。
助记词在用户确认保存好后私钥会被销毁、抹除、彻底销毁。

## 安全工程

**84 轮有记录的安全测试与验证**

| 平台 | 轮数 |
|---|---:|
| Windows x86-64 | 35 |
| Linux x86-64 | 49 |
| **合计** | **84** |

**验证范围：**

- BIP39 恢复短语生成与处理。
- BIP32/BIP84 密码学派生。
- 敏感数据清除与内存保护。
- 密码学安全随机数生成。
- 操作系统进程安全加固。
- 持久化存储与数据最小化。
- SHA-256 钱包身份验证。
- Windows/Linux 跨平台安全集成。

**平台原生安全机制：**

- Linux：`mmap`、`mlock`、`MADV_DONTDUMP`、`explicit_bzero`、`PR_SET_NO_NEW_PRIVS`。
- Windows：`VirtualLock`、`VirtualUnlock`、`BCryptGenRandom`、原生缓冲区覆写。

## 钱包架构

- BIP39 英文 24 词恢复短语。
- BIP84 Native SegWit。
- Bitcoin Mainnet。
- 派生路径：`m/84'/0'/0'/0/i`。
- 连续生成 100 个接收地址。
- 持久化钱包文件不保存恢复短语、助记词种子或私钥。
- 本地钱包存储。
- 不连接网络，不使用遥测。
- 应用程序管理的恢复数据清除机制。

## 支持平台

- Windows x86-64
- Linux x86-64
