# runCipher

**语言 / Language:** [🇨🇳 中文说明](#chinese-version) | [🇺🇸 English Documentation](#english-version)

## 🇨🇳 中文说明

[切换到英文版本 / Switch to English](#english-version)

### 简介

**runCipher** 是一款基于 OpenSSL 认证加密算法（AEAD `*-GCM` 模式）的安全文件加密与脚本执行工具。它不仅能够对敏感文件或脚本进行高强度加密，还支持细粒度的权限控制（解密、修改密码、直接执行）以及指定授权用户绑定，并在内存中安全解密后直接交由对应解释器执行，有效避免明文落地及元数据被篡改的风险。

### 核心特性

- **认证加密 (AEAD)**：依托 OpenSSL 的 `*-GCM` 系列算法（如 `aes-256-gcm`），同时保障数据与元数据的机密性与完整性，防止被篡改。

- **安全直接执行**：支持 `--run` 模式，校验通过后自动调用加密时指定的解释器，通过内存或管道机制直接运行，不生成临时明文文件。

- **细粒度权限控制**：加密时强制绑定文件权限（`D` 解密 / `C` 修改密码 / `X` 执行），从源头限制加密文件的后续操作。

- **用户身份绑定**：支持通过 `--authorized-user` 限制仅特定系统用户可以操作该加密文件。

- **安全密钥交互**：支持命令行传入密钥，未提供时自动启用终端隐式交互输入，防止密码泄露至命令历史（History）。

### 支持模式

| 模式参数            | 说明                                                                                                                    |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `--help`            | 显示帮助及使用说明信息                                                                                                  |
| `--list-ciphers`    | 列出当前环境支持的 OpenSSL GCM 加密算法名称                                                                             |
| `--encrypt`         | 加密指定文件，或加密指定目录下的所有文件（仅一层目录，不递归）                                                          |
| `--decrypt`         | 解密指定的加密文件（需具备 `D` 权限）                                                                                   |
| `--run`             | 校验完整性与权限后，安全运行加密脚本（需具备 `X` 权限）。**注意：此模式下仅支持 `--in-file`，每次只能执行一个加密文件** |
| `--change-password` | 修改已有加密文件的密码（需具备 `C` 权限）                                                                               |

### 参数详情

| 参数名称                   | 适用模式 / 要求                             | 说明                                                                                                |
| -------------------------- | ------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `--in-file <path>`         | 输入参数                                    | 指定输入的单个文件路径（`--run` 模式下**必须且仅支持**此参数，每次只执行一个加密文件）              |
| `--in-dir <dir>`           | 输入参数                                    | 指定输入的目录路径，处理该目录下的所有文件（仅支持一层目录，不递归；**不支持 `--run` 模式**）       |
| `--out-file <path>`        | 输出参数                                    | 指定输出的单文件路径                                                                                |
| `--out-dir <dir>`          | 输出参数                                    | 指定输出的目标目录路径                                                                              |
| `--cipher-name <name>`     | `--encrypt`                                 | 指定使用的 OpenSSL GCM 加密算法名称（可通过 `--list-ciphers` 查看）                                 |
| `--authorized-user <user>` | `--encrypt` (可选)                          | 指定允许使用该加密文件的系统用户名，默认不限制用户                                                  |
| `--permissions <perms>`    | `--encrypt` (**必填**)                      | 指定加密文件的操作权限组合：`D`（解密）、`C`（修改密码）、`X`（执行加密后的文件），如 `DX` 或 `DCX` |
| `--interpreter <bin>`      | `--encrypt` (**当权限包含 `X` 时必填**)     | 指定脚本解释器。支持：`bash`、`sh`、`python`、`python3`、`php`、`perl`、`ruby`、`node`              |
| `--encrypt-key <key>`      | `--encrypt` / `--change-password`           | 指定加密密码（若不提供，程序将通过标准输入安全提示输入）                                            |
| `--decrypt-key <key>`      | `--decrypt` / `--run` / `--change-password` | 指定解密密码（若不提供，程序将通过标准输入安全提示输入）                                            |

### 使用示例

```bash
# 1. 查看支持的 GCM 加密算法
runCipher --list-ciphers

# 2. 加密单个脚本文件（权限包含 X，因此必须指定 --interpreter；仅允许 alice 用户执行和修改密码）
runCipher --encrypt \
  --in-file ./deploy.sh \
  --out-file ./deploy.sh.enc \
  --cipher-name aes-256-gcm \
  --authorized-user alice \
  --permissions CX \
  --interpreter bash

# 3. 批量加密目录下的 Python 脚本（仅第一层，不递归；权限包含 X，必填 --interpreter）
runCipher --encrypt \
  --in-dir ./scripts/ \
  --out-dir ./encrypted_scripts/ \
  --cipher-name aes-256-gcm \
  --permissions DX \
  --interpreter python3

# 4. 校验并直接运行加密脚本（--run 仅支持 --in-file 单个文件）
runCipher --run \
  --in-file ./deploy.sh.enc

# 5. 解密文件（需具备 D 权限）
runCipher --decrypt \
  --in-file ./encrypted_scripts/task.py.enc \
  --out-file ./task.py

# 6. 修改加密文件密码（需具备 C 权限）
runCipher --change-password \
  --in-file ./deploy.sh.enc
```

## 🇺🇸 English Documentation

[Switch to Chinese / 切换到中文版本](#chinese-version)

### Overview

**runCipher** is a secure file encryption and script execution utility powered by OpenSSL Authenticated Encryption with Associated Data (AEAD `*-GCM` modes). Beyond strong encryption, it provides fine-grained permission controls (Decrypt, Change Password, Execute) and user-level access binding, enabling tamper-proof, in-memory execution without writing plaintext files to disk.

### Key Features

- **Authenticated Encryption (AEAD)**: Uses OpenSSL `*-GCM` ciphers (e.g., `aes-256-gcm`) to ensure both confidentiality and integrity for the payload and metadata.

- **Secure Direct Execution**: In `--run` mode, encrypted scripts are verified and piped/loaded directly into the interpreter specified during encryption without leaving temporary plaintext files on disk.

- **Fine-Grained Permissions**: Enforces embedded permission flags (`D` Decrypt / `C` Change Password / `X` Execute) at encryption time.

- **User Access Binding**: Restricts file operations to a specific system user via `--authorized-user`.

- **Safe Key Prompting**: Accepts keys via CLI flags or prompts securely via standard input (`stdin`) without echoing to terminal history.

### Supported Modes

| Mode Flag           | Description                                                                                                                                                         |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--help`            | Display help message and usage instructions                                                                                                                         |
| `--list-ciphers`    | List supported OpenSSL GCM cipher names                                                                                                                             |
| `--encrypt`         | Encrypt a single file or all files in a directory (single level only, non-recursive)                                                                                |
| `--decrypt`         | Decrypt an encrypted file (requires `D` permission)                                                                                                                 |
| `--run`             | Verify integrity/permissions and execute an encrypted script (requires `X` permission). **Note: Only supports `--in-file` to execute one encrypted file at a time** |
| `--change-password` | Change the password of an existing encrypted file (requires `C` permission)                                                                                         |

### Options & Parameters

| Option                     | Applicability / Requirement                           | Description                                                                                                                        |
| -------------------------- | ----------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `--in-file <path>`         | Input                                                 | Path to a single input file (**Required and exclusively supported in `--run` mode**; executes one file per invocation)             |
| `--in-dir <dir>`           | Input                                                 | Path to an input directory; processes all files in the top-level directory only (non-recursive; **not supported in `--run` mode**) |
| `--out-file <path>`        | Output                                                | Path to a single output file                                                                                                       |
| `--out-dir <dir>`          | Output                                                | Path to an output directory                                                                                                        |
| `--cipher-name <name>`     | `--encrypt`                                           | OpenSSL GCM cipher name to use (see `--list-ciphers`)                                                                              |
| `--authorized-user <user>` | `--encrypt` (Optional)                                | Restrict usage of the encrypted file to a specific system username (unrestricted by default)                                       |
| `--permissions <perms>`    | `--encrypt` (**Required**)                            | Allowed operations on the encrypted file: `D` (Decrypt), `C` (Change password), `X` (Execute), e.g., `DX` or `DCX`                 |
| `--interpreter <bin>`      | `--encrypt` (**Required when `X` permission is set**) | Script interpreter. Supported: `bash`, `sh`, `python`, `python3`, `php`, `perl`, `ruby`, `node`                                    |
| `--encrypt-key <key>`      | `--encrypt` / `--change-password`                     | Encryption password (if omitted, securely prompted via `stdin`)                                                                    |
| `--decrypt-key <key>`      | `--decrypt` / `--run` / `--change-password`           | Decryption password (if omitted, securely prompted via `stdin`)                                                                    |

### Usage Examples

```bash
# 1. List supported GCM ciphers
runCipher --list-ciphers

# 2. Encrypt a single script ('X' permission is set, so --interpreter is required; allow user 'alice' only)
runCipher --encrypt \
  --in-file ./deploy.sh \
  --out-file ./deploy.sh.enc \
  --cipher-name aes-256-gcm \
  --authorized-user alice \
  --permissions CX \
  --interpreter bash

# 3. Encrypt all Python scripts in a directory (top-level only, non-recursive; --interpreter is required for 'X')
runCipher --encrypt \
  --in-dir ./scripts/ \
  --out-dir ./encrypted_scripts/ \
  --cipher-name aes-256-gcm \
  --permissions DX \
  --interpreter python3

# 4. Verify and run an encrypted script (--run only supports --in-file)
runCipher --run \
  --in-file ./deploy.sh.enc

# 5. Decrypt a file (requires 'D' permission)
runCipher --decrypt \
  --in-file ./encrypted_scripts/task.py.enc \
  --out-file ./task.py

# 6. Change the password of an encrypted file (requires 'C' permission)
runCipher --change-password \
  --in-file ./deploy.sh.enc
```
