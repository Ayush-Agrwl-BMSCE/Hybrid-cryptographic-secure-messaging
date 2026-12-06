# Hybrid Cryptographic Secure Messaging System

A modular C++17 secure messaging application implementing a hybrid cryptographic architecture that combines **AES-256-GCM** for authenticated message encryption, **RSA-4096** for asymmetric key generation, and **RSA-OAEP (SHA-256)** for secure session-key exchange using **OpenSSL 4.1.1** (`EVP` APIs).

Developed across **Week 8 (Core Implementation)**, **Week 9 (Cryptanalysis & Attack Simulations)**, and **Week 10 (Integration Testing, Replay Protection, and Edge-Case Validation)** for **Cryptography & Network Security**.

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Problem Statement](#problem-statement)
3. [Objectives](#objectives)
4. [Technologies Used](#technologies-used)
5. [Cryptographic Algorithms](#cryptographic-algorithms)
6. [System Architecture](#system-architecture)
7. [Hybrid Encryption & Decryption Workflow](#hybrid-encryption--decryption-workflow)
8. [Project Folder Structure](#project-folder-structure)
9. [Installation Requirements](#installation-requirements)
10. [Build Instructions](#build-instructions)
11. [Execution Instructions](#execution-instructions)
12. [Test Instructions & Week 10 Validation](#test-instructions--week-10-validation)
13. [Security Considerations](#security-considerations)
14. [Team Information](#team-information)

---

## Project Overview

Modern secure communication systems rarely encrypt messages directly with asymmetric algorithms due to payload size limits and computational overhead. Conversely, symmetric encryption alone requires a secure mechanism to distribute the shared secret key.

This project demonstrates how **symmetric authenticated encryption** (AES-256-GCM) and **asymmetric key encapsulation** (RSA-4096 with RSA-OAEP SHA-256) work together in a single cohesive C++ application to provide:

- **Confidentiality:** Plaintext messages are encrypted with a fresh 256-bit AES session key.
- **Integrity & Authentication:** AES-GCM produces a 128-bit authentication tag covering both the ciphertext and the package header (AAD). Any modification to the ciphertext, IV, header, or tag causes decryption to fail immediately without returning plaintext.
- **Secure Key Exchange:** Each message's ephemeral AES session key is encrypted using the recipient's RSA-4096 public key via RSA-OAEP (SHA-256).

---

## Problem Statement

Transmitting sensitive messages over untrusted channels introduces three core challenges:

1. **Key Distribution Problem:** Sharing a symmetric key directly over an insecure channel exposes it to eavesdropping.
2. **Asymmetric Payload Constraints:** RSA cannot directly encrypt arbitrary-length messages efficiently and requires secure padding (such as OAEP) to resist chosen-ciphertext attacks.
3. **Silent Tampering Risk:** Unauthenticated encryption modes (such as AES-ECB or unauthenticated AES-CBC) allow attackers to flip bits or alter ciphertext without detection.

A hybrid cryptographic architecture resolves these issues by encrypting data with AES-256-GCM and protecting the per-message AES key with RSA-4096-OAEP.

---

## Objectives

- Implement RSA-4096 public/private key generation using OpenSSL's EVP APIs and CSPRNG, exporting keys in standard PEM formats.
- Implement AES-256-GCM authenticated encryption and decryption with per-message random 256-bit keys and unique 96-bit initialization vectors (IVs).
- Implement RSA-OAEP using SHA-256 (for both the OAEP digest and MGF1 digest) to wrap and recover AES session keys.
- Design a versioned, bounds-checked binary package format (`HCM1`) supporting separate-run encryption and decryption.
- Build an interactive console interface and an automated cryptographic test suite verifying both functional correctness and tamper rejection.

---

## Technologies Used

| Component | Details |
| :--- | :--- |
| **Language** | C++17 |
| **Cryptographic Library** | OpenSSL 4.1.1 (`libcrypto`, modern `EVP` APIs) |
| **Compiler** | MSYS2 UCRT64 GCC 16.2.0 (`C:\msys64\ucrt64\bin\g++.exe`) |
| **Build Automation** | Windows PowerShell (`build.ps1`) and optional `CMakeLists.txt` |
| **Operating System** | Windows 64-bit |

---

## Cryptographic Algorithms

### AES-256-GCM (Authenticated Encryption with Associated Data)

**AES-256-GCM** (Advanced Encryption Standard with 256-bit key in Galois/Counter Mode) is an AEAD cipher standardized in NIST SP 800-38D.

- **Key Size:** 256 bits (32 bytes), randomly generated per message via `RAND_bytes`.
- **IV / Nonce Size:** 96 bits (12 bytes), freshly generated per encryption operation.
- **Authentication Tag:** 128 bits (16 bytes), computed over the ciphertext and the 24-byte package header passed as **Additional Authenticated Data (AAD)**.
- **Security Property:** Decryption verifies the tag during `EVP_DecryptFinal_ex`. If verification fails, the temporary buffer is wiped with `OPENSSL_cleanse` and no plaintext is returned.

### RSA-4096

**RSA-4096** provides asymmetric public/private key pairs with a 4096-bit modulus.

- Generated via OpenSSL `EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr)` and `EVP_PKEY_generate`.
- Exported as PKCS#8 PEM (`keys/private_key.pem`) and SubjectPublicKeyInfo PEM (`keys/public_key.pem`).
- Used exclusively to wrap and unwrap short 256-bit AES session keys rather than bulk message payloads.

### RSA-OAEP with SHA-256

**RSA-OAEP** (Optimal Asymmetric Encryption Padding, PKCS#1 v2.2 / RFC 8017) adds randomized, verifiable padding prior to RSA modular exponentiation.

- **OAEP Hash Function:** SHA-256 (`EVP_PKEY_CTX_set_rsa_oaep_md(..., EVP_sha256())`).
- **MGF1 Hash Function:** SHA-256 (`EVP_PKEY_CTX_set_rsa_mgf1_md(..., EVP_sha256())`).
- Provides IND-CCA2 security against chosen-ciphertext and padding-oracle attacks, replacing insecure textbook RSA or legacy PKCS#1 v1.5 padding.

---

## System Architecture

```text
+-----------------------------------------------------------------------+
|                       Console Interface (main.cpp)                    |
|   [1] Key Gen   [2] Encrypt   [3] Decrypt   [4] Run Tests   [5] Exit  |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                Hybrid Messaging & Serialization (messaging.cpp)       |
|  - Orchestrates session key generation, wrapping, and AEAD            |
|  - Serializes/validates versioned HCM1 binary package + AAD binding   |
+------------+------------------------+-------------------------+-------+
             |                        |                         |
             v                        v                         v
+-------------------+   +-------------------------+   +-----------------+
| key_manager.cpp   |   | rsa_encryption.cpp      |   | aes_encryption  |
| - CSPRNG          |   | - RSA-OAEP (SHA-256)    |   | .cpp            |
| - RSA-4096 KeyGen |   | - MGF1-SHA-256          |   | - AES-256-GCM   |
| - PEM Read/Write  |   | - Session Key Wrap/     |   | - 96-bit IV     |
| - OPENSSL_cleanse |   |   Recovery              |   | - 128-bit Tag   |
+-------------------+   +-------------------------+   +-----------------+
                                    |
                                    v
                     OpenSSL 4.1.1 EVP & RAND APIs
```

---

## Hybrid Encryption & Decryption Workflow

### Sender Workflow (Encryption)

1. Load the recipient's RSA-4096 public key (`keys/public_key.pem`).
2. Generate a random 256-bit AES session key using `RAND_bytes`.
3. Encrypt the AES session key with the recipient's public key using **RSA-OAEP (SHA-256 / MGF1-SHA-256)** (producing a 512-byte encrypted key block).
4. Construct the canonical 24-byte `HCM1` package header and pass it as AAD.
5. Generate a fresh 96-bit IV and encrypt the plaintext message with **AES-256-GCM**, yielding ciphertext and a 128-bit authentication tag.
6. Serialize the binary package to `output/encrypted_message.hcm` and securely wipe the in-memory session key and plaintext buffers.

### Receiver Workflow (Decryption)

1. Load the recipient's RSA-4096 private key (`keys/private_key.pem`) and parse the binary package (`output/encrypted_message.hcm`).
2. Validate the `HCM1` magic bytes, format version, cryptographic suite ID, field bounds, and exact file length.
3. Decrypt the encrypted session key using **RSA-OAEP (SHA-256)** and the recipient's private key, verifying that the recovered key is 32 bytes.
4. Reconstruct the 24-byte header as AAD and perform authenticated **AES-256-GCM** decryption.
5. Verify the 128-bit GCM authentication tag before returning plaintext. Any mismatch rejects the message and returns an error.

### Binary Package Format (`HCM1` v1 & v2)

All multi-byte integer fields are stored in network byte order (big-endian). The entire header is passed to **AES-256-GCM** as **Additional Authenticated Data (AAD)** so header tampering fails tag verification.

#### Version 2 Header (48 bytes — Default with Replay Protection)

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 4 bytes | Magic | ASCII `'H' 'C' 'M' '1'` |
| `4` | 2 bytes | Version | `0x0002` (legacy `0x0001` 24-byte headers remain readable) |
| `6` | 2 bytes | Suite ID | `0x0001` (RSA-4096-OAEP-SHA256 + AES-256-GCM) |
| `8` | 4 bytes | `enc_key_len` | Byte length of RSA-OAEP encrypted AES key |
| `12` | 4 bytes | `iv_len` | Byte length of GCM IV (`12`) |
| `16` | 4 bytes | `tag_len` | Byte length of GCM authentication tag (`16`) |
| `20` | 4 bytes | `ct_len` | Byte length of ciphertext |
| `24` | 8 bytes | `timestamp_ms` | UTC epoch timestamp in milliseconds (`uint64_t` BE) |
| `32` | 16 bytes | `message_id` | Cryptographically random 128-bit unique message nonce (`RAND_bytes`) |
| `48` | Variable | Payload | `encrypted_aes_key || iv || tag || ciphertext` |

### Replay Protection Mechanism (Week 10)

Week 9's `replay_attack.cpp` demonstrated that stateless AEAD verifies per-packet integrity but not freshness. Week 10 closes this gap via:

- **Authenticated Replay Metadata:** `hybrid_encrypt_message()` generates a fresh 128-bit random `message_id` and UTC `timestamp_ms` inside the 48-byte v2 header, authenticated as AES-256-GCM AAD. Mutating `message_id` or `timestamp_ms` invalidates the GCM tag.
- **Persistent Duplicate Tracking (`ReplayProtectionStore`):** `hybrid_decrypt_message_protected()` and `hybrid_decrypt_from_file_protected()` check incoming messages against seen entries (`v2:<message_id_hex>`, or `v1:<sha256_hex>` for legacy v1 packages) and optional TTL freshness bounds (`max_age_ms` / `max_future_skew_ms`).
- **Post-Authentication Recording:** Replay markers are persisted to `output/replay_cache.db` (excluded from Git) **only after** RSA-OAEP and AES-256-GCM verification succeed, preventing unauthenticated garbage from poisoning the cache while rejecting exact duplicate replays across separate runs.

---

## Project Folder Structure

```text
Hybrid-cryptographic-secure-messaging/
├── include/
│   └── crypto_utils.h       # Shared types, RAII guards, and module declarations
├── src/
│   ├── main.cpp             # Interactive console application
│   ├── key_manager.cpp      # CSPRNG, RSA-4096 keygen, PEM I/O, secure memory zeroing
│   ├── aes_encryption.cpp   # AES-256-GCM authenticated encryption & decryption
│   ├── rsa_encryption.cpp   # RSA-OAEP (SHA-256 / MGF1-SHA-256) key wrapping
│   └── messaging.cpp        # Hybrid workflow & HCM1 binary serialization
├── tests/
│   └── test_crypto.cpp      # 26 automated cryptographic, edge-case & integration tests
├── attacks/
│   ├── attacks.h            # Week 9/10 attack simulation declarations
│   ├── attack_suite.cpp     # Integrated 5-attack evaluation runner
│   ├── rsa_factorization.cpp
│   ├── mitm_tamper_attack.cpp
│   ├── gcm_nonce_reuse.cpp
│   ├── rsa_malleability.cpp
│   ├── replay_attack.cpp
│   └── README.md
├── docs/
│   └── WEEK10_TEST_EXECUTION_LOG.md  # Reproducible Week 10 test execution report
├── keys/
│   └── .gitkeep             # Directory for generated PEM keys (keys ignored by Git)
├── output/
│   └── .gitkeep             # Directory for encrypted .hcm packages & replay cache (ignored)
├── build.ps1                # PowerShell build script using MSYS2 UCRT64 g++
├── CMakeLists.txt           # Optional CMake build configuration
├── README.md
└── .gitignore
```

---

## Installation Requirements

- **OS:** Windows 64-bit
- **Toolchain:** MSYS2 UCRT64 with:
  - GCC C++ compiler (`C:\msys64\ucrt64\bin\g++.exe`)
  - OpenSSL development headers and libraries (`C:\msys64\ucrt64\include`, `C:\msys64\ucrt64\lib`, `C:\msys64\ucrt64\bin\libcrypto-4-x64.dll`)

> **Note:** Do not use legacy MinGW (`C:\MinGW`). Always compile and link against the MSYS2 UCRT64 toolchain.

---

## Build Instructions

From the repository root (`Hybrid-cryptographic-secure-messaging`), run the PowerShell build script:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

To build and immediately run **all** Week 10 test suites (26 cryptographic/edge-case/integration tests + 5 integrated attack simulations):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -RunAll
```

You can also run them individually using `-RunTests` or `-RunAttacks`.

This produces:

- `build\hybrid_messaging.exe` — Interactive secure messaging CLI
- `build\test_crypto.exe` — Standalone 26-case automated test runner
- `build\attack_suite.exe` — Integrated 5-module cryptanalysis & mitigation suite

### Direct `g++.exe` Command (Alternative)

```powershell
C:\msys64\ucrt64\bin\g++.exe -std=c++17 -Wall -Wextra -Wpedantic -O2 -Iinclude -IC:\msys64\ucrt64\include src\key_manager.cpp src\aes_encryption.cpp src\rsa_encryption.cpp src\messaging.cpp src\main.cpp tests\test_crypto.cpp -o build\hybrid_messaging.exe -LC:\msys64\ucrt64\lib -lcrypto
```

### Optional CMake Build

If `cmake` and a generator (such as Ninja or MinGW Makefiles) are installed in your MSYS2 UCRT64 environment:

```powershell
cmake -S . -B build -DCMAKE_CXX_COMPILER=C:\msys64\ucrt64\bin\g++.exe
cmake --build build
ctest --test-dir build --output-on-failure
```

---

## Execution Instructions

Ensure `C:\msys64\ucrt64\bin` is in your `PATH` so `libcrypto-4-x64.dll` is found at runtime, then launch the application:

```powershell
$env:PATH = "C:\msys64\ucrt64\bin;$env:PATH"
.\build\hybrid_messaging.exe
```

Menu options:

1. **Generate RSA-4096 Key Pair** — Creates `keys/private_key.pem` and `keys/public_key.pem` (never prints private key material).
2. **Encrypt Message** — Prompts for public key path, output package path (default `output/encrypted_message.hcm`), and plaintext message.
3. **Decrypt Message** — Prompts for encrypted package path and private key path, verifies authentication, and prints plaintext only on success.
4. **Run Cryptographic Tests** — Executes all 12 automated tests directly from the menu.
5. **Exit** — Closes the application cleanly.

---

## Test Instructions & Week 10 Validation

Run both suites together via the integrated PowerShell build/test script:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -RunAll
```

Or execute the compiled binaries directly:

```powershell
$env:PATH = "C:\msys64\ucrt64\bin;$env:PATH"
.\build\test_crypto.exe
.\build\attack_suite.exe
```

### Automated Test & Edge-Case Coverage (`TC-01` – `TC-26`)

- **Core Cryptography (`TC-01`–`TC-06`):** RSA-4096 keygen & PEM persistence, AES-256-GCM encryption/decryption, RSA-OAEP SHA-256 key wrap/recovery, hybrid file round-trip.
- **Tampering & Key Rejection (`TC-07`–`TC-09`, `TC-18`–`TC-19`):** Wrong RSA private key, modified ciphertext, modified GCM tag, modified 96-bit IV, and modified RSA-OAEP session-key block.
- **Message Sizes & Repeated Encryption (`TC-10`–`TC-11`, `TC-13`–`TC-14`, `TC-22`):** Empty (`0 B`), boundary sizes (`1, 15, 16, 17, 446, 447 B`), `64 KiB`, `1 MiB` payloads, and 10x repeated encryption/decryption uniqueness.
- **Malformed Keys & Packages (`TC-12`, `TC-15`–`TC-17`, `TC-20`–`TC-21`):** Null/EC/1024-bit public & private keys, empty/garbage/truncated/swapped `.pem` files, truncated wire packages, invalid magic, unsupported versions (`0, 3, 99, 255`), invalid suite/field lengths, and trailing bytes.
- **Replay Protection & End-to-End Integration (`TC-23`–`TC-26`):** First-time delivery acceptance, duplicate replay rejection, distinct re-encryption acceptance, persistent cache reload across runs, GCM AAD rejection of forged `message_id`/`timestamp_ms`, TTL freshness checks, legacy v1 SHA-256 replay protection, and full file workflow integration.

### Integrated Attack Simulations (`ATK-01` – `ATK-05`)

1. **RSA Factorization (`rsa_factorization.cpp`)** — Pollard's Rho (56-bit) & Fermat (close-prime 128-bit) vs. `>=2048`-bit guard and RSA-4096.
2. **MITM 1-Bit Tampering (`mitm_tamper_attack.cpp`)** — Rejects 5/5 bit flips (`ciphertext`, `iv`, `tag`, `encrypted_aes_key`, `message_id_aad`).
3. **AES-GCM Nonce Reuse (`gcm_nonce_reuse.cpp`)** — Keystream cancellation exploit vs. 20/20 unique IVs and session keys.
4. **RSA Malleability (`rsa_malleability.cpp`)** — Textbook `c' = c*2^e mod n` attack vs. RSA-4096-OAEP (SHA-256) rejection.
5. **Replay Attack (`replay_attack.cpp`)** — Demonstrates stateless replay vulnerability (`2/2` accepted) alongside Week 10 `ReplayProtectionStore` + authenticated v2 `message_id` AAD mitigation (`delivery #1` accepted, `replay #2` rejected, forged `message_id` rejected).

### Test Execution Log

Full reproducible test results, inputs, expected/actual outcomes, and summary metrics are recorded in:

- [docs/WEEK10_TEST_EXECUTION_LOG.md](file:///c:/SEM%205/Cryptography/CRP%20AAT/Hybrid-cryptographic-secure-messaging/docs/WEEK10_TEST_EXECUTION_LOG.md)

---

## Security Considerations

- **No Hardcoded Secrets:** Keys and IVs are generated dynamically per operation via OpenSSL's `RAND_bytes`.
- **Authenticated Encryption Only:** Uses AES-256-GCM with header AAD binding; unauthenticated modes (ECB/CBC without MAC) are avoided.
- **No Textbook RSA:** Uses OpenSSL EVP RSA-OAEP with SHA-256 for both OAEP and MGF1 digests.
- **Memory & File Hygiene:** Sensitive buffers (AES session keys, candidate plaintext) are cleansed with `OPENSSL_cleanse`. Generated keys (`keys/*.pem`) and encrypted packages (`output/*.hcm`) are excluded from version control via `.gitignore`.
- **Academic Scope Disclaimer:** This implementation is designed for academic demonstration of hybrid cryptography, cryptanalysis, and replay-protection integration. A production messaging deployment would additionally require authenticated public-key distribution (PKI/certificates or key-transparency), passphrase-protected or hardware-backed private key storage (HSM/TPM), forward secrecy (e.g., ephemeral ECDH), bounded/pruned replay cache rotation, and formal security auditing.

---

## Team Information

1. **Ayush Kumar**
2. **Abhinav Singh**
3. **Krish Yadav**
