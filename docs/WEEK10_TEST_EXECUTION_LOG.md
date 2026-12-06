# Week 10 — Integration Testing, Replay Protection, and Edge-Case Test Execution Log

## 1. Test Metadata

| Field | Value |
| :--- | :--- |
| **Project Name** | Design and Implementation of a Hybrid Cryptographic Secure Messaging System |
| **Testing Phase** | Week 10 — Integration Testing, Replay Protection, and Edge-Case Validation |
| **Execution Date** | 2026-12-06 |
| **Operating System** | Windows 64-bit |
| **Compiler** | `C:\msys64\ucrt64\bin\g++.exe` — `g++.exe (Rev7, Built by MSYS2 project) 16.2.0` (`-std=c++17 -Wall -Wextra -Wpedantic -O2`) |
| **Cryptographic Library** | `OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)` |
| **Build & Test Command** | `powershell -ExecutionPolicy Bypass -File .\build.ps1 -RunAll` |
| **Executables Verified** | `build\hybrid_messaging.exe`, `build\test_crypto.exe`, `build\attack_suite.exe` |

---

## 2. Automated Cryptographic, Edge-Case & Integration Test Suite (`test_crypto.exe`)

| Test Case ID | Test Description | Input / Test Condition | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TC-01** | RSA-4096 key generation and PEM persistence | Generate RSA-4096 key pair to temp PEM files and reload via `load_private_key_pem` / `load_public_key_pem` | Both keys load cleanly and report 4096 bits | Key pair generated, persisted to PEM, reloaded, and verified at 4096 bits | **PASS** |
| **TC-02** | AES-256-GCM encryption | Generate 256-bit key; encrypt sample payload + AAD twice | 12-byte IV, 16-byte tag, ciphertext != plaintext, unique IVs | Produced 32-byte key, 12-byte unique IVs, 16-byte tags, and encrypted ciphertext | **PASS** |
| **TC-03** | AES-256-GCM authenticated decryption | Decrypt ciphertext from TC-02 with matching key, IV, tag, and AAD | Exact original plaintext bytes recovered | Exact plaintext bytes recovered | **PASS** |
| **TC-04** | RSA-OAEP (SHA-256) session-key encryption | Encrypt 32-byte AES key with RSA-4096 public key | 512-byte encrypted key block != raw AES key | Produced 512-byte OAEP-wrapped key block | **PASS** |
| **TC-05** | RSA-OAEP (SHA-256) session-key recovery | Decrypt 512-byte block from TC-04 with RSA-4096 private key | Exact 32-byte AES session key recovered | Exact 32-byte AES session key recovered | **PASS** |
| **TC-06** | Complete hybrid encryption/decryption across file storage | `hybrid_encrypt_to_file`, reload v2 `.hcm` package, `hybrid_decrypt_from_file` | Version 2 package with 16-byte `message_id` decrypts to original string | Decrypted exact string; verified `version == 2` and `message_id.size() == 16` | **PASS** |
| **TC-07** | Reject incorrect RSA private key | Decrypt valid package using a second independent RSA-4096 private key | Decryption fails; output string remains empty | Rejected with empty plaintext | **PASS** |
| **TC-08** | Reject modified ciphertext | Flip `0x5A` in midpoint byte of `valid_pkg.ciphertext` | GCM tag verification fails; output remains empty | Rejected with empty plaintext | **PASS** |
| **TC-09** | Reject modified authentication tag | Flip `0xFF` in byte 0 of `valid_pkg.tag` | GCM tag verification fails; output remains empty | Rejected with empty plaintext | **PASS** |
| **TC-10** | Encrypt and decrypt empty message | Empty string `""` serialized/deserialized and decrypted | Round-trip succeeds returning `""` | Succeeded; recovered empty string `""` | **PASS** |
| **TC-11** | Encrypt and decrypt longer message | 65,536-byte (64 KiB) repeating ASCII payload | Exact 64 KiB payload recovered after wire round-trip | Exact 64 KiB payload recovered | **PASS** |
| **TC-12** | Reject invalid and malformed encrypted packages | 6-byte short header, corrupted magic `'X'`, unsupported version `99`, trailing byte, missing file | All 5 malformed cases rejected | All 5 malformed/missing inputs rejected | **PASS** |
| **TC-13** | Boundary-size messages | Payloads of 1, 15, 16, 17, 446, and 447 bytes across full serialize/deserialize/decrypt | All 6 boundary payloads round-trip identically | All 6 boundary sizes decrypted identically | **PASS** |
| **TC-14** | Large message encryption/decryption | 1,048,576-byte (1 MiB) printable ASCII payload | Full 1 MiB message encrypts, serializes, and decrypts identically | Exact 1 MiB payload recovered | **PASS** |
| **TC-15** | Reject invalid RSA public keys | `nullptr`, EC P-256 public key, and undersized 1024-bit RSA public key PEM | All 3 invalid public keys rejected | Rejected in encryption and PEM loader | **PASS** |
| **TC-16** | Reject invalid RSA private keys | `nullptr`, EC P-256 private key, and undersized 1024-bit RSA private key PEM | All 3 invalid private keys rejected; output cleared | Rejected with empty plaintext | **PASS** |
| **TC-17** | Reject corrupted, truncated, empty, and swapped key files | Empty `.pem`, 64-byte binary junk `.pem`, half-truncated PEM, public key loaded as private & vice versa | All 7 corrupted/swapped PEM loads return `nullptr` | All 7 invalid key-file loads returned `nullptr` | **PASS** |
| **TC-18** | Reject modified initialization vector (IV) | Flip bit in `HybridMessagePackage.iv` and raw `AesGcmCiphertext.iv` | GCM authentication fails; output cleared | Both package and raw GCM decryptions rejected with empty output | **PASS** |
| **TC-19** | Reject modified RSA-encrypted AES session key | Flip bit in `HybridMessagePackage.encrypted_aes_key` and raw OAEP key block | RSA-OAEP decryption fails; output cleared | Both package and raw OAEP decryptions rejected with empty output | **PASS** |
| **TC-20** | Reject truncated encrypted packages | Truncate valid v2 wire stream to 0, 1, 23, 24, 47, 48, 304, and `size - 1` bytes | `deserialize_package` rejects every truncated slice | All 8 truncated lengths rejected | **PASS** |
| **TC-21** | Reject malformed headers, unsupported versions, and invalid lengths | Versions `{0, 3, 255}`, suite `99`, `enc_key_len={0, 4097}`, `iv_len=16`, `tag_len=12`, inflated `ct_len` | `deserialize_package` rejects every mutation | All 9 header/version/length mutations rejected | **PASS** |
| **TC-22** | Repeated encryption/decryption uniqueness | Encrypt and decrypt identical message 10 consecutive times | 10/10 decryptions match; 10 unique `message_id`s, IVs, and wrapped keys | 10/10 unique IDs, IVs, and wrapped keys; 10/10 exact decryptions | **PASS** |
| **TC-23** | Replay protection: first-time accept, duplicate reject, distinct accept | Decrypt `msg1` once, replay `msg1`, then decrypt fresh `msg2_distinct` (same plaintext) | `msg1` #1 accepted, `msg1` #2 rejected (`""`), `msg2_distinct` accepted, store size == 2 | `msg1` #1 accepted, replay rejected with empty plaintext, `msg2_distinct` accepted, `store.size() == 2` | **PASS** |
| **TC-24** | Replay protection: persistence, AAD tamper rejection, and freshness TTL | Persist cache to disk, reload in fresh `ReplayProtectionStore`, replay `msg`, tamper `message_id`/`timestamp_ms`, test TTL skew | Reloaded store rejects replay; GCM AAD rejects mutated ID/timestamp; TTL rejects expired/future timestamps | Reloaded store rejected replay; forged `message_id` and `timestamp_ms` rejected by GCM AAD; TTL checks passed | **PASS** |
| **TC-25** | Legacy v1 (`HCM1` 24-byte) compatibility and replay rejection | Construct authentic v1 package, decrypt via protected store twice | First v1 delivery accepted; second v1 replay rejected via SHA-256 digest | First v1 delivery accepted; second v1 delivery rejected with empty plaintext | **PASS** |
| **TC-26** | End-to-end file workflow integration with persistent replay store | Encrypt two files (`e2e_msg1.hcm`, `e2e_msg2.hcm`), decrypt across two `ReplayProtectionStore` instances backed by `e2e_replay.db` | `file1` accepted once, `file1` replay rejected on reloaded store, `file2` accepted | `file1` accepted once, `file1` replay rejected with empty plaintext, `file2` accepted | **PASS** |

**`test_crypto.exe` Subtotal:** `26` executed, `26` passed, `0` failed.

---

## 3. Integrated Attack Simulation Suite (`attack_suite.exe`)

| Attack ID | Attack Simulation | Vulnerable Baseline Outcome | Hybrid System Mitigation Result | Timing (ms) | Status |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **ATK-01** | Weak & Close-Prime RSA Factorization (Pollard's Rho & Fermat) | Pollard's Rho factored 56-bit `N=50993252932582591` (`219803839 x 231994369`), recovered `d=24904115723216897`, decrypted `"WEAK56"`; Fermat factored close-prime 128-bit `N` (`330302716995764312925912653714508720901`), recovered `d`, decrypted `"FERMAT128_SECRET"`. | `generate_rsa_keypair_memory(..., 512)` rejected by `>= 2048`-bit guard; default `generate_rsa_keypair_memory()` produced RSA-4096 via OpenSSL CSPRNG. | 1088.49 | **PASS** |
| **ATK-02** | Active MITM Single-Bit Tampering on `HybridMessagePackage` | Unauthenticated stream ciphers silently propagate 1-bit flips into corrupted plaintext. | Rejected all 5 single-bit flips (`ciphertext`, `iv`, `tag`, `encrypted_aes_key`, and v2 `message_id` AAD) with empty plaintext. | 21.13 | **PASS** |
| **ATK-03** | AES-256-GCM Nonce/IV Reuse Keystream Recovery | Reusing one 256-bit key and 96-bit IV exposed `C1 XOR C2 = P1 XOR P2`, recovering `P2` from crib `P1` without the key. | 20 encryptions via `hybrid_encrypt_message()` produced 20/20 unique 96-bit IVs and 20/20 unique RSA-OAEP session keys. | 1.19 | **PASS** |
| **ATK-04** | Textbook RSA Multiplicative Malleability vs. RSA-OAEP | Textbook RSA allowed `c' = (c * 2^e) mod n` to double `m=1000` into `m'=2000` without `d`. | `rsa_oaep_decrypt()` (SHA-256 / MGF1-SHA-256) rejected both multiplicative (`c*2^e mod n`) and single-byte modifications. | 6.65 | **PASS** |
| **ATK-05** | Valid Package Replay Attack vs. Week 10 Anti-Replay | Without `ReplayProtectionStore`, replaying the captured 652-byte stream succeeded 2/2 times (confirming stateless AEAD alone lacks freshness). | With `ReplayProtectionStore` + v2 authenticated 128-bit `message_id` AAD: delivery #1 ACCEPTED, replay #2 REJECTED, forged `message_id` header REJECTED. | 12.55 | **PASS** |

**`attack_suite.exe` Subtotal:** `5` executed, `5` passed, `0` failed.

---

## 4. Interactive CLI Cross-Run Verification (`hybrid_messaging.exe`)

| Check ID | Description | Command / Scenario | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CLI-01** | Separate-run v2 encryption | Run CLI Option 2 encrypting `"Week 10 CLI Replay Protection Test"` to `output/week10_cli_test.hcm` | Package saved cleanly | Saved (512B key, 12B IV, 16B tag, 34B ciphertext) | **PASS** |
| **CLI-02** | Separate-run v2 first decryption | Run CLI Option 3 on `output/week10_cli_test.hcm` with `output/replay_cache.db` | Plaintext recovered and ID persisted | Recovered `"Week 10 CLI Replay Protection Test"` | **PASS** |
| **CLI-03** | Separate-run v2 replay rejection | Run CLI Option 3 again on `output/week10_cli_test.hcm` | Rejected as duplicate replay | Rejected: `Replay detected: duplicate message (v2:8385781d4598a087b5d0a9d77bf3d560) has already been processed.` | **PASS** |
| **CLI-04** | Legacy Week 8 v1 file first decryption | Run CLI Option 3 on existing `output/encrypted_message.hcm` | Backward-compatible recovery | Recovered `"hello, this is ayush from BMSCE."` | **PASS** |
| **CLI-05** | Legacy Week 8 v1 file replay rejection | Run CLI Option 3 again on `output/encrypted_message.hcm` | Rejected via SHA-256 digest in replay store | Rejected: `Replay detected: duplicate message (v1:eee155ad9096d67685b81bfec884e22a71b27eb788fbc894920b5aa9ef1af735) has already been processed.` | **PASS** |

**`hybrid_messaging.exe` CLI Subtotal:** `5` executed, `5` passed, `0` failed.

---

## 5. Overall Test Summary

| Suite | Executed | Passed | Failed |
| :--- | :---: | :---: | :---: |
| Automated Cryptographic, Edge-Case & Integration Tests (`test_crypto.exe`) | 26 | 26 | 0 |
| Integrated Attack Simulation Suite (`attack_suite.exe`) | 5 | 5 | 0 |
| Interactive CLI Cross-Run Replay Verification (`hybrid_messaging.exe`) | 5 | 5 | 0 |
| **Total** | **36** | **36** | **0** |

---

## 6. Issues Discovered and Fixes Applied

1. **Unresolved Week 9 Replay Attack Gap (Security Issue):**
   - **Finding:** Week 9 `attacks/replay_attack.cpp` demonstrated that stateless AES-256-GCM + RSA-4096-OAEP decryption accepted an unchanged replayed wire stream 2/2 times because authenticated decryption alone checks per-packet integrity rather than message freshness or uniqueness.
   - **Fix Applied:**
     - Upgraded default package format to **v2** (`PACKAGE_FORMAT_VERSION_V2 = 2`, 48-byte `HCM1` header) embedding an authenticated 64-bit UTC millisecond timestamp (`timestamp_ms`) and a cryptographically random 128-bit `message_id` (`RAND_bytes`), bound directly into AES-256-GCM AAD.
     - Implemented `ReplayProtectionStore` with persistent storage (`output/replay_cache.db` for CLI usage), optional freshness TTL enforcement (`max_age_ms` / `max_future_skew_ms`), and backward-compatible SHA-256 digest replay tracking for legacy v1 (`24`-byte header) packages.
     - Integrated `hybrid_decrypt_from_file_protected` into `src/main.cpp` Option 3 and updated `attacks/replay_attack.cpp` to verify both the stateless vulnerability and the Week 10 replay rejection + forged-header AAD rejection.
2. **PowerShell Script Execution Restriction (Build Environment Finding):**
   - **Finding:** Direct `.\build.ps1` invocation is blocked by the host PowerShell execution policy.
   - **Mitigation:** Documented and verified `powershell -ExecutionPolicy Bypass -File .\build.ps1 -RunAll`, which compiles all three targets with zero warnings (`-Wall -Wextra -Wpedantic`) and propagates non-zero exit codes on test/attack failure.

---

## 7. Final Testing Conclusion

All **36** executed verification checks (**26** automated unit/edge-case/integration tests, **5** integrated attack simulations, and **5** interactive CLI cross-run checks) passed with **0** failures. The Week 10 system preserves all Week 8 cryptographic guarantees and Week 9 attack demonstrations while closing the replay-attack gap with authenticated v2 metadata and persistent duplicate detection.
