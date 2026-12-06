# Cryptanalysis & Attack Simulation Suite (Week 9)

This directory contains self-contained cryptanalysis and adversarial attack simulations evaluated against the **Hybrid Cryptographic Secure Messaging** library (`RSA-4096-OAEP (SHA-256) + AES-256-GCM`). None of the core library files in `src/` or `tests/test_crypto.cpp` are modified.

## Build & Run

### PowerShell (MSYS2 UCRT64 `g++`)
Build everything and run both the 12 core unit tests and the 5 attack simulations:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -RunTests -RunAttacks
```

Run only the attack suite:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -RunAttacks
```

Or execute the compiled binary directly after building:

```powershell
.\build\attack_suite.exe
```

### CMake

```powershell
cmake -S . -B build-cmake
cmake --build build-cmake
ctest --test-dir build-cmake --output-on-failure
```

## Summary of Findings

| # | Attack Module | Vulnerable Baseline Behavior | Hybrid System Behavior / Status |
|---|---|---|---|
| 1 | `rsa_factorization.cpp` | Pollard's Rho factors 56-bit RSA (`50993252932582591` -> `219803839 x 231994369`); Fermat factors close-prime 128-bit RSA moduli, recovering `d` and decrypting textbook RSA. | **Mitigated**: `generate_rsa_keypair_memory(..., 512)` is rejected by the `>= 2048`-bit guard; default keygen enforces RSA-4096 via OpenSSL CSPRNG. |
| 2 | `mitm_tamper_attack.cpp` | Unauthenticated stream ciphers silently propagate 1-bit modifications into corrupted plaintext or malleable headers. | **Mitigated**: `hybrid_decrypt_message()` rejects 1-bit flips in `ciphertext`, `iv`, `tag`, and `encrypted_aes_key` with empty output. |
| 3 | `gcm_nonce_reuse.cpp` | Reusing a 256-bit key and 96-bit IV in AES-GCM cancels the keystream (`C1 XOR C2 = P1 XOR P2`), enabling full plaintext recovery from a crib. | **Mitigated**: `hybrid_encrypt_message()` generates a fresh random 96-bit IV and fresh wrapped 256-bit session key on every call (20/20 unique). |
| 4 | `rsa_malleability.cpp` | Textbook RSA is multiplicatively malleable (`c' = c * 2^e mod n` decrypts to `2m mod n`, e.g. `1000 -> 2000`, without knowing `d`). | **Mitigated**: `rsa_oaep_decrypt()` (OAEP-SHA256 / MGF1-SHA256) rejects both multiplicative (`c * 2^e mod n`) and single-byte modifications. |
| 5 | `replay_attack.cpp` | Without `ReplayProtectionStore`, replaying a valid serialized package unchanged succeeds on repeated deliveries (2/2). | **Mitigated (Week 10)**: `ReplayProtectionStore` + authenticated 48-byte v2 header (`timestamp_ms` + 128-bit `message_id` bound in GCM AAD) accepts delivery #1 and rejects both replays and forged header IDs. |
