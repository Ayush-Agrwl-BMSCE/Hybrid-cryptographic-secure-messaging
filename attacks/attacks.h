#ifndef ATTACKS_H
#define ATTACKS_H

#include "crypto_utils.h"

#include <string>

namespace hybrid_crypto {

struct AttackResult {
    std::string name;
    std::string vulnerable_outcome;
    std::string hybrid_mitigation;
    std::string table_exploit;
    std::string table_mitigation;
    double duration_ms = 0.0;
    bool passed = false;
};

// Module 1: Weak-key and close-prime RSA factorization (Pollard's Rho & Fermat)
AttackResult run_rsa_factorization_attack();

// Module 2: Active MITM single-bit tampering across all HybridMessagePackage fields
AttackResult run_mitm_tamper_attack(EVP_PKEY* rsa_keypair);

// Module 3: AES-GCM nonce/IV reuse keystream cancellation vs. fresh random IVs
AttackResult run_gcm_nonce_reuse_attack(EVP_PKEY* rsa_public_key);

// Module 4: Textbook RSA multiplicative malleability vs. RSA-4096-OAEP (SHA-256)
AttackResult run_rsa_malleability_attack(EVP_PKEY* rsa_keypair);

// Module 5: Valid HCM1 package replay demonstration (motivates Week 10 anti-replay)
AttackResult run_replay_attack(EVP_PKEY* rsa_keypair);

}  // namespace hybrid_crypto

#endif  // ATTACKS_H
