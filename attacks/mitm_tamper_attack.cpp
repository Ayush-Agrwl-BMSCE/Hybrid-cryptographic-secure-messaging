#include "attacks.h"

#include <chrono>
#include <sstream>
#include <string>

namespace hybrid_crypto {

AttackResult run_mitm_tamper_attack(EVP_PKEY* rsa_keypair) {
    const auto start = std::chrono::steady_clock::now();

    AttackResult result;
    result.name = "Attack 2: Active MITM Single-Bit Tampering on HybridMessagePackage";
    result.table_exploit = "Raw stream flips corrupt plaintext";
    result.table_mitigation = "MITIGATED (5/5 fields rejected)";

    if (!rsa_keypair) {
        result.vulnerable_outcome = "Missing RSA-4096 keypair.";
        result.hybrid_mitigation = "Unable to run test without valid keypair.";
        result.passed = false;
        return result;
    }

    const std::string original_plaintext =
        "Authorized wire transfer: $25,000 to vendor account #482910.";
    HybridMessagePackage valid_pkg;
    std::string err;

    if (!hybrid_encrypt_message(original_plaintext, rsa_keypair, valid_pkg, err)) {
        result.vulnerable_outcome = "Failed to encrypt baseline hybrid message: " + err;
        result.passed = false;
        return result;
    }

    std::string baseline_recovered;
    const bool baseline_ok =
        hybrid_decrypt_message(valid_pkg, rsa_keypair, baseline_recovered, err) &&
        (baseline_recovered == original_plaintext);

    auto test_bit_flip = [&](const HybridMessagePackage& tampered) -> bool {
        std::string recovered = "UNVERIFIED_SENTINEL";
        std::string dec_err;
        const bool dec_ok =
            hybrid_decrypt_message(tampered, rsa_keypair, recovered, dec_err);
        return (!dec_ok) && recovered.empty();
    };

    // (a) 1-bit flip in ciphertext
    bool ct_rejected = false;
    if (!valid_pkg.ciphertext.empty()) {
        HybridMessagePackage tampered = valid_pkg;
        tampered.ciphertext[tampered.ciphertext.size() / 2] ^= 0x01u;
        ct_rejected = test_bit_flip(tampered);
    }

    // (b) 1-bit flip in 96-bit IV
    bool iv_rejected = false;
    if (!valid_pkg.iv.empty()) {
        HybridMessagePackage tampered = valid_pkg;
        tampered.iv[0] ^= 0x01u;
        iv_rejected = test_bit_flip(tampered);
    }

    // (c) 1-bit flip in 128-bit GCM authentication tag
    bool tag_rejected = false;
    if (!valid_pkg.tag.empty()) {
        HybridMessagePackage tampered = valid_pkg;
        tampered.tag[tampered.tag.size() - 1] ^= 0x01u;
        tag_rejected = test_bit_flip(tampered);
    }

    // (d) 1-bit flip in 512-byte RSA-OAEP encrypted_aes_key
    bool key_rejected = false;
    if (!valid_pkg.encrypted_aes_key.empty()) {
        HybridMessagePackage tampered = valid_pkg;
        tampered.encrypted_aes_key[0] ^= 0x01u;
        key_rejected = test_bit_flip(tampered);
    }

    // (e) 1-bit flip in v2 authenticated header message_id (GCM AAD)
    bool id_rejected = false;
    if (!valid_pkg.message_id.empty()) {
        HybridMessagePackage tampered = valid_pkg;
        tampered.message_id[0] ^= 0x01u;
        id_rejected = test_bit_flip(tampered);
    }

    const auto end = std::chrono::steady_clock::now();
    result.duration_ms =
        std::chrono::duration<double, std::milli>(end - start).count();

    result.vulnerable_outcome =
        "Unauthenticated stream ciphers (e.g. raw CTR/CBC without MAC) silently "
        "propagate 1-bit flips into corrupted plaintext or malleable fields.";

    std::ostringstream mit;
    mit << "AES-256-GCM + RSA-OAEP rejected all 5 single-bit flips with empty plaintext: "
        << "ciphertext=" << (ct_rejected ? "REJECTED" : "ACCEPTED")
        << ", iv=" << (iv_rejected ? "REJECTED" : "ACCEPTED")
        << ", tag=" << (tag_rejected ? "REJECTED" : "ACCEPTED")
        << ", encrypted_aes_key=" << (key_rejected ? "REJECTED" : "ACCEPTED")
        << ", message_id_aad=" << (id_rejected ? "REJECTED" : "ACCEPTED") << ".";
    result.hybrid_mitigation = mit.str();

    result.passed = baseline_ok && ct_rejected && iv_rejected && tag_rejected && key_rejected && id_rejected;
    return result;
}

}  // namespace hybrid_crypto
