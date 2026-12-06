#include "attacks.h"

#include <chrono>
#include <cstdint>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <openssl/evp.h>

namespace hybrid_crypto {

namespace {

// Isolated vulnerable AES-256-GCM helper that accepts a caller-supplied (reused) IV.
bool vulnerable_gcm_encrypt_fixed_iv(const std::vector<uint8_t>& plaintext,
                                     const std::vector<uint8_t>& key,
                                     const std::vector<uint8_t>& fixed_iv,
                                     std::vector<uint8_t>& out_ciphertext,
                                     std::vector<uint8_t>& out_tag) {
    out_ciphertext.clear();
    out_tag.clear();

    if (key.size() != AES_KEY_SIZE || fixed_iv.size() != AES_GCM_IV_SIZE) {
        return false;
    }

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) return false;

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(AES_GCM_IV_SIZE), nullptr) != 1) {
        return false;
    }
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), fixed_iv.data()) != 1) {
        return false;
    }

    out_ciphertext.resize(plaintext.size());
    int len = 0;
    int total_len = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(),
                              out_ciphertext.data(),
                              &len,
                              plaintext.data(),
                              static_cast<int>(plaintext.size())) != 1) {
            return false;
        }
        total_len += len;
    }

    uint8_t final_buf[16] = {0};
    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), final_buf, &final_len) != 1) {
        return false;
    }
    if (final_len > 0) {
        out_ciphertext.insert(out_ciphertext.end(), final_buf, final_buf + final_len);
        total_len += final_len;
    }
    out_ciphertext.resize(static_cast<std::size_t>(total_len));

    out_tag.resize(AES_GCM_TAG_SIZE);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(AES_GCM_TAG_SIZE),
                            out_tag.data()) != 1) {
        return false;
    }
    return true;
}

}  // namespace

AttackResult run_gcm_nonce_reuse_attack(EVP_PKEY* rsa_public_key) {
    const auto start = std::chrono::steady_clock::now();

    AttackResult result;
    result.name = "Attack 3: AES-256-GCM Nonce/IV Reuse Keystream Recovery";
    result.table_exploit = "C1^C2=P1^P2 recovered P2 via crib";
    result.table_mitigation = "MITIGATED (20/20 unique IV & key)";

    if (!rsa_public_key) {
        result.vulnerable_outcome = "Missing RSA-4096 public key.";
        result.hybrid_mitigation = "Unable to run hybrid encryption uniqueness check.";
        result.passed = false;
        return result;
    }

    std::vector<uint8_t> reused_key;
    std::vector<uint8_t> reused_iv;
    std::string err;

    if (!generate_random_bytes(reused_key, AES_KEY_SIZE, err) ||
        !generate_random_bytes(reused_iv, AES_GCM_IV_SIZE, err)) {
        result.vulnerable_outcome = "Failed to generate key/IV for vulnerable harness: " + err;
        result.passed = false;
        return result;
    }

    const std::string p1_eq = "AUTH_HDR: user=alice__; amount=$0150.00; seq=01";
    const std::string p2_eq = "AUTH_HDR: user=mallory; amount=$9999.00; seq=02";

    const std::vector<uint8_t> p1_bytes(p1_eq.begin(), p1_eq.end());
    const std::vector<uint8_t> p2_bytes(p2_eq.begin(), p2_eq.end());

    std::vector<uint8_t> c1, t1, c2, t2;
    const bool enc_ok =
        vulnerable_gcm_encrypt_fixed_iv(p1_bytes, reused_key, reused_iv, c1, t1) &&
        vulnerable_gcm_encrypt_fixed_iv(p2_bytes, reused_key, reused_iv, c2, t2) &&
        (c1.size() == p1_bytes.size()) &&
        (c2.size() == p2_bytes.size());

    secure_zero(reused_key);

    // Compute C1 XOR C2 (= P1 XOR P2) and recover P2 using known-plaintext crib P1
    std::string recovered_p2;
    bool crib_recovery_ok = false;
    if (enc_ok) {
        std::vector<uint8_t> c1_xor_c2(c1.size());
        std::vector<uint8_t> rec_bytes(c1.size());
        for (std::size_t i = 0; i < c1.size(); ++i) {
            c1_xor_c2[i] = static_cast<uint8_t>(c1[i] ^ c2[i]);
            rec_bytes[i] = static_cast<uint8_t>(c1_xor_c2[i] ^ p1_bytes[i]);
        }
        recovered_p2.assign(rec_bytes.begin(), rec_bytes.end());
        crib_recovery_ok = (recovered_p2 == p2_eq);
    }

    // Contrast with hybrid_encrypt_message(): encrypt same plaintext 20 times
    constexpr std::size_t kIterations = 20;
    std::set<std::vector<uint8_t>> unique_ivs;
    std::set<std::vector<uint8_t>> unique_wrapped_keys;
    bool hybrid_ok = true;

    for (std::size_t i = 0; i < kIterations; ++i) {
        HybridMessagePackage pkg;
        if (!hybrid_encrypt_message(p2_eq, rsa_public_key, pkg, err)) {
            hybrid_ok = false;
            break;
        }
        unique_ivs.insert(pkg.iv);
        unique_wrapped_keys.insert(pkg.encrypted_aes_key);
    }

    const bool uniqueness_ok =
        hybrid_ok &&
        (unique_ivs.size() == kIterations) &&
        (unique_wrapped_keys.size() == kIterations);

    const auto end = std::chrono::steady_clock::now();
    result.duration_ms =
        std::chrono::duration<double, std::milli>(end - start).count();

    std::ostringstream vuln;
    vuln << "Reusing one 256-bit key and 96-bit IV exposed C1 XOR C2 = P1 XOR P2; "
         << "knowing P1 recovered P2=\"" << recovered_p2 << "\" without the key.";
    result.vulnerable_outcome = vuln.str();

    std::ostringstream mit;
    mit << "20 encryptions of identical plaintext via hybrid_encrypt_message() produced "
        << unique_ivs.size() << "/20 unique 96-bit IVs and "
        << unique_wrapped_keys.size() << "/20 unique RSA-OAEP session keys.";
    result.hybrid_mitigation = mit.str();

    result.passed = enc_ok && crib_recovery_ok && uniqueness_ok;
    return result;
}

}  // namespace hybrid_crypto
