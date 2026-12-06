#include "attacks.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace hybrid_crypto {

namespace {

struct BnDeleter {
    void operator()(BIGNUM* bn) const noexcept {
        if (bn) BN_free(bn);
    }
};

struct BnCtxDeleter {
    void operator()(BN_CTX* ctx) const noexcept {
        if (ctx) BN_CTX_free(ctx);
    }
};

using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;

BnPtr make_bn() {
    return BnPtr(BN_new());
}

BnPtr bn_from_dec(const char* dec_str) {
    BIGNUM* raw = nullptr;
    if (BN_dec2bn(&raw, dec_str) == 0 || !raw) {
        if (raw) BN_free(raw);
        return nullptr;
    }
    return BnPtr(raw);
}

std::string bn_to_dec(const BIGNUM* bn) {
    if (!bn) return "<null>";
    char* raw = BN_bn2dec(bn);
    if (!raw) return "<err>";
    std::string out(raw);
    OPENSSL_free(raw);
    return out;
}

BnPtr get_rsa_bn_param(const EVP_PKEY* pkey, const char* param_name) {
    BIGNUM* raw = nullptr;
    if (!pkey || EVP_PKEY_get_bn_param(pkey, param_name, &raw) != 1 || !raw) {
        if (raw) BN_free(raw);
        return nullptr;
    }
    return BnPtr(raw);
}

}  // namespace

AttackResult run_rsa_malleability_attack(EVP_PKEY* rsa_keypair) {
    const auto start = std::chrono::steady_clock::now();

    AttackResult result;
    result.name = "Attack 4: Textbook RSA Multiplicative Malleability vs. RSA-OAEP";
    result.table_exploit = "c'=c*2^e mod n doubled m (1000->2000)";
    result.table_mitigation = "MITIGATED (OAEP rejected forged keys)";

    if (!rsa_keypair) {
        result.vulnerable_outcome = "Missing RSA-4096 keypair.";
        result.hybrid_mitigation = "Unable to run OAEP verification without keypair.";
        result.passed = false;
        return result;
    }

    BnCtxPtr ctx(BN_CTX_new());
    if (!ctx) {
        result.vulnerable_outcome = "Failed to allocate OpenSSL BN_CTX.";
        result.passed = false;
        return result;
    }

    // Part A: Textbook RSA multiplicative malleability c' = (c * 2^e) mod n -> m' = 2m mod n
    BnPtr p = bn_from_dec("219803839");
    BnPtr q = bn_from_dec("231994369");
    BnPtr n = make_bn();
    BnPtr p_minus_1 = make_bn();
    BnPtr q_minus_1 = make_bn();
    BnPtr phi = make_bn();
    BnPtr e = make_bn();
    BnPtr d = make_bn();
    BnPtr m = make_bn();
    BnPtr c = make_bn();
    BnPtr two = make_bn();
    BnPtr two_pow_e = make_bn();
    BnPtr c_prime = make_bn();
    BnPtr m_prime = make_bn();
    BnPtr expected_m_prime = make_bn();

    bool textbook_ok =
        p && q && n && p_minus_1 && q_minus_1 && phi && e && d &&
        m && c && two && two_pow_e && c_prime && m_prime && expected_m_prime &&
        (BN_mul(n.get(), p.get(), q.get(), ctx.get()) == 1) &&
        (BN_sub(p_minus_1.get(), p.get(), BN_value_one()) == 1) &&
        (BN_sub(q_minus_1.get(), q.get(), BN_value_one()) == 1) &&
        (BN_mul(phi.get(), p_minus_1.get(), q_minus_1.get(), ctx.get()) == 1) &&
        (BN_set_word(e.get(), 65537) == 1) &&
        (BN_mod_inverse(d.get(), e.get(), phi.get(), ctx.get()) != nullptr) &&
        (BN_set_word(m.get(), 1000) == 1) &&
        (BN_set_word(two.get(), 2) == 1) &&
        (BN_mod_exp(c.get(), m.get(), e.get(), n.get(), ctx.get()) == 1) &&
        (BN_mod_exp(two_pow_e.get(), two.get(), e.get(), n.get(), ctx.get()) == 1) &&
        (BN_mod_mul(c_prime.get(), c.get(), two_pow_e.get(), n.get(), ctx.get()) == 1) &&
        (BN_mod_exp(m_prime.get(), c_prime.get(), d.get(), n.get(), ctx.get()) == 1) &&
        (BN_mod_mul(expected_m_prime.get(), m.get(), two.get(), n.get(), ctx.get()) == 1) &&
        (BN_cmp(m_prime.get(), expected_m_prime.get()) == 0);

    // Part B: Attempt multiplicative & byte malleability against real RSA-4096-OAEP (SHA-256)
    std::vector<uint8_t> session_key;
    std::vector<uint8_t> encrypted_aes_key;
    std::string err;

    bool oaep_setup_ok =
        generate_aes_session_key(session_key, err) &&
        rsa_oaep_encrypt(rsa_keypair, session_key, encrypted_aes_key, err) &&
        !encrypted_aes_key.empty();

    bool mult_oaep_rejected = false;
    bool byte_oaep_rejected = false;

    if (oaep_setup_ok) {
        BnPtr rsa_n = get_rsa_bn_param(rsa_keypair, OSSL_PKEY_PARAM_RSA_N);
        BnPtr rsa_e = get_rsa_bn_param(rsa_keypair, OSSL_PKEY_PARAM_RSA_E);
        BnPtr c_oaep = make_bn();
        BnPtr factor = make_bn();
        BnPtr forged_oaep_bn = make_bn();

        if (rsa_n && rsa_e && c_oaep && factor && forged_oaep_bn &&
            BN_bin2bn(encrypted_aes_key.data(),
                      static_cast<int>(encrypted_aes_key.size()),
                      c_oaep.get()) != nullptr &&
            BN_mod_exp(factor.get(), two.get(), rsa_e.get(), rsa_n.get(), ctx.get()) == 1 &&
            BN_mod_mul(forged_oaep_bn.get(), c_oaep.get(), factor.get(), rsa_n.get(), ctx.get()) == 1) {
            std::vector<uint8_t> mult_forged_key(encrypted_aes_key.size(), 0);
            if (BN_bn2binpad(forged_oaep_bn.get(),
                             mult_forged_key.data(),
                             static_cast<int>(mult_forged_key.size())) > 0) {
                std::vector<uint8_t> recovered_key(32, 0xAA);
                std::string dec_err;
                const bool dec_ok =
                    rsa_oaep_decrypt(rsa_keypair, mult_forged_key, recovered_key, dec_err);
                mult_oaep_rejected = (!dec_ok) && recovered_key.empty();
            }
        }

        std::vector<uint8_t> byte_forged_key = encrypted_aes_key;
        byte_forged_key[byte_forged_key.size() / 2] ^= 0x01u;
        std::vector<uint8_t> recovered_key(32, 0xAA);
        std::string dec_err;
        const bool byte_dec_ok =
            rsa_oaep_decrypt(rsa_keypair, byte_forged_key, recovered_key, dec_err);
        byte_oaep_rejected = (!byte_dec_ok) && recovered_key.empty();
    }

    secure_zero(session_key);

    const auto end = std::chrono::steady_clock::now();
    result.duration_ms =
        std::chrono::duration<double, std::milli>(end - start).count();

    std::ostringstream vuln;
    vuln << "Textbook RSA allowed unauthenticated ciphertext algebra c'=(c*2^e) mod n: "
         << "plaintext m=" << bn_to_dec(m.get())
         << " silently became m'=" << bn_to_dec(m_prime.get()) << " (2m mod n) without knowing d.";
    result.vulnerable_outcome = vuln.str();

    std::ostringstream mit;
    mit << "RSA-4096-OAEP (SHA-256 / MGF1-SHA-256) rejected both forged blocks with empty output: "
        << "multiplicative (c*2^e mod n)=" << (mult_oaep_rejected ? "REJECTED" : "ACCEPTED")
        << ", single-byte flip=" << (byte_oaep_rejected ? "REJECTED" : "ACCEPTED") << ".";
    result.hybrid_mitigation = mit.str();

    result.passed = textbook_ok && oaep_setup_ok && mult_oaep_rejected && byte_oaep_rejected;
    return result;
}

}  // namespace hybrid_crypto
