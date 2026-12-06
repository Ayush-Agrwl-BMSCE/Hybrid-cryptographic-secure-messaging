#include "attacks.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <openssl/bn.h>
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

// Computes floor(sqrt(n)) for non-negative n using Newton's method.
bool bn_isqrt(const BIGNUM* n, BIGNUM* out_sqrt, BN_CTX* ctx) {
    if (!n || !out_sqrt || !ctx || BN_is_negative(n)) {
        return false;
    }
    if (BN_is_zero(n)) {
        BN_zero(out_sqrt);
        return true;
    }
    if (BN_is_one(n)) {
        return BN_one(out_sqrt) == 1;
    }

    BnPtr x = make_bn();
    BnPtr q = make_bn();
    BnPtr sum = make_bn();
    BnPtr x_next = make_bn();
    if (!x || !q || !sum || !x_next) {
        return false;
    }

    // Initial guess 2^ceil(bits/2) is strictly >= floor(sqrt(n)), ensuring monotonic convergence.
    const int bits = BN_num_bits(n);
    BN_zero(x.get());
    if (BN_set_bit(x.get(), (bits + 1) / 2) != 1) {
        return false;
    }

    while (true) {
        if (BN_div(q.get(), nullptr, n, x.get(), ctx) != 1) {
            return false;
        }
        if (BN_add(sum.get(), x.get(), q.get()) != 1) {
            return false;
        }
        if (BN_rshift1(x_next.get(), sum.get()) != 1) {
            return false;
        }
        if (BN_cmp(x_next.get(), x.get()) >= 0) {
            break;
        }
        if (!BN_copy(x.get(), x_next.get())) {
            return false;
        }
    }

    return BN_copy(out_sqrt, x.get()) != nullptr;
}

// Pollard's Rho factorization for composite odd/even BIGNUM n.
bool pollards_rho(const BIGNUM* n, BIGNUM* factor_out, BN_CTX* ctx) {
    if (!n || !factor_out || !ctx || BN_cmp(n, BN_value_one()) <= 0) {
        return false;
    }
    if (!BN_is_odd(n)) {
        return BN_set_word(factor_out, 2) == 1;
    }

    BnPtr x = make_bn();
    BnPtr y = make_bn();
    BnPtr c = make_bn();
    BnPtr d = make_bn();
    BnPtr tmp = make_bn();
    BnPtr diff = make_bn();
    if (!x || !y || !c || !d || !tmp || !diff) {
        return false;
    }

    auto step_poly = [&](BIGNUM* val) -> bool {
        if (BN_mod_sqr(tmp.get(), val, n, ctx) != 1) return false;
        if (BN_mod_add(val, tmp.get(), c.get(), n, ctx) != 1) return false;
        return true;
    };

    for (unsigned int seed = 1; seed <= 32; ++seed) {
        if (BN_set_word(x.get(), seed + 1) != 1) return false;
        if (!BN_copy(y.get(), x.get())) return false;
        if (BN_set_word(c.get(), seed) != 1) return false;
        if (BN_one(d.get()) != 1) return false;

        while (BN_is_one(d.get())) {
            if (!step_poly(x.get())) return false;
            if (!step_poly(y.get())) return false;
            if (!step_poly(y.get())) return false;

            if (BN_cmp(x.get(), y.get()) >= 0) {
                if (BN_sub(diff.get(), x.get(), y.get()) != 1) return false;
            } else {
                if (BN_sub(diff.get(), y.get(), x.get()) != 1) return false;
            }

            if (BN_gcd(d.get(), diff.get(), n, ctx) != 1) {
                return false;
            }
        }

        if (BN_cmp(d.get(), n) != 0 && !BN_is_one(d.get())) {
            return BN_copy(factor_out, d.get()) != nullptr;
        }
    }

    return false;
}

// Fermat's factorization for n = p * q where |p - q| is small.
bool fermat_factor(const BIGNUM* n,
                   BIGNUM* p_out,
                   BIGNUM* q_out,
                   BN_CTX* ctx,
                   std::size_t max_iterations = 200000) {
    if (!n || !p_out || !q_out || !ctx || !BN_is_odd(n)) {
        return false;
    }

    BnPtr a = make_bn();
    BnPtr a_sq = make_bn();
    BnPtr b_sq = make_bn();
    BnPtr b = make_bn();
    BnPtr b_check = make_bn();
    if (!a || !a_sq || !b_sq || !b || !b_check) {
        return false;
    }

    if (!bn_isqrt(n, a.get(), ctx)) {
        return false;
    }
    if (BN_sqr(a_sq.get(), a.get(), ctx) != 1) {
        return false;
    }
    if (BN_cmp(a_sq.get(), n) < 0) {
        if (BN_add_word(a.get(), 1) != 1) return false;
    }

    for (std::size_t iter = 0; iter < max_iterations; ++iter) {
        if (BN_sqr(a_sq.get(), a.get(), ctx) != 1) return false;
        if (BN_sub(b_sq.get(), a_sq.get(), n) != 1) return false;
        if (!bn_isqrt(b_sq.get(), b.get(), ctx)) return false;
        if (BN_sqr(b_check.get(), b.get(), ctx) != 1) return false;

        if (BN_cmp(b_check.get(), b_sq.get()) == 0) {
            if (BN_sub(p_out, a.get(), b.get()) != 1) return false;
            if (BN_add(q_out, a.get(), b.get()) != 1) return false;
            return true;
        }

        if (BN_add_word(a.get(), 1) != 1) return false;
    }

    return false;
}

// Generates a close-prime 128-bit RSA modulus (two 64-bit primes with small |p - q|).
bool generate_close_prime_128bit_modulus(BIGNUM* p_out,
                                         BIGNUM* q_out,
                                         BIGNUM* n_out,
                                         const BIGNUM* e,
                                         BN_CTX* ctx) {
    BnPtr p = make_bn();
    BnPtr q = make_bn();
    BnPtr p_minus_1 = make_bn();
    BnPtr q_minus_1 = make_bn();
    BnPtr phi = make_bn();
    BnPtr g = make_bn();
    if (!p || !q || !p_minus_1 || !q_minus_1 || !phi || !g) {
        return false;
    }

    // Start from a 64-bit base >= 3 * 2^62 so N = p * q is guaranteed 128 bits.
    if (BN_rand(p.get(), 64, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ODD) != 1) {
        return false;
    }
    if (BN_set_bit(p.get(), 62) != 1) {
        return false;
    }

    while (BN_check_prime(p.get(), ctx, nullptr) != 1) {
        if (BN_add_word(p.get(), 2) != 1) return false;
    }

    if (!BN_copy(q.get(), p.get())) return false;
    if (BN_add_word(q.get(), 2) != 1) return false;

    while (true) {
        while (BN_check_prime(q.get(), ctx, nullptr) != 1) {
            if (BN_add_word(q.get(), 2) != 1) return false;
        }

        if (BN_mul(n_out, p.get(), q.get(), ctx) != 1) return false;
        if (BN_sub(p_minus_1.get(), p.get(), BN_value_one()) != 1) return false;
        if (BN_sub(q_minus_1.get(), q.get(), BN_value_one()) != 1) return false;
        if (BN_mul(phi.get(), p_minus_1.get(), q_minus_1.get(), ctx) != 1) return false;
        if (BN_gcd(g.get(), e, phi.get(), ctx) != 1) return false;

        if (BN_num_bits(n_out) == 128 && BN_is_one(g.get())) {
            return BN_copy(p_out, p.get()) != nullptr &&
                   BN_copy(q_out, q.get()) != nullptr;
        }

        if (BN_add_word(q.get(), 2) != 1) return false;
    }
}

// Recovers private exponent d and verifies textbook RSA decryption c^d mod n == m.
bool recover_d_and_decrypt_textbook_rsa(const BIGNUM* p,
                                        const BIGNUM* q,
                                        const BIGNUM* n,
                                        const BIGNUM* e,
                                        const std::string& sample_msg,
                                        std::string& recovered_d_dec,
                                        std::string& recovered_msg,
                                        BN_CTX* ctx) {
    BnPtr p_minus_1 = make_bn();
    BnPtr q_minus_1 = make_bn();
    BnPtr phi = make_bn();
    BnPtr d = make_bn();
    BnPtr m = make_bn();
    BnPtr c = make_bn();
    BnPtr m_rec = make_bn();
    if (!p_minus_1 || !q_minus_1 || !phi || !d || !m || !c || !m_rec) {
        return false;
    }

    if (BN_sub(p_minus_1.get(), p, BN_value_one()) != 1) return false;
    if (BN_sub(q_minus_1.get(), q, BN_value_one()) != 1) return false;
    if (BN_mul(phi.get(), p_minus_1.get(), q_minus_1.get(), ctx) != 1) return false;

    if (!BN_mod_inverse(d.get(), e, phi.get(), ctx)) {
        return false;
    }
    recovered_d_dec = bn_to_dec(d.get());

    if (!BN_bin2bn(reinterpret_cast<const unsigned char*>(sample_msg.data()),
                   static_cast<int>(sample_msg.size()), m.get())) {
        return false;
    }
    if (BN_cmp(m.get(), n) >= 0) {
        return false;
    }

    if (BN_mod_exp(c.get(), m.get(), e, n, ctx) != 1) return false;
    if (BN_mod_exp(m_rec.get(), c.get(), d.get(), n, ctx) != 1) return false;

    const int rec_len = BN_num_bytes(m_rec.get());
    std::vector<unsigned char> rec_bytes(static_cast<std::size_t>(rec_len));
    if (rec_len > 0) {
        BN_bn2bin(m_rec.get(), rec_bytes.data());
    }
    recovered_msg.assign(rec_bytes.begin(), rec_bytes.end());
    return BN_cmp(m_rec.get(), m.get()) == 0 && recovered_msg == sample_msg;
}

}  // namespace

AttackResult run_rsa_factorization_attack() {
    const auto start = std::chrono::steady_clock::now();

    AttackResult result;
    result.name = "Attack 1: Weak & Close-Prime RSA Factorization (Pollard's Rho & Fermat)";
    result.table_exploit = "56b & close-128b factored; d found";
    result.table_mitigation = "MITIGATED (RSA-4096, >=2048b guard)";

    BnCtxPtr ctx(BN_CTX_new());
    BnPtr e = make_bn();
    if (!ctx || !e || BN_set_word(e.get(), 65537) != 1) {
        result.vulnerable_outcome = "Failed to initialize OpenSSL BN_CTX.";
        result.passed = false;
        return result;
    }

    // Part A: Pollard's Rho on 56-bit RSA modulus 50993252932582591
    BnPtr n56 = bn_from_dec("50993252932582591");
    BnPtr expected_p56 = bn_from_dec("219803839");
    BnPtr expected_q56 = bn_from_dec("231994369");
    BnPtr f1_56 = make_bn();
    BnPtr f2_56 = make_bn();

    bool rho_ok = n56 && expected_p56 && expected_q56 && f1_56 && f2_56 &&
                  pollards_rho(n56.get(), f1_56.get(), ctx.get()) &&
                  (BN_div(f2_56.get(), nullptr, n56.get(), f1_56.get(), ctx.get()) == 1);

    if (rho_ok) {
        const bool match_direct =
            (BN_cmp(f1_56.get(), expected_p56.get()) == 0 &&
             BN_cmp(f2_56.get(), expected_q56.get()) == 0);
        const bool match_swapped =
            (BN_cmp(f1_56.get(), expected_q56.get()) == 0 &&
             BN_cmp(f2_56.get(), expected_p56.get()) == 0);
        rho_ok = match_direct || match_swapped;
    }

    std::string d56_dec;
    std::string rec56_msg;
    const std::string pt56 = "WEAK56";
    if (rho_ok) {
        rho_ok = recover_d_and_decrypt_textbook_rsa(
            f1_56.get(), f2_56.get(), n56.get(), e.get(),
            pt56, d56_dec, rec56_msg, ctx.get());
    }

    // Part B: Fermat's factorization on close-prime 128-bit RSA modulus
    BnPtr p128_true = make_bn();
    BnPtr q128_true = make_bn();
    BnPtr n128 = make_bn();
    BnPtr p128_rec = make_bn();
    BnPtr q128_rec = make_bn();

    bool fermat_ok = p128_true && q128_true && n128 && p128_rec && q128_rec &&
                     generate_close_prime_128bit_modulus(
                         p128_true.get(), q128_true.get(), n128.get(), e.get(), ctx.get()) &&
                     fermat_factor(n128.get(), p128_rec.get(), q128_rec.get(), ctx.get());

    BnPtr prod128 = make_bn();
    if (fermat_ok && prod128) {
        fermat_ok = (BN_mul(prod128.get(), p128_rec.get(), q128_rec.get(), ctx.get()) == 1) &&
                    (BN_cmp(prod128.get(), n128.get()) == 0) &&
                    (BN_cmp(p128_rec.get(), BN_value_one()) > 0) &&
                    (BN_cmp(q128_rec.get(), BN_value_one()) > 0);
    } else {
        fermat_ok = false;
    }

    std::string d128_dec;
    std::string rec128_msg;
    const std::string pt128 = "FERMAT128_SECRET";
    if (fermat_ok) {
        fermat_ok = recover_d_and_decrypt_textbook_rsa(
            p128_rec.get(), q128_rec.get(), n128.get(), e.get(),
            pt128, d128_dec, rec128_msg, ctx.get());
    }

    // Part C: Verify hybrid library rejects weak 512-bit keys and enforces RSA-4096 default
    EvpPkeyPtr weak_key;
    std::string weak_err;
    const bool weak_rejected =
        !generate_rsa_keypair_memory(weak_key, weak_err, 512) && (weak_key == nullptr);

    EvpPkeyPtr strong_key;
    std::string strong_err;
    const bool strong_ok =
        generate_rsa_keypair_memory(strong_key, strong_err) &&
        (strong_key != nullptr) &&
        (EVP_PKEY_get_bits(strong_key.get()) == RSA_KEY_BITS);

    const auto end = std::chrono::steady_clock::now();
    result.duration_ms =
        std::chrono::duration<double, std::milli>(end - start).count();

    std::ostringstream vuln;
    vuln << "Pollard's Rho factored 56-bit N=50993252932582591 into ("
         << bn_to_dec(f1_56.get()) << " x " << bn_to_dec(f2_56.get())
         << "), recovered d=" << d56_dec << ", decrypted \"" << rec56_msg << "\"; "
         << "Fermat factored close-prime 128-bit N (" << bn_to_dec(n128.get())
         << ") into (" << bn_to_dec(p128_rec.get()) << " x " << bn_to_dec(q128_rec.get())
         << "), recovered d=" << d128_dec << ", decrypted \"" << rec128_msg << "\".";
    result.vulnerable_outcome = vuln.str();

    std::ostringstream mit;
    mit << "generate_rsa_keypair_memory(..., 512) rejected (\"" << weak_err
        << "\"); default generate_rsa_keypair_memory() produced RSA-"
        << (strong_key ? EVP_PKEY_get_bits(strong_key.get()) : 0)
        << " with OpenSSL prime separation/CSPRNG.";
    result.hybrid_mitigation = mit.str();

    result.passed = rho_ok && fermat_ok && weak_rejected && strong_ok;
    return result;
}

}  // namespace hybrid_crypto
