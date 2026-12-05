#include "crypto_utils.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

namespace hybrid_crypto {

bool rsa_oaep_encrypt(EVP_PKEY* public_key,
                      const std::vector<uint8_t>& plaintext,
                      std::vector<uint8_t>& out_ciphertext,
                      std::string& error_out) {
    out_ciphertext.clear();

    if (!public_key) {
        error_out = "RSA public key is null.";
        return false;
    }
    if (EVP_PKEY_is_a(public_key, "RSA") != 1) {
        error_out = "Provided public key is not an RSA key.";
        return false;
    }
    if (plaintext.empty()) {
        error_out = "Cannot RSA-OAEP encrypt empty session key.";
        return false;
    }

    ERR_clear_error();
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(public_key, nullptr));
    if (!ctx) {
        error_out = "EVP_PKEY_CTX_new (encrypt) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_encrypt_init(ctx.get()) <= 0) {
        error_out = "EVP_PKEY_encrypt_init failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) <= 0) {
        error_out = "EVP_PKEY_CTX_set_rsa_padding (OAEP) failed: " + get_openssl_error_string();
        return false;
    }

    // Configure SHA-256 for both OAEP hash and MGF1 mask generation function
    if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) <= 0) {
        error_out = "EVP_PKEY_CTX_set_rsa_oaep_md (SHA-256) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()) <= 0) {
        error_out = "EVP_PKEY_CTX_set_rsa_mgf1_md (SHA-256) failed: " + get_openssl_error_string();
        return false;
    }

    std::size_t out_len = 0;
    if (EVP_PKEY_encrypt(ctx.get(), nullptr, &out_len,
                         plaintext.data(), plaintext.size()) <= 0 || out_len == 0) {
        error_out = "EVP_PKEY_encrypt size query failed: " + get_openssl_error_string();
        return false;
    }

    out_ciphertext.resize(out_len);
    if (EVP_PKEY_encrypt(ctx.get(), out_ciphertext.data(), &out_len,
                         plaintext.data(), plaintext.size()) <= 0) {
        out_ciphertext.clear();
        error_out = "EVP_PKEY_encrypt failed: " + get_openssl_error_string();
        return false;
    }
    out_ciphertext.resize(out_len);
    return true;
}

bool rsa_oaep_decrypt(EVP_PKEY* private_key,
                      const std::vector<uint8_t>& ciphertext,
                      std::vector<uint8_t>& out_plaintext,
                      std::string& error_out) {
    secure_zero(out_plaintext);
    out_plaintext.clear();

    if (!private_key) {
        error_out = "RSA private key is null.";
        return false;
    }
    if (EVP_PKEY_is_a(private_key, "RSA") != 1) {
        error_out = "Provided private key is not an RSA key.";
        return false;
    }
    if (ciphertext.empty()) {
        error_out = "Encrypted session key is empty.";
        return false;
    }

    ERR_clear_error();
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(private_key, nullptr));
    if (!ctx) {
        error_out = "EVP_PKEY_CTX_new (decrypt) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_decrypt_init(ctx.get()) <= 0) {
        error_out = "EVP_PKEY_decrypt_init failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) <= 0) {
        error_out = "EVP_PKEY_CTX_set_rsa_padding (OAEP) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) <= 0) {
        error_out = "EVP_PKEY_CTX_set_rsa_oaep_md (SHA-256) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()) <= 0) {
        error_out = "EVP_PKEY_CTX_set_rsa_mgf1_md (SHA-256) failed: " + get_openssl_error_string();
        return false;
    }

    std::size_t out_len = 0;
    if (EVP_PKEY_decrypt(ctx.get(), nullptr, &out_len,
                         ciphertext.data(), ciphertext.size()) <= 0 || out_len == 0) {
        error_out = "EVP_PKEY_decrypt size query failed: " + get_openssl_error_string();
        return false;
    }

    std::vector<uint8_t> recovered(out_len);
    if (EVP_PKEY_decrypt(ctx.get(), recovered.data(), &out_len,
                         ciphertext.data(), ciphertext.size()) <= 0) {
        secure_zero(recovered);
        error_out = "RSA-OAEP decryption failed (incorrect private key or corrupted key block): " +
                    get_openssl_error_string();
        return false;
    }

    recovered.resize(out_len);
    out_plaintext = std::move(recovered);
    return true;
}

}  // namespace hybrid_crypto
