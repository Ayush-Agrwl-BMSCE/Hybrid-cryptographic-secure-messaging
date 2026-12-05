#include "crypto_utils.h"

#include <limits>

#include <openssl/err.h>
#include <openssl/evp.h>

namespace hybrid_crypto {

bool generate_aes_session_key(std::vector<uint8_t>& out_key,
                              std::string& error_out) {
    return generate_random_bytes(out_key, AES_KEY_SIZE, error_out);
}

bool aes_gcm_encrypt(const std::vector<uint8_t>& plaintext,
                     const std::vector<uint8_t>& key,
                     const std::vector<uint8_t>& aad,
                     AesGcmCiphertext& out_encrypted,
                     std::string& error_out) {
    out_encrypted = AesGcmCiphertext{};

    if (key.size() != AES_KEY_SIZE) {
        error_out = "Invalid AES key size: expected 32 bytes (256 bits), got " +
                    std::to_string(key.size()) + " bytes.";
        return false;
    }
    if (plaintext.size() > MAX_CIPHERTEXT_SIZE ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        error_out = "Input size exceeds supported limits for AES-256-GCM.";
        return false;
    }

    // Generate a fresh, unique 96-bit IV for every encryption operation
    if (!generate_random_bytes(out_encrypted.iv, AES_GCM_IV_SIZE, error_out)) {
        return false;
    }

    ERR_clear_error();
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        error_out = "EVP_CIPHER_CTX_new failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        error_out = "EVP_EncryptInit_ex (AES-256-GCM cipher) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(AES_GCM_IV_SIZE), nullptr) != 1) {
        error_out = "EVP_CIPHER_CTX_ctrl (SET_IVLEN) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), out_encrypted.iv.data()) != 1) {
        error_out = "EVP_EncryptInit_ex (key/IV) failed: " + get_openssl_error_string();
        return false;
    }

    int len = 0;
    if (!aad.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &len,
                              aad.data(), static_cast<int>(aad.size())) != 1) {
            error_out = "EVP_EncryptUpdate (AAD) failed: " + get_openssl_error_string();
            return false;
        }
    }

    out_encrypted.ciphertext.resize(plaintext.size());
    int total_len = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(),
                              out_encrypted.ciphertext.data(),
                              &len,
                              plaintext.data(),
                              static_cast<int>(plaintext.size())) != 1) {
            out_encrypted = AesGcmCiphertext{};
            error_out = "EVP_EncryptUpdate (plaintext) failed: " + get_openssl_error_string();
            return false;
        }
        total_len += len;
    }

    // Finalize GCM encryption (produces 0 extra bytes for stream mode, checks state)
    uint8_t final_buf[16] = {0};
    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), final_buf, &final_len) != 1) {
        out_encrypted = AesGcmCiphertext{};
        error_out = "EVP_EncryptFinal_ex failed: " + get_openssl_error_string();
        return false;
    }
    if (final_len > 0) {
        out_encrypted.ciphertext.insert(out_encrypted.ciphertext.end(),
                                        final_buf, final_buf + final_len);
        total_len += final_len;
    }
    out_encrypted.ciphertext.resize(static_cast<std::size_t>(total_len));

    // Extract the 128-bit GCM authentication tag
    out_encrypted.tag.resize(AES_GCM_TAG_SIZE);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(AES_GCM_TAG_SIZE),
                            out_encrypted.tag.data()) != 1) {
        out_encrypted = AesGcmCiphertext{};
        error_out = "EVP_CIPHER_CTX_ctrl (GET_TAG) failed: " + get_openssl_error_string();
        return false;
    }

    return true;
}

bool aes_gcm_decrypt(const AesGcmCiphertext& encrypted,
                     const std::vector<uint8_t>& key,
                     const std::vector<uint8_t>& aad,
                     std::vector<uint8_t>& out_plaintext,
                     std::string& error_out) {
    secure_zero(out_plaintext);
    out_plaintext.clear();

    if (key.size() != AES_KEY_SIZE) {
        error_out = "Invalid AES key size: expected 32 bytes (256 bits), got " +
                    std::to_string(key.size()) + " bytes.";
        return false;
    }
    if (encrypted.iv.size() != AES_GCM_IV_SIZE) {
        error_out = "Invalid AES-GCM IV size: expected 12 bytes (96 bits), got " +
                    std::to_string(encrypted.iv.size()) + " bytes.";
        return false;
    }
    if (encrypted.tag.size() != AES_GCM_TAG_SIZE) {
        error_out = "Invalid AES-GCM tag size: expected 16 bytes (128 bits), got " +
                    std::to_string(encrypted.tag.size()) + " bytes.";
        return false;
    }
    if (encrypted.ciphertext.size() > MAX_CIPHERTEXT_SIZE ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        error_out = "Input size exceeds supported limits for AES-256-GCM.";
        return false;
    }

    ERR_clear_error();
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        error_out = "EVP_CIPHER_CTX_new failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        error_out = "EVP_DecryptInit_ex (AES-256-GCM cipher) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(AES_GCM_IV_SIZE), nullptr) != 1) {
        error_out = "EVP_CIPHER_CTX_ctrl (SET_IVLEN) failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), encrypted.iv.data()) != 1) {
        error_out = "EVP_DecryptInit_ex (key/IV) failed: " + get_openssl_error_string();
        return false;
    }

    int len = 0;
    if (!aad.empty()) {
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &len,
                              aad.data(), static_cast<int>(aad.size())) != 1) {
            error_out = "EVP_DecryptUpdate (AAD) failed: " + get_openssl_error_string();
            return false;
        }
    }

    // Decrypt into a temporary buffer so unverified plaintext is never exposed on failure
    std::vector<uint8_t> candidate_plaintext(encrypted.ciphertext.size());
    int total_len = 0;
    if (!encrypted.ciphertext.empty()) {
        if (EVP_DecryptUpdate(ctx.get(),
                              candidate_plaintext.data(),
                              &len,
                              encrypted.ciphertext.data(),
                              static_cast<int>(encrypted.ciphertext.size())) != 1) {
            secure_zero(candidate_plaintext);
            error_out = "EVP_DecryptUpdate (ciphertext) failed: " + get_openssl_error_string();
            return false;
        }
        total_len += len;
    }

    // Set expected authentication tag before verifying with EVP_DecryptFinal_ex
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(AES_GCM_TAG_SIZE),
                            const_cast<uint8_t*>(encrypted.tag.data())) != 1) {
        secure_zero(candidate_plaintext);
        error_out = "EVP_CIPHER_CTX_ctrl (SET_TAG) failed: " + get_openssl_error_string();
        return false;
    }

    uint8_t final_buf[16] = {0};
    int final_len = 0;
    const int auth_ok = EVP_DecryptFinal_ex(ctx.get(), final_buf, &final_len);
    if (auth_ok <= 0) {
        // Authentication failed: wipe candidate plaintext and never return it
        OPENSSL_cleanse(final_buf, sizeof(final_buf));
        secure_zero(candidate_plaintext);
        candidate_plaintext.clear();
        error_out = "AES-256-GCM authentication failed: ciphertext, IV, AAD, tag, or key is invalid/tampered.";
        return false;
    }

    if (final_len > 0) {
        candidate_plaintext.insert(candidate_plaintext.end(),
                                   final_buf, final_buf + final_len);
        total_len += final_len;
    }
    OPENSSL_cleanse(final_buf, sizeof(final_buf));
    candidate_plaintext.resize(static_cast<std::size_t>(total_len));

    out_plaintext = std::move(candidate_plaintext);
    return true;
}

}  // namespace hybrid_crypto
