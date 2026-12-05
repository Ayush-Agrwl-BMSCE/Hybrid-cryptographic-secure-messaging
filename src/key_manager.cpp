#include "crypto_utils.h"

#include <filesystem>
#include <limits>
#include <sstream>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

namespace hybrid_crypto {

namespace {

bool ensure_parent_directory(const std::string& file_path, std::string& error_out) {
    try {
        std::filesystem::path p(file_path);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path());
        }
        return true;
    } catch (const std::filesystem::filesystem_error& ex) {
        error_out = std::string("Failed to create parent directory: ") + ex.what();
        return false;
    }
}

bool validate_rsa_key(const EVP_PKEY* pkey, const char* role_label, std::string& error_out) {
    if (!pkey) {
        error_out = std::string(role_label) + " is null.";
        return false;
    }
    if (EVP_PKEY_is_a(pkey, "RSA") != 1) {
        error_out = std::string(role_label) + " is not an RSA key.";
        return false;
    }
    const int bits = EVP_PKEY_get_bits(pkey);
    if (bits < 2048) {
        error_out = std::string(role_label) + " key size (" + std::to_string(bits) +
                    " bits) is below minimum secure RSA threshold.";
        return false;
    }
    return true;
}

}  // namespace

void secure_zero(std::vector<uint8_t>& buffer) noexcept {
    if (!buffer.empty()) {
        OPENSSL_cleanse(buffer.data(), buffer.size());
    }
}

void secure_zero(std::string& str) noexcept {
    if (!str.empty()) {
        OPENSSL_cleanse(str.data(), str.size());
    }
}

std::string get_openssl_error_string() {
    std::ostringstream oss;
    unsigned long err = ERR_get_error();
    bool first = true;
    while (err != 0) {
        char buf[256] = {0};
        ERR_error_string_n(err, buf, sizeof(buf));
        if (!first) {
            oss << "; ";
        }
        oss << buf;
        first = false;
        err = ERR_get_error();
    }
    if (first) {
        return "Unknown OpenSSL error";
    }
    return oss.str();
}

bool generate_random_bytes(std::vector<uint8_t>& out_bytes,
                           std::size_t length,
                           std::string& error_out) {
    if (length > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        error_out = "Requested random byte length exceeds maximum allowed size.";
        return false;
    }
    out_bytes.assign(length, 0);
    if (length == 0) {
        return true;
    }

    // Use OpenSSL's CSPRNG for cryptographic keys and IVs
    if (RAND_bytes(out_bytes.data(), static_cast<int>(length)) != 1) {
        secure_zero(out_bytes);
        out_bytes.clear();
        error_out = "RAND_bytes failed: " + get_openssl_error_string();
        return false;
    }
    return true;
}

bool generate_rsa_keypair_memory(EvpPkeyPtr& out_pkey,
                                 std::string& error_out,
                                 int bits) {
    out_pkey.reset();
    if (bits < 2048) {
        error_out = "RSA key size must be at least 2048 bits (4096 bits required by default).";
        return false;
    }

    // Clear stale OpenSSL errors before starting key generation
    ERR_clear_error();

    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
    if (!ctx) {
        error_out = "EVP_PKEY_CTX_new_from_name failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        error_out = "EVP_PKEY_keygen_init failed: " + get_openssl_error_string();
        return false;
    }

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) <= 0) {
        error_out = "EVP_PKEY_CTX_set_rsa_keygen_bits failed: " + get_openssl_error_string();
        return false;
    }

    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw_pkey) <= 0 || !raw_pkey) {
        error_out = "EVP_PKEY_generate (RSA-" + std::to_string(bits) +
                    ") failed: " + get_openssl_error_string();
        return false;
    }

    out_pkey.reset(raw_pkey);
    return true;
}

bool save_private_key_pem(EVP_PKEY* pkey,
                          const std::string& private_key_path,
                          std::string& error_out) {
    if (!validate_rsa_key(pkey, "Private key", error_out)) {
        return false;
    }
    if (!ensure_parent_directory(private_key_path, error_out)) {
        return false;
    }

    ERR_clear_error();
    BioPtr bio(BIO_new_file(private_key_path.c_str(), "wb"));
    if (!bio) {
        error_out = "Failed to open private key file for writing (" + private_key_path +
                    "): " + get_openssl_error_string();
        return false;
    }

    // Export in standard PKCS#8 PEM format
    if (PEM_write_bio_PrivateKey(bio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        error_out = "PEM_write_bio_PrivateKey failed: " + get_openssl_error_string();
        return false;
    }

    if (BIO_flush(bio.get()) != 1) {
        error_out = "Failed to flush private key BIO: " + get_openssl_error_string();
        return false;
    }
    return true;
}

bool save_public_key_pem(EVP_PKEY* pkey,
                         const std::string& public_key_path,
                         std::string& error_out) {
    if (!validate_rsa_key(pkey, "Public key", error_out)) {
        return false;
    }
    if (!ensure_parent_directory(public_key_path, error_out)) {
        return false;
    }

    ERR_clear_error();
    BioPtr bio(BIO_new_file(public_key_path.c_str(), "wb"));
    if (!bio) {
        error_out = "Failed to open public key file for writing (" + public_key_path +
                    "): " + get_openssl_error_string();
        return false;
    }

    // Export in standard SubjectPublicKeyInfo (X.509) PEM format
    if (PEM_write_bio_PUBKEY(bio.get(), pkey) != 1) {
        error_out = "PEM_write_bio_PUBKEY failed: " + get_openssl_error_string();
        return false;
    }

    if (BIO_flush(bio.get()) != 1) {
        error_out = "Failed to flush public key BIO: " + get_openssl_error_string();
        return false;
    }
    return true;
}

bool generate_rsa_keypair_files(const std::string& private_key_path,
                                const std::string& public_key_path,
                                std::string& error_out,
                                int bits) {
    EvpPkeyPtr pkey;
    if (!generate_rsa_keypair_memory(pkey, error_out, bits)) {
        return false;
    }
    if (!save_private_key_pem(pkey.get(), private_key_path, error_out)) {
        return false;
    }
    if (!save_public_key_pem(pkey.get(), public_key_path, error_out)) {
        return false;
    }
    return true;
}

EvpPkeyPtr load_private_key_pem(const std::string& private_key_path,
                                std::string& error_out) {
    if (!std::filesystem::exists(private_key_path)) {
        error_out = "Private key file does not exist: " + private_key_path;
        return nullptr;
    }

    ERR_clear_error();
    BioPtr bio(BIO_new_file(private_key_path.c_str(), "rb"));
    if (!bio) {
        error_out = "Failed to open private key file (" + private_key_path +
                    "): " + get_openssl_error_string();
        return nullptr;
    }

    EvpPkeyPtr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    if (!pkey) {
        error_out = "Failed to parse private key PEM (" + private_key_path +
                    "): " + get_openssl_error_string();
        return nullptr;
    }

    if (!validate_rsa_key(pkey.get(), "Loaded private key", error_out)) {
        return nullptr;
    }
    return pkey;
}

EvpPkeyPtr load_public_key_pem(const std::string& public_key_path,
                               std::string& error_out) {
    if (!std::filesystem::exists(public_key_path)) {
        error_out = "Public key file does not exist: " + public_key_path;
        return nullptr;
    }

    ERR_clear_error();
    BioPtr bio(BIO_new_file(public_key_path.c_str(), "rb"));
    if (!bio) {
        error_out = "Failed to open public key file (" + public_key_path +
                    "): " + get_openssl_error_string();
        return nullptr;
    }

    EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    if (!pkey) {
        error_out = "Failed to parse public key PEM (" + public_key_path +
                    "): " + get_openssl_error_string();
        return nullptr;
    }

    if (!validate_rsa_key(pkey.get(), "Loaded public key", error_out)) {
        return nullptr;
    }
    return pkey;
}

}  // namespace hybrid_crypto
