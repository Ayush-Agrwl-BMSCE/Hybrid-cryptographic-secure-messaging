#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

#include <openssl/bio.h>
#include <openssl/evp.h>

namespace hybrid_crypto {

// Cryptographic parameters
constexpr int RSA_KEY_BITS = 4096;
constexpr std::size_t AES_KEY_SIZE = 32;      // 256 bits
constexpr std::size_t AES_GCM_IV_SIZE = 12;   // 96 bits (NIST SP 800-38D standard)
constexpr std::size_t AES_GCM_TAG_SIZE = 16;  // 128 bits

// Binary package serialization constants
constexpr uint8_t PACKAGE_MAGIC[4] = {'H', 'C', 'M', '1'};
constexpr uint16_t PACKAGE_FORMAT_VERSION_V1 = 1;
constexpr uint16_t PACKAGE_FORMAT_VERSION_V2 = 2;
constexpr uint16_t PACKAGE_FORMAT_VERSION = PACKAGE_FORMAT_VERSION_V2;
constexpr uint16_t SUITE_RSA4096_OAEP_AES256_GCM = 1;
constexpr std::size_t PACKAGE_HEADER_SIZE_V1 = 24;
constexpr std::size_t PACKAGE_HEADER_SIZE_V2 = 48;
constexpr std::size_t PACKAGE_HEADER_SIZE = PACKAGE_HEADER_SIZE_V2;
constexpr std::size_t MESSAGE_ID_SIZE = 16;  // 128-bit random replay-protection nonce
constexpr std::size_t MAX_ENCRYPTED_KEY_SIZE = 4096;
constexpr std::size_t MAX_CIPHERTEXT_SIZE = 64u * 1024u * 1024u;  // 64 MiB

// Replay protection defaults
constexpr uint64_t DEFAULT_REPLAY_MAX_AGE_MS = 0;           // 0 = no TTL expiry unless configured
constexpr uint64_t DEFAULT_REPLAY_FUTURE_SKEW_MS = 300000;  // 5 minutes clock skew allowance

// RAII deleters for OpenSSL objects
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept {
        if (p) EVP_PKEY_free(p);
    }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* c) const noexcept {
        if (c) EVP_PKEY_CTX_free(c);
    }
};

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* c) const noexcept {
        if (c) EVP_CIPHER_CTX_free(c);
    }
};

struct BioDeleter {
    void operator()(BIO* b) const noexcept {
        if (b) BIO_free_all(b);
    }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

// Securely wipes sensitive buffers using OpenSSL's OPENSSL_cleanse
void secure_zero(std::vector<uint8_t>& buffer) noexcept;
void secure_zero(std::string& str) noexcept;

// Retrieves formatted OpenSSL error queue messages
std::string get_openssl_error_string();

// ============================================================================
// Module A: Key Management & CSPRNG (key_manager.cpp)
// ============================================================================

bool generate_random_bytes(std::vector<uint8_t>& out_bytes,
                           std::size_t length,
                           std::string& error_out);

bool generate_rsa_keypair_memory(EvpPkeyPtr& out_pkey,
                                 std::string& error_out,
                                 int bits = RSA_KEY_BITS);

bool save_private_key_pem(EVP_PKEY* pkey,
                          const std::string& private_key_path,
                          std::string& error_out);

bool save_public_key_pem(EVP_PKEY* pkey,
                         const std::string& public_key_path,
                         std::string& error_out);

bool generate_rsa_keypair_files(const std::string& private_key_path,
                                const std::string& public_key_path,
                                std::string& error_out,
                                int bits = RSA_KEY_BITS);

EvpPkeyPtr load_private_key_pem(const std::string& private_key_path,
                                std::string& error_out);

EvpPkeyPtr load_public_key_pem(const std::string& public_key_path,
                               std::string& error_out);

// ============================================================================
// Module B: AES-256-GCM Authenticated Encryption (aes_encryption.cpp)
// ============================================================================

struct AesGcmCiphertext {
    std::vector<uint8_t> iv;
    std::vector<uint8_t> tag;
    std::vector<uint8_t> ciphertext;
};

bool generate_aes_session_key(std::vector<uint8_t>& out_key,
                              std::string& error_out);

bool aes_gcm_encrypt(const std::vector<uint8_t>& plaintext,
                     const std::vector<uint8_t>& key,
                     const std::vector<uint8_t>& aad,
                     AesGcmCiphertext& out_encrypted,
                     std::string& error_out);

bool aes_gcm_decrypt(const AesGcmCiphertext& encrypted,
                     const std::vector<uint8_t>& key,
                     const std::vector<uint8_t>& aad,
                     std::vector<uint8_t>& out_plaintext,
                     std::string& error_out);

// ============================================================================
// Module C: RSA-OAEP (SHA-256) Key Encryption (rsa_encryption.cpp)
// ============================================================================

bool rsa_oaep_encrypt(EVP_PKEY* public_key,
                      const std::vector<uint8_t>& plaintext,
                      std::vector<uint8_t>& out_ciphertext,
                      std::string& error_out);

bool rsa_oaep_decrypt(EVP_PKEY* private_key,
                      const std::vector<uint8_t>& ciphertext,
                      std::vector<uint8_t>& out_plaintext,
                      std::string& error_out);

// ============================================================================
// Module D: Hybrid Messaging Workflow, Serialization & Replay Protection
// ============================================================================

struct HybridMessagePackage {
    uint16_t version = PACKAGE_FORMAT_VERSION_V2;
    uint16_t suite_id = SUITE_RSA4096_OAEP_AES256_GCM;
    uint64_t timestamp_ms = 0;         // Authenticated UTC epoch ms (v2)
    std::vector<uint8_t> message_id;   // Authenticated 128-bit unique nonce (v2)
    std::vector<uint8_t> encrypted_aes_key;
    std::vector<uint8_t> iv;
    std::vector<uint8_t> tag;
    std::vector<uint8_t> ciphertext;
};

// Persistent/in-memory anti-replay tracker using authenticated v2 message IDs
// (and SHA-256 package digests for legacy v1 packages).
class ReplayProtectionStore {
public:
    explicit ReplayProtectionStore(std::string storage_path = "",
                                   uint64_t max_age_ms = DEFAULT_REPLAY_MAX_AGE_MS,
                                   uint64_t max_future_skew_ms = DEFAULT_REPLAY_FUTURE_SKEW_MS);

    bool load(std::string& error_out);
    bool is_replay(const HybridMessagePackage& package, std::string& reason_out) const;
    bool check_freshness(const HybridMessagePackage& package,
                         uint64_t now_ms,
                         std::string& reason_out) const;
    bool record(const HybridMessagePackage& package, std::string& error_out);
    bool clear(std::string& error_out);

    std::size_t size() const noexcept;
    const std::string& storage_path() const noexcept;

    static std::string compute_replay_key(const HybridMessagePackage& package);
    static uint64_t current_epoch_ms() noexcept;

private:
    std::string storage_path_;
    uint64_t max_age_ms_ = DEFAULT_REPLAY_MAX_AGE_MS;
    uint64_t max_future_skew_ms_ = DEFAULT_REPLAY_FUTURE_SKEW_MS;
    std::unordered_set<std::string> seen_keys_;
};

// Builds the canonical header (24 bytes for v1, 48 bytes for v2) used in serialization and GCM AAD
std::vector<uint8_t> build_package_header(const HybridMessagePackage& package);

bool hybrid_encrypt_message(const std::string& plaintext,
                            EVP_PKEY* recipient_public_key,
                            HybridMessagePackage& out_package,
                            std::string& error_out);

bool hybrid_decrypt_message(const HybridMessagePackage& package,
                            EVP_PKEY* recipient_private_key,
                            std::string& out_plaintext,
                            std::string& error_out);

bool hybrid_decrypt_message_protected(const HybridMessagePackage& package,
                                      EVP_PKEY* recipient_private_key,
                                      ReplayProtectionStore& replay_store,
                                      std::string& out_plaintext,
                                      std::string& error_out);

bool serialize_package(const HybridMessagePackage& package,
                       std::vector<uint8_t>& out_bytes,
                       std::string& error_out);

bool deserialize_package(const std::vector<uint8_t>& bytes,
                         HybridMessagePackage& out_package,
                         std::string& error_out);

bool save_package_to_file(const HybridMessagePackage& package,
                          const std::string& file_path,
                          std::string& error_out);

bool load_package_from_file(const std::string& file_path,
                            HybridMessagePackage& out_package,
                            std::string& error_out);

bool hybrid_encrypt_to_file(const std::string& plaintext,
                            const std::string& public_key_path,
                            const std::string& output_file_path,
                            std::string& error_out);

bool hybrid_decrypt_from_file(const std::string& input_file_path,
                              const std::string& private_key_path,
                              std::string& out_plaintext,
                              std::string& error_out);

bool hybrid_decrypt_from_file_protected(const std::string& input_file_path,
                                        const std::string& private_key_path,
                                        ReplayProtectionStore& replay_store,
                                        std::string& out_plaintext,
                                        std::string& error_out);

// ============================================================================
// Automated Cryptographic Test Runner (tests/test_crypto.cpp)
// ============================================================================

int run_all_crypto_tests();

}  // namespace hybrid_crypto

#endif  // CRYPTO_UTILS_H
