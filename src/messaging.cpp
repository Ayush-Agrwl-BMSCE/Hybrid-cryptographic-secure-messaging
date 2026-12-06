#include "crypto_utils.h"

#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

#include <openssl/evp.h>

namespace hybrid_crypto {

namespace {

// RAII guard that cleanses a sensitive byte buffer when leaving scope
struct SensitiveVectorGuard {
    std::vector<uint8_t>& buf;
    ~SensitiveVectorGuard() {
        secure_zero(buf);
    }
};

void append_u16_be(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(value & 0xFFu));
}

void append_u32_be(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>((value >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(value & 0xFFu));
}

void append_u64_be(std::vector<uint8_t>& out, uint64_t value) {
    out.push_back(static_cast<uint8_t>((value >> 56) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 48) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 40) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 32) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(value & 0xFFu));
}

uint16_t read_u16_be(const uint8_t* ptr) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(ptr[0]) << 8) |
        static_cast<uint16_t>(ptr[1]));
}

uint32_t read_u32_be(const uint8_t* ptr) {
    return (static_cast<uint32_t>(ptr[0]) << 24) |
           (static_cast<uint32_t>(ptr[1]) << 16) |
           (static_cast<uint32_t>(ptr[2]) << 8) |
           static_cast<uint32_t>(ptr[3]);
}

uint64_t read_u64_be(const uint8_t* ptr) {
    return (static_cast<uint64_t>(ptr[0]) << 56) |
           (static_cast<uint64_t>(ptr[1]) << 48) |
           (static_cast<uint64_t>(ptr[2]) << 40) |
           (static_cast<uint64_t>(ptr[3]) << 32) |
           (static_cast<uint64_t>(ptr[4]) << 24) |
           (static_cast<uint64_t>(ptr[5]) << 16) |
           (static_cast<uint64_t>(ptr[6]) << 8) |
           static_cast<uint64_t>(ptr[7]);
}

std::string bytes_to_hex(const uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0Fu]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

std::vector<uint8_t> build_header_raw_v1(uint16_t version,
                                         uint16_t suite_id,
                                         uint32_t enc_key_len,
                                         uint32_t iv_len,
                                         uint32_t tag_len,
                                         uint32_t ct_len) {
    std::vector<uint8_t> header;
    header.reserve(PACKAGE_HEADER_SIZE_V1);
    header.insert(header.end(), PACKAGE_MAGIC, PACKAGE_MAGIC + sizeof(PACKAGE_MAGIC));
    append_u16_be(header, version);
    append_u16_be(header, suite_id);
    append_u32_be(header, enc_key_len);
    append_u32_be(header, iv_len);
    append_u32_be(header, tag_len);
    append_u32_be(header, ct_len);
    return header;
}

std::vector<uint8_t> build_header_raw_v2(uint16_t suite_id,
                                         uint32_t enc_key_len,
                                         uint32_t iv_len,
                                         uint32_t tag_len,
                                         uint32_t ct_len,
                                         uint64_t timestamp_ms,
                                         const std::vector<uint8_t>& message_id) {
    std::vector<uint8_t> header = build_header_raw_v1(
        PACKAGE_FORMAT_VERSION_V2, suite_id, enc_key_len, iv_len, tag_len, ct_len);
    header.reserve(PACKAGE_HEADER_SIZE_V2);
    append_u64_be(header, timestamp_ms);
    if (message_id.size() == MESSAGE_ID_SIZE) {
        header.insert(header.end(), message_id.begin(), message_id.end());
    } else {
        header.resize(PACKAGE_HEADER_SIZE_V2, 0);
    }
    return header;
}

bool is_supported_version(uint16_t version) noexcept {
    return version == PACKAGE_FORMAT_VERSION_V1 ||
           version == PACKAGE_FORMAT_VERSION_V2;
}

std::string trim_ascii(const std::string& input) {
    std::size_t start = 0;
    while (start < input.size() &&
           (input[start] == ' ' || input[start] == '\t' ||
            input[start] == '\r' || input[start] == '\n')) {
        ++start;
    }
    std::size_t end = input.size();
    while (end > start &&
           (input[end - 1] == ' ' || input[end - 1] == '\t' ||
            input[end - 1] == '\r' || input[end - 1] == '\n')) {
        --end;
    }
    return input.substr(start, end - start);
}

}  // namespace

// ============================================================================
// ReplayProtectionStore Implementation
// ============================================================================

ReplayProtectionStore::ReplayProtectionStore(std::string storage_path,
                                             uint64_t max_age_ms,
                                             uint64_t max_future_skew_ms)
    : storage_path_(std::move(storage_path)),
      max_age_ms_(max_age_ms),
      max_future_skew_ms_(max_future_skew_ms) {}

uint64_t ReplayProtectionStore::current_epoch_ms() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

std::string ReplayProtectionStore::compute_replay_key(const HybridMessagePackage& package) {
    if (package.version == PACKAGE_FORMAT_VERSION_V2 &&
        package.message_id.size() == MESSAGE_ID_SIZE) {
        return "v2:" + bytes_to_hex(package.message_id.data(), package.message_id.size());
    }

    // Legacy v1 fallback: hash canonical serialized fields with SHA-256
    std::vector<uint8_t> canonical = build_package_header(package);
    canonical.insert(canonical.end(),
                     package.encrypted_aes_key.begin(),
                     package.encrypted_aes_key.end());
    canonical.insert(canonical.end(), package.iv.begin(), package.iv.end());
    canonical.insert(canonical.end(), package.tag.begin(), package.tag.end());
    canonical.insert(canonical.end(), package.ciphertext.begin(), package.ciphertext.end());

    uint8_t digest[32] = {0};
    unsigned int digest_len = 0;
    if (EVP_Digest(canonical.data(), canonical.size(), digest, &digest_len,
                   EVP_sha256(), nullptr) == 1 && digest_len == 32) {
        return "v1:" + bytes_to_hex(digest, digest_len);
    }
    return "v1:invalid";
}

bool ReplayProtectionStore::load(std::string& error_out) {
    seen_keys_.clear();
    if (storage_path_.empty()) {
        return true;
    }

    std::error_code ec;
    if (!std::filesystem::exists(storage_path_, ec)) {
        if (ec) {
            error_out = "Failed to check replay cache path: " + storage_path_;
            return false;
        }
        return true;  // First run: no cache file yet
    }

    std::ifstream ifs(storage_path_);
    if (!ifs.is_open()) {
        error_out = "Failed to open replay cache file for reading: " + storage_path_;
        return false;
    }

    std::string line;
    while (std::getline(ifs, line)) {
        const std::string key = trim_ascii(line);
        if (!key.empty()) {
            seen_keys_.insert(key);
        }
    }
    if (ifs.bad()) {
        error_out = "I/O error while reading replay cache file: " + storage_path_;
        return false;
    }
    return true;
}

bool ReplayProtectionStore::check_freshness(const HybridMessagePackage& package,
                                            uint64_t now_ms,
                                            std::string& reason_out) const {
    if (package.version >= PACKAGE_FORMAT_VERSION_V2 && max_age_ms_ > 0) {
        if (package.timestamp_ms > now_ms &&
            (package.timestamp_ms - now_ms) > max_future_skew_ms_) {
            reason_out = "Replay/freshness rejected: message timestamp is too far in the future.";
            return false;
        }
        if (now_ms > package.timestamp_ms &&
            (now_ms - package.timestamp_ms) > max_age_ms_) {
            reason_out = "Replay/freshness rejected: message timestamp has expired.";
            return false;
        }
    }
    return true;
}

bool ReplayProtectionStore::is_replay(const HybridMessagePackage& package,
                                      std::string& reason_out) const {
    if (!check_freshness(package, current_epoch_ms(), reason_out)) {
        return true;
    }
    const std::string key = compute_replay_key(package);
    if (seen_keys_.find(key) != seen_keys_.end()) {
        reason_out = "Replay detected: duplicate message (" + key + ") has already been processed.";
        return true;
    }
    return false;
}

bool ReplayProtectionStore::record(const HybridMessagePackage& package,
                                   std::string& error_out) {
    const std::string key = compute_replay_key(package);
    if (!seen_keys_.insert(key).second) {
        error_out = "Replay detected while recording message (" + key + ").";
        return false;
    }

    if (!storage_path_.empty()) {
        try {
            std::filesystem::path p(storage_path_);
            if (p.has_parent_path()) {
                std::filesystem::create_directories(p.parent_path());
            }
        } catch (const std::filesystem::filesystem_error& ex) {
            error_out = std::string("Failed to prepare replay cache directory: ") + ex.what();
            return false;
        }

        std::ofstream ofs(storage_path_, std::ios::app);
        if (!ofs.is_open()) {
            error_out = "Failed to open replay cache file for writing: " + storage_path_;
            return false;
        }
        ofs << key << "\n";
        ofs.flush();
        if (!ofs.good()) {
            error_out = "Failed to persist replay entry to: " + storage_path_;
            return false;
        }
    }

    return true;
}

bool ReplayProtectionStore::clear(std::string& error_out) {
    seen_keys_.clear();
    if (!storage_path_.empty()) {
        std::error_code ec;
        if (std::filesystem::exists(storage_path_, ec)) {
            std::filesystem::remove(storage_path_, ec);
            if (ec) {
                error_out = "Failed to remove replay cache file: " + storage_path_;
                return false;
            }
        }
    }
    return true;
}

std::size_t ReplayProtectionStore::size() const noexcept {
    return seen_keys_.size();
}

const std::string& ReplayProtectionStore::storage_path() const noexcept {
    return storage_path_;
}

// ============================================================================
// Header & Hybrid Encryption / Decryption
// ============================================================================

std::vector<uint8_t> build_package_header(const HybridMessagePackage& package) {
    if (package.version == PACKAGE_FORMAT_VERSION_V1) {
        return build_header_raw_v1(
            package.version,
            package.suite_id,
            static_cast<uint32_t>(package.encrypted_aes_key.size()),
            static_cast<uint32_t>(package.iv.size()),
            static_cast<uint32_t>(package.tag.size()),
            static_cast<uint32_t>(package.ciphertext.size()));
    }
    return build_header_raw_v2(
        package.suite_id,
        static_cast<uint32_t>(package.encrypted_aes_key.size()),
        static_cast<uint32_t>(package.iv.size()),
        static_cast<uint32_t>(package.tag.size()),
        static_cast<uint32_t>(package.ciphertext.size()),
        package.timestamp_ms,
        package.message_id);
}

bool hybrid_encrypt_message(const std::string& plaintext,
                            EVP_PKEY* recipient_public_key,
                            HybridMessagePackage& out_package,
                            std::string& error_out) {
    out_package = HybridMessagePackage{};

    if (!recipient_public_key) {
        error_out = "Recipient public key is null.";
        return false;
    }
    if (plaintext.size() > MAX_CIPHERTEXT_SIZE) {
        error_out = "Plaintext message exceeds maximum supported size.";
        return false;
    }

    // 1. Generate a fresh 256-bit AES session key using OpenSSL CSPRNG
    std::vector<uint8_t> session_key;
    SensitiveVectorGuard key_guard{session_key};
    if (!generate_aes_session_key(session_key, error_out)) {
        return false;
    }

    // 2. Wrap the AES session key using RSA-OAEP (SHA-256) with recipient's public key
    std::vector<uint8_t> encrypted_key;
    if (!rsa_oaep_encrypt(recipient_public_key, session_key, encrypted_key, error_out)) {
        return false;
    }
    if (encrypted_key.empty() || encrypted_key.size() > MAX_ENCRYPTED_KEY_SIZE) {
        error_out = "Unexpected encrypted session key size.";
        return false;
    }

    // 3. Generate unique 128-bit replay-protection message ID and UTC timestamp
    std::vector<uint8_t> message_id;
    if (!generate_random_bytes(message_id, MESSAGE_ID_SIZE, error_out)) {
        return false;
    }
    const uint64_t timestamp_ms = ReplayProtectionStore::current_epoch_ms();

    // 4. Bind canonical 48-byte v2 package header (including timestamp & message_id) as GCM AAD
    const std::vector<uint8_t> aad = build_header_raw_v2(
        SUITE_RSA4096_OAEP_AES256_GCM,
        static_cast<uint32_t>(encrypted_key.size()),
        static_cast<uint32_t>(AES_GCM_IV_SIZE),
        static_cast<uint32_t>(AES_GCM_TAG_SIZE),
        static_cast<uint32_t>(plaintext.size()),
        timestamp_ms,
        message_id);

    // 5. Encrypt plaintext with AES-256-GCM
    std::vector<uint8_t> plaintext_bytes(plaintext.begin(), plaintext.end());
    SensitiveVectorGuard pt_guard{plaintext_bytes};

    AesGcmCiphertext aes_out;
    if (!aes_gcm_encrypt(plaintext_bytes, session_key, aad, aes_out, error_out)) {
        return false;
    }

    out_package.version = PACKAGE_FORMAT_VERSION_V2;
    out_package.suite_id = SUITE_RSA4096_OAEP_AES256_GCM;
    out_package.timestamp_ms = timestamp_ms;
    out_package.message_id = std::move(message_id);
    out_package.encrypted_aes_key = std::move(encrypted_key);
    out_package.iv = std::move(aes_out.iv);
    out_package.tag = std::move(aes_out.tag);
    out_package.ciphertext = std::move(aes_out.ciphertext);
    return true;
}

bool hybrid_decrypt_message(const HybridMessagePackage& package,
                            EVP_PKEY* recipient_private_key,
                            std::string& out_plaintext,
                            std::string& error_out) {
    secure_zero(out_plaintext);
    out_plaintext.clear();

    if (!recipient_private_key) {
        error_out = "Recipient private key is null.";
        return false;
    }
    if (!is_supported_version(package.version)) {
        error_out = "Unsupported package format version: " + std::to_string(package.version);
        return false;
    }
    if (package.suite_id != SUITE_RSA4096_OAEP_AES256_GCM) {
        error_out = "Unsupported cryptographic suite ID: " + std::to_string(package.suite_id);
        return false;
    }
    if (package.version == PACKAGE_FORMAT_VERSION_V2 &&
        package.message_id.size() != MESSAGE_ID_SIZE) {
        error_out = "Malformed message_id length in v2 package.";
        return false;
    }
    if (package.encrypted_aes_key.empty() ||
        package.encrypted_aes_key.size() > MAX_ENCRYPTED_KEY_SIZE) {
        error_out = "Malformed encrypted session key length.";
        return false;
    }
    if (package.iv.size() != AES_GCM_IV_SIZE) {
        error_out = "Malformed IV length in package.";
        return false;
    }
    if (package.tag.size() != AES_GCM_TAG_SIZE) {
        error_out = "Malformed authentication tag length in package.";
        return false;
    }
    if (package.ciphertext.size() > MAX_CIPHERTEXT_SIZE) {
        error_out = "Ciphertext size exceeds maximum allowed limit.";
        return false;
    }

    // 1. Recover AES session key via RSA-OAEP (SHA-256) using recipient's private key
    std::vector<uint8_t> session_key;
    SensitiveVectorGuard key_guard{session_key};
    if (!rsa_oaep_decrypt(recipient_private_key, package.encrypted_aes_key,
                          session_key, error_out)) {
        return false;
    }

    if (session_key.size() != AES_KEY_SIZE) {
        error_out = "Recovered session key has invalid length (" +
                    std::to_string(session_key.size()) + " bytes).";
        return false;
    }

    // 2. Reconstruct canonical header (including v2 replay metadata) as AAD and decrypt
    const std::vector<uint8_t> aad = build_package_header(package);
    AesGcmCiphertext aes_in;
    aes_in.iv = package.iv;
    aes_in.tag = package.tag;
    aes_in.ciphertext = package.ciphertext;

    std::vector<uint8_t> plaintext_bytes;
    SensitiveVectorGuard pt_guard{plaintext_bytes};
    if (!aes_gcm_decrypt(aes_in, session_key, aad, plaintext_bytes, error_out)) {
        return false;
    }

    // 3. Expose plaintext only after GCM authentication tag verification succeeds
    out_plaintext.assign(plaintext_bytes.begin(), plaintext_bytes.end());
    return true;
}

bool hybrid_decrypt_message_protected(const HybridMessagePackage& package,
                                      EVP_PKEY* recipient_private_key,
                                      ReplayProtectionStore& replay_store,
                                      std::string& out_plaintext,
                                      std::string& error_out) {
    secure_zero(out_plaintext);
    out_plaintext.clear();

    if (!is_supported_version(package.version)) {
        error_out = "Unsupported package format version: " + std::to_string(package.version);
        return false;
    }
    if (package.version == PACKAGE_FORMAT_VERSION_V2 &&
        package.message_id.size() != MESSAGE_ID_SIZE) {
        error_out = "Malformed message_id length in v2 package.";
        return false;
    }

    // Reject duplicate / stale submissions before expensive RSA decryption
    if (replay_store.is_replay(package, error_out)) {
        return false;
    }

    std::string candidate_plaintext;
    if (!hybrid_decrypt_message(package, recipient_private_key, candidate_plaintext, error_out)) {
        secure_zero(candidate_plaintext);
        return false;
    }

    // Persist replay marker ONLY after cryptographic authentication succeeds
    if (!replay_store.record(package, error_out)) {
        secure_zero(candidate_plaintext);
        return false;
    }

    out_plaintext = std::move(candidate_plaintext);
    return true;
}

bool serialize_package(const HybridMessagePackage& package,
                       std::vector<uint8_t>& out_bytes,
                       std::string& error_out) {
    out_bytes.clear();

    if (!is_supported_version(package.version)) {
        error_out = "Invalid package version for serialization.";
        return false;
    }
    if (package.suite_id != SUITE_RSA4096_OAEP_AES256_GCM) {
        error_out = "Invalid cryptographic suite ID for serialization.";
        return false;
    }
    if (package.version == PACKAGE_FORMAT_VERSION_V2 &&
        package.message_id.size() != MESSAGE_ID_SIZE) {
        error_out = "Invalid v2 message_id length for serialization.";
        return false;
    }
    if (package.encrypted_aes_key.empty() ||
        package.encrypted_aes_key.size() > MAX_ENCRYPTED_KEY_SIZE) {
        error_out = "Invalid encrypted AES key size for serialization.";
        return false;
    }
    if (package.iv.size() != AES_GCM_IV_SIZE) {
        error_out = "Invalid IV size for serialization.";
        return false;
    }
    if (package.tag.size() != AES_GCM_TAG_SIZE) {
        error_out = "Invalid tag size for serialization.";
        return false;
    }
    if (package.ciphertext.size() > MAX_CIPHERTEXT_SIZE) {
        error_out = "Ciphertext exceeds maximum allowed size for serialization.";
        return false;
    }

    const std::vector<uint8_t> header = build_package_header(package);
    out_bytes.reserve(header.size() +
                      package.encrypted_aes_key.size() +
                      package.iv.size() +
                      package.tag.size() +
                      package.ciphertext.size());

    out_bytes.insert(out_bytes.end(), header.begin(), header.end());
    out_bytes.insert(out_bytes.end(),
                     package.encrypted_aes_key.begin(),
                     package.encrypted_aes_key.end());
    out_bytes.insert(out_bytes.end(), package.iv.begin(), package.iv.end());
    out_bytes.insert(out_bytes.end(), package.tag.begin(), package.tag.end());
    out_bytes.insert(out_bytes.end(),
                     package.ciphertext.begin(),
                     package.ciphertext.end());
    return true;
}

bool deserialize_package(const std::vector<uint8_t>& bytes,
                         HybridMessagePackage& out_package,
                         std::string& error_out) {
    out_package = HybridMessagePackage{};

    if (bytes.size() < PACKAGE_HEADER_SIZE_V1) {
        error_out = "Malformed package: file is smaller than the minimum 24-byte header.";
        return false;
    }

    if (std::memcmp(bytes.data(), PACKAGE_MAGIC, sizeof(PACKAGE_MAGIC)) != 0) {
        error_out = "Malformed package: invalid magic header (expected HCM1).";
        return false;
    }

    const uint16_t version = read_u16_be(bytes.data() + 4);
    const uint16_t suite_id = read_u16_be(bytes.data() + 6);
    const uint32_t enc_key_len = read_u32_be(bytes.data() + 8);
    const uint32_t iv_len = read_u32_be(bytes.data() + 12);
    const uint32_t tag_len = read_u32_be(bytes.data() + 16);
    const uint32_t ct_len = read_u32_be(bytes.data() + 20);

    if (!is_supported_version(version)) {
        error_out = "Unsupported package version: " + std::to_string(version);
        return false;
    }
    if (suite_id != SUITE_RSA4096_OAEP_AES256_GCM) {
        error_out = "Unsupported cryptographic suite ID: " + std::to_string(suite_id);
        return false;
    }

    const std::size_t header_size =
        (version == PACKAGE_FORMAT_VERSION_V1) ? PACKAGE_HEADER_SIZE_V1 : PACKAGE_HEADER_SIZE_V2;
    if (bytes.size() < header_size) {
        error_out = "Malformed v2 package: truncated before 48-byte header completes.";
        return false;
    }

    if (enc_key_len == 0 || enc_key_len > MAX_ENCRYPTED_KEY_SIZE) {
        error_out = "Malformed package: invalid encrypted AES key length.";
        return false;
    }
    if (iv_len != AES_GCM_IV_SIZE) {
        error_out = "Malformed package: invalid IV length (" + std::to_string(iv_len) + ").";
        return false;
    }
    if (tag_len != AES_GCM_TAG_SIZE) {
        error_out = "Malformed package: invalid tag length (" + std::to_string(tag_len) + ").";
        return false;
    }
    if (ct_len > MAX_CIPHERTEXT_SIZE) {
        error_out = "Malformed package: ciphertext length exceeds maximum limit.";
        return false;
    }

    const uint64_t expected_total =
        static_cast<uint64_t>(header_size) +
        static_cast<uint64_t>(enc_key_len) +
        static_cast<uint64_t>(iv_len) +
        static_cast<uint64_t>(tag_len) +
        static_cast<uint64_t>(ct_len);

    if (bytes.size() != expected_total) {
        error_out = "Malformed package: byte count mismatch (expected " +
                    std::to_string(expected_total) + " bytes, got " +
                    std::to_string(bytes.size()) + " bytes).";
        return false;
    }

    out_package.version = version;
    out_package.suite_id = suite_id;

    if (version == PACKAGE_FORMAT_VERSION_V2) {
        out_package.timestamp_ms = read_u64_be(bytes.data() + 24);
        out_package.message_id.assign(
            bytes.begin() + 32,
            bytes.begin() + static_cast<std::ptrdiff_t>(PACKAGE_HEADER_SIZE_V2));
    } else {
        out_package.timestamp_ms = 0;
        out_package.message_id.clear();
    }

    std::size_t offset = header_size;

    out_package.encrypted_aes_key.assign(
        bytes.begin() + static_cast<std::ptrdiff_t>(offset),
        bytes.begin() + static_cast<std::ptrdiff_t>(offset + enc_key_len));
    offset += enc_key_len;

    out_package.iv.assign(
        bytes.begin() + static_cast<std::ptrdiff_t>(offset),
        bytes.begin() + static_cast<std::ptrdiff_t>(offset + iv_len));
    offset += iv_len;

    out_package.tag.assign(
        bytes.begin() + static_cast<std::ptrdiff_t>(offset),
        bytes.begin() + static_cast<std::ptrdiff_t>(offset + tag_len));
    offset += tag_len;

    out_package.ciphertext.assign(
        bytes.begin() + static_cast<std::ptrdiff_t>(offset),
        bytes.begin() + static_cast<std::ptrdiff_t>(offset + ct_len));

    return true;
}

bool save_package_to_file(const HybridMessagePackage& package,
                          const std::string& file_path,
                          std::string& error_out) {
    std::vector<uint8_t> serialized;
    if (!serialize_package(package, serialized, error_out)) {
        return false;
    }

    try {
        std::filesystem::path p(file_path);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path());
        }
    } catch (const std::filesystem::filesystem_error& ex) {
        error_out = std::string("Failed to prepare output directory: ") + ex.what();
        return false;
    }

    std::ofstream ofs(file_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        error_out = "Failed to open output file for writing: " + file_path;
        return false;
    }

    ofs.write(reinterpret_cast<const char*>(serialized.data()),
              static_cast<std::streamsize>(serialized.size()));
    if (!ofs.good()) {
        error_out = "Failed while writing encrypted package to: " + file_path;
        return false;
    }
    return true;
}

bool load_package_from_file(const std::string& file_path,
                            HybridMessagePackage& out_package,
                            std::string& error_out) {
    out_package = HybridMessagePackage{};

    std::error_code ec;
    if (!std::filesystem::exists(file_path, ec) || ec) {
        error_out = "Encrypted package file does not exist: " + file_path;
        return false;
    }

    const uintmax_t file_sz = std::filesystem::file_size(file_path, ec);
    if (ec) {
        error_out = "Unable to inspect file size for: " + file_path;
        return false;
    }
    const uintmax_t max_allowed_file =
        PACKAGE_HEADER_SIZE_V2 + MAX_ENCRYPTED_KEY_SIZE + AES_GCM_IV_SIZE +
        AES_GCM_TAG_SIZE + MAX_CIPHERTEXT_SIZE;
    if (file_sz > max_allowed_file) {
        error_out = "Encrypted package file exceeds maximum allowed size.";
        return false;
    }

    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs.is_open()) {
        error_out = "Failed to open encrypted package file: " + file_path;
        return false;
    }

    std::vector<uint8_t> bytes(static_cast<std::size_t>(file_sz));
    if (file_sz > 0) {
        ifs.read(reinterpret_cast<char*>(bytes.data()),
                 static_cast<std::streamsize>(file_sz));
        if (!ifs) {
            error_out = "Failed to read complete encrypted package from: " + file_path;
            return false;
        }
    }

    return deserialize_package(bytes, out_package, error_out);
}

bool hybrid_encrypt_to_file(const std::string& plaintext,
                            const std::string& public_key_path,
                            const std::string& output_file_path,
                            std::string& error_out) {
    EvpPkeyPtr pub_key = load_public_key_pem(public_key_path, error_out);
    if (!pub_key) {
        return false;
    }

    HybridMessagePackage package;
    if (!hybrid_encrypt_message(plaintext, pub_key.get(), package, error_out)) {
        return false;
    }

    return save_package_to_file(package, output_file_path, error_out);
}

bool hybrid_decrypt_from_file(const std::string& input_file_path,
                              const std::string& private_key_path,
                              std::string& out_plaintext,
                              std::string& error_out) {
    secure_zero(out_plaintext);
    out_plaintext.clear();

    EvpPkeyPtr priv_key = load_private_key_pem(private_key_path, error_out);
    if (!priv_key) {
        return false;
    }

    HybridMessagePackage package;
    if (!load_package_from_file(input_file_path, package, error_out)) {
        return false;
    }

    return hybrid_decrypt_message(package, priv_key.get(), out_plaintext, error_out);
}

bool hybrid_decrypt_from_file_protected(const std::string& input_file_path,
                                        const std::string& private_key_path,
                                        ReplayProtectionStore& replay_store,
                                        std::string& out_plaintext,
                                        std::string& error_out) {
    secure_zero(out_plaintext);
    out_plaintext.clear();

    EvpPkeyPtr priv_key = load_private_key_pem(private_key_path, error_out);
    if (!priv_key) {
        return false;
    }

    HybridMessagePackage package;
    if (!load_package_from_file(input_file_path, package, error_out)) {
        return false;
    }

    return hybrid_decrypt_message_protected(
        package, priv_key.get(), replay_store, out_plaintext, error_out);
}

}  // namespace hybrid_crypto
