#include "crypto_utils.h"

#include <cstring>
#include <filesystem>
#include <fstream>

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

std::vector<uint8_t> build_header_raw(uint16_t version,
                                      uint16_t suite_id,
                                      uint32_t enc_key_len,
                                      uint32_t iv_len,
                                      uint32_t tag_len,
                                      uint32_t ct_len) {
    std::vector<uint8_t> header;
    header.reserve(PACKAGE_HEADER_SIZE);
    header.insert(header.end(), PACKAGE_MAGIC, PACKAGE_MAGIC + sizeof(PACKAGE_MAGIC));
    append_u16_be(header, version);
    append_u16_be(header, suite_id);
    append_u32_be(header, enc_key_len);
    append_u32_be(header, iv_len);
    append_u32_be(header, tag_len);
    append_u32_be(header, ct_len);
    return header;
}

}  // namespace

std::vector<uint8_t> build_package_header(const HybridMessagePackage& package) {
    return build_header_raw(
        package.version,
        package.suite_id,
        static_cast<uint32_t>(package.encrypted_aes_key.size()),
        static_cast<uint32_t>(package.iv.size()),
        static_cast<uint32_t>(package.tag.size()),
        static_cast<uint32_t>(package.ciphertext.size()));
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

    // 3. Bind canonical package header as GCM Associated Authenticated Data (AAD)
    const std::vector<uint8_t> aad = build_header_raw(
        PACKAGE_FORMAT_VERSION,
        SUITE_RSA4096_OAEP_AES256_GCM,
        static_cast<uint32_t>(encrypted_key.size()),
        static_cast<uint32_t>(AES_GCM_IV_SIZE),
        static_cast<uint32_t>(AES_GCM_TAG_SIZE),
        static_cast<uint32_t>(plaintext.size()));

    // 4. Encrypt plaintext with AES-256-GCM
    std::vector<uint8_t> plaintext_bytes(plaintext.begin(), plaintext.end());
    SensitiveVectorGuard pt_guard{plaintext_bytes};

    AesGcmCiphertext aes_out;
    if (!aes_gcm_encrypt(plaintext_bytes, session_key, aad, aes_out, error_out)) {
        return false;
    }

    out_package.version = PACKAGE_FORMAT_VERSION;
    out_package.suite_id = SUITE_RSA4096_OAEP_AES256_GCM;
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
    if (package.version != PACKAGE_FORMAT_VERSION) {
        error_out = "Unsupported package format version: " + std::to_string(package.version);
        return false;
    }
    if (package.suite_id != SUITE_RSA4096_OAEP_AES256_GCM) {
        error_out = "Unsupported cryptographic suite ID: " + std::to_string(package.suite_id);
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

    // 2. Reconstruct canonical header as AAD and perform authenticated AES-256-GCM decryption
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

bool serialize_package(const HybridMessagePackage& package,
                       std::vector<uint8_t>& out_bytes,
                       std::string& error_out) {
    out_bytes.clear();

    if (package.version != PACKAGE_FORMAT_VERSION) {
        error_out = "Invalid package version for serialization.";
        return false;
    }
    if (package.suite_id != SUITE_RSA4096_OAEP_AES256_GCM) {
        error_out = "Invalid cryptographic suite ID for serialization.";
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

    if (bytes.size() < PACKAGE_HEADER_SIZE) {
        error_out = "Malformed package: file is smaller than the 24-byte header.";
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

    if (version != PACKAGE_FORMAT_VERSION) {
        error_out = "Unsupported package version: " + std::to_string(version);
        return false;
    }
    if (suite_id != SUITE_RSA4096_OAEP_AES256_GCM) {
        error_out = "Unsupported cryptographic suite ID: " + std::to_string(suite_id);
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
        static_cast<uint64_t>(PACKAGE_HEADER_SIZE) +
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

    std::size_t offset = PACKAGE_HEADER_SIZE;
    out_package.version = version;
    out_package.suite_id = suite_id;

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
        PACKAGE_HEADER_SIZE + MAX_ENCRYPTED_KEY_SIZE + AES_GCM_IV_SIZE +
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

}  // namespace hybrid_crypto
