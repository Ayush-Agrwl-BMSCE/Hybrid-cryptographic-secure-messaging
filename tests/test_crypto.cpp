#include "crypto_utils.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <openssl/evp.h>

namespace hybrid_crypto {

namespace {

struct TestStats {
    int passed = 0;
    int failed = 0;
};

void report_result(TestStats& stats,
                   int index,
                   const std::string& name,
                   bool ok,
                   const std::string& detail = "") {
    if (ok) {
        ++stats.passed;
        std::cout << "[PASS] Test " << index << ": " << name << "\n";
    } else {
        ++stats.failed;
        std::cout << "[FAIL] Test " << index << ": " << name;
        if (!detail.empty()) {
            std::cout << " (" << detail << ")";
        }
        std::cout << "\n";
    }
}

std::filesystem::path get_temp_test_dir() {
    std::filesystem::path dir =
        std::filesystem::temp_directory_path() / "hybrid_crypto_test_artifacts";
    std::filesystem::create_directories(dir);
    return dir;
}

}  // namespace

int run_all_crypto_tests() {
    TestStats stats;
    std::string err;
    const std::filesystem::path temp_dir = get_temp_test_dir();

    const std::string priv_path = (temp_dir / "test_private.pem").string();
    const std::string pub_path = (temp_dir / "test_public.pem").string();
    const std::string pkg_path = (temp_dir / "test_package.hcm").string();

    EvpPkeyPtr primary_priv;
    EvpPkeyPtr primary_pub;
    EvpPkeyPtr wrong_priv;

    // Test 1: RSA-4096 key generation (PEM export & reload)
    {
        bool ok = generate_rsa_keypair_files(priv_path, pub_path, err, RSA_KEY_BITS);
        if (ok) {
            primary_priv = load_private_key_pem(priv_path, err);
            primary_pub = load_public_key_pem(pub_path, err);
            ok = (primary_priv != nullptr) &&
                 (primary_pub != nullptr) &&
                 (EVP_PKEY_get_bits(primary_priv.get()) == 4096) &&
                 (EVP_PKEY_get_bits(primary_pub.get()) == 4096);
            if (!ok && err.empty()) {
                err = "Loaded RSA key size did not equal 4096 bits.";
            }
        }
        report_result(stats, 1, "RSA-4096 key generation and PEM persistence", ok, err);
    }

    // Prepare AES key & sample plaintext for Tests 2 and 3
    std::vector<uint8_t> aes_key;
    AesGcmCiphertext aes_ct1;
    const std::string sample_msg = "Confidential Week 8 cryptography test payload.";
    const std::vector<uint8_t> sample_bytes(sample_msg.begin(), sample_msg.end());
    const std::vector<uint8_t> sample_aad = {'T', 'E', 'S', 'T', '_', 'A', 'A', 'D'};

    // Test 2: AES-256-GCM encryption
    {
        AesGcmCiphertext aes_ct2;
        bool ok = generate_aes_session_key(aes_key, err) &&
                  (aes_key.size() == AES_KEY_SIZE) &&
                  aes_gcm_encrypt(sample_bytes, aes_key, sample_aad, aes_ct1, err) &&
                  aes_gcm_encrypt(sample_bytes, aes_key, sample_aad, aes_ct2, err);
        if (ok) {
            ok = (aes_ct1.iv.size() == AES_GCM_IV_SIZE) &&
                 (aes_ct1.tag.size() == AES_GCM_TAG_SIZE) &&
                 (aes_ct1.ciphertext.size() == sample_bytes.size()) &&
                 (aes_ct1.ciphertext != sample_bytes) &&
                 (aes_ct1.iv != aes_ct2.iv);
            if (!ok) {
                err = "AES-256-GCM output lengths, ciphertext, or IV uniqueness check failed.";
            }
        }
        report_result(stats, 2, "AES-256-GCM encryption (256-bit key, unique 96-bit IV, 128-bit tag)", ok, err);
    }

    // Test 3: AES-256-GCM decryption
    {
        std::vector<uint8_t> recovered;
        bool ok = aes_gcm_decrypt(aes_ct1, aes_key, sample_aad, recovered, err) &&
                  (recovered == sample_bytes);
        report_result(stats, 3, "AES-256-GCM authenticated decryption", ok, err);
    }

    // Test 4: RSA-OAEP session-key encryption
    std::vector<uint8_t> encrypted_aes_key;
    {
        bool ok = primary_pub &&
                  rsa_oaep_encrypt(primary_pub.get(), aes_key, encrypted_aes_key, err) &&
                  (encrypted_aes_key.size() == 512) &&
                  (encrypted_aes_key != aes_key);
        report_result(stats, 4, "RSA-OAEP (SHA-256) session-key encryption", ok, err);
    }

    // Test 5: RSA-OAEP session-key recovery
    {
        std::vector<uint8_t> recovered_key;
        bool ok = primary_priv &&
                  rsa_oaep_decrypt(primary_priv.get(), encrypted_aes_key, recovered_key, err) &&
                  (recovered_key == aes_key);
        secure_zero(recovered_key);
        report_result(stats, 5, "RSA-OAEP (SHA-256) session-key recovery", ok, err);
    }

    // Test 6: Complete hybrid encryption/decryption (including file round-trip)
    const std::string hybrid_msg =
        "Hybrid AES-256-GCM + RSA-4096-OAEP message preserved across file I/O.";
    HybridMessagePackage valid_pkg;
    {
        std::string recovered_msg;
        bool ok = hybrid_encrypt_to_file(hybrid_msg, pub_path, pkg_path, err) &&
                  load_package_from_file(pkg_path, valid_pkg, err) &&
                  hybrid_decrypt_from_file(pkg_path, priv_path, recovered_msg, err) &&
                  (recovered_msg == hybrid_msg);
        report_result(stats, 6, "Complete hybrid encryption/decryption across file storage", ok, err);
    }

    // Test 7: Incorrect RSA private key
    {
        std::string recovered_msg = "sentinel";
        bool ok = generate_rsa_keypair_memory(wrong_priv, err, RSA_KEY_BITS);
        if (ok) {
            const bool dec_ok =
                hybrid_decrypt_message(valid_pkg, wrong_priv.get(), recovered_msg, err);
            ok = (!dec_ok) && recovered_msg.empty();
            if (!ok) {
                err = "Decryption unexpectedly succeeded or leaked data with wrong private key.";
            }
        }
        report_result(stats, 7, "Reject incorrect RSA private key", ok, err);
    }

    // Test 8: Modified ciphertext
    {
        HybridMessagePackage tampered = valid_pkg;
        bool ok = false;
        if (!tampered.ciphertext.empty() && primary_priv) {
            tampered.ciphertext[tampered.ciphertext.size() / 2] ^= 0x5Au;
            std::string recovered_msg = "sentinel";
            const bool dec_ok =
                hybrid_decrypt_message(tampered, primary_priv.get(), recovered_msg, err);
            ok = (!dec_ok) && recovered_msg.empty();
        }
        report_result(stats, 8, "Reject modified ciphertext (GCM authentication failure)", ok,
                      ok ? "" : "Modified ciphertext was not rejected.");
    }

    // Test 9: Modified authentication tag
    {
        HybridMessagePackage tampered = valid_pkg;
        bool ok = false;
        if (!tampered.tag.empty() && primary_priv) {
            tampered.tag[0] ^= 0xFFu;
            std::string recovered_msg = "sentinel";
            const bool dec_ok =
                hybrid_decrypt_message(tampered, primary_priv.get(), recovered_msg, err);
            ok = (!dec_ok) && recovered_msg.empty();
        }
        report_result(stats, 9, "Reject modified authentication tag", ok,
                      ok ? "" : "Modified tag was not rejected.");
    }

    // Test 10: Empty message
    {
        const std::string empty_msg;
        HybridMessagePackage empty_pkg;
        std::vector<uint8_t> bytes;
        HybridMessagePackage decoded_pkg;
        std::string recovered_msg = "sentinel";
        bool ok = primary_pub && primary_priv &&
                  hybrid_encrypt_message(empty_msg, primary_pub.get(), empty_pkg, err) &&
                  serialize_package(empty_pkg, bytes, err) &&
                  deserialize_package(bytes, decoded_pkg, err) &&
                  hybrid_decrypt_message(decoded_pkg, primary_priv.get(), recovered_msg, err) &&
                  recovered_msg.empty();
        report_result(stats, 10, "Encrypt and decrypt empty message", ok, err);
    }

    // Test 11: Longer messages (64 KiB payload)
    {
        std::string long_msg;
        long_msg.reserve(65536);
        const std::string chunk =
            "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!@#$%^&*()\n";
        while (long_msg.size() < 65536) {
            long_msg += chunk;
        }
        long_msg.resize(65536);

        HybridMessagePackage long_pkg;
        std::vector<uint8_t> bytes;
        HybridMessagePackage decoded_pkg;
        std::string recovered_msg;
        bool ok = primary_pub && primary_priv &&
                  hybrid_encrypt_message(long_msg, primary_pub.get(), long_pkg, err) &&
                  serialize_package(long_pkg, bytes, err) &&
                  deserialize_package(bytes, decoded_pkg, err) &&
                  hybrid_decrypt_message(decoded_pkg, primary_priv.get(), recovered_msg, err) &&
                  (recovered_msg == long_msg);
        report_result(stats, 11, "Encrypt and decrypt longer message (64 KiB)", ok, err);
    }

    // Test 12: Invalid or malformed encrypted package
    {
        HybridMessagePackage out_pkg;
        std::vector<uint8_t> valid_bytes;
        bool ok = serialize_package(valid_pkg, valid_bytes, err);

        // Case A: Truncated buffer (< 24 bytes)
        std::vector<uint8_t> short_buf = {'H', 'C', 'M', '1', 0, 1};
        ok = ok && !deserialize_package(short_buf, out_pkg, err);

        // Case B: Corrupted magic bytes
        std::vector<uint8_t> bad_magic = valid_bytes;
        bad_magic[0] = 'X';
        ok = ok && !deserialize_package(bad_magic, out_pkg, err);

        // Case C: Unsupported version
        std::vector<uint8_t> bad_ver = valid_bytes;
        bad_ver[5] = 99;
        ok = ok && !deserialize_package(bad_ver, out_pkg, err);

        // Case D: Trailing garbage / length mismatch
        std::vector<uint8_t> extra_byte = valid_bytes;
        extra_byte.push_back(0x00);
        ok = ok && !deserialize_package(extra_byte, out_pkg, err);

        // Case E: Non-existent file
        ok = ok && !load_package_from_file((temp_dir / "does_not_exist.hcm").string(), out_pkg, err);

        report_result(stats, 12, "Reject invalid and malformed encrypted packages", ok,
                      ok ? "" : "One or more malformed package checks did not fail as expected.");
    }

    secure_zero(aes_key);
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);

    std::cout << "\nTest Summary: " << stats.passed << " passed, "
              << stats.failed << " failed (total " << (stats.passed + stats.failed) << ")\n";
    return (stats.failed == 0) ? 0 : 1;
}

}  // namespace hybrid_crypto

#ifdef BUILD_TEST_EXECUTABLE
int main() {
    std::cout << "==========================================\n"
              << " HYBRID CRYPTOGRAPHY AUTOMATED TEST SUITE\n"
              << "==========================================\n\n";
    return hybrid_crypto::run_all_crypto_tests();
}
#endif
