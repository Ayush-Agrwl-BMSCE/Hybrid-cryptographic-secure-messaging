#include "crypto_utils.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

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
    std::ostringstream id_oss;
    id_oss << "TC-" << std::setw(2) << std::setfill('0') << index;
    if (ok) {
        ++stats.passed;
        std::cout << "[PASS] " << id_oss.str() << ": " << name << "\n";
    } else {
        ++stats.failed;
        std::cout << "[FAIL] " << id_oss.str() << ": " << name;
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

EvpPkeyPtr generate_ec_p256_key() {
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!ctx) return nullptr;
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) return nullptr;
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_X9_62_prime256v1) <= 0) {
        return nullptr;
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw) <= 0 || !raw) return nullptr;
    return EvpPkeyPtr(raw);
}

EvpPkeyPtr generate_undersized_rsa_1024_key() {
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
    if (!ctx) return nullptr;
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) return nullptr;
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 1024) <= 0) return nullptr;
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw) <= 0 || !raw) return nullptr;
    return EvpPkeyPtr(raw);
}

void write_u16_be(std::vector<uint8_t>& buf, std::size_t offset, uint16_t val) {
    buf[offset] = static_cast<uint8_t>((val >> 8) & 0xFFu);
    buf[offset + 1] = static_cast<uint8_t>(val & 0xFFu);
}

void write_u32_be(std::vector<uint8_t>& buf, std::size_t offset, uint32_t val) {
    buf[offset] = static_cast<uint8_t>((val >> 24) & 0xFFu);
    buf[offset + 1] = static_cast<uint8_t>((val >> 16) & 0xFFu);
    buf[offset + 2] = static_cast<uint8_t>((val >> 8) & 0xFFu);
    buf[offset + 3] = static_cast<uint8_t>(val & 0xFFu);
}

}  // namespace

int run_all_crypto_tests() {
    TestStats stats;
    std::string err;
    const std::filesystem::path temp_dir = get_temp_test_dir();
    std::error_code cleanup_ec;
    std::filesystem::remove_all(temp_dir, cleanup_ec);
    std::filesystem::create_directories(temp_dir);

    const std::string priv_path = (temp_dir / "test_private.pem").string();
    const std::string pub_path = (temp_dir / "test_public.pem").string();
    const std::string pkg_path = (temp_dir / "test_package.hcm").string();

    EvpPkeyPtr primary_priv;
    EvpPkeyPtr primary_pub;
    EvpPkeyPtr wrong_priv;

    // ========================================================================
    // Week 8 Core Cryptographic & Messaging Tests (TC-01 to TC-12)
    // ========================================================================

    // TC-01: RSA-4096 key generation (PEM export & reload)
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

    std::vector<uint8_t> aes_key;
    AesGcmCiphertext aes_ct1;
    const std::string sample_msg = "Confidential Week 8 cryptography test payload.";
    const std::vector<uint8_t> sample_bytes(sample_msg.begin(), sample_msg.end());
    const std::vector<uint8_t> sample_aad = {'T', 'E', 'S', 'T', '_', 'A', 'A', 'D'};

    // TC-02: AES-256-GCM encryption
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

    // TC-03: AES-256-GCM decryption
    {
        std::vector<uint8_t> recovered;
        bool ok = aes_gcm_decrypt(aes_ct1, aes_key, sample_aad, recovered, err) &&
                  (recovered == sample_bytes);
        report_result(stats, 3, "AES-256-GCM authenticated decryption", ok, err);
    }

    // TC-04: RSA-OAEP session-key encryption
    std::vector<uint8_t> encrypted_aes_key;
    {
        bool ok = primary_pub &&
                  rsa_oaep_encrypt(primary_pub.get(), aes_key, encrypted_aes_key, err) &&
                  (encrypted_aes_key.size() == 512) &&
                  (encrypted_aes_key != aes_key);
        report_result(stats, 4, "RSA-OAEP (SHA-256) session-key encryption", ok, err);
    }

    // TC-05: RSA-OAEP session-key recovery
    {
        std::vector<uint8_t> recovered_key;
        bool ok = primary_priv &&
                  rsa_oaep_decrypt(primary_priv.get(), encrypted_aes_key, recovered_key, err) &&
                  (recovered_key == aes_key);
        secure_zero(recovered_key);
        report_result(stats, 5, "RSA-OAEP (SHA-256) session-key recovery", ok, err);
    }

    // TC-06: Complete hybrid encryption/decryption (including file round-trip)
    const std::string hybrid_msg =
        "Hybrid AES-256-GCM + RSA-4096-OAEP message preserved across file I/O.";
    HybridMessagePackage valid_pkg;
    {
        std::string recovered_msg;
        bool ok = hybrid_encrypt_to_file(hybrid_msg, pub_path, pkg_path, err) &&
                  load_package_from_file(pkg_path, valid_pkg, err) &&
                  hybrid_decrypt_from_file(pkg_path, priv_path, recovered_msg, err) &&
                  (recovered_msg == hybrid_msg) &&
                  (valid_pkg.version == PACKAGE_FORMAT_VERSION_V2) &&
                  (valid_pkg.message_id.size() == MESSAGE_ID_SIZE);
        report_result(stats, 6, "Complete hybrid encryption/decryption across file storage", ok, err);
    }

    // TC-07: Incorrect RSA private key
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

    // TC-08: Modified ciphertext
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

    // TC-09: Modified authentication tag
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

    // TC-10: Empty message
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

    // TC-11: Longer messages (64 KiB payload)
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

    // TC-12: Invalid or malformed encrypted package (baseline check)
    {
        HybridMessagePackage out_pkg;
        std::vector<uint8_t> valid_bytes;
        bool ok = serialize_package(valid_pkg, valid_bytes, err);

        std::vector<uint8_t> short_buf = {'H', 'C', 'M', '1', 0, 2};
        ok = ok && !deserialize_package(short_buf, out_pkg, err);

        std::vector<uint8_t> bad_magic = valid_bytes;
        bad_magic[0] = 'X';
        ok = ok && !deserialize_package(bad_magic, out_pkg, err);

        std::vector<uint8_t> bad_ver = valid_bytes;
        bad_ver[5] = 99;
        ok = ok && !deserialize_package(bad_ver, out_pkg, err);

        std::vector<uint8_t> extra_byte = valid_bytes;
        extra_byte.push_back(0x00);
        ok = ok && !deserialize_package(extra_byte, out_pkg, err);

        ok = ok && !load_package_from_file((temp_dir / "does_not_exist.hcm").string(), out_pkg, err);

        report_result(stats, 12, "Reject invalid and malformed encrypted packages", ok,
                      ok ? "" : "One or more malformed package checks did not fail as expected.");
    }

    // ========================================================================
    // Week 10 Edge-Case, Replay Protection & Integration Tests (TC-13 to TC-26)
    // ========================================================================

    // TC-13: Boundary-size messages (1 B, 15 B, 16 B, 17 B, 446 B, 447 B)
    {
        const std::vector<std::size_t> boundary_sizes = {1, 15, 16, 17, 446, 447};
        bool ok = (primary_pub != nullptr) && (primary_priv != nullptr);
        for (std::size_t sz : boundary_sizes) {
            std::string msg(sz, static_cast<char>('A' + (sz % 26)));
            HybridMessagePackage pkg;
            std::vector<uint8_t> wire;
            HybridMessagePackage rx_pkg;
            std::string recovered;
            if (!hybrid_encrypt_message(msg, primary_pub.get(), pkg, err) ||
                !serialize_package(pkg, wire, err) ||
                !deserialize_package(wire, rx_pkg, err) ||
                !hybrid_decrypt_message(rx_pkg, primary_priv.get(), recovered, err) ||
                recovered != msg) {
                ok = false;
                err = "Boundary size " + std::to_string(sz) + " failed round-trip.";
                break;
            }
        }
        report_result(stats, 13, "Boundary-size messages (1, 15, 16, 17, 446, 447 bytes)", ok, err);
    }

    // TC-14: Large message (1 MiB payload)
    {
        const std::size_t one_mib = 1024u * 1024u;
        std::string large_msg;
        large_msg.reserve(one_mib);
        for (std::size_t i = 0; i < one_mib; ++i) {
            large_msg.push_back(static_cast<char>(' ' + (i % 95)));
        }

        HybridMessagePackage large_pkg;
        std::vector<uint8_t> wire;
        HybridMessagePackage decoded_pkg;
        std::string recovered;
        bool ok = primary_pub && primary_priv &&
                  hybrid_encrypt_message(large_msg, primary_pub.get(), large_pkg, err) &&
                  serialize_package(large_pkg, wire, err) &&
                  deserialize_package(wire, decoded_pkg, err) &&
                  hybrid_decrypt_message(decoded_pkg, primary_priv.get(), recovered, err) &&
                  (recovered == large_msg);
        report_result(stats, 14, "Large message encryption/decryption (1 MiB)", ok, err);
    }

    // TC-15: Invalid RSA public keys (null, non-RSA EC key, undersized 1024-bit RSA key)
    {
        EvpPkeyPtr ec_key = generate_ec_p256_key();
        EvpPkeyPtr rsa1024 = generate_undersized_rsa_1024_key();
        const std::string rsa1024_pub_path = (temp_dir / "rsa1024_pub.pem").string();
        bool prep_ok = (ec_key != nullptr) && (rsa1024 != nullptr);
        if (prep_ok) {
            BioPtr bio(BIO_new_file(rsa1024_pub_path.c_str(), "wb"));
            prep_ok = bio && (PEM_write_bio_PUBKEY(bio.get(), rsa1024.get()) == 1);
        }

        HybridMessagePackage dummy_pkg;
        std::vector<uint8_t> dummy_ct;
        std::string local_err;
        bool ok = prep_ok &&
                  !hybrid_encrypt_message("test", nullptr, dummy_pkg, local_err) &&
                  !rsa_oaep_encrypt(ec_key.get(), aes_key, dummy_ct, local_err) &&
                  !hybrid_encrypt_message("test", ec_key.get(), dummy_pkg, local_err) &&
                  (load_public_key_pem(rsa1024_pub_path, local_err) == nullptr);
        report_result(stats, 15, "Reject invalid RSA public keys (null, EC P-256, 1024-bit RSA)", ok,
                      ok ? "" : "An invalid public key was not rejected.");
    }

    // TC-16: Invalid RSA private keys (null, non-RSA EC key, undersized 1024-bit RSA key)
    {
        EvpPkeyPtr ec_key = generate_ec_p256_key();
        EvpPkeyPtr rsa1024 = generate_undersized_rsa_1024_key();
        const std::string rsa1024_priv_path = (temp_dir / "rsa1024_priv.pem").string();
        bool prep_ok = (ec_key != nullptr) && (rsa1024 != nullptr);
        if (prep_ok) {
            BioPtr bio(BIO_new_file(rsa1024_priv_path.c_str(), "wb"));
            prep_ok = bio && (PEM_write_bio_PrivateKey(
                bio.get(), rsa1024.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1);
        }

        std::string out_pt = "sentinel";
        std::vector<uint8_t> out_key;
        std::string local_err;
        bool ok = prep_ok &&
                  !hybrid_decrypt_message(valid_pkg, nullptr, out_pt, local_err) && out_pt.empty() &&
                  !rsa_oaep_decrypt(ec_key.get(), encrypted_aes_key, out_key, local_err) &&
                  !hybrid_decrypt_message(valid_pkg, ec_key.get(), out_pt, local_err) && out_pt.empty() &&
                  (load_private_key_pem(rsa1024_priv_path, local_err) == nullptr);
        report_result(stats, 16, "Reject invalid RSA private keys (null, EC P-256, 1024-bit RSA)", ok,
                      ok ? "" : "An invalid private key was not rejected.");
    }

    // TC-17: Corrupted key files (empty, random binary, truncated PEM, swapped pub/priv)
    {
        const std::string empty_pem = (temp_dir / "empty.pem").string();
        const std::string garbage_pem = (temp_dir / "garbage.pem").string();
        const std::string truncated_pem = (temp_dir / "truncated.pem").string();

        {
            std::ofstream ofs(empty_pem, std::ios::binary);
        }
        {
            std::ofstream ofs(garbage_pem, std::ios::binary);
            const uint8_t junk[64] = {0x00, 0xFF, 0x13, 0x37, 0xDE, 0xAD, 0xBE, 0xEF};
            ofs.write(reinterpret_cast<const char*>(junk), sizeof(junk));
        }
        {
            std::ifstream ifs(pub_path, std::ios::binary);
            std::string content((std::istreambuf_iterator<char>(ifs)),
                                std::istreambuf_iterator<char>());
            std::ofstream ofs(truncated_pem, std::ios::binary);
            ofs.write(content.data(), static_cast<std::streamsize>(content.size() / 2));
        }

        std::string local_err;
        bool ok = (load_public_key_pem(empty_pem, local_err) == nullptr) &&
                  (load_private_key_pem(empty_pem, local_err) == nullptr) &&
                  (load_public_key_pem(garbage_pem, local_err) == nullptr) &&
                  (load_private_key_pem(garbage_pem, local_err) == nullptr) &&
                  (load_public_key_pem(truncated_pem, local_err) == nullptr) &&
                  (load_private_key_pem(pub_path, local_err) == nullptr) &&
                  (load_public_key_pem(priv_path, local_err) == nullptr);
        report_result(stats, 17, "Reject corrupted, truncated, empty, and swapped key files", ok,
                      ok ? "" : "A corrupted key file was unexpectedly accepted.");
    }

    // TC-18: Modified initialization vector (IV)
    {
        HybridMessagePackage tampered = valid_pkg;
        tampered.iv[tampered.iv.size() / 2] ^= 0x01u;
        std::string recovered = "sentinel";
        std::string local_err;
        const bool pkg_rejected =
            !hybrid_decrypt_message(tampered, primary_priv.get(), recovered, local_err) &&
            recovered.empty();

        AesGcmCiphertext raw_tampered = aes_ct1;
        raw_tampered.iv[0] ^= 0x80u;
        std::vector<uint8_t> raw_out;
        const bool raw_rejected =
            !aes_gcm_decrypt(raw_tampered, aes_key, sample_aad, raw_out, local_err) &&
            raw_out.empty();

        const bool ok = pkg_rejected && raw_rejected;
        report_result(stats, 18, "Reject modified initialization vector (IV)", ok,
                      ok ? "" : "Modified IV did not fail authentication.");
    }

    // TC-19: Modified RSA-encrypted AES session key
    {
        HybridMessagePackage tampered = valid_pkg;
        tampered.encrypted_aes_key[tampered.encrypted_aes_key.size() / 2] ^= 0x40u;
        std::string recovered = "sentinel";
        std::string local_err;
        const bool pkg_rejected =
            !hybrid_decrypt_message(tampered, primary_priv.get(), recovered, local_err) &&
            recovered.empty();

        std::vector<uint8_t> bad_wrapped = encrypted_aes_key;
        bad_wrapped[0] ^= 0x01u;
        std::vector<uint8_t> recovered_key(32, 0x55);
        const bool raw_rejected =
            !rsa_oaep_decrypt(primary_priv.get(), bad_wrapped, recovered_key, local_err) &&
            recovered_key.empty();

        const bool ok = pkg_rejected && raw_rejected;
        report_result(stats, 19, "Reject modified RSA-encrypted AES session key", ok,
                      ok ? "" : "Modified RSA-OAEP session key block was not rejected.");
    }

    // TC-20: Truncated encrypted packages at multiple offsets
    {
        std::vector<uint8_t> valid_wire;
        bool ok = serialize_package(valid_pkg, valid_wire, err) &&
                  valid_wire.size() > PACKAGE_HEADER_SIZE_V2 + 540;
        if (ok) {
            const std::vector<std::size_t> cut_sizes = {
                0, 1, 23, 24, 47,
                PACKAGE_HEADER_SIZE_V2,
                PACKAGE_HEADER_SIZE_V2 + 256,
                valid_wire.size() - 1
            };
            for (std::size_t cut : cut_sizes) {
                std::vector<uint8_t> truncated(
                    valid_wire.begin(),
                    valid_wire.begin() + static_cast<std::ptrdiff_t>(cut));
                HybridMessagePackage out_pkg;
                std::string local_err;
                if (deserialize_package(truncated, out_pkg, local_err)) {
                    ok = false;
                    err = "Truncated package of size " + std::to_string(cut) + " was accepted.";
                    break;
                }
            }
        }
        report_result(stats, 20, "Reject truncated encrypted packages across header and payload", ok, err);
    }

    // TC-21: Malformed headers, unsupported versions, and invalid package lengths
    {
        std::vector<uint8_t> valid_wire;
        bool ok = serialize_package(valid_pkg, valid_wire, err);
        HybridMessagePackage out_pkg;
        std::string local_err;

        auto expect_reject = [&](std::vector<uint8_t> mutated) -> bool {
            return !deserialize_package(mutated, out_pkg, local_err);
        };

        // Unsupported versions (0, 3, 255)
        for (uint16_t bad_ver : {uint16_t{0}, uint16_t{3}, uint16_t{255}}) {
            auto buf = valid_wire;
            write_u16_be(buf, 4, bad_ver);
            ok = ok && expect_reject(std::move(buf));
        }

        // Unsupported suite ID
        {
            auto buf = valid_wire;
            write_u16_be(buf, 6, 99);
            ok = ok && expect_reject(std::move(buf));
        }

        // Invalid enc_key_len (0 and > MAX_ENCRYPTED_KEY_SIZE)
        {
            auto buf = valid_wire;
            write_u32_be(buf, 8, 0);
            ok = ok && expect_reject(std::move(buf));
        }
        {
            auto buf = valid_wire;
            write_u32_be(buf, 8, static_cast<uint32_t>(MAX_ENCRYPTED_KEY_SIZE + 1));
            ok = ok && expect_reject(std::move(buf));
        }

        // Invalid iv_len (11, 16) and tag_len (12, 32)
        {
            auto buf = valid_wire;
            write_u32_be(buf, 12, 16);
            ok = ok && expect_reject(std::move(buf));
        }
        {
            auto buf = valid_wire;
            write_u32_be(buf, 16, 12);
            ok = ok && expect_reject(std::move(buf));
        }

        // Invalid ct_len mismatch (inflated ct_len)
        {
            auto buf = valid_wire;
            write_u32_be(buf, 20, static_cast<uint32_t>(valid_pkg.ciphertext.size() + 10));
            ok = ok && expect_reject(std::move(buf));
        }

        report_result(stats, 21, "Reject malformed headers, unsupported versions, and invalid lengths",
                      ok, ok ? "" : "One or more malformed header/length mutations were accepted.");
    }

    // TC-22: Repeated encryption and decryption of identical plaintext
    {
        constexpr int kRounds = 10;
        const std::string repeat_msg = "Repeated transmission payload #Week10";
        std::set<std::vector<uint8_t>> seen_ids;
        std::set<std::vector<uint8_t>> seen_ivs;
        std::set<std::vector<uint8_t>> seen_keys;

        bool ok = (primary_pub != nullptr) && (primary_priv != nullptr);
        for (int i = 0; i < kRounds && ok; ++i) {
            HybridMessagePackage pkg;
            std::string recovered;
            if (!hybrid_encrypt_message(repeat_msg, primary_pub.get(), pkg, err) ||
                !hybrid_decrypt_message(pkg, primary_priv.get(), recovered, err) ||
                recovered != repeat_msg) {
                ok = false;
                break;
            }
            seen_ids.insert(pkg.message_id);
            seen_ivs.insert(pkg.iv);
            seen_keys.insert(pkg.encrypted_aes_key);
        }
        ok = ok &&
             (seen_ids.size() == kRounds) &&
             (seen_ivs.size() == kRounds) &&
             (seen_keys.size() == kRounds);
        report_result(stats, 22, "Repeated encryption/decryption yields 10/10 unique IDs, IVs, and keys",
                      ok, ok ? "" : "Repeated encryption uniqueness or decryption failed.");
    }

    // TC-23: Replay protection — first-time acceptance, duplicate rejection, distinct message acceptance
    {
        ReplayProtectionStore store;
        HybridMessagePackage msg1;
        HybridMessagePackage msg2_distinct;
        const std::string payload = "Transfer $500 to Vendor #42";

        std::string rec1;
        std::string rec_replay = "sentinel";
        std::string rec2;
        std::string replay_err;

        bool ok = primary_pub && primary_priv &&
                  hybrid_encrypt_message(payload, primary_pub.get(), msg1, err) &&
                  hybrid_encrypt_message(payload, primary_pub.get(), msg2_distinct, err) &&
                  hybrid_decrypt_message_protected(msg1, primary_priv.get(), store, rec1, err) &&
                  (rec1 == payload) &&
                  !hybrid_decrypt_message_protected(msg1, primary_priv.get(), store, rec_replay, replay_err) &&
                  rec_replay.empty() &&
                  hybrid_decrypt_message_protected(msg2_distinct, primary_priv.get(), store, rec2, err) &&
                  (rec2 == payload) &&
                  (store.size() == 2);
        report_result(stats, 23, "Replay protection: accept first delivery, reject replay, accept distinct re-encryption",
                      ok, ok ? "" : (err.empty() ? replay_err : err));
    }

    // TC-24: Replay protection — persistence across store reload, header tamper AAD binding, & TTL freshness
    {
        const std::string cache_path = (temp_dir / "replay_cache_test.db").string();
        HybridMessagePackage msg;
        const std::string payload = "Persistent anti-replay verification message";
        bool ok = primary_pub && primary_priv &&
                  hybrid_encrypt_message(payload, primary_pub.get(), msg, err);

        if (ok) {
            ReplayProtectionStore writer_store(cache_path);
            std::string rec;
            ok = writer_store.load(err) &&
                 hybrid_decrypt_message_protected(msg, primary_priv.get(), writer_store, rec, err) &&
                 (rec == payload);
        }

        // Reload store from disk (simulating a separate receiver process run)
        if (ok) {
            ReplayProtectionStore reader_store(cache_path);
            std::string rec_replay = "sentinel";
            std::string local_err;
            ok = reader_store.load(err) &&
                 !hybrid_decrypt_message_protected(msg, primary_priv.get(), reader_store, rec_replay, local_err) &&
                 rec_replay.empty();

            // Attacker mutates message_id or timestamp_ms to bypass replay cache -> GCM AAD must reject!
            HybridMessagePackage forged_id = msg;
            forged_id.message_id[0] ^= 0x01u;
            std::string rec_forged_id = "sentinel";
            ok = ok &&
                 !hybrid_decrypt_message_protected(forged_id, primary_priv.get(), reader_store, rec_forged_id, local_err) &&
                 rec_forged_id.empty();

            HybridMessagePackage forged_ts = msg;
            forged_ts.timestamp_ms += 1000;
            std::string rec_forged_ts = "sentinel";
            ok = ok &&
                 !hybrid_decrypt_message_protected(forged_ts, primary_priv.get(), reader_store, rec_forged_ts, local_err) &&
                 rec_forged_ts.empty();

            // Freshness TTL enforcement check
            ReplayProtectionStore ttl_store("", 60000ULL, 5000ULL);  // 60s max age, 5s future skew
            std::string fresh_reason;
            ok = ok &&
                 ttl_store.check_freshness(msg, msg.timestamp_ms + 1000ULL, fresh_reason) &&
                 !ttl_store.check_freshness(msg, msg.timestamp_ms + 120000ULL, fresh_reason) &&
                 (msg.timestamp_ms <= 60000ULL ||
                  !ttl_store.check_freshness(msg, msg.timestamp_ms - 60000ULL, fresh_reason));
        }

        report_result(stats, 24, "Replay protection: persistent state, AAD tamper rejection, and freshness TTL",
                      ok, err);
    }

    // TC-25: Legacy v1 (HCM1 24-byte header) backward compatibility and SHA-256 digest replay rejection
    {
        // Construct an authentic legacy v1 package manually
        std::vector<uint8_t> v1_key;
        std::vector<uint8_t> v1_wrapped_key;
        const std::string v1_msg = "Legacy HCM1 v1 compatibility payload";
        const std::vector<uint8_t> v1_bytes(v1_msg.begin(), v1_msg.end());
        AesGcmCiphertext v1_aes;

        bool ok = primary_pub && primary_priv &&
                  generate_aes_session_key(v1_key, err) &&
                  rsa_oaep_encrypt(primary_pub.get(), v1_key, v1_wrapped_key, err);

        HybridMessagePackage v1_pkg;
        if (ok) {
            v1_pkg.version = PACKAGE_FORMAT_VERSION_V1;
            v1_pkg.suite_id = SUITE_RSA4096_OAEP_AES256_GCM;
            v1_pkg.encrypted_aes_key = std::move(v1_wrapped_key);
            v1_pkg.iv.resize(AES_GCM_IV_SIZE, 0);
            v1_pkg.tag.resize(AES_GCM_TAG_SIZE, 0);
            v1_pkg.ciphertext.resize(v1_bytes.size(), 0);
            const std::vector<uint8_t> v1_aad = build_package_header(v1_pkg);
            ok = aes_gcm_encrypt(v1_bytes, v1_key, v1_aad, v1_aes, err);
            if (ok) {
                v1_pkg.iv = std::move(v1_aes.iv);
                v1_pkg.tag = std::move(v1_aes.tag);
                v1_pkg.ciphertext = std::move(v1_aes.ciphertext);
            }
        }
        secure_zero(v1_key);

        std::vector<uint8_t> v1_wire;
        HybridMessagePackage v1_decoded;
        ReplayProtectionStore v1_store;
        std::string rec1;
        std::string rec2 = "sentinel";
        std::string local_err;
        ok = ok &&
             serialize_package(v1_pkg, v1_wire, err) &&
             deserialize_package(v1_wire, v1_decoded, err) &&
             (v1_decoded.version == PACKAGE_FORMAT_VERSION_V1) &&
             hybrid_decrypt_message_protected(v1_decoded, primary_priv.get(), v1_store, rec1, err) &&
             (rec1 == v1_msg) &&
             !hybrid_decrypt_message_protected(v1_decoded, primary_priv.get(), v1_store, rec2, local_err) &&
             rec2.empty();

        report_result(stats, 25, "Legacy v1 package compatibility and SHA-256 digest replay rejection",
                      ok, err);
    }

    // TC-26: End-to-end file workflow integration with persistent replay cache
    {
        const std::string file1 = (temp_dir / "e2e_msg1.hcm").string();
        const std::string file2 = (temp_dir / "e2e_msg2.hcm").string();
        const std::string db_file = (temp_dir / "e2e_replay.db").string();
        const std::string msg_text = "End-to-end Week 10 file integration test message";

        ReplayProtectionStore store_run1(db_file);
        ReplayProtectionStore store_run2(db_file);
        std::string rec1;
        std::string rec_replay = "sentinel";
        std::string rec2;
        std::string local_err;

        bool ok = hybrid_encrypt_to_file(msg_text, pub_path, file1, err) &&
                  hybrid_encrypt_to_file(msg_text, pub_path, file2, err) &&
                  store_run1.load(err) &&
                  hybrid_decrypt_from_file_protected(file1, priv_path, store_run1, rec1, err) &&
                  (rec1 == msg_text) &&
                  store_run2.load(err) &&
                  !hybrid_decrypt_from_file_protected(file1, priv_path, store_run2, rec_replay, local_err) &&
                  rec_replay.empty() &&
                  hybrid_decrypt_from_file_protected(file2, priv_path, store_run2, rec2, err) &&
                  (rec2 == msg_text);

        report_result(stats, 26, "End-to-end file workflow integration with persistent replay store",
                      ok, err);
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
