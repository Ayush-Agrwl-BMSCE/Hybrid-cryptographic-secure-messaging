#include "crypto_utils.h"

#include <filesystem>
#include <iostream>
#include <limits>
#include <string>

namespace {

constexpr const char* DEFAULT_PRIVATE_KEY_PATH = "keys/private_key.pem";
constexpr const char* DEFAULT_PUBLIC_KEY_PATH = "keys/public_key.pem";
constexpr const char* DEFAULT_PACKAGE_PATH = "output/encrypted_message.hcm";
constexpr const char* DEFAULT_REPLAY_CACHE_PATH = "output/replay_cache.db";

void print_banner() {
    std::cout << "\n==========================================\n"
              << " HYBRID CRYPTOGRAPHIC SECURE MESSAGING\n"
              << "==========================================\n\n"
              << "1. Generate RSA-4096 Key Pair\n"
              << "2. Encrypt Message\n"
              << "3. Decrypt Message\n"
              << "4. Run Cryptographic Tests\n"
              << "5. Exit\n\n"
              << "Enter your choice: ";
}

std::string prompt_with_default(const std::string& label, const std::string& default_val) {
    std::cout << label << " [default: " << default_val << "]: ";
    std::string input;
    if (!std::getline(std::cin, input) || input.empty()) {
        return default_val;
    }
    return input;
}

void handle_generate_keys() {
    std::string error;
    const bool priv_exists = std::filesystem::exists(DEFAULT_PRIVATE_KEY_PATH);
    const bool pub_exists = std::filesystem::exists(DEFAULT_PUBLIC_KEY_PATH);

    if (priv_exists || pub_exists) {
        std::cout << "Existing key files detected in keys/.\n"
                  << "Overwrite existing RSA-4096 key pair? (y/N): ";
        std::string confirm;
        if (!std::getline(std::cin, confirm) ||
            (confirm != "y" && confirm != "Y")) {
            std::cout << "Key generation cancelled. Existing keys preserved.\n";
            return;
        }
    }

    std::cout << "Generating RSA-4096 key pair (this may take a moment)...\n";
    if (!hybrid_crypto::generate_rsa_keypair_files(
            DEFAULT_PRIVATE_KEY_PATH, DEFAULT_PUBLIC_KEY_PATH, error)) {
        std::cerr << "[ERROR] Key generation failed: " << error << "\n";
        return;
    }

    std::cout << "[SUCCESS] RSA-4096 key pair generated successfully.\n"
              << "  - Public key saved to : " << DEFAULT_PUBLIC_KEY_PATH << "\n"
              << "  - Private key saved to: " << DEFAULT_PRIVATE_KEY_PATH
              << " (kept confidential; never displayed)\n";
}

void handle_encrypt_message() {
    const std::string pub_path =
        prompt_with_default("Recipient public key path", DEFAULT_PUBLIC_KEY_PATH);
    const std::string out_path =
        prompt_with_default("Output package path", DEFAULT_PACKAGE_PATH);

    std::cout << "Enter plaintext message: ";
    std::string plaintext;
    if (!std::getline(std::cin, plaintext)) {
        std::cerr << "[ERROR] Failed to read plaintext input.\n";
        return;
    }

    std::string error;
    hybrid_crypto::EvpPkeyPtr pub_key =
        hybrid_crypto::load_public_key_pem(pub_path, error);
    if (!pub_key) {
        std::cerr << "[ERROR] Could not load recipient public key: " << error << "\n";
        return;
    }

    hybrid_crypto::HybridMessagePackage package;
    if (!hybrid_crypto::hybrid_encrypt_message(plaintext, pub_key.get(), package, error)) {
        hybrid_crypto::secure_zero(plaintext);
        std::cerr << "[ERROR] Encryption failed: " << error << "\n";
        return;
    }
    hybrid_crypto::secure_zero(plaintext);

    if (!hybrid_crypto::save_package_to_file(package, out_path, error)) {
        std::cerr << "[ERROR] Failed to save encrypted package: " << error << "\n";
        return;
    }

    std::cout << "[SUCCESS] Message encrypted and saved to " << out_path << "\n"
              << "  - Algorithm Suite   : RSA-4096-OAEP (SHA-256) + AES-256-GCM\n"
              << "  - Encrypted AES Key : " << package.encrypted_aes_key.size() << " bytes\n"
              << "  - GCM IV (Nonce)    : " << package.iv.size() << " bytes\n"
              << "  - GCM Auth Tag      : " << package.tag.size() << " bytes\n"
              << "  - Ciphertext        : " << package.ciphertext.size() << " bytes\n";
}

void handle_decrypt_message() {
    const std::string in_path =
        prompt_with_default("Encrypted package path", DEFAULT_PACKAGE_PATH);
    const std::string priv_path =
        prompt_with_default("Recipient private key path", DEFAULT_PRIVATE_KEY_PATH);

    std::string plaintext;
    std::string error;
    hybrid_crypto::ReplayProtectionStore replay_store(DEFAULT_REPLAY_CACHE_PATH);
    if (!replay_store.load(error)) {
        std::cerr << "[ERROR] Failed to initialize replay protection store: " << error << "\n";
        return;
    }

    if (!hybrid_crypto::hybrid_decrypt_from_file_protected(
            in_path, priv_path, replay_store, plaintext, error)) {
        std::cerr << "[ERROR] Decryption/authentication failed: " << error << "\n";
        return;
    }

    std::cout << "[SUCCESS] Authentication & replay protection verified; message decrypted.\n"
              << "------------------------------------------\n"
              << "Recovered Plaintext:\n"
              << plaintext << "\n"
              << "------------------------------------------\n";
    hybrid_crypto::secure_zero(plaintext);
}

void handle_run_tests() {
    std::cout << "\nRunning automated cryptographic test suite...\n";
    const int failures = hybrid_crypto::run_all_crypto_tests();
    if (failures == 0) {
        std::cout << "\nAll cryptographic tests PASSED.\n";
    } else {
        std::cout << "\nCryptographic test suite completed with " << failures
                  << " failure(s).\n";
    }
}

}  // namespace

int main() {
    while (true) {
        print_banner();
        std::string line;
        if (!std::getline(std::cin, line)) {
            std::cout << "\nInput stream closed. Exiting.\n";
            break;
        }

        if (line == "1") {
            handle_generate_keys();
        } else if (line == "2") {
            handle_encrypt_message();
        } else if (line == "3") {
            handle_decrypt_message();
        } else if (line == "4") {
            handle_run_tests();
        } else if (line == "5") {
            std::cout << "Exiting Hybrid Cryptographic Secure Messaging System.\n";
            break;
        } else {
            std::cout << "[WARNING] Invalid choice '" << line
                      << "'. Please enter a number from 1 to 5.\n";
        }
    }
    return 0;
}
