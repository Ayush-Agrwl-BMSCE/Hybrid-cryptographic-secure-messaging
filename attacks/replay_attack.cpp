#include "attacks.h"

#include <chrono>
#include <cstdint>
#include <sstream>
#include <string>
#include <vector>

namespace hybrid_crypto {

AttackResult run_replay_attack(EVP_PKEY* rsa_keypair) {
    const auto start = std::chrono::steady_clock::now();

    AttackResult result;
    result.name = "Attack 5: Valid HCM1 Package Replay Attack";
    result.table_exploit = "Replayed HCM1 accepted 2/2 times";
    result.table_mitigation = "GAP (needs Week 10 nonce/timestamp)";
    result.table_exploit = "Replayed HCM1 accepted 2/2 times";
    result.table_mitigation = "GAP IDENTIFIED (needs Week 10 nonce/sig)";

    if (!rsa_keypair) {
        result.vulnerable_outcome = "Missing RSA-4096 keypair.";
        result.hybrid_mitigation = "Unable to run replay demonstration without keypair.";
        result.passed = false;
        return result;
    }

    const std::string original_msg =
        "TRANSFER: pay $500.00 to Account #9012 (Authorization Token #1).";
    HybridMessagePackage pkg;
    std::string err;

    if (!hybrid_encrypt_message(original_msg, rsa_keypair, pkg, err)) {
        result.vulnerable_outcome = "Failed to encrypt message: " + err;
        result.passed = false;
        return result;
    }

    std::vector<uint8_t> captured_wire_bytes;
    if (!serialize_package(pkg, captured_wire_bytes, err)) {
        result.vulnerable_outcome = "Failed to serialize HCM1 package: " + err;
        result.passed = false;
        return result;
    }

    // Delivery #1: Legitimate recipient processes captured HCM1 wire stream
    HybridMessagePackage rx_pkg_1;
    std::string plaintext_1;
    const bool first_ok =
        deserialize_package(captured_wire_bytes, rx_pkg_1, err) &&
        hybrid_decrypt_message(rx_pkg_1, rsa_keypair, plaintext_1, err) &&
        (plaintext_1 == original_msg);

    // Delivery #2: Attacker replays the exact captured HCM1 byte stream unchanged
    HybridMessagePackage rx_pkg_2;
    std::string plaintext_2;
    const bool replay_ok =
        deserialize_package(captured_wire_bytes, rx_pkg_2, err) &&
        hybrid_decrypt_message(rx_pkg_2, rsa_keypair, plaintext_2, err) &&
        (plaintext_2 == original_msg);

    secure_zero(plaintext_1);
    secure_zero(plaintext_2);

    const auto end = std::chrono::steady_clock::now();
    result.duration_ms =
        std::chrono::duration<double, std::milli>(end - start).count();

    std::ostringstream vuln;
    vuln << "Captured valid " << captured_wire_bytes.size()
         << "-byte HCM1 stream and replayed it unchanged: delivery #1 "
         << (first_ok ? "SUCCEEDED" : "FAILED")
         << ", replay #2 " << (replay_ok ? "SUCCEEDED" : "FAILED")
         << " (identical plaintext accepted twice).";
    result.vulnerable_outcome = vuln.str();

    result.hybrid_mitigation =
        "EXPECTED ARCHITECTURAL GAP: Authenticated encryption (AES-256-GCM + RSA-OAEP) "
        "verifies integrity/confidentiality per packet, not freshness; Week 10 will add "
        "timestamps/monotonic sequence nonces (or RSA-PSS signatures) to reject replays.";

    result.passed = first_ok && replay_ok;
    return result;
}

}  // namespace hybrid_crypto
