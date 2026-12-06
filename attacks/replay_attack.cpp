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
    result.name = "Attack 5: Valid Package Replay Attack vs. Week 10 Anti-Replay";
    result.table_exploit = "Stateless AEAD accepted replay 2/2";
    result.table_mitigation = "MITIGATED (v2 ID+AAD & replay store)";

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
        result.vulnerable_outcome = "Failed to serialize package: " + err;
        result.passed = false;
        return result;
    }

    // Part A: Demonstrate stateless vulnerability when ReplayProtectionStore is NOT used
    HybridMessagePackage stateless_rx1;
    HybridMessagePackage stateless_rx2;
    std::string stateless_pt1;
    std::string stateless_pt2;
    const bool stateless_first_ok =
        deserialize_package(captured_wire_bytes, stateless_rx1, err) &&
        hybrid_decrypt_message(stateless_rx1, rsa_keypair, stateless_pt1, err) &&
        (stateless_pt1 == original_msg);
    const bool stateless_replay_ok =
        deserialize_package(captured_wire_bytes, stateless_rx2, err) &&
        hybrid_decrypt_message(stateless_rx2, rsa_keypair, stateless_pt2, err) &&
        (stateless_pt2 == original_msg);

    // Part B: Verify Week 10 ReplayProtectionStore + authenticated v2 message_id AAD
    ReplayProtectionStore replay_store;
    HybridMessagePackage prot_rx1;
    HybridMessagePackage prot_rx2;
    std::string prot_pt1;
    std::string prot_pt2 = "UNVERIFIED_SENTINEL";
    std::string prot_err;

    const bool prot_first_ok =
        deserialize_package(captured_wire_bytes, prot_rx1, err) &&
        hybrid_decrypt_message_protected(prot_rx1, rsa_keypair, replay_store, prot_pt1, err) &&
        (prot_pt1 == original_msg);

    const bool prot_replay_rejected =
        deserialize_package(captured_wire_bytes, prot_rx2, err) &&
        !hybrid_decrypt_message_protected(prot_rx2, rsa_keypair, replay_store, prot_pt2, prot_err) &&
        prot_pt2.empty();

    // Part C: Attacker mutates message_id in captured wire bytes to evade replay cache ->
    // AES-256-GCM AAD authentication must reject the forged header.
    bool forged_header_rejected = false;
    if (!prot_rx2.message_id.empty()) {
        HybridMessagePackage forged = prot_rx2;
        forged.message_id[0] ^= 0x01u;
        std::string forged_pt = "UNVERIFIED_SENTINEL";
        std::string forged_err;
        forged_header_rejected =
            !hybrid_decrypt_message_protected(forged, rsa_keypair, replay_store, forged_pt, forged_err) &&
            forged_pt.empty();
    }

    secure_zero(stateless_pt1);
    secure_zero(stateless_pt2);
    secure_zero(prot_pt1);

    const auto end = std::chrono::steady_clock::now();
    result.duration_ms =
        std::chrono::duration<double, std::milli>(end - start).count();

    std::ostringstream vuln;
    vuln << "Without replay state, captured " << captured_wire_bytes.size()
         << "-byte stream replayed unchanged: delivery #1 "
         << (stateless_first_ok ? "SUCCEEDED" : "FAILED")
         << ", replay #2 " << (stateless_replay_ok ? "SUCCEEDED" : "FAILED") << ".";
    result.vulnerable_outcome = vuln.str();

    std::ostringstream mit;
    mit << "Week 10 ReplayProtectionStore + v2 authenticated 128-bit message_id AAD: "
        << "delivery #1=" << (prot_first_ok ? "ACCEPTED" : "REJECTED")
        << ", replay #2=" << (prot_replay_rejected ? "REJECTED" : "ACCEPTED")
        << ", forged message_id header=" << (forged_header_rejected ? "REJECTED" : "ACCEPTED") << ".";
    result.hybrid_mitigation = mit.str();

    result.passed = stateless_first_ok && stateless_replay_ok &&
                    prot_first_ok && prot_replay_rejected && forged_header_rejected;
    return result;
}

}  // namespace hybrid_crypto
