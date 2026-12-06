#include "attacks.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct SummaryRow {
    std::string vector;
    std::string exploit;
    std::string mitigation;
    std::string time_ms;
};

void print_attack_result(const hybrid_crypto::AttackResult& res) {
    std::cout << (res.passed ? "[PASS] " : "[FAIL] ") << res.name
              << " (" << std::fixed << std::setprecision(2) << res.duration_ms << " ms)\n"
              << "       Vulnerable Outcome : " << res.vulnerable_outcome << "\n"
              << "       Hybrid Mitigation  : " << res.hybrid_mitigation << "\n\n";
}

std::string pad_right(const std::string& text, std::size_t width) {
    if (text.size() >= width) return text;
    return text + std::string(width - text.size(), ' ');
}

std::string pad_left(const std::string& text, std::size_t width) {
    if (text.size() >= width) return text;
    return std::string(width - text.size(), ' ') + text;
}

void print_summary_table(const std::vector<hybrid_crypto::AttackResult>& results) {
    const std::string h_vec = "Attack Vector";
    const std::string h_exp = "Exploit Result (Vulnerable Model)";
    const std::string h_mit = "Mitigation Status (Our Hybrid System)";
    const std::string h_tim = "Time (ms)";

    const std::vector<std::string> short_names = {
        "1. RSA Factorization (Rho/Fermat)",
        "2. MITM 1-Bit Tampering",
        "3. AES-GCM Nonce/IV Reuse",
        "4. RSA Multiplicative Malleability",
        "5. Valid HCM1 Replay Attack"
    };

    std::vector<SummaryRow> rows;
    rows.reserve(results.size());

    std::size_t w_vec = h_vec.size();
    std::size_t w_exp = h_exp.size();
    std::size_t w_mit = h_mit.size();
    std::size_t w_tim = h_tim.size();

    for (std::size_t i = 0; i < results.size(); ++i) {
        std::ostringstream t_oss;
        t_oss << std::fixed << std::setprecision(2) << results[i].duration_ms;

        SummaryRow row;
        row.vector = (i < short_names.size()) ? short_names[i] : results[i].name;
        row.exploit = results[i].table_exploit;
        row.mitigation = results[i].passed ? results[i].table_mitigation : "FAILED CHECK";
        row.time_ms = t_oss.str();

        w_vec = std::max(w_vec, row.vector.size());
        w_exp = std::max(w_exp, row.exploit.size());
        w_mit = std::max(w_mit, row.mitigation.size());
        w_tim = std::max(w_tim, row.time_ms.size());

        rows.push_back(std::move(row));
    }

    auto print_border = [&]() {
        std::cout << "+-" << std::string(w_vec, '-')
                  << "-+-" << std::string(w_exp, '-')
                  << "-+-" << std::string(w_mit, '-')
                  << "-+-" << std::string(w_tim, '-') << "-+\n";
    };

    print_border();
    std::cout << "| " << pad_right(h_vec, w_vec)
              << " | " << pad_right(h_exp, w_exp)
              << " | " << pad_right(h_mit, w_mit)
              << " | " << pad_left(h_tim, w_tim) << " |\n";
    print_border();

    for (const auto& row : rows) {
        std::cout << "| " << pad_right(row.vector, w_vec)
                  << " | " << pad_right(row.exploit, w_exp)
                  << " | " << pad_right(row.mitigation, w_mit)
                  << " | " << pad_left(row.time_ms, w_tim) << " |\n";
    }
    print_border();
    std::cout << "\n";
}

}  // namespace

int main() {
    std::cout << "==========================================\n"
              << " HYBRID CRYPTOGRAPHY ATTACK SIMULATION SUITE\n"
              << "==========================================\n\n";

    std::string err;
    hybrid_crypto::EvpPkeyPtr shared_rsa_4096;
    if (!hybrid_crypto::generate_rsa_keypair_memory(shared_rsa_4096, err)) {
        std::cerr << "[FATAL] Failed to generate shared RSA-4096 keypair: " << err << "\n";
        return 1;
    }

    std::vector<hybrid_crypto::AttackResult> results;
    results.push_back(hybrid_crypto::run_rsa_factorization_attack());
    results.push_back(hybrid_crypto::run_mitm_tamper_attack(shared_rsa_4096.get()));
    results.push_back(hybrid_crypto::run_gcm_nonce_reuse_attack(shared_rsa_4096.get()));
    results.push_back(hybrid_crypto::run_rsa_malleability_attack(shared_rsa_4096.get()));
    results.push_back(hybrid_crypto::run_replay_attack(shared_rsa_4096.get()));

    int passed = 0;
    int failed = 0;
    for (const auto& res : results) {
        print_attack_result(res);
        if (res.passed) {
            ++passed;
        } else {
            ++failed;
        }
    }

    print_summary_table(results);

    std::cout << "Attack Suite Summary: " << passed << " passed, "
              << failed << " failed (total " << results.size() << ")\n";
    return (failed == 0) ? 0 : 1;
}
