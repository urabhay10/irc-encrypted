#include <cstdio>
#include <cstring>
#include <string>
#include <iostream>
#include <iomanip>
#include <sstream>
#include "mlkem.hpp"

using namespace mlkem;

static std::string to_hex(const uint8_t *data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)data[i];
    return oss.str();
}

static bool from_hex(const std::string &hex, uint8_t *out, size_t expected) {
    if (hex.size() != expected * 2) return false;
    for (size_t i = 0; i < expected; ++i) {
        out[i] = static_cast<uint8_t>(std::stoul(hex.substr(i * 2, 2), nullptr, 16));
    }
    return true;
}

int main() {
    std::cout << "[ML-KEM] Key Generation complete.\n";

    ML_KEM_KeyPair<768> kp;
    ml_kem_keygen(kp);

    std::cout << "[ML-KEM] Public Key (hex): " << to_hex(kp.ek, sizeof(kp.ek)).substr(0, 16) << "...\n";
    std::cout << "[Receiver] Share this public key with sender:\n";
    std::cout << to_hex(kp.ek, sizeof(kp.ek)) << "\n";
    std::cout << "[Receiver] Waiting for ciphertext (paste hex + Enter):\n";

    std::string ct_hex;
    std::cin >> ct_hex;

    constexpr size_t CT_U_LEN = 3 * 256 * 10 / 8;  // K=3, DU=10, N=256
    constexpr size_t CT_V_LEN = 256 * 4 / 8;        // DV=4, N=256
    constexpr size_t CT_LEN   = CT_U_LEN + CT_V_LEN;

    ML_KEM_Ciphertext<768> ct;
    uint8_t ct_bytes[CT_LEN];
    if (!from_hex(ct_hex, ct_bytes, CT_LEN)) {
        std::cerr << "[Error] Ciphertext hex has wrong length.\n";
        return 1;
    }
    memcpy(ct.u, ct_bytes,          CT_U_LEN);
    memcpy(ct.v, ct_bytes + CT_U_LEN, CT_V_LEN);

    std::cout << "[Receiver] Decapsulating shared secret...\n";
    uint8_t ss[32];
    ml_kem_decaps(ss, kp, ct);

    std::cout << "[Session] Shared Secret derived successfully.\n";
    std::cout << "[Session] Shared Secret (hex): " << to_hex(ss, 32) << "\n";

    return 0;
}
