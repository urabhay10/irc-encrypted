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
    constexpr size_t EK_LEN = 3 * 256 * 12 / 8 + 32;  // K=3, N=256, 12-bit + rho

    std::cout << "[Sender] Paste receiver's public key hex and press Enter:\n";
    std::string ek_hex;
    std::cin >> ek_hex;

    uint8_t ek[EK_LEN];
    if (!from_hex(ek_hex, ek, EK_LEN)) {
        std::cerr << "[Error] Public key hex has wrong length (expected "
                  << EK_LEN * 2 << " chars).\n";
        return 1;
    }

    std::cout << "[Sender] Encapsulating shared secret...\n";
    uint8_t ss[32];
    ML_KEM_Ciphertext<768> ct;
    ml_kem_encaps(ss, ct, ek);

    std::cout << "[Sender] Shared Secret (hex): " << to_hex(ss, 32) << "\n";

    constexpr size_t CT_U_LEN = 3 * 256 * 10 / 8;
    constexpr size_t CT_V_LEN = 256 * 4 / 8;

    uint8_t ct_bytes[CT_U_LEN + CT_V_LEN];
    memcpy(ct_bytes,          ct.u, CT_U_LEN);
    memcpy(ct_bytes + CT_U_LEN, ct.v, CT_V_LEN);

    std::cout << "[Sender] Encapsulated Key (hex, send this to receiver):\n";
    std::cout << to_hex(ct_bytes, sizeof(ct_bytes)) << "\n";

    return 0;
}
