#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <sstream>

#include "mlkem768.hpp"
#include "aead.hpp"

using namespace mlkem;

static std::string to_hex(const uint8_t *data, size_t len, size_t max_chars = 32) {
    std::ostringstream oss;
    size_t print = std::min(len, max_chars / 2);
    for (size_t i = 0; i < print; ++i)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)data[i];
    if (len > print) oss << "...";
    return oss.str();
}

int main() {
    std::cout << "=== ML-KEM-768 Secure Messaging Demo (FIPS 203) ===\n\n";

    std::string sender_name, receiver_name;
    std::cout << "Who is the sender? ";   std::getline(std::cin, sender_name);
    std::cout << "Who is the receiver? "; std::getline(std::cin, receiver_name);
    std::cout << "\n";

    // ---- 1. Bob generates keypair ----
    std::cout << "[ML-KEM] Key Generation complete.\n";
    auto kp = MLKEM768::generate();
    std::cout << "[ML-KEM] Public Key (hex): "
              << to_hex(kp.pk.bytes, PublicKey::SIZE) << "\n";
    std::cout << "[" << receiver_name << "] Publishes public key.\n\n";

    // ---- 2. Alice encapsulates ----
    std::cout << "[Sender] Encapsulating shared secret...\n";
    auto [sender_secret, ct] = MLKEM768::encapsulate(kp.pk);
    std::cout << "[ML-KEM] Public Key (hex): "
              << to_hex(kp.pk.bytes, PublicKey::SIZE) << "\n";
    std::cout << "[Sender] Encapsulated Key (hex): "
              << to_hex(ct.bytes, Ciphertext::SIZE) << "\n\n";

    // ---- 3. Sender derives session key ----
    auto sender_key = hkdf_sha256(sender_secret.data(), Secret::SIZE,
                                   "mlkem-aes256gcm-session-v1");

    // ---- 4. Alice encrypts ----
    std::string message;
    std::cout << sender_name << ", enter message to send to " << receiver_name << ":\n> ";
    std::getline(std::cin, message);
    std::cout << "\n";

    std::cout << "[AEAD] Encrypting message: \"" << message << "\"\n";
    auto enc = aes256gcm_encrypt(sender_key,
                                  reinterpret_cast<const uint8_t*>(message.data()),
                                  message.size());
    std::cout << "[AEAD] Ciphertext (hex):   " << to_hex(enc.ciphertext.data(), enc.ciphertext.size()) << "\n";
    std::cout << "[AEAD] Auth Tag (hex):     " << to_hex(enc.tag.data(), enc.tag.size(), 64) << "\n";
    std::cout << "[AEAD] Nonce (hex):        " << to_hex(enc.nonce.data(), enc.nonce.size(), 64) << "\n";
    std::cout << "[" << sender_name << "] Sends ciphertext + KEM encapsulated key.\n\n";

    // ---- 5. Bob decapsulates + decrypts ----
    std::cout << "[Receiver] Decapsulating shared secret...\n";
    auto receiver_secret = MLKEM768::decapsulate(ct, kp.sk);
    std::cout << "[Session] Shared Secret derived successfully.\n";

    // Verify secrets match
    bool match = true;
    for (size_t i = 0; i < Secret::SIZE; ++i)
        if (sender_secret.data()[i] != receiver_secret.data()[i]) { match = false; break; }

    if (!match) {
        std::cerr << "[ERROR] Shared secrets do not match!\n";
        return 1;
    }

    auto receiver_key = hkdf_sha256(receiver_secret.data(), Secret::SIZE,
                                     "mlkem-aes256gcm-session-v1");

    auto plaintext = aes256gcm_decrypt(receiver_key,
                                        enc.ciphertext.data(), enc.ciphertext.size(),
                                        enc.tag, enc.nonce);

    std::string decrypted(reinterpret_cast<char*>(plaintext.data()), plaintext.size());
    std::cout << "[Session] E2E secure channel established.\n\n";

    std::cout << "=== RESULTS ===\n";
    std::cout << receiver_name << " received: \"" << decrypted << "\"\n";
    std::cout << "(Message integrity: VERIFIED by AES-256-GCM authentication)\n";

    if (decrypted != message) {
        std::cerr << "[ERROR] Decrypted message does not match!\n";
        return 1;
    }

    return 0;
}
