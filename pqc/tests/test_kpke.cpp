#include <gtest/gtest.h>
#include "kpke.hpp"
#include <cstring>

TEST(KpkeTest, EncryptDecryptRoundTrip) {
    mlkem::K_PKE_Key<768> key;
    uint8_t d[32];
    memset(d, 0x42, 32);
    
    mlkem::k_pke_keygen(key, d);
    
    uint8_t m[32];
    memset(m, 0xAB, 32);
    
    uint8_t r[32];
    memset(r, 0xCD, 32);
    
    mlkem::K_PKE_Ciphertext<768> ct;
    mlkem::k_pke_encrypt(ct, key, m, r);
    
    uint8_t m_dec[32];
    memset(m_dec, 0, 32);
    mlkem::k_pke_decrypt(m_dec, key, ct);
    
    for (int i = 0; i < 32; i++) {
        EXPECT_EQ(m[i], m_dec[i]);
    }
}
