#include <gtest/gtest.h>
#include "mlkem.hpp"

TEST(MlkemTest, KeyGenEncapsDecaps) {
    mlkem::ML_KEM_KeyPair<768> kp;
    mlkem::ml_kem_keygen(kp);
    
    uint8_t ss_enc[32];
    mlkem::ML_KEM_Ciphertext<768> ct;
    mlkem::ml_kem_encaps(ss_enc, ct, kp.ek);
    
    uint8_t ss_dec[32];
    mlkem::ml_kem_decaps(ss_dec, kp, ct);
    
    for (int i = 0; i < 32; i++) {
        EXPECT_EQ(ss_enc[i], ss_dec[i]);
    }
}

TEST(MlkemTest, ImplicitRejectionOnTamper) {
    mlkem::ML_KEM_KeyPair<768> kp;
    mlkem::ml_kem_keygen(kp);
    
    uint8_t ss_enc[32];
    mlkem::ML_KEM_Ciphertext<768> ct;
    mlkem::ml_kem_encaps(ss_enc, ct, kp.ek);
    
    // Tamper with the ciphertext slightly
    ct.u[0] ^= 0x01;
    
    uint8_t ss_dec[32];
    mlkem::ml_kem_decaps(ss_dec, kp, ct);
    
    bool match = true;
    for (int i = 0; i < 32; i++) {
        if (ss_enc[i] != ss_dec[i]) match = false;
    }
    
    // The decapsulated secret must differ from the original
    EXPECT_FALSE(match);
}
