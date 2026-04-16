#include <gtest/gtest.h>
#include "ntt.hpp"
#include <cstring>

TEST(NttTest, ForwardInverseRoundTrip) {
    int16_t f[256];
    for (int i = 0; i < 256; i++) f[i] = i % 3329;
    
    int16_t original[256];
    memcpy(original, f, sizeof(f));
    
    mlkem::ntt(f);
    mlkem::ntt_inv(f);
    
    for (int i = 0; i < 256; i++) {
        EXPECT_EQ(original[i], f[i]);
    }
}
