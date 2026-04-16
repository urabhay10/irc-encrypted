#include <gtest/gtest.h>
#include "serialize.hpp"

TEST(SerializeTest, EncodeDecode12Bit) {
    mlkem::Poly a, b;
    for (int i = 0; i < 256; i++) a.coeffs[i] = i % 3329;
    
    uint8_t buf[256 * 12 / 8];
    mlkem::poly_byte_encode(buf, a, 12);
    mlkem::poly_byte_decode(b, buf, 12);
    
    for (int i = 0; i < 256; i++) {
        EXPECT_EQ(a.coeffs[i] & 0xFFF, b.coeffs[i]);
    }
}
