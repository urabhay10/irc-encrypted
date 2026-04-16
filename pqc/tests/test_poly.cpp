#include <gtest/gtest.h>
#include "poly.hpp"
#include "field.hpp"

TEST(PolyTest, AddSub) {
    mlkem::Poly a, b, r;
    for (int i = 0; i < 256; i++) {
        a.coeffs[i] = i;
        b.coeffs[i] = 256 - i;
    }
    
    mlkem::poly_add(r, a, b);
    for (int i = 0; i < 256; i++) {
        EXPECT_EQ(r.coeffs[i], mlkem::mod_add(a.coeffs[i], b.coeffs[i]));
    }
    
    mlkem::poly_sub(r, a, b);
    for (int i = 0; i < 256; i++) {
        EXPECT_EQ(r.coeffs[i], mlkem::mod_sub(a.coeffs[i], b.coeffs[i]));
    }
}

TEST(PolyTest, NttRoundTrip) {
    mlkem::Poly a;
    for (int i = 0; i < 256; i++) a.coeffs[i] = i % 3329;
    
    mlkem::Poly original = a;
    mlkem::poly_to_ntt(a);
    mlkem::poly_from_ntt(a);
    
    for (int i = 0; i < 256; i++) {
        EXPECT_EQ(original.coeffs[i], a.coeffs[i]);
    }
}
