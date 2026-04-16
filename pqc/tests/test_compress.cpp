#include <gtest/gtest.h>
#include "compress.hpp"

TEST(CompressTest, CompressDecompressU) {
    int d = 10;
    for (int x = 0; x < 3329; x += 100) {
        int32_t c = mlkem::compress_d(x, d);
        int32_t dc = mlkem::decompress_d(c, d);
        int32_t diff = std::abs(x - dc);
        if (diff > 3329 / 2) diff = 3329 - diff;
        EXPECT_LT(diff, 5);
    }
}

TEST(CompressTest, CompressDecompressV) {
    int d = 4;
    for (int x = 0; x < 3329; x += 100) {
        int32_t c = mlkem::compress_d(x, d);
        int32_t dc = mlkem::decompress_d(c, d);
        int32_t diff = std::abs(x - dc);
        if (diff > 3329 / 2) diff = 3329 - diff;
        EXPECT_LT(diff, 200);   // Modulo q, the max error for d=4 should be round(q/2^(d+1)) ~ 3329/32 ~ 104.
    }
}
