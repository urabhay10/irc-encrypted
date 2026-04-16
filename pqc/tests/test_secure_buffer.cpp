/**
 * test_secure_buffer.cpp — Unit tests for SecureBuffer<N>
 *
 * Verifies:
 *  - Zero-initialisation on construction
 *  - Read/write through data() and operator[]
 *  - Move semantics (source is nulled; no double-free)
 *  - Explicit zeroize() wipes all bytes
 *  - Non-copyability (compile-time, via static_assert)
 */
#include <gtest/gtest.h>
#include <cstring>
#include "secure_buffer.hpp"

using mlkem::SecureBuffer;
using mlkem::secure_zero;

// ---- Compile-time non-copyability checks ----
static_assert(!std::is_copy_constructible_v<SecureBuffer<32>>,
              "SecureBuffer must not be copy-constructible");
static_assert(!std::is_copy_assignable_v<SecureBuffer<32>>,
              "SecureBuffer must not be copy-assignable");

// ---- Runtime tests ----

TEST(SecureBufferTest, ZeroInitialised) {
    SecureBuffer<64> buf;
    for (size_t i = 0; i < buf.size(); ++i)
        EXPECT_EQ(0, buf[i]) << "byte " << i << " not zero on construction";
}

TEST(SecureBufferTest, SizeIsCorrect) {
    SecureBuffer<128> buf;
    EXPECT_EQ(128u, buf.size());
}

TEST(SecureBufferTest, ReadWrite) {
    SecureBuffer<32> buf;
    for (size_t i = 0; i < 32; ++i) buf[i] = static_cast<uint8_t>(i);
    for (size_t i = 0; i < 32; ++i)
        EXPECT_EQ(static_cast<uint8_t>(i), buf[i]);
}

TEST(SecureBufferTest, DataPointer) {
    SecureBuffer<16> buf;
    memset(buf.data(), 0xAB, 16);
    for (size_t i = 0; i < 16; ++i)
        EXPECT_EQ(0xAB, buf[i]);
}

TEST(SecureBufferTest, ExplicitZeroize) {
    SecureBuffer<32> buf;
    memset(buf.data(), 0xFF, 32);
    buf.zeroize();
    for (size_t i = 0; i < 32; ++i)
        EXPECT_EQ(0, buf[i]) << "byte " << i << " not zero after zeroize()";
}

TEST(SecureBufferTest, MoveConstruct) {
    SecureBuffer<32> src;
    memset(src.data(), 0x77, 32);

    SecureBuffer<32> dst(std::move(src));
    // dst should now have the data
    for (size_t i = 0; i < 32; ++i)
        EXPECT_EQ(0x77, dst[i]);
    // src.data() is nullptr; accessing it would be UB, but it shouldn't crash on destruct
}

TEST(SecureBufferTest, MoveAssign) {
    SecureBuffer<32> src;
    memset(src.data(), 0x55, 32);

    SecureBuffer<32> dst;
    dst = std::move(src);
    for (size_t i = 0; i < 32; ++i)
        EXPECT_EQ(0x55, dst[i]);
}

TEST(SecureBufferTest, SecureZeroFunction) {
    uint8_t buf[64];
    memset(buf, 0xDE, sizeof(buf));
    secure_zero(buf, sizeof(buf));
    for (size_t i = 0; i < sizeof(buf); ++i)
        EXPECT_EQ(0, buf[i]) << "byte " << i << " not zero after secure_zero";
}
