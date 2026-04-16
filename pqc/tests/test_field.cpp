#include <gtest/gtest.h>
#include "field.hpp"

TEST(FieldTest, ModReduce) {
    EXPECT_EQ(mlkem::mod_reduce(3329), 0);
    EXPECT_EQ(mlkem::mod_reduce(3330), 1);
    EXPECT_EQ(mlkem::mod_reduce(-1), 3328);
}

TEST(FieldTest, ModAdd) {
    EXPECT_EQ(mlkem::mod_add(1, 2), 3);
    EXPECT_EQ(mlkem::mod_add(3328, 1), 0);   // 3328+1 = 3329 ≡ 0
    EXPECT_EQ(mlkem::mod_add(3328, 2), 1);
}

TEST(FieldTest, ModSub) {
    EXPECT_EQ(mlkem::mod_sub(3, 2), 1);
    EXPECT_EQ(mlkem::mod_sub(1, 2), 3328);
}

TEST(FieldTest, ModMul) {
    EXPECT_EQ(mlkem::mod_mul(2, 3), 6);
    EXPECT_EQ(mlkem::mod_mul(100, 100), (10000) % 3329);
}

TEST(FieldTest, MontgomeryRoundTrip) {
    int16_t a = 1234;
    int16_t mont = mlkem::to_mont(a);
    int16_t back = mlkem::from_mont(mont);
    EXPECT_EQ(a, back);
}
