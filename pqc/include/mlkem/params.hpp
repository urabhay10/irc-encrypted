#pragma once

#include <cstdint>

namespace mlkem {

static constexpr int N = 256;
static constexpr int Q = 3329;

template<int SecurityLevel>
struct Params;

template<>
struct Params<512> {
    static constexpr int k = 2;
    static constexpr int eta1 = 3;
    static constexpr int eta2 = 2;
    static constexpr int du = 10;
    static constexpr int dv = 4;
};

template<>
struct Params<768> {
    static constexpr int k = 3;
    static constexpr int eta1 = 2;
    static constexpr int eta2 = 2;
    static constexpr int du = 10;
    static constexpr int dv = 4;
};

template<>
struct Params<1024> {
    static constexpr int k = 4;
    static constexpr int eta1 = 2;
    static constexpr int eta2 = 2;
    static constexpr int du = 11;
    static constexpr int dv = 5;
};

} // namespace mlkem
