#pragma once

#include <cstdint>
#include "poly.hpp"
#include "params.hpp"

namespace mlkem {

void cbd_eta(Poly &r, const uint8_t *buf, int eta);

template<int Eta>
void cbd(Poly &r, const uint8_t *buf) {
    cbd_eta(r, buf, Eta);
}

} // namespace mlkem
