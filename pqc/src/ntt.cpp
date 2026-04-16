#include "ntt.hpp"
#include "field.hpp"

namespace mlkem {

// Powers of zeta = 17 in bit-reversed order, in Montgomery form (as used by Kyber)
const int16_t zetas[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    int16_t z = zeta < 0 ? static_cast<int16_t>(zeta + Q) : zeta;
    // z is in Montgomery form. a and b are in normal form.
    // r = a * b in Z_q[X]/(X^2 - zeta)
    // r[0] = a[0]*b[0] + zeta*a[1]*b[1]
    // r[1] = a[0]*b[1] + a[1]*b[0]
    int16_t a1b1 = mod_mul(a[1], b[1]);
    int16_t a1b1_zeta = mont_mul(a1b1, z);
    r[0] = mod_add(mod_mul(a[0], b[0]), a1b1_zeta);
    r[1] = mod_add(mod_mul(a[0], b[1]), mod_mul(a[1], b[0]));
}

void ntt(int16_t f[N]) {
    unsigned int k = 1;
    for (unsigned int len = 128; len >= 2; len >>= 1) {
        for (unsigned int start = 0; start < N; start += 2 * len) {
            int16_t zeta = zetas[k++];
            int16_t z = zeta < 0 ? static_cast<int16_t>(zeta + Q) : zeta;
            for (unsigned int j = start; j < start + len; j++) {
                int16_t t = mont_mul(z, f[j + len]);
                f[j + len] = mod_sub(f[j], t);
                f[j] = mod_add(f[j], t);
            }
        }
    }
}

void ntt_inv(int16_t f[N]) {
    unsigned int k = 127;
    for (unsigned int len = 2; len <= 128; len <<= 1) {
        for (unsigned int start = 0; start < N; start += 2 * len) {
            int16_t zeta = zetas[k--];
            int16_t z = zeta < 0 ? static_cast<int16_t>(zeta + Q) : zeta;
            for (unsigned int j = start; j < start + len; j++) {
                int16_t t = f[j];
                f[j] = mod_add(t, f[j + len]);
                f[j + len] = mont_mul(z, mod_sub(f[j + len], t));
            }
        }
    }
    int16_t finv = 3303; // 128^-1 mod 3329 = 3303
    for (unsigned int i = 0; i < N; i++) {
        f[i] = mod_mul(f[i], finv);
    }
}

} // namespace mlkem
