// Ed25519 and SHA-512 adapted from solwhitey/solana-vanity-gpu (MIT).
// See metal/THIRD_PARTY_LICENSE for the source revision and notice.
#include <metal_stdlib>
using namespace metal;

// =============================================================================
// Section 1: Type Definitions
// =============================================================================

// Field element: 10 signed 32-bit limbs, radix-2^25.5 (alternating 26/25 bits).
// Limb i occupies ceil/floor bits: limb 0 = 26 bits, limb 1 = 25, limb 2 = 26, ...
// Values are NOT necessarily reduced to [0,p); intermediate results can be negative
// or exceed p. Final reduction happens in fe_tobytes.
struct fe { int v[10]; };

struct ge_p3    { fe X; fe Y; fe Z; fe T; };
struct ge_p1p1  { fe X; fe Y; fe Z; fe T; };
struct ge_precomp { fe yplusx; fe yminusx; fe xy2d; };

// fe_0: h = 0
static void fe_0(thread fe &h) {
    for (int i = 0; i < 10; ++i) h.v[i] = 0;
}

// fe_1: h = 1
static void fe_1(thread fe &h) {
    h.v[0] = 1;
    for (int i = 1; i < 10; ++i) h.v[i] = 0;
}

// fe_copy: h = f
static void fe_copy(thread fe &h, const thread fe &f) {
    for (int i = 0; i < 10; ++i) h.v[i] = f.v[i];
}

// fe_add: h = f + g
static void fe_add(thread fe &h, const thread fe &f, const thread fe &g) {
    for (int i = 0; i < 10; ++i) h.v[i] = f.v[i] + g.v[i];
}

// fe_sub: h = f - g
static void fe_sub(thread fe &h, const thread fe &f, const thread fe &g) {
    for (int i = 0; i < 10; ++i) h.v[i] = f.v[i] - g.v[i];
}

// Uses the identity: 2^255 ≡ 19 (mod p), so products at limbs ≥ 10 fold back.
// The "19*" prefactor on g1_19..g9_19 handles this folding.
static void fe_mul(thread fe &h, const thread fe &f, const thread fe &g) {
    int f0 = f.v[0], f1 = f.v[1], f2 = f.v[2], f3 = f.v[3], f4 = f.v[4];
    int f5 = f.v[5], f6 = f.v[6], f7 = f.v[7], f8 = f.v[8], f9 = f.v[9];
    int g0 = g.v[0], g1 = g.v[1], g2 = g.v[2], g3 = g.v[3], g4 = g.v[4];
    int g5 = g.v[5], g6 = g.v[6], g7 = g.v[7], g8 = g.v[8], g9 = g.v[9];

    int g1_19 = 19 * g1;
    int g2_19 = 19 * g2;
    int g3_19 = 19 * g3;
    int g4_19 = 19 * g4;
    int g5_19 = 19 * g5;
    int g6_19 = 19 * g6;
    int g7_19 = 19 * g7;
    int g8_19 = 19 * g8;
    int g9_19 = 19 * g9;

    // Double odd-indexed f's for cross terms (ref10 optimization)
    int f1_2 = 2 * f1;
    int f3_2 = 2 * f3;
    int f5_2 = 2 * f5;
    int f7_2 = 2 * f7;
    int f9_2 = 2 * f9;

    long h0 = (long)f0*g0     + (long)f1_2*g9_19 + (long)f2*g8_19   + (long)f3_2*g7_19 + (long)f4*g6_19   + (long)f5_2*g5_19 + (long)f6*g4_19   + (long)f7_2*g3_19 + (long)f8*g2_19   + (long)f9_2*g1_19;
    long h1 = (long)f0*g1     + (long)f1*g0      + (long)f2*g9_19   + (long)f3*g8_19   + (long)f4*g7_19   + (long)f5*g6_19   + (long)f6*g5_19   + (long)f7*g4_19   + (long)f8*g3_19   + (long)f9*g2_19;
    long h2 = (long)f0*g2     + (long)f1_2*g1    + (long)f2*g0      + (long)f3_2*g9_19 + (long)f4*g8_19   + (long)f5_2*g7_19 + (long)f6*g6_19   + (long)f7_2*g5_19 + (long)f8*g4_19   + (long)f9_2*g3_19;
    long h3 = (long)f0*g3     + (long)f1*g2      + (long)f2*g1      + (long)f3*g0      + (long)f4*g9_19   + (long)f5*g8_19   + (long)f6*g7_19   + (long)f7*g6_19   + (long)f8*g5_19   + (long)f9*g4_19;
    long h4 = (long)f0*g4     + (long)f1_2*g3    + (long)f2*g2      + (long)f3_2*g1    + (long)f4*g0      + (long)f5_2*g9_19 + (long)f6*g8_19   + (long)f7_2*g7_19 + (long)f8*g6_19   + (long)f9_2*g5_19;
    long h5 = (long)f0*g5     + (long)f1*g4      + (long)f2*g3      + (long)f3*g2      + (long)f4*g1      + (long)f5*g0      + (long)f6*g9_19   + (long)f7*g8_19   + (long)f8*g7_19   + (long)f9*g6_19;
    long h6 = (long)f0*g6     + (long)f1_2*g5    + (long)f2*g4      + (long)f3_2*g3    + (long)f4*g2      + (long)f5_2*g1    + (long)f6*g0      + (long)f7_2*g9_19 + (long)f8*g8_19   + (long)f9_2*g7_19;
    long h7 = (long)f0*g7     + (long)f1*g6      + (long)f2*g5      + (long)f3*g4      + (long)f4*g3      + (long)f5*g2      + (long)f6*g1      + (long)f7*g0      + (long)f8*g9_19   + (long)f9*g8_19;
    long h8 = (long)f0*g8     + (long)f1_2*g7    + (long)f2*g6      + (long)f3_2*g5    + (long)f4*g4      + (long)f5_2*g3    + (long)f6*g2      + (long)f7_2*g1    + (long)f8*g0      + (long)f9_2*g9_19;
    long h9 = (long)f0*g9     + (long)f1*g8      + (long)f2*g7      + (long)f3*g6      + (long)f4*g5      + (long)f5*g4      + (long)f6*g3      + (long)f7*g2      + (long)f8*g1      + (long)f9*g0;

    // Carry chain: reduce each limb to its natural width (26 or 25 bits)
    long carry;
    carry = (h0 + (1L << 25)) >> 26; h1 += carry; h0 -= carry << 26;
    carry = (h4 + (1L << 25)) >> 26; h5 += carry; h4 -= carry << 26;
    carry = (h1 + (1L << 24)) >> 25; h2 += carry; h1 -= carry << 25;
    carry = (h5 + (1L << 24)) >> 25; h6 += carry; h5 -= carry << 25;
    carry = (h2 + (1L << 25)) >> 26; h3 += carry; h2 -= carry << 26;
    carry = (h6 + (1L << 25)) >> 26; h7 += carry; h6 -= carry << 26;
    carry = (h3 + (1L << 24)) >> 25; h4 += carry; h3 -= carry << 25;
    carry = (h7 + (1L << 24)) >> 25; h8 += carry; h7 -= carry << 25;
    carry = (h4 + (1L << 25)) >> 26; h5 += carry; h4 -= carry << 26;
    carry = (h8 + (1L << 25)) >> 26; h9 += carry; h8 -= carry << 26;
    carry = (h9 + (1L << 24)) >> 25; h0 += carry * 19; h9 -= carry << 25;
    carry = (h0 + (1L << 25)) >> 26; h1 += carry; h0 -= carry << 26;

    h.v[0] = (int)h0; h.v[1] = (int)h1; h.v[2] = (int)h2; h.v[3] = (int)h3; h.v[4] = (int)h4;
    h.v[5] = (int)h5; h.v[6] = (int)h6; h.v[7] = (int)h7; h.v[8] = (int)h8; h.v[9] = (int)h9;
}

// fe_sq: h = f^2 (mod p)
// Exploits f[i]*f[j] == f[j]*f[i] to halve cross-product count.
// ref10 uses pre-doubled coefficients; here we follow the same pattern.
static void fe_sq(thread fe &h, const thread fe &f) {
    int f0 = f.v[0], f1 = f.v[1], f2 = f.v[2], f3 = f.v[3], f4 = f.v[4];
    int f5 = f.v[5], f6 = f.v[6], f7 = f.v[7], f8 = f.v[8], f9 = f.v[9];

    int f0_2 = 2 * f0;
    int f1_2 = 2 * f1;
    int f2_2 = 2 * f2;
    int f3_2 = 2 * f3;
    int f4_2 = 2 * f4;
    int f5_2 = 2 * f5;
    int f6_2 = 2 * f6;
    int f7_2 = 2 * f7;
    int f5_38 = 38 * f5;
    int f6_19 = 19 * f6;
    int f7_38 = 38 * f7;
    int f8_19 = 19 * f8;
    int f9_38 = 38 * f9;

    long h0 = (long)f0*f0     + (long)f1_2*f9_38 + (long)f2_2*f8_19 + (long)f3_2*f7_38 + (long)f4_2*f6_19 + (long)f5*f5_38;
    long h1 = (long)f0_2*f1   + (long)f2*f9_38   + (long)f3_2*f8_19 + (long)f4*f7_38   + (long)f5_2*f6_19;
    long h2 = (long)f0_2*f2   + (long)f1_2*f1    + (long)f3_2*f9_38 + (long)f4_2*f8_19 + (long)f5_2*f7_38 + (long)f6*f6_19;
    long h3 = (long)f0_2*f3   + (long)f1_2*f2    + (long)f4*f9_38   + (long)f5_2*f8_19 + (long)f6*f7_38;
    long h4 = (long)f0_2*f4   + (long)f1_2*f3_2  + (long)f2*f2      + (long)f5_2*f9_38 + (long)f6_2*f8_19 + (long)f7*f7_38;
    long h5 = (long)f0_2*f5   + (long)f1_2*f4    + (long)f2_2*f3    + (long)f6*f9_38   + (long)f7_2*f8_19;
    long h6 = (long)f0_2*f6   + (long)f1_2*f5_2  + (long)f2_2*f4   + (long)f3_2*f3    + (long)f7_2*f9_38 + (long)f8*f8_19;
    long h7 = (long)f0_2*f7   + (long)f1_2*f6    + (long)f2_2*f5   + (long)f3_2*f4    + (long)f8*f9_38;
    long h8 = (long)f0_2*f8   + (long)f1_2*f7_2  + (long)f2_2*f6   + (long)f3_2*f5_2  + (long)f4*f4      + (long)f9*f9_38;
    long h9 = (long)f0_2*f9   + (long)f1_2*f8    + (long)f2_2*f7   + (long)f3_2*f6    + (long)f4_2*f5;

    // Same carry chain as fe_mul
    long carry;
    carry = (h0 + (1L << 25)) >> 26; h1 += carry; h0 -= carry << 26;
    carry = (h4 + (1L << 25)) >> 26; h5 += carry; h4 -= carry << 26;
    carry = (h1 + (1L << 24)) >> 25; h2 += carry; h1 -= carry << 25;
    carry = (h5 + (1L << 24)) >> 25; h6 += carry; h5 -= carry << 25;
    carry = (h2 + (1L << 25)) >> 26; h3 += carry; h2 -= carry << 26;
    carry = (h6 + (1L << 25)) >> 26; h7 += carry; h6 -= carry << 26;
    carry = (h3 + (1L << 24)) >> 25; h4 += carry; h3 -= carry << 25;
    carry = (h7 + (1L << 24)) >> 25; h8 += carry; h7 -= carry << 25;
    carry = (h4 + (1L << 25)) >> 26; h5 += carry; h4 -= carry << 26;
    carry = (h8 + (1L << 25)) >> 26; h9 += carry; h8 -= carry << 26;
    carry = (h9 + (1L << 24)) >> 25; h0 += carry * 19; h9 -= carry << 25;
    carry = (h0 + (1L << 25)) >> 26; h1 += carry; h0 -= carry << 26;

    h.v[0] = (int)h0; h.v[1] = (int)h1; h.v[2] = (int)h2; h.v[3] = (int)h3; h.v[4] = (int)h4;
    h.v[5] = (int)h5; h.v[6] = (int)h6; h.v[7] = (int)h7; h.v[8] = (int)h8; h.v[9] = (int)h9;
}

// fe_tobytes: canonicalize and serialize field element to 32 bytes (little-endian)
static void fe_tobytes(thread uchar *s, const thread fe &h) {
    long hh[10];
    for (int i = 0; i < 10; ++i) hh[i] = h.v[i];

    long q = (19 * hh[9] + (1L << 24)) >> 25;
    q = (hh[0] + q) >> 26;
    q = (hh[1] + q) >> 25;
    q = (hh[2] + q) >> 26;
    q = (hh[3] + q) >> 25;
    q = (hh[4] + q) >> 26;
    q = (hh[5] + q) >> 25;
    q = (hh[6] + q) >> 26;
    q = (hh[7] + q) >> 25;
    q = (hh[8] + q) >> 26;
    q = (hh[9] + q) >> 25;

    hh[0] += 19 * q;

    long carry;
    carry = hh[0] >> 26; hh[1] += carry; hh[0] -= carry << 26;
    carry = hh[1] >> 25; hh[2] += carry; hh[1] -= carry << 25;
    carry = hh[2] >> 26; hh[3] += carry; hh[2] -= carry << 26;
    carry = hh[3] >> 25; hh[4] += carry; hh[3] -= carry << 25;
    carry = hh[4] >> 26; hh[5] += carry; hh[4] -= carry << 26;
    carry = hh[5] >> 25; hh[6] += carry; hh[5] -= carry << 25;
    carry = hh[6] >> 26; hh[7] += carry; hh[6] -= carry << 26;
    carry = hh[7] >> 25; hh[8] += carry; hh[7] -= carry << 25;
    carry = hh[8] >> 26; hh[9] += carry; hh[8] -= carry << 26;
    carry = hh[9] >> 25;                  hh[9] -= carry << 25;
    // carry is now 0 after full reduction

    s[0]  = (uchar)(hh[0] >> 0);
    s[1]  = (uchar)(hh[0] >> 8);
    s[2]  = (uchar)(hh[0] >> 16);
    s[3]  = (uchar)((hh[0] >> 24) | (hh[1] << 2));
    s[4]  = (uchar)(hh[1] >> 6);
    s[5]  = (uchar)(hh[1] >> 14);
    s[6]  = (uchar)((hh[1] >> 22) | (hh[2] << 3));
    s[7]  = (uchar)(hh[2] >> 5);
    s[8]  = (uchar)(hh[2] >> 13);
    s[9]  = (uchar)((hh[2] >> 21) | (hh[3] << 5));
    s[10] = (uchar)(hh[3] >> 3);
    s[11] = (uchar)(hh[3] >> 11);
    s[12] = (uchar)((hh[3] >> 19) | (hh[4] << 6));
    s[13] = (uchar)(hh[4] >> 2);
    s[14] = (uchar)(hh[4] >> 10);
    s[15] = (uchar)(hh[4] >> 18);
    s[16] = (uchar)(hh[5] >> 0);
    s[17] = (uchar)(hh[5] >> 8);
    s[18] = (uchar)(hh[5] >> 16);
    s[19] = (uchar)((hh[5] >> 24) | (hh[6] << 1));
    s[20] = (uchar)(hh[6] >> 7);
    s[21] = (uchar)(hh[6] >> 15);
    s[22] = (uchar)((hh[6] >> 23) | (hh[7] << 3));
    s[23] = (uchar)(hh[7] >> 5);
    s[24] = (uchar)(hh[7] >> 13);
    s[25] = (uchar)((hh[7] >> 21) | (hh[8] << 4));
    s[26] = (uchar)(hh[8] >> 4);
    s[27] = (uchar)(hh[8] >> 12);
    s[28] = (uchar)((hh[8] >> 20) | (hh[9] << 6));
    s[29] = (uchar)(hh[9] >> 2);
    s[30] = (uchar)(hh[9] >> 10);
    s[31] = (uchar)(hh[9] >> 18);
}

// fe_invert: out = z^(-1) mod p = z^(p-2) mod p
static void fe_invert(thread fe &out, const thread fe &z) {
    fe t0, t1, t2, t3;
    int i;

    fe_sq(t0, z);           // t0 = z^2
    fe_sq(t1, t0);
    fe_sq(t1, t1);          // t1 = z^8
    fe_mul(t1, z, t1);      // t1 = z^9
    fe_mul(t0, t0, t1);     // t0 = z^11
    fe_sq(t2, t0);          // t2 = z^22
    fe_mul(t1, t1, t2);     // t1 = z^(2^4 - 1)
    fe_sq(t2, t1);
    for (i = 1; i < 5; ++i) { fe_sq(t2, t2); }
    fe_mul(t1, t2, t1);     // t1 = z^(2^9 - 1)
    fe_sq(t2, t1);
    for (i = 1; i < 10; ++i) { fe_sq(t2, t2); }
    fe_mul(t2, t2, t1);     // t2 = z^(2^19 - 1)
    fe_sq(t3, t2);
    for (i = 1; i < 20; ++i) { fe_sq(t3, t3); }
    fe_mul(t2, t3, t2);     // t2 = z^(2^39 - 1)
    fe_sq(t2, t2);
    for (i = 1; i < 10; ++i) { fe_sq(t2, t2); }
    fe_mul(t1, t2, t1);     // t1 = z^(2^49 - 1)
    fe_sq(t2, t1);
    for (i = 1; i < 50; ++i) { fe_sq(t2, t2); }
    fe_mul(t2, t2, t1);     // t2 = z^(2^99 - 1)
    fe_sq(t3, t2);
    for (i = 1; i < 100; ++i) { fe_sq(t3, t3); }
    fe_mul(t2, t3, t2);     // t2 = z^(2^199 - 1)
    fe_sq(t2, t2);
    for (i = 1; i < 50; ++i) { fe_sq(t2, t2); }
    fe_mul(t1, t2, t1);     // t1 = z^(2^249 - 1)
    fe_sq(t1, t1);
    for (i = 1; i < 5; ++i) { fe_sq(t1, t1); }
    fe_mul(out, t1, t0);    // out = z^(p-2)
}


// fe_isnegative: return 1 if f is odd
static int fe_isnegative(const thread fe &f) {
    uchar s[32];
    fe_tobytes(s, f);
    return s[0] & 1;
}


// ge_madd: r = p + q (extended + precomp -> completed)
static void ge_madd(thread ge_p1p1 &r, const thread ge_p3 &p, const thread ge_precomp &q) {
    fe t0;
    fe_add(r.X, p.Y, p.X);
    fe_sub(r.Y, p.Y, p.X);
    fe_mul(r.Z, r.X, q.yplusx);
    fe_mul(r.Y, r.Y, q.yminusx);
    fe_mul(r.T, q.xy2d, p.T);
    fe_add(t0, p.Z, p.Z);
    fe_sub(r.X, r.Z, r.Y);
    fe_add(r.Y, r.Z, r.Y);
    fe_add(r.Z, t0, r.T);
    fe_sub(r.T, t0, r.T);
}


// ge_p1p1_to_p3: completed -> extended
static void ge_p1p1_to_p3(thread ge_p3 &r, const thread ge_p1p1 &p) {
    fe_mul(r.X, p.X, p.T);
    fe_mul(r.Y, p.Y, p.Z);
    fe_mul(r.Z, p.Z, p.T);
    fe_mul(r.T, p.X, p.Y);
}


// ge_p3_0: set to identity
static void ge_p3_0(thread ge_p3 &h) {
    fe_0(h.X);
    fe_1(h.Y);
    fe_1(h.Z);
    fe_0(h.T);
}

// ge_p3_tobytes with pre-computed Z inverse (for batch inversion path)
static void ge_p3_tobytes_zinv(thread uchar *s,
                               const thread fe &X,
                               const thread fe &Y,
                               const thread fe &zinv) {
    fe x, y;
    fe_mul(x, X, zinv);
    fe_mul(y, Y, zinv);
    fe_tobytes(s, y);
    s[31] ^= (uchar)(fe_isnegative(x) << 7);
}

// Montgomery's batch inversion
#define BATCH_SIZE 8

static void batch_fe_invert(thread fe *zinv, const thread fe *z, uint n) {
    fe cumul[BATCH_SIZE];
    fe_copy(cumul[0], z[0]);
    for (uint i = 1; i < n; ++i) {
        fe_mul(cumul[i], cumul[i - 1], z[i]);
    }
    fe inv;
    fe_invert(inv, cumul[n - 1]);
    for (uint i = n - 1; i > 0; --i) {
        fe_mul(zinv[i], cumul[i - 1], inv);
        fe tmp;
        fe_mul(tmp, inv, z[i]);
        fe_copy(inv, tmp);
    }
    fe_copy(zinv[0], inv);
}

// Signed radix-256 fixed-base multiplication. Row i contains the points
// j * 256^i * B for j = 1..128. A negative digit selects the negated point.
// Clamping clears scalar bit 255, so the last byte plus carry is at most 128.
static void ge_scalarmult_base(thread ge_p3 &h, const thread uchar *a, const constant ge_precomp *table) {
    ge_p3_0(h);
    int carry = 0;
    for (int i = 0; i < 32; i++) {
        int digit = int(a[i]) + carry;
        carry = i < 31 ? (digit + 128) >> 8 : 0;
        digit -= carry * 256;
        if (digit != 0) {
            int index = 128 * i + abs(digit) - 1;
            const constant ge_precomp &entry = table[index];
            ge_precomp t;
            for (int k = 0; k < 10; k++) {
                t.yplusx.v[k] = digit > 0 ? entry.yplusx.v[k] : entry.yminusx.v[k];
                t.yminusx.v[k] = digit > 0 ? entry.yminusx.v[k] : entry.yplusx.v[k];
                t.xy2d.v[k] = digit > 0 ? entry.xy2d.v[k] : -entry.xy2d.v[k];
            }
            ge_p1p1 r;
            ge_madd(r, h, t);
            ge_p1p1_to_p3(h, r);
        }
    }
}
constant ulong K_sha512[80] = {
    0x428a2f98d728ae22UL, 0x7137449123ef65cdUL,
    0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
    0x3956c25bf348b538UL, 0x59f111f1b605d019UL,
    0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
    0xd807aa98a3030242UL, 0x12835b0145706fbeUL,
    0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
    0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL,
    0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
    0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL,
    0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
    0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL,
    0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
    0x983e5152ee66dfabUL, 0xa831c66d2db43210UL,
    0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
    0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL,
    0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
    0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL,
    0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
    0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL,
    0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
    0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL,
    0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
    0xd192e819d6ef5218UL, 0xd69906245565a910UL,
    0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
    0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL,
    0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
    0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL,
    0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
    0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL,
    0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
    0x90befffa23631e28UL, 0xa4506cebde82bde9UL,
    0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
    0xca273eceea26619cUL, 0xd186b8c721c0c207UL,
    0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
    0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL,
    0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
    0x28db77f523047d84UL, 0x32caab7b40c72493UL,
    0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
    0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL,
    0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL
};

#define ROR64c(x, y) \
    ( ((((x) & 0xFFFFFFFFFFFFFFFFUL) >> ((ulong)(y) & 63UL)) | \
      ((x) << ((ulong)(64 - ((y) & 63UL))))) & 0xFFFFFFFFFFFFFFFFUL )

#define STORE64H(x, y) \
    { (y)[0] = (uchar)(((x)>>56)&255); (y)[1] = (uchar)(((x)>>48)&255); \
      (y)[2] = (uchar)(((x)>>40)&255); (y)[3] = (uchar)(((x)>>32)&255); \
      (y)[4] = (uchar)(((x)>>24)&255); (y)[5] = (uchar)(((x)>>16)&255); \
      (y)[6] = (uchar)(((x)>>8)&255);  (y)[7] = (uchar)((x)&255); }

#define LOAD64H(x, y) \
    { x = (((ulong)((y)[0] & 255))<<56)|(((ulong)((y)[1] & 255))<<48) | \
          (((ulong)((y)[2] & 255))<<40)|(((ulong)((y)[3] & 255))<<32) | \
          (((ulong)((y)[4] & 255))<<24)|(((ulong)((y)[5] & 255))<<16) | \
          (((ulong)((y)[6] & 255))<<8)|(((ulong)((y)[7] & 255))); }

#define Ch(x,y,z)       (z ^ (x & (y ^ z)))
#define Maj(x,y,z)      (((x | y) & z) | (x & y))
#define Sigma0(x)       (ROR64c(x, 28) ^ ROR64c(x, 34) ^ ROR64c(x, 39))
#define Sigma1(x)       (ROR64c(x, 14) ^ ROR64c(x, 18) ^ ROR64c(x, 41))
#define Gamma0(x)       (ROR64c(x, 1) ^ ROR64c(x, 8) ^ (((x) & 0xFFFFFFFFFFFFFFFFUL) >> ((ulong)7)))
#define Gamma1(x)       (ROR64c(x, 19) ^ ROR64c(x, 61) ^ (((x) & 0xFFFFFFFFFFFFFFFFUL) >> ((ulong)6)))

static void sha512_32bytes(thread uchar *out, const thread uchar *seed) {
    uchar buf[128];
    for (int i = 0; i < 32; ++i) buf[i] = seed[i];
    buf[32] = 0x80;
    for (int i = 33; i < 120; ++i) buf[i] = 0;
    ulong bitlen = 256;
    STORE64H(bitlen, buf + 120);

    ulong state0 = 0x6a09e667f3bcc908UL;
    ulong state1 = 0xbb67ae8584caa73bUL;
    ulong state2 = 0x3c6ef372fe94f82bUL;
    ulong state3 = 0xa54ff53a5f1d36f1UL;
    ulong state4 = 0x510e527fade682d1UL;
    ulong state5 = 0x9b05688c2b3e6c1fUL;
    ulong state6 = 0x1f83d9abfb41bd6bUL;
    ulong state7 = 0x5be0cd19137e2179UL;

    ulong S[8], W[80], t0, t1;
    S[0] = state0; S[1] = state1; S[2] = state2; S[3] = state3;
    S[4] = state4; S[5] = state5; S[6] = state6; S[7] = state7;

    for (int i = 0; i < 16; i++) {
        LOAD64H(W[i], buf + (8 * i));
    }
    for (int i = 16; i < 80; i++) {
        W[i] = Gamma1(W[i - 2]) + W[i - 7] + Gamma0(W[i - 15]) + W[i - 16];
    }

    #define RND(a,b,c,d,e,f,g,hh,i) \
        t0 = hh + Sigma1(e) + Ch(e, f, g) + K_sha512[i] + W[i]; \
        t1 = Sigma0(a) + Maj(a, b, c); \
        d += t0; \
        hh = t0 + t1;

    for (int i = 0; i < 80; i += 8) {
        RND(S[0],S[1],S[2],S[3],S[4],S[5],S[6],S[7],i+0);
        RND(S[7],S[0],S[1],S[2],S[3],S[4],S[5],S[6],i+1);
        RND(S[6],S[7],S[0],S[1],S[2],S[3],S[4],S[5],i+2);
        RND(S[5],S[6],S[7],S[0],S[1],S[2],S[3],S[4],i+3);
        RND(S[4],S[5],S[6],S[7],S[0],S[1],S[2],S[3],i+4);
        RND(S[3],S[4],S[5],S[6],S[7],S[0],S[1],S[2],i+5);
        RND(S[2],S[3],S[4],S[5],S[6],S[7],S[0],S[1],i+6);
        RND(S[1],S[2],S[3],S[4],S[5],S[6],S[7],S[0],i+7);
    }
    #undef RND

    state0 += S[0]; state1 += S[1]; state2 += S[2]; state3 += S[3];
    state4 += S[4]; state5 += S[5]; state6 += S[6]; state7 += S[7];

    STORE64H(state0, out);
    STORE64H(state1, out + 8);
    STORE64H(state2, out + 16);
    STORE64H(state3, out + 24);
    STORE64H(state4, out + 32);
    STORE64H(state5, out + 40);
    STORE64H(state6, out + 48);
    STORE64H(state7, out + 56);
}

#undef ROR64c
#undef STORE64H
#undef LOAD64H
#undef Ch
#undef Maj
#undef Sigma0
#undef Sigma1
#undef Gamma0
#undef Gamma1

// A group of eight candidates shares a field inversion. Each GPU thread
// owns one mask byte, so even a batch where every key qualifies needs no atomics.
static bool qualifies(const thread uchar *pk, uint height) {
    uint bytes = height / 8;
    for (uint i = 0; i < bytes; i++)
        if (pk[i] != 0) return false;
    return (height % 8 == 0) || ((uint(pk[bytes]) >> (8 - height % 8)) == 0);
}

// A four-digit literal must occupy a complete IPv6 hextet. The CPU checks
// canonical text and the rest of the pattern for every candidate passed here.
static bool contains_hextet(const thread uchar *pk, uint word) {
    if (word > 0xffff) return true;
    uint prefix = (uint(pk[0]) << 24) | (uint(pk[1]) << 16) | (uint(pk[2]) << 8) | pk[3];
    if (prefix == 0) return true; // Let the CPU handle exceptionally high addresses.
    uint zeros = clz(prefix);
    if ((0x200u | zeros) == word) return true;
    uint offset = zeros / 8;
    uint shift = 7 - zeros % 8;
    for (uint i = 0; i < 14; i += 2) {
        uint at = offset + i;
        uint three = (uint(pk[at]) << 16) | (uint(pk[at+1]) << 8) | pk[at+2];
        if (((~(three >> shift)) & 0xffff) == word) return true;
    }
    return false;
}

kernel void search(constant ge_precomp *table [[buffer(0)]],
                   device const uchar *seeds [[buffer(1)]],
                   device uchar *keys [[buffer(2)]],
                   device uchar *masks [[buffer(3)]],
                   constant uint &count [[buffer(4)]],
                   constant uint &height [[buffer(5)]],
                   constant uint &hextet [[buffer(6)]],
                   uint group [[thread_position_in_grid]]) {
    uint start = group * BATCH_SIZE;
    // Repeat the final seed in unused lanes to keep the inversion batch fixed.
    fe x[BATCH_SIZE], y[BATCH_SIZE], z[BATCH_SIZE], inverse[BATCH_SIZE];
    for (uint j = 0; j < BATCH_SIZE; j++) {
        uchar seed[32], hash[64];
        size_t at = size_t(min(start + j, count - 1)) * 32;
        for (uint k = 0; k < 32; k++) seed[k] = seeds[at + k];
        sha512_32bytes(hash, seed);
        hash[0] &= 248;
        hash[31] &= 63;
        hash[31] |= 64;
        ge_p3 point;
        ge_scalarmult_base(point, hash, table);
        x[j] = point.X;
        y[j] = point.Y;
        z[j] = point.Z;
    }
    batch_fe_invert(inverse, z, BATCH_SIZE);
    uchar mask = 0;
    for (uint j = 0; j < BATCH_SIZE; j++) {
        uchar pk[32];
        ge_p3_tobytes_zinv(pk, x[j], y[j], inverse[j]);
        if (start + j < count && qualifies(pk, height) && contains_hextet(pk, hextet)) {
            size_t at = size_t(start + j) * 32;
            for (uint k = 0; k < 32; k++) keys[at + k] = pk[k];
            mask |= uchar(1u << j);
        }
    }
    masks[group] = mask;
}
