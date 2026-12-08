//
//  up_typed_outer.c
//  CUnfairPlay
//
//  The recovered outer enrollment circuit. Every function below is a direct
//  port of the semantic form in internal/recovery (outer_table_round.go,
//  outer_preround_semantic.go, outer_front*.go, outer_digest*.go,
//  outer_postround.go, outer_cycle.go, outer_hook_seeds.go). The tables come
//  from up_typed_tables.c and are public algorithm constants.
//

#include "up_typed.h"
#include "up_crypto.h"
#include "up_typed_tables.h"

#include <string.h>

#define UP_OUTER_WORDS 167u
#define UP_OUTER_INITIAL_BASE 5u

typedef struct {
    uint32_t words[5];
    uint8_t hardware[6];
    uint8_t hardware_index;
    uint8_t codec[43];
    uint8_t source[224];
    uint8_t tail[140];
    uint8_t writer[140];
    uint8_t selection_state[32];
    uint32_t optional_word;
    uint64_t cycle_registers[5];
} up_outer_state;

typedef struct {
    uint32_t x1;
    uint32_t counter_seed;
} up_outer_control;

typedef struct {
    uint32_t even;
    uint32_t odd;
    uint32_t tail;
} up_outer_hook_seeds;

typedef struct {
    uint32_t x0;
    uint32_t x4;
    uint32_t x10;
    uint32_t x27;
    uint32_t x28;
    uint32_t counter;
    uint32_t hardware_selector;
    uint32_t codec_selector;
} up_outer_digest;

static uint32_t up_rotl32(uint32_t value, int amount) {
    int shift = amount & 31;
    if (shift == 0) {
        return value;
    }
    return (value << shift) | (value >> (32 - shift));
}

static uint8_t up_rotl8(uint8_t value, int amount) {
    int shift = amount & 7;
    if (shift == 0) {
        return value;
    }
    return (uint8_t)((uint8_t)(value << shift) | (uint8_t)(value >> (8 - shift)));
}

static uint32_t up_outer_boolean_mask(const uint32_t *inputs, size_t count,
                                      const up_bool_term *terms, size_t term_count) {
    uint32_t output = 0;
    for (size_t term = 0; term < term_count; term++) {
        uint32_t value = terms[term].mask;
        for (size_t input = 0; input < count; input++) {
            if (terms[term].product & (uint8_t)(1u << input)) {
                value &= inputs[input];
            }
        }
        output ^= value;
    }
    return output;
}

static uint32_t up_outer_front_polynomial(const uint32_t *inputs, size_t count,
                                          const up_front_term *terms, size_t term_count) {
    uint32_t output = 0;
    for (size_t term = 0; term < term_count; term++) {
        uint32_t value = terms[term].mask;
        uint64_t product = terms[term].product;
        while (product != 0) {
            unsigned index = (unsigned)__builtin_ctzll(product);
            if (index >= count) {
                return 0;
            }
            value &= inputs[index];
            product &= product - 1;
        }
        output ^= value;
    }
    return output;
}

static uint32_t up_outer_hook_polynomial(const uint32_t *inputs, size_t count,
                                         const up_hook_term *terms, size_t term_count) {
    uint32_t output = 0;
    for (size_t term = 0; term < term_count; term++) {
        uint32_t value = terms[term].mask;
        uint32_t product = terms[term].product;
        while (product != 0) {
            unsigned index = (unsigned)__builtin_ctz(product);
            if (index >= count) {
                return 0;
            }
            value &= inputs[index];
            product &= product - 1;
        }
        output ^= value;
    }
    return output;
}

static uint32_t up_tap(const uint32_t *table, uint32_t base, uint32_t offset) {
    return table[(base + offset) % UP_OUTER_WORDS];
}

// MARK: - Table schedule

static bool up_outer_table_indexes(uint32_t base, uint32_t indexes[21]) {
    if (base >= UP_OUTER_WORDS) {
        return false;
    }
    for (size_t lane = 0; lane < 21; lane++) {
        indexes[lane] = (base + outerTableLaneOffsets[lane]) % UP_OUTER_WORDS;
    }
    return true;
}

static bool up_next_outer_table_base(uint32_t base, uint32_t *next) {
    if (base >= UP_OUTER_WORDS) {
        return false;
    }
    *next = (24u * base + 58u) % UP_OUTER_WORDS;
    return true;
}

// MARK: - Table round

static uint32_t up_pending_s2(uint32_t s2, uint32_t tap70, uint32_t tap112, uint32_t tap154) {
    return s2 ^ (tap70 & 0x224ea33b) ^ (tap112 & 0x0e054c0f) ^ (tap70 & tap112) ^
           (tap154 & 0xddb15cc4) ^ (tap112 & tap154) ^ 0x739060ae;
}

static uint32_t up_pending_s1(uint32_t pending_s2, uint32_t s0, uint32_t s1, uint32_t s3,
                              uint32_t tap27, uint32_t tap69, uint32_t tap111, uint32_t tap152) {
    uint32_t result = 0x569c3294 ^ (pending_s2 & 0xf7fedfef) ^ (s0 & 0x50e8c30c) ^ s1 ^
                      (s3 & 0xffbffcd7) ^ (s0 & s3 & 0x51e9e7af) ^
                      (tap27 & 0x10612130) ^ (tap69 & 0x0a048000) ^
                      (tap27 & tap69 & 0x08402000) ^ (tap111 & 0x20a00002) ^
                      (tap27 & tap111 & 0x00200000) ^ (tap152 & 0xc0081008) ^
                      (tap27 & tap152 & 0x00001000);
    result ^= tap69 & tap152 & ~tap27 & ~tap111 & 0x00000004u;
    return result;
}

static uint32_t up_pending_s3(uint32_t pending_s2, uint32_t s0, uint32_t s3, uint32_t s4) {
    return (pending_s2 & 0xefffefef) ^ (s0 & 0xf87ff72b) ^ s3 ^ (s4 & 0x0e09cd90) ^
           (s0 & s4 & 0x1fbdfdf7) ^ 0x2e6f04e6;
}

static uint32_t up_pending_s4(uint32_t s4, uint32_t s0, uint32_t pending_s1, uint32_t s3) {
    return s4 ^ (s0 & 0x6dedf7dd) ^ (pending_s1 & 0xf3ffefff) ^ (s3 & 0xdfdfeffb) ^
           0xd6113160;
}

static uint32_t up_lane18_mix(uint32_t s0, uint32_t s2, uint32_t s1, uint32_t s3) {
    return s0 ^ (s2 & 0xc4ff9cfa) ^ (s1 & 0x69fff7ff) ^ (s3 & 0x11634268) ^
           (s2 & s3 & 0x3ffbf77f) ^ 0x3f98f797;
}

static uint32_t up_lane19_late_mix(uint32_t mix, uint32_t tap2, uint32_t tap44,
                                   uint32_t tap86) {
    return mix ^ tap2 ^ tap44 ^ tap86 ^ 0xf0820e81;
}

static uint32_t up_lane0_mask(uint32_t pending_s2, uint32_t s0, uint32_t s1, uint32_t s3,
                              uint32_t s4, uint32_t tap27, uint32_t tap69, uint32_t tap111) {
    uint32_t inputs[8] = {pending_s2, s0, s1, s3, s4, tap27, tap69, tap111};
    return up_outer_boolean_mask(inputs, 8, outerTableLane0Terms,
                                 sizeof(outerTableLane0Terms) / sizeof(outerTableLane0Terms[0]));
}

static uint32_t up_lane1_mask(uint32_t pending_s1, uint32_t pending_s2, uint32_t pending_s3,
                              uint32_t s4) {
    uint32_t inputs[4] = {pending_s1, pending_s2, pending_s3, s4};
    return up_outer_boolean_mask(inputs, 4, outerTableLane1Terms,
                                 sizeof(outerTableLane1Terms) / sizeof(outerTableLane1Terms[0]));
}

static uint32_t up_lane5_mask(uint32_t pending_s1, uint32_t s3, uint32_t s0) {
    uint32_t inputs[3] = {pending_s1, s3, s0};
    return up_outer_boolean_mask(inputs, 3, outerTableLane5Terms,
                                 sizeof(outerTableLane5Terms) / sizeof(outerTableLane5Terms[0]));
}

static uint32_t up_lane6_mask(uint32_t s1, uint32_t pending_s4, uint32_t s0) {
    uint32_t inputs[3] = {s1, pending_s4, s0};
    return up_outer_boolean_mask(inputs, 3, outerTableLane6Terms,
                                 sizeof(outerTableLane6Terms) / sizeof(outerTableLane6Terms[0]));
}

static uint32_t up_lane9_mask(uint32_t s2, uint32_t s0, uint32_t s4) {
    uint32_t inputs[3] = {s2, s0, s4};
    return up_outer_boolean_mask(inputs, 3, outerTableLane9Terms,
                                 sizeof(outerTableLane9Terms) / sizeof(outerTableLane9Terms[0]));
}

static uint32_t up_lane11_mask(uint32_t s2, uint32_t s0, uint32_t s3, uint32_t s1) {
    uint32_t inputs[4] = {s2, s0, s3, s1};
    return up_outer_boolean_mask(inputs, 4, outerTableLane11Terms,
                                 sizeof(outerTableLane11Terms) / sizeof(outerTableLane11Terms[0]));
}

static uint32_t up_lane12_mask(uint32_t s1, uint32_t s0, uint32_t s3, uint32_t s4) {
    uint32_t inputs[4] = {s1, s0, s3, s4};
    return up_outer_boolean_mask(inputs, 4, outerTableLane12Terms,
                                 sizeof(outerTableLane12Terms) / sizeof(outerTableLane12Terms[0]));
}

static uint32_t up_lane13_mask(uint32_t s3, uint32_t s2, uint32_t s4) {
    uint32_t inputs[3] = {s3, s2, s4};
    return up_outer_boolean_mask(inputs, 3, outerTableLane13Terms,
                                 sizeof(outerTableLane13Terms) / sizeof(outerTableLane13Terms[0]));
}

static uint32_t up_lane14_mask(uint32_t s0, uint32_t s2, uint32_t s3, uint32_t s4) {
    uint32_t inputs[4] = {s0, s2, s3, s4};
    return up_outer_boolean_mask(inputs, 4, outerTableLane14Terms,
                                 sizeof(outerTableLane14Terms) / sizeof(outerTableLane14Terms[0]));
}

static uint32_t up_lane20_mask(uint32_t pending_s0, uint32_t s1, uint32_t late_mix,
                               uint32_t s3) {
    uint32_t inputs[4] = {pending_s0, s1, late_mix, s3};
    return up_outer_boolean_mask(inputs, 4, outerTableLane20Terms,
                                 sizeof(outerTableLane20Terms) / sizeof(outerTableLane20Terms[0]));
}

static bool up_apply_outer_table_round(uint32_t table[UP_OUTER_WORDS], uint32_t base,
                                       up_outer_state *state, uint32_t *next) {
    uint32_t indexes[21];
    if (!up_outer_table_indexes(base, indexes) || state->hardware_index >= 6) {
        return false;
    }
    uint32_t s0 = state->words[0];
    uint32_t s1 = state->words[1];
    uint32_t s2 = state->words[2];
    uint32_t s3 = state->words[3];
    uint32_t s4 = state->words[4];
    uint32_t pending_s2 = up_pending_s2(s2, up_tap(table, base, 70), up_tap(table, base, 112),
                                        up_tap(table, base, 154));
    uint32_t pending_s1 = up_pending_s1(pending_s2, s0, s1, s3, up_tap(table, base, 27),
                                        up_tap(table, base, 69), up_tap(table, base, 111),
                                        up_tap(table, base, 152));
    uint32_t pending_s3 = up_pending_s3(pending_s2, s0, s3, s4);

    table[indexes[0]] ^= up_lane0_mask(pending_s2, s0, s1, s3, s4, up_tap(table, base, 27),
                                       up_tap(table, base, 69), up_tap(table, base, 111));
    table[indexes[1]] ^= up_lane1_mask(pending_s1, pending_s2, pending_s3, s4);
    s2 = pending_s2;
    {
        uint32_t combined = s0 ^ up_rotl32(pending_s2, -1) ^ up_rotl32(pending_s1, -9) ^
                            up_rotl32(pending_s3, -18);
        uint32_t parts = ((s4 & 0x0a213609) ^ 0x0a211601) |
                         ((combined & 0x3d838485) ^ 0x0d830085) |
                         ((pending_s2 & 0x1dc2642c) ^ 0x09006424) |
                         ((s4 & 0x111d4a54) ^ 0x00000210);
        table[indexes[2]] ^= (~parts) & 0x7fffffff;
        s0 = combined ^ 0x5de927cd;
    }
    table[indexes[3]] ^= s0 ^ pending_s3 ^ 0x5d0bebe6;
    s3 = pending_s3;
    table[indexes[4]] ^= ~(table[4] ^ table[101] ^ table[115] ^ table[119]);
    table[indexes[5]] ^= up_lane5_mask(pending_s1, s3, s0);
    s1 = pending_s1;
    uint32_t source[3];
    for (int index = 0; index < 3; index++) {
        source[index] = state->hardware[(state->hardware_index + index) % 6];
    }
    s2 = s2 ^ ((uint32_t)state->codec[4] >> 3 & 0x1f) ^
         (((uint32_t)state->codec[4] & 0x07) << 29) ^ ((source[0] & 0xff) << 6) ^
         (((uint32_t)state->codec[8] & 0xff) << 10) ^ ((source[1] & 0xff) << 14) ^
         (((uint32_t)state->codec[6] & 0xff) << 19) ^ ((source[2] & 0xff) << 22);
    uint32_t pending_s4 = up_pending_s4(s4, s0, pending_s1, s3);
    table[indexes[6]] ^= up_lane6_mask(s1, pending_s4, s0);
    s4 = pending_s4;
    table[indexes[7]] ^= s0 ^ (s1 & 0x00010000) ^ (s3 & 0x80000c00) ^
                         (s4 & 0xffff6f7f) ^ 0xcac4ea7e;
    s0 = s0 ^ (s1 & 0xfffeffff) ^ (s3 & 0x7ffff3ff) ^ (s4 & 0xffff6f7f) ^ 0xb9b2aaa4;
    table[indexes[8]] ^= ~(table[28] ^ table[72] ^ table[76] ^ table[123]);
    {
        uint32_t mix17 = s1;
        uint32_t left = ((s2 & 0xfd9fffff) ^ 0xc404d3f6) | (s3 ^ 0x48d4e698);
        uint32_t right = ((s3 & 0x7ffc7654) ^ 0x7b006204) | (s4 ^ 0x71aae24b);
        s1 = mix17 ^ ~(left & right);
    }
    table[indexes[9]] ^= up_lane9_mask(s2, s0, s4);
    table[indexes[10]] ^= s2 ^ s3 ^ s4 ^ 0x389cbd17;
    table[indexes[11]] ^= up_lane11_mask(s2, s0, s3, s1);
    table[indexes[12]] ^= up_lane12_mask(s1, s0, s3, s4);
    table[indexes[13]] ^= up_lane13_mask(s3, s2, s4);
    table[indexes[14]] ^= up_lane14_mask(s0, s2, s3, s4);
    table[indexes[15]] ^= ~(table[27] ^ table[56] ^ table[88] ^ table[141]);
    {
        uint32_t mix_mask = 0x9c2cbf46;
        uint32_t from_s2 = (up_rotl32(s2, -4) & mix_mask) ^ 0x9008b240;
        uint32_t from_s0 = (up_rotl32(s0, 21) & mix_mask) ^ 0x98283706;
        s4 = s4 ^ up_rotl32(s1, -17) ^ 0x57417d47 ^ (from_s2 | from_s0);
    }
    table[indexes[16]] ^= s1 ^ s2 ^ s3 ^ 0xeb1c4c71;
    table[indexes[17]] ^= s0 ^ s1 ^ s3 ^ 0x5d1651a0;
    table[indexes[18]] ^= s0 ^ (s1 & 0x69fff7ff) ^ (s3 & 0xee9cbd97) ^
                          (s2 & 0xc4ff9cfa) ^ (s3 & s2 & 0x3ffbf77f) ^ 0x3182dfbf;
    uint32_t lane19_mix = up_lane18_mix(s0, s2, s1, s3);
    {
        uint32_t combined = lane19_mix ^ up_tap(table, base, 2) ^ up_tap(table, base, 44) ^
                            up_tap(table, base, 86) ^ 0x0e0ca003;
        uint32_t parts = ((s1 & 0x0813cd04) ^ 0x08030900) |
                         ((s4 & 0x2b680826) ^ 0x2b600000) |
                         ((combined & 0x486a2a10) ^ 0x402a2800) |
                         ((combined & 0x39628612) ^ 0x28428610);
        table[indexes[19]] ^= ((~parts) & 0x7fffffff) | ((~s1) & 0x80000000);
    }
    s0 = lane19_mix ^ 0xfe8eae82;
    uint32_t late_mix = up_lane19_late_mix(lane19_mix, up_tap(table, base, 2),
                                           up_tap(table, base, 44), up_tap(table, base, 86));
    uint32_t pending_s0 = late_mix ^ 0x71563c28;
    table[indexes[20]] ^= up_lane20_mask(pending_s0, s1, late_mix, s3);
    s0 = pending_s0;

    state->words[0] = s0;
    state->words[1] = s1;
    state->words[2] = s2;
    state->words[3] = s3;
    state->words[4] = s4;
    state->hardware_index = (uint8_t)((state->hardware_index + 6 - 1) % 6);
    return up_next_outer_table_base(base, next);
}

// MARK: - Pre-round

static uint32_t up_pre_round_pivot_mix(uint32_t a, uint32_t b, uint32_t pivot, uint32_t mask) {
    return (a & ~UINT32_C(0x224ea33b)) ^ (b & UINT32_C(0x224ea33b)) ^ (pivot & (a ^ b ^ mask));
}

static uint32_t up_pre_round_pair_mix(uint32_t a, uint32_t b, uint32_t third, uint32_t mask) {
    return ((a ^ UINT32_C(0x224ea33b)) & ~(b ^ UINT32_C(0x224ea33b))) ^ (third & mask);
}

static bool up_apply_outer_pre_round(uint32_t table[UP_OUTER_WORDS], uint32_t base,
                                     up_outer_state *state) {
    if (base >= UP_OUTER_WORDS || state->hardware_index >= 6) {
        return false;
    }
    uint32_t w0 = state->words[0];
    uint32_t w1 = state->words[1];
    uint32_t w2 = state->words[2];
    uint32_t w3 = state->words[3];
    uint32_t w4 = state->words[4];
    uint32_t inputs1[12] = {w1, w2, w3, w4, up_tap(table, base, 20), up_tap(table, base, 22),
                            up_tap(table, base, 62), up_tap(table, base, 63),
                            up_tap(table, base, 104), up_tap(table, base, 105),
                            up_tap(table, base, 146), up_tap(table, base, 147)};
    uint32_t c1 = up_outer_front_polynomial(inputs1, 12, outerPreRoundStep1Terms,
                                            sizeof(outerPreRoundStep1Terms) /
                                                sizeof(outerPreRoundStep1Terms[0]));
    uint32_t c2 = 0x16812fc0 ^ w2;
    uint32_t inputs3[5] = {w0, up_tap(table, base, 19), up_tap(table, base, 61),
                           up_tap(table, base, 103), up_tap(table, base, 144)};
    uint32_t c3 = up_outer_front_polynomial(inputs3, 5, outerPreRoundStep3Terms,
                                            sizeof(outerPreRoundStep3Terms) /
                                                sizeof(outerPreRoundStep3Terms[0]));
    uint32_t inputs5[8] = {w4, up_tap(table, base, 18), up_tap(table, base, 22),
                           up_tap(table, base, 60), up_tap(table, base, 63),
                           up_tap(table, base, 105), up_tap(table, base, 143),
                           up_tap(table, base, 147)};
    uint32_t c5 = up_outer_front_polynomial(inputs5, 8, outerPreRoundStep5Terms,
                                            sizeof(outerPreRoundStep5Terms) /
                                                sizeof(outerPreRoundStep5Terms[0]));
    uint32_t c6 = 0x80f13aff ^ w1 ^ up_tap(table, base, 17) ^ up_tap(table, base, 100) ^
                  up_tap(table, base, 142);
    uint32_t c7 = c2 ^ 0x525c4637 ^
                  up_pre_round_pivot_mix(up_tap(table, base, 141), up_tap(table, base, 57),
                                         up_tap(table, base, 99), 0x28001aef);
    uint32_t c8 = 0x7d32827c ^ c1 ^ up_tap(table, base, 14) ^ up_tap(table, base, 56) ^
                  up_tap(table, base, 98);
    uint32_t h[6];
    for (int index = 0; index < 6; index++) {
        h[index] = state->hardware[(state->hardware_index + index) % 6];
    }
    uint32_t codec[17];
    for (int index = 0; index < 17; index++) {
        codec[index] = state->codec[index];
    }
    uint32_t c9 = c3 ^ h[2] << 7 ^ codec[14] << 8 ^ h[3] << 14 ^ codec[12] << 16 ^
                  up_rotl32(h[4], -7) ^ codec[10] << 21;
    uint32_t c10 = c5 ^ h[3] << 6 ^ codec[6] << 3 ^ h[4] << 11 ^ codec[4] << 17 ^
                   h[5] << 24 ^ up_rotl32(codec[15], -2);
    uint32_t c11 = c6 ^ h[4] << 1 ^ codec[11] << 9 ^ h[5] << 9 ^ codec[9] << 19 ^
                   up_rotl32(h[0], -3) ^ up_rotl32(codec[7], -1);
    uint32_t c12 = c7 ^ h[5] << 4 ^ codec[16] << 11 ^ h[0] << 12 ^ codec[14] << 20 ^
                   h[1] << 20 ^ up_rotl32(codec[12], -6);
    uint32_t inputs13[5] = {up_rotl32(c10, -2), c8, up_rotl32(c8, 2), up_rotl32(c9, 3),
                            up_rotl32(c9, -15)};
    uint32_t c13 = up_outer_front_polynomial(inputs13, 5, outerPreRoundStep13Terms,
                                             sizeof(outerPreRoundStep13Terms) /
                                                 sizeof(outerPreRoundStep13Terms[0]));
    uint32_t c14 = 0x8865aa8f ^ c10;
    uint32_t inputs16[11] = {c10, c11, c12, c9, up_tap(table, base, 12),
                             up_tap(table, base, 13), up_tap(table, base, 53),
                             up_tap(table, base, 55), up_tap(table, base, 95),
                             up_tap(table, base, 137), up_tap(table, base, 138)};
    uint32_t c16 = up_outer_front_polynomial(inputs16, 11, outerPreRoundStep16Terms,
                                             sizeof(outerPreRoundStep16Terms) /
                                                 sizeof(outerPreRoundStep16Terms[0]));
    uint32_t c17 = c9 ^ 0xdd3114c4 ^
                   up_pre_round_pair_mix(up_tap(table, base, 13), up_tap(table, base, 55),
                                         up_tap(table, base, 138), 0xfd7fb7cf);
    uint32_t inputs18[5] = {c14, up_tap(table, base, 10), up_tap(table, base, 52),
                            up_tap(table, base, 94), up_tap(table, base, 136)};
    uint32_t c18 = up_outer_front_polynomial(inputs18, 5, outerPreRoundStep18Terms,
                                             sizeof(outerPreRoundStep18Terms) /
                                                 sizeof(outerPreRoundStep18Terms[0]));
    uint32_t inputs20[16] = {c10, c11, c12, c14, c17, c9,
                             up_tap(table, base, 9), up_tap(table, base, 12),
                             up_tap(table, base, 13), up_tap(table, base, 51),
                             up_tap(table, base, 53), up_tap(table, base, 55),
                             up_tap(table, base, 93), up_tap(table, base, 95),
                             up_tap(table, base, 137), up_tap(table, base, 138)};
    uint32_t c20 = up_outer_front_polynomial(inputs20, 16, outerPreRoundStep20Terms,
                                             sizeof(outerPreRoundStep20Terms) /
                                                 sizeof(outerPreRoundStep20Terms[0]));
    uint32_t inputs21[5] = {c13, up_tap(table, base, 8), up_tap(table, base, 50),
                            up_tap(table, base, 91), up_tap(table, base, 133)};
    uint32_t c21 = up_outer_front_polynomial(inputs21, 5, outerPreRoundStep21Terms,
                                             sizeof(outerPreRoundStep21Terms) /
                                                 sizeof(outerPreRoundStep21Terms[0]));
    uint32_t inputs22[5] = {c17, up_tap(table, base, 7), up_tap(table, base, 48),
                            up_tap(table, base, 90), up_tap(table, base, 132)};
    uint32_t c22 = up_outer_front_polynomial(inputs22, 5, outerPreRoundStep22Terms,
                                             sizeof(outerPreRoundStep22Terms) /
                                                 sizeof(outerPreRoundStep22Terms[0]));
    uint32_t c26 = 0xfbd326d7 ^ c21 ^ up_tap(table, base, 2) ^ up_tap(table, base, 85) ^
                   up_tap(table, base, 127);
    uint32_t inputs28[13] = {c18, c20, c21, c22,
                             up_tap(table, base, 3), up_tap(table, base, 4),
                             up_tap(table, base, 42), up_tap(table, base, 45),
                             up_tap(table, base, 46), up_tap(table, base, 84),
                             up_tap(table, base, 88), up_tap(table, base, 126),
                             up_tap(table, base, 128)};
    uint32_t c28 = up_outer_front_polynomial(inputs28, 13, outerPreRoundStep28Terms,
                                             sizeof(outerPreRoundStep28Terms) /
                                                 sizeof(outerPreRoundStep28Terms[0]));
    uint32_t c30 = c18 ^ 0xd8010444 ^
                   up_pre_round_pair_mix(up_tap(table, base, 46), up_tap(table, base, 88),
                                         up_tap(table, base, 4), 0x2ff6ffcb) ^
                   up_pre_round_pair_mix(up_tap(table, base, 165), up_tap(table, base, 40),
                                         up_tap(table, base, 123), 0xf7fffb9f);
    uint32_t c31 = c20 ^ 0xa6499ec5 ^ up_tap(table, base, 164) ^ up_tap(table, base, 80) ^
                   up_tap(table, base, 122) ^
                   up_pre_round_pivot_mix(up_tap(table, base, 45), up_tap(table, base, 128),
                                          up_tap(table, base, 3), 0xb4757417);
    uint32_t inputs32[5] = {c26, up_tap(table, base, 162), up_tap(table, base, 37),
                            up_tap(table, base, 79), up_tap(table, base, 121)};
    uint32_t c32 = up_outer_front_polynomial(inputs32, 5, outerPreRoundStep32Terms,
                                             sizeof(outerPreRoundStep32Terms) /
                                                 sizeof(outerPreRoundStep32Terms[0]));
    uint32_t c33 = c28 ^ 0x51b15c84 ^
                   up_pre_round_pair_mix(up_tap(table, base, 36), up_tap(table, base, 78),
                                         up_tap(table, base, 161), 0x73b9dfae);
    uint32_t c34 = c16 ^ 0x21440c1c ^
                   up_pre_round_pivot_mix(up_tap(table, base, 131), up_tap(table, base, 47),
                                          up_tap(table, base, 89), 0x20741d9d) ^
                   up_pre_round_pair_mix(up_tap(table, base, 41), up_tap(table, base, 83),
                                         up_tap(table, base, 166), 0xed4af7e9) ^
                   up_pre_round_pivot_mix(up_tap(table, base, 35), up_tap(table, base, 118),
                                          up_tap(table, base, 160), 0x6c24fc61);
    uint32_t inputs35[5] = {c30, up_tap(table, base, 33), up_tap(table, base, 75),
                            up_tap(table, base, 117), up_tap(table, base, 159)};
    uint32_t c35 = up_outer_front_polynomial(inputs35, 5, outerPreRoundStep35Terms,
                                             sizeof(outerPreRoundStep35Terms) /
                                                 sizeof(outerPreRoundStep35Terms[0]));
    uint32_t inputs36[5] = {c31, up_tap(table, base, 32), up_tap(table, base, 74),
                            up_tap(table, base, 116), up_tap(table, base, 157)};
    uint32_t c36 = up_outer_front_polynomial(inputs36, 5, outerPreRoundStep36Terms,
                                             sizeof(outerPreRoundStep36Terms) /
                                                 sizeof(outerPreRoundStep36Terms[0]));
    uint32_t c37 = c32 ^ 0x7ae11e0b ^
                   up_pre_round_pivot_mix(up_tap(table, base, 73), up_tap(table, base, 156),
                                          up_tap(table, base, 31), 0x45ce9fb5);
    uint32_t inputs38[5] = {c33, up_tap(table, base, 30), up_tap(table, base, 71),
                            up_tap(table, base, 113), up_tap(table, base, 155)};
    uint32_t c38 = up_outer_front_polynomial(inputs38, 5, outerPreRoundStep38Terms,
                                             sizeof(outerPreRoundStep38Terms) /
                                                 sizeof(outerPreRoundStep38Terms[0]));
    state->words[0] = c38;
    state->words[1] = c35;
    state->words[2] = c34;
    state->words[3] = c37;
    state->words[4] = c36;
    return true;
}

// MARK: - Digest

typedef struct {
    int8_t rotate;
    uint32_t mask;
} up_outer_digest_route;

typedef struct {
    up_outer_digest_route x27[3];
    up_outer_digest_route residual[2];
    up_outer_digest_route x4[2];
    up_outer_digest_route x10[2];
    up_outer_digest_route x28[2];
} up_outer_digest_map;

static const up_outer_digest_map up_outer_digest_hardware_maps[6] = {
    {{{18, 0x03fc0000}, {0, 0}, {0, 0}},
     {{3, 0x000007f8}, {28, 0xf000000f}},
     {{0, 0}, {0, 0}},
     {{28, 0xf000000f}, {0, 0}},
     {{11, 0x0007f800}, {0, 0}}},
    {{{18, 0x03fc0000}, {0, 0}, {0, 0}},
     {{12, 0x000ff000}, {0, 0}},
     {{0, 0}, {0, 0}},
     {{0, 0}, {0, 0}},
     {{1, 0x000001fe}, {16, 0x00ff0000}}},
    {{{27, 0xf8000007}, {31, 0x8000007f}, {0, 0}},
     {{7, 0x00003f80}, {30, 0xc000003f}},
     {{7, 0x00007f80}, {0, 0}},
     {{0, 0}, {0, 0}},
     {{14, 0x003fc000}, {0, 0}}},
    {{{2, 0x000003fc}, {15, 0x007f8000}, {29, 0xe000001f}},
     {{9, 0x0001be00}, {0, 0}},
     {{9, 0x0001fe00}, {0, 0}},
     {{0, 0}, {0, 0}},
     {{30, 0xc000003f}, {0, 0}}},
    {{{28, 0xf000000f}, {0, 0}, {0, 0}},
     {{6, 0x00003dc0}, {25, 0xfe000001}},
     {{25, 0xfe000001}, {0, 0}},
     {{6, 0x00003fc0}, {0, 0}},
     {{0, 0}, {0, 0}}},
    {{{19, 0x07f80000}, {30, 0xc000003f}, {0, 0}},
     {{8, 0x0000fd00}, {0, 0}},
     {{0, 0}, {0, 0}},
     {{8, 0x0000ff00}, {0, 0}},
     {{2, 0x000003fc}, {0, 0}}},
};

static const up_outer_digest_map up_outer_digest_codec_maps[13] = {
    {{{21, 0x1fe00000}, {0, 0}, {0, 0}},
     {{10, 0x0003fc00}, {0, 0}}, {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}},
    {{{9, 0x0001fe00}, {0, 0}, {0, 0}},
     {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}},
     {{24, 0xff000000}, {0, 0}}},
    {{{11, 0x0007f800}, {0, 0}, {0, 0}},
     {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}},
    {{{4, 0x00000ff0}, {16, 0x00ff0000}, {0, 0}},
     {{26, 0xfc000003}, {0, 0}},
     {{0, 0}, {0, 0}},
     {{26, 0xfc000003}, {0, 0}},
     {{19, 0x07f80000}, {0, 0}}},
    {0},
    {{{4, 0x00000ff0}, {23, 0x7f800000}, {0, 0}},
     {{14, 0x003fc000}, {0, 0}},
     {{0, 0}, {0, 0}},
     {{14, 0x003fc000}, {0, 0}},
     {{6, 0x00003fc0}, {0, 0}}},
    {{{9, 0x0001fe00}, {0, 0}, {0, 0}},
     {{21, 0x1fe00000}, {0, 0}},
     {{21, 0x1fe00000}, {0, 0}},
     {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}},
    {{{31, 0x8000007f}, {0, 0}, {0, 0}},
     {{9, 0x0001fc00}, {0, 0}},
     {{0, 0}, {0, 0}},
     {{9, 0x0001fe00}, {0, 0}},
     {{0, 0}, {0, 0}}},
    {{{2, 0x000003fc}, {0, 0}, {0, 0}},
     {{14, 0x00378000}, {0, 0}},
     {{14, 0x003fc000}, {0, 0}},
     {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}},
    {{{0, 0}, {0, 0}, {0, 0}},
     {{23, 0x7f800000}, {0, 0}},
     {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}},
    {{{28, 0xf000000f}, {0, 0}, {0, 0}},
     {{8, 0x0000bf00}, {0, 0}},
     {{8, 0x0000ff00}, {0, 0}},
     {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}},
    {{{23, 0x7f800000}, {0, 0}, {0, 0}},
     {{18, 0x03fc0000}, {0, 0}},
     {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}, {{0, 0}, {0, 0}}},
    {0},
};

static uint32_t up_digest_route_byte(uint8_t value, const up_outer_digest_route *routes,
                                     size_t count) {
    uint32_t output = 0;
    for (size_t index = 0; index < count; index++) {
        if (routes[index].mask != 0) {
            output ^= up_rotl32(value, routes[index].rotate) & routes[index].mask;
        }
    }
    return output;
}

static bool up_apply_outer_digest_step(up_outer_digest *state, const uint8_t hardware[6],
                                       const uint8_t codec[33], uint32_t hardware_base,
                                       uint32_t codec_phase) {
    if (hardware_base >= 6 || codec_phase >= 13) {
        return false;
    }
    bool exit = state->counter == UINT32_C(0x6247750e);
    uint32_t core = state->x0 ^ up_rotl32(state->x4, 20) ^ up_rotl32(state->x10, 22) ^
                    up_rotl32(state->x28, 17);
    uint32_t next_x27 = core ^ UINT32_C(0x4ff57b2b);
    uint32_t residual = UINT32_C(0xe11c7ff6) ^ (state->x4 & 0xfff7bfff) ^
                        (state->x10 & 0xfffffdff);
    uint32_t next_x4 = state->x4;
    uint32_t next_x10 = state->x10;
    uint32_t next_x28 = state->x28;

    for (int index = 0; index < 6; index++) {
        uint8_t value = hardware[(hardware_base + (uint32_t)index) % 6];
        const up_outer_digest_map *mapping = &up_outer_digest_hardware_maps[index];
        next_x27 ^= up_digest_route_byte(value, mapping->x27, 3);
        residual ^= up_digest_route_byte(value, mapping->residual, 2);
        next_x4 ^= up_digest_route_byte(value, mapping->x4, 2);
        next_x10 ^= up_digest_route_byte(value, mapping->x10, 2);
        next_x28 ^= up_digest_route_byte(value, mapping->x28, 2);
    }
    for (int index = 0; index < 13; index++) {
        uint8_t value = codec[4 + (codec_phase + (uint32_t)index) % 13];
        const up_outer_digest_map *mapping = &up_outer_digest_codec_maps[index];
        next_x27 ^= up_digest_route_byte(value, mapping->x27, 3);
        residual ^= up_digest_route_byte(value, mapping->residual, 2);
        next_x4 ^= up_digest_route_byte(value, mapping->x4, 2);
        next_x10 ^= up_digest_route_byte(value, mapping->x10, 2);
        next_x28 ^= up_digest_route_byte(value, mapping->x28, 2);
    }
    state->x0 = state->x27 ^ (next_x27 & UINT32_C(0xc7a9ffef)) ^ residual;
    state->x4 = next_x4;
    state->x10 = next_x10;
    state->x27 = next_x27;
    state->x28 = next_x28;
    state->counter--;
    return exit;
}

static bool up_apply_outer_digest_at_hardware_base(up_outer_digest *state,
                                                   const uint8_t hardware[6],
                                                   const uint8_t codec[33],
                                                   uint32_t hardware_base) {
    if (hardware_base >= 6) {
        return false;
    }
    for (int iteration = 0; iteration < 1024; iteration++) {
        uint32_t codec_phase = (state->codec_selector + UINT32_C(0x9fce6288)) % 13;
        bool exit = up_apply_outer_digest_step(state, hardware, codec, hardware_base,
                                               codec_phase);
        state->codec_selector--;
        if (exit) {
            return true;
        }
    }
    return false;
}

static bool up_outer_digest_initial_counter(uint32_t control, uint32_t seed,
                                            uint32_t *counter) {
    if (control != UINT32_C(0x60319d83) && control != UINT32_C(0x60319e4b) &&
        control != UINT32_C(0x60319d87)) {
        return false;
    }
    uint32_t base = UINT32_C(0x62477516);
    if (control == UINT32_C(0x60319d87)) {
        base += 4;
    }
    *counter = base + (seed + UINT32_C(0xf587d089)) % 7;
    return true;
}

// MARK: - Front

static void up_outer_front_words(const uint32_t table[UP_OUTER_WORDS], uint32_t base,
                                 const up_outer_digest *digest, uint32_t words[5],
                                 uint32_t *word2_core) {
    uint32_t word0_inputs[15] = {
        table[(base + 106) % UP_OUTER_WORDS], table[(base + 127) % UP_OUTER_WORDS],
        table[(base + 148) % UP_OUTER_WORDS], table[(base + 2) % UP_OUTER_WORDS],
        table[(base + 23) % UP_OUTER_WORDS], table[(base + 44) % UP_OUTER_WORDS],
        table[(base + 64) % UP_OUTER_WORDS], table[(14 * base + 134) % UP_OUTER_WORDS],
        table[(14 * base + 141) % UP_OUTER_WORDS], table[(14 * base + 51) % UP_OUTER_WORDS],
        table[(14 * base + 57) % UP_OUTER_WORDS], table[(14 * base + 9) % UP_OUTER_WORDS],
        table[(14 * base + 93) % UP_OUTER_WORDS], table[(14 * base + 99) % UP_OUTER_WORDS],
        digest->x0,
    };
    uint32_t word1_inputs[34] = {
        table[(base + 104) % UP_OUTER_WORDS], table[(base + 125) % UP_OUTER_WORDS],
        table[(base + 131) % UP_OUTER_WORDS], table[(base + 132) % UP_OUTER_WORDS],
        table[(base + 20) % UP_OUTER_WORDS], table[(base + 41) % UP_OUTER_WORDS],
        table[(base + 49) % UP_OUTER_WORDS], table[(base + 6) % UP_OUTER_WORDS],
        table[(base + 62) % UP_OUTER_WORDS], table[(base + 7) % UP_OUTER_WORDS],
        table[(base + 83) % UP_OUTER_WORDS], table[(base + 89) % UP_OUTER_WORDS],
        table[(base + 90) % UP_OUTER_WORDS], table[(14 * base + 10) % UP_OUTER_WORDS],
        table[(14 * base + 13) % UP_OUTER_WORDS], table[(14 * base + 136) % UP_OUTER_WORDS],
        table[(14 * base + 138) % UP_OUTER_WORDS], table[(14 * base + 14) % UP_OUTER_WORDS],
        table[(14 * base + 52) % UP_OUTER_WORDS], table[(14 * base + 55) % UP_OUTER_WORDS],
        table[(14 * base + 56) % UP_OUTER_WORDS], table[(14 * base + 94) % UP_OUTER_WORDS],
        table[(14 * base + 98) % UP_OUTER_WORDS], table[(14 * base + 134) % UP_OUTER_WORDS],
        table[(14 * base + 141) % UP_OUTER_WORDS], table[(14 * base + 51) % UP_OUTER_WORDS],
        table[(14 * base + 57) % UP_OUTER_WORDS], table[(14 * base + 9) % UP_OUTER_WORDS],
        table[(14 * base + 93) % UP_OUTER_WORDS], table[(14 * base + 99) % UP_OUTER_WORDS],
        digest->x10, digest->x27, digest->x4, digest->x0,
    };
    uint32_t word2_inputs[15] = {
        table[(base + 1) % UP_OUTER_WORDS], table[(base + 105) % UP_OUTER_WORDS],
        table[(base + 126) % UP_OUTER_WORDS], table[(base + 132) % UP_OUTER_WORDS],
        table[(base + 147) % UP_OUTER_WORDS], table[(base + 21) % UP_OUTER_WORDS],
        table[(base + 63) % UP_OUTER_WORDS], table[(base + 7) % UP_OUTER_WORDS],
        table[(base + 84) % UP_OUTER_WORDS], table[(base + 90) % UP_OUTER_WORDS],
        table[(14 * base + 14) % UP_OUTER_WORDS], table[(14 * base + 56) % UP_OUTER_WORDS],
        table[(14 * base + 98) % UP_OUTER_WORDS], table[(base + 49) % UP_OUTER_WORDS],
        digest->x10,
    };
    uint32_t word3_inputs[13] = {
        table[(base + 107) % UP_OUTER_WORDS], table[(base + 128) % UP_OUTER_WORDS],
        table[(base + 149) % UP_OUTER_WORDS], table[(base + 24) % UP_OUTER_WORDS],
        table[(base + 3) % UP_OUTER_WORDS], table[(base + 45) % UP_OUTER_WORDS],
        table[(base + 66) % UP_OUTER_WORDS], table[(base + 87) % UP_OUTER_WORDS],
        table[(14 * base + 10) % UP_OUTER_WORDS], table[(14 * base + 136) % UP_OUTER_WORDS],
        table[(14 * base + 52) % UP_OUTER_WORDS], table[(14 * base + 94) % UP_OUTER_WORDS],
        digest->x4,
    };
    uint32_t word4_inputs[11] = {
        table[(base + 109) % UP_OUTER_WORDS], table[(base + 130) % UP_OUTER_WORDS],
        table[(base + 25) % UP_OUTER_WORDS], table[(base + 46) % UP_OUTER_WORDS],
        table[(base + 67) % UP_OUTER_WORDS], table[(base + 88) % UP_OUTER_WORDS],
        table[(14 * base + 12) % UP_OUTER_WORDS], table[(14 * base + 137) % UP_OUTER_WORDS],
        table[(14 * base + 53) % UP_OUTER_WORDS], table[(14 * base + 95) % UP_OUTER_WORDS],
        digest->x28,
    };
    uint32_t core = up_outer_front_polynomial(word2_inputs, 15, outerFrontWord2CoreTerms,
                                              sizeof(outerFrontWord2CoreTerms) /
                                                  sizeof(outerFrontWord2CoreTerms[0]));
    *word2_core = core;
    words[0] = up_outer_front_polynomial(word0_inputs, 15, outerFrontWord0Terms,
                                         sizeof(outerFrontWord0Terms) /
                                             sizeof(outerFrontWord0Terms[0]));
    words[1] = up_outer_front_polynomial(word1_inputs, 34, outerFrontWord1Terms,
                                         sizeof(outerFrontWord1Terms) /
                                             sizeof(outerFrontWord1Terms[0]));
    words[2] = core ^ up_outer_front_polynomial(word2_inputs, 15, outerFrontWord2ExtraTerms,
                                                sizeof(outerFrontWord2ExtraTerms) /
                                                    sizeof(outerFrontWord2ExtraTerms[0]));
    words[3] = up_outer_front_polynomial(word3_inputs, 13, outerFrontWord3Terms,
                                         sizeof(outerFrontWord3Terms) /
                                             sizeof(outerFrontWord3Terms[0]));
    words[4] = up_outer_front_polynomial(word4_inputs, 11, outerFrontWord4Terms,
                                         sizeof(outerFrontWord4Terms) /
                                             sizeof(outerFrontWord4Terms[0]));
}

static void up_outer_front_source_prefix(const uint32_t table[UP_OUTER_WORDS], uint32_t base,
                                         const uint32_t words[5], uint8_t output[12]) {
    uint32_t common = words[1] ^ words[4] >> 11 ^ 0x3b;
    for (size_t index = 0; index < 12; index++) {
        uint32_t offsets0 = outerFrontSourceExtras[index][0];
        uint32_t offsets1 = outerFrontSourceExtras[index][1];
        uint32_t offsets2 = outerFrontSourceExtras[index][2];
        output[index] = (uint8_t)(common ^ table[(base + offsets0) % UP_OUTER_WORDS] ^
                                  table[(base + offsets1) % UP_OUTER_WORDS] >> 9 ^
                                  table[(base + offsets2) % UP_OUTER_WORDS] >> 22);
    }
}

static void up_outer_front_source_tail(const uint32_t table[UP_OUTER_WORDS], uint32_t base,
                                       uint32_t old_word1, uint32_t old_word4,
                                       uint8_t output[4]) {
    static const uint32_t pairs[4][3] = {
        {36, 160, 118}, {159, 116, 74}, {115, 72, 30}, {71, 28, 153},
    };
    for (size_t index = 0; index < 4; index++) {
        output[index] = (uint8_t)(table[(7 * base + pairs[index][0]) % UP_OUTER_WORDS]) ^
                        (uint8_t)old_word1 ^ (uint8_t)(old_word4 >> 13) ^
                        (uint8_t)(table[(7 * base + pairs[index][1]) % UP_OUTER_WORDS] >> 17) ^
                        (uint8_t)(table[(7 * base + pairs[index][2]) % UP_OUTER_WORDS] >> 7) ^
                        0xd3;
    }
}

static void up_derive_outer_hook_seeds(const uint32_t table[UP_OUTER_WORDS], uint32_t base,
                                       const up_outer_digest *digest, uint32_t word2_core,
                                       up_outer_hook_seeds *hooks) {
    hooks->even = digest->x28 ^ digest->x0 >> 15;
    uint32_t odd_inputs[12] = {
        table[(14 * base + 55) % UP_OUTER_WORDS], table[(14 * base + 13) % UP_OUTER_WORDS],
        table[(14 * base + 138) % UP_OUTER_WORDS],
        up_rotl32(table[(14 * base + 141) % UP_OUTER_WORDS], 27),
        up_rotl32(table[(14 * base + 99) % UP_OUTER_WORDS], 27),
        up_rotl32(table[(14 * base + 57) % UP_OUTER_WORDS], 27),
        up_rotl32(table[(14 * base + 134) % UP_OUTER_WORDS], 27),
        up_rotl32(table[(14 * base + 9) % UP_OUTER_WORDS], 27),
        up_rotl32(table[(14 * base + 93) % UP_OUTER_WORDS], 27),
        up_rotl32(table[(14 * base + 51) % UP_OUTER_WORDS], 27), digest->x27,
        up_rotl32(digest->x0, 27),
    };
    hooks->odd = up_outer_hook_polynomial(odd_inputs, 12, outerHookOddTerms,
                                          sizeof(outerHookOddTerms) /
                                              sizeof(outerHookOddTerms[0]));
    hooks->tail = word2_core ^ word2_core >> 21 ^ 0xea794ee0;
}

static bool up_apply_outer_front(uint32_t table[UP_OUTER_WORDS], uint32_t base,
                                 up_outer_state *state, uint32_t x1, uint32_t counter_seed,
                                 up_outer_hook_seeds *hooks) {
    if (base >= UP_OUTER_WORDS || state->hardware_index >= 6) {
        return false;
    }
    uint32_t counter = 0;
    if (!up_outer_digest_initial_counter(x1, counter_seed, &counter)) {
        return false;
    }
    up_outer_digest digest = {
        .x0 = state->words[0],
        .x4 = state->words[3],
        .x10 = state->words[2],
        .x27 = state->words[1],
        .x28 = state->words[4],
        .counter = counter,
        .hardware_selector = 0,
        .codec_selector = UINT32_C(0x60319d93),
    };
    uint32_t hardware_base = ((uint32_t)state->hardware_index + 2) % 6;
    uint8_t digest_codec[33];
    memcpy(digest_codec, state->codec, sizeof(digest_codec));
    if (!up_apply_outer_digest_at_hardware_base(&digest, state->hardware, digest_codec,
                                                hardware_base)) {
        return false;
    }
    uint32_t old_word1 = state->words[1];
    uint32_t old_word4 = state->words[4];
    uint32_t words[5];
    uint32_t word2_core = 0;
    up_outer_front_words(table, base, &digest, words, &word2_core);
    up_derive_outer_hook_seeds(table, base, &digest, word2_core, hooks);
    uint8_t prefix[12];
    uint8_t tail[4];
    up_outer_front_source_prefix(table, base, words, prefix);
    up_outer_front_source_tail(table, base, old_word1, old_word4, tail);
    memcpy(state->words, words, sizeof(words));
    memcpy(state->source, prefix, sizeof(prefix));
    memcpy(state->source + 12, tail, sizeof(tail));
    return true;
}

// MARK: - Byte transforms

static void up_pair_transform(const uint32_t table[UP_OUTER_WORDS], uint32_t even_seed,
                              uint32_t odd_seed, uint32_t even_index, uint32_t odd_index,
                              uint8_t output[100]) {
    uint32_t a = even_index;
    uint32_t b;
    uint32_t c;
    for (size_t index = 0; index < 50; index++) {
        a = even_index;
        b = (a + 42) % UP_OUTER_WORDS;
        c = (a + 41) % UP_OUTER_WORDS;
        output[index * 2] = (uint8_t)(even_seed ^ (table[a] >> 9) ^ table[b] ^
                                      (table[c] >> 23) ^ 0x6d);
        even_index = c;

        a = odd_index;
        b = (a + 42) % UP_OUTER_WORDS;
        c = (a + 82) % UP_OUTER_WORDS;
        output[index * 2 + 1] = (uint8_t)(odd_seed ^ (table[a] >> 19) ^ table[b] ^
                                          (table[c] >> 13) ^ 0x87);
        odd_index = (2 * a + 41) % UP_OUTER_WORDS;
    }
}

static void up_tail_transform(const uint32_t table[UP_OUTER_WORDS], uint32_t seed,
                              uint32_t table_index, uint8_t output[140]) {
    for (size_t index = 0; index < 140; index++) {
        uint32_t a = table_index;
        uint32_t b = (a + 42) % UP_OUTER_WORDS;
        uint32_t c = (a + 83) % UP_OUTER_WORDS;
        output[index] = (uint8_t)(seed ^ (table[a] >> 18) ^ table[b] ^
                                  (table[c] >> 2) ^ 0xb8);
        table_index = (table_index + UP_OUTER_WORDS - 1) % UP_OUTER_WORDS;
    }
}

static void up_writer_transform(const uint32_t table[UP_OUTER_WORDS],
                                const uint32_t controls[140], uint32_t seed,
                                uint32_t table_index, uint8_t output[140]) {
    for (size_t index = 0; index < 140; index++) {
        output[index] = (uint8_t)(controls[index] >> 11) ^ (uint8_t)seed ^
                        (uint8_t)(table[table_index] >> 19) ^
                        (uint8_t)table[(table_index + 42) % UP_OUTER_WORDS] ^
                        (uint8_t)(table[(table_index + 82) % UP_OUTER_WORDS] >> 17) ^ 0xd2;
        table_index = (table_index + 36) % UP_OUTER_WORDS;
    }
}

static uint32_t up_writer_seed_step(uint32_t seed) {
    uint32_t phase = (seed + UINT32_C(0xf587d953)) % 167;
    return UINT32_C(0x0a782f77) + (phase + 124) % 167;
}

static uint32_t up_optional_first_index(uint32_t seed) {
    uint32_t phase = (seed + UINT32_C(0xf587d4ee)) % 167;
    return (phase + 114) % 167;
}

static uint32_t up_optional_decode(uint32_t word) {
    int64_t positive = (int64_t)(word & UINT32_C(0xddb15cc4));
    int64_t negative = (int64_t)(word & ~UINT32_C(0xddb15cc4));
    int64_t remainder = -(positive - negative) % 300;
    if (remainder < 0) {
        remainder += 300;
    }
    int64_t centered = remainder;
    if (centered >= 140) {
        centered -= 300;
    }
    uint8_t value = (uint8_t)(centered + 4);
    uint8_t low = (uint8_t)((value - (uint8_t)(2 * (value & 0xf0))) ^ 0x02);
    uint32_t high = (remainder >= 140 && remainder < 184) ? 0x100 : 0;
    return UINT32_C(0x976dec00) | high | low;
}

static bool up_outer_optional_active(uint32_t input) {
    return (input & 0xffffff00) == UINT32_C(0x976dec00) &&
           ((uint8_t)input >= 0x80 || (uint8_t)input == 0x0d);
}

static bool up_optional_transform(uint32_t input, uint32_t selector, uint32_t *output) {
    const uint32_t input_base = UINT32_C(0x976dec00);
    if (selector != 0x5d5c || (input & 0xffffff00) != input_base) {
        return false;
    }
    uint32_t value = input & 0xff;
    uint32_t delta;
    if ((value & 2) == 0) {
        delta = 0x182;
    } else if ((value & 0x0c) != 0) {
        delta = 0x17a;
    } else if ((value & 0x70) == 0x70) {
        delta = 0x09a;
    } else {
        delta = 0x19a;
    }
    *output = input_base + ((value + delta) & 0x1ff);
    return true;
}

// MARK: - Cycle

static bool up_apply_outer_cycle_with_byte(up_outer_state *state, uint8_t current_byte) {
    if (state->hardware_index >= 6) {
        return false;
    }
    uint32_t h[6];
    for (int index = 0; index < 6; index++) {
        h[index] = state->hardware[(state->hardware_index + index) % 6];
    }
    uint32_t current = current_byte;
    uint32_t c4 = state->codec[4];
    uint32_t c5 = state->codec[5];
    uint32_t c7 = state->codec[7];
    uint32_t c8 = state->codec[8];
    uint32_t c9 = state->codec[9];
    uint32_t c10 = state->codec[10];
    uint32_t c12 = state->codec[12];
    uint32_t c13 = state->codec[13];
    uint32_t c14 = state->codec[14];
    uint32_t c15 = state->codec[15];
    uint32_t c16 = state->codec[16];

    state->words[0] ^= h[0] << 5 ^ h[1] << 8 ^ up_rotl32(h[2], 30) ^ current << 3 ^
                       current << 9 ^ current << 20;
    state->words[1] ^= h[3] << 4 ^ h[4] << 14 ^ h[5] << 18 ^ current << 3 ^ current << 10 ^
                       up_rotl32(current, 30) ^ up_rotl32(c8, 26) ^ c10 << 14 ^ c12 << 10;
    state->words[2] ^= h[1] << 7 ^ h[2] << 2 ^ h[2] << 15 ^ h[3] << 12 ^ h[3] << 18 ^
                       up_rotl32(h[4], 28) ^ current << 5 ^ current << 6 ^ current << 13 ^
                       current << 16 ^ up_rotl32(current, 28) ^ c5 << 16 ^ c7 << 5 ^
                       up_rotl32(c10, 25) ^ c12 << 17 ^ c14 << 7 ^ c16 << 23;
    state->words[3] ^= h[0] << 12 ^ h[1] << 22 ^ h[5] << 1 ^ current << 2 ^ current << 3 ^
                       current << 15 ^ current << 21 ^ current << 23 ^ up_rotl32(c5, 28) ^
                       c7 << 19 ^ c9 << 4;
    state->words[4] ^= up_rotl32(h[0], 26) ^ h[4] << 1 ^ h[5] << 11 ^ current << 7 ^
                       current << 11 ^ current << 16 ^ current << 18 ^
                       up_rotl32(current, 28) ^ c4 << 3 ^ up_rotl32(c13, 28) ^ c15 << 14;

    uint64_t index_value = state->hardware_index;
    state->cycle_registers[0] = index_value + 1;
    state->cycle_registers[1] = UINT64_C(0xffe67ddb) + index_value;
    state->cycle_registers[2] = h[2];
    state->cycle_registers[3] = index_value >> 2;
    state->cycle_registers[4] = h[5];
    return true;
}

// MARK: - Post-round

static uint32_t up_post_round_tap_mix(uint32_t tap82, uint32_t tap41, uint32_t tap124,
                                      uint32_t tap166) {
    return UINT32_C(0x8901d237) ^ (tap82 & 0x010a2108) ^ (tap41 & 0x40300201) ^
           (tap82 & tap41 & 0x40200100) ^ (tap124 & 0x03050000) ^
           (tap82 & tap124 & 0x21400000) ^ (tap41 & tap124 & 0x00240000) ^
           (tap82 & tap41 & tap124 & 0x00600000) ^ (tap166 & 0x14800490) ^
           (tap82 & tap166 & 0x10020580) ^ (tap41 & tap166 & 0x00000840) ^
           (tap82 & tap41 & tap166 & 0x00000100) ^ (tap124 & tap166 & 0x10800000) ^
           (tap82 & tap124 & tap166 & 0x10400000) ^
           (tap82 & tap41 & tap124 & tap166 & 0x00400000);
}

static void up_post_round_step(uint32_t x14, uint32_t x16, uint32_t tap82, uint32_t tap41,
                               uint32_t tap124, uint32_t tap166, uint32_t *next_x14,
                               uint32_t *next_x16) {
    uint32_t next16 = x16 ^ up_post_round_tap_mix(tap82, tap41, tap124, tap166);
    uint32_t next14 = x14 ^ next16 ^ 0x0f015c57;
    *next_x14 = next14;
    *next_x16 = next16;
}

static bool up_apply_outer_post_round(uint32_t table[UP_OUTER_WORDS], uint32_t base,
                                      up_outer_state *state, uint32_t *seed) {
    if (base >= UP_OUTER_WORDS) {
        return false;
    }
    uint32_t x14 = state->words[2];
    uint32_t x16 = state->words[0];
    uint32_t writer_seed = state->words[4];
    uint32_t writer_table_index = 0;
    uint32_t controls[140];
    if (seed != NULL) {
        writer_table_index = (*seed + UINT32_C(0xf587d089)) % UP_OUTER_WORDS;
    }
    uint32_t indexes[4] = {
        (base + 77) % UP_OUTER_WORDS,
        (base + 36) % UP_OUTER_WORDS,
        (base + 119) % UP_OUTER_WORDS,
        (base + 161) % UP_OUTER_WORDS,
    };
    for (size_t iteration = 0; iteration < 140; iteration++) {
        controls[iteration] = x16;
        up_post_round_step(x14, x16, table[indexes[0]], table[indexes[1]], table[indexes[2]],
                           table[indexes[3]], &x14, &x16);
        if (seed != NULL) {
            *seed = up_writer_seed_step(*seed);
        }
        for (size_t index = 0; index < 4; index++) {
            indexes[index] = (indexes[index] + 36) % UP_OUTER_WORDS;
        }
    }
    state->words[0] = x16;
    state->words[2] = x14;
    if (seed != NULL) {
        uint8_t output[140];
        up_writer_transform(table, controls, writer_seed, writer_table_index, output);
        memcpy(state->writer, output, sizeof(output));
        memcpy(state->source + 92, output, sizeof(state->source) - 92);
    }
    return true;
}

// MARK: - Full iteration

static uint32_t up_advance_outer_seed(uint32_t seed, uint32_t iterations) {
    if (iterations == 0) {
        return seed;
    }
    uint32_t phase = up_writer_seed_step(seed) - UINT32_C(0x0a782f77);
    phase = (phase + 36 * ((iterations - 1) % 167)) % 167;
    return UINT32_C(0x0a782f77) + phase;
}

static bool up_apply_outer_full_iteration(uint32_t table[UP_OUTER_WORDS], uint32_t *base,
                                          up_outer_state *state, up_outer_control *control,
                                          uint32_t *next) {
    uint32_t initial_seed = control->counter_seed;
    uint32_t first_optional_index = up_optional_first_index(initial_seed);
    if (first_optional_index >= UP_OUTER_WORDS) {
        return false;
    }
    uint32_t encoded_optional_index = table[first_optional_index] ^ UINT32_C(0x224ea33b);
    uint32_t second_optional_index = encoded_optional_index % UP_OUTER_WORDS;
    uint32_t optional_input = up_optional_decode(table[second_optional_index]);
    state->optional_word = optional_input;
    if (up_outer_optional_active(optional_input)) {
        uint32_t transformed = 0;
        if (!up_optional_transform(optional_input, 0x5d5c, &transformed)) {
            return false;
        }
        state->optional_word = transformed;
    }
    static const uint8_t selection_state[32] = {
        0x3b, 0x49, 0xf5, 0xf1, 0xb3, 0x5c, 0x4c, 0xe9,
        0xa1, 0xb9, 0x92, 0x63, 0x6a, 0xd5, 0xb9, 0x2c,
        0x2d, 0xf3, 0xfd, 0x98, 0x4b, 0xcd, 0x22, 0x37,
        0x4b, 0x63, 0x86, 0x18, 0x23, 0xd3, 0x34, 0x66,
    };
    memcpy(state->selection_state, selection_state, sizeof(selection_state));
    up_outer_hook_seeds hooks;
    if (!up_apply_outer_front(table, *base, state, control->x1, control->counter_seed, &hooks)) {
        return false;
    }
    uint32_t even_seed = up_advance_outer_seed(initial_seed, (144 * *base + 5) % UP_OUTER_WORDS);
    uint32_t odd_seed = up_advance_outer_seed(initial_seed, (144 * *base + 129) % UP_OUTER_WORDS);
    uint32_t even_index = (even_seed + UINT32_C(0xf587d089)) % UP_OUTER_WORDS;
    uint32_t odd_index = (odd_seed + UINT32_C(0xf587d089)) % UP_OUTER_WORDS;
    uint8_t pair[100];
    up_pair_transform(table, hooks.even, hooks.odd, even_index, odd_index, pair);
    memcpy(state->source + 32, pair, sizeof(pair));
    uint32_t tail_seed = up_advance_outer_seed(initial_seed, (139 * *base) % UP_OUTER_WORDS);
    uint32_t tail_index = (tail_seed + UINT32_C(0xf587d089)) % UP_OUTER_WORDS;
    up_tail_transform(table, hooks.tail, tail_index, state->tail);
    if (!up_apply_outer_pre_round(table, *base, state)) {
        return false;
    }
    if (!up_apply_outer_table_round(table, *base, state, next)) {
        return false;
    }
    control->counter_seed = up_advance_outer_seed(
        control->counter_seed, (139 * *base + 29) % UP_OUTER_WORDS);
    if (!up_apply_outer_post_round(table, *base, state, &control->counter_seed)) {
        return false;
    }
    control->x1 = UINT32_C(0x60319e4b);
    return true;
}

// MARK: - Native stop

static bool up_native_outer_stop_step(const uint32_t words[5], uint32_t *accumulator) {
    const uint32_t target = UINT32_C(0x05010000);
    uint32_t w11 = target ^ UINT32_C(0x050183f6);
    uint32_t w9 = words[3] ^ UINT32_C(0x189c788b) ^ words[2];
    uint32_t w10 = words[1];
    w9 |= w10 ^ UINT32_C(0xdc6e37ea);
    uint32_t w12 = words[4] ^ UINT32_C(0xc7c208dc);
    uint32_t w14 = words[2] ^ UINT32_C(0x00000c09);
    uint32_t w13 = words[2] ^ UINT32_C(0x399b2000);
    w13 = (uint32_t)(((uint64_t)w14 << 32 | w13) >> 13);
    w14 = w11 + UINT32_C(0xfa8e2a8c);
    w10 = (w14 ^ w10) & w12 & w13;
    w9 |= w10;
    w10 = UINT32_C(0x0fc20444) & (w9 << 1);
    w9 = w9 - w10 + UINT32_C(0x87e10222);
    w10 = (*accumulator ^ UINT32_C(0x5db37cfe)) & (w9 ^ UINT32_C(0x87e10222));
    w9 = (w9 & UINT32_C(0x4d191d94)) ^ w10;
    *accumulator = w9 ^ UINT32_C(0x15ab616a);
    return w9 == target;
}

// MARK: - Root cursor

bool up_typed_root_cursor(const uint8_t hardware[6], int *cursor) {
    static const uint32_t factors[6] = {0, 13, 15, 11, 19, 9};
    uint32_t multiplier = UINT32_C(0x5f64ac89);
    uint32_t hash = 0;
    uint32_t polynomial = 0;
    for (size_t index = 0; index < 6; index++) {
        uint32_t value = hardware[index];
        hash ^= value * multiplier + UINT32_C(0x1b4591cd);
        polynomial = polynomial * factors[index] + value;
        multiplier += UINT32_C(0x34139);
    }
    *cursor = 1 + (int)((hash ^ polynomial) % 12);
    return true;
}

// MARK: - Source assembly

static void up_selection_source_from_state(const up_outer_state *state, size_t source_bytes,
                                           uint8_t output[UP_TYPED_MAX_SOURCE_BYTES]) {
    uint8_t full[UP_TYPED_SOURCE_PREFIX_BYTES + 16 * UP_TYPED_MAX_SELECTION_MODULUS];
    memset(full, 0, sizeof(full));
    memcpy(full, state->source, sizeof(state->source));
    memcpy(full + 224, state->writer + 132, 8);
    memcpy(full + 232, state->tail + 40, 88);
    memcpy(output, full, source_bytes);
}

bool up_typed_derive_selection_source(up_context *ctx, const uint8_t *container,
                                      size_t container_length, const uint8_t hardware[6],
                                      uint8_t source[UP_TYPED_MAX_SOURCE_BYTES],
                                      size_t *source_length, up_typed_layout *layout) {
    memset(layout, 0, sizeof(*layout));
    if (container_length < 4 + 13 + UP_TYPED_EXTENDED_TRAILER_BYTES) {
        return up_fail(ctx, "current SIDB container has an unsupported version or truncated header");
    }
    if (container[0] != (uint8_t)(UP_TYPED_CONTAINER_VERSION >> 24) ||
        container[1] != (uint8_t)(UP_TYPED_CONTAINER_VERSION >> 16) ||
        container[2] != (uint8_t)(UP_TYPED_CONTAINER_VERSION >> 8) ||
        container[3] != (uint8_t)(UP_TYPED_CONTAINER_VERSION)) {
        return up_fail(ctx, "current SIDB container has an unsupported version or truncated header");
    }
    uint32_t table[UP_OUTER_WORDS];
    memcpy(table, currentOuterInitialTable, sizeof(table));
    up_outer_state state;
    memset(&state, 0, sizeof(state));
    memcpy(state.words, currentOuterInitialWords, sizeof(state.words));
    state.optional_word = UINT32_C(0x976dec8d);
    memcpy(state.hardware, hardware, 6);

    const int maximum_outer_iterations = 4096;
    const size_t maximum_codec_bytes = (size_t)(maximum_outer_iterations + 2) / 11;
    size_t available = container_length - 4 - UP_TYPED_EXTENDED_TRAILER_BYTES;
    if (available > maximum_codec_bytes) {
        available = maximum_codec_bytes;
    }
    memcpy(state.codec + 4, container + 4, 13);

    up_outer_control control = {
        .x1 = UINT32_C(0x60319d83),
        .counter_seed = UINT32_C(0x0a782fec),
    };
    uint32_t base = UP_OUTER_INITIAL_BASE;
    uint32_t accumulator = UINT32_C(0xaf549e95);
    size_t cycles = 0;
    int iterations = (int)(11 * available) - 2;
    for (int iteration = 1; iteration <= iterations; iteration++) {
        uint32_t next = 0;
        if (!up_apply_outer_full_iteration(table, &base, &state, &control, &next)) {
            memset(&state, 0, sizeof(state));
            return up_fail(ctx, "typed current outer stage failed");
        }
        base = next;
        if (iteration >= 9 && (iteration - 9) % 11 == 0) {
            cycles++;
            if (!up_apply_outer_cycle_with_byte(&state, container[4 + cycles - 1])) {
                memset(&state, 0, sizeof(state));
                return up_fail(ctx, "typed current outer cycle failed");
            }
            control.x1 = UINT32_C(0x60319d87);
            if (cycles >= 14 && up_native_outer_stop_step(state.words, &accumulator)) {
                size_t body_offset = 4 + cycles;
                size_t body_bytes = container_length - body_offset -
                                    UP_TYPED_EXTENDED_TRAILER_BYTES;
                layout->codec_bytes = (int)cycles;
                layout->payload_offset = (int)body_offset;
                layout->payload_bytes = (int)body_bytes;
                layout->outer_iterations = iteration;
                if (body_bytes == 0 || body_bytes % UP_TYPED_SELECTION_BLOCK_BYTES != 0 ||
                    body_bytes > UP_TYPED_MAX_PAYLOAD_BYTES) {
                    memset(&state, 0, sizeof(state));
                    return up_fail(ctx, "current SIDB has invalid body geometry");
                }
                uint32_t count = UINT32_C(0x0976dec8) ^ (state.optional_word >> 4);
                if (count == 0 || count > UP_TYPED_MAX_SELECTION_MODULUS) {
                    memset(&state, 0, sizeof(state));
                    return up_fail(ctx, "current SIDB selection modulus is outside mapped profile");
                }
                int root_cursor = 0;
                up_typed_root_cursor(hardware, &root_cursor);
                layout->root_cursor = root_cursor;
                layout->selector_modulus = (int)count;
                layout->source_bytes =
                    UP_TYPED_SOURCE_PREFIX_BYTES + 16 * (int)count;
                layout->selected_slot = (int)(container[body_offset - 1] % count);
                up_selection_source_from_state(&state, (size_t)layout->source_bytes, source);
                *source_length = (size_t)layout->source_bytes;
                memset(table, 0, sizeof(table));
                memset(&state, 0, sizeof(state));
                return true;
            }
        }
    }
    memset(table, 0, sizeof(table));
    memset(&state, 0, sizeof(state));
    return up_fail(ctx, "current SIDB codec did not reach the native exit within its bounded input");
}

bool up_typed_validate_container_authentication(up_context *ctx, const uint8_t *container,
                                                size_t container_length, const uint8_t *source,
                                                size_t source_length) {
    if (source_length < UP_TYPED_SOURCE_PREFIX_BYTES + 16 ||
        source_length > UP_TYPED_MAX_SOURCE_BYTES ||
        (source_length - UP_TYPED_SOURCE_PREFIX_BYTES) % 16 != 0 ||
        container_length < 16) {
        return up_fail(ctx, "invalid SIDB authentication input geometry");
    }
    uint8_t key[16];
    for (size_t index = 0; index < 16; index++) {
        key[index] = source[index] ^ 0x1b;
    }
    uint8_t digest[16];
    up_md5(container, container_length - 16, digest);
    uint8_t expected[16];
    bool encrypted = up_aes_encrypt_block(key, digest, expected);
    memset(key, 0, sizeof(key));
    memset(digest, 0, sizeof(digest));
    if (!encrypted) {
        memset(expected, 0, sizeof(expected));
        return up_fail(ctx, "SIDB container authentication failed");
    }
    uint8_t difference = 0;
    for (size_t index = 0; index < 16; index++) {
        difference |= expected[index] ^ container[container_length - 16 + index];
    }
    memset(expected, 0, sizeof(expected));
    if (difference != 0) {
        return up_fail(ctx, "SIDB container authentication failed");
    }
    return true;
}
