//
//  up_typed_class.c
//  CUnfairPlay
//
//  Account class key derivation and the class-value authentication gate.
//  Ported from internal/recovery/account_class_*.go, class_join.go,
//  class_workspace_*.go, and the value window transform in valu_transform.go.
//

#include "up_typed.h"
#include "up_crypto.h"
#include "up_typed_tables.h"

#include <stdlib.h>
#include <string.h>

#define UP_CLASS_MODULUS 32767

typedef struct {
    uint16_t product[9];
    uint16_t seed;
    uint16_t exponent;
    uint16_t current[9];
} up_class_state;

static uint32_t up_class_be32(const uint8_t *bytes) {
    return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 | (uint32_t)bytes[2] << 8 |
           (uint32_t)bytes[3];
}

static void up_class_put_be32(uint8_t *bytes, uint32_t value) {
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

static void up_class_put_le32(uint8_t *bytes, uint32_t value) {
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
    bytes[2] = (uint8_t)(value >> 16);
    bytes[3] = (uint8_t)(value >> 24);
}

static uint16_t up_modular_power(uint16_t base, uint16_t exponent) {
    uint64_t value = base;
    uint64_t result = 1;
    uint64_t remaining = exponent;
    while (remaining != 0) {
        if (remaining & 1u) {
            result = result * value % UP_CLASS_MODULUS;
        }
        value = value * value % UP_CLASS_MODULUS;
        remaining >>= 1;
    }
    return (uint16_t)result;
}

static void up_workspace_initialize(up_class_state *state, uint16_t word) {
    memset(state, 0, sizeof(*state));
    state->exponent = (uint16_t)(word % UP_CLASS_MODULUS + 1);
    state->seed = (uint16_t)(word % UP_CLASS_MODULUS);
    for (int index = 0; index < 9; index++) {
        uint32_t base = ((uint32_t)state->exponent + (uint32_t)index) % UP_CLASS_MODULUS;
        state->product[index] = up_modular_power((uint16_t)base, state->exponent);
        state->current[index] = state->seed;
    }
}

static uint16_t up_power_factor(const int *components) {
    uint64_t norm = 0;
    for (int index = 0; index < 3; index++) {
        norm += (uint64_t)components[index] * (uint64_t)components[index];
    }
    norm %= UP_CLASS_MODULUS;
    uint64_t square = norm * norm % UP_CLASS_MODULUS;
    uint64_t fourth = square * square % UP_CLASS_MODULUS;
    uint64_t eighth = fourth * fourth % UP_CLASS_MODULUS;
    uint64_t sixteenth = eighth * eighth % UP_CLASS_MODULUS;
    uint64_t thirty_second = sixteenth * sixteenth % UP_CLASS_MODULUS;
    uint64_t value = thirty_second * eighth % UP_CLASS_MODULUS;
    value = value * fourth % UP_CLASS_MODULUS;
    value = value * norm % UP_CLASS_MODULUS;
    return (uint16_t)value;
}

static void up_schedule_cell(up_class_state *state, int row, int column) {
    int position = row * 3 + column;
    uint32_t force = 0;
    for (int other = 0; other < 3; other++) {
        if (other == row) {
            continue;
        }
        int difference[3];
        for (int coordinate = 0; coordinate < 3; coordinate++) {
            int left = state->product[row * 3 + coordinate];
            int right = state->product[other * 3 + coordinate];
            difference[coordinate] = (left + UP_CLASS_MODULUS - right) % UP_CLASS_MODULUS;
        }
        uint32_t weight = up_power_factor(difference);
        uint32_t delta = (uint32_t)state->product[other * 3 + column] -
                         (uint32_t)state->product[position];
        force += delta * weight;
    }
    uint32_t exponent = (uint32_t)state->product[position] + state->seed +
                        state->current[position];
    uint32_t power = up_modular_power(5, (uint16_t)(exponent % 150));
    uint32_t forward = (force + power + state->seed) % UP_CLASS_MODULUS;
    uint32_t current = forward + state->current[position];
    state->current[position] = (uint16_t)(current % UP_CLASS_MODULUS);
    state->product[position] = (uint16_t)(((uint32_t)state->product[position] + current) %
                                          UP_CLASS_MODULUS);
}

static void up_schedule_pass(up_class_state *state) {
    for (int column = 0; column < 3; column++) {
        for (int row = 0; row < 3; row++) {
            up_schedule_cell(state, row, column);
        }
    }
}

static uint32_t up_polynomial_word(const uint16_t product[9]) {
    uint32_t diagonal0 = (uint32_t)product[0] + product[8];
    uint32_t diagonal1 = (uint32_t)product[1] + product[3];
    uint32_t diagonal2 = (uint32_t)product[2] + product[4] + product[6];
    uint32_t diagonal3 = (uint32_t)product[5] + product[7];
    return diagonal0 + (diagonal1 << 8) + (diagonal2 << 16) + (diagonal3 << 24);
}

static uint8_t up_galois_multiply(uint8_t left, uint8_t right) {
    uint8_t result = 0;
    for (int index = 0; index < 8; index++) {
        if (right & 1u) {
            result ^= left;
        }
        uint8_t high = left & 0x80;
        left = (uint8_t)(left << 1);
        if (high != 0) {
            left ^= 0x1b;
        }
        right >>= 1;
    }
    return result;
}

bool up_typed_account_class_key(up_context *ctx, const uint8_t hardware[6], uint32_t user,
                                uint32_t key_id, uint8_t key[16]) {
    uint8_t message[17 + 6 + 4 + 4 + 2 + 12];
    size_t cursor = 0;
    memcpy(message + cursor, accountClassDigestPrefix, sizeof(accountClassDigestPrefix));
    cursor += sizeof(accountClassDigestPrefix);
    memcpy(message + cursor, hardware, 6);
    cursor += 6;
    up_class_put_be32(message + cursor, key_id);
    cursor += 4;
    up_class_put_be32(message + cursor, user);
    cursor += 4;
    message[cursor++] = 0xff;
    message[cursor++] = 0xff;
    memcpy(message + cursor, accountClassDigestSuffix, sizeof(accountClassDigestSuffix));
    cursor += sizeof(accountClassDigestSuffix);

    uint8_t digest[20];
    up_sha1(message, cursor, digest);
    memset(message, 0, sizeof(message));

    uint8_t first_operand[8];
    uint8_t operand[16];
    if (!up_aes_encrypt_block(accountClassAESKey, digest, operand)) {
        memset(digest, 0, sizeof(digest));
        return up_fail(ctx, "account class first operand failed");
    }
    memcpy(first_operand, operand, sizeof(first_operand));
    memset(operand, 0, sizeof(operand));

    uint8_t second_operand[8];
    for (int pass = 0; pass < 2; pass++) {
        uint16_t word = (uint16_t)((uint16_t)digest[16 + 2 * pass] << 8 |
                                   digest[17 + 2 * pass]);
        up_class_state state;
        up_workspace_initialize(&state, word);
        up_schedule_pass(&state);
        up_class_put_be32(second_operand + 4 * pass, up_polynomial_word(state.product));
        memset(&state, 0, sizeof(state));
    }
    memset(digest, 0, sizeof(digest));

    for (size_t index = 0; index < 16; index++) {
        uint8_t value = 0;
        for (size_t offset = 0; offset < 8; offset++) {
            value ^= up_galois_multiply(first_operand[(index + offset) % 8],
                                        second_operand[offset]);
        }
        key[index] = value;
    }
    memset(first_operand, 0, sizeof(first_operand));
    memset(second_operand, 0, sizeof(second_operand));
    return true;
}

static void up_record_valu_window(const up_typed_record *record, uint8_t window[16]) {
    // Registry leaves are 16 payload bytes with no tail, so the masked window
    // is four 32-bit words, matching deriveClassValuWindow(record, 0).
    uint8_t material[16];
    memcpy(material, record->payload, sizeof(material));
    uint8_t masked[16];
    for (size_t index = 0; index < sizeof(material); index++) {
        size_t position = (index + (size_t)record->mask_offset) % 16;
        masked[index] = material[index] ^ currentClassRecordMask[position];
    }
    for (size_t word = 0; word < 4; word++) {
        uint32_t value = up_class_be32(masked + 4 * word) * UINT32_C(0xa46fd0ff) +
                         UINT32_C(0xfe063531);
        up_class_put_be32(window + 4 * word, value);
    }
    memset(material, 0, sizeof(material));
    memset(masked, 0, sizeof(masked));
}

bool up_typed_authenticate_record(up_context *ctx, const uint8_t *sinf, size_t sinf_length,
                                  const up_typed_record *record, const uint8_t class_key[16],
                                  uint8_t precursor[16]) {
    memset(precursor, 0, 16);
    uint8_t valu[16];
    up_record_valu_window(record, valu);
    uint8_t model_key[16];
    if (!up_aes_decrypt_block(class_key, valu, model_key)) {
        memset(valu, 0, sizeof(valu));
        return up_fail(ctx, "class value block decryption failed");
    }
    memset(valu, 0, sizeof(valu));

    uint8_t iv[16];
    uint8_t ciphertext[16];
    if (!up_typed_sinf_key_probe(ctx, sinf, sinf_length, iv, ciphertext)) {
        memset(model_key, 0, sizeof(model_key));
        return false;
    }
    uint8_t plaintext[16];
    if (!up_aes_decrypt_block(model_key, ciphertext, plaintext)) {
        memset(model_key, 0, sizeof(model_key));
        memset(iv, 0, sizeof(iv));
        memset(ciphertext, 0, sizeof(ciphertext));
        return up_fail(ctx, "class key probe decryption failed");
    }
    static const uint8_t expected[8] = {0x00, 0x00, 0x00, 0x18, 'k', 'e', 'y', ' '};
    uint8_t difference = 0;
    for (size_t index = 0; index < 16; index++) {
        uint8_t value = plaintext[index] ^ iv[index];
        if (index < 8) {
            difference |= value ^ expected[index];
        }
    }
    memset(plaintext, 0, sizeof(plaintext));
    memset(iv, 0, sizeof(iv));
    memset(ciphertext, 0, sizeof(ciphertext));
    if (difference != 0) {
        memset(model_key, 0, sizeof(model_key));
        return up_fail(ctx, "class value probes a different enrollment key");
    }
    for (size_t index = 0; index < 16; index++) {
        precursor[index] = model_key[index] ^ 0x1b;
    }
    memset(model_key, 0, sizeof(model_key));
    bool accepted = false;
    if (!up_typed_validate_sinf_precursor(ctx, sinf, sinf_length, precursor, &accepted)) {
        memset(precursor, 0, 16);
        return false;
    }
    if (!accepted) {
        memset(precursor, 0, 16);
        return up_fail(ctx, "installed SINF does not authenticate the selected enrollment");
    }
    return true;
}

bool up_typed_pack_model(up_context *ctx, uint32_t user, uint32_t key_id,
                         const uint8_t precursor[16], uint8_t **model,
                         size_t *model_length) {
    *model = NULL;
    *model_length = 0;
    uint8_t *pack = calloc(1, UP_TYPED_MODEL_BYTES);
    if (pack == NULL) {
        return up_fail(ctx, "out of memory packing the enrollment model");
    }
    size_t cursor = 0;
    memcpy(pack, "FPSENR2\x00", 8);
    cursor += 8;
    pack[cursor++] = 2;
    pack[cursor++] = 0;
    pack[cursor++] = 0;
    pack[cursor++] = 0;
    uint32_t model_size = UP_TYPED_MODEL_BYTES;
    pack[cursor++] = (uint8_t)model_size;
    pack[cursor++] = (uint8_t)(model_size >> 8);
    pack[cursor++] = (uint8_t)(model_size >> 16);
    pack[cursor++] = (uint8_t)(model_size >> 24);
    memcpy(pack + cursor, typedEnrollmentAlgorithmIdentity,
           sizeof(typedEnrollmentAlgorithmIdentity));
    cursor += sizeof(typedEnrollmentAlgorithmIdentity);
    up_class_put_le32(pack + cursor, user);
    cursor += 4;
    up_class_put_le32(pack + cursor, key_id);
    cursor += 4;
    uint8_t model_key[16];
    for (size_t index = 0; index < 16; index++) {
        model_key[index] = precursor[index] ^ 0x1b;
    }
    memcpy(pack + cursor, model_key, 16);
    memset(model_key, 0, sizeof(model_key));
    cursor += 16;
    cursor += 16; // zero extension
    for (size_t block = 0; block < 16; block++) {
        for (size_t value = 0; value < 256; value++) {
            pack[cursor++] = (uint8_t)value;
        }
    }
    if (cursor != UP_TYPED_MODEL_BYTES) {
        memset(pack, 0, UP_TYPED_MODEL_BYTES);
        free(pack);
        return up_fail(ctx, "typed enrollment model has invalid size %zu", cursor);
    }
    *model = pack;
    *model_length = cursor;
    return true;
}
