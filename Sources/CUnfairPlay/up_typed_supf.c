//
//  up_typed_supf.c
//  CUnfairPlay
//
//  Signed keyfile validation and current-SINF authentication, ported from
//  internal/recovery/current_supf.go, sinf_candidate_validation.go, and the
//  SINF atom walk in internal/fairplay/sinf.go.
//

#include "up_typed.h"
#include "up_typed_rsa.h"
#include "up_crypto.h"

#include <string.h>

static bool up_typed_endswith(const char *value, const char *suffix) {
    size_t value_length = strlen(value);
    size_t suffix_length = strlen(suffix);
    if (suffix_length > value_length) {
        return false;
    }
    return memcmp(value + value_length - suffix_length, suffix, suffix_length) == 0;
}

static uint32_t up_be32(const uint8_t *bytes) {
    return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 | (uint32_t)bytes[2] << 8 |
           (uint32_t)bytes[3];
}

static bool up_read_atom(const uint8_t *blob, size_t start, size_t limit,
                         size_t *cursor, const uint8_t **payload_start,
                         const uint8_t **payload_end, char name[5]) {
    (void)start;
    size_t position = *cursor;
    if (position >= limit) {
        return false;
    }
    if (limit - position < 8) {
        return false;
    }
    uint32_t size = up_be32(blob + position);
    if (size < 8 || (size_t)size > limit - position) {
        return false;
    }
    if (name != NULL) {
        memcpy(name, blob + position + 4, 4);
        name[4] = '\0';
    }
    if (payload_start != NULL) {
        *payload_start = blob + position + 8;
    }
    if (payload_end != NULL) {
        *payload_end = blob + position + size;
    }
    *cursor = position + size;
    return true;
}

// MARK: - SUPF envelope

typedef struct {
    uint8_t variant;
    const uint8_t *signed_prefix;
    size_t signed_prefix_length;
    const uint8_t *certificate;
    size_t certificate_length;
    const uint8_t *signature;
    size_t signature_length;
} up_supf_envelope;

static bool up_parse_supf_envelope(up_context *ctx, const uint8_t *data, size_t length,
                                   up_supf_envelope *envelope) {
    memset(envelope, 0, sizeof(*envelope));
    if (length < 12) {
        return up_fail(ctx, "SUPF is truncated");
    }
    envelope->variant = data[0];
    if (envelope->variant == 1 || envelope->variant == 4) {
        size_t cursor = 4;
        if (envelope->variant == 1) {
            cursor += 20;
        }
        if (cursor > length || length - cursor < 4) {
            return up_fail(ctx, "SUPP header is truncated");
        }
        uint64_t pages = up_be32(data + cursor);
        cursor += 4;
        if (pages == 0 || length - cursor < 4 + 128 ||
            pages > (uint64_t)(length - cursor - 4 - 128) / 32) {
            return up_fail(ctx, "SUPP page records have invalid bounds");
        }
        size_t end = cursor + (size_t)pages * 32;
        uint64_t certificate_bytes = up_be32(data + end);
        size_t certificate_start = end + 4;
        if (certificate_bytes == 0 ||
            certificate_bytes != (uint64_t)(length - certificate_start - 128)) {
            return up_fail(ctx, "SUPP certificate and signature have invalid bounds");
        }
        size_t certificate_end = certificate_start + (size_t)certificate_bytes;
        envelope->signed_prefix = data;
        envelope->signed_prefix_length = end;
        envelope->certificate = data + certificate_start;
        envelope->certificate_length = certificate_end - certificate_start;
        envelope->signature = data + certificate_end;
        envelope->signature_length = length - certificate_end;
        return true;
    }
    if (envelope->variant != 3 && envelope->variant != 5) {
        return up_fail(ctx, "SUPF variant %u is unsupported", (unsigned)envelope->variant);
    }
    uint64_t outer_end = 8 + (uint64_t)up_be32(data + 4);
    if (outer_end < 12 || outer_end > length) {
        return up_fail(ctx, "SUPF outer payload has invalid bounds");
    }
    int architectures = (int)up_be32(data + 8);
    if (architectures < 1 || architectures > 32) {
        return up_fail(ctx, "SUPF architecture count is invalid");
    }
    size_t cursor = 12;
    for (int architecture = 0; architecture < architectures; architecture++) {
        if ((size_t)outer_end - cursor < 4 || cursor > (size_t)outer_end) {
            return up_fail(ctx, "SUPF architecture %d length is truncated", architecture);
        }
        uint32_t length_word = up_be32(data + cursor);
        size_t start = cursor + 4;
        size_t end = start + length_word;
        size_t minimum = 12 + (envelope->variant == 3 ? 20 : 0);
        if ((size_t)length_word < minimum || end > (size_t)outer_end) {
            return up_fail(ctx, "SUPF architecture %d has invalid bounds", architecture);
        }
        size_t page_count_offset = start + 8 + (envelope->variant == 3 ? 20 : 0);
        uint64_t page_count = up_be32(data + page_count_offset);
        uint64_t key_bytes = page_count * 32;
        if (key_bytes > (uint64_t)(end - (page_count_offset + 4)) ||
            page_count_offset + 4 + key_bytes != end) {
            return up_fail(ctx, "SUPF architecture %d page-key geometry is invalid", architecture);
        }
        cursor = end;
    }
    if (cursor != (size_t)outer_end || length - cursor < 4) {
        return up_fail(ctx, "SUPF architectures do not fill the signed prefix");
    }
    uint64_t certificate_bytes = up_be32(data + cursor);
    size_t certificate_start = cursor + 4;
    if (certificate_bytes < 1 || certificate_start + certificate_bytes > length ||
        length - (certificate_start + (size_t)certificate_bytes) < 4) {
        return up_fail(ctx, "SUPF certificate has invalid bounds");
    }
    size_t certificate_end = certificate_start + (size_t)certificate_bytes;
    uint64_t signature_bytes = up_be32(data + certificate_end);
    size_t signature_start = certificate_end + 4;
    size_t signature_end = signature_start + (size_t)signature_bytes;
    if (signature_bytes < 1 || signature_end != length) {
        return up_fail(ctx, "SUPF signature has invalid bounds");
    }
    envelope->signed_prefix = data;
    envelope->signed_prefix_length = (size_t)outer_end;
    envelope->certificate = data + certificate_start;
    envelope->certificate_length = certificate_end - certificate_start;
    envelope->signature = data + signature_start;
    envelope->signature_length = signature_end - signature_start;
    return true;
}

bool up_typed_validate_supf_files(up_context *ctx, const up_typed_inputs *inputs) {
    if (inputs == NULL) {
        return up_fail(ctx, "recovery inputs are unavailable");
    }
    int validated = 0;
    for (size_t index = 0; index < inputs->count; index++) {
        const up_typed_file *file = &inputs->files[index];
        bool is_supf = up_typed_endswith(file->suffix, ".supf");
        bool is_supp = up_typed_endswith(file->suffix, ".supp");
        if ((!is_supf && !is_supp) || file->length == 0) {
            continue;
        }
        up_supf_envelope envelope;
        if (!up_parse_supf_envelope(ctx, file->data, file->length, &envelope)) {
            return false;
        }
        bool package_class = envelope.variant == 1 || envelope.variant == 4;
        if (is_supp != package_class) {
            return up_fail(ctx, "keyfile %s has a variant inconsistent with its class",
                           file->suffix);
        }
        if (!up_typed_verify_signed_envelope(envelope.variant,
                                             envelope.signed_prefix,
                                             envelope.signed_prefix_length,
                                             envelope.certificate,
                                             envelope.certificate_length,
                                             envelope.signature,
                                             envelope.signature_length)) {
            return up_fail(ctx, "validate %s: FairPlay signed envelope is not authentic",
                           file->suffix);
        }
        validated++;
    }
    if (validated == 0) {
        return up_fail(ctx, "recovery requires one signed keyfile");
    }
    return true;
}

// MARK: - SINF

typedef struct {
    uint32_t user;
    uint32_t key_id;
    const uint8_t *private_bytes;
    size_t private_length;
} up_parsed_sinf;

// Walks one atom list and requires exactly one atom of each requested name.
static bool up_unique_atom(up_context *ctx, const uint8_t *blob, size_t start, size_t limit,
                           const char *name, const uint8_t **payload_start,
                           const uint8_t **payload_end) {
    int count = 0;
    size_t cursor = start;
    while (cursor < limit) {
        char type[5] = {0};
        const uint8_t *begin = NULL;
        const uint8_t *finish = NULL;
        if (!up_read_atom(blob, start, limit, &cursor, &begin, &finish, type)) {
            return up_fail(ctx, "SINF atom list is truncated");
        }
        if (strcmp(type, name) == 0) {
            count++;
            if (payload_start != NULL) {
                *payload_start = begin;
            }
            if (payload_end != NULL) {
                *payload_end = finish;
            }
        }
    }
    if (count != 1) {
        return up_fail(ctx, "SINF requires one \"%s\" atom, found %d", name, count);
    }
    return true;
}

static bool up_parse_sinf(up_context *ctx, const uint8_t *blob, size_t length,
                          up_parsed_sinf *parsed) {
    memset(parsed, 0, sizeof(*parsed));
    // Root: exactly one complete "sinf" atom.
    int roots = 0;
    size_t cursor = 0;
    size_t root_start = 0;
    size_t root_end = 0;
    while (cursor < length) {
        char type[5] = {0};
        const uint8_t *begin = NULL;
        const uint8_t *finish = NULL;
        size_t before = cursor;
        if (!up_read_atom(blob, 0, length, &cursor, &begin, &finish, type)) {
            return up_fail(ctx, "SINF atom list is truncated");
        }
        roots++;
        if (strcmp(type, "sinf") == 0 && before == 0 && cursor == length) {
            root_start = (size_t)(begin - blob);
            root_end = (size_t)(finish - blob);
        }
    }
    if (roots != 1 || root_start != 8 || root_end != length) {
        return up_fail(ctx, "SINF must contain one complete root atom");
    }
    // schi: exactly one child of the root.
    const uint8_t *schi_start = NULL;
    const uint8_t *schi_end = NULL;
    if (!up_unique_atom(ctx, blob, root_start, root_end, "schi", &schi_start, &schi_end)) {
        return false;
    }
    size_t schi_begin = (size_t)(schi_start - blob);
    size_t schi_limit = (size_t)(schi_end - blob);
    const uint8_t *user = NULL;
    const uint8_t *user_end = NULL;
    const uint8_t *key = NULL;
    const uint8_t *key_end = NULL;
    const uint8_t *private_bytes = NULL;
    const uint8_t *private_end = NULL;
    if (!up_unique_atom(ctx, blob, schi_begin, schi_limit, "user", &user, &user_end) ||
        !up_unique_atom(ctx, blob, schi_begin, schi_limit, "key ", &key, &key_end) ||
        !up_unique_atom(ctx, blob, schi_begin, schi_limit, "priv",
                        &private_bytes, &private_end)) {
        return false;
    }
    if (user_end - user != 4 || key_end - key != 4) {
        return up_fail(ctx, "SINF user/key atom has invalid geometry");
    }
    parsed->user = up_be32(user);
    parsed->key_id = up_be32(key);
    parsed->private_bytes = private_bytes;
    parsed->private_length = (size_t)(private_end - private_bytes);
    return true;
}

bool up_typed_sinf_parse(up_context *ctx, const uint8_t *blob, size_t length,
                         uint32_t *user, uint32_t *key_id,
                         const uint8_t **private_bytes, size_t *private_length) {
    up_parsed_sinf parsed;
    if (!up_parse_sinf(ctx, blob, length, &parsed)) {
        return false;
    }
    if (user != NULL) {
        *user = parsed.user;
    }
    if (key_id != NULL) {
        *key_id = parsed.key_id;
    }
    if (private_bytes != NULL) {
        *private_bytes = parsed.private_bytes;
    }
    if (private_length != NULL) {
        *private_length = parsed.private_length;
    }
    return true;
}

typedef struct {
    const uint8_t *logical;
    size_t logical_length;
    size_t ciphertext_bytes;
    size_t trailer_bytes;
} up_sinf_source;

static bool up_sinf_logical_source(up_context *ctx, const uint8_t *sinf, size_t sinf_length,
                                   up_sinf_source *source) {
    const uint8_t *private_bytes = NULL;
    size_t private_length = 0;
    if (!up_typed_sinf_parse(ctx, sinf, sinf_length, NULL, NULL,
                             &private_bytes, &private_length)) {
        return false;
    }
    if (private_length < 48) {
        return up_fail(ctx, "SINF private source is too short");
    }
    size_t body = private_length - 16;
    size_t trailer = body % 16;
    size_t ciphertext = body - trailer;
    if (ciphertext < 32 || (trailer != 0 && trailer != 8)) {
        return up_fail(ctx, "SINF private block geometry is invalid");
    }
    size_t encoded = 16 + ciphertext;
    for (size_t index = encoded; index < private_length; index++) {
        if (private_bytes[index] != 0) {
            return up_fail(ctx, "SINF private trailer is not zero");
        }
    }
    source->logical = private_bytes;
    source->logical_length = encoded;
    source->ciphertext_bytes = ciphertext;
    source->trailer_bytes = trailer;
    return true;
}

bool up_typed_sinf_key_probe(up_context *ctx, const uint8_t *sinf, size_t sinf_length,
                             uint8_t iv[16], uint8_t ciphertext[16]) {
    up_sinf_source source;
    if (!up_sinf_logical_source(ctx, sinf, sinf_length, &source)) {
        return false;
    }
    if (source.logical_length < 32) {
        return up_fail(ctx, "SINF private source is too short");
    }
    memcpy(iv, source.logical, 16);
    memcpy(ciphertext, source.logical + 16, 16);
    return true;
}

static bool up_validate_sinf_rights(size_t bytes) {
    return bytes >= 80 && bytes <= 256 && bytes % 8 == 0;
}

bool up_typed_validate_sinf_precursor(up_context *ctx, const uint8_t *sinf,
                                      size_t sinf_length, const uint8_t precursor[16],
                                      bool *accepted) {
    if (accepted == NULL) {
        return false;
    }
    *accepted = false;
    up_sinf_source source;
    if (!up_sinf_logical_source(ctx, sinf, sinf_length, &source)) {
        return false;
    }
    size_t plaintext_length = source.ciphertext_bytes + source.trailer_bytes;
    uint8_t *plaintext = calloc(1, plaintext_length == 0 ? 1 : plaintext_length);
    if (plaintext == NULL) {
        return up_fail(ctx, "out of memory validating the SINF private record");
    }
    uint8_t key[16];
    for (size_t index = 0; index < 16; index++) {
        key[index] = precursor[index] ^ 0x1b;
    }
    bool decrypted = up_aes_cbc(false, key, source.logical,
                                source.logical + 16, source.ciphertext_bytes, plaintext);
    memset(key, 0, sizeof(key));
    if (!decrypted) {
        free(plaintext);
        return up_fail(ctx, "SINF private record could not be decrypted");
    }
    struct {
        const char *name;
        size_t size;
    } expected[] = {
        {"key ", 24},
        {"iviv", 24},
        {"tmpr", 24},
        {"righ", 0},
        {"name", 264},
    };
    size_t cursor = 0;
    bool ok = true;
    for (size_t atom = 0; atom < sizeof(expected) / sizeof(expected[0]); atom++) {
        if (plaintext_length - cursor < 8) {
            ok = false;
            break;
        }
        uint32_t size = up_be32(plaintext + cursor);
        if (size < 8 || (size_t)size > plaintext_length - cursor ||
            memcmp(plaintext + cursor + 4, expected[atom].name, 4) != 0) {
            ok = false;
            break;
        }
        if (strcmp(expected[atom].name, "righ") == 0) {
            if (!up_validate_sinf_rights((size_t)size - 8)) {
                ok = false;
                break;
            }
        } else if (size != expected[atom].size) {
            ok = false;
            break;
        }
        cursor += size;
    }
    memset(plaintext, 0, plaintext_length);
    free(plaintext);
    if (ok && cursor != plaintext_length) {
        ok = false;
    }
    *accepted = ok;
    return true;
}
