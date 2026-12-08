//
//  up_typed_rsa.c
//  CUnfairPlay
//
//  DER and RSA PKCS#1 v1.5 verification for the FairPlay signed envelopes.
//  The Go reference uses crypto/x509 and crypto/rsa; the checks retained here
//  are the ones that gate enrollment recovery: the pinned authority signature,
//  the issuer/subject shape, the leaf key geometry, and the envelope digest.
//

#include "up_typed_rsa.h"
#include "up_crypto.h"

#include <string.h>

// MARK: - DER

typedef struct {
    uint8_t tag;
    const uint8_t *raw;
    size_t raw_length;
    const uint8_t *value;
    size_t length;
} up_der;

static bool up_der_next(const uint8_t **cursor, const uint8_t *end, up_der *out) {
    if (cursor == NULL || out == NULL || *cursor >= end) {
        return false;
    }
    const uint8_t *start = *cursor;
    const uint8_t *p = start;
    out->tag = *p++;
    if (p >= end) {
        return false;
    }
    size_t length = *p++;
    if (length & 0x80) {
        size_t count = length & 0x7f;
        if (count == 0 || count > 4 || (size_t)(end - p) < count) {
            return false;
        }
        length = 0;
        for (size_t index = 0; index < count; index++) {
            length = (length << 8) | *p++;
        }
    }
    if (length > (size_t)(end - p)) {
        return false;
    }
    out->raw = start;
    out->value = p;
    out->length = length;
    out->raw_length = (size_t)(p + length - start);
    *cursor = p + length;
    return true;
}

static bool up_der_expect(const uint8_t **cursor, const uint8_t *end, uint8_t tag, up_der *out) {
    return up_der_next(cursor, end, out) && out->tag == tag;
}

// DER INTEGER values are signed, so a positive value whose top bit is set
// carries one leading zero. x509 rejects non-minimal encodings; normalize the
// value here and fail closed on anything that is not minimally encoded.
static bool up_der_unsigned_integer(const up_der *integer,
                                    const uint8_t **bytes, size_t *length) {
    if (integer->tag != 0x02 || integer->length == 0) {
        return false;
    }
    const uint8_t *value = integer->value;
    size_t remaining = integer->length;
    size_t zeros = 0;
    while (remaining > 0 && value[0] == 0) {
        value++;
        remaining--;
        zeros++;
    }
    if (remaining == 0 || zeros > 1) {
        return false;
    }
    if (zeros == 1 && (value[0] & 0x80) == 0) {
        return false;
    }
    *bytes = value;
    *length = remaining;
    return true;
}

static bool up_der_oid_equals(const up_der *oid, const uint8_t *bytes, size_t length) {
    return oid->tag == 0x06 && oid->length == length &&
           memcmp(oid->value, bytes, length) == 0;
}

// 1.2.840.113549.1.1.5 (sha1WithRSAEncryption)
static const uint8_t up_oid_sha1_with_rsa[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05,
};

// 2.5.4.3, 2.5.4.10, 2.5.4.11
static const uint8_t up_oid_common_name[] = {0x55, 0x04, 0x03};
static const uint8_t up_oid_organization[] = {0x55, 0x04, 0x0a};
static const uint8_t up_oid_organizational_unit[] = {0x55, 0x04, 0x0b};

typedef struct {
    const uint8_t *bytes;
    size_t length;
    bool found;
} up_name_value;

static void up_name_collect(const uint8_t *content, size_t length,
                            const uint8_t *oid, size_t oid_length,
                            up_name_value *out) {
    const uint8_t *cursor = content;
    const uint8_t *end = content + length;
    while (cursor < end) {
        up_der set;
        if (!up_der_next(&cursor, end, &set) || set.tag != 0x31) {
            return;
        }
        const uint8_t *inner = set.value;
        const uint8_t *inner_end = set.value + set.length;
        up_der sequence;
        if (!up_der_next(&inner, inner_end, &sequence) || sequence.tag != 0x30) {
            return;
        }
        const uint8_t *pair = sequence.value;
        const uint8_t *pair_end = sequence.value + sequence.length;
        up_der attribute;
        up_der value;
        if (!up_der_next(&pair, pair_end, &attribute) || attribute.tag != 0x06 ||
            !up_der_next(&pair, pair_end, &value)) {
            return;
        }
        if (up_der_oid_equals(&attribute, oid, oid_length) && !out->found) {
            // PrintableString, UTF8String, IA5String, T61String, and
            // BMPString are all compared byte-wise; Apple uses ASCII here.
            if (value.tag == 0x13 || value.tag == 0x0c || value.tag == 0x16 ||
                value.tag == 0x14 || value.tag == 0x1e) {
                out->bytes = value.value;
                out->length = value.length;
                out->found = true;
            }
        }
    }
}

static bool up_name_equals(const uint8_t *content, size_t length,
                           const uint8_t *oid, size_t oid_length,
                           const char *expected, bool prefix) {
    up_name_value value = {0};
    up_name_collect(content, length, oid, oid_length, &value);
    size_t expected_length = strlen(expected);
    if (!value.found || value.length > expected_length) {
        return false;
    }
    if (prefix ? value.length < expected_length : value.length != expected_length) {
        return false;
    }
    return memcmp(value.bytes, expected, value.length) == 0;
}

static bool up_name_matches_issuer(const uint8_t *content, size_t length) {
    return up_name_equals(content, length, up_oid_common_name, sizeof(up_oid_common_name),
                          "Apple FairPlay Certification Authority", false) &&
           up_name_equals(content, length, up_oid_organization, sizeof(up_oid_organization),
                          "Apple Inc.", false) &&
           up_name_equals(content, length, up_oid_organizational_unit,
                          sizeof(up_oid_organizational_unit),
                          "Apple Certification Authority", false);
}

static bool up_name_matches_subject(const uint8_t *content, size_t length) {
    up_name_value common = {0};
    up_name_collect(content, length, up_oid_common_name, sizeof(up_oid_common_name), &common);
    bool common_prefix = common.found &&
                         (common.length >= 5 && memcmp(common.bytes, "SINF.", 5) == 0);
    if (!common_prefix) {
        common_prefix = common.found &&
                        (common.length >= 3 && memcmp(common.bytes, "AP.", 3) == 0);
    }
    return common_prefix &&
           up_name_equals(content, length, up_oid_organization, sizeof(up_oid_organization),
                          "Apple Inc.", false) &&
           up_name_equals(content, length, up_oid_organizational_unit,
                          sizeof(up_oid_organizational_unit), "Apple FairPlay", false);
}

// 2.5.29.19 (basicConstraints)
static const uint8_t up_oid_basic_constraints[] = {0x55, 0x1d, 0x13};

// Walks the Extensions sequence and reports whether the leaf asserts cA. The
// Go gate rejects a CA certificate as the enrollment leaf, so an unparseable
// extension block fails closed here as well.
static bool up_typed_scan_extensions(const uint8_t *content, size_t length,
                                     bool *is_ca) {
    *is_ca = false;
    const uint8_t *cursor = content;
    const uint8_t *end = content + length;
    up_der list;
    if (!up_der_expect(&cursor, end, 0x30, &list) || cursor != end) {
        return false;
    }
    const uint8_t *item = list.value;
    const uint8_t *item_end = list.value + list.length;
    while (item < item_end) {
        up_der extension;
        if (!up_der_expect(&item, item_end, 0x30, &extension)) {
            return false;
        }
        const uint8_t *field = extension.value;
        const uint8_t *field_end = extension.value + extension.length;
        up_der oid;
        up_der value;
        if (!up_der_expect(&field, field_end, 0x06, &oid) ||
            !up_der_next(&field, field_end, &value)) {
            return false;
        }
        if (value.tag == 0x01) { // critical BOOLEAN
            if (value.length != 1 || !up_der_expect(&field, field_end, 0x04, &value)) {
                return false;
            }
        } else if (value.tag != 0x04) { // extnValue OCTET STRING
            return false;
        }
        if (!up_der_oid_equals(&oid, up_oid_basic_constraints,
                               sizeof(up_oid_basic_constraints))) {
            continue;
        }
        const uint8_t *inner = value.value;
        const uint8_t *inner_end = value.value + value.length;
        up_der constraints;
        if (!up_der_expect(&inner, inner_end, 0x30, &constraints) || inner != inner_end) {
            return false;
        }
        const uint8_t *constraint = constraints.value;
        const uint8_t *constraint_end = constraints.value + constraints.length;
        if (constraint < constraint_end && *constraint == 0x01) {
            up_der ca;
            if (!up_der_expect(&constraint, constraint_end, 0x01, &ca) || ca.length != 1) {
                return false;
            }
            *is_ca = ca.value[0] != 0;
        }
    }
    return true;
}

bool up_typed_certificate_parse(const uint8_t *certificate, size_t length,
                                up_typed_certificate *parsed) {
    if (certificate == NULL || parsed == NULL) {
        return false;
    }
    memset(parsed, 0, sizeof(*parsed));
    const uint8_t *cursor = certificate;
    const uint8_t *end = certificate + length;
    up_der root;
    if (!up_der_expect(&cursor, end, 0x30, &root) || cursor != end) {
        return false;
    }
    const uint8_t *content = root.value;
    const uint8_t *content_end = root.value + root.length;

    up_der tbs;
    up_der algorithm;
    up_der signature;
    if (!up_der_expect(&content, content_end, 0x30, &tbs) ||
        !up_der_expect(&content, content_end, 0x30, &algorithm) ||
        !up_der_expect(&content, content_end, 0x03, &signature)) {
        return false;
    }
    if (signature.length < 2 || signature.value[0] != 0) {
        return false;
    }
    parsed->tbs = tbs.raw;
    parsed->tbs_length = tbs.raw_length;
    parsed->signature = signature.value + 1;
    parsed->signature_length = signature.length - 1;

    {
        const uint8_t *inside = algorithm.value;
        const uint8_t *inside_end = algorithm.value + algorithm.length;
        up_der oid;
        if (!up_der_expect(&inside, inside_end, 0x06, &oid)) {
            return false;
        }
        parsed->sha1_with_rsa = up_der_oid_equals(&oid, up_oid_sha1_with_rsa,
                                                  sizeof(up_oid_sha1_with_rsa));
    }

    // TBSCertificate: optional [0] version, serial, signature, issuer,
    // validity, subject, subjectPublicKeyInfo.
    const uint8_t *tbs_cursor = tbs.value;
    const uint8_t *tbs_end = tbs.value + tbs.length;
    up_der field;
    if (!up_der_next(&tbs_cursor, tbs_end, &field)) {
        return false;
    }
    if (field.tag == 0xA0) {
        if (!up_der_next(&tbs_cursor, tbs_end, &field)) {
            return false;
        }
    }
    if (field.tag != 0x02) { // serialNumber
        return false;
    }
    if (!up_der_expect(&tbs_cursor, tbs_end, 0x30, &field)) { // signature
        return false;
    }
    up_der issuer;
    up_der validity;
    up_der subject;
    up_der spki;
    if (!up_der_expect(&tbs_cursor, tbs_end, 0x30, &issuer) ||
        !up_der_expect(&tbs_cursor, tbs_end, 0x30, &validity) ||
        !up_der_expect(&tbs_cursor, tbs_end, 0x30, &subject) ||
        !up_der_expect(&tbs_cursor, tbs_end, 0x30, &spki)) {
        return false;
    }
    parsed->issuer = issuer.value;
    parsed->issuer_length = issuer.length;
    parsed->subject = subject.value;
    parsed->subject_length = subject.length;
    parsed->is_ca = false;
    while (tbs_cursor < tbs_end) {
        up_der trailing;
        if (!up_der_next(&tbs_cursor, tbs_end, &trailing)) {
            return false;
        }
        if (trailing.tag == 0xA3) { // extensions [3] EXPLICIT
            bool is_ca = false;
            if (!up_typed_scan_extensions(trailing.value, trailing.length, &is_ca)) {
                return false;
            }
            parsed->is_ca = is_ca;
        }
    }

    const uint8_t *spki_cursor = spki.value;
    const uint8_t *spki_end = spki.value + spki.length;
    up_der public_algorithm;
    up_der public_bits;
    if (!up_der_expect(&spki_cursor, spki_end, 0x30, &public_algorithm) ||
        !up_der_expect(&spki_cursor, spki_end, 0x03, &public_bits)) {
        return false;
    }
    if (public_bits.length < 2 || public_bits.value[0] != 0) {
        return false;
    }
    const uint8_t *rsa_cursor = public_bits.value + 1;
    const uint8_t *rsa_end = public_bits.value + public_bits.length;
    up_der rsa;
    if (!up_der_expect(&rsa_cursor, rsa_end, 0x30, &rsa)) {
        return false;
    }
    const uint8_t *key_cursor = rsa.value;
    const uint8_t *key_end = rsa.value + rsa.length;
    up_der modulus;
    up_der exponent;
    if (!up_der_expect(&key_cursor, key_end, 0x02, &modulus) ||
        !up_der_expect(&key_cursor, key_end, 0x02, &exponent)) {
        return false;
    }
    parsed->modulus = NULL;
    parsed->modulus_length = 0;
    parsed->exponent = NULL;
    parsed->exponent_length = 0;
    if (!up_der_unsigned_integer(&modulus, &parsed->modulus, &parsed->modulus_length) ||
        !up_der_unsigned_integer(&exponent, &parsed->exponent,
                                 &parsed->exponent_length)) {
        return false;
    }
    if (parsed->modulus_length > 128) {
        return false;
    }
    return true;
}

// MARK: - Big integer

// 1024-bit unsigned arithmetic in 33 little-endian 32-bit limbs. Limb 32 only
// holds the intermediate carry of a doubled value; the modulus is < 2^1024.
typedef struct {
    uint32_t limb[33];
} up_big;

static void up_big_zero(up_big *value) {
    memset(value, 0, sizeof(*value));
}

static bool up_big_from_bytes(up_big *value, const uint8_t *bytes, size_t length) {
    while (length > 0 && bytes[0] == 0) {
        bytes++;
        length--;
    }
    if (length > 128) {
        return false;
    }
    up_big_zero(value);
    for (size_t index = 0; index < length; index++) {
        size_t position = length - 1 - index;
        value->limb[position / 4] |= (uint32_t)bytes[index] << (8 * (position % 4));
    }
    return true;
}

static void up_big_to_bytes(const up_big *value, uint8_t output[128]) {
    for (size_t index = 0; index < 128; index++) {
        size_t position = 127 - index;
        output[index] = (uint8_t)(value->limb[position / 4] >> (8 * (position % 4)));
    }
}

static int up_big_compare(const up_big *left, const up_big *right) {
    for (int index = 32; index >= 0; index--) {
        if (left->limb[index] != right->limb[index]) {
            return left->limb[index] < right->limb[index] ? -1 : 1;
        }
    }
    return 0;
}

static void up_big_subtract(up_big *left, const up_big *right) {
    uint64_t borrow = 0;
    for (int index = 0; index < 33; index++) {
        uint64_t value = (uint64_t)left->limb[index] - right->limb[index] - borrow;
        left->limb[index] = (uint32_t)value;
        borrow = value >> 63;
    }
}

static void up_big_double(up_big *value) {
    uint32_t carry = 0;
    for (int index = 0; index < 33; index++) {
        uint32_t next = value->limb[index] >> 31;
        value->limb[index] = (value->limb[index] << 1) | carry;
        carry = next;
    }
}

static void up_big_add(up_big *left, const up_big *right) {
    uint64_t carry = 0;
    for (int index = 0; index < 33; index++) {
        uint64_t value = (uint64_t)left->limb[index] + right->limb[index] + carry;
        left->limb[index] = (uint32_t)value;
        carry = value >> 32;
    }
}

static unsigned up_big_bit(const up_big *value, int bit) {
    return (value->limb[bit / 32] >> (bit % 32)) & 1u;
}

static void up_big_multiply_mod(up_big *output, const up_big *left,
                                const up_big *right, const up_big *modulus) {
    up_big result;
    up_big_zero(&result);
    for (int bit = 1023; bit >= 0; bit--) {
        up_big_double(&result);
        if (up_big_compare(&result, modulus) >= 0) {
            up_big_subtract(&result, modulus);
        }
        if (up_big_bit(left, bit)) {
            up_big_add(&result, right);
            if (up_big_compare(&result, modulus) >= 0) {
                up_big_subtract(&result, modulus);
            }
        }
    }
    *output = result;
}

static void up_big_power_mod(up_big *output, const up_big *base, uint32_t exponent,
                             const up_big *modulus) {
    up_big result;
    up_big_zero(&result);
    result.limb[0] = 1;
    for (int bit = 31; bit >= 0; bit--) {
        up_big_multiply_mod(&result, &result, &result, modulus);
        if ((exponent >> bit) & 1u) {
            up_big_multiply_mod(&result, &result, base, modulus);
        }
    }
    *output = result;
}

// MARK: - PKCS#1 v1.5

static const uint8_t up_digest_info_sha1[] = {
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a,
    0x05, 0x00, 0x04, 0x14,
};

static const uint8_t up_digest_info_sha256[] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
    0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
};

bool up_typed_rsa_verify(const uint8_t *modulus, size_t modulus_length,
                         const uint8_t *signature, size_t signature_length,
                         up_typed_hash hash,
                         const uint8_t *message, size_t message_length) {
    if (modulus == NULL || signature == NULL || message == NULL ||
        signature_length != 128) {
        return false;
    }
    up_big n;
    up_big s;
    if (!up_big_from_bytes(&n, modulus, modulus_length) ||
        !up_big_from_bytes(&s, signature, signature_length)) {
        return false;
    }
    if (up_big_compare(&s, &n) >= 0) {
        return false;
    }
    // The FairPlay keys use the fixed F4 exponent.
    up_big message_integer;
    up_big_power_mod(&message_integer, &s, 65537, &n);
    uint8_t encoded[128];
    up_big_to_bytes(&message_integer, encoded);

    const uint8_t *prefix = NULL;
    size_t prefix_length = 0;
    uint8_t digest[32];
    size_t digest_length = 0;
    if (hash == UP_TYPED_HASH_SHA1) {
        up_sha1(message, message_length, digest);
        prefix = up_digest_info_sha1;
        prefix_length = sizeof(up_digest_info_sha1);
        digest_length = 20;
    } else {
        up_sha256(message, message_length, digest);
        prefix = up_digest_info_sha256;
        prefix_length = sizeof(up_digest_info_sha256);
        digest_length = 32;
    }
    size_t info_length = prefix_length + digest_length;
    if (info_length + 11 > sizeof(encoded)) {
        return false;
    }
    uint8_t expected[128];
    memset(expected, 0, sizeof(expected));
    expected[1] = 0x01;
    for (size_t index = 2; index < sizeof(encoded) - info_length - 1; index++) {
        expected[index] = 0xff;
    }
    size_t offset = sizeof(encoded) - info_length;
    expected[offset - 1] = 0x00;
    memcpy(expected + offset, prefix, prefix_length);
    memcpy(expected + offset + prefix_length, digest, digest_length);

    uint8_t difference = 0;
    for (size_t index = 0; index < sizeof(encoded); index++) {
        difference |= encoded[index] ^ expected[index];
    }
    return difference == 0;
}

// MARK: - Pinned authority

static const char up_fairplay_ca_modulus_hex[] =
    "b2673c5d2ae78ff277cfef31bcd104fdea9fd08629900aa3ff644aef69f40ab9"
    "efc4c463ca3a2d213d528c238929aadb17dccb28c469cd7224c210c1f4781d31"
    "16c5e6ea191d2a33be80abdc1148062a1f0e6181cd799a5d12f48490c87cf678"
    "9b52f8faf1886e1072f85dcb88ecb6551497a44d0bc14f276799a6a4b3d7daad";

static bool up_hex_value(char character, uint8_t *value) {
    if (character >= '0' && character <= '9') {
        *value = (uint8_t)(character - '0');
        return true;
    }
    if (character >= 'a' && character <= 'f') {
        *value = (uint8_t)(character - 'a' + 10);
        return true;
    }
    if (character >= 'A' && character <= 'F') {
        *value = (uint8_t)(character - 'A' + 10);
        return true;
    }
    return false;
}

static bool up_authority_modulus(uint8_t output[128]) {
    const char *hex = up_fairplay_ca_modulus_hex;
    size_t length = strlen(hex);
    if (length != 256) {
        return false;
    }
    for (size_t index = 0; index < 128; index++) {
        uint8_t high = 0;
        uint8_t low = 0;
        if (!up_hex_value(hex[index * 2], &high) ||
            !up_hex_value(hex[index * 2 + 1], &low)) {
            return false;
        }
        output[index] = (uint8_t)(high << 4 | low);
    }
    return true;
}

bool up_typed_verify_signed_envelope(uint8_t variant,
                                     const uint8_t *signed_prefix, size_t signed_prefix_length,
                                     const uint8_t *certificate, size_t certificate_length,
                                     const uint8_t *signature, size_t signature_length) {
    if (variant != 1 && variant != 3 && variant != 4 && variant != 5) {
        return false;
    }
    up_typed_certificate parsed;
    if (!up_typed_certificate_parse(certificate, certificate_length, &parsed)) {
        return false;
    }
    if (!parsed.sha1_with_rsa || parsed.signature_length != 128) {
        return false;
    }
    uint8_t authority[128];
    if (!up_authority_modulus(authority)) {
        return false;
    }
    if (!up_typed_rsa_verify(authority, sizeof(authority),
                             parsed.signature, parsed.signature_length,
                             UP_TYPED_HASH_SHA1, parsed.tbs, parsed.tbs_length)) {
        return false;
    }
    if (!up_name_matches_issuer(parsed.issuer, parsed.issuer_length) ||
        !up_name_matches_subject(parsed.subject, parsed.subject_length)) {
        return false;
    }
    // Leaf key: non-CA, 1024-bit RSA with exponent 65537.
    if (parsed.is_ca || parsed.modulus_length != 128 ||
        (parsed.modulus[0] & 0x80) == 0) {
        return false;
    }
    const uint8_t expected_exponent[] = {0x01, 0x00, 0x01};
    if (parsed.exponent_length != sizeof(expected_exponent) ||
        memcmp(parsed.exponent, expected_exponent, sizeof(expected_exponent)) != 0) {
        return false;
    }
    if (signature_length != 128) {
        return false;
    }
    up_typed_hash hash = (variant == 4 || variant == 5) ? UP_TYPED_HASH_SHA256
                                                        : UP_TYPED_HASH_SHA1;
    return up_typed_rsa_verify(parsed.modulus, parsed.modulus_length,
                               signature, signature_length, hash,
                               signed_prefix, signed_prefix_length);
}
