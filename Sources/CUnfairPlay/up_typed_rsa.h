//
//  up_typed_rsa.h
//  CUnfairPlay
//
//  Minimal DER and RSA PKCS#1 v1.5 verification for the pinned FairPlay
//  certification authority. Only the fields the recovery gate checks are
//  parsed; anything unexpected fails closed.
//

#ifndef UP_TYPED_RSA_H
#define UP_TYPED_RSA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    UP_TYPED_HASH_SHA1 = 0,
    UP_TYPED_HASH_SHA256 = 1,
} up_typed_hash;

typedef struct {
    const uint8_t *tbs;
    size_t tbs_length;
    const uint8_t *signature;
    size_t signature_length;
    const uint8_t *issuer;
    size_t issuer_length;
    const uint8_t *subject;
    size_t subject_length;
    const uint8_t *modulus;
    size_t modulus_length;
    const uint8_t *exponent;
    size_t exponent_length;
    bool sha1_with_rsa;
    bool is_ca;
} up_typed_certificate;

bool up_typed_certificate_parse(const uint8_t *certificate, size_t length,
                                up_typed_certificate *parsed);

/// Verifies a PKCS#1 v1.5 signature with a 1024-bit RSA key.
bool up_typed_rsa_verify(const uint8_t *modulus, size_t modulus_length,
                         const uint8_t *signature, size_t signature_length,
                         up_typed_hash hash,
                         const uint8_t *message, size_t message_length);

/// Verifies a FairPlay SUPF/SUPP envelope against the pinned CA.
bool up_typed_verify_signed_envelope(uint8_t variant,
                                     const uint8_t *signed_prefix, size_t signed_prefix_length,
                                     const uint8_t *certificate, size_t certificate_length,
                                     const uint8_t *signature, size_t signature_length);

#endif /* UP_TYPED_RSA_H */
