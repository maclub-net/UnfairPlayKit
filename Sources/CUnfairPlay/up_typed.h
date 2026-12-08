//
//  up_typed.h
//  CUnfairPlay
//
//  Structured ("typed") enrollment recovery. This replaces the lifted
//  interpreter path: the current SIDB container is decoded by the recovered
//  outer circuit, the SIDB tree is routed with a hardware-derived tag
//  codebook, and the selected record is authenticated against the installed
//  SINF before the `FPSENR2` model is packed.
//
//  Ported from github.com/DrWhax/unfairplay internal/recovery (typed current
//  enrollment profile). Nothing here is public API.
//

#ifndef UP_TYPED_H
#define UP_TYPED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "up_internal.h"

#define UP_TYPED_OUTER_TABLE_WORDS 167
#define UP_TYPED_SOURCE_PREFIX_BYTES 32
#define UP_TYPED_SELECTION_BLOCK_BYTES 16
#define UP_TYPED_MAX_SELECTION_MODULUS 18
#define UP_TYPED_MAX_SOURCE_BYTES (UP_TYPED_SOURCE_PREFIX_BYTES + 16 * UP_TYPED_MAX_SELECTION_MODULUS)
#define UP_TYPED_MAX_PAYLOAD_BYTES (1u << 20)
#define UP_TYPED_CONTAINER_VERSION UINT32_C(0x0007000b)
#define UP_TYPED_EXTENDED_TRAILER_BYTES 16
#define UP_TYPED_MODEL_BYTES 4184

#define UP_TYPED_NODE_HEADER_BYTES 20
#define UP_TYPED_MAX_TREE_DEPTH 32
#define UP_TYPED_MAX_TREE_NODES 4096
#define UP_TYPED_MAX_RECORDS 4096
#define UP_TYPED_MAX_CANDIDATES 128

typedef struct {
    int codec_bytes;
    int payload_offset;
    int payload_bytes;
    int source_bytes;
    int selector_modulus;
    int selected_slot;
    int root_cursor;
    int outer_iterations;
} up_typed_layout;

typedef struct {
    uint8_t metadata[20];
    uint8_t payload[16];
    uint8_t tail[4];
    int source_offset;
    int tail_available;
    int mask_offset;
} up_typed_record;

typedef struct {
    up_typed_record *records;
    size_t record_count;
    uint8_t footer[24];
    int footer_bytes;
    bool tree;
} up_typed_registry;

typedef struct {
    up_typed_registry registry;
    uint8_t *data;
    size_t data_length;
} up_typed_candidate;

typedef struct {
    char *suffix;
    uint8_t *data;
    size_t length;
} up_typed_file;

typedef struct {
    up_typed_file *files;
    size_t count;
    uint8_t hardware[6];
} up_typed_inputs;

typedef struct {
    char tag[5];
    uint32_t raw_id;
    uint32_t identifier;
    bool has_identifier;
    int parent;
    int offset;
    int length;
    int child_count;
} up_typed_tagged_node;

typedef struct {
    up_typed_tagged_node nodes[UP_TYPED_MAX_TREE_NODES];
    size_t count;
    int first_child[UP_TYPED_MAX_TREE_NODES];
    int next_sibling[UP_TYPED_MAX_TREE_NODES];
} up_typed_tagged_tree;

typedef struct {
    uint32_t version;
    uint32_t account_version;
    int type_cursor;
    int type_length;
    int sign_cursor;
    int sign_length;
    int value_cursor;
    int value_length;
    int record_index;
    up_typed_record record;
    uint8_t window[16];
} up_typed_route;

// MARK: - SUPF / SINF authentication

bool up_typed_validate_supf_files(up_context *ctx, const up_typed_inputs *inputs);

bool up_typed_sinf_parse(up_context *ctx,
                         const uint8_t *blob,
                         size_t length,
                         uint32_t *user,
                         uint32_t *key_id,
                         const uint8_t **private_bytes,
                         size_t *private_length);

bool up_typed_validate_sinf_precursor(up_context *ctx,
                                      const uint8_t *sinf,
                                      size_t sinf_length,
                                      const uint8_t precursor[16],
                                      bool *accepted);

/// Extracts the first SINF CBC probe block pair used to reject a decrypted
/// class value before the full private-record check.
bool up_typed_sinf_key_probe(up_context *ctx,
                             const uint8_t *sinf,
                             size_t sinf_length,
                             uint8_t iv[16],
                             uint8_t ciphertext[16]);

// MARK: - Outer circuit and container authentication

bool up_typed_root_cursor(const uint8_t hardware[6], int *cursor);

bool up_typed_derive_selection_source(up_context *ctx,
                                      const uint8_t *container,
                                      size_t container_length,
                                      const uint8_t hardware[6],
                                      uint8_t source[UP_TYPED_MAX_SOURCE_BYTES],
                                      size_t *source_length,
                                      up_typed_layout *layout);

bool up_typed_validate_container_authentication(up_context *ctx,
                                                const uint8_t *container,
                                                size_t container_length,
                                                const uint8_t *source,
                                                size_t source_length);

// MARK: - SIDB tree, registry, and tag codebook

bool up_typed_generate_codebook(const uint8_t hardware[6], uint32_t codes[44]);

bool up_typed_parse_registry(up_context *ctx,
                             const uint8_t *data,
                             size_t length,
                             int root_cursor,
                             up_typed_registry *registry);

void up_typed_free_registry(up_typed_registry *registry);

bool up_typed_select_route(up_context *ctx,
                           const uint8_t *body,
                           size_t body_length,
                           int root_cursor,
                           const uint32_t codes[44],
                           uint32_t parsed_user,
                           uint32_t parsed_key,
                           up_typed_route *route);

// MARK: - Class key and authentication

bool up_typed_account_class_key(up_context *ctx,
                                const uint8_t hardware[6],
                                uint32_t user,
                                uint32_t key_id,
                                uint8_t key[16]);

bool up_typed_authenticate_record(up_context *ctx,
                                  const uint8_t *sinf,
                                  size_t sinf_length,
                                  const up_typed_record *record,
                                  const uint8_t class_key[16],
                                  uint8_t precursor[16]);

// MARK: - Model packing

bool up_typed_pack_model(up_context *ctx,
                         uint32_t user,
                         uint32_t key_id,
                         const uint8_t precursor[16],
                         uint8_t **model,
                         size_t *model_length);

// MARK: - Selected decoded registry candidates

bool up_typed_derive_candidates(up_context *ctx,
                                const up_typed_inputs *inputs,
                                up_typed_candidate **candidates,
                                size_t *candidate_count,
                                char state_sha256[65],
                                int *iterations);

void up_typed_free_candidates(up_typed_candidate *candidates, size_t count);

#endif /* UP_TYPED_H */
