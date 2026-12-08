//
//  up_typed_sidb.c
//  CUnfairPlay
//
//  SIDB tree geometry, hardware-derived tag codebook, route selection, and
//  selection-body decryption. Ported from internal/recovery/sidb_*.go,
//  selection_*.go, and internal/recovery/tagengine.
//

#include "up_typed.h"
#include "up_crypto.h"
#include "up_typed_tables.h"

#include <stdlib.h>
#include <string.h>

#define UP_TYPED_MASK_BYTES 16

typedef struct {
    int offset;
    int length;
    int child_count;
} up_geometry_node;

static uint32_t up_be32_bytes(const uint8_t *bytes) {
    return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 | (uint32_t)bytes[2] << 8 |
           (uint32_t)bytes[3];
}

static uint16_t up_be16_bytes(const uint8_t *bytes) {
    return (uint16_t)((uint16_t)bytes[0] << 8 | bytes[1]);
}

static void up_put_be32(uint8_t *bytes, uint32_t value) {
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

// MARK: - Tree words

static uint32_t up_sidb_tree_word(const uint8_t *data, size_t data_length, size_t offset,
                                  int size, int prefix_bits) {
    uint8_t buffer[4] = {0, 0, 0, 0};
    for (int index = 0; index < size; index++) {
        size_t position = offset + (size_t)index;
        buffer[4 - size + index] =
            data[position] ^ currentClassRecordMask[(position + 12) % UP_TYPED_MASK_BYTES];
    }
    (void)data_length;
    uint32_t word = up_be32_bytes(buffer);
    uint32_t bits = (uint32_t)(size * 8);
    uint32_t width = word >> (bits - (uint32_t)prefix_bits);
    if (width == 0) {
        width = bits;
    }
    if (width == 32) {
        return word;
    }
    return word & (((uint32_t)1 << width) - 1);
}

static uint32_t up_sidb_tree_raw_word(const uint8_t *data, size_t offset) {
    uint8_t buffer[4];
    for (int index = 0; index < 4; index++) {
        size_t position = offset + (size_t)index;
        buffer[index] =
            data[position] ^ currentClassRecordMask[(position + 12) % UP_TYPED_MASK_BYTES];
    }
    return up_be32_bytes(buffer);
}

static bool up_parse_tree_node(up_context *ctx, const uint8_t *data, size_t data_length,
                               int offset, int limit, int depth, int *used,
                               up_geometry_node *nodes, size_t capacity) {
    if (depth > UP_TYPED_MAX_TREE_DEPTH) {
        return up_fail(ctx, "decoded SIDB tree exceeds maximum depth");
    }
    if (*used >= UP_TYPED_MAX_TREE_NODES || (size_t)*used >= capacity) {
        return up_fail(ctx, "decoded SIDB tree exceeds maximum node count");
    }
    if (offset < 0 || limit > (int)data_length || offset > limit ||
        limit - offset < UP_TYPED_NODE_HEADER_BYTES) {
        return up_fail(ctx, "decoded SIDB tree has a truncated node header");
    }
    uint32_t length = up_sidb_tree_word(data, data_length, (size_t)offset, 4, 5);
    if (length < UP_TYPED_NODE_HEADER_BYTES || length > (uint32_t)(limit - offset)) {
        return up_fail(ctx, "decoded SIDB tree node has invalid length at offset %d", offset);
    }
    int end = offset + (int)length;
    int count = (int)up_sidb_tree_word(data, data_length, (size_t)offset + 14, 2, 4);
    if (count > UP_TYPED_MAX_TREE_NODES - *used - 1) {
        return up_fail(ctx, "decoded SIDB tree has an excessive child count");
    }
    int index = *used;
    nodes[index].offset = offset;
    nodes[index].length = (int)length;
    nodes[index].child_count = count;
    (*used)++;
    if (count == 0) {
        return true;
    }
    int cursor = offset + UP_TYPED_NODE_HEADER_BYTES;
    for (int child = 0; child < count; child++) {
        if (!up_parse_tree_node(ctx, data, data_length, cursor, end, depth + 1, used, nodes,
                                capacity)) {
            return false;
        }
        cursor = nodes[*used - 1].offset + nodes[*used - 1].length;
    }
    if (cursor != end) {
        return up_fail(ctx, "decoded SIDB tree children do not fill node at offset %d", offset);
    }
    return true;
}

static bool up_parse_tree_geometry(up_context *ctx, const uint8_t *data, size_t data_length,
                                   int root_cursor, up_geometry_node *nodes, int *node_count) {
    if (data_length < UP_TYPED_NODE_HEADER_BYTES) {
        return up_fail(ctx, "decoded SIDB tree has a truncated root");
    }
    int used = 0;
    if (!up_parse_tree_node(ctx, data, data_length, root_cursor, (int)data_length, 1, &used,
                            nodes, UP_TYPED_MAX_TREE_NODES)) {
        return false;
    }
    int end = nodes[0].offset + nodes[0].length;
    if ((int)data_length - end > 15) {
        return up_fail(ctx, "decoded SIDB tree has excessive trailing padding");
    }
    *node_count = used;
    return true;
}

// MARK: - Registry

static void up_clear_registry(up_typed_registry *registry) {
    if (registry->records != NULL) {
        memset(registry->records, 0, registry->record_count * sizeof(up_typed_record));
        free(registry->records);
    }
    memset(registry, 0, sizeof(*registry));
}

void up_typed_free_registry(up_typed_registry *registry) {
    if (registry != NULL) {
        up_clear_registry(registry);
    }
}

bool up_typed_parse_registry(up_context *ctx, const uint8_t *data, size_t data_length,
                             int root_cursor, up_typed_registry *registry) {
    memset(registry, 0, sizeof(*registry));
    up_geometry_node *nodes = calloc(UP_TYPED_MAX_TREE_NODES, sizeof(up_geometry_node));
    if (nodes == NULL) {
        return up_fail(ctx, "out of memory parsing the SIDB tree");
    }
    int node_count = 0;
    if (!up_parse_tree_geometry(ctx, data, data_length, root_cursor, nodes, &node_count)) {
        free(nodes);
        return false;
    }
    up_typed_record *records = calloc(UP_TYPED_MAX_RECORDS, sizeof(up_typed_record));
    if (records == NULL) {
        free(nodes);
        return up_fail(ctx, "out of memory reading SIDB registry records");
    }
    size_t count = 0;
    for (int index = 0; index < node_count; index++) {
        const up_geometry_node *node = &nodes[index];
        if (node->child_count != 0 ||
            node->length != UP_TYPED_NODE_HEADER_BYTES + 16) {
            continue;
        }
        up_typed_record record;
        memset(&record, 0, sizeof(record));
        record.source_offset = node->offset + UP_TYPED_NODE_HEADER_BYTES;
        record.mask_offset = (record.source_offset + 12) % UP_TYPED_MASK_BYTES;
        memcpy(record.metadata, data + node->offset, UP_TYPED_NODE_HEADER_BYTES);
        memcpy(record.payload, data + record.source_offset, 16);
        records[count++] = record;
    }
    free(nodes);
    registry->records = records;
    registry->record_count = count;
    registry->tree = true;
    return true;
}

// MARK: - Tag codebook

static uint8_t up_rotl8_byte(uint8_t value, int amount) {
    int shift = amount & 7;
    if (shift == 0) {
        return value;
    }
    return (uint8_t)((uint8_t)(value << shift) | (uint8_t)(value >> (8 - shift)));
}

static void up_tag_mix_step(uint8_t state[256], int iteration) {
    uint8_t i = (uint8_t)iteration;
    switch (state[i] & 3u) {
    case 0: {
        uint32_t x = state[i];
        uint32_t y = state[(uint8_t)(5 * (int)i + 8)];
        uint32_t x2 = x * x;
        uint32_t y2 = y * y;
        uint32_t p = y + 231u * x * y2 + x2 * y2 * y + 11u * x2 * x * y2 * y2 * y +
                     117u * x2 * x2 * x;
        uint32_t r = (uint32_t)((int32_t)p % 599);
        state[i] = constructorSubstitution[(uint8_t)(129u * r + 201u)] ^ 0x1b;
        break;
    }
    case 1: {
        uint32_t x = (uint32_t)state[i] << 8 | state[(uint8_t)(i + 3)];
        uint32_t y = (uint32_t)state[(uint8_t)(i + 5)] << 8 | state[(uint8_t)(i + 9)];
        uint32_t x2 = x * x;
        uint32_t y2 = y * y;
        uint32_t n = 0x7e0du + 0xf707u * x * y2 * y2 * y + 0xa14bu * x2 * x2 * x * y;
        state[i] = (uint8_t)((int32_t)n % 0xf6eb);
        break;
    }
    case 2:
        state[i] = (uint8_t)(21 - 5 * (int)(constructorSubstitution[state[i]] ^ 0x1b));
        state[i] = (uint8_t)((state[i] ^ state[(uint8_t)(i + 11)]) + 1);
        /* fall through */
    case 3: {
        state[i] = up_rotl8_byte(state[i], -(int)state[(uint8_t)(i + 1)]);
        uint32_t p = (uint32_t)state[i] << 24 | (uint32_t)state[(uint8_t)(i + 17)] << 16 |
                     (uint32_t)state[(uint8_t)(2 * (int)i)] << 8 |
                     (uint32_t)state[(uint8_t)((int)i * (int)i + 17)];
        uint32_t x = p + ((p << 3) ^ (p >> 5));
        uint32_t y = x >> 8;
        uint32_t z = x >> 16;
        uint32_t y2 = y * y;
        uint32_t z2 = z * z;
        state[i] = (uint8_t)(x * x * x + y2 * y2 * y + z2 * z2 * z2 * z + z);
        break;
    }
    }
}

bool up_typed_generate_codebook(const uint8_t hardware[6], uint32_t codes[44]) {
    uint8_t state[256];
    for (int index = 0; index < 256; index++) {
        int q = index / 6;
        int r = index % 6;
        int shift = ((q ^ ((q & 2) << 1)) + 5 * q * r) & 7;
        state[index] = up_rotl8_byte(hardware[r], shift);
    }
    int rounds = 2569 + 256 * (int)(hardware[3] % 7);
    for (int iteration = 0; iteration < rounds; iteration++) {
        up_tag_mix_step(state, iteration);
    }
    uint8_t encrypted[256];
    if (!up_aes_cbc(true, constructorAESKey, constructorIV, state, sizeof(state), encrypted)) {
        memset(state, 0, sizeof(state));
        return false;
    }
    memset(state, 0, sizeof(state));
    for (size_t index = 0; index < 44; index++) {
        codes[index] = up_be32_bytes(encrypted + 4 * index) * UINT32_C(0x75f58395) +
                       UINT32_C(0x84bed201);
        for (size_t previous = 0; previous < index; previous++) {
            if (codes[previous] == codes[index]) {
                memset(encrypted, 0, sizeof(encrypted));
                return false;
            }
        }
    }
    memset(encrypted, 0, sizeof(encrypted));
    return true;
}

// MARK: - Tagged tree

typedef struct {
    up_typed_tagged_node nodes[UP_TYPED_MAX_TREE_NODES];
    size_t count;
    int first_child[UP_TYPED_MAX_TREE_NODES];
    int next_sibling[UP_TYPED_MAX_TREE_NODES];
    int last_child[UP_TYPED_MAX_TREE_NODES];
} up_tagged_tree;

static const char *up_codebook_tag(const uint32_t codes[44], uint32_t code) {
    for (size_t index = 0; index < 44; index++) {
        if (codes[index] == code) {
            return semanticTags[index];
        }
    }
    return NULL;
}

static bool up_build_tagged_tree(up_context *ctx, const uint8_t *data, size_t data_length,
                                 int root_cursor, const uint32_t codes[44],
                                 up_tagged_tree *tree) {
    memset(tree, 0, sizeof(*tree));
    up_geometry_node *geometry =
        calloc(UP_TYPED_MAX_TREE_NODES, sizeof(up_geometry_node));
    if (geometry == NULL) {
        return up_fail(ctx, "out of memory parsing the tagged SIDB tree");
    }
    int geometry_count = 0;
    if (!up_parse_tree_geometry(ctx, data, data_length, root_cursor, geometry, &geometry_count)) {
        free(geometry);
        return false;
    }
    for (size_t index = 0; index < UP_TYPED_MAX_TREE_NODES; index++) {
        tree->first_child[index] = -1;
        tree->next_sibling[index] = -1;
        tree->last_child[index] = -1;
    }
    int stack[UP_TYPED_MAX_TREE_DEPTH + 1];
    int depth = 0;
    for (int index = 0; index < geometry_count; index++) {
        const up_geometry_node *node = &geometry[index];
        while (depth > 0) {
            const up_typed_tagged_node *top = &tree->nodes[stack[depth - 1]];
            if (node->offset < top->offset + top->length) {
                break;
            }
            depth--;
        }
        int parent = depth > 0 ? stack[depth - 1] : -1;
        uint32_t code = up_sidb_tree_raw_word(data, (size_t)node->offset + 4);
        const char *tag = up_codebook_tag(codes, code);
        if (tag == NULL || strlen(tag) != 4) {
            free(geometry);
            return up_fail(ctx, "decoded SIDB tree has unknown tag code at offset %d",
                           node->offset);
        }
        up_typed_tagged_node *entry = &tree->nodes[tree->count];
        memset(entry, 0, sizeof(*entry));
        memcpy(entry->tag, tag, 4);
        entry->tag[4] = '\0';
        entry->raw_id = up_sidb_tree_raw_word(data, (size_t)node->offset + 8);
        entry->parent = parent;
        entry->offset = node->offset;
        entry->length = node->length;
        entry->child_count = node->child_count;
        if (strcmp(entry->tag, "user") == 0) {
            entry->identifier = entry->raw_id * UINT32_C(0xa46fd0ff) + UINT32_C(0xfe063531);
            entry->has_identifier = true;
        } else if (strcmp(entry->tag, "key ") == 0 || strcmp(entry->tag, "vers") == 0 ||
                   strcmp(entry->tag, "type") == 0 || strcmp(entry->tag, "sign") == 0) {
            entry->identifier =
                up_sidb_tree_word(data, data_length, (size_t)node->offset + 8, 4, 5);
            entry->has_identifier = true;
        }
        int entry_index = (int)tree->count;
        tree->count++;
        if (parent >= 0) {
            if (tree->first_child[parent] < 0) {
                tree->first_child[parent] = entry_index;
            } else {
                tree->next_sibling[tree->last_child[parent]] = entry_index;
            }
            tree->last_child[parent] = entry_index;
        }
        stack[depth++] = entry_index;
    }
    free(geometry);
    return true;
}

static int up_find_node(const up_tagged_tree *tree, int offset) {
    for (size_t index = 0; index < tree->count; index++) {
        if (tree->nodes[index].offset == offset) {
            return (int)index;
        }
    }
    return -1;
}

static bool up_unsupported_tags(up_context *ctx, const up_tagged_tree *tree, int parent,
                                const char *const *tags, size_t tag_count) {
    for (int child = tree->first_child[parent]; child >= 0; child = tree->next_sibling[child]) {
        for (size_t index = 0; index < tag_count; index++) {
            if (strcmp(tree->nodes[child].tag, tags[index]) == 0) {
                return up_fail(ctx, "unsupported SIDB route tag \"%s\"", tags[index]);
            }
        }
    }
    return true;
}

static bool up_unique_child(up_context *ctx, const up_tagged_tree *tree, int parent,
                            const char *tag, bool has_identifier, uint32_t identifier,
                            const up_typed_tagged_node **match) {
    *match = NULL;
    for (int child = tree->first_child[parent]; child >= 0; child = tree->next_sibling[child]) {
        const up_typed_tagged_node *node = &tree->nodes[child];
        if (strcmp(node->tag, tag) != 0) {
            continue;
        }
        if (has_identifier && (!node->has_identifier || node->identifier != identifier)) {
            continue;
        }
        if (*match != NULL) {
            return up_fail(ctx, "duplicate SIDB route tag \"%s\"", tag);
        }
        *match = node;
    }
    if (*match == NULL) {
        return up_fail(ctx, "missing SIDB route tag \"%s\"", tag);
    }
    return true;
}

static bool up_read_schema_version(up_context *ctx, const uint8_t *data, size_t data_length,
                                   int cursor, int length, uint32_t *version) {
    if (cursor < 0 || (size_t)cursor > data_length || length < 36 ||
        length > (int)data_length - cursor) {
        return up_fail(ctx, "SIDB schema version leaf has invalid extent");
    }
    uint32_t value = 0;
    for (int index = 0; index < 4; index++) {
        uint32_t word = up_sidb_tree_word(data, data_length,
                                          (size_t)cursor + 20 + (size_t)4 * index, 4, 5);
        value = value << 8 | (word & 0xff);
    }
    if (value != 0x10001 && value != 0x10002) {
        return up_fail(ctx, "unsupported SIDB schema version %#x", value);
    }
    *version = value;
    return true;
}

bool up_typed_select_route(up_context *ctx, const uint8_t *body, size_t body_length,
                           int root_cursor, const uint32_t codes[44], uint32_t parsed_user,
                           uint32_t parsed_key, up_typed_route *route) {
    memset(route, 0, sizeof(*route));
    up_tagged_tree *tree = calloc(1, sizeof(up_tagged_tree));
    if (tree == NULL) {
        return up_fail(ctx, "out of memory selecting the SIDB route");
    }
    bool ok = up_build_tagged_tree(ctx, body, body_length, root_cursor, codes, tree);
    if (!ok) {
        free(tree);
        return false;
    }
    if (tree->count == 0 || strcmp(tree->nodes[0].tag, "sean") != 0) {
        free(tree);
        return up_fail(ctx, "unsupported SIDB root tag");
    }
    const char *divi[] = {"divi"};
    if (!up_unsupported_tags(ctx, tree, 0, divi, 1)) {
        free(tree);
        return false;
    }
    const up_typed_tagged_node *version = NULL;
    const up_typed_tagged_node *group = NULL;
    const up_typed_tagged_node *user = NULL;
    const up_typed_tagged_node *account_version = NULL;
    const up_typed_tagged_node *key = NULL;
    const up_typed_tagged_node *type = NULL;
    const up_typed_tagged_node *sign = NULL;
    const up_typed_tagged_node *value = NULL;
    if (!up_unique_child(ctx, tree, 0, "vers", true, 1, &version) ||
        version->child_count != 0) {
        free(tree);
        return up_fail(ctx, "SIDB version is not a leaf");
    }
    if (!up_read_schema_version(ctx, body, body_length, version->offset, version->length,
                                &route->version)) {
        free(tree);
        return false;
    }
    if (!up_unique_child(ctx, tree, 0, "grup", false, 0, &group)) {
        free(tree);
        return false;
    }
    int group_index = up_find_node(tree, group->offset);
    if (group_index < 0 || !up_unique_child(ctx, tree, group_index, "user", true, parsed_user,
                                            &user)) {
        free(tree);
        return false;
    }
    int user_index = up_find_node(tree, user->offset);
    if (user_index < 0 ||
        !up_unique_child(ctx, tree, user_index, "vers", true, 1, &account_version) ||
        account_version->child_count != 0) {
        free(tree);
        return up_fail(ctx, "SIDB account version is not a leaf");
    }
    if (!up_read_schema_version(ctx, body, body_length, account_version->offset,
                                account_version->length, &route->account_version)) {
        free(tree);
        return false;
    }
    if (route->account_version != 0x10002) {
        free(tree);
        return up_fail(ctx, "unsupported SIDB account version");
    }
    const char *user_unsupported[] = {"gval"};
    if (!up_unsupported_tags(ctx, tree, user_index, user_unsupported, 1)) {
        free(tree);
        return false;
    }
    if (!up_unique_child(ctx, tree, user_index, "key ", true, parsed_key, &key)) {
        free(tree);
        return false;
    }
    int key_index = up_find_node(tree, key->offset);
    if (key_index < 0 || !up_unique_child(ctx, tree, key_index, "type", true, 1, &type) ||
        type->child_count != 0 || type->length != 24) {
        free(tree);
        return up_fail(ctx, "unsupported SIDB type leaf geometry");
    }
    route->type_cursor = type->offset;
    route->type_length = type->length;
    if (!up_unique_child(ctx, tree, key_index, "sign", true, 1, &sign) ||
        sign->child_count != 0 || sign->length != 148) {
        free(tree);
        return up_fail(ctx, "unsupported SIDB sign leaf geometry");
    }
    route->sign_cursor = sign->offset;
    route->sign_length = sign->length;
    const char *key_unsupported[] = {"salt", "iviv", "dong"};
    if (!up_unsupported_tags(ctx, tree, key_index, key_unsupported, 3)) {
        free(tree);
        return false;
    }
    if (!up_unique_child(ctx, tree, key_index, "valu", false, 0, &value)) {
        free(tree);
        return false;
    }
    int first_child = tree->first_child[key_index];
    if (first_child < 0 || tree->nodes[first_child].offset != value->offset) {
        free(tree);
        return up_fail(ctx, "SIDB first key child is not valu");
    }
    if (value->child_count != 0 || value->length != UP_TYPED_NODE_HEADER_BYTES + 16) {
        free(tree);
        return up_fail(ctx, "invalid SIDB value leaf");
    }
    route->value_cursor = value->offset;
    route->value_length = value->length;
    int start = value->offset + UP_TYPED_NODE_HEADER_BYTES;
    if (start < 0 || (size_t)start > body_length || body_length - (size_t)start < 16) {
        free(tree);
        return up_fail(ctx, "SIDB value window exceeds body");
    }
    up_typed_registry registry;
    bool parsed = up_typed_parse_registry(ctx, body, body_length, root_cursor, &registry);
    free(tree);
    if (!parsed) {
        return false;
    }
    bool found = false;
    for (size_t index = 0; index < registry.record_count; index++) {
        if (registry.records[index].source_offset != start) {
            continue;
        }
        if (found) {
            up_typed_free_registry(&registry);
            return up_fail(ctx, "duplicate SIDB record offset");
        }
        route->record_index = (int)index;
        route->record = registry.records[index];
        found = true;
    }
    up_typed_free_registry(&registry);
    if (!found) {
        return up_fail(ctx, "SIDB value is not a registry record");
    }
    memcpy(route->window, body + start, 16);
    return true;
}

// MARK: - Selection decoder

static bool up_decode_container(up_context *ctx, const uint8_t *container,
                                size_t container_length, const up_typed_layout *layout,
                                uint8_t **output) {
    if (layout->payload_bytes <= 0 ||
        (size_t)layout->payload_bytes > UP_TYPED_MAX_PAYLOAD_BYTES ||
        layout->payload_bytes % UP_TYPED_SELECTION_BLOCK_BYTES != 0 ||
        layout->payload_offset < 4 ||
        (size_t)layout->payload_offset >
            container_length - UP_TYPED_EXTENDED_TRAILER_BYTES ||
        (size_t)layout->payload_bytes !=
            container_length - UP_TYPED_EXTENDED_TRAILER_BYTES -
                (size_t)layout->payload_offset) {
        return up_fail(ctx, "selection SIDB has invalid body geometry");
    }
    uint8_t *decoded = malloc((size_t)layout->payload_bytes);
    if (decoded == NULL) {
        return up_fail(ctx, "out of memory decoding the SIDB body");
    }
    for (int index = 0; index < layout->payload_bytes; index++) {
        decoded[index] = container[layout->payload_offset + index] ^
                         selectionSIDBInputMask[index % UP_TYPED_SELECTION_BLOCK_BYTES];
    }
    *output = decoded;
    return true;
}

static bool up_derive_selected_key(up_context *ctx, const uint8_t *source_tail,
                                   size_t source_tail_length, int slot, uint8_t key[16]) {
    if (source_tail_length == 0 || source_tail_length % 16 != 0 ||
        source_tail_length / 16 > UP_TYPED_MAX_SELECTION_MODULUS) {
        return up_fail(ctx, "invalid selection state source length %zu", source_tail_length);
    }
    size_t blocks = source_tail_length / 16;
    if (slot < 0 || (size_t)slot >= blocks) {
        return up_fail(ctx, "selection state slot %d is outside source block count %zu", slot,
                       blocks);
    }
    uint8_t previous[16];
    memcpy(previous, selectionStateIV, 16);
    for (int index = 0; index <= slot; index++) {
        uint8_t block[16];
        for (size_t position = 0; position < 16; position++) {
            block[position] =
                source_tail[(size_t)index * 16 + position] ^ 0x1b ^ previous[position];
        }
        if (!up_aes_encrypt_block(selectionStateAESKey, block, previous)) {
            memset(block, 0, sizeof(block));
            memset(previous, 0, sizeof(previous));
            return up_fail(ctx, "selection state advance failed");
        }
        memset(block, 0, sizeof(block));
    }
    bool encrypted = up_aes_encrypt_block(selectionSIDBAESKey, previous, key);
    memset(previous, 0, sizeof(previous));
    if (!encrypted) {
        return up_fail(ctx, "selection key derivation failed");
    }
    return true;
}

static bool up_decrypt_selection_payload(up_context *ctx, const uint8_t *input, size_t length,
                                         const uint8_t key[16], uint8_t **output) {
    if (length == 0 || length > UP_TYPED_MAX_PAYLOAD_BYTES ||
        length % UP_TYPED_SELECTION_BLOCK_BYTES != 0) {
        return up_fail(ctx, "selection SIDB body has invalid length %zu", length);
    }
    uint8_t *decoded = malloc(length);
    if (decoded == NULL) {
        return up_fail(ctx, "out of memory decrypting the SIDB body");
    }
    for (size_t offset = 0; offset < length; offset += UP_TYPED_SELECTION_BLOCK_BYTES) {
        uint8_t encoded_input[16];
        uint8_t decoded_output[16];
        for (size_t index = 0; index < 16; index++) {
            encoded_input[index] = input[offset + index] ^ selectionSIDBInputMask[index];
        }
        if (!up_aes_decrypt_block(key, encoded_input, decoded_output)) {
            memset(encoded_input, 0, sizeof(encoded_input));
            memset(decoded_output, 0, sizeof(decoded_output));
            free(decoded);
            return up_fail(ctx, "selection SIDB block decryption failed");
        }
        memset(encoded_input, 0, sizeof(encoded_input));
        for (size_t index = 0; index < 16; index++) {
            uint8_t value = decoded_output[index] ^ selectionSIDBOutputMask[index];
            if (offset != 0) {
                value ^= input[offset - 16 + index] ^ selectionSIDBChainMask[index];
            }
            decoded[offset + index] = value;
        }
        memset(decoded_output, 0, sizeof(decoded_output));
    }
    *output = decoded;
    return true;
}

// MARK: - Candidates

void up_typed_free_candidates(up_typed_candidate *candidates, size_t count) {
    if (candidates == NULL) {
        return;
    }
    for (size_t index = 0; index < count; index++) {
        up_clear_registry(&candidates[index].registry);
        if (candidates[index].data != NULL) {
            memset(candidates[index].data, 0, candidates[index].data_length);
            free(candidates[index].data);
        }
    }
    free(candidates);
}

static bool up_typed_hex_encode(const uint8_t *bytes, size_t length, char *output) {
    static const char digits[] = "0123456789abcdef";
    for (size_t index = 0; index < length; index++) {
        output[index * 2] = digits[bytes[index] >> 4];
        output[index * 2 + 1] = digits[bytes[index] & 0x0f];
    }
    output[length * 2] = '\0';
    return true;
}

bool up_typed_derive_candidates(up_context *ctx, const up_typed_inputs *inputs,
                                up_typed_candidate **candidates, size_t *candidate_count,
                                char state_sha256[65], int *iterations) {
    *candidates = NULL;
    *candidate_count = 0;
    *iterations = 0;
    const up_typed_file *container = NULL;
    for (size_t index = 0; index < inputs->count; index++) {
        const up_typed_file *file = &inputs->files[index];
        size_t length = strlen(file->suffix);
        if (length < 12 || strcmp(file->suffix + length - 12, "SC Info.sidb") != 0) {
            continue;
        }
        if (file->length < 4 || up_be32_bytes(file->data) != UP_TYPED_CONTAINER_VERSION) {
            continue;
        }
        if (container != NULL) {
            if (container->length != file->length ||
                memcmp(container->data, file->data, file->length) != 0) {
                return up_fail(ctx,
                               "typed SIDB selection requires one distinct current SIDB container");
            }
            continue;
        }
        container = file;
    }
    if (container == NULL) {
        return up_fail(ctx, "typed SIDB selection found no current SIDB container");
    }

    uint8_t source[UP_TYPED_MAX_SOURCE_BYTES];
    size_t source_length = 0;
    up_typed_layout layout;
    int outer_iterations = 0;
    if (!up_typed_derive_selection_source(ctx, container->data, container->length,
                                          inputs->hardware, source, &source_length, &layout)) {
        return false;
    }
    outer_iterations = layout.outer_iterations;
    if (!up_typed_validate_container_authentication(ctx, container->data, container->length,
                                                    source, source_length)) {
        memset(source, 0, sizeof(source));
        return false;
    }

    up_sha256_ctx *hash = up_sha256_create();
    if (hash == NULL) {
        memset(source, 0, sizeof(source));
        return up_fail(ctx, "out of memory hashing the SIDB selection input");
    }
    uint8_t container_digest[32];
    up_sha256(container->data, container->length, container_digest);
    up_sha256_update(hash, container_digest, sizeof(container_digest));
    up_sha256_update(hash, source, source_length);

    up_typed_candidate *result = calloc(1, sizeof(up_typed_candidate));
    if (result == NULL) {
        memset(source, 0, sizeof(source));
        up_sha256_release(hash);
        return up_fail(ctx, "out of memory storing the SIDB registry candidate");
    }

    bool ok = false;
    uint8_t *encoded = NULL;
    uint8_t *decoded = NULL;
    uint8_t key[16];
    do {
        if (layout.selector_modulus < 0 ||
            (size_t)layout.selector_modulus > UP_TYPED_MAX_SELECTION_MODULUS ||
            source_length !=
                (size_t)(UP_TYPED_SOURCE_PREFIX_BYTES + 16 * layout.selector_modulus)) {
            up_fail(ctx, "unsupported selection source size %zu", source_length);
            break;
        }
        if (layout.selected_slot < 0 || layout.selected_slot >= layout.selector_modulus) {
            up_fail(ctx, "invalid current SIDB selected state slot");
            break;
        }
        if (!up_derive_selected_key(ctx, source + UP_TYPED_SOURCE_PREFIX_BYTES,
                                    source_length - UP_TYPED_SOURCE_PREFIX_BYTES,
                                    layout.selected_slot, key)) {
            break;
        }
        if (!up_decode_container(ctx, container->data, container->length, &layout, &encoded)) {
            memset(key, 0, sizeof(key));
            break;
        }
        bool decrypted = up_decrypt_selection_payload(
            ctx, encoded, (size_t)layout.payload_bytes, key, &decoded);
        memset(key, 0, sizeof(key));
        memset(encoded, 0, (size_t)layout.payload_bytes);
        free(encoded);
        encoded = NULL;
        if (!decrypted) {
            break;
        }
        if (!up_typed_parse_registry(ctx, decoded, (size_t)layout.payload_bytes,
                                     layout.root_cursor, &result->registry)) {
            break;
        }
        result->data = decoded;
        result->data_length = (size_t)layout.payload_bytes;
        decoded = NULL;
        ok = true;
    } while (0);

    if (encoded != NULL) {
        free(encoded);
    }
    if (decoded != NULL) {
        memset(decoded, 0, (size_t)layout.payload_bytes);
        free(decoded);
    }
    uint8_t digest[32];
    up_sha256_final(hash, digest);
    up_sha256_release(hash);
    memset(container_digest, 0, sizeof(container_digest));
    memset(source, 0, sizeof(source));
    if (!ok) {
        free(result);
        return false;
    }
    up_typed_hex_encode(digest, sizeof(digest), state_sha256);
    memset(digest, 0, sizeof(digest));
    *candidates = result;
    *candidate_count = 1;
    *iterations = outer_iterations;
    return true;
}
