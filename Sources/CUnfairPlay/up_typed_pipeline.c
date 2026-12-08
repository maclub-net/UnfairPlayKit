//
//  up_typed_pipeline.c
//  CUnfairPlay
//
//  The typed enrollment recovery entry point. It mirrors
//  internal/recovery.Recover: load the mapped private files, authenticate the
//  signed keyfiles, decode the current SIDB, select the authenticated record,
//  and pack the `FPSENR2` model.
//

#include "unfairplay.h"
#include "up_typed.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool up_typed_endswith_any(const char *value, const char *suffix) {
    size_t value_length = strlen(value);
    size_t suffix_length = strlen(suffix);
    if (suffix_length > value_length) {
        return false;
    }
    return memcmp(value + value_length - suffix_length, suffix, suffix_length) == 0;
}

static bool up_typed_recovery_name(const char *name) {
    return up_typed_endswith_any(name, ".sinf") || up_typed_endswith_any(name, ".supf") ||
           up_typed_endswith_any(name, ".supp") || up_typed_endswith_any(name, "SC Info.sidb");
}

static bool up_read_private_file(up_context *ctx, const char *path, uint8_t **data,
                                 size_t *length) {
    *data = NULL;
    *length = 0;
    struct stat info;
    if (lstat(path, &info) != 0) {
        return up_fail(ctx, "recovery input is unavailable: %s", path);
    }
    if (!S_ISREG(info.st_mode) || (info.st_mode & 077) != 0) {
        return up_fail(ctx, "recovery input must be a mode-0600 regular file: %s", path);
    }
    if (info.st_size < 0) {
        return up_fail(ctx, "recovery input has an invalid size: %s", path);
    }
    int descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        return up_fail(ctx, "recovery input could not be opened: %s", path);
    }
    size_t size = (size_t)info.st_size;
    uint8_t *buffer = malloc(size == 0 ? 1 : size);
    if (buffer == NULL) {
        close(descriptor);
        return up_fail(ctx, "out of memory reading a recovery input");
    }
    size_t offset = 0;
    while (offset < size) {
        ssize_t read_bytes = read(descriptor, buffer + offset, size - offset);
        if (read_bytes < 0) {
            if (errno == EINTR) {
                continue;
            }
            memset(buffer, 0, size);
            free(buffer);
            close(descriptor);
            return up_fail(ctx, "recovery input could not be read: %s", path);
        }
        if (read_bytes == 0) {
            break;
        }
        offset += (size_t)read_bytes;
    }
    close(descriptor);
    if (offset != size) {
        memset(buffer, 0, size);
        free(buffer);
        return up_fail(ctx, "recovery input changed while being read: %s", path);
    }
    *data = buffer;
    *length = size;
    return true;
}

static void up_typed_inputs_clear(up_typed_inputs *inputs) {
    if (inputs->files != NULL) {
        for (size_t index = 0; index < inputs->count; index++) {
            free(inputs->files[index].suffix);
            if (inputs->files[index].data != NULL) {
                memset(inputs->files[index].data, 0, inputs->files[index].length);
                free(inputs->files[index].data);
            }
        }
        free(inputs->files);
    }
    memset(inputs->hardware, 0, sizeof(inputs->hardware));
    memset(inputs, 0, sizeof(*inputs));
}

static bool up_typed_parse_hardware(up_context *ctx, const uint8_t *raw, size_t length,
                                    uint8_t hardware[6]) {
    if (length == 6) {
        memcpy(hardware, raw, 6);
        return true;
    }
    char text[128];
    if (length >= sizeof(text)) {
        return up_fail(ctx, "recovery hardware address is too long");
    }
    size_t cursor = 0;
    for (size_t index = 0; index < length; index++) {
        char character = (char)raw[index];
        if (character == ':' || character == '-' || character == ' ' || character == '\n' ||
            character == '\r' || character == '\t') {
            continue;
        }
        text[cursor++] = character;
    }
    text[cursor] = '\0';
    if (cursor != 12) {
        return up_fail(ctx, "recovery hardware address must contain six bytes");
    }
    for (size_t index = 0; index < 6; index++) {
        uint8_t high = 0;
        uint8_t low = 0;
        char first = text[index * 2];
        char second = text[index * 2 + 1];
        if (first >= '0' && first <= '9') {
            high = (uint8_t)(first - '0');
        } else if (first >= 'a' && first <= 'f') {
            high = (uint8_t)(first - 'a' + 10);
        } else if (first >= 'A' && first <= 'F') {
            high = (uint8_t)(first - 'A' + 10);
        } else {
            return up_fail(ctx, "recovery hardware address is not hexadecimal");
        }
        if (second >= '0' && second <= '9') {
            low = (uint8_t)(second - '0');
        } else if (second >= 'a' && second <= 'f') {
            low = (uint8_t)(second - 'a' + 10);
        } else if (second >= 'A' && second <= 'F') {
            low = (uint8_t)(second - 'A' + 10);
        } else {
            return up_fail(ctx, "recovery hardware address is not hexadecimal");
        }
        hardware[index] = (uint8_t)(high << 4 | low);
    }
    return true;
}

static bool up_typed_load_inputs(up_context *ctx, const up_typed_recovery_options *options,
                                 up_typed_inputs *inputs) {
    memset(inputs, 0, sizeof(*inputs));
    if (options->file_mappings == NULL || options->file_mappings[0] == '\0') {
        return up_fail(ctx, "recovery requires captured FairPlay files");
    }
    if (options->hardware_path == NULL || options->hardware_path[0] == '\0') {
        return up_fail(ctx, "recovery requires a hardware identity file");
    }
    const char *cursor = options->file_mappings;
    while (*cursor != '\0') {
        const char *line_end = cursor;
        while (*line_end != '\0' && *line_end != '\n') {
            line_end++;
        }
        size_t line_length = (size_t)(line_end - cursor);
        while (line_length > 0 && (cursor[line_length - 1] == '\r' ||
                                   cursor[line_length - 1] == ' ' ||
                                   cursor[line_length - 1] == '\t')) {
            line_length--;
        }
        if (line_length > 0) {
            const char *equals = memchr(cursor, '=', line_length);
            if (equals == NULL || equals == cursor) {
                up_typed_inputs_clear(inputs);
                return up_fail(ctx, "invalid recovery file mapping");
            }
            size_t suffix_length = (size_t)(equals - cursor);
            size_t path_length = line_length - suffix_length - 1;
            if (path_length == 0) {
                up_typed_inputs_clear(inputs);
                return up_fail(ctx, "invalid recovery file mapping");
            }
            char *suffix = malloc(suffix_length + 1);
            char *path = malloc(path_length + 1);
            if (suffix == NULL || path == NULL) {
                free(suffix);
                free(path);
                up_typed_inputs_clear(inputs);
                return up_fail(ctx, "out of memory loading recovery inputs");
            }
            memcpy(suffix, cursor, suffix_length);
            suffix[suffix_length] = '\0';
            memcpy(path, equals + 1, path_length);
            path[path_length] = '\0';
            if (!up_typed_recovery_name(suffix)) {
                free(suffix);
                free(path);
                cursor = *line_end != '\0' ? line_end + 1 : line_end;
                continue;
            }
            for (size_t index = 0; index < inputs->count; index++) {
                if (strcmp(inputs->files[index].suffix, suffix) == 0) {
                    free(suffix);
                    free(path);
                    up_typed_inputs_clear(inputs);
                    return up_fail(ctx, "duplicate recovery file mapping");
                }
            }
            uint8_t *data = NULL;
            size_t length = 0;
            if (!up_read_private_file(ctx, path, &data, &length)) {
                free(suffix);
                free(path);
                up_typed_inputs_clear(inputs);
                return false;
            }
            free(path);
            up_typed_file *files =
                realloc(inputs->files, (inputs->count + 1) * sizeof(up_typed_file));
            if (files == NULL) {
                memset(data, 0, length);
                free(data);
                free(suffix);
                up_typed_inputs_clear(inputs);
                return up_fail(ctx, "out of memory loading recovery inputs");
            }
            inputs->files = files;
            inputs->files[inputs->count].suffix = suffix;
            inputs->files[inputs->count].data = data;
            inputs->files[inputs->count].length = length;
            inputs->count++;
        }
        cursor = *line_end != '\0' ? line_end + 1 : line_end;
    }
    uint8_t *hardware = NULL;
    size_t hardware_length = 0;
    if (!up_read_private_file(ctx, options->hardware_path, &hardware, &hardware_length)) {
        up_typed_inputs_clear(inputs);
        return false;
    }
    bool parsed = up_typed_parse_hardware(ctx, hardware, hardware_length, inputs->hardware);
    memset(hardware, 0, hardware_length);
    free(hardware);
    if (!parsed) {
        up_typed_inputs_clear(inputs);
        return false;
    }
    return true;
}

int up_recovery_run_typed(up_context *ctx, const up_typed_recovery_options *options,
                          up_recovery_result *result) {
    if (ctx == NULL || options == NULL || result == NULL) {
        return 0;
    }
    memset(result, 0, sizeof(*result));
    up_typed_inputs inputs;
    memset(&inputs, 0, sizeof(inputs));
    up_typed_candidate *candidates = NULL;
    size_t candidate_count = 0;
    char state_sha256[65] = {0};
    int iterations = 0;
    const uint8_t *sinf = NULL;
    size_t sinf_length = 0;
    uint32_t user = 0;
    uint32_t key_id = 0;
    uint32_t codes[44];
    memset(codes, 0, sizeof(codes));
    uint8_t class_key[16];
    memset(class_key, 0, sizeof(class_key));
    uint8_t precursor[16];
    memset(precursor, 0, sizeof(precursor));

    if (!up_typed_load_inputs(ctx, options, &inputs)) {
        goto done;
    }
    if (!up_typed_validate_supf_files(ctx, &inputs)) {
        goto done;
    }
    if (!up_typed_derive_candidates(ctx, &inputs, &candidates, &candidate_count, state_sha256,
                                    &iterations)) {
        goto done;
    }
    for (size_t index = 0; index < inputs.count; index++) {
        if (!up_typed_endswith_any(inputs.files[index].suffix, ".sinf")) {
            continue;
        }
        if (sinf != NULL) {
            up_fail(ctx, "enrollment model requires exactly one installed SINF");
            goto done;
        }
        sinf = inputs.files[index].data;
        sinf_length = inputs.files[index].length;
    }
    if (sinf == NULL) {
        up_fail(ctx, "enrollment model requires one installed SINF mapping");
        goto done;
    }
    if (!up_typed_sinf_parse(ctx, sinf, sinf_length, &user, &key_id, NULL, NULL)) {
        goto done;
    }
    if (!up_typed_generate_codebook(inputs.hardware, codes)) {
        up_fail(ctx, "hardware-derived SIDB tag codebook is not unique");
        goto done;
    }
    int root_cursor = 0;
    up_typed_root_cursor(inputs.hardware, &root_cursor);
    up_typed_route route;
    if (!up_typed_select_route(ctx, candidates[0].data, candidates[0].data_length, root_cursor,
                               codes, user, key_id, &route)) {
        goto done;
    }
    if (!up_typed_account_class_key(ctx, inputs.hardware, user, key_id, class_key)) {
        goto done;
    }
    if (!up_typed_authenticate_record(ctx, sinf, sinf_length, &route.record, class_key,
                                      precursor)) {
        goto done;
    }
    memset(class_key, 0, sizeof(class_key));
    if (!up_typed_pack_model(ctx, user, key_id, precursor, &result->model,
                             &result->model_length)) {
        goto done;
    }
    memcpy(result->state_sha256, state_sha256, sizeof(result->state_sha256));
    result->iterations = iterations;

done:
    memset(class_key, 0, sizeof(class_key));
    memset(precursor, 0, sizeof(precursor));
    memset(codes, 0, sizeof(codes));
    memset(state_sha256, 0, sizeof(state_sha256));
    up_typed_free_candidates(candidates, candidate_count);
    up_typed_inputs_clear(&inputs);
    if (result->model == NULL) {
        memset(result, 0, sizeof(*result));
        return 0;
    }
    return 1;
}

void up_recovery_result_free(up_recovery_result *result) {
    if (result == NULL) {
        return;
    }
    free(result->model);
    result->model = NULL;
    result->model_length = 0;
    result->state_sha256[0] = '\0';
    result->iterations = 0;
    result->extracted_block_hits = 0;
}
