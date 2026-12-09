#pragma once

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ClavigerDesktop.h"

#define CLAVIGER_QA_MAX_RESULTS 9

enum {
    CLAVIGER_QA_ACTION_USER = 1,
    CLAVIGER_QA_ACTION_PASSWORD = 2,
    CLAVIGER_QA_ACTION_TOTP = 3,
    CLAVIGER_QA_ACTION_PASTE_PASSWORD = 4
};

typedef struct {
    size_t items[CLAVIGER_QA_MAX_RESULTS];
    size_t count;
    size_t selected;
} ClavigerQuickAccessState;

static inline void claviger_qa_shred_bytes(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

static inline void claviger_qa_reset(ClavigerQuickAccessState *qa) {
    if (!qa) return;
    qa->count = 0;
    qa->selected = 0;
    for (size_t i = 0; i < CLAVIGER_QA_MAX_RESULTS; ++i) {
        qa->items[i] = SIZE_MAX;
    }
}

static inline size_t claviger_qa_populate(
    ClavigerQuickAccessState *qa,
    const ClavigerDesktopVault *vault,
    const char *query
) {
    claviger_qa_reset(qa);
    if (!qa || !vault) return 0;

    if (query && *query) {
        ClavigerDesktopSearch *hits = claviger_desktop_search(vault, query);
        if (!hits) return 0;
        size_t total = claviger_desktop_search_count(hits);
        size_t limit = total < CLAVIGER_QA_MAX_RESULTS ? total : CLAVIGER_QA_MAX_RESULTS;
        for (size_t i = 0; i < limit; ++i) {
            qa->items[i] = claviger_desktop_search_item(hits, i);
        }
        qa->count = limit;
        claviger_desktop_search_free(hits);
        return qa->count;
    }

    size_t total = claviger_desktop_count(vault);
    size_t limit = total < CLAVIGER_QA_MAX_RESULTS ? total : CLAVIGER_QA_MAX_RESULTS;
    for (size_t i = 0; i < limit; ++i) {
        qa->items[i] = i;
    }
    qa->count = limit;
    return qa->count;
}

static inline size_t claviger_qa_move(ClavigerQuickAccessState *qa, int delta) {
    if (!qa || qa->count == 0) return SIZE_MAX;
    if (delta > 0) {
        qa->selected = (qa->selected + 1) % qa->count;
    } else if (delta < 0) {
        qa->selected = qa->selected == 0 ? qa->count - 1 : qa->selected - 1;
    }
    return qa->items[qa->selected];
}

static inline size_t claviger_qa_pick_digit(ClavigerQuickAccessState *qa, int digit_1_to_9) {
    if (!qa || digit_1_to_9 < 1 || digit_1_to_9 > CLAVIGER_QA_MAX_RESULTS) return SIZE_MAX;
    size_t idx = (size_t)(digit_1_to_9 - 1);
    if (idx >= qa->count) return SIZE_MAX;
    qa->selected = idx;
    return qa->items[idx];
}

static inline size_t claviger_qa_selected_item(const ClavigerQuickAccessState *qa) {
    if (!qa || qa->count == 0 || qa->selected >= qa->count) return SIZE_MAX;
    return qa->items[qa->selected];
}

static inline int claviger_qa_ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca == 0 && cb == 0) return 0;
        int la = tolower(ca);
        int lb = tolower(cb);
        if (la != lb) return la - lb;
    }
    return 0;
}

/*
 * Extracts a named field ("Username", "Password", "TOTP", etc.) from the
 * multi-line text returned by claviger_desktop_detail_layout().
 * Returns a heap-allocated NUL-terminated string (caller must shred & free),
 * or NULL if absent or masked as "Hidden".
 */
static inline char *claviger_qa_extract_field(const char *detail_text, const char *field_name) {
    if (!detail_text || !field_name || !*field_name) return NULL;
    size_t name_len = strlen(field_name);
    const char *cursor = detail_text;
    while (*cursor) {
        const char *line_end = strchr(cursor, '\n');
        size_t line_len = line_end ? (size_t)(line_end - cursor) : strlen(cursor);
        if (line_len > 0 && cursor[line_len - 1] == '\r') --line_len;

        if (line_len > name_len + 2 &&
            claviger_qa_ascii_strncasecmp(cursor, field_name, name_len) == 0 &&
            cursor[name_len] == ':' &&
            cursor[name_len + 1] == ' ') {
            const char *val = cursor + name_len + 2;
            size_t val_len = line_len - (name_len + 2);
            while (val_len > 0 && (*val == ' ' || *val == '\t')) {
                ++val;
                --val_len;
            }
            while (val_len > 0 && (val[val_len - 1] == ' ' || val[val_len - 1] == '\t')) {
                --val_len;
            }
            if (val_len == 0) return NULL;
            if (val_len == 6 && claviger_qa_ascii_strncasecmp(val, "Hidden", 6) == 0) return NULL;
            char *out = (char *)malloc(val_len + 1);
            if (!out) return NULL;
            memcpy(out, val, val_len);
            out[val_len] = '\0';
            return out;
        }

        if (!line_end) break;
        cursor = line_end + 1;
    }
    return NULL;
}
