#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef void (*ClavigerNSHAction)(void *context, const uint8_t *bytes, size_t len);

/* AppKit main-thread API. The view is borrowed for the lifetime of the handle.
 * Callback bytes are borrowed during the call. Destroy disables queued callbacks. */
void *claviger_nsh_create(ClavigerNSHAction callback, void *context);
const void *claviger_nsh_view(void *shell);
bool claviger_nsh_update(void *shell, const uint8_t *state, size_t len);
void claviger_nsh_focus_search(void *shell);
void claviger_nsh_destroy(void *shell);
