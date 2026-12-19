#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Configurable desktop auto-lock timeout presets (in seconds). 0 = Never. */
typedef enum ClavigerAutoLockPreset {
    CLAVIGER_AUTOLOCK_NEVER = 0,
    CLAVIGER_AUTOLOCK_1_MIN = 60,
    CLAVIGER_AUTOLOCK_5_MIN = 300,
    CLAVIGER_AUTOLOCK_15_MIN = 900,
    CLAVIGER_AUTOLOCK_30_MIN = 1800,
    CLAVIGER_AUTOLOCK_1_HOUR = 3600
} ClavigerAutoLockPreset;

typedef struct ClavigerAutoLockState {
    uint64_t timeout_secs;
    uint64_t last_activity_secs;
    bool locked;
} ClavigerAutoLockState;

static inline bool claviger_autolock_is_valid_preset(uint64_t timeout_secs) {
    switch (timeout_secs) {
    case CLAVIGER_AUTOLOCK_NEVER:
    case CLAVIGER_AUTOLOCK_1_MIN:
    case CLAVIGER_AUTOLOCK_5_MIN:
    case CLAVIGER_AUTOLOCK_15_MIN:
    case CLAVIGER_AUTOLOCK_30_MIN:
    case CLAVIGER_AUTOLOCK_1_HOUR:
        return true;
    default:
        return false;
    }
}

static inline void claviger_autolock_init(
    ClavigerAutoLockState *state,
    uint64_t timeout_secs,
    uint64_t now_secs) {
    if (!state) return;
    state->timeout_secs = claviger_autolock_is_valid_preset(timeout_secs)
                              ? timeout_secs
                              : (uint64_t)CLAVIGER_AUTOLOCK_5_MIN;
    state->last_activity_secs = now_secs;
    state->locked = false;
}

static inline void claviger_autolock_set_timeout(
    ClavigerAutoLockState *state,
    uint64_t timeout_secs) {
    if (!state) return;
    if (claviger_autolock_is_valid_preset(timeout_secs)) {
        state->timeout_secs = timeout_secs;
    }
}

static inline void claviger_autolock_touch(
    ClavigerAutoLockState *state,
    uint64_t now_secs) {
    if (!state || state->locked) return;
    if (now_secs >= state->last_activity_secs) {
        state->last_activity_secs = now_secs;
    }
}

static inline bool claviger_autolock_is_expired(
    const ClavigerAutoLockState *state,
    uint64_t now_secs) {
    if (!state || state->locked) return true;
    if (state->timeout_secs == (uint64_t)CLAVIGER_AUTOLOCK_NEVER) return false;
    if (now_secs < state->last_activity_secs) return false;
    return (now_secs - state->last_activity_secs) >= state->timeout_secs;
}

#ifdef __cplusplus
}
#endif
