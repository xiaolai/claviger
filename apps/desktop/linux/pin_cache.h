#pragma once

#include "ClavigerDesktop.h"

#define CLAVIGER_PIN_MIN_LEN 4u
#define CLAVIGER_PIN_MAX_LEN 32u
#define CLAVIGER_PIN_MAX_ATTEMPTS 5

/* Returns 1 if a PIN-wrapped key envelope exists in libsecret for this account, 0 otherwise. */
int desktop_pin_available(const char *server, const char *email);

/* Seals the account's 32-byte offline cache key with `pin` and stores it in libsecret.
 * Resets the failed-attempt counter. Returns 1 on success, 0 on failure. */
int desktop_pin_setup(const char *server, const char *email, const char *pin);

/* Removes the PIN-wrapped key envelope from libsecret and resets the attempt counter. */
int desktop_pin_clear(const char *server, const char *email);

/* Attempts to unwrap the 32-byte cache key with `pin`.
 * Returns:
 *   1  on success (key_out populated, attempt counter reset),
 *   0  if no PIN envelope is stored,
 *  -2  on wrong PIN with attempts remaining (*attempts_left_out updated, key_out zeroed),
 *  -1  on reaching CLAVIGER_PIN_MAX_ATTEMPTS (wrapped PIN blob wiped, *attempts_left_out = 0). */
int desktop_pin_unlock_key(const char *server, const char *email, const char *pin,
                           unsigned char key_out[32], int *attempts_left_out);

/* Unlocks the offline vault using a previously unwrapped 32-byte cache key. */
ClavigerDesktopVault *desktop_cache_unlock_with_key(const char *server, const char *email,
                                                    const char *password,
                                                    const unsigned char key[32], int *status);

/* Returns 1 if fprintd reports a default fingerprint device on the system D-Bus, 0 otherwise. */
int desktop_fprintd_available(void);
