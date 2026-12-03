#include "ClavigerNativeSDK.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const char rfc6238_seed[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    char request[128];
    int request_length = snprintf(request, sizeof(request),
        "{\"op\":\"totp\",\"seed\":\"otpauth://totp/Fixture?secret=%s&digits=8\",\"time\":59}", rfc6238_seed);
    if (request_length < 0 || (size_t)request_length >= sizeof(request)) return 1;
    #define EXPECTED "{\"result\":{\"code\":\"94287082\",\"period\":30}}"
    size_t length = 0;
    uint8_t *reply = claviger_sdk_invoke((const uint8_t *) request, (size_t)request_length, &length, NULL);
    if (!reply) return 1;
    int matched = length == strlen(EXPECTED) && memcmp(reply, EXPECTED, length) == 0;
    claviger_sdk_release(reply, length);
    if (!matched) return 1;

    const uint8_t invalid_unlock[] = "{}";
    ClavigerSDKKey *invalid = claviger_sdk_open(invalid_unlock, sizeof(invalid_unlock) - 1);
    if (invalid) {
        claviger_sdk_close(invalid);
        return 1;
    }
    puts("Native C ABI passed fixed-seed OTP and invalid key refusal.");
    return 0;
}
