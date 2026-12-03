#pragma once

#include "ClavigerDesktop.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    char server[512], email[512], password[4096];
    unsigned char certificate[65536];
    size_t length;
} DesktopFixture;

ClavigerDesktopVault *claviger_desktop_open_fixture(
    const char *server, const char *email, const char *password, const char *otp,
    const unsigned char *certificate, size_t length, int *status);

static void fixture_shred(DesktopFixture *value) {
    volatile unsigned char *bytes = (volatile unsigned char *)value;
    for (size_t index = 0; index < sizeof(*value); ++index) bytes[index] = 0;
}

static int fixture_line(char *buffer, int maximum) {
    if (!fgets(buffer, maximum, stdin)) return 0;
    size_t length = strcspn(buffer, "\r\n");
    if (length == 0 || buffer[length] == '\0') return 0;
    buffer[length] = '\0';
    return 1;
}

static int fixture_read(DesktopFixture *fixture) {
    char path[4096];
    if (!fixture_line(fixture->server, sizeof(fixture->server)) ||
        !fixture_line(fixture->email, sizeof(fixture->email)) ||
        !fixture_line(fixture->password, sizeof(fixture->password)) ||
        !fixture_line(path, sizeof(path))) return 0;
    FILE *certificate = fopen(path, "rb");
    if (!certificate) return 0;
    fixture->length = fread(fixture->certificate, 1, sizeof(fixture->certificate), certificate);
    int complete = fixture->length && feof(certificate) && !ferror(certificate);
    fclose(certificate);
    return complete;
}
