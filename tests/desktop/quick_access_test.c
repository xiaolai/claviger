#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ClavigerDesktop.h"
#include "ClavigerMetadata.h"
#include "ClavigerQuickAccess.h"

/* Minimal mock implementations for pure-C17 unit testing of ClavigerQuickAccess.h */
struct ClavigerDesktopVault {
    size_t total_items;
};

struct ClavigerDesktopSearch {
    size_t hits[12];
    size_t count;
};

size_t claviger_desktop_count(const ClavigerDesktopVault *vault) {
    return vault ? vault->total_items : 0;
}

ClavigerDesktopSearch *claviger_desktop_search(const ClavigerDesktopVault *vault, const char *query) {
    if (!vault || !query) return NULL;
    ClavigerDesktopSearch *res = (ClavigerDesktopSearch *)calloc(1, sizeof(ClavigerDesktopSearch));
    if (!res) return NULL;
    if (strcmp(query, "git") == 0) {
        res->hits[0] = 7;
        res->hits[1] = 2;
        res->hits[2] = 11;
        res->count = 3;
    } else if (strcmp(query, "many") == 0) {
        for (size_t i = 0; i < 12; ++i) res->hits[i] = 100 + i;
        res->count = 12;
    } else {
        res->count = 0;
    }
    return res;
}

size_t claviger_desktop_search_count(const ClavigerDesktopSearch *results) {
    return results ? results->count : 0;
}

size_t claviger_desktop_search_item(const ClavigerDesktopSearch *results, size_t index) {
    return (results && index < results->count) ? results->hits[index] : SIZE_MAX;
}

void claviger_desktop_search_free(ClavigerDesktopSearch *results) {
    free(results);
}

static void test_populate_and_navigation(void) {
    ClavigerDesktopVault vault = {.total_items = 15};
    ClavigerQuickAccessState qa;

    /* Empty query caps at 9 items */
    assert(claviger_qa_populate(&qa, &vault, "") == CLAVIGER_QA_MAX_RESULTS);
    assert(claviger_qa_selected_item(&qa) == 0);
    assert(claviger_qa_move(&qa, -1) == 8);
    assert(claviger_qa_move(&qa, 1) == 0);

    /* Ranked search query */
    assert(claviger_qa_populate(&qa, &vault, "git") == 3);
    assert(claviger_qa_selected_item(&qa) == 7);
    assert(claviger_qa_move(&qa, 1) == 2);
    assert(claviger_qa_move(&qa, 1) == 11);
    assert(claviger_qa_move(&qa, 1) == 7);

    /* 1..9 digit pick */
    assert(claviger_qa_pick_digit(&qa, 2) == 2);
    assert(claviger_qa_selected_item(&qa) == 2);
    assert(claviger_qa_pick_digit(&qa, 4) == SIZE_MAX);
    assert(claviger_qa_pick_digit(&qa, 0) == SIZE_MAX);

    /* Overflow search results capped at 9 */
    assert(claviger_qa_populate(&qa, &vault, "many") == CLAVIGER_QA_MAX_RESULTS);
    assert(claviger_qa_pick_digit(&qa, 9) == 108);

    /* Empty results */
    assert(claviger_qa_populate(&qa, &vault, "none") == 0);
    assert(claviger_qa_selected_item(&qa) == SIZE_MAX);
    assert(claviger_qa_move(&qa, 1) == SIZE_MAX);
}

static void test_extract_field_and_shred(void) {
    const char *detail =
        "Title: GitHub\r\n"
        "Username: caesar@rome.example\r\n"
        "Password: s3cr3t-password!\r\n"
        "TOTP: 123456\r\n";

    char *user = claviger_qa_extract_field(detail, "Username");
    assert(user != NULL && strcmp(user, "caesar@rome.example") == 0);
    claviger_qa_shred_bytes(user, strlen(user));
    assert(user[0] == '\0');
    free(user);

    char *pass = claviger_qa_extract_field(detail, "password");
    assert(pass != NULL && strcmp(pass, "s3cr3t-password!") == 0);
    claviger_qa_shred_bytes(pass, strlen(pass));
    free(pass);

    /* Masked password must fail closed (NULL) */
    const char *masked = "Username: alice\nPassword: Hidden\n";
    assert(claviger_qa_extract_field(masked, "Password") == NULL);
    char *alice = claviger_qa_extract_field(masked, "Username");
    assert(alice != NULL && strcmp(alice, "alice") == 0);
    free(alice);
}

int main(void) {
    test_populate_and_navigation();
    test_extract_field_and_shred();
    printf("OK desktop quick_access_test passed (version %s)\n", CLAVIGER_VERSION_STRING);
    return 0;
}
