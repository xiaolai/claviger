#pragma once

#include "ClavigerDesktop.h"

#define CLAVIGER_CACHE_LIMIT (64u * 1024u * 1024u)
#define CLAVIGER_CACHE_UNAVAILABLE 7

int desktop_cache_save(const char *server, const char *email, const ClavigerDesktopVault *vault);
ClavigerDesktopVault *desktop_cache_unlock(const char *server, const char *email, const char *password, int *status);
int desktop_cache_forget(const char *server, const char *email);

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
enum { CREATE_JOURNAL_ERROR = 12, CREATE_PENDING = 13, CREATE_NOT_PENDING = 14, CREATE_RECORDED = 15 };
/* Returns 1 for a saved plan, 0 for none, or -1 if the journal is unavailable. */
int desktop_create_pending(const char *server, const char *email);
/* A null name retries the existing plan. Any other name starts a new request. */
int desktop_create_item(const char *server, const char *email, const ClavigerDesktopVault *vault,
    int kind, const char *name, const ClavigerDesktopCreateField *fields, size_t count, const char *proof);

#define CLAVIGER_ATTACHMENT_PLAN_LIMIT (32u * 1024u * 1024u)
enum { ATTACHMENT_UPLOAD, ATTACHMENT_REMOVE, ATTACHMENT_RETRY };
enum {
    ATTACHMENT_JOURNAL_ERROR = 12, ATTACHMENT_PENDING, ATTACHMENT_NOT_PENDING, ATTACHMENT_RECORDED
};
/* Returns 1 for a saved plan, 0 for none, or -1 if the journal is unavailable. */
int desktop_attachment_pending(const char *server, const char *email,
    const ClavigerDesktopVault *vault, size_t item);
int desktop_attachment_change(const char *server, const char *email, const ClavigerDesktopVault *vault,
    size_t item, int action, const char *source, size_t attachment, const char *proof);
int desktop_attachment_discard(const char *server, const char *email,
    const ClavigerDesktopVault *vault, size_t item);
#endif
