#pragma once

#include <stddef.h>
typedef struct ClavigerDesktopVault ClavigerDesktopVault;
typedef struct ClavigerDesktopAttachment ClavigerDesktopAttachment;
typedef struct ClavigerDesktopHealth ClavigerDesktopHealth;
typedef struct ClavigerDesktopSearch ClavigerDesktopSearch;

ClavigerDesktopVault *claviger_desktop_open(
    const char *server, const char *email, const char *password, const char *otp, int *status);
ClavigerDesktopVault *claviger_desktop_create_local_vault(
    const char *vault_path, const char *password, const char *keyfile_path, int *status);
ClavigerDesktopVault *claviger_desktop_open_local_vault(
    const char *vault_path, const char *password, const char *keyfile_path, int *status);
int claviger_desktop_can_import(const ClavigerDesktopVault *vault);
char *claviger_desktop_import_preview(
    const ClavigerDesktopVault *vault, const char *file_path, const char *format, int *status);
ClavigerDesktopVault *claviger_desktop_import_commit(
    const ClavigerDesktopVault *vault, const char *file_path, const char *format,
    int skip_duplicates, char **summary_json_out, int *status);
ClavigerDesktopVault *claviger_desktop_sync(const ClavigerDesktopVault *vault, int *status);
void claviger_desktop_retain(ClavigerDesktopVault *vault);
void claviger_desktop_close(ClavigerDesktopVault *vault);
size_t claviger_desktop_count(const ClavigerDesktopVault *vault);
enum { VAULT_HEALTH_REUSED, VAULT_HEALTH_SHORT };
/* Finding indices refer to the vault snapshot supplied when the report was opened. */
ClavigerDesktopHealth *claviger_desktop_health(const ClavigerDesktopVault *vault, size_t *checked, size_t *threshold);
size_t claviger_desktop_health_count(const ClavigerDesktopHealth *report, size_t group);
size_t claviger_desktop_health_item(const ClavigerDesktopHealth *report, size_t group, size_t index);
void claviger_desktop_health_free(ClavigerDesktopHealth *report);
size_t claviger_desktop_folder_count(const ClavigerDesktopVault *vault);
char *claviger_desktop_folder_name(const ClavigerDesktopVault *vault, size_t index);
char *claviger_desktop_folder_id(const ClavigerDesktopVault *vault, size_t index);
char *claviger_desktop_item_id(const ClavigerDesktopVault *vault, size_t index);
enum { VAULT_FILTER_ALL, VAULT_FILTER_FAVORITES, VAULT_FILTER_UNFILED, VAULT_FILTER_FOLDER };
int claviger_desktop_matches_filter(const ClavigerDesktopVault *vault, size_t item, int filter, size_t folder);
enum { VAULT_TYPE_ALL, VAULT_TYPE_LOGIN, VAULT_TYPE_NOTE, VAULT_TYPE_CARD, VAULT_TYPE_IDENTITY, VAULT_TYPE_SSH_KEY };
int claviger_desktop_matches_type(const ClavigerDesktopVault *vault, size_t item, int kind);
char *claviger_desktop_generate_password(size_t length, int uppercase, int lowercase, int digits, int symbols);
char *claviger_desktop_generate_passphrase(size_t word_count);
enum { VAULT_EXPORT_ENCRYPTED = 1, VAULT_EXPORT_JSON = 2 };
int claviger_desktop_export_vault(
    const ClavigerDesktopVault *vault, int format, const char *destination, const char *password);
ClavigerDesktopVault *claviger_desktop_folder_create(
    const ClavigerDesktopVault *vault, const char *name, const char *password, int *status);
ClavigerDesktopVault *claviger_desktop_folder_rename(
    const ClavigerDesktopVault *vault, size_t folder_index, const char *name, const char *password, int *status);
ClavigerDesktopVault *claviger_desktop_folder_delete(
    const ClavigerDesktopVault *vault, size_t folder_index, const char *password, int *status);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
enum { VAULT_ACTIVE = 1, VAULT_ARCHIVED, VAULT_TRASHED };
enum { ITEM_ARCHIVE = 1, ITEM_UNARCHIVE, ITEM_TRASH, ITEM_RESTORE, ITEM_PERMANENT_DELETE };
enum { LIFECYCLE_UNAVAILABLE = 8, LIFECYCLE_CONFLICT, LIFECYCLE_UNCERTAIN, LIFECYCLE_SYNC_NEEDED };
size_t claviger_desktop_lifecycle_count(const ClavigerDesktopVault *vault);
char *claviger_desktop_lifecycle_title(const ClavigerDesktopVault *vault, size_t index);
int claviger_desktop_lifecycle_state(const ClavigerDesktopVault *vault, size_t index);
int claviger_desktop_lifecycle_editable(const ClavigerDesktopVault *vault, size_t index);
void claviger_desktop_revoke_writes(const ClavigerDesktopVault *vault);
ClavigerDesktopVault *claviger_desktop_change_lifecycle(
    const ClavigerDesktopVault *vault, size_t index, int action, const char *password, int *status);
ClavigerDesktopVault *claviger_desktop_empty_trash(
    const ClavigerDesktopVault *vault, const char *password, size_t *deleted_count_out, int *status);
enum {
    ITEM_EDIT_NAME = 1,
    ITEM_EDIT_NOTES = 2,
    ITEM_EDIT_FAVORITE = 3,
    ITEM_EDIT_FOLDER = 4,
    ITEM_EDIT_PASSWORD = 5,
    ITEM_EDIT_USERNAME = 6,
    ITEM_EDIT_WEBSITE = 7,
    ITEM_EDIT_TOTP = 8,
    ITEM_EDIT_CARD_HOLDER = 9,
    ITEM_EDIT_CARD_BRAND = 10,
    ITEM_EDIT_CARD_NUMBER = 11,
    ITEM_EDIT_CARD_EXP_MONTH = 12,
    ITEM_EDIT_CARD_EXP_YEAR = 13,
    ITEM_EDIT_CARD_CODE = 14,
    ITEM_EDIT_ID_FIRST_NAME = 15,
    ITEM_EDIT_ID_LAST_NAME = 16,
    ITEM_EDIT_ID_EMAIL = 17,
    ITEM_EDIT_ID_PHONE = 18,
    ITEM_EDIT_ID_COMPANY = 19,
    ITEM_EDIT_ID_ADDRESS1 = 20,
    ITEM_EDIT_ID_CITY = 21,
    ITEM_EDIT_ID_COUNTRY = 22,
    ITEM_EDIT_SSH_PUBLIC_KEY = 23,
    ITEM_EDIT_SSH_PRIVATE_KEY = 24,
    ITEM_EDIT_SSH_FINGERPRINT = 25
};
int claviger_desktop_editable(const ClavigerDesktopVault *vault, size_t index);
int claviger_desktop_password_editable(const ClavigerDesktopVault *vault, size_t index);
/* Favorite accepts "true" or "false". Folder accepts a folder index or an empty string to remove it. */
ClavigerDesktopVault *claviger_desktop_edit(
    const ClavigerDesktopVault *vault, size_t index, int field, const char *value, const char *password, int *status);
/* ids_json is a UTF-8 JSON array of item IDs. Pass NULL or "" for folder_id to remove from folder. */
ClavigerDesktopVault *claviger_desktop_bulk_move_folder(
    const ClavigerDesktopVault *vault, const char *ids_json, const char *folder_id,
    const char *password, char **result_json_out, int *status);
typedef struct { const char *name; const char *value; } ClavigerDesktopCreateField;
int claviger_desktop_can_create(const ClavigerDesktopVault *vault);
/* Use VAULT_TYPE_LOGIN, NOTE, CARD or IDENTITY. Persist the sealed plan before submitting it. */
char *claviger_desktop_prepare_create(const ClavigerDesktopVault *vault, int kind, const char *name,
    const ClavigerDesktopCreateField *fields, size_t count, const char *password, int *status);
/* Replay the original plan until the server returns its item UUID. Sync is a separate action. */
char *claviger_desktop_submit_create(const ClavigerDesktopVault *vault, const char *plan,
    const char *password, int *status);
int claviger_desktop_attachment_writable(const ClavigerDesktopVault *vault, size_t item);
char *claviger_desktop_attachment_scope(const ClavigerDesktopVault *vault, size_t item);
/* Set source for upload or pass NULL to remove the attachment at the given index. */
char *claviger_desktop_prepare_attachment(const ClavigerDesktopVault *vault, size_t item,
    const char *source, size_t attachment, const char *password, int *status);
/* Store the sealed plan before submitting. A return value is the confirmed attachment ID. */
char *claviger_desktop_submit_attachment(const ClavigerDesktopVault *vault, size_t item,
    const char *plan, const char *password, int *status);
#endif
char *claviger_desktop_title(const ClavigerDesktopVault *vault, size_t index);
char *claviger_desktop_primary_uri(const ClavigerDesktopVault *vault, size_t index);
char *claviger_desktop_describe(const ClavigerDesktopVault *vault, size_t index, const char *password);
char *claviger_desktop_detail_layout(const ClavigerDesktopVault *vault, size_t index, const char *password);
char *claviger_desktop_code(const ClavigerDesktopVault *vault, size_t index, const char *password);
/* Passkey (WebAuthn / FIDO2) metadata, creation, and assertion FFI. */
size_t claviger_desktop_passkey_count(const ClavigerDesktopVault *vault, size_t index);
/* Secret-free JSON array of passkey summaries (never emits keyValue or userHandle). */
char *claviger_desktop_passkey_summary(const ClavigerDesktopVault *vault, size_t index);
ClavigerDesktopVault *claviger_desktop_passkey_create(
    const ClavigerDesktopVault *vault, size_t index, const char *origin, const char *rp_id,
    const char *rp_name, const char *user_name, const char *user_display_name,
    const char *challenge, const char *password, char **attestation_json_out, int *status);
char *claviger_desktop_passkey_assert(
    const ClavigerDesktopVault *vault, size_t index, const char *credential_id,
    const char *origin, const char *rp_id, const char *challenge, const char *password, int *status);
/* PIN-wrapped 32-byte vault/cache key (600k PBKDF2-HMAC-SHA256 + 16B salt + AES-256-GCM). */
unsigned char *claviger_desktop_pin_seal(const char *pin, const unsigned char key[32], size_t *length);
int claviger_desktop_pin_open(
    const char *pin, const unsigned char *envelope, size_t length, unsigned char key_out[32]);
/* RAM-only OmniSearch v2 query backed by claviger-search (ranked item indices). */
ClavigerDesktopSearch *claviger_desktop_search(const ClavigerDesktopVault *vault, const char *query);
size_t claviger_desktop_search_count(const ClavigerDesktopSearch *results);
size_t claviger_desktop_search_item(const ClavigerDesktopSearch *results, size_t index);
void claviger_desktop_search_free(ClavigerDesktopSearch *results);
void claviger_desktop_free(char *text);
size_t claviger_desktop_attachment_count(const ClavigerDesktopVault *vault, size_t item);
char *claviger_desktop_attachment_name(const ClavigerDesktopVault *vault, size_t item, size_t attachment);
ClavigerDesktopAttachment *claviger_desktop_attachment_download(
    const ClavigerDesktopVault *vault, size_t item, size_t attachment, const char *password, int *status);
int claviger_desktop_attachment_check_destination(const char *destination);
int claviger_desktop_attachment_save(const ClavigerDesktopAttachment *attachment, const char *destination);
void claviger_desktop_attachment_free(ClavigerDesktopAttachment *attachment);
char *claviger_desktop_cache_id(const char *server, const char *email);
int claviger_desktop_cache_key(unsigned char key[32]);
unsigned char *claviger_desktop_seal(const ClavigerDesktopVault *vault, const char *server,
                                    const char *email, const unsigned char key[32], size_t *length);
void claviger_desktop_free_cache(unsigned char *buffer, size_t length);
ClavigerDesktopVault *claviger_desktop_unlock(const char *server, const char *email, const char *password,
                                              const unsigned char key[32], const unsigned char *envelope,
                                              size_t length, int *status);
