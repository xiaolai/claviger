#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ClavigerSDKKey ClavigerSDKKey;
typedef struct ClavigerSearchIndex ClavigerSearchIndex;

uint8_t *claviger_sdk_invoke(const uint8_t *input, size_t input_length, size_t *output_length, const ClavigerSDKKey *unlocked);
uint8_t *claviger_sdk_decrypt_attachment(const uint8_t *metadata, size_t metadata_length, const uint8_t *contents, size_t contents_length, size_t *output_length, const ClavigerSDKKey *unlocked);
uint8_t *claviger_sdk_seal_attachment(const uint8_t *metadata, size_t metadata_length, const uint8_t *contents, size_t contents_length, size_t *output_length, const ClavigerSDKKey *unlocked);
void claviger_sdk_release(uint8_t *output, size_t output_length);
ClavigerSDKKey *claviger_sdk_open(const uint8_t *input, size_t input_length);
void claviger_sdk_close(ClavigerSDKKey *key);
size_t claviger_sdk_export_user_key(const ClavigerSDKKey *key, uint8_t *output, size_t capacity);
ClavigerSDKKey *claviger_sdk_import_user_key(const uint8_t *input, size_t length);

ClavigerSearchIndex *claviger_search_create(void);
bool claviger_search_rebuild(ClavigerSearchIndex *index, const uint8_t *json, size_t len);
bool claviger_search_upsert(ClavigerSearchIndex *index, const uint8_t *json, size_t len);
bool claviger_search_remove(ClavigerSearchIndex *index, const uint8_t *id, size_t len);
uint8_t *claviger_search_query(ClavigerSearchIndex *index, const uint8_t *json, size_t len, size_t *out_len);
bool claviger_search_record_use(ClavigerSearchIndex *index, const uint8_t *json, size_t len);
uint8_t *claviger_search_export_frecency(const ClavigerSearchIndex *index, size_t *out_len);
bool claviger_search_import_frecency(ClavigerSearchIndex *index, const uint8_t *json, size_t len);
void claviger_search_free_and_zeroize(ClavigerSearchIndex *index);

uint8_t *claviger_hibp_prefix_sha1(const uint8_t *password, size_t len, size_t *out_len);
uint8_t *claviger_watchtower_audit_json(const uint8_t *items_json, size_t len, int64_t now_epoch_secs, size_t *out_len);
uint8_t *claviger_ssh_keygen_json(const uint8_t *req_json, size_t len, size_t *out_len);
uint8_t *claviger_ssh_inspect_json(const uint8_t *key_utf8, size_t len, size_t *out_len);

uint8_t *claviger_import_preview_json(const uint8_t *data, size_t len, const uint8_t *format, size_t format_len, size_t *out_len);
uint8_t *claviger_import_parse_json(const uint8_t *data, size_t len, const uint8_t *format, size_t format_len, size_t *out_len);
uint8_t *claviger_import_request_json(const uint8_t *json, size_t len, size_t *out_len);
