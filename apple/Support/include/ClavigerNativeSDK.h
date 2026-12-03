#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct ClavigerSDKKey ClavigerSDKKey;
uint8_t *claviger_sdk_invoke(const uint8_t *input, size_t input_length, size_t *output_length, const ClavigerSDKKey *unlocked);
uint8_t *claviger_sdk_decrypt_attachment(const uint8_t *metadata, size_t metadata_length, const uint8_t *contents, size_t contents_length, size_t *output_length, const ClavigerSDKKey *unlocked);
uint8_t *claviger_sdk_seal_attachment(const uint8_t *metadata, size_t metadata_length, const uint8_t *contents, size_t contents_length, size_t *output_length, const ClavigerSDKKey *unlocked);
void claviger_sdk_release(uint8_t *output, size_t output_length);
ClavigerSDKKey *claviger_sdk_open(const uint8_t *input, size_t input_length);
void claviger_sdk_close(ClavigerSDKKey *key);
size_t claviger_sdk_export_user_key(const ClavigerSDKKey *key, uint8_t *output, size_t capacity);
ClavigerSDKKey *claviger_sdk_import_user_key(const uint8_t *input, size_t length);
