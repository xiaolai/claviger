#include <jni.h>
#include <stdint.h>
#include "ClavigerNativeSDK.h"

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_invoke(
    JNIEnv *env, jclass type, jbyteArray request, jlong key
) {
    (void)type;
    if (!request) return 0;
    jsize length = (*env)->GetArrayLength(env, request);
    jbyte *bytes = (*env)->GetByteArrayElements(env, request, 0);
    if (!bytes) return 0;
    size_t response_length = 0;
    uint8_t *response = claviger_sdk_invoke(
        (const uint8_t *)bytes, (size_t)length, &response_length, (ClavigerSDKKey *)(intptr_t)key
    );
    (*env)->ReleaseByteArrayElements(env, request, bytes, JNI_ABORT);
    if (!response) return 0;
    jbyteArray result = 0;
    if (response_length <= INT32_MAX) {
        result = (*env)->NewByteArray(env, (jsize)response_length);
        if (result) (*env)->SetByteArrayRegion(env, result, 0, (jsize)response_length, (const jbyte *)response);
    }
    claviger_sdk_release(response, response_length);
    return result;
}

JNIEXPORT jlong JNICALL Java_dev_claviger_android_NativeSdk_open(JNIEnv *env, jclass type, jbyteArray request) {
    (void)type;
    if (!request) return 0;
    jsize length = (*env)->GetArrayLength(env, request);
    jbyte *bytes = (*env)->GetByteArrayElements(env, request, 0);
    if (!bytes) return 0;
    ClavigerSDKKey *key = claviger_sdk_open((const uint8_t *)bytes, (size_t)length);
    (*env)->ReleaseByteArrayElements(env, request, bytes, JNI_ABORT);
    return (jlong)(intptr_t)key;
}

JNIEXPORT void JNICALL Java_dev_claviger_android_NativeSdk_close(JNIEnv *env, jclass type, jlong key) {
    (void)env;
    (void)type;
    claviger_sdk_close((ClavigerSDKKey *)(intptr_t)key);
}

typedef uint8_t *(*AttachmentTransform)(const uint8_t *, size_t, const uint8_t *, size_t,
                                        size_t *, const ClavigerSDKKey *);

static jbyteArray transform_attachment(JNIEnv *env, jbyteArray metadata, jbyteArray contents,
                                      jlong key, AttachmentTransform transform) {
    if (!metadata || !contents) return 0;
    jbyte *record = (*env)->GetByteArrayElements(env, metadata, 0);
    if (!record) return 0;
    jbyte *encrypted = (*env)->GetByteArrayElements(env, contents, 0);
    if (!encrypted) {
        (*env)->ReleaseByteArrayElements(env, metadata, record, JNI_ABORT);
        return 0;
    }
    size_t size = 0;
    uint8_t *plain = transform(
        (const uint8_t *)record, (size_t)(*env)->GetArrayLength(env, metadata),
        (const uint8_t *)encrypted, (size_t)(*env)->GetArrayLength(env, contents),
        &size, (ClavigerSDKKey *)(intptr_t)key
    );
    (*env)->ReleaseByteArrayElements(env, contents, encrypted, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, metadata, record, JNI_ABORT);
    if (!plain) return 0;
    jbyteArray result = 0;
    if (size <= INT32_MAX) {
        result = (*env)->NewByteArray(env, (jsize)size);
        if (result) (*env)->SetByteArrayRegion(env, result, 0, (jsize)size, (const jbyte *)plain);
    }
    claviger_sdk_release(plain, size);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_decryptAttachment(
    JNIEnv *env, jclass type, jbyteArray metadata, jbyteArray contents, jlong key
) {
    (void)type;
    return transform_attachment(env, metadata, contents, key, claviger_sdk_decrypt_attachment);
}

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_encryptAttachment(
    JNIEnv *env, jclass type, jbyteArray metadata, jbyteArray contents, jlong key
) {
    (void)type;
    return transform_attachment(env, metadata, contents, key, claviger_sdk_seal_attachment);
}

JNIEXPORT jlong JNICALL Java_dev_claviger_android_NativeSdk_searchCreate(JNIEnv *env, jclass type) {
    (void)env;
    (void)type;
    return (jlong)(intptr_t)claviger_search_create();
}

JNIEXPORT jboolean JNICALL Java_dev_claviger_android_NativeSdk_searchRebuild(
    JNIEnv *env, jclass type, jlong handle, jbyteArray itemsJson
) {
    (void)type;
    if (!handle || !itemsJson) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, itemsJson);
    jbyte *bytes = (*env)->GetByteArrayElements(env, itemsJson, 0);
    if (!bytes) return JNI_FALSE;
    bool ok = claviger_search_rebuild((ClavigerSearchIndex *)(intptr_t)handle, (const uint8_t *)bytes, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, itemsJson, bytes, JNI_ABORT);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL Java_dev_claviger_android_NativeSdk_searchUpsert(
    JNIEnv *env, jclass type, jlong handle, jbyteArray itemJson
) {
    (void)type;
    if (!handle || !itemJson) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, itemJson);
    jbyte *bytes = (*env)->GetByteArrayElements(env, itemJson, 0);
    if (!bytes) return JNI_FALSE;
    bool ok = claviger_search_upsert((ClavigerSearchIndex *)(intptr_t)handle, (const uint8_t *)bytes, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, itemJson, bytes, JNI_ABORT);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL Java_dev_claviger_android_NativeSdk_searchRemove(
    JNIEnv *env, jclass type, jlong handle, jbyteArray itemIdBytes
) {
    (void)type;
    if (!handle || !itemIdBytes) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, itemIdBytes);
    jbyte *bytes = (*env)->GetByteArrayElements(env, itemIdBytes, 0);
    if (!bytes) return JNI_FALSE;
    bool ok = claviger_search_remove((ClavigerSearchIndex *)(intptr_t)handle, (const uint8_t *)bytes, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, itemIdBytes, bytes, JNI_ABORT);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_searchQuery(
    JNIEnv *env, jclass type, jlong handle, jbyteArray requestJson
) {
    (void)type;
    if (!handle || !requestJson) return 0;
    jsize len = (*env)->GetArrayLength(env, requestJson);
    jbyte *bytes = (*env)->GetByteArrayElements(env, requestJson, 0);
    if (!bytes) return 0;
    size_t out_len = 0;
    uint8_t *out = claviger_search_query(
        (ClavigerSearchIndex *)(intptr_t)handle, (const uint8_t *)bytes, (size_t)len, &out_len
    );
    (*env)->ReleaseByteArrayElements(env, requestJson, bytes, JNI_ABORT);
    if (!out) return 0;
    jbyteArray result = 0;
    if (out_len <= INT32_MAX) {
        result = (*env)->NewByteArray(env, (jsize)out_len);
        if (result) (*env)->SetByteArrayRegion(env, result, 0, (jsize)out_len, (const jbyte *)out);
    }
    claviger_sdk_release(out, out_len);
    return result;
}

JNIEXPORT jboolean JNICALL Java_dev_claviger_android_NativeSdk_searchRecordUse(
    JNIEnv *env, jclass type, jlong handle, jbyteArray payloadJson
) {
    (void)type;
    if (!handle || !payloadJson) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, payloadJson);
    jbyte *bytes = (*env)->GetByteArrayElements(env, payloadJson, 0);
    if (!bytes) return JNI_FALSE;
    bool ok = claviger_search_record_use((ClavigerSearchIndex *)(intptr_t)handle, (const uint8_t *)bytes, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, payloadJson, bytes, JNI_ABORT);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_searchExportFrecency(
    JNIEnv *env, jclass type, jlong handle
) {
    (void)type;
    if (!handle) return 0;
    size_t out_len = 0;
    uint8_t *out = claviger_search_export_frecency((const ClavigerSearchIndex *)(intptr_t)handle, &out_len);
    if (!out) return 0;
    jbyteArray result = 0;
    if (out_len <= INT32_MAX) {
        result = (*env)->NewByteArray(env, (jsize)out_len);
        if (result) (*env)->SetByteArrayRegion(env, result, 0, (jsize)out_len, (const jbyte *)out);
    }
    claviger_sdk_release(out, out_len);
    return result;
}

JNIEXPORT jboolean JNICALL Java_dev_claviger_android_NativeSdk_searchImportFrecency(
    JNIEnv *env, jclass type, jlong handle, jbyteArray frecencyJson
) {
    (void)type;
    if (!handle || !frecencyJson) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, frecencyJson);
    jbyte *bytes = (*env)->GetByteArrayElements(env, frecencyJson, 0);
    if (!bytes) return JNI_FALSE;
    bool ok = claviger_search_import_frecency((ClavigerSearchIndex *)(intptr_t)handle, (const uint8_t *)bytes, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, frecencyJson, bytes, JNI_ABORT);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL Java_dev_claviger_android_NativeSdk_searchFreeAndZeroize(
    JNIEnv *env, jclass type, jlong handle
) {
    (void)env;
    (void)type;
    if (!handle) return;
    claviger_search_free_and_zeroize((ClavigerSearchIndex *)(intptr_t)handle);
}

static jbyteArray run_import_bytes_fn(
    JNIEnv *env,
    jbyteArray data,
    jbyteArray format,
    uint8_t *(*fn)(const uint8_t *, size_t, const uint8_t *, size_t, size_t *)
) {
    if (!data) return 0;
    jsize data_len = (*env)->GetArrayLength(env, data);
    if (data_len <= 0) return 0;
    jbyte *data_bytes = (*env)->GetByteArrayElements(env, data, 0);
    if (!data_bytes) return 0;

    jsize fmt_len = format ? (*env)->GetArrayLength(env, format) : 0;
    jbyte *fmt_bytes = (format && fmt_len > 0) ? (*env)->GetByteArrayElements(env, format, 0) : 0;
    if (format && fmt_len > 0 && !fmt_bytes) {
        (*env)->ReleaseByteArrayElements(env, data, data_bytes, JNI_ABORT);
        return 0;
    }

    size_t out_len = 0;
    uint8_t *out = fn(
        (const uint8_t *)data_bytes,
        (size_t)data_len,
        fmt_bytes ? (const uint8_t *)fmt_bytes : 0,
        fmt_bytes ? (size_t)fmt_len : 0,
        &out_len
    );
    if (fmt_bytes) (*env)->ReleaseByteArrayElements(env, format, fmt_bytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, data, data_bytes, JNI_ABORT);
    if (!out) return 0;

    jbyteArray result = 0;
    if (out_len <= INT32_MAX) {
        result = (*env)->NewByteArray(env, (jsize)out_len);
        if (result) (*env)->SetByteArrayRegion(env, result, 0, (jsize)out_len, (const jbyte *)out);
    }
    claviger_sdk_release(out, out_len);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_importPreview(
    JNIEnv *env, jclass type, jbyteArray data, jbyteArray format
) {
    (void)type;
    return run_import_bytes_fn(env, data, format, claviger_import_preview_json);
}

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_importParse(
    JNIEnv *env, jclass type, jbyteArray data, jbyteArray format
) {
    (void)type;
    return run_import_bytes_fn(env, data, format, claviger_import_parse_json);
}

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_importRequest(
    JNIEnv *env, jclass type, jbyteArray requestJson
) {
    (void)type;
    if (!requestJson) return 0;
    jsize len = (*env)->GetArrayLength(env, requestJson);
    if (len <= 0) return 0;
    jbyte *bytes = (*env)->GetByteArrayElements(env, requestJson, 0);
    if (!bytes) return 0;
    size_t out_len = 0;
    uint8_t *out = claviger_import_request_json((const uint8_t *)bytes, (size_t)len, &out_len);
    (*env)->ReleaseByteArrayElements(env, requestJson, bytes, JNI_ABORT);
    if (!out) return 0;
    jbyteArray result = 0;
    if (out_len <= INT32_MAX) {
        result = (*env)->NewByteArray(env, (jsize)out_len);
        if (result) (*env)->SetByteArrayRegion(env, result, 0, (jsize)out_len, (const jbyte *)out);
    }
    claviger_sdk_release(out, out_len);
    return result;
}
