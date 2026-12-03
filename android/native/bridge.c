#include <jni.h>
#include <stdint.h>
#include "ClavigerNativeSDK.h"

JNIEXPORT jbyteArray JNICALL Java_dev_claviger_android_NativeSdk_invoke(
    JNIEnv *env, jclass type, jbyteArray request, jlong key
) {
    (void)type;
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
    jbyteArray result = (*env)->NewByteArray(env, (jsize)size);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, (jsize)size, (const jbyte *)plain);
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
