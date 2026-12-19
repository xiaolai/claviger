#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dpapi.h>
#include <shlobj.h>
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
#include <stdio.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "ClavigerDesktopCache.h"

static BOOL location(const char *server, const char *email, wchar_t *directory, wchar_t *file) {
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    DWORD override = GetEnvironmentVariableW(L"CLAVIGER_DESKTOP_FIXTURE_CACHE", directory, MAX_PATH);
    if (override >= MAX_PATH) return FALSE;
    if (!override)
#endif
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, SHGFP_TYPE_CURRENT, directory))) return FALSE;
    if (wcslen(directory) > MAX_PATH - 90) return FALSE;
    wcscat(directory, L"\\Claviger");
    char *id = claviger_desktop_cache_id(server, email);
    if (!id) return FALSE;
    int length = swprintf(file, MAX_PATH, L"%ls\\%hs.cache", directory, id);
    claviger_desktop_free(id);
    return length > 0 && length < MAX_PATH;
}

static BOOL write_all(HANDLE file, const void *bytes, DWORD length) {
    DWORD written;
    return WriteFile(file, bytes, length, &written, NULL) && written == length;
}

static BOOL read_all(HANDLE file, void *bytes, DWORD length) {
    DWORD read;
    return ReadFile(file, bytes, length, &read, NULL) && read == length;
}

int desktop_cache_save(const char *server, const char *email, const ClavigerDesktopVault *vault) {
    wchar_t directory[MAX_PATH], path[MAX_PATH], stage[MAX_PATH];
    if (!location(server, email, directory, path)) return 0;
    if (!CreateDirectoryW(directory, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return 0;
    unsigned char key[32] = {0};
    if (!claviger_desktop_cache_key(key)) return 0;
    size_t length;
    unsigned char *envelope = claviger_desktop_seal(vault, server, email, key, &length);
    DATA_BLOB input = {sizeof(key), key}, protected = {0};
    BOOL sealed = envelope && CryptProtectData(&input, L"Claviger offline vault", NULL, NULL, NULL,
                                             CRYPTPROTECT_UI_FORBIDDEN, &protected);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    DWORD protection_error = GetLastError();
    int phase = envelope ? sealed ? 3 : 2 : 1;
#endif
    SecureZeroMemory(key, sizeof(key));
    BOOL saved = FALSE;
    if (sealed && protected.cbData <= 65536 && GetTempFileNameW(directory, L"clv", 0, stage)) {
        HANDLE file = CreateFileW(stage, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file != INVALID_HANDLE_VALUE) {
            saved = write_all(file, &protected.cbData, sizeof(protected.cbData)) &&
                    write_all(file, protected.pbData, protected.cbData) &&
                    write_all(file, envelope, (DWORD)length) && FlushFileBuffers(file);
            CloseHandle(file);
            saved = saved && MoveFileExW(stage, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        }
        DeleteFileW(stage);
    }
    if (protected.pbData) LocalFree(protected.pbData);
    claviger_desktop_free_cache(envelope, length);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    if (!saved) fprintf(stderr, "Windows cache save stage %d (DPAPI status %lu).\n", phase,
                        (unsigned long)protection_error);
#endif
    return saved;
}

ClavigerDesktopVault *desktop_cache_unlock(const char *server, const char *email, const char *password, int *status) {
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    *status = CLAVIGER_CACHE_UNAVAILABLE;
    if (!location(server, email, directory, path)) return NULL;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER size;
    DWORD key_length;
    ClavigerDesktopVault *vault = NULL;
    if (GetFileSizeEx(file, &size) && size.QuadPart > (LONGLONG)sizeof(key_length) &&
        size.QuadPart <= (LONGLONG)(CLAVIGER_CACHE_LIMIT + 65536 + sizeof(key_length)) &&
        read_all(file, &key_length, sizeof(key_length)) && key_length && key_length <= 65536 &&
        size.QuadPart > (LONGLONG)sizeof(key_length) + key_length) {
        DWORD length = (DWORD)(size.QuadPart - sizeof(key_length) - key_length);
        unsigned char *encrypted_key = malloc(key_length), *envelope = malloc(length);
        DATA_BLOB protected = {key_length, encrypted_key}, key = {0};
        if (encrypted_key && envelope && length <= CLAVIGER_CACHE_LIMIT && read_all(file, encrypted_key, key_length)
            && read_all(file, envelope, length)
            && CryptUnprotectData(&protected, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &key)
            && key.cbData == 32) {
            vault = claviger_desktop_unlock(server, email, password, key.pbData, envelope, length, status);
        }
        if (key.pbData) {
            SecureZeroMemory(key.pbData, key.cbData);
            LocalFree(key.pbData);
        }
        free(encrypted_key);
        free(envelope);
    }
    CloseHandle(file);
    return vault;
}

int desktop_cache_exists(const char *server, const char *email) {
    if (!server || !*server || !email || !*email) return 0;
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    if (!location(server, email, directory, path)) return 0;
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

int desktop_cache_forget(const char *server, const char *email) {
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    if (!location(server, email, directory, path)) return 0;
    if (DeleteFileW(path)) return 1;
    DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

#define CLAVIGER_PIN_MAGIC 0x314E4950u
#define CLAVIGER_PIN_MAX_ATTEMPTS 5u

static BOOL pin_location(const char *server, const char *email, wchar_t *directory, wchar_t *file) {
    if (!location(server, email, directory, file)) return FALSE;
    size_t len = wcslen(file);
    if (len < 6) return FALSE;
    wcscpy(file + len - 6, L".pin");
    return TRUE;
}

static BOOL write_pin_blob(const wchar_t *directory, const wchar_t *path, DWORD attempts,
                           const BYTE *dpapi_data, DWORD dpapi_len) {
    wchar_t stage[MAX_PATH];
    if (!CreateDirectoryW(directory, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return FALSE;
    if (!GetTempFileNameW(directory, L"cpn", 0, stage)) return FALSE;
    HANDLE file = CreateFileW(stage, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL saved = FALSE;
    if (file != INVALID_HANDLE_VALUE) {
        DWORD magic = CLAVIGER_PIN_MAGIC;
        saved = write_all(file, &magic, sizeof(magic)) &&
                write_all(file, &attempts, sizeof(attempts)) &&
                write_all(file, &dpapi_len, sizeof(dpapi_len)) &&
                write_all(file, dpapi_data, dpapi_len) && FlushFileBuffers(file);
        CloseHandle(file);
        saved = saved && MoveFileExW(stage, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    }
    DeleteFileW(stage);
    return saved;
}

int desktop_pin_exists(const char *server, const char *email) {
    if (!server || !*server || !email || !*email) return 0;
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    if (!pin_location(server, email, directory, path)) return 0;
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES &&
           !(attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
}

int desktop_pin_forget(const char *server, const char *email) {
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    if (!pin_location(server, email, directory, path)) return 0;
    if (DeleteFileW(path)) return 1;
    DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

int desktop_pin_save(const char *server, const char *email, const char *pin, const unsigned char key[32]) {
    if (!server || !*server || !email || !*email || !pin || !*pin || !key) return 0;
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    if (!pin_location(server, email, directory, path)) return 0;
    size_t env_len = 0;
    unsigned char *envelope = claviger_desktop_pin_seal(pin, key, &env_len);
    if (!envelope || !env_len || env_len > 65536) {
        if (envelope) claviger_desktop_free_cache(envelope, env_len);
        return 0;
    }
    DATA_BLOB input = {(DWORD)env_len, envelope}, protected = {0};
    BOOL sealed = CryptProtectData(&input, L"Claviger PIN unlock", NULL, NULL, NULL,
                                   CRYPTPROTECT_UI_FORBIDDEN, &protected);
    claviger_desktop_free_cache(envelope, env_len);
    BOOL saved = FALSE;
    if (sealed && protected.pbData && protected.cbData > 0 && protected.cbData <= 65536) {
        saved = write_pin_blob(directory, path, 0u, protected.pbData, protected.cbData);
    }
    if (protected.pbData) {
        SecureZeroMemory(protected.pbData, protected.cbData);
        LocalFree(protected.pbData);
    }
    return saved ? 1 : 0;
}

int desktop_pin_open(const char *server, const char *email, const char *pin,
                     unsigned char key_out[32], int *remaining_out) {
    if (key_out) SecureZeroMemory(key_out, 32);
    if (remaining_out) *remaining_out = 0;
    if (!server || !*server || !email || !*email || !pin || !*pin || !key_out) return -1;
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    if (!pin_location(server, email, directory, path)) return -1;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return -1;
    DWORD header[3] = {0, 0, 0};
    LARGE_INTEGER size;
    BYTE *dpapi_bytes = NULL;
    BOOL valid = GetFileSizeEx(file, &size) &&
                 size.QuadPart > (LONGLONG)sizeof(header) &&
                 size.QuadPart <= (LONGLONG)(sizeof(header) + 65536) &&
                 read_all(file, header, sizeof(header)) &&
                 header[0] == CLAVIGER_PIN_MAGIC &&
                 header[2] > 0 && header[2] <= 65536 &&
                 size.QuadPart == (LONGLONG)(sizeof(header) + header[2]);
    if (valid) {
        dpapi_bytes = malloc(header[2]);
        if (!dpapi_bytes || !read_all(file, dpapi_bytes, header[2])) {
            free(dpapi_bytes);
            dpapi_bytes = NULL;
            valid = FALSE;
        }
    }
    CloseHandle(file);
    if (!valid || !dpapi_bytes) return -1;
    DWORD attempts = header[1];
    DWORD dpapi_len = header[2];
    if (attempts >= CLAVIGER_PIN_MAX_ATTEMPTS) {
        SecureZeroMemory(dpapi_bytes, dpapi_len);
        free(dpapi_bytes);
        DeleteFileW(path);
        if (remaining_out) *remaining_out = 0;
        return -2;
    }
    DATA_BLOB protected = {dpapi_len, dpapi_bytes}, unwrapped = {0};
    int result = -1;
    if (CryptUnprotectData(&protected, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &unwrapped) &&
        unwrapped.pbData && unwrapped.cbData > 0) {
        int opened = claviger_desktop_pin_open(pin, unwrapped.pbData, (size_t)unwrapped.cbData, key_out);
        SecureZeroMemory(unwrapped.pbData, unwrapped.cbData);
        LocalFree(unwrapped.pbData);
        if (opened == 1) {
            if (attempts > 0) write_pin_blob(directory, path, 0u, dpapi_bytes, dpapi_len);
            if (remaining_out) *remaining_out = (int)CLAVIGER_PIN_MAX_ATTEMPTS;
            result = 1;
        } else {
            SecureZeroMemory(key_out, 32);
            attempts += 1u;
            if (attempts >= CLAVIGER_PIN_MAX_ATTEMPTS) {
                DeleteFileW(path);
                if (remaining_out) *remaining_out = 0;
                result = -2;
            } else {
                write_pin_blob(directory, path, attempts, dpapi_bytes, dpapi_len);
                if (remaining_out) *remaining_out = (int)(CLAVIGER_PIN_MAX_ATTEMPTS - attempts);
                result = 0;
            }
        }
    } else {
        if (unwrapped.pbData) {
            SecureZeroMemory(unwrapped.pbData, unwrapped.cbData);
            LocalFree(unwrapped.pbData);
        }
    }
    SecureZeroMemory(dpapi_bytes, dpapi_len);
    free(dpapi_bytes);
    return result;
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static HANDLE journal_lock(const char *server, const char *email, wchar_t directory[MAX_PATH],
                           wchar_t path[MAX_PATH], const char *scope) {
    wchar_t guard[MAX_PATH];
    if (!location(server, email, directory, path)) return INVALID_HANDLE_VALUE;
    size_t suffix = wcslen(path) - 6;
    if (scope) {
        int length = swprintf(path, MAX_PATH, L"%ls\\%hs.attachment", directory, scope);
        if (length < 0 || length >= MAX_PATH) return INVALID_HANDLE_VALUE;
        suffix = (size_t)length - wcslen(L".attachment");
    }
    if (suffix + sizeof(L".attach-lock") / sizeof(wchar_t) > MAX_PATH) return INVALID_HANDLE_VALUE;
    if (!scope) wcscpy(path + suffix, L".create");
    wmemcpy(guard, path, suffix);
    wcscpy(guard + suffix, scope ? L".attach-lock" : L".create-lock");
    if (!CreateDirectoryW(directory, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
        return INVALID_HANDLE_VALUE;
    HANDLE lock = CreateFileW(guard, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    BY_HANDLE_FILE_INFORMATION attributes;
    if (lock != INVALID_HANDLE_VALUE && (!GetFileInformationByHandle(lock, &attributes) ||
        (attributes.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))) {
        CloseHandle(lock);
        return INVALID_HANDLE_VALUE;
    }
    return lock;
}

static int journal_present(const wchar_t *path) {
    DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES) return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
    return attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) ? -1 : 1;
}

static char *read_plan(const wchar_t *path, DWORD limit) {
    HANDLE file = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER size;
    BY_HANDLE_FILE_INFORMATION info;
    char *plan = NULL;
    if (GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
        GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart <= limit) {
        DWORD length = (DWORD)size.QuadPart;
        plan = malloc(length + 1);
        if (plan && (!read_all(file, plan, length) || memchr(plan, 0, length))) {
            free(plan);
            plan = NULL;
        }
        if (plan) plan[length] = 0;
    }
    CloseHandle(file);
    return plan;
}

static BOOL write_plan(const wchar_t *directory, const wchar_t *path, const char *plan) {
    wchar_t stage[MAX_PATH];
    if (!GetTempFileNameW(directory, L"clv", 0, stage)) return FALSE;
    HANDLE file = CreateFileW(stage, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL saved = FALSE;
    if (file != INVALID_HANDLE_VALUE) {
        saved = write_all(file, plan, (DWORD)strlen(plan)) && FlushFileBuffers(file);
        CloseHandle(file);
        saved = saved && MoveFileExW(stage, path, MOVEFILE_WRITE_THROUGH);
    }
    DeleteFileW(stage);
    return saved;
}

int desktop_create_pending(const char *server, const char *email) {
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    HANDLE owner = journal_lock(server, email, directory, path, NULL);
    if (owner == INVALID_HANDLE_VALUE) return -1;
    int result = journal_present(path);
    CloseHandle(owner);
    return result;
}

int desktop_create_item(const char *server, const char *email, const ClavigerDesktopVault *vault,
    int kind, const char *name, const ClavigerDesktopCreateField *fields, size_t count, const char *proof) {
    if ((!server || !*server) && (!email || !*email)) {
        int status = 1;
        char *plan = claviger_desktop_prepare_create(vault, kind, name, fields, count, proof, &status);
        if (!plan) return status;
        char *created_id = claviger_desktop_submit_create(vault, plan, proof, &status);
        claviger_desktop_free(plan);
        claviger_desktop_free(created_id);
        return created_id ? 0 : status;
    }
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    HANDLE owner = journal_lock(server, email, directory, path, NULL);
    if (owner == INVALID_HANDLE_VALUE) return CREATE_JOURNAL_ERROR;
    int pending = journal_present(path);
    int status = CREATE_JOURNAL_ERROR;
    if (pending == 1 && name) status = CREATE_PENDING;
    else if (pending == 0 && !name) status = CREATE_NOT_PENDING;
    else if (pending >= 0) {
        char *plan;
        if (name) {
            plan = claviger_desktop_prepare_create(vault, kind, name, fields, count, proof, &status);
            if (plan && !write_plan(directory, path, plan)) status = CREATE_JOURNAL_ERROR;
        } else {
            plan = read_plan(path, 131072);
            if (plan) status = 0;
        }
        if (plan && status == 0) {
            char *receipt = claviger_desktop_submit_create(vault, plan, proof, &status);
            if (receipt) {
                status = DeleteFileW(path) ? 0 : CREATE_RECORDED;
                claviger_desktop_free(receipt);
            } else if (name && (status == 2 || status == 5 || status == LIFECYCLE_UNAVAILABLE ||
                                status == LIFECYCLE_CONFLICT)) {
                DeleteFileW(path);
            }
        }
        if (name) claviger_desktop_free(plan);
        else free(plan);
    }
    CloseHandle(owner);
    return status;
}

static HANDLE attachment_journal(const char *server, const char *email, const ClavigerDesktopVault *vault,
    size_t item, wchar_t directory[MAX_PATH], wchar_t path[MAX_PATH]) {
    char *scope = claviger_desktop_attachment_scope(vault, item);
    if (!scope) return INVALID_HANDLE_VALUE;
    HANDLE lock = journal_lock(server, email, directory, path, scope);
    claviger_desktop_free(scope);
    return lock;
}

int desktop_attachment_pending(const char *server, const char *email,
    const ClavigerDesktopVault *vault, size_t item) {
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    HANDLE owner = attachment_journal(server, email, vault, item, directory, path);
    if (owner == INVALID_HANDLE_VALUE) return -1;
    int result = journal_present(path);
    CloseHandle(owner);
    return result;
}

int desktop_attachment_change(const char *server, const char *email, const ClavigerDesktopVault *vault,
    size_t item, int action, const char *source, size_t attachment, const char *proof) {
    if (action == ATTACHMENT_UPLOAD ? !source :
        source || (action != ATTACHMENT_REMOVE && action != ATTACHMENT_RETRY)) return 1;
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    HANDLE owner = attachment_journal(server, email, vault, item, directory, path);
    if (owner == INVALID_HANDLE_VALUE) return ATTACHMENT_JOURNAL_ERROR;
    int pending = journal_present(path);
    BOOL retry = action == ATTACHMENT_RETRY;
    int status = ATTACHMENT_JOURNAL_ERROR;
    if (pending == 1 && !retry) status = ATTACHMENT_PENDING;
    else if (pending == 0 && retry) status = ATTACHMENT_NOT_PENDING;
    else if (pending >= 0) {
        char *plan;
        if (retry) {
            plan = read_plan(path, CLAVIGER_ATTACHMENT_PLAN_LIMIT);
            if (plan) status = 0;
        } else {
            plan = claviger_desktop_prepare_attachment(vault, item, source, attachment, proof, &status);
            if (plan && !write_plan(directory, path, plan)) status = ATTACHMENT_JOURNAL_ERROR;
        }
        if (plan && status == 0) {
            char *receipt = claviger_desktop_submit_attachment(vault, item, plan, proof, &status);
            if (receipt) {
                status = DeleteFileW(path) ? 0 : ATTACHMENT_RECORDED;
                claviger_desktop_free(receipt);
            }
        }
        if (retry) free(plan);
        else claviger_desktop_free(plan);
    }
    CloseHandle(owner);
    return status;
}

int desktop_attachment_discard(const char *server, const char *email,
    const ClavigerDesktopVault *vault, size_t item) {
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    HANDLE owner = attachment_journal(server, email, vault, item, directory, path);
    if (owner == INVALID_HANDLE_VALUE) return 0;
    int discarded = DeleteFileW(path) || GetLastError() == ERROR_FILE_NOT_FOUND;
    CloseHandle(owner);
    return discarded;
}
#endif
