#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <glib.h>
#include <glib/gstdio.h>
#include <libsecret/secret.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include "ClavigerDesktopCache.h"
#include "pin_cache.h"

static const SecretSchema cache_schema = {
    .name = "org.claviger.DesktopCache",
    .flags = SECRET_SCHEMA_NONE,
    .attributes = {{"account", SECRET_SCHEMA_ATTRIBUTE_STRING}, {NULL, 0}}
};

static const SecretSchema pin_schema = {
    .name = "org.claviger.DesktopPin",
    .flags = SECRET_SCHEMA_NONE,
    .attributes = {{"account", SECRET_SCHEMA_ATTRIBUTE_STRING}, {NULL, 0}}
};

static void erase(void *memory, size_t length) {
    volatile unsigned char *bytes = memory;
    while (length--) *bytes++ = 0;
}

static int acquire(const char *server, const char *email, char **id, char **path) {
    *id = claviger_desktop_cache_id(server, email);
    if (!*id) return -1;
    gchar *directory = g_build_filename(g_get_user_data_dir(), "claviger", NULL);
    gchar *guard = g_strdup_printf("%s/%s.lock", directory, *id);
    *path = g_strdup_printf("%s/%s.cache", directory, *id);
    int descriptor = -1;
    if (!g_mkdir_with_parents(directory, 0700)) {
        descriptor = g_open(guard, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (descriptor >= 0 && flock(descriptor, LOCK_EX | LOCK_NB) != 0) {
            close(descriptor);
            descriptor = -1;
        }
    }
    g_free(guard);
    g_free(directory);
    return descriptor;
}

static void release(int owner, char *id, char *path) {
    if (owner >= 0) close(owner);
    claviger_desktop_free(id);
    g_free(path);
}

static int vault_key(const char *id, unsigned char output[32], gboolean create) {
    GError *error = NULL;
    gchar *secret = secret_password_lookup_sync(&cache_schema, NULL, &error, "account", id, NULL);
    gboolean valid = FALSE;
    if (secret) {
        gsize length;
        unsigned char *key = g_base64_decode(secret, &length);
        valid = length == 32;
        if (valid) memcpy(output, key, length);
        erase(key, length);
        g_free(key);
        secret_password_free(secret);
    } else if (!error && create && claviger_desktop_cache_key(output)) {
        gchar *encoded = g_base64_encode(output, 32);
        valid = secret_password_store_sync(&cache_schema, SECRET_COLLECTION_DEFAULT,
            "Claviger offline vault", encoded, NULL, &error, "account", id, NULL);
        erase(encoded, strlen(encoded));
        g_free(encoded);
    }
    g_clear_error(&error);
    return valid;
}

int desktop_cache_save(const char *server, const char *email, const ClavigerDesktopVault *vault) {
    char *id = NULL, *path = NULL;
    int owner = acquire(server, email, &id, &path);
    unsigned char key[32] = {0};
    gboolean saved = FALSE;
    if (owner >= 0 && vault_key(id, key, TRUE)) {
        size_t length;
        unsigned char *envelope = claviger_desktop_seal(vault, server, email, key, &length);
        if (envelope) {
            saved = g_file_set_contents_full(path, (const char *)envelope, (gssize)length,
                G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE, 0600, NULL);
            claviger_desktop_free_cache(envelope, length);
        }
    }
    erase(key, sizeof(key));
    release(owner, id, path);
    return saved;
}

static unsigned char *read_private(const char *path, size_t *length, size_t limit) {
    int file = g_open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0);
    if (file < 0) return NULL;
    struct stat info;
    unsigned char *data = NULL;
    if (!fstat(file, &info) && S_ISREG(info.st_mode) && info.st_uid == getuid() &&
        info.st_size > 0 && (uintmax_t)info.st_size <= limit) {
        *length = (size_t)info.st_size;
        data = g_try_malloc(*length);
        size_t offset = 0;
        while (data && offset < *length) {
            ssize_t count = read(file, data + offset, *length - offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { g_clear_pointer(&data, g_free); break; }
            offset += (size_t)count;
        }
    }
    close(file);
    return data;
}

ClavigerDesktopVault *desktop_cache_unlock(const char *server, const char *email, const char *password, int *status) {
    char *id = NULL, *path = NULL;
    int owner = acquire(server, email, &id, &path);
    *status = CLAVIGER_CACHE_UNAVAILABLE;
    unsigned char key[32] = {0};
    ClavigerDesktopVault *vault = NULL;
    if (owner >= 0) {
        size_t length = 0;
        unsigned char *envelope = read_private(path, &length, CLAVIGER_CACHE_LIMIT);
        if (envelope && vault_key(id, key, FALSE))
            vault = claviger_desktop_unlock(server, email, password, key, envelope, length, status);
        g_free(envelope);
    }
    erase(key, sizeof(key));
    release(owner, id, path);
    return vault;
}

int desktop_cache_forget(const char *server, const char *email) {
    char *id = NULL, *path = NULL;
    int owner = acquire(server, email, &id, &path);
    gboolean forgotten = FALSE;
    if (owner >= 0) {
        GError *error = NULL;
        secret_password_clear_sync(&cache_schema, NULL, &error, "account", id, NULL);
        GError *pin_err = NULL;
        secret_password_clear_sync(&pin_schema, NULL, &pin_err, "account", id, NULL);
        g_clear_error(&pin_err);
        gchar *attempts_path = g_strconcat(path, ".pin.attempts", NULL);
        g_unlink(attempts_path);
        g_free(attempts_path);
        gboolean removed = !g_unlink(path) || errno == ENOENT;
        forgotten = removed && !error;
        g_clear_error(&error);
    }
    release(owner, id, path);
    return forgotten;
}

static int read_pin_attempts(const char *cache_path) {
    gchar *attempts_path = g_strconcat(cache_path, ".pin.attempts", NULL);
    size_t len = 0;
    unsigned char *raw = read_private(attempts_path, &len, 32);
    g_free(attempts_path);
    if (!raw || len == 0) {
        g_free(raw);
        return 0;
    }
    char buf[33];
    size_t copy = len < 32 ? len : 32;
    memcpy(buf, raw, copy);
    buf[copy] = '\0';
    g_free(raw);
    char *end = NULL;
    long value = strtol(buf, &end, 10);
    if (end == buf || value < 0) return 0;
    return value > CLAVIGER_PIN_MAX_ATTEMPTS ? CLAVIGER_PIN_MAX_ATTEMPTS : (int)value;
}

static void write_pin_attempts(const char *cache_path, int attempts) {
    gchar *attempts_path = g_strconcat(cache_path, ".pin.attempts", NULL);
    if (attempts <= 0) {
        g_unlink(attempts_path);
    } else {
        gchar *text = g_strdup_printf("%d", attempts);
        g_file_set_contents_full(attempts_path, text, -1,
            G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE, 0600, NULL);
        g_free(text);
    }
    g_free(attempts_path);
}

int desktop_pin_available(const char *server, const char *email) {
    char *id = NULL, *path = NULL;
    int owner = acquire(server, email, &id, &path);
    gboolean found = FALSE;
    if (owner >= 0) {
        GError *error = NULL;
        gchar *secret = secret_password_lookup_sync(&pin_schema, NULL, &error, "account", id, NULL);
        if (secret) {
            found = secret[0] != '\0';
            secret_password_free(secret);
        }
        g_clear_error(&error);
    }
    release(owner, id, path);
    return found ? 1 : 0;
}

int desktop_pin_setup(const char *server, const char *email, const char *pin) {
    if (!pin) return 0;
    size_t pin_len = strlen(pin);
    if (pin_len < CLAVIGER_PIN_MIN_LEN || pin_len > CLAVIGER_PIN_MAX_LEN) return 0;
    char *id = NULL, *path = NULL;
    int owner = acquire(server, email, &id, &path);
    unsigned char key[32] = {0};
    gboolean ok = FALSE;
    if (owner >= 0 && vault_key(id, key, TRUE)) {
        size_t env_len = 0;
        unsigned char *envelope = claviger_desktop_pin_seal(pin, key, &env_len);
        if (envelope && env_len > 0) {
            gchar *encoded = g_base64_encode(envelope, env_len);
            GError *error = NULL;
            ok = secret_password_store_sync(&pin_schema, SECRET_COLLECTION_DEFAULT,
                "Claviger unlock PIN", encoded, NULL, &error, "account", id, NULL);
            if (ok) write_pin_attempts(path, 0);
            erase(encoded, strlen(encoded));
            g_free(encoded);
            g_clear_error(&error);
            claviger_desktop_free_cache(envelope, env_len);
        }
    }
    erase(key, sizeof(key));
    release(owner, id, path);
    return ok ? 1 : 0;
}

int desktop_pin_clear(const char *server, const char *email) {
    char *id = NULL, *path = NULL;
    int owner = acquire(server, email, &id, &path);
    gboolean ok = FALSE;
    if (owner >= 0) {
        GError *error = NULL;
        secret_password_clear_sync(&pin_schema, NULL, &error, "account", id, NULL);
        write_pin_attempts(path, 0);
        ok = !error;
        g_clear_error(&error);
    }
    release(owner, id, path);
    return ok ? 1 : 0;
}

int desktop_pin_unlock_key(const char *server, const char *email, const char *pin,
                           unsigned char key_out[32], int *attempts_left_out) {
    if (key_out) erase(key_out, 32);
    if (attempts_left_out) *attempts_left_out = 0;
    if (!pin || !key_out) return 0;
    char *id = NULL, *path = NULL;
    int owner = acquire(server, email, &id, &path);
    int result = 0;
    if (owner >= 0) {
        GError *error = NULL;
        gchar *secret = secret_password_lookup_sync(&pin_schema, NULL, &error, "account", id, NULL);
        g_clear_error(&error);
        if (secret) {
            gsize env_len = 0;
            unsigned char *envelope = g_base64_decode(secret, &env_len);
            secret_password_free(secret);
            if (envelope && env_len > 0 && claviger_desktop_pin_open(pin, envelope, env_len, key_out) == 1) {
                write_pin_attempts(path, 0);
                if (attempts_left_out) *attempts_left_out = CLAVIGER_PIN_MAX_ATTEMPTS;
                result = 1;
            } else {
                erase(key_out, 32);
                int attempts = read_pin_attempts(path) + 1;
                if (attempts >= CLAVIGER_PIN_MAX_ATTEMPTS) {
                    /* Strict 5-attempt lockout: wipe the wrapped PIN blob from libsecret. */
                    GError *clear_err = NULL;
                    secret_password_clear_sync(&pin_schema, NULL, &clear_err, "account", id, NULL);
                    g_clear_error(&clear_err);
                    write_pin_attempts(path, 0);
                    if (attempts_left_out) *attempts_left_out = 0;
                    result = -1;
                } else {
                    write_pin_attempts(path, attempts);
                    if (attempts_left_out) *attempts_left_out = CLAVIGER_PIN_MAX_ATTEMPTS - attempts;
                    result = -2;
                }
            }
            if (envelope) {
                erase(envelope, env_len);
                g_free(envelope);
            }
        }
    }
    release(owner, id, path);
    return result;
}

ClavigerDesktopVault *desktop_cache_unlock_with_key(const char *server, const char *email,
                                                    const char *password,
                                                    const unsigned char key[32], int *status) {
    char *id = NULL, *path = NULL;
    int owner = acquire(server, email, &id, &path);
    *status = CLAVIGER_CACHE_UNAVAILABLE;
    ClavigerDesktopVault *vault = NULL;
    if (owner >= 0 && key) {
        size_t length = 0;
        unsigned char *envelope = read_private(path, &length, CLAVIGER_CACHE_LIMIT);
        if (envelope) {
            vault = claviger_desktop_unlock(server, email, password, key, envelope, length, status);
            g_free(envelope);
        }
    }
    release(owner, id, path);
    return vault;
}

int desktop_fprintd_available(void) {
    GError *error = NULL;
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &error);
    if (!bus) {
        g_clear_error(&error);
        return 0;
    }
    GVariant *reply = g_dbus_connection_call_sync(
        bus,
        "net.reactivated.Fprint",
        "/net/reactivated/Fprint/Manager",
        "net.reactivated.Fprint.Manager",
        "GetDefaultDevice",
        NULL,
        G_VARIANT_TYPE("(o)"),
        G_DBUS_CALL_FLAGS_NONE,
        500,
        NULL,
        &error);
    int available = reply != NULL ? 1 : 0;
    if (reply) g_variant_unref(reply);
    g_clear_error(&error);
    g_object_unref(bus);
    return available;
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static int journal_present(const char *path) {
    struct stat info;
    if (lstat(path, &info)) return errno == ENOENT ? 0 : -1;
    return S_ISREG(info.st_mode) && info.st_uid == getuid() && (info.st_mode & 077) == 0 ? 1 : -1;
}

int desktop_create_pending(const char *server, const char *email) {
    char *id = NULL, *cache = NULL;
    int owner = acquire(server, email, &id, &cache);
    char *path = owner >= 0 ? g_strconcat(cache, ".create", NULL) : NULL;
    int result = path ? journal_present(path) : -1;
    g_free(path);
    release(owner, id, cache);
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
    char *id = NULL, *cache = NULL;
    int owner = acquire(server, email, &id, &cache);
    int status = CREATE_JOURNAL_ERROR;
    if (owner >= 0) {
        char *path = g_strconcat(cache, ".create", NULL);
        int pending = journal_present(path);
        if (pending == 1 && name) status = CREATE_PENDING;
        else if (pending == 0 && !name) status = CREATE_NOT_PENDING;
        else if (pending >= 0) {
            char *plan = NULL;
            if (name) {
                plan = claviger_desktop_prepare_create(vault, kind, name, fields, count, proof, &status);
                if (plan && !g_file_set_contents_full(path, plan, -1,
                    G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE, 0600, NULL))
                    status = CREATE_JOURNAL_ERROR;
            } else {
                size_t length = 0;
                unsigned char *bytes = read_private(path, &length, 131072);
                if (bytes && !memchr(bytes, 0, length)) {
                    plan = g_strndup((const char *)bytes, length);
                    status = 0;
                }
                g_free(bytes);
            }
            if (plan && status == 0) {
                char *receipt = claviger_desktop_submit_create(vault, plan, proof, &status);
                if (receipt) {
                    status = g_unlink(path) ? CREATE_RECORDED : 0;
                    claviger_desktop_free(receipt);
                } else if (name && (status == 2 || status == 5 || status == LIFECYCLE_UNAVAILABLE ||
                                    status == LIFECYCLE_CONFLICT)) {
                    g_unlink(path);
                }
            }
            if (name) claviger_desktop_free(plan);
            else g_free(plan);
        }
        g_free(path);
    }
    release(owner, id, cache);
    return status;
}

static char *attachment_journal_path(const char *cache, const ClavigerDesktopVault *vault, size_t item) {
    char *scope = claviger_desktop_attachment_scope(vault, item);
    if (!scope) return NULL;
    char *directory = g_path_get_dirname(cache);
    char *path = g_strdup_printf("%s/%s.attachment", directory, scope);
    g_free(directory);
    claviger_desktop_free(scope);
    return path;
}

int desktop_attachment_pending(const char *server, const char *email,
    const ClavigerDesktopVault *vault, size_t item) {
    char *id = NULL, *cache = NULL;
    int owner = acquire(server, email, &id, &cache);
    char *path = owner >= 0 ? attachment_journal_path(cache, vault, item) : NULL;
    int result = path ? journal_present(path) : -1;
    g_free(path);
    release(owner, id, cache);
    return result;
}

int desktop_attachment_change(const char *server, const char *email, const ClavigerDesktopVault *vault,
    size_t item, int action, const char *source, size_t attachment, const char *proof) {
    if (action == ATTACHMENT_UPLOAD ? !source :
        source || (action != ATTACHMENT_REMOVE && action != ATTACHMENT_RETRY)) return 1;
    char *id = NULL, *cache = NULL;
    int owner = acquire(server, email, &id, &cache);
    char *path = owner >= 0 ? attachment_journal_path(cache, vault, item) : NULL;
    int pending = path ? journal_present(path) : -1;
    gboolean retry = action == ATTACHMENT_RETRY;
    int status = ATTACHMENT_JOURNAL_ERROR;
    if (pending == 1 && !retry) status = ATTACHMENT_PENDING;
    else if (pending == 0 && retry) status = ATTACHMENT_NOT_PENDING;
    else if (pending >= 0) {
        char *plan = NULL;
        if (retry) {
            size_t length = 0;
            unsigned char *bytes = read_private(path, &length, CLAVIGER_ATTACHMENT_PLAN_LIMIT);
            if (bytes && !memchr(bytes, 0, length)) {
                plan = g_strndup((const char *)bytes, length);
                status = 0;
            }
            g_free(bytes);
        } else {
            plan = claviger_desktop_prepare_attachment(vault, item, source, attachment, proof, &status);
            if (plan && !g_file_set_contents_full(path, plan, -1,
                G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE, 0600, NULL))
                status = ATTACHMENT_JOURNAL_ERROR;
        }
        if (plan && status == 0) {
            char *receipt = claviger_desktop_submit_attachment(vault, item, plan, proof, &status);
            if (receipt) {
                status = g_unlink(path) ? ATTACHMENT_RECORDED : 0;
                claviger_desktop_free(receipt);
            }
        }
        if (retry) g_free(plan);
        else claviger_desktop_free(plan);
    }
    g_free(path);
    release(owner, id, cache);
    return status;
}

int desktop_attachment_discard(const char *server, const char *email,
    const ClavigerDesktopVault *vault, size_t item) {
    char *id = NULL, *cache = NULL;
    int owner = acquire(server, email, &id, &cache);
    char *path = owner >= 0 ? attachment_journal_path(cache, vault, item) : NULL;
    int discarded = path && (!g_unlink(path) || errno == ENOENT);
    g_free(path);
    release(owner, id, cache);
    return discarded;
}
#endif
