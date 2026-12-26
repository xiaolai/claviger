#include <gtk/gtk.h>
#include <gdk/gdkkeysyms.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef CLAVIGER_HAVE_EMBEDDED_SPINA_CSS
#include "spina_css_embedded.h"
#endif
#include "ClavigerAutoLock.h"
#include "ClavigerBrandIcons.h"
#include "ClavigerDesktop.h"
#include "ClavigerDesktopCache.h"
#include "ClavigerI18n.h"
#include "ClavigerMetadata.h"
#include "ClavigerQuickAccess.h"
#include "bulk_i18n.h"
#include "pin_cache.h"
#include <glib/gstdio.h>

static const char *const CLAVIGER_DRAG_CIPHER_IDS_MIME = "application/x-claviger-cipher-ids";

#define CLAVIGER_APPLICATION_ID "org.claviger.Claviger"
static const double CLAVIGER_PI = 3.14159265358979323846;
#if defined(CLAVIGER_DESKTOP_FIXTURE_BUILD) && !defined(CLAVIGER_FIXTURE_BUILD)
#define CLAVIGER_FIXTURE_BUILD 1
#endif
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
#include "ClavigerDesktopFixture.h"
#endif

#ifdef CLAVIGER_FIXTURE_BUILD
typedef enum {
    CLAVIGER_ROUTE_LOCKED = 0,
    CLAVIGER_ROUTE_VAULT,
    CLAVIGER_ROUTE_ITEM_DETAIL,
    CLAVIGER_ROUTE_GENERATOR,
    CLAVIGER_ROUTE_SETTINGS,
    CLAVIGER_ROUTE_SYNC_CONFLICT,
    CLAVIGER_ROUTE_AUTOFILL,
    CLAVIGER_ROUTE_COUNT
} ClavigerRouteKind;

typedef enum {
    CLAVIGER_FX_DEFAULT = 0,
    CLAVIGER_FX_LIGHT,
    CLAVIGER_FX_DARK,
    CLAVIGER_FX_LOCKED,
    CLAVIGER_FX_POPULATED,
    CLAVIGER_FX_EMPTY,
    CLAVIGER_FX_CONFLICT,
    CLAVIGER_FX_NARROW
} ClavigerFixtureVariant;

typedef struct {
    ClavigerRouteKind route;
    ClavigerFixtureVariant variant;
    char item_id[64];
} ClavigerRouteRequest;

typedef struct {
    const char *id;
    const char *title;
    const char *kind;
    const char *username;
    const char *website;
    const char *notes;
} ClavigerFixtureItem;

static const ClavigerFixtureItem CLAVIGER_FIXTURE_ITEMS[] = {
    {"fx-1", "GitHub \xe2\x80\x94 Personal", "Login", "octocat@example.test", "https://github.com",
     "Synthetic fixture login item for route verification."},
    {"fx-2", "Fastmail", "Login", "alex@example.test", "https://www.fastmail.com",
     "Synthetic mail login fixture."},
    {"fx-3", "AWS Console", "Login", "ops-fixture@example.test", "https://signin.aws.amazon.com",
     "Synthetic cloud console fixture."},
    {"fx-4", "Home Lab SSH Key", "SSH Key", "ed25519", "ssh://lab.example.test",
     "Synthetic SSH key metadata (no key material)."},
    {"fx-5", "Travel Card", "Card", "\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2 4242", "",
     "Synthetic card metadata fixture."},
};
#define CLAVIGER_FIXTURE_ITEM_COUNT G_N_ELEMENTS(CLAVIGER_FIXTURE_ITEMS)
#endif

typedef struct {
    GtkApplication *application;
    GtkWidget *window, *login, *content, *status, *lock, *sync;
    GtkWidget *health, *health_window;
    GtkWidget *import_btn, *import_dialog, *empty_import_box;
    GtkWidget *generator_btn, *export_btn, *generator_window, *export_dialog, *folder_bar;
    GtkWidget *folder_nav_scroll, *folder_nav_box;
    GtkWidget *bulk_bar, *bulk_count_lbl, *bulk_select_all_btn, *bulk_clear_btn, *bulk_move_btn, *bulk_remove_btn;
    GtkWidget *row_popover, *bulk_move_popover, *bulk_proof_dialog;
    gboolean bulk_syncing;
    char *drag_ids_json;
    GtkWidget *settings_btn, *settings_panel, *settings_title;
    GtkWidget *settings_theme_val, *settings_autolock_val, *settings_status_val, *settings_version_val;
    GtkWidget *header_bar, *header_back_btn, *overflow_btn, *overflow_popover, *quick_access_btn, *about_btn;
    gboolean settings_open;
    GtkWidget *autolock_selector, *pin_setup_btn, *pin_unlock_btn, *pin_dialog, *passkey_dialog;
    GtkFileChooserNative *import_picker, *export_picker;
    int pending_export_format;
    GtkWidget *qa_window, *qa_search, *qa_rows, *qa_hint;
    ClavigerQuickAccessState qa;
    gboolean start_quick_access;
    GtkWidget *title;
    GtkWidget *server, *email, *password, *otp, *submit;
    GtkWidget *remember, *unlock, *forget;
    GtkWidget *local_create, *local_open, *local_dialog;
    GtkWidget *search, *filter, *types, *rows, *proof, *detail;
    char *detail_text;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    GtkWidget *edit_choice;
    GtkWidget *states, *change_state, *trash_item, *perm_delete, *empty_trash, *reveal, *code;
    GtkWidget *edit_panel, *edit_scroll, *edit_text, *edit_password, *edit_save, *edit_kinds[10];
    GtkWidget *create, *create_dialog;
    GtkWidget *attachment_actions, *attachment_add, *attachment_remove, *attachment_retry, *attachment_discard;
    GtkWidget *attachment_confirmation;
    gboolean writes_need_sync;
#endif
    GtkWidget *attachments, *attachment_files, *attachment_names, *attachment_save;
    GtkFileChooserNative *attachment_picker;
    size_t picker_item, picker_attachment;
    gboolean downloading;
    ClavigerDesktopVault *vault;
    ClavigerAutoLockState autolock;
    guint generation, hidden_fields, autolock_tick, clipboard_clear;
    unsigned pin_failed_attempts;
    char *clipboard_secret;
    gboolean pending, smoke, offline, local_vault, keep_cache, locked;
    int smoke_result;
#ifdef CLAVIGER_FIXTURE_BUILD
    gboolean fixture_route_active;
    ClavigerRouteKind fixture_route;
    ClavigerFixtureVariant fixture_variant;
    int fixture_theme_override; /* 0=system, 1=light, 2=dark */
    size_t fixture_selected_item;
    gboolean fixture_narrow_applied;
    gboolean fixture_populating;
    GtkWidget *route_panel, *route_panel_title, *route_panel_body, *route_back_btn;
    GtkWidget *conflict_bar, *conflict_keep_local_btn, *conflict_keep_remote_btn;
    GtkWidget *fixture_vault_box, *fixture_search, *fixture_bulk_bar, *fixture_bulk_count_lbl;
    GtkWidget *fixture_rows, *fixture_empty_label, *fixture_detail_box;
#endif
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    DesktopFixture *fixture;
    int cache_mode;
    gboolean fixture_filters;
    unsigned stale_syncs;
#endif
} App;

typedef struct {
    char *server, *email, *password, *otp;
    char *local_path, *keyfile_path;
    int status;
    gboolean offline, remember, local_mode, local_create;
    guint generation;
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    unsigned char *anchor;
    size_t anchor_length;
#endif
} Login;

static void shred_bytes(void *memory, size_t length) {
    if (!memory || !length) return;
    volatile unsigned char *bytes = (volatile unsigned char *)memory;
    while (length--) *bytes++ = 0;
}

static void shred(char *value) {
    if (!value) return;
    shred_bytes(value, strlen(value));
    g_free(value);
}

static void free_login(gpointer data) {
    Login *login = data;
    shred(login->server);
    shred(login->email);
    shred(login->password);
    shred(login->otp);
    shred(login->local_path);
    shred(login->keyfile_path);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    g_free(login->anchor);
#endif
    g_free(login);
}

static const char *failure(int status) {
    switch (status) {
        case 1: return claviger_tr(CLAVIGER_STR_ERR_INVALID_SERVER_EMAIL);
        case 2: return claviger_tr(CLAVIGER_STR_ERR_REJECTED_CREDENTIALS);
        case 3: return claviger_tr(CLAVIGER_STR_ERR_ENTER_2FA_CODE);
        case 4: return claviger_tr(CLAVIGER_STR_ERR_SERVER_UNREACHABLE);
        default: return claviger_tr(CLAVIGER_STR_ERR_VAULT_OPEN_FAILED);
    }
}

static void activity(App *app);
static void reset_autolock_timer(App *app);
static void set_autolock_timeout(App *app, uint64_t timeout_secs);
static void append_passkey_section(App *app, size_t index);
static void begin_passkey_create(GtkWidget *button, gpointer data);
static void begin_passkey_assert(GtkWidget *button, gpointer data);
static void begin_pin_setup(GtkWidget *button, gpointer data);
static void begin_pin_unlock(GtkWidget *button, gpointer data);
static gboolean detail_field_is_secret(const char *key);
static int gtk_json_extract_int(const char *json, const char *key);
static void refresh_folder_nav(App *app, const ClavigerDesktopVault *next);
static void update_bulk_bar(App *app);
static void attach_row_interactions(App *app, GtkWidget *row);
static void request_bulk_move(App *app, const char *ids_json, const char *folder_id);
static void clear_row_popover(App *app);

typedef struct {
    GdkClipboard *clipboard;
    char *expected;
} ClipboardClearCtx;

static void cancel_clipboard_clear(App *app) {
    if (app->clipboard_clear) {
        g_source_remove(app->clipboard_clear);
        app->clipboard_clear = 0;
    }
    shred(app->clipboard_secret);
    app->clipboard_secret = NULL;
}

static void on_clipboard_read_for_clear(GObject *source, GAsyncResult *result, gpointer data) {
    ClipboardClearCtx *ctx = data;
    GdkClipboard *clipboard = GDK_CLIPBOARD(source);
    char *current = gdk_clipboard_read_text_finish(clipboard, result, NULL);
    if (current && ctx->expected && strcmp(current, ctx->expected) == 0) {
        gdk_clipboard_set_text(clipboard, "");
    }
    shred(current);
    shred(ctx->expected);
    g_object_unref(ctx->clipboard);
    g_free(ctx);
}

static gboolean clear_clipboard_timeout(gpointer data) {
    App *app = data;
    app->clipboard_clear = 0;
    char *expected = g_steal_pointer(&app->clipboard_secret);
    if (!expected) return G_SOURCE_REMOVE;
    GdkClipboard *clipboard = app->window ? gtk_widget_get_clipboard(app->window) : NULL;
    if (!clipboard) {
        shred(expected);
        return G_SOURCE_REMOVE;
    }
    ClipboardClearCtx *ctx = g_new0(ClipboardClearCtx, 1);
    ctx->clipboard = g_object_ref(clipboard);
    ctx->expected = expected;
    gdk_clipboard_read_text_async(clipboard, NULL, on_clipboard_read_for_clear, ctx);
    return G_SOURCE_REMOVE;
}

static void copy_detail_field(GtkWidget *button, gpointer data) {
    App *app = data;
    const char *value = g_object_get_data(G_OBJECT(button), "copy-value");
    const char *label = g_object_get_data(G_OBJECT(button), "copy-label");
    if (!value || !*value) return;
    GdkClipboard *clipboard = gtk_widget_get_clipboard(button);
    if (clipboard) gdk_clipboard_set_text(clipboard, value);
    gboolean sensitive = detail_field_is_secret(label);
    if (sensitive && clipboard) {
        cancel_clipboard_clear(app);
        app->clipboard_secret = g_strdup(value);
        app->clipboard_clear = g_timeout_add_seconds(30, clear_clipboard_timeout, app);
    }
    if (label && *label) {
        char *message = sensitive
            ? g_strdup_printf("%s copied to clipboard (clears in 30s).", label)
            : g_strdup_printf("%s copied to clipboard.", label);
        gtk_label_set_text(GTK_LABEL(app->status), message);
        g_free(message);
    } else {
        gtk_label_set_text(GTK_LABEL(app->status),
            sensitive ? "Copied to clipboard (clears in 30s)." : "Copied to clipboard.");
    }
    activity(app);
}

static gboolean detail_field_copyable(const char *key, const char *value) {
    if (!key || !value || !*value) return FALSE;
    if (!g_ascii_strcasecmp(key, "Password"))
        return g_ascii_strcasecmp(value, "Hidden") != 0;
    return !g_ascii_strcasecmp(key, "Username") ||
           !g_ascii_strcasecmp(key, "TOTP") ||
           !g_ascii_strcasecmp(key, "Verification code") ||
           !g_ascii_strcasecmp(key, "Authenticator") ||
           !g_ascii_strcasecmp(key, "Website") ||
           !g_ascii_strcasecmp(key, "URL") ||
           !g_ascii_strcasecmp(key, "URI");
}

static gboolean detail_field_is_totp(const char *key) {
    return key && (!g_ascii_strcasecmp(key, "TOTP") ||
                   !g_ascii_strcasecmp(key, "Verification code") ||
                   !g_ascii_strcasecmp(key, "Authenticator"));
}

static gboolean detail_field_is_secret(const char *key) {
    return key && (!g_ascii_strcasecmp(key, "Password") ||
                   !g_ascii_strcasecmp(key, "Security code") ||
                   !g_ascii_strcasecmp(key, "Card number") ||
                   detail_field_is_totp(key));
}

static void append_detail_row(App *app, const char *key, const char *value, gboolean add_separator) {
    if (add_separator) {
        GtkWidget *sep = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
        gtk_box_append(GTK_BOX(app->detail), sep);
    }
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_add_css_class(row, "claviger-detail-row");
    GtkWidget *text_col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_hexpand(text_col, TRUE);
    gtk_box_append(GTK_BOX(row), text_col);

    GtkWidget *key_label = gtk_label_new(key);
    gtk_label_set_xalign(GTK_LABEL(key_label), 0);
    gtk_widget_add_css_class(key_label, "dim-label");
    gtk_widget_add_css_class(key_label, "claviger-detail-key");
    gtk_box_append(GTK_BOX(text_col), key_label);

    GtkWidget *val_label = gtk_label_new(value);
    gtk_label_set_xalign(GTK_LABEL(val_label), 0);
    gtk_label_set_wrap(GTK_LABEL(val_label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(val_label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(val_label), TRUE);
    gtk_widget_add_css_class(val_label, "claviger-detail-value");
    if (detail_field_is_totp(key)) {
        gtk_widget_add_css_class(val_label, "claviger-totp");
    } else if (!g_ascii_strcasecmp(key, "Password")) {
        if (!g_ascii_strcasecmp(value, "Hidden"))
            gtk_widget_add_css_class(val_label, "dim-label");
        else
            gtk_widget_add_css_class(val_label, "claviger-mono");
    }
    gtk_box_append(GTK_BOX(text_col), val_label);

    if (detail_field_copyable(key, value)) {
        GtkWidget *copy_btn = gtk_button_new_with_label("Copy");
        gtk_widget_set_valign(copy_btn, GTK_ALIGN_CENTER);
        g_object_set_data_full(G_OBJECT(copy_btn), "copy-value", g_strdup(value),
            detail_field_is_secret(key) ? (GDestroyNotify)shred : g_free);
        g_object_set_data_full(G_OBJECT(copy_btn), "copy-label", g_strdup(key), g_free);
        g_signal_connect(copy_btn, "clicked", G_CALLBACK(copy_detail_field), app);
        gtk_box_append(GTK_BOX(row), copy_btn);
    }
    gtk_box_append(GTK_BOX(app->detail), row);
}

static void clear_detail(App *app) {
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(app->detail)))
        gtk_box_remove(GTK_BOX(app->detail), child);
}

static int detail_primary_rank(const char *key) {
    if (!key) return 10;
    if (g_ascii_strcasecmp(key, "Username") == 0) return 0;
    if (g_ascii_strcasecmp(key, "Password") == 0) return 1;
    if (detail_field_is_totp(key)) return 2;
    return 10;
}

static void output(App *app, const char *value) {
    shred(app->detail_text);
    app->detail_text = g_strdup(value ? value : "");
    clear_detail(app);
    if (!value || !*value) return;

    size_t len = strlen(value);
    if (len >= 6 && len <= 10 && strspn(value, "0123456789") == len) {
        append_detail_row(app, "Verification code", value, FALSE);
        return;
    }

    char **lines = g_strsplit(value, "\n", -1);
    GPtrArray *keys = g_ptr_array_new_with_free_func(g_free);
    GPtrArray *vals = g_ptr_array_new_with_free_func((GDestroyNotify)shred);
    for (size_t i = 0; lines[i]; ++i) {
        const char *line = lines[i];
        size_t llen = strlen(line);
        while (llen > 0 && line[llen - 1] == '\r') --llen;
        char *clean = g_strndup(line, llen);
        const char *sep = strstr(clean, ": ");
        size_t klen = sep ? (size_t)(sep - clean) : 0;
        if (sep && klen > 0 && klen <= 32) {
            g_ptr_array_add(keys, g_strndup(clean, klen));
            g_ptr_array_add(vals, g_strdup(sep + 2));
        } else if (keys->len > 0 && llen > 0) {
            char *prev = g_ptr_array_index(vals, vals->len - 1);
            char *joined = g_strconcat(prev, "\n", clean, NULL);
            shred(prev);
            g_ptr_array_index(vals, vals->len - 1) = joined;
        }
        shred(clean);
    }
    g_strfreev(lines);

    if (keys->len == 0) {
        GtkWidget *empty = gtk_label_new(value);
        gtk_label_set_xalign(GTK_LABEL(empty), 0);
        gtk_label_set_wrap(GTK_LABEL(empty), TRUE);
        gtk_widget_add_css_class(empty, "dim-label");
        gtk_widget_set_margin_top(empty, 12);
        gtk_widget_set_margin_bottom(empty, 12);
        gtk_widget_set_margin_start(empty, 12);
        gtk_widget_set_margin_end(empty, 12);
        gtk_box_append(GTK_BOX(app->detail), empty);
    } else {
        /* Canonical claviger-policy top-3 order: Username -> Password -> Verification code first. */
        guint rendered = 0;
        for (int rank = 0; rank <= 2; ++rank) {
            for (guint i = 0; i < keys->len; ++i) {
                if (detail_primary_rank(g_ptr_array_index(keys, i)) == rank) {
                    append_detail_row(app, g_ptr_array_index(keys, i), g_ptr_array_index(vals, i), rendered > 0);
                    ++rendered;
                }
            }
        }
        for (guint i = 0; i < keys->len; ++i) {
            if (detail_primary_rank(g_ptr_array_index(keys, i)) > 2) {
                append_detail_row(app, g_ptr_array_index(keys, i), g_ptr_array_index(vals, i), rendered > 0);
                ++rendered;
            }
        }
    }
    g_ptr_array_free(keys, TRUE);
    g_ptr_array_free(vals, TRUE);
}

static void clear_rows(App *app) {
    GtkWidget *row;
    while ((row = gtk_widget_get_first_child(app->rows))) gtk_list_box_remove(GTK_LIST_BOX(app->rows), row);
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static GtkTextBuffer *edit_buffer(App *app) {
    return gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->edit_text));
}

static void clear_edit(App *app) {
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->edit_kinds[0]), TRUE);
    gtk_text_buffer_set_text(edit_buffer(app), "", -1);
    gtk_editable_set_text(GTK_EDITABLE(app->edit_password), "");
    gtk_expander_set_expanded(GTK_EXPANDER(app->edit_panel), FALSE);
}

static void edit_expanded(GtkExpander *panel, GParamSpec *property, gpointer data) {
    (void)property;
    App *app = data;
    if (!gtk_expander_get_expanded(panel))
        gtk_editable_set_text(GTK_EDITABLE(app->edit_password), "");
}

static void close_create(App *app) {
    GtkWidget *dialog = g_steal_pointer(&app->create_dialog);
    if (dialog) gtk_window_destroy(GTK_WINDOW(dialog));
}
#endif

static void refresh_filters(App *app, const ClavigerDesktopVault *next) {
    GtkDropDown *filter = GTK_DROP_DOWN(app->filter);
    guint selected = gtk_drop_down_get_selected(filter);
    guint retained = selected < VAULT_FILTER_FOLDER ? selected : VAULT_FILTER_ALL;
    char *old_id = selected != GTK_INVALID_LIST_POSITION && selected >= VAULT_FILTER_FOLDER ?
        claviger_desktop_folder_id(app->vault, selected - VAULT_FILTER_FOLDER) : NULL;
    const char *base[] = {
        claviger_tr(CLAVIGER_STR_ALL_ITEMS),
        claviger_tr(CLAVIGER_STR_FAVORITES),
        claviger_tr(CLAVIGER_STR_UNFILED),
        NULL
    };
    GtkStringList *options = gtk_string_list_new(next ? base : NULL);
    for (size_t i = 0, count = claviger_desktop_folder_count(next); i < count; ++i) {
        char *name = claviger_desktop_folder_name(next, i);
        gtk_string_list_append(options, name ? name : "Unavailable folder");
        claviger_desktop_free(name);
        if (old_id) {
            char *id = claviger_desktop_folder_id(next, i);
            if (id && !strcmp(old_id, id)) retained = (guint)i + VAULT_FILTER_FOLDER;
            claviger_desktop_free(id);
        }
    }
    g_signal_handlers_block_matched(filter, G_SIGNAL_MATCH_DATA, 0, 0, NULL, NULL, app);
    gtk_drop_down_set_model(filter, G_LIST_MODEL(options));
    gtk_drop_down_set_selected(filter, next ? retained : GTK_INVALID_LIST_POSITION);
    g_signal_handlers_unblock_matched(filter, G_SIGNAL_MATCH_DATA, 0, 0, NULL, NULL, app);
    g_object_unref(options);
    claviger_desktop_free(old_id);
    refresh_folder_nav(app, next);
}

static void set_widget_a11y_id(GtkWidget *widget, const char *id, const char *label) {
    if (!widget || !id) return;
    gtk_widget_set_name(widget, id);
    gtk_accessible_update_property(GTK_ACCESSIBLE(widget),
                                   GTK_ACCESSIBLE_PROPERTY_DESCRIPTION, id, -1);
    if (label && label[0]) {
        gtk_accessible_update_property(GTK_ACCESSIBLE(widget),
                                       GTK_ACCESSIBLE_PROPERTY_LABEL, label, -1);
    }
}

static GtkWidget *a11y_label_presentation(const char *text) {
    return g_object_new(GTK_TYPE_LABEL,
                        "label", text ? text : "",
                        "accessible-role", GTK_ACCESSIBLE_ROLE_PRESENTATION,
                        NULL);
}

static GtkWidget *a11y_button(GtkWidget *box, const char *id, const char *label,
                              GCallback event, gpointer data) {
    GtkWidget *control = gtk_button_new();
    gtk_widget_add_css_class(control, "text-button");
    GtkWidget *text = a11y_label_presentation(label);
    gtk_widget_set_halign(text, GTK_ALIGN_CENTER);
    gtk_button_set_child(GTK_BUTTON(control), text);
    set_widget_a11y_id(control, id, label);
    gtk_box_append(GTK_BOX(box), control);
    g_signal_connect(control, "clicked", event, data);
    return control;
}

static void update_settings_panel_text(App *app) {
    if (!app->settings_title) return;
    gtk_label_set_text(GTK_LABEL(app->settings_title), "Settings");
    gboolean dark = app->window && gtk_widget_has_css_class(app->window, "claviger-dark");
    uint64_t secs = app->autolock.timeout_secs;
    char autolock_buf[64];
    if (secs == (uint64_t)CLAVIGER_AUTOLOCK_NEVER) {
        g_strlcpy(autolock_buf, "Never", sizeof(autolock_buf));
    } else {
        g_snprintf(autolock_buf, sizeof(autolock_buf), "%llu min", (unsigned long long)(secs / 60ULL));
    }
    const char *status_str = app->vault ? (app->offline ? "Offline snapshot" : "Unlocked") : "Locked";
    if (app->settings_theme_val)
        gtk_label_set_text(GTK_LABEL(app->settings_theme_val), dark ? "Dark" : "Light");
    if (app->settings_autolock_val)
        gtk_label_set_text(GTK_LABEL(app->settings_autolock_val), autolock_buf);
    if (app->settings_status_val)
        gtk_label_set_text(GTK_LABEL(app->settings_status_val), status_str);
    if (app->settings_version_val)
        gtk_label_set_text(GTK_LABEL(app->settings_version_val), CLAVIGER_VERSION_STRING);
}

static GtkWidget *make_settings_row(const char *title, const char *subtitle, GtkWidget **value_out) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_add_css_class(row, "claviger-settings-row");
    GtkWidget *text_col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_hexpand(text_col, TRUE);
    GtkWidget *t = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(t), 0);
    gtk_label_set_wrap(GTK_LABEL(t), TRUE);
    gtk_widget_add_css_class(t, "heading");
    gtk_box_append(GTK_BOX(text_col), t);
    if (subtitle && subtitle[0]) {
        GtkWidget *s = gtk_label_new(subtitle);
        gtk_label_set_xalign(GTK_LABEL(s), 0);
        gtk_label_set_wrap(GTK_LABEL(s), TRUE);
        gtk_widget_add_css_class(s, "dim-label");
        gtk_widget_add_css_class(s, "caption");
        gtk_box_append(GTK_BOX(text_col), s);
    }
    gtk_box_append(GTK_BOX(row), text_col);
    GtkWidget *v = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(v), 1);
    gtk_widget_set_valign(v, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(v, "dim-label");
    gtk_box_append(GTK_BOX(row), v);
    if (value_out) *value_out = v;
    return row;
}

static GtkWidget *header_icon_button(GtkWidget *header, gboolean start, const char *icon_name,
                                     const char *tooltip, const char *a11y_id,
                                     GCallback event, gpointer data) {
    GtkWidget *btn = gtk_button_new_from_icon_name(icon_name);
    gtk_widget_add_css_class(btn, "flat");
    gtk_widget_set_tooltip_text(btn, tooltip);
    set_widget_a11y_id(btn, a11y_id, tooltip);
    g_signal_connect(btn, "clicked", event, data);
    if (start) gtk_header_bar_pack_start(GTK_HEADER_BAR(header), btn);
    else gtk_header_bar_pack_end(GTK_HEADER_BAR(header), btn);
    return btn;
}

static GtkWidget *menu_popover_button(GtkWidget *box, const char *icon_name, const char *label,
                                      const char *a11y_id, GCallback event, gpointer data) {
    GtkWidget *btn = gtk_button_new();
    gtk_widget_add_css_class(btn, "flat");
    gtk_widget_set_halign(btn, GTK_ALIGN_FILL);
    GtkWidget *inner = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    if (icon_name && icon_name[0]) {
        GtkWidget *ic = gtk_image_new_from_icon_name(icon_name);
        gtk_box_append(GTK_BOX(inner), ic);
    }
    GtkWidget *lbl = a11y_label_presentation(label);
    gtk_label_set_xalign(GTK_LABEL(lbl), 0);
    gtk_widget_set_hexpand(lbl, TRUE);
    gtk_box_append(GTK_BOX(inner), lbl);
    gtk_button_set_child(GTK_BUTTON(btn), inner);
    set_widget_a11y_id(btn, a11y_id, label);
    gtk_box_append(GTK_BOX(box), btn);
    g_signal_connect(btn, "clicked", event, data);
    return btn;
}

static void visibility(App *app);
#ifdef CLAVIGER_FIXTURE_BUILD
static void apply_fixture_route(App *app, const ClavigerRouteRequest *req);
#endif
static void on_header_back_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active) {
        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_VAULT, .variant = app->fixture_variant};
        apply_fixture_route(app, &req);
        return;
    }
#endif
    if (app->settings_open) {
        app->settings_open = FALSE;
        visibility(app);
    }
}

#ifdef CLAVIGER_FIXTURE_BUILD
static void apply_fixture_route(App *app, const ClavigerRouteRequest *req);
#endif

static void visibility(App *app) {
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active) {
        gboolean is_locked = app->fixture_route == CLAVIGER_ROUTE_LOCKED;
        gboolean is_vault = app->fixture_route == CLAVIGER_ROUTE_VAULT ||
                            app->fixture_route == CLAVIGER_ROUTE_ITEM_DETAIL;
        gboolean is_panel = !is_locked && !is_vault;
        gboolean is_conflict = app->fixture_route == CLAVIGER_ROUTE_SYNC_CONFLICT;
        gtk_widget_set_visible(app->login, is_locked);
        gtk_widget_set_visible(app->content, FALSE);
        if (app->settings_panel) gtk_widget_set_visible(app->settings_panel, FALSE);
        if (app->fixture_vault_box) gtk_widget_set_visible(app->fixture_vault_box, is_vault);
        if (app->route_panel) gtk_widget_set_visible(app->route_panel, is_panel);
        if (app->conflict_bar) gtk_widget_set_visible(app->conflict_bar, is_conflict);
        if (app->generator_btn) {
            gtk_widget_set_visible(app->generator_btn, !is_locked);
            gtk_widget_set_sensitive(app->generator_btn, !is_locked);
        }
        if (app->settings_btn) {
            gtk_widget_set_visible(app->settings_btn, !is_locked);
            gtk_widget_set_sensitive(app->settings_btn, !is_locked);
        }
        gtk_widget_set_visible(app->lock, !is_locked);
        gtk_widget_set_visible(app->health, FALSE);
        gtk_widget_set_visible(app->sync, FALSE);
        if (app->autolock_selector) gtk_widget_set_visible(app->autolock_selector, FALSE);
        if (app->pin_setup_btn) gtk_widget_set_visible(app->pin_setup_btn, FALSE);
        if (app->export_btn) gtk_widget_set_visible(app->export_btn, FALSE);
        if (app->folder_bar) gtk_widget_set_visible(app->folder_bar, FALSE);
        if (app->folder_nav_scroll) gtk_widget_set_visible(app->folder_nav_scroll, FALSE);
        if (app->bulk_bar) gtk_widget_set_visible(app->bulk_bar, FALSE);
        if (app->import_btn) gtk_widget_set_visible(app->import_btn, FALSE);
        if (app->empty_import_box) gtk_widget_set_visible(app->empty_import_box, FALSE);
        if (app->header_back_btn) gtk_widget_set_visible(app->header_back_btn, is_panel);
        if (app->overflow_btn) gtk_widget_set_visible(app->overflow_btn, !is_locked);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        gtk_widget_set_visible(app->create, FALSE);
#endif
        if (is_locked) {
            gtk_widget_set_sensitive(app->submit, TRUE);
            gtk_widget_set_sensitive(app->unlock, TRUE);
            gtk_widget_remove_css_class(app->unlock, "suggested-action");
            gtk_widget_add_css_class(app->submit, "suggested-action");
        }
        return;
    }
    if (app->fixture_vault_box) gtk_widget_set_visible(app->fixture_vault_box, FALSE);
    if (app->route_panel) gtk_widget_set_visible(app->route_panel, FALSE);
    if (app->conflict_bar) gtk_widget_set_visible(app->conflict_bar, FALSE);
#endif
    gboolean active = app->vault != NULL;
    gboolean show_settings = active && app->settings_open;
    gboolean show_vault = active && !app->settings_open;
    gtk_widget_set_visible(app->login, !active);
    gtk_widget_set_visible(app->content, show_vault);
    if (app->settings_panel) gtk_widget_set_visible(app->settings_panel, show_settings);
    gtk_widget_set_visible(app->lock, active);
    gtk_widget_set_visible(app->health, show_vault);
    if (app->settings_btn) {
        gtk_widget_set_visible(app->settings_btn, active);
        gtk_widget_set_sensitive(app->settings_btn, active);
    }
    if (app->header_back_btn) gtk_widget_set_visible(app->header_back_btn, show_settings);
    if (app->overflow_btn) gtk_widget_set_visible(app->overflow_btn, TRUE);
    if (app->quick_access_btn) gtk_widget_set_visible(app->quick_access_btn, active);
    if (app->autolock_selector) gtk_widget_set_visible(app->autolock_selector, show_vault);
    if (app->pin_setup_btn) gtk_widget_set_visible(app->pin_setup_btn, show_vault && !app->local_vault);
    if (app->generator_btn) gtk_widget_set_visible(app->generator_btn, active);
    if (app->export_btn) {
        gtk_widget_set_visible(app->export_btn, show_vault);
        gtk_widget_set_sensitive(app->export_btn, show_vault && !app->pending);
    }
    if (app->folder_bar) {
        gtk_widget_set_visible(app->folder_bar, show_vault && !app->offline);
        gtk_widget_set_sensitive(app->folder_bar, show_vault && !app->offline && !app->pending);
    }
    if (app->folder_nav_scroll) {
        gboolean has_folders = show_vault && app->vault && claviger_desktop_folder_count(app->vault) > 0;
        gtk_widget_set_visible(app->folder_nav_scroll, has_folders);
        gtk_widget_set_sensitive(app->folder_nav_scroll, has_folders && !app->pending && !app->offline);
    }
    update_bulk_bar(app);
    gtk_widget_set_visible(app->sync, show_vault && !app->offline);
    gtk_widget_set_sensitive(app->sync, !app->pending);
    gboolean can_import = show_vault && claviger_desktop_can_import(app->vault);
    if (app->import_btn) {
        gtk_widget_set_visible(app->import_btn, can_import);
        gtk_widget_set_sensitive(app->import_btn, can_import && !app->pending);
    }
    if (app->empty_import_box) {
        gtk_widget_set_visible(app->empty_import_box, can_import && claviger_desktop_count(app->vault) == 0);
    }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    gtk_widget_set_visible(app->create, show_vault && claviger_desktop_can_create(app->vault));
#endif
    gtk_label_set_text(GTK_LABEL(app->title),
                       show_settings ? "Claviger \xc2\xb7 Settings" :
                       active && app->offline ? "Claviger \xc2\xb7 Offline vault" : "Claviger");
    if (app->locked) {
        gtk_widget_remove_css_class(app->submit, "suggested-action");
        gtk_widget_add_css_class(app->unlock, "suggested-action");
    } else {
        gtk_widget_remove_css_class(app->unlock, "suggested-action");
        gtk_widget_add_css_class(app->submit, "suggested-action");
    }
}

static void show_settings_view(GtkWidget *widget, gpointer data) {
    (void)widget;
    App *app = data;
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active) {
        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_SETTINGS, .variant = app->fixture_variant};
        apply_fixture_route(app, &req);
        return;
    }
#endif
    if (!app->vault) return;
    app->settings_open = !app->settings_open;
    if (app->settings_open) update_settings_panel_text(app);
    visibility(app);
}

static void hide_quick_access(App *app);

static void lock(App *app) {
    ++app->generation;
    hide_quick_access(app);
    gboolean was_active = app->vault != NULL;
    GtkWidget *health_window = g_steal_pointer(&app->health_window);
    if (health_window) gtk_window_destroy(GTK_WINDOW(health_window));
    GtkWidget *local_dialog = g_steal_pointer(&app->local_dialog);
    if (local_dialog) gtk_window_destroy(GTK_WINDOW(local_dialog));
    GtkWidget *gen_win = g_steal_pointer(&app->generator_window);
    if (gen_win) gtk_window_destroy(GTK_WINDOW(gen_win));
    GtkWidget *exp_dlg = g_steal_pointer(&app->export_dialog);
    if (exp_dlg) gtk_window_destroy(GTK_WINDOW(exp_dlg));
    GtkWidget *pin_dlg = g_steal_pointer(&app->pin_dialog);
    if (pin_dlg) gtk_window_destroy(GTK_WINDOW(pin_dlg));
    GtkWidget *pk_dlg = g_steal_pointer(&app->passkey_dialog);
    if (pk_dlg) gtk_window_destroy(GTK_WINDOW(pk_dlg));
    GtkWidget *bulk_dlg = g_steal_pointer(&app->bulk_proof_dialog);
    if (bulk_dlg) gtk_window_destroy(GTK_WINDOW(bulk_dlg));
    clear_row_popover(app);
    g_clear_pointer(&app->drag_ids_json, g_free);
    app->local_vault = FALSE;
    GtkWidget *import_dialog = g_steal_pointer(&app->import_dialog);
    if (import_dialog) gtk_window_destroy(GTK_WINDOW(import_dialog));
    if (app->import_picker) {
        gtk_native_dialog_destroy(GTK_NATIVE_DIALOG(app->import_picker));
        g_clear_object(&app->import_picker);
    }
    if (app->attachment_picker) {
        gtk_native_dialog_destroy(GTK_NATIVE_DIALOG(app->attachment_picker));
        g_clear_object(&app->attachment_picker);
    }
    app->downloading = FALSE;
    refresh_filters(app, NULL);
    GtkStringList *names = GTK_STRING_LIST(gtk_drop_down_get_model(GTK_DROP_DOWN(app->attachment_names)));
    gtk_string_list_splice(names, 0, g_list_model_get_n_items(G_LIST_MODEL(names)), NULL);
    gtk_widget_set_visible(app->attachments, FALSE);
    app->pending = FALSE;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    claviger_desktop_revoke_writes(app->vault);
    GtkWidget *confirmation = g_steal_pointer(&app->attachment_confirmation);
    if (confirmation) gtk_window_destroy(GTK_WINDOW(confirmation));
    close_create(app);
    app->writes_need_sync = FALSE;
    clear_edit(app);
#endif
    if (app->vault) claviger_desktop_close(app->vault);
    app->vault = NULL;
    if (was_active) app->locked = TRUE;
    app->offline = FALSE;
    app->keep_cache = FALSE;
    app->settings_open = FALSE;
#ifdef CLAVIGER_FIXTURE_BUILD
    app->fixture_route_active = FALSE;
    app->fixture_theme_override = 0;
    app->fixture_narrow_applied = FALSE;
    if (app->window) g_object_set_data(G_OBJECT(app->window), "claviger-theme-override", GINT_TO_POINTER(0));
#endif
    gtk_drop_down_set_selected(GTK_DROP_DOWN(app->types), VAULT_TYPE_ALL);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    gtk_drop_down_set_selected(GTK_DROP_DOWN(app->states), 0);
#endif
    if (app->hidden_fields) g_source_remove(app->hidden_fields);
    if (app->autolock_tick) g_source_remove(app->autolock_tick);
    app->hidden_fields = 0;
    app->autolock_tick = 0;
    app->autolock.locked = true;
    gtk_editable_set_text(GTK_EDITABLE(app->password), "");
    gtk_editable_set_text(GTK_EDITABLE(app->otp), "");
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    gtk_editable_set_text(GTK_EDITABLE(app->search), "");
    gtk_widget_set_sensitive(app->submit, TRUE);
    gtk_widget_set_sensitive(app->unlock, TRUE);
    if (app->local_create) gtk_widget_set_sensitive(app->local_create, TRUE);
    if (app->local_open) gtk_widget_set_sensitive(app->local_open, TRUE);
    gtk_label_set_text(GTK_LABEL(app->status), "");
    output(app, "");
    clear_rows(app);
    visibility(app);
}

static uint64_t autolock_now_secs(void) {
    return (uint64_t)(g_get_monotonic_time() / G_USEC_PER_SEC);
}

static gboolean autolock_tick_cb(gpointer data) {
    App *app = data;
    if (!app->vault) {
        app->autolock_tick = 0;
        return G_SOURCE_REMOVE;
    }
    if (claviger_autolock_is_expired(&app->autolock, autolock_now_secs())) {
        app->autolock_tick = 0;
        lock(app);
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}

static void reset_autolock_timer(App *app) {
    if (!app || !app->vault) return;
    app->autolock.locked = false;
    claviger_autolock_touch(&app->autolock, autolock_now_secs());
    if (app->autolock_tick) {
        g_source_remove(app->autolock_tick);
        app->autolock_tick = 0;
    }
    if (app->autolock.timeout_secs != (uint64_t)CLAVIGER_AUTOLOCK_NEVER) {
        app->autolock_tick = g_timeout_add_seconds(5, autolock_tick_cb, app);
    }
}

static void set_autolock_timeout(App *app, uint64_t timeout_secs) {
    if (!app) return;
    claviger_autolock_set_timeout(&app->autolock, timeout_secs);
    reset_autolock_timer(app);
}

static void on_autolock_selected(GObject *source, GParamSpec *property, gpointer data) {
    (void)property;
    App *app = data;
    static const uint64_t presets[] = {
        CLAVIGER_AUTOLOCK_1_MIN,
        CLAVIGER_AUTOLOCK_5_MIN,
        CLAVIGER_AUTOLOCK_15_MIN,
        CLAVIGER_AUTOLOCK_30_MIN,
        CLAVIGER_AUTOLOCK_1_HOUR,
        CLAVIGER_AUTOLOCK_NEVER
    };
    guint sel = gtk_drop_down_get_selected(GTK_DROP_DOWN(source));
    if (sel < G_N_ELEMENTS(presets)) {
        set_autolock_timeout(app, presets[sel]);
    }
}

static void activity(App *app) {
    reset_autolock_timer(app);
}

static size_t selection(App *app) {
    GList *selected = gtk_list_box_get_selected_rows(GTK_LIST_BOX(app->rows));
    size_t idx = SIZE_MAX;
    if (selected && selected->data) {
        idx = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(selected->data), "vault-index")) - 1;
    }
    g_list_free(selected);
    return idx;
}

static void update_attachments(App *app, size_t item) {
    GtkDropDown *choices = GTK_DROP_DOWN(app->attachment_names);
    GtkStringList *names = GTK_STRING_LIST(gtk_drop_down_get_model(choices));
    gtk_string_list_splice(names, 0, g_list_model_get_n_items(G_LIST_MODEL(names)), NULL);
    size_t count = claviger_desktop_attachment_count(app->vault, item);
    for (size_t index = 0; index < count; ++index) {
        char *name = claviger_desktop_attachment_name(app->vault, item, index);
        gtk_string_list_append(names, name ? name : "Attachment");
        claviger_desktop_free(name);
    }
    gtk_drop_down_set_selected(choices, count ? 0 : GTK_INVALID_LIST_POSITION);
    gtk_widget_set_visible(app->attachment_files, count != 0);
    gtk_widget_set_sensitive(app->attachment_save, !app->downloading && !app->pending);
    gboolean writable = FALSE;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    writable = claviger_desktop_attachment_writable(app->vault, item);
    int recovery = writable ? desktop_attachment_pending(
        gtk_editable_get_text(GTK_EDITABLE(app->server)),
        gtk_editable_get_text(GTK_EDITABLE(app->email)), app->vault, item) : 0;
    gtk_widget_set_visible(app->attachment_actions, writable);
    gtk_widget_set_sensitive(app->attachment_actions, !app->pending && !app->writes_need_sync);
    gtk_widget_set_visible(app->attachment_add, recovery != 1);
    gtk_widget_set_sensitive(app->attachment_add, recovery == 0);
    gtk_widget_set_visible(app->attachment_remove, count && recovery == 0);
    gtk_widget_set_visible(app->attachment_retry, recovery == 1);
    gtk_widget_set_visible(app->attachment_discard, recovery == 1);
#endif
    gtk_widget_set_visible(app->attachments, count != 0 || writable);
}

static void describe(App *app) {
    if (!app->vault) return;
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    size_t index = selection(app);
    update_attachments(app, index);
    char *value = index == SIZE_MAX ? NULL : claviger_desktop_detail_layout(app->vault, index, NULL);
    output(app, value ? value : "Select a vault item.");
    claviger_desktop_free(value);
    append_passkey_section(app, index);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    int state = claviger_desktop_lifecycle_state(app->vault, index);
    int view_state = (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(app->states)) + VAULT_ACTIVE;
    gboolean editable = state && claviger_desktop_lifecycle_editable(app->vault, index);
    gboolean enabled = editable && !app->pending && !app->writes_need_sync;
    gtk_button_set_label(GTK_BUTTON(app->change_state),
                         state == VAULT_TRASHED ? claviger_tr(CLAVIGER_STR_RESTORE) :
                         state == VAULT_ARCHIVED ? claviger_tr(CLAVIGER_STR_UNARCHIVE) :
                                                   claviger_tr(CLAVIGER_STR_ARCHIVE));
    gtk_widget_set_visible(app->change_state, editable);
    gtk_widget_set_visible(app->trash_item, editable && state != VAULT_TRASHED);
    gtk_widget_set_visible(app->perm_delete, editable && state == VAULT_TRASHED);
    gtk_widget_set_visible(app->empty_trash, view_state == VAULT_TRASHED && !app->offline);
    gtk_widget_set_sensitive(app->change_state, enabled);
    gtk_widget_set_sensitive(app->trash_item, enabled);
    gtk_widget_set_sensitive(app->perm_delete, enabled);
    gtk_widget_set_sensitive(app->empty_trash, !app->pending && !app->writes_need_sync && !app->offline);
    gboolean can_edit = state == VAULT_ACTIVE && claviger_desktop_editable(app->vault, index);
    gtk_widget_set_visible(app->edit_kinds[5],
                           can_edit && claviger_desktop_password_editable(app->vault, index));
    gtk_widget_set_visible(app->edit_panel, can_edit);
    gtk_widget_set_sensitive(app->edit_panel, can_edit && !app->pending && !app->writes_need_sync);
    gtk_widget_set_sensitive(app->reveal, state == VAULT_ACTIVE);
    gtk_widget_set_sensitive(app->code, state == VAULT_ACTIVE);
    if (state == VAULT_ARCHIVED || state == VAULT_TRASHED)
        output(app, state == VAULT_ARCHIVED ? claviger_tr(CLAVIGER_STR_ARCHIVE) : claviger_tr(CLAVIGER_STR_TRASH));
#endif
}

typedef struct {
    uint32_t hex_rgb;
    char initial;
    const char *svg_path;
} BrandBadgeData;

static const char *svg_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',') ++p;
    return p;
}

static gboolean svg_read_num(const char **pp, double *out) {
    const char *p = svg_skip_ws(*pp);
    if (!*p) return FALSE;
    char *end = NULL;
    double val = g_ascii_strtod(p, &end);
    if (end == p) return FALSE;
    *pp = end;
    *out = val;
    return TRUE;
}

static gboolean svg_read_flag(const char **pp, int *out) {
    const char *p = svg_skip_ws(*pp);
    if (*p != '0' && *p != '1') return FALSE;
    *out = (*p == '1') ? 1 : 0;
    *pp = p + 1;
    return TRUE;
}

static gboolean draw_svg_path_cairo(cairo_t *cr, const char *d) {
    if (!d || !*d) return FALSE;
    const char *p = d;
    char cmd = 0;
    double cx = 0.0, cy = 0.0, sx = 0.0, sy = 0.0;
    double cpx = 0.0, cpy = 0.0;
    char prev_cmd = 0;
    gboolean drew = FALSE;

    while (*(p = svg_skip_ws(p))) {
        if (g_ascii_isalpha(*p)) {
            cmd = *p++;
        } else if (!cmd) {
            break;
        }
        gboolean rel = g_ascii_islower(cmd) != 0;
        char upper = (char)g_ascii_toupper(cmd);
        if (upper == 'Z') {
            cairo_close_path(cr);
            cx = sx;
            cy = sy;
            prev_cmd = upper;
            cmd = 0;
            continue;
        }
        if (upper == 'M') {
            double x, y;
            if (!svg_read_num(&p, &x) || !svg_read_num(&p, &y)) break;
            if (rel) { x += cx; y += cy; }
            cairo_move_to(cr, x, y);
            cx = sx = x;
            cy = sy = y;
            drew = TRUE;
            prev_cmd = 'M';
            cmd = rel ? 'l' : 'L';
        } else if (upper == 'L') {
            double x, y;
            if (!svg_read_num(&p, &x) || !svg_read_num(&p, &y)) break;
            if (rel) { x += cx; y += cy; }
            cairo_line_to(cr, x, y);
            cx = x; cy = y;
            drew = TRUE;
            prev_cmd = 'L';
        } else if (upper == 'H') {
            double x;
            if (!svg_read_num(&p, &x)) break;
            if (rel) x += cx;
            cairo_line_to(cr, x, cy);
            cx = x;
            drew = TRUE;
            prev_cmd = 'H';
        } else if (upper == 'V') {
            double y;
            if (!svg_read_num(&p, &y)) break;
            if (rel) y += cy;
            cairo_line_to(cr, cx, y);
            cy = y;
            drew = TRUE;
            prev_cmd = 'V';
        } else if (upper == 'C') {
            double x1, y1, x2, y2, x, y;
            if (!svg_read_num(&p, &x1) || !svg_read_num(&p, &y1) ||
                !svg_read_num(&p, &x2) || !svg_read_num(&p, &y2) ||
                !svg_read_num(&p, &x)  || !svg_read_num(&p, &y)) break;
            if (rel) { x1 += cx; y1 += cy; x2 += cx; y2 += cy; x += cx; y += cy; }
            cairo_curve_to(cr, x1, y1, x2, y2, x, y);
            cpx = x2; cpy = y2;
            cx = x; cy = y;
            drew = TRUE;
            prev_cmd = 'C';
        } else if (upper == 'S') {
            double x2, y2, x, y;
            if (!svg_read_num(&p, &x2) || !svg_read_num(&p, &y2) ||
                !svg_read_num(&p, &x)  || !svg_read_num(&p, &y)) break;
            double x1 = (prev_cmd == 'C' || prev_cmd == 'S') ? (2.0 * cx - cpx) : cx;
            double y1 = (prev_cmd == 'C' || prev_cmd == 'S') ? (2.0 * cy - cpy) : cy;
            if (rel) { x2 += cx; y2 += cy; x += cx; y += cy; }
            cairo_curve_to(cr, x1, y1, x2, y2, x, y);
            cpx = x2; cpy = y2;
            cx = x; cy = y;
            drew = TRUE;
            prev_cmd = 'S';
        } else if (upper == 'Q') {
            double qx, qy, x, y;
            if (!svg_read_num(&p, &qx) || !svg_read_num(&p, &qy) ||
                !svg_read_num(&p, &x)  || !svg_read_num(&p, &y)) break;
            if (rel) { qx += cx; qy += cy; x += cx; y += cy; }
            double x1 = cx + (2.0 / 3.0) * (qx - cx);
            double y1 = cy + (2.0 / 3.0) * (qy - cy);
            double x2 = x  + (2.0 / 3.0) * (qx - x);
            double y2 = y  + (2.0 / 3.0) * (qy - y);
            cairo_curve_to(cr, x1, y1, x2, y2, x, y);
            cpx = qx; cpy = qy;
            cx = x; cy = y;
            drew = TRUE;
            prev_cmd = 'Q';
        } else if (upper == 'T') {
            double x, y;
            if (!svg_read_num(&p, &x) || !svg_read_num(&p, &y)) break;
            double qx = (prev_cmd == 'Q' || prev_cmd == 'T') ? (2.0 * cx - cpx) : cx;
            double qy = (prev_cmd == 'Q' || prev_cmd == 'T') ? (2.0 * cy - cpy) : cy;
            if (rel) { x += cx; y += cy; }
            double x1 = cx + (2.0 / 3.0) * (qx - cx);
            double y1 = cy + (2.0 / 3.0) * (qy - cy);
            double x2 = x  + (2.0 / 3.0) * (qx - x);
            double y2 = y  + (2.0 / 3.0) * (qy - y);
            cairo_curve_to(cr, x1, y1, x2, y2, x, y);
            cpx = qx; cpy = qy;
            cx = x; cy = y;
            drew = TRUE;
            prev_cmd = 'T';
        } else if (upper == 'A') {
            double rx, ry, rot, x, y;
            int large_arc, sweep;
            if (!svg_read_num(&p, &rx) || !svg_read_num(&p, &ry) ||
                !svg_read_num(&p, &rot) || !svg_read_flag(&p, &large_arc) ||
                !svg_read_flag(&p, &sweep) || !svg_read_num(&p, &x) ||
                !svg_read_num(&p, &y)) break;
            if (rel) { x += cx; y += cy; }
            rx = fabs(rx);
            ry = fabs(ry);
            if (rx < 1e-6 || ry < 1e-6 || (fabs(x - cx) < 1e-6 && fabs(y - cy) < 1e-6)) {
                cairo_line_to(cr, x, y);
            } else {
                double rad = rot * (CLAVIGER_PI / 180.0);
                double cos_r = cos(rad), sin_r = sin(rad);
                double dx2 = (cx - x) * 0.5, dy2 = (cy - y) * 0.5;
                double x1p = cos_r * dx2 + sin_r * dy2;
                double y1p = -sin_r * dx2 + cos_r * dy2;
                double lam = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
                if (lam > 1.0) {
                    double s = sqrt(lam);
                    rx *= s;
                    ry *= s;
                }
                double num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p;
                double den = rx * rx * y1p * y1p + ry * ry * x1p * x1p;
                double coef = den > 1e-12 ? sqrt(fmax(0.0, num / den)) : 0.0;
                if (large_arc == sweep) coef = -coef;
                double cxp = coef * (rx * y1p / ry);
                double cyp = coef * (-ry * x1p / rx);
                double mcx = cos_r * cxp - sin_r * cyp + (cx + x) * 0.5;
                double mcy = sin_r * cxp + cos_r * cyp + (cy + y) * 0.5;
                double ux = (x1p - cxp) / rx, uy = (y1p - cyp) / ry;
                double vx = (-x1p - cxp) / rx, vy = (-y1p - cyp) / ry;
                double theta1 = atan2(uy, ux);
                double dtheta = atan2(ux * vy - uy * vx, ux * vx + uy * vy);
                if (!sweep && dtheta > 0.0) dtheta -= 2.0 * CLAVIGER_PI;
                if (sweep && dtheta < 0.0) dtheta += 2.0 * CLAVIGER_PI;
                int segs = (int)ceil(fabs(dtheta) / (CLAVIGER_PI * 0.5));
                if (segs < 1) segs = 1;
                double delta = dtheta / (double)segs;
                double alpha = (4.0 / 3.0) * tan(delta * 0.25);
                for (int s = 0; s < segs; ++s) {
                    double t1 = theta1 + (double)s * delta;
                    double t2 = t1 + delta;
                    double ct1 = cos(t1), st1 = sin(t1);
                    double ct2 = cos(t2), st2 = sin(t2);
                    double p1x = ct1 - alpha * st1, p1y = st1 + alpha * ct1;
                    double p2x = ct2 + alpha * st2, p2y = st2 - alpha * ct2;
                    double ex1 = mcx + cos_r * (rx * p1x) - sin_r * (ry * p1y);
                    double ey1 = mcy + sin_r * (rx * p1x) + cos_r * (ry * p1y);
                    double ex2 = mcx + cos_r * (rx * p2x) - sin_r * (ry * p2y);
                    double ey2 = mcy + sin_r * (rx * p2x) + cos_r * (ry * p2y);
                    double ex  = mcx + cos_r * (rx * ct2) - sin_r * (ry * st2);
                    double ey  = mcy + sin_r * (rx * ct2) + cos_r * (ry * st2);
                    cairo_curve_to(cr, ex1, ey1, ex2, ey2, ex, ey);
                }
            }
            cx = x; cy = y;
            drew = TRUE;
            prev_cmd = 'A';
        } else {
            break;
        }
    }
    return drew;
}

static void draw_brand_badge(GtkDrawingArea *area, cairo_t *cr, int width, int height, gpointer user_data) {
    (void)area;
    const BrandBadgeData *bd = user_data;
    if (!bd || width <= 0 || height <= 0) return;

    double w = (double)width;
    double h = (double)height;
    double r = 6.0;
    if (r > w * 0.5) r = w * 0.5;
    if (r > h * 0.5) r = h * 0.5;

    double red   = (double)((bd->hex_rgb >> 16) & 0xFFu) / 255.0;
    double green = (double)((bd->hex_rgb >> 8)  & 0xFFu) / 255.0;
    double blue  = (double)(bd->hex_rgb         & 0xFFu) / 255.0;

    cairo_new_sub_path(cr);
    cairo_arc(cr, w - r, r, r, -CLAVIGER_PI * 0.5, 0.0);
    cairo_arc(cr, w - r, h - r, r, 0.0, CLAVIGER_PI * 0.5);
    cairo_arc(cr, r, h - r, r, CLAVIGER_PI * 0.5, CLAVIGER_PI);
    cairo_arc(cr, r, r, r, CLAVIGER_PI, CLAVIGER_PI * 1.5);
    cairo_close_path(cr);
    cairo_set_source_rgb(cr, red, green, blue);
    cairo_fill(cr);

    /* Pick high-contrast foreground for SVG glyph or monogram. */
    double lum = 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    double fg = lum > 0.62 ? 0.12 : 1.0;
    cairo_set_source_rgb(cr, fg, fg, fg);

    if (bd->svg_path && bd->svg_path[0] != '\0') {
        cairo_save(cr);
        double pad = w * 0.20;
        double scale = (w - 2.0 * pad) / 24.0;
        cairo_translate(cr, pad, (h - 24.0 * scale) * 0.5);
        cairo_scale(cr, scale, scale);
        cairo_set_fill_rule(cr, CAIRO_FILL_RULE_EVEN_ODD);
        if (draw_svg_path_cairo(cr, bd->svg_path)) {
            cairo_fill(cr);
            cairo_restore(cr);
            return;
        }
        cairo_restore(cr);
    }

    char mono[2] = { bd->initial ? bd->initial : '?', '\0' };
    cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, h * 0.52);
    cairo_text_extents_t ext;
    cairo_text_extents(cr, mono, &ext);
    double tx = (w - ext.width) * 0.5 - ext.x_bearing;
    double ty = (h - ext.height) * 0.5 - ext.y_bearing;
    cairo_move_to(cr, tx, ty);
    cairo_show_text(cr, mono);
}

static void append_vault_row(App *app, size_t index, const char *title) {
    char *uri = claviger_desktop_primary_uri(app->vault, index);
    ClavigerBrandIcon icon = claviger_brand_icon_resolve(uri, title);

    GtkWidget *row = gtk_list_box_row_new();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_set_margin_top(box, 6);
    gtk_widget_set_margin_bottom(box, 6);
    gtk_widget_set_margin_start(box, 6);
    gtk_widget_set_margin_end(box, 6);

    GtkWidget *badge = gtk_drawing_area_new();
    gtk_widget_set_size_request(badge, 28, 28);
    gtk_widget_set_valign(badge, GTK_ALIGN_CENTER);
    BrandBadgeData *bd = g_new0(BrandBadgeData, 1);
    bd->hex_rgb = icon.hex_rgb;
    bd->initial = icon.initial;
    bd->svg_path = icon.svg_path;
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(badge), draw_brand_badge, bd, g_free);
    gtk_box_append(GTK_BOX(box), badge);

    GtkWidget *text_col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
    gtk_widget_set_hexpand(text_col, TRUE);
    gtk_widget_set_valign(text_col, GTK_ALIGN_CENTER);
    gboolean is_first_row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(app->rows), 0) == NULL;
    GtkWidget *label = is_first_row ? a11y_label_presentation(title) : gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(label, "heading");
    gtk_box_append(GTK_BOX(text_col), label);
    if (uri && uri[0]) {
        GtkWidget *sub = gtk_label_new(uri);
        gtk_label_set_xalign(GTK_LABEL(sub), 0);
        gtk_label_set_ellipsize(GTK_LABEL(sub), PANGO_ELLIPSIZE_END);
        gtk_widget_add_css_class(sub, "dim-label");
        gtk_widget_add_css_class(sub, "caption");
        gtk_box_append(GTK_BOX(text_col), sub);
    }
    gtk_box_append(GTK_BOX(box), text_col);
    claviger_desktop_free(uri);

    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), box);
    g_object_set_data(G_OBJECT(row), "claviger-title-label", label);
    g_object_set_data(G_OBJECT(row), "vault-index", GSIZE_TO_POINTER(index + 1));
    if (is_first_row) {
        set_widget_a11y_id(row, "vault-first-item", title);
    }
    attach_row_interactions(app, row);
    gtk_list_box_append(GTK_LIST_BOX(app->rows), row);
}

static void populate(App *app) {
    clear_rows(app);
    if (!app->vault) return;
    const char *raw_query = gtk_editable_get_text(GTK_EDITABLE(app->search));
    char *query = g_utf8_casefold(raw_query, -1);
    size_t count = claviger_desktop_count(app->vault);
    guint choice = gtk_drop_down_get_selected(GTK_DROP_DOWN(app->filter));
    int type = (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(app->types));
    int filter = choice == GTK_INVALID_LIST_POSITION ? VAULT_FILTER_ALL : MIN(choice, VAULT_FILTER_FOLDER);
    size_t folder = choice >= VAULT_FILTER_FOLDER ? choice - VAULT_FILTER_FOLDER : SIZE_MAX;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    count = claviger_desktop_lifecycle_count(app->vault);
    int state = (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(app->states)) + VAULT_ACTIVE;
    gtk_widget_set_sensitive(app->filter, state == VAULT_ACTIVE);
    if (state != VAULT_ACTIVE) filter = VAULT_FILTER_ALL;
#endif
    gboolean used_omni_search = FALSE;
    if (raw_query && raw_query[0] != '\0'
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        && state == VAULT_ACTIVE
#endif
    ) {
        ClavigerDesktopSearch *hits = claviger_desktop_search(app->vault, raw_query);
        if (hits) {
            used_omni_search = TRUE;
            size_t hit_count = claviger_desktop_search_count(hits);
            for (size_t h = 0; h < hit_count; ++h) {
                size_t i = claviger_desktop_search_item(hits, h);
                if (i >= count) continue;
                if (!claviger_desktop_matches_filter(app->vault, i, filter, folder) ||
                    !claviger_desktop_matches_type(app->vault, i, type)) continue;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
                if (claviger_desktop_lifecycle_state(app->vault, i) != state) continue;
                char *value = claviger_desktop_lifecycle_title(app->vault, i);
#else
                char *value = claviger_desktop_title(app->vault, i);
#endif
                if (!value) continue;
                append_vault_row(app, i, value);
                claviger_desktop_free(value);
            }
            claviger_desktop_search_free(hits);
        }
    }
    if (!used_omni_search) {
        for (size_t i = 0; i < count; ++i) {
            if (!claviger_desktop_matches_filter(app->vault, i, filter, folder) ||
                !claviger_desktop_matches_type(app->vault, i, type)) continue;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
            if (claviger_desktop_lifecycle_state(app->vault, i) != state) continue;
            char *value = claviger_desktop_lifecycle_title(app->vault, i);
#else
            char *value = claviger_desktop_title(app->vault, i);
#endif
            if (!value) continue;
            char *name = g_utf8_casefold(value, -1);
            if (!query[0] || strstr(name, query)) append_vault_row(app, i, value);
            g_free(name);
            claviger_desktop_free(value);
        }
    }
    g_free(query);
    if (app->empty_import_box) {
        gboolean show_empty = app->vault != NULL
            && claviger_desktop_can_import(app->vault)
            && claviger_desktop_count(app->vault) == 0;
        gtk_widget_set_visible(app->empty_import_box, show_empty);
    }
    update_bulk_bar(app);
    describe(app);
}

static void login_worker(GTask *task, gpointer source, gpointer data, GCancellable *cancel) {
    (void)source;
    (void)cancel;
    Login *login = data;
    ClavigerDesktopVault *vault;
    if (login->local_mode) {
        if (login->local_create) {
            vault = claviger_desktop_create_local_vault(login->local_path, login->password,
                                                        login->keyfile_path, &login->status);
        } else {
            vault = claviger_desktop_open_local_vault(login->local_path, login->password,
                                                      login->keyfile_path, &login->status);
        }
    } else if (login->offline) {
        vault = desktop_cache_unlock(login->server, login->email, login->password, &login->status);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    } else if (login->anchor) {
        vault = claviger_desktop_open_fixture(login->server, login->email, login->password,
                                              login->otp, login->anchor, login->anchor_length,
                                              &login->status);
#endif
    } else {
        vault = claviger_desktop_open(login->server, login->email, login->password, login->otp, &login->status);
    }
    shred(login->password);
    shred(login->otp);
    login->password = NULL;
    login->otp = NULL;
    g_task_return_pointer(task, vault, (GDestroyNotify)claviger_desktop_close);
}

static void login_finished(GObject *source, GAsyncResult *result, gpointer data) {
    (void)source;
    App *app = data;
    GTask *task = G_TASK(result);
    Login *login = g_task_get_task_data(task);
    ClavigerDesktopVault *vault = g_task_propagate_pointer(task, NULL);
    if (login->generation != app->generation) {
        if (vault) claviger_desktop_close(vault);
        return;
    }
    app->pending = FALSE;
    gtk_widget_set_sensitive(app->submit, TRUE);
    gtk_widget_set_sensitive(app->unlock, TRUE);
    if (app->local_create) gtk_widget_set_sensitive(app->local_create, TRUE);
    if (app->local_open) gtk_widget_set_sensitive(app->local_open, TRUE);
    if (!vault) {
        const char *msg = login->status == CLAVIGER_CACHE_UNAVAILABLE ?
            "No offline vault is available for this server and email." :
            (login->local_mode && login->local_create) ? claviger_tr(CLAVIGER_STR_ERR_LOCAL_VAULT_CREATE_FAILED) :
            failure(login->status);
        gtk_label_set_text(GTK_LABEL(app->status), msg);
        return;
    }
    if (login->local_mode) {
        refresh_filters(app, vault);
        app->vault = vault;
        app->offline = FALSE;
        app->local_vault = TRUE;
        app->keep_cache = FALSE;
        gtk_label_set_text(GTK_LABEL(app->status), login->local_path ? login->local_path : "");
        visibility(app);
        populate(app);
        activity(app);
        gtk_widget_grab_focus(app->search);
        return;
    }
    gtk_editable_set_text(GTK_EDITABLE(app->server), login->server);
    gtk_editable_set_text(GTK_EDITABLE(app->email), login->email);
    refresh_filters(app, vault);
    app->vault = vault;
    app->offline = login->offline;
    app->keep_cache = login->remember;
    gboolean saved = !login->remember || desktop_cache_save(login->server, login->email, vault);
    gtk_label_set_text(GTK_LABEL(app->status), login->offline ? "Offline snapshot" :
        saved ? "" : "The vault opened, but its offline snapshot could not be saved.");
    visibility(app);
    populate(app);
    activity(app);
    gtk_widget_grab_focus(app->search);
}

typedef struct {
    ClavigerDesktopVault *current;
    guint generation;
    int status;
    int folder_op; /* 1=create, 2=rename, 3=delete */
    size_t folder_index;
    char *folder_name;
    char *folder_proof;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    int action;
    gboolean empty_trash;
    size_t emptied_count;
    gboolean bulk_move;
    char *bulk_ids_json;
    char *bulk_folder_id;
    char *bulk_result_json;
    size_t item;
    char *proof, *edit_value;
    int edit_field;
    gboolean created, attachment_saved;
#endif
} Sync;

static void free_sync(gpointer data) {
    Sync *sync = data;
    shred(sync->folder_name);
    shred(sync->folder_proof);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    shred(sync->proof);
    shred(sync->edit_value);
    g_free(sync->bulk_ids_json);
    g_free(sync->bulk_folder_id);
    if (sync->bulk_result_json) claviger_desktop_free(sync->bulk_result_json);
#endif
    claviger_desktop_close(sync->current);
    g_free(sync);
}

static void sync_worker(GTask *task, gpointer source, gpointer data, GCancellable *cancel) {
    (void)source;
    (void)cancel;
    Sync *sync = data;
    ClavigerDesktopVault *updated;
    if (sync->folder_op == 1) {
        updated = claviger_desktop_folder_create(sync->current, sync->folder_name, sync->folder_proof, &sync->status);
        shred(sync->folder_proof);
        shred(sync->folder_name);
        sync->folder_proof = NULL;
        sync->folder_name = NULL;
    } else if (sync->folder_op == 2) {
        updated = claviger_desktop_folder_rename(sync->current, sync->folder_index, sync->folder_name, sync->folder_proof, &sync->status);
        shred(sync->folder_proof);
        shred(sync->folder_name);
        sync->folder_proof = NULL;
        sync->folder_name = NULL;
    } else if (sync->folder_op == 3) {
        updated = claviger_desktop_folder_delete(sync->current, sync->folder_index, sync->folder_proof, &sync->status);
        shred(sync->folder_proof);
        sync->folder_proof = NULL;
    } else
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    if (sync->bulk_move) {
        updated = claviger_desktop_bulk_move_folder(
            sync->current, sync->bulk_ids_json, sync->bulk_folder_id,
            sync->proof, &sync->bulk_result_json, &sync->status);
        shred(sync->proof);
        sync->proof = NULL;
    } else if (sync->empty_trash) {
        updated = claviger_desktop_empty_trash(sync->current, sync->proof, &sync->emptied_count, &sync->status);
        shred(sync->proof);
        sync->proof = NULL;
    } else if (sync->edit_field) {
        updated = claviger_desktop_edit(sync->current, sync->item, sync->edit_field, sync->edit_value,
                                        sync->proof, &sync->status);
        shred(sync->proof);
        shred(sync->edit_value);
        sync->proof = NULL;
        sync->edit_value = NULL;
    } else if (sync->action) {
        updated = claviger_desktop_change_lifecycle(sync->current, sync->item, sync->action,
                                                     sync->proof, &sync->status);
        shred(sync->proof);
        sync->proof = NULL;
    } else
#endif
        updated = claviger_desktop_sync(sync->current, &sync->status);
    g_task_return_pointer(task, updated, (GDestroyNotify)claviger_desktop_close);
}

static void sync_finished(GObject *source, GAsyncResult *result, gpointer data) {
    (void)source;
    App *app = data;
    GTask *task = G_TASK(result);
    Sync *sync = g_task_get_task_data(task);
    ClavigerDesktopVault *updated = g_task_propagate_pointer(task, NULL);
    if (sync->generation != app->generation) {
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
        ++app->stale_syncs;
#endif
        claviger_desktop_close(updated);
        return;
    }
    app->pending = FALSE;
    gtk_widget_set_sensitive(app->sync, TRUE);
    if (!updated) {
        if (sync->status == 2) {
            lock(app);
            gtk_label_set_text(GTK_LABEL(app->status),
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
                sync->attachment_saved ? "Attachment change confirmed. Sign in again to refresh the vault." :
                sync->created ? "Item saved. Sign in again to refresh the vault." :
#endif
                "The vault session ended. Sign in again.");
        }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        else if (sync->action || sync->edit_field || sync->bulk_move) {
            const char *message = sync->bulk_move ? "Could not move selected items." : "Could not change the item.";
            switch (sync->status) {
                case 5: message = "Enter the master password to confirm this change."; break;
                case 1: message = sync->bulk_move ? "Select valid items and a valid folder." : "Enter a shorter title or note."; break;
                case LIFECYCLE_UNAVAILABLE:
                    message = sync->bulk_move ? "Bulk move is unavailable for these items or server." :
                              sync->edit_field ? "This item or server does not support editing." :
                                                 "This item or server does not support lifecycle changes.";
                    break;
                case LIFECYCLE_CONFLICT: message = "The item changed. Sync the vault before trying again."; break;
                case LIFECYCLE_UNCERTAIN: message = "The result is uncertain. Sync the vault before trying again."; break;
                case LIFECYCLE_SYNC_NEEDED:
                    message = sync->bulk_move ? "Items moved. Sync the vault to refresh this view." :
                              sync->edit_field ? "Item saved. Sync the vault to refresh this view." :
                                                 "Item moved. Sync the vault to refresh this view.";
                    break;
            }
            if (sync->status >= LIFECYCLE_CONFLICT) app->writes_need_sync = TRUE;
            describe(app);
            gtk_label_set_text(GTK_LABEL(app->status), message);
        }
#endif
        else {
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
            describe(app);
#endif
            gtk_label_set_text(GTK_LABEL(app->status),
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
                sync->attachment_saved ? "Attachment change confirmed. Sync the vault to refresh this view." :
                sync->created ? "Item saved. Sync the vault to refresh this view." :
#endif
                "Sync failed. Showing the previous vault.");
        }
        return;
    }
    refresh_filters(app, updated);
    claviger_desktop_close(app->vault);
    app->vault = updated;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    app->writes_need_sync = FALSE;
#endif
    gboolean saved = !app->keep_cache || desktop_cache_save(
        gtk_editable_get_text(GTK_EDITABLE(app->server)),
        gtk_editable_get_text(GTK_EDITABLE(app->email)), app->vault);
    populate(app);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    if (sync->bulk_move) {
        int moved = sync->bulk_result_json ? gtk_json_extract_int(sync->bulk_result_json, "moved_count") : 0;
        int skipped = sync->bulk_result_json ? gtk_json_extract_int(sync->bulk_result_json, "skipped_count") : 0;
        int failed = sync->bulk_result_json ? gtk_json_extract_int(sync->bulk_result_json, "failed_count") : 0;
        gboolean needs_sync = sync->bulk_result_json &&
            strstr(sync->bulk_result_json, "\"needs_sync\":true") != NULL;
        gboolean has_uncertain = sync->bulk_result_json &&
            strstr(sync->bulk_result_json, "\"edit_uncertain\"") != NULL;
        if (needs_sync || has_uncertain) {
            app->writes_need_sync = TRUE;
        }
        char *msg = (skipped == 0 && failed == 0)
            ? g_strdup_printf(claviger_bulk_tr(CLAVIGER_BSTR_BULK_MOVED_RESULT_FMT), moved)
            : g_strdup_printf(claviger_bulk_tr(CLAVIGER_BSTR_BULK_MOVED_PARTIAL_FMT), moved, skipped, failed);
        if (needs_sync || has_uncertain) {
            char *with_sync = g_strdup_printf("%s · Sync required.", msg);
            g_free(msg);
            msg = with_sync;
        }
        gtk_label_set_text(GTK_LABEL(app->status), msg);
        g_free(msg);
    } else if (sync->empty_trash) {
        char *msg = g_strdup_printf(claviger_tr(CLAVIGER_STR_TRASH_EMPTIED_FMT), (int)sync->emptied_count);
        gtk_label_set_text(GTK_LABEL(app->status), msg);
        g_free(msg);
    } else if (sync->attachment_saved)
        gtk_label_set_text(GTK_LABEL(app->status), saved ? "Attachment change confirmed." :
            "Attachment change confirmed. The offline snapshot could not be saved.");
    else if (sync->created || sync->edit_field)
        gtk_label_set_text(GTK_LABEL(app->status), saved ? "Item saved." :
            "Item saved. The offline snapshot could not be saved.");
    else if (sync->action)
        gtk_label_set_text(GTK_LABEL(app->status), saved ? "Item moved." :
            "Item moved. The offline snapshot could not be saved.");
    else
#endif
        gtk_label_set_text(GTK_LABEL(app->status), saved ? "Vault synced." :
            "Vault synced, but the offline snapshot could not be saved.");
}

static void start_sync(App *app, Sync *sync, const char *message) {
    sync->current = app->vault;
    claviger_desktop_retain(sync->current);
    sync->generation = app->generation;
    app->pending = TRUE;
    activity(app);
    gtk_widget_set_sensitive(app->sync, FALSE);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    gtk_widget_set_sensitive(app->change_state, FALSE);
    gtk_widget_set_sensitive(app->trash_item, FALSE);
    gtk_widget_set_sensitive(app->edit_panel, FALSE);
    gtk_widget_set_sensitive(app->attachment_actions, FALSE);
#endif
    gtk_label_set_text(GTK_LABEL(app->status), message);
    GTask *task = g_task_new(NULL, NULL, sync_finished, app);
    g_task_set_task_data(task, sync, free_sync);
    g_task_run_in_thread(task, sync_worker);
    g_object_unref(task);
}

static void begin_sync(GtkWidget *button, gpointer data) {
    (void)button;
    App *app = data;
    if (!app->vault || app->offline || app->pending || app->downloading || app->attachment_picker) return;
    start_sync(app, g_new0(Sync, 1), "Syncing vault…");
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static void begin_lifecycle(GtkWidget *button, gpointer data) {
    App *app = data;
    if (!app->vault || app->offline || app->pending || app->downloading ||
        app->attachment_picker || app->writes_need_sync) return;
    size_t item = selection(app);
    int state = claviger_desktop_lifecycle_state(app->vault, item);
    gboolean trash = button == app->trash_item;
    if (!state || (trash && state == VAULT_TRASHED) || !claviger_desktop_lifecycle_editable(app->vault, item)) return;
    char *proof = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    if (!*proof) {
        shred(proof);
        gtk_label_set_text(GTK_LABEL(app->status), "Enter the master password to confirm this change.");
        gtk_widget_grab_focus(app->proof);
        return;
    }
    Sync *sync = g_new0(Sync, 1);
    sync->item = item;
    sync->proof = proof;
    sync->action = trash ? ITEM_TRASH : state == VAULT_TRASHED ? ITEM_RESTORE :
                   state == VAULT_ARCHIVED ? ITEM_UNARCHIVE : ITEM_ARCHIVE;
    start_sync(app, sync, "Moving item…");
}

static guint selected_edit_kind(App *app) {
    for (guint index = 0; index < G_N_ELEMENTS(app->edit_kinds); ++index)
        if (gtk_check_button_get_active(GTK_CHECK_BUTTON(app->edit_kinds[index]))) return index;
    return GTK_INVALID_LIST_POSITION;
}

static void edit_kind_changed(GtkCheckButton *button, gpointer data) {
    if (!gtk_check_button_get_active(button)) return;
    App *app = data;
    guint kind = selected_edit_kind(app);
    gtk_text_buffer_set_text(edit_buffer(app), "", -1);
    gtk_editable_set_text(GTK_EDITABLE(app->edit_password), "");
    gtk_widget_set_visible(app->edit_scroll, kind < 2 || kind >= 6);
    gtk_widget_set_visible(app->edit_password, kind == 5);
    GtkStringList *names = GTK_STRING_LIST(gtk_drop_down_get_model(GTK_DROP_DOWN(app->edit_choice)));
    gtk_string_list_splice(names, 0, g_list_model_get_n_items(G_LIST_MODEL(names)), NULL);
    if (kind == 3) {
        gtk_string_list_append(names, "Choose a favorite change");
        gtk_string_list_append(names, "Add to favorites");
        gtk_string_list_append(names, "Remove from favorites");
    } else if (kind == 4) {
        gtk_string_list_append(names, "Choose a destination folder");
        gtk_string_list_append(names, "Remove from folder");
        for (size_t index = 0, count = claviger_desktop_folder_count(app->vault); index < count; ++index) {
            char *name = claviger_desktop_folder_name(app->vault, index);
            gtk_string_list_append(names, name ? name : "Unavailable folder");
            claviger_desktop_free(name);
        }
    }
    gtk_drop_down_set_selected(GTK_DROP_DOWN(app->edit_choice),
                               kind == 3 || kind == 4 ? 0 : GTK_INVALID_LIST_POSITION);
    gtk_widget_set_visible(app->edit_choice, kind == 3 || kind == 4);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->edit_choice), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   kind == 3 ? "Favorite change" : "Destination folder", -1);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->edit_text), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   kind == 0 ? "New title" : "Replacement notes", -1);
}

static void begin_edit(GtkWidget *button, gpointer data) {
    (void)button;
    App *app = data;
    if (!app->vault || app->offline || app->pending || app->downloading ||
        app->attachment_picker || app->writes_need_sync) return;
    size_t item = selection(app);
    if (!claviger_desktop_editable(app->vault, item)) return;
    guint kind = selected_edit_kind(app);
    if (kind >= G_N_ELEMENTS(app->edit_kinds)) return;
    int field = kind == 0 ? ITEM_EDIT_NAME :
                kind == 6 ? ITEM_EDIT_USERNAME :
                kind == 7 ? ITEM_EDIT_WEBSITE :
                kind == 8 ? ITEM_EDIT_TOTP :
                kind == 9 ? ITEM_EDIT_SSH_PUBLIC_KEY : ITEM_EDIT_NOTES;
    char *value;
    if (kind == 5) {
        if (!claviger_desktop_password_editable(app->vault, item)) return;
        field = ITEM_EDIT_PASSWORD;
        value = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->edit_password)));
    } else if (kind == 3 || kind == 4) {
        guint choice = gtk_drop_down_get_selected(GTK_DROP_DOWN(app->edit_choice));
        if (choice == 0 || choice == GTK_INVALID_LIST_POSITION) {
            gtk_label_set_text(GTK_LABEL(app->status), kind == 3 ?
                "Choose a favorite change." : "Choose a destination folder or remove the current folder.");
            gtk_widget_grab_focus(app->edit_choice);
            return;
        }
        field = kind == 3 ? ITEM_EDIT_FAVORITE : ITEM_EDIT_FOLDER;
        if (kind == 3) value = g_strdup(choice == 1 ? "true" : "false");
        else value = choice == 1 ? g_strdup("") : g_strdup_printf("%u", choice - 2);
    } else {
        GtkTextIter first, last;
        gtk_text_buffer_get_bounds(edit_buffer(app), &first, &last);
        value = kind == 2 ? g_strdup("") : gtk_text_buffer_get_text(edit_buffer(app), &first, &last, FALSE);
    }
    if (kind == 0 || kind >= 6) g_strstrip(value);
    if (kind == 5 && (!value[0] || strlen(value) > 4096)) {
        shred(value);
        gtk_label_set_text(GTK_LABEL(app->status), "Enter a new password of at most 4096 UTF-8 bytes.");
        gtk_widget_grab_focus(app->edit_password);
        return;
    }
    if ((kind == 0 && (!value[0] || strlen(value) > 256 || strpbrk(value, "\r\n"))) ||
        (kind == 1 && (!value[0] || strlen(value) > 8192))) {
        shred(value);
        gtk_label_set_text(GTK_LABEL(app->status), kind == 0 ? "Enter a title on one line." :
            "Enter replacement notes, or select Clear notes.");
        return;
    }
    char *proof = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    if (!proof[0]) {
        shred(proof);
        shred(value);
        gtk_label_set_text(GTK_LABEL(app->status), "Enter the master password to confirm this change.");
        gtk_widget_grab_focus(app->proof);
        return;
    }
    Sync *sync = g_new0(Sync, 1);
    sync->item = item;
    sync->proof = proof;
    sync->edit_value = value;
    sync->edit_field = field;
    gtk_editable_set_text(GTK_EDITABLE(app->edit_password), "");
    start_sync(app, sync, "Saving item…");
}

#endif

static void list_scope_changed(GObject *source, GParamSpec *property, gpointer data) {
    (void)source;
    (void)property;
    App *app = data;
    populate(app);
    reset_autolock_timer(app);
}

static void begin_sign_in(GtkWidget *button, gpointer data) {
    App *app = data;
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active && button == app->submit) {
        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_VAULT, .variant = CLAVIGER_FX_POPULATED};
        apply_fixture_route(app, &req);
        return;
    }
#endif
    if (app->pending || app->vault) return;
    Login *login = g_new0(Login, 1);
    login->server = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->server)));
    login->email = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->email)));
    login->password = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->password)));
    login->otp = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->otp)));
    login->generation = app->generation;
    login->offline = button == app->unlock;
    login->remember = !login->offline && gtk_check_button_get_active(GTK_CHECK_BUTTON(app->remember));
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    if (app->fixture) {
        login->anchor_length = app->fixture->length;
        login->anchor = g_memdup2(app->fixture->certificate, login->anchor_length);
    }
#endif
    gtk_editable_set_text(GTK_EDITABLE(app->password), "");
    gtk_editable_set_text(GTK_EDITABLE(app->otp), "");
    gtk_label_set_text(GTK_LABEL(app->status), "Opening vault…");
    gtk_widget_set_sensitive(app->submit, FALSE);
    gtk_widget_set_sensitive(app->unlock, FALSE);
    if (app->local_create) gtk_widget_set_sensitive(app->local_create, FALSE);
    if (app->local_open) gtk_widget_set_sensitive(app->local_open, FALSE);
    app->pending = TRUE;
    GTask *task = g_task_new(NULL, NULL, login_finished, app);
    g_task_set_task_data(task, login, free_login);
    g_task_run_in_thread(task, login_worker);
    g_object_unref(task);
}

typedef struct {
    App *app;
    GtkWidget *window;
    GtkWidget *path_entry;
    GtkWidget *keyfile_entry;
    GtkWidget *password_entry;
    GtkWidget *confirm_entry;
    GtkWidget *error_label;
    GtkFileChooserNative *chooser;
    GtkWidget *chooser_target;
    gboolean create_mode;
} LocalVaultDialog;

static void free_local_dialog(gpointer data) {
    LocalVaultDialog *dlg = data;
    if (dlg->chooser) {
        gtk_native_dialog_destroy(GTK_NATIVE_DIALOG(dlg->chooser));
        g_clear_object(&dlg->chooser);
    }
    if (dlg->app && dlg->app->local_dialog == dlg->window) {
        dlg->app->local_dialog = NULL;
    }
    g_free(dlg);
}

static gboolean close_local_dialog_requested(GtkWindow *window, gpointer data) {
    (void)window;
    LocalVaultDialog *dlg = data;
    if (dlg->password_entry) gtk_editable_set_text(GTK_EDITABLE(dlg->password_entry), "");
    if (dlg->confirm_entry) gtk_editable_set_text(GTK_EDITABLE(dlg->confirm_entry), "");
    return FALSE;
}

G_GNUC_BEGIN_IGNORE_DEPRECATIONS
static void on_local_file_chosen(GtkNativeDialog *native, int response, gpointer data) {
    LocalVaultDialog *dlg = data;
    if (response == GTK_RESPONSE_ACCEPT && dlg->chooser_target) {
        GFile *file = gtk_file_chooser_get_file(GTK_FILE_CHOOSER(native));
        if (file) {
            char *path = g_file_get_path(file);
            if (path) {
                gtk_editable_set_text(GTK_EDITABLE(dlg->chooser_target), path);
                g_free(path);
            }
            g_object_unref(file);
        }
    }
    gtk_native_dialog_destroy(native);
    g_clear_object(&dlg->chooser);
    dlg->chooser_target = NULL;
}

static void browse_local_vault_path(GtkWidget *btn, gpointer data) {
    (void)btn;
    LocalVaultDialog *dlg = data;
    if (dlg->chooser) return;
    dlg->chooser_target = dlg->path_entry;
    dlg->chooser = gtk_file_chooser_native_new(
        claviger_tr(dlg->create_mode ? CLAVIGER_STR_CREATE_LOCAL_VAULT : CLAVIGER_STR_OPEN_LOCAL_VAULT),
        GTK_WINDOW(dlg->window),
        dlg->create_mode ? GTK_FILE_CHOOSER_ACTION_SAVE : GTK_FILE_CHOOSER_ACTION_OPEN,
        claviger_tr(dlg->create_mode ? CLAVIGER_STR_SAVE : CLAVIGER_STR_OPEN_LOCAL_VAULT),
        claviger_tr(CLAVIGER_STR_CANCEL));
    gtk_native_dialog_set_modal(GTK_NATIVE_DIALOG(dlg->chooser), TRUE);
    if (dlg->create_mode) {
        gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(dlg->chooser), "Personal.claviger");
    }
    g_signal_connect(dlg->chooser, "response", G_CALLBACK(on_local_file_chosen), dlg);
    gtk_native_dialog_show(GTK_NATIVE_DIALOG(dlg->chooser));
}

static void browse_local_keyfile_path(GtkWidget *btn, gpointer data) {
    (void)btn;
    LocalVaultDialog *dlg = data;
    if (dlg->chooser) return;
    dlg->chooser_target = dlg->keyfile_entry;
    dlg->chooser = gtk_file_chooser_native_new(
        claviger_tr(CLAVIGER_STR_KEYFILE_OPTIONAL_LABEL),
        GTK_WINDOW(dlg->window),
        GTK_FILE_CHOOSER_ACTION_OPEN,
        claviger_tr(CLAVIGER_STR_BROWSE),
        claviger_tr(CLAVIGER_STR_CANCEL));
    gtk_native_dialog_set_modal(GTK_NATIVE_DIALOG(dlg->chooser), TRUE);
    g_signal_connect(dlg->chooser, "response", G_CALLBACK(on_local_file_chosen), dlg);
    gtk_native_dialog_show(GTK_NATIVE_DIALOG(dlg->chooser));
}
G_GNUC_END_IGNORE_DEPRECATIONS

static void cancel_local_dialog(GtkWidget *btn, gpointer data) {
    (void)btn;
    LocalVaultDialog *dlg = data;
    gtk_window_destroy(GTK_WINDOW(dlg->window));
}

static void submit_local_dialog(GtkWidget *btn, gpointer data) {
    (void)btn;
    LocalVaultDialog *dlg = data;
    App *app = dlg->app;
    if (app->pending || app->vault) return;
    const char *raw_path = gtk_editable_get_text(GTK_EDITABLE(dlg->path_entry));
    const char *raw_kf = gtk_editable_get_text(GTK_EDITABLE(dlg->keyfile_entry));
    const char *pw = gtk_editable_get_text(GTK_EDITABLE(dlg->password_entry));
    if (!raw_path || !raw_path[0]) {
        gtk_label_set_text(GTK_LABEL(dlg->error_label), claviger_tr(CLAVIGER_STR_ERR_LOCAL_VAULT_PATH_REQUIRED));
        return;
    }
    if (!pw || !pw[0]) {
        gtk_label_set_text(GTK_LABEL(dlg->error_label), claviger_tr(CLAVIGER_STR_ERR_PASSWORD_REQUIRED));
        return;
    }
    if (dlg->create_mode) {
        const char *confirm = gtk_editable_get_text(GTK_EDITABLE(dlg->confirm_entry));
        if (!confirm || strcmp(pw, confirm) != 0) {
            gtk_label_set_text(GTK_LABEL(dlg->error_label), claviger_tr(CLAVIGER_STR_ERR_PASSWORD_MISMATCH));
            return;
        }
    }
    char *normalized_path = NULL;
    if (dlg->create_mode) {
        size_t len = strlen(raw_path);
        const char *ext = ".claviger";
        size_t ext_len = strlen(ext);
        if (len >= ext_len && g_ascii_strcasecmp(raw_path + len - ext_len, ext) == 0) {
            normalized_path = g_strdup(raw_path);
        } else {
            normalized_path = g_strconcat(raw_path, ext, NULL);
        }
    } else {
        normalized_path = g_strdup(raw_path);
    }
    Login *login = g_new0(Login, 1);
    login->local_mode = TRUE;
    login->local_create = dlg->create_mode;
    login->local_path = normalized_path;
    login->keyfile_path = (raw_kf && raw_kf[0]) ? g_strdup(raw_kf) : NULL;
    login->password = g_strdup(pw);
    login->generation = app->generation;

    gtk_editable_set_text(GTK_EDITABLE(dlg->password_entry), "");
    if (dlg->confirm_entry) gtk_editable_set_text(GTK_EDITABLE(dlg->confirm_entry), "");
    gtk_window_destroy(GTK_WINDOW(dlg->window));

    gtk_label_set_text(GTK_LABEL(app->status), "Opening vault…");
    gtk_widget_set_sensitive(app->submit, FALSE);
    gtk_widget_set_sensitive(app->unlock, FALSE);
    if (app->local_create) gtk_widget_set_sensitive(app->local_create, FALSE);
    if (app->local_open) gtk_widget_set_sensitive(app->local_open, FALSE);
    app->pending = TRUE;
    GTask *task = g_task_new(NULL, NULL, login_finished, app);
    g_task_set_task_data(task, login, free_login);
    g_task_run_in_thread(task, login_worker);
    g_object_unref(task);
}

static void show_local_vault_dialog(App *app, gboolean create_mode) {
    if (app->pending || app->vault || app->local_dialog) return;
    LocalVaultDialog *dlg = g_new0(LocalVaultDialog, 1);
    dlg->app = app;
    dlg->create_mode = create_mode;
    dlg->window = gtk_window_new();
    app->local_dialog = dlg->window;
    gtk_window_set_transient_for(GTK_WINDOW(dlg->window), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(dlg->window), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(dlg->window), 460, -1);
    gtk_window_set_title(GTK_WINDOW(dlg->window),
        claviger_tr(create_mode ? CLAVIGER_STR_CREATE_LOCAL_VAULT : CLAVIGER_STR_OPEN_LOCAL_VAULT));
    g_signal_connect(dlg->window, "close-request", G_CALLBACK(close_local_dialog_requested), dlg);
    g_object_set_data_full(G_OBJECT(dlg->window), "local-vault-dialog", dlg, free_local_dialog);

    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(body, 18);
    gtk_widget_set_margin_end(body, 18);
    gtk_widget_set_margin_top(body, 16);
    gtk_widget_set_margin_bottom(body, 16);
    gtk_window_set_child(GTK_WINDOW(dlg->window), body);

    GtkWidget *path_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    dlg->path_entry = gtk_entry_new();
    gtk_widget_set_hexpand(dlg->path_entry, TRUE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(dlg->path_entry), claviger_tr(CLAVIGER_STR_VAULT_FILE_LABEL));
    gtk_box_append(GTK_BOX(path_row), dlg->path_entry);
    GtkWidget *browse_vault = gtk_button_new_with_label(claviger_tr(CLAVIGER_STR_BROWSE));
    g_signal_connect(browse_vault, "clicked", G_CALLBACK(browse_local_vault_path), dlg);
    gtk_box_append(GTK_BOX(path_row), browse_vault);
    gtk_box_append(GTK_BOX(body), path_row);

    GtkWidget *kf_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    dlg->keyfile_entry = gtk_entry_new();
    gtk_widget_set_hexpand(dlg->keyfile_entry, TRUE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(dlg->keyfile_entry), claviger_tr(CLAVIGER_STR_KEYFILE_OPTIONAL_LABEL));
    gtk_box_append(GTK_BOX(kf_row), dlg->keyfile_entry);
    GtkWidget *browse_kf = gtk_button_new_with_label(claviger_tr(CLAVIGER_STR_BROWSE));
    g_signal_connect(browse_kf, "clicked", G_CALLBACK(browse_local_keyfile_path), dlg);
    gtk_box_append(GTK_BOX(kf_row), browse_kf);
    gtk_box_append(GTK_BOX(body), kf_row);

    dlg->password_entry = gtk_password_entry_new();
    g_object_set(dlg->password_entry, "placeholder-text", claviger_tr(CLAVIGER_STR_PASSWORD_LABEL), NULL);
    gtk_box_append(GTK_BOX(body), dlg->password_entry);

    if (create_mode) {
        dlg->confirm_entry = gtk_password_entry_new();
        g_object_set(dlg->confirm_entry, "placeholder-text", claviger_tr(CLAVIGER_STR_CONFIRM_PASSWORD_LABEL), NULL);
        gtk_box_append(GTK_BOX(body), dlg->confirm_entry);
    }

    dlg->error_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(dlg->error_label), 0);
    gtk_box_append(GTK_BOX(body), dlg->error_label);

    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(actions, GTK_ALIGN_END);
    GtkWidget *cancel_btn = gtk_button_new_with_label(claviger_tr(CLAVIGER_STR_CANCEL));
    g_signal_connect(cancel_btn, "clicked", G_CALLBACK(cancel_local_dialog), dlg);
    gtk_box_append(GTK_BOX(actions), cancel_btn);
    GtkWidget *ok_btn = gtk_button_new_with_label(
        claviger_tr(create_mode ? CLAVIGER_STR_CREATE : CLAVIGER_STR_OPEN_LOCAL_VAULT));
    gtk_widget_add_css_class(ok_btn, "suggested-action");
    g_signal_connect(ok_btn, "clicked", G_CALLBACK(submit_local_dialog), dlg);
    gtk_box_append(GTK_BOX(actions), ok_btn);
    gtk_box_append(GTK_BOX(body), actions);

    gtk_window_present(GTK_WINDOW(dlg->window));
}

static void begin_create_local_vault(GtkWidget *button, gpointer data) {
    (void)button;
    show_local_vault_dialog((App *)data, TRUE);
}

static void begin_open_local_vault(GtkWidget *button, gpointer data) {
    (void)button;
    show_local_vault_dialog((App *)data, FALSE);
}

static int gtk_json_extract_int(const char *json, const char *key) {
    if (!json || !key) return 0;
    char pattern[64];
    int n = g_snprintf(pattern, sizeof(pattern), "\"%s\":", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return 0;
    const char *p = strstr(json, pattern);
    if (!p) return 0;
    p += (size_t)n;
    while (*p == ' ' || *p == '\t') ++p;
    return (int)g_ascii_strtoll(p, NULL, 10);
}

static void gtk_json_extract_str(const char *json, const char *key, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!json || !key) return;
    char pattern[64];
    int n = g_snprintf(pattern, sizeof(pattern), "\"%s\":\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return;
    const char *p = strstr(json, pattern);
    if (!p) return;
    p += (size_t)n;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) ++p;
        out[i++] = *p++;
    }
    out[i] = '\0';
}

static void gtk_json_append_escaped(GString *gs, const char *s) {
    g_string_append_c(gs, '"');
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; ++p) {
        unsigned char c = *p;
        if (c == '"') g_string_append(gs, "\\\"");
        else if (c == '\\') g_string_append(gs, "\\\\");
        else if (c == '\b') g_string_append(gs, "\\b");
        else if (c == '\f') g_string_append(gs, "\\f");
        else if (c == '\n') g_string_append(gs, "\\n");
        else if (c == '\r') g_string_append(gs, "\\r");
        else if (c == '\t') g_string_append(gs, "\\t");
        else if (c < 0x20) g_string_append_printf(gs, "\\u%04x", (unsigned int)c);
        else g_string_append_c(gs, (char)c);
    }
    g_string_append_c(gs, '"');
}

static void gtk_json_parse_obj_str(const char *obj_start, const char *obj_end, const char *key, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!obj_start || !obj_end || obj_end <= obj_start || !key) return;
    char pattern[64];
    int n = g_snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return;
    const char *p = obj_start;
    while (p < obj_end) {
        const char *hit = strstr(p, pattern);
        if (!hit || hit >= obj_end) return;
        const char *q = hit + (size_t)n;
        while (q < obj_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) ++q;
        if (q < obj_end && *q == ':') {
            ++q;
            while (q < obj_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) ++q;
            if (q < obj_end && *q == '"') {
                ++q;
                size_t i = 0;
                while (q < obj_end && *q != '"' && i + 1 < cap) {
                    if (*q == '\\' && q + 1 < obj_end) {
                        ++q;
                        switch (*q) {
                            case '"': out[i++] = '"'; break;
                            case '\\': out[i++] = '\\'; break;
                            case '/': out[i++] = '/'; break;
                            case 'n': out[i++] = '\n'; break;
                            case 'r': out[i++] = '\r'; break;
                            case 't': out[i++] = '\t'; break;
                            default: out[i++] = *q; break;
                        }
                        ++q;
                    } else {
                        out[i++] = *q++;
                    }
                }
                out[i] = '\0';
                return;
            }
            return;
        }
        p = hit + (size_t)n;
    }
}

static int gtk_json_parse_obj_int(const char *obj_start, const char *obj_end, const char *key) {
    if (!obj_start || !obj_end || obj_end <= obj_start || !key) return 0;
    char pattern[64];
    int n = g_snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return 0;
    const char *p = obj_start;
    while (p < obj_end) {
        const char *hit = strstr(p, pattern);
        if (!hit || hit >= obj_end) return 0;
        const char *q = hit + (size_t)n;
        while (q < obj_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) ++q;
        if (q < obj_end && *q == ':') {
            ++q;
            while (q < obj_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) ++q;
            if (q < obj_end && (*q == '-' || g_ascii_isdigit(*q))) {
                return (int)g_ascii_strtoll(q, NULL, 10);
            }
            return 0;
        }
        p = hit + (size_t)n;
    }
    return 0;
}

static char **gtk_json_extract_warnings(const char *json, size_t *out_shown, size_t *out_total, size_t max_shown) {
    if (out_shown) *out_shown = 0;
    if (out_total) *out_total = 0;
    if (!json) return NULL;
    const char *key = strstr(json, "\"warnings\"");
    if (!key) return NULL;
    const char *p = key + strlen("\"warnings\"");
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    if (*p != ':') return NULL;
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    if (*p != '[') return NULL;
    ++p;

    GPtrArray *lines = g_ptr_array_new_with_free_func(g_free);
    size_t total = 0;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',') ++p;
        if (*p == ']' || *p == '\0') break;
        if (*p != '{') {
            ++p;
            continue;
        }
        const char *obj_start = p;
        int depth = 0;
        gboolean in_str = FALSE;
        gboolean escaped = FALSE;
        while (*p) {
            char c = *p++;
            if (in_str) {
                if (escaped) escaped = FALSE;
                else if (c == '\\') escaped = TRUE;
                else if (c == '"') in_str = FALSE;
            } else {
                if (c == '"') in_str = TRUE;
                else if (c == '{') ++depth;
                else if (c == '}') {
                    --depth;
                    if (depth == 0) break;
                }
            }
        }
        const char *obj_end = p;
        if (depth != 0) break;
        int line_no = gtk_json_parse_obj_int(obj_start, obj_end, "line");
        char code[128];
        char message[512];
        gtk_json_parse_obj_str(obj_start, obj_end, "code", code, sizeof(code));
        gtk_json_parse_obj_str(obj_start, obj_end, "message", message, sizeof(message));
        if (!code[0] && !message[0]) continue;
        ++total;
        if (lines->len < max_shown) {
            const char *body = message[0] ? message : code;
            char *formatted = line_no > 0
                ? g_strdup_printf("#%d \xc2\xb7 %s", line_no, body)
                : g_strdup(body);
            g_ptr_array_add(lines, formatted);
        }
    }
    if (out_total) *out_total = total;
    if (out_shown) *out_shown = lines->len;
    if (lines->len == 0) {
        g_ptr_array_unref(lines);
        return NULL;
    }
    g_ptr_array_add(lines, NULL);
    return (char **)g_ptr_array_free(lines, FALSE);
}

typedef struct {
    App *app;
    guint generation;
    int status;
    int skip_duplicates;
    char *file_path;
    char *preview_json;
    char *summary_json;
    ClavigerDesktopVault *current;
    ClavigerDesktopVault *updated;
} GtkImportJob;

static void free_gtk_import_job(GtkImportJob *job) {
    if (!job) return;
    shred(job->file_path);
    if (job->preview_json) claviger_desktop_free(job->preview_json);
    if (job->summary_json) claviger_desktop_free(job->summary_json);
    if (job->current) claviger_desktop_close(job->current);
    if (job->updated) claviger_desktop_close(job->updated);
    g_free(job);
}

typedef struct {
    App *app;
    GtkWidget *window;
    GtkWidget *skip_check;
    char *file_path;
    guint generation;
} GtkImportDialog;

static void on_import_dialog_destroy(GtkWidget *w, gpointer data) {
    (void)w;
    GtkImportDialog *dlg = data;
    if (dlg->app->import_dialog == dlg->window) {
        dlg->app->import_dialog = NULL;
    }
    shred(dlg->file_path);
    g_free(dlg);
}

static gboolean finish_gtk_import_commit(gpointer data) {
    GtkImportJob *job = data;
    App *app = job->app;
    if (job->generation != app->generation || !app->vault) {
        free_gtk_import_job(job);
        return G_SOURCE_REMOVE;
    }
    app->pending = FALSE;
    if (job->status == 0 && job->updated) {
        refresh_filters(app, job->updated);
        claviger_desktop_close(app->vault);
        app->vault = job->updated;
        job->updated = NULL;
        populate(app);
        visibility(app);
        if (job->summary_json) {
            int imported = gtk_json_extract_int(job->summary_json, "importedCount");
            int folders = gtk_json_extract_int(job->summary_json, "foldersAdded");
            int skipped = gtk_json_extract_int(job->summary_json, "duplicatesSkipped");
            char *msg = g_strdup_printf(claviger_tr(CLAVIGER_STR_IMPORT_DONE_FMT), imported, folders, skipped);
            gtk_label_set_text(GTK_LABEL(app->status), msg);
            g_free(msg);
        } else {
            gtk_label_set_text(GTK_LABEL(app->status), claviger_tr(CLAVIGER_STR_IMPORT_COMPLETE));
        }
    } else {
        visibility(app);
        gtk_label_set_text(GTK_LABEL(app->status), claviger_bulk_tr(CLAVIGER_BSTR_IMPORT_ERROR_UNSUPPORTED));
    }
    free_gtk_import_job(job);
    return G_SOURCE_REMOVE;
}

static gpointer gtk_import_commit_thread(gpointer data) {
    GtkImportJob *job = data;
    job->updated = claviger_desktop_import_commit(
        job->current,
        job->file_path,
        "auto",
        job->skip_duplicates,
        &job->summary_json,
        &job->status
    );
    g_idle_add(finish_gtk_import_commit, job);
    return NULL;
}

static void on_import_dialog_cancel(GtkWidget *btn, gpointer data) {
    (void)btn;
    GtkImportDialog *dlg = data;
    gtk_window_destroy(GTK_WINDOW(dlg->window));
}

static void on_import_dialog_confirm(GtkWidget *btn, gpointer data) {
    (void)btn;
    GtkImportDialog *dlg = data;
    App *app = dlg->app;
    if (!app->vault || app->pending || dlg->generation != app->generation) {
        gtk_window_destroy(GTK_WINDOW(dlg->window));
        return;
    }
    GtkImportJob *job = g_new0(GtkImportJob, 1);
    claviger_desktop_retain(app->vault);
    job->app = app;
    job->generation = app->generation;
    job->file_path = g_strdup(dlg->file_path);
    job->skip_duplicates = gtk_check_button_get_active(GTK_CHECK_BUTTON(dlg->skip_check)) ? 1 : 0;
    job->current = app->vault;
    gtk_window_destroy(GTK_WINDOW(dlg->window));

    app->pending = TRUE;
    visibility(app);
    gtk_label_set_text(GTK_LABEL(app->status), claviger_tr(CLAVIGER_STR_IMPORT_IN_PROGRESS));
    GThread *thread = g_thread_new("claviger-import-commit", gtk_import_commit_thread, job);
    if (thread) {
        g_thread_unref(thread);
    } else {
        free_gtk_import_job(job);
        app->pending = FALSE;
        visibility(app);
        gtk_label_set_text(GTK_LABEL(app->status), claviger_bulk_tr(CLAVIGER_BSTR_IMPORT_ERROR_UNSUPPORTED));
    }
}

static gboolean finish_gtk_import_preview(gpointer data) {
    GtkImportJob *job = data;
    App *app = job->app;
    if (job->generation != app->generation || !app->vault) {
        free_gtk_import_job(job);
        return G_SOURCE_REMOVE;
    }
    app->pending = FALSE;
    visibility(app);
    if (job->status != 0 || !job->preview_json) {
        gtk_label_set_text(GTK_LABEL(app->status), claviger_bulk_tr(CLAVIGER_BSTR_IMPORT_ERROR_UNSUPPORTED));
        free_gtk_import_job(job);
        return G_SOURCE_REMOVE;
    }

    char fmt_buf[64];
    gtk_json_extract_str(job->preview_json, "format", fmt_buf, sizeof(fmt_buf));
    int total = gtk_json_extract_int(job->preview_json, "total");
    int logins = gtk_json_extract_int(job->preview_json, "login");
    int notes = gtk_json_extract_int(job->preview_json, "note");
    int cards = gtk_json_extract_int(job->preview_json, "card");
    int identities = gtk_json_extract_int(job->preview_json, "identity");
    int ssh_keys = gtk_json_extract_int(job->preview_json, "sshKey");
    int folders = gtk_json_extract_int(job->preview_json, "folderCount");
    int duplicates = gtk_json_extract_int(job->preview_json, "duplicateCount");
    int skipped = gtk_json_extract_int(job->preview_json, "skippedCount");

    GtkImportDialog *dlg = g_new0(GtkImportDialog, 1);
    dlg->app = app;
    dlg->generation = app->generation;
    dlg->file_path = g_strdup(job->file_path);

    dlg->window = gtk_window_new();
    app->import_dialog = dlg->window;
    gtk_window_set_title(GTK_WINDOW(dlg->window), claviger_tr(CLAVIGER_STR_IMPORT_PREVIEW_TITLE));
    gtk_window_set_transient_for(GTK_WINDOW(dlg->window), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(dlg->window), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(dlg->window), 440, -1);
    g_signal_connect(dlg->window, "destroy", G_CALLBACK(on_import_dialog_destroy), dlg);

    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(body, 16);
    gtk_widget_set_margin_bottom(body, 16);
    gtk_widget_set_margin_start(body, 16);
    gtk_widget_set_margin_end(body, 16);
    gtk_window_set_child(GTK_WINDOW(dlg->window), body);

    char *summary = g_strdup_printf(
        "Format: %s\nTotal: %d (Logins: %d, Notes: %d, Cards: %d, Identities: %d, SSH: %d)\nFolders: %d  ·  Duplicates: %d  ·  Skipped: %d",
        fmt_buf[0] ? fmt_buf : "auto",
        total, logins, notes, cards, identities, ssh_keys,
        folders, duplicates, skipped
    );
    GtkWidget *summary_lbl = gtk_label_new(summary);
    g_free(summary);
    gtk_label_set_wrap(GTK_LABEL(summary_lbl), TRUE);
    gtk_label_set_xalign(GTK_LABEL(summary_lbl), 0);
    gtk_box_append(GTK_BOX(body), summary_lbl);

    size_t warn_shown = 0;
    size_t warn_total = 0;
    char **warnings = gtk_json_extract_warnings(job->preview_json, &warn_shown, &warn_total, 100);
    if (warn_total > 0 && warnings) {
        char *exp_title = g_strdup_printf(claviger_bulk_tr(CLAVIGER_BSTR_IMPORT_WARNINGS_COUNT_FMT), (int)warn_total);
        GtkWidget *exp = gtk_expander_new(exp_title);
        g_free(exp_title);
        set_widget_a11y_id(exp, "import-warnings-expander", "Import warnings");
        GtkWidget *warn_scroll = gtk_scrolled_window_new();
        gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(warn_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
        gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(warn_scroll), 80);
        gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(warn_scroll), 160);
        gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(warn_scroll), TRUE);
        GtkWidget *warn_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
        gtk_widget_set_margin_top(warn_box, 4);
        gtk_widget_set_margin_bottom(warn_box, 4);
        for (size_t wi = 0; wi < warn_shown; ++wi) {
            GtkWidget *wl = gtk_label_new(warnings[wi]);
            gtk_label_set_wrap(GTK_LABEL(wl), TRUE);
            gtk_label_set_wrap_mode(GTK_LABEL(wl), PANGO_WRAP_WORD_CHAR);
            gtk_label_set_xalign(GTK_LABEL(wl), 0);
            gtk_widget_add_css_class(wl, "caption");
            gtk_widget_add_css_class(wl, "dim-label");
            gtk_box_append(GTK_BOX(warn_box), wl);
        }
        gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(warn_scroll), warn_box);
        gtk_expander_set_child(GTK_EXPANDER(exp), warn_scroll);
        gtk_box_append(GTK_BOX(body), exp);
        g_strfreev(warnings);
    }

    dlg->skip_check = gtk_check_button_new_with_label(claviger_tr(CLAVIGER_STR_IMPORT_SKIP_DUPLICATES));
    gtk_check_button_set_active(GTK_CHECK_BUTTON(dlg->skip_check), TRUE);
    gtk_box_append(GTK_BOX(body), dlg->skip_check);

    GtkWidget *privacy_lbl = gtk_label_new(claviger_tr(CLAVIGER_STR_IMPORT_PRIVACY_TITLE));
    gtk_label_set_wrap(GTK_LABEL(privacy_lbl), TRUE);
    gtk_label_set_xalign(GTK_LABEL(privacy_lbl), 0);
    gtk_widget_add_css_class(privacy_lbl, "dim-label");
    gtk_box_append(GTK_BOX(body), privacy_lbl);

    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(actions, GTK_ALIGN_END);
    GtkWidget *cancel_btn = gtk_button_new_with_label(claviger_tr(CLAVIGER_STR_CANCEL));
    g_signal_connect(cancel_btn, "clicked", G_CALLBACK(on_import_dialog_cancel), dlg);
    gtk_box_append(GTK_BOX(actions), cancel_btn);

    GtkWidget *ok_btn = gtk_button_new_with_label(claviger_tr(CLAVIGER_STR_IMPORT_VAULT));
    gtk_widget_add_css_class(ok_btn, "suggested-action");
    gtk_widget_set_sensitive(ok_btn, total > 0);
    g_signal_connect(ok_btn, "clicked", G_CALLBACK(on_import_dialog_confirm), dlg);
    gtk_box_append(GTK_BOX(actions), ok_btn);
    gtk_box_append(GTK_BOX(body), actions);

    gtk_label_set_text(GTK_LABEL(app->status), "");
    free_gtk_import_job(job);
    gtk_window_present(GTK_WINDOW(dlg->window));
    return G_SOURCE_REMOVE;
}

static gpointer gtk_import_preview_thread(gpointer data) {
    GtkImportJob *job = data;
    job->preview_json = claviger_desktop_import_preview(job->current, job->file_path, "auto", &job->status);
    g_idle_add(finish_gtk_import_preview, job);
    return NULL;
}

G_GNUC_BEGIN_IGNORE_DEPRECATIONS
static void on_import_file_chosen(GtkNativeDialog *native, int response, gpointer data) {
    App *app = data;
    char *chosen_path = NULL;
    if (response == GTK_RESPONSE_ACCEPT) {
        GFile *file = gtk_file_chooser_get_file(GTK_FILE_CHOOSER(native));
        if (file) {
            chosen_path = g_file_get_path(file);
            g_object_unref(file);
        }
    }
    gtk_native_dialog_destroy(native);
    g_clear_object(&app->import_picker);
    if (!chosen_path || !app->vault || app->pending || !claviger_desktop_can_import(app->vault)) {
        shred(chosen_path);
        return;
    }

    GtkImportJob *job = g_new0(GtkImportJob, 1);
    claviger_desktop_retain(app->vault);
    job->app = app;
    job->generation = app->generation;
    job->file_path = chosen_path;
    job->current = app->vault;
    app->pending = TRUE;
    visibility(app);
    gtk_label_set_text(GTK_LABEL(app->status), claviger_tr(CLAVIGER_STR_IMPORT_IN_PROGRESS));
    GThread *thread = g_thread_new("claviger-import-preview", gtk_import_preview_thread, job);
    if (thread) {
        g_thread_unref(thread);
    } else {
        free_gtk_import_job(job);
        app->pending = FALSE;
        visibility(app);
        gtk_label_set_text(GTK_LABEL(app->status), claviger_bulk_tr(CLAVIGER_BSTR_IMPORT_ERROR_UNSUPPORTED));
    }
}

static void begin_import_vault(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (!app->vault || app->pending || app->import_dialog || app->import_picker) return;
    if (!claviger_desktop_can_import(app->vault)) return;
    app->import_picker = gtk_file_chooser_native_new(
        claviger_tr(CLAVIGER_STR_IMPORT_TITLE),
        GTK_WINDOW(app->window),
        GTK_FILE_CHOOSER_ACTION_OPEN,
        claviger_tr(CLAVIGER_STR_IMPORT_VAULT),
        claviger_tr(CLAVIGER_STR_CANCEL)
    );
    gtk_native_dialog_set_modal(GTK_NATIVE_DIALOG(app->import_picker), TRUE);
    GtkFileFilter *filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "Vault Exports (*.1pux, *.1pif, *.json, *.csv)");
    gtk_file_filter_add_pattern(filter, "*.1pux");
    gtk_file_filter_add_pattern(filter, "*.1pif");
    gtk_file_filter_add_pattern(filter, "*.json");
    gtk_file_filter_add_pattern(filter, "*.csv");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(app->import_picker), filter);
    GtkFileFilter *all = gtk_file_filter_new();
    gtk_file_filter_set_name(all, "All files");
    gtk_file_filter_add_pattern(all, "*");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(app->import_picker), all);
    g_signal_connect(app->import_picker, "response", G_CALLBACK(on_import_file_chosen), app);
    gtk_native_dialog_show(GTK_NATIVE_DIALOG(app->import_picker));
}
G_GNUC_END_IGNORE_DEPRECATIONS

static void forget_offline(GtkWidget *button, gpointer data) {
    (void)button;
    App *app = data;
    if (app->pending || app->vault) return;
    int forgotten = desktop_cache_forget(gtk_editable_get_text(GTK_EDITABLE(app->server)),
                                         gtk_editable_get_text(GTK_EDITABLE(app->email)));
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->remember), FALSE);
    if (forgotten) app->locked = FALSE;
    gtk_editable_set_text(GTK_EDITABLE(app->password), "");
    gtk_editable_set_text(GTK_EDITABLE(app->otp), "");
    gtk_label_set_text(GTK_LABEL(app->status), forgotten ? "Offline vault removed." :
        "Could not remove the offline vault. Check the server and email.");
    visibility(app);
}

static gboolean hide_values(gpointer data) {
    App *app = data;
    app->hidden_fields = 0;
    size_t index = selection(app);
    char *value = claviger_desktop_detail_layout(app->vault, index, NULL);
    output(app, value ? value : "Select a vault item.");
    claviger_desktop_free(value);
    append_passkey_section(app, index);
    return G_SOURCE_REMOVE;
}

static void disclose(GtkWidget *button, gpointer data) {
    App *app = data;
    size_t index = selection(app);
    if (!app->vault || index == SIZE_MAX) return;
    char *password = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
    char *value = g_object_get_data(G_OBJECT(button), "totp-action") ?
        claviger_desktop_code(app->vault, index, password) :
        claviger_desktop_detail_layout(app->vault, index, password);
    shred(password);
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    if (value) {
        output(app, value);
        claviger_desktop_free(value);
        append_passkey_section(app, index);
        if (app->hidden_fields) g_source_remove(app->hidden_fields);
        app->hidden_fields = g_timeout_add_seconds(15, hide_values, app);
    } else {
        gtk_label_set_text(GTK_LABEL(app->status), "The value is unavailable or the master password did not match.");
    }
    activity(app);
}

typedef struct {
    ClavigerDesktopVault *vault;
    guint generation;
    size_t item, attachment;
    char *password, *path;
    int status;
} AttachmentJob;

static void free_attachment_job(gpointer data) {
    AttachmentJob *job = data;
    claviger_desktop_close(job->vault);
    shred(job->password);
    g_free(job->path);
    g_free(job);
}

static void attachment_worker(GTask *task, gpointer source, gpointer data, GCancellable *cancel) {
    (void)source;
    (void)cancel;
    AttachmentJob *job = data;
    job->status = claviger_desktop_attachment_check_destination(job->path);
    ClavigerDesktopAttachment *contents = job->status ? NULL : claviger_desktop_attachment_download(
        job->vault, job->item, job->attachment, job->password, &job->status);
    claviger_desktop_close(job->vault);
    job->vault = NULL;
    shred(job->password);
    job->password = NULL;
    g_task_return_pointer(task, contents, (GDestroyNotify)claviger_desktop_attachment_free);
}

static void attachment_finished(GObject *source, GAsyncResult *result, gpointer data) {
    (void)source;
    App *app = data;
    GTask *task = G_TASK(result);
    AttachmentJob *job = g_task_get_task_data(task);
    ClavigerDesktopAttachment *contents = g_task_propagate_pointer(task, NULL);
    if (app->vault && job->generation == app->generation) {
        int status = contents ? claviger_desktop_attachment_save(contents, job->path) : job->status;
        const char *message = "Attachment could not be downloaded.";
        if (status == 0) message = "Attachment saved.";
        if (status == 4) message = "Attachment service unavailable. Sign in again or check your connection.";
        if (status == 5) message = "Enter the master password for this protected attachment.";
        if (status == 7) message = "Choose an available file in a writable folder.";
        gtk_label_set_text(GTK_LABEL(app->status), message);
        app->downloading = FALSE;
        gtk_widget_set_sensitive(app->attachment_save, TRUE);
    }
    claviger_desktop_attachment_free(contents);
    g_application_release(G_APPLICATION(app->application));
}

static void start_attachment_download(App *app, size_t item, size_t attachment, char *path) {
    if (!app->vault || app->downloading ||
        attachment >= claviger_desktop_attachment_count(app->vault, item)) {
        g_free(path);
        return;
    }
    AttachmentJob *job = g_new0(AttachmentJob, 1);
    job->vault = app->vault;
    claviger_desktop_retain(job->vault);
    job->generation = app->generation;
    job->item = item;
    job->attachment = attachment;
    job->path = path;
    job->password = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    app->downloading = TRUE;
    gtk_widget_set_sensitive(app->attachment_save, FALSE);
    gtk_label_set_text(GTK_LABEL(app->status), "Downloading attachment…");
    activity(app);
    g_application_hold(G_APPLICATION(app->application));
    GTask *task = g_task_new(NULL, NULL, attachment_finished, app);
    g_task_set_task_data(task, job, free_attachment_job);
    g_task_run_in_thread(task, attachment_worker);
    g_object_unref(task);
}

/* GtkFileChooserNative supports GTK 4 versions before GtkFileDialog was introduced. */
G_GNUC_BEGIN_IGNORE_DEPRECATIONS
static void selected_destination(GtkNativeDialog *dialog, int response, gpointer data) {
    App *app = data;
    GtkFileChooser *picker = GTK_FILE_CHOOSER(dialog);
    GFile *file = response == GTK_RESPONSE_ACCEPT ? gtk_file_chooser_get_file(picker) : NULL;
    char *path = file ? g_file_get_path(file) : NULL;
    g_clear_object(&file);
    gtk_native_dialog_destroy(dialog);
    g_clear_object(&app->attachment_picker);
    if (!path) {
        if (response == GTK_RESPONSE_ACCEPT)
            gtk_label_set_text(GTK_LABEL(app->status), "Choose a local file.");
        return;
    }
    start_attachment_download(app, app->picker_item, app->picker_attachment, path);
}

static void choose_attachment_destination(GtkWidget *button, gpointer data) {
    (void)button;
    App *app = data;
    guint selected = gtk_drop_down_get_selected(GTK_DROP_DOWN(app->attachment_names));
    if (!app->vault || app->pending || app->downloading || app->attachment_picker ||
        selected == GTK_INVALID_LIST_POSITION) return;
    app->picker_item = selection(app);
    app->picker_attachment = (size_t)selected;
    app->attachment_picker = gtk_file_chooser_native_new("Save attachment", GTK_WINDOW(app->window),
        GTK_FILE_CHOOSER_ACTION_SAVE, "Save", "Cancel");
    gtk_native_dialog_set_modal(GTK_NATIVE_DIALOG(app->attachment_picker), TRUE);
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(app->attachment_picker), "attachment");
    g_signal_connect(app->attachment_picker, "response", G_CALLBACK(selected_destination), app);
    gtk_native_dialog_show(GTK_NATIVE_DIALOG(app->attachment_picker));
    activity(app);
}

G_GNUC_END_IGNORE_DEPRECATIONS

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
enum { DISCARD_ATTACHMENT = ATTACHMENT_RETRY + 1 };

typedef struct {
    ClavigerDesktopVault *vault;
    GtkWidget *proof;
    guint generation;
    size_t item, attachment;
    int action;
    char *server, *email, *path, *password;
} AttachmentChange;

static void free_attachment_change(gpointer data) {
    AttachmentChange *change = data;
    claviger_desktop_close(change->vault);
    g_free(change->server);
    g_free(change->email);
    g_free(change->path);
    shred(change->password);
    g_free(change);
}

static void attachment_change_worker(GTask *task, gpointer source, gpointer data, GCancellable *cancel) {
    (void)source;
    (void)cancel;
    AttachmentChange *change = data;
    int status;
    if (change->action == DISCARD_ATTACHMENT) {
        status = desktop_attachment_discard(change->server, change->email, change->vault, change->item)
            ? 0 : ATTACHMENT_JOURNAL_ERROR;
    } else {
        status = desktop_attachment_change(change->server, change->email, change->vault, change->item,
            change->action, change->path, change->attachment, change->password);
    }
    g_clear_pointer(&change->password, shred);
    g_task_return_int(task, status);
}

static void attachment_change_finished(GObject *source, GAsyncResult *result, gpointer data) {
    (void)source;
    App *app = data;
    GTask *task = G_TASK(result);
    AttachmentChange *change = g_task_get_task_data(task);
    int status = g_task_propagate_int(task, NULL);
    if (change->generation == app->generation) {
        app->pending = FALSE;
        visibility(app);
        update_attachments(app, selection(app));
        const char *message = "Attachment change unconfirmed. Retry the saved operation.";
        if (status == 0 && change->action != DISCARD_ATTACHMENT) {
            Sync *sync = g_new0(Sync, 1);
            sync->attachment_saved = TRUE;
            start_sync(app, sync, "Attachment change confirmed. Refreshing vault…");
        } else {
            switch (status) {
                case 0: message = "Attachment recovery discarded."; break;
                case 1: message = "Check the file or the saved attachment operation."; break;
                case 5: message = "The master password was rejected."; break;
                case LIFECYCLE_UNAVAILABLE: message = "Attachment writes are unavailable for this item."; break;
                case LIFECYCLE_CONFLICT: message = "The item changed. Sync the vault and review the saved operation."; break;
                case ATTACHMENT_JOURNAL_ERROR: message = "The local attachment recovery file is unavailable."; break;
                case ATTACHMENT_PENDING: message = "An attachment change is pending. Retry the saved operation."; break;
                case ATTACHMENT_NOT_PENDING: message = "No attachment change is pending."; break;
                case ATTACHMENT_RECORDED: message = "Attachment change confirmed. Recovery could not be cleared."; break;
            }
            gtk_label_set_text(GTK_LABEL(app->status), message);
        }
    }
    g_application_release(G_APPLICATION(app->application));
}

G_GNUC_BEGIN_IGNORE_DEPRECATIONS
static void attachment_confirmed(GtkDialog *dialog, int response, gpointer data) {
    App *app = data;
    AttachmentChange *change = g_object_get_data(G_OBJECT(dialog), "attachment-change");
    if (response == GTK_RESPONSE_ACCEPT && change->proof) {
        const char *proof = gtk_editable_get_text(GTK_EDITABLE(change->proof));
        if (!*proof) {
            gtk_widget_grab_focus(change->proof);
            return;
        }
        change->password = g_strdup(proof);
        gtk_editable_set_text(GTK_EDITABLE(change->proof), "");
    }
    change = g_object_steal_data(G_OBJECT(dialog), "attachment-change");
    app->attachment_confirmation = NULL;
    gtk_window_destroy(GTK_WINDOW(dialog));
    if (response != GTK_RESPONSE_ACCEPT || change->generation != app->generation ||
        app->pending || !claviger_desktop_attachment_writable(app->vault, change->item)) {
        free_attachment_change(change);
        return;
    }
    app->pending = TRUE;
    visibility(app);
    gtk_widget_set_sensitive(app->attachment_actions, FALSE);
    gtk_widget_set_sensitive(app->attachment_save, FALSE);
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    gtk_label_set_text(GTK_LABEL(app->status), "Working on attachment change…");
    activity(app);
    g_application_hold(G_APPLICATION(app->application));
    GTask *task = g_task_new(NULL, NULL, attachment_change_finished, app);
    g_task_set_task_data(task, change, free_attachment_change);
    g_task_run_in_thread(task, attachment_change_worker);
    g_object_unref(task);
}

static void confirm_attachment_change(App *app, size_t item, size_t attachment, int action, char *path) {
    if (app->pending || app->downloading || app->attachment_confirmation ||
        !claviger_desktop_attachment_writable(app->vault, item)) {
        g_free(path);
        return;
    }
    AttachmentChange *change = g_new0(AttachmentChange, 1);
    change->vault = app->vault;
    claviger_desktop_retain(change->vault);
    change->generation = app->generation;
    change->item = item;
    change->attachment = attachment;
    change->action = action;
    change->path = path;
    change->server = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->server)));
    change->email = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->email)));
    const char *title = action == ATTACHMENT_UPLOAD ? "Upload attachment" :
        action == ATTACHMENT_REMOVE ? "Remove attachment" :
        action == ATTACHMENT_RETRY ? "Retry attachment change" : "Discard attachment recovery";
    GtkWidget *dialog = gtk_dialog_new_with_buttons(title, GTK_WINDOW(app->window), GTK_DIALOG_MODAL,
        "Cancel", GTK_RESPONSE_CANCEL, action == DISCARD_ATTACHMENT ? "Discard" : "Confirm",
        GTK_RESPONSE_ACCEPT, NULL);
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_widget_set_margin_top(content, 14);
    gtk_widget_set_margin_bottom(content, 14);
    gtk_widget_set_margin_start(content, 14);
    gtk_widget_set_margin_end(content, 14);
    GtkWidget *label = gtk_label_new(action == DISCARD_ATTACHMENT ?
        "Remove the local recovery record? A server change may already have committed." : "Master password");
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_box_append(GTK_BOX(content), label);
    if (action != DISCARD_ATTACHMENT) {
        change->proof = gtk_password_entry_new();
        gtk_accessible_update_property(GTK_ACCESSIBLE(change->proof),
            GTK_ACCESSIBLE_PROPERTY_LABEL, "Master password", -1);
        gtk_box_append(GTK_BOX(content), change->proof);
    }
    gtk_dialog_set_default_response(GTK_DIALOG(dialog), GTK_RESPONSE_ACCEPT);
    app->attachment_confirmation = dialog;
    g_object_set_data_full(G_OBJECT(dialog), "attachment-change", change, free_attachment_change);
    g_signal_connect(dialog, "response", G_CALLBACK(attachment_confirmed), app);
    gtk_window_present(GTK_WINDOW(dialog));
    if (change->proof) gtk_widget_grab_focus(change->proof);
    activity(app);
}

static void attachment_source_chosen(GtkNativeDialog *dialog, int response, gpointer data) {
    App *app = data;
    GFile *file = response == GTK_RESPONSE_ACCEPT ? gtk_file_chooser_get_file(GTK_FILE_CHOOSER(dialog)) : NULL;
    char *path = file ? g_file_get_path(file) : NULL;
    g_clear_object(&file);
    gtk_native_dialog_destroy(dialog);
    g_clear_object(&app->attachment_picker);
    if (path) confirm_attachment_change(app, app->picker_item, 0, ATTACHMENT_UPLOAD, path);
    else if (response == GTK_RESPONSE_ACCEPT)
        gtk_label_set_text(GTK_LABEL(app->status), "Choose a local file.");
}

static void begin_attachment_change(GtkWidget *button, gpointer data) {
    App *app = data;
    size_t item = selection(app);
    if (app->pending || app->downloading || app->attachment_picker || app->writes_need_sync ||
        !claviger_desktop_attachment_writable(app->vault, item)) return;
    if (button == app->attachment_add) {
        app->picker_item = item;
        app->attachment_picker = gtk_file_chooser_native_new("Add attachment", GTK_WINDOW(app->window),
            GTK_FILE_CHOOSER_ACTION_OPEN, "Open", "Cancel");
        gtk_native_dialog_set_modal(GTK_NATIVE_DIALOG(app->attachment_picker), TRUE);
        g_signal_connect(app->attachment_picker, "response", G_CALLBACK(attachment_source_chosen), app);
        gtk_native_dialog_show(GTK_NATIVE_DIALOG(app->attachment_picker));
        activity(app);
        return;
    }
    size_t selected = gtk_drop_down_get_selected(GTK_DROP_DOWN(app->attachment_names));
    int action = button == app->attachment_remove ? ATTACHMENT_REMOVE :
        button == app->attachment_retry ? ATTACHMENT_RETRY : DISCARD_ATTACHMENT;
    if (action == ATTACHMENT_REMOVE && selected == GTK_INVALID_LIST_POSITION) return;
    confirm_attachment_change(app, item, selected, action, NULL);
}
G_GNUC_END_IGNORE_DEPRECATIONS
#endif

static void lock_clicked(GtkWidget *button, gpointer data) {
    (void)button;
    lock(data);
}

static void search_changed(GtkWidget *entry, gpointer data) {
    (void)entry;
    App *app = data;
    populate(app);
    activity(app);
}

static void row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    (void)box;
    (void)row;
    App *app = data;
    if (app->bulk_syncing) return;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    clear_edit(app);
#endif
    update_bulk_bar(app);
    describe(app);
    activity(app);
}

static void rows_selection_changed(GtkListBox *box, gpointer data) {
    (void)box;
    App *app = data;
    if (app->bulk_syncing) return;
    update_bulk_bar(app);
    GList *selected = gtk_list_box_get_selected_rows(GTK_LIST_BOX(app->rows));
    guint n = g_list_length(selected);
    g_list_free(selected);
    if (n <= 1) {
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        clear_edit(app);
#endif
        describe(app);
    }
    activity(app);
}

static gboolean close_requested(GtkWindow *window, gpointer data) {
    (void)window;
    lock(data);
    return FALSE;
}

static GtkWidget *entry(const char *prompt, gboolean secret) {
    GtkWidget *field = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(field), prompt);
    gtk_accessible_update_property(GTK_ACCESSIBLE(field), GTK_ACCESSIBLE_PROPERTY_LABEL, prompt, -1);
    if (secret) {
        gtk_entry_set_visibility(GTK_ENTRY(field), FALSE);
        gtk_entry_set_input_purpose(GTK_ENTRY(field), GTK_INPUT_PURPOSE_PASSWORD);
    }
    return field;
}

static GtkWidget *button(GtkWidget *box, const char *label, GCallback event, gpointer data) {
    GtkWidget *control = gtk_button_new_with_label(label);
    gtk_box_append(GTK_BOX(box), control);
    g_signal_connect(control, "clicked", event, data);
    return control;
}

static gboolean health_closed(GtkWindow *window, gpointer data) {
    App *app = data;
    if (app->health_window == GTK_WIDGET(window)) app->health_window = NULL;
    return FALSE;
}

static void health_done(GtkWidget *control, gpointer data) {
    (void)control;
    App *app = data;
    if (app->health_window) gtk_window_close(GTK_WINDOW(app->health_window));
}

static void open_health_item(GtkWidget *control, gpointer data) {
    App *app = data;
    if (!app->vault || !app->health_window || app->pending) return;
    size_t index = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(control), "vault-index")) - 1;
    health_done(NULL, app);
    gtk_editable_set_text(GTK_EDITABLE(app->search), "");
    gtk_drop_down_set_selected(GTK_DROP_DOWN(app->types), VAULT_TYPE_ALL);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(app->filter), VAULT_FILTER_ALL);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    gtk_drop_down_set_selected(GTK_DROP_DOWN(app->states), 0);
#endif
    populate(app);
    for (GtkWidget *row = gtk_widget_get_first_child(app->rows); row; row = gtk_widget_get_next_sibling(row)) {
        if (GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(row), "vault-index")) == index + 1) {
            gtk_list_box_unselect_all(GTK_LIST_BOX(app->rows));
            gtk_list_box_select_row(GTK_LIST_BOX(app->rows), GTK_LIST_BOX_ROW(row));
            gtk_widget_grab_focus(row);
            return;
        }
    }
}

static void health_label(GtkWidget *box, const char *value) {
    GtkWidget *label = gtk_label_new(value);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_box_append(GTK_BOX(box), label);
}

static void show_health(GtkWidget *control, gpointer data) {
    (void)control;
    App *app = data;
    if (!app->vault || app->pending || app->health_window) return;
    size_t checked = 0, threshold = 0;
    ClavigerDesktopHealth *report = claviger_desktop_health(app->vault, &checked, &threshold);
    if (!report) {
        gtk_label_set_text(GTK_LABEL(app->status), "Couldn’t check the vault.");
        return;
    }
    GtkWidget *window = gtk_window_new();
    app->health_window = window;
    gtk_window_set_title(GTK_WINDOW(window), "Vault Health");
    gtk_window_set_default_size(GTK_WINDOW(window), 440, 360);
    gtk_window_set_transient_for(GTK_WINDOW(window), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(window), TRUE);
    gtk_window_set_destroy_with_parent(GTK_WINDOW(window), TRUE);
    g_signal_connect(window, "close-request", G_CALLBACK(health_closed), app);
    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(body, 16);
    gtk_widget_set_margin_bottom(body, 16);
    gtk_widget_set_margin_start(body, 16);
    gtk_widget_set_margin_end(body, 16);
    gtk_window_set_child(GTK_WINDOW(window), body);
    char *summary = g_strdup_printf("Passwords checked: %zu", checked);
    health_label(body, summary);
    g_free(summary);
    health_label(body, "Protected and shared logins are excluded.");
    if (app->offline) health_label(body, "Using the last synced vault.");
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scroll, TRUE);
    gtk_box_append(GTK_BOX(body), scroll);
    GtkWidget *results = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(results, 12);
    gtk_widget_set_margin_bottom(results, 12);
    gtk_widget_set_margin_start(results, 12);
    gtk_widget_set_margin_end(results, 12);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), results);
    char *short_label = g_strdup_printf("Fewer than %zu characters", threshold);
    const char *groups[] = {"Reused passwords", short_label};
    for (size_t group = 0; group < G_N_ELEMENTS(groups); ++group) {
        GtkWidget *heading = gtk_label_new(groups[group]);
        gtk_label_set_xalign(GTK_LABEL(heading), 0);
        gtk_label_set_wrap(GTK_LABEL(heading), TRUE);
        gtk_widget_add_css_class(heading, "heading");
        if (group > 0) gtk_widget_set_margin_top(heading, 8);
        gtk_box_append(GTK_BOX(results), heading);
        size_t count = claviger_desktop_health_count(report, group);
        if (!count) {
            GtkWidget *none = gtk_label_new("None found");
            gtk_label_set_xalign(GTK_LABEL(none), 0);
            gtk_widget_add_css_class(none, "dim-label");
            gtk_box_append(GTK_BOX(results), none);
        }
        for (size_t row = 0; row < count; ++row) {
            size_t index = claviger_desktop_health_item(report, group, row);
            char *name = claviger_desktop_title(app->vault, index);
            if (!name) continue;
            GtkWidget *finding = button(results, name, G_CALLBACK(open_health_item), app);
            g_object_set_data(G_OBJECT(finding), "vault-index", GSIZE_TO_POINTER(index + 1));
            claviger_desktop_free(name);
        }
    }
    g_free(short_label);
    claviger_desktop_health_free(report);
    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(actions, GTK_ALIGN_END);
    gtk_widget_set_margin_top(actions, 6);
    gtk_box_append(GTK_BOX(body), actions);
    button(actions, "Lock vault", G_CALLBACK(lock_clicked), app);
    GtkWidget *close_btn = button(actions, "Close", G_CALLBACK(health_done), app);
    gtk_widget_add_css_class(close_btn, "suggested-action");
    gtk_window_set_default_widget(GTK_WINDOW(window), close_btn);
    gtk_window_present(GTK_WINDOW(window));
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
typedef struct { int kind; const char *key, *label; gboolean secret; } CreateInput;
static const CreateInput create_inputs[] = {
    {VAULT_TYPE_LOGIN, "username", "Username", FALSE},
    {VAULT_TYPE_LOGIN, "password", "Password", TRUE},
    {VAULT_TYPE_LOGIN, "website", "Exact HTTPS address", FALSE},
    {VAULT_TYPE_NOTE, "notes", "Notes", FALSE},
    {VAULT_TYPE_CARD, "cardholderName", "Cardholder name", FALSE},
    {VAULT_TYPE_CARD, "brand", "Brand", FALSE},
    {VAULT_TYPE_CARD, "number", "Card number", TRUE},
    {VAULT_TYPE_CARD, "expMonth", "Expiration month", FALSE},
    {VAULT_TYPE_CARD, "expYear", "Expiration year", FALSE},
    {VAULT_TYPE_CARD, "code", "Security code", TRUE},
    {VAULT_TYPE_IDENTITY, "title", "Title", FALSE},
    {VAULT_TYPE_IDENTITY, "firstName", "First name", FALSE},
    {VAULT_TYPE_IDENTITY, "middleName", "Middle name", FALSE},
    {VAULT_TYPE_IDENTITY, "lastName", "Last name", FALSE},
    {VAULT_TYPE_IDENTITY, "username", "Username", FALSE},
    {VAULT_TYPE_IDENTITY, "company", "Company", FALSE},
    {VAULT_TYPE_IDENTITY, "email", "Email", FALSE},
    {VAULT_TYPE_IDENTITY, "phone", "Phone", FALSE},
    {VAULT_TYPE_IDENTITY, "address1", "Address", FALSE},
    {VAULT_TYPE_IDENTITY, "address2", "Address, line 2", FALSE},
    {VAULT_TYPE_IDENTITY, "address3", "Address, line 3", FALSE},
    {VAULT_TYPE_IDENTITY, "city", "City", FALSE},
    {VAULT_TYPE_IDENTITY, "state", "State", FALSE},
    {VAULT_TYPE_IDENTITY, "postalCode", "Postal code", FALSE},
    {VAULT_TYPE_IDENTITY, "country", "Country", FALSE},
    {VAULT_TYPE_IDENTITY, "ssn", "Social security number", TRUE},
    {VAULT_TYPE_IDENTITY, "passportNumber", "Passport number", TRUE},
    {VAULT_TYPE_IDENTITY, "licenseNumber", "License number", TRUE},
    {VAULT_TYPE_SSH_KEY, "publicKey", "Public key", FALSE},
    {VAULT_TYPE_SSH_KEY, "privateKey", "Private key", TRUE},
    {VAULT_TYPE_SSH_KEY, "keyFingerprint", "Fingerprint", FALSE},
};

typedef struct {
    GtkWidget *kinds[5], *name, *proof, *message, *rows[G_N_ELEMENTS(create_inputs)];
    GtkWidget *inputs[G_N_ELEMENTS(create_inputs)];
    int kind;
    gboolean retry;
} CreateDialog;

typedef struct {
    ClavigerDesktopVault *vault;
    guint generation;
    char *server, *email, *name, *proof;
    ClavigerDesktopCreateField fields[G_N_ELEMENTS(create_inputs)];
    size_t count;
    int kind;
} CreateJob;

static void free_creation(gpointer data) {
    CreateJob *job = data;
    for (size_t i = 0; i < job->count; ++i) shred((char *)job->fields[i].value);
    shred(job->name);
    shred(job->proof);
    g_free(job->server);
    g_free(job->email);
    claviger_desktop_close(job->vault);
    g_free(job);
}

static void create_worker(GTask *task, gpointer source, gpointer data, GCancellable *cancel) {
    (void)source;
    (void)cancel;
    CreateJob *job = data;
    int status = desktop_create_item(job->server, job->email, job->vault, job->kind,
        job->name, job->fields, job->count, job->proof);
    for (size_t i = 0; i < job->count; ++i) {
        shred((char *)job->fields[i].value);
        job->fields[i].value = NULL;
    }
    g_clear_pointer(&job->name, shred);
    g_clear_pointer(&job->proof, shred);
    g_task_return_int(task, status);
}

static void create_finished(GObject *source, GAsyncResult *result, gpointer data) {
    (void)source;
    App *app = data;
    GTask *task = G_TASK(result);
    CreateJob *job = g_task_get_task_data(task);
    int status = g_task_propagate_int(task, NULL);
    if (job->generation != app->generation) return;
    app->pending = FALSE;
    visibility(app);
    describe(app);
    CreateDialog *form = app->create_dialog ? g_object_get_data(G_OBJECT(app->create_dialog), "create") : NULL;
    if (form && (status == 5 || (status == 1 && !form->retry))) {
        gtk_label_set_text(GTK_LABEL(form->message), status == 5 ? "The master password was rejected." :
            "Check the title, fields and HTTPS address.");
        gtk_widget_set_sensitive(app->create_dialog, TRUE);
        gtk_window_set_deletable(GTK_WINDOW(app->create_dialog), TRUE);
        gtk_widget_grab_focus(form->proof);
        return;
    }
    close_create(app);
    if (!status) {
        Sync *sync = g_new0(Sync, 1);
        sync->created = TRUE;
        start_sync(app, sync, "Item saved. Refreshing vault…");
        return;
    }
    const char *message = "The create request could not be confirmed. Choose New item to check for a pending save.";
    switch (status) {
        case LIFECYCLE_UNAVAILABLE: message = "This server does not support receipt-based creation."; break;
        case LIFECYCLE_CONFLICT: message = "The server refused the create request."; break;
        case CREATE_JOURNAL_ERROR: message = "The local create journal is unavailable."; break;
        case CREATE_PENDING: message = "A save is pending. Choose New item to recover it."; break;
        case CREATE_NOT_PENDING: message = "The pending save was already resolved. Sync the vault."; break;
        case CREATE_RECORDED: message = "Item saved. Choose New item to clear the pending receipt."; break;
    }
    gtk_label_set_text(GTK_LABEL(app->status), message);
}

static void show_create_fields(GtkCheckButton *widget, gpointer data) {
    CreateDialog *form = data;
    if (!gtk_check_button_get_active(widget)) return;
    for (size_t i = 0; i < G_N_ELEMENTS(form->kinds); ++i)
        if (form->kinds[i] == GTK_WIDGET(widget)) form->kind = (int)i + VAULT_TYPE_LOGIN;
    for (size_t i = 0; i < G_N_ELEMENTS(create_inputs); ++i)
        gtk_widget_set_visible(form->rows[i], create_inputs[i].kind == form->kind);
}

static void submit_create(GtkWidget *button, gpointer data) {
    (void)button;
    App *app = data;
    GtkWidget *dialog = app->create_dialog;
    if (app->pending || !dialog) return;
    CreateDialog *form = g_object_get_data(G_OBJECT(dialog), "create");
    const char *proof = gtk_editable_get_text(GTK_EDITABLE(form->proof));
    if (!*proof) {
        gtk_label_set_text(GTK_LABEL(form->message), "Enter the master password to confirm.");
        gtk_widget_grab_focus(form->proof);
        return;
    }
    if (!claviger_desktop_can_create(app->vault)) { close_create(app); return; }
    CreateJob *job = g_new0(CreateJob, 1);
    job->vault = app->vault;
    claviger_desktop_retain(job->vault);
    job->generation = app->generation;
    job->server = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->server)));
    job->email = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->email)));
    job->proof = g_strdup(proof);
    gtk_editable_set_text(GTK_EDITABLE(form->proof), "");
    if (!form->retry) {
        job->kind = form->kind;
        job->name = g_strdup(gtk_editable_get_text(GTK_EDITABLE(form->name)));
        for (size_t i = 0; i < G_N_ELEMENTS(create_inputs); ++i) {
            if (create_inputs[i].kind != job->kind) continue;
            char *value;
            if (job->kind == VAULT_TYPE_NOTE) {
                GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(form->inputs[i]));
                GtkTextIter begin, end;
                gtk_text_buffer_get_bounds(buffer, &begin, &end);
                value = gtk_text_buffer_get_text(buffer, &begin, &end, FALSE);
            } else {
                value = g_strdup(gtk_editable_get_text(GTK_EDITABLE(form->inputs[i])));
            }
            if (*value)
                job->fields[job->count++] = (ClavigerDesktopCreateField){create_inputs[i].key, value};
            else
                g_free(value);
        }
    }
    app->pending = TRUE;
    activity(app);
    visibility(app);
    gtk_label_set_text(GTK_LABEL(form->message), form->retry ? "Recovering saved request…" : "Saving encrypted item…");
    gtk_window_set_focus(GTK_WINDOW(dialog), NULL);
    gtk_widget_set_sensitive(dialog, FALSE);
    gtk_window_set_deletable(GTK_WINDOW(dialog), FALSE);
    GTask *task = g_task_new(NULL, NULL, create_finished, app);
    g_task_set_task_data(task, job, free_creation);
    g_task_run_in_thread(task, create_worker);
    g_object_unref(task);
}

static void cancel_create(GtkWidget *button, gpointer data) {
    (void)button;
    App *app = data;
    if (!app->pending) close_create(app);
}

static gboolean create_close_requested(GtkWindow *dialog, gpointer data) {
    App *app = data;
    if (app->pending) return TRUE;
    if (app->create_dialog == GTK_WIDGET(dialog)) app->create_dialog = NULL;
    return FALSE;
}

static void begin_create(GtkWidget *control, gpointer data) {
    (void)control;
    App *app = data;
    if (app->pending || app->downloading || app->attachment_picker || app->create_dialog ||
        !claviger_desktop_can_create(app->vault)) return;
    int pending = 0;
    if (!app->local_vault) {
        pending = desktop_create_pending(gtk_editable_get_text(GTK_EDITABLE(app->server)),
                                         gtk_editable_get_text(GTK_EDITABLE(app->email)));
        if (pending < 0) {
            gtk_label_set_text(GTK_LABEL(app->status), "The local create journal is unavailable.");
            return;
        }
    }
    activity(app);
    GtkWidget *dialog = gtk_window_new();
    app->create_dialog = dialog;
    gtk_window_set_application(GTK_WINDOW(dialog), app->application);
    gtk_window_set_title(GTK_WINDOW(dialog), pending ? "Recover saved request" : "New item");
    gtk_window_set_transient_for(GTK_WINDOW(dialog), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(dialog), TRUE);
    gtk_window_set_destroy_with_parent(GTK_WINDOW(dialog), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 420, 450);
    CreateDialog *form = g_new0(CreateDialog, 1);
    form->retry = pending == 1;
    g_object_set_data_full(G_OBJECT(dialog), "create", form, g_free);
    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(body, 12);
    gtk_widget_set_margin_end(body, 12);
    gtk_widget_set_margin_top(body, 10);
    gtk_widget_set_margin_bottom(body, 10);
    gtk_window_set_child(GTK_WINDOW(dialog), body);
    if (!pending) {
        const char *kinds[] = {
            claviger_tr(CLAVIGER_STR_LOGINS),
            claviger_tr(CLAVIGER_STR_SECURE_NOTES),
            claviger_tr(CLAVIGER_STR_CARDS),
            claviger_tr(CLAVIGER_STR_IDENTITIES),
            claviger_tr(CLAVIGER_STR_SSH_KEYS),
        };
        GtkWidget *choices = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
        gtk_accessible_update_property(GTK_ACCESSIBLE(choices), GTK_ACCESSIBLE_PROPERTY_LABEL, "Item type", -1);
        gtk_box_append(GTK_BOX(body), choices);
        for (size_t i = 0; i < G_N_ELEMENTS(kinds); ++i) {
            form->kinds[i] = gtk_check_button_new_with_label(kinds[i]);
            if (i) gtk_check_button_set_group(GTK_CHECK_BUTTON(form->kinds[i]), GTK_CHECK_BUTTON(form->kinds[0]));
            gtk_box_append(GTK_BOX(choices), form->kinds[i]);
        }
        form->name = entry("Item title", FALSE);
        gtk_box_append(GTK_BOX(body), form->name);
        GtkWidget *scroll = gtk_scrolled_window_new();
        gtk_widget_set_vexpand(scroll, TRUE);
        gtk_box_append(GTK_BOX(body), scroll);
        GtkWidget *details = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), details);
        for (size_t i = 0; i < G_N_ELEMENTS(create_inputs); ++i) {
            const CreateInput *spec = &create_inputs[i];
            GtkWidget *row = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
            GtkWidget *label = gtk_label_new(spec->label);
            gtk_label_set_xalign(GTK_LABEL(label), 0);
            gtk_box_append(GTK_BOX(row), label);
            GtkWidget *input = spec->kind == VAULT_TYPE_NOTE ? gtk_text_view_new() : entry(spec->label, spec->secret);
            if (spec->kind == VAULT_TYPE_NOTE) {
                gtk_accessible_update_property(GTK_ACCESSIBLE(input), GTK_ACCESSIBLE_PROPERTY_LABEL, spec->label, -1);
                gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(input), GTK_WRAP_WORD_CHAR);
                gtk_widget_set_size_request(input, -1, 96);
            }
            gtk_box_append(GTK_BOX(row), input);
            gtk_box_append(GTK_BOX(details), row);
            form->rows[i] = row;
            form->inputs[i] = input;
        }
        for (size_t i = 0; i < G_N_ELEMENTS(form->kinds); ++i)
            g_signal_connect(form->kinds[i], "toggled", G_CALLBACK(show_create_fields), form);
        gtk_check_button_set_active(GTK_CHECK_BUTTON(form->kinds[0]), TRUE);
    } else {
        GtkWidget *notice = gtk_label_new("Retry the previously saved encrypted request to recover its server receipt.");
        gtk_label_set_wrap(GTK_LABEL(notice), TRUE);
        gtk_box_append(GTK_BOX(body), notice);
    }
    form->proof = entry("Master password", TRUE);
    gtk_box_append(GTK_BOX(body), form->proof);
    form->message = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(form->message), TRUE);
    gtk_box_append(GTK_BOX(body), form->message);
    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_halign(actions, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(body), actions);
    button(actions, "Cancel", G_CALLBACK(cancel_create), app);
    GtkWidget *save = button(actions, pending ? "Retry save" : "Save item", G_CALLBACK(submit_create), app);
    gtk_widget_add_css_class(save, "suggested-action");
    gtk_window_set_default_widget(GTK_WINDOW(dialog), save);
    g_signal_connect(dialog, "close-request", G_CALLBACK(create_close_requested), app);
    gtk_window_present(GTK_WINDOW(dialog));
    gtk_widget_grab_focus(pending ? form->proof : form->name);
}
#endif

#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
static int fixture_matches(App *app, const char *needle) {
    return app->detail_text && strstr(app->detail_text, needle) != NULL;
}

static gboolean fixture_select(App *app, const char *name) {
    for (GtkWidget *row = gtk_widget_get_first_child(app->rows); row; row = gtk_widget_get_next_sibling(row)) {
        GtkWidget *label = g_object_get_data(G_OBJECT(row), "claviger-title-label");
        if (GTK_IS_LABEL(label) && !strcmp(gtk_label_get_text(GTK_LABEL(label)), name)) {
            gtk_list_box_unselect_all(GTK_LIST_BOX(app->rows));
            gtk_list_box_select_row(GTK_LIST_BOX(app->rows), GTK_LIST_BOX_ROW(row));
            return TRUE;
        }
    }
    return FALSE;
}

static guint fixture_filter(App *app, guint choice) {
    gtk_drop_down_set_selected(GTK_DROP_DOWN(app->filter), choice);
    guint count = 0;
    for (GtkWidget *row = gtk_widget_get_first_child(app->rows); row; row = gtk_widget_get_next_sibling(row)) ++count;
    return count;
}

static gboolean fixture_filters(App *app) {
    const char *favorite = "Claviger exact fill fixture";
    GtkStringList *model = GTK_STRING_LIST(gtk_drop_down_get_model(GTK_DROP_DOWN(app->filter)));
    if (g_list_model_get_n_items(G_LIST_MODEL(model)) != 4 ||
        g_strcmp0(gtk_string_list_get_string(model, VAULT_FILTER_FOLDER), "Claviger folder fixture")) {
        fputs("GTK fixture did not open the expected folder selector.\n", stderr);
        return FALSE;
    }
    if (fixture_filter(app, VAULT_FILTER_FAVORITES) != 1) {
        fputs("GTK fixture did not find the expected favorite.\n", stderr);
        return FALSE;
    }
    if (!fixture_select(app, favorite)) {
        favorite = "Claviger conditional note contender";
        if (!fixture_select(app, favorite)) return FALSE;
    }
    if (fixture_filter(app, VAULT_FILTER_FOLDER) != 1 || !fixture_select(app, favorite)) {
        fputs("GTK fixture did not find the expected item in the folder.\n", stderr);
        return FALSE;
    }
    gtk_editable_set_text(GTK_EDITABLE(app->search), "protected");
    gboolean no_matches = gtk_widget_get_first_child(app->rows) == NULL;
    gtk_editable_set_text(GTK_EDITABLE(app->search), "");
    gboolean correct = no_matches && fixture_filter(app, VAULT_FILTER_UNFILED) == 5 &&
                       !fixture_select(app, favorite) && fixture_filter(app, VAULT_FILTER_ALL) == 6;
    if (!correct) fputs("GTK fixture search, unfiled or all-item scope was wrong.\n", stderr);
    return correct;
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static gboolean fixture_move(App *app, GtkWidget *button, const char *proof, const char *expected) {
    gtk_editable_set_text(GTK_EDITABLE(app->proof), proof);
    g_signal_emit_by_name(button, "clicked");
    gint64 until = g_get_monotonic_time() + 15000000;
    while (app->pending && g_get_monotonic_time() < until) {
        while (g_main_context_iteration(NULL, FALSE)) {}
        g_usleep(15000);
    }
    return !app->pending && !strcmp(gtk_label_get_text(GTK_LABEL(app->status)), expected) &&
           !*gtk_editable_get_text(GTK_EDITABLE(app->proof));
}

static void fixture_edit_draft(App *app, guint kind, const char *value) {
    gtk_expander_set_expanded(GTK_EXPANDER(app->edit_panel), TRUE);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->edit_kinds[kind]), TRUE);
    gtk_text_buffer_set_text(edit_buffer(app), value, -1);
}

static gboolean fixture_password_change(App *app, const char *proof, gboolean supported) {
    const char *replacement = "Synthetic desktop login password replacement";
    if (!fixture_select(app, "Claviger protected fixture") ||
        gtk_widget_get_visible(app->edit_kinds[5]) != supported) return FALSE;
    if (!supported) return TRUE;
    fixture_edit_draft(app, 5, "");
    if (!GTK_IS_PASSWORD_ENTRY(app->edit_password) || !gtk_widget_get_visible(app->edit_password) ||
        *gtk_editable_get_text(GTK_EDITABLE(app->edit_password))) return FALSE;
    gtk_editable_set_text(GTK_EDITABLE(app->edit_password), "discarded fixture replacement");
    gtk_expander_set_expanded(GTK_EXPANDER(app->edit_panel), FALSE);
    if (*gtk_editable_get_text(GTK_EDITABLE(app->edit_password))) return FALSE;
    fixture_edit_draft(app, 5, "");
    gtk_editable_set_text(GTK_EDITABLE(app->edit_password), replacement);
    if (!fixture_move(app, app->edit_save, "incorrect proof",
                      "Enter the master password to confirm this change.") ||
        *gtk_editable_get_text(GTK_EDITABLE(app->edit_password))) return FALSE;
    fixture_edit_draft(app, 5, "");
    gtk_editable_set_text(GTK_EDITABLE(app->edit_password), replacement);
    return fixture_move(app, app->edit_save, proof, "Item saved.") &&
           !*gtk_editable_get_text(GTK_EDITABLE(app->edit_password));
}

static gboolean fixture_edit_item(App *app, const char *password) {
    const char *original = "Claviger protected fixture";
    const char *renamed = "Claviger protected GTK edit";
    if (!fixture_select(app, original) || !gtk_widget_get_visible(app->edit_panel)) return FALSE;
    fixture_edit_draft(app, 0, renamed);
    if (!fixture_move(app, app->edit_save, "incorrect proof",
                      "Enter the master password to confirm this change.") ||
        !fixture_move(app, app->edit_save, password, "Item saved.") ||
        !fixture_select(app, renamed)) return FALSE;
    fixture_edit_draft(app, 1, "Claviger GTK protected note\nSecond line.");
    if (!fixture_move(app, app->edit_save, password, "Item saved.") || !fixture_select(app, renamed)) return FALSE;
    gtk_editable_set_text(GTK_EDITABLE(app->proof), password);
    g_signal_emit_by_name(app->reveal, "clicked");
    if (!fixture_matches(app, "Claviger GTK protected note\nSecond line.")) return FALSE;
    fixture_edit_draft(app, 2, "");
    if (!fixture_move(app, app->edit_save, password, "Item saved.") || !fixture_select(app, renamed)) return FALSE;
    fixture_edit_draft(app, 0, "A GTK edit cancelled by lock");
    const unsigned stale = app->stale_syncs;
    gtk_editable_set_text(GTK_EDITABLE(app->proof), password);
    g_signal_emit_by_name(app->edit_save, "clicked");
    if (!app->pending) return FALSE;
    g_signal_emit_by_name(app->lock, "clicked");
    gint64 until = g_get_monotonic_time() + 15000000;
    while (app->stale_syncs == stale && g_get_monotonic_time() < until) {
        while (g_main_context_iteration(NULL, FALSE)) {}
        g_usleep(15000);
    }
    return app->stale_syncs == stale + 1 && !app->vault &&
           gtk_text_buffer_get_char_count(edit_buffer(app)) == 0;
}

static gboolean fixture_edit_stale(App *app, const char *password) {
    if (!fixture_select(app, "Claviger protected fixture")) return FALSE;
    fixture_edit_draft(app, 0, "A GTK rename based on an older snapshot");
    return fixture_move(app, app->edit_save, password, "The item changed. Sync the vault before trying again.") &&
           !gtk_widget_get_sensitive(app->edit_panel);
}

static gboolean fixture_edit_metadata(App *app, const char *password) {
    const char *title = "Claviger protected fixture";
    if (!fixture_select(app, title)) return FALSE;
    fixture_edit_draft(app, 4, "");
    GtkDropDown *choices = GTK_DROP_DOWN(app->edit_choice);
    if (g_list_model_get_n_items(gtk_drop_down_get_model(choices)) != 3) return FALSE;
    gtk_drop_down_set_selected(choices, 2);
    char *name = claviger_desktop_folder_name(app->vault, 0);
    char *folder = g_strdup_printf("Folder: %s", name ? name : "");
    claviger_desktop_free(name);
    gboolean moved = fixture_move(app, app->edit_save, "incorrect proof",
                                  "Enter the master password to confirm this change.") &&
                     fixture_move(app, app->edit_save, password, "Item saved.") &&
                     fixture_select(app, title) && fixture_matches(app, folder);
    shred(folder);
    if (!moved) return FALSE;
    fixture_edit_draft(app, 3, "");
    gtk_drop_down_set_selected(choices, 1);
    if (!fixture_move(app, app->edit_save, password, "Item saved.") ||
        !fixture_select(app, title) || !fixture_matches(app, "Favorite: Yes")) return FALSE;
    fixture_edit_draft(app, 3, "");
    gtk_drop_down_set_selected(choices, 2);
    if (!fixture_move(app, app->edit_save, password, "Item saved.") ||
        !fixture_select(app, title) || !fixture_matches(app, "Favorite: No")) return FALSE;
    fixture_edit_draft(app, 4, "");
    gtk_drop_down_set_selected(choices, 1);
    if (!fixture_move(app, app->edit_save, password, "Item saved.") ||
        !fixture_select(app, title) || !fixture_matches(app, "Folder: No folder")) return FALSE;
    g_signal_emit_by_name(app->lock, "clicked");
    return !app->vault && g_list_model_get_n_items(gtk_drop_down_get_model(choices)) == 0;
}

static gboolean fixture_lifecycle(App *app, const char *password) {
    const char *name = "Claviger protected fixture";
    GtkDropDown *views = GTK_DROP_DOWN(app->states);
    if (!fixture_select(app, name) ||
        !fixture_move(app, app->change_state, "incorrect proof", "Enter the master password to confirm this change.") ||
        !fixture_move(app, app->change_state, password, "Item moved.") || fixture_select(app, name)) return FALSE;
    gtk_drop_down_set_selected(views, 1);
    if (!fixture_select(app, name) || gtk_widget_get_sensitive(app->reveal) ||
        !fixture_move(app, app->trash_item, password, "Item moved.") || fixture_select(app, name)) return FALSE;
    gtk_drop_down_set_selected(views, 2);
    if (!fixture_select(app, name) || gtk_widget_get_sensitive(app->code) ||
        !fixture_move(app, app->change_state, password, "Item moved.") || fixture_select(app, name)) return FALSE;
    gtk_drop_down_set_selected(views, 1);
    if (!fixture_select(app, name) || !fixture_move(app, app->change_state, password, "Item moved.")) return FALSE;
    gtk_drop_down_set_selected(views, 0);
    if (!fixture_select(app, name)) return FALSE;
    const unsigned stale = app->stale_syncs;
    gtk_editable_set_text(GTK_EDITABLE(app->proof), password);
    g_signal_emit_by_name(app->change_state, "clicked");
    if (!app->pending) return FALSE;
    g_signal_emit_by_name(app->lock, "clicked");
    gint64 until = g_get_monotonic_time() + 15000000;
    while (app->stale_syncs == stale && g_get_monotonic_time() < until) {
        while (g_main_context_iteration(NULL, FALSE)) {}
        g_usleep(15000);
    }
    return app->stale_syncs == stale + 1 && !app->vault && !gtk_widget_get_first_child(app->rows);
}
#endif

static gboolean attachment_fixture_attempt(App *app, const char *path, const char *proof,
                                            const char *expected) {
    gtk_editable_set_text(GTK_EDITABLE(app->proof), proof);
    start_attachment_download(app, selection(app), 0, g_strdup(path));
    gint64 until = g_get_monotonic_time() + 35000000;
    while (app->downloading && g_get_monotonic_time() < until) {
        while (g_main_context_iteration(NULL, FALSE)) {}
        g_usleep(15000);
    }
    return !app->downloading && strcmp(gtk_label_get_text(GTK_LABEL(app->status)), expected) == 0;
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static gboolean fixture_create_wait(App *app) {
    gint64 deadline = g_get_monotonic_time() + 35000000;
    while (app->pending && g_get_monotonic_time() < deadline) {
        while (g_main_context_iteration(NULL, FALSE)) {}
        g_usleep(15000);
    }
    return !app->pending;
}

static gboolean fixture_create_save(App *app, const char *password, int kind, const char *name,
                                     const char *const values[], gboolean reject_first) {
    g_signal_emit_by_name(app->create, "clicked");
    if (!app->create_dialog) return FALSE;
    CreateDialog *form = g_object_get_data(G_OBJECT(app->create_dialog), "create");
    if (form->retry != !name) return FALSE;
    if (name) {
        gtk_check_button_set_active(GTK_CHECK_BUTTON(form->kinds[kind - VAULT_TYPE_LOGIN]), TRUE);
        gtk_editable_set_text(GTK_EDITABLE(form->name), name);
        size_t field = 0;
        for (size_t i = 0; i < G_N_ELEMENTS(create_inputs); ++i) {
            if (create_inputs[i].kind != kind) continue;
            const char *value = values[field++];
            if (!value) continue;
            if (kind == VAULT_TYPE_NOTE)
                gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(form->inputs[i])), value, -1);
            else
                gtk_editable_set_text(GTK_EDITABLE(form->inputs[i]), value);
        }
    }
    if (reject_first) {
        gtk_editable_set_text(GTK_EDITABLE(form->proof), "incorrect fixture proof");
        submit_create(NULL, app);
        if (!fixture_create_wait(app) || !app->create_dialog ||
            strcmp(gtk_label_get_text(GTK_LABEL(form->message)), "The master password was rejected.")) return FALSE;
    }
    gtk_editable_set_text(GTK_EDITABLE(form->proof), password);
    submit_create(NULL, app);
    return fixture_create_wait(app) && !app->create_dialog;
}

static gboolean fixture_create_items(App *app, const DesktopFixture *account) {
    if (app->cache_mode == 8) {
        const char *login[] = {"gtk-fixture-user", "gtk-fixture-site-password", "https://fixture.claviger.invalid/sign-in"};
        return fixture_create_save(app, account->password, VAULT_TYPE_LOGIN, "GTK fixture login", login, TRUE) &&
            desktop_create_pending(account->server, account->email) == 1;
    }
    if (!fixture_create_save(app, account->password, 0, NULL, NULL, FALSE) ||
        !fixture_select(app, "GTK fixture login")) return FALSE;
    const char *note[] = {"GTK fixture notes\nSecond line"};
    const char *card[6] = {"GTK Fixture", NULL, "4111111111111111"};
    const char *identity[18] = {NULL, "GTK", NULL, "Fixture"};
    const char *names[] = {"GTK fixture note", "GTK fixture card", "GTK fixture identity"};
    const char *const *values[] = {note, card, identity};
    for (size_t i = 0; i < G_N_ELEMENTS(names); ++i) {
        if (!fixture_create_save(app, account->password, VAULT_TYPE_NOTE + (int)i, names[i], values[i], FALSE) ||
            !fixture_select(app, names[i])) return FALSE;
    }
    if (desktop_create_pending(account->server, account->email) != 0) return FALSE;
    lock(app);
    return !app->vault && !gtk_widget_get_visible(app->create);
}
#endif

static GtkWidget *health_fixture_control(GtkWidget *widget, const char *title) {
    if (!widget) return NULL;
    const char *label = GTK_IS_BUTTON(widget) ? gtk_button_get_label(GTK_BUTTON(widget)) :
        GTK_IS_LABEL(widget) ? gtk_label_get_text(GTK_LABEL(widget)) : NULL;
    if (label && !strcmp(label, title)) return widget;
    for (GtkWidget *child = gtk_widget_get_first_child(widget); child; child = gtk_widget_get_next_sibling(child)) {
        GtkWidget *match = health_fixture_control(child, title);
        if (match) return match;
    }
    return NULL;
}

static gboolean fixture_health(App *app) {
    g_signal_emit_by_name(app->health, "clicked");
    GtkWidget *window = app->health_window;
    GtkWidget *finding = health_fixture_control(window, "Health reused A");
    if (!finding || !health_fixture_control(window, "Passwords checked: 3") ||
        !health_fixture_control(window, "Health reused B") || !health_fixture_control(window, "Health short") ||
        health_fixture_control(window, "Health protected") ||
        health_fixture_control(window, "claviger-duplicate-fixture-password")) return FALSE;
    g_signal_emit_by_name(finding, "clicked");
    char *selected_title = claviger_desktop_title(app->vault, selection(app));
    gboolean selected_item = selected_title && !strcmp(selected_title, "Health reused A");
    claviger_desktop_free(selected_title);
    if (app->health_window || !selected_item || !fixture_matches(app, "Password: Hidden")) return FALSE;
    g_signal_emit_by_name(app->health, "clicked");
    GtkWidget *lock_button = health_fixture_control(app->health_window, "Lock vault");
    if (!lock_button) return FALSE;
    g_signal_emit_by_name(lock_button, "clicked");
    return !app->vault && !app->health_window && !gtk_widget_get_visible(app->health);
}

static int run_fixture(App *app, GtkWidget *reveal, GtkWidget *code) {
    DesktopFixture input = {0};
    if (!fixture_read(&input)) return 2;
    app->fixture = &input;
    if (app->cache_mode == 2) {
        int status = 0;
        ClavigerDesktopVault *wrong = desktop_cache_unlock(input.server, input.email, "incorrect fixture password", &status);
        claviger_desktop_close(wrong);
        if (wrong || status != 2) return 2;
    }
    if (app->cache_mode == 1) gtk_check_button_set_active(GTK_CHECK_BUTTON(app->remember), TRUE);
    gtk_editable_set_text(GTK_EDITABLE(app->server), input.server);
    gtk_editable_set_text(GTK_EDITABLE(app->email), input.email);
    gtk_editable_set_text(GTK_EDITABLE(app->password), input.password);
    g_signal_emit_by_name(app->cache_mode == 2 ? app->unlock : app->submit, "clicked");
    gint64 deadline = g_get_monotonic_time() + 35000000;
    while (app->pending && g_get_monotonic_time() < deadline) {
        while (g_main_context_iteration(NULL, FALSE)) {}
        g_usleep(15000);
    }
    int result = 1;
    if (app->cache_mode == 10) {
        if (app->vault && fixture_health(app)) result = 0;
        goto done;
    }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    if (app->cache_mode == 6) {
        if (app->vault && fixture_edit_stale(app, input.password)) result = 0;
        goto done;
    }
    if (app->cache_mode == 7) {
        if (app->vault && fixture_edit_metadata(app, input.password)) result = 0;
        goto done;
    }
    if (app->cache_mode == 11 || app->cache_mode == 12) {
        if (app->vault && fixture_password_change(app, input.password, app->cache_mode == 11)) result = 0;
        goto done;
    }
    if (app->cache_mode == 8 || app->cache_mode == 9) {
        if (app->vault && fixture_create_items(app, &input)) result = 0;
        goto done;
    }
    if (app->cache_mode == 4 || app->cache_mode == 5) {
        if (app->vault && (app->cache_mode == 4 ? fixture_lifecycle(app, input.password) :
                                               fixture_edit_item(app, input.password))) result = 0;
        goto done;
    }
#endif
    if (app->cache_mode == 3) {
        char path[4096];
        if (!app->vault || !fixture_line(path, sizeof(path)) ||
            !fixture_select(app, "Claviger conditional note contender")) goto done;
        gpointer label = gtk_drop_down_get_selected_item(GTK_DROP_DOWN(app->attachment_names));
        gboolean masked = label && !strcmp(gtk_string_object_get_string(GTK_STRING_OBJECT(label)),
                                          "Protected attachment 1");
        if (!masked || !gtk_widget_get_visible(app->attachments)) goto done;
        if (!attachment_fixture_attempt(app, path, "incorrect fixture proof",
            "Enter the master password for this protected attachment.")) goto done;
        if (!attachment_fixture_attempt(app, path, input.password, "Attachment saved.")) goto done;
        if (!attachment_fixture_attempt(app, path, input.password,
            "Choose an available file in a writable folder.")) goto done;
        g_signal_emit_by_name(app->lock, "clicked");
        if (!app->vault && !gtk_widget_get_visible(app->attachments)) result = 0;
        goto done;
    }
    if (!app->vault || claviger_desktop_count(app->vault) != 6) {
        if (app->fixture_filters) fputs("GTK fixture did not open six vault items.\n", stderr);
        goto done;
    }
    if (app->fixture_filters && !fixture_filters(app)) goto done;
    if (app->cache_mode == 2 && strcmp(gtk_label_get_text(GTK_LABEL(app->title)), "Claviger · Offline vault")) goto done;
    if (!fixture_select(app, "Claviger TOTP fixture")) goto done;
    g_signal_emit_by_name(code, "clicked");
    const char *otp = app->detail_text ? app->detail_text : "";
    gboolean valid = strlen(otp) == 8 && strspn(otp, "0123456789") == 8;
    if (!valid || !fixture_select(app, "Claviger protected fixture")) goto done;
    if (fixture_matches(app, "fixture-protected-password")) goto done;
    g_signal_emit_by_name(reveal, "clicked");
    if (fixture_matches(app, "fixture-protected-password")) goto done;
    gtk_editable_set_text(GTK_EDITABLE(app->proof), input.password);
    g_signal_emit_by_name(reveal, "clicked");
    if (!fixture_matches(app, "fixture-protected-password")) goto done;
    g_signal_emit_by_name(app->lock, "clicked");
    if (!app->vault && !gtk_widget_get_first_child(app->rows) &&
            gtk_widget_get_visible(app->login)) result = 0;
    if (!result && app->cache_mode == 2) {
        g_signal_emit_by_name(app->forget, "clicked");
        int status = 0;
        ClavigerDesktopVault *forgotten = desktop_cache_unlock(input.server, input.email, input.password, &status);
        claviger_desktop_close(forgotten);
        if (forgotten || status != CLAVIGER_CACHE_UNAVAILABLE) result = 1;
    }
done:
    app->fixture = NULL;
    fixture_shred(&input);
    if (result) {
        const char *status = gtk_label_get_text(GTK_LABEL(app->status));
        if (*status) fprintf(stderr, "%s\n", status);
    } else if (app->cache_mode == 10) puts("GTK Vault Health findings, navigation and lock passed.");
    else if (app->cache_mode == 11) puts("GTK masked password editor passed proof, cancellation and save.");
    else if (app->cache_mode == 12) puts("GTK hid the password editor on the earlier server.");
    else if (app->cache_mode == 9) puts("GTK recovered the original receipt after process restart and saved four item types.");
    else if (app->cache_mode == 8) puts("GTK retained the encrypted create plan after the reply was lost.");
    else if (app->cache_mode == 7) puts("GTK folder and favorite controls passed proof, readback and lock.");
    else if (app->cache_mode == 6) puts("GTK refused to save from an older item snapshot.");
    else if (app->cache_mode == 5) puts("GTK editor passed wrong proof, rename, multiline notes, clear notes and lock.");
    else if (app->cache_mode == 4) puts("GTK lifecycle controls passed proof, Archive, Trash, Restore, Unarchive and lock.");
    else if (app->cache_mode == 3) puts("GTK attachment selector, proof, export, no replacement and lock passed.");
    else puts(app->cache_mode == 2 ? "GTK passed offline reopen, password refusal, disclosure, lock and forget." :
        "GTK vault UI passed native sign-in, six items, code, password proof and lock.");
    if (!result && app->fixture_filters) puts("GTK vault folder and favorite filters passed.");
    return result;
}
#endif

static void on_spina_css_parse_error(GtkCssProvider *provider, GtkCssSection *section, GError *error, gpointer data) {
    (void)provider;
    (void)section;
    const char *name = data ? (const char *)data : "spina-css";
    g_warning("CSS parse error in %s: %s", name, error ? error->message : "unknown");
}

static void load_spina_css_provider(GdkDisplay *display, const char *name, const char *embedded, const char *disk_rel) {
    GtkCssProvider *provider = gtk_css_provider_new();
    g_signal_connect(provider, "parsing-error", G_CALLBACK(on_spina_css_parse_error), (gpointer)name);
    gboolean loaded = FALSE;
    if (embedded && *embedded) {
        gtk_css_provider_load_from_string(provider, embedded);
        loaded = TRUE;
    } else if (disk_rel) {
        char *exe = g_file_read_link("/proc/self/exe", NULL);
        char *candidates[2] = {NULL, NULL};
        if (exe) {
            char *dir = g_path_get_dirname(exe);
            candidates[0] = g_build_filename(dir, "generated", disk_rel, NULL);
            candidates[1] = g_build_filename(dir, "..", "share", "claviger", "generated", disk_rel, NULL);
            g_free(dir);
            g_free(exe);
        }
        for (size_t i = 0; i < 2; ++i) {
            if (!candidates[i] || !g_file_test(candidates[i], G_FILE_TEST_IS_REGULAR)) continue;
            gtk_css_provider_load_from_path(provider, candidates[i]);
            loaded = TRUE;
            break;
        }
        for (size_t i = 0; i < 2; ++i) g_free(candidates[i]);
    }
    if (loaded) {
        gtk_style_context_add_provider_for_display(
            display, GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION - 1);
    } else {
        g_warning("Missing Spina generated stylesheet: %s", name);
    }
    g_object_unref(provider);
}

static const char *spina_size_class_for_width(int width) {
    if (width < 375) return "spina-size-cover";
    if (width < 600) return "spina-size-compact";
    if (width < 840) return "spina-size-medium-fold";
    if (width < 1200) return "spina-size-expanded";
    return "spina-size-wide";
}

static void update_spina_size_class(App *app) {
    if (!app || !app->window) return;
    int width = gtk_widget_get_width(GTK_WIDGET(app->window));
    if (width <= 0) {
        int height = 0;
        gtk_window_get_default_size(GTK_WINDOW(app->window), &width, &height);
    }
    const char *target = spina_size_class_for_width(width);
    gboolean class_changed = !gtk_widget_has_css_class(app->window, target);
    if (width > 0) {
        GtkOrientation orient = width <= 680 ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL;
        int pos = width <= 680 ? 230 : 280;
        if (app->content && GTK_IS_PANED(app->content)) {
            gboolean orient_changed = gtk_orientable_get_orientation(GTK_ORIENTABLE(app->content)) != orient;
            if (orient_changed) {
                gtk_orientable_set_orientation(GTK_ORIENTABLE(app->content), orient);
            }
            if (orient_changed || class_changed) {
                gtk_paned_set_position(GTK_PANED(app->content), pos);
            }
        }
#ifdef CLAVIGER_FIXTURE_BUILD
        if (app->fixture_vault_box && GTK_IS_PANED(app->fixture_vault_box)) {
            gboolean orient_changed = gtk_orientable_get_orientation(GTK_ORIENTABLE(app->fixture_vault_box)) != orient;
            if (orient_changed) {
                gtk_orientable_set_orientation(GTK_ORIENTABLE(app->fixture_vault_box), orient);
            }
            if (orient_changed || class_changed) {
                gtk_paned_set_position(GTK_PANED(app->fixture_vault_box), pos);
            }
            GtkWidget *start_child = gtk_paned_get_start_child(GTK_PANED(app->fixture_vault_box));
            GtkWidget *end_child = gtk_paned_get_end_child(GTK_PANED(app->fixture_vault_box));
            if (width < 600) {
                gboolean show_detail = (app->fixture_route == CLAVIGER_ROUTE_ITEM_DETAIL);
                if (start_child) gtk_widget_set_visible(start_child, !show_detail);
                if (end_child) gtk_widget_set_visible(end_child, show_detail);
            } else {
                if (start_child) gtk_widget_set_visible(start_child, TRUE);
                if (end_child) gtk_widget_set_visible(end_child, TRUE);
            }
        }
#endif
    }
    if (!class_changed) return;
    static const char *const kClasses[5] = {
        "spina-size-cover",
        "spina-size-compact",
        "spina-size-medium-fold",
        "spina-size-expanded",
        "spina-size-wide",
    };
    for (size_t i = 0; i < 5; ++i) {
        gtk_widget_remove_css_class(app->window, kClasses[i]);
    }
    gtk_widget_add_css_class(app->window, target);
}

static gboolean g_os_theme_captured = FALSE;
static gboolean g_os_prefers_dark = FALSE;
static gboolean g_syncing_theme = FALSE;

static void sync_spina_theme_class(GtkWidget *window) {
    if (!window || g_syncing_theme) return;
    g_syncing_theme = TRUE;
    GtkSettings *settings = gtk_settings_get_default();
    if (settings && !g_os_theme_captured) {
        g_object_get(settings, "gtk-application-prefer-dark-theme", &g_os_prefers_dark, NULL);
        g_os_theme_captured = TRUE;
    }
    int override = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(window), "claviger-theme-override"));
    gboolean dark = g_os_prefers_dark;
    if (override == 1) {
        dark = FALSE;
    } else if (override == 2) {
        dark = TRUE;
    }
    if (settings) {
        gboolean cur = FALSE;
        g_object_get(settings, "gtk-application-prefer-dark-theme", &cur, NULL);
        if (cur != dark) {
            g_object_set(settings, "gtk-application-prefer-dark-theme", dark, NULL);
        }
    }
    if (dark) {
        gtk_widget_add_css_class(window, "claviger-dark");
        gtk_widget_remove_css_class(window, "claviger-light");
    } else {
        gtk_widget_add_css_class(window, "claviger-light");
        gtk_widget_remove_css_class(window, "claviger-dark");
    }
    g_syncing_theme = FALSE;
}

static void on_window_width_notify(GObject *obj, GParamSpec *pspec, gpointer data) {
    (void)obj;
    (void)pspec;
    update_spina_size_class(data);
}

static void on_surface_width_notify(GObject *obj, GParamSpec *pspec, gpointer data) {
    (void)obj;
    (void)pspec;
    GtkWidget *window = GTK_WIDGET(data);
    App *app = g_object_get_data(G_OBJECT(window), "claviger-app");
    if (app) update_spina_size_class(app);
}

static void on_window_realized_spina(GtkWidget *widget, gpointer data) {
    App *app = data;
    g_object_set_data(G_OBJECT(widget), "claviger-app", app);
    GtkNative *native = gtk_widget_get_native(widget);
    if (native) {
        GdkSurface *surface = gtk_native_get_surface(native);
        if (surface) {
            g_signal_connect_object(surface, "notify::width", G_CALLBACK(on_surface_width_notify), widget, 0);
        }
    }
    update_spina_size_class(app);
}

static void on_dark_theme_notify(GObject *obj, GParamSpec *pspec, gpointer data) {
    (void)obj;
    (void)pspec;
    sync_spina_theme_class(GTK_WIDGET(data));
}

static void install_css(void) {
    GdkDisplay *display = gdk_display_get_default();
    if (!display) return;
    /* GTK CSS custom properties (:root / var()) require GTK >= 4.16; Ubuntu 24.04 ships 4.14. */
    if (gtk_check_version(4, 16, 0) == NULL) {
#ifdef CLAVIGER_HAVE_EMBEDDED_SPINA_CSS
        load_spina_css_provider(display, "spina-tokens.generated.css", SPINA_TOKENS_CSS, NULL);
        load_spina_css_provider(display, "spina-adaptive.generated.css", SPINA_ADAPTIVE_CSS, NULL);
#else
        load_spina_css_provider(display, "spina-tokens.generated.css", NULL, "spina-tokens.generated.css");
        load_spina_css_provider(display, "spina-adaptive.generated.css", NULL, "spina-adaptive.generated.css");
#endif
    }
    GtkCssProvider *provider = gtk_css_provider_new();
    g_signal_connect(provider, "parsing-error", G_CALLBACK(on_spina_css_parse_error), (gpointer)"claviger-app.css");
    gtk_css_provider_load_from_string(provider,
        ".claviger-detail-list { padding: 12px 16px; }"
        ".claviger-detail-row { padding: 10px 14px; }"
        ".claviger-detail-key { font-size: 11px; font-weight: 600; opacity: 0.72; }"
        ".claviger-detail-value { font-size: 14px; }"
        ".claviger-mono { font-family: monospace; }"
        ".claviger-totp { font-family: monospace; font-size: 20px; font-weight: 700; font-variant-numeric: tabular-nums; letter-spacing: 2px; }"
        ".claviger-qa-window { border: 1px solid alpha(currentColor, 0.22); border-radius: 12px; }"
        ".claviger-qa-hint { font-size: 11px; opacity: 0.72; }"
        ".claviger-card { border-radius: 10px; border: 1px solid @claviger_outline; background-color: @claviger_surface; padding: 14px 16px; }"
        ".claviger-settings-group { border-radius: 12px; border: 1px solid @claviger_outline; background-color: @claviger_surface; }"
        ".claviger-settings-row { padding: 12px 16px; }"
        ".claviger-sidebar { padding: 8px; }"
        ".claviger-chip { border-radius: 999px; padding: 3px 10px; font-size: 11px; font-weight: 600; border: 1px solid @claviger_outline; background-color: @claviger_selected_row; color: @claviger_primary; }"
        "window.claviger-light, window.claviger-light scrolledwindow, window.claviger-light list, window.claviger-light paned { background-color: @claviger_background; color: @claviger_on_background; }"
        "window.claviger-light headerbar { background-color: @claviger_surface; color: @claviger_on_surface; border-bottom: 1px solid @claviger_outline; box-shadow: none; }"
        "window.claviger-light .claviger-sidebar { background-color: @claviger_surface; color: @claviger_on_surface; border-right: 1px solid @claviger_outline; }"
        "window.claviger-light list row { border-radius: 8px; margin: 1px 2px; }"
        "window.claviger-light list row:selected { background-color: @claviger_selected_row; color: @claviger_on_surface; }"
        "window.claviger-light .claviger-card, window.claviger-light .claviger-settings-group { background-color: @claviger_surface; color: @claviger_on_surface; border-color: @claviger_outline; }"
        "window.claviger-light .dim-label { color: @claviger_secondary; opacity: 1.0; }"
        "window.claviger-dark, window.claviger-dark scrolledwindow, window.claviger-dark list, window.claviger-dark paned, window.claviger-dark viewport { background-color: @claviger_dark_background; color: @claviger_dark_on_background; }"
        "window.claviger-dark headerbar { background-color: @claviger_dark_surface; color: @claviger_dark_on_surface; border-bottom: 1px solid @claviger_dark_outline; box-shadow: none; }"
        "window.claviger-dark .claviger-sidebar { background-color: @claviger_dark_surface; color: @claviger_dark_on_surface; border-right: 1px solid @claviger_dark_outline; }"
        "window.claviger-dark .claviger-card, window.claviger-dark .claviger-settings-group { background-color: @claviger_dark_surface; color: @claviger_dark_on_surface; border-color: @claviger_dark_outline; }"
        "window.claviger-dark .claviger-chip { background-color: @claviger_dark_selected_row; color: @claviger_dark_on_surface; border-color: @claviger_dark_outline; }"
        "window.claviger-dark list row { border-radius: 8px; margin: 1px 2px; color: @claviger_dark_on_background; }"
        "window.claviger-dark list row:selected { background-color: @claviger_dark_selected_row; color: @claviger_dark_on_surface; }"
        "window.claviger-dark entry, window.claviger-dark searchentry { background-color: @claviger_dark_background; color: @claviger_dark_on_background; border-color: @claviger_dark_outline; }"
        "window.claviger-dark button.suggested-action { background-color: @claviger_dark_primary; color: @claviger_dark_on_primary; }"
        "window.claviger-dark label { color: @claviger_dark_on_background; }"
        "window.claviger-dark .dim-label { color: @claviger_dark_secondary; opacity: 1.0; }"
        "window.claviger-dark separator { background-color: @claviger_dark_outline; }"
        "window.claviger-dark popover > contents { background-color: @claviger_dark_surface; color: @claviger_dark_on_surface; border: 1px solid @claviger_dark_outline; }");
    gtk_style_context_add_provider_for_display(
        display, GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);
}

static void copy_qa_secret_to_clipboard(App *app, const char *value, const char *label) {
    if (!app || !value || !*value || !app->window) return;
    GdkClipboard *clipboard = gtk_widget_get_clipboard(app->window);
    if (!clipboard) return;
    gdk_clipboard_set_text(clipboard, value);
    cancel_clipboard_clear(app);
    app->clipboard_secret = g_strdup(value);
    app->clipboard_clear = g_timeout_add_seconds(30, clear_clipboard_timeout, app);
    char *msg = g_strdup_printf("%s copied via Quick Access (clears in 30s).", label);
    gtk_label_set_text(GTK_LABEL(app->status), msg);
    g_free(msg);
    activity(app);
}

static void hide_quick_access(App *app) {
    if (!app) return;
    GtkWidget *qa_win = g_steal_pointer(&app->qa_window);
    app->qa_search = NULL;
    app->qa_rows = NULL;
    app->qa_hint = NULL;
    claviger_qa_reset(&app->qa);
    if (qa_win) gtk_window_destroy(GTK_WINDOW(qa_win));
}

static void qa_select_visual_row(App *app) {
    if (!app || !app->qa_rows || app->qa.count == 0) return;
    GtkListBoxRow *row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(app->qa_rows), (int)app->qa.selected);
    if (row) gtk_list_box_select_row(GTK_LIST_BOX(app->qa_rows), row);
}

static void qa_populate_rows(App *app) {
    if (!app || !app->qa_rows) return;
    GtkWidget *child = gtk_widget_get_first_child(app->qa_rows);
    while (child) {
        GtkWidget *next = gtk_widget_get_next_sibling(child);
        gtk_list_box_remove(GTK_LIST_BOX(app->qa_rows), child);
        child = next;
    }
    if (!app->vault) {
        claviger_qa_reset(&app->qa);
        return;
    }
    const char *query = app->qa_search ? gtk_editable_get_text(GTK_EDITABLE(app->qa_search)) : "";
    claviger_qa_populate(&app->qa, app->vault, query ? query : "");
    for (size_t i = 0; i < app->qa.count; ++i) {
        char *title = claviger_desktop_title(app->vault, app->qa.items[i]);
        char *label_text = g_strdup_printf("%zu.  %s", i + 1, title ? title : "(Untitled)");
        claviger_desktop_free(title);
        GtkWidget *lbl = gtk_label_new(label_text);
        gtk_label_set_xalign(GTK_LABEL(lbl), 0);
        gtk_widget_set_margin_start(lbl, 8);
        gtk_widget_set_margin_end(lbl, 8);
        gtk_widget_set_margin_top(lbl, 6);
        gtk_widget_set_margin_bottom(lbl, 6);
        gtk_list_box_append(GTK_LIST_BOX(app->qa_rows), lbl);
        g_free(label_text);
    }
    qa_select_visual_row(app);
}

static void qa_perform_action(App *app, int action) {
    if (!app || !app->vault) return;
    size_t item = claviger_qa_selected_item(&app->qa);
    if (item == SIZE_MAX) return;

    char *secret = NULL;
    const char *label = "Password";
    if (action == CLAVIGER_QA_ACTION_TOTP) {
        char *code = claviger_desktop_code(app->vault, item, NULL);
        if (code && *code) secret = g_strdup(code);
        claviger_desktop_free(code);
        label = "Verification code";
    } else {
        char *detail = claviger_desktop_detail_layout(app->vault, item, NULL);
        if (detail) {
            char *extracted = claviger_qa_extract_field(
                detail,
                action == CLAVIGER_QA_ACTION_USER ? "Username" : "Password"
            );
            if (extracted) {
                secret = g_strdup(extracted);
                claviger_qa_shred_bytes(extracted, strlen(extracted));
                free(extracted);
            }
            claviger_desktop_free(detail);
        }
        label = action == CLAVIGER_QA_ACTION_USER ? "Username" : "Password";
    }

    if (!secret || !*secret) {
        shred(secret);
        if (app->qa_hint) {
            gtk_label_set_text(GTK_LABEL(app->qa_hint),
                               "Field unavailable (or protected by master password reprompt).");
        }
        return;
    }

    copy_qa_secret_to_clipboard(app, secret, label);
    shred(secret);
    hide_quick_access(app);
}

static void qa_search_changed(GtkEditable *editable, gpointer data) {
    (void)editable;
    qa_populate_rows((App *)data);
}

static void qa_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    (void)box;
    App *app = data;
    if (!row) return;
    int idx = gtk_list_box_row_get_index(row);
    if (idx >= 0 && (size_t)idx < app->qa.count) app->qa.selected = (size_t)idx;
}

static void qa_row_activated(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    (void)box;
    App *app = data;
    if (row) {
        int idx = gtk_list_box_row_get_index(row);
        if (idx >= 0 && (size_t)idx < app->qa.count) app->qa.selected = (size_t)idx;
    }
    qa_perform_action(app, CLAVIGER_QA_ACTION_PASSWORD);
}

static void qa_btn_user(GtkWidget *w, gpointer data) { (void)w; qa_perform_action((App *)data, CLAVIGER_QA_ACTION_USER); }
static void qa_btn_pass(GtkWidget *w, gpointer data) { (void)w; qa_perform_action((App *)data, CLAVIGER_QA_ACTION_PASSWORD); }
static void qa_btn_totp(GtkWidget *w, gpointer data) { (void)w; qa_perform_action((App *)data, CLAVIGER_QA_ACTION_TOTP); }
static void qa_btn_close(GtkWidget *w, gpointer data) { (void)w; hide_quick_access((App *)data); }

static gboolean qa_key_pressed(GtkEventControllerKey *controller, guint keyval, guint keycode, GdkModifierType state, gpointer data) {
    (void)controller;
    (void)keycode;
    App *app = data;
    gboolean ctrl = (state & GDK_CONTROL_MASK) != 0;
    gboolean shift = (state & GDK_SHIFT_MASK) != 0;
    gboolean alt = (state & GDK_ALT_MASK) != 0;

    if (keyval == GDK_KEY_Escape) {
        hide_quick_access(app);
        return TRUE;
    }
    if (keyval == GDK_KEY_Up) {
        claviger_qa_move(&app->qa, -1);
        qa_select_visual_row(app);
        return TRUE;
    }
    if (keyval == GDK_KEY_Down) {
        claviger_qa_move(&app->qa, 1);
        qa_select_visual_row(app);
        return TRUE;
    }
    if (keyval == GDK_KEY_Return || keyval == GDK_KEY_KP_Enter) {
        qa_perform_action(app, CLAVIGER_QA_ACTION_PASSWORD);
        return TRUE;
    }
    if (ctrl && (keyval == GDK_KEY_c || keyval == GDK_KEY_C)) {
        if (alt) qa_perform_action(app, CLAVIGER_QA_ACTION_TOTP);
        else if (shift) qa_perform_action(app, CLAVIGER_QA_ACTION_PASSWORD);
        else qa_perform_action(app, CLAVIGER_QA_ACTION_USER);
        return TRUE;
    }
    if ((ctrl || alt) && keyval >= GDK_KEY_1 && keyval <= GDK_KEY_9) {
        int digit = (int)(keyval - GDK_KEY_0);
        if (claviger_qa_pick_digit(&app->qa, digit) != SIZE_MAX) {
            qa_select_visual_row(app);
            qa_perform_action(app, CLAVIGER_QA_ACTION_PASSWORD);
            return TRUE;
        }
    }
    return FALSE;
}

static void show_quick_access(App *app) {
    if (!app || app->smoke) return;
    if (!app->vault) {
        if (app->window) gtk_window_present(GTK_WINDOW(app->window));
        if (app->password) gtk_widget_grab_focus(app->password);
        if (app->status) gtk_label_set_text(GTK_LABEL(app->status), "Unlock Claviger to use Quick Access (Ctrl+\\).");
        return;
    }
    if (app->qa_window) {
        hide_quick_access(app);
        return;
    }
    app->qa_window = gtk_window_new();
    gtk_window_set_title(GTK_WINDOW(app->qa_window), "Claviger Quick Access");
    gtk_window_set_transient_for(GTK_WINDOW(app->qa_window), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(app->qa_window), TRUE);
    gtk_window_set_decorated(GTK_WINDOW(app->qa_window), FALSE);
    gtk_window_set_default_size(GTK_WINDOW(app->qa_window), 520, 360);
    gtk_widget_add_css_class(app->qa_window, "claviger-qa-window");

    GtkEventController *keys = gtk_event_controller_key_new();
    gtk_event_controller_set_propagation_phase(keys, GTK_PHASE_CAPTURE);
    g_signal_connect(keys, "key-pressed", G_CALLBACK(qa_key_pressed), app);
    gtk_widget_add_controller(app->qa_window, keys);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(box, 14);
    gtk_widget_set_margin_end(box, 14);
    gtk_widget_set_margin_top(box, 14);
    gtk_widget_set_margin_bottom(box, 14);
    gtk_window_set_child(GTK_WINDOW(app->qa_window), box);

    app->qa_search = entry("Quick Access — search Claviger vault (Esc to close)", FALSE);
    g_signal_connect(app->qa_search, "changed", G_CALLBACK(qa_search_changed), app);
    gtk_box_append(GTK_BOX(box), app->qa_search);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scroll, TRUE);
    gtk_box_append(GTK_BOX(box), scroll);
    app->qa_rows = gtk_list_box_new();
    g_signal_connect(app->qa_rows, "row-selected", G_CALLBACK(qa_row_selected), app);
    g_signal_connect(app->qa_rows, "row-activated", G_CALLBACK(qa_row_activated), app);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), app->qa_rows);

    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(box), bar);
    button(bar, "Copy User (Ctrl+C)", G_CALLBACK(qa_btn_user), app);
    button(bar, "Copy Pass (Ctrl+Shift+C)", G_CALLBACK(qa_btn_pass), app);
    button(bar, "TOTP (Ctrl+Alt+C)", G_CALLBACK(qa_btn_totp), app);
    button(bar, "Close", G_CALLBACK(qa_btn_close), app);

    app->qa_hint = gtk_label_new("Esc close  ·  Up/Down select  ·  Enter or Ctrl+1..9 copy password (30s auto-clear)");
    gtk_widget_add_css_class(app->qa_hint, "claviger-qa-hint");
    gtk_label_set_xalign(GTK_LABEL(app->qa_hint), 0);
    gtk_box_append(GTK_BOX(box), app->qa_hint);

    qa_populate_rows(app);
    gtk_window_present(GTK_WINDOW(app->qa_window));
    gtk_widget_grab_focus(app->qa_search);
}

typedef struct {
    App *app;
    GtkWidget *output, *chk_passphrase, *chk_upper, *chk_lower, *chk_digits, *chk_symbols;
} GtkGeneratorState;

static void gtk_generator_refresh(GtkWidget *widget, gpointer data) {
    (void)widget;
    GtkGeneratorState *st = data;
    gboolean pp = gtk_check_button_get_active(GTK_CHECK_BUTTON(st->chk_passphrase));
    char *gen = pp
        ? claviger_desktop_generate_passphrase(5)
        : claviger_desktop_generate_password(
              20,
              gtk_check_button_get_active(GTK_CHECK_BUTTON(st->chk_upper)),
              gtk_check_button_get_active(GTK_CHECK_BUTTON(st->chk_lower)),
              gtk_check_button_get_active(GTK_CHECK_BUTTON(st->chk_digits)),
              gtk_check_button_get_active(GTK_CHECK_BUTTON(st->chk_symbols)));
    if (gen) {
        gtk_editable_set_text(GTK_EDITABLE(st->output), gen);
        claviger_desktop_free(gen);
    }
}

static void gtk_generator_copy(GtkWidget *widget, gpointer data) {
    (void)widget;
    GtkGeneratorState *st = data;
    const char *text = gtk_editable_get_text(GTK_EDITABLE(st->output));
    if (text && *text) {
        copy_qa_secret_to_clipboard(st->app, text, claviger_tr(CLAVIGER_STR_GENERATOR_PASSWORD));
    }
    if (st->app->generator_window) {
        GtkWidget *w = g_steal_pointer(&st->app->generator_window);
        gtk_window_destroy(GTK_WINDOW(w));
    }
}

static gboolean gtk_generator_close(GtkWindow *win, gpointer data) {
    (void)win;
    App *app = data;
    app->generator_window = NULL;
    return FALSE;
}

static void show_generator(GtkWidget *widget, gpointer data) {
    (void)widget;
    App *app = data;
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active) {
        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_GENERATOR, .variant = app->fixture_variant};
        apply_fixture_route(app, &req);
        return;
    }
#endif
    if (!app->vault || app->smoke) return;
    if (app->generator_window) { gtk_window_present(GTK_WINDOW(app->generator_window)); return; }
    GtkWidget *win = gtk_window_new();
    app->generator_window = win;
    gtk_window_set_title(GTK_WINDOW(win), claviger_tr(CLAVIGER_STR_GENERATOR_TITLE));
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(win), 400, 230);
    GtkGeneratorState *st = g_new0(GtkGeneratorState, 1);
    st->app = app;
    g_object_set_data_full(G_OBJECT(win), "gen-state", st, g_free);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(box, 14);
    gtk_widget_set_margin_end(box, 14);
    gtk_widget_set_margin_top(box, 12);
    gtk_widget_set_margin_bottom(box, 12);
    gtk_window_set_child(GTK_WINDOW(win), box);
    st->output = gtk_entry_new();
    gtk_editable_set_editable(GTK_EDITABLE(st->output), FALSE);
    gtk_box_append(GTK_BOX(box), st->output);
    st->chk_passphrase = gtk_check_button_new_with_label(claviger_tr(CLAVIGER_STR_GENERATOR_PASSPHRASE));
    st->chk_upper = gtk_check_button_new_with_label(claviger_tr(CLAVIGER_STR_GENERATOR_UPPERCASE));
    st->chk_lower = gtk_check_button_new_with_label(claviger_tr(CLAVIGER_STR_GENERATOR_LOWERCASE));
    st->chk_digits = gtk_check_button_new_with_label(claviger_tr(CLAVIGER_STR_GENERATOR_DIGITS));
    st->chk_symbols = gtk_check_button_new_with_label(claviger_tr(CLAVIGER_STR_GENERATOR_SYMBOLS));
    gtk_check_button_set_active(GTK_CHECK_BUTTON(st->chk_upper), TRUE);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(st->chk_lower), TRUE);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(st->chk_digits), TRUE);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(st->chk_symbols), TRUE);
    gtk_box_append(GTK_BOX(box), st->chk_passphrase);
    GtkWidget *opts = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(opts), st->chk_upper);
    gtk_box_append(GTK_BOX(opts), st->chk_lower);
    gtk_box_append(GTK_BOX(box), opts);
    GtkWidget *opts2 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(opts2), st->chk_digits);
    gtk_box_append(GTK_BOX(opts2), st->chk_symbols);
    gtk_box_append(GTK_BOX(box), opts2);
    g_signal_connect(st->chk_passphrase, "toggled", G_CALLBACK(gtk_generator_refresh), st);
    g_signal_connect(st->chk_upper, "toggled", G_CALLBACK(gtk_generator_refresh), st);
    g_signal_connect(st->chk_lower, "toggled", G_CALLBACK(gtk_generator_refresh), st);
    g_signal_connect(st->chk_digits, "toggled", G_CALLBACK(gtk_generator_refresh), st);
    g_signal_connect(st->chk_symbols, "toggled", G_CALLBACK(gtk_generator_refresh), st);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(box), bar);
    button(bar, claviger_tr(CLAVIGER_STR_GENERATOR_REGENERATE), G_CALLBACK(gtk_generator_refresh), st);
    GtkWidget *copy_btn = button(bar, claviger_tr(CLAVIGER_STR_GENERATOR_COPY), G_CALLBACK(gtk_generator_copy), st);
    gtk_widget_add_css_class(copy_btn, "suggested-action");
    g_signal_connect(win, "close-request", G_CALLBACK(gtk_generator_close), app);
    gtk_generator_refresh(NULL, st);
    gtk_window_present(GTK_WINDOW(win));
}

static void export_picker_response(GtkNativeDialog *dialog, int response, gpointer data) {
    App *app = data;
    app->export_picker = NULL;
    if (response == GTK_RESPONSE_ACCEPT && app->vault) {
G_GNUC_BEGIN_IGNORE_DEPRECATIONS
        GFile *file = gtk_file_chooser_get_file(GTK_FILE_CHOOSER(dialog));
G_GNUC_END_IGNORE_DEPRECATIONS
        char *dest = file ? g_file_get_path(file) : NULL;
        if (file) g_object_unref(file);
        char *proof = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
        gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
        if (dest && proof && *proof) {
            int st = claviger_desktop_export_vault(app->vault, app->pending_export_format, dest, proof);
            gtk_label_set_text(GTK_LABEL(app->status),
                st == 0 ? claviger_tr(CLAVIGER_STR_EXPORT_SUCCESS) : claviger_tr(CLAVIGER_STR_EXPORT_FAILED));
        } else {
            gtk_label_set_text(GTK_LABEL(app->status), "Enter the master password to confirm this change.");
        }
        shred(proof);
        g_free(dest);
    }
    g_object_unref(dialog);
}

static void start_export_format(GtkWidget *widget, gpointer data) {
    App *app = data;
    int fmt = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(widget), "export-fmt"));
    GtkWidget *dlg = g_steal_pointer(&app->export_dialog);
    if (dlg) gtk_window_destroy(GTK_WINDOW(dlg));
    if (!app->vault) return;
    app->pending_export_format = fmt;
G_GNUC_BEGIN_IGNORE_DEPRECATIONS
    GtkFileChooserNative *picker = gtk_file_chooser_native_new(
        claviger_tr(CLAVIGER_STR_EXPORT_VAULT), GTK_WINDOW(app->window),
        GTK_FILE_CHOOSER_ACTION_SAVE, claviger_tr(CLAVIGER_STR_SAVE), claviger_tr(CLAVIGER_STR_CANCEL));
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(picker),
        fmt == VAULT_EXPORT_ENCRYPTED ? "vault-export.claviger" : "vault-export.json");
G_GNUC_END_IGNORE_DEPRECATIONS
    app->export_picker = picker;
    g_signal_connect(picker, "response", G_CALLBACK(export_picker_response), app);
    gtk_native_dialog_show(GTK_NATIVE_DIALOG(picker));
}

static void begin_export_vault(GtkWidget *widget, gpointer data) {
    (void)widget;
    App *app = data;
    if (!app->vault || app->pending || app->smoke) return;
    if (!*gtk_editable_get_text(GTK_EDITABLE(app->proof))) {
        gtk_label_set_text(GTK_LABEL(app->status), "Enter the master password to confirm this change.");
        gtk_widget_grab_focus(app->proof);
        return;
    }
    if (app->export_dialog) { gtk_window_present(GTK_WINDOW(app->export_dialog)); return; }
    GtkWidget *win = gtk_window_new();
    app->export_dialog = win;
    gtk_window_set_title(GTK_WINDOW(win), claviger_tr(CLAVIGER_STR_EXPORT_VAULT));
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_widget_set_margin_top(box, 14);
    gtk_widget_set_margin_bottom(box, 14);
    gtk_window_set_child(GTK_WINDOW(win), box);
    GtkWidget *b_enc = button(box, claviger_tr(CLAVIGER_STR_EXPORT_ENCRYPTED), G_CALLBACK(start_export_format), app);
    g_object_set_data(G_OBJECT(b_enc), "export-fmt", GINT_TO_POINTER(VAULT_EXPORT_ENCRYPTED));
    gtk_widget_add_css_class(b_enc, "suggested-action");
    GtkWidget *b_json = button(box, claviger_tr(CLAVIGER_STR_EXPORT_JSON), G_CALLBACK(start_export_format), app);
    g_object_set_data(G_OBJECT(b_json), "export-fmt", GINT_TO_POINTER(VAULT_EXPORT_JSON));
    gtk_window_present(GTK_WINDOW(win));
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
typedef struct {
    App *app;
    int mode; /* 1=perm_delete, 2=empty_trash, 3=delete_folder */
    size_t index;
    GtkWidget *dialog;
} ConfirmActionCtx;

static void confirm_action_yes(GtkWidget *btn, gpointer data) {
    (void)btn;
    ConfirmActionCtx *ctx = data;
    App *app = ctx->app;
    int mode = ctx->mode;
    size_t idx = ctx->index;
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
    if (!app->vault || app->offline || app->pending) return;
    char *proof = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    if (!*proof) {
        shred(proof);
        gtk_label_set_text(GTK_LABEL(app->status), "Enter the master password to confirm this change.");
        gtk_widget_grab_focus(app->proof);
        return;
    }
    Sync *sync = g_new0(Sync, 1);
    if (mode == 1) {
        sync->item = idx;
        sync->proof = proof;
        sync->action = ITEM_PERMANENT_DELETE;
        start_sync(app, sync, claviger_tr(CLAVIGER_STR_PERMANENT_DELETE));
    } else if (mode == 2) {
        sync->proof = proof;
        sync->empty_trash = TRUE;
        start_sync(app, sync, claviger_tr(CLAVIGER_STR_EMPTY_TRASH));
    } else if (mode == 3) {
        sync->folder_op = 3;
        sync->folder_index = idx;
        sync->folder_proof = proof;
        start_sync(app, sync, claviger_tr(CLAVIGER_STR_DELETE_FOLDER));
    } else {
        shred(proof);
        g_free(sync);
    }
}

static void confirm_action_no(GtkWidget *btn, gpointer data) {
    (void)btn;
    GtkWidget *dlg = data;
    gtk_window_destroy(GTK_WINDOW(dlg));
}

static void show_confirm_dialog(App *app, const char *title, const char *body_text, int mode, size_t idx) {
    GtkWidget *win = gtk_window_new();
    gtk_window_set_title(GTK_WINDOW(win), title);
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_widget_set_margin_top(box, 14);
    gtk_widget_set_margin_bottom(box, 14);
    gtk_window_set_child(GTK_WINDOW(win), box);
    GtkWidget *lbl = gtk_label_new(body_text);
    gtk_label_set_wrap(GTK_LABEL(lbl), TRUE);
    gtk_box_append(GTK_BOX(box), lbl);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(bar, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), bar);
    button(bar, claviger_tr(CLAVIGER_STR_CANCEL), G_CALLBACK(confirm_action_no), win);
    ConfirmActionCtx *ctx = g_new0(ConfirmActionCtx, 1);
    ctx->app = app;
    ctx->mode = mode;
    ctx->index = idx;
    ctx->dialog = win;
    g_object_set_data_full(G_OBJECT(win), "confirm-ctx", ctx, g_free);
    GtkWidget *ok = button(bar, title, G_CALLBACK(confirm_action_yes), ctx);
    gtk_widget_add_css_class(ok, "destructive-action");
    gtk_window_present(GTK_WINDOW(win));
}

static void begin_perm_delete(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (!app->vault || app->offline || app->pending) return;
    size_t item = selection(app);
    if (claviger_desktop_lifecycle_state(app->vault, item) != VAULT_TRASHED) return;
    show_confirm_dialog(app, claviger_tr(CLAVIGER_STR_PERMANENT_DELETE),
                        claviger_tr(CLAVIGER_STR_PERMANENT_DELETE_CONFIRM), 1, item);
}

static void begin_empty_trash(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (!app->vault || app->offline || app->pending) return;
    show_confirm_dialog(app, claviger_tr(CLAVIGER_STR_EMPTY_TRASH),
                        claviger_tr(CLAVIGER_STR_EMPTY_TRASH_CONFIRM), 2, 0);
}
#endif

typedef struct {
    App *app;
    int op; /* 1=create, 2=rename */
    size_t index;
    GtkWidget *dialog, *input;
} FolderPromptCtx;

static void folder_prompt_save(GtkWidget *btn, gpointer data) {
    (void)btn;
    FolderPromptCtx *ctx = data;
    App *app = ctx->app;
    int op = ctx->op;
    size_t idx = ctx->index;
    char *name = g_strdup(gtk_editable_get_text(GTK_EDITABLE(ctx->input)));
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
    g_strstrip(name);
    if (!name[0] || !app->vault || app->offline || app->pending) { g_free(name); return; }
    char *proof = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    if (!*proof) {
        shred(proof);
        g_free(name);
        gtk_label_set_text(GTK_LABEL(app->status), "Enter the master password to confirm this change.");
        gtk_widget_grab_focus(app->proof);
        return;
    }
    Sync *sync = g_new0(Sync, 1);
    sync->folder_op = op;
    sync->folder_index = idx;
    sync->folder_name = name;
    sync->folder_proof = proof;
    start_sync(app, sync, claviger_tr(CLAVIGER_STR_FOLDERS));
}

static void folder_prompt_cancel(GtkWidget *btn, gpointer data) {
    (void)btn;
    gtk_window_destroy(GTK_WINDOW(data));
}

static void begin_folder_prompt(App *app, int op) {
    if (!app->vault || app->offline || app->pending) return;
    guint cur = gtk_drop_down_get_selected(GTK_DROP_DOWN(app->filter));
    size_t idx = 0;
    if (op == 2) {
        if (cur == GTK_INVALID_LIST_POSITION || cur < VAULT_FILTER_FOLDER) return;
        idx = cur - VAULT_FILTER_FOLDER;
    }
    GtkWidget *win = gtk_window_new();
    gtk_window_set_title(GTK_WINDOW(win), op == 1 ? claviger_tr(CLAVIGER_STR_NEW_FOLDER) : claviger_tr(CLAVIGER_STR_RENAME_FOLDER));
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(box, 14);
    gtk_widget_set_margin_end(box, 14);
    gtk_widget_set_margin_top(box, 12);
    gtk_widget_set_margin_bottom(box, 12);
    gtk_window_set_child(GTK_WINDOW(win), box);
    GtkWidget *inp = entry(claviger_tr(CLAVIGER_STR_FOLDER_NAME_LABEL), FALSE);
    if (op == 2) {
        char *existing = claviger_desktop_folder_name(app->vault, idx);
        if (existing) { gtk_editable_set_text(GTK_EDITABLE(inp), existing); claviger_desktop_free(existing); }
    }
    gtk_box_append(GTK_BOX(box), inp);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(bar, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), bar);
    FolderPromptCtx *ctx = g_new0(FolderPromptCtx, 1);
    ctx->app = app; ctx->op = op; ctx->index = idx; ctx->dialog = win; ctx->input = inp;
    g_object_set_data_full(G_OBJECT(win), "folder-ctx", ctx, g_free);
    button(bar, claviger_tr(CLAVIGER_STR_CANCEL), G_CALLBACK(folder_prompt_cancel), win);
    GtkWidget *save = button(bar, claviger_tr(CLAVIGER_STR_SAVE), G_CALLBACK(folder_prompt_save), ctx);
    gtk_widget_add_css_class(save, "suggested-action");
    gtk_window_present(GTK_WINDOW(win));
    gtk_widget_grab_focus(inp);
}

static void on_folder_new(GtkWidget *btn, gpointer data) { (void)btn; begin_folder_prompt((App *)data, 1); }
static void on_folder_rename(GtkWidget *btn, gpointer data) { (void)btn; begin_folder_prompt((App *)data, 2); }
static void on_folder_delete(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (!app->vault || app->offline || app->pending) return;
    guint cur = gtk_drop_down_get_selected(GTK_DROP_DOWN(app->filter));
    if (cur == GTK_INVALID_LIST_POSITION || cur < VAULT_FILTER_FOLDER) return;
    size_t idx = cur - VAULT_FILTER_FOLDER;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    show_confirm_dialog(app, claviger_tr(CLAVIGER_STR_DELETE_FOLDER),
                        claviger_tr(CLAVIGER_STR_DELETE_FOLDER_CONFIRM), 3, idx);
#else
    char *proof = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    if (!*proof) { shred(proof); return; }
    Sync *sync = g_new0(Sync, 1);
    sync->folder_op = 3; sync->folder_index = idx; sync->folder_proof = proof;
    start_sync(app, sync, claviger_tr(CLAVIGER_STR_DELETE_FOLDER));
#endif
}

static char *collect_selected_item_ids_json(App *app, size_t *out_count) {
    if (out_count) *out_count = 0;
    if (!app || !app->vault || !app->rows) return NULL;
    GList *selected = gtk_list_box_get_selected_rows(GTK_LIST_BOX(app->rows));
    if (!selected) return NULL;
    GHashTable *seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    GString *gs = g_string_new("[");
    size_t count = 0;
    for (GList *it = selected; it; it = it->next) {
        GtkWidget *row = GTK_WIDGET(it->data);
        size_t enc_idx = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(row), "vault-index"));
        if (enc_idx == 0) continue;
        char *id = claviger_desktop_item_id(app->vault, enc_idx - 1);
        if (!id || !id[0]) {
            claviger_desktop_free(id);
            continue;
        }
        if (!g_hash_table_contains(seen, id)) {
            g_hash_table_add(seen, g_strdup(id));
            if (count > 0) g_string_append_c(gs, ',');
            gtk_json_append_escaped(gs, id);
            ++count;
        }
        claviger_desktop_free(id);
    }
    g_list_free(selected);
    g_hash_table_unref(seen);
    g_string_append_c(gs, ']');
    if (out_count) *out_count = count;
    if (count == 0) {
        g_string_free(gs, TRUE);
        return NULL;
    }
    return g_string_free(gs, FALSE);
}

static void update_bulk_bar(App *app) {
    if (!app || !app->bulk_bar || !app->rows) return;
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active) {
        gtk_widget_set_visible(app->bulk_bar, FALSE);
        return;
    }
#endif
    if (!app->vault || app->offline || app->settings_open) {
        gtk_widget_set_visible(app->bulk_bar, FALSE);
        return;
    }
    size_t movable_count = 0;
    char *ids_json = collect_selected_item_ids_json(app, &movable_count);
    g_free(ids_json);
    if (movable_count == 0) {
        gtk_widget_set_visible(app->bulk_bar, FALSE);
        return;
    }
    GList *selected = gtk_list_box_get_selected_rows(GTK_LIST_BOX(app->rows));
    guint n = g_list_length(selected);
    g_list_free(selected);
    gtk_widget_set_visible(app->bulk_bar, n > 1);
    if (n > 1 && app->bulk_count_lbl) {
        char *txt = g_strdup_printf(claviger_bulk_tr(CLAVIGER_BSTR_BULK_SELECTED_COUNT_FMT), (int)n);
        gtk_label_set_text(GTK_LABEL(app->bulk_count_lbl), txt);
        g_free(txt);
    }
    gboolean sensitive = !app->pending && n > 0;
    if (app->bulk_move_btn) gtk_widget_set_sensitive(app->bulk_move_btn, sensitive);
    if (app->bulk_remove_btn) gtk_widget_set_sensitive(app->bulk_remove_btn, sensitive);
}

static gboolean unparent_popover_idle(gpointer data) {
    GtkWidget *pop = GTK_WIDGET(data);
    if (GTK_IS_WIDGET(pop) && gtk_widget_get_parent(pop)) {
        gtk_widget_unparent(pop);
    }
    g_object_unref(pop);
    return G_SOURCE_REMOVE;
}

static void clear_row_popover(App *app) {
    if (!app) return;
    GtkWidget *pop = g_steal_pointer(&app->row_popover);
    if (pop) {
        gtk_popover_popdown(GTK_POPOVER(pop));
        if (gtk_widget_get_parent(pop)) {
            gtk_widget_unparent(pop);
        }
    }
    GtkWidget *mpop = g_steal_pointer(&app->bulk_move_popover);
    if (mpop) {
        gtk_popover_popdown(GTK_POPOVER(mpop));
        if (gtk_widget_get_parent(mpop)) {
            gtk_widget_unparent(mpop);
        }
    }
}

typedef struct {
    App *app;
    char *folder_id;
    GtkWidget *popover;
} BulkMenuActionCtx;

static void free_bulk_menu_action_ctx(gpointer data, GClosure *closure) {
    (void)closure;
    BulkMenuActionCtx *ctx = data;
    g_free(ctx->folder_id);
    g_free(ctx);
}

static void on_bulk_menu_folder_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    BulkMenuActionCtx *ctx = data;
    App *app = ctx->app;
    if (ctx->popover) gtk_popover_popdown(GTK_POPOVER(ctx->popover));
    size_t count = 0;
    char *ids_json = collect_selected_item_ids_json(app, &count);
    if (ids_json && count > 0) {
        request_bulk_move(app, ids_json, ctx->folder_id);
    }
    g_free(ids_json);
}

static void on_popover_closed_cleanup(GtkPopover *pop, gpointer data) {
    App *app = data;
    GtkWidget *w = GTK_WIDGET(pop);
    if (app->row_popover == w) app->row_popover = NULL;
    if (app->bulk_move_popover == w) app->bulk_move_popover = NULL;
    g_object_ref(w);
    g_idle_add(unparent_popover_idle, w);
}

static GtkWidget *build_bulk_folder_popover(App *app, GtkWidget *parent, gboolean include_header_and_remove) {
    GtkWidget *pop = gtk_popover_new();
    gtk_popover_set_has_arrow(GTK_POPOVER(pop), TRUE);
    gtk_widget_set_parent(pop, parent);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_margin_top(box, 6);
    gtk_widget_set_margin_bottom(box, 6);
    gtk_widget_set_margin_start(box, 6);
    gtk_widget_set_margin_end(box, 6);

    if (include_header_and_remove) {
        GList *sel = gtk_list_box_get_selected_rows(GTK_LIST_BOX(app->rows));
        guint n = g_list_length(sel);
        g_list_free(sel);
        char *hdr_txt = n > 1
            ? g_strdup_printf(claviger_bulk_tr(CLAVIGER_BSTR_BULK_SELECTED_COUNT_FMT), (int)n)
            : g_strdup(claviger_bulk_tr(CLAVIGER_BSTR_BULK_MOVE_TO_FOLDER));
        GtkWidget *hdr = gtk_label_new(hdr_txt);
        g_free(hdr_txt);
        gtk_label_set_xalign(GTK_LABEL(hdr), 0);
        gtk_widget_add_css_class(hdr, "heading");
        gtk_widget_set_margin_start(hdr, 6);
        gtk_widget_set_margin_end(hdr, 6);
        gtk_widget_set_margin_bottom(hdr, 4);
        gtk_box_append(GTK_BOX(box), hdr);
    }

    size_t fcount = app->vault ? claviger_desktop_folder_count(app->vault) : 0;
    if (fcount == 0) {
        GtkWidget *empty = gtk_label_new(claviger_bulk_tr(CLAVIGER_BSTR_BULK_NO_FOLDERS));
        gtk_label_set_xalign(GTK_LABEL(empty), 0);
        gtk_label_set_wrap(GTK_LABEL(empty), TRUE);
        gtk_widget_add_css_class(empty, "dim-label");
        gtk_widget_set_margin_start(empty, 6);
        gtk_widget_set_margin_end(empty, 6);
        gtk_box_append(GTK_BOX(box), empty);
    } else {
        for (size_t i = 0; i < fcount; ++i) {
            char *fname = claviger_desktop_folder_name(app->vault, i);
            char *fid = claviger_desktop_folder_id(app->vault, i);
            if (!fid || !fid[0]) {
                claviger_desktop_free(fname);
                claviger_desktop_free(fid);
                continue;
            }
            GtkWidget *fb = gtk_button_new_with_label(fname ? fname : "Folder");
            gtk_widget_add_css_class(fb, "flat");
            gtk_widget_set_halign(fb, GTK_ALIGN_FILL);
            BulkMenuActionCtx *ctx = g_new0(BulkMenuActionCtx, 1);
            ctx->app = app;
            ctx->folder_id = g_strdup(fid);
            ctx->popover = pop;
            g_signal_connect_data(fb, "clicked", G_CALLBACK(on_bulk_menu_folder_clicked),
                                  ctx, free_bulk_menu_action_ctx, 0);
            gtk_box_append(GTK_BOX(box), fb);
            claviger_desktop_free(fname);
            claviger_desktop_free(fid);
        }
    }

    if (include_header_and_remove) {
        gtk_box_append(GTK_BOX(box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
        GtkWidget *rm_btn = gtk_button_new_with_label(claviger_bulk_tr(CLAVIGER_BSTR_BULK_REMOVE_FROM_FOLDER));
        gtk_widget_add_css_class(rm_btn, "flat");
        gtk_widget_set_halign(rm_btn, GTK_ALIGN_FILL);
        BulkMenuActionCtx *ctx = g_new0(BulkMenuActionCtx, 1);
        ctx->app = app;
        ctx->folder_id = NULL;
        ctx->popover = pop;
        g_signal_connect_data(rm_btn, "clicked", G_CALLBACK(on_bulk_menu_folder_clicked),
                              ctx, free_bulk_menu_action_ctx, 0);
        gtk_box_append(GTK_BOX(box), rm_btn);
    }

    gtk_popover_set_child(GTK_POPOVER(pop), box);
    g_signal_connect(pop, "closed", G_CALLBACK(on_popover_closed_cleanup), app);
    return pop;
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
typedef struct {
    App *app;
    GtkWidget *dialog;
    GtkWidget *pw_entry;
    char *ids_json;
    char *folder_id;
} BulkProofCtx;

static void on_bulk_proof_destroy(GtkWidget *w, gpointer data) {
    (void)w;
    BulkProofCtx *ctx = data;
    if (ctx->app->bulk_proof_dialog == ctx->dialog) ctx->app->bulk_proof_dialog = NULL;
    g_free(ctx->ids_json);
    g_free(ctx->folder_id);
    g_free(ctx);
}

static void on_bulk_proof_cancel(GtkWidget *btn, gpointer data) {
    (void)btn;
    BulkProofCtx *ctx = data;
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
}

static void on_bulk_proof_submit(GtkWidget *btn, gpointer data) {
    (void)btn;
    BulkProofCtx *ctx = data;
    App *app = ctx->app;
    char *pw = g_strdup(gtk_editable_get_text(GTK_EDITABLE(ctx->pw_entry)));
    gtk_editable_set_text(GTK_EDITABLE(ctx->pw_entry), "");
    char *ids_copy = g_strdup(ctx->ids_json);
    char *fid_copy = g_strdup(ctx->folder_id);
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
    if (!pw || !pw[0] || !app->vault || app->offline || app->pending) {
        shred(pw);
        g_free(ids_copy);
        g_free(fid_copy);
        return;
    }
    Sync *sync = g_new0(Sync, 1);
    sync->bulk_move = TRUE;
    sync->bulk_ids_json = ids_copy;
    sync->bulk_folder_id = fid_copy;
    sync->proof = pw;
    start_sync(app, sync, claviger_bulk_tr(CLAVIGER_BSTR_BULK_MOVE_TO_FOLDER));
}
#endif

static void request_bulk_move(App *app, const char *ids_json, const char *folder_id) {
    if (!app || !app->vault || app->offline || app->pending || !ids_json || !ids_json[0]) return;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    if (app->writes_need_sync) {
        gtk_label_set_text(GTK_LABEL(app->status), "Sync the vault before moving items.");
        return;
    }
    char *proof = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
    gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    if (proof && proof[0]) {
        Sync *sync = g_new0(Sync, 1);
        sync->bulk_move = TRUE;
        sync->bulk_ids_json = g_strdup(ids_json);
        sync->bulk_folder_id = folder_id && folder_id[0] ? g_strdup(folder_id) : NULL;
        sync->proof = proof;
        start_sync(app, sync, claviger_bulk_tr(CLAVIGER_BSTR_BULK_MOVE_TO_FOLDER));
        return;
    }
    shred(proof);
    if (app->bulk_proof_dialog) {
        gtk_window_destroy(GTK_WINDOW(app->bulk_proof_dialog));
    }
    GtkWidget *win = gtk_window_new();
    app->bulk_proof_dialog = win;
    gtk_window_set_title(GTK_WINDOW(win), claviger_bulk_tr(
        folder_id && folder_id[0] ? CLAVIGER_BSTR_BULK_MOVE_TO_FOLDER : CLAVIGER_BSTR_BULK_REMOVE_FROM_FOLDER));
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(win), 360, -1);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(box, 14);
    gtk_widget_set_margin_bottom(box, 14);
    gtk_widget_set_margin_start(box, 14);
    gtk_widget_set_margin_end(box, 14);
    gtk_window_set_child(GTK_WINDOW(win), box);

    GtkWidget *hint = gtk_label_new("Enter the master password to confirm this change.");
    gtk_label_set_wrap(GTK_LABEL(hint), TRUE);
    gtk_label_set_xalign(GTK_LABEL(hint), 0);
    gtk_box_append(GTK_BOX(box), hint);

    GtkWidget *pw = gtk_password_entry_new();
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(pw), TRUE);
    gtk_accessible_update_property(GTK_ACCESSIBLE(pw), GTK_ACCESSIBLE_PROPERTY_LABEL, "Master password", -1);
    gtk_box_append(GTK_BOX(box), pw);

    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(actions, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), actions);

    BulkProofCtx *ctx = g_new0(BulkProofCtx, 1);
    ctx->app = app;
    ctx->dialog = win;
    ctx->pw_entry = pw;
    ctx->ids_json = g_strdup(ids_json);
    ctx->folder_id = folder_id && folder_id[0] ? g_strdup(folder_id) : NULL;
    g_signal_connect(win, "destroy", G_CALLBACK(on_bulk_proof_destroy), ctx);

    button(actions, claviger_tr(CLAVIGER_STR_CANCEL), G_CALLBACK(on_bulk_proof_cancel), ctx);
    GtkWidget *ok = button(actions, claviger_bulk_tr(
        folder_id && folder_id[0] ? CLAVIGER_BSTR_BULK_MOVE_TO_FOLDER : CLAVIGER_BSTR_BULK_REMOVE_FROM_FOLDER),
        G_CALLBACK(on_bulk_proof_submit), ctx);
    gtk_widget_add_css_class(ok, "suggested-action");
    gtk_window_set_default_widget(GTK_WINDOW(win), ok);
    gtk_window_present(GTK_WINDOW(win));
    gtk_widget_grab_focus(pw);
#else
    (void)folder_id;
    gtk_label_set_text(GTK_LABEL(app->status), "Bulk folder move requires a write-enabled desktop build.");
#endif
}

static void on_bulk_select_all_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (!app->rows) return;
    gtk_list_box_select_all(GTK_LIST_BOX(app->rows));
}

static void on_bulk_clear_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (!app->rows) return;
    gtk_list_box_unselect_all(GTK_LIST_BOX(app->rows));
}

static void on_bulk_move_btn_clicked(GtkWidget *btn, gpointer data) {
    App *app = data;
    if (!app->vault || app->pending) return;
    clear_row_popover(app);
    GtkWidget *pop = build_bulk_folder_popover(app, btn, FALSE);
    app->bulk_move_popover = pop;
    gtk_popover_popup(GTK_POPOVER(pop));
}

static void on_bulk_remove_btn_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    size_t count = 0;
    char *ids_json = collect_selected_item_ids_json(app, &count);
    if (ids_json && count > 0) {
        request_bulk_move(app, ids_json, NULL);
    }
    g_free(ids_json);
}

static void on_row_right_click(GtkGestureClick *gesture, int n_press, double x, double y, gpointer data) {
    (void)n_press;
    App *app = data;
    if (!app->vault || app->offline || app->pending) return;
    GtkWidget *row = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(gesture));
    if (!GTK_IS_LIST_BOX_ROW(row)) return;
    if (!gtk_list_box_row_is_selected(GTK_LIST_BOX_ROW(row))) {
        app->bulk_syncing = TRUE;
        gtk_list_box_unselect_all(GTK_LIST_BOX(app->rows));
        gtk_list_box_select_row(GTK_LIST_BOX(app->rows), GTK_LIST_BOX_ROW(row));
        app->bulk_syncing = FALSE;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        clear_edit(app);
#endif
        update_bulk_bar(app);
        describe(app);
    }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    {
        int view_state = (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(app->states)) + VAULT_ACTIVE;
        size_t raw_idx = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(row), "vault-index"));
        if (view_state != VAULT_ACTIVE ||
            (raw_idx > 0 && claviger_desktop_lifecycle_state(app->vault, raw_idx - 1) != VAULT_ACTIVE)) {
            return;
        }
    }
#endif
    clear_row_popover(app);
    GtkWidget *pop = build_bulk_folder_popover(app, row, TRUE);
    app->row_popover = pop;
    GdkRectangle rect = {(int)x, (int)y, 1, 1};
    gtk_popover_set_pointing_to(GTK_POPOVER(pop), &rect);
    gtk_popover_popup(GTK_POPOVER(pop));
}

static GdkContentProvider *on_row_drag_prepare(GtkDragSource *source, double x, double y, gpointer data) {
    (void)x;
    (void)y;
    App *app = data;
    if (!app->vault || app->offline || app->pending) return NULL;
    GtkWidget *row = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(source));
    if (GTK_IS_LIST_BOX_ROW(row) && !gtk_list_box_row_is_selected(GTK_LIST_BOX_ROW(row))) {
        app->bulk_syncing = TRUE;
        gtk_list_box_unselect_all(GTK_LIST_BOX(app->rows));
        gtk_list_box_select_row(GTK_LIST_BOX(app->rows), GTK_LIST_BOX_ROW(row));
        app->bulk_syncing = FALSE;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        clear_edit(app);
#endif
        update_bulk_bar(app);
        describe(app);
    }
    size_t count = 0;
    char *ids_json = collect_selected_item_ids_json(app, &count);
    if (!ids_json || count == 0) {
        g_free(ids_json);
        return NULL;
    }
    g_free(app->drag_ids_json);
    app->drag_ids_json = g_strdup(ids_json);
    GBytes *bytes = g_bytes_new_take(ids_json, strlen(ids_json));
    GdkContentProvider *provider = gdk_content_provider_new_for_bytes(CLAVIGER_DRAG_CIPHER_IDS_MIME, bytes);
    g_bytes_unref(bytes);
    return provider;
}

static void on_row_drag_end(GtkDragSource *source, GdkDrag *drag, gboolean delete_data, gpointer data) {
    (void)source;
    (void)drag;
    (void)delete_data;
    App *app = data;
    g_clear_pointer(&app->drag_ids_json, g_free);
}

static void attach_row_interactions(App *app, GtkWidget *row) {
    GtkGesture *right_click = gtk_gesture_click_new();
    gtk_gesture_single_set_button(GTK_GESTURE_SINGLE(right_click), GDK_BUTTON_SECONDARY);
    g_signal_connect(right_click, "pressed", G_CALLBACK(on_row_right_click), app);
    gtk_widget_add_controller(row, GTK_EVENT_CONTROLLER(right_click));

    GtkDragSource *drag = gtk_drag_source_new();
    gtk_drag_source_set_actions(drag, GDK_ACTION_MOVE);
    g_signal_connect(drag, "prepare", G_CALLBACK(on_row_drag_prepare), app);
    g_signal_connect(drag, "drag-end", G_CALLBACK(on_row_drag_end), app);
    gtk_widget_add_controller(row, GTK_EVENT_CONTROLLER(drag));
}

typedef struct {
    App *app;
    size_t folder_index;
    char *folder_id;
} FolderNavCtx;

static void free_folder_nav_ctx(gpointer data, GClosure *closure) {
    (void)closure;
    FolderNavCtx *ctx = data;
    g_free(ctx->folder_id);
    g_free(ctx);
}

static void on_folder_nav_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    FolderNavCtx *ctx = data;
    if (!ctx->app->vault) return;
    gtk_drop_down_set_selected(GTK_DROP_DOWN(ctx->app->filter), (guint)(VAULT_FILTER_FOLDER + ctx->folder_index));
}

static gboolean on_folder_drop_accept(GtkDropTargetAsync *target, GdkDrop *drop, gpointer data) {
    (void)target;
    App *app = data;
    if (!app->vault || app->offline || app->pending) return FALSE;
    GdkContentFormats *formats = gdk_drop_get_formats(drop);
    return gdk_content_formats_contain_mime_type(formats, CLAVIGER_DRAG_CIPHER_IDS_MIME);
}

static GdkDragAction on_folder_drop_enter(GtkDropTargetAsync *target, GdkDrop *drop, double x, double y, gpointer data) {
    (void)drop;
    (void)x;
    (void)y;
    (void)data;
    GtkWidget *w = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(target));
    if (w) gtk_widget_add_css_class(w, "suggested-action");
    return GDK_ACTION_MOVE;
}

static void on_folder_drop_leave(GtkDropTargetAsync *target, GdkDrop *drop, gpointer data) {
    (void)drop;
    (void)data;
    GtkWidget *w = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(target));
    if (w) gtk_widget_remove_css_class(w, "suggested-action");
}

typedef struct {
    App *app;
    GdkDrop *drop;
    char *folder_id;
    GByteArray *accum;
    gchar chunk[65536];
} FolderDropReadCtx;

static const size_t CLAVIGER_MAX_DROP_JSON_BYTES = 4u * 1024u * 1024u;

static void finish_folder_drop_ctx(FolderDropReadCtx *rctx) {
    if (rctx->accum) g_byte_array_unref(rctx->accum);
    g_object_unref(rctx->drop);
    g_free(rctx->folder_id);
    g_free(rctx);
}

static void on_folder_drop_stream_read(GObject *source, GAsyncResult *res, gpointer data) {
    FolderDropReadCtx *rctx = data;
    GInputStream *stream = G_INPUT_STREAM(source);
    GError *err = NULL;
    gssize n = g_input_stream_read_finish(stream, res, &err);
    if (err) {
        g_error_free(err);
        g_input_stream_close(stream, NULL, NULL);
        g_object_unref(stream);
        gdk_drop_finish(rctx->drop, 0);
        finish_folder_drop_ctx(rctx);
        return;
    }
    if (n > 0) {
        if ((size_t)rctx->accum->len + (size_t)n > CLAVIGER_MAX_DROP_JSON_BYTES) {
            g_input_stream_close(stream, NULL, NULL);
            g_object_unref(stream);
            gdk_drop_finish(rctx->drop, 0);
            finish_folder_drop_ctx(rctx);
            return;
        }
        g_byte_array_append(rctx->accum, (const guint8 *)rctx->chunk, (guint)n);
        g_input_stream_read_async(stream, rctx->chunk, sizeof(rctx->chunk), G_PRIORITY_DEFAULT, NULL,
                                  on_folder_drop_stream_read, rctx);
        return;
    }
    g_input_stream_close(stream, NULL, NULL);
    g_object_unref(stream);

    guint8 nul = 0;
    g_byte_array_append(rctx->accum, &nul, 1);
    const char *payload = (const char *)rctx->accum->data;
    // Enforce same-instance single-vault ownership: reject drops that do not match this window's active drag payload.
    if (rctx->accum->len > 1 && rctx->app->drag_ids_json && rctx->app->drag_ids_json[0] &&
        strcmp(payload, rctx->app->drag_ids_json) == 0) {
        gdk_drop_finish(rctx->drop, GDK_ACTION_MOVE);
        request_bulk_move(rctx->app, payload, rctx->folder_id);
    } else {
        gdk_drop_finish(rctx->drop, 0);
    }
    finish_folder_drop_ctx(rctx);
}

static void on_folder_drop_ready(GObject *source, GAsyncResult *res, gpointer data) {
    FolderDropReadCtx *rctx = data;
    const char *mime = NULL;
    GError *err = NULL;
    GInputStream *stream = gdk_drop_read_finish(GDK_DROP(source), res, &mime, &err);
    if (err) g_error_free(err);
    if (!stream) {
        gdk_drop_finish(rctx->drop, 0);
        finish_folder_drop_ctx(rctx);
        return;
    }
    rctx->accum = g_byte_array_new();
    g_input_stream_read_async(stream, rctx->chunk, sizeof(rctx->chunk), G_PRIORITY_DEFAULT, NULL,
                              on_folder_drop_stream_read, rctx);
}

static gboolean on_folder_drop(GtkDropTargetAsync *target, GdkDrop *drop, double x, double y, gpointer data) {
    (void)x;
    (void)y;
    FolderNavCtx *ctx = data;
    GtkWidget *w = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(target));
    if (w) gtk_widget_remove_css_class(w, "suggested-action");
    if (!ctx->app->vault || ctx->app->offline || ctx->app->pending || !ctx->folder_id) return FALSE;
    const char *mimes[] = { CLAVIGER_DRAG_CIPHER_IDS_MIME, NULL };
    FolderDropReadCtx *rctx = g_new0(FolderDropReadCtx, 1);
    rctx->app = ctx->app;
    rctx->drop = g_object_ref(drop);
    rctx->folder_id = g_strdup(ctx->folder_id);
    gdk_drop_read_async(drop, mimes, G_PRIORITY_DEFAULT, NULL, on_folder_drop_ready, rctx);
    return TRUE;
}

static void refresh_folder_nav(App *app, const ClavigerDesktopVault *next) {
    if (!app || !app->folder_nav_box || !app->folder_nav_scroll) return;
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(app->folder_nav_box))) {
        gtk_box_remove(GTK_BOX(app->folder_nav_box), child);
    }
    size_t count = next ? claviger_desktop_folder_count(next) : 0;
    gtk_widget_set_visible(app->folder_nav_scroll, count > 0);
    if (count == 0) return;

    const char *mimes[] = { CLAVIGER_DRAG_CIPHER_IDS_MIME, NULL };
    for (size_t i = 0; i < count; ++i) {
        char *fname = claviger_desktop_folder_name(next, i);
        char *fid = claviger_desktop_folder_id(next, i);
        if (!fid || !fid[0]) {
            claviger_desktop_free(fname);
            claviger_desktop_free(fid);
            continue;
        }
        GtkWidget *btn = gtk_button_new_with_label(fname ? fname : "Folder");
        gtk_widget_add_css_class(btn, "flat");
        gtk_widget_add_css_class(btn, "caption");
        gtk_widget_set_halign(btn, GTK_ALIGN_FILL);
        gtk_button_set_has_frame(GTK_BUTTON(btn), FALSE);
        GtkWidget *blbl = gtk_button_get_child(GTK_BUTTON(btn));
        if (GTK_IS_LABEL(blbl)) {
            gtk_label_set_xalign(GTK_LABEL(blbl), 0);
            gtk_label_set_ellipsize(GTK_LABEL(blbl), PANGO_ELLIPSIZE_END);
        }
        char a11y_id[64];
        g_snprintf(a11y_id, sizeof(a11y_id), "folder-drop-%zu", i);
        set_widget_a11y_id(btn, a11y_id, fname ? fname : "Folder");

        FolderNavCtx *click_ctx = g_new0(FolderNavCtx, 1);
        click_ctx->app = app;
        click_ctx->folder_index = i;
        click_ctx->folder_id = g_strdup(fid);
        g_signal_connect_data(btn, "clicked", G_CALLBACK(on_folder_nav_clicked),
                              click_ctx, free_folder_nav_ctx, 0);

        GdkContentFormats *formats = gdk_content_formats_new(mimes, 1);
        /* gtk_drop_target_async_new takes ownership of formats; do NOT unref it. */
        GtkDropTargetAsync *drop = gtk_drop_target_async_new(formats, GDK_ACTION_MOVE);
        FolderNavCtx *drop_ctx = g_new0(FolderNavCtx, 1);
        drop_ctx->app = app;
        drop_ctx->folder_index = i;
        drop_ctx->folder_id = g_strdup(fid);
        g_signal_connect(drop, "accept", G_CALLBACK(on_folder_drop_accept), app);
        g_signal_connect(drop, "drag-enter", G_CALLBACK(on_folder_drop_enter), app);
        g_signal_connect(drop, "drag-leave", G_CALLBACK(on_folder_drop_leave), app);
        g_signal_connect_data(drop, "drop", G_CALLBACK(on_folder_drop),
                              drop_ctx, free_folder_nav_ctx, 0);
        gtk_widget_add_controller(btn, GTK_EVENT_CONTROLLER(drop));

        gtk_box_append(GTK_BOX(app->folder_nav_box), btn);
        claviger_desktop_free(fname);
        claviger_desktop_free(fid);
    }
}

static int claviger_linux_test_1pif_and_warnings(void) {
    GError *err = NULL;
    char *dir = g_dir_make_tmp("claviger-linux-1pif-XXXXXX", &err);
    if (!dir) {
        fprintf(stderr, "FAIL: tmp dir creation failed: %s\n", err ? err->message : "unknown");
        if (err) g_error_free(err);
        return 1;
    }
    char *vault_path = g_build_filename(dir, "test.claviger", NULL);
    char *pif_path = g_build_filename(dir, "sample.1pif", NULL);
    const char *pif_content =
        "{\"uuid\":\"F1111111111111111111111111111111\",\"typeName\":\"system.folder.Regular\",\"title\":\"Work\",\"secureContents\":{}}\n"
        "***5642bee8-a5ff-11dc-8314-0800200c9a66***\n"
        "{\"uuid\":\"A1111111111111111111111111111111\",\"typeName\":\"webforms.WebForm\",\"title\":\"Alpha Login\",\"folderUuid\":\"F1111111111111111111111111111111\",\"location\":\"https://alpha.example\",\"secureContents\":{\"fields\":[{\"designation\":\"username\",\"value\":\"alice\"},{\"designation\":\"password\",\"value\":\"SynthAlpha!1\"}]}}\n"
        "***5642bee8-a5ff-11dc-8314-0800200c9a66***\n"
        "{\"uuid\":\"B2222222222222222222222222222222\",\"typeName\":\"webforms.WebForm\",\"title\":\"Beta Login\",\"location\":\"https://beta.example\",\"secureContents\":{\"fields\":[{\"designation\":\"username\",\"value\":\"bob\"},{\"designation\":\"password\",\"value\":\"SynthBeta!2\"}]}}\n"
        "***5642bee8-a5ff-11dc-8314-0800200c9a66***\n"
        "{\"uuid\":\"C3333333333333333333333333333333\",\"typeName\":\"webforms.WebForm\",\"title\":\"Trashed Item\",\"trashed\":true,\"secureContents\":{}}\n"
        "***5642bee8-a5ff-11dc-8314-0800200c9a66***\n"
        "{\"uuid\":\"D4444444444444444444444444444444\",\"typeName\":\"com.example.Unknown\",\"title\":\"Unknown Type\",\"secureContents\":{}}\n"
        "***5642bee8-a5ff-11dc-8314-0800200c9a66***\n"
        "{malformed-json-line\n";
    int rc = 1;
    ClavigerDesktopVault *v0 = NULL;
    ClavigerDesktopVault *v1 = NULL;
    char *preview = NULL;
    char *summary = NULL;
    char **warnings = NULL;
    const char *pw = "Linux1pifMaster!2026";
    if (!g_file_set_contents(pif_path, pif_content, -1, &err)) {
        fprintf(stderr, "FAIL: writing .1pif fixture failed\n");
        if (err) g_error_free(err);
        goto cleanup;
    }
    int status = -1;
    v0 = claviger_desktop_create_local_vault(vault_path, pw, NULL, &status);
    if (!v0 || status != 0) {
        fprintf(stderr, "FAIL: create_local_vault status=%d\n", status);
        goto cleanup;
    }
    preview = claviger_desktop_import_preview(v0, pif_path, "auto", &status);
    if (!preview || status != 0) {
        fprintf(stderr, "FAIL: import_preview status=%d\n", status);
        goto cleanup;
    }
    char fmt[64];
    gtk_json_extract_str(preview, "format", fmt, sizeof(fmt));
    int total = gtk_json_extract_int(preview, "total");
    size_t warn_shown = 0, warn_total = 0;
    warnings = gtk_json_extract_warnings(preview, &warn_shown, &warn_total, 100);
    if (strcmp(fmt, "1pif") != 0 || total != 3 || warn_total != 3 || !warnings || warn_shown != 3) {
        fprintf(stderr, "FAIL: unexpected .1pif preview fmt=%s total=%d warn_total=%zu warn_shown=%zu\n",
                fmt, total, warn_total, warn_shown);
        goto cleanup;
    }
    v1 = claviger_desktop_import_commit(v0, pif_path, "auto", 1, &summary, &status);
    if (!v1 || status != 0 || claviger_desktop_count(v1) != 3) {
        fprintf(stderr, "FAIL: import_commit status=%d count=%zu\n", status, v1 ? claviger_desktop_count(v1) : 0);
        goto cleanup;
    }
    int imported = summary ? gtk_json_extract_int(summary, "importedCount") : 0;
    if (imported != 3 || claviger_desktop_folder_count(v1) < 1) {
        fprintf(stderr, "FAIL: summary imported=%d folders=%zu\n", imported, claviger_desktop_folder_count(v1));
        goto cleanup;
    }
    char *id0 = claviger_desktop_item_id(v1, 0);
    char *id1 = claviger_desktop_item_id(v1, 1);
    char *id2 = claviger_desktop_item_id(v1, 2);
    char *fid = claviger_desktop_folder_id(v1, 0);
    if (!id0 || !id0[0] || !id1 || !id1[0] || !id2 || !id2[0] || !fid || !fid[0]) {
        fprintf(stderr, "FAIL: empty item/folder id\n");
        claviger_desktop_free(id0);
        claviger_desktop_free(id1);
        claviger_desktop_free(id2);
        claviger_desktop_free(fid);
        goto cleanup;
    }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    GString *ids_gs = g_string_new("[");
    gtk_json_append_escaped(ids_gs, id0);
    g_string_append_c(ids_gs, ',');
    gtk_json_append_escaped(ids_gs, id1);
    g_string_append_c(ids_gs, ',');
    gtk_json_append_escaped(ids_gs, id2);
    g_string_append_c(ids_gs, ']');
    char *mv_res = NULL;
    ClavigerDesktopVault *v2 = claviger_desktop_bulk_move_folder(v1, ids_gs->str, fid, pw, &mv_res, &status);
    if (!v2 || status != 0 || !mv_res) {
        fprintf(stderr, "FAIL: bulk_move_folder status=%d\n", status);
        g_string_free(ids_gs, TRUE);
        claviger_desktop_free(mv_res);
        claviger_desktop_free(id0);
        claviger_desktop_free(id1);
        claviger_desktop_free(id2);
        claviger_desktop_free(fid);
        goto cleanup;
    }
    int moved1 = gtk_json_extract_int(mv_res, "moved_count");
    int skipped1 = gtk_json_extract_int(mv_res, "skipped_count");
    int failed1 = gtk_json_extract_int(mv_res, "failed_count");
    claviger_desktop_free(mv_res);
    mv_res = NULL;
    ClavigerDesktopVault *v3 = claviger_desktop_bulk_move_folder(v2, ids_gs->str, NULL, pw, &mv_res, &status);
    g_string_free(ids_gs, TRUE);
    int moved2 = mv_res ? gtk_json_extract_int(mv_res, "moved_count") : -1;
    int skipped2 = mv_res ? gtk_json_extract_int(mv_res, "skipped_count") : -1;
    claviger_desktop_free(mv_res);
    claviger_desktop_close(v2);
    claviger_desktop_close(v3);
    if (!v3 || status != 0 || moved1 != 2 || skipped1 != 1 || failed1 != 0 || moved2 != 3 || skipped2 != 0) {
        fprintf(stderr, "FAIL: bulk counts move=(%d,%d,%d) remove=(%d,%d)\n",
                moved1, skipped1, failed1, moved2, skipped2);
        claviger_desktop_free(id0);
        claviger_desktop_free(id1);
        claviger_desktop_free(id2);
        claviger_desktop_free(fid);
        goto cleanup;
    }
#endif
    claviger_desktop_free(id0);
    claviger_desktop_free(id1);
    claviger_desktop_free(id2);
    claviger_desktop_free(fid);
    for (size_t wi = 0; wi < warn_shown; ++wi) {
        printf("  warning[%zu]: %s\n", wi, warnings[wi]);
    }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    printf("PASS: Linux IMPORT-1PIF preview warnings (%zu), commit (%d items), item_id, and bulk_move_folder verified.\n",
           warn_total, imported);
#else
    printf("PASS: Linux IMPORT-1PIF preview warnings (%zu), commit (%d items), and item_id verified (bulk_move_folder skipped in read-only build).\n",
           warn_total, imported);
#endif
    rc = 0;

cleanup:
    if (warnings) g_strfreev(warnings);
    if (preview) claviger_desktop_free(preview);
    if (summary) claviger_desktop_free(summary);
    if (v1) claviger_desktop_close(v1);
    if (v0) claviger_desktop_close(v0);
    g_unlink(pif_path);
    g_unlink(vault_path);
    g_rmdir(dir);
    g_free(pif_path);
    g_free(vault_path);
    g_free(dir);
    return rc;
}

static gboolean on_main_key_pressed(GtkEventControllerKey *controller, guint keyval, guint keycode, GdkModifierType state, gpointer data) {
    (void)controller;
    (void)keycode;
    App *app = data;
    reset_autolock_timer(app);
    if (app->vault && keyval == GDK_KEY_Escape && app->rows) {
        GtkWidget *focus = app->window ? gtk_window_get_focus(GTK_WINDOW(app->window)) : NULL;
        if (!focus || (!GTK_IS_EDITABLE(focus) && !GTK_IS_TEXT_VIEW(focus))) {
            GList *sel = gtk_list_box_get_selected_rows(GTK_LIST_BOX(app->rows));
            guint n = g_list_length(sel);
            g_list_free(sel);
            if (n > 0) {
                gtk_list_box_unselect_all(GTK_LIST_BOX(app->rows));
                return TRUE;
            }
        }
    }
    if ((state & GDK_CONTROL_MASK) && keyval == GDK_KEY_backslash) {
        show_quick_access(app);
        return TRUE;
    }
    if (app->vault && (state & GDK_CONTROL_MASK)) {
        gboolean shift = (state & GDK_SHIFT_MASK) != 0;
        if (!shift && (keyval == GDK_KEY_a || keyval == GDK_KEY_A) && app->rows) {
            GtkWidget *focus = app->window ? gtk_window_get_focus(GTK_WINDOW(app->window)) : NULL;
            if (!focus || (!GTK_IS_EDITABLE(focus) && !GTK_IS_TEXT_VIEW(focus))) {
                gtk_list_box_select_all(GTK_LIST_BOX(app->rows));
                return TRUE;
            }
        }
        if (!shift && (keyval == GDK_KEY_f || keyval == GDK_KEY_F)) {
            gtk_widget_grab_focus(app->search);
            return TRUE;
        }
        if (!shift && (keyval == GDK_KEY_g || keyval == GDK_KEY_G)) {
            show_generator(NULL, app);
            return TRUE;
        }
        if (!shift && (keyval == GDK_KEY_l || keyval == GDK_KEY_L)) {
            lock(app);
            return TRUE;
        }
        if (shift && (keyval == GDK_KEY_c || keyval == GDK_KEY_C)) {
            size_t item = selection(app);
            if (item != SIZE_MAX) {
                char *text = claviger_desktop_detail_layout(app->vault, item, NULL);
                if (text) {
                    char *pw = claviger_qa_extract_field(text, "Password");
                    if (pw) {
                        copy_qa_secret_to_clipboard(app, pw, claviger_tr(CLAVIGER_STR_GENERATOR_PASSWORD));
                        claviger_qa_shred_bytes(pw, strlen(pw));
                        free(pw);
                    }
                    claviger_desktop_free(text);
                }
            }
            return TRUE;
        }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        if (!shift && (keyval == GDK_KEY_n || keyval == GDK_KEY_N)) {
            begin_create(NULL, app);
            return TRUE;
        }
        if (!shift && (keyval == GDK_KEY_e || keyval == GDK_KEY_E)) {
            if (gtk_widget_get_visible(app->edit_panel)) {
                gtk_expander_set_expanded(GTK_EXPANDER(app->edit_panel),
                    !gtk_expander_get_expanded(GTK_EXPANDER(app->edit_panel)));
            }
            return TRUE;
        }
#endif
    }
    return FALSE;
}

static void show_quick_access_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    show_quick_access((App *)data);
}

static void on_window_pointer_pressed(GtkGestureClick *gesture, int n_press, double x, double y, gpointer data) {
    (void)gesture;
    (void)n_press;
    (void)x;
    (void)y;
    reset_autolock_timer((App *)data);
}

/* Secret-free JSON string extractor for passkey summary objects.
 * Never extracts or displays keyValue or userHandle. */
static char *json_extract_string_field(const char *obj_start, const char *obj_end, const char *field) {
    if (!obj_start || !obj_end || obj_end <= obj_start || !field || !*field) return NULL;
    char pattern[64];
    int n = g_snprintf(pattern, sizeof(pattern), "\"%s\"", field);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return NULL;
    const char *p = obj_start;
    while (p < obj_end) {
        const char *hit = strstr(p, pattern);
        if (!hit || hit >= obj_end) return NULL;
        const char *q = hit + (size_t)n;
        while (q < obj_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) ++q;
        if (q < obj_end && *q == ':') {
            ++q;
            while (q < obj_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) ++q;
            if (q < obj_end && *q == '"') {
                ++q;
                GString *out = g_string_new("");
                while (q < obj_end && *q != '"') {
                    if (*q == '\\' && q + 1 < obj_end) {
                        ++q;
                        switch (*q) {
                            case '"':  g_string_append_c(out, '"'); break;
                            case '\\': g_string_append_c(out, '\\'); break;
                            case '/':  g_string_append_c(out, '/'); break;
                            case 'n':  g_string_append_c(out, '\n'); break;
                            case 'r':  g_string_append_c(out, '\r'); break;
                            case 't':  g_string_append_c(out, '\t'); break;
                            default:   g_string_append_c(out, *q); break;
                        }
                    } else {
                        g_string_append_c(out, *q);
                    }
                    ++q;
                }
                return g_string_free(out, FALSE);
            }
            return NULL;
        }
        p = hit + (size_t)n;
    }
    return NULL;
}

static gboolean detail_requires_reprompt(const char *detail_text) {
    if (!detail_text || !*detail_text) return FALSE;
    return strstr(detail_text, "Master password reprompt") != NULL;
}

static char *extract_host_from_uri(const char *uri) {
    if (!uri || !*uri) return NULL;
    const char *p = strstr(uri, "://");
    p = p ? p + 3 : uri;
    const char *end = p;
    while (*end && *end != '/' && *end != ':' && *end != '?' && *end != '#') ++end;
    if (end <= p) return NULL;
    return g_strndup(p, (gsize)(end - p));
}

typedef struct {
    App *app;
    size_t item;
    gboolean is_assert;
    GtkWidget *dialog;
    GtkWidget *cred_id;
    GtkWidget *origin;
    GtkWidget *rp_id;
    GtkWidget *rp_name;
    GtkWidget *user_name;
    GtkWidget *user_display;
    GtkWidget *challenge;
    GtkWidget *password;
    GtkWidget *error_label;
} PasskeyDialogCtx;

static void free_passkey_dialog(gpointer data) {
    PasskeyDialogCtx *ctx = data;
    if (ctx->app && ctx->app->passkey_dialog == ctx->dialog) {
        ctx->app->passkey_dialog = NULL;
    }
    g_free(ctx);
}

static gboolean passkey_dialog_close_requested(GtkWindow *window, gpointer data) {
    (void)window;
    PasskeyDialogCtx *ctx = data;
    if (ctx->password) gtk_editable_set_text(GTK_EDITABLE(ctx->password), "");
    return FALSE;
}

static void passkey_dialog_cancel(GtkWidget *btn, gpointer data) {
    (void)btn;
    PasskeyDialogCtx *ctx = data;
    if (ctx->password) gtk_editable_set_text(GTK_EDITABLE(ctx->password), "");
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
}

static void passkey_create_submit(GtkWidget *btn, gpointer data) {
    (void)btn;
    PasskeyDialogCtx *ctx = data;
    App *app = ctx->app;
    if (!app->vault || app->pending) return;

    const char *origin = gtk_editable_get_text(GTK_EDITABLE(ctx->origin));
    const char *rp_id = gtk_editable_get_text(GTK_EDITABLE(ctx->rp_id));
    const char *rp_name = gtk_editable_get_text(GTK_EDITABLE(ctx->rp_name));
    const char *user_name = gtk_editable_get_text(GTK_EDITABLE(ctx->user_name));
    const char *user_display = gtk_editable_get_text(GTK_EDITABLE(ctx->user_display));
    const char *challenge = gtk_editable_get_text(GTK_EDITABLE(ctx->challenge));
    char *password = g_strdup(gtk_editable_get_text(GTK_EDITABLE(ctx->password)));
    gtk_editable_set_text(GTK_EDITABLE(ctx->password), "");
    if (!*password) {
        shred(password);
        password = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
        gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    }

    if (detail_requires_reprompt(app->detail_text) && (!password || !*password)) {
        shred(password);
        gtk_label_set_text(GTK_LABEL(ctx->error_label),
            "Enter the master password to confirm passkey creation for this protected item.");
        gtk_widget_grab_focus(ctx->password);
        return;
    }

    char *attestation_json = NULL;
    int status = 0;
    ClavigerDesktopVault *next = claviger_desktop_passkey_create(
        app->vault, ctx->item, origin, rp_id, rp_name, user_name, user_display,
        challenge, (password && *password) ? password : NULL, &attestation_json, &status);
    shred(password);

    if (!next) {
        if (status == 5) {
            gtk_label_set_text(GTK_LABEL(ctx->error_label),
                "Enter the master password to confirm passkey creation for this protected item.");
            gtk_widget_grab_focus(ctx->password);
        } else {
            gtk_label_set_text(GTK_LABEL(ctx->error_label),
                "Could not create passkey. Verify origin, RP ID, username, and challenge.");
        }
        claviger_desktop_free(attestation_json);
        return;
    }

    claviger_desktop_close(app->vault);
    app->vault = next;
    if (app->keep_cache && !app->local_vault) {
        desktop_cache_save(
            gtk_editable_get_text(GTK_EDITABLE(app->server)),
            gtk_editable_get_text(GTK_EDITABLE(app->email)), app->vault);
    }
    if (attestation_json) {
        copy_qa_secret_to_clipboard(app, attestation_json, "Passkey attestation");
        shred_bytes(attestation_json, strlen(attestation_json));
        claviger_desktop_free(attestation_json);
    }
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
    populate(app);
    describe(app);
    gtk_label_set_text(GTK_LABEL(app->status), "Passkey created and attestation copied to clipboard (clears in 30s).");
    activity(app);
}

static void passkey_assert_submit(GtkWidget *btn, gpointer data) {
    (void)btn;
    PasskeyDialogCtx *ctx = data;
    App *app = ctx->app;
    if (!app->vault || app->pending) return;

    const char *cred_id = gtk_editable_get_text(GTK_EDITABLE(ctx->cred_id));
    const char *origin = gtk_editable_get_text(GTK_EDITABLE(ctx->origin));
    const char *rp_id = gtk_editable_get_text(GTK_EDITABLE(ctx->rp_id));
    const char *challenge = gtk_editable_get_text(GTK_EDITABLE(ctx->challenge));
    char *password = g_strdup(gtk_editable_get_text(GTK_EDITABLE(ctx->password)));
    gtk_editable_set_text(GTK_EDITABLE(ctx->password), "");
    if (!*password) {
        shred(password);
        password = g_strdup(gtk_editable_get_text(GTK_EDITABLE(app->proof)));
        gtk_editable_set_text(GTK_EDITABLE(app->proof), "");
    }

    if (detail_requires_reprompt(app->detail_text) && (!password || !*password)) {
        shred(password);
        gtk_label_set_text(GTK_LABEL(ctx->error_label),
            "Enter the master password to confirm passkey assertion for this protected item.");
        gtk_widget_grab_focus(ctx->password);
        return;
    }

    int status = 0;
    char *assertion_json = claviger_desktop_passkey_assert(
        app->vault, ctx->item, (cred_id && *cred_id) ? cred_id : NULL,
        origin, rp_id, challenge, (password && *password) ? password : NULL, &status);
    shred(password);

    if (!assertion_json) {
        if (status == 5) {
            gtk_label_set_text(GTK_LABEL(ctx->error_label),
                "Enter the master password to confirm passkey assertion for this protected item.");
            gtk_widget_grab_focus(ctx->password);
        } else {
            gtk_label_set_text(GTK_LABEL(ctx->error_label),
                "Could not sign passkey assertion. Verify credential ID, origin, RP ID, and challenge.");
        }
        return;
    }

    copy_qa_secret_to_clipboard(app, assertion_json, "Passkey assertion");
    shred_bytes(assertion_json, strlen(assertion_json));
    claviger_desktop_free(assertion_json);
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
    gtk_label_set_text(GTK_LABEL(app->status), "Passkey assertion copied to clipboard (clears in 30s).");
    activity(app);
}

static void begin_passkey_create(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    size_t item = selection(app);
    if (!app->vault || app->pending || item == SIZE_MAX) return;
    if (app->passkey_dialog) {
        gtk_window_destroy(GTK_WINDOW(app->passkey_dialog));
        app->passkey_dialog = NULL;
    }

    GtkWidget *win = gtk_window_new();
    app->passkey_dialog = win;
    gtk_window_set_title(GTK_WINDOW(win), "Create Passkey");
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(win), 420, -1);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_widget_set_margin_top(box, 14);
    gtk_widget_set_margin_bottom(box, 14);
    gtk_window_set_child(GTK_WINDOW(win), box);

    PasskeyDialogCtx *ctx = g_new0(PasskeyDialogCtx, 1);
    ctx->app = app;
    ctx->item = item;
    ctx->is_assert = FALSE;
    ctx->dialog = win;
    ctx->origin = entry("Origin (e.g. https://example.com)", FALSE);
    ctx->rp_id = entry("Relying Party ID (e.g. example.com)", FALSE);
    ctx->rp_name = entry("Relying Party Name (optional)", FALSE);
    ctx->user_name = entry("Username", FALSE);
    ctx->user_display = entry("Display Name (optional)", FALSE);
    ctx->challenge = entry("Challenge (base64url)", FALSE);
    ctx->password = entry("Master password (required if reprompt is enabled)", TRUE);
    ctx->error_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(ctx->error_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(ctx->error_label), 0);

    char *uri = claviger_desktop_primary_uri(app->vault, item);
    if (uri && *uri) {
        gtk_editable_set_text(GTK_EDITABLE(ctx->origin), uri);
        char *host = extract_host_from_uri(uri);
        if (host) {
            gtk_editable_set_text(GTK_EDITABLE(ctx->rp_id), host);
            g_free(host);
        }
    }
    claviger_desktop_free(uri);

    gtk_box_append(GTK_BOX(box), ctx->origin);
    gtk_box_append(GTK_BOX(box), ctx->rp_id);
    gtk_box_append(GTK_BOX(box), ctx->rp_name);
    gtk_box_append(GTK_BOX(box), ctx->user_name);
    gtk_box_append(GTK_BOX(box), ctx->user_display);
    gtk_box_append(GTK_BOX(box), ctx->challenge);
    gtk_box_append(GTK_BOX(box), ctx->password);
    gtk_box_append(GTK_BOX(box), ctx->error_label);

    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(bar, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), bar);
    button(bar, "Cancel", G_CALLBACK(passkey_dialog_cancel), ctx);
    GtkWidget *ok = button(bar, "Create Passkey", G_CALLBACK(passkey_create_submit), ctx);
    gtk_widget_add_css_class(ok, "suggested-action");
    gtk_window_set_default_widget(GTK_WINDOW(win), ok);

    g_object_set_data_full(G_OBJECT(win), "passkey-ctx", ctx, free_passkey_dialog);
    g_signal_connect(win, "close-request", G_CALLBACK(passkey_dialog_close_requested), ctx);
    gtk_window_present(GTK_WINDOW(win));
    gtk_widget_grab_focus(ctx->user_name);
    activity(app);
}

static void begin_passkey_assert(GtkWidget *btn, gpointer data) {
    App *app = data;
    size_t item = selection(app);
    if (!app->vault || app->pending || item == SIZE_MAX) return;
    if (claviger_desktop_passkey_count(app->vault, item) == 0) return;
    if (app->passkey_dialog) {
        gtk_window_destroy(GTK_WINDOW(app->passkey_dialog));
        app->passkey_dialog = NULL;
    }

    GtkWidget *win = gtk_window_new();
    app->passkey_dialog = win;
    gtk_window_set_title(GTK_WINDOW(win), "Assert Passkey");
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(win), 420, -1);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_widget_set_margin_top(box, 14);
    gtk_widget_set_margin_bottom(box, 14);
    gtk_window_set_child(GTK_WINDOW(win), box);

    PasskeyDialogCtx *ctx = g_new0(PasskeyDialogCtx, 1);
    ctx->app = app;
    ctx->item = item;
    ctx->is_assert = TRUE;
    ctx->dialog = win;
    ctx->cred_id = entry("Credential ID (optional if unique for RP ID)", FALSE);
    ctx->origin = entry("Origin (e.g. https://example.com)", FALSE);
    ctx->rp_id = entry("Relying Party ID (e.g. example.com)", FALSE);
    ctx->challenge = entry("Challenge (base64url)", FALSE);
    ctx->password = entry("Master password (required if reprompt is enabled)", TRUE);
    ctx->error_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(ctx->error_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(ctx->error_label), 0);

    const char *preset_cid = btn ? g_object_get_data(G_OBJECT(btn), "pk-cred-id") : NULL;
    const char *preset_rp = btn ? g_object_get_data(G_OBJECT(btn), "pk-rp-id") : NULL;
    if (preset_cid && *preset_cid) gtk_editable_set_text(GTK_EDITABLE(ctx->cred_id), preset_cid);
    if (preset_rp && *preset_rp) {
        gtk_editable_set_text(GTK_EDITABLE(ctx->rp_id), preset_rp);
        char *origin_guess = g_strdup_printf("https://%s", preset_rp);
        gtk_editable_set_text(GTK_EDITABLE(ctx->origin), origin_guess);
        g_free(origin_guess);
    } else {
        char *uri = claviger_desktop_primary_uri(app->vault, item);
        if (uri && *uri) {
            gtk_editable_set_text(GTK_EDITABLE(ctx->origin), uri);
            char *host = extract_host_from_uri(uri);
            if (host) {
                gtk_editable_set_text(GTK_EDITABLE(ctx->rp_id), host);
                g_free(host);
            }
        }
        claviger_desktop_free(uri);
    }

    gtk_box_append(GTK_BOX(box), ctx->cred_id);
    gtk_box_append(GTK_BOX(box), ctx->origin);
    gtk_box_append(GTK_BOX(box), ctx->rp_id);
    gtk_box_append(GTK_BOX(box), ctx->challenge);
    gtk_box_append(GTK_BOX(box), ctx->password);
    gtk_box_append(GTK_BOX(box), ctx->error_label);

    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(bar, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), bar);
    button(bar, "Cancel", G_CALLBACK(passkey_dialog_cancel), ctx);
    GtkWidget *ok = button(bar, "Sign Assertion", G_CALLBACK(passkey_assert_submit), ctx);
    gtk_widget_add_css_class(ok, "suggested-action");
    gtk_window_set_default_widget(GTK_WINDOW(win), ok);

    g_object_set_data_full(G_OBJECT(win), "passkey-ctx", ctx, free_passkey_dialog);
    g_signal_connect(win, "close-request", G_CALLBACK(passkey_dialog_close_requested), ctx);
    gtk_window_present(GTK_WINDOW(win));
    gtk_widget_grab_focus(ctx->challenge);
    activity(app);
}

static void append_passkey_section(App *app, size_t index) {
    if (!app || !app->vault || index == SIZE_MAX) return;
    size_t pk_count = claviger_desktop_passkey_count(app->vault, index);
    gboolean is_login = claviger_desktop_matches_type(app->vault, index, VAULT_TYPE_LOGIN) != 0;
    if (pk_count == 0 && !is_login) return;

    gtk_box_append(GTK_BOX(app->detail), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    GtkWidget *header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_add_css_class(header, "claviger-detail-row");
    char *heading_text = pk_count > 0
        ? g_strdup_printf("Passkeys (%zu)", pk_count)
        : g_strdup("Passkeys");
    GtkWidget *heading = gtk_label_new(heading_text);
    g_free(heading_text);
    gtk_label_set_xalign(GTK_LABEL(heading), 0);
    gtk_widget_set_hexpand(heading, TRUE);
    gtk_widget_add_css_class(heading, "heading");
    gtk_box_append(GTK_BOX(header), heading);

    if (is_login) {
        button(header, "Create passkey", G_CALLBACK(begin_passkey_create), app);
    }
    if (pk_count > 0) {
        button(header, "Assert passkey", G_CALLBACK(begin_passkey_assert), app);
    }
    gtk_box_append(GTK_BOX(app->detail), header);

    if (pk_count == 0) {
        GtkWidget *none = gtk_label_new("No passkeys stored on this login.");
        gtk_label_set_xalign(GTK_LABEL(none), 0);
        gtk_widget_add_css_class(none, "dim-label");
        gtk_widget_add_css_class(none, "claviger-detail-row");
        gtk_box_append(GTK_BOX(app->detail), none);
        return;
    }

    /* Render secret-free summaries from claviger_desktop_passkey_summary (never keyValue/userHandle). */
    char *summary_json = claviger_desktop_passkey_summary(app->vault, index);
    if (!summary_json) return;

    const char *cursor = summary_json;
    while ((cursor = strchr(cursor, '{')) != NULL) {
        const char *end = strchr(cursor, '}');
        if (!end) break;
        char *rp_name = json_extract_string_field(cursor, end, "rpName");
        char *rp_id = json_extract_string_field(cursor, end, "rpId");
        char *user_name = json_extract_string_field(cursor, end, "userName");
        char *user_display = json_extract_string_field(cursor, end, "userDisplayName");
        char *cred_id = json_extract_string_field(cursor, end, "credentialId");
        char *created = json_extract_string_field(cursor, end, "creationDate");

        GtkWidget *pk_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
        gtk_widget_add_css_class(pk_row, "claviger-detail-row");
        GtkWidget *col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
        gtk_widget_set_hexpand(col, TRUE);
        gtk_box_append(GTK_BOX(pk_row), col);

        const char *title_rp = (rp_name && *rp_name) ? rp_name : (rp_id && *rp_id ? rp_id : "Passkey");
        const char *title_user = (user_name && *user_name) ? user_name : (user_display ? user_display : "");
        char *primary = *title_user
            ? g_strdup_printf("%s — %s", title_rp, title_user)
            : g_strdup(title_rp);
        GtkWidget *p_lbl = gtk_label_new(primary);
        g_free(primary);
        gtk_label_set_xalign(GTK_LABEL(p_lbl), 0);
        gtk_label_set_wrap(GTK_LABEL(p_lbl), TRUE);
        gtk_box_append(GTK_BOX(col), p_lbl);

        char *meta = g_strdup_printf("RP: %s · ID: %.12s%s%s",
            rp_id ? rp_id : "—",
            cred_id ? cred_id : "—",
            created && *created ? " · Created: " : "",
            created && *created ? created : "");
        GtkWidget *m_lbl = gtk_label_new(meta);
        g_free(meta);
        gtk_label_set_xalign(GTK_LABEL(m_lbl), 0);
        gtk_label_set_wrap(GTK_LABEL(m_lbl), TRUE);
        gtk_widget_add_css_class(m_lbl, "dim-label");
        gtk_box_append(GTK_BOX(col), m_lbl);

        GtkWidget *assert_btn = button(pk_row, "Assert", G_CALLBACK(begin_passkey_assert), app);
        gtk_widget_set_valign(assert_btn, GTK_ALIGN_CENTER);
        if (cred_id) g_object_set_data_full(G_OBJECT(assert_btn), "pk-cred-id", g_strdup(cred_id), g_free);
        if (rp_id) g_object_set_data_full(G_OBJECT(assert_btn), "pk-rp-id", g_strdup(rp_id), g_free);
        gtk_box_append(GTK_BOX(app->detail), pk_row);

        g_free(rp_name);
        g_free(rp_id);
        g_free(user_name);
        g_free(user_display);
        g_free(cred_id);
        g_free(created);
        cursor = end + 1;
    }
    claviger_desktop_free(summary_json);
}

typedef struct {
    App *app;
    GtkWidget *dialog;
    GtkWidget *pin_entry;
    GtkWidget *confirm_entry;
    GtkWidget *password_entry;
    GtkWidget *error_label;
} PinDialogCtx;

static void free_pin_dialog(gpointer data) {
    PinDialogCtx *ctx = data;
    if (ctx->app && ctx->app->pin_dialog == ctx->dialog) {
        ctx->app->pin_dialog = NULL;
    }
    g_free(ctx);
}

static gboolean pin_dialog_close_requested(GtkWindow *window, gpointer data) {
    (void)window;
    PinDialogCtx *ctx = data;
    if (ctx->pin_entry) gtk_editable_set_text(GTK_EDITABLE(ctx->pin_entry), "");
    if (ctx->confirm_entry) gtk_editable_set_text(GTK_EDITABLE(ctx->confirm_entry), "");
    if (ctx->password_entry) gtk_editable_set_text(GTK_EDITABLE(ctx->password_entry), "");
    return FALSE;
}

static void pin_dialog_cancel(GtkWidget *btn, gpointer data) {
    (void)btn;
    PinDialogCtx *ctx = data;
    if (ctx->pin_entry) gtk_editable_set_text(GTK_EDITABLE(ctx->pin_entry), "");
    if (ctx->confirm_entry) gtk_editable_set_text(GTK_EDITABLE(ctx->confirm_entry), "");
    if (ctx->password_entry) gtk_editable_set_text(GTK_EDITABLE(ctx->password_entry), "");
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
}

static void pin_setup_clear_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    PinDialogCtx *ctx = data;
    App *app = ctx->app;
    const char *server = gtk_editable_get_text(GTK_EDITABLE(app->server));
    const char *email = gtk_editable_get_text(GTK_EDITABLE(app->email));
    desktop_pin_clear(server, email);
    app->pin_failed_attempts = 0;
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
    gtk_label_set_text(GTK_LABEL(app->status), "Unlock PIN cleared.");
    activity(app);
}

static void pin_setup_save_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    PinDialogCtx *ctx = data;
    App *app = ctx->app;
    if (!app->vault || app->local_vault) return;

    char *pin = g_strdup(gtk_editable_get_text(GTK_EDITABLE(ctx->pin_entry)));
    char *confirm = g_strdup(gtk_editable_get_text(GTK_EDITABLE(ctx->confirm_entry)));
    gtk_editable_set_text(GTK_EDITABLE(ctx->pin_entry), "");
    gtk_editable_set_text(GTK_EDITABLE(ctx->confirm_entry), "");

    size_t len = strlen(pin);
    if (len < CLAVIGER_PIN_MIN_LEN || len > CLAVIGER_PIN_MAX_LEN) {
        shred(pin);
        shred(confirm);
        gtk_label_set_text(GTK_LABEL(ctx->error_label), "PIN must be between 4 and 32 characters.");
        gtk_widget_grab_focus(ctx->pin_entry);
        return;
    }
    if (strcmp(pin, confirm) != 0) {
        shred(pin);
        shred(confirm);
        gtk_label_set_text(GTK_LABEL(ctx->error_label), "PIN entries do not match.");
        gtk_widget_grab_focus(ctx->pin_entry);
        return;
    }

    const char *server = gtk_editable_get_text(GTK_EDITABLE(app->server));
    const char *email = gtk_editable_get_text(GTK_EDITABLE(app->email));
    int ok = desktop_pin_setup(server, email, pin);
    shred(pin);
    shred(confirm);

    if (!ok) {
        gtk_label_set_text(GTK_LABEL(ctx->error_label),
            "Could not save PIN to libsecret. Ensure offline cache is enabled.");
        return;
    }
    app->pin_failed_attempts = 0;
    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
    gtk_label_set_text(GTK_LABEL(app->status), "Unlock PIN saved (5-attempt lockout enabled).");
    activity(app);
}

static void begin_pin_setup(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (!app->vault || app->local_vault || app->pending) return;
    if (app->pin_dialog) {
        gtk_window_destroy(GTK_WINDOW(app->pin_dialog));
        app->pin_dialog = NULL;
    }

    GtkWidget *win = gtk_window_new();
    app->pin_dialog = win;
    gtk_window_set_title(GTK_WINDOW(win), "Set Unlock PIN");
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(win), 360, -1);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_widget_set_margin_top(box, 14);
    gtk_widget_set_margin_bottom(box, 14);
    gtk_window_set_child(GTK_WINDOW(win), box);

    PinDialogCtx *ctx = g_new0(PinDialogCtx, 1);
    ctx->app = app;
    ctx->dialog = win;
    ctx->pin_entry = entry("Enter PIN (4-32 characters)", TRUE);
    ctx->confirm_entry = entry("Confirm PIN", TRUE);
    ctx->error_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(ctx->error_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(ctx->error_label), 0);

    gtk_box_append(GTK_BOX(box), ctx->pin_entry);
    gtk_box_append(GTK_BOX(box), ctx->confirm_entry);
    gtk_box_append(GTK_BOX(box), ctx->error_label);

    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(bar, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), bar);
    const char *server = gtk_editable_get_text(GTK_EDITABLE(app->server));
    const char *email = gtk_editable_get_text(GTK_EDITABLE(app->email));
    if (desktop_pin_available(server, email)) {
        GtkWidget *clear_btn = button(bar, "Clear PIN", G_CALLBACK(pin_setup_clear_clicked), ctx);
        gtk_widget_add_css_class(clear_btn, "destructive-action");
    }
    button(bar, "Cancel", G_CALLBACK(pin_dialog_cancel), ctx);
    GtkWidget *save = button(bar, "Save PIN", G_CALLBACK(pin_setup_save_clicked), ctx);
    gtk_widget_add_css_class(save, "suggested-action");
    gtk_window_set_default_widget(GTK_WINDOW(win), save);

    g_object_set_data_full(G_OBJECT(win), "pin-ctx", ctx, free_pin_dialog);
    g_signal_connect(win, "close-request", G_CALLBACK(pin_dialog_close_requested), ctx);
    gtk_window_present(GTK_WINDOW(win));
    gtk_widget_grab_focus(ctx->pin_entry);
    activity(app);
}

static void pin_fprintd_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    PinDialogCtx *ctx = data;
    if (desktop_fprintd_available()) {
        gtk_label_set_text(GTK_LABEL(ctx->error_label),
            "Fingerprint reader detected via fprintd. Enter your PIN and master password to unwrap the offline vault key.");
    } else {
        gtk_label_set_text(GTK_LABEL(ctx->error_label),
            "No fprintd fingerprint device detected. Use your PIN to unlock.");
    }
    gtk_widget_grab_focus(ctx->pin_entry);
}

static void pin_unlock_submit_clicked(GtkWidget *btn, gpointer data) {
    (void)btn;
    PinDialogCtx *ctx = data;
    App *app = ctx->app;
    if (app->vault || app->pending) return;

    const char *server = gtk_editable_get_text(GTK_EDITABLE(app->server));
    const char *email = gtk_editable_get_text(GTK_EDITABLE(app->email));
    char *pin = g_strdup(gtk_editable_get_text(GTK_EDITABLE(ctx->pin_entry)));
    char *password = g_strdup(gtk_editable_get_text(GTK_EDITABLE(ctx->password_entry)));
    gtk_editable_set_text(GTK_EDITABLE(ctx->pin_entry), "");
    gtk_editable_set_text(GTK_EDITABLE(ctx->password_entry), "");

    if (!*pin) {
        shred(pin);
        shred(password);
        gtk_label_set_text(GTK_LABEL(ctx->error_label), "Enter your PIN.");
        gtk_widget_grab_focus(ctx->pin_entry);
        return;
    }

    unsigned char key[32] = {0};
    int attempts_left = 0;
    int pin_rc = desktop_pin_unlock_key(server, email, pin, key, &attempts_left);
    shred(pin);

    if (pin_rc == 0) {
        shred_bytes(key, sizeof(key));
        shred(password);
        gtk_label_set_text(GTK_LABEL(ctx->error_label),
            "No unlock PIN is configured for this server and email.");
        return;
    }
    if (pin_rc == -1) {
        shred_bytes(key, sizeof(key));
        shred(password);
        app->pin_failed_attempts = CLAVIGER_PIN_MAX_ATTEMPTS;
        gtk_window_destroy(GTK_WINDOW(ctx->dialog));
        gtk_label_set_text(GTK_LABEL(app->status),
            "Too many failed PIN attempts. Wrapped PIN wiped; sign in with your master password.");
        return;
    }
    if (pin_rc < 0) {
        shred_bytes(key, sizeof(key));
        shred(password);
        app->pin_failed_attempts = (unsigned)(CLAVIGER_PIN_MAX_ATTEMPTS - attempts_left);
        char *msg = g_strdup_printf("Incorrect PIN (%d %s remaining).",
            attempts_left, attempts_left == 1 ? "attempt" : "attempts");
        gtk_label_set_text(GTK_LABEL(ctx->error_label), msg);
        g_free(msg);
        gtk_widget_grab_focus(ctx->pin_entry);
        return;
    }

    app->pin_failed_attempts = 0;
    if (!*password) {
        shred_bytes(key, sizeof(key));
        shred(password);
        gtk_label_set_text(GTK_LABEL(ctx->error_label),
            "PIN verified. Enter your master password to decrypt the offline vault.");
        gtk_widget_grab_focus(ctx->password_entry);
        return;
    }

    int status = CLAVIGER_CACHE_UNAVAILABLE;
    ClavigerDesktopVault *vault = desktop_cache_unlock_with_key(server, email, password, key, &status);
    shred_bytes(key, sizeof(key));
    shred(password);

    if (!vault) {
        gtk_label_set_text(GTK_LABEL(ctx->error_label),
            status == CLAVIGER_CACHE_UNAVAILABLE
                ? "No offline vault is available for this server and email."
                : failure(status));
        gtk_widget_grab_focus(ctx->password_entry);
        return;
    }

    gtk_window_destroy(GTK_WINDOW(ctx->dialog));
    refresh_filters(app, vault);
    app->vault = vault;
    app->offline = TRUE;
    app->local_vault = FALSE;
    app->keep_cache = TRUE;
    gtk_label_set_text(GTK_LABEL(app->status), "Unlocked offline snapshot via PIN.");
    visibility(app);
    populate(app);
    activity(app);
    gtk_widget_grab_focus(app->search);
}

static void begin_pin_unlock(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (app->vault || app->pending) return;
    if (app->pin_dialog) {
        gtk_window_destroy(GTK_WINDOW(app->pin_dialog));
        app->pin_dialog = NULL;
    }

    GtkWidget *win = gtk_window_new();
    app->pin_dialog = win;
    gtk_window_set_title(GTK_WINDOW(win), "Unlock with PIN / Biometric");
    gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(win), 380, -1);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_widget_set_margin_top(box, 14);
    gtk_widget_set_margin_bottom(box, 14);
    gtk_window_set_child(GTK_WINDOW(win), box);

    PinDialogCtx *ctx = g_new0(PinDialogCtx, 1);
    ctx->app = app;
    ctx->dialog = win;
    ctx->pin_entry = entry("Enter unlock PIN", TRUE);
    ctx->password_entry = entry("Master password", TRUE);
    ctx->error_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(ctx->error_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(ctx->error_label), 0);

    gtk_box_append(GTK_BOX(box), ctx->pin_entry);
    gtk_box_append(GTK_BOX(box), ctx->password_entry);
    if (desktop_fprintd_available()) {
        button(box, "Check Fingerprint (fprintd)", G_CALLBACK(pin_fprintd_clicked), ctx);
    }
    gtk_box_append(GTK_BOX(box), ctx->error_label);

    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(bar, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), bar);
    button(bar, "Cancel", G_CALLBACK(pin_dialog_cancel), ctx);
    GtkWidget *ok = button(bar, "Unlock", G_CALLBACK(pin_unlock_submit_clicked), ctx);
    gtk_widget_add_css_class(ok, "suggested-action");
    gtk_window_set_default_widget(GTK_WINDOW(win), ok);

    g_object_set_data_full(G_OBJECT(win), "pin-ctx", ctx, free_pin_dialog);
    g_signal_connect(win, "close-request", G_CALLBACK(pin_dialog_close_requested), ctx);
    gtk_window_present(GTK_WINDOW(win));
    gtk_widget_grab_focus(ctx->pin_entry);
}

static void show_about(GtkWidget *widget, gpointer data) {
    (void)widget;
    App *app = data;
    if (app->smoke) return;
    const char *authors[] = {
        CLAVIGER_AUTHOR_HANDLE " (" CLAVIGER_AUTHOR_URL ")",
        NULL,
    };
    gtk_show_about_dialog(
        GTK_WINDOW(app->window),
        "program-name", "Claviger",
        "version", CLAVIGER_VERSION_STRING,
        "website", CLAVIGER_REPO_URL,
        "website-label", "GitHub — " CLAVIGER_REPO_URL,
        "authors", authors,
        "license", CLAVIGER_LICENSE,
        "comments", "Zero-knowledge password manager",
        NULL);
}

#ifdef CLAVIGER_FIXTURE_BUILD
static gboolean claviger_route_is_prefix(const char *uri) {
    static const char prefix[] = "claviger://route/";
    return uri && g_ascii_strncasecmp(uri, prefix, sizeof(prefix) - 1) == 0;
}

static ClavigerFixtureVariant claviger_parse_fixture_variant(const char *val) {
    if (!val || !val[0]) return CLAVIGER_FX_DEFAULT;
    if (!g_ascii_strcasecmp(val, "light")) return CLAVIGER_FX_LIGHT;
    if (!g_ascii_strcasecmp(val, "dark")) return CLAVIGER_FX_DARK;
    if (!g_ascii_strcasecmp(val, "locked")) return CLAVIGER_FX_LOCKED;
    if (!g_ascii_strcasecmp(val, "populated")) return CLAVIGER_FX_POPULATED;
    if (!g_ascii_strcasecmp(val, "empty")) return CLAVIGER_FX_EMPTY;
    if (!g_ascii_strcasecmp(val, "conflict")) return CLAVIGER_FX_CONFLICT;
    if (!g_ascii_strcasecmp(val, "narrow")) return CLAVIGER_FX_NARROW;
    return CLAVIGER_FX_DEFAULT;
}

static gboolean claviger_parse_route_uri(const char *uri, ClavigerRouteRequest *out) {
    if (!uri || !out || !claviger_route_is_prefix(uri)) return FALSE;
    memset(out, 0, sizeof(*out));
    const char *path = uri + (sizeof("claviger://route/") - 1);
    const char *query = strchr(path, '?');
    size_t path_len = query ? (size_t)(query - path) : strlen(path);
    while (path_len > 0 && path[path_len - 1] == '/') --path_len;
    char route_buf[128] = {0};
    if (path_len == 0 || path_len >= sizeof(route_buf)) return FALSE;
    memcpy(route_buf, path, path_len);
    char *slash = strchr(route_buf, '/');
    if (slash) {
        *slash = '\0';
        if (strcmp(route_buf, "item-detail") != 0) return FALSE;
        const char *id = slash + 1;
        if (id[0] && strchr(id, '/')) return FALSE;
        if (id[0]) g_strlcpy(out->item_id, id, sizeof(out->item_id));
    }
    if (!strcmp(route_buf, "locked")) out->route = CLAVIGER_ROUTE_LOCKED;
    else if (!strcmp(route_buf, "vault")) out->route = CLAVIGER_ROUTE_VAULT;
    else if (!strcmp(route_buf, "item-detail")) out->route = CLAVIGER_ROUTE_ITEM_DETAIL;
    else if (!strcmp(route_buf, "generator")) out->route = CLAVIGER_ROUTE_GENERATOR;
    else if (!strcmp(route_buf, "settings")) out->route = CLAVIGER_ROUTE_SETTINGS;
    else if (!strcmp(route_buf, "sync-conflict")) out->route = CLAVIGER_ROUTE_SYNC_CONFLICT;
    else if (!strcmp(route_buf, "autofill")) out->route = CLAVIGER_ROUTE_AUTOFILL;
    else return FALSE;
    if (query) {
        const char *p = query + 1;
        while (*p) {
            const char *amp = strchr(p, '&');
            size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
            if (seg_len > 8 && g_ascii_strncasecmp(p, "fixture=", 8) == 0) {
                char fval[64] = {0};
                size_t vlen = seg_len - 8;
                if (vlen >= sizeof(fval)) vlen = sizeof(fval) - 1;
                memcpy(fval, p + 8, vlen);
                out->variant = claviger_parse_fixture_variant(fval);
            }
            if (!amp) break;
            p = amp + 1;
        }
    }
    return TRUE;
}

static size_t fixture_find_item_idx(const char *id) {
    if (!id || !id[0]) return 0;
    for (size_t i = 0; i < CLAVIGER_FIXTURE_ITEM_COUNT; ++i) {
        if (!strcmp(CLAVIGER_FIXTURE_ITEMS[i].id, id)) return i;
    }
    return 0;
}

static GtkWidget *make_fixture_detail_field(const char *label_text, const char *value_text, const char *value_css) {
    GtkWidget *col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_hexpand(col, TRUE);
    GtkWidget *k = gtk_label_new(label_text);
    gtk_label_set_xalign(GTK_LABEL(k), 0);
    gtk_widget_add_css_class(k, "dim-label");
    gtk_widget_add_css_class(k, "claviger-detail-key");
    gtk_box_append(GTK_BOX(col), k);
    GtkWidget *v = gtk_label_new(value_text);
    gtk_label_set_xalign(GTK_LABEL(v), 0);
    gtk_label_set_wrap(GTK_LABEL(v), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(v), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(v), TRUE);
    gtk_widget_set_hexpand(v, TRUE);
    gtk_widget_add_css_class(v, "claviger-detail-value");
    if (value_css && value_css[0]) gtk_widget_add_css_class(v, value_css);
    gtk_box_append(GTK_BOX(col), v);
    return col;
}

static void fixture_render_empty_detail(App *app, const char *title, const char *subtitle) {
    if (!app->fixture_detail_box) return;
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(app->fixture_detail_box))) {
        gtk_box_remove(GTK_BOX(app->fixture_detail_box), child);
    }
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_add_css_class(card, "claviger-card");
    gtk_widget_set_valign(card, GTK_ALIGN_CENTER);
    GtkWidget *t = gtk_label_new(title);
    gtk_label_set_wrap(GTK_LABEL(t), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(t), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(t), 0);
    gtk_widget_add_css_class(t, "title-3");
    gtk_box_append(GTK_BOX(card), t);
    if (subtitle && subtitle[0]) {
        GtkWidget *s = gtk_label_new(subtitle);
        gtk_label_set_wrap(GTK_LABEL(s), TRUE);
        gtk_label_set_wrap_mode(GTK_LABEL(s), PANGO_WRAP_WORD_CHAR);
        gtk_label_set_xalign(GTK_LABEL(s), 0);
        gtk_widget_add_css_class(s, "dim-label");
        gtk_box_append(GTK_BOX(card), s);
    }
    gtk_box_append(GTK_BOX(app->fixture_detail_box), card);
}

static void fixture_render_detail_gtk(App *app, size_t idx) {
    if (!app->fixture_detail_box) return;
    if (idx >= CLAVIGER_FIXTURE_ITEM_COUNT) idx = 0;
    const ClavigerFixtureItem *item = &CLAVIGER_FIXTURE_ITEMS[idx];
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(app->fixture_detail_box))) {
        gtk_box_remove(GTK_BOX(app->fixture_detail_box), child);
    }

    GtkWidget *hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_hexpand(hdr, TRUE);
    ClavigerBrandIcon icon = claviger_brand_icon_resolve(item->website, item->title);
    GtkWidget *badge = gtk_drawing_area_new();
    gtk_widget_set_size_request(badge, 40, 40);
    gtk_widget_set_valign(badge, GTK_ALIGN_CENTER);
    BrandBadgeData *bd = g_new0(BrandBadgeData, 1);
    bd->hex_rgb = icon.hex_rgb;
    bd->initial = icon.initial;
    bd->svg_path = icon.svg_path;
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(badge), draw_brand_badge, bd, g_free);
    gtk_box_append(GTK_BOX(hdr), badge);

    GtkWidget *hdr_col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_hexpand(hdr_col, TRUE);
    GtkWidget *title_lbl = gtk_label_new(item->title);
    gtk_label_set_xalign(GTK_LABEL(title_lbl), 0);
    gtk_label_set_wrap(GTK_LABEL(title_lbl), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(title_lbl), PANGO_WRAP_WORD_CHAR);
    gtk_widget_add_css_class(title_lbl, "title-2");
    gtk_box_append(GTK_BOX(hdr_col), title_lbl);

    GtkWidget *chip = gtk_label_new(item->kind);
    gtk_widget_set_halign(chip, GTK_ALIGN_START);
    gtk_widget_add_css_class(chip, "claviger-chip");
    gtk_box_append(GTK_BOX(hdr_col), chip);
    gtk_box_append(GTK_BOX(hdr), hdr_col);
    gtk_box_append(GTK_BOX(app->fixture_detail_box), hdr);

    GtkWidget *creds = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class(creds, "claviger-card");
    gtk_box_append(GTK_BOX(creds), make_fixture_detail_field("Username", item->username, NULL));
    gtk_box_append(GTK_BOX(creds), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    gtk_box_append(GTK_BOX(creds), make_fixture_detail_field("Password", "\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2 (fixture)", "claviger-mono"));
    gtk_box_append(GTK_BOX(creds), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    gtk_box_append(GTK_BOX(creds), make_fixture_detail_field("Website", item->website[0] ? item->website : "(none)", NULL));
    gtk_box_append(GTK_BOX(app->fixture_detail_box), creds);

    GtkWidget *totp = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_add_css_class(totp, "claviger-card");
    gtk_box_append(GTK_BOX(totp), make_fixture_detail_field("Authenticator code", "000 000", "claviger-totp"));
    gtk_box_append(GTK_BOX(app->fixture_detail_box), totp);

    GtkWidget *notes = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_add_css_class(notes, "claviger-card");
    gtk_box_append(GTK_BOX(notes), make_fixture_detail_field("Notes", item->notes, NULL));
    gtk_box_append(GTK_BOX(app->fixture_detail_box), notes);
}

static void fixture_update_bulk_bar(App *app) {
    if (!app->fixture_bulk_bar || !app->fixture_rows) return;
    GList *sel = gtk_list_box_get_selected_rows(GTK_LIST_BOX(app->fixture_rows));
    guint n = g_list_length(sel);
    g_list_free(sel);
    gtk_widget_set_visible(app->fixture_bulk_bar, n > 1);
    if (n > 1 && app->fixture_bulk_count_lbl) {
        char *txt = g_strdup_printf(claviger_bulk_tr(CLAVIGER_BSTR_BULK_SELECTED_COUNT_FMT), (int)n);
        gtk_label_set_text(GTK_LABEL(app->fixture_bulk_count_lbl), txt);
        g_free(txt);
    }
}

static void fixture_populate_rows(App *app, gboolean empty) {
    if (!app->fixture_rows) return;
    app->fixture_populating = TRUE;
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(app->fixture_rows))) {
        gtk_list_box_remove(GTK_LIST_BOX(app->fixture_rows), child);
    }
    const char *raw_q = app->fixture_search ? gtk_editable_get_text(GTK_EDITABLE(app->fixture_search)) : "";
    char *q = g_utf8_casefold(raw_q ? raw_q : "", -1);
    guint shown = 0;
    gboolean selected_visible = FALSE;
    if (!empty) {
        for (size_t i = 0; i < CLAVIGER_FIXTURE_ITEM_COUNT; ++i) {
            const ClavigerFixtureItem *it = &CLAVIGER_FIXTURE_ITEMS[i];
            if (q[0]) {
                char *hay_t = g_utf8_casefold(it->title, -1);
                char *hay_u = g_utf8_casefold(it->username, -1);
                char *hay_k = g_utf8_casefold(it->kind, -1);
                gboolean match = strstr(hay_t, q) || strstr(hay_u, q) || strstr(hay_k, q);
                g_free(hay_t);
                g_free(hay_u);
                g_free(hay_k);
                if (!match) continue;
            }
            if (i == app->fixture_selected_item) selected_visible = TRUE;
            GtkWidget *row = gtk_list_box_row_new();
            GtkWidget *hbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
            gtk_widget_set_margin_top(hbox, 6);
            gtk_widget_set_margin_bottom(hbox, 6);
            gtk_widget_set_margin_start(hbox, 6);
            gtk_widget_set_margin_end(hbox, 6);

            ClavigerBrandIcon icon = claviger_brand_icon_resolve(it->website, it->title);
            GtkWidget *badge = gtk_drawing_area_new();
            gtk_widget_set_size_request(badge, 28, 28);
            gtk_widget_set_valign(badge, GTK_ALIGN_CENTER);
            BrandBadgeData *bd = g_new0(BrandBadgeData, 1);
            bd->hex_rgb = icon.hex_rgb;
            bd->initial = icon.initial;
            bd->svg_path = icon.svg_path;
            gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(badge), draw_brand_badge, bd, g_free);
            gtk_box_append(GTK_BOX(hbox), badge);

            GtkWidget *col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
            gtk_widget_set_hexpand(col, TRUE);
            GtkWidget *lbl = shown == 0 ? a11y_label_presentation(it->title) : gtk_label_new(it->title);
            gtk_label_set_xalign(GTK_LABEL(lbl), 0);
            gtk_label_set_ellipsize(GTK_LABEL(lbl), PANGO_ELLIPSIZE_END);
            gtk_widget_add_css_class(lbl, "heading");
            gtk_box_append(GTK_BOX(col), lbl);
            GtkWidget *sub = gtk_label_new(it->username);
            gtk_label_set_xalign(GTK_LABEL(sub), 0);
            gtk_label_set_ellipsize(GTK_LABEL(sub), PANGO_ELLIPSIZE_END);
            gtk_widget_add_css_class(sub, "dim-label");
            gtk_widget_add_css_class(sub, "caption");
            gtk_box_append(GTK_BOX(col), sub);
            gtk_box_append(GTK_BOX(hbox), col);

            gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), hbox);
            g_object_set_data(G_OBJECT(row), "fx-item-idx", GSIZE_TO_POINTER(i + 1));
            if (shown == 0) {
                set_widget_a11y_id(row, "vault-first-item", it->title);
            }
            gtk_list_box_append(GTK_LIST_BOX(app->fixture_rows), row);
            ++shown;
        }
    }
    gboolean has_query = q && q[0] != '\0';
    g_free(q);
    if (app->fixture_empty_label) gtk_widget_set_visible(app->fixture_empty_label, empty || shown == 0);
    gtk_widget_set_visible(app->fixture_rows, !empty && shown > 0);
    if (empty || shown == 0) {
        fixture_render_empty_detail(
            app,
            empty ? "No vault items yet" : "No matching items",
            empty ? "Empty fixture — add or import items to get started." : "Try a different search query.");
    } else if (has_query && !selected_visible && app->fixture_route == CLAVIGER_ROUTE_ITEM_DETAIL) {
        fixture_render_empty_detail(app, "Select an item", "Choose a vault item from the list to view its details.");
    }
    fixture_update_bulk_bar(app);
    app->fixture_populating = FALSE;
}

static void on_fixture_search_changed(GtkSearchEntry *entry_w, gpointer data) {
    (void)entry_w;
    App *app = data;
    if (!app->fixture_route_active) return;
    fixture_populate_rows(app, app->fixture_variant == CLAVIGER_FX_EMPTY);
}

static void on_fixture_select_all(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (app->fixture_rows) gtk_list_box_select_all(GTK_LIST_BOX(app->fixture_rows));
}

static void on_fixture_clear_sel(GtkWidget *btn, gpointer data) {
    (void)btn;
    App *app = data;
    if (app->fixture_rows) gtk_list_box_unselect_all(GTK_LIST_BOX(app->fixture_rows));
}

static void fixture_open_row_detail(App *app, GtkListBoxRow *row);
static void on_fixture_selection_changed(GtkListBox *box, gpointer data) {
    (void)box;
    App *app = data;
    if (!app->fixture_route_active || app->fixture_populating) return;
    fixture_update_bulk_bar(app);
    GList *sel = gtk_list_box_get_selected_rows(GTK_LIST_BOX(app->fixture_rows));
    guint n = g_list_length(sel);
    if (n > 1) {
        char *hdr = g_strdup_printf(claviger_bulk_tr(CLAVIGER_BSTR_BULK_SELECTED_COUNT_FMT), (int)n);
        fixture_render_empty_detail(app, hdr, "Use Move to Folder or Remove from Folder in the live vault to update selected items.");
        g_free(hdr);
    } else if (n == 1 && sel && sel->data) {
        fixture_open_row_detail(app, GTK_LIST_BOX_ROW(sel->data));
    } else {
        fixture_render_empty_detail(app, "Select an item", "Choose a vault item from the list to view its details.");
    }
    g_list_free(sel);
}

static void fixture_open_row_detail(App *app, GtkListBoxRow *row) {
    if (!app->fixture_route_active || app->fixture_populating || !row) return;
    size_t tagged = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(row), "fx-item-idx"));
    if (!tagged) return;
    size_t idx = tagged - 1;
    app->fixture_route = CLAVIGER_ROUTE_ITEM_DETAIL;
    app->fixture_selected_item = idx;
    gtk_label_set_text(GTK_LABEL(app->title), "Claviger \xc2\xb7 Item Detail");
    fixture_render_detail_gtk(app, idx);
}

static void on_fixture_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    (void)box;
    fixture_open_row_detail(data, row);
}

static void on_fixture_row_activated(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    (void)box;
    fixture_open_row_detail(data, row);
}

static void on_route_back_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    App *app = data;
    if (!app->fixture_route_active) return;
    ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_VAULT, .variant = app->fixture_variant};
    apply_fixture_route(app, &req);
}

static void on_conflict_resolve_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    App *app = data;
    if (!app->fixture_route_active) return;
    ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_VAULT, .variant = CLAVIGER_FX_POPULATED};
    apply_fixture_route(app, &req);
}

static void apply_fixture_route(App *app, const ClavigerRouteRequest *req) {
    if (!app || !req || !app->window) return;
    if (app->vault) lock(app);
    app->settings_open = FALSE;
    app->fixture_route_active = TRUE;
    app->fixture_route = req->route;
    app->fixture_variant = req->variant;
    if (req->variant == CLAVIGER_FX_DARK) app->fixture_theme_override = 2;
    else if (req->variant == CLAVIGER_FX_LIGHT) app->fixture_theme_override = 1;
    else app->fixture_theme_override = 0;
    g_object_set_data(G_OBJECT(app->window), "claviger-theme-override",
                      GINT_TO_POINTER(app->fixture_theme_override));
    sync_spina_theme_class(app->window);
    if (req->variant == CLAVIGER_FX_NARROW) {
        gtk_window_set_default_size(GTK_WINDOW(app->window), 480, 720);
        app->fixture_narrow_applied = TRUE;
        if (app->fixture_vault_box) {
            gtk_orientable_set_orientation(GTK_ORIENTABLE(app->fixture_vault_box), GTK_ORIENTATION_VERTICAL);
            gtk_paned_set_position(GTK_PANED(app->fixture_vault_box), 240);
        }
    } else if (app->fixture_narrow_applied) {
        gtk_window_set_default_size(GTK_WINDOW(app->window), 960, 620);
        app->fixture_narrow_applied = FALSE;
        if (app->fixture_vault_box) {
            gtk_orientable_set_orientation(GTK_ORIENTABLE(app->fixture_vault_box), GTK_ORIENTATION_HORIZONTAL);
            gtk_paned_set_position(GTK_PANED(app->fixture_vault_box), 280);
        }
    }
    update_spina_size_class(app);
    gtk_label_set_text(GTK_LABEL(app->status), "Synthetic fixture route (read-only)");
    switch (req->route) {
        case CLAVIGER_ROUTE_LOCKED:
            gtk_label_set_text(GTK_LABEL(app->title), "Claviger");
            gtk_label_set_text(GTK_LABEL(app->status), "");
            break;
        case CLAVIGER_ROUTE_VAULT:
            gtk_label_set_text(GTK_LABEL(app->title), "Claviger \xc2\xb7 Vault");
            fixture_populate_rows(app, req->variant == CLAVIGER_FX_EMPTY);
            if (req->variant == CLAVIGER_FX_EMPTY) {
                fixture_render_empty_detail(app, "No vault items yet", "Empty fixture — add or import items to get started.");
            } else {
                fixture_render_detail_gtk(app, app->fixture_selected_item);
            }
            break;
        case CLAVIGER_ROUTE_ITEM_DETAIL:
            app->fixture_selected_item = fixture_find_item_idx(req->item_id);
            gtk_label_set_text(GTK_LABEL(app->title), "Claviger \xc2\xb7 Item Detail");
            fixture_populate_rows(app, FALSE);
            fixture_render_detail_gtk(app, app->fixture_selected_item);
            break;
        case CLAVIGER_ROUTE_GENERATOR:
            gtk_label_set_text(GTK_LABEL(app->title), "Claviger \xc2\xb7 Generator");
            gtk_label_set_text(GTK_LABEL(app->route_panel_title), "Password & Passphrase Generator");
            gtk_label_set_text(GTK_LABEL(app->route_panel_body),
                               "Synthetic preview (read-only):\n\n"
                               "amber-cedar-harbor-ridge-4821\n\n"
                               "Mode: Passphrase (5 words)\n"
                               "Strength: Strong (fixture preview)\n"
                               "Clipboard writes are disabled in fixture route mode.");
            break;
        case CLAVIGER_ROUTE_SETTINGS:
            gtk_label_set_text(GTK_LABEL(app->title), "Claviger \xc2\xb7 Settings");
            gtk_label_set_text(GTK_LABEL(app->route_panel_title), "Settings");
            gtk_label_set_text(GTK_LABEL(app->route_panel_body),
                               "Vault security, Autofill, sync, and diagnostics (fixture).\n\n"
                               "Auto-lock: 5 minutes\n"
                               "Sync status: Offline synthetic fixture\n"
                               "Theme override: Applied locally to window only\n"
                               "Version: " CLAVIGER_VERSION_STRING);
            break;
        case CLAVIGER_ROUTE_SYNC_CONFLICT:
            gtk_label_set_text(GTK_LABEL(app->title), "Claviger \xc2\xb7 Sync Conflict");
            gtk_label_set_text(GTK_LABEL(app->route_panel_title), "Sync Conflict Resolution");
            gtk_label_set_text(GTK_LABEL(app->route_panel_body),
                               "Item: GitHub \xe2\x80\x94 Personal\n\n"
                               "Local revision (Rev 42): Updated username note (synthetic).\n"
                               "Remote revision (Rev 43): Updated website metadata (synthetic).\n\n"
                               "Choose which copy to keep. No real vault data is modified.");
            break;
        case CLAVIGER_ROUTE_AUTOFILL:
            gtk_label_set_text(GTK_LABEL(app->title), "Claviger \xc2\xb7 Autofill");
            gtk_label_set_text(GTK_LABEL(app->route_panel_title), "Autofill & Credential Provider");
            if (req->variant == CLAVIGER_FX_LOCKED) {
                gtk_label_set_text(GTK_LABEL(app->route_panel_body),
                                   "Vault locked \xe2\x80\x94 unlock Claviger to autofill credentials.");
            } else if (req->variant == CLAVIGER_FX_EMPTY) {
                gtk_label_set_text(GTK_LABEL(app->route_panel_body),
                                   "No matching credentials for github.com (empty fixture).");
            } else {
                gtk_label_set_text(GTK_LABEL(app->route_panel_body),
                                   "Matches for github.com (synthetic fixture):\n\n"
                                   "1. GitHub \xe2\x80\x94 Personal  \xc2\xb7  octocat@example.test\n"
                                   "2. Passkey ready  \xc2\xb7  github.com");
            }
            break;
        default:
            break;
    }
    visibility(app);
}
#endif

static void activate(GtkApplication *application, gpointer data) {
    App *app = data;
    if (app->window) {
        gtk_window_present(GTK_WINDOW(app->window));
        return;
    }
    if (claviger_i18n_is_rtl(claviger_i18n_get_locale())) {
        gtk_widget_set_default_direction(GTK_TEXT_DIR_RTL);
    }
    install_css();
    claviger_autolock_init(&app->autolock, CLAVIGER_AUTOLOCK_5_MIN, autolock_now_secs());
    app->window = gtk_application_window_new(application);
    gtk_window_set_title(GTK_WINDOW(app->window), claviger_tr(CLAVIGER_STR_APP_TITLE));
    gtk_window_set_icon_name(GTK_WINDOW(app->window), CLAVIGER_APPLICATION_ID);
    gtk_window_set_default_size(GTK_WINDOW(app->window), 920, 600);
    gtk_widget_add_css_class(app->window, "spina-posture-flat");
    update_spina_size_class(app);
    sync_spina_theme_class(app->window);
    g_signal_connect(app->window, "notify::default-width", G_CALLBACK(on_window_width_notify), app);
    g_signal_connect(app->window, "realize", G_CALLBACK(on_window_realized_spina), app);
    GtkSettings *theme_settings = gtk_settings_get_default();
    if (theme_settings) {
        g_signal_connect_object(theme_settings, "notify::gtk-application-prefer-dark-theme", G_CALLBACK(on_dark_theme_notify), app->window, 0);
    }
    g_signal_connect(app->window, "close-request", G_CALLBACK(close_requested), app);
    GtkEventController *main_keys = gtk_event_controller_key_new();
    gtk_event_controller_set_propagation_phase(main_keys, GTK_PHASE_CAPTURE);
    g_signal_connect(main_keys, "key-pressed", G_CALLBACK(on_main_key_pressed), app);
    gtk_widget_add_controller(app->window, main_keys);
    GtkGesture *click_activity = gtk_gesture_click_new();
    gtk_event_controller_set_propagation_phase(GTK_EVENT_CONTROLLER(click_activity), GTK_PHASE_CAPTURE);
    g_signal_connect(click_activity, "pressed", G_CALLBACK(on_window_pointer_pressed), app);
    gtk_widget_add_controller(app->window, GTK_EVENT_CONTROLLER(click_activity));
    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(root, 14);
    gtk_widget_set_margin_end(root, 14);
    gtk_widget_set_margin_top(root, 10);
    gtk_widget_set_margin_bottom(root, 10);
    gtk_window_set_child(GTK_WINDOW(app->window), root);

    app->header_bar = gtk_header_bar_new();
    gtk_window_set_titlebar(GTK_WINDOW(app->window), app->header_bar);
    app->title = gtk_label_new("Claviger");
    gtk_widget_add_css_class(app->title, "heading");
    gtk_label_set_ellipsize(GTK_LABEL(app->title), PANGO_ELLIPSIZE_END);
    gtk_header_bar_set_title_widget(GTK_HEADER_BAR(app->header_bar), app->title);

    app->header_back_btn = header_icon_button(app->header_bar, TRUE, "go-previous-symbolic",
        "Back to vault", "header-back-button", G_CALLBACK(on_header_back_clicked), app);
    gtk_widget_set_visible(app->header_back_btn, FALSE);

    app->overflow_btn = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(app->overflow_btn), "open-menu-symbolic");
    gtk_widget_add_css_class(app->overflow_btn, "flat");
    gtk_widget_set_tooltip_text(app->overflow_btn, "More actions");
    set_widget_a11y_id(app->overflow_btn, "header-overflow-button", "More actions");
    app->overflow_popover = gtk_popover_new();
    GtkWidget *menu_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_top(menu_box, 6);
    gtk_widget_set_margin_bottom(menu_box, 6);
    gtk_widget_set_margin_start(menu_box, 6);
    gtk_widget_set_margin_end(menu_box, 6);
    gtk_widget_set_size_request(menu_box, 210, -1);
    app->generator_btn = menu_popover_button(menu_box, "dialog-password-symbolic",
        claviger_tr(CLAVIGER_STR_GENERATE_PASSWORD), "generator-button", G_CALLBACK(show_generator), app);
    app->health = menu_popover_button(menu_box, "security-high-symbolic",
        claviger_tr(CLAVIGER_STR_VAULT_HEALTH), "health-button", G_CALLBACK(show_health), app);
    app->import_btn = menu_popover_button(menu_box, "document-open-symbolic",
        claviger_tr(CLAVIGER_STR_IMPORT_VAULT), "import-button", G_CALLBACK(begin_import_vault), app);
    app->export_btn = menu_popover_button(menu_box, "document-save-symbolic",
        claviger_tr(CLAVIGER_STR_EXPORT_VAULT), "export-button", G_CALLBACK(begin_export_vault), app);
    app->quick_access_btn = menu_popover_button(menu_box, "edit-find-symbolic",
        claviger_tr(CLAVIGER_STR_QUICK_ACCESS_TITLE), "quick-access-button", G_CALLBACK(show_quick_access_clicked), app);
    app->pin_setup_btn = menu_popover_button(menu_box, "changes-prevent-symbolic",
        "Set PIN", "pin-setup-button", G_CALLBACK(begin_pin_setup), app);
    gtk_box_append(GTK_BOX(menu_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    const char *autolock_labels[] = {
        "Auto-lock: 1 min",
        "Auto-lock: 5 min",
        "Auto-lock: 15 min",
        "Auto-lock: 30 min",
        "Auto-lock: 1 hour",
        "Auto-lock: Never",
        NULL
    };
    app->autolock_selector = gtk_drop_down_new_from_strings(autolock_labels);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(app->autolock_selector), 1);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->autolock_selector),
        GTK_ACCESSIBLE_PROPERTY_LABEL, "Auto-lock timeout", -1);
    g_signal_connect(app->autolock_selector, "notify::selected", G_CALLBACK(on_autolock_selected), app);
    gtk_box_append(GTK_BOX(menu_box), app->autolock_selector);
    app->about_btn = menu_popover_button(menu_box, "help-about-symbolic",
        claviger_tr(CLAVIGER_STR_ABOUT), "about-button", G_CALLBACK(show_about), app);
    gtk_popover_set_child(GTK_POPOVER(app->overflow_popover), menu_box);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(app->overflow_btn), app->overflow_popover);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(app->header_bar), app->overflow_btn);

    app->settings_btn = header_icon_button(app->header_bar, FALSE, "emblem-system-symbolic",
        "Settings", "settings-button", G_CALLBACK(show_settings_view), app);
    app->lock = header_icon_button(app->header_bar, FALSE, "system-lock-screen-symbolic",
        claviger_tr(CLAVIGER_STR_LOCK), "lock-button", G_CALLBACK(lock_clicked), app);
    app->sync = header_icon_button(app->header_bar, FALSE, "view-refresh-symbolic",
        claviger_tr(CLAVIGER_STR_SYNC), "sync-button", G_CALLBACK(begin_sync), app);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    app->create = header_icon_button(app->header_bar, FALSE, "list-add-symbolic",
        claviger_tr(CLAVIGER_STR_NEW_ITEM), "create-button", G_CALLBACK(begin_create), app);
    gtk_widget_add_css_class(app->create, "suggested-action");
#endif
    app->login = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_box_append(GTK_BOX(root), app->login);
    app->server = entry(claviger_tr(CLAVIGER_STR_SERVER_LABEL), FALSE);
    app->email = entry(claviger_tr(CLAVIGER_STR_EMAIL_LABEL), FALSE);
    app->password = entry(claviger_tr(CLAVIGER_STR_PASSWORD_LABEL), TRUE);
    app->otp = entry(claviger_tr(CLAVIGER_STR_OTP_LABEL), FALSE);
    gtk_entry_set_max_length(GTK_ENTRY(app->otp), 6);
    GtkWidget *fields[] = {app->server, app->email, app->password, app->otp};
    for (size_t i = 0; i < G_N_ELEMENTS(fields); ++i) gtk_box_append(GTK_BOX(app->login), fields[i]);
    app->submit = a11y_button(app->login, "unlock-submit-button", claviger_tr(CLAVIGER_STR_SIGN_IN), G_CALLBACK(begin_sign_in), app);
    gtk_widget_add_css_class(app->submit, "suggested-action");
    app->unlock = button(app->login, claviger_tr(CLAVIGER_STR_UNLOCK_OFFLINE), G_CALLBACK(begin_sign_in), app);
    app->pin_unlock_btn = button(app->login, "Unlock with PIN", G_CALLBACK(begin_pin_unlock), app);
    app->remember = gtk_check_button_new_with_label(claviger_tr(CLAVIGER_STR_REMEMBER_OFFLINE));
    gtk_box_append(GTK_BOX(app->login), app->remember);
    app->forget = button(app->login, claviger_tr(CLAVIGER_STR_FORGET_CACHE), G_CALLBACK(forget_offline), app);
    GtkWidget *local_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    app->local_create = button(local_row, claviger_tr(CLAVIGER_STR_CREATE_LOCAL_VAULT), G_CALLBACK(begin_create_local_vault), app);
    app->local_open = button(local_row, claviger_tr(CLAVIGER_STR_OPEN_LOCAL_VAULT), G_CALLBACK(begin_open_local_vault), app);
    gtk_box_append(GTK_BOX(app->login), local_row);
    app->content = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_paned_set_shrink_start_child(GTK_PANED(app->content), FALSE);
    gtk_paned_set_shrink_end_child(GTK_PANED(app->content), FALSE);
    gtk_paned_set_resize_start_child(GTK_PANED(app->content), FALSE);
    gtk_paned_set_position(GTK_PANED(app->content), 280);
    gtk_widget_set_vexpand(app->content, TRUE);
    gtk_box_append(GTK_BOX(root), app->content);
    GtkWidget *sidebar = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_add_css_class(sidebar, "claviger-sidebar");
    gtk_widget_set_size_request(sidebar, 200, -1);
    gtk_paned_set_start_child(GTK_PANED(app->content), sidebar);
    app->search = gtk_search_entry_new();
    g_object_set(app->search, "placeholder-text", claviger_tr(CLAVIGER_STR_SEARCH_PLACEHOLDER), NULL);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->search),
        GTK_ACCESSIBLE_PROPERTY_LABEL, claviger_tr(CLAVIGER_STR_SEARCH_PLACEHOLDER), -1);
    g_signal_connect(app->search, "changed", G_CALLBACK(search_changed), app);
    gtk_box_append(GTK_BOX(sidebar), app->search);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    const char *states[] = {
        claviger_tr(CLAVIGER_STR_ALL_ITEMS),
        claviger_tr(CLAVIGER_STR_ARCHIVE),
        claviger_tr(CLAVIGER_STR_TRASH),
        NULL
    };
    app->states = gtk_drop_down_new_from_strings(states);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->states), GTK_ACCESSIBLE_PROPERTY_LABEL, "Vault view", -1);
    gtk_box_append(GTK_BOX(sidebar), app->states);
    g_signal_connect(app->states, "notify::selected", G_CALLBACK(list_scope_changed), app);
#endif
    const char *empty_filters[] = {NULL};
    app->filter = gtk_drop_down_new_from_strings(empty_filters);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->filter), GTK_ACCESSIBLE_PROPERTY_LABEL, "Vault filter", -1);
    g_signal_connect(app->filter, "notify::selected", G_CALLBACK(list_scope_changed), app);
    gtk_box_append(GTK_BOX(sidebar), app->filter);
    app->folder_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    button(app->folder_bar, claviger_tr(CLAVIGER_STR_NEW_FOLDER), G_CALLBACK(on_folder_new), app);
    button(app->folder_bar, claviger_tr(CLAVIGER_STR_RENAME_FOLDER), G_CALLBACK(on_folder_rename), app);
    button(app->folder_bar, claviger_tr(CLAVIGER_STR_DELETE_FOLDER), G_CALLBACK(on_folder_delete), app);
    gtk_box_append(GTK_BOX(sidebar), app->folder_bar);
    app->folder_nav_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(app->folder_nav_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(app->folder_nav_scroll), 104);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(app->folder_nav_scroll), TRUE);
    app->folder_nav_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_add_css_class(app->folder_nav_box, "navigation-sidebar");
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(app->folder_nav_scroll), app->folder_nav_box);
    gtk_widget_set_visible(app->folder_nav_scroll, FALSE);
    gtk_box_append(GTK_BOX(sidebar), app->folder_nav_scroll);
    const char *types[] = {
        claviger_tr(CLAVIGER_STR_ALL_TYPES),
        claviger_tr(CLAVIGER_STR_LOGINS),
        claviger_tr(CLAVIGER_STR_SECURE_NOTES),
        claviger_tr(CLAVIGER_STR_CARDS),
        claviger_tr(CLAVIGER_STR_IDENTITIES),
        claviger_tr(CLAVIGER_STR_SSH_KEYS),
        NULL
    };
    app->types = gtk_drop_down_new_from_strings(types);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->types), GTK_ACCESSIBLE_PROPERTY_LABEL, "Item type", -1);
    g_signal_connect(app->types, "notify::selected", G_CALLBACK(list_scope_changed), app);
    gtk_box_append(GTK_BOX(sidebar), app->types);
    app->empty_import_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_top(app->empty_import_box, 8);
    gtk_widget_set_margin_bottom(app->empty_import_box, 8);
    GtkWidget *empty_title = gtk_label_new(claviger_tr(CLAVIGER_STR_EMPTY_VAULT_NO_ITEMS));
    gtk_label_set_wrap(GTK_LABEL(empty_title), TRUE);
    gtk_box_append(GTK_BOX(app->empty_import_box), empty_title);
    GtkWidget *empty_sub = gtk_label_new(claviger_bulk_tr(CLAVIGER_BSTR_IMPORT_SUBTITLE_SUPPORTED));
    gtk_label_set_wrap(GTK_LABEL(empty_sub), TRUE);
    gtk_widget_add_css_class(empty_sub, "dim-label");
    gtk_box_append(GTK_BOX(app->empty_import_box), empty_sub);
    GtkWidget *empty_cta = button(app->empty_import_box, claviger_tr(CLAVIGER_STR_IMPORT_VAULT), G_CALLBACK(begin_import_vault), app);
    gtk_widget_add_css_class(empty_cta, "suggested-action");
    gtk_widget_set_visible(app->empty_import_box, FALSE);
    gtk_box_append(GTK_BOX(sidebar), app->empty_import_box);
    app->bulk_bar = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_add_css_class(app->bulk_bar, "toolbar");
    GtkWidget *bulk_top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->bulk_count_lbl = gtk_label_new("");
    gtk_widget_set_hexpand(app->bulk_count_lbl, TRUE);
    gtk_label_set_xalign(GTK_LABEL(app->bulk_count_lbl), 0);
    gtk_widget_add_css_class(app->bulk_count_lbl, "caption");
    gtk_box_append(GTK_BOX(bulk_top), app->bulk_count_lbl);
    app->bulk_select_all_btn = a11y_button(bulk_top, "bulk-select-all-button",
        claviger_bulk_tr(CLAVIGER_BSTR_BULK_SELECT_ALL), G_CALLBACK(on_bulk_select_all_clicked), app);
    gtk_widget_add_css_class(app->bulk_select_all_btn, "flat");
    app->bulk_clear_btn = a11y_button(bulk_top, "bulk-clear-button",
        claviger_bulk_tr(CLAVIGER_BSTR_BULK_CLEAR_SELECTION), G_CALLBACK(on_bulk_clear_clicked), app);
    gtk_widget_add_css_class(app->bulk_clear_btn, "flat");
    gtk_box_append(GTK_BOX(app->bulk_bar), bulk_top);
    GtkWidget *bulk_actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->bulk_move_btn = a11y_button(bulk_actions, "bulk-move-button",
        claviger_bulk_tr(CLAVIGER_BSTR_BULK_MOVE_TO_FOLDER), G_CALLBACK(on_bulk_move_btn_clicked), app);
    gtk_widget_add_css_class(app->bulk_move_btn, "suggested-action");
    app->bulk_remove_btn = a11y_button(bulk_actions, "bulk-remove-button",
        claviger_bulk_tr(CLAVIGER_BSTR_BULK_REMOVE_FROM_FOLDER), G_CALLBACK(on_bulk_remove_btn_clicked), app);
    gtk_box_append(GTK_BOX(app->bulk_bar), bulk_actions);
    gtk_widget_set_visible(app->bulk_bar, FALSE);
    gtk_box_append(GTK_BOX(sidebar), app->bulk_bar);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(scroll, TRUE);
    gtk_box_append(GTK_BOX(sidebar), scroll);
    app->rows = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(app->rows), GTK_SELECTION_MULTIPLE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), app->rows);
    g_signal_connect(app->rows, "row-selected", G_CALLBACK(row_selected), app);
    g_signal_connect(app->rows, "selected-rows-changed", G_CALLBACK(rows_selection_changed), app);
    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_hexpand(panel, TRUE);
    gtk_widget_set_margin_start(panel, 10);
    gtk_paned_set_end_child(GTK_PANED(app->content), panel);
    GtkWidget *details = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(details), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(details, TRUE);
    gtk_box_append(GTK_BOX(panel), details);
    app->detail = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_hexpand(app->detail, TRUE);
    gtk_widget_add_css_class(app->detail, "claviger-detail-list");
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(details), app->detail);
    app->proof = entry("Master password for protected items", TRUE);
    gtk_box_append(GTK_BOX(panel), app->proof);
    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(panel), actions);
    GtkWidget *reveal = button(actions, "Reveal values", G_CALLBACK(disclose), app);
    GtkWidget *code = button(actions, "Verification code", G_CALLBACK(disclose), app);
    g_object_set_data(G_OBJECT(code), "totp-action", GINT_TO_POINTER(1));
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    app->reveal = reveal;
    app->code = code;
    GtkWidget *moves = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(panel), moves);
    app->change_state = button(moves, claviger_tr(CLAVIGER_STR_ARCHIVE), G_CALLBACK(begin_lifecycle), app);
    app->trash_item = button(moves, claviger_tr(CLAVIGER_STR_DELETE_TRASH), G_CALLBACK(begin_lifecycle), app);
    app->perm_delete = button(moves, claviger_tr(CLAVIGER_STR_PERMANENT_DELETE), G_CALLBACK(begin_perm_delete), app);
    gtk_widget_add_css_class(app->perm_delete, "destructive-action");
    app->empty_trash = button(moves, claviger_tr(CLAVIGER_STR_EMPTY_TRASH), G_CALLBACK(begin_empty_trash), app);
    gtk_widget_add_css_class(app->empty_trash, "destructive-action");
    gtk_widget_set_visible(app->change_state, FALSE);
    gtk_widget_set_visible(app->trash_item, FALSE);
    gtk_widget_set_visible(app->perm_delete, FALSE);
    gtk_widget_set_visible(app->empty_trash, FALSE);
    app->edit_panel = gtk_expander_new(claviger_tr(CLAVIGER_STR_EDIT_ITEM));
    gtk_box_append(GTK_BOX(panel), app->edit_panel);
    GtkWidget *editor = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_expander_set_child(GTK_EXPANDER(app->edit_panel), editor);
    const char *edit_kinds[] = {
        "Rename", "Replace notes", "Clear notes",
        claviger_tr(CLAVIGER_STR_FAVORITES), claviger_tr(CLAVIGER_STR_FOLDERS), claviger_tr(CLAVIGER_STR_GENERATOR_PASSWORD),
        claviger_tr(CLAVIGER_STR_USERNAME_LABEL), claviger_tr(CLAVIGER_STR_WEBSITE_LABEL),
        claviger_tr(CLAVIGER_STR_TOTP_LABEL), claviger_tr(CLAVIGER_STR_PUBLIC_KEY_LABEL)
    };
    GtkWidget *choices = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *metadata = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *extended = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(editor), choices);
    gtk_box_append(GTK_BOX(editor), metadata);
    gtk_box_append(GTK_BOX(editor), extended);
    gtk_accessible_update_property(GTK_ACCESSIBLE(choices), GTK_ACCESSIBLE_PROPERTY_LABEL, "Field to edit", -1);
    for (guint index = 0; index < G_N_ELEMENTS(app->edit_kinds); ++index) {
        app->edit_kinds[index] = gtk_check_button_new_with_label(edit_kinds[index]);
        if (index)
            gtk_check_button_set_group(GTK_CHECK_BUTTON(app->edit_kinds[index]),
                                       GTK_CHECK_BUTTON(app->edit_kinds[0]));
        gtk_box_append(GTK_BOX(index < 3 ? choices : index < 6 ? metadata : extended), app->edit_kinds[index]);
    }
    app->edit_text = gtk_text_view_new();
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(app->edit_text), GTK_WRAP_WORD_CHAR);
    app->edit_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(app->edit_scroll), 72);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(app->edit_scroll), app->edit_text);
    gtk_box_append(GTK_BOX(editor), app->edit_scroll);
    app->edit_password = gtk_password_entry_new();
    g_object_set(app->edit_password, "placeholder-text", "New password", NULL);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->edit_password), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "New password", -1);
    gtk_box_append(GTK_BOX(editor), app->edit_password);
    g_signal_connect(app->edit_panel, "notify::expanded", G_CALLBACK(edit_expanded), app);
    const char *empty_edit_choices[] = {NULL};
    app->edit_choice = gtk_drop_down_new_from_strings(empty_edit_choices);
    gtk_box_append(GTK_BOX(editor), app->edit_choice);
    app->edit_save = button(editor, "Save change", G_CALLBACK(begin_edit), app);
    for (guint index = 0; index < G_N_ELEMENTS(app->edit_kinds); ++index)
        g_signal_connect(app->edit_kinds[index], "toggled", G_CALLBACK(edit_kind_changed), app);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->edit_kinds[0]), TRUE);
    gtk_widget_set_visible(app->edit_panel, FALSE);
#endif
    app->attachments = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(panel), app->attachments);
    app->attachment_files = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(app->attachments), app->attachment_files);
    const char *empty_attachments[] = {NULL};
    app->attachment_names = gtk_drop_down_new_from_strings(empty_attachments);
    gtk_widget_set_hexpand(app->attachment_names, TRUE);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->attachment_names),
        GTK_ACCESSIBLE_PROPERTY_LABEL, "Attachments", -1);
    gtk_box_append(GTK_BOX(app->attachment_files), app->attachment_names);
    app->attachment_save = button(app->attachment_files, "Save attachment", G_CALLBACK(choose_attachment_destination), app);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    app->attachment_actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(app->attachments), app->attachment_actions);
    app->attachment_add = button(app->attachment_actions, "Add attachment", G_CALLBACK(begin_attachment_change), app);
    app->attachment_remove = button(app->attachment_actions, "Remove attachment", G_CALLBACK(begin_attachment_change), app);
    app->attachment_retry = button(app->attachment_actions, "Retry attachment change", G_CALLBACK(begin_attachment_change), app);
    app->attachment_discard = button(app->attachment_actions, "Discard recovery", G_CALLBACK(begin_attachment_change), app);
#endif
    gtk_widget_set_visible(app->attachments, FALSE);
    app->settings_panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 16);
    gtk_widget_set_vexpand(app->settings_panel, TRUE);
    GtkWidget *settings_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(settings_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(settings_scroll, TRUE);
    GtkWidget *settings_wrap = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_halign(settings_wrap, GTK_ALIGN_FILL);
    gtk_widget_set_hexpand(settings_wrap, TRUE);
    gtk_widget_set_margin_top(settings_wrap, 12);
    gtk_widget_set_margin_bottom(settings_wrap, 20);
    gtk_widget_set_margin_start(settings_wrap, 24);
    gtk_widget_set_margin_end(settings_wrap, 24);
    app->settings_title = gtk_label_new("Settings");
    gtk_widget_add_css_class(app->settings_title, "title-2");
    gtk_label_set_xalign(GTK_LABEL(app->settings_title), 0);
    gtk_box_append(GTK_BOX(settings_wrap), app->settings_title);

    GtkWidget *sec_lbl = gtk_label_new("Security");
    gtk_label_set_xalign(GTK_LABEL(sec_lbl), 0);
    gtk_widget_add_css_class(sec_lbl, "heading");
    gtk_box_append(GTK_BOX(settings_wrap), sec_lbl);
    GtkWidget *sec_group = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(sec_group, "claviger-settings-group");
    gtk_box_append(GTK_BOX(sec_group), make_settings_row("Auto-lock timeout", "Lock vault automatically after inactivity", &app->settings_autolock_val));
    gtk_box_append(GTK_BOX(sec_group), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    gtk_box_append(GTK_BOX(sec_group), make_settings_row("Vault status", "Current session encryption state", &app->settings_status_val));
    gtk_box_append(GTK_BOX(settings_wrap), sec_group);

    GtkWidget *app_lbl = gtk_label_new("Appearance");
    gtk_label_set_xalign(GTK_LABEL(app_lbl), 0);
    gtk_widget_add_css_class(app_lbl, "heading");
    gtk_box_append(GTK_BOX(settings_wrap), app_lbl);
    GtkWidget *app_group = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(app_group, "claviger-settings-group");
    gtk_box_append(GTK_BOX(app_group), make_settings_row("Color scheme", "Follows system or active theme override", &app->settings_theme_val));
    gtk_box_append(GTK_BOX(app_group), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    gtk_box_append(GTK_BOX(app_group), make_settings_row("Version", "Claviger pure-native GTK4 client", &app->settings_version_val));
    gtk_box_append(GTK_BOX(settings_wrap), app_group);

    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(settings_scroll), settings_wrap);
    gtk_box_append(GTK_BOX(app->settings_panel), settings_scroll);
    gtk_widget_set_visible(app->settings_panel, FALSE);
    gtk_box_append(GTK_BOX(root), app->settings_panel);
#ifdef CLAVIGER_FIXTURE_BUILD
    app->fixture_vault_box = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_paned_set_shrink_start_child(GTK_PANED(app->fixture_vault_box), FALSE);
    gtk_paned_set_shrink_end_child(GTK_PANED(app->fixture_vault_box), FALSE);
    gtk_paned_set_resize_start_child(GTK_PANED(app->fixture_vault_box), FALSE);
    gtk_paned_set_position(GTK_PANED(app->fixture_vault_box), 280);
    gtk_widget_set_vexpand(app->fixture_vault_box, TRUE);
    GtkWidget *fx_sidebar = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_add_css_class(fx_sidebar, "claviger-sidebar");
    gtk_widget_set_size_request(fx_sidebar, 200, -1);
    app->fixture_search = gtk_search_entry_new();
    g_object_set(app->fixture_search, "placeholder-text", claviger_tr(CLAVIGER_STR_SEARCH_PLACEHOLDER), NULL);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->fixture_search),
        GTK_ACCESSIBLE_PROPERTY_LABEL, claviger_tr(CLAVIGER_STR_SEARCH_PLACEHOLDER), -1);
    g_signal_connect(app->fixture_search, "search-changed", G_CALLBACK(on_fixture_search_changed), app);
    gtk_box_append(GTK_BOX(fx_sidebar), app->fixture_search);
    app->fixture_bulk_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(app->fixture_bulk_bar, "claviger-card");
    app->fixture_bulk_count_lbl = gtk_label_new("");
    gtk_widget_set_hexpand(app->fixture_bulk_count_lbl, TRUE);
    gtk_label_set_xalign(GTK_LABEL(app->fixture_bulk_count_lbl), 0);
    gtk_widget_add_css_class(app->fixture_bulk_count_lbl, "caption");
    gtk_box_append(GTK_BOX(app->fixture_bulk_bar), app->fixture_bulk_count_lbl);
    GtkWidget *fx_all = button(app->fixture_bulk_bar, claviger_bulk_tr(CLAVIGER_BSTR_BULK_SELECT_ALL), G_CALLBACK(on_fixture_select_all), app);
    gtk_widget_add_css_class(fx_all, "flat");
    GtkWidget *fx_clr = button(app->fixture_bulk_bar, claviger_bulk_tr(CLAVIGER_BSTR_BULK_CLEAR_SELECTION), G_CALLBACK(on_fixture_clear_sel), app);
    gtk_widget_add_css_class(fx_clr, "flat");
    gtk_widget_set_visible(app->fixture_bulk_bar, FALSE);
    gtk_box_append(GTK_BOX(fx_sidebar), app->fixture_bulk_bar);
    app->fixture_empty_label = gtk_label_new("No matching vault items.");
    gtk_label_set_xalign(GTK_LABEL(app->fixture_empty_label), 0);
    gtk_widget_add_css_class(app->fixture_empty_label, "dim-label");
    gtk_widget_set_visible(app->fixture_empty_label, FALSE);
    gtk_box_append(GTK_BOX(fx_sidebar), app->fixture_empty_label);
    GtkWidget *fx_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(fx_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(fx_scroll, TRUE);
    app->fixture_rows = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(app->fixture_rows), GTK_SELECTION_MULTIPLE);
    g_signal_connect(app->fixture_rows, "row-selected", G_CALLBACK(on_fixture_row_selected), app);
    g_signal_connect(app->fixture_rows, "row-activated", G_CALLBACK(on_fixture_row_activated), app);
    g_signal_connect(app->fixture_rows, "selected-rows-changed", G_CALLBACK(on_fixture_selection_changed), app);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(fx_scroll), app->fixture_rows);
    gtk_box_append(GTK_BOX(fx_sidebar), fx_scroll);
    gtk_paned_set_start_child(GTK_PANED(app->fixture_vault_box), fx_sidebar);
    GtkWidget *fx_detail_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(fx_detail_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_hexpand(fx_detail_scroll, TRUE);
    gtk_widget_set_vexpand(fx_detail_scroll, TRUE);
    app->fixture_detail_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_hexpand(app->fixture_detail_box, TRUE);
    gtk_widget_set_margin_start(app->fixture_detail_box, 16);
    gtk_widget_set_margin_end(app->fixture_detail_box, 16);
    gtk_widget_set_margin_top(app->fixture_detail_box, 12);
    gtk_widget_set_margin_bottom(app->fixture_detail_box, 16);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(fx_detail_scroll), app->fixture_detail_box);
    gtk_paned_set_end_child(GTK_PANED(app->fixture_vault_box), fx_detail_scroll);
    gtk_widget_set_visible(app->fixture_vault_box, FALSE);
    gtk_box_append(GTK_BOX(root), app->fixture_vault_box);

    app->route_panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_vexpand(app->route_panel, TRUE);
    GtkWidget *route_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(route_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(route_scroll, TRUE);
    GtkWidget *route_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_add_css_class(route_card, "claviger-card");
    gtk_widget_set_halign(route_card, GTK_ALIGN_FILL);
    gtk_widget_set_valign(route_card, GTK_ALIGN_START);
    gtk_widget_set_hexpand(route_card, TRUE);
    gtk_widget_set_margin_top(route_card, 16);
    gtk_widget_set_margin_bottom(route_card, 16);
    gtk_widget_set_margin_start(route_card, 20);
    gtk_widget_set_margin_end(route_card, 20);
    app->route_panel_title = gtk_label_new("");
    gtk_widget_add_css_class(app->route_panel_title, "title-2");
    gtk_label_set_xalign(GTK_LABEL(app->route_panel_title), 0);
    gtk_label_set_wrap(GTK_LABEL(app->route_panel_title), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(app->route_panel_title), PANGO_WRAP_WORD_CHAR);
    gtk_box_append(GTK_BOX(route_card), app->route_panel_title);
    gtk_box_append(GTK_BOX(route_card), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    app->route_panel_body = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->route_panel_body), 0);
    gtk_label_set_yalign(GTK_LABEL(app->route_panel_body), 0);
    gtk_label_set_wrap(GTK_LABEL(app->route_panel_body), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(app->route_panel_body), PANGO_WRAP_WORD_CHAR);
    gtk_widget_set_hexpand(app->route_panel_body, TRUE);
    gtk_box_append(GTK_BOX(route_card), app->route_panel_body);
    app->conflict_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    app->conflict_keep_local_btn = a11y_button(app->conflict_bar, "conflict-keep-local-button", "Keep local copy",
                                               G_CALLBACK(on_conflict_resolve_clicked), app);
    gtk_widget_add_css_class(app->conflict_keep_local_btn, "suggested-action");
    app->conflict_keep_remote_btn = button(app->conflict_bar, "Keep remote copy",
                                           G_CALLBACK(on_conflict_resolve_clicked), app);
    gtk_widget_set_visible(app->conflict_bar, FALSE);
    gtk_box_append(GTK_BOX(route_card), app->conflict_bar);
    app->route_back_btn = button(route_card, "Back to vault", G_CALLBACK(on_route_back_clicked), app);
    gtk_widget_set_halign(app->route_back_btn, GTK_ALIGN_START);
    gtk_widget_add_css_class(app->route_back_btn, "flat");
    gtk_widget_set_visible(app->route_back_btn, FALSE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(route_scroll), route_card);
    gtk_box_append(GTK_BOX(app->route_panel), route_scroll);
    gtk_widget_set_visible(app->route_panel, FALSE);
    gtk_box_append(GTK_BOX(root), app->route_panel);
#endif
    app->status = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->status), 0);
    gtk_box_append(GTK_BOX(root), app->status);
    visibility(app);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    if (app->fixture) {
        app->smoke_result = run_fixture(app, reveal, code);
        gtk_window_destroy(GTK_WINDOW(app->window));
        g_application_quit(G_APPLICATION(application));
        return;
    }
#else
    (void)reveal;
#endif
    if (app->smoke) {
        app->smoke_result = GTK_IS_ENTRY(app->password) && GTK_IS_LIST_BOX(app->rows) &&
            gtk_widget_get_visible(app->login) && !gtk_widget_get_visible(app->content) ? 0 : 1;
        gtk_window_destroy(GTK_WINDOW(app->window));
        g_application_quit(G_APPLICATION(application));
    } else {
        gtk_window_present(GTK_WINDOW(app->window));
        if (app->start_quick_access) show_quick_access(app);
    }
}

#ifdef CLAVIGER_FIXTURE_BUILD
static int on_command_line(GApplication *application, GApplicationCommandLine *cmdline, gpointer data) {
    App *app = data;
    int nargs = 0;
    char **args = g_application_command_line_get_arguments(cmdline, &nargs);
    int exit_code = 0;
    if (!args || nargs == 1) {
        g_application_activate(application);
    } else if (nargs == 2 && strcmp(args[1], "--quick-access") == 0) {
        g_application_activate(application);
        show_quick_access(app);
    } else if (nargs == 2 && claviger_route_is_prefix(args[1])) {
        ClavigerRouteRequest req;
        if (!claviger_parse_route_uri(args[1], &req)) {
            g_application_command_line_printerr(cmdline, "Invalid claviger://route URI.\n");
            exit_code = 64;
        } else {
            g_application_activate(application);
            apply_fixture_route(app, &req);
            if (app->window) gtk_window_present(GTK_WINDOW(app->window));
        }
    } else {
        g_application_command_line_printerr(cmdline, "Unsupported argument.\n");
        exit_code = 64;
    }
    g_strfreev(args);
    return exit_code;
}
#endif

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--test-1pif") == 0) {
        return claviger_linux_test_1pif_and_warnings();
    }
    gboolean smoke = argc == 2 && strcmp(argv[1], "--smoke") == 0;
    gboolean quick_access = argc == 2 && strcmp(argv[1], "--quick-access") == 0;
#ifdef CLAVIGER_FIXTURE_BUILD
    gboolean route_arg = argc == 2 && claviger_route_is_prefix(argv[1]);
#endif
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    gboolean filter_cache = argc == 2 && !strcmp(argv[1], "--fixture-filter-cache");
    gboolean filter_offline = argc == 2 && !strcmp(argv[1], "--fixture-filter-offline");
    int cache_mode = filter_cache || (argc == 2 && !strcmp(argv[1], "--fixture-cache")) ? 1 :
                     filter_offline || (argc == 2 && !strcmp(argv[1], "--fixture-offline")) ? 2 :
                     argc == 2 && strcmp(argv[1], "--fixture-attachment") == 0 ? 3 :
                     argc == 2 && strcmp(argv[1], "--fixture-health") == 0 ? 10 :
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
                     argc == 2 && strcmp(argv[1], "--fixture-lifecycle") == 0 ? 4 :
                     argc == 2 && strcmp(argv[1], "--fixture-edit") == 0 ? 5 :
                     argc == 2 && strcmp(argv[1], "--fixture-edit-stale") == 0 ? 6 :
                     argc == 2 && strcmp(argv[1], "--fixture-edit-metadata") == 0 ? 7 :
                     argc == 2 && strcmp(argv[1], "--fixture-create") == 0 ? 8 :
                     argc == 2 && strcmp(argv[1], "--fixture-create-recover") == 0 ? 9 :
                     argc == 2 && strcmp(argv[1], "--fixture-password-change") == 0 ? 11 :
                     argc == 2 && strcmp(argv[1], "--fixture-password-change-unsupported") == 0 ? 12 :
#endif
                     0;
    gboolean fixture = cache_mode || (argc == 2 && strcmp(argv[1], "--fixture") == 0);
    if (fixture) smoke = TRUE;
#endif
#ifdef CLAVIGER_FIXTURE_BUILD
    if (argc != 1 && !smoke && !quick_access && !route_arg) return 64;
    GApplicationFlags app_flags = smoke ? G_APPLICATION_NON_UNIQUE : G_APPLICATION_HANDLES_COMMAND_LINE;
#else
    if (argc != 1 && !smoke && !quick_access) return 64;
    GApplicationFlags app_flags = G_APPLICATION_NON_UNIQUE;
#endif
    GtkApplication *application = gtk_application_new(CLAVIGER_APPLICATION_ID, app_flags);
    App app = {.application = application, .smoke = smoke, .start_quick_access = quick_access, .smoke_result = 1};
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    DesktopFixture marker;
    if (fixture) app.fixture = &marker;
    app.cache_mode = cache_mode;
    app.fixture_filters = filter_cache || filter_offline;
#endif
    g_signal_connect(application, "activate", G_CALLBACK(activate), &app);
#ifdef CLAVIGER_FIXTURE_BUILD
    if (!smoke) g_signal_connect(application, "command-line", G_CALLBACK(on_command_line), &app);
    int status = g_application_run(G_APPLICATION(application), smoke ? 1 : argc, argv);
#else
    int status = g_application_run(G_APPLICATION(application), 1, argv);
#endif
    cancel_clipboard_clear(&app);
    shred(app.detail_text);
    g_object_unref(application);
    return smoke && !status ? app.smoke_result : status;
}
