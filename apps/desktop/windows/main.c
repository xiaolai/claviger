#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <oleauto.h>
#include <shellapi.h>
#include <uiautomationcore.h>
#include <uiautomationcoreapi.h>
#include <stdio.h>
#include <wtsapi32.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "ClavigerAutoLock.h"
#include "ClavigerBrandIcons.h"
#include "ClavigerDesktop.h"
#include "ClavigerDesktopCache.h"
#include "ClavigerI18n.h"
#include "ClavigerMetadata.h"
#include "ClavigerQuickAccess.h"
#include "resource.h"
#if defined(CLAVIGER_DESKTOP_FIXTURE_BUILD) && !defined(CLAVIGER_FIXTURE_BUILD)
#define CLAVIGER_FIXTURE_BUILD 1
#endif
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
#include <dlgs.h>
#include "ClavigerDesktopFixture.h"
#endif

enum { SIGN_IN = 101, LOCK, SEARCH, ITEMS, REVEAL, CODE, COPY_PASSWORD, COPY_CODE, UNLOCK_OFFLINE, FORGET, SAVE_ATTACHMENT, SYNC,
       VAULT_STATE, CHANGE_STATE, TRASH_ITEM, PERM_DELETE_ITEM, EMPTY_TRASH_BTN,
       OPEN_EDIT, EDIT_KIND, SAVE_EDIT, CANCEL_EDIT, VAULT_FILTER, VAULT_TYPE,
       OPEN_CREATE, CREATE_KIND, OPEN_HEALTH, ADD_ATTACHMENT, REMOVE_ATTACHMENT, RETRY_ATTACHMENT, DISCARD_RECOVERY,
       SERVER_FIELD, EMAIL_FIELD, ABOUT_APP, CREATE_LOCAL_VAULT, OPEN_LOCAL_VAULT,
       LOCAL_BROWSE_VAULT, LOCAL_BROWSE_KEYFILE, OPEN_IMPORT, IMPORT_SKIP_DUP,
       OPEN_GENERATOR, OPEN_EXPORT, OPEN_FOLDERS, FOLDER_CMD_NEW, FOLDER_CMD_RENAME, FOLDER_CMD_DELETE,
       QA_SEARCH, QA_LIST, QA_COPY_USER, QA_COPY_PASS, QA_COPY_TOTP, QA_PASTE,
       PIN_SETUP, PIN_UNLOCK, PASSKEY_CREATE_BTN, PASSKEY_ASSERT_BTN, AUTOLOCK_SELECT,
       SETTINGS_BTN, ROUTE_BACK_BTN,
#ifdef CLAVIGER_FIXTURE_BUILD
       CONFLICT_KEEP_LOCAL, CONFLICT_KEEP_REMOTE,
       FIXTURE_ITEM_BASE, FIXTURE_ITEM_1, FIXTURE_ITEM_2, FIXTURE_ITEM_3, FIXTURE_ITEM_4,
#endif
       WM_VAULT_OPEN = WM_APP + 8, WM_ATTACHMENT_READY, WM_VAULT_SYNCED, WM_ITEM_CREATED, WM_ATTACHMENT_CHANGED,
       WM_IMPORT_PREVIEW_READY, WM_IMPORT_COMMIT_READY };

#ifdef CLAVIGER_FIXTURE_BUILD
#define CLAVIGER_COPYDATA_ROUTE 0x434C5652UL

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
    wchar_t item_id[64];
} ClavigerRouteRequest;

typedef struct {
    const wchar_t *id;
    const wchar_t *title;
    const wchar_t *kind;
    const wchar_t *username;
    const wchar_t *website;
    const wchar_t *notes;
} ClavigerFixtureItem;

static const ClavigerFixtureItem CLAVIGER_FIXTURE_ITEMS[] = {
    {L"fx-1", L"GitHub \u2014 Personal", L"Login", L"octocat@example.test", L"https://github.com",
     L"Synthetic fixture login item for route verification."},
    {L"fx-2", L"Fastmail", L"Login", L"alex@example.test", L"https://www.fastmail.com",
     L"Synthetic mail login fixture."},
    {L"fx-3", L"AWS Console", L"Login", L"ops-fixture@example.test", L"https://signin.aws.amazon.com",
     L"Synthetic cloud console fixture."},
    {L"fx-4", L"Home Lab SSH Key", L"SSH Key", L"ed25519", L"ssh://lab.example.test",
     L"Synthetic SSH key metadata (no key material)."},
    {L"fx-5", L"Travel Card", L"Card", L"\u2022\u2022\u2022\u2022 4242", L"",
     L"Synthetic card metadata fixture."},
};
#define CLAVIGER_FIXTURE_ITEM_COUNT ((size_t)(sizeof(CLAVIGER_FIXTURE_ITEMS) / sizeof(CLAVIGER_FIXTURE_ITEMS[0])))
#endif
enum { TIMER_IDLE = 1, TIMER_HIDE_VALUES = 2, TIMER_CLIPBOARD_CLEAR = 3, TIMER_CLIPBOARD_RESTORE = 4, TIMER_AUTO_LOCK = 5 };
enum { HOTKEY_QUICK_ACCESS = 1 };
extern int desktop_cache_exists(const char *server, const char *email);
extern int desktop_pin_exists(const char *server, const char *email);
extern int desktop_pin_forget(const char *server, const char *email);
extern int desktop_pin_save(const char *server, const char *email, const char *pin, const unsigned char key[32]);
extern int desktop_pin_open(const char *server, const char *email, const char *pin,
                            unsigned char key_out[32], int *remaining_out);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
enum { EDIT_RENAME, EDIT_REPLACE_NOTES, EDIT_CLEAR_NOTES, EDIT_FAVORITE,
       EDIT_UNFAVORITE, EDIT_MOVE_FOLDER, EDIT_REMOVE_FOLDER,
       EDIT_USERNAME, EDIT_WEBSITE, EDIT_TOTP,
       EDIT_CARD_NUMBER, EDIT_CARD_CODE, EDIT_ID_EMAIL, EDIT_ID_PHONE,
       EDIT_SSH_PUBLIC_KEY, EDIT_SSH_PRIVATE_KEY,
       EDIT_PASSWORD };
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
typedef struct {
    const wchar_t *name, *values[18];
    const char *proof;
    int kind, phase;
    BOOL reject_first, retry;
} FixtureCreate;
#endif
#endif
typedef struct {
    HWND window;
    HWND heading, server_label, server, email_label, email, password_label, password, otp_label, otp, submit, status;
    HWND remember, unlock, forget, local_create, local_open;
    HWND pin_setup_btn, pin_unlock_btn;
    HWND passkey_create_btn, passkey_assert_btn;
    HWND autolock_combo;
    ClavigerAutoLockState autolock;
    HWND local_dialog;
    HWND search, filter, types, list, detail, proof, reveal, code, copy_password, copy_code, lock, sync, about;
    HWND health, health_dialog;
    HWND import_btn, import_dialog, empty_import_cta;
    HWND generator_btn, export_btn, folder_btn, settings_btn;
    HWND route_panel_title, route_panel_body, route_back_btn;
    BOOL settings_open;
    HWND attachment_label, attachment_names, attachment_save;
    HWND qa_window, qa_search, qa_list, qa_hint, qa_prev_foreground;
    wchar_t *clipboard_secret;
    wchar_t *clipboard_prior;
    ClavigerQuickAccessState qa;
#ifdef CLAVIGER_FIXTURE_BUILD
    BOOL fixture_route_active;
    ClavigerRouteKind fixture_route;
    ClavigerFixtureVariant fixture_variant;
    int fixture_theme_override; /* 0=system, 1=light, 2=dark */
    BOOL fixture_narrow_applied;
    size_t fixture_selected_item;
    HWND fixture_empty_label;
    HWND fixture_item_btns[CLAVIGER_FIXTURE_ITEM_COUNT];
    HWND conflict_keep_local_btn, conflict_keep_remote_btn;
#endif
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    HWND states, change_state, trash_item, perm_delete, empty_trash;
    HWND edit_button, edit_kind, edit_label, edit_value, edit_password, edit_folder, edit_save, edit_cancel;
    HWND create_button, create_dialog;
    HWND attachment_add, attachment_remove, attachment_retry, attachment_discard, attachment_dialog;
    BOOL editing;
    BOOL writes_need_sync;
#endif
    BOOL downloading, choosing;
    BOOL dark_mode;
    HBRUSH bg_brush, input_brush;
    HFONT font, label_font, title_font;
    ClavigerDesktopVault *vault;
    unsigned generation;
    ULONGLONG activity;
    BOOL pending, smoke, offline, local_vault, keep_cache;
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    DesktopFixture *fixture;
    int cache_mode;
    BOOL fixture_filters;
    unsigned health_checks;
    unsigned stale_syncs;
    const wchar_t *fixture_destination;
    BOOL fixture_cancel_dialog, fixture_dialog_seen, fixture_dialog_destination_matched;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    FixtureCreate *fixture_create;
    const wchar_t *fixture_attachment_source;
    const wchar_t *fixture_attachment_proof;
    BOOL fixture_attachment_confirmed;
#endif
#endif
} App;

typedef struct {
    HWND window;
    unsigned generation;
    int status;
    BOOL offline, remember, local_mode, local_create;
    char *server, *email, *password, *otp;
    char *local_path, *keyfile_path;
    ClavigerDesktopVault *vault;
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    unsigned char *anchor;
    size_t anchor_length;
#endif
} Login;

static void shred(char *text) {
    if (text) {
        SecureZeroMemory(text, strlen(text));
        free(text);
    }
}

static void shred_wide(wchar_t *text) {
    if (text) {
        SecureZeroMemory(text, wcslen(text) * sizeof(wchar_t));
        free(text);
    }
}

static char *utf8_of(const wchar_t *value) {
    int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, NULL, 0, NULL, NULL);
    char *text = length > 0 ? malloc((size_t)length) : NULL;
    if (text) WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, text, length, NULL, NULL);
    return text;
}

static char *utf8_from(HWND input) {
    wchar_t value[4096];
    GetWindowTextW(input, value, (int)(sizeof(value) / sizeof(value[0])));
    char *text = utf8_of(value);
    SecureZeroMemory(value, sizeof(value));
    return text;
}

static wchar_t *wide(const char *text) {
    if (!text) return NULL;
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0);
    wchar_t *converted = length > 0 ? malloc((size_t)length * sizeof(wchar_t)) : NULL;
    if (converted) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, converted, length);
    return converted;
}

static void set_utf8(HWND control, char *text) {
    wchar_t *converted = wide(text);
    if (converted) {
        SetWindowTextW(control, converted);
        SecureZeroMemory(converted, wcslen(converted) * sizeof(wchar_t));
        free(converted);
    }
    claviger_desktop_free(text);
}

static void restore_account(HWND control, const char *text) {
    wchar_t *converted = wide(text);
    if (converted) {
        SetWindowTextW(control, converted);
        free(converted);
    }
}

static HWND control(App *app, const wchar_t *type, const wchar_t *text, DWORD style, int id) {
    HWND handle = CreateWindowExW(0, type, text, WS_CHILD | style, 0, 0, 0, 0,
                                app->window, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    SendMessageW(handle, WM_SETFONT, (WPARAM)app->font, TRUE);
    return handle;
}

static void cue(HWND field, const wchar_t *value) {
    SendMessageW(field, EM_SETCUEBANNER, TRUE, (LPARAM)value);
}

/* Lightweight UIA property override provider so Win32 controls expose stable
   AutomationId and localized Name values without replacing native patterns. */
enum {
    CLAVIGER_UIA_NAME_PROP = 30005,
    CLAVIGER_UIA_AUTOMATION_ID_PROP = 30011
};
#define CLAVIGER_UIA_E_NOT_AVAILABLE ((HRESULT)0x80040201L)

static const GUID CLAVIGER_IID_IUnknown =
    {0x00000000UL, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const GUID CLAVIGER_IID_IRawElementProviderSimple =
    {0xd6dd68d1UL, 0x86fd, 0x4332, {0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c}};

typedef LRESULT (WINAPI *ClavigerUiaReturnFn)(HWND, WPARAM, LPARAM, IRawElementProviderSimple *);
typedef HRESULT (WINAPI *ClavigerUiaHostFn)(HWND, IRawElementProviderSimple **);
typedef BSTR (WINAPI *ClavigerSysAllocStringFn)(const OLECHAR *);

static ClavigerUiaReturnFn claviger_uia_return_fn(void) {
    static ClavigerUiaReturnFn fn = NULL;
    static BOOL attempted = FALSE;
    if (!attempted) {
        attempted = TRUE;
        HMODULE mod = LoadLibraryW(L"uiautomationcore.dll");
        if (mod) fn = (ClavigerUiaReturnFn)(void *)GetProcAddress(mod, "UiaReturnRawElementProvider");
    }
    return fn;
}

static ClavigerUiaHostFn claviger_uia_host_fn(void) {
    static ClavigerUiaHostFn fn = NULL;
    static BOOL attempted = FALSE;
    if (!attempted) {
        attempted = TRUE;
        HMODULE mod = LoadLibraryW(L"uiautomationcore.dll");
        if (mod) fn = (ClavigerUiaHostFn)(void *)GetProcAddress(mod, "UiaHostProviderFromHwnd");
    }
    return fn;
}

static ClavigerSysAllocStringFn claviger_sys_alloc_string_fn(void) {
    static ClavigerSysAllocStringFn fn = NULL;
    static BOOL attempted = FALSE;
    if (!attempted) {
        attempted = TRUE;
        HMODULE mod = LoadLibraryW(L"oleaut32.dll");
        if (mod) fn = (ClavigerSysAllocStringFn)(void *)GetProcAddress(mod, "SysAllocString");
    }
    return fn;
}

typedef struct {
    IRawElementProviderSimple iface;
    LONG ref_count;
    HWND hwnd;
    wchar_t automation_id[64];
    wchar_t name[128];
} ClavigerA11yProvider;

static HRESULT STDMETHODCALLTYPE claviger_a11y_qi(IRawElementProviderSimple *self, REFIID riid, void **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &CLAVIGER_IID_IUnknown) ||
        IsEqualGUID(riid, &CLAVIGER_IID_IRawElementProviderSimple)) {
        *out = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE claviger_a11y_addref(IRawElementProviderSimple *self) {
    ClavigerA11yProvider *p = (ClavigerA11yProvider *)self;
    return (ULONG)InterlockedIncrement(&p->ref_count);
}

static ULONG STDMETHODCALLTYPE claviger_a11y_release(IRawElementProviderSimple *self) {
    ClavigerA11yProvider *p = (ClavigerA11yProvider *)self;
    LONG remaining = InterlockedDecrement(&p->ref_count);
    if (remaining == 0) free(p);
    return (ULONG)remaining;
}

static HRESULT STDMETHODCALLTYPE claviger_a11y_options(IRawElementProviderSimple *self, enum ProviderOptions *out) {
    (void)self;
    if (!out) return E_POINTER;
    *out = (enum ProviderOptions)(ProviderOptions_ServerSideProvider | ProviderOptions_OverrideProvider);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE claviger_a11y_pattern(IRawElementProviderSimple *self, PATTERNID id, IUnknown **out) {
    (void)self;
    (void)id;
    if (!out) return E_POINTER;
    *out = NULL;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE claviger_a11y_property(IRawElementProviderSimple *self, PROPERTYID id, VARIANT *out) {
    ClavigerA11yProvider *p = (ClavigerA11yProvider *)self;
    if (!out) return E_POINTER;
    out->vt = VT_EMPTY;
    const wchar_t *value = NULL;
    if (id == CLAVIGER_UIA_AUTOMATION_ID_PROP && p->automation_id[0]) value = p->automation_id;
    else if (id == CLAVIGER_UIA_NAME_PROP && p->name[0]) value = p->name;
    if (!value) return S_OK;
    ClavigerSysAllocStringFn alloc = claviger_sys_alloc_string_fn();
    if (!alloc) return S_OK;
    BSTR bstr = alloc(value);
    if (!bstr) return E_OUTOFMEMORY;
    out->vt = VT_BSTR;
    out->bstrVal = bstr;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE claviger_a11y_host(IRawElementProviderSimple *self, IRawElementProviderSimple **out) {
    ClavigerA11yProvider *p = (ClavigerA11yProvider *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (!p->hwnd) return CLAVIGER_UIA_E_NOT_AVAILABLE;
    ClavigerUiaHostFn host = claviger_uia_host_fn();
    if (!host) return E_NOTIMPL;
    return host(p->hwnd, out);
}

static const IRawElementProviderSimpleVtbl CLAVIGER_A11Y_VTBL = {
    claviger_a11y_qi,
    claviger_a11y_addref,
    claviger_a11y_release,
    claviger_a11y_options,
    claviger_a11y_pattern,
    claviger_a11y_property,
    claviger_a11y_host,
};

static LRESULT CALLBACK claviger_a11y_subclass(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp,
                                               UINT_PTR subclass_id, DWORD_PTR ref_data) {
    ClavigerA11yProvider *p = (ClavigerA11yProvider *)ref_data;
    if (msg == WM_GETOBJECT && (LONG)lp == (LONG)UiaRootObjectId && p) {
        ClavigerUiaReturnFn ret = claviger_uia_return_fn();
        if (ret) return ret(hwnd, wp, lp, &p->iface);
    }
    if (msg == WM_NCDESTROY && p) {
        p->hwnd = NULL;
        RemoveWindowSubclass(hwnd, claviger_a11y_subclass, subclass_id);
        p->iface.lpVtbl->Release(&p->iface);
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

static void claviger_a11y_attach(HWND hwnd, const wchar_t *automation_id, const wchar_t *name) {
    if (!hwnd) return;
    ClavigerA11yProvider *p = calloc(1, sizeof(*p));
    if (!p) return;
    p->iface.lpVtbl = (IRawElementProviderSimpleVtbl *)&CLAVIGER_A11Y_VTBL;
    p->ref_count = 1;
    p->hwnd = hwnd;
    if (automation_id) wcsncpy(p->automation_id, automation_id, ARRAYSIZE(p->automation_id) - 1);
    if (name) wcsncpy(p->name, name, ARRAYSIZE(p->name) - 1);
    if (!SetWindowSubclass(hwnd, claviger_a11y_subclass, 1, (DWORD_PTR)p)) {
        free(p);
    }
}

static void move(HWND field, int x, int y, int width, int height) {
    MoveWindow(field, x, y, width, height, TRUE);
}

static void layout(App *app) {
    RECT client;
    GetClientRect(app->window, &client);
    int width = client.right - 44;
    int height = client.bottom;
    int form_width = width < 460 ? width : 460;
    if (form_width < 200) form_width = width > 200 ? width : 200;
    int left = (client.right - form_width) / 2;
    int heading_w = width - 486;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    heading_w = width - 570;
    move(app->create_button, client.right - 570, 18, 78, 31);
#endif
    if (heading_w < 80) heading_w = 80;
    move(app->heading, 22, 16, heading_w, 34);
    move(app->generator_btn, client.right - 486, 18, 78, 31);
    move(app->export_btn, client.right - 402, 18, 68, 31);
    move(app->sync, client.right - 328, 18, 68, 31);
    move(app->settings_btn, client.right - 254, 18, 74, 31);
    move(app->lock, client.right - 174, 18, 76, 31);
    move(app->about, client.right - 92, 18, 70, 31);
    move(app->route_panel_title, 22, 70, width, 30);
    move(app->route_panel_body, 22, 110, width, height > 230 ? height - 224 : 80);
    move(app->route_back_btn, 22, height - 96, 150, 34);
#ifdef CLAVIGER_FIXTURE_BUILD
    move(app->conflict_keep_local_btn, 22, height - 96, 170, 34);
    move(app->conflict_keep_remote_btn, 202, height - 96, 170, 34);
    if (app->fixture_route_active && app->fixture_route == CLAVIGER_ROUTE_SYNC_CONFLICT) {
        move(app->route_back_btn, 382, height - 96, 150, 34);
    }
#endif
    move(app->server_label, left, 72, form_width, 20);
    move(app->server, left, 94, form_width, 30);
    move(app->email_label, left, 134, form_width, 20);
    move(app->email, left, 156, form_width, 30);
    move(app->password_label, left, 196, form_width, 20);
    move(app->password, left, 218, form_width, 30);
    move(app->otp_label, left, 258, form_width, 20);
    move(app->otp, left, 280, form_width, 30);
    move(app->remember, left, 322, form_width, 26);
    move(app->submit, left, 360, 128, 34);
    move(app->unlock, left + 140, 360, 136, 34);
    move(app->pin_unlock_btn, left + 286, 360, form_width > 300 ? form_width - 286 : 120, 34);
    move(app->forget, left, 404, 184, 30);
    int local_btn_w = (form_width - 12) / 2;
    move(app->local_create, left, 444, local_btn_w, 32);
    move(app->local_open, left + local_btn_w + 12, 444, form_width - local_btn_w - 12, 32);
    move(app->status, 22, height - 42, width, 28);
    int sidebar = width / 3;
    int detail_left = 34 + sidebar;
    int detail_width = width - sidebar - 12;
    move(app->search, 22, 70, sidebar, 30);
    int filter_top = 108;
    int action_space = 0;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    move(app->states, 22, 108, sidebar, 170);
    filter_top = 147;
    action_space = 39;
    move(app->change_state, detail_left, height - 97, 118, 30);
    move(app->trash_item, detail_left + 124, height - 97, 134, 30);
    move(app->perm_delete, detail_left + 124, height - 97, 146, 30);
    move(app->edit_button, detail_left + 264, height - 97, 94, 30);
    move(app->empty_trash, detail_left + 278, height - 97, 126, 30);
#endif
    int folder_w = sidebar > 120 ? 84 : 60;
    move(app->filter, 22, filter_top, sidebar - folder_w - 6, 180);
    move(app->folder_btn, 22 + sidebar - folder_w, filter_top, folder_w, 28);
    move(app->types, 22, filter_top + 40, sidebar, 180);
    move(app->health, 22, filter_top + 80, sidebar, 30);
    int half_sb = (sidebar - 6) / 2;
    move(app->autolock_combo, 22, filter_top + 116, half_sb, 180);
    move(app->pin_setup_btn, 22 + half_sb + 6, filter_top + 116, sidebar - half_sb - 6, 28);
    BOOL can_import = app->vault != NULL && claviger_desktop_can_import(app->vault);
    int list_top = filter_top + (can_import ? 188 : 150);
    move(app->import_btn, 22, filter_top + 150, sidebar, 30);
    move(app->list, 22, list_top, sidebar, height - list_top - 54);
    move(app->empty_import_cta, 34, list_top + 16, sidebar - 24, 34);
#ifdef CLAVIGER_FIXTURE_BUILD
    {
        int fx_sidebar = client.right < 600 ? (width / 2) : sidebar;
        int fx_detail_left = 34 + fx_sidebar;
        int fx_detail_w = width - fx_sidebar - 12;
        int fx_top = 110;
        move(app->fixture_empty_label, 22, fx_top + 8, fx_sidebar, 60);
        for (size_t i = 0; i < CLAVIGER_FIXTURE_ITEM_COUNT; ++i) {
            move(app->fixture_item_btns[i], 22, fx_top + (int)i * 42, fx_sidebar, 38);
        }
        if (app->fixture_route_active &&
            (app->fixture_route == CLAVIGER_ROUTE_VAULT || app->fixture_route == CLAVIGER_ROUTE_ITEM_DETAIL)) {
            move(app->search, 22, 70, fx_sidebar, 30);
            move(app->detail, fx_detail_left, 70, fx_detail_w, height > 150 ? height - 130 : 80);
        }
    }
#endif
    BOOL attachments = (GetWindowLongPtrW(app->attachment_save, GWL_STYLE) & WS_VISIBLE) != 0;
    int detail_height = height - (attachments ? 291 : 252) - action_space;
    int pk_top = height - (attachments ? 214 : 175) - action_space;
    move(app->passkey_create_btn, detail_left, pk_top, 132, 30);
    move(app->passkey_assert_btn, detail_left + 138, pk_top, 132, 30);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    BOOL attachment_writes = ((GetWindowLongPtrW(app->attachment_add, GWL_STYLE) |
                               GetWindowLongPtrW(app->attachment_retry, GWL_STYLE)) & WS_VISIBLE) != 0;
    if (attachment_writes) {
        detail_height -= 39;
        int top = pk_top - 39;
        move(app->attachment_add, detail_left, top, 146, 30);
        move(app->attachment_remove, detail_left + 154, top, 156, 30);
        move(app->attachment_retry, detail_left, top, 178, 30);
        move(app->attachment_discard, detail_left + 186, top, 148, 30);
    }
    if (app->editing) {
        const int editor_height = 146;
        detail_height -= editor_height;
        int top = 70 + detail_height + 8;
        move(app->edit_kind, detail_left, top, 184, 210);
        move(app->edit_label, detail_left + 192, top + 5, detail_width - 192, 24);
        move(app->edit_value, detail_left, top + 35, detail_width, 58);
        move(app->edit_password, detail_left, top + 35, detail_width, 28);
        move(app->edit_folder, detail_left, top + 35, detail_width, 176);
        move(app->edit_save, detail_left, top + 100, 126, 30);
        move(app->edit_cancel, detail_left + 134, top + 100, 102, 30);
    }
#endif
    move(app->detail, detail_left, 70, detail_width, detail_height);
    move(app->attachment_label, detail_left, height - 169 - action_space, 92, 28);
    move(app->attachment_names, detail_left + 97, height - 174 - action_space, detail_width - 244, 230);
    move(app->attachment_save, detail_left + detail_width - 141, height - 175 - action_space, 141, 30);
    move(app->proof, detail_left, height - 136 - action_space, detail_width, 30);
    move(app->reveal, detail_left, height - 97 - action_space, 108, 30);
    move(app->code, detail_left + 114, height - 97 - action_space, 134, 30);
    move(app->copy_password, detail_left + 254, height - 97 - action_space, 122, 30);
    move(app->copy_code, detail_left + 382, height - 97 - action_space, 96, 30);
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static void edit_controls(App *app, BOOL can_edit) {
    BOOL ready = can_edit && !app->pending && !app->writes_need_sync;
    LRESULT kind = SendMessageW(app->edit_kind, CB_GETCURSEL, 0, 0);
    BOOL shown = can_edit && app->editing;
    BOOL text_edit = kind == EDIT_RENAME || kind == EDIT_REPLACE_NOTES ||
                     (kind >= EDIT_USERNAME && kind <= EDIT_SSH_PRIVATE_KEY);
    BOOL folder_edit = kind == EDIT_MOVE_FOLDER;
    BOOL password_edit = kind == EDIT_PASSWORD;
    ShowWindow(app->edit_button, can_edit && !shown ? SW_SHOW : SW_HIDE);
    ShowWindow(app->edit_kind, shown ? SW_SHOW : SW_HIDE);
    ShowWindow(app->edit_label, shown && (text_edit || folder_edit || password_edit) ? SW_SHOW : SW_HIDE);
    ShowWindow(app->edit_value, shown && text_edit ? SW_SHOW : SW_HIDE);
    ShowWindow(app->edit_password, shown && password_edit ? SW_SHOW : SW_HIDE);
    ShowWindow(app->edit_folder, shown && folder_edit ? SW_SHOW : SW_HIDE);
    ShowWindow(app->edit_save, shown ? SW_SHOW : SW_HIDE);
    ShowWindow(app->edit_cancel, shown ? SW_SHOW : SW_HIDE);
    EnableWindow(app->edit_button, ready);
    EnableWindow(app->edit_kind, ready);
    EnableWindow(app->edit_value, ready);
    EnableWindow(app->edit_password, ready);
    EnableWindow(app->edit_folder, ready);
    EnableWindow(app->edit_save, ready);
    EnableWindow(app->edit_cancel, !app->pending);
    const wchar_t *label_text =
        password_edit ? claviger_tr_w(CLAVIGER_STR_PASSWORD_LABEL) :
        folder_edit ? claviger_tr_w(CLAVIGER_STR_FOLDER_NAME_LABEL) :
        kind == EDIT_USERNAME ? claviger_tr_w(CLAVIGER_STR_USERNAME_LABEL) :
        kind == EDIT_WEBSITE ? claviger_tr_w(CLAVIGER_STR_WEBSITE_LABEL) :
        kind == EDIT_TOTP ? claviger_tr_w(CLAVIGER_STR_TOTP_LABEL) :
        kind == EDIT_SSH_PUBLIC_KEY ? claviger_tr_w(CLAVIGER_STR_PUBLIC_KEY_LABEL) :
        kind == EDIT_SSH_PRIVATE_KEY ? claviger_tr_w(CLAVIGER_STR_PRIVATE_KEY_LABEL) :
        kind == EDIT_RENAME ? L"New title" : claviger_tr_w(CLAVIGER_STR_NOTES_LABEL);
    SetWindowTextW(app->edit_label, label_text);
    layout(app);
}

static void reset_edit(App *app) {
    app->editing = FALSE;
    SetWindowTextW(app->edit_value, L"");
    SetWindowTextW(app->edit_password, L"");
    if (SendMessageW(app->edit_kind, CB_GETCOUNT, 0, 0) > EDIT_PASSWORD)
        SendMessageW(app->edit_kind, CB_DELETESTRING, EDIT_PASSWORD, 0);
    SendMessageW(app->edit_kind, CB_SETCURSEL, EDIT_RENAME, 0);
    SendMessageW(app->edit_folder, CB_RESETCONTENT, 0, 0);
}
#endif

static void refresh_filters(App *app, const ClavigerDesktopVault *next) {
    LRESULT previous = SendMessageW(app->filter, CB_GETCURSEL, 0, 0);
    LRESULT retained = previous >= VAULT_FILTER_ALL && previous < VAULT_FILTER_FOLDER ? previous : VAULT_FILTER_ALL;
    LRESULT old_folder = previous >= VAULT_FILTER_FOLDER ?
        SendMessageW(app->filter, CB_GETITEMDATA, previous, 0) : CB_ERR;
    char *old_id = old_folder >= 0 ? claviger_desktop_folder_id(app->vault, (size_t)old_folder) : NULL;
    SendMessageW(app->filter, CB_RESETCONTENT, 0, 0);
    if (next) {
        SendMessageW(app->filter, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_ALL_ITEMS));
        SendMessageW(app->filter, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_FAVORITES));
        SendMessageW(app->filter, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_UNFILED));
        for (size_t i = 0, count = claviger_desktop_folder_count(next); i < count; ++i) {
            char *name = claviger_desktop_folder_name(next, i);
            wchar_t *label = name ? wide(name) : NULL;
            claviger_desktop_free(name);
            if (!label) continue;
            LRESULT row = SendMessageW(app->filter, CB_ADDSTRING, 0, (LPARAM)label);
            SecureZeroMemory(label, wcslen(label) * sizeof(*label));
            free(label);
            if (row < 0) continue;
            if (SendMessageW(app->filter, CB_SETITEMDATA, row, (LPARAM)i) == CB_ERR) {
                SendMessageW(app->filter, CB_DELETESTRING, row, 0);
                continue;
            }
            if (old_id) {
                char *current_id = claviger_desktop_folder_id(next, i);
                if (current_id && !strcmp(old_id, current_id)) retained = row;
                claviger_desktop_free(current_id);
            }
        }
        SendMessageW(app->filter, CB_SETCURSEL, retained, 0);
    }
    claviger_desktop_free(old_id);
}

static uint64_t autolock_now_secs(void) {
    return (uint64_t)(GetTickCount64() / 1000ULL);
}

static void reset_autolock_timer(App *app) {
    if (!app) return;
    app->activity = GetTickCount64();
    claviger_autolock_touch(&app->autolock, autolock_now_secs());
    if (app->vault && app->autolock.timeout_secs != (uint64_t)CLAVIGER_AUTOLOCK_NEVER) {
        SetTimer(app->window, TIMER_AUTO_LOCK, 5000, NULL);
    } else if (app->window) {
        KillTimer(app->window, TIMER_AUTO_LOCK);
    }
}

static void set_autolock_timeout(App *app, uint64_t timeout_secs) {
    if (!app) return;
    claviger_autolock_set_timeout(&app->autolock, timeout_secs);
    if (app->autolock_combo) {
        int sel = 1;
        switch (app->autolock.timeout_secs) {
            case CLAVIGER_AUTOLOCK_1_MIN: sel = 0; break;
            case CLAVIGER_AUTOLOCK_5_MIN: sel = 1; break;
            case CLAVIGER_AUTOLOCK_15_MIN: sel = 2; break;
            case CLAVIGER_AUTOLOCK_30_MIN: sel = 3; break;
            case CLAVIGER_AUTOLOCK_1_HOUR: sel = 4; break;
            case CLAVIGER_AUTOLOCK_NEVER: sel = 5; break;
            default: sel = 1; break;
        }
        SendMessageW(app->autolock_combo, CB_SETCURSEL, (WPARAM)sel, 0);
    }
    reset_autolock_timer(app);
}

static void update_offline_controls(App *app) {
    char *server = utf8_from(app->server);
    char *email = utf8_from(app->email);
    BOOL has_cache = server && email && desktop_cache_exists(server, email);
    BOOL has_pin = server && email && desktop_pin_exists(server, email);
    shred(server);
    shred(email);
    EnableWindow(app->forget, has_cache);
    EnableWindow(app->pin_unlock_btn, has_pin);
}

static void update_settings_panel_text(App *app) {
    wchar_t buf[512];
    const wchar_t *theme = app->dark_mode ? L"Dark" : L"Light";
    unsigned long long mins = app->autolock.timeout_secs == (uint64_t)CLAVIGER_AUTOLOCK_NEVER
        ? 0ULL : (unsigned long long)(app->autolock.timeout_secs / 60ULL);
    if (mins == 0ULL) {
        _snwprintf(buf, ARRAYSIZE(buf),
                   L"Version: %s\r\nTheme: %s\r\nAuto-lock: Never\r\nStatus: %s",
                   CLAVIGER_VERSION_WIDE, theme,
                   app->vault ? (app->offline ? L"Offline snapshot" : L"Unlocked") : L"Locked");
    } else {
        _snwprintf(buf, ARRAYSIZE(buf),
                   L"Version: %s\r\nTheme: %s\r\nAuto-lock: %llu min\r\nStatus: %s",
                   CLAVIGER_VERSION_WIDE, theme, mins,
                   app->vault ? (app->offline ? L"Offline snapshot" : L"Unlocked") : L"Locked");
    }
    SetWindowTextW(app->route_panel_title, L"Settings");
    SetWindowTextW(app->route_panel_body, buf);
}

static void visibility(App *app);

static void open_settings_panel(App *app) {
    app->settings_open = !app->settings_open;
    if (app->settings_open) update_settings_panel_text(app);
    visibility(app);
}

static void visibility(App *app) {
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active) {
        BOOL is_locked = app->fixture_route == CLAVIGER_ROUTE_LOCKED;
        BOOL is_vault = app->fixture_route == CLAVIGER_ROUTE_VAULT || app->fixture_route == CLAVIGER_ROUTE_ITEM_DETAIL;
        BOOL is_panel = !is_locked && !is_vault;
        BOOL is_empty = app->fixture_variant == CLAVIGER_FX_EMPTY;
        BOOL is_conflict = app->fixture_route == CLAVIGER_ROUTE_SYNC_CONFLICT;
        HWND signed_out[] = {app->server_label, app->server, app->email_label, app->email,
                             app->password_label, app->password, app->otp_label, app->otp,
                             app->submit, app->remember, app->unlock, app->pin_unlock_btn, app->forget,
                             app->local_create, app->local_open};
        HWND signed_in[] = {app->search, app->filter, app->folder_btn, app->types, app->list, app->detail, app->proof, app->reveal, app->code,
                            app->copy_password, app->copy_code, app->lock, app->health, app->generator_btn, app->export_btn,
                            app->settings_btn, app->autolock_combo, app->pin_setup_btn, app->passkey_create_btn, app->passkey_assert_btn};
        for (size_t i = 0; i < ARRAYSIZE(signed_out); ++i)
            ShowWindow(signed_out[i], is_locked ? SW_SHOW : SW_HIDE);
        for (size_t i = 0; i < ARRAYSIZE(signed_in); ++i)
            ShowWindow(signed_in[i], SW_HIDE);
        ShowWindow(app->sync, SW_HIDE);
        ShowWindow(app->import_btn, SW_HIDE);
        ShowWindow(app->empty_import_cta, SW_HIDE);
        ShowWindow(app->attachment_label, SW_HIDE);
        ShowWindow(app->attachment_names, SW_HIDE);
        ShowWindow(app->attachment_save, SW_HIDE);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        ShowWindow(app->states, SW_HIDE);
        ShowWindow(app->create_button, SW_HIDE);
        ShowWindow(app->change_state, SW_HIDE);
        ShowWindow(app->trash_item, SW_HIDE);
        ShowWindow(app->perm_delete, SW_HIDE);
        ShowWindow(app->empty_trash, SW_HIDE);
        ShowWindow(app->attachment_add, SW_HIDE);
        ShowWindow(app->attachment_remove, SW_HIDE);
        ShowWindow(app->attachment_retry, SW_HIDE);
        ShowWindow(app->attachment_discard, SW_HIDE);
        edit_controls(app, FALSE);
#endif
        ShowWindow(app->about, SW_SHOW);
        if (!is_locked) {
            ShowWindow(app->generator_btn, SW_SHOW);
            ShowWindow(app->settings_btn, SW_SHOW);
            ShowWindow(app->lock, SW_SHOW);
            EnableWindow(app->generator_btn, TRUE);
            EnableWindow(app->settings_btn, TRUE);
            EnableWindow(app->lock, TRUE);
        }
        ShowWindow(app->search, is_vault ? SW_SHOW : SW_HIDE);
        ShowWindow(app->detail, is_vault ? SW_SHOW : SW_HIDE);
        ShowWindow(app->fixture_empty_label, is_vault && is_empty ? SW_SHOW : SW_HIDE);
        for (size_t i = 0; i < CLAVIGER_FIXTURE_ITEM_COUNT; ++i)
            ShowWindow(app->fixture_item_btns[i], is_vault && !is_empty ? SW_SHOW : SW_HIDE);
        ShowWindow(app->route_panel_title, is_panel ? SW_SHOW : SW_HIDE);
        ShowWindow(app->route_panel_body, is_panel ? SW_SHOW : SW_HIDE);
        ShowWindow(app->route_back_btn, is_panel ? SW_SHOW : SW_HIDE);
        ShowWindow(app->conflict_keep_local_btn, is_conflict ? SW_SHOW : SW_HIDE);
        ShowWindow(app->conflict_keep_remote_btn, is_conflict ? SW_SHOW : SW_HIDE);
        if (is_locked) {
            EnableWindow(app->submit, TRUE);
            EnableWindow(app->unlock, TRUE);
            EnableWindow(app->forget, FALSE);
            EnableWindow(app->pin_unlock_btn, FALSE);
        }
        layout(app);
        return;
    }
    ShowWindow(app->fixture_empty_label, SW_HIDE);
    for (size_t i = 0; i < CLAVIGER_FIXTURE_ITEM_COUNT; ++i)
        ShowWindow(app->fixture_item_btns[i], SW_HIDE);
    ShowWindow(app->conflict_keep_local_btn, SW_HIDE);
    ShowWindow(app->conflict_keep_remote_btn, SW_HIDE);
#endif
    BOOL active = app->vault != NULL;
    BOOL show_settings = active && app->settings_open;
    BOOL show_vault = active && !app->settings_open;
    HWND signed_out[] = {app->server_label, app->server, app->email_label, app->email,
                         app->password_label, app->password, app->otp_label, app->otp,
                         app->submit, app->remember, app->unlock, app->pin_unlock_btn, app->forget,
                         app->local_create, app->local_open};
    HWND signed_in[] = {app->search, app->filter, app->folder_btn, app->types, app->list, app->detail, app->proof, app->reveal, app->code,
                        app->copy_password, app->copy_code, app->health, app->export_btn,
                        app->autolock_combo, app->pin_setup_btn, app->passkey_create_btn, app->passkey_assert_btn};
    for (size_t i = 0; i < sizeof(signed_out) / sizeof(signed_out[0]); ++i)
        ShowWindow(signed_out[i], active ? SW_HIDE : SW_SHOW);
    for (size_t i = 0; i < sizeof(signed_in) / sizeof(signed_in[0]); ++i)
        ShowWindow(signed_in[i], show_vault ? SW_SHOW : SW_HIDE);
    ShowWindow(app->generator_btn, active ? SW_SHOW : SW_HIDE);
    ShowWindow(app->settings_btn, active ? SW_SHOW : SW_HIDE);
    ShowWindow(app->lock, active ? SW_SHOW : SW_HIDE);
    ShowWindow(app->route_panel_title, show_settings ? SW_SHOW : SW_HIDE);
    ShowWindow(app->route_panel_body, show_settings ? SW_SHOW : SW_HIDE);
    ShowWindow(app->route_back_btn, show_settings ? SW_SHOW : SW_HIDE);
    ShowWindow(app->sync, show_vault && !app->offline ? SW_SHOW : SW_HIDE);
    ShowWindow(app->about, SW_SHOW);
    EnableWindow(app->sync, !app->pending);
    EnableWindow(app->settings_btn, active);
    EnableWindow(app->folder_btn, active && !app->offline && !app->pending);
    EnableWindow(app->export_btn, active && !app->pending);
    EnableWindow(app->pin_setup_btn, active && !app->pending);
    BOOL can_import = show_vault && claviger_desktop_can_import(app->vault);
    ShowWindow(app->import_btn, can_import ? SW_SHOW : SW_HIDE);
    EnableWindow(app->import_btn, can_import && !app->pending);
    ShowWindow(app->empty_import_cta, can_import && claviger_desktop_count(app->vault) == 0 ? SW_SHOW : SW_HIDE);
    EnableWindow(app->empty_import_cta, can_import && !app->pending);
    layout(app);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    ShowWindow(app->states, show_vault ? SW_SHOW : SW_HIDE);
    ShowWindow(app->create_button, show_vault && claviger_desktop_can_create(app->vault) ? SW_SHOW : SW_HIDE);
    EnableWindow(app->create_button, !app->pending);
    if (!show_vault) {
        ShowWindow(app->change_state, SW_HIDE);
        ShowWindow(app->trash_item, SW_HIDE);
        ShowWindow(app->perm_delete, SW_HIDE);
        ShowWindow(app->empty_trash, SW_HIDE);
        edit_controls(app, FALSE);
    }
#endif
    SetWindowTextW(app->heading, show_settings ? L"Claviger  \u00b7  Settings" :
                                 active ? (app->offline ? L"Claviger  \u00b7  Offline vault" : L"Claviger  \u00b7  Vault") :
                                          L"Claviger  \u00b7  Sign in");
    if (!active) update_offline_controls(app);
}

static void hide_quick_access(App *app);
static void apply_windows_theme(App *app);

static void lock(App *app) {
    ++app->generation;
    app->autolock.locked = true;
    if (app->window) KillTimer(app->window, TIMER_AUTO_LOCK);
    hide_quick_access(app);
    if (app->health_dialog) EndDialog(app->health_dialog, 0);
    if (app->local_dialog) EndDialog(app->local_dialog, IDCANCEL);
    if (app->import_dialog) EndDialog(app->import_dialog, IDCANCEL);
    app->pending = FALSE;
    app->downloading = FALSE;
    refresh_filters(app, NULL);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    claviger_desktop_revoke_writes(app->vault);
    if (app->create_dialog) EndDialog(app->create_dialog, IDCANCEL);
    if (app->attachment_dialog) EndDialog(app->attachment_dialog, IDCANCEL);
    ShowWindow(app->attachment_add, SW_HIDE);
    ShowWindow(app->attachment_remove, SW_HIDE);
    ShowWindow(app->attachment_retry, SW_HIDE);
    ShowWindow(app->attachment_discard, SW_HIDE);
    app->writes_need_sync = FALSE;
    reset_edit(app);
    SendMessageW(app->states, CB_SETCURSEL, 0, 0);
#endif
    SendMessageW(app->attachment_names, CB_RESETCONTENT, 0, 0);
    ShowWindow(app->attachment_label, SW_HIDE);
    ShowWindow(app->attachment_names, SW_HIDE);
    ShowWindow(app->attachment_save, SW_HIDE);
    if (app->vault) claviger_desktop_close(app->vault);
    app->vault = NULL;
    app->offline = FALSE;
    app->local_vault = FALSE;
    app->keep_cache = FALSE;
    app->settings_open = FALSE;
#ifdef CLAVIGER_FIXTURE_BUILD
    {
        BOOL had_override = app->fixture_theme_override != 0;
        app->fixture_route_active = FALSE;
        app->fixture_theme_override = 0;
        app->fixture_narrow_applied = FALSE;
        if (had_override && app->window) apply_windows_theme(app);
    }
#endif
    SendMessageW(app->types, CB_SETCURSEL, VAULT_TYPE_ALL, 0);
    KillTimer(app->window, 2);
    SetWindowTextW(app->detail, L"");
    SetWindowTextW(app->proof, L"");
    SetWindowTextW(app->password, L"");
    SetWindowTextW(app->otp, L"");
    SetWindowTextW(app->search, L"");
    SendMessageW(app->list, LB_RESETCONTENT, 0, 0);
    EnableWindow(app->submit, TRUE);
    EnableWindow(app->unlock, TRUE);
    EnableWindow(app->local_create, TRUE);
    EnableWindow(app->local_open, TRUE);
    SetWindowTextW(app->status, L"");
    visibility(app);
}

static size_t selected(App *app) {
    LRESULT row = SendMessageW(app->list, LB_GETCURSEL, 0, 0);
    if (row == LB_ERR) return SIZE_MAX;
    return (size_t)SendMessageW(app->list, LB_GETITEMDATA, (WPARAM)row, 0);
}

static void update_attachments(App *app, size_t item) {
    SendMessageW(app->attachment_names, CB_RESETCONTENT, 0, 0);
    size_t count = claviger_desktop_attachment_count(app->vault, item);
    for (size_t index = 0; index < count; ++index) {
        char *name = claviger_desktop_attachment_name(app->vault, item, index);
        wchar_t *label = wide(name);
        LRESULT row = SendMessageW(app->attachment_names, CB_ADDSTRING, 0, (LPARAM)(label ? label : L"Attachment"));
        if (row >= 0) SendMessageW(app->attachment_names, CB_SETITEMDATA, (WPARAM)row, (LPARAM)index);
        if (label) SecureZeroMemory(label, wcslen(label) * sizeof(wchar_t));
        free(label);
        claviger_desktop_free(name);
    }
    LRESULT rows = SendMessageW(app->attachment_names, CB_GETCOUNT, 0, 0);
    if (rows > 0) SendMessageW(app->attachment_names, CB_SETCURSEL, 0, 0);
    ShowWindow(app->attachment_label, rows > 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(app->attachment_names, rows > 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(app->attachment_save, rows > 0 ? SW_SHOW : SW_HIDE);
    EnableWindow(app->attachment_save, !app->downloading && !app->pending);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    BOOL writable = claviger_desktop_attachment_writable(app->vault, item);
    int recovery = 0;
    if (writable) {
        char *server = utf8_from(app->server), *email = utf8_from(app->email);
        recovery = server && email ? desktop_attachment_pending(server, email, app->vault, item) : -1;
        free(server);
        free(email);
    }
    ShowWindow(app->attachment_add, writable && recovery != 1 ? SW_SHOW : SW_HIDE);
    ShowWindow(app->attachment_remove, writable && recovery == 0 && rows > 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(app->attachment_retry, writable && recovery == 1 ? SW_SHOW : SW_HIDE);
    ShowWindow(app->attachment_discard, writable && recovery == 1 ? SW_SHOW : SW_HIDE);
    BOOL ready = !app->pending && !app->writes_need_sync;
    EnableWindow(app->attachment_add, ready && recovery == 0);
    EnableWindow(app->attachment_remove, ready);
    EnableWindow(app->attachment_retry, ready);
    EnableWindow(app->attachment_discard, ready);
#endif
    layout(app);
}

static void show_about(App *app) {
    if (app->smoke) return;
    const wchar_t *body =
        L"Claviger v" CLAVIGER_VERSION_WIDE L"\r\n\r\n"
        L"Author: " CLAVIGER_AUTHOR_HANDLE_WIDE L" (" CLAVIGER_AUTHOR_URL_WIDE L")\r\n"
        L"GitHub: " CLAVIGER_REPO_URL_WIDE L"\r\n"
        L"License: " CLAVIGER_LICENSE_WIDE;
    MessageBoxW(app->window, body, L"About Claviger", MB_OK | MB_ICONINFORMATION);
}

static void pk_json_extract_str(const char *start, const char *end, const char *key, char *out, size_t out_cap) {
    if (!out || !out_cap) return;
    out[0] = '\0';
    if (!start || !end || start >= end || !key) return;
    char needle[64];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0 || (size_t)nlen >= sizeof(needle)) return;
    const char *p = start;
    while (p < end) {
        const char *hit = strstr(p, needle);
        if (!hit || hit >= end) return;
        const char *q = hit + nlen;
        while (q < end && (*q == ' ' || *q == '\t' || *q == ':')) ++q;
        if (q < end && *q == '"') {
            ++q;
            size_t i = 0;
            while (q < end && *q != '"' && i + 1 < out_cap) {
                if (*q == '\\' && q + 1 < end) ++q;
                out[i++] = *q++;
            }
            out[i] = '\0';
            return;
        }
        p = hit + 1;
    }
}

/* Secret-free passkey summary renderer (never displays keyValue or userHandle). */
static void set_detail_with_passkeys(App *app, size_t row, char *base_text) {
    if (!base_text) {
        SetWindowTextW(app->detail, L"Select a vault item.");
        return;
    }
    /* claviger_desktop_detail_layout already appends "Passkey: ..." lines when present. */
    if (strstr(base_text, "Passkey: ") != NULL || strstr(base_text, "Passkeys (") != NULL) {
        set_utf8(app->detail, base_text);
        return;
    }
    size_t pk_count = app->vault ? claviger_desktop_passkey_count(app->vault, row) : 0;
    if (pk_count == 0) {
        set_utf8(app->detail, base_text);
        return;
    }
    char *summary_json = claviger_desktop_passkey_summary(app->vault, row);
    if (!summary_json) {
        set_utf8(app->detail, base_text);
        return;
    }
    size_t base_len = strlen(base_text);
    size_t cap = base_len + 512 + pk_count * 384;
    char *combined = malloc(cap);
    if (!combined) {
        claviger_desktop_free(summary_json);
        set_utf8(app->detail, base_text);
        return;
    }
    size_t pos = (size_t)snprintf(combined, cap, "%s\r\n\r\nPasskeys (%zu):\r\n", base_text, pk_count);
    const char *cursor = summary_json;
    while (pos + 64 < cap && (cursor = strchr(cursor, '{')) != NULL) {
        const char *obj_end = strchr(cursor, '}');
        if (!obj_end) break;
        char rp_name[128], rp_id[128], user_name[128], cred_id[128], created[64];
        pk_json_extract_str(cursor, obj_end, "rpName", rp_name, sizeof(rp_name));
        pk_json_extract_str(cursor, obj_end, "rpId", rp_id, sizeof(rp_id));
        pk_json_extract_str(cursor, obj_end, "userName", user_name, sizeof(user_name));
        pk_json_extract_str(cursor, obj_end, "credentialId", cred_id, sizeof(cred_id));
        pk_json_extract_str(cursor, obj_end, "creationDate", created, sizeof(created));
        const char *rp = rp_name[0] ? rp_name : (rp_id[0] ? rp_id : "Passkey");
        int wrote = snprintf(combined + pos, cap - pos, "  - %s%s%s%s%s%s%s\r\n",
                             rp,
                             user_name[0] ? " (" : "", user_name, user_name[0] ? ")" : "",
                             cred_id[0] ? "  [" : "", cred_id, cred_id[0] ? "]" : "");
        if (wrote > 0 && (size_t)wrote < cap - pos) pos += (size_t)wrote;
        if (created[0] && pos + 32 < cap) {
            int cw = snprintf(combined + pos, cap - pos, "    Created: %s\r\n", created);
            if (cw > 0 && (size_t)cw < cap - pos) pos += (size_t)cw;
        }
        cursor = obj_end + 1;
    }
    wchar_t *wcombined = wide(combined);
    if (wcombined) {
        SetWindowTextW(app->detail, wcombined);
        SecureZeroMemory(wcombined, wcslen(wcombined) * sizeof(wchar_t));
        free(wcombined);
    }
    SecureZeroMemory(combined, cap);
    free(combined);
    claviger_desktop_free(summary_json);
    claviger_desktop_free(base_text);
}

static void details(App *app) {
    if (!app->vault) return;
    size_t row = selected(app);
    update_attachments(app, row);
    SetWindowTextW(app->proof, L"");
    SetWindowTextW(app->detail, L"Select a vault item.");
    if (row != SIZE_MAX) set_detail_with_passkeys(app, row, claviger_desktop_detail_layout(app->vault, row, NULL));
    BOOL has_item = row != SIZE_MAX;
    size_t pk_count = has_item ? claviger_desktop_passkey_count(app->vault, row) : 0;
    EnableWindow(app->passkey_create_btn, has_item && !app->pending);
    EnableWindow(app->passkey_assert_btn, has_item && !app->pending && pk_count > 0);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    int state = claviger_desktop_lifecycle_state(app->vault, row);
    int view_state = (int)SendMessageW(app->states, CB_GETCURSEL, 0, 0) + VAULT_ACTIVE;
    BOOL editable = state && claviger_desktop_lifecycle_editable(app->vault, row);
    BOOL enabled = editable && !app->pending && !app->writes_need_sync;
    const wchar_t *name = state == VAULT_TRASHED ? claviger_tr_w(CLAVIGER_STR_RESTORE) :
                          state == VAULT_ARCHIVED ? claviger_tr_w(CLAVIGER_STR_UNARCHIVE) :
                                                    claviger_tr_w(CLAVIGER_STR_ARCHIVE);
    SetWindowTextW(app->change_state, name);
    ShowWindow(app->change_state, editable ? SW_SHOW : SW_HIDE);
    ShowWindow(app->trash_item, editable && state != VAULT_TRASHED ? SW_SHOW : SW_HIDE);
    ShowWindow(app->perm_delete, editable && state == VAULT_TRASHED ? SW_SHOW : SW_HIDE);
    ShowWindow(app->empty_trash, view_state == VAULT_TRASHED && !app->offline ? SW_SHOW : SW_HIDE);
    EnableWindow(app->change_state, enabled);
    EnableWindow(app->trash_item, enabled);
    EnableWindow(app->perm_delete, enabled);
    EnableWindow(app->empty_trash, !app->pending && !app->writes_need_sync && !app->offline);
    EnableWindow(app->reveal, state == VAULT_ACTIVE);
    EnableWindow(app->code, state == VAULT_ACTIVE);
    edit_controls(app, claviger_desktop_editable(app->vault, row));
    if (state == VAULT_ARCHIVED || state == VAULT_TRASHED)
        SetWindowTextW(app->detail, state == VAULT_ARCHIVED ? claviger_tr_w(CLAVIGER_STR_ARCHIVE) : claviger_tr_w(CLAVIGER_STR_TRASH));
#endif
}

static void populate(App *app) {
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    reset_edit(app);
#endif
    SendMessageW(app->list, LB_RESETCONTENT, 0, 0);
    if (!app->vault) {
        ShowWindow(app->empty_import_cta, SW_HIDE);
        return;
    }
    BOOL show_empty_cta = claviger_desktop_can_import(app->vault) && claviger_desktop_count(app->vault) == 0;
    ShowWindow(app->empty_import_cta, show_empty_cta ? SW_SHOW : SW_HIDE);
    wchar_t query[256];
    GetWindowTextW(app->search, query, 256);
    size_t count = claviger_desktop_count(app->vault);
    LRESULT choice = SendMessageW(app->filter, CB_GETCURSEL, 0, 0);
    int type = (int)SendMessageW(app->types, CB_GETCURSEL, 0, 0);
    int filter = choice < 0 ? VAULT_FILTER_ALL : (int)choice;
    size_t folder = SIZE_MAX;
    if (choice >= VAULT_FILTER_FOLDER) {
        filter = VAULT_FILTER_FOLDER;
        folder = (size_t)SendMessageW(app->filter, CB_GETITEMDATA, choice, 0);
    }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    count = claviger_desktop_lifecycle_count(app->vault);
    int state = (int)SendMessageW(app->states, CB_GETCURSEL, 0, 0) + VAULT_ACTIVE;
    EnableWindow(app->filter, state == VAULT_ACTIVE);
    if (state != VAULT_ACTIVE) filter = VAULT_FILTER_ALL;
#endif
    BOOL used_omni_search = FALSE;
    if (query[0] != 0
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        && state == VAULT_ACTIVE
#endif
    ) {
        char *query_utf8 = utf8_of(query);
        ClavigerDesktopSearch *hits = query_utf8 ? claviger_desktop_search(app->vault, query_utf8) : NULL;
        shred(query_utf8);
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
                char *title = claviger_desktop_lifecycle_title(app->vault, i);
#else
                char *title = claviger_desktop_title(app->vault, i);
#endif
                wchar_t *name = wide(title);
                claviger_desktop_free(title);
                if (name) {
                    LRESULT row = SendMessageW(app->list, LB_ADDSTRING, 0, (LPARAM)name);
                    if (row >= 0) SendMessageW(app->list, LB_SETITEMDATA, (WPARAM)row, (LPARAM)i);
                }
                free(name);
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
            char *title = claviger_desktop_lifecycle_title(app->vault, i);
#else
            char *title = claviger_desktop_title(app->vault, i);
#endif
            wchar_t *name = wide(title);
            claviger_desktop_free(title);
            if (name && (!query[0] || FindNLSStringEx(LOCALE_NAME_USER_DEFAULT,
                   FIND_FROMSTART | NORM_IGNORECASE, name, -1, query, -1, NULL, NULL, NULL, 0) >= 0)) {
                LRESULT row = SendMessageW(app->list, LB_ADDSTRING, 0, (LPARAM)name);
                if (row >= 0) SendMessageW(app->list, LB_SETITEMDATA, (WPARAM)row, (LPARAM)i);
            }
            free(name);
        }
    }
    details(app);
}

typedef struct {
    App *app;
    const ClavigerDesktopHealth *report;
    size_t checked, threshold;
} HealthDialog;

static void health_group(HWND list, HealthDialog *health, size_t group) {
    size_t count = claviger_desktop_health_count(health->report, group);
    if (!count) {
        SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)L"None found");
        EnableWindow(list, FALSE);
    }
    for (size_t row = 0; row < count; ++row) {
        size_t index = claviger_desktop_health_item(health->report, group, row);
        char *title = claviger_desktop_title(health->app->vault, index);
        wchar_t *name = wide(title);
        claviger_desktop_free(title);
        if (!name) continue;
        LRESULT added = SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)name);
        if (added >= 0) SendMessageW(list, LB_SETITEMDATA, (WPARAM)added, (LPARAM)(index + 1));
        free(name);
    }
}

static INT_PTR CALLBACK health_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    HealthDialog *health = (HealthDialog *)GetWindowLongPtrW(dialog, DWLP_USER);
    if (message == WM_INITDIALOG) {
        health = (HealthDialog *)lparam;
        SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)health);
        health->app->health_dialog = dialog;
        wchar_t label[64];
        swprintf(label, ARRAYSIZE(label), L"Passwords checked: %zu", health->checked);
        SetDlgItemTextW(dialog, HEALTH_COUNT, label);
        swprintf(label, ARRAYSIZE(label), L"Fewer than %zu characters", health->threshold);
        SetDlgItemTextW(dialog, HEALTH_SHORT_LABEL, label);
        if (health->app->offline) SetDlgItemTextW(dialog, HEALTH_SNAPSHOT, L"Using the last synced vault.");
        health_group(GetDlgItem(dialog, HEALTH_REUSED), health, VAULT_HEALTH_REUSED);
        health_group(GetDlgItem(dialog, HEALTH_SHORT), health, VAULT_HEALTH_SHORT);
        EnableWindow(GetDlgItem(dialog, IDOK), FALSE);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
        if (health->app->cache_mode == 12) {
            HWND reused = GetDlgItem(dialog, HEALTH_REUSED), short_list = GetDlgItem(dialog, HEALTH_SHORT);
            LRESULT name = SendMessageW(reused, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"Health reused A");
            BOOL valid = health->checked == 3 && health->threshold == 15 && name >= 0 &&
                SendMessageW(reused, LB_GETCOUNT, 0, 0) == 2 &&
                SendMessageW(reused, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"Health reused B") >= 0 &&
                SendMessageW(short_list, LB_GETCOUNT, 0, 0) == 1 &&
                SendMessageW(short_list, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"Health short") >= 0;
            if (!valid) PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
            else if (++health->app->health_checks == 1) {
                SendMessageW(reused, LB_SETCURSEL, (WPARAM)name, 0);
                PostMessageW(dialog, WM_COMMAND, MAKEWPARAM(HEALTH_REUSED, LBN_DBLCLK), (LPARAM)reused);
            } else PostMessageW(dialog, WM_COMMAND, HEALTH_LOCK, 0);
        }
#endif
        return TRUE;
    }
    if (message == WM_CLOSE) {
        EndDialog(dialog, 0);
        return TRUE;
    }
    if (message != WM_COMMAND || !health) return FALSE;
    int command = LOWORD(wparam);
    if (command == IDCANCEL) {
        EndDialog(dialog, 0);
        return TRUE;
    }
    if (command == HEALTH_LOCK) {
        lock(health->app);
        return TRUE;
    }
    if ((command == HEALTH_REUSED || command == HEALTH_SHORT) && HIWORD(wparam) == LBN_SELCHANGE) {
        HWND other = GetDlgItem(dialog, command == HEALTH_REUSED ? HEALTH_SHORT : HEALTH_REUSED);
        SendMessageW(other, LB_SETCURSEL, (WPARAM)-1, 0);
        EnableWindow(GetDlgItem(dialog, IDOK), TRUE);
        return TRUE;
    }
    if (command == IDOK || ((command == HEALTH_REUSED || command == HEALTH_SHORT) && HIWORD(wparam) == LBN_DBLCLK)) {
        for (int field = HEALTH_REUSED; field <= HEALTH_SHORT; ++field) {
            HWND list = GetDlgItem(dialog, field);
            LRESULT row = SendMessageW(list, LB_GETCURSEL, 0, 0);
            LRESULT item = row == LB_ERR ? 0 : SendMessageW(list, LB_GETITEMDATA, (WPARAM)row, 0);
            if (item > 0) { EndDialog(dialog, item); break; }
        }
        return TRUE;
    }
    return FALSE;
}

static void show_health(App *app) {
    if (!app->vault || app->pending || app->health_dialog) return;
    HealthDialog health = {.app = app};
    ClavigerDesktopHealth *report = claviger_desktop_health(app->vault, &health.checked, &health.threshold);
    if (!report) {
        SetWindowTextW(app->status, L"Could not check the vault.");
        return;
    }
    health.report = report;
    unsigned generation = app->generation;
    INT_PTR result = DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_VAULT_HEALTH),
                                   app->window, health_dialog_proc, (LPARAM)&health);
    app->health_dialog = NULL;
    claviger_desktop_health_free(report);
    if (result <= 0 || !app->vault || app->generation != generation) return;
    size_t index = (size_t)result - 1;
    SetWindowTextW(app->search, L"");
    SendMessageW(app->filter, CB_SETCURSEL, VAULT_FILTER_ALL, 0);
    SendMessageW(app->types, CB_SETCURSEL, VAULT_TYPE_ALL, 0);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    SendMessageW(app->states, CB_SETCURSEL, 0, 0);
#endif
    populate(app);
    LRESULT count = SendMessageW(app->list, LB_GETCOUNT, 0, 0);
    for (LRESULT row = 0; row < count; ++row) {
        if ((size_t)SendMessageW(app->list, LB_GETITEMDATA, (WPARAM)row, 0) == index) {
            SendMessageW(app->list, LB_SETCURSEL, (WPARAM)row, 0);
            details(app);
            SetFocus(app->list);
            return;
        }
    }
}

static const wchar_t *failure(int status) {
    switch (status) {
        case 1: return claviger_tr_w(CLAVIGER_STR_ERR_INVALID_SERVER_EMAIL);
        case 2: return claviger_tr_w(CLAVIGER_STR_ERR_REJECTED_CREDENTIALS);
        case 3: return claviger_tr_w(CLAVIGER_STR_ERR_ENTER_2FA_CODE);
        case 4: return claviger_tr_w(CLAVIGER_STR_ERR_SERVER_UNREACHABLE);
        case CLAVIGER_CACHE_UNAVAILABLE: return L"No offline vault is available for this server and email.";
        default: return claviger_tr_w(CLAVIGER_STR_ERR_VAULT_OPEN_FAILED);
    }
}

static void free_login(Login *job) {
    if (job->vault) claviger_desktop_close(job->vault);
    shred(job->server);
    shred(job->email);
    shred(job->password);
    shred(job->otp);
    shred(job->local_path);
    shred(job->keyfile_path);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    free(job->anchor);
#endif
    free(job);
}

static DWORD WINAPI sign_in(void *input) {
    Login *job = input;
    if (job->local_mode) {
        if (job->local_create) {
            job->vault = claviger_desktop_create_local_vault(job->local_path, job->password,
                                                             job->keyfile_path, &job->status);
        } else {
            job->vault = claviger_desktop_open_local_vault(job->local_path, job->password,
                                                           job->keyfile_path, &job->status);
        }
    } else if (job->offline) {
        job->vault = desktop_cache_unlock(job->server, job->email, job->password, &job->status);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    } else if (job->anchor) {
        job->vault = claviger_desktop_open_fixture(job->server, job->email, job->password, job->otp,
                                                  job->anchor, job->anchor_length, &job->status);
#endif
    } else {
        job->vault = claviger_desktop_open(job->server, job->email, job->password, job->otp, &job->status);
    }
    shred(job->password);
    job->password = NULL;
    shred(job->otp);
    job->otp = NULL;
    if (!PostMessageW(job->window, WM_VAULT_OPEN, 0, (LPARAM)job)) free_login(job);
    return 0;
}

#ifdef CLAVIGER_FIXTURE_BUILD
static void apply_fixture_route(App *app, const ClavigerRouteRequest *req);
#endif

static void begin_sign_in(App *app, BOOL offline) {
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active) {
        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_VAULT, .variant = CLAVIGER_FX_POPULATED};
        apply_fixture_route(app, &req);
        return;
    }
#endif
    if (app->pending || app->vault) return;
    Login *job = calloc(1, sizeof(*job));
    if (!job) return;
    job->server = utf8_from(app->server);
    job->email = utf8_from(app->email);
    job->password = utf8_from(app->password);
    job->otp = utf8_from(app->otp);
    job->generation = app->generation;
    job->window = app->window;
    job->offline = offline;
    job->remember = !offline && SendMessageW(app->remember, BM_GETCHECK, 0, 0) == BST_CHECKED;
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    if (app->fixture) {
        job->anchor_length = app->fixture->length;
        job->anchor = malloc(job->anchor_length);
        if (!job->anchor) { free_login(job); return; }
        memcpy(job->anchor, app->fixture->certificate, job->anchor_length);
    }
#endif
    SetWindowTextW(app->password, L"");
    SetWindowTextW(app->otp, L"");
    app->pending = TRUE;
    EnableWindow(app->submit, FALSE);
    EnableWindow(app->unlock, FALSE);
    EnableWindow(app->local_create, FALSE);
    EnableWindow(app->local_open, FALSE);
    SetWindowTextW(app->status, L"Opening vault…");
    HANDLE worker = CreateThread(NULL, 0, sign_in, job, 0, NULL);
    if (worker) CloseHandle(worker);
    else {
        free_login(job);
        app->pending = FALSE;
        EnableWindow(app->submit, TRUE);
        EnableWindow(app->unlock, TRUE);
        EnableWindow(app->local_create, TRUE);
        EnableWindow(app->local_open, TRUE);
        SetWindowTextW(app->status, failure(0));
    }
}

typedef struct {
    App *app;
    BOOL create_mode;
    HWND path_edit;
    HWND keyfile_edit;
    HWND password_edit;
    HWND confirm_edit;
    HWND error_label;
    char *out_path;
    char *out_keyfile;
    char *out_password;
} LocalVaultDialogState;

static BOOL browse_local_path_w(HWND owner, BOOL save_mode, BOOL keyfile_mode, wchar_t *buf, DWORD buf_len) {
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFile = buf;
    ofn.nMaxFile = buf_len;
    if (keyfile_mode) {
        ofn.lpstrFilter = L"Claviger Keyfile (*.clavigerkey)\0*.clavigerkey\0All Files (*.*)\0*.*\0";
        ofn.lpstrDefExt = L"clavigerkey";
    } else {
        ofn.lpstrFilter = L"Claviger Vault (*.claviger)\0*.claviger\0All Files (*.*)\0*.*\0";
        ofn.lpstrDefExt = L"claviger";
    }
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | (save_mode ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    return save_mode ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn);
}

static INT_PTR CALLBACK local_vault_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    LocalVaultDialogState *st = (LocalVaultDialogState *)GetWindowLongPtrW(dialog, GWLP_USERDATA);
    switch (message) {
        case WM_INITDIALOG: {
            st = (LocalVaultDialogState *)lparam;
            SetWindowLongPtrW(dialog, GWLP_USERDATA, (LONG_PTR)st);
            st->app->local_dialog = dialog;
            SetWindowTextW(dialog, claviger_tr_w(st->create_mode ? CLAVIGER_STR_CREATE_LOCAL_VAULT : CLAVIGER_STR_OPEN_LOCAL_VAULT));
            int y = 16;
            HWND lbl_path = CreateWindowExW(0, L"STATIC", claviger_tr_w(CLAVIGER_STR_VAULT_FILE_LABEL),
                WS_CHILD | WS_VISIBLE, 16, y, 420, 20, dialog, NULL, NULL, NULL);
            SendMessageW(lbl_path, WM_SETFONT, (WPARAM)st->app->label_font, TRUE);
            y += 22;
            st->path_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 16, y, 326, 28, dialog, NULL, NULL, NULL);
            SendMessageW(st->path_edit, WM_SETFONT, (WPARAM)st->app->font, TRUE);
            HWND browse_v = CreateWindowExW(0, L"BUTTON", claviger_tr_w(CLAVIGER_STR_BROWSE),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 350, y, 90, 28, dialog, (HMENU)(INT_PTR)LOCAL_BROWSE_VAULT, NULL, NULL);
            SendMessageW(browse_v, WM_SETFONT, (WPARAM)st->app->font, TRUE);
            y += 38;

            HWND lbl_kf = CreateWindowExW(0, L"STATIC", claviger_tr_w(CLAVIGER_STR_KEYFILE_OPTIONAL_LABEL),
                WS_CHILD | WS_VISIBLE, 16, y, 420, 20, dialog, NULL, NULL, NULL);
            SendMessageW(lbl_kf, WM_SETFONT, (WPARAM)st->app->label_font, TRUE);
            y += 22;
            st->keyfile_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 16, y, 326, 28, dialog, NULL, NULL, NULL);
            SendMessageW(st->keyfile_edit, WM_SETFONT, (WPARAM)st->app->font, TRUE);
            HWND browse_k = CreateWindowExW(0, L"BUTTON", claviger_tr_w(CLAVIGER_STR_BROWSE),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 350, y, 90, 28, dialog, (HMENU)(INT_PTR)LOCAL_BROWSE_KEYFILE, NULL, NULL);
            SendMessageW(browse_k, WM_SETFONT, (WPARAM)st->app->font, TRUE);
            y += 38;

            HWND lbl_pw = CreateWindowExW(0, L"STATIC", claviger_tr_w(CLAVIGER_STR_PASSWORD_LABEL),
                WS_CHILD | WS_VISIBLE, 16, y, 420, 20, dialog, NULL, NULL, NULL);
            SendMessageW(lbl_pw, WM_SETFONT, (WPARAM)st->app->label_font, TRUE);
            y += 22;
            st->password_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, 16, y, 424, 28, dialog, NULL, NULL, NULL);
            SendMessageW(st->password_edit, WM_SETFONT, (WPARAM)st->app->font, TRUE);
            y += 38;

            if (st->create_mode) {
                HWND lbl_cf = CreateWindowExW(0, L"STATIC", claviger_tr_w(CLAVIGER_STR_CONFIRM_PASSWORD_LABEL),
                    WS_CHILD | WS_VISIBLE, 16, y, 420, 20, dialog, NULL, NULL, NULL);
                SendMessageW(lbl_cf, WM_SETFONT, (WPARAM)st->app->label_font, TRUE);
                y += 22;
                st->confirm_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, 16, y, 424, 28, dialog, NULL, NULL, NULL);
                SendMessageW(st->confirm_edit, WM_SETFONT, (WPARAM)st->app->font, TRUE);
                y += 38;
            }

            st->error_label = CreateWindowExW(0, L"STATIC", L"",
                WS_CHILD | WS_VISIBLE, 16, y, 424, 24, dialog, NULL, NULL, NULL);
            SendMessageW(st->error_label, WM_SETFONT, (WPARAM)st->app->label_font, TRUE);
            y += 30;

            HWND cancel_btn = CreateWindowExW(0, L"BUTTON", claviger_tr_w(CLAVIGER_STR_CANCEL),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 244, y, 92, 32, dialog, (HMENU)(INT_PTR)IDCANCEL, NULL, NULL);
            SendMessageW(cancel_btn, WM_SETFONT, (WPARAM)st->app->font, TRUE);
            HWND ok_btn = CreateWindowExW(0, L"BUTTON",
                claviger_tr_w(st->create_mode ? CLAVIGER_STR_CREATE : CLAVIGER_STR_OPEN_LOCAL_VAULT),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 344, y, 96, 32, dialog, (HMENU)(INT_PTR)IDOK, NULL, NULL);
            SendMessageW(ok_btn, WM_SETFONT, (WPARAM)st->app->font, TRUE);

            SetWindowPos(dialog, NULL, 0, 0, 476, y + 86, SWP_NOMOVE | SWP_NOZORDER);
            SetFocus(st->path_edit);
            return FALSE;
        }
        case WM_COMMAND:
            if (!st) break;
            switch (LOWORD(wparam)) {
                case LOCAL_BROWSE_VAULT: {
                    wchar_t chosen[MAX_PATH];
                    ZeroMemory(chosen, sizeof(chosen));
                    if (st->create_mode) wcsncpy(chosen, L"Personal.claviger", MAX_PATH - 1);
                    if (browse_local_path_w(dialog, st->create_mode, FALSE, chosen, MAX_PATH)) {
                        SetWindowTextW(st->path_edit, chosen);
                    }
                    return TRUE;
                }
                case LOCAL_BROWSE_KEYFILE: {
                    wchar_t chosen[MAX_PATH];
                    ZeroMemory(chosen, sizeof(chosen));
                    if (browse_local_path_w(dialog, FALSE, TRUE, chosen, MAX_PATH)) {
                        SetWindowTextW(st->keyfile_edit, chosen);
                    }
                    return TRUE;
                }
                case IDOK: {
                    char *path = utf8_from(st->path_edit);
                    char *kf = utf8_from(st->keyfile_edit);
                    char *pw = utf8_from(st->password_edit);
                    char *cf = st->create_mode ? utf8_from(st->confirm_edit) : NULL;
                    if (!path || !path[0]) {
                        SetWindowTextW(st->error_label, claviger_tr_w(CLAVIGER_STR_ERR_LOCAL_VAULT_PATH_REQUIRED));
                        shred(path); shred(kf); shred(pw); shred(cf);
                        return TRUE;
                    }
                    if (!pw || !pw[0]) {
                        SetWindowTextW(st->error_label, claviger_tr_w(CLAVIGER_STR_ERR_PASSWORD_REQUIRED));
                        shred(path); shred(kf); shred(pw); shred(cf);
                        return TRUE;
                    }
                    if (st->create_mode && (!cf || strcmp(pw, cf) != 0)) {
                        SetWindowTextW(st->error_label, claviger_tr_w(CLAVIGER_STR_ERR_PASSWORD_MISMATCH));
                        shred(path); shred(kf); shred(pw); shred(cf);
                        return TRUE;
                    }
                    shred(cf);
                    if (st->create_mode) {
                        size_t len = strlen(path);
                        const char *ext = ".claviger";
                        size_t ext_len = strlen(ext);
                        if (len < ext_len || _stricmp(path + len - ext_len, ext) != 0) {
                            char *with_ext = malloc(len + ext_len + 1);
                            if (with_ext) {
                                memcpy(with_ext, path, len);
                                memcpy(with_ext + len, ext, ext_len + 1);
                                shred(path);
                                path = with_ext;
                            }
                        }
                    }
                    st->out_path = path;
                    if (kf && kf[0]) {
                        st->out_keyfile = kf;
                    } else {
                        shred(kf);
                        st->out_keyfile = NULL;
                    }
                    st->out_password = pw;
                    SetWindowTextW(st->password_edit, L"");
                    if (st->confirm_edit) SetWindowTextW(st->confirm_edit, L"");
                    EndDialog(dialog, IDOK);
                    return TRUE;
                }
                case IDCANCEL:
                    if (st->password_edit) SetWindowTextW(st->password_edit, L"");
                    if (st->confirm_edit) SetWindowTextW(st->confirm_edit, L"");
                    EndDialog(dialog, IDCANCEL);
                    return TRUE;
            }
            break;
        case WM_CLOSE:
            if (st) {
                if (st->password_edit) SetWindowTextW(st->password_edit, L"");
                if (st->confirm_edit) SetWindowTextW(st->confirm_edit, L"");
            }
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static void begin_local_vault_dialog(App *app, BOOL create_mode) {
    if (app->pending || app->vault || app->local_dialog) return;
    struct {
        DLGTEMPLATE tmpl;
        WORD menu;
        WORD cls;
        WORD title;
    } mem_tmpl;
    ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
    mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    mem_tmpl.tmpl.cx = 240;
    mem_tmpl.tmpl.cy = create_mode ? 180 : 150;

    LocalVaultDialogState st;
    ZeroMemory(&st, sizeof(st));
    st.app = app;
    st.create_mode = create_mode;
    INT_PTR res = DialogBoxIndirectParamW(GetModuleHandleW(NULL), &mem_tmpl.tmpl,
                                          app->window, local_vault_dialog_proc, (LPARAM)&st);
    app->local_dialog = NULL;
    if (res != IDOK || !st.out_path || !st.out_password) {
        shred(st.out_path);
        shred(st.out_keyfile);
        shred(st.out_password);
        return;
    }
    Login *job = calloc(1, sizeof(*job));
    if (!job) {
        shred(st.out_path);
        shred(st.out_keyfile);
        shred(st.out_password);
        return;
    }
    job->local_mode = TRUE;
    job->local_create = create_mode;
    job->local_path = st.out_path;
    job->keyfile_path = st.out_keyfile;
    job->password = st.out_password;
    job->generation = app->generation;
    job->window = app->window;
    app->pending = TRUE;
    EnableWindow(app->submit, FALSE);
    EnableWindow(app->unlock, FALSE);
    EnableWindow(app->local_create, FALSE);
    EnableWindow(app->local_open, FALSE);
    SetWindowTextW(app->status, L"Opening vault…");
    HANDLE worker = CreateThread(NULL, 0, sign_in, job, 0, NULL);
    if (worker) CloseHandle(worker);
    else {
        free_login(job);
        app->pending = FALSE;
        EnableWindow(app->submit, TRUE);
        EnableWindow(app->unlock, TRUE);
        EnableWindow(app->local_create, TRUE);
        EnableWindow(app->local_open, TRUE);
        SetWindowTextW(app->status, failure(0));
    }
}

static int json_extract_int_field(const char *json, const char *key) {
    if (!json || !key) return 0;
    char pattern[64];
    int n = snprintf(pattern, sizeof(pattern), "\"%s\":", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return 0;
    const char *p = strstr(json, pattern);
    if (!p) return 0;
    p += (size_t)n;
    while (*p == ' ' || *p == '\t') ++p;
    return atoi(p);
}

static void json_extract_str_field(const char *json, const char *key, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    if (!json || !key) return;
    char pattern[64];
    int n = snprintf(pattern, sizeof(pattern), "\"%s\":\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return;
    const char *p = strstr(json, pattern);
    if (!p) return;
    p += (size_t)n;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_cap) {
        if (*p == '\\' && p[1]) ++p;
        out[i++] = *p++;
    }
    out[i] = '\0';
}

typedef struct {
    HWND window;
    unsigned generation;
    int status;
    int skip_duplicates;
    char *file_path;
    char *preview_json;
    char *summary_json;
    ClavigerDesktopVault *current;
    ClavigerDesktopVault *updated;
} ImportJob;

static void free_import_job(ImportJob *job) {
    if (!job) return;
    shred(job->file_path);
    if (job->preview_json) claviger_desktop_free(job->preview_json);
    if (job->summary_json) claviger_desktop_free(job->summary_json);
    if (job->current) claviger_desktop_close(job->current);
    if (job->updated) claviger_desktop_close(job->updated);
    free(job);
}

static DWORD WINAPI import_preview_worker(LPVOID input) {
    ImportJob *job = (ImportJob *)input;
    job->preview_json = claviger_desktop_import_preview(job->current, job->file_path, "auto", &job->status);
    if (!PostMessageW(job->window, WM_IMPORT_PREVIEW_READY, 0, (LPARAM)job)) {
        free_import_job(job);
    }
    return 0;
}

static DWORD WINAPI import_commit_worker(LPVOID input) {
    ImportJob *job = (ImportJob *)input;
    job->updated = claviger_desktop_import_commit(
        job->current,
        job->file_path,
        "auto",
        job->skip_duplicates,
        &job->summary_json,
        &job->status
    );
    if (!PostMessageW(job->window, WM_IMPORT_COMMIT_READY, 0, (LPARAM)job)) {
        free_import_job(job);
    }
    return 0;
}

typedef struct {
    App *app;
    const wchar_t *summary_text;
    HWND skip_checkbox;
    BOOL skip_duplicates;
} ImportPreviewDialogState;

static INT_PTR CALLBACK import_preview_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    ImportPreviewDialogState *st = (ImportPreviewDialogState *)GetWindowLongPtrW(dialog, GWLP_USERDATA);
    switch (message) {
        case WM_INITDIALOG: {
            st = (ImportPreviewDialogState *)lparam;
            SetWindowLongPtrW(dialog, GWLP_USERDATA, (LONG_PTR)st);
            st->app->import_dialog = dialog;
            SetWindowTextW(dialog, claviger_tr_w(CLAVIGER_STR_IMPORT_PREVIEW_TITLE));

            HWND summary = CreateWindowExW(0, L"STATIC", st->summary_text ? st->summary_text : L"",
                WS_CHILD | WS_VISIBLE, 16, 16, 420, 124, dialog, NULL, NULL, NULL);
            SendMessageW(summary, WM_SETFONT, (WPARAM)st->app->font, TRUE);

            st->skip_checkbox = CreateWindowExW(0, L"BUTTON", claviger_tr_w(CLAVIGER_STR_IMPORT_SKIP_DUPLICATES),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 16, 148, 420, 24,
                dialog, (HMENU)(INT_PTR)IMPORT_SKIP_DUP, NULL, NULL);
            SendMessageW(st->skip_checkbox, WM_SETFONT, (WPARAM)st->app->font, TRUE);
            SendMessageW(st->skip_checkbox, BM_SETCHECK, st->skip_duplicates ? BST_CHECKED : BST_UNCHECKED, 0);

            HWND privacy = CreateWindowExW(0, L"STATIC", claviger_tr_w(CLAVIGER_STR_IMPORT_PRIVACY_TITLE),
                WS_CHILD | WS_VISIBLE, 16, 180, 420, 24, dialog, NULL, NULL, NULL);
            SendMessageW(privacy, WM_SETFONT, (WPARAM)st->app->label_font, TRUE);

            HWND cancel_btn = CreateWindowExW(0, L"BUTTON", claviger_tr_w(CLAVIGER_STR_CANCEL),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 244, 214, 92, 32, dialog, (HMENU)(INT_PTR)IDCANCEL, NULL, NULL);
            SendMessageW(cancel_btn, WM_SETFONT, (WPARAM)st->app->font, TRUE);

            HWND ok_btn = CreateWindowExW(0, L"BUTTON", claviger_tr_w(CLAVIGER_STR_IMPORT_VAULT),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 344, 214, 96, 32, dialog, (HMENU)(INT_PTR)IDOK, NULL, NULL);
            SendMessageW(ok_btn, WM_SETFONT, (WPARAM)st->app->font, TRUE);

            SetWindowPos(dialog, NULL, 0, 0, 476, 296, SWP_NOMOVE | SWP_NOZORDER);
            SetFocus(ok_btn);
            return FALSE;
        }
        case WM_COMMAND:
            if (!st) break;
            if (LOWORD(wparam) == IDCANCEL) {
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            if (LOWORD(wparam) == IDOK) {
                st->skip_duplicates = SendMessageW(st->skip_checkbox, BM_GETCHECK, 0, 0) == BST_CHECKED;
                EndDialog(dialog, IDOK);
                return TRUE;
            }
            break;
        case WM_CLOSE:
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static void begin_import_vault(App *app) {
    if (!app->vault || app->pending || app->import_dialog || !claviger_desktop_can_import(app->vault)) return;
    wchar_t chosen[MAX_PATH];
    ZeroMemory(chosen, sizeof(chosen));
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = app->window;
    ofn.lpstrFile = chosen;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = L"Vault Exports (*.1pux;*.1pif;*.json;*.csv)\0*.1pux;*.1pif;*.json;*.csv\0All Files (*.*)\0*.*\0";
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return;

    char *path_utf8 = utf8_of(chosen);
    SecureZeroMemory(chosen, sizeof(chosen));
    if (!path_utf8) return;

    ImportJob *job = calloc(1, sizeof(*job));
    if (!job) {
        shred(path_utf8);
        return;
    }
    claviger_desktop_retain(app->vault);
    job->window = app->window;
    job->generation = app->generation;
    job->file_path = path_utf8;
    job->current = app->vault;
    app->pending = TRUE;
    visibility(app);
    SetWindowTextW(app->status, claviger_tr_w(CLAVIGER_STR_IMPORT_IN_PROGRESS));

    HANDLE worker = CreateThread(NULL, 0, import_preview_worker, job, 0, NULL);
    if (worker) {
        CloseHandle(worker);
    } else {
        free_import_job(job);
        app->pending = FALSE;
        visibility(app);
        SetWindowTextW(app->status, claviger_tr_w(CLAVIGER_STR_IMPORT_ERROR_UNSUPPORTED));
    }
}

static void finish_import_preview(App *app, ImportJob *job) {
    if (!job) return;
    if (job->generation != app->generation || !app->vault) {
        free_import_job(job);
        return;
    }
    app->pending = FALSE;
    visibility(app);
    if (job->status != 0 || !job->preview_json) {
        SetWindowTextW(app->status, claviger_tr_w(CLAVIGER_STR_IMPORT_ERROR_UNSUPPORTED));
        free_import_job(job);
        return;
    }

    char fmt_buf[64];
    json_extract_str_field(job->preview_json, "format", fmt_buf, sizeof(fmt_buf));
    int total = json_extract_int_field(job->preview_json, "total");
    int logins = json_extract_int_field(job->preview_json, "login");
    int notes = json_extract_int_field(job->preview_json, "note");
    int cards = json_extract_int_field(job->preview_json, "card");
    int identities = json_extract_int_field(job->preview_json, "identity");
    int ssh_keys = json_extract_int_field(job->preview_json, "sshKey");
    int folders = json_extract_int_field(job->preview_json, "folderCount");
    int duplicates = json_extract_int_field(job->preview_json, "duplicateCount");
    int skipped = json_extract_int_field(job->preview_json, "skippedCount");

    char summary_utf8[512];
    snprintf(
        summary_utf8,
        sizeof(summary_utf8),
        "Format: %s\r\nTotal: %d (Logins: %d, Notes: %d, Cards: %d, Identities: %d, SSH: %d)\r\nFolders: %d  |  Duplicates: %d  |  Skipped: %d",
        fmt_buf[0] ? fmt_buf : "auto",
        total, logins, notes, cards, identities, ssh_keys,
        folders, duplicates, skipped
    );
    wchar_t *summary_w = wide(summary_utf8);

    struct {
        DLGTEMPLATE tmpl;
        WORD menu;
        WORD cls;
        WORD title;
    } mem_tmpl;
    ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
    mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    mem_tmpl.tmpl.cx = 240;
    mem_tmpl.tmpl.cy = 150;

    ImportPreviewDialogState st;
    ZeroMemory(&st, sizeof(st));
    st.app = app;
    st.summary_text = summary_w ? summary_w : L"";
    st.skip_duplicates = TRUE;
    unsigned gen_before = app->generation;
    INT_PTR res = DialogBoxIndirectParamW(
        GetModuleHandleW(NULL),
        &mem_tmpl.tmpl,
        app->window,
        import_preview_dialog_proc,
        (LPARAM)&st
    );
    app->import_dialog = NULL;
    free(summary_w);

    if (res != IDOK || !app->vault || app->generation != gen_before || total <= 0) {
        SetWindowTextW(app->status, L"");
        free_import_job(job);
        return;
    }

    ImportJob *commit_job = calloc(1, sizeof(*commit_job));
    if (!commit_job) {
        free_import_job(job);
        return;
    }
    claviger_desktop_retain(app->vault);
    commit_job->window = app->window;
    commit_job->generation = app->generation;
    commit_job->file_path = job->file_path;
    job->file_path = NULL;
    commit_job->skip_duplicates = st.skip_duplicates ? 1 : 0;
    commit_job->current = app->vault;
    free_import_job(job);

    app->pending = TRUE;
    visibility(app);
    SetWindowTextW(app->status, claviger_tr_w(CLAVIGER_STR_IMPORT_IN_PROGRESS));
    HANDLE worker = CreateThread(NULL, 0, import_commit_worker, commit_job, 0, NULL);
    if (worker) {
        CloseHandle(worker);
    } else {
        free_import_job(commit_job);
        app->pending = FALSE;
        visibility(app);
        SetWindowTextW(app->status, claviger_tr_w(CLAVIGER_STR_IMPORT_ERROR_UNSUPPORTED));
    }
}

static void finish_import_commit(App *app, ImportJob *job) {
    if (!job) return;
    if (job->generation != app->generation || !app->vault) {
        free_import_job(job);
        return;
    }
    app->pending = FALSE;
    if (job->status == 0 && job->updated) {
        refresh_filters(app, job->updated);
        claviger_desktop_close(app->vault);
        app->vault = job->updated;
        job->updated = NULL;
        populate(app);
        details(app);
        visibility(app);
        if (job->summary_json) {
            int imported = json_extract_int_field(job->summary_json, "importedCount");
            int folders = json_extract_int_field(job->summary_json, "foldersAdded");
            int skipped = json_extract_int_field(job->summary_json, "duplicatesSkipped");
            char msg_utf8[256];
            snprintf(msg_utf8, sizeof(msg_utf8), claviger_tr(CLAVIGER_STR_IMPORT_DONE_FMT), imported, folders, skipped);
            wchar_t *msg_w = wide(msg_utf8);
            SetWindowTextW(app->status, msg_w ? msg_w : claviger_tr_w(CLAVIGER_STR_IMPORT_COMPLETE));
            free(msg_w);
        } else {
            SetWindowTextW(app->status, claviger_tr_w(CLAVIGER_STR_IMPORT_COMPLETE));
        }
    } else {
        visibility(app);
        SetWindowTextW(app->status, claviger_tr_w(CLAVIGER_STR_IMPORT_ERROR_UNSUPPORTED));
    }
    free_import_job(job);
}

typedef struct {
    HWND window;
    unsigned generation;
    int status;
    ClavigerDesktopVault *current, *updated;
    int folder_op; /* 1=create, 2=rename, 3=delete */
    size_t folder_index;
    char *folder_name;
    char *folder_proof;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    int action;
    BOOL empty_trash;
    size_t emptied_count;
    size_t item;
    char *proof, *edit_value;
    int edit_field;
    BOOL created, attachment_saved;
#endif
} SyncJob;

static void free_sync(SyncJob *job) {
    shred(job->folder_name);
    shred(job->folder_proof);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    shred(job->proof);
    shred(job->edit_value);
#endif
    claviger_desktop_close(job->current);
    claviger_desktop_close(job->updated);
    free(job);
}

static DWORD WINAPI sync_vault(LPVOID input) {
    SyncJob *job = input;
    if (job->folder_op == 1) {
        job->updated = claviger_desktop_folder_create(job->current, job->folder_name, job->folder_proof, &job->status);
        shred(job->folder_proof);
        shred(job->folder_name);
        job->folder_proof = NULL;
        job->folder_name = NULL;
    } else if (job->folder_op == 2) {
        job->updated = claviger_desktop_folder_rename(job->current, job->folder_index, job->folder_name, job->folder_proof, &job->status);
        shred(job->folder_proof);
        shred(job->folder_name);
        job->folder_proof = NULL;
        job->folder_name = NULL;
    } else if (job->folder_op == 3) {
        job->updated = claviger_desktop_folder_delete(job->current, job->folder_index, job->folder_proof, &job->status);
        shred(job->folder_proof);
        job->folder_proof = NULL;
    } else
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    if (job->empty_trash) {
        job->updated = claviger_desktop_empty_trash(job->current, job->proof, &job->emptied_count, &job->status);
        shred(job->proof);
        job->proof = NULL;
    } else if (job->edit_field) {
        job->updated = claviger_desktop_edit(job->current, job->item, job->edit_field, job->edit_value,
                                             job->proof, &job->status);
        shred(job->proof);
        shred(job->edit_value);
        job->proof = NULL;
        job->edit_value = NULL;
    } else if (job->action) {
        job->updated = claviger_desktop_change_lifecycle(job->current, job->item, job->action, job->proof, &job->status);
        shred(job->proof);
        job->proof = NULL;
    } else
#endif
    job->updated = claviger_desktop_sync(job->current, &job->status);
    if (!PostMessageW(job->window, WM_VAULT_SYNCED, 0, (LPARAM)job)) free_sync(job);
    return 0;
}

static void finish_sync(App *app, SyncJob *job) {
    if (job->generation != app->generation) {
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
        ++app->stale_syncs;
#endif
        free_sync(job);
        return;
    }
    app->pending = FALSE;
    EnableWindow(app->sync, TRUE);
    if (job->updated) {
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        app->writes_need_sync = FALSE;
#endif
        refresh_filters(app, job->updated);
        claviger_desktop_close(app->vault);
        app->vault = job->updated;
        job->updated = NULL;
        BOOL saved = TRUE;
        if (app->keep_cache) {
            char *server = utf8_from(app->server);
            char *email = utf8_from(app->email);
            saved = server && email && desktop_cache_save(server, email, app->vault);
            shred(server);
            shred(email);
        }
        populate(app);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        if (job->empty_trash) {
            wchar_t msg[128];
            swprintf(msg, ARRAYSIZE(msg), claviger_tr_w(CLAVIGER_STR_TRASH_EMPTIED_FMT), (int)job->emptied_count);
            SetWindowTextW(app->status, msg);
        } else if (job->attachment_saved)
            SetWindowTextW(app->status, saved ? L"Attachment change confirmed." :
                L"Attachment change confirmed. The offline snapshot could not be saved.");
        else if (job->created || job->edit_field)
            SetWindowTextW(app->status, saved ? L"Item saved." :
                L"Item saved. The offline snapshot could not be saved.");
        else if (job->action)
            SetWindowTextW(app->status, saved ? L"Item moved." :
                L"Item moved. The offline snapshot could not be saved.");
        else
#endif
            SetWindowTextW(app->status, saved ? L"Vault synced." :
                L"Vault synced, but the offline snapshot could not be saved.");
    } else if (job->status == 2) {
        lock(app);
        SetWindowTextW(app->status,
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
            job->attachment_saved ? L"Attachment change confirmed. Sign in again to refresh the vault." :
            job->created ? L"Item saved. Sign in again to refresh the vault." :
#endif
            L"The vault session ended. Sign in again.");
    }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    else if (job->action || job->edit_field) {
        const wchar_t *message = L"Could not change the item.";
        switch (job->status) {
            case 5: message = L"Enter the master password to confirm this change."; break;
            case 1: message = L"Enter a shorter title or note."; break;
            case LIFECYCLE_UNAVAILABLE:
                message = job->edit_field ? L"This item or server does not support editing." :
                                            L"This item or server does not support lifecycle changes.";
                break;
            case LIFECYCLE_CONFLICT: message = L"The item changed. Sync the vault before trying again."; break;
            case LIFECYCLE_UNCERTAIN: message = L"The result is uncertain. Sync the vault before trying again."; break;
            case LIFECYCLE_SYNC_NEEDED:
                message = job->edit_field ? L"Item saved. Sync the vault to refresh this view." :
                                            L"Item moved. Sync the vault to refresh this view.";
                break;
        }
        if (job->status >= LIFECYCLE_CONFLICT) app->writes_need_sync = TRUE;
        details(app);
        SetWindowTextW(app->status, message);
    }
#endif
    else {
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        details(app);
#endif
        SetWindowTextW(app->status,
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
            job->attachment_saved ? L"Attachment change confirmed. Sync the vault to refresh this view." :
            job->created ? L"Item saved. Sync the vault to refresh this view." :
#endif
            L"Sync failed. Showing the previous vault.");
    }
    free_sync(job);
}

static void start_sync(App *app, SyncJob *job, const wchar_t *message) {
    job->window = app->window;
    job->generation = app->generation;
    job->current = app->vault;
    claviger_desktop_retain(job->current);
    app->pending = TRUE;
    EnableWindow(app->sync, FALSE);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    EnableWindow(app->change_state, FALSE);
    EnableWindow(app->trash_item, FALSE);
    EnableWindow(app->attachment_add, FALSE);
    EnableWindow(app->attachment_remove, FALSE);
    EnableWindow(app->attachment_retry, FALSE);
    EnableWindow(app->attachment_discard, FALSE);
    edit_controls(app, claviger_desktop_editable(app->vault, selected(app)));
#endif
    SetWindowTextW(app->status, message);
    HANDLE worker = CreateThread(NULL, 0, sync_vault, job, 0, NULL);
    if (worker) CloseHandle(worker);
    else finish_sync(app, job);
}

static void begin_sync(App *app) {
    if (!app->vault || app->offline || app->pending || app->downloading || app->choosing) return;
    SyncJob *job = calloc(1, sizeof(*job));
    if (!job) return;
    start_sync(app, job, L"Syncing vault…");
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static BOOL edit_ready(App *app, size_t item) {
    return app->vault && !app->offline && !app->pending && !app->downloading &&
           !app->choosing && !app->writes_need_sync && claviger_desktop_editable(app->vault, item);
}

static void open_edit(App *app) {
    if (app->editing || !edit_ready(app, selected(app))) return;
    if (claviger_desktop_password_editable(app->vault, selected(app)))
        SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Password");
    for (size_t index = 0, count = claviger_desktop_folder_count(app->vault); index < count; ++index) {
        char *name = claviger_desktop_folder_name(app->vault, index);
        wchar_t *label = name ? wide(name) : NULL;
        if (label) {
            LRESULT row = SendMessageW(app->edit_folder, CB_ADDSTRING, 0, (LPARAM)label);
            if (row >= 0 && SendMessageW(app->edit_folder, CB_SETITEMDATA, row, (LPARAM)index) == CB_ERR)
                SendMessageW(app->edit_folder, CB_DELETESTRING, row, 0);
            SecureZeroMemory(label, wcslen(label) * sizeof(*label));
            free(label);
        }
        claviger_desktop_free(name);
    }
    app->editing = TRUE;
    edit_controls(app, TRUE);
    SetFocus(app->edit_kind);
}

static void cancel_edit(App *app) {
    if (app->pending) return;
    reset_edit(app);
    edit_controls(app, claviger_desktop_editable(app->vault, selected(app)));
    if (IsWindowEnabled(app->edit_button)) SetFocus(app->edit_button);
}

static char *edit_text(HWND input) {
    wchar_t value[8193] = {0};
    GetWindowTextW(input, value, ARRAYSIZE(value));
    // Win32 edit controls return CRLF. Store the same LF notes as the other clients.
    wchar_t *out = value;
    for (const wchar_t *in = value; *in; ++in) {
        if (*in == L'\r' && in[1] == L'\n') continue;
        *out++ = *in;
    }
    *out = L'\0';
    char *text = utf8_of(value);
    SecureZeroMemory(value, sizeof(value));
    return text;
}

static void save_edit(App *app) {
    size_t item = selected(app);
    if (!app->editing || !edit_ready(app, item)) return;
    LRESULT kind = SendMessageW(app->edit_kind, CB_GETCURSEL, 0, 0);
    if (kind < EDIT_RENAME || kind > EDIT_PASSWORD) return;
    const int fields[] = {
        ITEM_EDIT_NAME, ITEM_EDIT_NOTES, ITEM_EDIT_NOTES, ITEM_EDIT_FAVORITE,
        ITEM_EDIT_FAVORITE, ITEM_EDIT_FOLDER, ITEM_EDIT_FOLDER,
        ITEM_EDIT_USERNAME, ITEM_EDIT_WEBSITE, ITEM_EDIT_TOTP,
        ITEM_EDIT_CARD_NUMBER, ITEM_EDIT_CARD_CODE, ITEM_EDIT_ID_EMAIL, ITEM_EDIT_ID_PHONE,
        ITEM_EDIT_SSH_PUBLIC_KEY, ITEM_EDIT_SSH_PRIVATE_KEY,
        ITEM_EDIT_PASSWORD
    };
    char *value;
    if (kind == EDIT_PASSWORD) {
        if (!claviger_desktop_password_editable(app->vault, item)) return;
        value = edit_text(app->edit_password);
    } else if (kind == EDIT_MOVE_FOLDER) {
        LRESULT row = SendMessageW(app->edit_folder, CB_GETCURSEL, 0, 0);
        LRESULT index = row < 0 ? -1 : SendMessageW(app->edit_folder, CB_GETITEMDATA, row, 0);
        if (index < 0) {
            SetWindowTextW(app->status, SendMessageW(app->edit_folder, CB_GETCOUNT, 0, 0) > 0 ?
                           L"Choose a destination folder." : L"No destination folders are available.");
            SetFocus(app->edit_folder);
            return;
        }
        wchar_t number[32];
        swprintf(number, ARRAYSIZE(number), L"%zu", (size_t)index);
        value = utf8_of(number);
    } else if (kind == EDIT_RENAME || kind == EDIT_REPLACE_NOTES ||
               (kind >= EDIT_USERNAME && kind <= EDIT_SSH_PRIVATE_KEY)) {
        value = edit_text(app->edit_value);
    } else {
        const wchar_t *literal = kind == EDIT_FAVORITE ? L"true" :
                                 kind == EDIT_UNFAVORITE ? L"false" : L"";
        value = utf8_of(literal);
    }
    if (!value) return;
    if (kind == EDIT_PASSWORD && (!*value || strlen(value) > 4096)) {
        shred(value);
        SetWindowTextW(app->status, L"Enter a new password of at most 4096 UTF-8 bytes.");
        SetFocus(app->edit_password);
        return;
    }
    if ((kind == EDIT_RENAME && (!*value || strlen(value) > 256 || strpbrk(value, "\r\n"))) ||
        (kind == EDIT_REPLACE_NOTES && (!*value || strlen(value) > 8192))) {
        shred(value);
        SetWindowTextW(app->status, kind == EDIT_RENAME ? L"Enter a title on one line." :
            L"Enter replacement notes, or select Clear notes.");
        return;
    }
    char *proof = utf8_from(app->proof);
    SetWindowTextW(app->proof, L"");
    if (!proof || !*proof) {
        shred(proof);
        shred(value);
        SetWindowTextW(app->status, L"Enter the master password to confirm this change.");
        SetFocus(app->proof);
        return;
    }
    SyncJob *job = calloc(1, sizeof(*job));
    if (!job) {
        shred(value);
        shred(proof);
        return;
    }
    job->item = item;
    job->proof = proof;
    job->edit_value = value;
    job->edit_field = fields[kind];
    SetWindowTextW(app->edit_password, L"");
    start_sync(app, job, L"Saving item…");
}

static void begin_lifecycle(App *app, BOOL trash) {
    if (!app->vault || app->offline || app->pending || app->downloading || app->choosing || app->writes_need_sync) return;
    size_t item = selected(app);
    int state = claviger_desktop_lifecycle_state(app->vault, item);
    if (!state || (trash && state == VAULT_TRASHED) || !claviger_desktop_lifecycle_editable(app->vault, item)) return;
    char *proof = utf8_from(app->proof);
    SetWindowTextW(app->proof, L"");
    if (!proof || !*proof) {
        shred(proof);
        SetWindowTextW(app->status, L"Enter the master password to confirm this change.");
        SetFocus(app->proof);
        return;
    }
    SyncJob *job = calloc(1, sizeof(*job));
    if (!job) {
        shred(proof);
        return;
    }
    job->item = item;
    job->proof = proof;
    job->action = trash ? ITEM_TRASH : state == VAULT_TRASHED ? ITEM_RESTORE :
                  state == VAULT_ARCHIVED ? ITEM_UNARCHIVE : ITEM_ARCHIVE;
    start_sync(app, job, L"Moving item…");
}

static void begin_perm_delete(App *app) {
    if (!app->vault || app->offline || app->pending || app->downloading || app->choosing || app->writes_need_sync) return;
    size_t item = selected(app);
    int state = claviger_desktop_lifecycle_state(app->vault, item);
    if (state != VAULT_TRASHED || !claviger_desktop_lifecycle_editable(app->vault, item)) return;
    if (MessageBoxW(app->window, claviger_tr_w(CLAVIGER_STR_PERMANENT_DELETE_CONFIRM),
                    claviger_tr_w(CLAVIGER_STR_PERMANENT_DELETE), MB_YESNO | MB_ICONWARNING) != IDYES) return;
    char *proof = utf8_from(app->proof);
    SetWindowTextW(app->proof, L"");
    if (!proof || !*proof) {
        shred(proof);
        SetWindowTextW(app->status, L"Enter the master password to confirm this change.");
        SetFocus(app->proof);
        return;
    }
    SyncJob *job = calloc(1, sizeof(*job));
    if (!job) { shred(proof); return; }
    job->item = item;
    job->proof = proof;
    job->action = ITEM_PERMANENT_DELETE;
    start_sync(app, job, claviger_tr_w(CLAVIGER_STR_PERMANENT_DELETE));
}

static void begin_empty_trash(App *app) {
    if (!app->vault || app->offline || app->pending || app->downloading || app->choosing || app->writes_need_sync) return;
    if (MessageBoxW(app->window, claviger_tr_w(CLAVIGER_STR_EMPTY_TRASH_CONFIRM),
                    claviger_tr_w(CLAVIGER_STR_EMPTY_TRASH), MB_YESNO | MB_ICONWARNING) != IDYES) return;
    char *proof = utf8_from(app->proof);
    SetWindowTextW(app->proof, L"");
    if (!proof || !*proof) {
        shred(proof);
        SetWindowTextW(app->status, L"Enter the master password to confirm this change.");
        SetFocus(app->proof);
        return;
    }
    SyncJob *job = calloc(1, sizeof(*job));
    if (!job) { shred(proof); return; }
    job->proof = proof;
    job->empty_trash = TRUE;
    start_sync(app, job, claviger_tr_w(CLAVIGER_STR_EMPTY_TRASH));
}
#endif

typedef struct {
    App *app;
    HWND output, chk_passphrase, chk_upper, chk_lower, chk_digits, chk_symbols;
} GeneratorDialogState;

static void generator_refresh(GeneratorDialogState *st) {
    BOOL passphrase = SendMessageW(st->chk_passphrase, BM_GETCHECK, 0, 0) == BST_CHECKED;
    char *gen = passphrase
        ? claviger_desktop_generate_passphrase(5)
        : claviger_desktop_generate_password(
              20,
              SendMessageW(st->chk_upper, BM_GETCHECK, 0, 0) == BST_CHECKED,
              SendMessageW(st->chk_lower, BM_GETCHECK, 0, 0) == BST_CHECKED,
              SendMessageW(st->chk_digits, BM_GETCHECK, 0, 0) == BST_CHECKED,
              SendMessageW(st->chk_symbols, BM_GETCHECK, 0, 0) == BST_CHECKED);
    if (gen) set_utf8(st->output, gen);
}

static INT_PTR CALLBACK generator_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    GeneratorDialogState *st = (GeneratorDialogState *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG: {
            st = (GeneratorDialogState *)lparam;
            SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)st);
            SetWindowTextW(dialog, claviger_tr_w(CLAVIGER_STR_GENERATOR_TITLE));
            st->output = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_READONLY | ES_AUTOHSCROLL,
                16, 16, 360, 28, dialog, NULL, NULL, NULL);
            st->chk_passphrase = CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_GENERATOR_PASSPHRASE),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 16, 54, 170, 22, dialog, (HMENU)301, NULL, NULL);
            st->chk_upper = CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_GENERATOR_UPPERCASE),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 16, 82, 170, 22, dialog, (HMENU)302, NULL, NULL);
            st->chk_lower = CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_GENERATOR_LOWERCASE),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 200, 82, 170, 22, dialog, (HMENU)303, NULL, NULL);
            st->chk_digits = CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_GENERATOR_DIGITS),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 16, 108, 170, 22, dialog, (HMENU)304, NULL, NULL);
            st->chk_symbols = CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_GENERATOR_SYMBOLS),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 200, 108, 170, 22, dialog, (HMENU)305, NULL, NULL);
            SendMessageW(st->chk_upper, BM_SETCHECK, BST_CHECKED, 0);
            SendMessageW(st->chk_lower, BM_SETCHECK, BST_CHECKED, 0);
            SendMessageW(st->chk_digits, BM_SETCHECK, BST_CHECKED, 0);
            SendMessageW(st->chk_symbols, BM_SETCHECK, BST_CHECKED, 0);
            CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_GENERATOR_REGENERATE),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 16, 144, 114, 30, dialog, (HMENU)306, NULL, NULL);
            CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_GENERATOR_COPY),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 138, 144, 114, 30, dialog, (HMENU)IDOK, NULL, NULL);
            CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_CANCEL),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 260, 144, 116, 30, dialog, (HMENU)IDCANCEL, NULL, NULL);
            generator_refresh(st);
            return TRUE;
        }
        case WM_COMMAND:
            if (!st) break;
            switch (LOWORD(wparam)) {
                case 301: case 302: case 303: case 304: case 305: case 306:
                    generator_refresh(st);
                    return TRUE;
                case IDOK: {
                    wchar_t buf[512];
                    GetWindowTextW(st->output, buf, ARRAYSIZE(buf));
                    if (buf[0] && OpenClipboard(st->app->window)) {
                        size_t bytes = (wcslen(buf) + 1) * sizeof(wchar_t);
                        HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                        if (mem) {
                            void *dst = GlobalLock(mem);
                            if (dst) { memcpy(dst, buf, bytes); GlobalUnlock(mem); }
                            EmptyClipboard();
                            SetClipboardData(CF_UNICODETEXT, mem);
                        }
                        CloseClipboard();
                        shred_wide(st->app->clipboard_secret);
                        st->app->clipboard_secret = _wcsdup(buf);
                        SetTimer(st->app->window, TIMER_CLIPBOARD_CLEAR, 30000, NULL);
                        SetWindowTextW(st->app->status, claviger_tr_w(CLAVIGER_STR_GENERATOR_COPY));
                    }
                    SecureZeroMemory(buf, sizeof(buf));
                    EndDialog(dialog, IDOK);
                    return TRUE;
                }
                case IDCANCEL:
                    EndDialog(dialog, IDCANCEL);
                    return TRUE;
            }
            break;
        case WM_CLOSE:
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static void show_generator(App *app) {
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_route_active) {
        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_GENERATOR, .variant = app->fixture_variant};
        apply_fixture_route(app, &req);
        return;
    }
#endif
    if (!app->vault || app->smoke) return;
    struct { DLGTEMPLATE tmpl; WORD menu, cls, title; } mem_tmpl;
    ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
    mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    mem_tmpl.tmpl.cx = 210;
    mem_tmpl.tmpl.cy = 105;
    GeneratorDialogState st = {.app = app};
    DialogBoxIndirectParamW(GetModuleHandleW(NULL), &mem_tmpl.tmpl, app->window, generator_dialog_proc, (LPARAM)&st);
}

static void begin_export_vault(App *app) {
    if (!app->vault || app->pending || app->smoke) return;
    char *proof = utf8_from(app->proof);
    SetWindowTextW(app->proof, L"");
    if (!proof || !*proof) {
        shred(proof);
        SetWindowTextW(app->status, L"Enter the master password to confirm this change.");
        SetFocus(app->proof);
        return;
    }
    int choice = MessageBoxW(app->window,
        L"Yes = Encrypted (.claviger)\r\nNo = Decrypted JSON (.json)\r\nCancel = Abort",
        claviger_tr_w(CLAVIGER_STR_EXPORT_VAULT), MB_YESNOCANCEL | MB_ICONQUESTION);
    if (choice == IDCANCEL) { shred(proof); return; }
    int fmt = (choice == IDYES) ? VAULT_EXPORT_ENCRYPTED : VAULT_EXPORT_JSON;
    wchar_t path_w[MAX_PATH] = {0};
    OPENFILENAMEW ofn = {0};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = app->window;
    ofn.lpstrFile = path_w;
    ofn.nMaxFile = ARRAYSIZE(path_w);
    ofn.lpstrFilter = fmt == VAULT_EXPORT_ENCRYPTED
        ? L"Claviger Vault (*.claviger)\0*.claviger\0All Files (*.*)\0*.*\0"
        : L"JSON Files (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrDefExt = fmt == VAULT_EXPORT_ENCRYPTED ? L"claviger" : L"json";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) { shred(proof); return; }
    char *dest = utf8_of(path_w);
    int st = dest ? claviger_desktop_export_vault(app->vault, fmt, dest, proof) : 1;
    shred(dest);
    shred(proof);
    SetWindowTextW(app->status, st == 0 ? claviger_tr_w(CLAVIGER_STR_EXPORT_SUCCESS) : claviger_tr_w(CLAVIGER_STR_EXPORT_FAILED));
}

typedef struct {
    const wchar_t *title;
    wchar_t name[256];
    HWND input;
} FolderPromptState;

static INT_PTR CALLBACK folder_prompt_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    FolderPromptState *st = (FolderPromptState *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            st = (FolderPromptState *)lparam;
            SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)st);
            SetWindowTextW(dialog, st->title);
            CreateWindowW(L"STATIC", claviger_tr_w(CLAVIGER_STR_FOLDER_NAME_LABEL), WS_CHILD | WS_VISIBLE,
                14, 14, 240, 20, dialog, NULL, NULL, NULL);
            st->input = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->name,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 38, 280, 26, dialog, NULL, NULL, NULL);
            CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_SAVE),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 130, 74, 78, 28, dialog, (HMENU)IDOK, NULL, NULL);
            CreateWindowW(L"BUTTON", claviger_tr_w(CLAVIGER_STR_CANCEL),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 216, 74, 78, 28, dialog, (HMENU)IDCANCEL, NULL, NULL);
            SetFocus(st->input);
            return FALSE;
        case WM_COMMAND:
            if (!st) break;
            if (LOWORD(wparam) == IDOK) {
                GetWindowTextW(st->input, st->name, ARRAYSIZE(st->name));
                EndDialog(dialog, IDOK);
                return TRUE;
            }
            if (LOWORD(wparam) == IDCANCEL) { EndDialog(dialog, IDCANCEL); return TRUE; }
            break;
        case WM_CLOSE:
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static void show_folder_menu(App *app) {
    if (!app->vault || app->offline || app->pending || app->smoke) return;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, FOLDER_CMD_NEW, claviger_tr_w(CLAVIGER_STR_NEW_FOLDER));
    LRESULT cur = SendMessageW(app->filter, CB_GETCURSEL, 0, 0);
    BOOL has_folder = cur >= VAULT_FILTER_FOLDER;
    AppendMenuW(menu, MF_STRING | (has_folder ? 0 : MF_GRAYED), FOLDER_CMD_RENAME, claviger_tr_w(CLAVIGER_STR_RENAME_FOLDER));
    AppendMenuW(menu, MF_STRING | (has_folder ? 0 : MF_GRAYED), FOLDER_CMD_DELETE, claviger_tr_w(CLAVIGER_STR_DELETE_FOLDER));
    RECT rc;
    GetWindowRect(app->folder_btn, &rc);
    TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_TOPALIGN, rc.left, rc.bottom, 0, app->window, NULL);
    DestroyMenu(menu);
}

static void begin_folder_op(App *app, int op) {
    if (!app->vault || app->offline || app->pending) return;
    LRESULT cur = SendMessageW(app->filter, CB_GETCURSEL, 0, 0);
    size_t folder_idx = 0;
    if (op == 2 || op == 3) {
        if (cur < VAULT_FILTER_FOLDER) return;
        LRESULT data = SendMessageW(app->filter, CB_GETITEMDATA, cur, 0);
        if (data < 0) return;
        folder_idx = (size_t)data;
    }
    char *name_utf8 = NULL;
    if (op == 1 || op == 2) {
        struct { DLGTEMPLATE tmpl; WORD menu, cls, title; } mem_tmpl;
        ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
        mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
        mem_tmpl.tmpl.cx = 165;
        mem_tmpl.tmpl.cy = 65;
        FolderPromptState st;
        ZeroMemory(&st, sizeof(st));
        st.title = op == 1 ? claviger_tr_w(CLAVIGER_STR_NEW_FOLDER) : claviger_tr_w(CLAVIGER_STR_RENAME_FOLDER);
        if (op == 2) {
            char *existing = claviger_desktop_folder_name(app->vault, folder_idx);
            wchar_t *ew = existing ? wide(existing) : NULL;
            claviger_desktop_free(existing);
            if (ew) { wcsncpy(st.name, ew, ARRAYSIZE(st.name) - 1); free(ew); }
        }
        if (DialogBoxIndirectParamW(GetModuleHandleW(NULL), &mem_tmpl.tmpl, app->window, folder_prompt_proc, (LPARAM)&st) != IDOK) return;
        if (!st.name[0]) return;
        name_utf8 = utf8_of(st.name);
        if (!name_utf8) return;
    } else if (op == 3) {
        if (MessageBoxW(app->window, claviger_tr_w(CLAVIGER_STR_DELETE_FOLDER_CONFIRM),
                        claviger_tr_w(CLAVIGER_STR_DELETE_FOLDER), MB_YESNO | MB_ICONWARNING) != IDYES) return;
    }
    char *proof = utf8_from(app->proof);
    SetWindowTextW(app->proof, L"");
    if (!proof || !*proof) {
        shred(proof);
        shred(name_utf8);
        SetWindowTextW(app->status, L"Enter the master password to confirm this change.");
        SetFocus(app->proof);
        return;
    }
    SyncJob *job = calloc(1, sizeof(*job));
    if (!job) { shred(proof); shred(name_utf8); return; }
    job->folder_op = op;
    job->folder_index = folder_idx;
    job->folder_name = name_utf8;
    job->folder_proof = proof;
    start_sync(app, job, claviger_tr_w(CLAVIGER_STR_FOLDERS));
}

static void forget_offline(App *app) {
    if (app->pending || app->vault) return;
    char *server = utf8_from(app->server);
    char *email = utf8_from(app->email);
    int forgotten = desktop_cache_forget(server, email);
    shred(server);
    shred(email);
    SendMessageW(app->remember, BM_SETCHECK, BST_UNCHECKED, 0);
    SetWindowTextW(app->password, L"");
    SetWindowTextW(app->otp, L"");
    SetWindowTextW(app->status, forgotten ? L"Offline vault removed." : L"Could not remove the offline vault. Check the server and email.");
}

static void clear_clipboard_if_matching(App *app) {
    KillTimer(app->window, TIMER_CLIPBOARD_CLEAR);
    if (!app->clipboard_secret) return;
    if (OpenClipboard(app->window)) {
        HANDLE handle = GetClipboardData(CF_UNICODETEXT);
        const wchar_t *current = handle ? (const wchar_t *)GlobalLock(handle) : NULL;
        if (current && wcscmp(current, app->clipboard_secret) == 0) {
            GlobalUnlock(handle);
            EmptyClipboard();
        } else if (current) {
            GlobalUnlock(handle);
        }
        CloseClipboard();
    }
    shred_wide(app->clipboard_secret);
    app->clipboard_secret = NULL;
}

static BOOL copy_secret_to_clipboard(App *app, const char *utf8_value, const wchar_t *status_message) {
    wchar_t *text = wide(utf8_value);
    if (!text) return FALSE;
    size_t count = wcslen(text) + 1;
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, count * sizeof(wchar_t));
    if (!memory) {
        shred_wide(text);
        return FALSE;
    }
    wchar_t *dest = (wchar_t *)GlobalLock(memory);
    if (!dest) {
        GlobalFree(memory);
        shred_wide(text);
        return FALSE;
    }
    memcpy(dest, text, count * sizeof(wchar_t));
    GlobalUnlock(memory);
    if (!OpenClipboard(app->window)) {
        GlobalFree(memory);
        shred_wide(text);
        return FALSE;
    }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, memory)) {
        CloseClipboard();
        GlobalFree(memory);
        shred_wide(text);
        return FALSE;
    }
    /* Exclude copied secrets from Windows Clipboard History and Cloud Clipboard sync. */
    {
        static const wchar_t *kExcludeFormats[2] = {
            L"ExcludeClipboardContentFromMonitorProcessing",
            L"CanIncludeInClipboardHistory"
        };
        for (int i = 0; i < 2; i++) {
            UINT fmt = RegisterClipboardFormatW(kExcludeFormats[i]);
            if (fmt != 0) {
                HGLOBAL flag = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
                if (flag) {
                    DWORD *val = (DWORD *)GlobalLock(flag);
                    if (val) {
                        *val = 0;
                        GlobalUnlock(flag);
                        if (!SetClipboardData(fmt, flag)) {
                            GlobalFree(flag);
                        }
                    } else {
                        GlobalFree(flag);
                    }
                }
            }
        }
    }
    CloseClipboard();
    KillTimer(app->window, TIMER_CLIPBOARD_CLEAR);
    shred_wide(app->clipboard_secret);
    app->clipboard_secret = text;
    SetTimer(app->window, TIMER_CLIPBOARD_CLEAR, 30000, NULL);
    SetWindowTextW(app->status, status_message);
    return TRUE;
}

static wchar_t *capture_clipboard_text(HWND owner) {
    if (!OpenClipboard(owner)) return NULL;
    wchar_t *copy = NULL;
    HANDLE handle = GetClipboardData(CF_UNICODETEXT);
    if (handle) {
        const wchar_t *current = (const wchar_t *)GlobalLock(handle);
        if (current) {
            size_t len = wcslen(current);
            copy = (wchar_t *)malloc((len + 1) * sizeof(wchar_t));
            if (copy) memcpy(copy, current, (len + 1) * sizeof(wchar_t));
            GlobalUnlock(handle);
        }
    }
    CloseClipboard();
    return copy;
}

static void restore_clipboard_if_matching(App *app) {
    KillTimer(app->window, TIMER_CLIPBOARD_RESTORE);
    if (!app->clipboard_secret || !app->clipboard_prior) {
        shred_wide(app->clipboard_prior);
        app->clipboard_prior = NULL;
        return;
    }
    if (OpenClipboard(app->window)) {
        HANDLE handle = GetClipboardData(CF_UNICODETEXT);
        const wchar_t *current = handle ? (const wchar_t *)GlobalLock(handle) : NULL;
        BOOL matches = current && wcscmp(current, app->clipboard_secret) == 0;
        if (current) GlobalUnlock(handle);
        if (matches) {
            size_t count = wcslen(app->clipboard_prior) + 1;
            HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, count * sizeof(wchar_t));
            if (memory) {
                wchar_t *dest = (wchar_t *)GlobalLock(memory);
                if (dest) {
                    memcpy(dest, app->clipboard_prior, count * sizeof(wchar_t));
                    GlobalUnlock(memory);
                    EmptyClipboard();
                    if (!SetClipboardData(CF_UNICODETEXT, memory)) GlobalFree(memory);
                } else {
                    GlobalFree(memory);
                }
            }
            KillTimer(app->window, TIMER_CLIPBOARD_CLEAR);
            shred_wide(app->clipboard_secret);
            app->clipboard_secret = NULL;
        }
        CloseClipboard();
    }
    shred_wide(app->clipboard_prior);
    app->clipboard_prior = NULL;
}

static void send_ctrl_v_paste(void) {
    INPUT inputs[4];
    memset(inputs, 0, sizeof(inputs));
    inputs[0].type = INPUT_KEYBOARD;
    inputs[0].ki.wVk = VK_CONTROL;
    inputs[1].type = INPUT_KEYBOARD;
    inputs[1].ki.wVk = 'V';
    inputs[2].type = INPUT_KEYBOARD;
    inputs[2].ki.wVk = 'V';
    inputs[2].ki.dwFlags = KEYEVENTF_KEYUP;
    inputs[3].type = INPUT_KEYBOARD;
    inputs[3].ki.wVk = VK_CONTROL;
    inputs[3].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(4, inputs, sizeof(INPUT));
}

static BOOL transient_paste_secret(App *app, const char *utf8_value) {
    if (!app || !utf8_value || !*utf8_value) return FALSE;
    shred_wide(app->clipboard_prior);
    app->clipboard_prior = capture_clipboard_text(app->window);
    if (!copy_secret_to_clipboard(app, utf8_value, L"Pasted via Quick Access (clipboard restores & clears automatically).")) {
        shred_wide(app->clipboard_prior);
        app->clipboard_prior = NULL;
        return FALSE;
    }
    HWND target = app->qa_prev_foreground;
    hide_quick_access(app);
    if (target && target != app->window && target != app->qa_window && IsWindow(target)) {
        SetForegroundWindow(target);
        Sleep(40);
        send_ctrl_v_paste();
        if (app->clipboard_prior) {
            SetTimer(app->window, TIMER_CLIPBOARD_RESTORE, 900, NULL);
        }
    } else {
        shred_wide(app->clipboard_prior);
        app->clipboard_prior = NULL;
    }
    return TRUE;
}

static void qa_populate_list(App *app) {
    if (!app || !app->qa_list) return;
    SendMessageW(app->qa_list, LB_RESETCONTENT, 0, 0);
    if (!app->vault) {
        claviger_qa_reset(&app->qa);
        return;
    }
    char *query = app->qa_search ? utf8_from(app->qa_search) : NULL;
    claviger_qa_populate(&app->qa, app->vault, query ? query : "");
    shred(query);
    for (size_t i = 0; i < app->qa.count; ++i) {
        char *title_utf8 = claviger_desktop_title(app->vault, app->qa.items[i]);
        wchar_t *title_w = wide(title_utf8 ? title_utf8 : "(Untitled)");
        claviger_desktop_free(title_utf8);
        wchar_t line[280];
        swprintf(line, ARRAYSIZE(line), L"%zu.  %ls", i + 1, title_w ? title_w : L"(Untitled)");
        shred_wide(title_w);
        SendMessageW(app->qa_list, LB_ADDSTRING, 0, (LPARAM)line);
    }
    if (app->qa.count > 0) {
        SendMessageW(app->qa_list, LB_SETCURSEL, (WPARAM)app->qa.selected, 0);
    }
}

static void qa_perform_action(App *app, int action) {
    if (!app || !app->vault) return;
    size_t item = claviger_qa_selected_item(&app->qa);
    if (item == SIZE_MAX) return;
    app->activity = GetTickCount64();

    char *secret = NULL;
    const wchar_t *msg = L"Copied to clipboard (clears in 30s).";
    if (action == CLAVIGER_QA_ACTION_TOTP) {
        char *code = claviger_desktop_code(app->vault, item, NULL);
        if (code && *code) {
            secret = _strdup(code);
        }
        claviger_desktop_free(code);
        msg = L"Verification code copied via Quick Access (clears in 30s).";
    } else {
        char *detail = claviger_desktop_detail_layout(app->vault, item, NULL);
        if (detail) {
            secret = claviger_qa_extract_field(
                detail,
                action == CLAVIGER_QA_ACTION_USER ? "Username" : "Password"
            );
            claviger_desktop_free(detail);
        }
        msg = action == CLAVIGER_QA_ACTION_USER
            ? L"Username copied via Quick Access (clears in 30s)."
            : L"Password copied via Quick Access (clears in 30s).";
    }

    if (!secret || !*secret) {
        shred(secret);
        SetWindowTextW(app->qa_hint, L"Field unavailable (or protected by master password reprompt).");
        return;
    }

    if (action == CLAVIGER_QA_ACTION_PASTE_PASSWORD) {
        transient_paste_secret(app, secret);
    } else {
        copy_secret_to_clipboard(app, secret, msg);
        hide_quick_access(app);
    }
    shred(secret);
}

static void hide_quick_access(App *app) {
    if (!app || !app->qa_window) return;
    ShowWindow(app->qa_window, SW_HIDE);
    if (app->qa_search) SetWindowTextW(app->qa_search, L"");
    if (app->qa_list) SendMessageW(app->qa_list, LB_RESETCONTENT, 0, 0);
    claviger_qa_reset(&app->qa);
    app->qa_prev_foreground = NULL;
}

static BOOL qa_handle_key(App *app, WPARAM vk) {
    if (!app || !app->qa_window || !IsWindowVisible(app->qa_window)) return FALSE;
    BOOL ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    BOOL shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
    BOOL alt = (GetKeyState(VK_MENU) & 0x8000) != 0;

    if (vk == VK_ESCAPE) {
        hide_quick_access(app);
        return TRUE;
    }
    if (vk == VK_UP) {
        claviger_qa_move(&app->qa, -1);
        if (app->qa.count > 0) SendMessageW(app->qa_list, LB_SETCURSEL, (WPARAM)app->qa.selected, 0);
        return TRUE;
    }
    if (vk == VK_DOWN) {
        claviger_qa_move(&app->qa, 1);
        if (app->qa.count > 0) SendMessageW(app->qa_list, LB_SETCURSEL, (WPARAM)app->qa.selected, 0);
        return TRUE;
    }
    if (vk == VK_RETURN) {
        qa_perform_action(app, CLAVIGER_QA_ACTION_PASTE_PASSWORD);
        return TRUE;
    }
    if (ctrl && vk == 'C') {
        if (alt) qa_perform_action(app, CLAVIGER_QA_ACTION_TOTP);
        else if (shift) qa_perform_action(app, CLAVIGER_QA_ACTION_PASSWORD);
        else qa_perform_action(app, CLAVIGER_QA_ACTION_USER);
        return TRUE;
    }
    if ((ctrl || alt) && vk >= '1' && vk <= '9') {
        int digit = (int)(vk - '0');
        if (claviger_qa_pick_digit(&app->qa, digit) != SIZE_MAX) {
            SendMessageW(app->qa_list, LB_SETCURSEL, (WPARAM)app->qa.selected, 0);
            qa_perform_action(app, CLAVIGER_QA_ACTION_PASTE_PASSWORD);
            return TRUE;
        }
    }
    return FALSE;
}

static LRESULT CALLBACK qa_window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    App *app = (App *)GetWindowLongPtrW(window, GWLP_USERDATA);
    switch (message) {
        case WM_CREATE: {
            CREATESTRUCTW *created = (CREATESTRUCTW *)lparam;
            app = (App *)created->lpCreateParams;
            SetWindowLongPtrW(window, GWLP_USERDATA, (LONG_PTR)app);
            app->qa_window = window;
            app->qa_search = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                             16, 16, 488, 30, window, (HMENU)(INT_PTR)QA_SEARCH,
                                             created->hInstance, NULL);
            app->qa_list = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
                                           WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY,
                                           16, 56, 488, 224, window, (HMENU)(INT_PTR)QA_LIST,
                                           created->hInstance, NULL);
            HWND b_user = CreateWindowW(L"BUTTON", L"Copy User (Ctrl+C)", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                        16, 290, 128, 28, window, (HMENU)(INT_PTR)QA_COPY_USER, created->hInstance, NULL);
            HWND b_pass = CreateWindowW(L"BUTTON", L"Copy Pass (Ctrl+Shift+C)", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                        150, 290, 150, 28, window, (HMENU)(INT_PTR)QA_COPY_PASS, created->hInstance, NULL);
            HWND b_totp = CreateWindowW(L"BUTTON", L"TOTP (Ctrl+Alt+C)", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                        306, 290, 114, 28, window, (HMENU)(INT_PTR)QA_COPY_TOTP, created->hInstance, NULL);
            HWND b_paste = CreateWindowW(L"BUTTON", L"Paste (Enter)", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                         426, 290, 78, 28, window, (HMENU)(INT_PTR)QA_PASTE, created->hInstance, NULL);
            app->qa_hint = CreateWindowW(L"STATIC", L"Esc close  ·  Up/Down select  ·  Ctrl+1..9 instant paste",
                                         WS_CHILD | WS_VISIBLE,
                                         16, 326, 488, 20, window, NULL, created->hInstance, NULL);
            HWND ctrls[] = {app->qa_search, app->qa_list, b_user, b_pass, b_totp, b_paste, app->qa_hint};
            for (size_t i = 0; i < ARRAYSIZE(ctrls); ++i) {
                if (ctrls[i] && app->font) SendMessageW(ctrls[i], WM_SETFONT, (WPARAM)app->font, TRUE);
            }
            cue(app->qa_search, L"Quick Access — search Claviger vault");
            return 0;
        }
        case WM_COMMAND:
            if (!app) break;
            switch (LOWORD(wparam)) {
                case QA_SEARCH:
                    if (HIWORD(wparam) == EN_CHANGE) qa_populate_list(app);
                    return 0;
                case QA_LIST:
                    if (HIWORD(wparam) == LBN_SELCHANGE) {
                        LRESULT sel = SendMessageW(app->qa_list, LB_GETCURSEL, 0, 0);
                        if (sel >= 0 && (size_t)sel < app->qa.count) app->qa.selected = (size_t)sel;
                    } else if (HIWORD(wparam) == LBN_DBLCLK) {
                        qa_perform_action(app, CLAVIGER_QA_ACTION_PASTE_PASSWORD);
                    }
                    return 0;
                case QA_COPY_USER: qa_perform_action(app, CLAVIGER_QA_ACTION_USER); return 0;
                case QA_COPY_PASS: qa_perform_action(app, CLAVIGER_QA_ACTION_PASSWORD); return 0;
                case QA_COPY_TOTP: qa_perform_action(app, CLAVIGER_QA_ACTION_TOTP); return 0;
                case QA_PASTE: qa_perform_action(app, CLAVIGER_QA_ACTION_PASTE_PASSWORD); return 0;
            }
            break;
        case WM_KEYDOWN:
            if (qa_handle_key(app, wparam)) return 0;
            break;
        case WM_ACTIVATE:
            if (LOWORD(wparam) == WA_INACTIVE && app) hide_quick_access(app);
            return 0;
        case WM_CLOSE:
            if (app) hide_quick_access(app);
            return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static void show_quick_access(App *app) {
    if (!app) return;
    if (!app->vault) {
        ShowWindow(app->window, SW_RESTORE);
        SetForegroundWindow(app->window);
        if (app->password) SetFocus(app->password);
        SetWindowTextW(app->status, L"Unlock Claviger to use Quick Access (Ctrl+\\).");
        return;
    }
    if (app->qa_window && IsWindowVisible(app->qa_window)) {
        hide_quick_access(app);
        return;
    }
    app->qa_prev_foreground = GetForegroundWindow();
    if (!app->qa_window) {
        HINSTANCE inst = (HINSTANCE)GetWindowLongPtrW(app->window, GWLP_HINSTANCE);
        int width = 520;
        int height = 356;
        int x = (GetSystemMetrics(SM_CXSCREEN) - width) / 2;
        int y = GetSystemMetrics(SM_CYSCREEN) / 5;
        CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"ClavigerQuickAccessWindow", L"Claviger Quick Access",
                        WS_POPUP | WS_BORDER, x, y, width, height, app->window, NULL, inst, app);
    }
    if (!app->qa_window) return;
    SetWindowTextW(app->qa_search, L"");
    SetWindowTextW(app->qa_hint, L"Esc close  ·  Up/Down select  ·  Ctrl+1..9 instant paste");
    qa_populate_list(app);
    ShowWindow(app->qa_window, SW_SHOW);
    SetForegroundWindow(app->qa_window);
    SetFocus(app->qa_search);
}

static char *extract_password_field(const char *description) {
    if (!description) return NULL;
    const char *cursor = description;
    while (*cursor) {
        const char *line_end = strchr(cursor, '\n');
        size_t line_len = line_end ? (size_t)(line_end - cursor) : strlen(cursor);
        if (line_len > 0 && cursor[line_len - 1] == '\r') --line_len;
        const char *prefix = "Password: ";
        size_t prefix_len = 10;
        if (line_len > prefix_len && _strnicmp(cursor, prefix, prefix_len) == 0) {
            const char *val = cursor + prefix_len;
            size_t val_len = line_len - prefix_len;
            if (val_len == 6 && _strnicmp(val, "Hidden", 6) == 0) return NULL;
            char *out = malloc(val_len + 1);
            if (!out) return NULL;
            memcpy(out, val, val_len);
            out[val_len] = '\0';
            return out;
        }
        if (!line_end) break;
        cursor = line_end + 1;
    }
    return NULL;
}

static void copy_secret(App *app, BOOL verification_code) {
    size_t row = selected(app);
    if (row == SIZE_MAX || !app->vault) return;
    char *password = utf8_from(app->proof);
    char *value = password ? (verification_code ?
        claviger_desktop_code(app->vault, row, password) :
        claviger_desktop_detail_layout(app->vault, row, password)) : NULL;
    shred(password);
    SetWindowTextW(app->proof, L"");
    if (!value) {
        SetWindowTextW(app->status, L"The value is unavailable or the master password did not match.");
        return;
    }
    char *secret = verification_code ? _strdup(value) : extract_password_field(value);
    claviger_desktop_free(value);
    if (!secret || !*secret) {
        shred(secret);
        SetWindowTextW(app->status, verification_code
            ? L"No verification code is available for this item."
            : L"No password is available for this item.");
        return;
    }
    if (!copy_secret_to_clipboard(app, secret, verification_code
            ? L"Verification code copied to clipboard (clears in 30s)."
            : L"Password copied to clipboard (clears in 30s).")) {
        SetWindowTextW(app->status, L"Could not copy to the clipboard.");
    }
    shred(secret);
}

static void disclose(App *app, BOOL verification_code) {
    size_t row = selected(app);
    if (row == SIZE_MAX || !app->vault) return;
    char *password = utf8_from(app->proof);
    char *value = password ? (verification_code ?
        claviger_desktop_code(app->vault, row, password) :
        claviger_desktop_detail_layout(app->vault, row, password)) : NULL;
    shred(password);
    SetWindowTextW(app->proof, L"");
    if (value) {
        if (verification_code) set_utf8(app->detail, value);
        else set_detail_with_passkeys(app, row, value);
        SetTimer(app->window, TIMER_HIDE_VALUES, 15000, NULL);
    } else {
        SetWindowTextW(app->status, L"The value is unavailable or the master password did not match.");
    }
}

typedef struct {
    HWND window;
    ClavigerDesktopVault *vault;
    ClavigerDesktopAttachment *contents;
    unsigned generation;
    size_t item, attachment;
    char *password, *path;
    int status;
} AttachmentJob;

static void free_attachment_job(AttachmentJob *job) {
    claviger_desktop_close(job->vault);
    claviger_desktop_attachment_free(job->contents);
    shred(job->password);
    free(job->path);
    free(job);
}

static DWORD WINAPI download_attachment(LPVOID context) {
    AttachmentJob *job = context;
    job->status = claviger_desktop_attachment_check_destination(job->path);
    if (!job->status) job->contents = claviger_desktop_attachment_download(
        job->vault, job->item, job->attachment, job->password, &job->status);
    claviger_desktop_close(job->vault);
    job->vault = NULL;
    shred(job->password);
    job->password = NULL;
    if (!PostMessageW(job->window, WM_ATTACHMENT_READY, 0, (LPARAM)job)) free_attachment_job(job);
    return 0;
}

static void finish_attachment(App *app, AttachmentJob *job) {
    if (app->vault && job->generation == app->generation) {
        int status = job->contents ? claviger_desktop_attachment_save(job->contents, job->path) : job->status;
        const wchar_t *message = L"Attachment could not be downloaded.";
        if (status == 0) message = L"Attachment saved.";
        if (status == 4) message = L"Attachment service unavailable. Sign in again or check your connection.";
        if (status == 5) message = L"Enter the master password for this protected attachment.";
        if (status == 7) message = L"Choose an available file in a writable folder.";
        SetWindowTextW(app->status, message);
        app->downloading = FALSE;
        EnableWindow(app->attachment_save, TRUE);
    }
    free_attachment_job(job);
}

static void start_attachment_download(App *app, size_t item, size_t attachment, char *path) {
    if (!path) return;
    AttachmentJob *job = calloc(1, sizeof(*job));
    if (!job) { free(path); return; }
    job->window = app->window;
    job->generation = app->generation;
    job->item = item;
    job->attachment = attachment;
    job->password = utf8_from(app->proof);
    job->path = path;
    SetWindowTextW(app->proof, L"");
    if (!job->path) {
        free_attachment_job(job);
        return;
    }
    job->vault = app->vault;
    claviger_desktop_retain(job->vault);
    app->activity = GetTickCount64();
    HANDLE worker = CreateThread(NULL, 0, download_attachment, job, 0, NULL);
    if (!worker) {
        SetWindowTextW(app->status, L"Attachment could not be downloaded.");
        free_attachment_job(job);
        return;
    }
    CloseHandle(worker);
    app->downloading = TRUE;
    EnableWindow(app->attachment_save, FALSE);
    SetWindowTextW(app->status, L"Downloading attachment…");
}

#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
static BOOL CALLBACK fill_dialog_filename(HWND control, LPARAM data) {
    const wchar_t *path = (const wchar_t *)data;
    const wchar_t *filename = wcsrchr(path, L'\\');
    wchar_t type[32], value[4096];
    if (!filename || !GetClassNameW(control, type, ARRAYSIZE(type)) || wcscmp(type, L"Edit"))
        return TRUE;
    GetWindowTextW(control, value, ARRAYSIZE(value));
    if (GetDlgCtrlID(control) != edt1 && GetDlgCtrlID(GetParent(control)) != cmb13 &&
        wcscmp(value, filename + 1) && wcscmp(value, L"attachment")) return TRUE;
    SetWindowTextW(control, path);
    return FALSE;
}

static UINT_PTR CALLBACK attachment_dialog_fixture(HWND hook, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == WM_INITDIALOG) {
        OPENFILENAMEW *picker = (OPENFILENAMEW *)lparam;
        SetWindowLongPtrW(hook, GWLP_USERDATA, picker->lCustData);
    } else if (message == WM_NOTIFY && ((NMHDR *)lparam)->code == CDN_INITDONE) {
        SetTimer(hook, 1, 700, NULL);
    } else if (message == WM_TIMER && wparam == 1) {
        KillTimer(hook, 1);
        App *app = (App *)GetWindowLongPtrW(hook, GWLP_USERDATA);
        HWND dialog = GetParent(hook);
        if (!app || !dialog) return 0;
        app->fixture_dialog_seen = TRUE;
        if (!app->fixture_cancel_dialog) {
            SendMessageW(dialog, CDM_SETCONTROLTEXT, cmb13, (LPARAM)app->fixture_destination);
            EnumChildWindows(dialog, fill_dialog_filename, (LPARAM)app->fixture_destination);
        }
        int id = app->fixture_cancel_dialog ? IDCANCEL : IDOK;
        HWND button = GetDlgItem(dialog, id);
        SetTimer(hook, 2, 6000, NULL);
        if (button && IsWindowEnabled(button)) {
            SetActiveWindow(dialog);
            PostMessageW(button, BM_CLICK, 0, 0);
        } else {
            PostMessageW(dialog, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), (LPARAM)button);
        }
    } else if (message == WM_TIMER && wparam == 2) {
        KillTimer(hook, 2);
        fputs("The Windows file dialog did not close after the fixture action.\n", stderr);
        PostMessageW(GetParent(hook), WM_COMMAND, IDCANCEL, 0);
    }
    return 0;
}
#endif

static void choose_attachment_destination(App *app) {
    if (!app->vault || app->pending || app->downloading || app->choosing) return;
    size_t item = selected(app);
    LRESULT choice = SendMessageW(app->attachment_names, CB_GETCURSEL, 0, 0);
    if (choice == CB_ERR || item == SIZE_MAX) return;
    LRESULT attachment = SendMessageW(app->attachment_names, CB_GETITEMDATA, (WPARAM)choice, 0);
    if (attachment < 0) return;
    unsigned generation = app->generation;
    wchar_t path[4096] = L"attachment";
    OPENFILENAMEW picker = {
        .lStructSize = sizeof(picker), .hwndOwner = app->window,
        .lpstrFile = path, .nMaxFile = ARRAYSIZE(path), .lpstrTitle = L"Save attachment",
        .Flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_EXPLORER
    };
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    wchar_t folder[4096];
    if (app->fixture_destination) {
        const wchar_t *separator = wcsrchr(app->fixture_destination, L'\\');
        if (!separator) return;
        size_t folder_length = (size_t)(separator - app->fixture_destination);
        size_t name_length = wcslen(separator + 1);
        if (folder_length >= ARRAYSIZE(folder) || name_length >= ARRAYSIZE(path)) return;
        wmemcpy(folder, app->fixture_destination, folder_length);
        folder[folder_length] = L'\0';
        wmemcpy(path, separator + 1, name_length + 1);
        picker.lpstrInitialDir = folder;
        picker.Flags |= OFN_ENABLEHOOK;
        picker.lpfnHook = attachment_dialog_fixture;
        picker.lCustData = (LPARAM)app;
    }
#endif
    app->choosing = TRUE;
    BOOL chosen = GetSaveFileNameW(&picker);
    app->choosing = FALSE;
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    if (app->fixture_destination) {
        app->fixture_dialog_destination_matched = chosen &&
            CompareStringOrdinal(path, -1, app->fixture_destination, -1, TRUE) == CSTR_EQUAL;
        if (chosen && !app->fixture_dialog_destination_matched) {
            fputs("The Windows Save dialog returned a different destination.\n", stderr);
            const wchar_t *actual = wcsrchr(path, L'\\');
            const wchar_t *expected = wcsrchr(app->fixture_destination, L'\\');
            fprintf(stderr, "The returned basename %s.\n",
                actual && expected && CompareStringOrdinal(actual, -1, expected, -1, TRUE) == CSTR_EQUAL ?
                "matched" : "differed");
            return;
        }
    }
#endif
    if (!chosen || !app->vault || app->generation != generation) return;
    start_attachment_download(app, item, (size_t)attachment, utf8_of(path));
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
enum { DISCARD_ATTACHMENT = ATTACHMENT_RETRY + 1 };

typedef struct {
    HWND window;
    ClavigerDesktopVault *vault;
    unsigned generation;
    size_t item, attachment;
    int action, status;
    char *server, *email, *path, *proof;
} AttachmentChangeJob;

static void free_attachment_change(AttachmentChangeJob *job) {
    claviger_desktop_close(job->vault);
    free(job->server);
    free(job->email);
    free(job->path);
    shred(job->proof);
    free(job);
}

static DWORD WINAPI attachment_change_worker(void *context) {
    AttachmentChangeJob *job = context;
    if (job->action == DISCARD_ATTACHMENT) {
        job->status = desktop_attachment_discard(job->server, job->email, job->vault, job->item)
            ? 0 : ATTACHMENT_JOURNAL_ERROR;
    } else {
        job->status = desktop_attachment_change(job->server, job->email, job->vault, job->item,
            job->action, job->path, job->attachment, job->proof);
    }
    shred(job->proof);
    job->proof = NULL;
    if (!PostMessageW(job->window, WM_ATTACHMENT_CHANGED, 0, (LPARAM)job)) free_attachment_change(job);
    return 0;
}

static void finish_attachment_change(App *app, AttachmentChangeJob *job) {
    BOOL active = job->generation == app->generation;
    int status = job->status, action = job->action;
    free_attachment_change(job);
    if (!active) return;
    app->pending = FALSE;
    visibility(app);
    update_attachments(app, selected(app));
    const wchar_t *message = L"Attachment change unconfirmed. Retry the saved operation.";
    switch (status) {
        case 0:
            if (action == DISCARD_ATTACHMENT) {
                message = L"Attachment recovery discarded.";
                break;
            }
            SyncJob *sync = calloc(1, sizeof(*sync));
            if (sync) {
                sync->attachment_saved = TRUE;
                start_sync(app, sync, L"Attachment change confirmed. Refreshing vault…");
                return;
            }
            message = L"Attachment change confirmed. Sync the vault to refresh this view.";
            break;
        case 1: message = L"Check the file or the saved attachment operation."; break;
        case 5: message = L"The master password was rejected."; break;
        case LIFECYCLE_UNAVAILABLE: message = L"Attachment writes are unavailable for this item."; break;
        case LIFECYCLE_CONFLICT: message = L"The item changed. Sync the vault and review the saved operation."; break;
        case ATTACHMENT_JOURNAL_ERROR: message = L"The local attachment recovery file is unavailable."; break;
        case ATTACHMENT_PENDING: message = L"An attachment change is pending. Retry the saved operation."; break;
        case ATTACHMENT_NOT_PENDING: message = L"No attachment change is pending."; break;
        case ATTACHMENT_RECORDED: message = L"Attachment change confirmed. Recovery could not be cleared."; break;
    }
    SetWindowTextW(app->status, message);
}

static INT_PTR CALLBACK attachment_confirmation(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    AttachmentChangeJob *job = (AttachmentChangeJob *)GetWindowLongPtrW(dialog, DWLP_USER);
    if (message == WM_INITDIALOG) {
        job = (AttachmentChangeJob *)lparam;
        SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)job);
        App *app = (App *)GetWindowLongPtrW(job->window, GWLP_USERDATA);
        app->attachment_dialog = dialog;
        const wchar_t *title = job->action == ATTACHMENT_UPLOAD ? L"Upload attachment" :
            job->action == ATTACHMENT_REMOVE ? L"Remove attachment" :
            job->action == ATTACHMENT_RETRY ? L"Retry attachment change" : L"Discard attachment recovery";
        SetWindowTextW(dialog, title);
        if (job->action == DISCARD_ATTACHMENT) {
            ShowWindow(GetDlgItem(dialog, ATTACHMENT_CONFIRM_PROOF), SW_HIDE);
            SetDlgItemTextW(dialog, ATTACHMENT_CONFIRM_TEXT,
                L"Remove the local recovery record? A server change may already have committed.");
            SetDlgItemTextW(dialog, IDOK, L"Discard");
        }
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
        if (app->fixture_attachment_proof) {
            app->fixture_attachment_confirmed = TRUE;
            SetDlgItemTextW(dialog, ATTACHMENT_CONFIRM_PROOF, app->fixture_attachment_proof);
            PostMessageW(dialog, WM_COMMAND, IDOK, 0);
        }
#endif
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && LOWORD(wparam) == IDCANCEL)) {
        EndDialog(dialog, IDCANCEL);
        return TRUE;
    }
    if (message == WM_COMMAND && LOWORD(wparam) == IDOK && job) {
        if (job->action != DISCARD_ATTACHMENT) {
            HWND entry = GetDlgItem(dialog, ATTACHMENT_CONFIRM_PROOF);
            char *proof = utf8_from(entry);
            if (!proof || !*proof) {
                shred(proof);
                SetFocus(entry);
                return TRUE;
            }
            SetWindowTextW(entry, L"");
            job->proof = proof;
        }
        EndDialog(dialog, IDOK);
        return TRUE;
    }
    return FALSE;
}

static void begin_attachment_change(App *app, int action) {
    size_t item = selected(app);
    if (app->pending || app->downloading || app->choosing || app->attachment_dialog ||
        app->writes_need_sync || !claviger_desktop_attachment_writable(app->vault, item)) return;
    unsigned generation = app->generation;
    char *source = NULL;
    size_t attachment = 0;
    if (action == ATTACHMENT_UPLOAD) {
        wchar_t path[4096] = L"";
        OPENFILENAMEW picker = {
            .lStructSize = sizeof(picker), .hwndOwner = app->window,
            .lpstrFile = path, .nMaxFile = ARRAYSIZE(path), .lpstrTitle = L"Add attachment",
            .Flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_EXPLORER
        };
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
        if (app->fixture_attachment_source) {
            app->fixture_destination = app->fixture_attachment_source;
            picker.Flags |= OFN_ENABLEHOOK;
            picker.lpfnHook = attachment_dialog_fixture;
            picker.lCustData = (LPARAM)app;
        }
#endif
        app->choosing = TRUE;
        BOOL chosen = GetOpenFileNameW(&picker);
        app->choosing = FALSE;
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
        if (app->fixture_attachment_source) {
            app->fixture_destination = NULL;
            app->fixture_dialog_destination_matched = chosen &&
                CompareStringOrdinal(path, -1, app->fixture_attachment_source, -1, TRUE) == CSTR_EQUAL;
            if (chosen && !app->fixture_dialog_destination_matched) return;
        }
#endif
        if (!chosen || app->generation != generation) return;
        source = utf8_of(path);
        if (!source) return;
    } else if (action == ATTACHMENT_REMOVE) {
        LRESULT row = SendMessageW(app->attachment_names, CB_GETCURSEL, 0, 0);
        if (row == CB_ERR) return;
        LRESULT index = SendMessageW(app->attachment_names, CB_GETITEMDATA, (WPARAM)row, 0);
        if (index == CB_ERR) return;
        attachment = (size_t)index;
    }
    AttachmentChangeJob *job = calloc(1, sizeof(*job));
    if (!job) {
        free(source);
        return;
    }
    job->window = app->window;
    job->generation = generation;
    job->item = item;
    job->attachment = attachment;
    job->path = source;
    job->action = action;
    job->vault = app->vault;
    claviger_desktop_retain(job->vault);
    job->server = utf8_from(app->server);
    job->email = utf8_from(app->email);
    if (!job->server || !job->email) {
        free_attachment_change(job);
        return;
    }
    app->activity = GetTickCount64();
    INT_PTR confirmed = DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_ATTACHMENT_CONFIRMATION),
        app->window, attachment_confirmation, (LPARAM)job);
    app->attachment_dialog = NULL;
    if (confirmed != IDOK || app->generation != generation) {
        free_attachment_change(job);
        return;
    }
    app->pending = TRUE;
    visibility(app);
    update_attachments(app, item);
    SetWindowTextW(app->proof, L"");
    SetWindowTextW(app->status, L"Working on attachment change…");
    HANDLE worker = CreateThread(NULL, 0, attachment_change_worker, job, 0, NULL);
    if (worker) CloseHandle(worker);
    else {
        job->status = ATTACHMENT_JOURNAL_ERROR;
        finish_attachment_change(app, job);
    }
}

typedef struct { int kind; const char *key; const wchar_t *label; BOOL secret; } CreateInput;
static const CreateInput create_inputs[] = {
    {VAULT_TYPE_LOGIN, "username", L"Username", FALSE},
    {VAULT_TYPE_LOGIN, "password", L"Password", TRUE},
    {VAULT_TYPE_LOGIN, "website", L"Exact HTTPS address", FALSE},
    {VAULT_TYPE_NOTE, "notes", L"Notes", FALSE},
    {VAULT_TYPE_CARD, "cardholderName", L"Cardholder name", FALSE},
    {VAULT_TYPE_CARD, "brand", L"Brand", FALSE},
    {VAULT_TYPE_CARD, "number", L"Card number", TRUE},
    {VAULT_TYPE_CARD, "expMonth", L"Expiration month", FALSE},
    {VAULT_TYPE_CARD, "expYear", L"Expiration year", FALSE},
    {VAULT_TYPE_CARD, "code", L"Security code", TRUE},
    {VAULT_TYPE_IDENTITY, "title", L"Title", FALSE},
    {VAULT_TYPE_IDENTITY, "firstName", L"First name", FALSE},
    {VAULT_TYPE_IDENTITY, "middleName", L"Middle name", FALSE},
    {VAULT_TYPE_IDENTITY, "lastName", L"Last name", FALSE},
    {VAULT_TYPE_IDENTITY, "username", L"Username", FALSE},
    {VAULT_TYPE_IDENTITY, "company", L"Company", FALSE},
    {VAULT_TYPE_IDENTITY, "email", L"Email", FALSE},
    {VAULT_TYPE_IDENTITY, "phone", L"Phone", FALSE},
    {VAULT_TYPE_IDENTITY, "address1", L"Address", FALSE},
    {VAULT_TYPE_IDENTITY, "address2", L"Address, line 2", FALSE},
    {VAULT_TYPE_IDENTITY, "address3", L"Address, line 3", FALSE},
    {VAULT_TYPE_IDENTITY, "city", L"City", FALSE},
    {VAULT_TYPE_IDENTITY, "state", L"State", FALSE},
    {VAULT_TYPE_IDENTITY, "postalCode", L"Postal code", FALSE},
    {VAULT_TYPE_IDENTITY, "country", L"Country", FALSE},
    {VAULT_TYPE_IDENTITY, "ssn", L"Social security number", TRUE},
    {VAULT_TYPE_IDENTITY, "passportNumber", L"Passport number", TRUE},
    {VAULT_TYPE_IDENTITY, "licenseNumber", L"License number", TRUE},
    {VAULT_TYPE_SSH_KEY, "publicKey", L"Public key", FALSE},
    {VAULT_TYPE_SSH_KEY, "privateKey", L"Private key", TRUE},
    {VAULT_TYPE_SSH_KEY, "keyFingerprint", L"Fingerprint", FALSE},
};

typedef struct {
    App *app;
    BOOL retry;
    HWND kind, name, proof, message, cancel, save;
    HWND labels[ARRAYSIZE(create_inputs)], inputs[ARRAYSIZE(create_inputs)];
} CreateForm;

typedef struct {
    HWND window;
    unsigned generation;
    ClavigerDesktopVault *vault;
    char *server, *email, *name, *proof;
    ClavigerDesktopCreateField fields[ARRAYSIZE(create_inputs)];
    size_t count;
    int kind, status;
} CreateJob;

static void free_creation(CreateJob *job) {
    for (size_t i = 0; i < job->count; ++i) shred((char *)job->fields[i].value);
    shred(job->name);
    shred(job->proof);
    shred(job->server);
    shred(job->email);
    claviger_desktop_close(job->vault);
    free(job);
}

static DWORD WINAPI create_worker(void *context) {
    CreateJob *job = context;
    job->status = desktop_create_item(job->server, job->email, job->vault, job->kind,
        job->name, job->fields, job->count, job->proof);
    for (size_t i = 0; i < job->count; ++i) {
        shred((char *)job->fields[i].value);
        job->fields[i].value = NULL;
    }
    shred(job->name);
    job->name = NULL;
    shred(job->proof);
    job->proof = NULL;
    if (!PostMessageW(job->window, WM_ITEM_CREATED, 0, (LPARAM)job)) free_creation(job);
    return 0;
}

static void enable_create(CreateForm *form, BOOL enabled) {
    HWND controls[] = {form->kind, form->name, form->proof, form->save, form->cancel};
    for (size_t i = 0; i < ARRAYSIZE(controls); ++i)
        if (controls[i]) EnableWindow(controls[i], enabled);
    for (size_t i = 0; i < ARRAYSIZE(form->inputs); ++i)
        if (form->inputs[i]) EnableWindow(form->inputs[i], enabled);
}

static void finish_create(App *app, CreateJob *job) {
    int status = job->status;
    BOOL active = job->generation == app->generation;
    free_creation(job);
    if (!active) return;
    app->pending = FALSE;
    EnableWindow(app->sync, TRUE);
    EnableWindow(app->create_button, TRUE);
    CreateForm *form = app->create_dialog ?
        (CreateForm *)GetWindowLongPtrW(app->create_dialog, DWLP_USER) : NULL;
    if (form && (status == 5 || (status == 1 && !form->retry))) {
        SetWindowTextW(form->message, status == 5 ? L"The master password was rejected." :
            L"Check the title, fields and HTTPS address.");
        enable_create(form, TRUE);
        SetFocus(form->proof);
        return;
    }
    if (app->create_dialog) EndDialog(app->create_dialog, IDOK);
    if (!status) {
        SyncJob *sync = calloc(1, sizeof(*sync));
        if (sync) {
            sync->created = TRUE;
            start_sync(app, sync, L"Item saved. Refreshing vault…");
        } else SetWindowTextW(app->status, L"Item saved. Sync the vault to refresh this view.");
        return;
    }
    const wchar_t *message = L"The create request could not be confirmed. Choose New item to check for a pending save.";
    switch (status) {
        case LIFECYCLE_UNAVAILABLE: message = L"This server does not support receipt-based creation."; break;
        case LIFECYCLE_CONFLICT: message = L"The server refused the create request."; break;
        case CREATE_JOURNAL_ERROR: message = L"The local create journal is unavailable."; break;
        case CREATE_PENDING: message = L"A save is pending. Choose New item to recover it."; break;
        case CREATE_NOT_PENDING: message = L"The pending save was already resolved. Sync the vault."; break;
        case CREATE_RECORDED: message = L"Item saved. Choose New item to clear the pending receipt."; break;
    }
    SetWindowTextW(app->status, message);
}

static HWND create_control(HWND dialog, const wchar_t *type, const wchar_t *text, DWORD style,
                           int id, int x, int y, int width, int height) {
    RECT bounds = {x, y, x + width, y + height};
    MapDialogRect(dialog, &bounds);
    HWND control = CreateWindowExW(0, type, text, WS_CHILD | WS_VISIBLE | style,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        dialog, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    SendMessageW(control, WM_SETFONT, SendMessageW(dialog, WM_GETFONT, 0, 0), TRUE);
    return control;
}

static void select_create_fields(CreateForm *form) {
    int kind = (int)SendMessageW(form->kind, CB_GETCURSEL, 0, 0) + VAULT_TYPE_LOGIN;
    for (size_t i = 0; i < ARRAYSIZE(create_inputs); ++i) {
        int show = create_inputs[i].kind == kind ? SW_SHOW : SW_HIDE;
        ShowWindow(form->labels[i], show);
        ShowWindow(form->inputs[i], show);
    }
}

static void submit_creation(CreateForm *form) {
    App *app = form->app;
    if (app->pending || !claviger_desktop_can_create(app->vault)) return;
    char *proof = utf8_from(form->proof);
    if (!proof || !*proof) {
        shred(proof);
        SetWindowTextW(form->message, L"Enter the master password to confirm.");
        SetFocus(form->proof);
        return;
    }
    CreateJob *job = calloc(1, sizeof(*job));
    if (!job) {
        SetWindowTextW(form->message, L"Could not start the save.");
        shred(proof);
        return;
    }
    job->window = app->window;
    job->generation = app->generation;
    job->vault = app->vault;
    claviger_desktop_retain(job->vault);
    job->proof = proof;
    job->server = utf8_from(app->server);
    job->email = utf8_from(app->email);
    if (!job->server || !job->email) goto failed;
    if (!form->retry) {
        job->kind = (int)SendMessageW(form->kind, CB_GETCURSEL, 0, 0) + VAULT_TYPE_LOGIN;
        job->name = utf8_from(form->name);
        if (!job->name) goto failed;
        for (size_t i = 0; i < ARRAYSIZE(create_inputs); ++i) {
            if (create_inputs[i].kind != job->kind) continue;
            char *value = job->kind == VAULT_TYPE_NOTE ? edit_text(form->inputs[i]) : utf8_from(form->inputs[i]);
            if (!value) goto failed;
            if (*value) job->fields[job->count++] = (ClavigerDesktopCreateField){create_inputs[i].key, value};
            else free(value);
        }
    }
    SetWindowTextW(form->proof, L"");
    SetWindowTextW(form->message, form->retry ? L"Recovering saved request…" : L"Saving encrypted item…");
    app->pending = TRUE;
    enable_create(form, FALSE);
    HANDLE worker = CreateThread(NULL, 0, create_worker, job, 0, NULL);
    if (worker) {
        CloseHandle(worker);
        return;
    }
    app->pending = FALSE;
    enable_create(form, TRUE);
failed:
    SetWindowTextW(form->message, L"Could not start the save.");
    free_creation(job);
}

#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
static void drive_create_fixture(HWND dialog, CreateForm *form) {
    FixtureCreate *test = form->app->fixture_create;
    if (!test || form->app->pending) return;
    if (test->phase == 2) { EndDialog(dialog, IDCANCEL); return; }
    wchar_t message[100];
    if (test->retry != form->retry) { EndDialog(dialog, IDCANCEL); return; }
    if (test->phase == 1) {
        GetWindowTextW(form->message, message, ARRAYSIZE(message));
        if (wcscmp(message, L"The master password was rejected.")) { EndDialog(dialog, IDCANCEL); return; }
    } else if (!form->retry) {
        SendMessageW(form->kind, CB_SETCURSEL, test->kind - VAULT_TYPE_LOGIN, 0);
        SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(CREATE_KIND, CBN_SELCHANGE), (LPARAM)form->kind);
        SetWindowTextW(form->name, test->name);
        size_t field = 0;
        for (size_t i = 0; i < ARRAYSIZE(create_inputs); ++i) {
            if (create_inputs[i].kind != test->kind) continue;
            if (test->values[field]) SetWindowTextW(form->inputs[i], test->values[field]);
            ++field;
        }
    }
    BOOL incorrect = test->reject_first && test->phase == 0;
    wchar_t *proof = wide(incorrect ? "incorrect fixture proof" : test->proof);
    if (!proof) { EndDialog(dialog, IDCANCEL); return; }
    SetWindowTextW(form->proof, proof);
    SecureZeroMemory(proof, wcslen(proof) * sizeof(*proof));
    free(proof);
    test->phase = incorrect ? 1 : 2;
    SendMessageW(dialog, WM_COMMAND, IDOK, 0);
}
#endif

static INT_PTR CALLBACK create_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    CreateForm *form = (CreateForm *)GetWindowLongPtrW(dialog, DWLP_USER);
    if (message == WM_INITDIALOG) {
        form = (CreateForm *)lparam;
        SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)form);
        form->app->create_dialog = dialog;
        if (form->retry) {
            SetWindowTextW(dialog, L"Recover saved request");
            create_control(dialog, L"STATIC", L"Retry the encrypted request to recover its server receipt.",
                0, 0, 12, 14, 342, 16);
        } else {
            create_control(dialog, L"STATIC", L"Item type", 0, 0, 12, 12, 50, 11);
            form->kind = create_control(dialog, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST,
                CREATE_KIND, 63, 10, 108, 95);
            const wchar_t *kinds[] = {
                claviger_tr_w(CLAVIGER_STR_LOGINS),
                claviger_tr_w(CLAVIGER_STR_SECURE_NOTES),
                claviger_tr_w(CLAVIGER_STR_CARDS),
                claviger_tr_w(CLAVIGER_STR_IDENTITIES),
                claviger_tr_w(CLAVIGER_STR_SSH_KEYS),
            };
            for (size_t i = 0; i < ARRAYSIZE(kinds); ++i) SendMessageW(form->kind, CB_ADDSTRING, 0, (LPARAM)kinds[i]);
            SendMessageW(form->kind, CB_SETCURSEL, 0, 0);
            create_control(dialog, L"STATIC", L"Item title", 0, 0, 182, 12, 40, 11);
            form->name = create_control(dialog, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                0, 224, 10, 130, 13);
            SendMessageW(form->name, EM_SETLIMITTEXT, 256, 0);
            int slot[VAULT_TYPE_SSH_KEY + 1] = {0};
            for (size_t i = 0; i < ARRAYSIZE(create_inputs); ++i) {
                const CreateInput *spec = &create_inputs[i];
                int position = slot[spec->kind]++;
                int left = 12 + position / 9 * 176;
                int top = 31 + position % 9 * 23;
                BOOL note = spec->kind == VAULT_TYPE_NOTE;
                form->labels[i] = create_control(dialog, L"STATIC", spec->label, 0, 0, left, top, 166, 9);
                DWORD style = note ? ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL : ES_AUTOHSCROLL;
                if (spec->secret) style |= ES_PASSWORD;
                form->inputs[i] = create_control(dialog, L"EDIT", L"", WS_BORDER | WS_TABSTOP | style,
                    0, left, top + 9, note ? 342 : 166, note ? 142 : 13);
                SendMessageW(form->inputs[i], EM_SETLIMITTEXT, note ? 8192 : 1024, 0);
            }
            select_create_fields(form);
        }
        int top = form->retry ? 35 : 243;
        create_control(dialog, L"STATIC", L"Master password", 0, 0, 12, top + 2, 73, 10);
        form->proof = create_control(dialog, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
            0, 85, top, 269, 13);
        form->message = create_control(dialog, L"STATIC", L"", 0, 0, 12, top + 17, 212, 26);
        form->save = create_control(dialog, L"BUTTON", form->retry ? L"Retry save" : L"Save item",
            WS_TABSTOP | BS_DEFPUSHBUTTON, IDOK, 231, top + 20, 60, 19);
        form->cancel = create_control(dialog, L"BUTTON", L"Cancel", WS_TABSTOP,
            IDCANCEL, 297, top + 20, 57, 19);
        if (form->retry) {
            RECT size = {0, 0, 366, 90};
            MapDialogRect(dialog, &size);
            AdjustWindowRectEx(&size, (DWORD)GetWindowLongPtrW(dialog, GWL_STYLE),
                FALSE, (DWORD)GetWindowLongPtrW(dialog, GWL_EXSTYLE));
            SetWindowPos(dialog, NULL, 0, 0, size.right - size.left, size.bottom - size.top,
                SWP_NOMOVE | SWP_NOZORDER);
        }
        SendMessageW(dialog, DM_SETDEFID, IDOK, 0);
        SetFocus(form->retry ? form->proof : form->name);
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
        if (form->app->fixture_create) SetTimer(dialog, 1, 50, NULL);
#endif
        return FALSE;
    }
    if (!form) return FALSE;
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    if (message == WM_TIMER && wparam == 1) { drive_create_fixture(dialog, form); return TRUE; }
#endif
    if (message == WM_COMMAND) {
        form->app->activity = GetTickCount64();
        switch (LOWORD(wparam)) {
            case CREATE_KIND:
                if (HIWORD(wparam) == CBN_SELCHANGE) select_create_fields(form);
                return TRUE;
            case IDOK: submit_creation(form); return TRUE;
            case IDCANCEL:
                if (!form->app->pending) EndDialog(dialog, IDCANCEL);
                return TRUE;
        }
    } else if (message == WM_CLOSE) {
        if (!form->app->pending) EndDialog(dialog, IDCANCEL);
        return TRUE;
    } else if (message == WM_DESTROY) {
        form->app->create_dialog = NULL;
    }
    return FALSE;
}

static void begin_create(App *app) {
    if (app->pending || app->downloading || app->choosing || app->create_dialog ||
        !claviger_desktop_can_create(app->vault)) return;
    int pending = 0;
    if (!app->local_vault) {
        char *server = utf8_from(app->server), *email = utf8_from(app->email);
        pending = server && email ? desktop_create_pending(server, email) : -1;
        shred(server);
        shred(email);
        if (pending < 0) {
            SetWindowTextW(app->status, L"The local create journal is unavailable.");
            return;
        }
    }
    CreateForm form = {.app = app, .retry = pending != 0};
    INT_PTR result = DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_CREATE_ITEM),
        app->window, create_dialog_proc, (LPARAM)&form);
    if (result == -1) SetWindowTextW(app->status, L"Could not open the create form.");
}
#endif

/* ---- PLAT-BRAND-ICONS: Owner-draw brand badge for item list ---- */
static void draw_brand_badge(HDC hdc, const RECT *badge_rc, const ClavigerBrandIcon *icon) {
    if (!hdc || !badge_rc || !icon) return;
    BYTE r = (BYTE)((icon->hex_rgb >> 16) & 0xFFu);
    BYTE g = (BYTE)((icon->hex_rgb >> 8) & 0xFFu);
    BYTE b = (BYTE)(icon->hex_rgb & 0xFFu);
    COLORREF bg = RGB(r, g, b);
    int luma = (299 * (int)r + 587 * (int)g + 114 * (int)b) / 1000;
    COLORREF fg = luma > 160 ? RGB(20, 20, 20) : RGB(255, 255, 255);
    HBRUSH brush = CreateSolidBrush(bg);
    HPEN pen = CreatePen(PS_SOLID, 1, bg);
    HGDIOBJ old_brush = SelectObject(hdc, brush);
    HGDIOBJ old_pen = SelectObject(hdc, pen);
    RoundRect(hdc, badge_rc->left, badge_rc->top, badge_rc->right, badge_rc->bottom, 6, 6);
    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_brush);
    DeleteObject(pen);
    DeleteObject(brush);
    HFONT badge_font = CreateFontW(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   0, 0, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    HGDIOBJ old_font = badge_font ? SelectObject(hdc, badge_font) : NULL;
    int old_bk = SetBkMode(hdc, TRANSPARENT);
    COLORREF old_color = SetTextColor(hdc, fg);
    wchar_t glyph[2] = {(wchar_t)(unsigned char)(icon->initial ? icon->initial : '?'), L'\0'};
    RECT text_rc = *badge_rc;
    DrawTextW(hdc, glyph, 1, &text_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SetTextColor(hdc, old_color);
    SetBkMode(hdc, old_bk);
    if (old_font) SelectObject(hdc, old_font);
    if (badge_font) DeleteObject(badge_font);
}

/* ---- Shared master-password reprompt dialog ---- */
typedef struct {
    const wchar_t *title;
    const wchar_t *prompt;
    wchar_t password[256];
    HWND input;
} RepromptState;

static INT_PTR CALLBACK reprompt_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    RepromptState *st = (RepromptState *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            st = (RepromptState *)lparam;
            SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)st);
            SetWindowTextW(dialog, st->title ? st->title : L"Master password required");
            CreateWindowW(L"STATIC", st->prompt ? st->prompt : L"Enter master password to continue:",
                WS_CHILD | WS_VISIBLE, 14, 12, 286, 22, dialog, NULL, NULL, NULL);
            st->input = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                14, 38, 286, 26, dialog, NULL, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Confirm",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                136, 74, 78, 28, dialog, (HMENU)IDOK, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Cancel",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                222, 74, 78, 28, dialog, (HMENU)IDCANCEL, NULL, NULL);
            SetFocus(st->input);
            return FALSE;
        case WM_COMMAND:
            if (!st) break;
            if (LOWORD(wparam) == IDOK) {
                GetWindowTextW(st->input, st->password, ARRAYSIZE(st->password));
                SetWindowTextW(st->input, L"");
                EndDialog(dialog, IDOK);
                return TRUE;
            }
            if (LOWORD(wparam) == IDCANCEL) {
                SetWindowTextW(st->input, L"");
                SecureZeroMemory(st->password, sizeof(st->password));
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            break;
        case WM_CLOSE:
            if (st) {
                if (st->input) SetWindowTextW(st->input, L"");
                SecureZeroMemory(st->password, sizeof(st->password));
            }
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static char *prompt_master_password(HWND owner, const wchar_t *title, const wchar_t *prompt) {
    struct { DLGTEMPLATE tmpl; WORD menu, cls, title; } mem_tmpl;
    ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
    mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    mem_tmpl.tmpl.cx = 165;
    mem_tmpl.tmpl.cy = 65;
    RepromptState st;
    ZeroMemory(&st, sizeof(st));
    st.title = title;
    st.prompt = prompt;
    char *utf8 = NULL;
    if (DialogBoxIndirectParamW(GetModuleHandleW(NULL), &mem_tmpl.tmpl, owner,
                                reprompt_dialog_proc, (LPARAM)&st) == IDOK && st.password[0]) {
        utf8 = utf8_of(st.password);
    }
    SecureZeroMemory(&st, sizeof(st));
    return utf8;
}

/* ---- VAULT-BIOMETRIC-PIN: PIN / Windows Hello unlock dialogs ---- */
typedef struct {
    wchar_t pin[64];
    wchar_t confirm[64];
    HWND pin_edit;
    HWND confirm_edit;
} PinSetupState;

static INT_PTR CALLBACK pin_setup_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    PinSetupState *st = (PinSetupState *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            st = (PinSetupState *)lparam;
            SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)st);
            SetWindowTextW(dialog, L"Configure PIN / Windows Hello Unlock");
            CreateWindowW(L"STATIC", L"New PIN (4-32 characters):", WS_CHILD | WS_VISIBLE,
                14, 12, 286, 20, dialog, NULL, NULL, NULL);
            st->pin_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                14, 34, 286, 26, dialog, NULL, NULL, NULL);
            SendMessageW(st->pin_edit, EM_SETLIMITTEXT, 32, 0);
            CreateWindowW(L"STATIC", L"Confirm PIN:", WS_CHILD | WS_VISIBLE,
                14, 68, 286, 20, dialog, NULL, NULL, NULL);
            st->confirm_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                14, 90, 286, 26, dialog, NULL, NULL, NULL);
            SendMessageW(st->confirm_edit, EM_SETLIMITTEXT, 32, 0);
            CreateWindowW(L"BUTTON", L"Save PIN",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                136, 128, 78, 28, dialog, (HMENU)IDOK, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Cancel",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                222, 128, 78, 28, dialog, (HMENU)IDCANCEL, NULL, NULL);
            SetFocus(st->pin_edit);
            return FALSE;
        case WM_COMMAND:
            if (!st) break;
            if (LOWORD(wparam) == IDOK) {
                GetWindowTextW(st->pin_edit, st->pin, ARRAYSIZE(st->pin));
                GetWindowTextW(st->confirm_edit, st->confirm, ARRAYSIZE(st->confirm));
                SetWindowTextW(st->pin_edit, L"");
                SetWindowTextW(st->confirm_edit, L"");
                EndDialog(dialog, IDOK);
                return TRUE;
            }
            if (LOWORD(wparam) == IDCANCEL) {
                SetWindowTextW(st->pin_edit, L"");
                SetWindowTextW(st->confirm_edit, L"");
                SecureZeroMemory(st->pin, sizeof(st->pin));
                SecureZeroMemory(st->confirm, sizeof(st->confirm));
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            break;
        case WM_CLOSE:
            if (st) {
                if (st->pin_edit) SetWindowTextW(st->pin_edit, L"");
                if (st->confirm_edit) SetWindowTextW(st->confirm_edit, L"");
                SecureZeroMemory(st->pin, sizeof(st->pin));
                SecureZeroMemory(st->confirm, sizeof(st->confirm));
            }
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static void begin_pin_setup(App *app) {
    if (!app->vault || app->pending || app->smoke) return;
    char *server = utf8_from(app->server);
    char *email = utf8_from(app->email);
    if (!server || !*server || !email || !*email) {
        shred(server);
        shred(email);
        SetWindowTextW(app->status, L"Sign in with a server account to configure PIN unlock.");
        return;
    }
    struct { DLGTEMPLATE tmpl; WORD menu, cls, title; } mem_tmpl;
    ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
    mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    mem_tmpl.tmpl.cx = 165;
    mem_tmpl.tmpl.cy = 96;
    PinSetupState st;
    ZeroMemory(&st, sizeof(st));
    if (DialogBoxIndirectParamW(GetModuleHandleW(NULL), &mem_tmpl.tmpl, app->window,
                                pin_setup_dialog_proc, (LPARAM)&st) == IDOK) {
        size_t pin_len = wcslen(st.pin);
        if (pin_len < 4 || pin_len > 32) {
            SetWindowTextW(app->status, L"PIN must be between 4 and 32 characters.");
        } else if (wcscmp(st.pin, st.confirm) != 0) {
            SetWindowTextW(app->status, L"PIN entries did not match.");
        } else {
            char *pin_utf8 = utf8_of(st.pin);
            unsigned char key[32] = {0};
            BOOL ok = pin_utf8 && claviger_desktop_cache_key(key) &&
                      desktop_pin_save(server, email, pin_utf8, key) == 1;
            SecureZeroMemory(key, sizeof(key));
            shred(pin_utf8);
            SetWindowTextW(app->status, ok
                ? L"PIN unlock enabled (DPAPI + 5-attempt lockout)."
                : L"Could not save PIN unlock configuration.");
        }
    }
    SecureZeroMemory(&st, sizeof(st));
    shred(server);
    shred(email);
}

typedef struct {
    wchar_t pin[64];
    HWND pin_edit;
} PinUnlockState;

static INT_PTR CALLBACK pin_unlock_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    PinUnlockState *st = (PinUnlockState *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            st = (PinUnlockState *)lparam;
            SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)st);
            SetWindowTextW(dialog, L"Unlock with PIN / Windows Hello");
            CreateWindowW(L"STATIC", L"Enter your Claviger PIN (5 attempts max):", WS_CHILD | WS_VISIBLE,
                14, 12, 286, 20, dialog, NULL, NULL, NULL);
            st->pin_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                14, 38, 286, 26, dialog, NULL, NULL, NULL);
            SendMessageW(st->pin_edit, EM_SETLIMITTEXT, 32, 0);
            CreateWindowW(L"BUTTON", L"Unlock",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                136, 74, 78, 28, dialog, (HMENU)IDOK, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Cancel",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                222, 74, 78, 28, dialog, (HMENU)IDCANCEL, NULL, NULL);
            SetFocus(st->pin_edit);
            return FALSE;
        case WM_COMMAND:
            if (!st) break;
            if (LOWORD(wparam) == IDOK) {
                GetWindowTextW(st->pin_edit, st->pin, ARRAYSIZE(st->pin));
                SetWindowTextW(st->pin_edit, L"");
                EndDialog(dialog, IDOK);
                return TRUE;
            }
            if (LOWORD(wparam) == IDCANCEL) {
                SetWindowTextW(st->pin_edit, L"");
                SecureZeroMemory(st->pin, sizeof(st->pin));
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            break;
        case WM_CLOSE:
            if (st) {
                if (st->pin_edit) SetWindowTextW(st->pin_edit, L"");
                SecureZeroMemory(st->pin, sizeof(st->pin));
            }
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static void begin_pin_unlock(App *app) {
    if (app->vault || app->pending || app->smoke) return;
    char *server = utf8_from(app->server);
    char *email = utf8_from(app->email);
    if (!server || !*server || !email || !*email || !desktop_pin_exists(server, email)) {
        shred(server);
        shred(email);
        SetWindowTextW(app->status, L"No PIN is configured for this account.");
        update_offline_controls(app);
        return;
    }
    struct { DLGTEMPLATE tmpl; WORD menu, cls, title; } mem_tmpl;
    ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
    mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    mem_tmpl.tmpl.cx = 165;
    mem_tmpl.tmpl.cy = 65;
    PinUnlockState st;
    ZeroMemory(&st, sizeof(st));
    if (DialogBoxIndirectParamW(GetModuleHandleW(NULL), &mem_tmpl.tmpl, app->window,
                                pin_unlock_dialog_proc, (LPARAM)&st) == IDOK && st.pin[0]) {
        char *pin_utf8 = utf8_of(st.pin);
        unsigned char key_out[32] = {0};
        int remaining = 0;
        int res = pin_utf8 ? desktop_pin_open(server, email, pin_utf8, key_out, &remaining) : -1;
        SecureZeroMemory(key_out, sizeof(key_out));
        shred(pin_utf8);
        if (res == 1) {
            if (GetWindowTextLengthW(app->password) > 0 && desktop_cache_exists(server, email)) {
                SetWindowTextW(app->status, L"PIN verified. Unlocking offline vault…");
                begin_sign_in(app, TRUE);
            } else {
                SetWindowTextW(app->status, L"PIN verified. Enter master password or sign in to open vault.");
                SetFocus(app->password);
            }
        } else if (res == -2) {
            SetWindowTextW(app->status, L"Too many failed PIN attempts. PIN lock wiped — sign in with master password.");
            update_offline_controls(app);
        } else if (res == 0) {
            wchar_t msg[128];
            swprintf(msg, ARRAYSIZE(msg), L"Incorrect PIN. %d attempt(s) remaining.", remaining);
            SetWindowTextW(app->status, msg);
        } else {
            SetWindowTextW(app->status, L"PIN unlock unavailable. Sign in with master password.");
            update_offline_controls(app);
        }
    }
    SecureZeroMemory(&st, sizeof(st));
    shred(server);
    shred(email);
}

/* ---- PASSKEY-CREATE & PASSKEY-ASSERT dialogs ---- */
typedef struct {
    wchar_t origin[256];
    wchar_t rp_id[128];
    wchar_t rp_name[128];
    wchar_t user_name[128];
    wchar_t challenge[256];
    wchar_t password[256];
    HWND origin_edit, rp_id_edit, rp_name_edit, user_edit, challenge_edit, pass_edit;
} PasskeyCreateState;

static INT_PTR CALLBACK passkey_create_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    PasskeyCreateState *st = (PasskeyCreateState *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            st = (PasskeyCreateState *)lparam;
            SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)st);
            SetWindowTextW(dialog, L"Create Passkey");
            CreateWindowW(L"STATIC", L"Origin (e.g. https://example.com):", WS_CHILD | WS_VISIBLE,
                14, 10, 320, 18, dialog, NULL, NULL, NULL);
            st->origin_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->origin,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 30, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"Relying Party ID (e.g. example.com):", WS_CHILD | WS_VISIBLE,
                14, 58, 320, 18, dialog, NULL, NULL, NULL);
            st->rp_id_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->rp_id,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 78, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"Relying Party Name:", WS_CHILD | WS_VISIBLE,
                14, 106, 320, 18, dialog, NULL, NULL, NULL);
            st->rp_name_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->rp_name,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 126, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"User Name:", WS_CHILD | WS_VISIBLE,
                14, 154, 320, 18, dialog, NULL, NULL, NULL);
            st->user_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->user_name,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 174, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"Challenge (Base64URL):", WS_CHILD | WS_VISIBLE,
                14, 202, 320, 18, dialog, NULL, NULL, NULL);
            st->challenge_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->challenge,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 222, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"Master Password (if item requires reprompt):", WS_CHILD | WS_VISIBLE,
                14, 250, 320, 18, dialog, NULL, NULL, NULL);
            st->pass_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, 14, 270, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Create",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 170, 304, 78, 28, dialog, (HMENU)IDOK, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Cancel",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 256, 304, 78, 28, dialog, (HMENU)IDCANCEL, NULL, NULL);
            SetFocus(st->origin_edit);
            return FALSE;
        case WM_COMMAND:
            if (!st) break;
            if (LOWORD(wparam) == IDOK) {
                GetWindowTextW(st->origin_edit, st->origin, ARRAYSIZE(st->origin));
                GetWindowTextW(st->rp_id_edit, st->rp_id, ARRAYSIZE(st->rp_id));
                GetWindowTextW(st->rp_name_edit, st->rp_name, ARRAYSIZE(st->rp_name));
                GetWindowTextW(st->user_edit, st->user_name, ARRAYSIZE(st->user_name));
                GetWindowTextW(st->challenge_edit, st->challenge, ARRAYSIZE(st->challenge));
                GetWindowTextW(st->pass_edit, st->password, ARRAYSIZE(st->password));
                SetWindowTextW(st->pass_edit, L"");
                EndDialog(dialog, IDOK);
                return TRUE;
            }
            if (LOWORD(wparam) == IDCANCEL) {
                SetWindowTextW(st->pass_edit, L"");
                SecureZeroMemory(st->password, sizeof(st->password));
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            break;
        case WM_CLOSE:
            if (st) {
                if (st->pass_edit) SetWindowTextW(st->pass_edit, L"");
                SecureZeroMemory(st->password, sizeof(st->password));
            }
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static void begin_passkey_create(App *app) {
    if (!app->vault || app->pending || app->smoke) return;
    size_t row = selected(app);
    if (row == SIZE_MAX) return;
    struct { DLGTEMPLATE tmpl; WORD menu, cls, title; } mem_tmpl;
    ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
    mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    mem_tmpl.tmpl.cx = 185;
    mem_tmpl.tmpl.cy = 185;
    PasskeyCreateState st;
    ZeroMemory(&st, sizeof(st));
    char *uri = claviger_desktop_primary_uri(app->vault, row);
    if (uri && *uri) {
        wchar_t *wuri = wide(uri);
        if (wuri) { wcsncpy(st.origin, wuri, ARRAYSIZE(st.origin) - 1); free(wuri); }
        char host[128] = {0};
        claviger_brand_extract_host_(uri, host, sizeof(host));
        if (host[0]) {
            wchar_t *whost = wide(host);
            if (whost) {
                wcsncpy(st.rp_id, whost, ARRAYSIZE(st.rp_id) - 1);
                wcsncpy(st.rp_name, whost, ARRAYSIZE(st.rp_name) - 1);
                free(whost);
            }
        }
    }
    claviger_desktop_free(uri);
    if (DialogBoxIndirectParamW(GetModuleHandleW(NULL), &mem_tmpl.tmpl, app->window,
                                passkey_create_dialog_proc, (LPARAM)&st) != IDOK) {
        SecureZeroMemory(&st, sizeof(st));
        return;
    }
    char *origin = utf8_of(st.origin);
    char *rp_id = utf8_of(st.rp_id);
    char *rp_name = utf8_of(st.rp_name);
    char *user_name = utf8_of(st.user_name);
    char *challenge = utf8_of(st.challenge);
    char *password = st.password[0] ? utf8_of(st.password) : utf8_from(app->proof);
    SetWindowTextW(app->proof, L"");
    SecureZeroMemory(&st, sizeof(st));
    const char *pw_arg = (password && *password) ? password : NULL;
    char *attestation = NULL;
    int status = 0;
    ClavigerDesktopVault *updated = claviger_desktop_passkey_create(
        app->vault, row, origin, rp_id, rp_name, user_name, user_name, challenge, pw_arg, &attestation, &status);
    /* Master-password reprompt guard when item has reprompt set (status == 5 / Failure::Protected). */
    if (!updated && status == 5) {
        shred(password);
        password = prompt_master_password(app->window, L"Master password required",
            L"This item requires master password verification to create a passkey:");
        if (password && *password) {
            updated = claviger_desktop_passkey_create(
                app->vault, row, origin, rp_id, rp_name, user_name, user_name, challenge, password, &attestation, &status);
        }
    }
    if (updated) {
        claviger_desktop_close(app->vault);
        app->vault = updated;
        refresh_filters(app, updated);
        populate(app);
        if (attestation && *attestation) {
            copy_secret_to_clipboard(app, attestation, L"Passkey created. Attestation copied to clipboard (clears in 30s).");
        } else {
            SetWindowTextW(app->status, L"Passkey created.");
        }
    } else {
        SetWindowTextW(app->status, status == 5
            ? L"Master password verification failed for passkey creation."
            : L"Could not create passkey. Check origin, RP ID, user name, and challenge.");
    }
    claviger_desktop_free(attestation);
    shred(password);
    shred(origin);
    shred(rp_id);
    shred(rp_name);
    shred(user_name);
    shred(challenge);
}

typedef struct {
    wchar_t credential_id[256];
    wchar_t origin[256];
    wchar_t rp_id[128];
    wchar_t challenge[256];
    wchar_t password[256];
    HWND cred_edit, origin_edit, rp_id_edit, challenge_edit, pass_edit;
} PasskeyAssertState;

static INT_PTR CALLBACK passkey_assert_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    PasskeyAssertState *st = (PasskeyAssertState *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            st = (PasskeyAssertState *)lparam;
            SetWindowLongPtrW(dialog, DWLP_USER, (LONG_PTR)st);
            SetWindowTextW(dialog, L"Assert Passkey");
            CreateWindowW(L"STATIC", L"Credential ID:", WS_CHILD | WS_VISIBLE,
                14, 10, 320, 18, dialog, NULL, NULL, NULL);
            st->cred_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->credential_id,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 30, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"Origin (e.g. https://example.com):", WS_CHILD | WS_VISIBLE,
                14, 58, 320, 18, dialog, NULL, NULL, NULL);
            st->origin_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->origin,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 78, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"Relying Party ID:", WS_CHILD | WS_VISIBLE,
                14, 106, 320, 18, dialog, NULL, NULL, NULL);
            st->rp_id_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->rp_id,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 126, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"Challenge (Base64URL):", WS_CHILD | WS_VISIBLE,
                14, 154, 320, 18, dialog, NULL, NULL, NULL);
            st->challenge_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", st->challenge,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 14, 174, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"STATIC", L"Master Password (if item requires reprompt):", WS_CHILD | WS_VISIBLE,
                14, 202, 320, 18, dialog, NULL, NULL, NULL);
            st->pass_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, 14, 222, 320, 24, dialog, NULL, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Sign Assertion",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 152, 256, 96, 28, dialog, (HMENU)IDOK, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Cancel",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP, 256, 256, 78, 28, dialog, (HMENU)IDCANCEL, NULL, NULL);
            SetFocus(st->challenge_edit);
            return FALSE;
        case WM_COMMAND:
            if (!st) break;
            if (LOWORD(wparam) == IDOK) {
                GetWindowTextW(st->cred_edit, st->credential_id, ARRAYSIZE(st->credential_id));
                GetWindowTextW(st->origin_edit, st->origin, ARRAYSIZE(st->origin));
                GetWindowTextW(st->rp_id_edit, st->rp_id, ARRAYSIZE(st->rp_id));
                GetWindowTextW(st->challenge_edit, st->challenge, ARRAYSIZE(st->challenge));
                GetWindowTextW(st->pass_edit, st->password, ARRAYSIZE(st->password));
                SetWindowTextW(st->pass_edit, L"");
                EndDialog(dialog, IDOK);
                return TRUE;
            }
            if (LOWORD(wparam) == IDCANCEL) {
                SetWindowTextW(st->pass_edit, L"");
                SecureZeroMemory(st->password, sizeof(st->password));
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            break;
        case WM_CLOSE:
            if (st) {
                if (st->pass_edit) SetWindowTextW(st->pass_edit, L"");
                SecureZeroMemory(st->password, sizeof(st->password));
            }
            EndDialog(dialog, IDCANCEL);
            return TRUE;
    }
    return FALSE;
}

static void begin_passkey_assert(App *app) {
    if (!app->vault || app->pending || app->smoke) return;
    size_t row = selected(app);
    if (row == SIZE_MAX || claviger_desktop_passkey_count(app->vault, row) == 0) {
        SetWindowTextW(app->status, L"No passkeys are stored on this item.");
        return;
    }
    struct { DLGTEMPLATE tmpl; WORD menu, cls, title; } mem_tmpl;
    ZeroMemory(&mem_tmpl, sizeof(mem_tmpl));
    mem_tmpl.tmpl.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    mem_tmpl.tmpl.cx = 185;
    mem_tmpl.tmpl.cy = 160;
    PasskeyAssertState st;
    ZeroMemory(&st, sizeof(st));
    char *summary = claviger_desktop_passkey_summary(app->vault, row);
    if (summary) {
        const char *obj_start = strchr(summary, '{');
        const char *obj_end = obj_start ? strchr(obj_start, '}') : NULL;
        if (obj_start && obj_end) {
            char cred[128], rp[128];
            pk_json_extract_str(obj_start, obj_end, "credentialId", cred, sizeof(cred));
            pk_json_extract_str(obj_start, obj_end, "rpId", rp, sizeof(rp));
            if (cred[0]) {
                wchar_t *wc = wide(cred);
                if (wc) { wcsncpy(st.credential_id, wc, ARRAYSIZE(st.credential_id) - 1); free(wc); }
            }
            if (rp[0]) {
                wchar_t *wr = wide(rp);
                if (wr) {
                    wcsncpy(st.rp_id, wr, ARRAYSIZE(st.rp_id) - 1);
                    swprintf(st.origin, ARRAYSIZE(st.origin), L"https://%ls", wr);
                    free(wr);
                }
            }
        }
        claviger_desktop_free(summary);
    }
    if (DialogBoxIndirectParamW(GetModuleHandleW(NULL), &mem_tmpl.tmpl, app->window,
                                passkey_assert_dialog_proc, (LPARAM)&st) != IDOK) {
        SecureZeroMemory(&st, sizeof(st));
        return;
    }
    char *cred_id = utf8_of(st.credential_id);
    char *origin = utf8_of(st.origin);
    char *rp_id = utf8_of(st.rp_id);
    char *challenge = utf8_of(st.challenge);
    char *password = st.password[0] ? utf8_of(st.password) : utf8_from(app->proof);
    SetWindowTextW(app->proof, L"");
    SecureZeroMemory(&st, sizeof(st));
    const char *pw_arg = (password && *password) ? password : NULL;
    int status = 0;
    char *assertion = claviger_desktop_passkey_assert(
        app->vault, row, cred_id, origin, rp_id, challenge, pw_arg, &status);
    /* Master-password reprompt guard when item has reprompt set (status == 5 / Failure::Protected). */
    if (!assertion && status == 5) {
        shred(password);
        password = prompt_master_password(app->window, L"Master password required",
            L"This item requires master password verification to assert a passkey:");
        if (password && *password) {
            assertion = claviger_desktop_passkey_assert(
                app->vault, row, cred_id, origin, rp_id, challenge, password, &status);
        }
    }
    if (assertion) {
        if (!copy_secret_to_clipboard(app, assertion, L"Passkey assertion signed and copied to clipboard (clears in 30s).")) {
            SetWindowTextW(app->status, L"Passkey assertion signed.");
        }
        claviger_desktop_free(assertion);
    } else {
        SetWindowTextW(app->status, status == 5
            ? L"Master password verification failed for passkey assertion."
            : L"Could not assert passkey. Check credential ID, origin, RP ID, and challenge.");
    }
    shred(password);
    shred(cred_id);
    shred(origin);
    shred(rp_id);
    shred(challenge);
}

static BOOL detect_windows_dark_mode(void) {
    DWORD value = 1, size = sizeof(value);
    if (RegGetValueW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            L"AppsUseLightTheme", RRF_RT_REG_DWORD, NULL, &value, &size) == ERROR_SUCCESS) {
        return value == 0;
    }
    return FALSE;
}

static void apply_windows_theme(App *app) {
    app->dark_mode = detect_windows_dark_mode();
#ifdef CLAVIGER_FIXTURE_BUILD
    if (app->fixture_theme_override == 1) app->dark_mode = FALSE;
    else if (app->fixture_theme_override == 2) app->dark_mode = TRUE;
#endif
    if (app->bg_brush) { DeleteObject(app->bg_brush); app->bg_brush = NULL; }
    if (app->input_brush) { DeleteObject(app->input_brush); app->input_brush = NULL; }
    app->bg_brush = CreateSolidBrush(app->dark_mode ? RGB(32, 32, 32) : GetSysColor(COLOR_WINDOW));
    app->input_brush = CreateSolidBrush(app->dark_mode ? RGB(45, 45, 45) : GetSysColor(COLOR_WINDOW));
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (dwm) {
        typedef HRESULT (WINAPI *DwmSetWindowAttributeFn)(HWND, DWORD, LPCVOID, DWORD);
        DwmSetWindowAttributeFn fn = (DwmSetWindowAttributeFn)(void *)GetProcAddress(dwm, "DwmSetWindowAttribute");
        if (fn) {
            BOOL dark = app->dark_mode ? TRUE : FALSE;
            /* DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win10 2004+ / Win11), fallback 19 */
            if (FAILED(fn(app->window, 20, &dark, sizeof(dark)))) {
                fn(app->window, 19, &dark, sizeof(dark));
            }
        }
        FreeLibrary(dwm);
    }
    InvalidateRect(app->window, NULL, TRUE);
}

#ifdef CLAVIGER_FIXTURE_BUILD
static BOOL claviger_route_is_prefix_w(const wchar_t *uri) {
    static const wchar_t prefix[] = L"claviger://route/";
    return uri && _wcsnicmp(uri, prefix, ARRAYSIZE(prefix) - 1) == 0;
}

static ClavigerFixtureVariant claviger_parse_fixture_variant_w(const wchar_t *val) {
    if (!val || !val[0]) return CLAVIGER_FX_DEFAULT;
    if (!_wcsicmp(val, L"light")) return CLAVIGER_FX_LIGHT;
    if (!_wcsicmp(val, L"dark")) return CLAVIGER_FX_DARK;
    if (!_wcsicmp(val, L"locked")) return CLAVIGER_FX_LOCKED;
    if (!_wcsicmp(val, L"populated")) return CLAVIGER_FX_POPULATED;
    if (!_wcsicmp(val, L"empty")) return CLAVIGER_FX_EMPTY;
    if (!_wcsicmp(val, L"conflict")) return CLAVIGER_FX_CONFLICT;
    if (!_wcsicmp(val, L"narrow")) return CLAVIGER_FX_NARROW;
    return CLAVIGER_FX_DEFAULT;
}

static BOOL claviger_parse_route_uri_w(const wchar_t *uri, ClavigerRouteRequest *out) {
    if (!uri || !out || !claviger_route_is_prefix_w(uri)) return FALSE;
    ZeroMemory(out, sizeof(*out));
    const wchar_t *path = uri + (ARRAYSIZE(L"claviger://route/") - 1);
    const wchar_t *query = wcschr(path, L'?');
    size_t path_len = query ? (size_t)(query - path) : wcslen(path);
    while (path_len > 0 && path[path_len - 1] == L'/') --path_len;
    wchar_t route_buf[128] = {0};
    if (path_len == 0 || path_len >= ARRAYSIZE(route_buf)) return FALSE;
    wcsncpy(route_buf, path, path_len);
    wchar_t *slash = wcschr(route_buf, L'/');
    if (slash) {
        *slash = L'\0';
        if (wcscmp(route_buf, L"item-detail") != 0) return FALSE;
        const wchar_t *id = slash + 1;
        if (id[0] && !wcschr(id, L'/')) wcsncpy(out->item_id, id, ARRAYSIZE(out->item_id) - 1);
        else if (id[0]) return FALSE;
    }
    if (!wcscmp(route_buf, L"locked")) out->route = CLAVIGER_ROUTE_LOCKED;
    else if (!wcscmp(route_buf, L"vault")) out->route = CLAVIGER_ROUTE_VAULT;
    else if (!wcscmp(route_buf, L"item-detail")) out->route = CLAVIGER_ROUTE_ITEM_DETAIL;
    else if (!wcscmp(route_buf, L"generator")) out->route = CLAVIGER_ROUTE_GENERATOR;
    else if (!wcscmp(route_buf, L"settings")) out->route = CLAVIGER_ROUTE_SETTINGS;
    else if (!wcscmp(route_buf, L"sync-conflict")) out->route = CLAVIGER_ROUTE_SYNC_CONFLICT;
    else if (!wcscmp(route_buf, L"autofill")) out->route = CLAVIGER_ROUTE_AUTOFILL;
    else return FALSE;
    if (query) {
        const wchar_t *p = query + 1;
        while (*p) {
            const wchar_t *amp = wcschr(p, L'&');
            size_t seg_len = amp ? (size_t)(amp - p) : wcslen(p);
            if (seg_len > 8 && !_wcsnicmp(p, L"fixture=", 8)) {
                wchar_t fval[64] = {0};
                size_t vlen = seg_len - 8;
                if (vlen >= ARRAYSIZE(fval)) vlen = ARRAYSIZE(fval) - 1;
                wcsncpy(fval, p + 8, vlen);
                out->variant = claviger_parse_fixture_variant_w(fval);
            }
            if (!amp) break;
            p = amp + 1;
        }
    }
    return TRUE;
}

static size_t fixture_find_item(const wchar_t *id) {
    if (!id || !id[0]) return 0;
    for (size_t i = 0; i < CLAVIGER_FIXTURE_ITEM_COUNT; ++i) {
        if (!wcscmp(CLAVIGER_FIXTURE_ITEMS[i].id, id)) return i;
    }
    return 0;
}

static void fixture_render_detail(App *app, size_t idx) {
    if (idx >= CLAVIGER_FIXTURE_ITEM_COUNT) idx = 0;
    const ClavigerFixtureItem *item = &CLAVIGER_FIXTURE_ITEMS[idx];
    wchar_t buf[1024];
    _snwprintf(buf, ARRAYSIZE(buf),
               L"%s\r\n"
               L"Type: %s\r\n"
               L"Username: %s\r\n"
               L"Website: %s\r\n"
               L"Password: \u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022 (fixture)\r\n"
               L"Authenticator code: 000 000 (fixture)\r\n\r\n"
               L"Notes:\r\n%s",
               item->title, item->kind, item->username,
               item->website[0] ? item->website : L"(none)", item->notes);
    SetWindowTextW(app->detail, buf);
}

static void apply_fixture_route(App *app, const ClavigerRouteRequest *req) {
    if (!app || !req) return;
    if (app->vault) lock(app);
    app->settings_open = FALSE;
    app->fixture_route_active = TRUE;
    app->fixture_route = req->route;
    app->fixture_variant = req->variant;
    if (req->variant == CLAVIGER_FX_DARK) app->fixture_theme_override = 2;
    else if (req->variant == CLAVIGER_FX_LIGHT) app->fixture_theme_override = 1;
    else app->fixture_theme_override = 0;
    apply_windows_theme(app);
    if (req->variant == CLAVIGER_FX_NARROW) {
        SetWindowPos(app->window, NULL, 0, 0, 480, 720, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        app->fixture_narrow_applied = TRUE;
    } else if (app->fixture_narrow_applied) {
        SetWindowPos(app->window, NULL, 0, 0, 920, 600, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        app->fixture_narrow_applied = FALSE;
    }
    SetWindowTextW(app->status, L"Synthetic fixture route (read-only)");
    switch (req->route) {
        case CLAVIGER_ROUTE_LOCKED:
            SetWindowTextW(app->heading, L"Claviger  \u00b7  Sign in");
            SetWindowTextW(app->status, L"");
            break;
        case CLAVIGER_ROUTE_VAULT:
            SetWindowTextW(app->heading, L"Claviger  \u00b7  Vault");
            if (req->variant == CLAVIGER_FX_EMPTY) {
                SetWindowTextW(app->detail, L"No vault items yet (empty fixture).");
            } else {
                SetWindowTextW(app->detail, L"Select a vault item.");
            }
            break;
        case CLAVIGER_ROUTE_ITEM_DETAIL:
            app->fixture_selected_item = fixture_find_item(req->item_id);
            SetWindowTextW(app->heading, L"Claviger  \u00b7  Item Detail");
            fixture_render_detail(app, app->fixture_selected_item);
            break;
        case CLAVIGER_ROUTE_GENERATOR:
            SetWindowTextW(app->heading, L"Claviger  \u00b7  Generator");
            SetWindowTextW(app->route_panel_title, L"Password & Passphrase Generator");
            SetWindowTextW(app->route_panel_body,
                           L"Synthetic preview (read-only):\r\n\r\n"
                           L"amber-cedar-harbor-ridge-4821\r\n\r\n"
                           L"Mode: Passphrase (5 words)\r\n"
                           L"Strength: Strong (fixture preview)\r\n"
                           L"Clipboard writes are disabled in fixture route mode.");
            break;
        case CLAVIGER_ROUTE_SETTINGS:
            SetWindowTextW(app->heading, L"Claviger  \u00b7  Settings");
            SetWindowTextW(app->route_panel_title, L"Settings");
            SetWindowTextW(app->route_panel_body,
                           L"Vault security, AutoFill, sync, and diagnostics (fixture).\r\n\r\n"
                           L"Auto-lock: 5 minutes\r\n"
                           L"Sync status: Offline synthetic fixture\r\n"
                           L"Theme override: Applied locally to window only\r\n"
                           L"Version: " CLAVIGER_VERSION_WIDE);
            break;
        case CLAVIGER_ROUTE_SYNC_CONFLICT:
            SetWindowTextW(app->heading, L"Claviger  \u00b7  Sync Conflict");
            SetWindowTextW(app->route_panel_title, L"Sync Conflict Resolution");
            SetWindowTextW(app->route_panel_body,
                           L"Item: GitHub \u2014 Personal\r\n\r\n"
                           L"Local revision (Rev 42): Updated username note (synthetic).\r\n"
                           L"Remote revision (Rev 43): Updated website metadata (synthetic).\r\n\r\n"
                           L"Choose which copy to keep. No real vault data is modified.");
            break;
        case CLAVIGER_ROUTE_AUTOFILL:
            SetWindowTextW(app->heading, L"Claviger  \u00b7  AutoFill");
            SetWindowTextW(app->route_panel_title, L"AutoFill & Credential Provider");
            if (req->variant == CLAVIGER_FX_LOCKED) {
                SetWindowTextW(app->route_panel_body,
                               L"Vault locked \u2014 unlock Claviger to autofill credentials.");
            } else if (req->variant == CLAVIGER_FX_EMPTY) {
                SetWindowTextW(app->route_panel_body,
                               L"No matching credentials for github.com (empty fixture).");
            } else {
                SetWindowTextW(app->route_panel_body,
                               L"Matches for github.com (synthetic fixture):\r\n\r\n"
                               L"1. GitHub \u2014 Personal  \u00b7  octocat@example.test\r\n"
                               L"2. Passkey ready  \u00b7  github.com");
            }
            break;
        default:
            break;
    }
    visibility(app);
    InvalidateRect(app->window, NULL, TRUE);
}
#endif

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    App *app = (App *)GetWindowLongPtrW(window, GWLP_USERDATA);
    if (message == WM_NCCREATE) {
        app = ((CREATESTRUCTW *)lparam)->lpCreateParams;
        app->window = window;
        SetWindowLongPtrW(window, GWLP_USERDATA, (LONG_PTR)app);
    }
    if (!app) return DefWindowProcW(window, message, wparam, lparam);
    switch (message) {
        case WM_CREATE:
            app->font = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                    0, 0, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            app->label_font = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                          0, 0, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            app->title_font = CreateFontW(-26, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                          0, 0, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            app->heading = control(app, L"STATIC", L"", WS_VISIBLE, 0);
            SendMessageW(app->heading, WM_SETFONT, (WPARAM)app->title_font, TRUE);
            app->server_label = control(app, L"STATIC", claviger_tr_w(CLAVIGER_STR_SERVER_LABEL), 0, 0);
            SendMessageW(app->server_label, WM_SETFONT, (WPARAM)app->label_font, TRUE);
            app->server = control(app, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, SERVER_FIELD);
            claviger_a11y_attach(app->server, L"server-url-input", claviger_tr_w(CLAVIGER_STR_SERVER_LABEL));
            app->email_label = control(app, L"STATIC", claviger_tr_w(CLAVIGER_STR_EMAIL_LABEL), 0, 0);
            SendMessageW(app->email_label, WM_SETFONT, (WPARAM)app->label_font, TRUE);
            app->email = control(app, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, EMAIL_FIELD);
            claviger_a11y_attach(app->email, L"email-input", claviger_tr_w(CLAVIGER_STR_EMAIL_LABEL));
            app->password_label = control(app, L"STATIC", claviger_tr_w(CLAVIGER_STR_PASSWORD_LABEL), 0, 0);
            SendMessageW(app->password_label, WM_SETFONT, (WPARAM)app->label_font, TRUE);
            app->password = control(app, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, 0);
            claviger_a11y_attach(app->password, L"master-password-input", claviger_tr_w(CLAVIGER_STR_PASSWORD_LABEL));
            app->otp_label = control(app, L"STATIC", claviger_tr_w(CLAVIGER_STR_OTP_LABEL), 0, 0);
            SendMessageW(app->otp_label, WM_SETFONT, (WPARAM)app->label_font, TRUE);
            app->otp = control(app, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_NUMBER, 0);
            claviger_a11y_attach(app->otp, L"otp-code-input", claviger_tr_w(CLAVIGER_STR_OTP_LABEL));
            SendMessageW(app->otp, EM_SETLIMITTEXT, 6, 0);
            app->submit = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_SIGN_IN), WS_TABSTOP | BS_DEFPUSHBUTTON, SIGN_IN);
            claviger_a11y_attach(app->submit, L"unlock-submit-button", claviger_tr_w(CLAVIGER_STR_SIGN_IN));
            app->unlock = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_UNLOCK_OFFLINE), WS_TABSTOP, UNLOCK_OFFLINE);
            app->pin_unlock_btn = control(app, L"BUTTON", L"Unlock with PIN", WS_TABSTOP, PIN_UNLOCK);
            app->remember = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_REMEMBER_OFFLINE), WS_TABSTOP | BS_AUTOCHECKBOX, 0);
            app->forget = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_FORGET_CACHE), WS_TABSTOP, FORGET);
            app->local_create = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_CREATE_LOCAL_VAULT), WS_TABSTOP, CREATE_LOCAL_VAULT);
            app->local_open = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_OPEN_LOCAL_VAULT), WS_TABSTOP, OPEN_LOCAL_VAULT);
            app->status = control(app, L"STATIC", L"", WS_VISIBLE, 0);
            app->search = control(app, L"EDIT", L"", WS_TABSTOP | WS_BORDER, SEARCH);
            claviger_a11y_attach(app->search, L"vault-search-input", claviger_tr_w(CLAVIGER_STR_SEARCH_PLACEHOLDER));
            app->filter = control(app, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, VAULT_FILTER);
            app->folder_btn = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_FOLDERS), WS_TABSTOP, OPEN_FOLDERS);
            app->types = control(app, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, VAULT_TYPE);
            const wchar_t *types[] = {
                claviger_tr_w(CLAVIGER_STR_ALL_TYPES),
                claviger_tr_w(CLAVIGER_STR_LOGINS),
                claviger_tr_w(CLAVIGER_STR_SECURE_NOTES),
                claviger_tr_w(CLAVIGER_STR_CARDS),
                claviger_tr_w(CLAVIGER_STR_IDENTITIES),
                claviger_tr_w(CLAVIGER_STR_SSH_KEYS),
            };
            for (size_t i = 0; i < ARRAYSIZE(types); ++i)
                SendMessageW(app->types, CB_ADDSTRING, 0, (LPARAM)types[i]);
            SendMessageW(app->types, CB_SETCURSEL, VAULT_TYPE_ALL, 0);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
            app->create_button = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_NEW_ITEM), WS_TABSTOP, OPEN_CREATE);
            app->states = control(app, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, VAULT_STATE);
            SendMessageW(app->states, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_ALL_ITEMS));
            SendMessageW(app->states, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_ARCHIVE));
            SendMessageW(app->states, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_TRASH));
            SendMessageW(app->states, CB_SETCURSEL, 0, 0);
            app->change_state = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_ARCHIVE), WS_TABSTOP, CHANGE_STATE);
            app->trash_item = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_DELETE_TRASH), WS_TABSTOP, TRASH_ITEM);
            app->perm_delete = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_PERMANENT_DELETE), WS_TABSTOP, PERM_DELETE_ITEM);
            app->empty_trash = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_EMPTY_TRASH), WS_TABSTOP, EMPTY_TRASH_BTN);
            app->edit_button = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_EDIT_ITEM), WS_TABSTOP, OPEN_EDIT);
            app->edit_kind = control(app, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, EDIT_KIND);
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Rename");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Replace notes");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Clear notes");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Add to favorites");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Remove from favorites");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Move to folder");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Remove from folder");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_USERNAME_LABEL));
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_WEBSITE_LABEL));
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_TOTP_LABEL));
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Card number");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Card security code");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Identity email");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)L"Identity phone");
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_PUBLIC_KEY_LABEL));
            SendMessageW(app->edit_kind, CB_ADDSTRING, 0, (LPARAM)claviger_tr_w(CLAVIGER_STR_PRIVATE_KEY_LABEL));
            SendMessageW(app->edit_kind, CB_SETCURSEL, EDIT_RENAME, 0);
            app->edit_label = control(app, L"STATIC", L"New title", 0, 0);
            app->edit_value = control(app, L"EDIT", L"", WS_TABSTOP | WS_BORDER | WS_VSCROLL |
                                      ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN, 0);
            SendMessageW(app->edit_value, EM_SETLIMITTEXT, 8192, 0);
            app->edit_password = control(app, L"EDIT", L"", WS_TABSTOP | WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL, 0);
            SendMessageW(app->edit_password, EM_SETLIMITTEXT, 4096, 0);
            app->edit_folder = control(app, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, 0);
            app->edit_save = control(app, L"BUTTON", L"Save change", WS_TABSTOP, SAVE_EDIT);
            app->edit_cancel = control(app, L"BUTTON", L"Cancel", WS_TABSTOP, CANCEL_EDIT);
#endif
            app->list = control(app, L"LISTBOX", L"",
                                WS_TABSTOP | WS_BORDER | WS_VSCROLL | LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS, ITEMS);
            app->detail = control(app, L"EDIT", L"", WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_AUTOVSCROLL | ES_MULTILINE | ES_READONLY, 0);
            app->passkey_create_btn = control(app, L"BUTTON", L"Create passkey", WS_TABSTOP, PASSKEY_CREATE_BTN);
            app->passkey_assert_btn = control(app, L"BUTTON", L"Assert passkey", WS_TABSTOP, PASSKEY_ASSERT_BTN);
            app->proof = control(app, L"EDIT", L"", WS_TABSTOP | WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL, 0);
            claviger_a11y_attach(app->proof, L"vault-proof-input", claviger_tr_w(CLAVIGER_STR_PASSWORD_LABEL));
            app->reveal = control(app, L"BUTTON", L"Reveal values", WS_TABSTOP, REVEAL);
            app->code = control(app, L"BUTTON", L"Verification code", WS_TABSTOP, CODE);
            app->copy_password = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_COPY_PASSWORD), WS_TABSTOP, COPY_PASSWORD);
            app->copy_code = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_COPY_CODE), WS_TABSTOP, COPY_CODE);
            app->attachment_label = control(app, L"STATIC", L"Attachments", 0, 0);
            app->attachment_names = control(app, L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0);
            app->attachment_save = control(app, L"BUTTON", L"Save attachment", WS_TABSTOP, SAVE_ATTACHMENT);
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
            app->attachment_add = control(app, L"BUTTON", L"Add attachment", WS_TABSTOP, ADD_ATTACHMENT);
            app->attachment_remove = control(app, L"BUTTON", L"Remove attachment", WS_TABSTOP, REMOVE_ATTACHMENT);
            app->attachment_retry = control(app, L"BUTTON", L"Retry attachment change", WS_TABSTOP, RETRY_ATTACHMENT);
            app->attachment_discard = control(app, L"BUTTON", L"Discard recovery", WS_TABSTOP, DISCARD_RECOVERY);
            ShowWindow(app->attachment_add, SW_HIDE);
            ShowWindow(app->attachment_remove, SW_HIDE);
            ShowWindow(app->attachment_retry, SW_HIDE);
            ShowWindow(app->attachment_discard, SW_HIDE);
#endif
            app->sync = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_SYNC), WS_TABSTOP, SYNC);
            app->generator_btn = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_GENERATE_PASSWORD), WS_TABSTOP, OPEN_GENERATOR);
            claviger_a11y_attach(app->generator_btn, L"generator-button", claviger_tr_w(CLAVIGER_STR_GENERATE_PASSWORD));
            app->export_btn = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_EXPORT_VAULT), WS_TABSTOP, OPEN_EXPORT);
            app->settings_btn = control(app, L"BUTTON", L"Settings", WS_TABSTOP, SETTINGS_BTN);
            claviger_a11y_attach(app->settings_btn, L"settings-button", L"Settings");
            app->route_panel_title = control(app, L"STATIC", L"", 0, 0);
            SendMessageW(app->route_panel_title, WM_SETFONT, (WPARAM)app->title_font, TRUE);
            app->route_panel_body = control(app, L"EDIT", L"", WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, 0);
            app->route_back_btn = control(app, L"BUTTON", L"Back to vault", WS_TABSTOP, ROUTE_BACK_BTN);
#ifdef CLAVIGER_FIXTURE_BUILD
            app->fixture_empty_label = control(app, L"STATIC", L"No vault items yet.", 0, 0);
            for (size_t i = 0; i < CLAVIGER_FIXTURE_ITEM_COUNT; ++i) {
                app->fixture_item_btns[i] = control(app, L"BUTTON", CLAVIGER_FIXTURE_ITEMS[i].title,
                                                    WS_TABSTOP | BS_LEFT, (int)(FIXTURE_ITEM_BASE + i));
                if (i == 0) {
                    claviger_a11y_attach(app->fixture_item_btns[i], L"vault-first-item",
                                         CLAVIGER_FIXTURE_ITEMS[i].title);
                }
            }
            app->conflict_keep_local_btn = control(app, L"BUTTON", L"Keep local copy", WS_TABSTOP, CONFLICT_KEEP_LOCAL);
            claviger_a11y_attach(app->conflict_keep_local_btn, L"conflict-keep-local-button", L"Keep local copy");
            app->conflict_keep_remote_btn = control(app, L"BUTTON", L"Keep remote copy", WS_TABSTOP, CONFLICT_KEEP_REMOTE);
#endif
            app->lock = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_LOCK), WS_TABSTOP, LOCK);
            app->about = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_ABOUT), WS_TABSTOP, ABOUT_APP);
            app->health = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_VAULT_HEALTH), WS_TABSTOP, OPEN_HEALTH);
            app->autolock_combo = control(app, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, AUTOLOCK_SELECT);
            SendMessageW(app->autolock_combo, CB_ADDSTRING, 0, (LPARAM)L"Lock: 1 min");
            SendMessageW(app->autolock_combo, CB_ADDSTRING, 0, (LPARAM)L"Lock: 5 min");
            SendMessageW(app->autolock_combo, CB_ADDSTRING, 0, (LPARAM)L"Lock: 15 min");
            SendMessageW(app->autolock_combo, CB_ADDSTRING, 0, (LPARAM)L"Lock: 30 min");
            SendMessageW(app->autolock_combo, CB_ADDSTRING, 0, (LPARAM)L"Lock: 1 hour");
            SendMessageW(app->autolock_combo, CB_ADDSTRING, 0, (LPARAM)L"Lock: Never");
            SendMessageW(app->autolock_combo, CB_SETCURSEL, 1, 0);
            claviger_autolock_init(&app->autolock, CLAVIGER_AUTOLOCK_5_MIN, autolock_now_secs());
            app->pin_setup_btn = control(app, L"BUTTON", L"Set PIN", WS_TABSTOP, PIN_SETUP);
            app->import_btn = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_IMPORT_VAULT), WS_TABSTOP, OPEN_IMPORT);
            app->empty_import_cta = control(app, L"BUTTON", claviger_tr_w(CLAVIGER_STR_IMPORT_VAULT), WS_TABSTOP, OPEN_IMPORT);
            ShowWindow(app->import_btn, SW_HIDE);
            ShowWindow(app->empty_import_cta, SW_HIDE);
            cue(app->server, L"https://vault.example.com");
            cue(app->email, L"you@example.com");
            cue(app->password, claviger_tr_w(CLAVIGER_STR_PASSWORD_LABEL));
            cue(app->otp, claviger_tr_w(CLAVIGER_STR_OTP_LABEL));
            cue(app->search, claviger_tr_w(CLAVIGER_STR_SEARCH_PLACEHOLDER));
            cue(app->proof, claviger_tr_w(CLAVIGER_STR_PASSWORD_LABEL));
            apply_windows_theme(app);
            visibility(app);
            SetTimer(window, 1, 5000, NULL);
            if (!app->smoke) {
                WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION);
                RegisterHotKey(window, HOTKEY_QUICK_ACCESS, MOD_CONTROL | MOD_NOREPEAT, VK_OEM_5);
            }
            return 0;
        case WM_HOTKEY:
            if (wparam == HOTKEY_QUICK_ACCESS) {
                show_quick_access(app);
                return 0;
            }
            break;
        case WM_GETMINMAXINFO:
#ifdef CLAVIGER_FIXTURE_BUILD
            if (app->fixture_route_active && app->fixture_variant == CLAVIGER_FX_NARROW) {
                ((MINMAXINFO *)lparam)->ptMinTrackSize = (POINT){420, 440};
                return 0;
            }
#endif
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
            ((MINMAXINFO *)lparam)->ptMinTrackSize = (POINT){720, 520};
#else
            ((MINMAXINFO *)lparam)->ptMinTrackSize = (POINT){660, 440};
#endif
            return 0;
#ifdef CLAVIGER_FIXTURE_BUILD
        case WM_COPYDATA: {
            const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lparam;
            if (!cds || cds->dwData != CLAVIGER_COPYDATA_ROUTE || !cds->lpData ||
                cds->cbData < sizeof(wchar_t) || cds->cbData > 2048 * sizeof(wchar_t) ||
                (cds->cbData % sizeof(wchar_t)) != 0) {
                return FALSE;
            }
            wchar_t uri[2049];
            ZeroMemory(uri, sizeof(uri));
            memcpy(uri, cds->lpData, cds->cbData);
            uri[2048] = L'\0';
            ClavigerRouteRequest req;
            if (!claviger_parse_route_uri_w(uri, &req)) return FALSE;
            if (IsIconic(window)) ShowWindow(window, SW_RESTORE);
            else ShowWindow(window, SW_SHOW);
            SetForegroundWindow(window);
            apply_fixture_route(app, &req);
            return TRUE;
        }
#endif
        case WM_SETTINGCHANGE:
            if (lparam && wcscmp((const wchar_t *)lparam, L"ImmersiveColorSet") == 0) {
                apply_windows_theme(app);
            }
            return 0;
        case WM_ERASEBKGND: {
            HDC hdc = (HDC)wparam;
            RECT rc;
            GetClientRect(window, &rc);
            FillRect(hdc, &rc, app->bg_brush ? app->bg_brush : GetSysColorBrush(COLOR_WINDOW));
            return 1;
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN: {
            HDC hdc = (HDC)wparam;
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, app->dark_mode ? RGB(240, 240, 240) : GetSysColor(COLOR_WINDOWTEXT));
            return (LRESULT)(app->bg_brush ? app->bg_brush : GetSysColorBrush(COLOR_WINDOW));
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = (HDC)wparam;
            SetBkColor(hdc, app->dark_mode ? RGB(45, 45, 45) : GetSysColor(COLOR_WINDOW));
            SetTextColor(hdc, app->dark_mode ? RGB(240, 240, 240) : GetSysColor(COLOR_WINDOWTEXT));
            return (LRESULT)(app->input_brush ? app->input_brush : GetSysColorBrush(COLOR_WINDOW));
        }
        case WM_SIZE:
            if (wparam == SIZE_MINIMIZED) lock(app);
            else layout(app);
            return 0;
        case WM_MEASUREITEM: {
            MEASUREITEMSTRUCT *mis = (MEASUREITEMSTRUCT *)lparam;
            if (mis && mis->CtlID == ITEMS) {
                mis->itemHeight = 30;
                return TRUE;
            }
            break;
        }
        case WM_DRAWITEM: {
            DRAWITEMSTRUCT *dis = (DRAWITEMSTRUCT *)lparam;
            if (dis && dis->CtlID == ITEMS && dis->itemID != (UINT)-1) {
                BOOL sel = (dis->itemState & ODS_SELECTED) != 0;
                COLORREF bg = sel ? GetSysColor(COLOR_HIGHLIGHT)
                                  : (app->dark_mode ? RGB(45, 45, 45) : GetSysColor(COLOR_WINDOW));
                COLORREF fg = sel ? GetSysColor(COLOR_HIGHLIGHTTEXT)
                                  : (app->dark_mode ? RGB(240, 240, 240) : GetSysColor(COLOR_WINDOWTEXT));
                HBRUSH row_brush = CreateSolidBrush(bg);
                FillRect(dis->hDC, &dis->rcItem, row_brush);
                DeleteObject(row_brush);
                wchar_t label[512] = {0};
                LRESULT tlen = SendMessageW(dis->hwndItem, LB_GETTEXTLEN, dis->itemID, 0);
                if (tlen > 0 && tlen < (LRESULT)ARRAYSIZE(label)) {
                    SendMessageW(dis->hwndItem, LB_GETTEXT, dis->itemID, (LPARAM)label);
                }
                char *title_utf8 = utf8_of(label);
                char *uri = app->vault ? claviger_desktop_primary_uri(app->vault, (size_t)dis->itemData) : NULL;
                ClavigerBrandIcon icon = claviger_brand_icon_resolve(uri, title_utf8);
                claviger_desktop_free(uri);
                shred(title_utf8);
                int row_h = dis->rcItem.bottom - dis->rcItem.top;
                int badge_sz = 22;
                int badge_top = dis->rcItem.top + (row_h - badge_sz) / 2;
                RECT badge_rc = {dis->rcItem.left + 6, badge_top, dis->rcItem.left + 6 + badge_sz, badge_top + badge_sz};
                draw_brand_badge(dis->hDC, &badge_rc, &icon);
                RECT text_rc = dis->rcItem;
                text_rc.left += 34;
                text_rc.right -= 6;
                int old_bk = SetBkMode(dis->hDC, TRANSPARENT);
                COLORREF old_fg = SetTextColor(dis->hDC, fg);
                HGDIOBJ old_font = SelectObject(dis->hDC, app->font);
                DrawTextW(dis->hDC, label, -1, &text_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                SelectObject(dis->hDC, old_font);
                SetTextColor(dis->hDC, old_fg);
                SetBkMode(dis->hDC, old_bk);
                if (dis->itemState & ODS_FOCUS) DrawFocusRect(dis->hDC, &dis->rcItem);
                return TRUE;
            }
            break;
        }
        case WM_WTSSESSION_CHANGE:
            if (wparam == WTS_SESSION_LOCK) lock(app);
            return 0;
        case WM_COMMAND:
            reset_autolock_timer(app);
            switch (LOWORD(wparam)) {
                case SIGN_IN: begin_sign_in(app, FALSE); return 0;
                case UNLOCK_OFFLINE: begin_sign_in(app, TRUE); return 0;
                case PIN_UNLOCK: begin_pin_unlock(app); return 0;
                case PIN_SETUP: begin_pin_setup(app); return 0;
                case PASSKEY_CREATE_BTN: begin_passkey_create(app); return 0;
                case PASSKEY_ASSERT_BTN: begin_passkey_assert(app); return 0;
                case AUTOLOCK_SELECT:
                    if (HIWORD(wparam) == CBN_SELCHANGE) {
                        static const uint64_t presets[] = {
                            CLAVIGER_AUTOLOCK_1_MIN, CLAVIGER_AUTOLOCK_5_MIN,
                            CLAVIGER_AUTOLOCK_15_MIN, CLAVIGER_AUTOLOCK_30_MIN,
                            CLAVIGER_AUTOLOCK_1_HOUR, CLAVIGER_AUTOLOCK_NEVER
                        };
                        LRESULT idx = SendMessageW(app->autolock_combo, CB_GETCURSEL, 0, 0);
                        if (idx >= 0 && (size_t)idx < ARRAYSIZE(presets)) {
                            set_autolock_timeout(app, presets[idx]);
                        }
                    }
                    return 0;
                case FORGET: forget_offline(app); update_offline_controls(app); return 0;
                case CREATE_LOCAL_VAULT: begin_local_vault_dialog(app, TRUE); return 0;
                case OPEN_LOCAL_VAULT: begin_local_vault_dialog(app, FALSE); return 0;
                case SERVER_FIELD:
                case EMAIL_FIELD:
                    if (HIWORD(wparam) == EN_CHANGE && !app->vault) update_offline_controls(app);
                    return 0;
                case LOCK: lock(app); return 0;
                case ABOUT_APP: show_about(app); return 0;
                case OPEN_HEALTH: show_health(app); return 0;
                case OPEN_IMPORT: begin_import_vault(app); return 0;
                case OPEN_GENERATOR: show_generator(app); return 0;
                case SETTINGS_BTN:
#ifdef CLAVIGER_FIXTURE_BUILD
                    if (app->fixture_route_active) {
                        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_SETTINGS, .variant = app->fixture_variant};
                        apply_fixture_route(app, &req);
                        return 0;
                    }
#endif
                    open_settings_panel(app);
                    return 0;
                case ROUTE_BACK_BTN:
#ifdef CLAVIGER_FIXTURE_BUILD
                    if (app->fixture_route_active) {
                        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_VAULT, .variant = app->fixture_variant};
                        apply_fixture_route(app, &req);
                        return 0;
                    }
#endif
                    app->settings_open = FALSE;
                    visibility(app);
                    return 0;
#ifdef CLAVIGER_FIXTURE_BUILD
                case CONFLICT_KEEP_LOCAL:
                case CONFLICT_KEEP_REMOTE:
                    if (app->fixture_route_active) {
                        ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_VAULT, .variant = CLAVIGER_FX_POPULATED};
                        apply_fixture_route(app, &req);
                    }
                    return 0;
                case FIXTURE_ITEM_BASE:
                case FIXTURE_ITEM_1:
                case FIXTURE_ITEM_2:
                case FIXTURE_ITEM_3:
                case FIXTURE_ITEM_4:
                    if (app->fixture_route_active) {
                        size_t idx = (size_t)(LOWORD(wparam) - FIXTURE_ITEM_BASE);
                        if (idx < CLAVIGER_FIXTURE_ITEM_COUNT) {
                            ClavigerRouteRequest req = {.route = CLAVIGER_ROUTE_ITEM_DETAIL, .variant = app->fixture_variant};
                            wcsncpy(req.item_id, CLAVIGER_FIXTURE_ITEMS[idx].id, ARRAYSIZE(req.item_id) - 1);
                            apply_fixture_route(app, &req);
                        }
                    }
                    return 0;
#endif
                case OPEN_EXPORT: begin_export_vault(app); return 0;
                case OPEN_FOLDERS: show_folder_menu(app); return 0;
                case FOLDER_CMD_NEW: begin_folder_op(app, 1); return 0;
                case FOLDER_CMD_RENAME: begin_folder_op(app, 2); return 0;
                case FOLDER_CMD_DELETE: begin_folder_op(app, 3); return 0;
                case SYNC: begin_sync(app); return 0;
                case SEARCH: if (HIWORD(wparam) == EN_CHANGE) populate(app); return 0;
                case VAULT_FILTER: if (HIWORD(wparam) == CBN_SELCHANGE) populate(app); return 0;
                case VAULT_TYPE: if (HIWORD(wparam) == CBN_SELCHANGE) populate(app); return 0;
                case ITEMS:
                    if (HIWORD(wparam) == LBN_SELCHANGE) {
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
                        reset_edit(app);
#endif
                        details(app);
                    }
                    return 0;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
                case VAULT_STATE: if (HIWORD(wparam) == CBN_SELCHANGE) populate(app); return 0;
                case CHANGE_STATE: begin_lifecycle(app, FALSE); return 0;
                case TRASH_ITEM: begin_lifecycle(app, TRUE); return 0;
                case PERM_DELETE_ITEM: begin_perm_delete(app); return 0;
                case EMPTY_TRASH_BTN: begin_empty_trash(app); return 0;
                case OPEN_EDIT: open_edit(app); return 0;
                case OPEN_CREATE: begin_create(app); return 0;
                case CANCEL_EDIT: cancel_edit(app); return 0;
                case SAVE_EDIT: save_edit(app); return 0;
                case ADD_ATTACHMENT: begin_attachment_change(app, ATTACHMENT_UPLOAD); return 0;
                case REMOVE_ATTACHMENT: begin_attachment_change(app, ATTACHMENT_REMOVE); return 0;
                case RETRY_ATTACHMENT: begin_attachment_change(app, ATTACHMENT_RETRY); return 0;
                case DISCARD_RECOVERY: begin_attachment_change(app, DISCARD_ATTACHMENT); return 0;
                case EDIT_KIND:
                    if (HIWORD(wparam) == CBN_SELCHANGE && app->editing && !app->pending) {
                        SetWindowTextW(app->edit_value, L"");
                        SetWindowTextW(app->edit_password, L"");
                        SendMessageW(app->edit_folder, CB_SETCURSEL, (WPARAM)-1, 0);
                        edit_controls(app, claviger_desktop_editable(app->vault, selected(app)));
                    }
                    return 0;
#endif
                case REVEAL: disclose(app, FALSE); return 0;
                case CODE: disclose(app, TRUE); return 0;
                case COPY_PASSWORD: copy_secret(app, FALSE); return 0;
                case COPY_CODE: copy_secret(app, TRUE); return 0;
                case SAVE_ATTACHMENT: choose_attachment_destination(app); return 0;
            }
            break;
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
        case WM_ITEM_CREATED: finish_create(app, (CreateJob *)lparam); return 0;
        case WM_ATTACHMENT_CHANGED: finish_attachment_change(app, (AttachmentChangeJob *)lparam); return 0;
#endif
        case WM_ATTACHMENT_READY: finish_attachment(app, (AttachmentJob *)lparam); return 0;
        case WM_VAULT_SYNCED: finish_sync(app, (SyncJob *)lparam); return 0;
        case WM_IMPORT_PREVIEW_READY: finish_import_preview(app, (ImportJob *)lparam); return 0;
        case WM_IMPORT_COMMIT_READY: finish_import_commit(app, (ImportJob *)lparam); return 0;
        case WM_VAULT_OPEN: {
            Login *job = (Login *)lparam;
            if (job->generation == app->generation) {
                app->pending = FALSE;
                EnableWindow(app->submit, TRUE);
                EnableWindow(app->unlock, TRUE);
                EnableWindow(app->local_create, TRUE);
                EnableWindow(app->local_open, TRUE);
                if (job->vault) {
                    if (job->local_mode) {
                        refresh_filters(app, job->vault);
                        app->vault = job->vault;
                        app->offline = FALSE;
                        app->local_vault = TRUE;
                        app->keep_cache = FALSE;
                        job->vault = NULL;
                        app->autolock.locked = false;
                        reset_autolock_timer(app);
                        if (job->local_path) {
                            wchar_t *wp = wide(job->local_path);
                            if (wp) { SetWindowTextW(app->status, wp); free(wp); }
                        } else {
                            SetWindowTextW(app->status, L"");
                        }
                        visibility(app);
                        populate(app);
                        SetFocus(app->search);
                    } else {
                        restore_account(app->server, job->server);
                        restore_account(app->email, job->email);
                        refresh_filters(app, job->vault);
                        app->vault = job->vault;
                        app->offline = job->offline;
                        app->keep_cache = job->remember;
                        job->vault = NULL;
                        app->autolock.locked = false;
                        reset_autolock_timer(app);
                        BOOL saved = !job->remember || desktop_cache_save(job->server, job->email, app->vault);
                        SetWindowTextW(app->status, job->offline ? L"Offline snapshot" :
                                           saved ? L"" : L"The vault opened, but its offline snapshot could not be saved.");
                        visibility(app);
                        populate(app);
                        SetFocus(app->search);
                    }
                } else {
                    SetWindowTextW(app->status, (job->local_mode && job->local_create) ?
                        claviger_tr_w(CLAVIGER_STR_ERR_LOCAL_VAULT_CREATE_FAILED) : failure(job->status));
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
                    if (app->fixture) fprintf(stderr, "Vault core status %d.\n", job->status);
#endif
                }
            }
            free_login(job);
            return 0;
        }
        case WM_TIMER:
            if ((wparam == TIMER_AUTO_LOCK || wparam == TIMER_IDLE) && app->vault &&
                claviger_autolock_is_expired(&app->autolock, autolock_now_secs())) {
                lock(app);
            }
            if (wparam == TIMER_HIDE_VALUES) {
                KillTimer(window, TIMER_HIDE_VALUES);
                size_t cur = selected(app);
                char *masked = claviger_desktop_detail_layout(app->vault, cur, NULL);
                if (masked) set_detail_with_passkeys(app, cur, masked);
                else SetWindowTextW(app->detail, L"Select a vault item.");
            }
            if (wparam == TIMER_CLIPBOARD_CLEAR) clear_clipboard_if_matching(app);
            if (wparam == TIMER_CLIPBOARD_RESTORE) restore_clipboard_if_matching(app);
            return 0;
        case WM_DESTROY:
            if (!app->smoke) {
                UnregisterHotKey(window, HOTKEY_QUICK_ACCESS);
                WTSUnRegisterSessionNotification(window);
            }
            KillTimer(window, TIMER_AUTO_LOCK);
            KillTimer(window, TIMER_CLIPBOARD_CLEAR);
            KillTimer(window, TIMER_CLIPBOARD_RESTORE);
            if (app->bg_brush) { DeleteObject(app->bg_brush); app->bg_brush = NULL; }
            if (app->input_brush) { DeleteObject(app->input_brush); app->input_brush = NULL; }
            if (app->qa_window) {
                DestroyWindow(app->qa_window);
                app->qa_window = NULL;
            }
            shred_wide(app->clipboard_secret);
            app->clipboard_secret = NULL;
            shred_wide(app->clipboard_prior);
            app->clipboard_prior = NULL;
            lock(app);
            DeleteObject(app->font);
            DeleteObject(app->label_font);
            DeleteObject(app->title_font);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
static BOOL fixture_set(HWND control, const char *value) {
    wchar_t *converted = wide(value);
    if (!converted) return FALSE;
    BOOL success = SetWindowTextW(control, converted);
    SecureZeroMemory(converted, wcslen(converted) * sizeof(wchar_t));
    free(converted);
    return success;
}

static BOOL fixture_select(App *app, const wchar_t *name) {
    LRESULT row = SendMessageW(app->list, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)name);
    if (row == LB_ERR) return FALSE;
    SendMessageW(app->list, LB_SETCURSEL, row, 0);
    SendMessageW(app->window, WM_COMMAND, MAKEWPARAM(ITEMS, LBN_SELCHANGE), (LPARAM)app->list);
    return TRUE;
}

static LRESULT fixture_filter(App *app, int choice) {
    if (SendMessageW(app->filter, CB_SETCURSEL, choice, 0) != choice) return -1;
    SendMessageW(app->window, WM_COMMAND, MAKEWPARAM(VAULT_FILTER, CBN_SELCHANGE), (LPARAM)app->filter);
    return SendMessageW(app->list, LB_GETCOUNT, 0, 0);
}

static BOOL fixture_filters(App *app) {
    LRESULT folder = SendMessageW(app->filter, CB_FINDSTRINGEXACT, (WPARAM)-1,
                                 (LPARAM)L"Claviger folder fixture");
    if (folder != VAULT_FILTER_FOLDER || fixture_filter(app, VAULT_FILTER_FAVORITES) != 1) return FALSE;
    const wchar_t *favorite = L"Claviger exact fill fixture";
    if (!fixture_select(app, favorite)) {
        favorite = L"Claviger conditional note contender";
        if (!fixture_select(app, favorite)) return FALSE;
    }
    return fixture_filter(app, (int)folder) == 1 &&
           fixture_select(app, favorite) && SetWindowTextW(app->search, L"protected") &&
           SendMessageW(app->list, LB_GETCOUNT, 0, 0) == 0 && SetWindowTextW(app->search, L"") &&
           fixture_filter(app, VAULT_FILTER_UNFILED) == 5 &&
           !fixture_select(app, favorite) && fixture_filter(app, VAULT_FILTER_ALL) == 6;
}

static void fixture_pump(App *app) {
    MSG message;
    while (PeekMessageW(&message, app->window, 0, 0, PM_REMOVE)) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    Sleep(15);
}

#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
static void fixture_view(App *app, int index) {
    SendMessageW(app->states, CB_SETCURSEL, index, 0);
    SendMessageW(app->window, WM_COMMAND, MAKEWPARAM(VAULT_STATE, CBN_SELCHANGE), (LPARAM)app->states);
}

static BOOL fixture_move(App *app, int button, const char *proof, const wchar_t *expected) {
    if (!fixture_set(app->proof, proof)) return FALSE;
    SendMessageW(app->window, WM_COMMAND, button, 0);
    ULONGLONG until = GetTickCount64() + 15000;
    while (app->pending && GetTickCount64() < until) fixture_pump(app);
    wchar_t status[256];
    GetWindowTextW(app->status, status, ARRAYSIZE(status));
    return !app->pending && !wcscmp(status, expected) && !GetWindowTextLengthW(app->proof);
}

static BOOL fixture_lifecycle(App *app, const char *password) {
    const wchar_t *name = L"Claviger protected fixture";
    if (!fixture_select(app, name) ||
        !fixture_move(app, CHANGE_STATE, "incorrect proof", L"Enter the master password to confirm this change.") ||
        !fixture_move(app, CHANGE_STATE, password, L"Item moved.") || fixture_select(app, name)) return FALSE;
    fixture_view(app, 1);
    if (!fixture_select(app, name) || IsWindowEnabled(app->reveal) ||
        !fixture_move(app, TRASH_ITEM, password, L"Item moved.") || fixture_select(app, name)) return FALSE;
    fixture_view(app, 2);
    if (!fixture_select(app, name) || IsWindowEnabled(app->code) ||
        !fixture_move(app, CHANGE_STATE, password, L"Item moved.") || fixture_select(app, name)) return FALSE;
    fixture_view(app, 1);
    if (!fixture_select(app, name) || !fixture_move(app, CHANGE_STATE, password, L"Item moved.")) return FALSE;
    fixture_view(app, 0);
    if (!fixture_select(app, name) || !fixture_set(app->proof, password)) return FALSE;
    const unsigned stale = app->stale_syncs;
    SendMessageW(app->window, WM_COMMAND, CHANGE_STATE, 0);
    if (!app->pending) return FALSE;
    SendMessageW(app->window, WM_COMMAND, LOCK, 0);
    ULONGLONG until = GetTickCount64() + 15000;
    while (app->stale_syncs == stale && GetTickCount64() < until) fixture_pump(app);
    return app->stale_syncs == stale + 1 && !app->vault &&
           SendMessageW(app->list, LB_GETCOUNT, 0, 0) == 0;
}

static BOOL fixture_edit_draft(App *app, int kind, const wchar_t *value) {
    if (!app->editing) {
        if (!(GetWindowLongPtrW(app->edit_button, GWL_STYLE) & WS_VISIBLE)) return FALSE;
        SendMessageW(app->window, WM_COMMAND, OPEN_EDIT, 0);
    }
    if (SendMessageW(app->edit_kind, CB_SETCURSEL, kind, 0) == CB_ERR) return FALSE;
    SendMessageW(app->window, WM_COMMAND, MAKEWPARAM(EDIT_KIND, CBN_SELCHANGE), (LPARAM)app->edit_kind);
    return app->editing && SetWindowTextW(kind == EDIT_PASSWORD ? app->edit_password : app->edit_value, value);
}

static BOOL fixture_password_change(App *app, const char *proof, BOOL supported) {
    if (!fixture_select(app, L"Claviger protected fixture")) return FALSE;
    SendMessageW(app->window, WM_COMMAND, OPEN_EDIT, 0);
    if (!app->editing ||
        (SendMessageW(app->edit_kind, CB_GETCOUNT, 0, 0) > EDIT_PASSWORD) != supported) return FALSE;
    if (!supported) return TRUE;
    const wchar_t *replacement = L"Synthetic desktop login password replacement";
    if (!fixture_edit_draft(app, EDIT_PASSWORD, L"") ||
        !(GetWindowLongPtrW(app->edit_password, GWL_STYLE) & ES_PASSWORD) ||
        !(GetWindowLongPtrW(app->edit_password, GWL_STYLE) & WS_VISIBLE) ||
        GetWindowTextLengthW(app->edit_password)) return FALSE;
    SetWindowTextW(app->edit_password, L"discarded fixture replacement");
    SendMessageW(app->window, WM_COMMAND, CANCEL_EDIT, 0);
    if (GetWindowTextLengthW(app->edit_password) ||
        !fixture_edit_draft(app, EDIT_PASSWORD, replacement) ||
        !fixture_move(app, SAVE_EDIT, "incorrect proof", L"Enter the master password to confirm this change.") ||
        GetWindowTextLengthW(app->edit_password) ||
        !fixture_edit_draft(app, EDIT_PASSWORD, replacement)) return FALSE;
    return fixture_move(app, SAVE_EDIT, proof, L"Item saved.") && !GetWindowTextLengthW(app->edit_password);
}

static BOOL fixture_edit_item(App *app, const char *password) {
    const wchar_t *name = L"Claviger protected Win32 edit";
    if (!fixture_select(app, L"Claviger protected fixture") ||
        !fixture_edit_draft(app, 0, name) ||
        !fixture_move(app, SAVE_EDIT, "incorrect proof", L"Enter the master password to confirm this change.") ||
        !fixture_move(app, SAVE_EDIT, password, L"Item saved.") ||
        !fixture_select(app, name) ||
        !fixture_edit_draft(app, 1, L"Claviger Win32 protected note\r\nSecond line.") ||
        !fixture_move(app, SAVE_EDIT, password, L"Item saved.") ||
        !fixture_select(app, name) || !fixture_set(app->proof, password)) return FALSE;
    SendMessageW(app->window, WM_COMMAND, REVEAL, 0);
    wchar_t detail[2048];
    GetWindowTextW(app->detail, detail, ARRAYSIZE(detail));
    BOOL notes_read = wcsstr(detail, L"Claviger Win32 protected note") && wcsstr(detail, L"Second line.");
    SecureZeroMemory(detail, sizeof(detail));
    if (!notes_read ||
        !fixture_edit_draft(app, 2, L"") ||
        !fixture_move(app, SAVE_EDIT, password, L"Item saved.") ||
        !fixture_select(app, name) ||
        !fixture_edit_draft(app, 0, L"Claviger Win32 discarded draft") ||
        !fixture_set(app->proof, password)) return FALSE;
    const unsigned stale = app->stale_syncs;
    SendMessageW(app->window, WM_COMMAND, SAVE_EDIT, 0);
    if (!app->pending) return FALSE;
    SendMessageW(app->window, WM_COMMAND, LOCK, 0);
    ULONGLONG until = GetTickCount64() + 15000;
    while (app->stale_syncs == stale && GetTickCount64() < until) fixture_pump(app);
    return app->stale_syncs == stale + 1 && !app->vault &&
           !GetWindowTextLengthW(app->edit_value);
}

static BOOL fixture_edit_stale(App *app, const char *password) {
    return fixture_select(app, L"Claviger protected fixture") &&
           fixture_edit_draft(app, 0, L"Claviger Win32 stale draft") &&
           fixture_move(app, SAVE_EDIT, password, L"The item changed. Sync the vault before trying again.") &&
           app->writes_need_sync && !IsWindowEnabled(app->edit_save);
}

static BOOL fixture_detail_contains(App *app, const wchar_t *value) {
    wchar_t detail[2048];
    GetWindowTextW(app->detail, detail, ARRAYSIZE(detail));
    BOOL found = wcsstr(detail, value) != NULL;
    SecureZeroMemory(detail, sizeof(detail));
    return found;
}

static BOOL fixture_edit_metadata(App *app, const char *password) {
    const wchar_t *name = L"Claviger protected fixture";
    if (!fixture_select(app, name) || !fixture_edit_draft(app, EDIT_MOVE_FOLDER, L"") ||
        SendMessageW(app->edit_folder, CB_GETCOUNT, 0, 0) != 1 ||
        SendMessageW(app->edit_folder, CB_SETCURSEL, 0, 0) != 0) return FALSE;
    LRESULT length = SendMessageW(app->edit_folder, CB_GETLBTEXTLEN, 0, 0);
    wchar_t folder[256] = L"Folder: ";
    if (length <= 0 || length >= (LRESULT)(ARRAYSIZE(folder) - 8) ||
        SendMessageW(app->edit_folder, CB_GETLBTEXT, 0, (LPARAM)(folder + 8)) != length) return FALSE;
    if (!fixture_move(app, SAVE_EDIT, "incorrect proof", L"Enter the master password to confirm this change.") ||
        !fixture_move(app, SAVE_EDIT, password, L"Item saved.") ||
        !fixture_select(app, name) || !fixture_detail_contains(app, folder)) return FALSE;
    if (!fixture_edit_draft(app, EDIT_FAVORITE, L"") ||
        !fixture_move(app, SAVE_EDIT, password, L"Item saved.") ||
        !fixture_select(app, name) || !fixture_detail_contains(app, L"Favorite: Yes")) return FALSE;
    if (!fixture_edit_draft(app, EDIT_UNFAVORITE, L"") ||
        !fixture_move(app, SAVE_EDIT, password, L"Item saved.") ||
        !fixture_select(app, name) || !fixture_detail_contains(app, L"Favorite: No")) return FALSE;
    if (!fixture_edit_draft(app, EDIT_REMOVE_FOLDER, L"") ||
        !fixture_move(app, SAVE_EDIT, password, L"Item saved.") ||
        !fixture_select(app, name) || !fixture_detail_contains(app, L"Folder: No folder")) return FALSE;
    SendMessageW(app->window, WM_COMMAND, LOCK, 0);
    return !app->vault && SendMessageW(app->edit_folder, CB_GETCOUNT, 0, 0) == 0;
}

static BOOL fixture_use_create(App *app, FixtureCreate *test, const wchar_t *expected_status) {
    app->fixture_create = test;
    SendMessageW(app->window, WM_COMMAND, OPEN_CREATE, 0);
    app->fixture_create = NULL;
    ULONGLONG until = GetTickCount64() + 35000;
    while (app->pending && GetTickCount64() < until) fixture_pump(app);
    wchar_t status[180];
    GetWindowTextW(app->status, status, ARRAYSIZE(status));
    return test->phase == 2 && !app->pending && !wcscmp(status, expected_status);
}

static BOOL fixture_create_items(App *app, const DesktopFixture *account) {
    if (app->cache_mode == 10) {
        FixtureCreate login = {.name = L"Win32 fixture login", .kind = VAULT_TYPE_LOGIN,
            .values = {L"win32-fixture-user", L"win32-fixture-site-password", L"https://fixture.claviger.invalid/sign-in"},
            .proof = account->password, .reject_first = TRUE};
        return fixture_use_create(app, &login,
            L"The create request could not be confirmed. Choose New item to check for a pending save.") &&
            desktop_create_pending(account->server, account->email) == 1;
    }
    FixtureCreate retry = {.proof = account->password, .retry = TRUE};
    if (!fixture_use_create(app, &retry, L"Item saved.") || !fixture_select(app, L"Win32 fixture login")) return FALSE;
    FixtureCreate cases[] = {
        {.name = L"Win32 fixture note", .kind = VAULT_TYPE_NOTE, .proof = account->password,
            .values = {L"Win32 fixture notes\r\nSecond line"}},
        {.name = L"Win32 fixture card", .kind = VAULT_TYPE_CARD, .proof = account->password,
            .values = {L"Win32 Fixture", NULL, L"4111111111111111"}},
        {.name = L"Win32 fixture identity", .kind = VAULT_TYPE_IDENTITY, .proof = account->password,
            .values = {NULL, L"Win32", NULL, L"Fixture"}},
    };
    for (size_t i = 0; i < ARRAYSIZE(cases); ++i)
        if (!fixture_use_create(app, &cases[i], L"Item saved.") || !fixture_select(app, cases[i].name)) return FALSE;
    if (desktop_create_pending(account->server, account->email) != 0) return FALSE;
    SendMessageW(app->window, WM_COMMAND, LOCK, 0);
    return !app->vault && !IsWindowVisible(app->create_button);
}

enum { FIXTURE_ATTACHMENT_UPLOAD = 13, FIXTURE_ATTACHMENT_RETRY, FIXTURE_ATTACHMENT_REMOVE };

static BOOL fixture_attachment_action(App *app, int command, const wchar_t *proof,
                                      const wchar_t *expected) {
    app->fixture_attachment_confirmed = FALSE;
    app->fixture_dialog_seen = FALSE;
    app->fixture_dialog_destination_matched = FALSE;
    app->fixture_attachment_proof = proof;
    SendMessageW(app->window, WM_COMMAND, command, 0);
    app->fixture_attachment_proof = NULL;
    ULONGLONG until = GetTickCount64() + 26000;
    while (app->pending && GetTickCount64() < until) fixture_pump(app);
    wchar_t status[256];
    GetWindowTextW(app->status, status, ARRAYSIZE(status));
    BOOL expected_file_dialog = command == ADD_ATTACHMENT;
    return !app->pending && app->fixture_attachment_confirmed == (proof != NULL) &&
        app->fixture_dialog_seen == expected_file_dialog &&
        app->fixture_dialog_destination_matched == (expected_file_dialog && proof != NULL) &&
        wcscmp(status, expected) == 0;
}

static BOOL fixture_attachment_writes(App *app, const DesktopFixture *account) {
    if (!fixture_select(app, L"Claviger protected fixture")) return FALSE;
    size_t item = selected(app);
    wchar_t *proof = wide(account->password);
    if (!proof) return FALSE;
    const wchar_t *unconfirmed = L"Attachment change unconfirmed. Retry the saved operation.";
    BOOL passed = FALSE;
    if (app->cache_mode == FIXTURE_ATTACHMENT_UPLOAD) {
        char source[4096];
        if (fixture_line(source, sizeof(source))) {
            app->fixture_attachment_source = wide(source);
            if (app->fixture_attachment_source) {
                app->fixture_cancel_dialog = TRUE;
                BOOL canceled = fixture_attachment_action(app, ADD_ATTACHMENT, NULL, L"");
                app->fixture_cancel_dialog = FALSE;
                BOOL refused = canceled && fixture_attachment_action(app, ADD_ATTACHMENT, L"incorrect fixture proof",
                    L"The master password was rejected.");
                passed = refused && fixture_attachment_action(app, ADD_ATTACHMENT, proof, unconfirmed);
                free((void *)app->fixture_attachment_source);
                app->fixture_attachment_source = NULL;
                if (!canceled) fputs("Open dialog cancellation failed.\n", stderr);
                else if (!refused) fputs("Attachment proof rejection failed.\n", stderr);
            }
        }
    } else if (app->cache_mode == FIXTURE_ATTACHMENT_REMOVE) {
        passed = fixture_attachment_action(app, REMOVE_ATTACHMENT, proof, unconfirmed);
    } else {
        passed = fixture_attachment_action(app, RETRY_ATTACHMENT, proof, L"Attachment change confirmed.");
    }
    SecureZeroMemory(proof, wcslen(proof) * sizeof(wchar_t));
    free(proof);
    if (!passed || !fixture_select(app, L"Claviger protected fixture")) return FALSE;
    item = selected(app);
    int pending = desktop_attachment_pending(account->server, account->email, app->vault, item);
    return pending == (app->cache_mode == FIXTURE_ATTACHMENT_RETRY ? 0 : 1);
}
#endif

static BOOL fixture_sync(App *app, const wchar_t *expected) {
    SendMessageW(app->window, WM_COMMAND, SYNC, 0);
    if (!app->pending) return FALSE;
    ULONGLONG until = GetTickCount64() + 12000;
    while (app->pending && GetTickCount64() < until) fixture_pump(app);
    wchar_t status[256];
    GetWindowTextW(app->status, status, ARRAYSIZE(status));
    return !app->pending && wcscmp(status, expected) == 0;
}

static BOOL attachment_fixture_attempt(App *app, const char *path, const char *proof,
                                       const wchar_t *expected) {
    if (!fixture_set(app->proof, proof)) return FALSE;
    size_t item = selected(app);
    LRESULT row = SendMessageW(app->attachment_names, CB_GETCURSEL, 0, 0);
    if (row < 0) return FALSE;
    if (app->cache_mode == 4) {
        wchar_t *destination = wide(path);
        if (!destination) return FALSE;
        app->fixture_destination = destination;
        app->fixture_dialog_seen = FALSE;
        app->fixture_dialog_destination_matched = FALSE;
        SendMessageW(app->window, WM_COMMAND, SAVE_ATTACHMENT, (LPARAM)app->attachment_save);
        app->fixture_destination = NULL;
        free(destination);
        if (!app->fixture_dialog_seen) return FALSE;
        if (app->fixture_cancel_dialog) return !app->downloading;
        if (!app->fixture_dialog_destination_matched) return FALSE;
    } else {
        size_t attachment = (size_t)SendMessageW(app->attachment_names, CB_GETITEMDATA, row, 0);
        start_attachment_download(app, item, attachment, _strdup(path));
    }
    ULONGLONG until = GetTickCount64() + 35000;
    while (app->downloading && GetTickCount64() < until) {
        MSG message;
        while (PeekMessageW(&message, app->window, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Sleep(15);
    }
    wchar_t status[256];
    GetWindowTextW(app->status, status, ARRAYSIZE(status));
    return !app->downloading && wcscmp(status, expected) == 0;
}

static int run_fixture(App *app) {
    DesktopFixture input = {0};
    if (!fixture_read(&input)) return 2;
    app->fixture = &input;
    if (app->cache_mode == 2) {
        int status = 0;
        ClavigerDesktopVault *wrong = desktop_cache_unlock(input.server, input.email, "incorrect fixture password", &status);
        claviger_desktop_close(wrong);
        if (wrong || status != 2) return 2;
    }
    if (app->cache_mode == 1) SendMessageW(app->remember, BM_SETCHECK, BST_CHECKED, 0);
    BOOL initialized = fixture_set(app->server, input.server) && fixture_set(app->email, input.email) &&
                       fixture_set(app->password, input.password);
    if (initialized) SendMessageW(app->window, WM_COMMAND, app->cache_mode == 2 ? UNLOCK_OFFLINE : SIGN_IN, 0);
    ULONGLONG until = GetTickCount64() + 35000;
    while (app->pending && GetTickCount64() < until) fixture_pump(app);
    int result = 1;
    const char *step = "reading sign-in fields";
    wchar_t value[2048];
    if (!initialized) goto done;
    step = "sign-in timeout";
    if (app->pending) goto done;
    step = "vault authentication";
    if (!app->vault) goto done;
    if (app->cache_mode == 12) {
        step = "Vault Health controls";
        SendMessageW(app->window, WM_COMMAND, OPEN_HEALTH, (LPARAM)app->health);
        GetWindowTextW(app->detail, value, ARRAYSIZE(value));
        char *selected_title = claviger_desktop_title(app->vault, selected(app));
        BOOL selected_item = selected_title && !strcmp(selected_title, "Health reused A");
        claviger_desktop_free(selected_title);
        if (app->health_checks != 1 || app->health_dialog || !selected_item || !wcsstr(value, L"Password: Hidden")) goto done;
        SendMessageW(app->window, WM_COMMAND, OPEN_HEALTH, (LPARAM)app->health);
        if (app->health_checks == 2 && !app->health_dialog && !app->vault &&
            !(GetWindowLongPtrW(app->health, GWL_STYLE) & WS_VISIBLE)) result = 0;
        goto done;
    }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    if (app->cache_mode == 6) {
        step = "lifecycle actions";
        result = fixture_lifecycle(app, input.password) ? 0 : 1;
        goto done;
    }
    if (app->cache_mode == 7 || app->cache_mode == 8) {
        step = "protected item edit";
        BOOL passed = app->cache_mode == 7 ? fixture_edit_item(app, input.password) :
                                            fixture_edit_stale(app, input.password);
        result = passed ? 0 : 1;
        goto done;
    }
    if (app->cache_mode == 9) {
        step = "protected item organization";
        result = fixture_edit_metadata(app, input.password) ? 0 : 1;
        goto done;
    }
    if (app->cache_mode == 16 || app->cache_mode == 17) {
        step = "protected password edit";
        result = fixture_password_change(app, input.password, app->cache_mode == 16) ? 0 : 1;
        goto done;
    }
    if (app->cache_mode == 10 || app->cache_mode == 11) {
        step = "item creation";
        result = fixture_create_items(app, &input) ? 0 : 1;
        goto done;
    }
    if (app->cache_mode >= FIXTURE_ATTACHMENT_UPLOAD && app->cache_mode <= FIXTURE_ATTACHMENT_REMOVE) {
        step = "attachment writer controls";
        result = fixture_attachment_writes(app, &input) ? 0 : 1;
        goto done;
    }
#endif
    if (app->cache_mode == 5) {
        step = "sync failure preservation";
        if (!fixture_select(app, L"Claviger TOTP fixture") ||
            !fixture_sync(app, L"Sync failed. Showing the previous vault.") ||
            !fixture_select(app, L"Claviger TOTP fixture")) goto done;
        step = "sync renewal and replacement";
        if (!fixture_sync(app, L"Vault synced.") || claviger_desktop_count(app->vault) != 0 ||
            SendMessageW(app->list, LB_GETCOUNT, 0, 0) != 0) goto done;
        step = "lock while sync is pending";
        SendMessageW(app->window, WM_COMMAND, SYNC, 0);
        if (!app->pending) goto done;
        SendMessageW(app->window, WM_COMMAND, LOCK, 0);
        until = GetTickCount64() + 12000;
        while (!app->stale_syncs && GetTickCount64() < until) fixture_pump(app);
        if (app->stale_syncs == 1 && !app->vault && !app->pending &&
            (GetWindowLongPtrW(app->sync, GWL_STYLE) & WS_VISIBLE) == 0) result = 0;
        goto done;
    }
    if (app->cache_mode >= 3) {
        char path[4096];
        step = "attachment selector";
        if (!fixture_line(path, sizeof(path)) ||
            !fixture_select(app, L"Claviger conditional note contender") ||
            SendMessageW(app->attachment_names, CB_GETCOUNT, 0, 0) != 1) goto done;
        SendMessageW(app->attachment_names, CB_GETLBTEXT, 0, (LPARAM)value);
        if (wcscmp(value, L"Protected attachment 1")) goto done;
        if (app->cache_mode == 4) {
            step = "attachment dialog cancellation";
            app->fixture_cancel_dialog = TRUE;
            if (!attachment_fixture_attempt(app, path, input.password, L"")) goto done;
            app->fixture_cancel_dialog = FALSE;
        }
        if (app->cache_mode == 3) {
            step = "attachment proof refusal";
            if (!attachment_fixture_attempt(app, path, "incorrect fixture proof",
                L"Enter the master password for this protected attachment.")) goto done;
        }
        step = "attachment export";
        if (!attachment_fixture_attempt(app, path, input.password, L"Attachment saved.")) goto done;
        if (app->cache_mode == 3) {
            step = "attachment no replacement";
            if (!attachment_fixture_attempt(app, path, input.password,
                L"Choose an available file in a writable folder.")) goto done;
        }
        step = "attachment lock";
        SendMessageW(app->window, WM_COMMAND, LOCK, (LPARAM)app->lock);
        if (!app->vault && SendMessageW(app->attachment_names, CB_GETCOUNT, 0, 0) == 0) result = 0;
        goto done;
    }
    if (app->cache_mode == 1) {
        GetWindowTextW(app->status, value, 2048);
        if (value[0]) { step = "offline enrollment"; goto done; }
    }
    if (app->cache_mode == 2) {
        GetWindowTextW(app->heading, value, 2048);
        if (!wcsstr(value, L"Offline vault")) { step = "offline label"; goto done; }
    }
    step = "record count";
    LRESULT count = SendMessageW(app->list, LB_GETCOUNT, 0, 0);
    if (count != 6) {
        fprintf(stderr, "Expected six native rows and found %lld.\n", (long long)count);
        goto done;
    }
    step = "folder and favorites filters";
    if (app->fixture_filters && !fixture_filters(app)) goto done;
    step = "verification code";
    if (!fixture_select(app, L"Claviger TOTP fixture")) goto done;
    SendMessageW(app->window, WM_COMMAND, CODE, (LPARAM)app->code);
    GetWindowTextW(app->detail, value, 2048);
    if (wcslen(value) != 8 || wcsspn(value, L"0123456789") != 8) goto done;
    step = "protected disclosure before proof";
    if (!fixture_select(app, L"Claviger protected fixture")) goto done;
    GetWindowTextW(app->detail, value, 2048);
    if (wcsstr(value, L"fixture-protected-password")) goto done;
    step = "protected disclosure with proof";
    SendMessageW(app->window, WM_COMMAND, REVEAL, (LPARAM)app->reveal);
    GetWindowTextW(app->detail, value, 2048);
    if (wcsstr(value, L"fixture-protected-password")) goto done;
    if (!fixture_set(app->proof, input.password)) goto done;
    SendMessageW(app->window, WM_COMMAND, REVEAL, (LPARAM)app->reveal);
    GetWindowTextW(app->detail, value, 2048);
    if (!wcsstr(value, L"fixture-protected-password")) goto done;
    step = "manual lock";
    SendMessageW(app->window, WM_COMMAND, LOCK, (LPARAM)app->lock);
    GetWindowTextW(app->detail, value, 2048);
    if (!app->vault && !value[0] && SendMessageW(app->list, LB_GETCOUNT, 0, 0) == 0 &&
        SendMessageW(app->filter, CB_GETCOUNT, 0, 0) == 0) result = 0;
    if (!result && app->cache_mode == 2) {
        SendMessageW(app->window, WM_COMMAND, FORGET, 0);
        int status = 0;
        ClavigerDesktopVault *forgotten = desktop_cache_unlock(input.server, input.email, input.password, &status);
        claviger_desktop_close(forgotten);
        if (forgotten || status != CLAVIGER_CACHE_UNAVAILABLE) { result = 1; step = "offline forget"; }
    }
done:
    app->fixture = NULL;
    SecureZeroMemory(value, sizeof(value));
    fixture_shred(&input);
    if (!result && app->cache_mode == 12) puts("Win32 Vault Health findings, navigation and lock passed.");
    else if (!result && app->cache_mode == 6) puts("Win32 lifecycle controls passed proof, Archive, Trash, Restore, Unarchive and lock.");
    else if (!result && app->cache_mode == 7) puts("Win32 editor passed wrong proof, rename, multiline notes, clear notes and lock.");
    else if (!result && app->cache_mode == 8) puts("Win32 refused to save from an older item snapshot.");
    else if (!result && app->cache_mode == 9) puts("Win32 folder and favorite controls passed proof, readback and lock.");
    else if (!result && app->cache_mode == 10) puts("Win32 retained the encrypted create plan after the reply was lost.");
    else if (!result && app->cache_mode == 11) puts("Win32 recovered the original receipt after process restart and saved four item types.");
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
    else if (!result && app->cache_mode == FIXTURE_ATTACHMENT_UPLOAD) puts("Win32 Open dialog, protected proof and pending upload passed.");
    else if (!result && app->cache_mode == FIXTURE_ATTACHMENT_REMOVE) puts("Win32 protected removal retained its pending receipt.");
    else if (!result && app->cache_mode == FIXTURE_ATTACHMENT_RETRY) puts("Win32 recovered the saved attachment receipt in a fresh process.");
    else if (!result && app->cache_mode == 16) puts("Win32 masked password editor passed proof, cancellation and save.");
    else if (!result && app->cache_mode == 17) puts("Win32 hid the password editor on the earlier server.");
#endif
    else if (!result && app->cache_mode == 5) puts("Win32 Sync now preserved the vault on failure, renewed it once, replaced the rows and discarded a response after lock.");
    else if (!result && app->cache_mode == 4) puts("Win32 Save dialog cancellation, accepted destination and protected export passed.");
    else if (!result && app->cache_mode == 3) puts("Win32 attachment selector, proof, export, no replacement and lock passed.");
    else if (!result) puts(app->cache_mode == 2 ? "Win32 passed offline reopen, password refusal, disclosure, lock and forget." :
        "Win32 vault UI passed native sign-in, six items, code, password proof and lock.");
    else fprintf(stderr, "Native fixture failed at %s.\n", step);
    if (!result && app->fixture_filters) puts("Win32 vault folder and favorite filters passed.");
    return result;
}
#endif

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR arguments, int display) {
    (void)previous;
    (void)arguments;
    int count = 0;
    wchar_t **flags = CommandLineToArgvW(GetCommandLineW(), &count);
    BOOL smoke = flags && count == 2 && wcscmp(flags[1], L"--smoke") == 0;
#ifdef CLAVIGER_FIXTURE_BUILD
    BOOL has_route_arg = flags && count == 2 && claviger_route_is_prefix_w(flags[1]);
    ClavigerRouteRequest initial_route;
    ZeroMemory(&initial_route, sizeof(initial_route));
    BOOL initial_route_valid = FALSE;
    if (has_route_arg) {
        initial_route_valid = claviger_parse_route_uri_w(flags[1], &initial_route);
        if (!initial_route_valid) {
            fputs("Invalid claviger://route URI.\n", stderr);
            LocalFree(flags);
            return 64;
        }
        HWND existing = FindWindowW(L"ClavigerVaultWindow", NULL);
        if (existing) {
            COPYDATASTRUCT cds;
            cds.dwData = CLAVIGER_COPYDATA_ROUTE;
            cds.cbData = (DWORD)((wcslen(flags[1]) + 1) * sizeof(wchar_t));
            cds.lpData = flags[1];
            DWORD_PTR result = 0;
            LRESULT sent = SendMessageTimeoutW(existing, WM_COPYDATA, 0, (LPARAM)&cds,
                                               SMTO_ABORTIFHUNG | SMTO_NORMAL, 5000, &result);
            SetForegroundWindow(existing);
            LocalFree(flags);
            return (sent && result == TRUE) ? 0 : 1;
        }
    }
#endif
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    BOOL filter_cache = flags && count == 2 && !wcscmp(flags[1], L"--fixture-filter-cache");
    BOOL filter_offline = flags && count == 2 && !wcscmp(flags[1], L"--fixture-filter-offline");
    int cache_mode = filter_cache || (flags && count == 2 && !wcscmp(flags[1], L"--fixture-cache")) ? 1 :
                     filter_offline || (flags && count == 2 && !wcscmp(flags[1], L"--fixture-offline")) ? 2 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-attachment") == 0 ? 3 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-dialog") == 0 ? 4 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-sync") == 0 ? 5 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-health") == 0 ? 12 :
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-lifecycle") == 0 ? 6 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-edit") == 0 ? 7 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-edit-stale") == 0 ? 8 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-edit-metadata") == 0 ? 9 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-create") == 0 ? 10 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-create-recover") == 0 ? 11 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-attachment-upload") == 0 ? FIXTURE_ATTACHMENT_UPLOAD :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-attachment-retry") == 0 ? FIXTURE_ATTACHMENT_RETRY :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-attachment-remove") == 0 ? FIXTURE_ATTACHMENT_REMOVE :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-password-change") == 0 ? 16 :
                     flags && count == 2 && wcscmp(flags[1], L"--fixture-password-change-unsupported") == 0 ? 17 :
#endif
                     0;
    BOOL fixture = cache_mode || (flags && count == 2 && wcscmp(flags[1], L"--fixture") == 0);
    if (fixture) smoke = TRUE;
#endif
    if (flags) LocalFree(flags);
    if (smoke) fputs("Starting the Win32 fixture window.\n", stdout);
    INITCOMMONCONTROLSEX controls = {sizeof(controls), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    const wchar_t name[] = L"ClavigerVaultWindow";
    WNDCLASSEXW window_class = {0};
    window_class.cbSize = sizeof(window_class);
    window_class.lpfnWndProc = window_proc;
    window_class.hInstance = instance;
    window_class.lpszClassName = name;
    window_class.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    window_class.hCursor = LoadCursorW(NULL, IDC_ARROW);
    window_class.hIcon = LoadImageW(instance, MAKEINTRESOURCEW(IDI_CLAVIGER), IMAGE_ICON,
                                   GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), 0);
    window_class.hIconSm = LoadImageW(instance, MAKEINTRESOURCEW(IDI_CLAVIGER), IMAGE_ICON,
                                     GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    if (!RegisterClassExW(&window_class)) return 1;
    WNDCLASSEXW qa_class = {0};
    qa_class.cbSize = sizeof(qa_class);
    qa_class.lpfnWndProc = qa_window_proc;
    qa_class.hInstance = instance;
    qa_class.lpszClassName = L"ClavigerQuickAccessWindow";
    qa_class.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    qa_class.hCursor = LoadCursorW(NULL, IDC_ARROW);
    if (!RegisterClassExW(&qa_class)) return 1;
    App app = {.smoke = smoke};
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    app.cache_mode = cache_mode;
    app.fixture_filters = filter_cache || filter_offline;
#endif
    DWORD ex_style = claviger_i18n_is_rtl(claviger_i18n_get_locale()) ? WS_EX_LAYOUTRTL : 0;
    HWND window = CreateWindowExW(ex_style, name, claviger_tr_w(CLAVIGER_STR_APP_TITLE), WS_OVERLAPPEDWINDOW,
                                  CW_USEDEFAULT, CW_USEDEFAULT, 920, 600, NULL, NULL, instance, &app);
    if (!window) return 1;
#ifdef CLAVIGER_DESKTOP_FIXTURE_BUILD
    if (fixture) {
        layout(&app);
        int result = run_fixture(&app);
        DestroyWindow(window);
        return result;
    }
#endif
    if (smoke) {
        layout(&app);
        UpdateWindow(window);
        wchar_t title[128];
        GetWindowTextW(app.heading, title, 128);
        BOOL healthy = IsWindow(app.server) && IsWindow(app.password) && IsWindow(app.list) &&
                       wcsstr(title, L"Sign in") != NULL && app.vault == NULL;
        DestroyWindow(window);
        if (healthy) fputs("Win32 sign-in window and controls passed stand-alone construction.\n", stdout);
        return healthy ? 0 : 1;
    }
    ShowWindow(window, display);
#ifdef CLAVIGER_FIXTURE_BUILD
    if (initial_route_valid) {
        apply_fixture_route(&app, &initial_route);
        UpdateWindow(window);
    }
#endif
    MSG message = {0};
    while (GetMessageW(&message, NULL, 0, 0) > 0) {
        if (app.qa_window && IsWindowVisible(app.qa_window) &&
            (message.hwnd == app.qa_window || IsChild(app.qa_window, message.hwnd)) &&
            (message.message == WM_KEYDOWN || message.message == WM_SYSKEYDOWN)) {
            if (qa_handle_key(&app, message.wParam)) continue;
        }
        if (app.vault && message.message == WM_KEYDOWN && (GetKeyState(VK_CONTROL) & 0x8000)) {
            BOOL shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
            if (message.wParam == 'F' && !shift) {
                SetFocus(app.search);
                continue;
            }
            if (message.wParam == 'G' && !shift) {
                show_generator(&app);
                continue;
            }
            if (message.wParam == 'L' && !shift) {
                lock(&app);
                continue;
            }
            if (message.wParam == 'C' && shift) {
                copy_secret(&app, FALSE);
                continue;
            }
#ifdef CLAVIGER_DESKTOP_WRITE_BUILD
            if (message.wParam == 'N' && !shift) {
                begin_create(&app);
                continue;
            }
            if (message.wParam == 'E' && !shift) {
                open_edit(&app);
                continue;
            }
#endif
        }
        if (!IsDialogMessageW(window, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    return (int)message.wParam;
}
