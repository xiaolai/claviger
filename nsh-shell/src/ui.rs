use nsh_base::{ButtonElement, button, input, theme};
use nsh_core::prelude::*;
use serde::Deserialize;
use serde_json::json;

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
struct Snapshot {
    phase: String,
    account: String,
    pending: bool,
    banner: String,
    freshness: String,
    items: Vec<Item>,
    folders: Vec<Folder>,
    selected: Option<String>,
    detail: Option<Detail>,
    can_create_item: bool,
}

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Item {
    id: String,
    name: String,
    kind: String,
    favorite: bool,
    #[serde(rename = "folderID")]
    folder_id: Option<String>,
}

#[derive(Clone, Default, Deserialize, PartialEq)]
struct Folder {
    id: String,
    name: String,
}

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Detail {
    id: String,
    name: String,
    kind: String,
    reprompt: bool,
    fields: Vec<Field>,
    has_totp: bool,
    showing_totp: bool,
    #[serde(default)]
    can_edit: bool,
}

#[derive(Clone, Deserialize, PartialEq)]
struct Field {
    id: String,
    label: String,
    secret: bool,
    revealed: bool,
}

fn action(kind: &'static str) {
    host_post(super::ACTION, json!({ "kind": kind }));
}

fn item_action(kind: &'static str, item: &str, field: Option<&str>) {
    host_post(
        super::ACTION,
        json!({ "kind": kind, "item": item, "field": field }),
    );
}

fn label(value: impl IntoReactive<SharedString>) -> Text {
    text(value).text_color(move || theme().foreground)
}

fn secondary(value: impl IntoReactive<SharedString>) -> Text {
    text(value)
        .text_size(px(12.))
        .text_color(move || theme().muted_foreground)
}

fn control(value: impl IntoReactive<SharedString>, method: impl Fn() + 'static) -> ButtonElement {
    button()
        .px_3()
        .py_2()
        .rounded(px(6.))
        .border_1()
        .border_color(move || theme().border)
        .bg(move || theme().background)
        .hover(|s| s.bg(move || theme().muted))
        .focus_visible(|s| s.border_color(move || theme().primary))
        .active(|s| s.opacity(0.75))
        .disabled_style(|s| s.opacity(0.45))
        .on_press(method)
        .child(label(value))
}

#[component]
pub fn Shell() -> impl IntoElement {
    let state = signal(Snapshot::default());
    let query = signal(String::new());
    let search_ref = element_ref();
    let focus_ref = search_ref.clone();
    on_host_event(super::STATE, move |payload| {
        if let Ok(next) = serde_json::from_value::<Snapshot>(payload.clone()) {
            if next.phase != "open" {
                query.set(String::new());
            }
            state.set(next);
        }
    });
    on_host_event(super::FOCUS, move |_| focus_ref.focus());
    let open = computed(move || state.with(|v| v.phase == "open"));
    view()
        .flex_1()
        .bg(move || theme().background)
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .p_4()
                .border_b_1()
                .border_b_color(move || theme().border)
                .child(
                    label("Claviger")
                        .text_size(px(20.))
                        .font_weight(FontWeight::SEMIBOLD),
                )
                .child(when(
                    move || open.get(),
                    move || {
                        view()
                            .flex_row()
                            .gap_2()
                            .child(when(
                                move || state.with(|v| v.can_create_item),
                                move || {
                                    control("New Item", || action("createItem"))
                                        .test_id("vault-create-item")
                                        .disabled(move || state.with(|v| v.pending))
                                },
                            ))
                            .child(
                                control("Sync", || action("sync"))
                                    .disabled(move || state.with(|v| v.pending)),
                            )
                            .child(control("Password Generator", || action("generator")))
                            .child(control("Lock", || action("lock")).test_id("vault-lock"))
                    },
                )),
        )
        .child(when(
            move || state.with(|v| !v.banner.is_empty()),
            move || {
                view()
                    .px_4()
                    .py_2()
                    .border_b_1()
                    .border_b_color(move || theme().border)
                    .child(secondary(move || {
                        SharedString::from(state.with(|v| v.banner.clone()))
                    }))
            },
        ))
        .child(when(move || !open.get(), move || entry(state)))
        .child(when(
            move || open.get(),
            move || vault(state, query, search_ref.clone()),
        ))
}

fn entry(state: Signal<Snapshot>) -> impl IntoElement {
    let phase = computed(move || state.with(|v| v.phase.clone()));
    let locked = move || phase.with(|p| p == "locked");
    let ready = move || phase.with(|p| p == "locked" || p == "signedOut");
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_3()
        .p_4()
        .child(
            label(move || {
                if !ready() {
                    "Loading vault…"
                } else if locked() {
                    "Unlock your vault"
                } else {
                    "Sign in to your vault"
                }
            })
            .text_size(px(30.))
            .font_weight(FontWeight::SEMIBOLD),
        )
        .child(secondary(move || {
            SharedString::from(state.with(|v| v.account.clone()))
        }))
        .child(when(ready, move || {
            view()
                .flex_row()
                .gap_2()
                .child(when(locked, move || {
                    control("Unlock", || action("authenticate"))
                        .disabled(move || state.with(|v| v.pending))
                        .test_id("vault-unlock")
                }))
                .child(when(
                    move || !locked(),
                    move || {
                        control("Sign In", || action("authenticate"))
                            .disabled(move || state.with(|v| v.pending))
                            .test_id("vault-sign-in")
                    },
                ))
        }))
}

fn vault(
    state: Signal<Snapshot>,
    query: Signal<String>,
    search_ref: ElementRef,
) -> impl IntoElement {
    let item_filter = signal(None::<SharedString>);
    let folder_filter = signal(None::<String>);
    let show_folders = signal(false);
    let active_folder = computed(move || {
        folder_filter
            .get()
            .filter(|id| state.with(|vault| vault.folders.iter().any(|folder| folder.id == *id)))
    });
    let filtered = computed(move || {
        let needle = query.with(|q| q.trim().to_lowercase());
        let filter = item_filter.get();
        let folder = active_folder.get();
        state.with(|v| {
            v.items
                .iter()
                .filter(|item| {
                    folder
                        .as_ref()
                        .is_none_or(|id| item.folder_id.as_ref() == Some(id))
                        && matches_filter(item, filter.as_deref(), &needle)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let filter_changed = move || {
        action("activity");
        if let Some(selected) = state.with(|v| v.selected.clone())
            && !filtered.with(|items| items.iter().any(|item| item.id == selected))
        {
            item_action("clearSelection", &selected, None);
        }
    };
    view()
        .flex_1()
        .flex_row()
        .child(
            view()
                .w(px(278.))
                .flex_shrink_0()
                .border_r_1()
                .border_r_color(move || theme().border)
                .bg(move || theme().muted)
                .child(
                    view()
                        .p_3()
                        .gap_2()
                        .child(
                            input()
                                .placeholder("Search vault")
                                .label("Search vault")
                                .test_id("vault-search")
                                .value(move || query.get())
                                .element_ref(&search_ref)
                                .on_change(move |value: &str| {
                                    query.set(value.to_owned());
                                    filter_changed();
                                })
                                .on_submit(move |_: &str| {
                                    if let Some(first) =
                                        filtered.with(|items| items.first().cloned())
                                    {
                                        item_action("select", &first.id, None);
                                    }
                                })
                                .px_3()
                                .py_2()
                                .min_h(px(32.))
                                .rounded(px(6.))
                                .border_1()
                                .border_color(move || theme().border)
                                .focus(|s| s.border_color(move || theme().primary))
                                .bg(move || theme().background)
                                .text_color(move || theme().foreground),
                        )
                        .child(
                            view().flex_row().flex_wrap().gap_1().children(
                                [
                                    (None, "All items", "vault-filter-all"),
                                    (Some("Login"), "Logins", "vault-filter-logins"),
                                    (Some("Secure note"), "Notes", "vault-filter-notes"),
                                    (Some("Card"), "Cards", "vault-filter-cards"),
                                    (Some("Identity"), "Identities", "vault-filter-identities"),
                                    (Some("Favorites"), "Favorites", "vault-filter-favorites"),
                                ]
                                .map(|(kind, title, identity)| {
                                    let selected =
                                        move || item_filter.with(|v| v.as_deref() == kind);
                                    button()
                                        .test_id(identity)
                                        .accessibility_label(title)
                                        .selected(selected)
                                        .px_2()
                                        .py_1()
                                        .rounded(px(5.))
                                        .border_1()
                                        .border_color(move || {
                                            if selected() {
                                                theme().primary
                                            } else {
                                                theme().border
                                            }
                                        })
                                        .bg(move || {
                                            if selected() {
                                                theme().accent
                                            } else {
                                                theme().background
                                            }
                                        })
                                        .focus_visible(|s| s.border_color(move || theme().primary))
                                        .on_press(move || {
                                            item_filter.set(kind.map(SharedString::from));
                                            filter_changed();
                                        })
                                        .child(secondary(title))
                                }),
                            ),
                        )
                        .child(when(
                            move || state.with(|v| !v.folders.is_empty()),
                            move || {
                                view()
                                    .gap_1()
                                    .child(
                                        control(
                                            move || {
                                                active_folder.with(|active| {
                                                    state.with(|vault| {
                                                        vault
                                                            .folders
                                                            .iter()
                                                            .find(|folder| {
                                                                Some(&folder.id) == active.as_ref()
                                                            })
                                                            .map_or_else(
                                                                || SharedString::from("Folders"),
                                                                |folder| {
                                                                    SharedString::from(
                                                                        folder.name.clone(),
                                                                    )
                                                                },
                                                            )
                                                    })
                                                })
                                            },
                                            move || {
                                                show_folders.set(!show_folders.get());
                                                action("activity");
                                            },
                                        )
                                        .test_id("vault-folders")
                                        .selected(
                                            move || {
                                                show_folders.get()
                                                    || active_folder.with(Option::is_some)
                                            },
                                        ),
                                    )
                                    .child(when(
                                        move || show_folders.get(),
                                        move || {
                                            view()
                                                .gap_1()
                                                .child(
                                                    control("All folders", move || {
                                                        folder_filter.set(None);
                                                        show_folders.set(false);
                                                        filter_changed();
                                                    })
                                                    .test_id("vault-folder-all"),
                                                )
                                                .child(
                                                    virtual_list(
                                                        move || state.with(|v| v.folders.len()),
                                                        move |at| {
                                                            let current = computed(move || {
                                                                state.with(|v| {
                                                                    v.folders
                                                                        .get(at.index())
                                                                        .cloned()
                                                                        .unwrap_or_default()
                                                                })
                                                            });
                                                            button()
                                                                .px_2()
                                                                .py_1()
                                                                .selected(move || {
                                                                    active_folder.with(|id| {
                                                                        id.as_ref()
                                                                            == Some(
                                                                                &current.get().id,
                                                                            )
                                                                    })
                                                                })
                                                                .accessibility_label(move || {
                                                                    SharedString::from(
                                                                        current.get().name,
                                                                    )
                                                                })
                                                                .on_press(move || {
                                                                    let id = current.get().id;
                                                                    if !id.is_empty() {
                                                                        folder_filter.set(Some(id));
                                                                        show_folders.set(false);
                                                                        filter_changed();
                                                                    }
                                                                })
                                                                .child(
                                                                    label(move || {
                                                                        SharedString::from(
                                                                            current.get().name,
                                                                        )
                                                                    })
                                                                    .number_of_lines(1),
                                                                )
                                                        },
                                                    )
                                                    .keys(move || {
                                                        state.with(|v| {
                                                            v.folders
                                                                .iter()
                                                                .map(|folder| folder.id.clone())
                                                                .collect::<Vec<_>>()
                                                        })
                                                    })
                                                    .estimated_item_size(px(26.))
                                                    .h(move || {
                                                        px((state.with(|v| v.folders.len()).min(5)
                                                            * 26)
                                                            as f32)
                                                    }),
                                                )
                                        },
                                    ))
                            },
                        ))
                        .child(secondary(move || {
                            SharedString::from(state.with(|v| v.freshness.clone()))
                        })),
                )
                .child(
                    virtual_list(
                        move || filtered.with(Vec::len),
                        move |at| {
                            let item = computed(move || {
                                filtered.with(|items| {
                                    items.get(at.index()).cloned().unwrap_or_default()
                                })
                            });
                            button()
                                .accessibility_label(move || {
                                    SharedString::from(item.with(|v| v.name.clone()))
                                })
                                .px_3()
                                .py_2()
                                .min_h(px(52.))
                                .gap_1()
                                .bg(move || {
                                    if state.with(|v| {
                                        v.selected.as_deref() == Some(item.get().id.as_str())
                                    }) {
                                        theme().accent
                                    } else {
                                        theme().muted
                                    }
                                })
                                .hover(|s| s.bg(move || theme().accent))
                                .focus_visible(|s| {
                                    s.border_1().border_color(move || theme().primary)
                                })
                                .on_press(move || {
                                    item.with(|item| item_action("select", &item.id, None))
                                })
                                .child(
                                    label(move || {
                                        SharedString::from(item.with(|v| v.name.clone()))
                                    })
                                    .number_of_lines(1),
                                )
                                .child(secondary(move || {
                                    SharedString::from(item.with(|v| v.kind.clone()))
                                }))
                        },
                    )
                    .keys(move || {
                        filtered
                            .with(|items| items.iter().map(|i| i.id.clone()).collect::<Vec<_>>())
                    })
                    .estimated_item_size(px(52.))
                    .test_id("vault-items")
                    .flex_1()
                    .empty(
                        secondary(move || {
                            if query.with(String::is_empty)
                                && item_filter.with(Option::is_none)
                                && active_folder.with(Option::is_none)
                            {
                                "No supported items"
                            } else {
                                "No results"
                            }
                        })
                        .p_3(),
                    ),
                ),
        )
        .child(view().flex_1().child(dynamic(move || {
            if let Some(detail) = state.with(|v| v.detail.clone()) {
                return details(detail).into_element();
            }
            view()
                .flex_1()
                .items_center()
                .justify_center()
                .child(secondary("Select an item"))
                .into_element()
        })))
}

fn matches_filter(item: &Item, filter: Option<&str>, query: &str) -> bool {
    let matches_category = match filter {
        Some("Favorites") => item.favorite,
        Some(kind) => item.kind == kind,
        None => true,
    };
    matches_category
        && (item.name.to_lowercase().contains(query) || item.kind.to_lowercase().contains(query))
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    #[test]
    fn item_scope_and_search_are_combined() {
        let login = Item {
            name: "Fixture login".into(),
            kind: "Login".into(),
            favorite: true,
            ..Default::default()
        };
        let card = Item {
            name: "Fixture card".into(),
            kind: "Card".into(),
            ..Default::default()
        };
        assert!(matches_filter(&login, None, "fixture"));
        assert!(matches_filter(&login, Some("Login"), "fixture"));
        assert!(matches_filter(&login, Some("Favorites"), "login"));
        assert!(matches_filter(&card, Some("Card"), "fixture"));
        assert!(!matches_filter(&card, Some("Favorites"), "fixture"));
        assert!(!matches_filter(&login, Some("Card"), "fixture"));
        assert!(!matches_filter(&login, Some("Favorites"), "absent"));
    }
}

fn details(detail: Detail) -> impl IntoElement {
    let mut group = view().gap_3().p_4().child(secondary(detail.kind)).child(
        label(detail.name)
            .text_size(px(28.))
            .font_weight(FontWeight::SEMIBOLD),
    );
    if detail.reprompt {
        group = group.child(secondary("Master password required for protected actions"));
    }
    if detail.can_edit {
        let item = detail.id.clone();
        group = group.child(
            control("Edit Item", move || item_action("editItem", &item, None))
                .test_id("vault-edit-item"),
        );
    }
    for field in detail.fields {
        let item = detail.id.clone();
        let field_id = field.id.clone();
        let field_label = field.label.clone();
        let mut row = view()
            .flex_row()
            .items_center()
            .gap_2()
            .min_h(px(46.))
            .py_2()
            .border_t_1()
            .border_t_color(move || theme().border)
            .child(label(SharedString::from(field.label)).flex_1());
        if field.secret {
            let kind = if field.revealed { "hide" } else { "reveal" };
            let show = if field.revealed { "Hide" } else { "Reveal" };
            row = row.child(
                control(show, move || item_action(kind, &item, Some(&field_id)))
                    .accessibility_label(SharedString::from(format!("{show} {field_label}")))
                    .test_id(&format!("{kind}-{}", field.id)),
            );
        } else {
            let item = detail.id.clone();
            let field_id = field.id.clone();
            row = row.child(
                control("View", move || item_action("view", &item, Some(&field_id)))
                    .accessibility_label(SharedString::from(format!("View {field_label}")))
                    .test_id(&format!("view-{}", field.id)),
            );
        }
        let item = detail.id.clone();
        let copy_id = format!("copy-{}", field.id);
        row = row.child(
            control("Copy", move || item_action("copy", &item, Some(&field.id)))
                .accessibility_label(SharedString::from(format!("Copy {field_label}")))
                .test_id(&copy_id),
        );
        group = group.child(row);
    }
    if detail.has_totp {
        let item = detail.id.clone();
        let show = if detail.showing_totp {
            "Hide Code"
        } else {
            "Show Code"
        };
        let method = if detail.showing_totp {
            "hideTOTP"
        } else {
            "showTOTP"
        };
        group = group.child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .py_2()
                .border_t_1()
                .border_t_color(move || theme().border)
                .child(label("One-time code").flex_1())
                .child(
                    control(show, move || item_action(method, &item, None))
                        .test_id("toggle-item-totp"),
                )
                .child(
                    control("Copy Code", move || {
                        item_action("copyTOTP", &detail.id, None)
                    })
                    .test_id("copy-item-totp"),
                ),
        );
    }
    scroll().flex_1().child(group)
}
