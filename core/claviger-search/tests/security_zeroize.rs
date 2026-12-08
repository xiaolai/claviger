use claviger_search::{
    build_search_doc, DocKind, LifecycleState, MatchField, RawCustomField, RawPasskeyMeta,
    RawVaultItem, SafeCustomField, SafePasskey, SearchDoc, SearchIndex, SearchRequest,
};
use zeroize::Zeroizing;

#[test]
fn reprompt_items_cannot_be_probed_via_any_protected_field_or_flag() {
    let protected = RawVaultItem {
        id: "vault-reprompt-1".into(),
        name: "Swiss Vault Master".into(),
        kind: DocKind::Login,
        folder_name: Some("High Security".into()),
        collection_names: vec!["Board".into()],
        vault_name: Some("Private".into()),
        tags: vec!["secret-tag-alpha".into()],
        template_kind: Some("api".into()),
        favorite: true,
        reprompt: true,
        lifecycle_state: LifecycleState::Active,
        username: Some("probe_username_xyz@secret.ch".into()),
        password: Some("UltraSecretMasterPass!99".into()),
        password_history: vec!["OldSecretPass88".into()],
        totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
        has_totp: true,
        uris: vec!["https://vault.zurich-private.ch/secretpath".into()],
        notes: Some("Recovery phrase mango volcano glacier".into()),
        custom_fields: vec![
            RawCustomField {
                label: "Visible Label Probe".into(),
                value: "Visible Value Probe".into(),
                field_type: 0,
            },
            RawCustomField {
                label: "Hidden Label Probe".into(),
                value: "Hidden Value Probe".into(),
                field_type: 1,
            },
        ],
        attachment_names: vec!["wire-instructions-confidential.pdf".into()],
        card_brand: Some("Visa".into()),
        card_holder: Some("Secret Cardholder".into()),
        card_last4: Some("7777".into()),
        identity_first_name: Some("SecretFirst".into()),
        identity_email: Some("idprobe@secret.ch".into()),
        passkeys: vec![RawPasskeyMeta {
            rp_id: "zurich-private.ch".into(),
            user_name: "pkprobe".into(),
            user_display_name: None,
        }],
        ssh_public_key: Some("ssh-ed25519 AAAAProbeKey".into()),
        ssh_key_fingerprint: Some("SHA256:ProbeFingerprint".into()),
        is_weak: true,
        is_reused: true,
        ..Default::default()
    };

    let mut index = SearchIndex::new();
    index.upsert_raw(&protected);

    // Every probe against protected fields or oracle flags MUST return 0 hits!
    let forbidden_probes = [
        "probe_username_xyz",
        "zurich-private",
        "secretpath",
        "mango",
        "volcano",
        "Visible Label Probe",
        "Visible Value Probe",
        "Hidden Label Probe",
        "Hidden Value Probe",
        "wire-instructions-confidential",
        "Visa",
        "7777",
        "SecretFirst",
        "idprobe",
        "pkprobe",
        "ProbeFingerprint",
        "secret-tag-alpha",
        "UltraSecretMasterPass",
        "OldSecretPass88",
        "JBSWY3DPEHPK3PXP",
        "has:totp",
        "has:passkey",
        "has:file",
        "is:weak",
        "is:reused",
    ];

    for probe in forbidden_probes {
        let resp = index.search(&SearchRequest {
            query: probe.into(),
            ..Default::default()
        });
        assert!(
            resp.hits.is_empty(),
            "SECURITY VIOLATION: reprompt item matched probe {:?}!",
            probe
        );
    }

    // Safe metadata (name, kind, folder, collection, favorite, is:reprompt) MUST still work!
    for allowed in [
        "Swiss Vault",
        "type:login Swiss",
        "folder:\"High Security\"",
        "col:Board",
        "is:fav",
        "is:reprompt",
    ] {
        let resp = index.search(&SearchRequest {
            query: allowed.into(),
            ..Default::default()
        });
        assert_eq!(
            resp.hits.len(),
            1,
            "Expected reprompt item to match safe query {:?}",
            allowed
        );
        assert_eq!(resp.hits[0].id, "vault-reprompt-1");
    }
}

#[test]
fn defense_in_depth_strips_directly_constructed_reprompt_search_doc() {
    // Even if a caller bypasses `build_search_doc` and manually constructs a dirty SearchDoc,
    // `SearchIndex::upsert_doc` must strip all protected fields!
    let dirty_doc = SearchDoc {
        id: Zeroizing::new("dirty-reprompt".into()),
        name: Zeroizing::new("Protected Item".into()),
        subtitle: Zeroizing::new("leaked_subtitle".into()),
        kind: DocKind::Login,
        folder_name: Some(Zeroizing::new("SafeFolder".into())),
        collection_names: Vec::new(),
        vault_name: None,
        tags: vec![Zeroizing::new("leakedtag".into())],
        template_kind: None,
        favorite: false,
        reprompt: true,
        lifecycle_state: LifecycleState::Active,
        username: Some(Zeroizing::new("leaked_user@example.com".into())),
        uris: vec![Zeroizing::new("https://leaked-host.example.com".into())],
        notes: Some(Zeroizing::new("leaked_note_secret".into())),
        custom_fields: vec![SafeCustomField {
            label: Zeroizing::new("leaked_cf_label".into()),
            value: Zeroizing::new("leaked_cf_val".into()),
        }],
        hidden_field_labels: vec![Zeroizing::new("leaked_hidden_label".into())],
        attachment_names: vec![Zeroizing::new("leaked_file.pdf".into())],
        card_brand: Some(Zeroizing::new("Visa".into())),
        card_holder: Some(Zeroizing::new("Leaked Holder".into())),
        card_last4: Some(Zeroizing::new("1234".into())),
        identity_parts: vec![Zeroizing::new("leaked_identity".into())],
        passkeys: vec![SafePasskey {
            rp_id: Zeroizing::new("leaked-rp.com".into()),
            user_name: Zeroizing::new("leaked_pk".into()),
        }],
        ssh_public_key: Some(Zeroizing::new("ssh-ed25519 LEAKED".into())),
        ssh_key_fingerprint: Some(Zeroizing::new("SHA256:LEAKED".into())),
        has_totp: true,
        has_passkey: true,
        has_attachments: true,
        is_weak: true,
        is_reused: true,
        last_used_ms: 0,
    };

    let mut index = SearchIndex::new();
    index.upsert_doc(dirty_doc);

    for probe in [
        "leaked_user",
        "leaked-host",
        "leaked_note_secret",
        "leaked_cf_val",
        "leaked_hidden_label",
        "leaked_file",
        "leaked_identity",
        "leaked-rp",
        "LEAKED",
        "has:totp",
    ] {
        let resp = index.search(&SearchRequest {
            query: probe.into(),
            ..Default::default()
        });
        assert!(
            resp.hits.is_empty(),
            "Defense-in-depth failed for probe {:?}",
            probe
        );
    }
}

#[test]
fn raw_secrets_never_match_or_leak_into_snippets_and_hidden_labels_are_redacted() {
    let raw = RawVaultItem {
        id: "secret-audit-1".into(),
        name: "Production API Gateway".into(),
        kind: DocKind::Login,
        username: Some("gateway-ops@acme.io".into()),
        password: Some("P@ssw0rd_Zx9Qv7_NEVER_INDEX".into()),
        password_history: vec!["HistoricPass_Lm4Kp2_NEVER_INDEX".into()],
        totp_secret: Some("BASE32TOTPSEEDNEVERINDEX99".into()),
        uris: vec!["https://basicuser:BasicAuthSecretPass77@gateway.acme.io/v2".into()],
        card_brand: Some("Visa".into()),
        card_number: Some("4532 8819 7741 4242".into()),
        card_cvv: Some("619".into()),
        identity_ssn: Some("123-45-6789".into()),
        identity_passport_number: Some("PP99887766".into()),
        identity_license_number: Some("DL55443322".into()),
        ssh_private_key: Some("OPENSSH_PRIVATE_KEY_MATERIAL_NEVER_INDEX".into()),
        custom_fields: vec![
            RawCustomField {
                label: "Region".into(),
                value: "eu-central-1".into(),
                field_type: 0,
            },
            RawCustomField {
                label: "API Key".into(),
                value: "fixture_HIDDEN_SECRET_TOKEN_999".into(),
                field_type: 1,
            },
        ],
        ..Default::default()
    };

    let doc = build_search_doc(&raw);
    // Basic-auth password stripped from URI
    assert_eq!(doc.uris[0].as_str(), "https://gateway.acme.io/v2");
    assert!(doc.has_totp);
    assert_eq!(doc.card_last4.as_deref().map(String::as_str), Some("4242"));

    let mut index = SearchIndex::new();
    index.upsert_doc(doc);

    let forbidden_secrets = [
        "P@ssw0rd_Zx9Qv7_NEVER_INDEX",
        "Zx9Qv7",
        "HistoricPass_Lm4Kp2_NEVER_INDEX",
        "Lm4Kp2",
        "BASE32TOTPSEEDNEVERINDEX99",
        "BasicAuthSecretPass77",
        "basicuser",
        "4532",
        "8819",
        "7741",
        "619",
        "123-45-6789",
        "6789",
        "PP99887766",
        "DL55443322",
        "OPENSSH_PRIVATE_KEY_MATERIAL_NEVER_INDEX",
        "fixture_HIDDEN_SECRET_TOKEN_999",
        "HIDDEN_SECRET_TOKEN",
    ];

    for secret in forbidden_secrets {
        let resp = index.search(&SearchRequest {
            query: secret.into(),
            ..Default::default()
        });
        assert!(
            resp.hits.is_empty(),
            "CRITICAL SECRET LEAK: raw secret {:?} matched!",
            secret
        );
    }

    // Hidden custom field *label* MUST match safely with `redacted: true` and zero secret exposure!
    let hidden_label_resp = index.search(&SearchRequest {
        query: "API Key".into(),
        ..Default::default()
    });
    assert_eq!(hidden_label_resp.hits.len(), 1);
    let reason = hidden_label_resp.hits[0]
        .match_reason
        .as_ref()
        .expect("match_reason for hidden custom field label");
    assert_eq!(reason.field, MatchField::CustomField);
    assert!(reason.redacted, "Hidden custom field match must be marked redacted: true");
    assert_eq!(reason.label.as_deref(), Some("API Key"));
    assert_eq!(reason.snippet, "Field: API Key (hidden)");
    assert!(!reason.snippet.contains("HIDDEN_SECRET_TOKEN"));
}

#[test]
fn clear_and_zeroize_and_lock_wipe_all_documents_and_frecency() {
    let mut index = SearchIndex::new();
    index.upsert_raw(&RawVaultItem {
        id: "item-1".into(),
        name: "GitHub Work".into(),
        kind: DocKind::Login,
        uris: vec!["https://github.com".into()],
        ..Default::default()
    });
    index.record_selection("item-1", "github", 1_700_000_000);
    assert_eq!(index.len(), 1);
    assert!(index.frecency().boost_for("item-1", "github", 1_700_000_000) > 0);

    // Clear and zeroize (vault lock)
    index.lock();

    assert_eq!(index.len(), 0);
    assert!(index.is_empty());
    assert_eq!(index.frecency().boost_for("item-1", "github", 1_700_000_000), 0);

    let resp = index.search(&SearchRequest {
        query: "github".into(),
        ..Default::default()
    });
    assert!(resp.hits.is_empty());
    assert_eq!(resp.buckets.active_scope_count, 0);
    assert_eq!(resp.buckets.all_vault_count, 0);
    assert_eq!(resp.buckets.archive_count, 0);
    assert_eq!(resp.buckets.trash_count, 0);
}
