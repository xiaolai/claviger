use claviger_search::{
    build_search_doc, DocKind, FrecencyStore, LifecycleState, MatchField, RawCustomField,
    RawPasskeyMeta, RawVaultItem, SearchContext, SearchIndex, SearchRequest, SearchScope,
};

fn build_golden_vault() -> Vec<RawVaultItem> {
    vec![
        RawVaultItem {
            id: "aws-prod".into(),
            name: "AWS Production Console".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Cloud".into()),
            collection_names: vec!["Platform Ops".into()],
            vault_name: Some("Engineering".into()),
            tags: vec!["infra".into(), "cloud".into()],
            favorite: true,
            username: Some("devops@acme.io".into()),
            uris: vec!["https://console.aws.amazon.com/ec2/home".into()],
            notes: Some("Primary VPC prod cluster us-east-1".into()),
            has_totp: true,
            attachment_names: vec!["aws-architecture-diagram.pdf".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "aws-staging".into(),
            name: "AWS Staging".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Cloud".into()),
            username: Some("staging@acme.io".into()),
            uris: vec!["https://staging.aws.amazon.com/s3".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "github-main".into(),
            name: "GitHub".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Dev".into()),
            favorite: true,
            username: Some("caesar@github.com".into()),
            uris: vec!["https://github.com/login".into()],
            has_totp: true,
            passkeys: vec![RawPasskeyMeta {
                rp_id: "github.com".into(),
                user_name: "caesar".into(),
                user_display_name: Some("Caesar".into()),
            }],
            ..Default::default()
        },
        RawVaultItem {
            id: "github-ent".into(),
            name: "GitHub Enterprise".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Dev".into()),
            username: Some("corp-admin@acme.io".into()),
            uris: vec!["https://git.acme.example".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "github-prod2".into(),
            name: "GitHubProd2 Deploy".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Dev".into()),
            username: Some("deploy-bot".into()),
            uris: vec!["https://actions.github.com".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "gitlab-ci".into(),
            name: "GitLab Runners".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Dev".into()),
            username: Some("runner@acme.io".into()),
            uris: vec!["https://gitlab.com/acme".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "facebook-personal".into(),
            name: "Facebook".into(),
            kind: DocKind::Login,
            folder_name: Some("Social".into()),
            username: Some("personal@example.com".into()),
            uris: vec!["https://www.facebook.com".into()],
            is_weak: true,
            ..Default::default()
        },
        RawVaultItem {
            id: "twitter-x".into(),
            name: "X Main Account".into(),
            kind: DocKind::Login,
            folder_name: Some("Social".into()),
            username: Some("@claviger_dev".into()),
            uris: vec!["https://x.com/home".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "gmail-primary".into(),
            name: "Personal Email".into(),
            kind: DocKind::Login,
            folder_name: Some("Personal".into()),
            username: Some("caesar@gmail.com".into()),
            uris: vec!["https://mail.google.com/mail/u/0/".into()],
            has_totp: true,
            ..Default::default()
        },
        RawVaultItem {
            id: "azure-portal".into(),
            name: "Azure Cloud Tenant".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Cloud".into()),
            username: Some("admin@acme.onmicrosoft.com".into()),
            uris: vec!["https://portal.azure.com".into(), "https://login.microsoftonline.com".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "apple-icloud".into(),
            name: "Apple ID".into(),
            kind: DocKind::Login,
            folder_name: Some("Personal".into()),
            username: Some("caesar@icloud.com".into()),
            uris: vec!["https://icloud.com".into(), "app://com.apple.systempreferences".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "cloudflare-dns".into(),
            name: "Cloudflare Edge DNS".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Cloud".into()),
            username: Some("dns@acme.io".into()),
            uris: vec!["https://dash.cloudflare.com".into()],
            has_totp: true,
            ..Default::default()
        },
        RawVaultItem {
            id: "stripe-billing".into(),
            name: "Stripe Billing".into(),
            kind: DocKind::Login,
            folder_name: Some("Finance".into()),
            username: Some("alice@stripe-merchant.io".into()),
            uris: vec!["https://dashboard.stripe.com/payments".into()],
            is_reused: true,
            ..Default::default()
        },
        RawVaultItem {
            id: "cafe-wifi".into(),
            name: "Café Admin Portal".into(),
            kind: DocKind::Login,
            folder_name: Some("Personal".into()),
            username: Some("barista@cafe.example".into()),
            uris: vec!["https://admin.cafe.example".into()],
            ..Default::default()
        },
        // Chinese banks & services (Simplified + Traditional + Polyphones)
        RawVaultItem {
            id: "boc-cn".into(),
            name: "中国银行信用卡".into(),
            kind: DocKind::Login,
            folder_name: Some("银行金融".into()),
            username: Some("boc_user".into()),
            uris: vec!["https://ebsnew.boc.cn".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "icbc-cn".into(),
            name: "中国工商银行网银".into(),
            kind: DocKind::Login,
            folder_name: Some("银行金融".into()),
            username: Some("icbc_vip".into()),
            uris: vec!["https://mybank.icbc.com.cn".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "cmb-cn".into(),
            name: "招商银行一卡通".into(),
            kind: DocKind::Login,
            folder_name: Some("银行金融".into()),
            username: Some("cmb_gold".into()),
            uris: vec!["https://www.cmbchina.com".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "wechat-cn".into(),
            name: "微信公众平台".into(),
            kind: DocKind::Login,
            folder_name: Some("Social".into()),
            username: Some("wx_official@acme.cn".into()),
            uris: vec!["https://mp.weixin.qq.com".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "alipay-cn".into(),
            name: "支付宝企业账户".into(),
            kind: DocKind::Login,
            folder_name: Some("银行金融".into()),
            username: Some("finance@acme.cn".into()),
            uris: vec!["https://auth.alipay.com".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "railway-12306".into(),
            name: "中国铁路购票".into(),
            kind: DocKind::Login,
            folder_name: Some("Travel".into()),
            username: Some("traveler01".into()),
            uris: vec!["https://kyfw.12306.cn".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "chongqing-tax".into(),
            name: "重庆税务局".into(),
            kind: DocKind::Login,
            folder_name: Some("Gov".into()),
            ..Default::default()
        },
        RawVaultItem {
            id: "changsha-metro".into(),
            name: "长沙地铁通".into(),
            kind: DocKind::Login,
            folder_name: Some("Travel".into()),
            ..Default::default()
        },
        // Payment Cards
        RawVaultItem {
            id: "card-visa-4242".into(),
            name: "Corporate Expense Card".into(),
            kind: DocKind::Card,
            folder_name: Some("Finance".into()),
            card_brand: Some("Visa".into()),
            card_holder: Some("Alice Chen".into()),
            card_number: Some("4242 4242 4242 4242".into()),
            card_cvv: Some("987".into()),
            ..Default::default()
        },
        RawVaultItem {
            id: "card-amex-8899".into(),
            name: "Travel Rewards Card".into(),
            kind: DocKind::Card,
            folder_name: Some("Finance".into()),
            card_brand: Some("American Express".into()),
            card_holder: Some("Marcus Anthony".into()),
            card_last4: Some("8899".into()),
            ..Default::default()
        },
        // Identity
        RawVaultItem {
            id: "id-alice".into(),
            name: "Work Profile".into(),
            kind: DocKind::Identity,
            folder_name: Some("Personal".into()),
            identity_first_name: Some("Elena".into()),
            identity_last_name: Some("Vance".into()),
            identity_email: Some("elena@acme.io".into()),
            identity_company: Some("BlackMesa Research".into()),
            identity_city: Some("Zurich".into()),
            ..Default::default()
        },
        // Quick Templates: SSH Key, Postgres DB, API Credential, Software License, Server
        RawVaultItem {
            id: "tpl-ssh-prod".into(),
            name: "Bastion Deploy Key".into(),
            kind: DocKind::SshKey,
            folder_name: Some("Work Dev".into()),
            template_kind: Some("ssh".into()),
            tags: vec!["infra".into()],
            ssh_public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProdBastionKey ops@bastion".into()),
            ssh_key_fingerprint: Some("SHA256:xYzAbC987654321".into()),
            ssh_private_key: Some("SYNTHETIC_SSH_PRIV_KEY_NEVER_INDEXED".into()),
            ..Default::default()
        },
        RawVaultItem {
            id: "tpl-pg-analytics".into(),
            name: "Analytics Primary DB".into(),
            kind: DocKind::SecureNote,
            folder_name: Some("Work Cloud".into()),
            template_kind: Some("database".into()),
            custom_fields: vec![
                RawCustomField {
                    label: "Engine".into(),
                    value: "PostgreSQL 16".into(),
                    field_type: 0,
                },
                RawCustomField {
                    label: "Host".into(),
                    value: "pg-analytics.example:5432".into(),
                    field_type: 0,
                },
                RawCustomField {
                    label: "Root Password".into(),
                    value: "NeverIndexedSecret99".into(),
                    field_type: 1,
                },
            ],
            notes: Some("Read replica pool for BI dashboards".into()),
            ..Default::default()
        },
        RawVaultItem {
            id: "tpl-api-openai".into(),
            name: "OpenAI Production Token".into(),
            kind: DocKind::SecureNote,
            folder_name: Some("Work Dev".into()),
            template_kind: Some("api".into()),
            custom_fields: vec![
                RawCustomField {
                    label: "Organization".into(),
                    value: "org-claviger-prod".into(),
                    field_type: 0,
                },
                RawCustomField {
                    label: "Secret API Key".into(),
                    value: "fixture-hidden-api-token-123456".into(),
                    field_type: 1,
                },
            ],
            ..Default::default()
        },
        RawVaultItem {
            id: "tpl-license-jetbrains".into(),
            name: "JetBrains All Products Pack".into(),
            kind: DocKind::SecureNote,
            folder_name: Some("Work Dev".into()),
            template_kind: Some("license".into()),
            notes: Some("Annual seat license for macOS and Linux workstations".into()),
            ..Default::default()
        },
        RawVaultItem {
            id: "note-k8s-runbook".into(),
            name: "Cluster Recovery Checklist".into(),
            kind: DocKind::SecureNote,
            folder_name: Some("Work Cloud".into()),
            tags: vec!["runbook".into()],
            notes: Some("Run kubectl drain on kubernetes control plane before etcd snapshot restore".into()),
            attachment_names: vec!["etcd-backup-guide.md".into()],
            ..Default::default()
        },
        // Archived & Trashed items for scope/DSL tests
        RawVaultItem {
            id: "aws-legacy-archived".into(),
            name: "AWS Legacy 2021".into(),
            kind: DocKind::Login,
            folder_name: Some("Work Cloud".into()),
            lifecycle_state: LifecycleState::Archived,
            uris: vec!["https://console.aws.amazon.com/legacy".into()],
            has_totp: true,
            ..Default::default()
        },
        RawVaultItem {
            id: "aws-deleted-trash".into(),
            name: "AWS Old Sandbox".into(),
            kind: DocKind::Login,
            lifecycle_state: LifecycleState::Trashed,
            uris: vec!["https://sandbox.aws.amazon.com".into()],
            ..Default::default()
        },
    ]
}

#[test]
fn golden_50_case_relevance_benchmark_meets_mrr3_and_recall5_gates() {
    let mut index = SearchIndex::new();
    index.rebuild_raw(&build_golden_vault());

    // 50 diverse real-world OmniSearch cases: (query, expected_target_id)
    let cases: Vec<(&str, &str)> = vec![
        // 1-8: Cross-field multi-word & camelCase & diacritics
        ("aws prod", "aws-prod"),
        ("aws staging", "aws-staging"),
        ("aws ec2", "aws-prod"),
        ("github prod 2", "github-prod2"),
        ("github enterprise", "github-ent"),
        ("cafe admin", "cafe-wifi"),
        ("café admin", "cafe-wifi"),
        ("stripe alice", "stripe-billing"),
        // 9-14: Typos (bounded Damerau-Levenshtein: deletion, transposition, substitution)
        ("gihub", "github-main"),
        ("gituhb", "github-main"),
        ("facbook", "facebook-personal"),
        ("cloudflre", "cloudflare-dns"),
        ("strpie", "stripe-billing"),
        ("kubernets", "note-k8s-runbook"),
        // 15-20: Acronyms & word-boundary subsequences
        ("gh", "github-main"),
        ("gbe", "github-ent"),
        ("icbc", "icbc-cn"),
        ("cmb", "cmb-cn"),
        ("boc", "boc-cn"),
        ("zfb", "alipay-cn"),
        // 21-30: Chinese Pinyin, initials, polyphones & mixed
        ("zgyh", "boc-cn"),
        ("zg yh", "boc-cn"),
        ("yinhang zhongguo", "boc-cn"),
        ("zgyinhang", "boc-cn"),
        ("wx", "wechat-cn"),
        ("weixin", "wechat-cn"),
        ("zhifubao", "alipay-cn"),
        ("zhaoshang", "cmb-cn"),
        ("chongqing", "chongqing-tax"),
        ("changsha", "changsha-metro"),
        // 31-34: Traditional -> Simplified CJK folding
        ("中國銀行", "boc-cn"),
        ("招商銀行", "cmb-cn"),
        ("支付寶", "alipay-cn"),
        ("銀行 信用卡", "boc-cn"),
        // 35-40: URL subdomains, paths & bilingual domain aliases
        ("mail.google.com", "gmail-primary"),
        ("gmail", "gmail-primary"),
        ("twitter", "twitter-x"),
        ("x.com", "twitter-x"),
        ("microsoft", "azure-portal"),
        ("12306", "railway-12306"),
        // 41-45: Cards, Identity, Quick Templates, Attachments
        ("visa 4242", "card-visa-4242"),
        ("alice chen", "card-visa-4242"),
        ("amex 8899", "card-amex-8899"),
        ("blackmesa", "id-alice"),
        ("postgres", "tpl-pg-analytics"),
        // 46-50: Quick Templates & Structured DSL Operators
        ("ssh", "tpl-ssh-prod"),
        ("type:login has:totp -is:archived aws", "aws-prod"),
        ("type:login has:passkey", "github-main"),
        ("\"vpc prod\"", "aws-prod"),
        ("note:kubernetes", "note-k8s-runbook"),
    ];

    assert_eq!(cases.len(), 50, "Golden benchmark must contain exactly 50 cases");

    let mut sum_rr3 = 0.0f64;
    let mut hits_at_5 = 0usize;
    let mut failures = Vec::new();

    for (idx, (query, expected_id)) in cases.iter().enumerate() {
        let resp = index.search(&SearchRequest {
            query: (*query).to_owned(),
            limit: 10,
            ..Default::default()
        });
        let rank = resp
            .hits
            .iter()
            .position(|h| h.id == *expected_id)
            .map(|p| p + 1);

        match rank {
            Some(r) if r <= 3 => {
                sum_rr3 += 1.0 / (r as f64);
                hits_at_5 += 1;
            }
            Some(r) if r <= 5 => {
                hits_at_5 += 1;
                failures.push(format!(
                    "Case #{} {:?}: expected {} at rank 1..3, got rank {} (top3={:?})",
                    idx + 1,
                    query,
                    expected_id,
                    r,
                    resp.hits.iter().take(3).map(|h| &h.id).collect::<Vec<_>>()
                ));
            }
            other => {
                failures.push(format!(
                    "Case #{} {:?}: expected {}, got rank {:?} (top5={:?})",
                    idx + 1,
                    query,
                    expected_id,
                    other,
                    resp.hits.iter().take(5).map(|h| &h.id).collect::<Vec<_>>()
                ));
            }
        }
    }

    let mrr3 = sum_rr3 / (cases.len() as f64);
    let recall5 = (hits_at_5 as f64) / (cases.len() as f64);

    eprintln!(
        "GOLDEN BENCHMARK (50 cases): MRR@3 = {:.4}, Recall@5 = {:.4} ({}/50)",
        mrr3, recall5, hits_at_5
    );
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("  NOTE: {f}");
        }
    }

    assert!(
        mrr3 >= 0.95,
        "Expected MRR@3 >= 0.95, got {:.4}. Failures: {:?}",
        mrr3,
        failures
    );
    assert!(
        recall5 >= 0.99,
        "Expected Recall@5 >= 0.99, got {:.4}. Failures: {:?}",
        recall5,
        failures
    );
}

#[test]
fn pinyin_highlights_exact_utf8_and_utf16_hanzi_spans() {
    let mut index = SearchIndex::new();
    index.rebuild_raw(&build_golden_vault());

    // `zgyh` -> highlights "中国银行" inside "中国银行信用卡"
    let resp = index.search(&SearchRequest {
        query: "zgyh".into(),
        ..Default::default()
    });
    let hit = resp.hits.iter().find(|h| h.id == "boc-cn").expect("boc-cn hit");
    assert_eq!(hit.title_ranges.len(), 1);
    let r = hit.title_ranges[0];
    let title = "中国银行信用卡";
    assert_eq!(&title[r.byte_start..r.byte_end], "中国银行");
    assert_eq!(r.utf16_start, 0);
    assert_eq!(r.utf16_end, 4);

    // `yinhang` -> highlights "银行" inside "中国银行信用卡"
    let resp2 = index.search(&SearchRequest {
        query: "yinhang".into(),
        ..Default::default()
    });
    let hit2 = resp2.hits.iter().find(|h| h.id == "boc-cn").expect("boc-cn hit");
    assert_eq!(hit2.title_ranges.len(), 1);
    let r2 = hit2.title_ranges[0];
    assert_eq!(&title[r2.byte_start..r2.byte_end], "银行");
    assert_eq!(r2.utf16_start, 2);
    assert_eq!(r2.utf16_end, 4);
}

#[test]
fn dsl_operators_exclusions_or_groups_and_autocomplete() {
    let mut index = SearchIndex::new();
    index.rebuild_raw(&build_golden_vault());

    // OR group + exclusion
    let resp = index.search(&SearchRequest {
        query: "github | gitlab -enterprise -deploy".into(),
        ..Default::default()
    });
    let ids: Vec<&str> = resp.hits.iter().map(|h| h.id.as_str()).collect();
    assert!(ids.contains(&"github-main"));
    assert!(ids.contains(&"gitlab-ci"));
    assert!(!ids.contains(&"github-ent"));
    assert!(!ids.contains(&"github-prod2"));

    // `#tag` and `has:file` and `is:weak` and `is:reused`
    let tag_resp = index.search(&SearchRequest {
        query: "#infra".into(),
        ..Default::default()
    });
    assert!(tag_resp.hits.iter().any(|h| h.id == "aws-prod"));
    assert!(tag_resp.hits.iter().any(|h| h.id == "tpl-ssh-prod"));

    let file_resp = index.search(&SearchRequest {
        query: "has:file".into(),
        ..Default::default()
    });
    assert!(file_resp.hits.iter().any(|h| h.id == "aws-prod"));
    assert!(file_resp.hits.iter().any(|h| h.id == "note-k8s-runbook"));

    let weak_resp = index.search(&SearchRequest {
        query: "is:weak".into(),
        ..Default::default()
    });
    assert_eq!(weak_resp.hits.len(), 1);
    assert_eq!(weak_resp.hits[0].id, "facebook-personal");

    let reused_resp = index.search(&SearchRequest {
        query: "is:reused".into(),
        ..Default::default()
    });
    assert_eq!(reused_resp.hits.len(), 1);
    assert_eq!(reused_resp.hits[0].id, "stripe-billing");

    // Autocomplete suggestions for incomplete operators
    let ac_type = index.search(&SearchRequest {
        query: "type:".into(),
        ..Default::default()
    });
    assert!(ac_type.autocomplete.iter().any(|s| s.insert_text == "type:login"));
    assert!(ac_type.autocomplete.iter().any(|s| s.insert_text == "type:ssh"));

    let ac_has = index.search(&SearchRequest {
        query: "has:t".into(),
        ..Default::default()
    });
    assert!(ac_has.autocomplete.iter().any(|s| s.insert_text == "has:totp"));

    let ac_folder = index.search(&SearchRequest {
        query: "folder:work".into(),
        ..Default::default()
    });
    assert!(ac_folder
        .autocomplete
        .iter()
        .any(|s| s.insert_text.contains("Work Cloud")));
}

#[test]
fn cross_scope_bucket_counts_and_did_you_mean() {
    let mut index = SearchIndex::new();
    index.rebuild_raw(&build_golden_vault());

    // Search "aws" scoped to folder "Finance" -> 0 active_scope_count, but buckets show 2 in all_vault, 1 in archive, 1 in trash!
    let resp = index.search(&SearchRequest {
        query: "aws".into(),
        scope: SearchScope {
            folder: Some("Finance".into()),
            ..Default::default()
        },
        ..Default::default()
    });
    assert_eq!(resp.buckets.active_scope_count, 0);
    assert_eq!(resp.buckets.all_vault_count, 2);
    assert_eq!(resp.buckets.archive_count, 1);
    assert_eq!(resp.buckets.trash_count, 1);

    // Explicit `is:archived` surfaces archived item
    let arch = index.search(&SearchRequest {
        query: "is:archived aws".into(),
        ..Default::default()
    });
    assert_eq!(arch.hits.len(), 1);
    assert_eq!(arch.hits[0].id, "aws-legacy-archived");

    // Explicit `is:trash` surfaces trashed item
    let trash = index.search(&SearchRequest {
        query: "is:trash aws".into(),
        ..Default::default()
    });
    assert_eq!(trash.hits.len(), 1);
    assert_eq!(trash.hits[0].id, "aws-deleted-trash");

    // Zero-hit severe typo triggers `did_you_mean`
    let typo = index.search(&SearchRequest {
        query: "cloudfllxxre".into(),
        ..Default::default()
    });
    assert!(typo.hits.is_empty());
    // 3 edits from "cloudflare" (exceeds fuzzy max_dist=2, within did_you_mean=3) -> suggests "cloudflare"
    let typo2 = index.search(&SearchRequest {
        query: "claudflxrx".into(),
        ..Default::default()
    });
    assert!(typo2.hits.is_empty());
    assert_eq!(typo2.did_you_mean.as_deref(), Some("cloudflare"));
}

#[test]
fn context_boost_and_frecency_query_affinity_and_incremental_updates() {
    let mut index = SearchIndex::new();
    index.rebuild_raw(&build_golden_vault());

    // 1. Zero-keystroke Quick Access context boost: active origin + active_tab_title
    let ctx_resp = index.search(&SearchRequest {
        query: "".into(),
        context: SearchContext {
            origin: Some("https://console.aws.amazon.com/ec2".into()),
            bundle_id: None,
            active_tab_title: Some("EC2 Instances".into()),
        },
        limit: 5,
        ..Default::default()
    });
    assert_eq!(ctx_resp.hits[0].id, "aws-prod");
    assert!(ctx_resp.hits[0].score >= 5000);
    assert_eq!(
        ctx_resp.hits[0].match_reason.as_ref().map(|r| r.field),
        Some(MatchField::Context)
    );

    // Active tab title alone boosts matching item
    let tab_resp = index.search(&SearchRequest {
        query: "".into(),
        context: SearchContext {
            origin: None,
            bundle_id: None,
            active_tab_title: Some("Stripe Billing Dashboard".into()),
        },
        limit: 5,
        ..Default::default()
    });
    assert_eq!(tab_resp.hits[0].id, "stripe-billing");
    assert!(tab_resp.hits[0].score >= 1200);

    // 2. Frecency & Query-Affinity round-trip serialization + boost
    let t0 = 1_700_000_000u64;
    for i in 0..5 {
        index.record_selection("aws-staging", "aws", t0 + i * 60);
    }
    let bytes = index.frecency().to_json_bytes().expect("serialize frecency");
    let restored = FrecencyStore::from_json_bytes(&bytes).expect("deserialize frecency");
    index.set_frecency(restored);

    let boost_now = index.frecency().boost_for("aws-staging", "aws", t0 + 3600);
    let boost_30d = index
        .frecency()
        .boost_for("aws-staging", "aws", t0 + 30 * 86_400);
    assert!(boost_now > 250, "Expected strong frecency+affinity boost, got {boost_now}");
    assert!(boost_30d < boost_now, "Expected exponential decay over 30 days");

    // Repeated selections of aws-staging for "aws" promote it to #1 above aws-prod!
    let promoted = index.search(&SearchRequest {
        query: "aws".into(),
        now_epoch_secs: t0 + 3600,
        ..Default::default()
    });
    assert_eq!(promoted.hits[0].id, "aws-staging");

    // 3. Incremental upsert_doc & remove_doc
    let new_item = build_search_doc(&RawVaultItem {
        id: "tailscale-net".into(),
        name: "Tailscale Mesh".into(),
        kind: DocKind::Login,
        uris: vec!["https://login.tailscale.com".into()],
        ..Default::default()
    });
    index.upsert_doc(new_item);
    let ts_resp = index.search(&SearchRequest {
        query: "tailscale".into(),
        ..Default::default()
    });
    assert_eq!(ts_resp.hits.len(), 1);
    assert_eq!(ts_resp.hits[0].id, "tailscale-net");

    assert!(index.remove_doc("tailscale-net"));
    let ts_after = index.search(&SearchRequest {
        query: "tailscale".into(),
        ..Default::default()
    });
    assert!(ts_after.hits.is_empty());
}

#[test]
fn default_empty_query_sorts_most_recently_used_first_and_breaks_active_ties() {
    let mut index = SearchIndex::new();
    index.rebuild_raw(&[
        RawVaultItem {
            id: "alpha-fav".into(),
            name: "Alpha Favorite".into(),
            kind: DocKind::Login,
            favorite: true,
            last_used_ms: 0,
            ..Default::default()
        },
        RawVaultItem {
            id: "zulu-recent".into(),
            name: "Zulu Recent".into(),
            kind: DocKind::Login,
            favorite: false,
            last_used_ms: 1_700_005_000_000,
            ..Default::default()
        },
        RawVaultItem {
            id: "mid-older".into(),
            name: "Middle Older".into(),
            kind: DocKind::Login,
            favorite: false,
            last_used_ms: 1_700_001_000_000,
            ..Default::default()
        },
    ]);

    // Empty query: most recently used (`zulu-recent`) comes first, then `mid-older`, then untouched `alpha-fav`
    let empty_resp = index.search(&SearchRequest {
        query: "".into(),
        now_epoch_secs: 1_700_006_000,
        ..Default::default()
    });
    let ids: Vec<&str> = empty_resp.hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(ids, vec!["zulu-recent", "mid-older", "alpha-fav"]);
    assert_eq!(empty_resp.hits[0].last_used_ms, 1_700_005_000_000);

    // Record a fresher use on `mid-older` -> jumps straight to #1 immediately!
    index.record_selection("mid-older", "", 1_700_009_000);
    let after_use = index.search(&SearchRequest {
        query: "".into(),
        now_epoch_secs: 1_700_009_010,
        ..Default::default()
    });
    assert_eq!(after_use.hits[0].id, "mid-older");
    assert_eq!(after_use.hits[0].last_used_ms, 1_700_009_000_000);
}

#[test]
fn multi_account_full_email_and_service_cross_field_query_matches_exact_account_only() {
    let mut index = SearchIndex::new();
    index.rebuild_raw(&[
        RawVaultItem {
            id: "claude-alice".into(),
            name: "Claude".into(),
            kind: DocKind::Login,
            username: Some("alice@gmail.com".into()),
            uris: vec!["https://claude.ai".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "claude-alica-sibling".into(),
            name: "Claude".into(),
            kind: DocKind::Login,
            username: Some("alica@gmail.com".into()),
            uris: vec!["https://claude.ai".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "claude-bob".into(),
            name: "Claude".into(),
            kind: DocKind::Login,
            username: Some("bob@gmail.com".into()),
            uris: vec!["https://claude.ai".into()],
            ..Default::default()
        },
        RawVaultItem {
            id: "gmail-alice".into(),
            name: "Gmail".into(),
            kind: DocKind::Login,
            username: Some("alice@gmail.com".into()),
            uris: vec!["https://mail.google.com".into()],
            ..Default::default()
        },
    ]);

    for query in ["alice@gmail.com claude", "claude alice@gmail.com"] {
        let resp = index.search(&SearchRequest {
            query: query.into(),
            ..Default::default()
        });
        assert_eq!(
            resp.hits.len(),
            1,
            "Query {:?} must match ONLY claude-alice, got {:?}",
            query,
            resp.hits.iter().map(|h| &h.id).collect::<Vec<_>>()
        );
        assert_eq!(resp.hits[0].id, "claude-alice");
    }
}
