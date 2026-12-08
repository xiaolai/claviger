use std::time::Instant;

use claviger_search::{
    build_search_doc, DocKind, LifecycleState, RawCustomField, RawVaultItem, SearchDoc,
    SearchIndex, SearchRequest,
};

fn generate_5000_vault_docs() -> Vec<SearchDoc> {
    let brands = [
        ("GitHub", "github.com"),
        ("AWS Console", "console.aws.amazon.com"),
        ("Cloudflare", "dash.cloudflare.com"),
        ("Stripe", "dashboard.stripe.com"),
        ("Linear", "linear.app"),
        ("Figma", "figma.com"),
        ("Vercel", "vercel.com"),
        ("Slack", "slack.com"),
        ("Notion", "notion.so"),
        ("Datadog", "app.datadoghq.com"),
        ("Tailscale", "login.tailscale.com"),
        ("DigitalOcean", "cloud.digitalocean.com"),
        ("Hetzner", "console.hetzner.cloud"),
        ("OpenAI", "platform.openai.com"),
        ("Anthropic", "console.anthropic.com"),
        ("Google Cloud", "console.cloud.google.com"),
        ("Azure Portal", "portal.azure.com"),
        ("Fastmail", "app.fastmail.com"),
        ("PayPal", "paypal.com"),
        ("Netflix", "netflix.com"),
    ];
    let envs = ["Prod", "Staging", "Dev", "QA", "EU", "US-East", "APAC", "Internal", "Ops", "Personal"];
    let folders = ["Work Cloud", "Work Dev", "Finance", "Personal", "Social", "Travel", "Shared Ops"];
    let cn_names = [
        ("中国银行", "ebsnew.boc.cn"),
        ("中国工商银行", "mybank.icbc.com.cn"),
        ("招商银行", "cmbchina.com"),
        ("建设银行", "ccb.com"),
        ("微信公众平台", "mp.weixin.qq.com"),
        ("支付宝", "alipay.com"),
        ("中国铁路", "12306.cn"),
        ("阿里云控制台", "console.aliyun.com"),
        ("腾讯云", "console.cloud.tencent.com"),
        ("飞书企业版", "feishu.cn"),
    ];

    let mut docs = Vec::with_capacity(5_000);
    for i in 0..5_000usize {
        let lifecycle = if i % 40 == 0 {
            LifecycleState::Archived
        } else if i % 100 == 0 {
            LifecycleState::Trashed
        } else {
            LifecycleState::Active
        };

        let raw = if i % 25 == 0 {
            let (cn, host) = cn_names[(i / 25) % cn_names.len()];
            RawVaultItem {
                id: format!("cn-{i}"),
                name: format!("{cn} 账户 {i}"),
                kind: DocKind::Login,
                folder_name: Some("银行金融".into()),
                favorite: i % 50 == 0,
                lifecycle_state: lifecycle,
                username: Some(format!("user{i}@example.cn")),
                uris: vec![format!("https://{host}/account/{i}")],
                has_totp: i % 3 == 0,
                ..Default::default()
            }
        } else if i % 15 == 0 {
            RawVaultItem {
                id: format!("card-{i}"),
                name: format!("Corporate Card #{i}"),
                kind: DocKind::Card,
                folder_name: Some("Finance".into()),
                lifecycle_state: lifecycle,
                card_brand: Some(if i % 2 == 0 { "Visa" } else { "Mastercard" }.into()),
                card_holder: Some(format!("Holder {i}")),
                card_last4: Some(format!("{:04}", (i * 37) % 10_000)),
                ..Default::default()
            }
        } else if i % 20 == 0 {
            RawVaultItem {
                id: format!("tpl-{i}"),
                name: format!("Service Node {i}"),
                kind: DocKind::SecureNote,
                folder_name: Some(folders[i % folders.len()].into()),
                template_kind: Some(if i % 40 == 0 { "database" } else { "server" }.into()),
                lifecycle_state: lifecycle,
                custom_fields: vec![
                    RawCustomField {
                        label: "Host".into(),
                        value: format!("db-{i}.example:5432"),
                        field_type: 0,
                    },
                    RawCustomField {
                        label: "API Key".into(),
                        value: format!("secret-{i}"),
                        field_type: 1,
                    },
                ],
                notes: Some(format!("Cluster node {i} running postgres and redis in vpc prod")),
                ..Default::default()
            }
        } else {
            let (brand, host) = brands[i % brands.len()];
            let env = envs[(i / brands.len()) % envs.len()];
            RawVaultItem {
                id: format!("item-{i}"),
                name: format!("{brand} {env} #{i}"),
                kind: DocKind::Login,
                folder_name: Some(folders[i % folders.len()].into()),
                favorite: i % 17 == 0,
                lifecycle_state: lifecycle,
                username: Some(format!("ops.{i}@{host}")),
                uris: vec![format!("https://{host}/org/{i}")],
                has_totp: i % 2 == 0,
                is_weak: i % 33 == 0,
                ..Default::default()
            }
        };
        docs.push(build_search_doc(&raw));
    }

    // Add a few exact sentinel items so queries definitely hit
    docs[0] = build_search_doc(&RawVaultItem {
        id: "sentinel-github".into(),
        name: "GitHub Enterprise".into(),
        kind: DocKind::Login,
        folder_name: Some("Work Dev".into()),
        favorite: true,
        username: Some("caesar@acme.io".into()),
        uris: vec!["https://github.com/acme".into()],
        has_totp: true,
        ..Default::default()
    });
    docs[1] = build_search_doc(&RawVaultItem {
        id: "sentinel-boc".into(),
        name: "中国银行信用卡".into(),
        kind: DocKind::Login,
        folder_name: Some("银行金融".into()),
        uris: vec!["https://ebsnew.boc.cn".into()],
        ..Default::default()
    });
    docs
}

#[test]
fn benchmark_5000_items_build_and_query_latency() {
    let docs = generate_5000_vault_docs();
    assert_eq!(docs.len(), 5_000);

    // Measure cold build cleanly (clone input BEFORE starting the timer!)
    let docs_run0 = docs.clone();
    let mut index = SearchIndex::new();
    let t_cold0 = Instant::now();
    index.rebuild(docs_run0);
    let first_build_ms = t_cold0.elapsed().as_secs_f64() * 1000.0;

    let mut best_build_ms = first_build_ms;
    for _ in 0..2 {
        let docs_run = docs.clone();
        let mut fresh = SearchIndex::new();
        let t = Instant::now();
        fresh.rebuild(docs_run);
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        if ms < best_build_ms {
            best_build_ms = ms;
        }
    }
    assert_eq!(index.len(), 5_000);

    // Mixed OmniSearch workload: exact, prefix, cross-field, typo/fuzzy, Pinyin, acronym, alias, DSL
    let query_pool = [
        "aws prod",
        "github",
        "gihub",
        "cloudflre",
        "zgyh",
        "yinhang",
        "wx",
        "gh",
        "gbe",
        "visa 42",
        "type:login has:totp -is:archived aws",
        "x.com",
        "gmail",
        "postgres vpc",
        "stripe staging",
        "中國銀行",
        "folder:finance card",
        "datdog",
        "tailscale ops",
        "api key",
    ];

    // Warm up caches with 1 pass
    for q in &query_pool {
        let _ = index.search(&SearchRequest {
            query: (*q).to_owned(),
            limit: 30,
            ..Default::default()
        });
    }

    // Measure 100 queries (5 rounds x 20 mixed queries)
    let mut latencies_ms = Vec::with_capacity(100);
    for _ in 0..5 {
        for q in &query_pool {
            let t = Instant::now();
            let resp = index.search(&SearchRequest {
                query: (*q).to_owned(),
                limit: 30,
                ..Default::default()
            });
            let elapsed_ms = t.elapsed().as_secs_f64() * 1000.0;
            latencies_ms.push(elapsed_ms);
            // Sanity check that index returns results for sentinel queries
            if *q == "zgyh" {
                assert!(resp.hits.iter().any(|h| h.id == "sentinel-boc"));
            }
        }
    }

    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let p50 = latencies_ms[latencies_ms.len() / 2];
    let p99 = latencies_ms[(latencies_ms.len() * 99) / 100];
    let max_ms = *latencies_ms.last().unwrap();

    eprintln!(
        "PERF 5,000 ITEMS: first_build = {:.2} ms, best_cold_build = {:.2} ms, query p50 = {:.3} ms, p99 = {:.3} ms, max = {:.3} ms",
        first_build_ms, best_build_ms, p50, p99, max_ms
    );

    #[cfg(not(debug_assertions))]
    {
        assert!(
            best_build_ms <= 15.0,
            "Cold 5,000-item build {:.2} ms exceeded 15.0 ms budget",
            best_build_ms
        );
        assert!(
            p50 < 0.8,
            "Query p50 {:.3} ms exceeded 0.8 ms budget",
            p50
        );
        assert!(
            p99 <= 2.5,
            "Query p99 {:.3} ms exceeded 2.5 ms budget",
            p99
        );
    }
}
