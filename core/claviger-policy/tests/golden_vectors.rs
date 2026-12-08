use std::path::PathBuf;

use claviger_policy::{
    build_standard_cipher_put_payload, classify_standard_cipher_put_status, detail_layout,
    get_base_domain, is_origin_match, normalize_allowed_origin, origin_match, quick_actions,
    verify_frame_context, DetailItemInput, DetailRowKind, FrameContextInput, QuickActionContext,
    QuickActionId, QuickActionItemInput, StandardCipherPutOptions,
};
use serde_json::Value;

fn load_golden() -> Value {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("..")
        .join("..")
        .join("contracts")
        .join("parity-golden.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("parity-golden.json must be valid JSON")
}

fn kind_to_str(kind: DetailRowKind) -> &'static str {
    match kind {
        DetailRowKind::Username => "username",
        DetailRowKind::Password => "password",
        DetailRowKind::Totp => "totp",
        DetailRowKind::Uri => "uri",
        DetailRowKind::Notes => "notes",
        DetailRowKind::Custom => "custom",
    }
}

fn action_id_to_str(id: QuickActionId) -> &'static str {
    match id {
        QuickActionId::Fill => "fill",
        QuickActionId::CopyUser => "copyUser",
        QuickActionId::CopyPass => "copyPass",
        QuickActionId::CopyOtp => "copyOtp",
        QuickActionId::OpenInApp => "openInApp",
    }
}

#[test]
fn golden_detail_layout_vectors() {
    let golden = load_golden();
    let cases = golden["detailLayout"]
        .as_array()
        .expect("detailLayout must be an array");
    assert!(!cases.is_empty());

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input: DetailItemInput = serde_json::from_value(case["input"].clone())
            .unwrap_or_else(|e| panic!("case {name} invalid input: {e}"));
        let expected = &case["expected"];

        let layout = detail_layout(&input);
        assert_eq!(
            layout.reprompt_locked,
            expected["repromptLocked"].as_bool().unwrap(),
            "case {name}: repromptLocked mismatch"
        );
        assert_eq!(
            layout.totp_display,
            expected["totpDisplay"].as_str().unwrap(),
            "case {name}: totpDisplay mismatch"
        );

        let actual_primary: Vec<&str> = layout
            .primary_rows
            .iter()
            .map(|r| kind_to_str(r.kind))
            .collect();
        let expected_primary: Vec<&str> = expected["primaryKinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            actual_primary, expected_primary,
            "case {name}: primaryKinds mismatch"
        );

        let actual_secondary: Vec<&str> = layout
            .secondary_rows
            .iter()
            .map(|r| kind_to_str(r.kind))
            .collect();
        let expected_secondary: Vec<&str> = expected["secondaryKinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            actual_secondary, expected_secondary,
            "case {name}: secondaryKinds mismatch"
        );

        if let Some(pw_row) = layout
            .primary_rows
            .iter()
            .find(|r| r.kind == DetailRowKind::Password)
        {
            assert_eq!(
                pw_row.masked,
                expected["passwordMasked"].as_bool().unwrap(),
                "case {name}: passwordMasked mismatch"
            );
            assert!(
                !pw_row.display_value.contains(&input.password) || input.password.is_empty(),
                "case {name}: password plaintext must never appear in masked display_value"
            );
        }
        if let Some(user_row) = layout
            .primary_rows
            .iter()
            .find(|r| r.kind == DetailRowKind::Username)
        {
            assert_eq!(
                user_row.masked,
                expected["usernameMasked"].as_bool().unwrap(),
                "case {name}: usernameMasked mismatch"
            );
            if layout.reprompt_locked {
                assert!(
                    !user_row.display_value.contains(&input.username),
                    "case {name}: reprompt username must be redacted"
                );
            }
        }
    }
}

#[test]
fn golden_quick_actions_vectors() {
    let golden = load_golden();
    let cases = golden["quickActions"]
        .as_array()
        .expect("quickActions must be an array");
    assert!(!cases.is_empty());

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let item: Option<QuickActionItemInput> = if case["item"].is_null() {
            None
        } else {
            Some(
                serde_json::from_value(case["item"].clone())
                    .unwrap_or_else(|e| panic!("case {name} invalid item: {e}")),
            )
        };
        let ctx: QuickActionContext = serde_json::from_value(case["context"].clone())
            .unwrap_or_else(|e| panic!("case {name} invalid context: {e}"));
        let expected = &case["expected"];

        let plan = quick_actions(item.as_ref(), &ctx);
        assert_eq!(plan.visible, expected["visible"].as_bool().unwrap(), "{name}");
        assert_eq!(plan.item_id, expected["itemId"].as_str().unwrap(), "{name}");
        assert_eq!(plan.label, expected["label"].as_str().unwrap(), "{name}");
        assert_eq!(plan.has_otp, expected["hasOtp"].as_bool().unwrap(), "{name}");
        assert_eq!(plan.reprompt, expected["reprompt"].as_bool().unwrap(), "{name}");
        assert_eq!(
            plan.otp_display,
            expected["otpDisplay"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            plan.otp_remaining_sec,
            expected["otpRemainingSec"].as_u64().unwrap() as u32,
            "{name}"
        );
        assert_eq!(plan.otp_warn, expected["otpWarn"].as_bool().unwrap(), "{name}");
        assert_eq!(plan.can_fill, expected["canFill"].as_bool().unwrap(), "{name}");
        assert_eq!(
            plan.can_copy_user,
            expected["canCopyUser"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(
            plan.can_copy_pass,
            expected["canCopyPass"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(plan.can_open, expected["canOpen"].as_bool().unwrap(), "{name}");

        let actual_ids: Vec<&str> = plan.actions.iter().map(|a| action_id_to_str(a.id)).collect();
        let expected_ids: Vec<&str> = expected["actionIds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(actual_ids, expected_ids, "{name}: actionIds mismatch");

        let expected_sensitive_reprompt = expected["sensitiveRequiresReprompt"].as_bool().unwrap();
        for action in &plan.actions {
            if action.sensitive {
                assert_eq!(
                    action.requires_reprompt, expected_sensitive_reprompt,
                    "{name}: action {:?} requires_reprompt mismatch",
                    action.id
                );
            } else {
                assert!(!action.requires_reprompt, "{name}: non-sensitive action must not require reprompt");
            }
        }
    }
}

#[test]
fn golden_origin_match_vectors() {
    let golden = load_golden();
    let om = &golden["originMatch"];

    for row in om["baseDomains"].as_array().unwrap() {
        let host = row["host"].as_str().unwrap();
        let expected = row["expected"].as_str().map(str::to_owned);
        assert_eq!(
            get_base_domain(host),
            expected,
            "get_base_domain({host}) mismatch"
        );
    }

    for row in om["allowedOrigins"].as_array().unwrap() {
        let url = row["url"].as_str().unwrap();
        let expected = row["expected"].as_str().map(str::to_owned);
        assert_eq!(
            normalize_allowed_origin(url),
            expected,
            "normalize_allowed_origin({url}) mismatch"
        );
    }

    for row in om["pairMatches"].as_array().unwrap() {
        let name = row["name"].as_str().unwrap();
        let page = row["pageUrl"].as_str().unwrap();
        let cred = row["credentialUri"].as_str().unwrap();
        let mode = row["matchMode"].as_u64().unwrap() as u8;
        let expected = row["expected"].as_bool().unwrap();
        assert_eq!(
            is_origin_match(page, cred, mode),
            expected,
            "pairMatch {name} mismatch"
        );
    }

    // Verify list helper & frame verification as well.
    let saved = vec![
        "https://gitlab.com/users/sign_in".to_string(),
        "https://github.com/login".to_string(),
    ];
    let res = origin_match(&saved, "https://accounts.github.com/oauth", 0);
    assert!(res.matched);
    assert_eq!(res.matched_index, Some(1));
    assert_eq!(res.target_base_domain.as_deref(), Some("github.com"));

    let cross_iframe = verify_frame_context(&FrameContextInput {
        frame_id: 2,
        frame_url: "https://evil.example/frame".to_string(),
        top_url: "https://github.com/login".to_string(),
    });
    assert!(!cross_iframe.allowed);
    assert_eq!(cross_iframe.reason, "cross_origin_iframe_blocked");
}

#[test]
fn golden_standard_cipher_put_vectors() {
    let golden = load_golden();
    let scp = &golden["standardCipherPut"];

    for case in scp["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let base = &case["baseCipher"];
        let updates = if case["updates"].is_null() {
            None
        } else {
            Some(&case["updates"])
        };
        let options: StandardCipherPutOptions = serde_json::from_value(case["options"].clone())
            .unwrap_or_else(|e| panic!("case {name} invalid options: {e}"));
        let expected_ok = case["expectedOk"].as_bool().unwrap();

        let result = build_standard_cipher_put_payload(base, updates, &options);
        if expected_ok {
            let payload = result.unwrap_or_else(|e| panic!("case {name} unexpected err: {e:?}"));
            let expected_fields = case["expectedFields"].as_object().unwrap();
            for (k, v) in expected_fields {
                assert_eq!(
                    payload.get(k),
                    Some(v),
                    "case {name}: field {k} mismatch"
                );
            }
            for forbidden in case["forbiddenKeys"].as_array().unwrap() {
                let fk = forbidden.as_str().unwrap();
                assert!(
                    payload.get(fk).is_none(),
                    "case {name}: forbidden key {fk} must be stripped"
                );
            }
        } else {
            let err = result.expect_err(&format!("case {name}: expected error"));
            assert_eq!(
                err.as_code(),
                case["expectedError"].as_str().unwrap(),
                "case {name}: error code mismatch"
            );
        }
    }

    for row in scp["statusMapping"].as_array().unwrap() {
        let status = row["status"].as_u64().unwrap() as u16;
        let expected = row["expected"].as_str().unwrap();
        assert_eq!(
            classify_standard_cipher_put_status(status).as_code(),
            expected,
            "status {status} mismatch"
        );
    }
}
