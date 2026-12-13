use super::*;

#[test]
fn password_generation_uses_only_selected_character_types() {
    let password = generate_password(24, true, true, true, true).unwrap();
    assert_eq!(password.len(), 24);
    assert!(password.bytes().any(|b| b.is_ascii_uppercase()));
    assert!(password.bytes().any(|b| b.is_ascii_lowercase()));
    assert!(password.bytes().any(|b| b.is_ascii_digit()));
    assert!(password.bytes().any(|b| b.is_ascii_punctuation()));
    let digits = generate_password(8, false, false, true, false).unwrap();
    assert_eq!(digits.len(), 8);
    assert!(digits.bytes().all(|b| b.is_ascii_digit()));
    assert!(generate_password(8, false, false, false, false).is_err());
    assert!(generate_password(7, true, true, true, true).is_err());
    assert!(generate_password(129, true, true, true, true).is_err());
}

#[test]
fn password_health_excludes_protected_and_shared_logins_and_returns_only_findings() {
    let login = |name: &str, password: &str| {
        json!({"kind":"login","id":name,"name":name,"reprompt":false,
            "fields":[{"id":"password","value":password}]})
    };
    let mut protected = login("Protected", "short");
    protected["reprompt"] = json!(true);
    let mut shared = login("Organization", "short");
    shared["organizationId"] = json!("organization");
    let mut collection = login("Collection", "short");
    collection["collectionIds"] = json!(["collection"]);
    let mut ambiguous = login("Ambiguous", "short");
    ambiguous["reprompt"] = Value::Null;
    let mut note = login("Note", "short");
    note["kind"] = json!("note");
    let items = [
        login("Second reused", "a reused fixture password"),
        login("Exact threshold", &"é".repeat(15)),
        protected, shared, collection, ambiguous, note,
        login("First reused", "a reused fixture password"),
        login("Short", "short"),
        login("Empty", ""),
    ];
    assert_eq!(
        password_health(&items),
        json!({"passwordsChecked":4,"shortPasswordThreshold":15,
            "reused":[{"id":"First reused","name":"First reused"},{"id":"Second reused","name":"Second reused"}],
            "short":[{"id":"Short","name":"Short"}]})
    );
}

#[test]
fn attachment_open_uses_the_item_and_attachment_keys_and_rejects_tampering() {
    use bitwarden_crypto::OctetStreamBytes;
    let user = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![7; 64])).unwrap();
    let item = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![8; 64])).unwrap();
    let file = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![9; 64])).unwrap();
    let item_envelope: EncString = BitwardenLegacyKeyBytes::from(vec![8; 64]).encrypt_with_key(&user).unwrap();
    let file_envelope: EncString = BitwardenLegacyKeyBytes::from(vec![9; 64]).encrypt_with_key(&item).unwrap();
    let record = json!({"key": item_envelope.to_string(), "attachmentKey": file_envelope.to_string()});
    let data = b"Attachment fixture\0bytes".to_vec();
    let encrypted: EncString = OctetStreamBytes::from(data.clone()).encrypt_with_key(&file).unwrap();
    let mut bytes = encrypted.to_buffer().unwrap();
    assert_eq!(decrypt_attachment(&record, &bytes, &user).unwrap(), data);
    assert!(decrypt_attachment(&record, &bytes, &item).is_err());
    let end = bytes.len() - 1;
    bytes[end] ^= 0x40;
    assert!(decrypt_attachment(&record, &bytes, &user).is_err());

    let legacy: EncString = OctetStreamBytes::from(data.clone()).encrypt_with_key(&user).unwrap();
    assert_eq!(decrypt_attachment(&json!({}), &legacy.to_buffer().unwrap(), &user).unwrap(), data);
}

#[test]
fn attachment_seal_uses_an_independent_key_and_checks_write_eligibility() {
    let user = VaultKey(SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![7; 64])).unwrap());
    let item_bytes = BitwardenLegacyKeyBytes::from(vec![8; 64]);
    let item_key = SymmetricCryptoKey::try_from(&item_bytes).unwrap();
    let item_envelope: EncString = item_bytes.encrypt_with_key(&user.0).unwrap();
    let mut item = json!({"type":2, "edit":true, "viewPassword":true});
    let data = b"attachment\0\xff";
    for key in [None, Some(&item_envelope)] {
        item["key"] = json!(key.map(ToString::to_string));
        let first = user.seal_attachment(&item, "fixture é.bin", data).unwrap();
        let second = user.seal_attachment(&item, "fixture é.bin", data).unwrap();
        let effective_key = if key.is_some() { &item_key } else { &user.0 };
        let name: String = EncString::from_str(&first.encrypted_name).unwrap()
            .decrypt_with_key(effective_key).unwrap();
        assert_eq!(name, "fixture é.bin");
        let key_bytes = |envelope: &str| -> Vec<u8> {
            EncString::from_str(envelope).unwrap().decrypt_with_key(effective_key).unwrap()
        };
        assert_ne!(key_bytes(&first.wrapped_key), key_bytes(&second.wrapped_key));
        let record = json!({"key": item["key"], "attachmentKey": first.wrapped_key});
        assert_eq!(user.open_attachment(&record, &first.ciphertext).unwrap(), data);
        assert!(user.open_attachment(&record, &second.ciphertext).is_err());
    }
    for (field, value) in [
        ("type", json!(6)),
        ("edit", json!(false)),
        ("ViewPassword", json!(false)),
        ("organizationId", json!("shared")),
        ("archivedDate", json!("archived")),
        ("deletedDate", json!("trashed")),
    ] {
        let mut denied = item.clone();
        denied[field] = value;
        assert!(user.seal_attachment(&denied, "fixture.bin", data).is_err());
    }
    for name in ["", ".", "..", "nested/path", "nested\\path", "bad\nname"] {
        assert!(user.seal_attachment(&item, name, data).is_err());
    }
    assert!(user.seal_attachment(&item, "empty.bin", &[]).is_ok());
    let padded_limit = (MAX_ATTACHMENT_BYTES - 49) / 16 * 16;
    let large = vec![0; padded_limit];
    let sealed = user.seal_attachment(&item, "max.bin", &large[..padded_limit - 1]).unwrap();
    assert_eq!(sealed.ciphertext.len(), padded_limit + 49);
    assert!(user.seal_attachment(&item, "too-large.bin", &large).is_err());
}

#[test]
fn attachment_seal_stock_fixture() {
    let Some(path) = std::env::var_os("CLAVIGER_ATTACHMENT_SEAL_FIXTURE") else { return };
    let path = std::path::PathBuf::from(path);
    let input = zeroize::Zeroizing::new(std::fs::read(path.join("input.json")).unwrap());
    let mut input: Value = serde_json::from_slice(&input).unwrap();
    let parameters = &mut input["parameters"];
    assert!(parameters["salt"].as_str().unwrap().ends_with("@claviger.invalid"));
    let key = VaultKey::open(parameters);
    if let Value::String(mut password) = parameters["password"].take() {
        password.zeroize();
    }
    let data = zeroize::Zeroizing::new(std::fs::read(path.join("source.bin")).unwrap());
    let sealed = key.unwrap().seal_attachment(&input["cipher"], input["name"].as_str().unwrap(), &data)
        .unwrap();
    let metadata = json!({
        "key": sealed.wrapped_key,
        "fileName": sealed.encrypted_name,
        "fileSize": sealed.ciphertext.len(),
        "adminRequest": false,
    });
    std::fs::write(path.join("sealed.json"), metadata.to_string()).unwrap();
    std::fs::write(path.join("sealed.bin"), sealed.ciphertext).unwrap();
}

#[test]
fn inactive_personal_records_keep_only_a_management_summary() {
    let key = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![7; 64])).unwrap();
    let name: EncString = "Inactive fixture".to_owned().encrypt_with_key(&key).unwrap();
    let archive = json!({"id":"archive", "type":2, "name": name.to_string(),
        "viewPassword":true, "edit":true, "reprompt":1,
        "archivedDate":"2026-11-28T00:00:00Z", "permissions":{"restore":true,"delete":true}});
    let mut trash = archive.clone();
    trash["id"] = json!("trash");
    trash["deletedDate"] = json!("2026-11-28T01:00:00Z");
    let mut shared = trash.clone();
    shared["organizationId"] = json!("organization");
    let mut denied = trash.clone();
    denied["permissions"]["restore"] = json!(false);
    let projected = decrypt_items(&json!({"ciphers":[archive,trash,shared,denied]}), &key).unwrap();
    assert_eq!(projected["items"], json!([]));
    assert_eq!(projected["inactive"], json!([
        {"id":"archive","name":"Inactive fixture","kind":"note","reprompt":true,"state":"archived"},
        {"id":"trash","name":"Inactive fixture","kind":"note","reprompt":true,"state":"trash"}
    ]));
}

#[test]
fn conflicting_permission_aliases_cannot_authorize_a_record() {
    let key = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![7; 64])).unwrap();
    let encrypted_name: EncString = "Fixture".to_owned().encrypt_with_key(&key).unwrap();
    let cipher = json!({"id":"synthetic", "type":2, "name":encrypted_name.to_string(),
        "viewPassword":true,"ViewPassword":false,"reprompt":0,"secureNote":{},
        "permissions":{"delete":false,"restore":false}});
    let projected = decrypt_items(&json!({"ciphers":[cipher]}), &key).unwrap();
    assert_eq!(projected["items"], json!([]));
    assert_eq!(projected["unavailable"], 1);
}

#[test]
fn touch_id_user_key_round_trip_retains_the_key_and_bounds_the_buffers() {
    let key = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![7; 64])).unwrap();
    let mut bytes = [0u8; 64];
    unsafe {
        assert_eq!(
            claviger_sdk_export_user_key(&key, bytes.as_mut_ptr(), 63),
            0
        );
        assert_eq!(
            claviger_sdk_export_user_key(&key, bytes.as_mut_ptr(), bytes.len()),
            64
        );
        assert!(claviger_sdk_import_user_key(bytes.as_ptr(), 31).is_null());
        let restored = claviger_sdk_import_user_key(bytes.as_ptr(), bytes.len());
        assert!(!restored.is_null());
        assert!(restored.as_ref().unwrap().to_encoded().as_ref() == key.to_encoded().as_ref());
        claviger_sdk_close(restored);
    }
}

#[test]
fn uses_the_sdk_totp_vector() {
    let rfc6238_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let uri = format!("otpauth://totp/Fixture?secret={rfc6238_seed}&digits=8");
    let args = json!({"op":"totp", "seed":uri, "time":59});
    assert_eq!(invoke(args).unwrap()["code"], "94287082");
}

#[test]
fn passphrases_use_bounded_unambiguous_words_from_the_pinned_list() {
    for count in [4, 6, 12] {
        let response = invoke(json!({"op": "passphrase", "words": count})).unwrap();
        let words: Vec<_> = response.as_str().unwrap().split('-').collect();
        assert_eq!(words.len(), count);
        assert!(words.iter().all(|word| {
            !word.is_empty()
                && word.bytes().all(|byte| byte.is_ascii_lowercase())
                && bitwarden_crypto::EFF_LONG_WORD_LIST.contains(word)
        }));
    }
    for invalid in [json!(3), json!(13), json!(-1), json!(6.5), json!("6")] {
        assert_eq!(
            invoke(json!({"op": "passphrase", "words": invalid})),
            Err("invalid")
        );
    }
}

#[test]
fn bounded_kdf_configuration_and_both_algorithms() {
    let mut args = json!({"op":"hash", "password":"synthetic", "salt":"fixture@example.test", "kdf":{"type":0, "iterations":600000}});
    assert!(invoke(args.clone()).unwrap().is_string());
    args["kdf"] = json!({"type":1,"iterations":2,"memory":16,"parallelism":1});
    assert!(invoke(args.clone()).unwrap().is_string());
    args["kdf"]["memory"] = json!(15);
    assert_eq!(invoke(args.clone()), Err("kdf"));
    args["kdf"]["memory"] = json!(16);
    args["kdf"]["iterations"] = json!(1);
    assert_eq!(invoke(args.clone()), Err("kdf"));
    args["kdf"]["iterations"] = json!(2);
    args["kdf"]["memory"] = json!(99999999);
    assert_eq!(invoke(args), Err("kdf"));
}

#[test]
fn authenticated_envelope_rejects_wrong_password_and_corruption() {
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(5000).unwrap(),
    };
    let key = MasterKey::derive("synthetic", "fixture@example.test", &kdf).unwrap();
    let (_, encrypted) = key.make_user_key().unwrap();
    let mut args = json!({"op":"verify", "password":"synthetic", "salt":"fixture@example.test", "kdf":{"type":0, "iterations":5000}, "wrappedKey":encrypted.to_string()});
    assert_eq!(invoke(args.clone()), Ok(json!(true)));
    args["password"] = json!("wrong");
    assert_eq!(invoke(args.clone()), Err("password"));
    args["password"] = json!("synthetic");
    args["wrappedKey"] = json!("bad");
    assert_eq!(invoke(args), Err("ciphertext"));
}

#[test]
fn restricted_or_unknown_data_is_never_projected() {
    let key = SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac);
    let id = "c6ff2f42-3d58-4b27-8b85-973753fd45bd";
    let malformed = json!({"Id":id,"Type":1,"Name":"corrupt","ViewPassword":true,"Reprompt":0,"Permissions":{"Delete":true,"Restore":true}});
    assert_eq!(decrypt_item(&malformed, &key), Err("ciphertext"));
    for (name, value) in [
        ("OrganizationId", json!(id)),
        ("Type", json!(7)),
        ("Reprompt", json!(99)),
        ("ViewPassword", json!(false)),
        ("ViewPassword", Value::Null),
        ("Permissions", json!({"Delete":true})),
    ] {
        let mut denied = malformed.clone();
        denied[name] = value;
        assert_eq!(decrypt_item(&denied, &key), Ok(None));
    }
}

#[test]
fn corrupted_known_record_rejects_the_replacement_snapshot() {
    use bitwarden_crypto::KeyEncryptable;
    let key = SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac);
    let name: EncString = "synthetic login".encrypt_with_key(&key).unwrap();
    let valid = json!({
        "id": "11d0ece5-ce90-4e9e-8d0a-9dd6f2f86f59",
        "type": 1,
        "name": name.to_string(),
        "favorite": true,
        "viewPassword": true,
        "reprompt": 0,
        "permissions": {"delete":true,"restore":true},
        "login": {}
    });
    let mut invalid = valid.clone();
    invalid["id"] = json!("d910ddef-c070-40a4-8b4b-b24217d2115f");
    invalid["name"] = json!("unparseable encrypted field");
    let projected = decrypt_items(&json!({"ciphers":[valid.clone()]}), &key).unwrap();
    assert_eq!(projected["items"][0]["favorite"], true);
    assert_eq!(
        decrypt_items(&json!({"ciphers":[valid,invalid]}), &key),
        Err("ciphertext")
    );
}

#[test]
fn decrypts_personal_folders_without_losing_items_when_a_folder_is_damaged() {
    use bitwarden_crypto::KeyEncryptable;
    let key = SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac);
    let name: EncString = "Synthetic folder".encrypt_with_key(&key).unwrap();
    let folder_id = "c6ff2f42-3d58-4b27-8b85-973753fd45bd";
    let damaged_folder_id = "641dae02-fc5d-4b6b-9c0a-d80c34382fc1";
    let login: EncString = "Synthetic login".encrypt_with_key(&key).unwrap();
    let result = decrypt_items(
        &json!({
            "ciphers":[{"id":"11d0ece5-ce90-4e9e-8d0a-9dd6f2f86f59","Type":1,
                "name":login.to_string(),"FolderId":damaged_folder_id,"ViewPassword":true,
                "Reprompt":0,"Permissions":{"Delete":true,"Restore":true},"Login":{}}],
            "folders":[{"Id":folder_id,"Name":name.to_string()},
                {"id":damaged_folder_id,"name":"invalid ciphertext"}]
        }),
        &key,
    )
    .unwrap();
    assert_eq!(
        result["folders"],
        json!([{
            "id": folder_id,
            "name":"Synthetic folder"
        }])
    );
    assert_eq!(result["items"].as_array().unwrap().len(), 1);
    assert_eq!(result["items"][0]["folderId"], damaged_folder_id);
}

#[test]
fn conditional_edits_encrypt_with_the_original_item_key() {
    use bitwarden_crypto::{KeyStore, key_slot_ids};
    key_slot_ids! {
        #[symmetric] enum SymmetricSlots { #[local] Local(LocalId) }
        #[private] enum PrivateSlots { #[local] Local(LocalId) }
        #[signing] enum SigningSlots { #[local] Local(LocalId) }
        Slots => SymmetricSlots, PrivateSlots, SigningSlots;
    }
    let account = SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac);
    let item_key = SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac);
    let key_store = KeyStore::<Slots>::default();
    let mut context = key_store.context();
    let account_slot = context.add_local_symmetric_key(account.clone());
    let item_slot = context.add_local_symmetric_key(item_key.clone());
    let wrapped = context.wrap_symmetric_key(account_slot, item_slot).unwrap();
    let original_name: EncString = "original".encrypt_with_key(&item_key).unwrap();
    let mut item = json!({
        "id": "11d0ece5-ce90-4e9e-8d0a-9dd6f2f86f59",
        "type": 2, "name": original_name.to_string(), "key": wrapped.to_string(),
        "viewPassword": true, "reprompt": 1, "permissions": {"delete":true,"restore":true},
        "secureNote": {"type": 0}
    });
    for field in ["name", "notes"] {
        let change =
            encrypt_item_edit(&item, &json!({"field":field,"value":"new value"}), &account)
                .unwrap();
        assert_eq!(change["field"], field);
        let ciphertext = encrypted(&change["value"]).unwrap();
        let decrypted: String = ciphertext.decrypt_with_key(&item_key).unwrap();
        assert_eq!(decrypted, "new value");
        let wrong: Result<String, _> = ciphertext.decrypt_with_key(&account);
        assert!(wrong.is_err());
    }
    let clear = json!({"field":"clearNotes"});
    assert_eq!(
        encrypt_item_edit(&item, &clear, &account),
        Ok(clear.clone())
    );
    assert_eq!(
        encrypt_item_edit(
            &item,
            &json!({"field":"clearNotes","value":"unexpected"}),
            &account
        ),
        Err("invalid")
    );
    let replacement = json!({"field":"changePassword","value":"new fixture password"});
    assert_eq!(encrypt_item_edit(&item, &replacement, &account), Err("invalid"));
    let original_password: EncString = "old fixture password".encrypt_with_key(&item_key).unwrap();
    item["type"] = json!(1);
    item["edit"] = json!(true);
    item["login"] = json!({"password": original_password.to_string()});
    let mut ambiguous = item.clone();
    ambiguous["login"]["Password"] = ambiguous["login"]["password"].clone();
    assert_eq!(encrypt_item_edit(&ambiguous, &replacement, &account), Err("invalid"));
    let encoded = encrypt_item_edit(&item, &replacement, &account).unwrap();
    let actual: String = encrypted(&encoded["value"]).unwrap().decrypt_with_key(&item_key).unwrap();
    assert_eq!(encoded["field"], "changePassword");
    assert_eq!(actual, "new fixture password");
    item["login"]["password"] = Value::Null;
    assert_eq!(encrypt_item_edit(&item, &replacement, &account), Err("invalid"));
    let mut legacy = item.clone();
    let legacy_name: EncString = "legacy login".encrypt_with_key(&account).unwrap();
    let legacy_password: EncString = "old fixture password".encrypt_with_key(&account).unwrap();
    legacy["key"] = Value::Null;
    legacy["name"] = json!(legacy_name.to_string());
    legacy["login"]["password"] = json!(legacy_password.to_string());
    let legacy_edit = encrypt_item_edit(&legacy, &replacement, &account).unwrap();
    let actual: String = encrypted(&legacy_edit["value"]).unwrap().decrypt_with_key(&account).unwrap();
    assert_eq!(actual, "new fixture password");
    item["deletedDate"] = json!("2026-11-28T00:00:00.000000Z");
    assert_eq!(encrypt_item_edit(&item, &clear, &account), Err("invalid"));
}

#[test]
fn search_ffi_roundtrip_pinyin_typo_dsl_encrypted_frecency_and_zeroize() {
    use crate::search_ffi::*;

    let idx = claviger_search_create();
    assert!(!idx.is_null());

    let items_json = serde_json::to_vec(&json!([
        {
            "id": "boc-1",
            "name": "中国银行信用卡",
            "kind": "login",
            "folder_name": "Finance",
            "username": "caesar_boc",
            "uris": ["https://ebsnew.boc.cn"],
            "has_totp": true
        },
        {
            "id": "gh-1",
            "name": "GitHub",
            "kind": "login",
            "folder_name": "Dev",
            "username": "caesar@github.com",
            "uris": ["https://github.com"],
            "has_totp": true
        },
        {
            "id": "rep-1",
            "name": "Protected Vault",
            "kind": "login",
            "reprompt": true,
            "username": "never_match_reprompt_user",
            "notes": "never_match_reprompt_note"
        }
    ]))
    .unwrap();

    assert!(unsafe { claviger_search_rebuild(idx, items_json.as_ptr(), items_json.len()) });

    let run_query = |q: &str| -> Value {
        let req = serde_json::to_vec(&json!({"query": q, "limit": 10})).unwrap();
        let mut out_len = 0usize;
        let ptr = unsafe { claviger_search_query(idx, req.as_ptr(), req.len(), &mut out_len) };
        assert!(!ptr.is_null());
        let bytes = unsafe { std::slice::from_raw_parts(ptr, out_len) }.to_vec();
        unsafe { claviger_sdk_release(ptr, out_len) };
        serde_json::from_slice(&bytes).unwrap()
    };

    // Pinyin initials `zgyh` -> 中国银行信用卡 with exact highlight span
    let py_resp = run_query("zgyh");
    assert_eq!(py_resp["hits"][0]["id"], "boc-1");
    assert_eq!(py_resp["hits"][0]["title_ranges"][0]["utf16_start"], 0);
    assert_eq!(py_resp["hits"][0]["title_ranges"][0]["utf16_end"], 4);

    // Typo `gihub` -> GitHub
    let typo_resp = run_query("gihub");
    assert_eq!(typo_resp["hits"][0]["id"], "gh-1");

    // Reprompt oracle protection
    let rep_resp = run_query("never_match_reprompt_user");
    assert_eq!(rep_resp["hits"].as_array().unwrap().len(), 0);

    // Record use -> export frecency -> encrypt via `seal-frecency` -> decrypt via `open-frecency` -> import
    let rec = serde_json::to_vec(&json!({
        "item_id": "boc-1",
        "query": "zgyh",
        "now_epoch_secs": 1700000000u64
    }))
    .unwrap();
    assert!(unsafe { claviger_search_record_use(idx, rec.as_ptr(), rec.len()) });

    let mut flen = 0usize;
    let fptr = unsafe { claviger_search_export_frecency(idx, &mut flen) };
    assert!(!fptr.is_null());
    let fjson = String::from_utf8(unsafe { std::slice::from_raw_parts(fptr, flen) }.to_vec()).unwrap();
    unsafe { claviger_sdk_release(fptr, flen) };
    assert!(fjson.contains("boc-1"));

    // Encrypt & decrypt frecency payload using SymmetricCryptoKey via claviger_sdk_invoke
    let user_key = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![9; 64])).unwrap();
    let seal_req = serde_json::to_vec(&json!({"op": "seal-frecency", "body": fjson})).unwrap();
    let mut seal_len = 0usize;
    let seal_ptr = unsafe {
        claviger_sdk_invoke(seal_req.as_ptr(), seal_req.len(), &mut seal_len, &user_key)
    };
    let seal_resp: Value =
        serde_json::from_slice(unsafe { std::slice::from_raw_parts(seal_ptr, seal_len) }).unwrap();
    unsafe { claviger_sdk_release(seal_ptr, seal_len) };
    let sealed_cipher = seal_resp["result"].as_str().unwrap();
    assert!(!sealed_cipher.contains("boc-1"));

    let open_req = serde_json::to_vec(&json!({"op": "open-frecency", "body": sealed_cipher})).unwrap();
    let mut open_len = 0usize;
    let open_ptr = unsafe {
        claviger_sdk_invoke(open_req.as_ptr(), open_req.len(), &mut open_len, &user_key)
    };
    let open_resp: Value =
        serde_json::from_slice(unsafe { std::slice::from_raw_parts(open_ptr, open_len) }).unwrap();
    unsafe { claviger_sdk_release(open_ptr, open_len) };
    let opened = open_resp["result"].as_str().unwrap();
    assert_eq!(opened, fjson);

    let idx2 = claviger_search_create();
    assert!(unsafe { claviger_search_import_frecency(idx2, opened.as_ptr(), opened.len()) });
    unsafe { claviger_search_free_and_zeroize(idx2) };
    unsafe { claviger_search_free_and_zeroize(idx) };
}

#[test]
fn b02_b03_b04_b05_ssh_keys_passkeys_timestamps_inactive_payloads_and_migration_caps() {
    let key = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![9; 64])).unwrap();
    let enc = |plain: &str| -> String {
        let ct: EncString = plain.to_owned().encrypt_with_key(&key).unwrap();
        ct.to_string()
    };

    // B-02: SSH Key (type 5) decrypts cleanly without silent drop
    let ssh_cipher = json!({
        "id": "ssh-1",
        "type": 5,
        "name": enc("Prod Bastion SSH"),
        "creationDate": "2026-01-10T00:00:00Z",
        "revisionDate": "2026-12-07T00:00:00Z",
        "viewPassword": true,
        "edit": true,
        "reprompt": 0,
        "permissions": { "delete": true, "restore": true },
        "sshKey": {
            "privateKey": enc("synthetic-openssh-key-material-for-unit-test"),
            "publicKey": enc("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"),
            "keyFingerprint": enc("SHA256:testfingerprint123")
        }
    });

    // B-03: Login with fido2Credentials + creationDate + revisionDate preserved
    let passkey_login = json!({
        "id": "pk-1",
        "type": 1,
        "name": enc("GitHub Passkey"),
        "creationDate": "2026-02-01T12:00:00Z",
        "revisionDate": "2026-12-08T00:00:00Z",
        "viewPassword": true,
        "edit": true,
        "reprompt": 0,
        "permissions": { "delete": true, "restore": true },
        "login": {
            "username": enc("caesar@claviger.dev"),
            "password": enc(""),
            "uris": [],
            "fido2Credentials": [{
                "credentialId": enc("cred-abc-123"),
                "rpId": enc("github.com"),
                "userName": enc("caesar"),
                "userDisplayName": enc("Gaius Julius"),
                "creationDate": "2026-02-01T12:00:00Z"
            }]
        }
    });

    // B-04: Archived login with secret payload
    let archived_login = json!({
        "id": "arch-1",
        "type": 1,
        "name": enc("Archived Bank"),
        "archivedDate": "2026-11-01T00:00:00Z",
        "viewPassword": true,
        "edit": true,
        "reprompt": 0,
        "permissions": { "delete": true, "restore": true },
        "login": {
            "username": enc("archived-user"),
            "password": enc("archived-secret-pw")
        }
    });

    let projected = decrypt_items(
        &json!({
            "ciphers": [ssh_cipher, passkey_login, archived_login],
            "includeInactivePayloads": true
        }),
        &key,
    )
    .unwrap();

    let items = projected["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);

    let ssh = items.iter().find(|i| i["id"] == "ssh-1").unwrap();
    assert_eq!(ssh["kind"], "sshKey");
    assert_eq!(ssh["creationDate"], "2026-01-10T00:00:00Z");
    assert_eq!(ssh["revisionDate"], "2026-12-07T00:00:00Z");
    let ssh_fields = ssh["fields"].as_array().unwrap();
    assert!(ssh_fields.iter().any(|f| f["id"] == "privateKey" && f["secret"] == true));
    assert!(ssh_fields.iter().any(|f| f["id"] == "keyFingerprint" && f["value"] == "SHA256:testfingerprint123"));

    let pk = items.iter().find(|i| i["id"] == "pk-1").unwrap();
    assert_eq!(pk["creationDate"], "2026-02-01T12:00:00Z");
    assert_eq!(pk["revisionDate"], "2026-12-08T00:00:00Z");
    let pks = pk["fido2Credentials"].as_array().unwrap();
    assert_eq!(pks.len(), 1);
    assert_eq!(pks[0]["credentialId"], "cred-abc-123");
    assert_eq!(pks[0]["rpId"], "github.com");

    let inactive = projected["inactive"].as_array().unwrap();
    assert_eq!(inactive.len(), 1);
    assert_eq!(inactive[0]["state"], "archived");
    assert!(inactive[0]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["id"] == "password" && f["value"] == "archived-secret-pw"));

    // B-05: Migration-scale lengths & empty password on passkey-only login succeed
    let long_name = "N".repeat(512);
    let long_notes = "A".repeat(20_000);
    let long_user = "u".repeat(512);
    let long_url = format!("https://example.com/{}", "p".repeat(1500));
    let encrypted_passkey_login = encrypt_item(
        &json!({
            "name": long_name,
            "notes": long_notes,
            "operation": "11111111-2222-3333-4444-555555555555",
            "login": {
                "username": long_user,
                "password": "",
                "website": long_url,
                "checksum": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            },
            "personal": Value::Null
        }),
        &key,
    );
    assert!(encrypted_passkey_login.is_ok(), "migration-scale encrypt_item must succeed");
}

#[test]
fn watchtower_lite_and_hibp_k_anonymity_ffi() {
    // 1. Strength scoring: "Password1234567" is weak, strong passphrase passes.
    assert!(is_weak_password("Password1234567"));
    assert!(is_weak_password("aaaaaaaaaaaaaaa"));
    assert!(!is_weak_password("correct-horse-battery-staple"));
    assert!(!is_weak_password("Xk9!mP2$vL8@qR4#wN"));

    // 2. HIBP k-anonymity SHA-1 prefix/suffix ("password" -> 5BAA6 / 1E4C9B93F3F0682250B6CF8331B7EE68FD8)
    let (prefix, suffix) = hibp_sha1_prefix_suffix("password");
    assert_eq!(prefix, "5BAA6");
    assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    let fake_range = "00000000000000000000000000000000000:0\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n";
    assert_eq!(hibp_match_range_response(&suffix, fake_range), Some(3_861_493));
    assert_eq!(hibp_match_range_response("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", fake_range), None);

    // 3. FFI claviger_hibp_prefix_sha1
    let mut out_len = 0usize;
    let pw = b"password";
    let ptr = unsafe { claviger_hibp_prefix_sha1(pw.as_ptr(), pw.len(), &mut out_len) };
    assert!(!ptr.is_null());
    let hibp_json: Value = {
        let bytes = unsafe { std::slice::from_raw_parts(ptr, out_len) };
        serde_json::from_slice(bytes).unwrap()
    };
    unsafe { claviger_sdk_release(ptr, out_len) };
    assert_eq!(hibp_json["prefix"], "5BAA6");
    assert_eq!(hibp_json["suffix"], "1E4C9B93F3F0682250B6CF8331B7EE68FD8");

    // 4. Watchtower Lite audit (insecure http, localhost excluded, 2FA nudge, expiring card)
    // 2026-12-09T00:00:00Z = 1796774400
    let now_ts = 1_796_774_400i64;
    let items = vec![
        json!({
            "id": "l1", "name": "GitHub No 2FA", "kind": "login", "reprompt": false,
            "fields": [{"id": "password", "value": "Password1234567"}],
            "credentialURIs": [{"uri": "https://github.com/login"}],
            "totp": null, "fido2Credentials": []
        }),
        json!({
            "id": "l2", "name": "Legacy HTTP Site", "kind": "login", "reprompt": false,
            "fields": [{"id": "password", "value": "correct-horse-battery-staple"}],
            "credentialURIs": [{"uri": "http://legacy.example.invalid/login"}],
            "totp": "JBSWY3DPEHPK3PXP", "fido2Credentials": []
        }),
        json!({
            "id": "l3", "name": "Local Dev", "kind": "login", "reprompt": false,
            "fields": [{"id": "password", "value": "correct-horse-battery-staple-2"}],
            "credentialURIs": [{"uri": "http://localhost:8080"}],
            "totp": null, "fido2Credentials": []
        }),
        json!({
            "id": "c1", "name": "Expiring Visa", "kind": "card", "reprompt": false,
            "fields": [{"id": "expMonth", "value": "1"}, {"id": "expYear", "value": "2027"}]
        }),
        json!({
            "id": "c2", "name": "Valid Card", "kind": "card", "reprompt": false,
            "fields": [{"id": "expMonth", "value": "12"}, {"id": "expYear", "value": "2029"}]
        }),
    ];

    let report = watchtower_audit(&items, now_ts);
    assert_eq!(report["weak"].as_array().unwrap().len(), 1);
    assert_eq!(report["weak"][0]["id"], "l1");
    assert_eq!(report["insecureHttp"].as_array().unwrap().len(), 1);
    assert_eq!(report["insecureHttp"][0]["id"], "l2");
    assert_eq!(report["twoFactorEligible"].as_array().unwrap().len(), 1);
    assert_eq!(report["twoFactorEligible"][0]["domain"], "github.com");
    assert_eq!(report["expiringCards"].as_array().unwrap().len(), 1);
    assert_eq!(report["expiringCards"][0]["id"], "c1");
    assert_eq!(report["expiringCards"][0]["status"], "expiring");
    assert!(report["score"].as_u64().unwrap() < 100);
}

#[test]
fn ssh_keygen_and_inspect_ffi_roundtrip() {
    let req = br#"{"keyType":"ed25519","comment":"ffi@claviger.invalid"}"#;
    let mut out_len = 0usize;
    let ptr = unsafe { claviger_ssh_keygen_json(req.as_ptr(), req.len(), &mut out_len) };
    assert!(!ptr.is_null());
    let generated: Value = {
        let bytes = unsafe { std::slice::from_raw_parts(ptr, out_len) };
        serde_json::from_slice(bytes).unwrap()
    };
    unsafe { claviger_sdk_release(ptr, out_len) };
    let priv_pem = generated["result"]["privateKey"].as_str().unwrap();
    let fp = generated["result"]["keyFingerprint"].as_str().unwrap();
    assert!(priv_pem.starts_with(concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----")));
    assert!(fp.starts_with("SHA256:"));

    let mut insp_len = 0usize;
    let insp_ptr = unsafe {
        claviger_ssh_inspect_json(priv_pem.as_ptr(), priv_pem.len(), &mut insp_len)
    };
    assert!(!insp_ptr.is_null());
    let insp: Value = {
        let bytes = unsafe { std::slice::from_raw_parts(insp_ptr, insp_len) };
        serde_json::from_slice(bytes).unwrap()
    };
    unsafe { claviger_sdk_release(insp_ptr, insp_len) };
    assert_eq!(insp["result"]["keyFingerprint"], fp);
    assert_eq!(insp["result"]["comment"], "ffi@claviger.invalid");
    assert_eq!(insp["result"]["encrypted"], false);
}

#[test]
fn rewrap_local_key_migrates_email_salted_user_key_to_random_envelope_salt() {
    use base64::Engine as _;
    let password = "correct-horse-battery-staple";
    let email = "alice@example.com";
    let kdf_val = json!({"type": 0, "iterations": 600_000});
    let kdf_cfg = kdf(&kdf_val).unwrap();
    let old_master = MasterKey::derive(password, email, &kdf_cfg).unwrap();
    let original_user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let email_wrapped = old_master.encrypt_user_key(&original_user_key).unwrap();
    let probe: EncString = "secret-cipher-name".encrypt_with_key(&original_user_key).unwrap();

    let new_salt = [0x42u8; 32];
    let new_salt_b64 = base64::engine::general_purpose::STANDARD.encode(new_salt);

    let rewrapped = rewrap_local_key(&json!({
        "password": password,
        "oldSalt": email,
        "newSalt": new_salt_b64,
        "kdf": kdf_val,
        "wrappedKey": email_wrapped.to_string(),
    }))
    .unwrap();

    assert_eq!(rewrapped["salt"], new_salt_b64);
    let new_wrapped = EncString::from_str(rewrapped["wrappedKey"].as_str().unwrap()).unwrap();
    let new_master = MasterKey::derive(password, &hex_lower(&new_salt), &kdf_cfg).unwrap();
    let recovered_user_key = new_master.decrypt_user_key(new_wrapped).unwrap();
    let decrypted_probe: String = probe.decrypt_with_key(&recovered_user_key).unwrap();
    assert_eq!(decrypted_probe, "secret-cipher-name");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(rewrapped["envelopeKey"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );

    // Wrong password must be rejected with "password".
    let wrong = rewrap_local_key(&json!({
        "password": "wrong-password",
        "oldSalt": email,
        "newSalt": new_salt_b64,
        "kdf": kdf_val,
        "wrappedKey": email_wrapped.to_string(),
    }));
    assert_eq!(wrong.unwrap_err(), "password");
}
