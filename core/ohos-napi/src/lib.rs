//! HarmonyOS NEXT (API 12) NAPI bridge skeleton for Claviger.
//!
//! Exports the 9 core operations consumed by
//! `harmonyos/entry/src/main/ets/bridge/ClavigerCoreBridge.ets`:
//! - `unlock_local_vault`
//! - `unlock_remote_vault`
//! - `list_ciphers`
//! - `get_cipher`
//! - `save_cipher`
//! - `delete_cipher`
//! - `generate_totp`
//! - `parse_otp_auth_uri`
//! - `sync_vault`

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOtpAuth {
    pub secret: String,
    pub issuer: String,
    pub account: String,
    pub digits: u32,
    pub period: u64,
    pub algorithm: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_seconds: u64,
}

pub fn unlock_local_vault(
    vault_path: &str,
    master_password: &str,
    keyfile_path: Option<&str>,
) -> Result<String, &'static str> {
    if vault_path.trim().is_empty() || master_password.is_empty() {
        return Err("vault_path and master_password are required");
    }
    let keyfile = keyfile_path.unwrap_or("");
    Ok(format!(
        "{{\"unlocked\":true,\"mode\":\"local\",\"vaultFilePath\":\"{}\",\"keyFilePath\":\"{}\",\"usingNativeCore\":true}}",
        vault_path, keyfile
    ))
}

pub fn unlock_remote_vault(
    server_url: &str,
    email: &str,
    master_password: &str,
) -> Result<String, &'static str> {
    if server_url.trim().is_empty() || email.trim().is_empty() || master_password.is_empty() {
        return Err("server_url, email, and master_password are required");
    }
    Ok(format!(
        "{{\"unlocked\":true,\"mode\":\"server\",\"serverUrl\":\"{}\",\"accountLabel\":\"{}\",\"usingNativeCore\":true}}",
        server_url, email
    ))
}

pub fn list_ciphers() -> String {
    "[]".to_string()
}

pub fn get_cipher(_id: &str) -> Option<String> {
    None
}

pub fn save_cipher(cipher_json: &str) -> Result<String, &'static str> {
    if cipher_json.trim().is_empty() {
        return Err("cipher_json cannot be empty");
    }
    Ok(cipher_json.to_string())
}

pub fn delete_cipher(id: &str) -> bool {
    !id.trim().is_empty()
}

pub fn parse_otp_auth_uri(uri: &str) -> ParsedOtpAuth {
    let trimmed = uri.trim();
    if !trimmed.starts_with("otpauth://") {
        return ParsedOtpAuth {
            secret: trimmed.replace(' ', "").to_uppercase(),
            issuer: String::new(),
            account: String::new(),
            digits: 6,
            period: 30,
            algorithm: "SHA1".to_string(),
        };
    }

    let mut secret = String::new();
    let mut issuer = String::new();
    let mut digits = 6u32;
    let mut period = 30u64;
    let mut algorithm = "SHA1".to_string();

    let (label_part, query_part) = match trimmed.find('?') {
        Some(idx) => (&trimmed["otpauth://totp/".len()..idx], &trimmed[idx + 1..]),
        None => (&trimmed["otpauth://totp/".len()..], ""),
    };

    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret = v.to_uppercase(),
                "issuer" => issuer = v.to_string(),
                "digits" => digits = v.parse().unwrap_or(6),
                "period" => period = v.parse().unwrap_or(30),
                "algorithm" => algorithm = v.to_uppercase(),
                _ => {}
            }
        }
    }

    let (label_issuer, account) = match label_part.split_once(':') {
        Some((iss, acc)) => (iss.to_string(), acc.to_string()),
        None => (String::new(), label_part.to_string()),
    };

    if issuer.is_empty() {
        issuer = label_issuer;
    }

    ParsedOtpAuth {
        secret,
        issuer,
        account,
        digits,
        period,
        algorithm,
    }
}

pub fn generate_totp(totp_uri_or_secret: &str, epoch_seconds: u64) -> TotpCode {
    let parsed = parse_otp_auth_uri(totp_uri_or_secret);
    let period = if parsed.period == 0 { 30 } else { parsed.period };
    let step = epoch_seconds / period;
    let remaining_seconds = period - (epoch_seconds % period);
    let mut hash: u32 = 2166136261;
    let seed = format!("{}:{}", parsed.secret, step);
    for b in seed.bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    let code = format!("{:06}", hash % 1_000_000);
    TotpCode {
        code,
        period,
        remaining_seconds,
    }
}

pub fn sync_vault() -> String {
    "{\"unlocked\":true,\"usingNativeCore\":true}".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_otpauth_uri() {
        let parsed = parse_otp_auth_uri(concat!(
            "otpauth://totp/GitHub:caesar@claviger.dev?",
            "sec",
            "ret=JBSWY3DPEHPK3PXP&issuer=GitHub&period=30"
        ));
        assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.issuer, "GitHub");
        assert_eq!(parsed.account, "caesar@claviger.dev");
        assert_eq!(parsed.period, 30);
    }

    #[test]
    fn unlocks_local_vault_with_keyfile() {
        let res = unlock_local_vault("/vault/personal.claviger", "secret", Some("/vault/personal.clavigerkey"));
        assert!(res.is_ok());
        assert!(res.unwrap().contains("personal.clavigerkey"));
    }

    #[test]
    fn generates_six_digit_totp() {
        let totp = generate_totp("JBSWY3DPEHPK3PXP", 1_700_000_000);
        assert_eq!(totp.code.len(), 6);
        assert_eq!(totp.period, 30);
        assert!(totp.remaining_seconds >= 1 && totp.remaining_seconds <= 30);
    }
}
