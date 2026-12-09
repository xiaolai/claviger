#![forbid(unsafe_code)]

//! Pure safe Rust OpenSSH keygen, OpenSSH `openssh-key-v1` parser/inspector,
//! and RFC/OpenSSH `ssh-agent` (`SSH_AUTH_SOCK`) protocol engine for Claviger.

pub mod agent;
pub mod keys;

#[cfg(unix)]
pub use agent::serve_unix_socket;
pub use agent::{
    read_agent_frame, serve_connection, write_agent_frame, ApprovalCallback, SignApprovalRequest,
    SignDecision, SshAgentState, MAX_AGENT_FRAME_BYTES, SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE,
};
pub use keys::{
    generate_ssh_key, inspect_ssh_key, parse_openssh_private_key, ssh_fingerprint_sha256,
    GeneratedSshKey, InspectedSshKey, SshError, SshKeyType, SshSigningKey,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{write_ssh_string, write_ssh_u32, WireReader};
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ED25519};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn ed25519_and_ecdsa_p256_keygen_inspect_parse_and_verify() {
        // 1. Ed25519
        let ed = generate_ssh_key(SshKeyType::Ed25519, "dev@claviger.invalid").unwrap();
        assert!(ed
            .private_key
            .starts_with(concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----\n")));
        assert!(ed.public_key.starts_with("ssh-ed25519 "));
        assert!(ed.key_fingerprint.starts_with("SHA256:"));

        let inspected_priv = inspect_ssh_key(&ed.private_key).unwrap();
        let inspected_pub = inspect_ssh_key(&ed.public_key).unwrap();
        assert_eq!(inspected_priv.key_fingerprint, ed.key_fingerprint);
        assert_eq!(inspected_pub.key_fingerprint, ed.key_fingerprint);
        assert!(!inspected_priv.encrypted);
        assert_eq!(inspected_priv.comment, "dev@claviger.invalid");

        let signing = parse_openssh_private_key(&ed.private_key).unwrap();
        let msg = b"git-commit-payload-synthetic";
        let sig_blob = signing.sign_ssh_blob(msg).unwrap();
        let mut r = WireReader::new(&sig_blob);
        assert_eq!(r.read_string().unwrap(), b"ssh-ed25519");
        let raw_sig = r.read_string().unwrap();
        let mut pr = WireReader::new(&signing.public_blob);
        assert_eq!(pr.read_string().unwrap(), b"ssh-ed25519");
        let raw_pub = pr.read_string().unwrap();
        UnparsedPublicKey::new(&ED25519, raw_pub)
            .verify(msg, raw_sig)
            .expect("Ed25519 signature must verify");

        // 2. ECDSA P-256
        let ec = generate_ssh_key(SshKeyType::EcdsaP256, "ops@claviger.invalid").unwrap();
        assert!(ec.public_key.starts_with("ecdsa-sha2-nistp256 "));
        let ec_insp = inspect_ssh_key(&ec.private_key).unwrap();
        assert_eq!(ec_insp.key_fingerprint, ec.key_fingerprint);

        let ec_signing = parse_openssh_private_key(&ec.private_key).unwrap();
        let ec_sig_blob = ec_signing.sign_ssh_blob(msg).unwrap();
        let mut er = WireReader::new(&ec_sig_blob);
        assert_eq!(er.read_string().unwrap(), b"ecdsa-sha2-nistp256");
        let inner = er.read_string().unwrap();
        let mut ir = WireReader::new(inner);
        let r_bytes = ir.read_string().unwrap();
        let s_bytes = ir.read_string().unwrap();
        let mut fixed = [0u8; 64];
        let r_trim = r_bytes.strip_prefix(&[0]).unwrap_or(r_bytes);
        let s_trim = s_bytes.strip_prefix(&[0]).unwrap_or(s_bytes);
        fixed[32 - r_trim.len()..32].copy_from_slice(r_trim);
        fixed[64 - s_trim.len()..64].copy_from_slice(s_trim);

        let mut epr = WireReader::new(&ec_signing.public_blob);
        assert_eq!(epr.read_string().unwrap(), b"ecdsa-sha2-nistp256");
        assert_eq!(epr.read_string().unwrap(), b"nistp256");
        let pub_point = epr.read_string().unwrap();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pub_point)
            .verify(msg, &fixed)
            .expect("ECDSA P-256 signature must verify");
    }

    #[test]
    fn ssh_keygen_fingerprint_and_pem_parity() {
        let Ok(status) = std::process::Command::new("ssh-keygen")
            .arg("-V")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        else {
            return; // skip if ssh-keygen not installed
        };
        let _ = status;

        let dir = std::env::temp_dir().join(format!("claviger-ssh-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        for (label, kt) in [("ed25519", SshKeyType::Ed25519), ("ecdsa", SshKeyType::EcdsaP256)] {
            let gen = generate_ssh_key(kt, "parity@claviger.invalid").unwrap();
            let pub_path = dir.join(format!("id_{label}.pub"));
            let priv_path = dir.join(format!("id_{label}"));
            std::fs::write(&pub_path, format!("{}\n", gen.public_key)).unwrap();
            std::fs::write(&priv_path, &gen.private_key).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }

            let out = std::process::Command::new("ssh-keygen")
                .args(["-lf", pub_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(out.status.success(), "ssh-keygen -lf failed for {label}");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains(&gen.key_fingerprint),
                "fingerprint mismatch for {label}: expected {} in {stdout}",
                gen.key_fingerprint
            );

            // Verify OpenSSH itself can derive the public key from our generated PEM!
            let pub_out = std::process::Command::new("ssh-keygen")
                .args(["-y", "-f", priv_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                pub_out.status.success(),
                "ssh-keygen -y failed to parse generated {label} PEM: {}",
                String::from_utf8_lossy(&pub_out.stderr)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_ssh_agent_identities_sign_and_approval_denial() {
        use std::os::unix::net::UnixStream;
        use std::thread;

        let gen = generate_ssh_key(SshKeyType::Ed25519, "agent@claviger.invalid").unwrap();
        let signing = parse_openssh_private_key(&gen.private_key).unwrap();
        let expected_blob = signing.public_blob.clone();

        // Approve first sign request, deny second sign request.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        let approver: ApprovalCallback = Arc::new(move |_req| {
            if calls_cb.fetch_add(1, Ordering::SeqCst) == 0 {
                SignDecision::Approve
            } else {
                SignDecision::Deny
            }
        });

        let state = Arc::new(SshAgentState::new(vec![signing], Some(approver)));
        let (mut client, server_stream) = UnixStream::pair().unwrap();
        let st = Arc::clone(&state);
        let server = thread::spawn(move || {
            serve_connection(server_stream, &st).unwrap();
        });

        // 1. REQUEST_IDENTITIES (11) -> IDENTITIES_ANSWER (12)
        write_agent_frame(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES]).unwrap();
        let resp = read_agent_frame(&mut client).unwrap().unwrap();
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let mut r = WireReader::new(&resp[1..]);
        assert_eq!(r.read_u32().unwrap(), 1);
        assert_eq!(r.read_string().unwrap(), expected_blob.as_slice());
        assert_eq!(r.read_string().unwrap(), b"agent@claviger.invalid");

        // 2. SIGN_REQUEST (13) -> approved -> SIGN_RESPONSE (14)
        let challenge = b"ssh-session-handshake-data";
        let mut sign_req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut sign_req, &expected_blob);
        write_ssh_string(&mut sign_req, challenge);
        write_ssh_u32(&mut sign_req, 0);
        write_agent_frame(&mut client, &sign_req).unwrap();

        let sign_resp = read_agent_frame(&mut client).unwrap().unwrap();
        assert_eq!(sign_resp[0], SSH_AGENT_SIGN_RESPONSE);
        let mut sr = WireReader::new(&sign_resp[1..]);
        let sig_blob = sr.read_string().unwrap();
        let mut sbr = WireReader::new(sig_blob);
        assert_eq!(sbr.read_string().unwrap(), b"ssh-ed25519");
        let raw_sig = sbr.read_string().unwrap();
        let mut pr = WireReader::new(&expected_blob);
        assert_eq!(pr.read_string().unwrap(), b"ssh-ed25519");
        let raw_pub = pr.read_string().unwrap();
        UnparsedPublicKey::new(&ED25519, raw_pub)
            .verify(challenge, raw_sig)
            .expect("agent signature must verify");

        // 3. Second SIGN_REQUEST -> denied by approval callback -> SSH_AGENT_FAILURE (5)
        write_agent_frame(&mut client, &sign_req).unwrap();
        let denied = read_agent_frame(&mut client).unwrap().unwrap();
        assert_eq!(denied, vec![SSH_AGENT_FAILURE]);

        // 4. Unknown key -> SSH_AGENT_FAILURE (5)
        let mut bad_req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut bad_req, b"unknown-key-blob");
        write_ssh_string(&mut bad_req, challenge);
        write_ssh_u32(&mut bad_req, 0);
        write_agent_frame(&mut client, &bad_req).unwrap();
        let unknown = read_agent_frame(&mut client).unwrap().unwrap();
        assert_eq!(unknown, vec![SSH_AGENT_FAILURE]);

        drop(client);
        server.join().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
