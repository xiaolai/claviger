use std::env;
use std::fs;
use std::io::{self, Error, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;

/// Chrome Native Messaging specification maximum single-message size (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

pub const NATIVE_HOST_NAME: &str = "pro.claviger.native_host";
pub const CLI_PROTOCOL_VERSION: u32 = 1;
pub const CLI_RPC_METHODS: &[&str] = &[
    "cli_session_grant",
    "cli_list",
    "cli_get",
    "cli_read",
    "cli_totp",
];

#[cfg(unix)]
extern "C" {
    fn geteuid() -> u32;
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
}

/// Return the effective UID of the current process.
pub fn current_euid() -> u32 {
    unsafe { geteuid() }
}

/// Read one 4-byte little-endian length-prefixed Native Messaging frame.
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..])? {
            0 => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated 4-byte native messaging length prefix",
                ));
            }
            n => read_so_far += n,
        }
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "native messaging frame length cannot be zero",
        ));
    }
    if len > MAX_FRAME_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("native messaging frame exceeds {MAX_FRAME_BYTES} bytes: {len}"),
        ));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Write one 4-byte little-endian length-prefixed Native Messaging frame.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "native messaging payload cannot be empty",
        ));
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("native messaging payload exceeds {MAX_FRAME_BYTES} bytes"),
        ));
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Candidate socket paths checked in priority order.
pub fn candidate_socket_paths(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join("Library/Group Containers/group.pro.claviger/claviger-nm.sock"),
        home.join("Library/Application Support/Claviger/run/bridge.sock"),
        home.join(".claviger/nm.sock"),
    ]
}

/// Resolve the Claviger desktop UNIX domain socket path.
pub fn resolve_socket_path() -> io::Result<PathBuf> {
    if let Ok(explicit) = env::var("CLAVIGER_NATIVE_SOCKET") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| Error::new(ErrorKind::NotFound, "HOME environment variable is not set"))?;

    let candidates = candidate_socket_paths(&home);
    for path in &candidates {
        if path.exists() {
            return Ok(path.clone());
        }
    }
    Ok(candidates[0].clone())
}

/// Candidate Biometric CLI agent UNIX socket paths checked in priority order.
pub fn candidate_cli_socket_paths(home: &Path, xdg_runtime_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(3);
    if let Some(xdg) = xdg_runtime_dir {
        if !xdg.as_os_str().is_empty() {
            paths.push(xdg.join("claviger-cli.sock"));
        }
    }
    paths.push(home.join("Library/Group Containers/group.pro.claviger/claviger-cli.sock"));
    paths.push(home.join(".claviger/cli-agent.sock"));
    paths
}

/// Resolve the Biometric CLI agent UNIX domain socket path.
/// Honors `CLAVIGER_CLI_SOCKET`, then `$XDG_RUNTIME_DIR/claviger-cli.sock`,
/// then macOS App Group socket, then `~/.claviger/cli-agent.sock`.
pub fn resolve_cli_socket_path() -> io::Result<PathBuf> {
    if let Ok(explicit) = env::var("CLAVIGER_CLI_SOCKET") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| Error::new(ErrorKind::NotFound, "HOME environment variable is not set"))?;
    let xdg = env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let candidates = candidate_cli_socket_paths(&home, xdg.as_deref());
    for path in &candidates {
        if path.exists() {
            return Ok(path.clone());
        }
    }
    Ok(candidates
        .into_iter()
        .last()
        .unwrap_or_else(|| home.join(".claviger/cli-agent.sock")))
}

/// Validates a Biometric CLI RPC method name.
pub fn is_valid_cli_method(method: &str) -> bool {
    CLI_RPC_METHODS.contains(&method)
}

/// Sends one 4-byte LE framed JSON-RPC request to a `0600` UID-verified Biometric CLI
/// agent UNIX socket and returns the raw JSON response frame.
pub fn send_cli_rpc_frame(socket_path: &Path, request_json: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = connect_verified_socket(socket_path)?;
    write_frame(&mut stream, request_json)?;
    read_frame(&mut stream)?.ok_or_else(|| {
        Error::new(
            ErrorKind::UnexpectedEof,
            "biometric CLI agent closed connection without response",
        )
    })
}

/// Verify that the socket path is a real UNIX socket owned by the current UID
/// with strict `0600` permissions (no group/other access) and not a symlink.
pub fn validate_socket_security(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "refusing to connect to symlinked socket",
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "target path is not a UNIX domain socket",
        ));
    }
    let expected_uid = current_euid();
    if meta.uid() != expected_uid {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "socket owner UID {} does not match current UID {}",
                meta.uid(),
                expected_uid
            ),
        ));
    }
    let perms = meta.mode() & 0o777;
    if perms & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "socket permissions {:04o} are too permissive; expected 0600",
                perms
            ),
        ));
    }
    Ok(())
}

/// Verify that the connected UNIX socket peer runs under the same effective UID.
pub fn verify_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let expected_uid = current_euid();
    let peer_uid = query_peer_uid(stream)?;
    if peer_uid != expected_uid {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "socket peer UID {peer_uid} does not match current UID {expected_uid}"
            ),
        ));
    }
    Ok(peer_uid)
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn query_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut euid: u32 = u32::MAX;
    let mut egid: u32 = u32::MAX;
    let rc = unsafe { getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(Error::last_os_error());
    }
    Ok(euid)
}

#[cfg(target_os = "linux")]
fn query_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    #[repr(C)]
    struct UCred {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    extern "C" {
        fn getsockopt(
            socket: i32,
            level: i32,
            name: i32,
            value: *mut std::ffi::c_void,
            option_len: *mut u32,
        ) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;
    let mut cred = UCred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<UCred>() as u32;
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(Error::last_os_error());
    }
    Ok(cred.uid)
}

/// Validate, connect, and verify peer UID for a Claviger UNIX domain socket.
pub fn connect_verified_socket(path: &Path) -> io::Result<UnixStream> {
    validate_socket_security(path)?;
    let stream = UnixStream::connect(path)?;
    verify_peer_uid(&stream)?;
    Ok(stream)
}

/// Relay 4-byte LE Native Messaging frames bidirectionally between stdio and socket.
pub fn relay_bidirectional<R, W>(
    mut stdin: R,
    mut stdout: W,
    socket: UnixStream,
) -> io::Result<()>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let mut sock_reader = socket.try_clone()?;
    let mut sock_writer = socket;

    let inbound = thread::spawn(move || -> io::Result<()> {
        while let Some(frame) = read_frame(&mut sock_reader)? {
            write_frame(&mut stdout, &frame)?;
        }
        Ok(())
    });

    while let Some(frame) = read_frame(&mut stdin)? {
        write_frame(&mut sock_writer, &frame)?;
    }

    let _ = sock_writer.shutdown(std::net::Shutdown::Write);
    match inbound.join() {
        Ok(res) => res,
        Err(_) => Err(Error::new(ErrorKind::Other, "socket reader thread panicked")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_sock(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        env::temp_dir().join(format!("claviger-nm-{label}-{nanos}.sock"))
    }

    #[test]
    fn frame_roundtrip_little_endian() {
        let payload = br#"{"id":"req_1","method":"vault.status","params":{}}"#;
        let mut buf = Vec::new();
        write_frame(&mut buf, payload).unwrap();

        // First 4 bytes must be little-endian payload length
        let len_le = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        assert_eq!(len_le, payload.len());
        assert_eq!(&buf[4..], payload);

        let mut cursor = Cursor::new(buf);
        let decoded = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(read_frame(&mut cursor).unwrap(), None);
    }

    #[test]
    fn rejects_oversized_and_truncated_frames() {
        let oversize = ((MAX_FRAME_BYTES as u32) + 1).to_le_bytes();
        let mut cursor = Cursor::new(oversize.to_vec());
        let err = read_frame(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        let mut truncated = Cursor::new(vec![10u8, 0u8]);
        let err = read_frame(&mut truncated).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);

        let mut zero_len = Cursor::new(vec![0u8, 0u8, 0u8, 0u8]);
        let err = read_frame(&mut zero_len).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_permissive_socket_and_accepts_0600_with_peer_uid_check() {
        let sock_path = unique_tmp_sock("perm");
        let listener = UnixListener::bind(&sock_path).unwrap();

        // World/group-readable socket (0644) MUST be rejected
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = validate_socket_security(&sock_path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Strict 0600 socket owned by current UID MUST pass + peer UID check
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        validate_socket_security(&sock_path).unwrap();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let req = read_frame(&mut conn).unwrap().unwrap();
            assert_eq!(req, br#"{"id":"1","method":"ping"}"#);
            write_frame(&mut conn, br#"{"id":"1","result":{"pong":true}}"#).unwrap();
        });

        let stream = connect_verified_socket(&sock_path).unwrap();
        let mut req_wire = Vec::new();
        write_frame(&mut req_wire, br#"{"id":"1","method":"ping"}"#).unwrap();

        // Run end-to-end bidirectional relay over verified socket
        let (pipe_tx, mut pipe_rx) = UnixStream::pair().unwrap();
        let relay_in = Cursor::new(req_wire);
        let relay_thread = thread::spawn(move || {
            relay_bidirectional(relay_in, pipe_tx, stream).unwrap();
        });

        let resp = read_frame(&mut pipe_rx).unwrap().unwrap();
        assert_eq!(resp, br#"{"id":"1","result":{"pong":true}}"#);

        relay_thread.join().unwrap();
        server.join().unwrap();
        let _ = fs::remove_file(&sock_path);
    }

    #[test]
    fn candidate_paths_include_group_container_and_dot_claviger() {
        let paths = candidate_socket_paths(Path::new("/Users/example"));
        assert!(paths[0].ends_with("Library/Group Containers/group.pro.claviger/claviger-nm.sock"));
        assert!(paths[2].ends_with(".claviger/nm.sock"));
    }

    #[test]
    fn canonical_json_rpc_requests_and_events_roundtrip_verbatim() {
        let messages: &[&[u8]] = &[
            br#"{"id":"req_1","method":"vault.status","params":{}}"#,
            br#"{"id":"req_2","method":"vault.queryOrigin","params":{"origin":"https://github.com","url":"https://github.com/login"}}"#,
            br#"{"id":"req_3","method":"vault.resolveFill","params":{"itemId":"00000000-0000-0000-0000-000000000001","origin":"https://github.com","userAction":"fill"}}"#,
            br#"{"id":"req_4","method":"vault.totp","params":{"itemId":"00000000-0000-0000-0000-000000000001","origin":"https://github.com"}}"#,
            br#"{"id":"req_5","method":"vault.generatePassword","params":{"mode":"password"}}"#,
            br#"{"id":"req_6","method":"vault.saveLogin","params":{"origin":"https://linear.app","username":"dev@linear.app","password":"s3cr3t-password"}}"#,
            br#"{"id":"req_7","method":"vault.updatePassword","params":{"itemId":"00000000-0000-0000-0000-000000000001","origin":"https://github.com","password":"new-password"}}"#,
            br#"{"id":"req_8","method":"quickAccess.activeTabChanged","params":{"tabId":42,"origin":"https://github.com","title":"GitHub"}}"#,
            br#"{"id":"req_9","method":"vault.unlock","params":{"method":"touchID"}}"#,
            br#"{"id":"req_10","method":"vault.lock","params":{}}"#,
            br#"{"type":"event","event":"vault.stateChanged","unlocked":true,"phase":"open","isLocalVault":true,"touchIDEnrolled":true,"pinEnrolled":false,"vaultLabel":"Personal"}"#,
        ];

        let mut wire = Vec::new();
        for msg in messages {
            write_frame(&mut wire, msg).unwrap();
        }
        let mut cursor = Cursor::new(wire);
        for expected in messages {
            let decoded = read_frame(&mut cursor).unwrap().unwrap();
            assert_eq!(decoded.as_slice(), *expected);
        }
        assert_eq!(read_frame(&mut cursor).unwrap(), None);
    }

    #[test]
    fn passkey_contract_b_rpc_frames_relay_bidirectionally_and_enforce_size_limit() {
        let sock_path = unique_tmp_sock("passkey-rpc");
        let listener = UnixListener::bind(&sock_path).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();

        let requests: Vec<&[u8]> = vec![
            br#"{"type":"passkey_query","requestId":"pk_1","origin":"https://github.com","rpId":"github.com","allowedCredentialIds":["cred_abc"]}"#,
            br#"{"type":"passkey_assert","requestId":"pk_2","origin":"https://github.com","rpId":"github.com","itemId":"00000000-0000-0000-0000-000000000001","credentialId":"cred_abc","allowedCredentialIds":["cred_abc"],"clientDataJSON":"{\"type\":\"webauthn.get\",\"challenge\":\"abc\",\"origin\":\"https://github.com\"}"}"#,
            br#"{"type":"passkey_create","requestId":"pk_3","origin":"https://github.com","rpId":"github.com","rpName":"GitHub","userHandle":"dXNlcg","userName":"alice@example.com","userDisplayName":"Alice","excludedCredentialIds":[],"clientDataJSON":"{\"type\":\"webauthn.create\",\"challenge\":\"def\",\"origin\":\"https://github.com\"}"}"#,
        ];
        let responses: Vec<&[u8]> = vec![
            br#"{"type":"passkey_query_result","requestId":"pk_1","ok":true,"candidates":[{"itemId":"00000000-0000-0000-0000-000000000001","title":"GitHub","credentialId":"cred_abc","userName":"alice@example.com","userHandle":"dXNlcg","requiresPassword":false}]}"#,
            br#"{"type":"passkey_assert_result","requestId":"pk_2","ok":true,"credentialId":"cred_abc","userHandle":"dXNlcg","authenticatorData":"SZYN5Yg","signature":"MEUCIQ"}"#,
            br#"{"type":"passkey_create_result","requestId":"pk_3","ok":true,"credentialId":"cred_new","attestationObject":"o2NmbXRkbm9uZQ","authenticatorData":"SZYN5Yg","publicKey":"MFkwEw","publicKeyAlgorithm":-7}"#,
        ];

        let expected_reqs: Vec<Vec<u8>> = requests.iter().map(|r| r.to_vec()).collect();
        let reply_frames: Vec<Vec<u8>> = responses.iter().map(|r| r.to_vec()).collect();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            for (expected, reply) in expected_reqs.iter().zip(reply_frames.iter()) {
                let got = read_frame(&mut conn).unwrap().unwrap();
                assert_eq!(&got, expected);
                write_frame(&mut conn, reply).unwrap();
            }
        });

        let stream = connect_verified_socket(&sock_path).unwrap();
        let mut wire_in = Vec::new();
        for req in &requests {
            write_frame(&mut wire_in, req).unwrap();
        }
        let (pipe_tx, mut pipe_rx) = UnixStream::pair().unwrap();
        let relay = thread::spawn(move || {
            relay_bidirectional(Cursor::new(wire_in), pipe_tx, stream).unwrap();
        });

        for expected_resp in &responses {
            let got = read_frame(&mut pipe_rx).unwrap().unwrap();
            assert_eq!(got.as_slice(), *expected_resp);
        }
        assert_eq!(read_frame(&mut pipe_rx).unwrap(), None);

        relay.join().unwrap();
        server.join().unwrap();
        let _ = fs::remove_file(&sock_path);

        // Oversized passkey payload > 1 MiB must be refused cleanly
        let huge = vec![b'a'; MAX_FRAME_BYTES + 1];
        let mut out = Vec::new();
        assert_eq!(write_frame(&mut out, &huge).unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn biometric_cli_agent_socket_roundtrip_and_permission_enforcement() {
        let sock_path = env::temp_dir().join(format!("claviger-cli-agent-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        // Permissive 0644 socket must be rejected before connecting.
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = send_cli_rpc_frame(&sock_path, br#"{"version":1,"method":"cli_session_grant"}"#)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Lock down to 0600 and test full JSON-RPC methods over the verified UNIX socket.
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();

        let exchanges: Vec<(&[u8], &[u8])> = vec![
            (
                br#"{"version":1,"id":"1","method":"cli_session_grant","params":{}}"#,
                br#"{"version":1,"id":"1","ok":true,"result":{"grantToken":"tok_synth_1","expiresIn":300}}"#,
            ),
            (
                br#"{"version":1,"id":"2","method":"cli_list","params":{"grantToken":"tok_synth_1"}}"#,
                br#"{"version":1,"id":"2","ok":true,"result":[{"id":"u1","name":"GitHub","type":"login"}]}"#,
            ),
            (
                br#"{"version":1,"id":"3","method":"cli_get","params":{"grantToken":"tok_synth_1","query":"GitHub","field":"username"}}"#,
                br#"{"version":1,"id":"3","ok":true,"result":"octocat@example.invalid"}"#,
            ),
            (
                br#"{"version":1,"id":"4","method":"cli_read","params":{"grantToken":"tok_synth_1","reference":"claviger://GitHub/password"}}"#,
                br#"{"version":1,"id":"4","ok":true,"result":"synth-pw-value"}"#,
            ),
            (
                br#"{"version":1,"id":"5","method":"cli_totp","params":{"grantToken":"tok_synth_1","itemId":"11111111-2222-3333-4444-555555555555"}}"#,
                br#"{"version":1,"id":"5","ok":true,"result":{"code":"123456","period":30}}"#,
            ),
        ];

        let expected: Vec<(Vec<u8>, Vec<u8>)> = exchanges
            .iter()
            .map(|(q, a)| (q.to_vec(), a.to_vec()))
            .collect();
        let server = thread::spawn(move || {
            for (exp_req, reply) in expected {
                let (mut conn, _) = listener.accept().unwrap();
                let got = read_frame(&mut conn).unwrap().unwrap();
                assert_eq!(got, exp_req);
                write_frame(&mut conn, &reply).unwrap();
            }
        });

        for (req, exp_resp) in exchanges {
            let got = send_cli_rpc_frame(&sock_path, req).unwrap();
            assert_eq!(got.as_slice(), exp_resp);
        }

        server.join().unwrap();
        let _ = fs::remove_file(&sock_path);

        assert!(is_valid_cli_method("cli_session_grant"));
        assert!(is_valid_cli_method("cli_read"));
        assert!(!is_valid_cli_method("cli_drop_table"));
    }
}
