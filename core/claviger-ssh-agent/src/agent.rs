use crate::keys::{write_ssh_string, write_ssh_u32, SshSigningKey, WireReader};
use std::io::{self, Read, Write};
use std::sync::Arc;

/// OpenSSH ssh-agent protocol message codes (draft-miller-ssh-agent).
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// Maximum accepted ssh-agent frame size (256 KiB).
pub const MAX_AGENT_FRAME_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct SignApprovalRequest {
    pub fingerprint: String,
    pub comment: String,
    pub key_type: String,
    pub data_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignDecision {
    Approve,
    Deny,
}

pub type ApprovalCallback = Arc<dyn Fn(&SignApprovalRequest) -> SignDecision + Send + Sync>;

/// In-memory SSH agent state holding zeroized signing keys and an optional approval callback
/// (e.g. Touch ID / Quick Access prompt on macOS/Desktop).
pub struct SshAgentState {
    keys: Vec<SshSigningKey>,
    approver: Option<ApprovalCallback>,
}

impl SshAgentState {
    pub fn new(keys: Vec<SshSigningKey>, approver: Option<ApprovalCallback>) -> Self {
        Self { keys, approver }
    }

    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Processes a single OpenSSH ssh-agent message payload (without the 4-byte length prefix)
    /// and returns the response payload (without the 4-byte length prefix).
    pub fn handle_message(&self, payload: &[u8]) -> Vec<u8> {
        let Some(&msg_type) = payload.first() else {
            return vec![SSH_AGENT_FAILURE];
        };
        let body = &payload[1..];
        match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => self.handle_request_identities(),
            SSH_AGENTC_SIGN_REQUEST => self.handle_sign_request(body),
            _ => vec![SSH_AGENT_FAILURE],
        }
    }

    fn handle_request_identities(&self) -> Vec<u8> {
        let mut resp = Vec::with_capacity(5 + self.keys.len() * 128);
        resp.push(SSH_AGENT_IDENTITIES_ANSWER);
        write_ssh_u32(&mut resp, self.keys.len() as u32);
        for key in &self.keys {
            write_ssh_string(&mut resp, &key.public_blob);
            write_ssh_string(&mut resp, key.comment.as_bytes());
        }
        resp
    }

    fn handle_sign_request(&self, body: &[u8]) -> Vec<u8> {
        let mut reader = WireReader::new(body);
        let Ok(key_blob) = reader.read_string() else {
            return vec![SSH_AGENT_FAILURE];
        };
        let Ok(data) = reader.read_string() else {
            return vec![SSH_AGENT_FAILURE];
        };
        let _flags = reader.read_u32().unwrap_or(0);

        let Some(key) = self.keys.iter().find(|k| k.public_blob.as_slice() == key_blob) else {
            return vec![SSH_AGENT_FAILURE];
        };

        if let Some(ref approver) = self.approver {
            let req = SignApprovalRequest {
                fingerprint: key.fingerprint.clone(),
                comment: key.comment.clone(),
                key_type: key.key_type.ssh_name().to_owned(),
                data_len: data.len(),
            };
            if approver(&req) != SignDecision::Approve {
                return vec![SSH_AGENT_FAILURE];
            }
        }

        let Ok(sig_blob) = key.sign_ssh_blob(data) else {
            return vec![SSH_AGENT_FAILURE];
        };

        let mut resp = Vec::with_capacity(1 + 4 + sig_blob.len());
        resp.push(SSH_AGENT_SIGN_RESPONSE);
        write_ssh_string(&mut resp, &sig_blob);
        resp
    }
}

/// Reads one 4-byte big-endian length-prefixed OpenSSH agent frame.
/// Returns `Ok(None)` on clean EOF at a message boundary.
pub fn read_agent_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match reader.read(&mut len_buf[got..])? {
            0 => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated ssh-agent frame length",
                ));
            }
            n => got += n,
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ssh-agent frame length",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Writes one 4-byte big-endian length-prefixed OpenSSH agent frame.
pub fn write_agent_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_AGENT_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ssh-agent payload length",
        ));
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Serves OpenSSH ssh-agent protocol frames on a single connected stream until EOF.
pub fn serve_connection<S: Read + Write>(mut stream: S, state: &SshAgentState) -> io::Result<()> {
    while let Some(frame) = read_agent_frame(&mut stream)? {
        let reply = state.handle_message(&frame);
        write_agent_frame(&mut stream, &reply)?;
    }
    Ok(())
}

/// Validates `socket_path` before binding a UNIX domain socket.
/// Refuses to delete regular files, symlinks, directories, or active sockets.
/// Only unlinks a stale, inactive UNIX socket file.
#[cfg(unix)]
fn prepare_unix_socket_path(socket_path: &std::path::Path) -> io::Result<()> {
    use std::fs;
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;

    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to overwrite existing non-socket path",
                ));
            }
            match UnixStream::connect(socket_path) {
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to replace active unix socket",
                )),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(socket_path)
                }
                Err(err) => Err(err),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Binds a strict `0600` UNIX domain socket (`SSH_AUTH_SOCK`) inside a `0700` parent directory
/// and serves OpenSSH agent requests until interrupted.
#[cfg(unix)]
pub fn serve_unix_socket(socket_path: &std::path::Path, state: Arc<SshAgentState>) -> io::Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::thread;

    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    prepare_unix_socket_path(socket_path)?;
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;

    for incoming in listener.incoming() {
        let Ok(stream) = incoming else { continue };
        let st = Arc::clone(&state);
        thread::spawn(move || {
            let _ = serve_connection(stream, &st);
        });
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod socket_safety_tests {
    use super::prepare_unix_socket_path;
    use std::fs;
    use std::os::unix::net::UnixListener;

    #[test]
    fn refuses_to_delete_existing_regular_file() {
        let dir = std::env::temp_dir().join(format!(
            "claviger-ssh-agent-test-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let target = dir.join("vault.claviger");
        fs::write(&target, b"precious-vault-data").unwrap();

        let err = prepare_unix_socket_path(&target).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"precious-vault-data");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_to_replace_active_socket_and_cleans_stale_socket() {
        let dir = std::env::temp_dir().join(format!(
            "claviger-ssh-agent-sock-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let active_sock = dir.join("active.sock");
        let stale_sock = dir.join("stale.sock");

        let _listener = UnixListener::bind(&active_sock).unwrap();
        let err = prepare_unix_socket_path(&active_sock).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

        {
            let _stale_listener = UnixListener::bind(&stale_sock).unwrap();
        }
        assert!(stale_sock.exists());
        // Retry briefly in case a parallel test forked a short-lived subprocess
        // during the macOS socket()+FIOCLEX window.
        let mut cleaned = false;
        for _ in 0..20 {
            if prepare_unix_socket_path(&stale_sock).is_ok() {
                cleaned = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(cleaned, "stale socket should be unlinked");
        assert!(!stale_sock.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
