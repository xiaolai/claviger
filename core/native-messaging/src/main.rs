use std::io;
use std::process;

use claviger_native_host::{connect_verified_socket, relay_bidirectional, resolve_socket_path, write_frame};

fn main() {
    let sock_path = match resolve_socket_path() {
        Ok(p) => p,
        Err(err) => {
            emit_unavailable(&format!("socket resolution failed: {err}"));
            process::exit(1);
        }
    };

    let socket = match connect_verified_socket(&sock_path) {
        Ok(s) => s,
        Err(err) => {
            emit_unavailable(&format!(
                "Claviger desktop socket unavailable ({}): {err}",
                sock_path.display()
            ));
            process::exit(0);
        }
    };

    if let Err(err) = relay_bidirectional(io::stdin(), io::stdout(), socket) {
        eprintln!("claviger-native-host relay error: {err}");
        process::exit(1);
    }
}

fn emit_unavailable(reason: &str) {
    let escaped = reason.replace('\\', "\\\\").replace('"', "\\\"");
    let msg = format!(
        r#"{{"type":"event","event":"host.unavailable","error":"{escaped}"}}"#
    );
    let mut stdout = io::stdout();
    let _ = write_frame(&mut stdout, msg.as_bytes());
}
