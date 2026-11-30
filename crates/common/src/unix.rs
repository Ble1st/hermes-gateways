//! Unix-Hilfen: Peer-uid (SO_PEERCRED) und Meldung an den signal-broker.
use serde_json::json;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// uid des verbundenen Peers (SO_PEERCRED) eines Dateideskriptors. -1, wenn nicht ermittelbar.
pub fn peer_uid(fd: std::os::fd::RawFd) -> i64 {
    use libc::{c_void, getsockopt, SOL_SOCKET, SO_PEERCRED};
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as u32;
        let r = getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut c_void,
            &mut len,
        );
        if r == 0 {
            cred.uid as i64
        } else {
            -1
        }
    }
}

/// Meldung an den signal-broker (notify.sock): {"text","level"} + newline, Antwort lesen.
pub fn notify_json(socket: &str, text: &str, level: &str) -> bool {
    let Ok(mut s) = UnixStream::connect(socket) else {
        return false;
    };
    if s.set_read_timeout(Some(Duration::from_secs(5))).is_err() {
        return false;
    }
    if s.write_all(serde_json::to_vec(&json!({"text": text, "level": level})).as_deref().unwrap_or(b"{}")).is_err() {
        return false;
    }
    if let Err(e) = s.write_all(b"\n") {
        if e.kind() != std::io::ErrorKind::WriteZero {
            return false;
        }
    }
    let _ = s.flush();
    let mut buf = [0u8; 512];
    let _ = s.read(&mut buf);
    true
}
