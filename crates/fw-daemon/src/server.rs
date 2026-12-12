//! Local Unix-domain socket IPC server & client with kernel `SO_PEERCRED` auth.
//!
//! On Unix/Linux, peer identity `(uid, gid)` is read directly from the kernel
//! socket credentials and never from request JSON. On non-Unix development
//! hosts, the transport stubs return `UnsupportedCapability` cleanly while the
//! full [`crate::state::DaemonState`] runs in-process for deterministic testing.

use std::path::Path;

use fw_core::error::{ErrorCode, FwError};
use fw_ipc::envelope::{RequestEnvelope, ResponseEnvelope};

/// Canonical runtime socket path for `fwguardd`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/fwguard/control.sock";
/// Per-connection read/write timeout in seconds.
pub const IPC_IO_TIMEOUT_SECS: u64 = 15;

/// Send one framed IPC request to a local `fwguardd` Unix socket and return the response.
#[cfg(unix)]
pub fn send_unix_request(
    socket_path: &Path,
    request: &RequestEnvelope,
) -> Result<ResponseEnvelope, FwError> {
    use fw_ipc::frame::{read_frame, write_frame};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut stream = UnixStream::connect(socket_path).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not connect to fwguardd Unix socket (is fwguardd running?)",
        )
        .with_detail("socket", socket_path.display().to_string())
    })?;
    let timeout = Some(Duration::from_secs(IPC_IO_TIMEOUT_SECS));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    write_frame(&mut stream, request)?;
    let response: ResponseEnvelope = read_frame(&mut stream)?.ok_or_else(|| {
        FwError::new(
            ErrorCode::InternalError,
            "fwguardd closed the connection without a response",
        )
    })?;
    response.validate()?;
    Ok(response)
}

/// Non-Unix stub returning a clear structured error when no Unix socket exists.
#[cfg(not(unix))]
pub fn send_unix_request(
    socket_path: &Path,
    _request: &RequestEnvelope,
) -> Result<ResponseEnvelope, FwError> {
    Err(FwError::new(
        ErrorCode::UnsupportedCapability,
        "local Unix socket IPC is only available on Linux/Unix hosts",
    )
    .with_detail("socket", socket_path.display().to_string()))
}

/// Serve framed IPC requests over a hardened Unix domain socket until `shutdown` is set.
#[cfg(unix)]
pub fn serve_unix_socket(
    socket_path: &Path,
    state: &std::sync::Mutex<crate::state::DaemonState>,
    ctx: &crate::state::DaemonContext<'_>,
    shutdown: &std::sync::atomic::AtomicBool,
) -> Result<(), FwError> {
    use fw_ipc::frame::{read_frame, write_frame};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not create runtime socket directory",
            )
        })?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o750));
    }
    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        if meta.file_type().is_symlink() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "refusing to bind over a symlink socket path",
            ));
        }
        let _ = fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not bind fwguardd Unix socket",
        )
        .with_detail("socket", socket_path.display().to_string())
    })?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660)).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not set 0660 permissions on fwguardd Unix socket",
        )
    })?;
    let _ = listener.set_nonblocking(true);

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let timeout = Some(Duration::from_secs(IPC_IO_TIMEOUT_SECS));
                let _ = stream.set_read_timeout(timeout);
                let _ = stream.set_write_timeout(timeout);
                let creds = extract_peer_credentials(&stream);
                if let Ok(Some(req)) = read_frame::<RequestEnvelope, _>(&mut stream) {
                    let response = match state.lock() {
                        Ok(mut guard) => guard.handle_request(ctx, creds.as_ref(), &req),
                        Err(_) => ResponseEnvelope::failure(
                            req.request_id,
                            &FwError::new(ErrorCode::InternalError, "daemon state lock poisoned"),
                        ),
                    };
                    let _ = write_frame(&mut stream, &response);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    let _ = fs::remove_file(socket_path);
    Ok(())
}

#[cfg(target_os = "linux")]
fn extract_peer_credentials(
    stream: &std::os::unix::net::UnixStream,
) -> Option<fw_ipc::auth::PeerCredentials> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        Some(fw_ipc::auth::PeerCredentials::new(
            cred.uid,
            cred.gid,
            Vec::new(),
        ))
    } else {
        None
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn extract_peer_credentials(
    _stream: &std::os::unix::net::UnixStream,
) -> Option<fw_ipc::auth::PeerCredentials> {
    None
}
