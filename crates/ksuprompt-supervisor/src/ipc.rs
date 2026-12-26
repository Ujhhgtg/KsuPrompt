//! Abstract Unix domain socket server (`\0ksuprompt_ipc_v1`) with `SO_PEERCRED` verification
//! and 32-byte runtime token authentication for communicating with `ksuprompt-host`.

use anyhow::{Context, Result, bail};
use ksuprompt_proto::{
    HostToSupervisor, IPC_ABSTRACT_SOCKET_NAME, PROTOCOL_VERSION, SupervisorToHost, read_frame,
    write_frame,
};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

pub struct HostConnection {
    writer: Mutex<UnixStream>,
}

impl HostConnection {
    pub fn send(&self, msg: &SupervisorToHost) -> Result<()> {
        let mut guard = self.writer.lock().unwrap();
        write_frame(&mut *guard, msg)
    }
}

pub fn bind_abstract_listener(name: &str) -> Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_UNIX)");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let name_bytes = name.as_bytes();
    if 1 + name_bytes.len() > addr.sun_path.len() {
        bail!("abstract socket name too long: {name}");
    }
    // sun_path[0] == 0 denotes Linux abstract namespace.
    addr.sun_path[0] = 0;
    for (i, &b) in name_bytes.iter().enumerate() {
        addr.sun_path[1 + i] = b as libc::c_char;
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name_bytes.len())
        as libc::socklen_t;

    let bind_rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un) as *const libc::sockaddr,
            addr_len,
        )
    };
    if bind_rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("bind abstract socket \\0{name}"));
    }

    if unsafe { libc::listen(fd.as_raw_fd(), 4) } != 0 {
        return Err(io::Error::last_os_error()).context("listen on abstract socket");
    }
    Ok(fd)
}

pub fn peer_credentials(fd: i32) -> io::Result<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred) as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred)
}

pub fn bind_abstract_listener_with_retry(
    name: &str,
    max_wait: std::time::Duration,
) -> Result<OwnedFd> {
    let deadline = std::time::Instant::now() + max_wait;
    loop {
        match bind_abstract_listener(name) {
            Ok(fd) => return Ok(fd),
            Err(e) => {
                let is_addr_in_use = e
                    .downcast_ref::<io::Error>()
                    .is_some_and(|ioe| ioe.raw_os_error() == Some(libc::EADDRINUSE));
                if is_addr_in_use && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }
                return Err(e);
            }
        }
    }
}

pub fn spawn_ipc_server<OnConn, OnMsg, OnDisc>(
    expected_token: String,
    on_connected: OnConn,
    on_message: OnMsg,
    on_disconnected: OnDisc,
) -> Result<()>
where
    OnConn: Fn(Arc<HostConnection>, bool) + Send + Sync + 'static,
    OnMsg: Fn(Arc<HostConnection>, HostToSupervisor) + Send + Sync + 'static,
    OnDisc: Fn() + Send + Sync + 'static,
{
    let listener = bind_abstract_listener_with_retry(
        IPC_ABSTRACT_SOCKET_NAME,
        std::time::Duration::from_secs(5),
    )?;
    let on_connected = Arc::new(on_connected);
    let on_message = Arc::new(on_message);
    let on_disconnected = Arc::new(on_disconnected);

    std::thread::Builder::new()
        .name("ksuprompt-ipc-srv".into())
        .spawn(move || {
            log::info!("Listening on abstract socket \\0{IPC_ABSTRACT_SOCKET_NAME}");
            loop {
                let client_fd = unsafe {
                    libc::accept4(
                        listener.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_CLOEXEC,
                    )
                };
                if client_fd < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    log::error!("accept4 failed: {err}");
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }

                let stream = unsafe { UnixStream::from_raw_fd(client_fd) };
                let cred = match peer_credentials(stream.as_raw_fd()) {
                    Ok(c) => c,
                    Err(e) => {
                        log::warn!("SO_PEERCRED failed: {e}");
                        continue;
                    }
                };
                // Host starts as uid 0 and drops euid to 1000 (SYSTEM_UID).
                if cred.uid != 0 && cred.uid != 1000 {
                    log::warn!("Rejecting IPC peer uid={} pid={}", cred.uid, cred.pid);
                    continue;
                }

                let expected = expected_token.clone();
                let on_c = on_connected.clone();
                let on_m = on_message.clone();
                let on_d = on_disconnected.clone();

                let _ = std::thread::Builder::new()
                    .name(format!("ksuprompt-peer-{}", cred.pid))
                    .spawn(move || {
                        handle_client(stream, cred, &expected, &*on_c, &*on_m, &*on_d);
                    });
            }
        })
        .context("spawn IPC server thread")?;

    Ok(())
}

fn handle_client(
    mut reader: UnixStream,
    cred: libc::ucred,
    expected_token: &str,
    on_connected: &dyn Fn(Arc<HostConnection>, bool),
    on_message: &dyn Fn(Arc<HostConnection>, HostToSupervisor),
    on_disconnected: &dyn Fn(),
) {
    let hello: HostToSupervisor = match read_frame(&mut reader) {
        Ok(Some(m)) => m,
        Ok(None) => return,
        Err(e) => {
            log::warn!("IPC handshake read error from pid={}: {e:#}", cred.pid);
            return;
        }
    };

    let system_ready = match hello {
        HostToSupervisor::Hello {
            token,
            protocol_version,
            system_context_ready,
        } => {
            if !constant_time_eq(token.as_bytes(), expected_token.as_bytes()) {
                log::warn!("Rejecting IPC peer pid={} due to invalid token", cred.pid);
                return;
            }
            if protocol_version != PROTOCOL_VERSION {
                log::warn!("Unsupported host protocol version {protocol_version}");
                return;
            }
            system_context_ready
        }
        other => {
            log::warn!("Expected Hello from pid={}, got {other:?}", cred.pid);
            return;
        }
    };

    let writer = match reader.try_clone() {
        Ok(w) => w,
        Err(e) => {
            log::error!("UnixStream::try_clone failed: {e}");
            return;
        }
    };
    let conn = Arc::new(HostConnection {
        writer: Mutex::new(writer),
    });
    if let Err(e) = conn.send(&SupervisorToHost::AuthOk {
        protocol_version: PROTOCOL_VERSION,
    }) {
        log::warn!("Failed sending AuthOk: {e:#}");
        return;
    }

    log::info!(
        "Authenticated ksuprompt-host pid={} uid={} system_ready={}",
        cred.pid,
        cred.uid,
        system_ready
    );
    on_connected(conn.clone(), system_ready);

    loop {
        match read_frame::<_, HostToSupervisor>(&mut reader) {
            Ok(Some(msg)) => on_message(conn.clone(), msg),
            Ok(None) => break,
            Err(e) => {
                log::warn!("IPC read error from host pid={}: {e:#}", cred.pid);
                break;
            }
        }
    }

    log::info!("ksuprompt-host pid={} disconnected", cred.pid);
    on_disconnected();
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
