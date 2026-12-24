//! Unix domain socket file-descriptor broker (`SCM_RIGHTS`) for privilege-separated GUI runs.
//!
//! On macOS, TCC protects user folders (`~/Downloads`, `~/Desktop`, `~/Documents`, iCloud Drive)
//! even against `root` processes spawned via `osascript ... with administrator privileges`.
//! Because the unprivileged `beagle-gui` process already holds the user's `NSOpenPanel` / TCC
//! read grant for the selected image(s), `beagle-gui` hosts a short-lived private [`FdBrokerServer`]
//! restricted strictly to the current job's input paths and `root` / same-UID peers.
//!
//! When the elevated `beagle` CLI encounters `PermissionDenied` (`EPERM`/`EACCES`) opening or
//! statting a source file, [`open_read`] and [`file_metadata`] transparently request a fresh
//! read-only file descriptor from the broker via `SCM_RIGHTS` — zero file copying and zero
//! shared file-offset races.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::thread::JoinHandle;
#[cfg(unix)]
use std::time::Duration;

static BROKER_SOCKET: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Registers (or clears when `None`) the Unix domain socket path used to request read-only file
/// descriptors when direct `open`/`stat` hits `PermissionDenied` (e.g. macOS TCC on `~/Downloads`).
pub fn set_fd_broker_socket(path: Option<PathBuf>) {
    if let Ok(mut guard) = BROKER_SOCKET.write() {
        *guard = path;
    }
}

/// Opens `path` read-only, transparently falling back to the registered FD broker if macOS TCC
/// (or another path-level MAC policy) rejects direct `open()` with `PermissionDenied`.
pub(crate) fn open_read(path: &Path) -> io::Result<File> {
    match File::open(path) {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            if let Some(f) = request_fd_from_broker(path) {
                return Ok(f);
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

/// Queries `fs::metadata(path)`, transparently falling back to `fstat` on a broker-supplied FD
/// when direct `stat()` is blocked with `PermissionDenied`.
pub(crate) fn file_metadata(path: &Path) -> io::Result<fs::Metadata> {
    match fs::metadata(path) {
        Ok(m) => Ok(m),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            if let Some(f) = request_fd_from_broker(path) {
                return f.metadata();
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

/// Reads the entire contents of `path` using [`open_read`].
pub(crate) fn read_file_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let mut f = open_read(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(unix)]
const MAX_PATH_BYTES: usize = 8192;

#[cfg(unix)]
#[repr(C)]
struct AlignedCmsgBuf {
    _align: [libc::cmsghdr; 0],
    bytes: [u8; 64],
}

#[cfg(unix)]
impl AlignedCmsgBuf {
    fn zeroed() -> Self {
        Self {
            _align: [],
            bytes: [0u8; 64],
        }
    }
}

#[cfg(unix)]
fn request_fd_from_broker(path: &Path) -> Option<File> {
    let sock_path = BROKER_SOCKET.read().ok()?.clone()?;
    request_fd_over_socket(&sock_path, path).ok()
}

#[cfg(not(unix))]
fn request_fd_from_broker(_path: &Path) -> Option<File> {
    None
}

#[cfg(unix)]
fn request_fd_over_socket(sock_path: &Path, path: &Path) -> io::Result<File> {
    let path_bytes = path.as_os_str().as_encoded_bytes();
    if path_bytes.is_empty() || path_bytes.len() > MAX_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path length out of bounds",
        ));
    }

    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let len_le = (path_bytes.len() as u32).to_le_bytes();
    stream.write_all(&len_le)?;
    stream.write_all(path_bytes)?;
    stream.flush()?;

    recv_fd(&stream)
}

#[cfg(unix)]
fn send_fd(stream: &UnixStream, file: Option<&File>) -> io::Result<()> {
    let mut status = [if file.is_some() { b'O' } else { b'E' }];
    let mut iov = libc::iovec {
        iov_base: status.as_mut_ptr().cast(),
        iov_len: status.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf::zeroed();

    // SAFETY: `msghdr` is a plain C struct whose zeroed representation is valid on Unix.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;

    if let Some(f) = file {
        let raw_fd: RawFd = f.as_raw_fd();
        // SAFETY: `CMSG_SPACE` and `CMSG_LEN` are pure size calculations with no pointer deref.
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        // SAFETY: `CMSG_LEN` is a pure size calculation for a single `RawFd`.
        let len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) };
        if space > cmsg_buf.bytes.len() {
            return Err(io::Error::other("cmsg buffer too small"));
        }

        msg.msg_control = cmsg_buf.bytes.as_mut_ptr().cast();
        msg.msg_controllen = space as _;

        // SAFETY: `msg_control` points to `AlignedCmsgBuf` aligned for `cmsghdr` with `space` bytes.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
        }
        // SAFETY: `cmsg` is valid and points inside `cmsg_buf.bytes` with room for `RawFd`.
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = len as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), raw_fd);
        }
    }

    loop {
        // SAFETY: `stream` is a valid connected Unix socket and `msg` points to valid stack buffers.
        let rc = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
        if rc >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(unix)]
fn recv_fd(stream: &UnixStream) -> io::Result<File> {
    let mut status = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: status.as_mut_ptr().cast(),
        iov_len: status.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf::zeroed();

    // SAFETY: `msghdr` is a plain C struct whose zeroed representation is valid on Unix.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cmsg_buf.bytes.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.bytes.len() as _;

    let received = loop {
        // SAFETY: `stream` is a valid connected Unix socket and `msg` points to valid stack buffers.
        let rc = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, 0) };
        if rc >= 0 {
            break rc;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };

    if received == 0 || status[0] != b'O' {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "FD broker denied or failed to open requested path",
        ));
    }

    // SAFETY: `CMSG_LEN` is a pure size calculation for a single `RawFd`.
    let min_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) } as usize;
    // SAFETY: `msg` was populated by `recvmsg` using our aligned `cmsg_buf`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is a valid control header returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
        let (level, ty, clen) = unsafe {
            #[allow(clippy::unnecessary_cast)]
            let clen = (*cmsg).cmsg_len as usize;
            ((*cmsg).cmsg_level, (*cmsg).cmsg_type, clen)
        };
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS && clen >= min_len {
            // SAFETY: `clen >= CMSG_LEN(size_of::<RawFd>())`, so `CMSG_DATA` holds a `RawFd`.
            let fd = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>()) };
            if fd >= 0 {
                // SAFETY: `fd` is a newly received valid file descriptor; mark it close-on-exec.
                unsafe {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                // SAFETY: `fd` is exclusively owned by this process after `SCM_RIGHTS` receipt.
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                return Ok(File::from(owned));
            }
        }
        // SAFETY: `msg` and `cmsg` remain valid while walking the control buffer.
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "FD broker reply did not contain an SCM_RIGHTS descriptor",
    ))
}

#[cfg(unix)]
fn peer_is_authorized(stream: &UnixStream) -> bool {
    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
    let my_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "macos")]
    {
        let mut euid: libc::uid_t = u32::MAX;
        let mut egid: libc::gid_t = u32::MAX;
        // SAFETY: `stream` is a valid connected Unix socket and `euid`/`egid` are valid pointers.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        rc == 0 && (euid == 0 || euid == my_uid)
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `ucred` is a plain C struct whose zeroed representation is valid.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `stream` is a valid Unix socket and `cred`/`len` match `SO_PEERCRED`.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        rc == 0 && (cred.uid == 0 || cred.uid == my_uid)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (stream, my_uid);
        false
    }
}

#[cfg(unix)]
fn is_path_allowed(requested: &Path, allowed_raw: &[PathBuf], allowed_canon: &[PathBuf]) -> bool {
    for a in allowed_raw {
        if requested == a || (a.is_dir() && requested.starts_with(a)) {
            return true;
        }
    }
    if let Ok(canon_req) = fs::canonicalize(requested) {
        for a in allowed_canon {
            if canon_req == *a || (a.is_dir() && canon_req.starts_with(a)) {
                return true;
            }
        }
    }
    false
}

/// Short-lived local Unix domain socket server that hands read-only FDs for an explicit path
/// allowlist to an elevated child process (root or same UID) via `SCM_RIGHTS`.
#[cfg(unix)]
pub struct FdBrokerServer {
    dir_path: PathBuf,
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl FdBrokerServer {
    /// Starts a private (`0o700`) broker serving read-only descriptors strictly for `allowed_paths`.
    pub fn start(allowed_paths: Vec<PathBuf>) -> io::Result<Self> {
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..16];
        // Keep socket path short (28 bytes) so it always fits macOS's 104-byte `sun_path` limit.
        let dir_path = PathBuf::from(format!("/tmp/bgfd-{short_id}"));
        fs::DirBuilder::new().mode(0o700).create(&dir_path)?;

        let socket_path = dir_path.join("s");
        let listener = match UnixListener::bind(&socket_path) {
            Ok(l) => l,
            Err(e) => {
                let _ = fs::remove_dir_all(&dir_path);
                return Err(e);
            }
        };
        if let Err(e) = listener.set_nonblocking(true) {
            let _ = fs::remove_file(&socket_path);
            let _ = fs::remove_dir(&dir_path);
            return Err(e);
        }

        let allowed_canon: Vec<PathBuf> = allowed_paths
            .iter()
            .filter_map(|p| fs::canonicalize(p).ok())
            .collect();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

                if !peer_is_authorized(&stream) {
                    let _ = send_fd(&stream, None);
                    continue;
                }

                let mut len_buf = [0u8; 4];
                if stream.read_exact(&mut len_buf).is_err() {
                    continue;
                }
                let path_len = u32::from_le_bytes(len_buf) as usize;
                if path_len == 0 || path_len > MAX_PATH_BYTES {
                    let _ = send_fd(&stream, None);
                    continue;
                }

                let mut raw = vec![0u8; path_len];
                if stream.read_exact(&mut raw).is_err() {
                    continue;
                }
                let Ok(path_str) = std::str::from_utf8(&raw) else {
                    let _ = send_fd(&stream, None);
                    continue;
                };
                let req_path = Path::new(path_str);

                if !is_path_allowed(req_path, &allowed_paths, &allowed_canon) {
                    let _ = send_fd(&stream, None);
                    continue;
                }

                match File::open(req_path) {
                    Ok(f) => {
                        let _ = send_fd(&stream, Some(&f));
                    }
                    Err(_) => {
                        let _ = send_fd(&stream, None);
                    }
                }
            }
        });

        Ok(Self {
            dir_path,
            socket_path,
            stop,
            handle: Some(handle),
        })
    }

    /// Path to the listening Unix domain socket (`--fd-socket` value).
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

#[cfg(unix)]
impl Drop for FdBrokerServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_dir(&self.dir_path);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn broker_transfers_allowed_file_and_rejects_unlisted_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let allowed = tmp.path().join("allowed.iso");
        let secret = tmp.path().join("secret.txt");
        fs::write(&allowed, b"BEAGLE-SCM-RIGHTS-TEST").unwrap();
        fs::write(&secret, b"DO-NOT-DISCLOSE").unwrap();

        let server = FdBrokerServer::start(vec![allowed.clone()]).unwrap();

        // Allowed path succeeds and returns an independent readable FD at offset 0.
        let mut f1 = request_fd_over_socket(server.socket_path(), &allowed).unwrap();
        let mut f2 = request_fd_over_socket(server.socket_path(), &allowed).unwrap();
        let mut buf1 = String::new();
        let mut buf2 = String::new();
        f1.read_to_string(&mut buf1).unwrap();
        f2.read_to_string(&mut buf2).unwrap();
        assert_eq!(buf1, "BEAGLE-SCM-RIGHTS-TEST");
        assert_eq!(buf2, "BEAGLE-SCM-RIGHTS-TEST");
        assert_eq!(f1.metadata().unwrap().len(), 22);

        // Unlisted path is strictly rejected.
        let denied = request_fd_over_socket(server.socket_path(), &secret);
        assert!(denied.is_err());

        let sock_copy = server.socket_path().to_path_buf();
        drop(server);
        assert!(!sock_copy.exists());
    }
}
