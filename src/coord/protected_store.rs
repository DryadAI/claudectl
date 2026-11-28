//! Proposed coordinator-owned, read-only SQLite opener.
//!
//! No service or production caller exists. A future service must take its
//! absolute path and dedicated UID from reviewed protected host configuration,
//! never from a peer request. The root broker must not use this opener.

#![allow(dead_code)]

use std::ffi::{CStr, CString, OsStr, OsString, c_int};
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use super::protected_read::{
    ReadOperation, ReadPeerPolicy, ReadRequest, ReadResponse, frame_response, read_request,
    validate_fields,
};
use super::{store, tasks::TaskState};

/// The connection is private so a caller cannot supply an arbitrary
/// operator-owned SQLite connection to the read projection.
pub(crate) struct ProtectedReadStore {
    conn: Connection,
}

const PROTECTED_LEDGER_PATH: &str = "/var/lib/druid-coordinator/coord/coord.db";

/// Read component for the future *single* protected coordinator process.
/// There is deliberately no standalone service entrypoint or scheduler.
pub(crate) struct ProtectedReadPlane {
    listener: UnixListener,
    policy: ReadPeerPolicy,
    store: ProtectedReadStore,
}

impl ProtectedReadPlane {
    pub(crate) fn serve_batch(
        &self,
        limit: usize,
        accept_wait: Duration,
    ) -> Result<Vec<Result<(), String>>, String> {
        serve_staged_read_batch(
            &self.listener,
            &self.policy,
            &self.store,
            limit,
            accept_wait,
        )
    }

    /// Keep read traffic off the existing supervisor tick. This starts only a
    /// read transport thread inside the future coordinator process, never a
    /// second scheduler or worker. The caller must monitor `check_health` and
    /// stop the coordinator if the read plane exits unexpectedly.
    pub(crate) fn spawn(self) -> Result<ProtectedReadRunner, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("druid-protected-read".into())
            .spawn(move || self.run_until(&signal))
            .map_err(|_| "coordinator read thread could not start")?;
        Ok(ProtectedReadRunner {
            stop,
            handle: Some(handle),
        })
    }

    fn run_until(&self, stop: &AtomicBool) -> Result<(), String> {
        while !stop.load(Ordering::Acquire) {
            // One request per pass. A slow authorized peer can delay *reads*
            // for at most the request/response timeouts, but not the sole
            // supervisor scheduler, which remains on its own thread.
            for outcome in self.serve_batch(1, Duration::from_millis(100))? {
                // A denied/bad peer is isolated to its connection. The
                // listener/accept failure above is fatal to this read plane.
                let _ = outcome;
            }
        }
        Ok(())
    }
}

/// Owned lifecycle guard. Dropping it requests shutdown and joins; callers
/// cannot silently detach the read thread. No production caller exists yet.
pub(crate) struct ProtectedReadRunner {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Result<(), String>>>,
}

impl ProtectedReadRunner {
    pub(crate) fn check_health(&mut self) -> Result<(), String> {
        if self.handle.as_ref().is_some_and(JoinHandle::is_finished) {
            return self
                .join()
                .and(Err("coordinator read plane stopped unexpectedly".into()));
        }
        Ok(())
    }

    pub(crate) fn shutdown(mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        self.join()
    }

    fn join(&mut self) -> Result<(), String> {
        self.handle
            .take()
            .ok_or("coordinator read thread is unavailable")?
            .join()
            .map_err(|_| "coordinator read thread panicked")?
    }
}

impl Drop for ProtectedReadRunner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Exact approved host names, resolved by NSS at coordinator startup. Numeric
/// IDs are never accepted from a graph, peer request or environment variable.
/// This is source-only until a protected service is reviewed and installed.
pub(crate) struct ProtectedHostIdentities {
    pub(crate) coordinator_uid: u32,
    pub(crate) operator_uid: u32,
    pub(crate) operator_gid: u32,
}

impl ProtectedHostIdentities {
    pub(crate) fn read_policy(&self) -> Result<ReadPeerPolicy, String> {
        ReadPeerPolicy::new(self.operator_uid, self.operator_uid, self.coordinator_uid)
    }
}

fn passwd_ids(name: &CStr) -> Result<(u32, u32), String> {
    for capacity in [16_384, 65_536] {
        let mut buffer = vec![0u8; capacity];
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        // SAFETY: entry and buffer remain live through the NSS call and the
        // subsequent name/UID/GID extraction; getpwnam_r is reentrant.
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &raw mut result,
            )
        };
        if status == libc::ERANGE {
            continue;
        }
        if status != 0 || result.is_null() {
            return Err("protected coordinator account lookup failed".into());
        }
        // SAFETY: NSS returned a non-null result backed by the still-live
        // entry/buffer, including its NUL-terminated account name.
        let entry = unsafe { entry.assume_init() };
        if entry.pw_name.is_null() || unsafe { CStr::from_ptr(entry.pw_name) } != name {
            return Err("protected coordinator account name is invalid".into());
        }
        return Ok((entry.pw_uid, entry.pw_gid));
    }
    Err("protected coordinator account lookup failed".into())
}

fn group_name(gid: u32) -> Result<String, String> {
    for capacity in [16_384, 65_536] {
        let mut buffer = vec![0u8; capacity];
        let mut entry = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut result = std::ptr::null_mut();
        // SAFETY: the output and backing buffer remain live until the group
        // name is copied below; getgrgid_r is reentrant.
        let status = unsafe {
            libc::getgrgid_r(
                gid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &raw mut result,
            )
        };
        if status == libc::ERANGE {
            continue;
        }
        if status != 0 || result.is_null() {
            return Err("protected coordinator group lookup failed".into());
        }
        // SAFETY: NSS returned a non-null entry backed by the live buffer.
        let entry = unsafe { entry.assume_init() };
        if entry.gr_name.is_null() || entry.gr_gid != gid {
            return Err("protected coordinator group is invalid".into());
        }
        return unsafe { CStr::from_ptr(entry.gr_name) }
            .to_str()
            .map(str::to_owned)
            .map_err(|_| "protected coordinator group is invalid".into());
    }
    Err("protected coordinator group lookup failed".into())
}

pub(crate) fn resolve_protected_host_identities() -> Result<ProtectedHostIdentities, String> {
    let coordinator = CString::new("druid-coordinator").expect("static account name");
    let operator = CString::new("katalyst").expect("static account name");
    let (coordinator_uid, coordinator_gid) = passwd_ids(&coordinator)?;
    let (operator_uid, operator_gid) = passwd_ids(&operator)?;
    if coordinator_uid == 0
        || coordinator_gid == 0
        || operator_uid == 0
        || operator_gid == 0
        || coordinator_uid == operator_uid
        || coordinator_gid == operator_gid
        || unsafe { libc::geteuid() } != coordinator_uid
        || unsafe { libc::getegid() } != coordinator_gid
        || unsafe { libc::getgroups(0, std::ptr::null_mut()) } != 0
        || group_name(coordinator_gid)? != "druid-coordinator"
        || group_name(operator_gid)? != "katalyst"
    {
        return Err("protected coordinator host identity is invalid".into());
    }
    Ok(ProtectedHostIdentities {
        coordinator_uid,
        operator_uid,
        operator_gid,
    })
}

/// Fail-closed source-only startup component. Validate account, peer policy
/// and the exact pre-existing protected ledger before taking fd3. A future
/// coordinator must own this component alongside the existing supervisor;
/// callers cannot supply a DB path, socket path or peer identity.
pub(crate) fn prepare_protected_read_plane() -> Result<ProtectedReadPlane, String> {
    let identities = resolve_protected_host_identities()?;
    let policy = identities.read_policy()?;
    let store = open_read_only(Path::new(PROTECTED_LEDGER_PATH), identities.coordinator_uid)?;
    let listener = take_systemd_read_listener(identities.coordinator_uid, identities.operator_gid)?;
    Ok(ProtectedReadPlane {
        listener,
        policy,
        store,
    })
}

/// Prepare one response from an already-connected peer and an already-opened
/// protected store. This source-only helper does not write the frame, bind a
/// socket, choose a host path or activate the inert dispatcher. The separate
/// staged handler owns one already-accepted connection.
pub(crate) fn prepare_staged_response(
    stream: &mut UnixStream,
    policy: &ReadPeerPolicy,
    store: &ProtectedReadStore,
) -> Result<Vec<u8>, String> {
    let request = read_request(stream, policy)?;
    let response = store.query(&request)?;
    frame_response(&response)
}

/// Handle exactly one request on an already-accepted Unix connection. The
/// owned stream is dropped on every return path, including denial and write
/// failure. This does not create a listener or select a host identity/path.
/// A future service must still bound the number of simultaneous connections.
pub(crate) fn serve_one_staged_read(
    mut stream: UnixStream,
    policy: &ReadPeerPolicy,
    store: &ProtectedReadStore,
) -> Result<(), String> {
    let frame = prepare_staged_response(&mut stream, policy, store)?;
    write_frame_until(&mut stream, &frame, Instant::now() + Duration::from_secs(2))
}

fn write_frame_until(
    stream: &mut UnixStream,
    mut frame: &[u8],
    deadline: Instant,
) -> Result<(), String> {
    while !frame.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("coordinator response deadline exceeded".into());
        }
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|_| "coordinator write timeout unavailable")?;
        match stream.write(frame) {
            Ok(0) => return Err("coordinator response write failed".into()),
            Ok(count) => frame = &frame[count..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("coordinator response write failed".into()),
        }
    }
    Ok(())
}

/// Drain at most eight connections from an inherited listener, serially.
/// This does not bind a path, spawn a worker, start a scheduler or select host
/// policy. The caller owns the listener and must decide what to do with each
/// per-connection failure before using this in a protected service.
pub(crate) fn serve_staged_read_batch(
    listener: &UnixListener,
    policy: &ReadPeerPolicy,
    store: &ProtectedReadStore,
    limit: usize,
    accept_wait: Duration,
) -> Result<Vec<Result<(), String>>, String> {
    if !(1..=8).contains(&limit) || accept_wait.is_zero() || accept_wait > Duration::from_secs(2) {
        return Err("coordinator accept bounds are invalid".into());
    }
    let timeout_ms = i32::try_from(accept_wait.as_millis())
        .map_err(|_| "coordinator accept bounds are invalid")?
        .max(1);
    let mut outcomes = Vec::with_capacity(limit);
    for _ in 0..limit {
        let mut descriptor = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: descriptor points to a live listener FD and poll writes
        // only the single pollfd's revents field.
        let ready = unsafe { libc::poll(&raw mut descriptor, 1, timeout_ms) };
        if ready == 0 {
            break;
        }
        if ready < 0 || descriptor.revents & libc::POLLIN == 0 {
            return Err("coordinator listener is unavailable".into());
        }
        let (stream, _) = listener.accept().map_err(|_| "coordinator accept failed")?;
        outcomes.push(serve_one_staged_read(stream, policy, store));
    }
    Ok(outcomes)
}

/// Import exactly one systemd socket-activation descriptor. The activation
/// environment only identifies the transport; it grants no path, identity or
/// ledger authority. The caller must obtain both IDs from protected host
/// account lookup. No socket is bound and no scheduler is started here.
pub(crate) fn take_systemd_read_listener(
    coordinator_uid: u32,
    operator_gid: u32,
) -> Result<UnixListener, String> {
    let pid = std::env::var("LISTEN_PID").map_err(|_| "coordinator activation is invalid")?;
    let fds = std::env::var("LISTEN_FDS").map_err(|_| "coordinator activation is invalid")?;
    let names = std::env::var("LISTEN_FDNAMES").map_err(|_| "coordinator activation is invalid")?;
    validate_activation_envelope(&pid, &fds, &names, std::process::id())?;

    // systemd's first activation descriptor is fd 3. Check it is open before
    // transferring ownership; the guard below still checks its socket type,
    // listening state, pinned path and protected filesystem ownership.
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return Err("coordinator activation descriptor is unavailable".into());
    }
    // SAFETY: fd 3 was supplied as the sole live activation descriptor; this
    // function takes ownership exactly once, including on a failed guard.
    let listener = unsafe { UnixListener::from_raw_fd(3) };
    validate_inherited_read_listener(&listener, coordinator_uid, operator_gid)?;
    Ok(listener)
}

fn validate_activation_envelope(
    pid: &str,
    fds: &str,
    names: &str,
    current_pid: u32,
) -> Result<(), String> {
    if pid != current_pid.to_string() || fds != "1" || names != "read" {
        return Err("coordinator activation is invalid".into());
    }
    Ok(())
}

/// Check the proposed systemd-owned read socket before serving it. The
/// listener is inherited; this function neither binds nor trusts a path or
/// identity supplied by a peer request. `operator_gid` must come from a
/// protected host account lookup in a future service, not an environment
/// variable, graph or operator-controlled file.
pub(crate) fn validate_inherited_read_listener(
    listener: &UnixListener,
    coordinator_uid: u32,
    operator_gid: u32,
) -> Result<(), String> {
    if coordinator_uid == 0 || unsafe { libc::geteuid() } != coordinator_uid {
        return Err("protected coordinator identity is invalid".into());
    }
    if operator_gid == 0 || operator_gid == unsafe { libc::getegid() } {
        return Err("protected coordinator socket group is invalid".into());
    }
    // The dedicated service must have no supplementary groups, in particular
    // not the operator group that DAC permits to connect to this socket.
    if unsafe { libc::getgroups(0, std::ptr::null_mut()) } != 0 {
        return Err("protected coordinator supplementary groups are unsafe".into());
    }
    let root = File::open("/").map_err(|_| "protected root unavailable")?;
    inspect_inherited_listener(
        listener,
        &root,
        Path::new("run/druid-coordinator/read.sock"),
        Path::new("/run/druid-coordinator/read.sock"),
        0,
        operator_gid,
    )
}

fn inspect_inherited_listener(
    listener: &UnixListener,
    root: &File,
    relative: &Path,
    expected_path: &Path,
    root_uid: u32,
    operator_gid: u32,
) -> Result<(), String> {
    if relative.is_absolute() || !expected_path.is_absolute() {
        return Err("protected coordinator socket path is invalid".into());
    }
    let names: Vec<&OsStr> = relative
        .components()
        .map(|component| match component {
            Component::Normal(name) => Ok(name),
            _ => Err("protected coordinator socket path is invalid".into()),
        })
        .collect::<Result<_, String>>()?;
    let (socket_name, directories) = names
        .split_last()
        .ok_or("protected coordinator socket path is invalid")?;
    if *socket_name != OsStr::new("read.sock")
        || directories.last() != Some(&OsStr::new("druid-coordinator"))
    {
        return Err("protected coordinator socket path is invalid".into());
    }
    if listener
        .local_addr()
        .map_err(|_| "protected coordinator listener address unavailable")?
        .as_pathname()
        != Some(expected_path)
    {
        return Err("protected coordinator listener address is invalid".into());
    }
    let mut accepting: c_int = 0;
    let mut length = std::mem::size_of::<c_int>() as libc::socklen_t;
    // SAFETY: listener owns a live socket FD, and the output points to a
    // writable integer with the declared length.
    let status = unsafe {
        libc::getsockopt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&raw mut accepting).cast(),
            &raw mut length,
        )
    };
    if status != 0 || length as usize != std::mem::size_of::<c_int>() || accepting != 1 {
        return Err("protected coordinator listener is not accepting".into());
    }
    root_directory(root, root_uid)?;
    let mut parent = root.try_clone().map_err(|_| "protected root unavailable")?;
    for name in directories {
        parent = required_child(&parent, name, true)?;
        root_directory(&parent, root_uid)?;
    }
    let socket = std::fs::symlink_metadata(expected_path)
        .map_err(|_| "protected coordinator socket metadata unavailable")?;
    if !socket.file_type().is_socket()
        || socket.uid() != root_uid
        || socket.gid() != operator_gid
        || socket.mode() & 0o777 != 0o660
    {
        return Err("protected coordinator socket ownership or mode is unsafe".into());
    }
    Ok(())
}

fn valid_graph_state(state: &str) -> bool {
    matches!(
        state,
        "SUBMITTED"
            | "PENDING"
            | "RUNNING"
            | "AWAITING_APPROVAL"
            | "DONE"
            | "NEEDS_HUMAN"
            | "CANCELLED"
    )
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_graph_id(id: &str) -> bool {
    id.starts_with("graph_")
        && (8..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

impl ProtectedReadStore {
    /// Only the two staged status projections are available. No task prompt,
    /// policy, worktree, evidence payload or admission is selected.
    pub(crate) fn query(&self, request: &ReadRequest) -> Result<ReadResponse, String> {
        validate_fields(request)?;
        match request.operation {
            ReadOperation::TaskState => {
                let row: Option<(String, Option<String>)> = self
                    .conn
                    .query_row(
                        "SELECT state, graph_run_id FROM tasks WHERE id = ?1",
                        params![request.id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(|_| "protected task status query failed")?;
                match row {
                    None => Ok(ReadResponse::NotFound),
                    Some((state, graph_run_id))
                        if TaskState::parse(&state).is_some()
                            && graph_run_id.as_deref().is_none_or(valid_graph_id) =>
                    {
                        Ok(ReadResponse::TaskState {
                            id: request.id.clone(),
                            state,
                            graph_run_id,
                        })
                    }
                    Some(_) => Err("protected task state or graph ID is invalid".into()),
                }
            }
            ReadOperation::GraphState => {
                let row: Option<(String, Option<String>)> = self
                    .conn
                    .query_row(
                        "SELECT r.state, s.digest FROM graph_runs r \
                         LEFT JOIN graph_snapshots s ON s.run_id = r.id WHERE r.id = ?1",
                        params![request.id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(|_| "protected graph status query failed")?;
                match row {
                    None => Ok(ReadResponse::NotFound),
                    Some((state, snapshot_digest))
                        if valid_graph_state(&state)
                            && snapshot_digest.as_deref().is_none_or(valid_digest) =>
                    {
                        Ok(ReadResponse::GraphState {
                            id: request.id.clone(),
                            state,
                            snapshot_digest,
                        })
                    }
                    Some(_) => Err("protected graph state or digest is invalid".into()),
                }
            }
        }
    }
}

fn open_child(parent: &File, name: &OsStr, directory: bool) -> Result<Option<File>, String> {
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| "protected coordinator path contains NUL")?;
    let flags = libc::O_RDONLY
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | if directory { libc::O_DIRECTORY } else { 0 };
    // SAFETY: `parent` owns a directory FD and `name` is NUL-terminated.
    let fd: c_int = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err("protected coordinator path could not be opened safely".into());
    }
    // SAFETY: openat returned a new FD, transferred to File ownership.
    Ok(Some(unsafe { File::from_raw_fd(fd) }))
}

fn required_child(parent: &File, name: &OsStr, directory: bool) -> Result<File, String> {
    open_child(parent, name, directory)?
        .ok_or_else(|| "protected coordinator path is missing".into())
}

fn root_directory(file: &File, root_uid: u32) -> Result<(), String> {
    let meta = file
        .metadata()
        .map_err(|_| "protected directory metadata unavailable")?;
    if !meta.is_dir() || meta.uid() != root_uid || meta.mode() & 0o022 != 0 {
        return Err("protected coordinator ancestor ownership or mode is unsafe".into());
    }
    Ok(())
}

fn private_directory(file: &File, coordinator_uid: u32) -> Result<(), String> {
    let meta = file
        .metadata()
        .map_err(|_| "protected directory metadata unavailable")?;
    if !meta.is_dir() || meta.uid() != coordinator_uid || meta.mode() & 0o077 != 0 {
        return Err("protected coordinator directory ownership or mode is unsafe".into());
    }
    Ok(())
}

fn private_file(file: &File, coordinator_uid: u32) -> Result<(), String> {
    let meta = file
        .metadata()
        .map_err(|_| "protected file metadata unavailable")?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != coordinator_uid
        || meta.mode() & 0o077 != 0
    {
        return Err("protected coordinator file ownership or mode is unsafe".into());
    }
    Ok(())
}

/// FD-walk the proposed protected layout. All ancestors up to the final
/// directory must be root-owned and not group/other writable; the final
/// directory and DB/WAL/SHM must be private to the dedicated coordinator UID.
/// No path component or sidecar symlink is followed. This does not by itself
/// prove that SQLite later opened the same inode; the dedicated UID must not
/// be shared with any untrusted process.
fn inspect_beneath(
    root: &File,
    relative: &Path,
    root_uid: u32,
    coordinator_uid: u32,
) -> Result<(), String> {
    if relative.is_absolute() {
        return Err("protected coordinator path must be relative to anchor".into());
    }
    let names: Vec<&OsStr> = relative
        .components()
        .map(|component| match component {
            Component::Normal(name) => Ok(name),
            _ => Err("protected coordinator path traversal is forbidden".into()),
        })
        .collect::<Result<_, String>>()?;
    let (file_name, dirs) = names
        .split_last()
        .ok_or("protected coordinator path is empty")?;
    if *file_name != OsStr::new("coord.db")
        || dirs.is_empty()
        || dirs[dirs.len() - 1] != OsStr::new("coord")
    {
        return Err("protected coordinator DB name or parent is invalid".into());
    }
    root_directory(root, root_uid)?;
    let mut parent = root.try_clone().map_err(|_| "protected root unavailable")?;
    for name in &dirs[..dirs.len() - 1] {
        parent = required_child(&parent, name, true)?;
        root_directory(&parent, root_uid)?;
    }
    let db_dir = required_child(&parent, dirs[dirs.len() - 1], true)?;
    private_directory(&db_dir, coordinator_uid)?;
    let db = required_child(&db_dir, file_name, false)?;
    private_file(&db, coordinator_uid)?;
    for suffix in ["-wal", "-shm"] {
        let mut name = OsString::from(*file_name);
        name.push(suffix);
        if let Some(sidecar) = open_child(&db_dir, &name, false)? {
            private_file(&sidecar, coordinator_uid)?;
        }
    }
    Ok(())
}

/// Source-only protected read opener. It refuses root and requires the
/// process to be the designated dedicated identity. The absolute path must
/// be pinned in protected host configuration; no production caller exists.
pub(crate) fn open_read_only(
    path: &Path,
    coordinator_uid: u32,
) -> Result<ProtectedReadStore, String> {
    if coordinator_uid == 0 || unsafe { libc::geteuid() } != coordinator_uid {
        return Err("protected coordinator identity is invalid".into());
    }
    let relative = path
        .strip_prefix("/")
        .map_err(|_| "protected coordinator path must be absolute")?;
    let root = File::open("/").map_err(|_| "protected root unavailable")?;
    open_checked(path, &root, relative, 0, coordinator_uid)
}

fn open_checked(
    path: &Path,
    root: &File,
    relative: &Path,
    root_uid: u32,
    coordinator_uid: u32,
) -> Result<ProtectedReadStore, String> {
    inspect_beneath(root, relative, root_uid, coordinator_uid)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| "protected coordinator DB could not be opened read-only")?;
    let version: u32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| "protected coordinator schema version unavailable")?;
    if version != store::EXPECTED_COORD_SCHEMA_VERSION {
        return Err("protected coordinator schema version is not exact".into());
    }
    inspect_beneath(root, relative, root_uid, coordinator_uid)?;
    Ok(ProtectedReadStore { conn })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// Invoked only by scripts/verify_druid_protected_namespace.sh inside an
    /// isolated user/mount/network namespace and disposable chroot. The
    /// numeric identities below are *namespace-only*, never host selections.
    #[test]
    fn disposable_namespace_probe() {
        let Some(mode) = std::env::var_os("DRUID_PROTECTED_PROOF_MODE") else {
            return;
        };
        let path = Path::new("/var/lib/druid-coordinator/coord/coord.db");
        const COORDINATOR_UID: u32 = 1001;
        let uid = unsafe { libc::geteuid() };
        match mode.to_str().unwrap() {
            "seed" => {
                assert_eq!(uid, COORDINATOR_UID);
                let conn = store::open().unwrap();
                let version: u32 = conn
                    .query_row("PRAGMA user_version", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(version, store::EXPECTED_COORD_SCHEMA_VERSION);
                conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                    .unwrap();
            }
            "coordinator" => {
                assert_eq!(uid, COORDINATOR_UID);
                let protected = open_read_only(path, COORDINATOR_UID).unwrap();
                for (operation, id) in [
                    (ReadOperation::TaskState, "task_missing"),
                    (ReadOperation::GraphState, "graph_missing"),
                ] {
                    let request = ReadRequest {
                        version: 1,
                        operation,
                        id: id.into(),
                    };
                    assert_eq!(protected.query(&request).unwrap(), ReadResponse::NotFound);
                }
            }
            "operator" | "worker" => {
                assert!(matches!(uid, 1000 | 1002));
                assert!(resolve_protected_host_identities().is_err());
                assert_eq!(
                    File::open(path).unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied
                );
                for suffix in ["-wal", "-shm"] {
                    let sidecar = path.with_file_name(format!("coord.db{suffix}"));
                    assert_eq!(
                        File::open(sidecar).unwrap_err().kind(),
                        std::io::ErrorKind::PermissionDenied
                    );
                }
                assert_eq!(
                    std::fs::rename(path, path.with_extension("swapped"))
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::PermissionDenied
                );
                assert!(open_read_only(path, COORDINATOR_UID).is_err());
            }
            "root" => {
                assert_eq!(uid, 0);
                assert!(resolve_protected_host_identities().is_err());
                // Namespace root can bypass DAC, but the guarded opener must
                // still refuse it. This is not host-root isolation.
                assert!(File::open(path).is_ok());
                assert!(open_read_only(path, COORDINATOR_UID).is_err());
            }
            "reject" => {
                assert_eq!(uid, COORDINATOR_UID);
                assert!(open_read_only(path, COORDINATOR_UID).is_err());
            }
            "reject_schema" => {
                assert_eq!(uid, COORDINATOR_UID);
                assert_eq!(
                    open_read_only(path, COORDINATOR_UID).err().as_deref(),
                    Some("protected coordinator schema version is not exact")
                );
            }
            "plane_reject_schema" => {
                assert_eq!(uid, COORDINATOR_UID);
                assert_eq!(
                    prepare_protected_read_plane().err().as_deref(),
                    Some("protected coordinator schema version is not exact")
                );
            }
            "socket_server" => {
                assert_eq!(uid, COORDINATOR_UID);
                let identities = resolve_protected_host_identities().unwrap();
                assert_eq!(identities.coordinator_uid, COORDINATOR_UID);
                let plane = prepare_protected_read_plane().unwrap();
                assert!(
                    validate_inherited_read_listener(&plane.listener, COORDINATOR_UID, 0).is_err()
                );
                assert!(
                    validate_inherited_read_listener(
                        &plane.listener,
                        COORDINATOR_UID,
                        COORDINATOR_UID
                    )
                    .is_err()
                );
                validate_inherited_read_listener(
                    &plane.listener,
                    identities.coordinator_uid,
                    identities.operator_gid,
                )
                .unwrap();
                let mut runner = plane.spawn().unwrap();
                let mut stop = [0u8; 1];
                std::io::stdin().read_exact(&mut stop).unwrap();
                assert_eq!(stop, [b's']);
                runner.check_health().unwrap();
                runner.shutdown().unwrap();
            }
            "socket_activation_reject" => {
                assert_eq!(uid, COORDINATOR_UID);
                let identities = resolve_protected_host_identities().unwrap();
                assert!(
                    take_systemd_read_listener(identities.coordinator_uid, identities.operator_gid)
                        .is_err()
                );
            }
            "identity_lookup" => {
                assert_eq!(uid, COORDINATOR_UID);
                let identities = resolve_protected_host_identities().unwrap();
                assert_eq!(identities.coordinator_uid, COORDINATOR_UID);
                assert_eq!(identities.operator_uid, 1000);
                assert_eq!(identities.operator_gid, 1000);
                assert!(identities.read_policy().is_ok());
            }
            other => panic!("unknown disposable proof mode: {other}"),
        }
    }

    #[test]
    fn socket_activation_requires_one_named_fd_for_current_pid() {
        let pid = std::process::id();
        let current = pid.to_string();
        assert!(validate_activation_envelope(&current, "1", "read", pid).is_ok());
        for (candidate_pid, fds, names) in [
            ("", "1", "read"),
            ("0", "1", "read"),
            ("999999999", "1", "read"),
            ("+1", "1", "read"),
            (&current, "0", "read"),
            (&current, "2", "read"),
            (&current, "01", "read"),
            (&current, "1", ""),
            (&current, "1", "other"),
            (&current, "1", "read:other"),
        ] {
            assert!(
                validate_activation_envelope(candidate_pid, fds, names, pid).is_err(),
                "accepted invalid activation envelope: {candidate_pid:?} {fds:?} {names:?}"
            );
        }
    }

    fn framed_request(operation: &str, id: &str) -> Vec<u8> {
        let body = serde_json::json!({"version": 1, "operation": operation, "id": id})
            .to_string()
            .into_bytes();
        let mut frame = (body.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        frame
    }

    fn prepare(
        store: &ProtectedReadStore,
        policy: &ReadPeerPolicy,
        bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(bytes).unwrap();
        prepare_staged_response(&mut server, policy, store)
    }

    #[test]
    fn staged_connection_writes_one_frame_then_closes() {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        let (dir, root, _) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let policy = ReadPeerPolicy::new(uid, uid, uid + 1).unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .write_all(&framed_request("task_state", "task_123"))
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        serve_one_staged_read(server, &policy, &store).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        let length = usize::from(u16::from_be_bytes([response[0], response[1]]));
        assert_eq!(response.len(), length + 2);
        let body: serde_json::Value = serde_json::from_slice(&response[2..]).unwrap();
        assert_eq!(body["kind"], "task_state");
    }

    #[test]
    fn staged_connection_denial_closes_without_response() {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        let (dir, root, _) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let policy = ReadPeerPolicy::new(uid, uid + 1, uid + 2).unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .write_all(&framed_request("graph_state", "graph_123"))
            .unwrap();
        assert_eq!(
            serve_one_staged_read(server, &policy, &store).unwrap_err(),
            "coordinator peer is not authorized for operation"
        );
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert!(response.is_empty());
    }

    #[test]
    fn inherited_listener_batch_is_bounded_and_continues_after_denial() {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        let (dir, root, _) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let policy = ReadPeerPolicy::new(uid, uid, uid + 1).unwrap();
        let listener = UnixListener::bind(dir.path().join("read.sock")).unwrap();
        let mut denied = UnixStream::connect(dir.path().join("read.sock")).unwrap();
        denied.write_all(&[0, 0]).unwrap();
        let mut accepted = UnixStream::connect(dir.path().join("read.sock")).unwrap();
        accepted
            .write_all(&framed_request("task_state", "task_123"))
            .unwrap();
        let mut queued = UnixStream::connect(dir.path().join("read.sock")).unwrap();
        queued
            .write_all(&framed_request("graph_state", "graph_123"))
            .unwrap();
        let outcomes =
            serve_staged_read_batch(&listener, &policy, &store, 2, Duration::from_millis(20))
                .unwrap();
        assert_eq!(outcomes.len(), 2);
        assert_eq!(
            outcomes[0].as_ref().unwrap_err(),
            "coordinator request size is invalid"
        );
        assert!(outcomes[1].is_ok());
        let mut denied_response = Vec::new();
        denied.read_to_end(&mut denied_response).unwrap();
        assert!(denied_response.is_empty());
        let mut response = Vec::new();
        accepted.read_to_end(&mut response).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&response[2..]).unwrap()["kind"],
            "task_state"
        );
        // The third peer remains queued until a separate bounded batch.
        let next =
            serve_staged_read_batch(&listener, &policy, &store, 1, Duration::from_millis(20))
                .unwrap();
        assert_eq!(next.len(), 1);
        assert!(next[0].is_ok());
        let mut queued_response = Vec::new();
        queued.read_to_end(&mut queued_response).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&queued_response[2..]).unwrap()["kind"],
            "graph_state"
        );
    }

    #[test]
    fn read_thread_serves_status_and_shuts_down_without_a_scheduler() {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        let (dir, root, _) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let socket = dir.path().join("read.sock");
        let plane = ProtectedReadPlane {
            listener: UnixListener::bind(&socket).unwrap(),
            policy: ReadPeerPolicy::new(uid, uid, uid + 1).unwrap(),
            store,
        };
        let mut runner = plane.spawn().unwrap();
        let mut client = UnixStream::connect(&socket).unwrap();
        client
            .write_all(&framed_request("task_state", "task_123"))
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&response[2..]).unwrap()["kind"],
            "task_state"
        );
        runner.check_health().unwrap();
        runner.shutdown().unwrap();
    }

    #[test]
    fn read_thread_exit_is_reported_and_drop_joins() {
        let mut runner = ProtectedReadRunner {
            stop: Arc::new(AtomicBool::new(false)),
            handle: Some(thread::spawn(|| Ok(()))),
        };
        while !runner.handle.as_ref().unwrap().is_finished() {
            thread::yield_now();
        }
        assert_eq!(
            runner.check_health().unwrap_err(),
            "coordinator read plane stopped unexpectedly"
        );
        let runner = ProtectedReadRunner {
            stop: Arc::new(AtomicBool::new(false)),
            handle: Some(thread::spawn(|| Err("listener failed".into()))),
        };
        assert_eq!(runner.shutdown().unwrap_err(), "listener failed");
    }

    #[test]
    fn response_deadline_is_absolute() {
        let (mut server, _) = UnixStream::pair().unwrap();
        assert_eq!(
            write_frame_until(&mut server, b"x", Instant::now() - Duration::from_millis(1))
                .unwrap_err(),
            "coordinator response deadline exceeded"
        );
    }

    #[test]
    fn inherited_listener_rejects_unbounded_or_empty_batches() {
        let uid = unsafe { libc::geteuid() };
        let (dir, root, _) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let policy = ReadPeerPolicy::new(uid.max(1), uid.max(1), uid.max(1) + 1).unwrap();
        let listener = UnixListener::bind(dir.path().join("read.sock")).unwrap();
        for limit in [0, 9] {
            assert_eq!(
                serve_staged_read_batch(
                    &listener,
                    &policy,
                    &store,
                    limit,
                    Duration::from_millis(1)
                )
                .unwrap_err(),
                "coordinator accept bounds are invalid"
            );
        }
        assert_eq!(
            serve_staged_read_batch(&listener, &policy, &store, 1, Duration::ZERO).unwrap_err(),
            "coordinator accept bounds are invalid"
        );
        assert!(
            serve_staged_read_batch(&listener, &policy, &store, 1, Duration::from_millis(1),)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn inherited_listener_requires_protected_path_and_socket_mode() {
        let dir = tempfile::tempdir().unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let parent = dir.path().join("druid-coordinator");
        std::fs::create_dir(&parent).unwrap();
        let socket_path = parent.join("read.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let anchor = File::open(dir.path()).unwrap();
        let relative = Path::new("druid-coordinator/read.sock");
        assert!(
            inspect_inherited_listener(&listener, &anchor, relative, &socket_path, uid, gid)
                .is_ok()
        );
        assert!(
            inspect_inherited_listener(
                &listener,
                &anchor,
                relative,
                &socket_path,
                uid,
                gid.wrapping_add(1)
            )
            .is_err()
        );
        assert!(
            inspect_inherited_listener(
                &listener,
                &anchor,
                relative,
                Path::new("/wrong/read.sock"),
                uid,
                gid
            )
            .is_err()
        );
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            inspect_inherited_listener(&listener, &anchor, relative, &socket_path, uid, gid)
                .is_err()
        );
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660)).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            inspect_inherited_listener(&listener, &anchor, relative, &socket_path, uid, gid)
                .is_err()
        );
    }

    #[test]
    fn staged_response_authenticates_then_projects_only_status() {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        let (dir, root, _) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let policy = ReadPeerPolicy::new(uid, uid, uid + 1).unwrap();
        for (operation, id, kind) in [
            ("task_state", "task_123", "task_state"),
            ("graph_state", "graph_123", "graph_state"),
            ("task_state", "task_missing", "not_found"),
        ] {
            let frame = prepare(&store, &policy, &framed_request(operation, id)).unwrap();
            assert_eq!(
                usize::from(u16::from_be_bytes([frame[0], frame[1]])),
                frame.len() - 2
            );
            let response: serde_json::Value = serde_json::from_slice(&frame[2..]).unwrap();
            assert_eq!(response["kind"], kind);
            assert!(
                !String::from_utf8(frame[2..].to_vec())
                    .unwrap()
                    .contains("private prompt")
            );
        }
    }

    #[test]
    fn staged_response_rejects_wrong_operation_and_bad_frame() {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        let (dir, root, _) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let policy = ReadPeerPolicy::new(uid, uid + 1, uid + 2).unwrap();
        assert_eq!(
            prepare(&store, &policy, &framed_request("graph_state", "graph_123")).unwrap_err(),
            "coordinator peer is not authorized for operation"
        );
        assert_eq!(
            prepare(&store, &policy, &[0, 0]).unwrap_err(),
            "coordinator request size is invalid"
        );
    }

    #[test]
    fn staged_response_fails_closed_on_invalid_projection() {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        let (dir, root, _) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute("UPDATE tasks SET graph_run_id = 'invalid'", [])
            .unwrap();
        drop(writer);
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let policy = ReadPeerPolicy::new(uid, uid, uid + 1).unwrap();
        assert_eq!(
            prepare(&store, &policy, &framed_request("task_state", "task_123")).unwrap_err(),
            "protected task state or graph ID is invalid"
        );
    }

    fn fixture() -> (tempfile::TempDir, File, u32) {
        let dir = tempfile::tempdir().unwrap();
        let uid = unsafe { libc::geteuid() };
        std::fs::create_dir(dir.path().join("protected")).unwrap();
        std::fs::create_dir(dir.path().join("protected/coord")).unwrap();
        let db_path = dir.path().join("protected/coord/coord.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.pragma_update(None, "user_version", store::EXPECTED_COORD_SCHEMA_VERSION)
            .unwrap();
        conn.execute_batch(
            "CREATE TABLE tasks (id TEXT PRIMARY KEY, state TEXT NOT NULL, graph_run_id TEXT, prompt TEXT NOT NULL);
             CREATE TABLE graph_runs (id TEXT PRIMARY KEY, state TEXT NOT NULL);
             CREATE TABLE graph_snapshots (run_id TEXT PRIMARY KEY, digest TEXT NOT NULL);
             INSERT INTO tasks VALUES ('task_123', 'PENDING', 'graph_123', 'private prompt');
             INSERT INTO graph_runs VALUES ('graph_123', 'PENDING');
             INSERT INTO graph_snapshots VALUES ('graph_123', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
        ).unwrap();
        drop(conn);
        std::fs::set_permissions(
            dir.path().join("protected/coord"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let root = File::open(dir.path()).unwrap();
        (dir, root, uid)
    }

    #[test]
    fn accepts_private_synthetic_layout() {
        let (dir, root, uid) = fixture();
        assert!(inspect_beneath(&root, Path::new("protected/coord/coord.db"), uid, uid).is_ok());
        let path = dir.path().join("protected/coord/coord.db");
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let task = ReadRequest {
            version: 1,
            operation: ReadOperation::TaskState,
            id: "task_123".into(),
        };
        let result = store.query(&task).unwrap();
        let response = serde_json::to_string(&result).unwrap();
        assert!(response.contains("PENDING"));
        assert!(!response.contains("private prompt"));
        let graph = ReadRequest {
            version: 1,
            operation: ReadOperation::GraphState,
            id: "graph_123".into(),
        };
        assert!(matches!(
            store.query(&graph).unwrap(),
            ReadResponse::GraphState { .. }
        ));
        let missing = ReadRequest {
            version: 1,
            operation: ReadOperation::TaskState,
            id: "task_missing".into(),
        };
        assert_eq!(store.query(&missing).unwrap(), ReadResponse::NotFound);
        let invalid = ReadRequest {
            version: 1,
            operation: ReadOperation::TaskState,
            id: "graph_123".into(),
        };
        assert!(store.query(&invalid).is_err());
    }

    #[test]
    fn rejects_unsafe_ancestors_and_identity() {
        let (dir, root, uid) = fixture();
        std::fs::set_permissions(
            dir.path().join("protected"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(inspect_beneath(&root, Path::new("protected/coord/coord.db"), uid, uid).is_err());
        std::fs::set_permissions(
            dir.path().join("protected"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(
            inspect_beneath(
                &root,
                Path::new("protected/coord/coord.db"),
                uid.wrapping_add(1),
                uid
            )
            .is_err()
        );
        assert!(open_read_only(&dir.path().join("protected/coord/coord.db"), 0).is_err());
    }

    #[test]
    fn rejects_linked_database_or_sidecars() {
        let (dir, root, uid) = fixture();
        let db_dir = dir.path().join("protected/coord");
        std::fs::hard_link(db_dir.join("coord.db"), db_dir.join("other.db")).unwrap();
        assert!(inspect_beneath(&root, Path::new("protected/coord/coord.db"), uid, uid).is_err());
        std::fs::remove_file(db_dir.join("other.db")).unwrap();
        symlink("coord.db", db_dir.join("coord.db-wal")).unwrap();
        assert!(inspect_beneath(&root, Path::new("protected/coord/coord.db"), uid, uid).is_err());
        std::fs::remove_file(db_dir.join("coord.db-wal")).unwrap();
        std::fs::write(db_dir.join("coord.db-shm"), b"invalid").unwrap();
        std::fs::set_permissions(
            db_dir.join("coord.db-shm"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(inspect_beneath(&root, Path::new("protected/coord/coord.db"), uid, uid).is_err());
    }

    #[test]
    fn refuses_schema_drift_before_any_projection() {
        let (dir, root, uid) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(
            None,
            "user_version",
            store::EXPECTED_COORD_SCHEMA_VERSION - 1,
        )
        .unwrap();
        drop(conn);
        assert!(
            open_checked(
                &path,
                &root,
                Path::new("protected/coord/coord.db"),
                uid,
                uid
            )
            .is_err()
        );
    }

    #[test]
    fn refuses_corrupt_graph_projection() {
        let (dir, root, uid) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute("UPDATE graph_snapshots SET digest = 'not-a-digest'", [])
            .unwrap();
        drop(writer);
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let graph = ReadRequest {
            version: 1,
            operation: ReadOperation::GraphState,
            id: "graph_123".into(),
        };
        assert!(store.query(&graph).is_err());
    }

    #[test]
    fn refuses_unbounded_graph_id_in_task_projection() {
        let (dir, root, uid) = fixture();
        let path = dir.path().join("protected/coord/coord.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute("UPDATE tasks SET graph_run_id = ?1", ["x".repeat(600)])
            .unwrap();
        drop(writer);
        let store = open_checked(
            &path,
            &root,
            Path::new("protected/coord/coord.db"),
            uid,
            uid,
        )
        .unwrap();
        let task = ReadRequest {
            version: 1,
            operation: ReadOperation::TaskState,
            id: "task_123".into(),
        };
        assert!(store.query(&task).is_err());
    }

    #[test]
    fn rejects_traversal_and_unexpected_name() {
        let (_dir, root, uid) = fixture();
        assert!(
            inspect_beneath(&root, Path::new("protected/../coord/coord.db"), uid, uid).is_err()
        );
        assert!(inspect_beneath(&root, Path::new("protected/coord/other.db"), uid, uid).is_err());
    }
}
