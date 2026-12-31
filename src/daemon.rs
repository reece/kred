//! The background process that holds grants and the Keeper worker (section 7),
//! and the client side of its socket.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, IoSlice, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, flock};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use crate::audit;
use crate::backend::{Backend, Memory, Summary, TRASH};
use crate::config::{BackendKind, Config, Place};
use crate::keeper::KeeperRecord;
use crate::protocol::{
    Answer, Contents, GrantStatus, Listed, Op, Reply, Request, Response, Scope, Status, VERSION,
    receive, send,
};
use crate::uri::Target;
use crate::worker::Worker;
use crate::{Code, Error, Result, Uri};

/// How long the daemon stays with no grants and no connections.
const LINGER: Duration = Duration::from_secs(10);

/// How long a person has to confirm a purge.
const CONFIRM: Duration = Duration::from_secs(5 * 60);

const START_TIMEOUT: Duration = Duration::from_secs(5);

// Client

/// A connection to the daemon.
pub struct Client(UnixStream);

impl Client {
    /// Connects to a running daemon, or returns `None` if there is none.
    pub fn connect() -> Result<Option<Self>> {
        // A daemon that was started with another XDG_RUNTIME_DIR must be found
        // too, or `kred lock` would leave it running.
        let dir = running_dir().unwrap_or_else(socket_dir);
        match check_dir(&dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            result => result.map_err(|e| bad_dir(&dir, e))?,
        }
        match UnixStream::connect(dir.join("kred.sock")) {
            Ok(stream) => {
                check_peer(&stream).map_err(|e| Error::internal(e.to_string()))?;
                Ok(Some(Client(stream)))
            }
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
                Ok(None)
            }
            Err(e) => Err(Error::internal(format!("cannot reach the daemon: {e}"))),
        }
    }

    /// Connects to the daemon, starting it if needed.
    pub fn start() -> Result<Self> {
        if let Some(client) = Self::connect()? {
            return Ok(client);
        }
        let failed = |e: io::Error| Error::internal(format!("cannot start the daemon: {e}"));
        let mut child = Command::new(std::env::current_exe().map_err(failed)?)
            .arg("daemon")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(failed)?;
        let step = Duration::from_millis(20);
        for _ in 0..START_TIMEOUT.as_millis() / step.as_millis() {
            if let Some(client) = Self::connect()? {
                return Ok(client);
            }
            thread::sleep(step);
        }
        let _ = child.kill();
        Err(failed(io::Error::other("it did not open its socket")))
    }

    pub fn call(&self, op: Op) -> Response {
        let version = VERSION;
        send(&self.0, &Request { version, op }).map_err(lost)?;
        self.answer()
    }

    fn answer(&self) -> Response {
        let answer = receive::<Answer>(&self.0).map_err(lost)?;
        let answer = answer.ok_or_else(|| lost(io::Error::other("it closed the connection")))?;
        if let Some(warning) = answer.warning {
            eprintln!("warning: {warning}");
        }
        answer.result
    }

    /// Hands a logged-in worker's socket to the daemon.
    pub fn attach_worker(&self, worker: &UnixStream) -> Response {
        let (version, op) = (VERSION, Op::Worker);
        send(&self.0, &Request { version, op }).map_err(lost)?;
        let fds = [worker.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        control.push(SendAncillaryMessage::ScmRights(&fds));
        sendmsg(
            &self.0,
            &[IoSlice::new(&[0])],
            &mut control,
            SendFlags::empty(),
        )
        .map_err(|e| lost(e.into()))?;
        self.answer()
    }
}

fn lost(e: io::Error) -> Error {
    Error::internal(format!("lost the daemon: {e}"))
}

fn receive_fd(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let mut buffers = [IoSliceMut::new(&mut byte)];
    recvmsg(stream, &mut buffers, &mut control, RecvFlags::CMSG_CLOEXEC)?;
    control
        .drain()
        .find_map(|message| match message {
            RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
            _ => None,
        })
        .ok_or_else(|| io::Error::other("no descriptor received"))
}

// The socket's directory

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

pub fn socket_dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        Some(dir) if dir.is_absolute() => dir.join("kred"),
        _ => PathBuf::from(format!("/tmp/kred-{}", uid())),
    }
}

/// The user's one lock file. The daemon that holds it writes its socket's
/// directory there.
fn lock_path() -> io::Result<PathBuf> {
    let dir = crate::config::state_dir().map_err(io::Error::other)?;
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    Ok(dir.join("daemon.lock"))
}

/// Where the last daemon to start put its socket. It may have stopped since.
fn running_dir() -> Option<PathBuf> {
    let dir = std::fs::read(lock_path().ok()?).ok()?;
    let dir = PathBuf::from(std::ffi::OsString::from_vec(dir));
    (dir.is_absolute() && dir.exists()).then_some(dir)
}

/// Fails unless the directory is private to this user. It is never repaired.
fn check_dir(dir: &Path) -> io::Result<()> {
    let metadata = dir.symlink_metadata()?;
    if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o7777 != 0o700 {
        return Err(io::Error::other(
            "it must be a directory that you own, with mode 0700",
        ));
    }
    Ok(())
}

fn bad_dir(dir: &Path, e: io::Error) -> Error {
    Error::internal(format!("unsafe socket directory {}: {e}", dir.display()))
}

/// Returns the other side's process ID, if it is this user's.
fn check_peer(stream: &UnixStream) -> io::Result<i32> {
    let peer = rustix::net::sockopt::socket_peercred(stream)?;
    if peer.uid.as_raw() == uid() {
        Ok(peer.pid.as_raw_nonzero().get())
    } else {
        Err(io::Error::other("the other side belongs to another user"))
    }
}

// Server

/// Permission to use part of some vaults for a limited time.
struct Grant {
    /// Where each vault is.
    places: BTreeMap<String, Place>,
    /// The canonical URIs of the only records it covers, to read. `None`
    /// covers whole vaults, to read and write.
    records: Option<HashSet<String>>,
    idle: Duration,
    used_at: Duration,
    expires_at: Duration,
}

impl Grant {
    fn is_current(&self, now: Duration) -> bool {
        now < self.expires_at && now < self.used_at + self.idle
    }

    fn needs_worker(&self) -> bool {
        let mut places = self.places.values();
        places.any(|p| p.backend == BackendKind::Keeper)
    }

    fn covers(&self, uri: &Uri, access: Access) -> bool {
        match &self.records {
            None => self.places.contains_key(uri.vault()),
            Some(records) => access == Access::Read && records.contains(&uri.record().to_string()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

/// What a grant is kept under. A new grant replaces the old one.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Vault(String),
    /// The manifest's real path.
    Manifest(String),
}

impl From<&Key> for audit::Subject {
    fn from(key: &Key) -> Self {
        match key {
            Key::Vault(vault) => audit::Subject {
                uri: Some(format!("kred://{}", crate::uri::encode_name(vault))),
                manifest: None,
            },
            Key::Manifest(path) => audit::Subject {
                uri: None,
                manifest: Some(path.clone()),
            },
        }
    }
}

/// How a URI's path may be read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Only as written.
    Exact,
    /// As written, or else with some `/` as part of a name.
    Typed,
}

/// A clock that also counts time asleep, unlike `Instant`.
fn now() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

#[derive(Default)]
struct State {
    grants: HashMap<Key, Grant>,
    worker: Option<Worker>,
    memory: Memory,
    /// The last purge that was asked for, until it is confirmed.
    purge: Option<Purge>,
    /// What the current request has used so far. All but the last succeeded.
    used: Vec<audit::Subject>,
}

/// A record that a person is asked to confirm deleting.
struct Purge {
    token: String,
    uri: String,
    uid: String,
    expires_at: Duration,
}

#[derive(Default)]
struct Daemon {
    state: Mutex<State>,
    connections: AtomicUsize,
}

/// Runs the daemon until it has no grants left.
pub fn serve() -> io::Result<()> {
    // Leave the terminal, so that Ctrl-C and closing it don't reach the daemon.
    rustix::process::setsid()?;
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let dir = socket_dir();
    match DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
        _ => check_dir(&dir)?,
    }
    let Some(mut lock) = lock(lock_path()?)? else {
        return Ok(()); // another daemon is running
    };
    let socket = dir.join("kred.sock");
    match std::fs::remove_file(&socket) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(&socket)?;
    lock.set_len(0)?;
    lock.write_all(dir.as_os_str().as_bytes())?;
    let _ = audit::tidy(); // a real problem shows at the first entry

    let daemon = Arc::new(Daemon::default());
    thread::spawn({
        let daemon = Arc::clone(&daemon);
        move || daemon.expire()
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let Ok(pid) = check_peer(&stream) else {
            continue;
        };
        let daemon = Arc::clone(&daemon);
        daemon.connections.fetch_add(1, Ordering::SeqCst);
        thread::spawn(move || {
            let _ = daemon.converse(&stream, pid);
            daemon.connections.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn lock(path: PathBuf) -> io::Result<Option<File>> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(file)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl Daemon {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drops grants as they expire, and exits when none have been left for a while.
    fn expire(&self) {
        let mut unused_since = now();
        loop {
            thread::sleep(Duration::from_secs(1));
            let mut state = self.state();
            let now = now();
            state.grants.retain(|key, grant| {
                let current = grant.is_current(now);
                if !current {
                    let _ = audit::record("expire", &[key.into()], "ok", None, None);
                }
                current
            });
            if self.connections.load(Ordering::SeqCst) > 0 {
                unused_since = now;
                continue;
            }
            if !state.grants.values().any(Grant::needs_worker) {
                state.worker = None; // it exits when its socket closes
            }
            if !state.grants.is_empty() {
                unused_since = now;
            } else if now - unused_since > LINGER {
                std::process::exit(0);
            }
        }
    }

    fn converse(&self, stream: &UnixStream, pid: i32) -> io::Result<()> {
        while let Some(message) = receive::<serde_json::Value>(stream)? {
            // Checked before the version and without the state's lock, so that
            // `kred lock` always works.
            if message["op"] == "lock" {
                let nothing = audit::Subject::default();
                let warning = audit::record("lock", &[nothing], "ok", None, Some(pid));
                let result = Ok(Reply::Done);
                send(stream, &Answer { result, warning })?;
                std::process::exit(0);
            }
            if message["op"] == "status" {
                let status = self.state().status();
                send(stream, &Answer::from(Ok(Reply::Status(status))))?;
                continue;
            }
            let answer = match serde_json::from_value::<Request>(message) {
                Ok(request) if request.version == VERSION => match request.op {
                    Op::Worker => {
                        let worker = Worker::new(receive_fd(stream)?.into())?;
                        self.state().worker = Some(worker);
                        Ok(Reply::Done).into()
                    }
                    op => self.state().handle(op, pid),
                },
                _ => Err(
                    Error::usage("the running daemon is a different version of kred")
                        .hint("run kred lock, then kred auth"),
                )
                .into(),
            };
            send(stream, &answer)?;
        }
        Ok(())
    }
}

impl State {
    /// Performs a request and records it. A write needs a working audit log.
    fn handle(&mut self, op: Op, pid: i32) -> Answer {
        let event = match op {
            Op::Grant { .. } => "grant",
            Op::Revoke { .. } => "revoke",
            Op::List { .. } => "list",
            Op::Get { .. } | Op::Resolve { .. } => "get",
            Op::Create { .. } => "create",
            Op::Update { .. } => "update",
            Op::Delete { .. } => "delete",
            Op::Confirm { .. } => "confirm",
            Op::Purge { .. } => "purge",
            Op::Worker | Op::Lock | Op::Status => unreachable!("handled by the connection"),
        };
        let writes = matches!(
            op,
            Op::Create { .. } | Op::Update { .. } | Op::Delete { .. } | Op::Purge { .. }
        );
        if writes && let Err(e) = audit::check() {
            let message = format!("nothing was changed, because the audit log failed: {e}");
            return Err(Error::internal(message)).into();
        }
        self.used.clear();
        let start = Instant::now();
        let result = self.run(op);
        if let Ok(Reply::NeedWorker) = result {
            return result.into(); // the client logs in and asks again
        }
        let outcome = match &result {
            Ok(_) => "ok".to_string(),
            Err(e) => e.code.name(),
        };
        let latency = Some(start.elapsed());
        let warning = audit::record(event, &self.used, &outcome, latency, Some(pid));
        Answer { result, warning }
    }

    fn status(&self) -> Status {
        let now = now();
        let current = self.grants.iter().filter(|(_, g)| g.is_current(now));
        let mut grants: Vec<GrantStatus> = current
            .map(|(key, grant)| {
                let (vault, manifest) = match key.clone() {
                    Key::Vault(vault) => (Some(vault), None),
                    Key::Manifest(path) => (None, Some(path)),
                };
                let ttl = grant.expires_at - now;
                GrantStatus {
                    vault,
                    manifest,
                    idle_secs_left: (grant.used_at + grant.idle - now).min(ttl).as_secs(),
                    ttl_secs_left: ttl.as_secs(),
                }
            })
            .collect();
        grants.sort_by(|a, b| (&a.manifest, &a.vault).cmp(&(&b.manifest, &b.vault)));
        Status {
            version: crate::PKG_VERSION.to_string(),
            grants,
        }
    }

    fn run(&mut self, op: Op) -> Response {
        self.perform(op).map_err(|e| {
            if e.code != Code::AuthRequired || e.hint.is_some() {
                return e;
            }
            // From the worker, not from `locked`: the Keeper session is over,
            // so every grant that needs it is.
            self.drop_worker();
            e.hint("run kred auth again")
        })
    }

    fn perform(&mut self, op: Op) -> Response {
        match op {
            Op::Grant {
                scope,
                idle_secs,
                ttl_secs,
            } => {
                let key = match &scope {
                    Scope::Vault(vault) => Key::Vault(vault.clone()),
                    Scope::Manifest { path, .. } => Key::Manifest(path.clone()),
                };
                self.used.push((&key).into());
                let config = Config::load()?;
                // A vault whose root has changed must be unlocked again.
                self.grants.retain(|_, grant| {
                    let mut places = grant.places.iter();
                    places.all(|(vault, place)| config.place(vault).is_ok_and(|p| p == *place))
                });
                let mut places = BTreeMap::new();
                let records = match scope {
                    Scope::Vault(vault) => {
                        places.insert(vault.clone(), config.place(&vault)?);
                        None
                    }
                    Scope::Manifest { records, .. } => {
                        for uri in &records {
                            let vault = parse(uri)?.vault().to_string();
                            let place = config.place(&vault)?;
                            places.insert(vault, place);
                        }
                        Some(records.into_iter().collect())
                    }
                };
                if places.values().any(|p| p.backend == BackendKind::Keeper) {
                    match &self.worker {
                        // So that `kred auth` always gives the current values.
                        Some(worker) if worker.is_alive() => worker.sync()?,
                        _ => {
                            self.drop_worker();
                            return Ok(Reply::NeedWorker);
                        }
                    }
                }
                let now = now();
                let grant = Grant {
                    places,
                    records,
                    idle: Duration::from_secs(idle_secs),
                    used_at: now,
                    expires_at: now + Duration::from_secs(ttl_secs),
                };
                self.grants.insert(key, grant);
                Ok(Reply::Done)
            }
            Op::Revoke { manifest } => {
                let key = Key::Manifest(manifest);
                if self.grants.remove(&key).is_some() {
                    self.used.push((&key).into());
                }
                Ok(Reply::Done)
            }
            Op::List { uri } => {
                let uri = parse(&uri)?;
                let (backend, place, reading) = self.authorize(&uri, Access::Read)?;
                let records = backend.list(place)?;
                list(&uri, &records, reading).map(Reply::Records)
            }
            Op::Get { uri } => {
                let uri = parse(&uri)?;
                let (backend, place, reading) = self.authorize(&uri, Access::Read)?;
                let records = backend.list(place)?;
                let record = backend.get(place, readable(resolve(&uri, &records, reading)?)?)?;
                read(&uri, &record).map(Reply::Record)
            }
            Op::Resolve { uris } => {
                let mut listed: HashMap<String, Vec<Summary>> = HashMap::new();
                // Each record is fetched once, so its fields are from one revision.
                let mut fetched: HashMap<String, KeeperRecord> = HashMap::new();
                let mut answers = Vec::new();
                for uri in &uris {
                    let uri = parse(uri)?;
                    let (backend, place, _) = self.authorize(&uri, Access::Read)?;
                    let mut answer = || {
                        if !listed.contains_key(uri.vault()) {
                            listed.insert(uri.vault().to_string(), backend.list(place)?);
                        }
                        let uid = readable(resolve(&uri, &listed[uri.vault()], Reading::Exact)?)?;
                        if !fetched.contains_key(uid) {
                            fetched.insert(uid.to_string(), backend.get(place, uid)?);
                        }
                        read(&uri, &fetched[uid])
                    };
                    answers.push(answer().map_err(|e| Error {
                        message: format!("{uri}: {}", e.message),
                        ..e
                    })?);
                }
                Ok(Reply::Resolved(answers))
            }
            Op::Create { uri, fields } => {
                fields.check_input()?;
                let uri = parse(&uri)?;
                let (backend, place, _) = self.authorize(&uri, Access::Write)?;
                let Some(Target::Path(names)) = uri.target() else {
                    return Err(Error::usage("name the record to create"));
                };
                let (name, folder) = names.split_last().expect("a path is never empty");
                backend.create(place, folder, name, KeeperRecord::create(&fields)?)?;
                Ok(Reply::Done)
            }
            Op::Update { uri, fields, unset } => {
                fields.check_input()?;
                let uri = parse(&uri)?;
                let (backend, place, reading) = self.authorize(&uri, Access::Write)?;
                let records = backend.list(place)?;
                let uid = &resolve(&uri, &records, reading)?.uid;
                backend.update(place, uid, &fields, &unset)?;
                Ok(Reply::Done)
            }
            Op::Delete { uri } => {
                let uri = parse(&uri)?;
                let (backend, place, reading) = self.authorize(&uri, Access::Write)?;
                let records = backend.list(place)?;
                let record = resolve(&uri, &records, reading)?;
                if is_trash(record) {
                    let e = Error::usage("this record is already in the trash");
                    return Err(e.hint("use kred purge to delete it permanently"));
                }
                let moved = Summary {
                    uid: record.uid.clone(),
                    folder: [&[TRASH.to_string()], &record.folder[..]].concat(),
                    name: backend.trash(place, &record.uid)?,
                    record: KeeperRecord::default(),
                };
                Ok(Reply::Moved(uri_of(uri.vault(), &moved)))
            }
            Op::Confirm { uri } => {
                let parsed = parse(&uri)?;
                let (backend, place, reading) = self.authorize(&parsed, Access::Write)?;
                let records = backend.list(place)?;
                let record = resolve(&parsed, &records, reading)?;
                let (name, uid) = (record.name.clone(), record.uid.clone());
                let token = random_token()?;
                self.purge = Some(Purge {
                    token: token.clone(),
                    uri,
                    uid,
                    expires_at: now() + CONFIRM,
                });
                Ok(Reply::Confirm { name, token })
            }
            Op::Purge { uri, token } => {
                let asked = self.purge.take(); // whatever happens, it is used up
                let parsed = parse(&uri)?;
                let (backend, place, _) = self.authorize(&parsed, Access::Write)?;
                let asked = asked
                    .filter(|p| p.token == token && p.uri == uri && now() < p.expires_at)
                    .ok_or_else(|| {
                        Error::new(Code::Denied, "this purge was not confirmed in time")
                            .hint("run kred purge again")
                    })?;
                backend.purge(place, &asked.uid)?;
                Ok(Reply::Done)
            }
            Op::Worker | Op::Lock | Op::Status => unreachable!("handled by the connection"),
        }
    }

    /// Stops the worker, and drops the grants that need it.
    fn drop_worker(&mut self) {
        self.worker = None;
        self.grants.retain(|_, grant| !grant.needs_worker());
    }

    /// The vault's backend and place, if a current grant covers the URI. Of
    /// several grants, only the narrowest is used, and so kept from going idle.
    fn authorize(&mut self, uri: &Uri, access: Access) -> Result<(&dyn Backend, &Place, Reading)> {
        let now = now();
        let covering = self.grants.iter_mut();
        let covering = covering.filter(|(_, g)| g.is_current(now) && g.covers(uri, access));
        let narrowest =
            covering.min_by_key(|(_, g)| g.records.as_ref().map_or(usize::MAX, HashSet::len));
        self.used.push(audit::Subject {
            uri: Some(uri.to_string()),
            manifest: match &narrowest {
                Some((Key::Manifest(path), _)) => Some(path.clone()),
                _ => None,
            },
        });
        let locked = || locked(uri.vault());
        let (_, grant) = narrowest.ok_or_else(locked)?;
        let place = &grant.places[uri.vault()];
        let backend: &dyn Backend = match place.backend {
            BackendKind::Keeper => self.worker.as_ref().ok_or_else(locked)?,
            BackendKind::Memory => &self.memory,
        };
        grant.used_at = now;
        let reading = match grant.records {
            Some(_) => Reading::Exact,
            None => Reading::Typed,
        };
        Ok((backend, place, reading))
    }
}

/// The error for a vault that has no grant.
pub fn locked(vault: &str) -> Error {
    Error::new(Code::AuthRequired, format!("vault {vault} is locked"))
        .hint(format!("run kred auth --vault '{vault}'"))
}

fn parse(uri: &str) -> Result<Uri> {
    Ok(Uri::parse_canonical(uri)?)
}

fn read(uri: &Uri, record: &KeeperRecord) -> Result<Contents> {
    let (fields, omitted) = match uri.field() {
        None => record.read_all()?,
        Some(name) => {
            let mut fields = crate::record::Fields::default();
            fields.insert(name.to_string(), record.read(name)?);
            (fields, Vec::new())
        }
    };
    Ok(Contents { fields, omitted })
}

fn is_trash(record: &Summary) -> bool {
    record.folder.first().is_some_and(|name| name == TRASH)
}

/// The UID of a record whose values may be read.
fn readable(record: &Summary) -> Result<&str> {
    if is_trash(record) {
        return Err(Error::new(Code::Denied, "this record is in the trash"));
    }
    Ok(&record.uid)
}

fn random_token() -> Result<String> {
    let mut bytes = [0u8; 16];
    let flags = rustix::rand::GetRandomFlags::empty();
    match rustix::rand::getrandom(&mut bytes, flags) {
        Ok(16) => Ok(format!("{:032x}", u128::from_ne_bytes(bytes))),
        _ => Err(Error::internal("cannot get random bytes")),
    }
}

fn path_of(record: &Summary) -> Vec<String> {
    let mut path = record.folder.clone();
    path.push(record.name.clone());
    path
}

/// The record's canonical URI, by ID if its names can't make one.
fn uri_of(vault: &str, record: &Summary) -> String {
    Uri::new(vault, Some(Target::Path(path_of(record))), None)
        .map_or_else(|_| uid_uri(vault, record), |uri| uri.to_string())
}

fn uid_uri(vault: &str, record: &Summary) -> String {
    format!("kred://{}/~{}", crate::uri::encode_name(vault), record.uid)
}

/// Finds the one record that a URI names. The path is read as written first.
/// Only if that names nothing, and `reading` allows it, are some of its `/`
/// read as part of a name.
fn resolve<'a>(uri: &Uri, records: &'a [Summary], reading: Reading) -> Result<&'a Summary> {
    let names = match uri.target() {
        None => return Err(Error::usage("the URI names a vault, not a record")),
        Some(Target::Uid(uid)) => {
            let found = records.iter().find(|r| r.uid == *uid);
            return found.ok_or_else(|| Error::new(Code::NotFound, "no such record"));
        }
        Some(Target::Path(names)) => names,
    };
    let exact: Vec<&Summary> = records.iter().filter(|r| path_of(r) == *names).collect();
    if let [first, _, ..] = exact[..] {
        let mut e = Error::new(
            Code::Ambiguous,
            format!("{} records are named {}", exact.len(), first.name),
        );
        e.candidates = exact.iter().map(|r| uid_uri(uri.vault(), r)).collect();
        return Err(e);
    }
    let matches = if exact.is_empty() && reading == Reading::Typed {
        let regrouped = records.iter().filter(|r| joins_to(names, &path_of(r)));
        regrouped.collect()
    } else {
        exact
    };
    match matches[..] {
        [] => Err(Error::new(Code::NotFound, format!("no record at {uri}"))),
        [one] => Ok(one),
        _ => {
            let message = format!("{} records match this path", matches.len());
            let mut e = Error::new(Code::Ambiguous, message);
            e.candidates = matches.iter().map(|r| uri_of(uri.vault(), r)).collect();
            Err(e)
        }
    }
}

/// Whether joining neighbours in `typed` with `/` can give `path`.
fn joins_to(typed: &[String], path: &[String]) -> bool {
    let mut rest = typed.iter();
    path.iter().all(|name| {
        let Some(first) = rest.next() else {
            return false;
        };
        let mut joined = first.clone();
        while joined.len() < name.len() {
            let Some(next) = rest.next() else {
                return false;
            };
            joined = format!("{joined}/{next}");
        }
        joined == *name
    }) && rest.next().is_none()
}

/// The records at or below a URI.
fn list(uri: &Uri, records: &[Summary], reading: Reading) -> Result<Vec<Listed>> {
    let below: Vec<&Summary> = match uri.target() {
        None => records.iter().collect(),
        Some(Target::Path(names)) if reading == Reading::Typed => {
            let below = records.iter().filter(|r| r.folder.starts_with(names));
            below.collect()
        }
        Some(_) => Vec::new(),
    };
    let found = if below.is_empty() && uri.target().is_some() {
        vec![resolve(uri, records, reading)?]
    } else {
        below
    };
    let listed = found.into_iter().map(|record| Listed {
        uri: uri_of(uri.vault(), record),
        path: path_of(record),
        fields: record.record.used_names(),
    });
    Ok(listed.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(uid: &str, path: &[&str]) -> Summary {
        let mut folder: Vec<String> = path.iter().map(|s| s.to_string()).collect();
        Summary {
            uid: uid.into(),
            name: folder.pop().unwrap(),
            folder,
            record: KeeperRecord::default(),
        }
    }

    fn resolved(uri: &str, records: &[Summary]) -> Result<String> {
        let uri = Uri::parse_typed(uri).unwrap();
        resolve(&uri, records, Reading::Typed).map(|r| r.uid.clone())
    }

    #[test]
    fn a_path_is_read_as_written_first() {
        let records = [
            summary("1", &["a", "b", "c"]),
            summary("2", &["a/b", "c"]),
            summary("3", &["a", "x/y"]),
        ];
        assert_eq!(resolved("kred://v/a/b/c", &records).unwrap(), "1");
        assert_eq!(resolved("kred://v/a%2Fb/c", &records).unwrap(), "2");
        assert_eq!(resolved("kred://v/a/x/y", &records).unwrap(), "3");
        assert_eq!(resolved("kred://v/~2", &records).unwrap(), "2");
        for uri in [
            "kred://v/a",
            "kred://v/a/x",
            "kred://v/a%2Fx/y",
            "kred://v/~9",
        ] {
            assert_eq!(resolved(uri, &records).unwrap_err().code, Code::NotFound);
        }

        let e = resolved("kred://v/a/b/c", &records[1..2]);
        assert_eq!(e.unwrap(), "2");
        let records = [summary("2", &["a/b", "c"]), summary("4", &["a", "b/c"])];
        let e = resolved("kred://v/a/b/c", &records).unwrap_err();
        assert_eq!(e.code, Code::Ambiguous);
        assert_eq!(e.candidates, ["kred://v/a%2Fb/c", "kred://v/a/b%2Fc"]);
    }

    #[test]
    fn duplicates_are_listed_by_id() {
        let records = [summary("1", &["a"]), summary("2", &["a"])];
        let e = resolved("kred://v/a", &records).unwrap_err();
        assert_eq!(e.code, Code::Ambiguous);
        assert_eq!(e.candidates, ["kred://v/~1", "kred://v/~2"]);
    }

    #[test]
    fn grants_expire_when_idle_and_at_their_limit() {
        let secs = Duration::from_secs;
        let grant = Grant {
            places: BTreeMap::new(),
            records: None,
            idle: secs(10),
            used_at: secs(100),
            expires_at: secs(105),
        };
        assert!(grant.is_current(secs(104)));
        assert!(!grant.is_current(secs(105)));
        let grant = Grant {
            expires_at: secs(1000),
            ..grant
        };
        assert!(grant.is_current(secs(109)));
        assert!(!grant.is_current(secs(110)));
    }
}
