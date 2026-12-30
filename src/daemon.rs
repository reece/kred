//! The background process that holds grants and the Keeper worker (section 7),
//! and the client side of its socket.

use std::collections::HashMap;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use rustix::fs::{FlockOperation, flock};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use crate::config::Config;
use crate::keeper::KeeperRecord;
use crate::protocol::{Listed, Op, Reply, Request, Response, VERSION, receive, send};
use crate::uri::Target;
use crate::worker::{Summary, Worker};
use crate::{Code, Error, Result, Uri};

/// How long the daemon stays with no grants and no connections.
const LINGER: Duration = Duration::from_secs(10);

const START_TIMEOUT: Duration = Duration::from_secs(5);

// Client

/// A connection to the daemon.
pub struct Client(UnixStream);

impl Client {
    /// Connects to a running daemon, or returns `None` if there is none.
    pub fn connect() -> Result<Option<Self>> {
        let dir = socket_dir();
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
        let lost = |e: io::Error| Error::internal(format!("lost the daemon: {e}"));
        let version = VERSION;
        send(&self.0, &Request { version, op }).map_err(lost)?;
        receive::<Response>(&self.0)
            .map_err(lost)?
            .unwrap_or_else(|| Err(lost(io::Error::other("it closed the connection"))))
    }

    /// Hands a logged-in worker's socket to the daemon.
    pub fn attach_worker(&self, worker: &UnixStream) -> Response {
        let lost = |e: io::Error| Error::internal(format!("lost the daemon: {e}"));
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
        receive::<Response>(&self.0)
            .map_err(lost)?
            .unwrap_or_else(|| Err(lost(io::Error::other("it closed the connection"))))
    }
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

fn check_peer(stream: &UnixStream) -> io::Result<()> {
    let peer = rustix::net::sockopt::socket_peercred(stream)?;
    if peer.uid.as_raw() == uid() {
        Ok(())
    } else {
        Err(io::Error::other("the other side belongs to another user"))
    }
}

// Server

struct Grant {
    root: Vec<String>,
    idle: Duration,
    used_at: Duration,
    expires_at: Duration,
}

impl Grant {
    fn is_current(&self, now: Duration) -> bool {
        now < self.expires_at && now < self.used_at + self.idle
    }
}

/// A clock that also counts time asleep, unlike `Instant`.
fn now() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

#[derive(Default)]
struct State {
    grants: HashMap<String, Grant>,
    worker: Option<Worker>,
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
    let Some(_lock) = lock(dir.join("kred.lock"))? else {
        return Ok(()); // another daemon is running
    };
    let socket = dir.join("kred.sock");
    match std::fs::remove_file(&socket) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(&socket)?;

    let daemon = Arc::new(Daemon::default());
    thread::spawn({
        let daemon = Arc::clone(&daemon);
        move || daemon.expire()
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if check_peer(&stream).is_err() {
            continue;
        }
        let daemon = Arc::clone(&daemon);
        daemon.connections.fetch_add(1, Ordering::SeqCst);
        thread::spawn(move || {
            let _ = daemon.converse(&stream);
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
            state.grants.retain(|_, grant| grant.is_current(now));
            if !state.grants.is_empty() || self.connections.load(Ordering::SeqCst) > 0 {
                unused_since = now;
            } else {
                // The worker exits when its socket closes.
                state.worker = None;
                if now - unused_since > LINGER {
                    std::process::exit(0);
                }
            }
        }
    }

    fn converse(&self, stream: &UnixStream) -> io::Result<()> {
        while let Some(message) = receive::<serde_json::Value>(stream)? {
            // Checked before the version and without the state's lock, so that
            // `kred lock` always works.
            if message["op"] == "lock" {
                send(stream, &Response::Ok(Reply::Done))?;
                std::process::exit(0);
            }
            let response = match serde_json::from_value::<Request>(message) {
                Ok(request) if request.version == VERSION => match request.op {
                    Op::Worker => {
                        let worker = Worker::new(receive_fd(stream)?.into())?;
                        self.state().worker = Some(worker);
                        Ok(Reply::Done)
                    }
                    op => self.state().handle(op),
                },
                _ => Err(
                    Error::usage("the running daemon is a different version of kred")
                        .hint("run kred lock, then kred auth"),
                ),
            };
            send(stream, &response)?;
        }
        Ok(())
    }
}

impl State {
    fn handle(&mut self, op: Op) -> Response {
        self.perform(op).map_err(|e| {
            if e.code != Code::AuthRequired || e.hint.is_some() {
                return e;
            }
            // From the worker, not from `locked`: the Keeper session is over,
            // so every grant is.
            self.worker = None;
            self.grants.clear();
            e.hint("run kred auth again")
        })
    }

    fn perform(&mut self, op: Op) -> Response {
        match op {
            Op::Grant {
                vault,
                idle_secs,
                ttl_secs,
            } => {
                let root = Config::load()?.root(&vault)?;
                if !self.worker.as_ref().is_some_and(Worker::is_alive) {
                    self.worker = None;
                    self.grants.clear();
                    return Ok(Reply::NeedWorker);
                }
                let now = now();
                let grant = Grant {
                    root,
                    idle: Duration::from_secs(idle_secs),
                    used_at: now,
                    expires_at: now + Duration::from_secs(ttl_secs),
                };
                self.grants.insert(vault, grant);
                Ok(Reply::Done)
            }
            Op::List { uri } => {
                let uri = parse(&uri)?;
                let (worker, root) = self.authorize(uri.vault())?;
                let records = worker.list(root)?;
                list(&uri, &records).map(Reply::Records)
            }
            Op::Get { uri } => {
                let uri = parse(&uri)?;
                let (worker, root) = self.authorize(uri.vault())?;
                let records = worker.list(root)?;
                let record = worker.get(root, &resolve(&uri, &records)?.uid)?;
                let (fields, omitted) = match uri.field() {
                    None => record.read_all()?,
                    Some(name) => {
                        let mut fields = crate::record::Fields::default();
                        fields.insert(name.to_string(), record.read(name)?);
                        (fields, Vec::new())
                    }
                };
                Ok(Reply::Record { fields, omitted })
            }
            Op::Create { uri, fields } => {
                fields.check_input()?;
                let uri = parse(&uri)?;
                let (worker, root) = self.authorize(uri.vault())?;
                let Some(Target::Path(names)) = uri.target() else {
                    return Err(Error::usage("name the record to create"));
                };
                let (name, folder) = names.split_last().expect("a path is never empty");
                worker.create(root, folder, name, &KeeperRecord::create(&fields)?)?;
                Ok(Reply::Done)
            }
            Op::Update { uri, fields, unset } => {
                fields.check_input()?;
                let uri = parse(&uri)?;
                let (worker, root) = self.authorize(uri.vault())?;
                let records = worker.list(root)?;
                let uid = &resolve(&uri, &records)?.uid;
                worker.update(root, uid, |record| record.update(&fields, &unset))?;
                Ok(Reply::Done)
            }
            Op::Worker | Op::Lock => unreachable!("handled by the connection"),
        }
    }

    /// The worker and the vault's root, if a current grant covers the vault.
    fn authorize(&mut self, vault: &str) -> Result<(&Worker, &[String])> {
        let now = now();
        match (&self.worker, self.grants.get_mut(vault)) {
            (Some(worker), Some(grant)) if grant.is_current(now) => {
                grant.used_at = now;
                Ok((worker, &grant.root))
            }
            _ => Err(locked(vault)),
        }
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
/// Only if that names nothing are some of its `/` read as part of a name.
fn resolve<'a>(uri: &Uri, records: &'a [Summary]) -> Result<&'a Summary> {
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
    let matches = if exact.is_empty() {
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
fn list(uri: &Uri, records: &[Summary]) -> Result<Vec<Listed>> {
    let below: Vec<&Summary> = match uri.target() {
        None => records.iter().collect(),
        Some(Target::Path(names)) => {
            let below = records.iter().filter(|r| r.folder.starts_with(names));
            below.collect()
        }
        Some(Target::Uid(_)) => Vec::new(),
    };
    let found = if below.is_empty() && uri.target().is_some() {
        vec![resolve(uri, records)?]
    } else {
        below
    };
    let listed = found.into_iter().map(|record| Listed {
        uri: uri_of(uri.vault(), record),
        path: path_of(record),
        fields: record.record.names(),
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
        resolve(&Uri::parse_typed(uri).unwrap(), records).map(|r| r.uid.clone())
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
            root: vec![],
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
