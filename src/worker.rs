//! The daemon's side of the Keeper worker, and its login (section 7.2).

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json, json};

use crate::backend::{Backend, Summary};
use crate::config::Place;
use crate::keeper::KeeperRecord;
use crate::protocol::{receive, send};
use crate::record::Fields;
use crate::{Code, Error, Result};

/// Longer than any single request should take, including a full sync.
const TIMEOUT: Duration = Duration::from_secs(120);

/// All that the worker inherits from the user's environment.
const ENVIRONMENT: [&str; 6] = [
    "HOME",
    "USER",
    "LANG",
    "TERM",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// A worker that has logged in to Keeper.
pub struct Worker(UnixStream);

#[derive(Deserialize)]
struct Fetched {
    revision: i64,
    #[serde(flatten)]
    record: KeeperRecord,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Answer<T> {
    Ok(T),
    Error(Error),
}

fn cannot_run(python: &Path, e: &io::Error) -> Error {
    let message = format!(
        "cannot run the Keeper worker with {}: {e}",
        python.display()
    );
    Error::new(Code::Backend, message)
        .hint("run `uv sync --locked` in keeper-worker/, and check python in the host config")
}

/// Fails unless the interpreter has the worker installed. Doesn't log in.
pub fn check(python: &Path) -> Result<()> {
    let output = Command::new(python)
        .args(["-I", "-m", "kred_keeper_worker", "check"])
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|e| cannot_run(python, &e))?;
    if output.status.success() {
        return Ok(());
    }
    let e = io::Error::other("the worker is not installed there");
    Err(cannot_run(python, &e))
}

/// Starts a worker on the user's terminal, and returns its socket once the
/// login has finished.
pub fn login(python: &Path) -> Result<UnixStream> {
    let failed = |e| cannot_run(python, &e);
    let (ours, theirs) = UnixStream::pair().map_err(failed)?;
    // The worker must inherit this one descriptor.
    rustix::io::fcntl_setfd(&theirs, rustix::io::FdFlags::empty()).map_err(|e| failed(e.into()))?;
    let mut child = Command::new(python)
        .args(["-I", "-m", "kred_keeper_worker"])
        .arg(theirs.as_raw_fd().to_string())
        .current_dir("/")
        .env_clear()
        .envs(
            ENVIRONMENT
                .iter()
                .filter_map(|k| Some((k, std::env::var_os(k)?))),
        )
        .spawn()
        .map_err(failed)?;
    drop(theirs);
    match receive::<Answer<Json>>(&ours) {
        Ok(Some(Answer::Ok(_))) => Ok(ours),
        Ok(Some(Answer::Error(e))) => {
            let _ = child.wait();
            Err(e)
        }
        Ok(None) | Err(_) => {
            let _ = child.wait();
            Err(failed(io::Error::other("it stopped before logging in")))
        }
    }
}

impl Worker {
    pub fn new(stream: UnixStream) -> io::Result<Self> {
        stream.set_read_timeout(Some(TIMEOUT))?;
        Ok(Worker(stream))
    }

    /// Whether the worker process still has its end of the socket open.
    pub fn is_alive(&self) -> bool {
        use rustix::net::{RecvFlags, recv};
        let flags = RecvFlags::PEEK | RecvFlags::DONTWAIT;
        matches!(
            recv(self.0.as_fd(), &mut [0u8; 1], flags),
            Err(rustix::io::Errno::AGAIN)
        )
    }

    fn call<T: DeserializeOwned>(&self, request: impl Serialize) -> Result<T> {
        let answer = send(&self.0, &request).and_then(|()| receive::<Answer<T>>(&self.0));
        match answer {
            Ok(Some(Answer::Ok(value))) => Ok(value),
            Ok(Some(Answer::Error(e))) => Err(e),
            Ok(None) | Err(_) => {
                // A late answer must not be taken for the next one.
                let _ = self.0.shutdown(std::net::Shutdown::Both);
                Err(
                    Error::new(Code::Backend, "the Keeper worker stopped or did not answer")
                        .hint("run kred auth again"),
                )
            }
        }
    }
}

impl Backend for Worker {
    fn sync(&self) -> Result<()> {
        self.call(json!({"op": "sync"}))
    }

    fn list(&self, place: &Place) -> Result<Vec<Summary>> {
        self.call(json!({"op": "list", "root": place.root, "nested": place.nested}))
    }

    fn get(&self, place: &Place, uid: &str) -> Result<KeeperRecord> {
        let request = json!({"op": "get", "root": place.root, "nested": place.nested, "uid": uid});
        self.call::<Fetched>(request).map(|f| f.record)
    }

    fn create(
        &self,
        place: &Place,
        folder: &[String],
        name: &str,
        record: KeeperRecord,
    ) -> Result<()> {
        #[derive(Serialize)]
        struct Create<'a> {
            op: &'static str,
            root: &'a [String],
            nested: &'a [Vec<String>],
            folder: &'a [String],
            name: &'a str,
            record: &'a KeeperRecord,
        }
        self.call::<String>(Create {
            op: "create",
            root: &place.root,
            nested: &place.nested,
            folder,
            name,
            record: &record,
        })
        .map(drop)
    }

    /// Reads the record from Keeper, changes it, and writes it back only if
    /// nobody else changed it in between.
    fn update(&self, place: &Place, uid: &str, fields: &Fields, unset: &[String]) -> Result<()> {
        #[derive(Serialize)]
        struct Update<'a> {
            op: &'static str,
            root: &'a [String],
            nested: &'a [Vec<String>],
            uid: &'a str,
            revision: i64,
            fields: &'a [Map<String, Json>],
            custom: &'a [Map<String, Json>],
        }
        let request = json!({"op": "get", "root": place.root, "nested": place.nested, "uid": uid, "fresh": true});
        let Fetched {
            revision,
            mut record,
        } = self.call(request)?;
        record.update(fields, unset)?;
        self.call::<()>(Update {
            op: "update",
            root: &place.root,
            nested: &place.nested,
            uid,
            revision,
            fields: &record.fields,
            custom: &record.custom,
        })
    }

    fn trash(&self, place: &Place, uid: &str) -> Result<String> {
        self.call(json!({"op": "trash", "root": place.root, "nested": place.nested, "uid": uid}))
    }

    fn purge(&self, place: &Place, uid: &str) -> Result<()> {
        self.call(json!({"op": "purge", "root": place.root, "nested": place.nested, "uid": uid}))
    }
}
