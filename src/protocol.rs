//! Messages between the command line, the daemon, and the Keeper worker.
//!
//! Every message is JSON with a 4-byte big-endian length.

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::record::Fields;

pub const VERSION: u32 = 4;

const MAX_MESSAGE: u32 = 256 << 20;

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub version: u32,
    #[serde(flatten)]
    pub op: Op,
}

/// `uri` is always in canonical form.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Op {
    Grant {
        scope: Scope,
        idle_secs: u64,
        ttl_secs: u64,
    },
    /// One byte that carries the worker's socket follows this message.
    Worker,
    /// The format of this request and the next, and of their answers, must
    /// never change, so that they work across versions.
    Lock,
    Status,
    /// Drops the grant for a manifest, given by its real path.
    Revoke {
        manifest: String,
    },
    List {
        uri: String,
    },
    Get {
        uri: String,
    },
    /// Reads several records or fields, each only as its URI is written.
    Resolve {
        uris: Vec<String>,
    },
    Create {
        uri: String,
        fields: Fields,
    },
    Update {
        uri: String,
        fields: Fields,
        unset: Vec<String>,
    },
    /// Moves a record to the trash.
    Delete {
        uri: String,
    },
    /// Finds a record to purge, for the person to confirm.
    Confirm {
        uri: String,
    },
    /// Deletes the record that `token` was given for.
    Purge {
        uri: String,
        token: String,
    },
}

/// What a grant covers.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// A whole vault, to read and write.
    Vault(String),
    /// The records that a manifest names, to read.
    Manifest { path: String, records: Vec<String> },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// The grant needs a Keeper login first.
    NeedWorker,
    Records(Vec<Listed>),
    Record(Contents),
    /// One for each URI, in order.
    Resolved(Vec<Contents>),
    Status(Status),
    /// The record's canonical URI in the trash.
    Moved(String),
    Confirm {
        name: String,
        /// Allows one purge of this record.
        token: String,
    },
}

/// What a URI gives: every field of a record, or only the one it names.
#[derive(Serialize, Deserialize)]
pub struct Contents {
    pub fields: Fields,
    /// Names of fields that can't be read.
    pub omitted: Vec<String>,
}

/// A record in `kred ls`.
#[derive(Serialize, Deserialize)]
pub struct Listed {
    pub uri: String,
    /// Decoded folder names, then the record's name.
    pub path: Vec<String>,
    pub fields: Vec<String>,
}

/// The daemon's version and its current grants.
#[derive(Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub grants: Vec<GrantStatus>,
}

#[derive(Serialize, Deserialize)]
pub struct GrantStatus {
    /// Set for a grant to a whole vault.
    pub vault: Option<String>,
    /// Set for a grant to a manifest's records.
    pub manifest: Option<String>,
    pub idle_secs_left: u64,
    pub ttl_secs_left: u64,
}

pub type Response = crate::Result<Reply>;

/// What the daemon sends back.
#[derive(Serialize, Deserialize)]
pub struct Answer {
    pub result: Response,
    /// Something to tell the user even if the request succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl From<Response> for Answer {
    fn from(result: Response) -> Self {
        Answer {
            result,
            warning: None,
        }
    }
}

pub fn send(mut stream: impl Write, message: &impl Serialize) -> io::Result<()> {
    let mut body = Zeroizing::new(vec![0; 4]);
    serde_json::to_writer(&mut *body, message)?;
    let size = u32::try_from(body.len() - 4).map_err(io::Error::other)?;
    body[..4].copy_from_slice(&size.to_be_bytes());
    stream.write_all(&body)
}

/// Returns `None` if the other side closed the connection between messages.
pub fn receive<T: DeserializeOwned>(mut stream: impl Read) -> io::Result<Option<T>> {
    let mut size = [0; 4];
    match stream.read_exact(&mut size) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    let size = u32::from_be_bytes(size);
    if size > MAX_MESSAGE {
        return Err(io::Error::other("message too large"));
    }
    let mut body = Zeroizing::new(vec![0; size as usize]);
    stream.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}
