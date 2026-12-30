//! Errors, by the codes in section 4.2 of the spec.
//!
//! Messages never contain credential values.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Code {
    /// Unexpected failure.
    Internal,
    /// Bad arguments or input.
    Usage,
    /// No such record or field.
    NotFound,
    /// No current grant covers the request.
    AuthRequired,
    /// The backend refused access.
    Denied,
    /// Duplicate, or changed elsewhere.
    Conflict,
    /// More than one match.
    Ambiguous,
    /// Vault not in the host config.
    UnmappedVault,
    /// Manifest not approved.
    NotAllowed,
    /// The backend or field type can't do this.
    Unsupported,
    /// Backend or network failure.
    Backend,
}

impl Code {
    /// The code as printed, such as `NOT_FOUND`.
    pub fn name(self) -> String {
        let json = serde_json::to_value(self).expect("a code is a string");
        json.as_str().unwrap_or_default().to_string()
    }

    pub fn exit_status(self) -> u8 {
        match self {
            Code::Internal => 1,
            Code::Usage => 64,
            Code::NotFound => 80,
            Code::AuthRequired => 81,
            Code::Denied => 82,
            Code::Conflict => 83,
            Code::Ambiguous => 84,
            Code::UnmappedVault => 85,
            Code::NotAllowed => 86,
            Code::Unsupported => 87,
            Code::Backend => 88,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    pub code: Code,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// URIs that would resolve an ambiguity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Error {
            code,
            message: message.into(),
            hint: None,
            candidates: Vec::new(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Error::new(Code::Usage, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Error::new(Code::Internal, message)
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}
