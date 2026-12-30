//! `kred://` URIs (section 3 of the spec).
//!
//! Each record path has exactly one canonical spelling, which `Display`
//! prints. [`Uri::parse_canonical`] accepts only that spelling, for manifests.
//! [`Uri::parse_typed`] also accepts names typed without encoding, for the
//! command line. Both split the path at every `/`; trying other splits needs
//! the vault's contents, so it isn't done here.

use std::fmt;

use crate::record::is_field_name;

const SCHEME: &str = "kred://";

/// A parsed URI. Names are decoded.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Uri {
    vault: String,
    target: Option<Target>,
    field: Option<String>,
}

/// What a URI selects within its vault.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    /// Folder names, then the record name. Never empty.
    Path(Vec<String>),
    /// The backend's ID for a record.
    Uid(String),
}

/// Why a URI was rejected, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// 1-based position of the offending character.
    pub position: usize,
    pub reason: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at character {}", self.reason, self.position)
    }
}

impl std::error::Error for ParseError {}

impl From<ParseError> for crate::Error {
    fn from(e: ParseError) -> Self {
        crate::Error::usage(e.to_string())
    }
}

/// A rejection at a byte offset, before conversion to a character position.
type Reject = (usize, String);

impl Uri {
    /// Builds a URI from decoded parts. Fails if any part is empty or invalid.
    pub fn new(
        vault: impl Into<String>,
        target: Option<Target>,
        field: Option<String>,
    ) -> Result<Self, String> {
        let vault = vault.into();
        if vault.is_empty() {
            return Err("empty vault name".into());
        }
        match &target {
            Some(Target::Path(names)) if names.is_empty() || names.iter().any(String::is_empty) => {
                return Err("empty name".into());
            }
            Some(Target::Uid(uid)) if uid.is_empty() || !uid.bytes().all(is_uid_byte) => {
                return Err("invalid record ID".into());
            }
            _ => {}
        }
        if let Some(field) = &field {
            if target.is_none() {
                return Err("a field needs a record".into());
            }
            if !is_field_name(field) {
                return Err("invalid field name".into());
            }
        }
        Ok(Uri {
            vault,
            target,
            field,
        })
    }

    /// Parses a URI in its one canonical spelling.
    pub fn parse_canonical(input: &str) -> Result<Self, ParseError> {
        let uri = parse(input, false).map_err(|e| locate(input, e))?;
        let canonical = uri.to_string();
        if canonical != input {
            let at = canonical
                .bytes()
                .zip(input.bytes())
                .take_while(|(a, b)| a == b)
                .count();
            let reason = format!("not canonical (write {canonical})");
            return Err(locate(input, (at, reason)));
        }
        Ok(uri)
    }

    /// Parses a URI as typed on the command line. Names after the vault may be
    /// unencoded, except for `#`, `%`, and a `~` at the start.
    pub fn parse_typed(input: &str) -> Result<Self, ParseError> {
        parse(input, true).map_err(|e| locate(input, e))
    }

    pub fn vault(&self) -> &str {
        &self.vault
    }

    pub fn target(&self) -> Option<&Target> {
        self.target.as_ref()
    }

    pub fn field(&self) -> Option<&str> {
        self.field.as_deref()
    }

    /// The same URI without its field.
    pub fn record(&self) -> Uri {
        Uri {
            field: None,
            ..self.clone()
        }
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}", encode_name(&self.vault))?;
        match &self.target {
            Some(Target::Uid(uid)) => write!(f, "/~{uid}")?,
            Some(Target::Path(names)) => {
                for name in names {
                    write!(f, "/{}", encode_name(name))?;
                }
            }
            None => {}
        }
        if let Some(field) = &self.field {
            write!(f, "#{field}")?;
        }
        Ok(())
    }
}

/// Parses a canonical path of names, such as a Keeper vault's `root`. The
/// empty string is the empty path.
pub fn parse_path(input: &str) -> Result<Vec<String>, ParseError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for (at, part) in split_at_slashes(input) {
        let name = decode_name(part, false).map_err(|(i, e)| locate(input, (at + i, e)))?;
        let canonical = encode_name(&name);
        if canonical != part {
            let reason = format!("not canonical (write {canonical})");
            return Err(locate(input, (at, reason)));
        }
        names.push(name);
    }
    Ok(names)
}

/// Percent-encodes a name in its canonical form.
pub fn encode_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for (i, b) in name.bytes().enumerate() {
        if is_unreserved(b) || (b == b'~' && i > 0) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse(input: &str, typed: bool) -> Result<Uri, Reject> {
    if !input.starts_with(SCHEME) {
        let at = input
            .bytes()
            .zip(SCHEME.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        return Err((at, format!("expected {SCHEME}")));
    }
    let (before_field, field) = match input.split_once('#') {
        Some((rest, field)) => (rest, Some(field)),
        None => (input, None),
    };

    let mut parts =
        split_at_slashes(&before_field[SCHEME.len()..]).map(|(at, part)| (at + SCHEME.len(), part));
    let (at, vault) = parts.next().expect("split yields at least one part");
    let vault = decode_name(vault, false).map_err(|(i, e)| (at + i, format!("vault name: {e}")))?;

    let parts: Vec<(usize, &str)> = parts.collect();
    let target = match parts.as_slice() {
        [] => None,
        [(at, uid_ref), rest @ ..] if uid_ref.starts_with('~') => {
            let uid = &uid_ref[1..];
            if uid.is_empty() {
                return Err((*at, "empty record ID".into()));
            }
            if let Some(i) = uid.bytes().position(|b| !is_uid_byte(b)) {
                return Err((at + 1 + i, "invalid character in record ID".into()));
            }
            if let Some((next, _)) = rest.first() {
                return Err((next - 1, "unexpected / after a record ID".into()));
            }
            Some(Target::Uid(uid.to_string()))
        }
        names => {
            let names = names
                .iter()
                .map(|(at, name)| decode_name(name, typed).map_err(|(i, e)| (at + i, e)))
                .collect::<Result<_, _>>()?;
            Some(Target::Path(names))
        }
    };

    if let Some(field) = field {
        let hash = before_field.len();
        if target.is_none() {
            return Err((hash, "a field needs a record".into()));
        }
        if !is_field_name(field) {
            return Err((hash + 1, "invalid field name".into()));
        }
    }
    Ok(Uri {
        vault,
        target,
        field: field.map(str::to_string),
    })
}

/// Splits at every `/`, yielding each part with its byte offset.
fn split_at_slashes(s: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut at = 0;
    s.split('/').map(move |part| {
        let start = at;
        at += part.len() + 1;
        (start, part)
    })
}

fn decode_name(part: &str, typed: bool) -> Result<String, Reject> {
    if part.is_empty() {
        return Err((0, "empty name".into()));
    }
    let bytes = part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    // Input offset of each output byte, to locate invalid UTF-8.
    let mut offsets = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        offsets.push(i);
        if b == b'%' {
            let decoded = bytes
                .get(i + 1..i + 3)
                .and_then(|hex| Some(hex_value(hex[0])? << 4 | hex_value(hex[1])?))
                .ok_or_else(|| (i, "bad % sequence".to_string()))?;
            out.push(decoded);
            i += 3;
            continue;
        }
        if b == b'~' && i == 0 {
            return Err((i, "a leading ~ must be written %7E".into()));
        }
        if !typed && !is_unreserved(b) && b != b'~' {
            return Err((i, "character must be percent-encoded".into()));
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).map_err(|e| {
        let at = offsets[e.utf8_error().valid_up_to()];
        (at, "invalid UTF-8".to_string())
    })
}

fn locate(input: &str, (offset, reason): Reject) -> ParseError {
    let before = input.char_indices().take_while(|(i, _)| *i < offset);
    ParseError {
        position: before.count() + 1,
        reason,
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')
}

fn is_uid_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn hex_value(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn path(names: &[&str]) -> Option<Target> {
        Some(Target::Path(names.iter().map(|s| s.to_string()).collect()))
    }

    fn rejected(result: Result<Uri, ParseError>) -> (usize, String) {
        let e = result.unwrap_err();
        (e.position, e.reason)
    }

    #[test]
    fn parses_canonical() {
        let uri = Uri::parse_canonical("kred://MyCo%2Fprd/Work/Acme%20API#app_id").unwrap();
        assert_eq!(uri.vault(), "MyCo/prd");
        assert_eq!(uri.target(), path(&["Work", "Acme API"]).as_ref());
        assert_eq!(uri.field(), Some("app_id"));

        let uri = Uri::parse_canonical("kred://personal").unwrap();
        assert_eq!((uri.target(), uri.field()), (None, None));

        let uri = Uri::parse_canonical("kred://personal/~aB-_9#login").unwrap();
        assert_eq!(uri.target(), Some(&Target::Uid("aB-_9".into())));
    }

    #[test]
    fn a_leading_tilde_is_encoded() {
        let uri = Uri::new("v", path(&["~a~b"]), None).unwrap();
        assert_eq!(uri.to_string(), "kred://v/%7Ea~b");
        assert_eq!(Uri::parse_canonical("kred://v/%7Ea~b").unwrap(), uri);
    }

    #[test]
    fn only_one_spelling_is_canonical() {
        for (input, position) in [
            ("kred://v/a%2fb", 13),     // lowercase hex
            ("kred://v/%61", 10),       // needlessly encoded
            ("kred://v/a%7Eb", 11),     // ~ is encoded only at the start
            ("kred://v/a b", 11),       // unencoded space
            ("kred://%76/a", 8),        // in the vault
            ("kred://v/caf\u{e9}", 13), // unencoded non-ASCII
        ] {
            let (at, _) = rejected(Uri::parse_canonical(input));
            assert_eq!(at, position, "{input}");
        }
    }

    #[test]
    fn rejects_invalid_input_with_a_position() {
        for (input, position, reason) in [
            ("", 1, "expected kred://"),
            ("kred:/v", 7, "expected kred://"),
            ("kred://", 8, "vault name: empty name"),
            ("kred:///a", 8, "vault name: empty name"),
            ("kred://v/", 10, "empty name"),
            ("kred://v/a/", 12, "empty name"),
            ("kred://v/a//b", 12, "empty name"),
            ("kred://v/a%2", 11, "bad % sequence"),
            ("kred://v/a%zz", 11, "bad % sequence"),
            ("kred://v/a%+1", 11, "bad % sequence"),
            ("kred://v/a%FF", 11, "invalid UTF-8"),
            ("kred://v#f", 9, "a field needs a record"),
            ("kred://v/a#", 12, "invalid field name"),
            ("kred://v/a#b%20c", 12, "invalid field name"),
            ("kred://v/a#b#c", 12, "invalid field name"),
            ("kred://v/~", 10, "empty record ID"),
            ("kred://v/~a.b", 12, "invalid character in record ID"),
            ("kred://v/~a/b", 12, "unexpected / after a record ID"),
            ("kred://v/a/~b", 12, "a leading ~ must be written %7E"),
            (
                "kred://~v/a",
                8,
                "vault name: a leading ~ must be written %7E",
            ),
        ] {
            let expected = (position, reason.to_string());
            assert_eq!(rejected(Uri::parse_canonical(input)), expected, "{input}");
            assert_eq!(rejected(Uri::parse_typed(input)), expected, "{input}");
        }
    }

    #[test]
    fn positions_count_characters_not_bytes() {
        let (at, _) = rejected(Uri::parse_typed("kred://v/caf\u{e9}/%"));
        assert_eq!(at, 15);
    }

    #[test]
    fn typed_names_may_be_unencoded() {
        let uri = Uri::parse_typed("kred://MyCo%2Fprd/My Work/caf\u{e9} (1)#login").unwrap();
        assert_eq!(uri.target(), path(&["My Work", "caf\u{e9} (1)"]).as_ref());
        assert_eq!(
            uri.to_string(),
            "kred://MyCo%2Fprd/My%20Work/caf%C3%A9%20%281%29#login"
        );
        // The vault must still be encoded.
        assert!(Uri::parse_typed("kred://My Co/a").is_err());
    }

    #[test]
    fn parses_root_paths() {
        assert_eq!(parse_path("").unwrap(), Vec::<String>::new());
        assert_eq!(parse_path("MyCo/a%2Fb").unwrap(), ["MyCo", "a/b"]);
        assert_eq!(parse_path("MyCo/").unwrap_err().position, 6);
        assert_eq!(parse_path("MyCo/a%2fb").unwrap_err().position, 6);
    }

    fn any_uri() -> impl Strategy<Value = Uri> {
        let name = || {
            prop_oneof![
                "[ -~]{1,12}",
                any::<String>().prop_filter("not empty", |s| !s.is_empty())
            ]
        };
        let target = prop_oneof![
            prop::collection::vec(name(), 1..5).prop_map(Target::Path),
            "[A-Za-z0-9_-]{1,22}".prop_map(Target::Uid),
        ];
        let field = prop::option::of("[A-Za-z_][A-Za-z0-9_.]{0,8}");
        (name(), prop::option::of((target, field))).prop_map(|(vault, rest)| {
            let (target, field) = match rest {
                Some((target, field)) => (Some(target), field),
                None => (None, None),
            };
            Uri::new(vault, target, field).unwrap()
        })
    }

    proptest! {
        #[test]
        fn round_trips(uri in any_uri()) {
            let text = uri.to_string();
            prop_assert_eq!(Uri::parse_canonical(&text).unwrap(), uri.clone());
            prop_assert_eq!(Uri::parse_typed(&text).unwrap(), uri);
        }

        /// Anything that parses as canonical is what its value prints as.
        #[test]
        fn accepted_text_is_the_only_spelling(text in "kred://[a-c%2F~/# .é]{1,12}") {
            if let Ok(uri) = Uri::parse_canonical(&text) {
                prop_assert_eq!(uri.to_string(), text);
            }
        }

        #[test]
        fn never_panics(text in any::<String>()) {
            let _ = Uri::parse_typed(&text);
            let _ = Uri::parse_typed(&format!("kred://{text}"));
            let _ = Uri::parse_canonical(&format!("kred://{text}"));
        }
    }
}
