//! `kred.toml`: which records become which environment variables, and the
//! approval that a manifest needs before use (section 5 of the spec).

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::protocol::Contents;
use crate::record::Value;
use crate::{Code, Error, Result, Uri};

pub const FILE_NAME: &str = "kred.toml";

/// Variables that can change what code runs. A final `*` matches any ending.
/// The list can't be complete: reading a manifest before approving it is the
/// real protection.
const REJECTED: [&str; 14] = [
    "PATH",
    "IFS",
    "ENV",
    "BASH_ENV",
    "PROMPT_COMMAND",
    "LD_*",
    "DYLD_*",
    "PYTHON*",
    "PERL5*",
    "RUBYOPT",
    "RUBYLIB",
    "NODE_OPTIONS",
    "NODE_PATH",
    "JAVA_TOOL_OPTIONS",
];

/// Environment variables, by name.
pub type Variables = BTreeMap<String, SecretString>;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tables {
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    expand: BTreeMap<String, String>,
}

/// A manifest as read from its file, once.
#[derive(Debug)]
pub struct Manifest {
    /// The file's real path.
    path: String,
    sha256: String,
    /// Variable names, each with the URI of a field.
    pub env: BTreeMap<String, Uri>,
    /// Prefixes, each with the URI of a record that supplies every field.
    pub expand: Vec<(String, Uri)>,
}

#[derive(Serialize, Deserialize)]
struct Approval {
    path: String,
    sha256: String,
}

impl Manifest {
    /// Reads the given file, or the nearest `kred.toml` in the working
    /// directory or its parents.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let path = real_path(&locate(path)?)?;
        let bytes = fs::read(&path).map_err(|e| Error::usage(format!("{path}: {e}")))?;
        Self::parse(&path, &bytes).map_err(|e| in_file(&path, e))
    }

    /// As [`Manifest::load`], but fails unless the file is approved as it is now.
    pub fn load_allowed(path: Option<&Path>) -> Result<Self> {
        let manifest = Self::load(path)?;
        let approval = fs::read(approval_path(&manifest.path)?).ok();
        let approval = approval.and_then(|json| serde_json::from_slice::<Approval>(&json).ok());
        let problem = match approval {
            Some(a) if a.path == manifest.path && a.sha256 == manifest.sha256 => {
                return Ok(manifest);
            }
            Some(_) => "has changed since it was approved",
            None => "is not approved",
        };
        let message = format!("{} {problem}", manifest.path);
        Err(Error::new(Code::NotAllowed, message)
            .hint(format!("run kred allow {}", quote_sh(&manifest.path))))
    }

    fn parse(path: &str, bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::usage("not UTF-8 text"))?;
        let tables: Tables = toml::from_str(text).map_err(|e| Error::usage(e.to_string()))?;
        let mut env = BTreeMap::new();
        for (name, uri) in tables.env {
            check_variable(&name)?;
            let uri = parse_uri(&uri)?;
            if uri.field().is_none() {
                return Err(Error::usage(format!("{name}: {uri} needs a #field")));
            }
            env.insert(name, uri);
        }
        let mut expand = Vec::new();
        for (uri, prefix) in tables.expand {
            let uri = parse_uri(&uri)?;
            if uri.target().is_none() || uri.field().is_some() {
                let message = format!("{uri} in [expand] must name a record, without a #field");
                return Err(Error::usage(message));
            }
            if !is_variable_name(&prefix) {
                let message = format!("the prefix {prefix:?} can't start a variable name");
                return Err(Error::usage(message));
            }
            expand.push((prefix, uri));
        }
        Ok(Manifest {
            path: path.to_string(),
            sha256: hex(&Sha256::digest(bytes)),
            env,
            expand,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Every URI to resolve: those in `env`, then those in `expand`.
    pub fn uris(&self) -> impl Iterator<Item = &Uri> {
        self.env
            .values()
            .chain(self.expand.iter().map(|(_, uri)| uri))
    }

    /// Approves the file with the content that was read.
    pub fn allow(&self) -> Result<()> {
        let approval = Approval {
            path: self.path.clone(),
            sha256: self.sha256.clone(),
        };
        let target = approval_path(&self.path)?;
        let dir = target.parent().expect("the path has a directory");
        let write = || {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            let partial = target.with_extension(std::process::id().to_string());
            let mut file = File::options()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&partial)?;
            file.write_all(&serde_json::to_vec(&approval)?)?;
            fs::rename(partial, &target)
        };
        write().map_err(|e| Error::internal(format!("cannot save {}: {e}", target.display())))
    }

    /// Turns the answers for [`Manifest::uris`], in the same order, into variables.
    pub(crate) fn variables(&self, answers: Vec<Contents>) -> Result<Variables> {
        self.assign(answers).map_err(|e| in_file(&self.path, e))
    }

    fn assign(&self, answers: Vec<Contents>) -> Result<Variables> {
        if answers.len() != self.uris().count() {
            return Err(Error::internal("unexpected answer from the daemon"));
        }
        let mut answers = answers.into_iter();
        let mut variables = Variables::new();
        for ((name, uri), read) in self.env.iter().zip(answers.by_ref()) {
            let (_, value) = read
                .fields
                .iter()
                .next()
                .ok_or_else(|| Error::internal("unexpected answer from the daemon"))?;
            variables.insert(name.clone(), single(value, &uri.to_string())?);
        }
        for ((prefix, uri), read) in self.expand.iter().zip(answers) {
            if let Some(field) = read.omitted.first() {
                return Err(Error::new(
                    Code::Unsupported,
                    format!("{uri}#{field} does not hold plain text"),
                )
                .hint("list the fields that you need in [env] instead"));
            }
            for (field, value) in read.fields.iter() {
                let suffix = field.to_ascii_uppercase().replace('.', "_");
                let name = format!("{prefix}{suffix}");
                if self.env.contains_key(&name) {
                    continue;
                }
                let source = format!("{uri}#{field}");
                check_variable(&name).map_err(|e| Error {
                    message: format!("{source}: {}", e.message),
                    ..e
                })?;
                if variables
                    .insert(name.clone(), single(value, &source)?)
                    .is_some()
                {
                    let message = format!("two fields in [expand] would set {name}");
                    return Err(Error::new(Code::Conflict, message)
                        .hint(format!("choose one by setting {name} in [env]")));
                }
            }
        }
        Ok(variables)
    }
}

/// Removes a file's approval, and returns its path. The file may be gone.
pub fn deny(path: Option<&Path>) -> Result<String> {
    let path = locate(path)?;
    let path = real_path(&path).or_else(|_| {
        let absolute = std::path::absolute(&path).map_err(|e| Error::usage(e.to_string()))?;
        text_path(absolute)
    })?;
    let approval = approval_path(&path)?;
    match fs::remove_file(&approval) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(Error::internal(format!(
            "cannot remove {}: {e}",
            approval.display()
        ))),
        _ => Ok(path),
    }
}

/// Whether the working directory or a parent has a `kred.toml`.
pub fn exists() -> Result<bool> {
    nearest().map(|found| found.is_some())
}

fn locate(path: Option<&Path>) -> Result<PathBuf> {
    match path {
        Some(path) => Ok(path.to_path_buf()),
        None => nearest()?.ok_or_else(|| {
            Error::usage(format!("no {FILE_NAME} in this directory or its parents"))
        }),
    }
}

fn nearest() -> Result<Option<PathBuf>> {
    let here = std::env::current_dir()
        .map_err(|e| Error::usage(format!("cannot find the working directory: {e}")))?;
    let mut found = here.ancestors().map(|dir| dir.join(FILE_NAME));
    Ok(found.find(|path| path.exists()))
}

fn real_path(path: &Path) -> Result<String> {
    let real = path
        .canonicalize()
        .map_err(|e| Error::usage(format!("{}: {e}", path.display())))?;
    text_path(real)
}

fn text_path(path: PathBuf) -> Result<String> {
    path.into_os_string()
        .into_string()
        .map_err(|_| Error::usage("the manifest's path is not UTF-8"))
}

fn approval_path(manifest: &str) -> Result<PathBuf> {
    let name = hex(&Sha256::digest(manifest));
    Ok(crate::config::state_dir()?.join("allowed").join(name))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn in_file(path: &str, e: Error) -> Error {
    Error {
        message: format!("{path}: {}", e.message),
        ..e
    }
}

fn parse_uri(uri: &str) -> Result<Uri> {
    Uri::parse_canonical(uri).map_err(|e| Error::usage(format!("{uri:?}: {e}")))
}

fn single(value: &Value, source: &str) -> Result<SecretString> {
    match value {
        Value::One(s) if s.expose_secret().contains('\0') => Err(Error::new(
            Code::Unsupported,
            format!("{source} holds a null character, which a variable can't"),
        )),
        Value::One(s) => Ok(s.clone()),
        Value::Many(_) => Err(Error::new(
            Code::Unsupported,
            format!("{source} holds several values, and a variable needs one"),
        )),
    }
}

fn is_variable_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn check_variable(name: &str) -> Result<()> {
    if !is_variable_name(name) {
        return Err(Error::usage(format!("{name:?} is not a variable name")));
    }
    let rejected = REJECTED
        .iter()
        .any(|pattern| match pattern.strip_suffix('*') {
            Some(start) => name.starts_with(start),
            None => name == *pattern,
        });
    if rejected {
        return Err(Error::usage(format!(
            "{name} can't be set, because it can change what code runs"
        )));
    }
    Ok(())
}

/// The syntax that `kred env` prints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Shell {
    /// Also for bash and zsh.
    #[default]
    Sh,
    Fish,
}

impl Shell {
    /// A line that sets and exports a variable.
    pub fn export(self, name: &str, value: &str) -> String {
        match self {
            Shell::Sh => format!("export {name}={}\n", quote_sh(value)),
            Shell::Fish => format!("set -gx {name} {}\n", quote_fish(value)),
        }
    }
}

/// Between single quotes, a POSIX shell takes everything literally.
pub fn quote_sh(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Between single quotes, fish still reads `\\` and `\'`.
fn quote_fish(text: &str) -> String {
    format!("'{}'", text.replace('\\', r"\\").replace('\'', r"\'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Fields;

    const EXAMPLE: &str = r#"
        [env]
        B2_LOGIN = "kred://p/a%20b#login"
        DB = "kred://p/~x1#password"

        [expand]
        "kred://p/c" = "B2_"
    "#;

    fn parse(text: &str) -> Result<Manifest> {
        Manifest::parse("/m", text.as_bytes())
    }

    fn read(json: &str) -> Contents {
        Contents {
            fields: Fields::from_input(json.as_bytes()).unwrap(),
            omitted: Vec::new(),
        }
    }

    fn assigned(expanded: &str) -> Result<Vec<String>> {
        let answers = vec![
            read(r#"{"login":"1"}"#),
            read(r#"{"password":"2"}"#),
            read(expanded),
        ];
        let variables = parse(EXAMPLE).unwrap().variables(answers)?;
        let pairs = variables.iter();
        Ok(pairs
            .map(|(k, v)| format!("{k}={}", v.expose_secret()))
            .collect())
    }

    #[test]
    fn fields_become_variables() {
        let manifest = parse(EXAMPLE).unwrap();
        let uris: Vec<String> = manifest.uris().map(Uri::to_string).collect();
        assert_eq!(
            uris,
            [
                "kred://p/a%20b#login",
                "kred://p/~x1#password",
                "kred://p/c"
            ]
        );
        // [env] overrides B2_LOGIN, so its two values don't matter.
        assert_eq!(
            assigned(r#"{"login":["x","y"],"custom.url":"3","key":"4"}"#).unwrap(),
            ["B2_CUSTOM_URL=3", "B2_KEY=4", "B2_LOGIN=1", "DB=2"]
        );
    }

    #[test]
    fn a_field_must_fit_a_variable() {
        for (fields, code, expected) in [
            (
                r#"{"a":["x","y"]}"#,
                Code::Unsupported,
                "kred://p/c#a holds several",
            ),
            (r#"{"a":"x\u0000"}"#, Code::Unsupported, "null character"),
            (
                r#"{"a.b":"x","a_b":"y"}"#,
                Code::Conflict,
                "would set B2_A_B",
            ),
            (r#"{"a":"x","A":"y"}"#, Code::Conflict, "would set B2_A"),
        ] {
            let e = assigned(fields).unwrap_err();
            assert_eq!(e.code, code);
            assert!(e.message.starts_with("/m: "), "{}", e.message);
            assert!(e.message.contains(expected), "{}", e.message);
        }
        let mut unreadable = read("{}");
        unreadable.omitted.push("host".into());
        let answers = vec![read(r#"{"a":"1"}"#), read(r#"{"a":"2"}"#), unreadable];
        let e = parse(EXAMPLE).unwrap().variables(answers).unwrap_err();
        assert_eq!(e.code, Code::Unsupported);
    }

    #[test]
    fn rejected_names_are_checked_after_expansion() {
        let manifest = parse("[expand]\n\"kred://p/c\" = \"NODE_\"").unwrap();
        let e = manifest
            .variables(vec![read(r#"{"options":"x"}"#)])
            .unwrap_err();
        assert!(
            e.message.contains("NODE_OPTIONS can't be set"),
            "{}",
            e.message
        );
    }

    #[test]
    fn rejects_mistakes() {
        for (text, expected) in [
            ("[vars]", "unknown field `vars`"),
            ("x = 1", "unknown field `x`"),
            ("[env]\nA = 1", "expected a string"),
            ("[env]\nA = \"kred://p/a b#c\"", "must be percent-encoded"),
            ("[env]\nA = \"kred://p/a\"", "needs a #field"),
            (
                "[env]\n\"A-B\" = \"kred://p/a#c\"",
                "is not a variable name",
            ),
            ("[env]\n1A = \"kred://p/a#c\"", "is not a variable name"),
            ("[env]\nPATH = \"kred://p/a#c\"", "can't be set"),
            ("[env]\nLD_PRELOAD = \"kred://p/a#c\"", "can't be set"),
            ("[env]\nPYTHONPATH = \"kred://p/a#c\"", "can't be set"),
            ("[expand]\n\"kred://p/a#c\" = \"A_\"", "must name a record"),
            ("[expand]\n\"kred://p\" = \"A_\"", "must name a record"),
            (
                "[expand]\n\"kred://p/a\" = \"\"",
                "can't start a variable name",
            ),
            (
                "[expand]\n\"kred://p/a\" = \"A-\"",
                "can't start a variable name",
            ),
        ] {
            let e = parse(text).unwrap_err();
            assert_eq!(e.code, Code::Usage);
            assert!(e.message.contains(expected), "{text}: {}", e.message);
        }
        assert!(parse("[env]\nPATHS = \"kred://p/a#c\"").is_ok());
    }

    #[test]
    fn values_are_quoted_for_each_shell() {
        let value = "a'b\\'$x\n";
        assert_eq!(
            Shell::Sh.export("A", value),
            "export A='a'\\''b\\'\\''$x\n'\n"
        );
        assert_eq!(
            Shell::Fish.export("A", value),
            "set -gx A 'a\\'b\\\\\\'$x\n'\n"
        );
    }
}
