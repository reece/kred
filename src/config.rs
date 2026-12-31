//! The host config (section 3.1 of the spec).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::uri::{Target, encode_name, parse_path};
use crate::{Code, Error, Result, Uri};

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub defaults: Defaults,
    pub backends: Backends,
    vaults: BTreeMap<String, Vault>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Defaults {
    pub mask: Mask,
}

/// When `kred get` hides values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mask {
    /// Only when stdout is a terminal.
    #[default]
    Auto,
    On,
    Off,
}

impl Mask {
    pub fn name(self) -> &'static str {
        match self {
            Mask::Auto => "auto",
            Mask::On => "on",
            Mask::Off => "off",
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Backends {
    keeper: Option<KeeperBackend>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeeperBackend {
    python: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase", deny_unknown_fields)]
enum Vault {
    Keeper { root: String },
    Memory {},
}

/// Where a vault's records are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub backend: BackendKind,
    /// The folder that nothing outside of can be reached.
    pub root: Vec<String>,
    /// The roots of vaults inside this one. Their records belong only to them.
    pub nested: Vec<Vec<String>>,
}

impl Place {
    /// All memory vaults share one store, with a folder for each.
    pub fn memory(vault: &str) -> Self {
        Place {
            backend: BackendKind::Memory,
            root: vec![vault.to_string()],
            nested: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendKind {
    Keeper,
    /// The daemon's memory, until it exits.
    Memory,
}

impl Config {
    /// Reads the config file. A missing file is an empty config.
    pub fn load() -> Result<Self> {
        let path = config_path()?;
        Self::load_from(&path)
            .map_err(|e| Error::usage(format!("{}: {}", path.display(), e.message)))
    }

    fn load_from(path: &Path) -> Result<Self> {
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(Error::usage(e.to_string())),
        };
        let metadata = file.metadata().map_err(|e| Error::usage(e.to_string()))?;
        if metadata.uid() != rustix::process::getuid().as_raw() {
            return Err(Error::usage("the file belongs to another user"));
        }
        if metadata.mode() & 0o7777 != 0o600 {
            return Err(Error::usage("the file must have mode 0600"));
        }
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|e| Error::usage(e.to_string()))?;
        Self::parse(&text)
    }

    fn parse(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text).map_err(|e| Error::usage(e.to_string()))?;
        for (name, vault) in &config.vaults {
            if name.is_empty() {
                return Err(Error::usage("a vault name is empty"));
            }
            if let Vault::Keeper { root } = vault {
                parse_path(root).map_err(|e| Error::usage(format!("root of vault {name}: {e}")))?;
            }
        }
        match &config.backends.keeper {
            Some(keeper) if !keeper.python.is_absolute() => Err(Error::usage(
                "python in [backends.keeper] must be an absolute path",
            )),
            _ => Ok(config),
        }
    }

    pub fn vault_names(&self) -> impl Iterator<Item = &str> {
        self.vaults.keys().map(String::as_str)
    }

    pub fn place(&self, vault: &str) -> Result<Place> {
        match self.vaults.get(vault) {
            Some(Vault::Keeper { root }) => {
                let root = parse_path(root)?;
                let mut nested = Vec::new();
                for other in self.vaults.values() {
                    if let Vault::Keeper { root: other } = other {
                        let other = parse_path(other)?;
                        if other.starts_with(&root) && other != root {
                            nested.push(other);
                        }
                    }
                }
                Ok(Place {
                    backend: BackendKind::Keeper,
                    root,
                    nested,
                })
            }
            Some(Vault::Memory {}) => Ok(Place::memory(vault)),
            None => Err(Error::new(
                Code::UnmappedVault,
                format!("vault {vault} is not in the host config"),
            )
            .hint(format!(
                "add this to {}:\n[vaults.{}]\nbackend = \"keeper\"\nroot = \"FOLDER\"",
                config_path()?.display(),
                toml::Value::from(vault)
            ))),
        }
    }

    /// As [`Config::place`], but suggests the right URI if the vault's name was
    /// typed with an unencoded `/`.
    pub fn check_vault(&self, uri: &Uri) -> Result<()> {
        let Err(e) = self.place(uri.vault()) else {
            return Ok(());
        };
        if let Some(Target::Path(names)) = uri.target() {
            let mut prefix = uri.vault().to_string();
            for name in names {
                prefix = format!("{prefix}/{name}");
                if self.vaults.contains_key(&prefix) {
                    let hint = format!("write kred://{}", encode_name(&prefix));
                    return Err(e.hint(hint));
                }
            }
        }
        Err(e)
    }

    /// The Python interpreter that has the Keeper worker installed. Unless the
    /// config names one, it is the one beside this program, where the Python
    /// package puts both.
    pub fn keeper_python(&self) -> Result<PathBuf> {
        if let Some(keeper) = &self.backends.keeper {
            return Ok(keeper.python.clone());
        }
        let program = std::env::current_exe()
            .map_err(|e| Error::usage(format!("cannot find this program's own path: {e}")))?;
        let python = program.with_file_name("python");
        if python.exists() {
            return Ok(python);
        }
        Err(Error::usage(format!(
            "no Keeper worker: there is no Python beside {}",
            program.display()
        ))
        .hint(
            "install kred with `uv tool install kred`, or set python in [backends.keeper] \
             in the host config",
        ))
    }
}

pub fn config_path() -> Result<PathBuf> {
    Ok(user_dir("XDG_CONFIG_HOME", ".config")?.join("config.toml"))
}

/// Where `kred` keeps what it records itself, such as approvals.
pub fn state_dir() -> Result<PathBuf> {
    user_dir("XDG_STATE_HOME", ".local/state")
}

fn user_dir(variable: &str, in_home: &str) -> Result<PathBuf> {
    let absolute = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    absolute(variable)
        .or_else(|| Some(absolute("HOME")?.join(in_home)))
        .map(|dir| dir.join("kred"))
        .ok_or_else(|| Error::usage("HOME is not set"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const EXAMPLE: &str = r#"
        [defaults]
        mask = "on"

        [backends.keeper]
        python = "/venv/bin/python"

        [vaults.personal]
        backend = "keeper"
        root = ""

        [vaults."MyCo/prd"]
        backend = "keeper"
        root = "MyCo/a%2Fb"
    "#;

    #[test]
    fn parses_the_example() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(config.defaults.mask, Mask::On);
        assert_eq!(
            config.keeper_python().unwrap(),
            Path::new("/venv/bin/python")
        );
        assert_eq!(
            config.vault_names().collect::<Vec<_>>(),
            ["MyCo/prd", "personal"]
        );
        assert_eq!(config.place("personal").unwrap().root, Vec::<String>::new());
        assert_eq!(config.place("MyCo/prd").unwrap().root, ["MyCo", "a/b"]);
        let nested = config.place("personal").unwrap().nested;
        assert_eq!(nested, [["MyCo", "a/b"]]);
        assert!(config.place("MyCo/prd").unwrap().nested.is_empty());
    }

    #[test]
    fn rejects_mistakes() {
        for (from, to, expected) in [
            ("[defaults]", "[default]", "unknown field `default`"),
            ("mask = \"on\"", "color = 1", "unknown field `color`"),
            ("mask = \"on\"", "mask = \"no\"", "unknown variant `no`"),
            ("root = \"\"", "", "missing field `root`"),
            (
                "root = \"\"",
                "root = \"\"\npath = \"\"",
                "unknown field `path`",
            ),
            (
                "\"keeper\"\n        root = \"\"",
                "\"redis\"",
                "unknown variant `redis`",
            ),
            (
                "a%2Fb",
                "a%2",
                "root of vault MyCo/prd: bad % sequence at character 7",
            ),
            (
                "\"/venv/bin/python\"",
                "\"python\"",
                "must be an absolute path",
            ),
        ] {
            assert!(EXAMPLE.contains(from), "{from}");
            let e = Config::parse(&EXAMPLE.replacen(from, to, 1)).unwrap_err();
            assert!(e.message.contains(expected), "{expected}: {}", e.message);
        }
    }

    #[test]
    fn an_unmapped_vault_shows_what_to_add() {
        let config = Config::parse(EXAMPLE).unwrap();
        let check = |uri| config.check_vault(&Uri::parse_typed(uri).unwrap());
        assert!(check("kred://MyCo%2Fprd/a").is_ok());

        let e = check("kred://a%22b/c").unwrap_err();
        assert_eq!(e.code, Code::UnmappedVault);
        assert!(e.hint.unwrap().contains("\n[vaults.'a\"b']\n"));

        let e = check("kred://MyCo/prd/a").unwrap_err();
        assert_eq!(e.code, Code::UnmappedVault);
        assert_eq!(e.hint.unwrap(), "write kred://MyCo%2Fprd");
    }

    #[test]
    fn the_file_must_be_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert_eq!(Config::load_from(&path).unwrap().vault_names().count(), 0);

        fs::write(&path, EXAMPLE).unwrap();
        for (mode, allowed) in [(0o644, false), (0o640, false), (0o600, true)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(Config::load_from(&path).is_ok(), allowed, "{mode:o}");
        }
    }
}
