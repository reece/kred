//! The `kred` command line (section 6 of the spec).

use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::config::{Config, Mask};
use crate::daemon::{self, Client};
use crate::protocol::{Op, Reply};
use crate::record::{Fields, Value};
use crate::uri::encode_name;
use crate::{Code, Error, Result, Uri, prompt, worker};

/// Read and write credentials by kred:// URI.
///
/// A URI is kred://VAULT/FOLDER/RECORD, with #FIELD to name one field. A /
/// inside a name is written %2F. Vaults are listed in
/// ~/.config/kred/config.toml.
#[derive(Parser)]
#[command(name = "kred", version = crate::PKG_VERSION)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Unlock vaults, logging in to Keeper if needed
    Auth {
        /// A vault to unlock; repeat for more
        #[arg(long = "vault", value_name = "NAME", required = true)]
        vaults: Vec<String>,
        /// Lock again after this long without use, e.g. 90s, 15m, 8h
        #[arg(long, default_value = "15m", value_parser = parse_duration)]
        idle: u64,
        /// Lock again after this long in any case
        #[arg(long, default_value = "8h", value_parser = parse_duration)]
        ttl: u64,
    },
    /// Lock every vault and stop the daemon
    Lock,
    /// List vaults, or the records and field names at a URI
    Ls {
        uri: Option<String>,
        /// Print canonical URIs instead of names
        #[arg(long = "uri")]
        as_uris: bool,
    },
    /// Print a record as JSON, or one field's value
    Get {
        uri: String,
        /// Hide values: auto hides them only on a terminal
        #[arg(long, value_enum)]
        mask: Option<Mask>,
    },
    /// Create a record, and any missing folders
    Create {
        uri: String,
        #[command(flatten)]
        input: Input,
    },
    /// Change the given fields of a record
    Update {
        uri: String,
        #[command(flatten)]
        input: Input,
        /// Remove a field; repeat for more
        #[arg(long, value_name = "FIELD")]
        unset: Vec<String>,
    },
    /// Run the daemon in the foreground (started by `kred auth`)
    #[command(hide = true)]
    Daemon,
}

#[derive(Args)]
#[group(multiple = false)]
struct Input {
    /// Type key=value lines, hidden, ending with an empty line
    #[arg(long)]
    prompt: bool,
    /// Read a JSON object from a file, or from stdin with -
    #[arg(long, value_name = "FILE")]
    from_json: Option<PathBuf>,
}

/// Runs the command line and returns its exit status.
pub fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let result = match Cli::try_parse_from(args) {
        Ok(cli) => harden().and_then(|()| execute(cli.command)),
        Err(e) if !e.use_stderr() => {
            let _ = e.print();
            return 0;
        }
        Err(e) => Err(Error::usage(e.to_string().trim_end())),
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{}", serde_json::json!({ "error": e }));
            e.code.exit_status()
        }
    }
}

/// Keeps credentials out of core dumps and away from other processes' debuggers.
fn harden() -> Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    rustix::process::setrlimit(Resource::Core, none)
        .and_then(|()| rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable))
        .map_err(|e| Error::internal(format!("cannot disable core dumps: {e}")))
}

fn execute(command: Command) -> Result<()> {
    match command {
        Command::Auth { vaults, idle, ttl } => auth(&vaults, idle, ttl),
        Command::Lock => match Client::connect()? {
            Some(client) => client.call(Op::Lock).map(drop),
            None => Ok(()),
        },
        Command::Ls { uri, as_uris } => match uri {
            None => list_vaults(as_uris),
            Some(uri) => list_records(&uri, as_uris),
        },
        Command::Get { uri, mask } => get(&uri, mask),
        Command::Create { uri, input } => {
            let uri = record_uri(&uri)?;
            let fields = read_input(&input)?
                .ok_or_else(|| Error::usage("give the fields with --prompt or --from-json"))?;
            if fields.is_empty() {
                return Err(Error::usage("no fields were given; nothing was written"));
            }
            let uri = uri.to_string();
            call(
                &uri,
                Op::Create {
                    uri: uri.clone(),
                    fields,
                },
            )
            .map(drop)
        }
        Command::Update { uri, input, unset } => {
            let uri = record_uri(&uri)?;
            let fields = read_input(&input)?.unwrap_or_default();
            if fields.is_empty() && unset.is_empty() {
                return Err(Error::usage("no changes were given; nothing was written"));
            }
            let uri = uri.to_string();
            call(
                &uri,
                Op::Update {
                    uri: uri.clone(),
                    fields,
                    unset,
                },
            )
            .map(drop)
        }
        Command::Daemon => {
            daemon::serve().map_err(|e| Error::internal(format!("the daemon failed: {e}")))
        }
    }
}

fn auth(vaults: &[String], idle_secs: u64, ttl_secs: u64) -> Result<()> {
    let config = Config::load()?;
    for vault in vaults {
        config.root(vault)?;
    }
    let client = Client::start()?;
    for vault in vaults {
        let grant = || {
            client.call(Op::Grant {
                vault: vault.clone(),
                idle_secs,
                ttl_secs,
            })
        };
        if let Reply::NeedWorker = grant()? {
            client.attach_worker(&worker::login(config.keeper_python()?)?)?;
            if let Reply::NeedWorker = grant()? {
                return Err(Error::new(Code::Backend, "the Keeper worker stopped"));
            }
        }
        eprintln!("Unlocked {vault}");
    }
    Ok(())
}

/// Sends a request about a vault to the running daemon.
fn call(uri: &str, op: Op) -> Result<Reply> {
    let uri = Uri::parse_canonical(uri)?;
    Config::load()?.check_vault(&uri)?;
    match Client::connect()? {
        Some(client) => client.call(op),
        None => Err(daemon::locked(uri.vault())),
    }
}

fn list_vaults(as_uris: bool) -> Result<()> {
    let config = Config::load()?;
    let terminal = io::stdout().is_terminal();
    let lines = config.vault_names().map(|name| {
        if as_uris {
            format!("kred://{}\n", encode_name(name))
        } else {
            format!("{} (keeper)\n", display(name, terminal))
        }
    });
    print(&lines.collect::<String>())
}

fn list_records(uri: &str, as_uris: bool) -> Result<()> {
    let uri = Uri::parse_typed(uri)?;
    if uri.field().is_some() {
        return Err(Error::usage(
            "ls takes a vault, folder or record, not a field",
        ));
    }
    let uri = uri.to_string();
    let Reply::Records(records) = call(&uri, Op::List { uri: uri.clone() })? else {
        return Err(unexpected());
    };
    let terminal = io::stdout().is_terminal();
    let mut out = String::new();
    for record in records {
        if as_uris {
            out += &format!("{}\n", record.uri);
            for field in &record.fields {
                out += &format!("{}#{field}\n", record.uri);
            }
        } else {
            out += &format!("{}\n", display(&record.path.join("/"), terminal));
            for field in &record.fields {
                out += &format!("  {}\n", display(field, terminal));
            }
        }
    }
    print(&out)
}

fn get(uri: &str, mask: Option<Mask>) -> Result<()> {
    let uri = Uri::parse_typed(uri)?;
    let terminal = io::stdout().is_terminal();
    let masked = match mask.unwrap_or(Config::load()?.defaults.mask) {
        Mask::Auto => terminal,
        Mask::On => true,
        Mask::Off => false,
    };
    let text = uri.to_string();
    let Reply::Record { fields, omitted } = call(&text, Op::Get { uri: text.clone() })? else {
        return Err(unexpected());
    };
    let fields = if masked { fields.masked() } else { fields };
    if !omitted.is_empty() {
        eprintln!(
            "warning: fields that don't hold plain text: {}",
            omitted.join(", ")
        );
    }

    let mut out = match uri.field() {
        None => to_json(&fields)?,
        Some(name) => match fields.get(name).ok_or_else(unexpected)? {
            Value::One(s) => Zeroizing::new(s.expose_secret().to_string()),
            many => to_json(many)?,
        },
    };
    if terminal {
        out = Zeroizing::new(display(&out, true));
    }
    // One field is written exactly, so that a file or pipe gets only the value.
    if terminal || uri.field().is_none() {
        out.push('\n');
    }
    print(&out)
}

fn to_json(value: &impl serde::Serialize) -> Result<Zeroizing<String>> {
    serde_json::to_string(value)
        .map(Zeroizing::new)
        .map_err(|_| Error::internal("cannot write JSON"))
}

/// Parses the URI of a record to write.
fn record_uri(uri: &str) -> Result<Uri> {
    let uri = Uri::parse_typed(uri)?;
    if uri.target().is_none() || uri.field().is_some() {
        return Err(Error::usage("the URI must name a record, without a #field"));
    }
    Ok(uri)
}

fn read_input(input: &Input) -> Result<Option<Fields>> {
    if input.prompt {
        return prompt::read_fields().map(Some);
    }
    let Some(path) = &input.from_json else {
        return Ok(None);
    };
    let mut json = Zeroizing::new(Vec::new());
    let read = if path.as_os_str() == "-" {
        io::stdin().read_to_end(&mut json).map(drop)
    } else {
        std::fs::File::open(path).and_then(|mut f| f.read_to_end(&mut json).map(drop))
    };
    read.map_err(|e| Error::usage(format!("cannot read {}: {e}", path.display())))?;
    Fields::from_input(&json).map(Some)
}

/// Text for a terminal, where control and bidirectional characters could
/// disguise it. Elsewhere it is exact.
fn display(text: &str, terminal: bool) -> String {
    if !terminal {
        return text.to_string();
    }
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}')
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if hidden(c) {
            out += &format!("\\u{:04x}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

fn print(text: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
            Err(Error::internal(format!("cannot write output: {e}")))
        }
        _ => Ok(()),
    }
}

fn unexpected() -> Error {
    Error::internal("unexpected answer from the daemon")
}

/// Seconds, from a number with the unit s, m or h.
fn parse_duration(text: &str) -> std::result::Result<u64, String> {
    let parse = || {
        let (number, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
        let unit = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            _ => return None,
        };
        // A year, so that adding it to a clock can't overflow.
        number
            .parse::<u64>()
            .ok()?
            .checked_mul(unit)
            .filter(|s| (1..=31_536_000).contains(s))
    };
    parse().ok_or_else(|| "write a number and a unit, such as 90s, 15m or 8h".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn durations_need_a_unit() {
        assert_eq!(parse_duration("90s"), Ok(90));
        assert_eq!(parse_duration("8h"), Ok(28800));
        for bad in [
            "",
            "8",
            "h",
            "0m",
            "-1h",
            "1d",
            "99999999999999999h",
            "1\u{e9}",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn terminals_get_escaped_text() {
        assert_eq!(
            display("a\u{1b}[2J\u{202e}\u{e9}", true),
            "a\\u001b[2J\\u202e\u{e9}"
        );
        assert_eq!(display("a\u{1b}", false), "a\u{1b}");
    }
}
