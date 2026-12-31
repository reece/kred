//! The `kred` command line (section 6 of the spec).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};
use rustix::process::{
    DumpableBehavior, Resource, Rlimit, getrlimit, set_dumpable_behavior, setrlimit,
};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::audit;
use crate::config::{self, BackendKind, Config, Mask, Place};
use crate::daemon::{self, Client};
use crate::manifest::{self, Manifest, Shell, Variables, quote_sh};
use crate::protocol::{Contents, Op, Reply, Scope};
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
    /// Unlock the records in kred.toml, or whole vaults
    ///
    /// Logs in to Keeper if needed, and fetches changes made elsewhere.
    Auth {
        /// A whole vault to unlock, to read and write; repeat for more
        #[arg(long = "vault", value_name = "NAME")]
        vaults: Vec<String>,
        /// Unlock the records in this file, instead of the nearest kred.toml
        #[arg(long, value_name = "FILE", conflicts_with = "vaults")]
        manifest: Option<PathBuf>,
        /// Lock again after this long without use, e.g. 90s, 15m, 8h
        #[arg(long, default_value = "15m", value_parser = parse_duration)]
        idle: u64,
        /// Lock again after this long in any case
        #[arg(long, default_value = "8h", value_parser = parse_duration)]
        ttl: u64,
    },
    /// Lock every vault and stop the daemon
    Lock,
    /// Show what is unlocked, and for how long
    Status,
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
    /// Move a record to the trash, the _trash folder in its vault
    Delete { uri: String },
    /// Delete a record permanently, after asking you to type its name
    Purge { uri: String },
    /// Approve kred.toml, after showing what it asks for
    Allow {
        /// The file, instead of the nearest kred.toml
        file: Option<PathBuf>,
    },
    /// Remove the approval of kred.toml
    Deny {
        /// The file, instead of the nearest kred.toml
        file: Option<PathBuf>,
    },
    /// Run a command with the variables in kred.toml
    Run {
        /// Use this file, instead of the nearest kred.toml
        #[arg(long, value_name = "FILE")]
        manifest: Option<PathBuf>,
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Print the variables in kred.toml as shell commands
    Env {
        /// Use this file, instead of the nearest kred.toml
        #[arg(long, value_name = "FILE")]
        manifest: Option<PathBuf>,
        /// The syntax to print; sh also suits bash and zsh
        #[arg(long, value_enum, default_value_t)]
        shell: Shell,
        /// Allow printing values on a terminal
        #[arg(long, value_parser = ["off"])]
        mask: Option<String>,
    },
    /// Look at the host config
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Run the daemon in the foreground (started by `kred auth`)
    #[command(hide = true)]
    Daemon,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Check the host config, the Keeper worker, and kred.toml if there is one
    Check,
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
        Ok(cli) => harden().and_then(|core_limit| execute(cli.command, core_limit)),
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
/// Returns the original limit on core dumps.
fn harden() -> Result<Rlimit> {
    let original = getrlimit(Resource::Core);
    let none = Rlimit {
        current: Some(0),
        maximum: original.maximum,
    };
    setrlimit(Resource::Core, none)
        .and_then(|()| set_dumpable_behavior(DumpableBehavior::NotDumpable))
        .map(|()| original)
        .map_err(|e| Error::internal(format!("cannot disable core dumps: {e}")))
}

fn execute(command: Command, core_limit: Rlimit) -> Result<()> {
    match command {
        Command::Auth {
            vaults,
            manifest,
            idle,
            ttl,
        } => auth(&vaults, manifest.as_deref(), idle, ttl),
        Command::Lock => match Client::connect()? {
            Some(client) => client.call(Op::Lock).map(drop),
            None => Ok(()),
        },
        Command::Status => status(),
        Command::Config(ConfigCommand::Check) => check_config(),
        Command::Ls { uri, as_uris } => match uri {
            None => list_vaults(as_uris),
            Some(uri) => list_records(&uri, as_uris),
        },
        Command::Get { uri, mask } => get(&uri, mask),
        Command::Create { uri, input } => {
            let uri = record_uri(&uri)?;
            let fields = read_input(&input)?
                .ok_or_else(|| no_input("no fields were given; nothing was written"))?;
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
                return Err(no_input("no changes were given; nothing was written"));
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
        Command::Delete { uri } => {
            let uri = record_uri(&uri)?.to_string();
            let Reply::Moved(to) = call(&uri, Op::Delete { uri: uri.clone() })? else {
                return Err(unexpected());
            };
            eprintln!("Moved to {to}");
            Ok(())
        }
        Command::Purge { uri } => purge(&record_uri(&uri)?),
        Command::Allow { file } => allow(file.as_deref()),
        Command::Deny { file } => {
            let path = manifest::deny(file.as_deref())?;
            log_approval("deny", &path);
            revoke(&path)?;
            eprintln!("Denied {}", display(&path, true));
            Ok(())
        }
        Command::Run { manifest, command } => {
            run_command(&variables(manifest.as_deref())?, &command, core_limit)
        }
        Command::Env {
            manifest,
            shell,
            mask,
        } => {
            if io::stdout().is_terminal() && mask.is_none() {
                return Err(Error::usage("env would show credentials on the terminal")
                    .hint("add --mask=off to show them"));
            }
            let mut out = Zeroizing::new(String::new());
            for (name, value) in &variables(manifest.as_deref())? {
                out.push_str(&Zeroizing::new(shell.export(name, value.expose_secret())));
            }
            print(&out)
        }
        Command::Daemon => {
            daemon::serve().map_err(|e| Error::internal(format!("the daemon failed: {e}")))
        }
    }
}

fn auth(vaults: &[String], manifest: Option<&Path>, idle_secs: u64, ttl_secs: u64) -> Result<()> {
    let config = Config::load()?;
    for vault in vaults {
        config.place(vault)?;
    }
    let mut scopes: Vec<(Scope, String)> = Vec::new();
    for vault in vaults {
        scopes.push((Scope::Vault(vault.clone()), vault.clone()));
    }
    if vaults.is_empty() {
        let manifest = Manifest::load_allowed(manifest).map_err(|e| match e.hint {
            None if manifest.is_none() => e.hint("or give a vault with --vault"),
            _ => e,
        })?;
        let mut records: Vec<String> = Vec::new();
        for uri in manifest.uris() {
            config.place(uri.vault())?;
            records.push(uri.record().to_string());
        }
        let path = manifest.path().to_string();
        let what = format!("the records in {}", display(&path, true));
        scopes.push((Scope::Manifest { path, records }, what));
    }
    let client = Client::start()?;
    for (scope, what) in scopes {
        let grant = || {
            client.call(Op::Grant {
                scope: scope.clone(),
                idle_secs,
                ttl_secs,
            })
        };
        if let Reply::NeedWorker = grant()? {
            client.attach_worker(&worker::login(&config.keeper_python()?)?)?;
            if let Reply::NeedWorker = grant()? {
                return Err(Error::new(Code::Backend, "the Keeper worker stopped"));
            }
        }
        eprintln!("Unlocked {what}");
    }
    Ok(())
}

/// Shows everything that a manifest asks for, and approves it if the person agrees.
fn allow(file: Option<&Path>) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(Error::usage("allow needs a terminal, to ask you"));
    }
    let config = Config::load()?;
    let manifest = Manifest::load(file)?;
    let mut text = format!("{}\n", display(manifest.path(), true));
    for (name, uri) in &manifest.env {
        text += &format!("  {name} = {uri}\n");
    }
    for (prefix, uri) in &manifest.expand {
        text += &format!("  {prefix}* = every field of {uri}\n");
    }
    let vaults: BTreeSet<&str> = manifest.uris().map(Uri::vault).collect();
    for vault in vaults {
        let place = match config.place(vault) {
            Ok(place) => describe_place(&place),
            Err(_) => "not in the host config".to_string(),
        };
        text += &format!(
            "  vault {} is {}\n",
            display(vault, true),
            display(&place, true)
        );
    }
    eprint!("{text}Allow this? [y/N] ");
    let mut answer = String::new();
    io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|e| Error::usage(format!("cannot read the answer: {e}")))?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err(Error::usage("not allowed; nothing was changed"));
    }
    manifest.allow()?;
    log_approval("allow", manifest.path());
    revoke(manifest.path())
}

/// Deletes a record permanently, if the person types its name.
fn purge(uri: &Uri) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(Error::usage("purge needs a terminal, to ask you"));
    }
    let text = uri.to_string();
    let Reply::Confirm { name, token } = call(&text, Op::Confirm { uri: text.clone() })? else {
        return Err(unexpected());
    };
    let name = display(&name, true);
    let in_keeper = Config::load()?.place(uri.vault())?.backend == BackendKind::Keeper;
    eprintln!("This permanently deletes {text}");
    if in_keeper {
        eprintln!("It is deleted for everyone it is shared with.");
    }
    eprint!("Type the record's name, {name}, to confirm: ");
    let mut answer = String::new();
    io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|e| Error::usage(format!("cannot read the answer: {e}")))?;
    // A record can have an empty name, which Enter alone must not confirm.
    if answer.trim().is_empty() || answer.trim() != name.trim() {
        return Err(Error::usage("not confirmed; nothing was deleted"));
    }
    call(
        &text,
        Op::Purge {
            uri: text.clone(),
            token,
        },
    )?;
    eprintln!("Deleted {text}");
    if in_keeper {
        eprintln!("Keeper may keep the record and its history.");
    }
    eprintln!("If the credential leaked, rotate it at its issuer.");
    Ok(())
}

fn log_approval(event: &str, path: &str) {
    let subject = audit::Subject {
        uri: None,
        manifest: Some(path.to_string()),
    };
    let pid = std::process::id() as i32;
    if let Some(warning) = audit::record(event, &[subject], "ok", None, Some(pid)) {
        eprintln!("warning: {warning}");
    }
}

fn describe_place(place: &Place) -> String {
    match place.backend {
        BackendKind::Memory => "in memory, until the daemon exits".to_string(),
        BackendKind::Keeper if place.root.is_empty() => "all of Keeper".to_string(),
        BackendKind::Keeper => format!("Keeper folder {}", place.root.join(" > ")),
    }
}

fn status() -> Result<()> {
    let terminal = io::stdout().is_terminal();
    let mut out = format!("kred {}\n", crate::PKG_VERSION);
    let status = match Client::connect()? {
        None => None,
        Some(client) => match client.call(Op::Status)? {
            Reply::Status(status) => Some(status),
            _ => return Err(unexpected()),
        },
    };
    if let Some(status) = &status
        && status.version != crate::PKG_VERSION
    {
        out += &format!("The daemon is version {}.\n", status.version);
    }
    let grants = status.map(|s| s.grants).unwrap_or_default();
    if grants.is_empty() {
        out += "Everything is locked.\n";
    }
    for grant in grants {
        let what = match (grant.vault, grant.manifest) {
            (Some(vault), _) => format!("vault {}, to read and write", display(&vault, terminal)),
            (None, manifest) => {
                let path = manifest.unwrap_or_default();
                format!("records in {}, to read", display(&path, terminal))
            }
        };
        out += &format!(
            "Unlocked {what}: for {} if unused, {} at most\n",
            format_duration(grant.idle_secs_left),
            format_duration(grant.ttl_secs_left)
        );
    }
    print(&out)
}

/// Validates the host config, the worker, and the nearest manifest. Reads no
/// credentials, and doesn't need a login.
fn check_config() -> Result<()> {
    let terminal = io::stdout().is_terminal();
    let config = Config::load()?;
    let mut out = format!("{}\n", config::config_path()?.display());
    out += &format!("  mask is {}\n", config.defaults.mask.name());
    let mut vaults: Vec<(&str, Place)> = Vec::new();
    for name in config.vault_names() {
        vaults.push((name, config.place(name)?));
    }
    for (name, place) in &vaults {
        let place = display(&describe_place(place), terminal);
        out += &format!("  vault {} is {place}\n", display(name, terminal));
    }
    for (outer, place) in &vaults {
        for (inner, nested) in &vaults {
            if nested.backend == place.backend && place.nested.contains(&nested.root) {
                out += &format!(
                    "  note: records in {} are not also in {}\n",
                    display(inner, terminal),
                    display(outer, terminal)
                );
            } else if place == nested && outer < inner {
                out += &format!(
                    "  note: {} and {} are the same place\n",
                    display(outer, terminal),
                    display(inner, terminal)
                );
            }
        }
    }
    if vaults.iter().any(|(_, p)| p.backend == BackendKind::Keeper) {
        let python = config.keeper_python()?;
        worker::check(&python)?;
        out += &format!("  the Keeper worker is in {}\n", python.display());
    }
    if manifest::exists()? {
        let manifest = Manifest::load(None)?;
        for uri in manifest.uris() {
            config.check_vault(uri)?;
        }
        let state = match Manifest::load_allowed(None) {
            Ok(_) => "approved",
            Err(_) => "not approved",
        };
        out += &format!("{}\n  {state}\n", display(manifest.path(), terminal));
    }
    print(&out)
}

/// Drops a manifest's grant, which may be for older content.
fn revoke(path: &str) -> Result<()> {
    let manifest = path.to_string();
    match Client::connect()? {
        Some(client) => client.call(Op::Revoke { manifest }).map(drop),
        None => Ok(()),
    }
}

/// Every variable of an approved manifest, or an error if any is missing.
fn variables(file: Option<&Path>) -> Result<Variables> {
    let manifest = Manifest::load_allowed(file)?;
    let config = Config::load()?;
    for uri in manifest.uris() {
        config.check_vault(uri)?;
    }
    let uris: Vec<String> = manifest.uris().map(Uri::to_string).collect();
    if uris.is_empty() {
        return Ok(Variables::new());
    }
    let locked = || {
        let message = format!("the records in {} are locked", manifest.path());
        let command = match file {
            None => "run kred auth".to_string(),
            Some(_) => format!("run kred auth --manifest {}", quote_sh(manifest.path())),
        };
        Error::new(Code::AuthRequired, message).hint(command)
    };
    let client = Client::connect()?.ok_or_else(locked)?;
    match client.call(Op::Resolve { uris }) {
        Ok(Reply::Resolved(answers)) => manifest.variables(answers),
        Ok(_) => Err(unexpected()),
        Err(e) if e.code == Code::AuthRequired => Err(locked()),
        Err(e) => Err(e),
    }
}

/// Replaces this process with the command, so that signals and the exit status
/// are the command's own. Returns only if that fails.
fn run_command(variables: &Variables, command: &[OsString], core_limit: Rlimit) -> Result<()> {
    setrlimit(Resource::Core, core_limit)
        .map_err(|e| Error::internal(format!("cannot restore the core dump limit: {e}")))?;
    let (program, args) = command.split_first().expect("clap requires a command");
    let e = std::process::Command::new(program)
        .args(args)
        .envs(variables.iter().map(|(k, v)| (k, v.expose_secret())))
        .exec();
    Err(Error::usage(format!(
        "cannot run {}: {e}",
        program.display()
    )))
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
    let mut out = String::new();
    for name in config.vault_names() {
        let backend = match config.place(name)?.backend {
            BackendKind::Keeper => "keeper",
            BackendKind::Memory => "ephemeral",
        };
        out += &if as_uris {
            format!("kred://{}\n", encode_name(name))
        } else {
            format!("{} ({backend})\n", display(name, terminal))
        };
    }
    print(&out)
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
    let Reply::Record(Contents { fields, omitted }) = call(&text, Op::Get { uri: text.clone() })?
    else {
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

/// Input is never read from a pipe unless it is asked for.
fn no_input(message: &str) -> Error {
    Error::usage(message).hint("use --from-json - to read JSON from a pipe, or --prompt to type")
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

/// Hours and minutes, or seconds if less than a minute.
fn format_duration(seconds: u64) -> String {
    match (seconds / 3600, seconds / 60 % 60) {
        (0, 0) => format!("{seconds}s"),
        (0, minutes) => format!("{minutes}m"),
        (hours, minutes) => format!("{hours}h {minutes}m"),
    }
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
