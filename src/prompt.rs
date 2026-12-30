//! `--prompt`: literal `key=value` lines, never echoed (section 6.1).

use std::io::{self, IsTerminal, Read, Stdin, Write};

use rustix::termios::{LocalModes, OptionalActions, SpecialCodeIndex, Termios};
use rustix::termios::{tcgetattr, tcsetattr};
use zeroize::Zeroizing;

use crate::record::{Fields, MASK, is_field_name};
use crate::{Error, Result};

const CTRL_C: u8 = 0x03;
const CTRL_D: u8 = 0x04;
const CTRL_U: u8 = 0x15;
const BACKSPACE: u8 = 0x08;
const DELETE: u8 = 0x7f;

/// Reads fields from the terminal until an empty line.
pub fn read_fields() -> Result<Fields> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(
            Error::usage("--prompt needs a terminal").hint("use --from-json - to read from a pipe")
        );
    }
    let failed = |e: io::Error| Error::internal(format!("cannot read from the terminal: {e}"));
    let _quiet = Quiet::new(&stdin).map_err(|e| failed(e.into()))?;
    eprintln!("Enter one key=value per line. Input is hidden. Finish with an empty line.");
    let mut fields = Fields::default();
    loop {
        let line = read_line(&mut stdin.lock()).map_err(failed)?;
        let line = line.ok_or_else(|| Error::usage("cancelled; nothing was written"))?;
        if line.is_empty() {
            return Ok(fields);
        }
        match parse_line(&line, &fields) {
            Ok((name, value)) => {
                eprintln!("{name}={MASK}");
                fields.insert(name.to_string(), value.into());
            }
            // The line may hold a credential, so it isn't repeated.
            Err(rule) => eprintln!("Not accepted: {rule}. Enter the line again."),
        }
    }
}

fn parse_line<'a>(
    line: &'a str,
    fields: &Fields,
) -> std::result::Result<(&'a str, &'a str), &'static str> {
    if line.chars().any(char::is_control) {
        return Err("the line has a control character");
    }
    if line.trim() != line {
        return Err("no spaces are allowed at the start or end of the line");
    }
    let (name, value) = line.split_once('=').ok_or("the line has no =")?;
    if name.ends_with(char::is_whitespace) || value.starts_with(char::is_whitespace) {
        return Err("no spaces are allowed around =");
    }
    if !is_field_name(name) {
        return Err("a key has only letters, digits, _ and ., and doesn't start with a digit or .");
    }
    if value.is_empty() {
        return Err("the value is empty");
    }
    if value == MASK {
        return Err("the value is a mask, not a credential");
    }
    if fields.get(name).is_some() {
        return Err("the key was already entered");
    }
    Ok((name, value))
}

/// Reads one line. Returns `None` on Ctrl-C, Ctrl-D, or end of input.
fn read_line(input: &mut impl Read) -> io::Result<Option<Zeroizing<String>>> {
    let mut line = Zeroizing::new(Vec::new());
    let mut byte = [0];
    loop {
        if input.read(&mut byte)? == 0 {
            return Ok(None);
        }
        match byte[0] {
            b'\n' | b'\r' => {
                let text = std::str::from_utf8(&line).map_err(io::Error::other)?;
                return Ok(Some(Zeroizing::new(text.to_string())));
            }
            CTRL_C | CTRL_D => return Ok(None),
            CTRL_U => line.clear(),
            BACKSPACE | DELETE => {
                // Remove one whole UTF-8 character.
                while line.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
            }
            b => line.push(b),
        }
    }
}

/// Turns off echo, line editing, and signals, and restores them when dropped.
struct Quiet<'a> {
    stdin: &'a Stdin,
    original: Termios,
}

impl<'a> Quiet<'a> {
    fn new(stdin: &'a Stdin) -> rustix::io::Result<Self> {
        let original = tcgetattr(stdin)?;
        let mut quiet = original.clone();
        quiet.local_modes -= LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG;
        quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
        quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(stdin, OptionalActions::Now, &quiet)?;
        Ok(Quiet { stdin, original })
    }
}

impl Drop for Quiet<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.stdin, OptionalActions::Now, &self.original);
        let _ = io::stderr().flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_literal() {
        let fields = Fields::default();
        for (line, name, value) in [
            ("a=b", "a", "b"),
            ("a=b=c==", "a", "b=c=="),
            (r#"a="b\n%20" 'c'"#, "a", r#""b\n%20" 'c'"#),
        ] {
            assert_eq!(parse_line(line, &fields), Ok((name, value)));
        }
    }

    #[test]
    fn each_rule_rejects_a_line() {
        let mut fields = Fields::default();
        fields.insert("used".into(), "x".into());
        for (line, rule) in [
            ("abc", "no ="),
            (" a=b", "start or end"),
            ("a=b ", "start or end"),
            ("a =b", "around ="),
            ("a= b", "around ="),
            ("1a=b", "a key has only"),
            ("=b", "a key has only"),
            ("a=", "value is empty"),
            ("a=********", "a mask"),
            ("used=b", "already entered"),
            ("a=b\u{1b}[A", "control character"),
        ] {
            let error = parse_line(line, &fields).unwrap_err();
            assert!(error.contains(rule), "{line}: {error}");
        }
    }

    #[test]
    fn lines_can_be_corrected() {
        let read = |bytes: &[u8]| {
            let line = read_line(&mut &bytes[..]).unwrap();
            line.map(|l| l.to_string())
        };
        assert_eq!(read(b"a=bx\x7fc\n").unwrap(), "a=bc");
        assert_eq!(read("a=\u{e9}\x7fb\r".as_bytes()).unwrap(), "a=b");
        assert_eq!(read(b"oops\x15a=b\n").unwrap(), "a=b");
        assert_eq!(read(b"\x7f\n").unwrap(), "");
        assert_eq!(read(b"a=b\x03"), None);
        assert_eq!(read(b"a=b"), None);
    }
}
