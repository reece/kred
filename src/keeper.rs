//! The mapping between Keeper's typed records and fields (section 4.1).

use std::collections::HashSet;

use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json, json};
use zeroize::Zeroize;

use crate::record::{Fields, Value, is_field_name};
use crate::{Code, Error, Result};

/// The fields of Keeper's `login` type that hold a plain string. `kred create`
/// always writes them, so that Keeper's own apps show them.
const LOGIN_FIELDS: [&str; 3] = ["login", "password", "url"];

/// Keeper masks this type in its apps.
const CUSTOM_TYPE: &str = "secret";

/// The parts of a Keeper record that hold fields. Entries stay as raw JSON so
/// that an update keeps whatever `kred` doesn't understand.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeeperRecord {
    pub fields: Vec<Map<String, Json>>,
    pub custom: Vec<Map<String, Json>>,
}

/// What an entry's `value` array holds.
enum Content {
    Empty,
    Text(Value),
    /// Something other than strings.
    Unreadable,
}

impl KeeperRecord {
    /// A new `login` record.
    pub fn create(input: &Fields) -> Result<Self> {
        let mut record = KeeperRecord::default();
        for kind in LOGIN_FIELDS {
            record.fields.push(entry(kind, None, Json::Array(vec![])));
        }
        record.update(input, &[])?;
        Ok(record)
    }

    /// Sets the given fields and removes those in `unset`.
    pub fn update(&mut self, input: &Fields, unset: &[String]) -> Result<()> {
        let names = self.names();
        for (name, value) in input.iter() {
            if unset.iter().any(|u| u == name) {
                return Err(Error::usage(format!("field {name} is both set and unset")));
            }
            let value = json!(
                value
                    .strings()
                    .iter()
                    .map(|s| s.expose_secret())
                    .collect::<Vec<_>>()
            );
            if let Some(i) = find(&names, name)? {
                self.check_writable(i, name)?;
                self.entry_mut(i).insert("value".into(), value);
            } else if name.starts_with("custom.") {
                return Err(Error::usage(format!(
                    "a new field can't be named {name}: the prefix custom. is reserved"
                )));
            } else {
                self.custom.push(entry(CUSTOM_TYPE, Some(name), value));
            }
        }

        let mut removed = Vec::new();
        for name in unset {
            let i = find(&names, name)?.ok_or_else(|| no_field(name))?;
            self.check_writable(i, name)?;
            removed.push(i);
        }
        removed.sort_unstable();
        removed.dedup();
        for i in removed.into_iter().rev() {
            match i.checked_sub(self.fields.len()) {
                // The record's type defines this field, so it is emptied.
                None => {
                    self.fields[i].insert("value".into(), Json::Array(vec![]));
                }
                Some(i) => {
                    self.custom.remove(i);
                }
            }
        }
        Ok(())
    }

    /// Every readable field that isn't empty, and the names of those that
    /// can't be read.
    pub fn read_all(&self) -> Result<(Fields, Vec<String>)> {
        let names = self.names();
        let mut fields = Fields::default();
        let mut unreadable = Vec::new();
        for (i, name) in names.iter().enumerate() {
            find(&names, name)?;
            match content(self.entry(i)) {
                Content::Empty => {}
                Content::Text(value) => {
                    fields.insert(name.clone(), value);
                }
                Content::Unreadable => unreadable.push(name.clone()),
            }
        }
        Ok((fields, unreadable))
    }

    pub fn read(&self, name: &str) -> Result<Value> {
        let i = find(&self.names(), name)?.ok_or_else(|| no_field(name))?;
        match content(self.entry(i)) {
            Content::Empty => Err(no_field(name)),
            Content::Text(value) => Ok(value),
            Content::Unreadable => Err(unsupported(name)),
        }
    }

    /// The same entries without their values. A null stands for each one that
    /// has a value, as in the Keeper worker's lists.
    pub fn without_values(&self) -> Self {
        let strip = |entries: &[Map<String, Json>]| {
            let stripped = entries.iter().map(|e| {
                let label = Some(text(e, "label")).filter(|l| !l.is_empty());
                let value = match content(e) {
                    Content::Empty => vec![],
                    _ => vec![Json::Null],
                };
                entry(text(e, "type"), label, Json::Array(value))
            });
            stripped.collect()
        };
        KeeperRecord {
            fields: strip(&self.fields),
            custom: strip(&self.custom),
        }
    }

    /// The names of the entries that have a value.
    pub fn used_names(&self) -> Vec<String> {
        let mut names = self.names();
        let entries = self.fields.iter().chain(&self.custom);
        let mut used = entries.map(|e| !matches!(content(e), Content::Empty));
        names.retain(|_| used.next().unwrap_or(false));
        names
    }

    /// The name of every entry: `fields`, then `custom`.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.fields.iter().map(entry_name).collect();
        let built_in: HashSet<String> = names.iter().cloned().collect();
        names.extend(self.custom.iter().map(|e| {
            let name = entry_name(e);
            if built_in.contains(&name) {
                format!("custom.{name}")
            } else {
                name
            }
        }));
        names
    }

    fn entry(&self, i: usize) -> &Map<String, Json> {
        self.fields
            .get(i)
            .unwrap_or_else(|| &self.custom[i - self.fields.len()])
    }

    fn entry_mut(&mut self, i: usize) -> &mut Map<String, Json> {
        let built_in = self.fields.len();
        if i < built_in {
            &mut self.fields[i]
        } else {
            &mut self.custom[i - built_in]
        }
    }

    fn check_writable(&self, i: usize, name: &str) -> Result<()> {
        let entry = self.entry(i);
        // A reference holds another record's ID, and Keeper needs a matching link.
        let reference = text(entry, "type").ends_with("Ref");
        if reference || matches!(content(entry), Content::Unreadable) {
            return Err(unsupported(name));
        }
        Ok(())
    }
}

impl Drop for KeeperRecord {
    fn drop(&mut self) {
        for entry in self.fields.iter_mut().chain(&mut self.custom) {
            entry.values_mut().for_each(wipe);
        }
    }
}

fn wipe(json: &mut Json) {
    match json {
        Json::String(s) => s.zeroize(),
        Json::Array(list) => list.iter_mut().for_each(wipe),
        Json::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

fn entry(kind: &str, label: Option<&str>, value: Json) -> Map<String, Json> {
    let mut entry = Map::new();
    entry.insert("type".into(), kind.into());
    if let Some(label) = label {
        entry.insert("label".into(), label.into());
    }
    entry.insert("value".into(), value);
    entry
}

fn content(entry: &Map<String, Json>) -> Content {
    let strings: Option<Vec<&str>> = match entry.get("value") {
        None | Some(Json::Null) => return Content::Empty,
        Some(Json::Array(list)) => list.iter().map(Json::as_str).collect(),
        Some(_) => None,
    };
    match strings.as_deref() {
        None => Content::Unreadable,
        Some([]) => Content::Empty,
        Some([one]) => Content::Text((*one).into()),
        Some(many) => Content::Text(Value::Many(many.iter().map(|s| (*s).into()).collect())),
    }
}

/// The index of `name`, or CONFLICT if two entries share it.
fn find(names: &[String], name: &str) -> Result<Option<usize>> {
    let mut matches = names.iter().enumerate().filter(|(_, n)| *n == name);
    let first = matches.next().map(|(i, _)| i);
    if matches.next().is_some() {
        let message = format!("two fields in this record are named {name}");
        return Err(Error::new(Code::Conflict, message).hint("rename one of them in Keeper"));
    }
    Ok(first)
}

fn entry_name(entry: &Map<String, Json>) -> String {
    let (label, kind) = (text(entry, "label"), text(entry, "type"));
    if is_field_name(label) {
        return label.to_string();
    }
    let converted = convert_label(label);
    if converted.is_empty() {
        kind.to_string()
    } else {
        converted
    }
}

fn convert_label(label: &str) -> String {
    let mut name = String::new();
    for c in label.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('_') {
            name.push('_');
        }
    }
    let name = name.trim_end_matches('_');
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{name}")
    } else {
        name.to_string()
    }
}

fn text<'a>(entry: &'a Map<String, Json>, key: &str) -> &'a str {
    entry.get(key).and_then(Json::as_str).unwrap_or_default()
}

fn no_field(name: &str) -> Error {
    Error::new(Code::NotFound, format!("the record has no field {name}"))
}

fn unsupported(name: &str) -> Error {
    Error::new(
        Code::Unsupported,
        format!("field {name} does not hold plain text"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn record(json: Json) -> KeeperRecord {
        serde_json::from_value(json).unwrap()
    }

    fn input(json: &str) -> Fields {
        Fields::from_input(json.as_bytes()).unwrap()
    }

    fn output(record: &KeeperRecord) -> String {
        serde_json::to_string(&record.read_all().unwrap().0).unwrap()
    }

    fn name_of(label: &str) -> String {
        entry_name(&entry("text", Some(label), json!([])))
    }

    #[test]
    fn names_come_from_labels() {
        for (label, name) in [
            ("API_KEY", "API_KEY"),
            ("custom.x", "custom.x"),
            ("API Key", "api_key"),
            ("  Key -- (1)! ", "key_1"),
            ("2nd key", "_2nd_key"),
            ("foo__bar.baz qux", "foo_bar_baz_qux"),
            ("Caf\u{e9} key", "caf_key"),
            ("", "text"),
            ("!!!", "text"),
        ] {
            assert_eq!(name_of(label), name, "{label:?}");
        }
    }

    #[test]
    fn maps_a_record() {
        let r = record(json!({
            "fields": [
                {"type": "login", "value": ["me"]},
                {"type": "password", "value": []},
                {"type": "url", "label": "Site URL", "value": ["a", "b"]},
                {"type": "passkey", "value": [{"userId": "u"}]},
            ],
            "custom": [
                {"type": "text", "label": "login", "value": ["other"]},
                {"type": "checkbox", "label": "On", "value": [true]},
                {"type": "text", "label": "missing"},
            ],
        }));
        let (_, unreadable) = r.read_all().unwrap();
        assert_eq!(
            output(&r),
            r#"{"login":"me","site_url":["a","b"],"custom.login":"other"}"#
        );
        assert_eq!(unreadable, ["passkey", "On"]);
        let code = |name| r.read(name).unwrap_err().code;
        assert_eq!(code("passkey"), Code::Unsupported);
        assert_eq!(code("password"), Code::NotFound);
        assert_eq!(code("nope"), Code::NotFound);
        assert_eq!(r.read("login").unwrap().strings()[0].expose_secret(), "me");
    }

    #[test]
    fn duplicate_names_conflict_only_where_used() {
        let mut r = record(json!({
            "fields": [{"type": "login", "value": ["me"]}],
            "custom": [
                {"type": "text", "label": "API key", "value": ["a"]},
                {"type": "text", "label": "api_key", "value": ["b"]},
            ],
        }));
        assert_eq!(r.read("api_key").unwrap_err().code, Code::Conflict);
        assert_eq!(r.read_all().unwrap_err().code, Code::Conflict);
        let write = r.update(&input(r#"{"api_key":"c"}"#), &[]);
        assert_eq!(write.unwrap_err().code, Code::Conflict);
        assert!(r.read("login").is_ok());
        r.update(&input(r#"{"login":"you"}"#), &[]).unwrap();
    }

    #[test]
    fn creates_a_login_record() {
        let r = KeeperRecord::create(&input(r#"{"app_id":"1","password":"p"}"#)).unwrap();
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({
                "fields": [
                    {"type": "login", "value": []},
                    {"type": "password", "value": ["p"]},
                    {"type": "url", "value": []},
                ],
                "custom": [{"type": "secret", "label": "app_id", "value": ["1"]}],
            })
        );
        let reserved = KeeperRecord::create(&input(r#"{"custom.x":"1"}"#));
        assert_eq!(reserved.unwrap_err().code, Code::Usage);
    }

    #[test]
    fn update_changes_only_what_is_given() {
        let mut r = record(json!({
            "fields": [
                {"type": "password", "value": ["old"], "required": true, "privacyScreen": true},
                {"type": "passkey", "value": [{"userId": "u"}]},
                {"type": "fileRef", "value": ["uid"]},
            ],
            "custom": [
                {"type": "text", "label": "My Key", "value": ["k"]},
                {"type": "text", "label": "gone", "value": ["g"]},
            ],
        }));
        let unset = ["gone".to_string(), "password".to_string()];
        r.update(&input(r#"{"my_key":"new","added":["1","2"]}"#), &unset)
            .unwrap();
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({
                "fields": [
                    {"type": "password", "value": [], "required": true, "privacyScreen": true},
                    {"type": "passkey", "value": [{"userId": "u"}]},
                    {"type": "fileRef", "value": ["uid"]},
                ],
                "custom": [
                    {"type": "text", "label": "My Key", "value": ["new"]},
                    {"type": "secret", "label": "added", "value": ["1", "2"]},
                ],
            })
        );
        let mut code = |json, unset: &[&str]| {
            let unset: Vec<String> = unset.iter().map(|s| s.to_string()).collect();
            r.update(&input(json), &unset).unwrap_err().code
        };
        assert_eq!(code(r#"{"passkey":"x"}"#, &[]), Code::Unsupported);
        assert_eq!(code(r#"{"fileRef":"x"}"#, &[]), Code::Unsupported);
        assert_eq!(code("{}", &["passkey"]), Code::Unsupported);
        assert_eq!(code("{}", &["nope"]), Code::NotFound);
        assert_eq!(code(r#"{"added":"x"}"#, &["added"]), Code::Usage);
    }

    fn payload() -> impl Strategy<Value = Fields> {
        let name = prop_oneof![
            "[A-Za-z_][A-Za-z0-9_.]{0,8}",
            prop::sample::select(vec!["login", "password", "url", "LOGIN", "fileRef"])
                .prop_map(String::from),
        ]
        .prop_filter("reserved", |n| !n.starts_with("custom."));
        let value = prop_oneof![
            any::<String>().prop_map(|s| Value::One(s.into())),
            prop::collection::vec(any::<String>(), 2..4)
                .prop_map(|v| Value::Many(v.into_iter().map(Into::into).collect())),
        ];
        prop::collection::vec((name, value), 0..8).prop_map(|entries| {
            let mut fields = Fields::default();
            for (name, value) in entries {
                fields.insert(name, value);
            }
            fields
        })
    }

    proptest! {
        #[test]
        fn what_is_created_reads_back(fields in payload()) {
            let r = KeeperRecord::create(&fields).unwrap();
            let sent = serde_json::to_string(&r).unwrap();
            let (got, unreadable) =
                serde_json::from_str::<KeeperRecord>(&sent).unwrap().read_all().unwrap();
            prop_assert_eq!(serde_json::to_value(&got).unwrap(), serde_json::to_value(&fields).unwrap());
            prop_assert!(unreadable.is_empty());
        }

        #[test]
        fn converted_names_are_valid(label in any::<String>()) {
            prop_assert!(is_field_name(&name_of(&label)));
        }
    }
}
