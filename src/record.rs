//! Field names and values, and their JSON form (section 4 of the spec).

use std::fmt;

use indexmap::IndexMap;
use secrecy::{ExposeSecret, SecretString};
use serde::de::{Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Error, Result};

/// What a masked value prints as, whatever its length.
pub const MASK: &str = "********";

/// One string, or several.
#[derive(Clone, Debug)]
pub enum Value {
    One(SecretString),
    Many(Vec<SecretString>),
}

impl Value {
    pub fn strings(&self) -> &[SecretString] {
        match self {
            Value::One(s) => std::slice::from_ref(s),
            Value::Many(list) => list,
        }
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::One(s.into())
    }
}

/// Exposes the value. Used only for the daemon's socket and unmasked output.
impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Value::One(s) => serializer.serialize_str(s.expose_secret()),
            Value::Many(list) => serializer.collect_seq(list.iter().map(|s| s.expose_secret())),
        }
    }
}

/// A record's fields, in order. Names are unique and valid.
#[derive(Clone, Debug, Default)]
pub struct Fields(IndexMap<String, Value>);

impl Fields {
    /// Parses a payload for `create` or `update`.
    ///
    /// Errors name the field but never quote a value.
    pub fn from_input(json: &[u8]) -> Result<Self> {
        let fields: Fields = serde_json::from_slice(json).map_err(|e| {
            Error::usage(
                if e.is_data() && !e.to_string().starts_with("invalid type") {
                    e.to_string()
                } else if e.is_data() {
                    "input must be a JSON object".to_string()
                } else {
                    format!("invalid JSON at line {} column {}", e.line(), e.column())
                },
            )
        })?;
        fields.check_input()?;
        Ok(fields)
    }

    /// Rejects masked output given back as input.
    pub fn check_input(&self) -> Result<()> {
        for (name, value) in &self.0 {
            if value.strings().iter().any(|s| s.expose_secret() == MASK) {
                return Err(Error::usage(format!("field {name} is a masked value")));
            }
        }
        Ok(())
    }

    /// Adds a field. Returns false if the name is already present.
    pub fn insert(&mut self, name: String, value: Value) -> bool {
        debug_assert!(is_field_name(&name));
        self.0.insert(name, value).is_none()
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.iter().map(|(name, value)| (name.as_str(), value))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The same names, with every value masked.
    pub fn masked(&self) -> Self {
        Fields(self.0.keys().map(|k| (k.clone(), MASK.into())).collect())
    }
}

impl Serialize for Fields {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, value) in &self.0 {
            map.serialize_entry(name, value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct FieldsVisitor;

        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = Fields;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Fields, A::Error> {
                let mut fields = Fields::default();
                while let Some(name) = map.next_key::<String>()? {
                    if !is_field_name(&name) {
                        return Err(A::Error::custom("invalid field name"));
                    }
                    let Input(value) = map.next_value()?;
                    let value = value.ok_or_else(|| {
                        A::Error::custom(format!(
                            "field {name} must be a string, or an array of two or more strings"
                        ))
                    })?;
                    if fields.get(&name).is_some() {
                        return Err(A::Error::custom(format!("field {name} is repeated")));
                    }
                    fields.insert(name, value);
                }
                Ok(fields)
            }
        }

        deserializer.deserialize_map(FieldsVisitor)
    }
}

/// Any JSON value, or `None` if it isn't valid for a field. Accepting
/// everything here keeps serde from quoting a bad value in its error.
struct Input(Option<Value>);

impl<'de> Deserialize<'de> for Input {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct InputVisitor;

        impl<'de> Visitor<'de> for InputVisitor {
            type Value = Input;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a value")
            }

            fn visit_str<E>(self, s: &str) -> std::result::Result<Input, E> {
                Ok(Input(Some(s.into())))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Input, A::Error> {
                let mut strings = Vec::new();
                let mut valid = true;
                while let Some(Input(item)) = seq.next_element()? {
                    match item {
                        Some(Value::One(s)) => strings.push(s),
                        _ => valid = false,
                    }
                }
                valid &= strings.len() >= 2;
                Ok(Input(valid.then_some(Value::Many(strings))))
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Input, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Input(None))
            }

            fn visit_unit<E>(self) -> std::result::Result<Input, E> {
                Ok(Input(None))
            }

            fn visit_bool<E>(self, _: bool) -> std::result::Result<Input, E> {
                Ok(Input(None))
            }

            fn visit_i64<E>(self, _: i64) -> std::result::Result<Input, E> {
                Ok(Input(None))
            }

            fn visit_u64<E>(self, _: u64) -> std::result::Result<Input, E> {
                Ok(Input(None))
            }

            fn visit_f64<E>(self, _: f64) -> std::result::Result<Input, E> {
                Ok(Input(None))
            }
        }

        deserializer.deserialize_any(InputVisitor)
    }
}

/// `^[A-Za-z_][A-Za-z0-9_.]*$`, as in `schemas/record.schema.json`.
pub fn is_field_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Code;

    fn error(json: &str) -> String {
        let e = Fields::from_input(json.as_bytes()).unwrap_err();
        assert_eq!(e.code, Code::Usage);
        e.message
    }

    #[test]
    fn input_and_output_have_the_same_shape() {
        let json = r#"{"z":"1","API_KEY":"a \"b\"\n","list":["x","y"],"empty":""}"#;
        let fields = Fields::from_input(json.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&fields).unwrap(), json);
        assert_eq!(
            serde_json::to_string(&fields.masked()).unwrap(),
            r#"{"z":"********","API_KEY":"********","list":"********","empty":"********"}"#
        );
    }

    #[test]
    fn rejects_bad_input_without_quoting_values() {
        for value in ["null", "31337", "3.1337", "true", r#"{"a":"31337"}"#, "[]"] {
            let message = error(&format!(r#"{{"pin":{value}}}"#));
            assert!(
                message.starts_with("field pin must be a string"),
                "{message}"
            );
            assert!(!message.contains("1337"), "{message}");
        }
        assert!(error(r#"{"pin":["31337"]}"#).starts_with("field pin must be"));
        assert!(error(r#"{"pin":["31337",1]}"#).starts_with("field pin must be"));
        assert!(error(r#"{"a":"31337","a":"x"}"#).starts_with("field a is repeated"));
        assert!(error(r#"{"31337":"x"}"#).starts_with("invalid field name"));
        assert_eq!(error(r#""31337""#), "input must be a JSON object");
        assert_eq!(error(r#"{"a":"31337"#), "invalid JSON at line 1 column 11");
    }

    #[test]
    fn rejects_masked_values() {
        assert_eq!(error(r#"{"a":"********"}"#), "field a is a masked value");
        assert_eq!(
            error(r#"{"a":["x","********"]}"#),
            "field a is a masked value"
        );
    }

    #[test]
    fn debug_output_is_redacted() {
        let fields = Fields::from_input(br#"{"a":"hunter2","b":["hunter2","x"]}"#).unwrap();
        assert!(!format!("{fields:?}").contains("hunter2"));
    }

    #[test]
    fn field_names_match_the_schema() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../schemas/record.schema.json")).unwrap();
        let pattern = &schema["propertyNames"]["pattern"];
        assert_eq!(pattern, "^[A-Za-z_][A-Za-z0-9_.]*$");
        for (name, valid) in [("a", true), ("_1.b", true), ("", false), ("1a", false)] {
            assert_eq!(is_field_name(name), valid, "{name}");
        }
        assert!(!is_field_name("a-b") && !is_field_name("\u{e9}") && !is_field_name("a\n"));
    }
}
