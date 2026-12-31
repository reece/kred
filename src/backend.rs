//! What the daemon needs from each place that stores records (section 8 of the
//! spec), and the in-memory one.

use std::cell::{Cell, RefCell};

use serde::Deserialize;

use crate::config::Place;
use crate::keeper::KeeperRecord;
use crate::record::Fields;
use crate::{Code, Error, Result};

/// Where deleted records go, inside a vault's root. Also in the Keeper worker.
pub const TRASH: &str = "_trash";

/// A record's place and field names, without values.
#[derive(Deserialize)]
pub struct Summary {
    pub uid: String,
    /// The folders below the vault's root.
    pub folder: Vec<String>,
    pub name: String,
    #[serde(flatten)]
    pub record: KeeperRecord,
}

/// Every operation takes the vault's place, and refuses records outside it.
pub trait Backend {
    /// Fetches changes made elsewhere.
    fn sync(&self) -> Result<()>;
    fn list(&self, place: &Place) -> Result<Vec<Summary>>;
    fn get(&self, place: &Place, uid: &str) -> Result<KeeperRecord>;
    /// Creates missing folders too. Fails if the name is taken.
    fn create(
        &self,
        place: &Place,
        folder: &[String],
        name: &str,
        record: KeeperRecord,
    ) -> Result<()>;
    /// Sets `fields` and removes `unset`. Fails if the record is changed
    /// elsewhere meanwhile.
    fn update(&self, place: &Place, uid: &str, fields: &Fields, unset: &[String]) -> Result<()>;
    /// Moves the record to the same folder below `TRASH`. Returns its name
    /// there, which has the UID added if the name was taken.
    fn trash(&self, place: &Place, uid: &str) -> Result<String>;
    /// Deletes the record permanently.
    fn purge(&self, place: &Place, uid: &str) -> Result<()>;
}

/// Records that last until the daemon exits.
#[derive(Default)]
pub struct Memory {
    records: RefCell<Vec<Stored>>,
    last_uid: Cell<u64>,
}

struct Stored {
    uid: String,
    folder: Vec<String>,
    name: String,
    record: KeeperRecord,
}

impl Backend for Memory {
    fn sync(&self) -> Result<()> {
        Ok(())
    }

    fn list(&self, place: &Place) -> Result<Vec<Summary>> {
        let records = self.records.borrow();
        let inside = records.iter().filter_map(|stored| {
            Some(Summary {
                uid: stored.uid.clone(),
                folder: stored.folder.strip_prefix(&place.root[..])?.to_vec(),
                name: stored.name.clone(),
                record: stored.record.without_values(),
            })
        });
        Ok(inside.collect())
    }

    fn get(&self, place: &Place, uid: &str) -> Result<KeeperRecord> {
        let records = self.records.borrow();
        let mut inside = records.iter().filter(|s| s.folder.starts_with(&place.root));
        let found = inside.find(|s| s.uid == uid).ok_or_else(missing)?;
        Ok(found.record.clone())
    }

    fn create(
        &self,
        place: &Place,
        folder: &[String],
        name: &str,
        record: KeeperRecord,
    ) -> Result<()> {
        let folder = [&place.root, folder].concat();
        let mut records = self.records.borrow_mut();
        if records.iter().any(|s| s.folder == folder && s.name == name) {
            let message = "a record with this name already exists";
            return Err(Error::new(Code::Conflict, message));
        }
        self.last_uid.set(self.last_uid.get() + 1);
        records.push(Stored {
            uid: format!("m{}", self.last_uid.get()),
            folder,
            name: name.to_string(),
            record,
        });
        Ok(())
    }

    fn update(&self, place: &Place, uid: &str, fields: &Fields, unset: &[String]) -> Result<()> {
        let mut records = self.records.borrow_mut();
        let mut inside = records
            .iter_mut()
            .filter(|s| s.folder.starts_with(&place.root));
        let found = inside.find(|s| s.uid == uid).ok_or_else(missing)?;
        // A failed update must change nothing.
        let mut changed = found.record.clone();
        changed.update(fields, unset)?;
        found.record = changed;
        Ok(())
    }

    fn trash(&self, place: &Place, uid: &str) -> Result<String> {
        let mut records = self.records.borrow_mut();
        let i = position(&records, place, uid)?;
        let below = &records[i].folder[place.root.len()..];
        let folder = [&place.root, &[TRASH.to_string()][..], below].concat();
        let mut name = records[i].name.clone();
        if records.iter().any(|s| s.folder == folder && s.name == name) {
            name = format!("{name}~{uid}");
        }
        records[i].folder = folder;
        records[i].name.clone_from(&name);
        Ok(name)
    }

    fn purge(&self, place: &Place, uid: &str) -> Result<()> {
        let mut records = self.records.borrow_mut();
        let i = position(&records, place, uid)?;
        records.remove(i);
        Ok(())
    }
}

fn position(records: &[Stored], place: &Place, uid: &str) -> Result<usize> {
    let mut records = records.iter();
    let found = records.position(|s| s.uid == uid && s.folder.starts_with(&place.root));
    found.ok_or_else(missing)
}

fn missing() -> Error {
    Error::new(Code::NotFound, "no such record")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(json: &str) -> Fields {
        Fields::from_input(json.as_bytes()).unwrap()
    }

    #[test]
    fn vaults_in_memory_are_separate() {
        let memory = Memory::default();
        let (a, b) = (Place::memory("a"), Place::memory("b"));
        let new = || KeeperRecord::create(&fields(r#"{"k":"v"}"#)).unwrap();
        memory.create(&a, &["f".to_string()], "r", new()).unwrap();
        memory.create(&b, &["f".to_string()], "r", new()).unwrap();
        let e = memory
            .create(&a, &["f".to_string()], "r", new())
            .unwrap_err();
        assert_eq!(e.code, Code::Conflict);

        let [record] = &memory.list(&a).unwrap()[..] else {
            panic!("one record")
        };
        assert_eq!(
            (&record.folder[..], &record.name[..]),
            (&["f".to_string()][..], "r")
        );
        assert_eq!(record.record.used_names(), ["k"]);
        assert!(record.record.read("k").is_err(), "a list has no values");
        assert_eq!(
            memory.get(&b, &record.uid).unwrap_err().code,
            Code::NotFound
        );

        let update = |json, unset: &[String]| memory.update(&a, &record.uid, &fields(json), unset);
        assert!(update(r#"{"k":"new"}"#, &["nope".to_string()]).is_err());
        let read = || memory.get(&a, &record.uid).unwrap().read_all().unwrap().0;
        assert_eq!(serde_json::to_string(&read()).unwrap(), r#"{"k":"v"}"#);
        update(r#"{"x":"y"}"#, &["k".to_string()]).unwrap();
        assert_eq!(serde_json::to_string(&read()).unwrap(), r#"{"x":"y"}"#);
    }

    #[test]
    fn the_trash_keeps_every_record() {
        let memory = Memory::default();
        let (a, b) = (Place::memory("a"), Place::memory("b"));
        let names = ["r", "r~m2"];
        for name in names {
            let new = KeeperRecord::create(&fields(r#"{"k":"v"}"#)).unwrap();
            memory.create(&a, &["f".to_string()], "r", new).unwrap();
            let uid = &memory.list(&a).unwrap().pop().unwrap().uid;
            assert_eq!(memory.trash(&b, uid).unwrap_err().code, Code::NotFound);
            assert_eq!(memory.purge(&b, uid).unwrap_err().code, Code::NotFound);
            assert_eq!(memory.trash(&a, uid).unwrap(), name);
        }
        let listed = memory.list(&a).unwrap();
        assert_eq!([&listed[0].name, &listed[1].name], names);
        assert!(listed.iter().all(|r| r.folder == [TRASH, "f"]));
        memory.purge(&a, &listed[0].uid).unwrap();
        assert_eq!(memory.list(&a).unwrap().len(), 1);
    }
}
