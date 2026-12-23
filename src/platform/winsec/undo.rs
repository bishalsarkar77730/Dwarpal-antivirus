use super::state::{Setting, Value};
use crate::util::{read_json, write_json_atomic};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub setting: Setting,
    pub before: Value,
    pub after: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub label: String,
    pub applied_at: String,
    pub changes: Vec<Change>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoFile {
    pub version: u32,
    pub records: BTreeMap<String, Record>,
}

impl Default for UndoFile {
    fn default() -> Self {
        UndoFile { version: 1, records: BTreeMap::new() }
    }
}

impl UndoFile {
    pub fn load(path: &Path) -> Result<UndoFile> {
        if !path.exists() {
            return Ok(UndoFile::default());
        }
        read_json(path)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_json_atomic(path, self)
    }

    pub fn owner(&self, setting: &Setting) -> Option<&str> {
        self.records.values().find(|r| r.changes.iter().any(|c| c.setting == *setting)).map(|r| r.id.as_str())
    }

    pub fn merge(&mut self, id: &str, label: &str, changes: &[Change]) {
        let owned: Vec<Change> =
            changes.iter().filter(|c| self.owner(&c.setting).is_none_or(|o| o == id)).cloned().collect();
        for change in changes {
            if let Some(owner) = self.owner(&change.setting).filter(|o| *o != id).map(str::to_string) {
                if let Some(c) = self
                    .records
                    .get_mut(&owner)
                    .and_then(|r| r.changes.iter_mut().find(|c| c.setting == change.setting))
                {
                    c.after = change.after.clone();
                }
            }
        }
        let record = self.records.entry(id.to_string()).or_insert_with(|| Record {
            id: id.to_string(),
            label: label.to_string(),
            applied_at: String::new(),
            changes: Vec::new(),
        });
        record.applied_at = crate::util::now();
        for change in owned {
            match record.changes.iter_mut().find(|c| c.setting == change.setting) {
                Some(existing) => existing.after = change.after,
                None => record.changes.push(change),
            }
        }
    }

    pub fn take(&mut self, id: &str, still_needed: &dyn Fn(&Setting) -> Option<String>) -> Option<Vec<Change>> {
        let record = self.records.remove(id)?;
        let mut restore = Vec::new();
        for change in record.changes {
            match still_needed(&change.setting).filter(|other| other != id) {
                Some(other) if self.records.contains_key(&other) => {
                    let r = self.records.get_mut(&other).expect("checked");
                    if !r.changes.iter().any(|c| c.setting == change.setting) {
                        r.changes.push(change);
                    }
                }
                _ => restore.push(change),
            }
        }
        restore.reverse();
        Some(restore)
    }

    pub fn forget(&mut self, setting: &Setting) -> Option<Change> {
        for record in self.records.values_mut() {
            if let Some(pos) = record.changes.iter().position(|c| c.setting == *setting) {
                return Some(record.changes.remove(pos));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::state::Pref;
    use super::*;

    fn maps(before: u32, after: u32) -> Change {
        Change {
            setting: Setting::Pref(Pref::MapsReporting),
            before: Value::Number(before),
            after: Value::Number(after),
        }
    }

    fn cloud(before: u32, after: u32) -> Change {
        Change {
            setting: Setting::Pref(Pref::CloudBlockLevel),
            before: Value::Number(before),
            after: Value::Number(after),
        }
    }

    #[test]
    fn round_trips_and_keeps_the_original_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("winsec-undo.json");
        assert_eq!(UndoFile::load(&path).unwrap(), UndoFile::default());
        let mut f = UndoFile::default();
        f.merge("cloud-high", "Cloud", &[cloud(0, 2), maps(0, 2)]);
        f.merge("cloud-high", "Cloud", &[cloud(2, 4)]);
        f.save(&path).unwrap();
        let loaded = UndoFile::load(&path).unwrap();
        assert_eq!(loaded, f);
        let r = &loaded.records["cloud-high"];
        assert_eq!(r.changes.len(), 2);
        assert_eq!(r.changes[0].before, Value::Number(0));
        assert_eq!(r.changes[0].after, Value::Number(4));
        let json = serde_json::to_value(&loaded).unwrap();
        let c = &json["records"]["cloud-high"]["changes"][1];
        assert_eq!(c["setting"], serde_json::json!({"kind": "pref", "target": "maps_reporting"}));
        assert_eq!(c["before"], serde_json::json!({"type": "number", "data": 0}));
    }

    #[test]
    fn a_shared_setting_stays_with_its_first_owner() {
        let mut f = UndoFile::default();
        f.merge("cloud-high", "Cloud", &[cloud(0, 2), maps(0, 2)]);
        f.merge("block-first-sight", "BAFS", &[maps(2, 2)]);
        assert_eq!(f.records["block-first-sight"].changes.len(), 0);
        assert_eq!(f.owner(&Setting::Pref(Pref::MapsReporting)), Some("cloud-high"));
    }

    #[test]
    fn undo_hands_shared_settings_to_items_still_on() {
        let mut f = UndoFile::default();
        f.merge("cloud-high", "Cloud", &[cloud(0, 2), maps(0, 2)]);
        f.merge("block-first-sight", "BAFS", &[]);
        let needed = |s: &Setting| (*s == Setting::Pref(Pref::MapsReporting)).then(|| "block-first-sight".to_string());
        let restore = f.take("cloud-high", &needed).unwrap();
        assert_eq!(restore, vec![cloud(0, 2)]);
        assert_eq!(f.records["block-first-sight"].changes, vec![maps(0, 2)]);
        let restore = f.take("block-first-sight", &|_| None).unwrap();
        assert_eq!(restore, vec![maps(0, 2)]);
        assert!(f.records.is_empty());
        assert!(f.take("cloud-high", &|_| None).is_none());
    }

    #[test]
    fn restore_runs_in_reverse_order() {
        let mut f = UndoFile::default();
        f.merge("cloud-high", "Cloud", &[cloud(0, 2), maps(1, 2)]);
        let restore = f.take("cloud-high", &|_| None).unwrap();
        assert_eq!(restore, vec![maps(1, 2), cloud(0, 2)]);
    }

    #[test]
    fn forget_removes_one_setting() {
        let mut f = UndoFile::default();
        let ex = Change {
            setting: Setting::AsrExclusion(r"D:\code".into()),
            before: Value::Present(false),
            after: Value::Present(true),
        };
        f.merge("asr-prevalence", "Prevalence", std::slice::from_ref(&ex));
        assert_eq!(f.forget(&ex.setting), Some(ex));
        assert!(f.records["asr-prevalence"].changes.is_empty());
    }
}
