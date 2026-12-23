use super::Step;
use crate::util::{read_json, write_json_atomic};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub before: Step,
    pub after: Step,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoRecord {
    pub id: String,
    pub title: String,
    pub applied_at: String,
    pub needs_reboot: bool,
    pub changes: Vec<Change>,
}

impl UndoRecord {
    pub fn restore_steps(&self) -> Vec<Step> {
        self.changes.iter().rev().map(|c| c.before.clone()).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoFile {
    pub version: u32,
    pub records: BTreeMap<String, UndoRecord>,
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

    pub fn merge(&mut self, id: &str, title: &str, needs_reboot: bool, changes: &[Change]) {
        let record = self.records.entry(id.to_string()).or_insert_with(|| UndoRecord {
            id: id.to_string(),
            title: title.to_string(),
            applied_at: String::new(),
            needs_reboot,
            changes: Vec::new(),
        });
        record.applied_at = crate::util::now();
        record.needs_reboot |= needs_reboot;
        for change in changes {
            let target = change.after.target();
            match record.changes.iter_mut().find(|c| c.after.target() == target) {
                Some(existing) => existing.after = change.after.clone(),
                None => record.changes.push(change.clone()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::checkup::{FirewallProfile, Hive, RegValue};

    fn uac_changes() -> Vec<Change> {
        let key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        vec![
            Change {
                before: Step::reg(Hive::LocalMachine, key, "ConsentPromptBehaviorAdmin", RegValue::Dword(0)),
                after: Step::reg(Hive::LocalMachine, key, "ConsentPromptBehaviorAdmin", RegValue::Dword(5)),
            },
            Change {
                before: Step::reg(Hive::LocalMachine, key, "PromptOnSecureDesktop", RegValue::Absent),
                after: Step::reg(Hive::LocalMachine, key, "PromptOnSecureDesktop", RegValue::Dword(1)),
            },
        ]
    }

    #[test]
    fn round_trips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkup-undo.json");
        assert_eq!(UndoFile::load(&path).unwrap(), UndoFile::default());
        let mut file = UndoFile::default();
        file.merge("uac", "User Account Control", false, &uac_changes());
        file.merge(
            "guest-account",
            "Guest account",
            false,
            &[Change {
                before: Step::GuestAccount { name: "Guest".into(), disabled: false },
                after: Step::GuestAccount { name: "Guest".into(), disabled: true },
            }],
        );
        file.merge(
            "smbv1",
            "SMBv1",
            true,
            &[Change {
                before: Step::reg(
                    Hive::LocalMachine,
                    r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation",
                    "DependOnService",
                    RegValue::MultiSz(vec!["Bowser".into(), "MRxSmb10".into(), "MRxSmb20".into(), "NSI".into()]),
                ),
                after: Step::reg(
                    Hive::LocalMachine,
                    r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation",
                    "DependOnService",
                    RegValue::MultiSz(vec!["Bowser".into(), "MRxSmb20".into(), "NSI".into()]),
                ),
            }],
        );
        file.merge(
            "firewall",
            "Firewall",
            false,
            &[Change {
                before: Step::Firewall { profile: FirewallProfile::Public, on: false },
                after: Step::Firewall { profile: FirewallProfile::Public, on: true },
            }],
        );
        file.save(&path).unwrap();
        let loaded = UndoFile::load(&path).unwrap();
        assert_eq!(loaded, file);
        let restore = loaded.records["uac"].restore_steps();
        assert_eq!(restore.len(), 2);
        assert_eq!(restore[0], uac_changes()[1].before);
        assert_eq!(restore[1], uac_changes()[0].before);
        assert!(loaded.records["smbv1"].needs_reboot);
    }

    #[test]
    fn a_second_fix_keeps_the_original_value() {
        let mut file = UndoFile::default();
        file.merge("uac", "User Account Control", false, &uac_changes());
        let key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        let again = Change {
            before: Step::reg(Hive::LocalMachine, key, "ConsentPromptBehaviorAdmin", RegValue::Dword(5)),
            after: Step::reg(Hive::LocalMachine, key, "ConsentPromptBehaviorAdmin", RegValue::Dword(2)),
        };
        file.merge("uac", "User Account Control", false, &[again]);
        let record = &file.records["uac"];
        assert_eq!(record.changes.len(), 2);
        assert_eq!(record.changes[0].before, uac_changes()[0].before);
        assert_eq!(record.changes[0].after.state(), "2 (REG_DWORD)");
    }

    #[test]
    fn json_shape_is_stable() {
        let mut file = UndoFile::default();
        file.merge("uac", "User Account Control", false, &uac_changes());
        let json = serde_json::to_value(&file).unwrap();
        let before = &json["records"]["uac"]["changes"][1]["before"];
        assert_eq!(before["kind"], "registry");
        assert_eq!(before["hive"], "HKLM");
        assert_eq!(before["value"], "PromptOnSecureDesktop");
        assert_eq!(before["data"]["type"], "absent");
        let after = &json["records"]["uac"]["changes"][0]["after"];
        assert_eq!(after["data"], serde_json::json!({"type": "dword", "data": 5}));
    }
}
