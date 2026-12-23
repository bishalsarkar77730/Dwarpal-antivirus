use super::state::{DefenderStatus, Entry, Mitigation, Pref, Prefs, Setting, Snapshot, Value, OPTION_ON};
use super::{Applied, System};
use crate::platform::checkup::RegValue;
use anyhow::Result;
use std::cell::{Cell, RefCell};

pub struct Fake {
    snap: RefCell<Snapshot>,
    base: Snapshot,
    elevated: bool,
    refused: Vec<Setting>,
    applies: Cell<usize>,
    reads: Cell<usize>,
}

impl Fake {
    pub fn fresh() -> Fake {
        let snap = Snapshot {
            prefs: Some(Prefs {
                cfa: 0,
                allowed_apps: Some(Vec::new()),
                asr: Default::default(),
                asr_exclusions: Some(Vec::new()),
                maps: 2,
                samples: 1,
                cloud: 0,
                bafs_disabled: false,
                pua: 0,
                network: 0,
            }),
            status: Some(DefenderStatus {
                running_mode: "Normal".into(),
                service: true,
                antivirus: true,
                realtime: true,
                tamper: Some(false),
            }),
            mitigation: Some(Mitigation::default()),
            products: vec!["Windows Defender".into()],
            exploit_raw: vec![RegValue::Absent, RegValue::Absent],
            blocklist: Some(RegValue::Dword(0)),
            edition: "Professional".into(),
            build: 26100,
        };
        Fake {
            base: snap.clone(),
            snap: RefCell::new(snap),
            elevated: true,
            refused: Vec::new(),
            applies: Cell::new(0),
            reads: Cell::new(0),
        }
    }

    pub fn with(self, f: impl FnOnce(&mut Snapshot)) -> Fake {
        f(&mut self.snap.borrow_mut());
        let base = self.snap.borrow().clone();
        Fake { base, ..self }
    }

    pub fn not_elevated(mut self) -> Fake {
        self.elevated = false;
        self
    }

    pub fn refuse(mut self, setting: Setting) -> Fake {
        self.refused.push(setting);
        self
    }

    pub fn tamper(self) -> Fake {
        self.with(|s| s.status.as_mut().unwrap().tamper = Some(true))
    }

    pub fn third_party(self, name: &str) -> Fake {
        let name = name.to_string();
        self.with(|s| {
            s.status.as_mut().unwrap().running_mode = "Passive Mode".into();
            s.products.push(name);
        })
    }

    pub fn snap(&self) -> Snapshot {
        self.snap.borrow().clone()
    }

    pub fn set(&self, f: impl FnOnce(&mut Snapshot)) {
        f(&mut self.snap.borrow_mut());
    }

    pub fn applies(&self) -> usize {
        self.applies.get()
    }

    pub fn reads(&self) -> usize {
        self.reads.get()
    }

    fn put(&self, entry: &Entry) {
        let mut s = self.snap.borrow_mut();
        let base = &self.base;
        match (&entry.setting, &entry.value) {
            (Setting::Pref(p), Value::Number(n)) => {
                let prefs = s.prefs.as_mut().unwrap();
                match p {
                    Pref::ControlledFolderAccess => prefs.cfa = *n,
                    Pref::CloudBlockLevel => prefs.cloud = *n,
                    Pref::MapsReporting => prefs.maps = *n,
                    Pref::SubmitSamplesConsent => prefs.samples = *n,
                    Pref::DisableBlockAtFirstSeen => prefs.bafs_disabled = *n != 0,
                    Pref::PuaProtection => prefs.pua = *n,
                    Pref::NetworkProtection => prefs.network = *n,
                }
            }
            (Setting::Asr(g), Value::Number(a)) => {
                s.prefs.as_mut().unwrap().asr.insert(g.clone(), *a);
            }
            (Setting::Asr(g), Value::Absent) => {
                s.prefs.as_mut().unwrap().asr.remove(g);
            }
            (Setting::AllowedApp(p), Value::Present(on)) => {
                if let Some(list) = s.prefs.as_mut().unwrap().allowed_apps.as_mut() {
                    toggle(list, p, *on);
                }
            }
            (Setting::AsrExclusion(p), Value::Present(on)) => {
                if let Some(list) = s.prefs.as_mut().unwrap().asr_exclusions.as_mut() {
                    toggle(list, p, *on);
                }
            }
            (Setting::Exploit, Value::Number(_)) => {
                s.mitigation =
                    Some(Mitigation { dep: OPTION_ON, cfg: OPTION_ON, sehop: OPTION_ON, bottom_up: OPTION_ON });
                s.exploit_raw = vec![RegValue::Binary(vec![0x11, 0x01]), RegValue::Binary(vec![0])];
            }
            (Setting::Exploit, Value::Raw(raw)) => {
                if *raw == base.exploit_raw {
                    s.mitigation = base.mitigation;
                }
                s.exploit_raw = raw.clone();
            }
            (Setting::DriverBlocklist, Value::Raw(v)) => s.blocklist = v.first().cloned(),
            other => panic!("fake can't apply {other:?}"),
        }
    }
}

fn toggle(list: &mut Vec<String>, item: &str, on: bool) {
    list.retain(|x| !super::state::same_path(x, item));
    if on {
        list.push(item.to_string());
    }
}

impl System for Fake {
    fn snapshot(&self, _powershell: bool) -> Result<Snapshot> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.snap())
    }

    fn apply(&self, entries: &[Entry], _powershell: bool) -> Applied {
        self.applies.set(self.applies.get() + 1);
        let mut error = None;
        for e in entries {
            if self.refused.contains(&e.setting) {
                error = Some(format!("{} was refused", e.setting.describe()));
                continue;
            }
            self.put(e);
        }
        Applied { error, after: self.snap() }
    }

    fn elevated(&self) -> bool {
        self.elevated
    }
}
