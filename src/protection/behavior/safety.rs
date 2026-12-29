use super::cmdline::{stem, word_matches};
use super::rules::{genuine_system_path, plain_path, system_root_of, Env, Proc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const ANTI_CHEAT_NAMES: &[&str] = &[
    "vgc",
    "vgk",
    "vgtray",
    "valorant*",
    "riotclient*",
    "easyanticheat*",
    "eaanticheat*",
    "beservice*",
    "battleye*",
    "faceit*",
];

pub const GAME_NAMES: &[&str] = &["steam*", "epicgames*", "battle.net*"];

pub const CRITICAL_NAMES: &[&str] =
    &["system", "registry", "memcompression", "smss", "csrss", "wininit", "services", "lsass", "lsaiso", "winlogon"];

const OWN_NAMES: &[&str] = &["dwarpal", "dwarpal-ui", "uninstall"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub pid: u32,
    pub created: u64,
    pub image: String,
}

impl Identity {
    pub fn of(p: &Proc) -> Self {
        Self { pid: p.pid, created: p.created, image: p.image.clone() }
    }
}

pub fn same_process(expected: &Identity, created: u64, image: &str) -> bool {
    expected.pid > 4
        && expected.created != 0
        && created == expected.created
        && !image.is_empty()
        && plain_path(image) == plain_path(&expected.image)
}

pub fn is_anti_cheat(name: &str) -> bool {
    !name.is_empty() && ANTI_CHEAT_NAMES.iter().any(|g| word_matches(name, g))
}

pub fn is_game(name: &str) -> bool {
    is_anti_cheat(name) || (!name.is_empty() && GAME_NAMES.iter().any(|g| word_matches(name, g)))
}

pub fn hands_off(image: &str) -> bool {
    is_anti_cheat(&stem(image))
}

#[derive(Debug, Clone, Default)]
pub struct Guardrails {
    pub own_pid: u32,
    pub own_dirs: Vec<String>,
    pub exclude: Vec<String>,
    pub system_root: String,
}

fn parent_dir(path: &str) -> String {
    let p = plain_path(path);
    match p.rfind('\\') {
        Some(i) => p[..i].to_string(),
        None => String::new(),
    }
}

impl Guardrails {
    pub fn current(exclude: &[String]) -> Self {
        let mut own_dirs = Vec::new();
        if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
            own_dirs.push(plain_path(&dir.to_string_lossy()));
        }
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            own_dirs.push(plain_path(&PathBuf::from(pf).join("Dwarpal").to_string_lossy()));
        }
        Self {
            own_pid: std::process::id(),
            own_dirs,
            exclude: exclude.iter().map(|e| e.to_lowercase()).filter(|e| !e.is_empty()).collect(),
            system_root: system_root_of(&std::env::var("SystemRoot").unwrap_or_default()),
        }
    }

    pub fn is_own(&self, image: &str) -> bool {
        !image.is_empty()
            && OWN_NAMES.contains(&stem(image).as_str())
            && self.own_dirs.iter().any(|d| *d == parent_dir(image))
    }

    pub fn excluded(&self, path: &str) -> bool {
        !path.is_empty() && crate::exclusion::applies(path, &self.exclude)
    }

    fn signed(env: &mut dyn Env, path: &str) -> bool {
        !path.is_empty() && env.signer(path).is_some()
    }

    fn game(&self, image: &str, env: &mut dyn Env) -> bool {
        is_game(&stem(image))
            && (crate::exclusion::hit(image, &self.exclude) == crate::exclusion::Hit::Place
                || (Self::signed(env, image) && !super::rules::in_risky_dir(image)))
    }

    pub fn critical(&self, p: &Proc) -> bool {
        if p.pid <= 4 {
            return true;
        }
        let name = p.name();
        CRITICAL_NAMES.contains(&name.as_str())
            && genuine_system_path(&name, &p.image, &self.system_root) != Some(false)
    }

    pub fn in_system_dir(&self, image: &str) -> bool {
        let dir = parent_dir(image);
        let root = &self.system_root;
        dir == format!(r"{root}\system32") || dir == format!(r"{root}\syswow64")
    }

    pub fn protected(&self, p: &Proc, lolbin: bool, env: &mut dyn Env) -> Option<&'static str> {
        if p.pid == self.own_pid || self.is_own(&p.image) || self.is_own(&p.parent_image) {
            return Some("it belongs to Dwarpal");
        }
        if self.critical(p) {
            return Some("it is a critical Windows process");
        }
        if self.game(&p.image, env) || (!p.parent_image.is_empty() && self.game(&p.parent_image, env)) {
            return Some("it belongs to a game or anti-cheat");
        }
        if self.excluded(&p.image) || self.excluded(&p.parent_image) {
            return Some("it is excluded in your settings");
        }
        if !lolbin
            && self.in_system_dir(&p.image)
            && env.signer(&p.image).is_some_and(|s| s.to_lowercase().contains("microsoft windows"))
        {
            return Some("it is a signed Windows program");
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Signers(HashMap<String, String>);

    impl Env for Signers {
        fn signer(&mut self, path: &str) -> Option<String> {
            self.0.get(&path.to_lowercase()).cloned()
        }
        fn read_text(&mut self, _: &str) -> Option<String> {
            None
        }
        fn system_root(&self) -> String {
            r"c:\windows".into()
        }
    }

    fn rails() -> Guardrails {
        Guardrails {
            own_pid: 777,
            own_dirs: vec![r"c:\program files\dwarpal".into()],
            exclude: vec!["riot games".into(), "riot vanguard".into()],
            system_root: r"c:\windows".into(),
        }
    }

    fn p(pid: u32, image: &str, parent: &str) -> Proc {
        Proc { pid, created: 5, image: image.into(), parent_image: parent.into(), ..Proc::default() }
    }

    #[test]
    fn pid_reuse_is_detected() {
        let id = Identity { pid: 1000, created: 133_000_000_000, image: r"C:\Users\bob\Downloads\a.exe".into() };
        assert!(same_process(&id, 133_000_000_000, r"c:\users\bob\downloads\A.EXE"));
        assert!(same_process(&id, 133_000_000_000, r"\\?\C:\Users\bob\Downloads\a.exe"));
        assert!(!same_process(&id, 133_000_000_001, r"C:\Users\bob\Downloads\a.exe"));
        assert!(!same_process(&id, 133_000_000_000, r"C:\Windows\System32\notepad.exe"));
        assert!(!same_process(&id, 133_000_000_000, ""));
        let zero = Identity { created: 0, ..id.clone() };
        assert!(!same_process(&zero, 0, &id.image));
        let system = Identity { pid: 4, ..id };
        assert!(!same_process(&system, 133_000_000_000, &system.image));
    }

    #[test]
    fn critical_processes_are_never_touched() {
        let r = rails();
        let mut env = Signers::default();
        assert!(r.protected(&p(4, "", ""), true, &mut env).is_some());
        assert!(r.protected(&p(0, "", ""), true, &mut env).is_some());
        for name in ["csrss", "smss", "wininit", "services", "lsass", "winlogon"] {
            let real = p(600, &format!(r"C:\Windows\System32\{name}.exe"), "");
            assert!(r.protected(&real, true, &mut env).is_some(), "{name}");
        }
        let unknown_path = p(600, "", "");
        assert!(r.protected(&Proc { cmdline: "lsass.exe".into(), ..unknown_path }, true, &mut env).is_some());
        let fake = p(600, r"C:\Users\bob\AppData\Roaming\lsass.exe", "");
        assert!(r.protected(&fake, false, &mut env).is_none());
    }

    #[test]
    fn dwarpal_itself_and_its_children_are_skipped() {
        let r = rails();
        let mut env = Signers::default();
        assert!(r.protected(&p(777, r"C:\x\whatever.exe", ""), true, &mut env).is_some());
        let child = p(
            900,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Program Files\Dwarpal\dwarpal.exe",
        );
        assert_eq!(r.protected(&child, true, &mut env), Some("it belongs to Dwarpal"));
        let fake = p(900, r"C:\Users\bob\Downloads\dwarpal.exe", "");
        assert!(r.protected(&fake, true, &mut env).is_none());
    }

    #[test]
    fn games_need_a_signature_or_an_excluded_path() {
        let r = rails();
        let mut env = Signers::default();
        let steam = r"C:\Program Files (x86)\Steam\steam.exe";
        env.0.insert(steam.to_lowercase(), "Valve Corp.".into());
        assert!(r.protected(&p(900, steam, ""), true, &mut env).is_some());
        let child = p(901, r"C:\Windows\System32\cmd.exe", steam);
        assert!(r.protected(&child, true, &mut env).is_some());
        let vgc = r"C:\Program Files\Riot Vanguard\vgc.exe";
        assert!(r.protected(&p(902, vgc, ""), true, &mut env).is_some());
        let valorant = r"D:\Riot Games\VALORANT\live\VALORANT.exe";
        assert!(r.protected(&p(903, valorant, ""), true, &mut env).is_some());
        let spoof = p(904, r"C:\Users\bob\AppData\Local\Temp\steam_update.exe", "");
        assert!(r.protected(&spoof, true, &mut env).is_none());
        for name in [
            "vgc",
            "vgk",
            "VALORANT-Win64-Shipping",
            "RiotClientServices",
            "EasyAntiCheat_EOS",
            "BEService",
            "FACEITClient",
            "steamwebhelper",
            "EpicGamesLauncher",
            "Battle.net",
        ] {
            assert!(is_game(&name.to_lowercase()), "{name}");
        }
        assert!(!is_game("notepad"));
        assert!(!is_game(""));
        assert!(hands_off(r"D:\Riot Games\VALORANT\live\VALORANT-Win64-Shipping.exe"));
        assert!(hands_off("vgc.exe"));
        assert!(hands_off(r"\Device\HarddiskVolume3\Program Files\EasyAntiCheat\EasyAntiCheat.exe"));
        assert!(hands_off("BEService_x64.exe") && hands_off("FACEITClient.exe") && hands_off("RiotClientServices.exe"));
        assert!(!hands_off("steam.exe") && !hands_off("vgc2.exe") && !hands_off("") && !hands_off("cmd.exe"));
    }

    #[test]
    fn signed_windows_binaries_only_for_lolbin_rules() {
        let r = rails();
        let mut env = Signers::default();
        let tool = r"C:\Windows\System32\certutil.exe";
        env.0.insert(tool.to_lowercase(), "Microsoft Windows".into());
        let proc = p(905, tool, r"C:\Users\bob\AppData\Local\Temp\x.exe");
        assert!(r.protected(&proc, true, &mut env).is_none());
        assert_eq!(r.protected(&proc, false, &mut env), Some("it is a signed Windows program"));
        let unsigned = p(906, r"C:\Windows\System32\odd.exe", "");
        assert!(r.protected(&unsigned, false, &mut env).is_none());
    }

    #[test]
    fn exclusions_win_over_rules() {
        let r = rails();
        let mut env = Signers::default();
        let launcher = p(907, r"C:\Windows\System32\cmd.exe", r"D:\Riot Games\Riot Client\Updater.exe");
        assert_eq!(r.protected(&launcher, true, &mut env), Some("it is excluded in your settings"));
    }

    #[test]
    fn system_dir_detection() {
        let r = rails();
        assert!(r.in_system_dir(r"C:\Windows\System32\cmd.exe"));
        assert!(r.in_system_dir(r"C:\Windows\SysWOW64\cmd.exe"));
        assert!(!r.in_system_dir(r"C:\Windows\System32\drivers\x.exe"));
        assert!(!r.in_system_dir(r"C:\Users\x\cmd.exe"));
    }
}
