use crate::protection::behavior::cmdline::stem;
use crate::protection::behavior::rules::{in_risky_dir, plain_path, BROWSERS};
use crate::protection::behavior::safety::{is_game, Guardrails};
use std::path::{Path, PathBuf};

const BUILD_DIRS: &[&str] = &[
    r"\target\debug\",
    r"\target\release\",
    r"\bin\debug\",
    r"\bin\release\",
    r"\x64\debug\",
    r"\x64\release\",
    r"\node_modules\",
    r"\.cargo\",
    r"\.rustup\",
    r"\.venv\",
    r"\venv\",
    r"\site-packages\",
    r"\appdata\roaming\npm\",
    r"\appdata\roaming\python\",
    r"\appdata\local\temp\go-build",
];
const GAME_DIRS: &[&str] = &[
    r"\steamapps\",
    r"\epic games\",
    r"\riot games\",
    r"\riot vanguard\",
    r"\xboxgames\",
    r"\easyanticheat",
    r"\battleye\",
];
const DEV_PARENTS: &[&str] = &[
    "cargo",
    "rustc",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "deno",
    "python",
    "pythonw",
    "py",
    "uv",
    "pip",
    "go",
    "dotnet",
    "msbuild",
    "devenv",
    "code",
    "cursor",
    "gradle",
    "java",
    "javaw",
    "idea64",
    "pycharm64",
    "rider64",
    "clion64",
    "goland64",
    "webstorm64",
    "winget",
    "choco",
    "scoop",
    "msiexec",
];
const PROJECT_FILES: &[&str] =
    &[".git", "Cargo.toml", "package.json", "go.mod", "pyproject.toml", "CMakeLists.txt", "pom.xml", "build.gradle"];
const PROJECT_DEPTH: usize = 6;

pub fn is_game_path(image: &str, game_processes: &[String]) -> bool {
    let p = plain_path(image);
    let file = p.rsplit(['\\', '/']).next().unwrap_or(&p);
    let placed = !crate::protection::behavior::rules::in_risky_dir(image);
    (placed && (is_game(&stem(image)) || GAME_DIRS.iter().any(|d| p.contains(d))))
        || game_processes.iter().any(|g| g.to_lowercase() == file)
}

pub fn hands_off(image: &str, rails: &Guardrails, game_processes: &[String]) -> bool {
    image.is_empty() || is_game_path(image, game_processes) || rails.excluded(image)
}

pub fn in_windows(image: &str, rails: &Guardrails) -> bool {
    plain_path(image).starts_with(&format!(r"{}\", rails.system_root))
}

pub fn placed_like_malware(image: &str) -> bool {
    let p = plain_path(image);
    in_risky_dir(image) && !BUILD_DIRS.iter().any(|d| p.contains(d)) && !BROWSERS.contains(&stem(image).as_str())
}

pub fn dev_parent(parent: &str) -> bool {
    !parent.is_empty() && DEV_PARENTS.contains(&stem(parent).as_str())
}

pub fn in_project(image: &Path, projects: &[PathBuf]) -> bool {
    use crate::platform::safepath::under;
    projects.iter().any(|p| under(image, p))
        || image
            .ancestors()
            .skip(1)
            .take(PROJECT_DEPTH)
            .any(|dir| dir.parent().is_some() && PROJECT_FILES.iter().any(|f| dir.join(f).exists()))
}

#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub signed: bool,
    pub age_secs: Option<u64>,
    pub parent: String,
    pub project: bool,
    pub allowed: bool,
}

pub fn suspicious(image: &str, f: &Facts, recent_days: u64) -> bool {
    let recent = f.age_secs.is_some_and(|a| a <= recent_days.clamp(1, 90) * 86_400);
    placed_like_malware(image) && recent && !f.signed && !f.project && !f.allowed && !dev_parent(&f.parent)
}

pub fn refusal(image: &str, rails: &Guardrails, game_processes: &[String]) -> Option<&'static str> {
    let p = plain_path(image);
    let b = p.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || &b[1..3] != b":\\" {
        return Some("give the full path of the program");
    }
    if p.contains(['%', '"']) || p.chars().any(char::is_control) || p.len() > 1000 {
        return Some("its path has characters Windows Firewall can't use");
    }
    let name = stem(image);
    if rails.is_own(image) || (name.starts_with("dwarpal") && rails.own_dirs.iter().any(|d| p.starts_with(d.as_str())))
    {
        return Some("it belongs to Dwarpal");
    }
    if hands_off(image, rails, game_processes) {
        return Some("it belongs to a game or anti-cheat, or you excluded it in your settings");
    }
    if in_windows(image, rails) || p.contains(r"\microsoft\windows defender\") || p.contains(r"\windows defender\") {
        return Some("it is part of Windows");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const DROPPED: &str = r"C:\Users\bob\Downloads\viewer.exe";

    fn rails() -> Guardrails {
        Guardrails {
            own_pid: 1,
            own_dirs: vec![r"c:\program files\dwarpal".into()],
            exclude: vec!["riot games".into()],
            system_root: r"c:\windows".into(),
        }
    }

    fn bad() -> Facts {
        Facts { age_secs: Some(600), ..Facts::default() }
    }

    #[test]
    fn a_warning_needs_every_sign_at_once() {
        assert!(suspicious(DROPPED, &bad(), 7));
        assert!(!suspicious(DROPPED, &Facts { signed: true, ..bad() }, 7));
        assert!(!suspicious(DROPPED, &Facts { age_secs: Some(8 * 86_400), ..bad() }, 7));
        assert!(!suspicious(DROPPED, &Facts { age_secs: None, ..bad() }, 7));
        assert!(!suspicious(DROPPED, &Facts { project: true, ..bad() }, 7));
        assert!(!suspicious(DROPPED, &Facts { allowed: true, ..bad() }, 7));
        assert!(!suspicious(DROPPED, &Facts { parent: r"C:\x\cargo.exe".into(), ..bad() }, 7));
        assert!(suspicious(DROPPED, &Facts { parent: r"C:\Windows\explorer.exe".into(), ..bad() }, 7));
    }

    #[test]
    fn builds_browsers_and_installed_programs_are_quiet() {
        for p in [
            r"C:\Program Files\App\app.exe",
            r"C:\Users\bob\AppData\Local\Programs\App\app.exe",
            r"C:\Users\bob\Desktop\proj\target\debug\proj.exe",
            r"C:\Users\bob\Desktop\proj\bin\Debug\net8.0\proj.exe",
            r"C:\Users\bob\AppData\Local\Temp\go-build123\b001\exe\main.exe",
            r"C:\Users\bob\AppData\Roaming\npm\node_modules\x\esbuild.exe",
            r"C:\Users\bob\Downloads\portable\firefox.exe",
        ] {
            assert!(!suspicious(p, &bad(), 7), "{p}");
        }
    }

    #[test]
    fn projects_are_recognised_on_disk() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("app").join("out");
        std::fs::create_dir_all(&out).unwrap();
        let exe = out.join("app.exe");
        assert!(!PROJECT_FILES.iter().any(|f| out.join(f).exists()));
        std::fs::write(d.path().join("app").join("Cargo.toml"), "").unwrap();
        assert!(in_project(&exe, &[]));
        assert!(in_project(&d.path().join("other.exe"), &[d.path().to_path_buf()]));
    }

    #[test]
    fn games_windows_and_dwarpal_can_not_be_blocked() {
        let games = vec!["cs2.exe".to_string()];
        for p in [
            r"C:\Riot Games\VALORANT\live\x.exe",
            r"C:\Program Files\Riot Vanguard\vgc.exe",
            r"D:\SteamLibrary\steamapps\common\Game\game.exe",
            r"D:\games\CS2.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\explorer.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4\MsMpEng.exe",
            r"C:\Program Files\Dwarpal\dwarpal.exe",
            r"C:\Program Files\Dwarpal\dwarpal-ui.exe",
            r"C:\x\%TEMP%\a.exe",
            "tool.exe",
            "",
        ] {
            assert!(refusal(p, &rails(), &games).is_some(), "{p}");
        }
        assert!(refusal(DROPPED, &rails(), &games).is_none());
        assert!(refusal(r"C:\Program Files\Google\Chrome\Application\chrome.exe", &rails(), &games).is_none());
        assert!(refusal(r"C:\Users\bob\Downloads\dwarpal.exe", &rails(), &games).is_none());
    }
}
