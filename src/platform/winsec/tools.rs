use std::path::{Path, PathBuf};

pub const DEV_TOOLS: &[&str] = &[
    "git.exe",
    "code.exe",
    "cursor.exe",
    "node.exe",
    "python.exe",
    "py.exe",
    "cargo.exe",
    "rustc.exe",
    "rust-analyzer.exe",
    "go.exe",
    "dotnet.exe",
    "java.exe",
    "javac.exe",
    "msbuild.exe",
    "devenv.exe",
    "idea64.exe",
    "pycharm64.exe",
];

pub fn dwarpal_apps() -> Vec<String> {
    let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) else {
        return Vec::new();
    };
    ["dwarpal.exe", "dwarpal-ui.exe"]
        .iter()
        .map(|n| dir.join(n))
        .filter(|p| p.is_file())
        .map(|p| crate::util::normalize(&p).to_string_lossy().into_owned())
        .collect()
}

pub fn search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> =
        std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
    if let Some(pf) = env("ProgramFiles") {
        for sub in [r"Git\cmd", "Microsoft VS Code", "nodejs", "dotnet"] {
            dirs.push(pf.join(sub));
        }
    }
    if let Some(local) = env("LOCALAPPDATA") {
        for sub in [r"Programs\Microsoft VS Code", r"Programs\cursor"] {
            dirs.push(local.join(sub));
        }
    }
    if let Some(home) = env("USERPROFILE") {
        dirs.push(home.join(r".cargo\bin"));
    }
    dirs
}

pub fn dev_tools(dirs: &[PathBuf]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for dir in dirs {
        let windows_apps = dir.to_string_lossy().to_ascii_lowercase().contains(r"\windowsapps");
        if windows_apps {
            continue;
        }
        for name in DEV_TOOLS {
            let candidate = dir.join(name);
            if !candidate.is_file() {
                continue;
            }
            let path = crate::util::normalize(&candidate).to_string_lossy().into_owned();
            if !found.iter().any(|f| f.eq_ignore_ascii_case(&path)) {
                found.push(path);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_tools_in_given_folders_once() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        std::fs::write(a.path().join("git.exe"), b"x").unwrap();
        std::fs::write(a.path().join("notes.exe"), b"x").unwrap();
        std::fs::write(b.path().join("cargo.exe"), b"x").unwrap();
        let found = dev_tools(&[a.path().to_path_buf(), b.path().to_path_buf(), a.path().to_path_buf()]);
        assert_eq!(found.len(), 2);
        assert!(found[0].ends_with("git.exe"));
        assert!(found[1].ends_with("cargo.exe"));
        assert!(dev_tools(&[]).is_empty());
    }
}
