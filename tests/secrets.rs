use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;
use tempfile::TempDir;

fn git_available() -> bool {
    Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success())
}

fn noise(len: usize, seed: u64) -> String {
    let chars: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".chars().collect();
    let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            chars[((x >> 33) % chars.len() as u64) as usize]
        })
        .collect()
}

fn fake_token(seed: u64) -> String {
    ["gh", "p_", &noise(36, seed)].concat()
}

struct Repo {
    _tmp: TempDir,
    gitconfig: PathBuf,
    home: PathBuf,
    dir: PathBuf,
}

impl Repo {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = dwarpal::util::normalize(tmp.path());
        let gitconfig = root.join("gitconfig");
        fs::write(&gitconfig, "").unwrap();
        let template = root.join("empty-template");
        fs::create_dir_all(&template).unwrap();
        let home = root.join("home");
        let dir = root.join("repo");
        fs::create_dir_all(&dir).unwrap();
        let repo = Self { _tmp: tmp, gitconfig, home, dir };
        let t = format!("--template={}", template.display());
        repo.git_ok(&["-c", "init.defaultBranch=main", "init", "--quiet", &t]);
        for (k, v) in [("user.name", "Dwarpal Test"), ("user.email", "test@example.com"), ("commit.gpgsign", "false")] {
            repo.git_ok(&["config", k, v]);
        }
        repo
    }

    fn env(&self, cmd: &mut Command) {
        cmd.env("GIT_CONFIG_GLOBAL", &self.gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("DWARPAL_SKIP_HOOK")
            .env_remove("DWARPAL_HOME");
    }

    fn git(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(&self.dir).args(args);
        self.env(&mut cmd);
        cmd.output().unwrap()
    }

    fn git_ok(&self, args: &[&str]) -> Output {
        let out = self.git(args);
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        out
    }

    fn dwarpal(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_dwarpal"));
        cmd.current_dir(&self.dir).arg("--home").arg(&self.home).args(args);
        self.env(&mut cmd);
        cmd.output().unwrap()
    }

    fn write(&self, rel: &str, text: &str) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn hook(&self) -> PathBuf {
        self.dir.join(".git").join("hooks").join("pre-commit")
    }

    fn install_hooks(&self) {
        let out = self.dwarpal(&["dev", "hooks", "install", "."]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(fs::read_to_string(self.hook()).unwrap().contains("hook-run pre-commit"));
    }
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

#[test]
fn pre_commit_hook_blocks_secrets() {
    if !git_available() {
        eprintln!("git not available; skipping");
        return;
    }
    let repo = Repo::new();
    repo.install_hooks();

    repo.write("README.md", "hello\n");
    repo.git_ok(&["add", "."]);
    let started = Instant::now();
    repo.git_ok(&["commit", "--quiet", "-m", "clean"]);
    eprintln!("clean commit with the hook took {} ms", started.elapsed().as_millis());

    let token = fake_token(1);
    repo.write("src/config.js", &format!("module.exports = {{\n  github: \"{token}\",\n}};\n"));
    repo.git_ok(&["add", "."]);
    let started = Instant::now();
    let out = repo.git(&["commit", "-m", "add config"]);
    eprintln!("blocked commit took {} ms", started.elapsed().as_millis());
    let msg = text(&out);
    assert!(!out.status.success(), "commit was not blocked: {msg}");
    assert!(msg.contains("BLOCKED"), "{msg}");
    assert!(msg.contains("src/config.js:2"), "{msg}");
    assert!(msg.contains("ghp_\u{2026}"), "{msg}");
    assert!(msg.contains("--no-verify"), "{msg}");
    assert!(!msg.contains(&token), "full secret printed: {msg}");
    assert!(repo.git(&["rev-parse", "HEAD~1"]).status.code() != Some(0));

    repo.write("src/config.js", &format!("module.exports = {{\n  github: \"{token}\", // dwarpal:allow-secret\n}};\n"));
    repo.git_ok(&["add", "."]);
    repo.git_ok(&["commit", "--quiet", "-m", "allowed inline"]);

    let other = fake_token(2);
    repo.write("docs/setup.md", &format!("token {other}\n"));
    repo.git_ok(&["add", "."]);
    assert!(!repo.git(&["commit", "-m", "docs"]).status.success());
    repo.write(".dwarpal-secrets-allow", "docs/\n");
    repo.git_ok(&["add", "."]);
    repo.git_ok(&["commit", "--quiet", "-m", "docs allowed"]);

    repo.write("src/key.py", &format!("KEY = \"{}\"\n", fake_token(3)));
    repo.git_ok(&["add", "."]);
    repo.git_ok(&["commit", "--quiet", "--no-verify", "-m", "forced"]);
}

#[test]
fn warn_only_mode_and_uninstall() {
    if !git_available() {
        eprintln!("git not available; skipping");
        return;
    }
    let repo = Repo::new();
    repo.install_hooks();
    fs::write(repo.home.join("config.json"), r#"{"secrets":{"block_commits":false}}"#).unwrap();
    repo.write("a.py", &format!("t = \"{}\"\n", fake_token(10)));
    repo.git_ok(&["add", "."]);
    let out = repo.git_ok(&["commit", "-m", "warn only"]);
    assert!(text(&out).contains("blocking is off"), "{}", text(&out));

    fs::write(repo.home.join("config.json"), "{}").unwrap();
    let mut existing = fs::read_to_string(repo.hook()).unwrap();
    existing.push_str("echo custom-step\n");
    fs::write(repo.hook(), &existing).unwrap();
    let out = repo.dwarpal(&["dev", "hooks", "uninstall", "."]);
    assert!(out.status.success(), "{}", text(&out));
    let left = fs::read_to_string(repo.hook()).unwrap();
    assert!(left.contains("echo custom-step") && !left.contains("dwarpal"), "{left}");

    repo.write("b.py", &format!("t = \"{}\"\n", fake_token(11)));
    repo.git_ok(&["add", "."]);
    repo.git_ok(&["commit", "--quiet", "-m", "no hook"]);
}

#[test]
fn scan_command_exit_codes_and_json() {
    if !git_available() {
        eprintln!("git not available; skipping");
        return;
    }
    let repo = Repo::new();
    repo.write("clean.txt", "nothing here\n");
    let out = repo.dwarpal(&["secrets", "scan", "."]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    let token = fake_token(20);
    repo.write("node_modules/pkg/index.js", &format!("t = \"{token}\"\n"));
    let out = repo.dwarpal(&["secrets", "scan", "."]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    repo.write("app/settings.py", &format!("\nGITHUB = \"{token}\"\n"));
    let out = repo.dwarpal(&["secrets", "scan", ".", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{json}");
    assert_eq!(findings[0]["path"], "app/settings.py");
    assert_eq!(findings[0]["line"], 2);
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&token));

    let out = repo.dwarpal(&["secrets", "scan", "--staged"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    repo.git_ok(&["add", "app/settings.py"]);
    let out = repo.dwarpal(&["secrets", "scan", "--staged", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));

    let out = repo.dwarpal(&["secrets", "status", "--json"]);
    assert!(out.status.success(), "{}", text(&out));
    let st: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["enabled"], true);
    assert_eq!(st["block_commits"], true);
    assert_eq!(st["repo_hook"], false);
    assert_eq!(st["global_hook"], false);
}

#[test]
fn global_install_uses_the_temp_git_config() {
    if !git_available() {
        eprintln!("git not available; skipping");
        return;
    }
    let repo = Repo::new();
    let out = repo.dwarpal(&["dev", "hooks", "install", "--global"]);
    assert!(out.status.success(), "{}", text(&out));
    let cfg = fs::read_to_string(&repo.gitconfig).unwrap();
    assert!(cfg.contains("templateDir"), "{cfg}");
    let template = Path::new(&repo.home).join("git-template").join("hooks").join("pre-commit");
    assert!(fs::read_to_string(template).unwrap().contains("hook-run pre-commit"));
    let out = repo.dwarpal(&["secrets", "status", "--json"]);
    let st: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["global_hook"], true);
    let out = repo.dwarpal(&["dev", "hooks", "uninstall", "--global"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!fs::read_to_string(&repo.gitconfig).unwrap().contains("templateDir"));
}
