use crate::platform::service::ServiceConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_MATCHES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Browser,
    Wallet,
    Messenger,
    Developer,
    Custom,
    Trap,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Browser => "browser",
            Category::Wallet => "crypto wallet",
            Category::Messenger => "messenger",
            Category::Developer => "developer secret",
            Category::Custom => "protected file",
            Category::Trap => "trap file",
        }
    }

    pub fn immediate(self) -> bool {
        matches!(self, Category::Browser | Category::Wallet)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetRule {
    pub name: String,
    pub category: Category,
    pub paths: Vec<String>,
    pub exclude: Vec<String>,
    pub owners: Vec<String>,
    pub vendor: String,
}

impl Default for TargetRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            category: Category::Custom,
            paths: vec![],
            exclude: vec![],
            owners: vec![],
            vendor: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    pub rule: usize,
    pub name: String,
    pub category: Category,
    pub path: PathBuf,
    pub dir: bool,
    #[serde(skip)]
    pub key: String,
}

impl Target {
    pub fn covers(&self, object_key: &str) -> bool {
        object_key == self.key
            || (self.dir && object_key.len() > self.key.len() && object_key.starts_with(&self.key) && {
                object_key.as_bytes()[self.key.len()] == b'\\'
            })
    }
}

pub fn path_key(path: &str) -> String {
    let mut s = path.trim().replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s.to_lowercase()
}

pub fn wild(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone)]
pub struct Roots {
    pub profile: Option<PathBuf>,
    pub local: Option<PathBuf>,
    pub roaming: Option<PathBuf>,
}

impl Roots {
    pub fn from_user(user: &ServiceConfig) -> Self {
        Self { profile: user.profile(), local: user.local_app_data(), roaming: user.roaming_app_data() }
    }

    pub fn under(profile: &Path) -> Self {
        Self {
            profile: Some(profile.to_path_buf()),
            local: Some(profile.join(r"AppData\Local")),
            roaming: Some(profile.join(r"AppData\Roaming")),
        }
    }

    fn expand(&self, pattern: &str) -> Option<(PathBuf, String)> {
        let pattern = pattern.replace('/', "\\");
        let prefixes: [(&str, &Option<PathBuf>); 4] = [
            ("%LOCALAPPDATA%", &self.local),
            ("%APPDATA%", &self.roaming),
            ("%USERPROFILE%", &self.profile),
            ("~", &self.profile),
        ];
        for (prefix, root) in prefixes {
            if pattern.len() >= prefix.len() && pattern[..prefix.len()].eq_ignore_ascii_case(prefix) {
                let rest = pattern[prefix.len()..].trim_start_matches('\\').to_string();
                return root.clone().map(|r| (r, rest));
            }
        }
        let p = Path::new(&pattern);
        if !p.is_absolute() {
            return None;
        }
        let mut comps = p.components();
        let mut base = PathBuf::new();
        for c in comps.by_ref() {
            base.push(c.as_os_str());
            if matches!(c, std::path::Component::RootDir) {
                break;
            }
        }
        Some((base, comps.as_path().to_string_lossy().into_owned()))
    }
}

fn glob_under(base: PathBuf, rest: &str) -> Vec<PathBuf> {
    let mut current = vec![base];
    for part in rest.split('\\').filter(|s| !s.is_empty()) {
        let mut next = Vec::new();
        for dir in &current {
            if part.contains('*') || part.contains('?') {
                let Ok(entries) = fs::read_dir(dir) else { continue };
                for e in entries.flatten() {
                    if wild(part, &e.file_name().to_string_lossy()) {
                        next.push(e.path());
                        if next.len() >= MAX_MATCHES {
                            break;
                        }
                    }
                }
            } else {
                next.push(dir.join(part));
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current
}

pub fn resolve(rules: &[TargetRule], roots: &Roots) -> Vec<Target> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (idx, rule) in rules.iter().enumerate() {
        for pattern in &rule.paths {
            let Some((base, rest)) = roots.expand(pattern) else { continue };
            let mut found = glob_under(base, &rest);
            found.sort();
            for path in found {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if rule.exclude.iter().any(|x| wild(x, &name)) {
                    continue;
                }
                let Ok(meta) = fs::metadata(&path) else { continue };
                let key = path_key(&path.to_string_lossy());
                if !seen.insert(key.clone()) {
                    continue;
                }
                out.push(Target {
                    rule: idx,
                    name: rule.name.clone(),
                    category: rule.category,
                    path,
                    dir: meta.is_dir(),
                    key,
                });
            }
        }
    }
    out
}

pub fn locate<'a>(targets: &'a [Target], object: &str) -> Option<&'a Target> {
    let key = path_key(object);
    targets.iter().filter(|t| t.covers(&key)).max_by_key(|t| t.key.len())
}

pub const BROWSERS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "firefox.exe",
    "elevation_service.exe",
    "identity_helper.exe",
    "cookie_exporter.exe",
    "msedge_pwa_launcher.exe",
    "MicrosoftEdgeUpdate.exe",
];

pub const DEV_TOOLS: &[&str] = &[
    "ssh*.exe",
    "scp.exe",
    "sftp.exe",
    "plink.exe",
    "pageant.exe",
    "putty*.exe",
    "TortoiseGitPlink.exe",
    "WinSCP.exe",
    "git.exe",
    "git-remote-*.exe",
    "git-credential-*.exe",
    "GitHubDesktop.exe",
    "gh.exe",
    "glab.exe",
    "aws.exe",
    "az.exe",
    "azd.exe",
    "gcloud*.exe",
    "python*.exe",
    "py.exe",
    "node.exe",
    "pnpm.exe",
    "bun.exe",
    "deno.exe",
    "docker*.exe",
    "com.docker.*.exe",
    "Docker Desktop.exe",
    "kubectl*.exe",
    "helm.exe",
    "k9s.exe",
    "minikube.exe",
    "kind.exe",
    "terraform.exe",
    "pulumi*.exe",
    "java.exe",
    "javaw.exe",
    "dotnet.exe",
    "cargo.exe",
    "go.exe",
    "pwsh.exe",
    "powershell.exe",
    "Code.exe",
    "Cursor.exe",
    "idea64.exe",
    "pycharm64.exe",
    "webstorm64.exe",
    "goland64.exe",
    "rider64.exe",
    "clion64.exe",
    "devenv.exe",
];

fn owners(list: &[&str], extra: &[&str]) -> Vec<String> {
    list.iter().chain(extra).map(|s| s.to_string()).collect()
}

fn chromium(name: &str, local_root: &str, profiles: bool, vendor: &str) -> Vec<TargetRule> {
    let profile = if profiles { format!(r"{local_root}\*") } else { local_root.to_string() };
    let rule = |kind: &str, paths: Vec<String>| TargetRule {
        name: format!("{name} {kind}"),
        category: Category::Browser,
        paths,
        exclude: vec![],
        owners: owners(BROWSERS, &[]),
        vendor: vendor.into(),
    };
    vec![
        rule("saved passwords", vec![format!(r"{profile}\Login Data"), format!(r"{profile}\Login Data For Account")]),
        rule("cookies", vec![format!(r"{profile}\Cookies"), format!(r"{profile}\Network\Cookies")]),
        rule("autofill and saved cards", vec![format!(r"{profile}\Web Data")]),
        rule("encryption key", vec![format!(r"{local_root}\Local State")]),
    ]
}

fn metamask(root: &str, id: &str) -> String {
    format!(r"{root}\Local Extension Settings\{id}")
}

fn dev(name: &str, paths: &[&str], exclude: &[&str]) -> TargetRule {
    TargetRule {
        name: name.into(),
        category: Category::Developer,
        paths: paths.iter().map(|s| s.to_string()).collect(),
        exclude: exclude.iter().map(|s| s.to_string()).collect(),
        owners: owners(DEV_TOOLS, &[]),
        vendor: String::new(),
    }
}

pub fn builtin() -> Vec<TargetRule> {
    let mut rules = Vec::new();
    rules.extend(chromium("Chrome", r"%LOCALAPPDATA%\Google\Chrome\User Data", true, "Google LLC"));
    rules.extend(chromium("Edge", r"%LOCALAPPDATA%\Microsoft\Edge\User Data", true, ""));
    rules.extend(chromium("Brave", r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data", true, "Brave Software"));
    rules.extend(chromium("Vivaldi", r"%LOCALAPPDATA%\Vivaldi\User Data", true, "Vivaldi Technologies"));
    rules.extend(chromium("Opera", r"%APPDATA%\Opera Software\Opera Stable", false, "Opera Norway"));
    rules.extend(chromium("Opera GX", r"%APPDATA%\Opera Software\Opera GX Stable", false, "Opera Norway"));
    let ff = |kind: &str, file: &str| TargetRule {
        name: format!("Firefox {kind}"),
        category: Category::Browser,
        paths: vec![format!(r"%APPDATA%\Mozilla\Firefox\Profiles\*\{file}")],
        exclude: vec![],
        owners: owners(BROWSERS, &[]),
        vendor: "Mozilla Corporation".into(),
    };
    rules.push(ff("saved passwords", "logins.json"));
    rules.push(ff("encryption key", "key4.db"));
    rules.push(ff("cookies", "cookies.sqlite"));
    let wallet = |name: &str, paths: Vec<String>, extra: &[&str]| TargetRule {
        name: name.into(),
        category: Category::Wallet,
        paths,
        exclude: vec![],
        owners: extra.iter().map(|s| s.to_string()).collect(),
        vendor: String::new(),
    };
    rules.push(wallet("Exodus wallet", vec![r"%APPDATA%\Exodus\exodus.wallet".into()], &["Exodus.exe"]));
    rules.push(wallet("Electrum wallet", vec![r"%APPDATA%\Electrum\wallets".into()], &["electrum*.exe"]));
    rules.push(wallet(
        "Atomic wallet",
        vec![r"%APPDATA%\atomic\Local Storage\leveldb".into()],
        &["Atomic Wallet.exe", "atomic*.exe"],
    ));
    let metamask_paths = vec![
        metamask(r"%LOCALAPPDATA%\Google\Chrome\User Data\*", "nkbihfbeogaeaoehlefnkodbefgpgknn"),
        metamask(r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\*", "nkbihfbeogaeaoehlefnkodbefgpgknn"),
        metamask(r"%LOCALAPPDATA%\Microsoft\Edge\User Data\*", "ejbalbakoplchlghecdalmeeeajnimhm"),
        metamask(r"%APPDATA%\Opera Software\Opera Stable", "djclckkglechooblngghdinmeemkbgci"),
    ];
    rules.push(TargetRule { owners: owners(BROWSERS, &[]), ..wallet("MetaMask extension", metamask_paths, &[]) });
    rules.push(TargetRule {
        name: "Telegram session".into(),
        category: Category::Messenger,
        paths: vec![r"%APPDATA%\Telegram Desktop\tdata\key_datas".into()],
        exclude: vec![],
        owners: owners(&["Telegram.exe", "Updater.exe"], &[]),
        vendor: String::new(),
    });
    rules.push(TargetRule {
        name: "Discord login token".into(),
        category: Category::Messenger,
        paths: ["discord", "discordcanary", "discordptb"]
            .iter()
            .map(|d| format!(r"%APPDATA%\{d}\Local Storage\leveldb"))
            .collect(),
        exclude: vec![],
        owners: owners(&["Discord.exe", "DiscordCanary.exe", "DiscordPTB.exe"], &[]),
        vendor: String::new(),
    });
    rules.push(dev(
        "SSH private keys",
        &[r"~\.ssh\id_*", r"~\.ssh\*.pem", r"~\.ssh\*.ppk", r"~\.ssh\*.key"],
        &["*.pub"],
    ));
    rules.push(dev("AWS credentials", &[r"~\.aws\credentials", r"~\.aws\sso\cache"], &[]));
    rules.push(dev(
        "Azure CLI tokens",
        &[r"~\.azure\msal_token_cache.*", r"~\.azure\accessTokens.json", r"~\.azure\service_principal_entries.*"],
        &[],
    ));
    rules.push(dev(
        "Google Cloud credentials",
        &[
            r"~\.config\gcloud\credentials.db",
            r"~\.config\gcloud\access_tokens.db",
            r"~\.config\gcloud\application_default_credentials.json",
            r"~\.config\gcloud\legacy_credentials",
            r"%APPDATA%\gcloud\credentials.db",
            r"%APPDATA%\gcloud\access_tokens.db",
            r"%APPDATA%\gcloud\application_default_credentials.json",
            r"%APPDATA%\gcloud\legacy_credentials",
        ],
        &[],
    ));
    rules.push(dev("npm token", &[r"~\.npmrc"], &[]));
    rules.push(dev("PyPI token", &[r"~\.pypirc"], &[]));
    rules.push(dev("Docker credentials", &[r"~\.docker\config.json"], &[]));
    rules.push(dev("Kubernetes config", &[r"~\.kube\config"], &[]));
    rules.push(dev("Git saved credentials", &[r"~\.git-credentials"], &[]));
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(root: &Path, rel: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"x").unwrap();
    }

    #[test]
    fn wildcard_matching() {
        assert!(wild("*.pub", "id_ed25519.pub"));
        assert!(!wild("*.pub", "id_ed25519"));
        assert!(wild("id_*", "ID_RSA"));
        assert!(wild("electrum*.exe", "electrum-4.5.5.exe"));
        assert!(wild("ssh*.exe", "ssh-agent.exe"));
        assert!(!wild("ssh*.exe", "sshd.dll"));
        assert!(wild("a?c", "abc"));
        assert!(wild("*", ""));
        assert!(!wild("abc", "abcd"));
    }

    #[test]
    fn resolves_fake_profile() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let chrome = r"AppData\Local\Google\Chrome\User Data";
        touch(p, &format!(r"{chrome}\Local State"));
        touch(p, &format!(r"{chrome}\Default\Login Data"));
        touch(p, &format!(r"{chrome}\Default\Network\Cookies"));
        touch(p, &format!(r"{chrome}\Profile 2\Login Data"));
        touch(p, &format!(r"{chrome}\Profile 2\Web Data"));
        touch(p, &format!(r"{chrome}\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log"));
        touch(p, r"AppData\Roaming\Mozilla\Firefox\Profiles\abcd.default-release\logins.json");
        touch(p, r"AppData\Roaming\Mozilla\Firefox\Profiles\abcd.default-release\key4.db");
        touch(p, r"AppData\Roaming\Telegram Desktop\tdata\key_datas");
        touch(p, r"AppData\Roaming\discord\Local Storage\leveldb\000005.ldb");
        touch(p, r".ssh\id_ed25519");
        touch(p, r".ssh\id_ed25519.pub");
        touch(p, r".ssh\known_hosts");
        touch(p, r".aws\credentials");
        touch(p, r".npmrc");
        touch(p, r".kube\config");
        let targets = resolve(&builtin(), &Roots::under(p));
        let names: Vec<String> =
            targets.iter().map(|t| t.path.strip_prefix(p).unwrap().to_string_lossy().into_owned()).collect();
        let has = |s: &str| names.iter().any(|n| n == s);
        assert!(has(&format!(r"{chrome}\Local State")));
        assert!(has(&format!(r"{chrome}\Default\Login Data")));
        assert!(has(&format!(r"{chrome}\Default\Network\Cookies")));
        assert!(has(&format!(r"{chrome}\Profile 2\Login Data")));
        assert!(has(&format!(r"{chrome}\Profile 2\Web Data")));
        assert!(has(&format!(r"{chrome}\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn")));
        assert!(has(r"AppData\Roaming\Mozilla\Firefox\Profiles\abcd.default-release\logins.json"));
        assert!(has(r"AppData\Roaming\Mozilla\Firefox\Profiles\abcd.default-release\key4.db"));
        assert!(has(r"AppData\Roaming\Telegram Desktop\tdata\key_datas"));
        assert!(has(r"AppData\Roaming\discord\Local Storage\leveldb"));
        assert!(has(r".ssh\id_ed25519"));
        assert!(!has(r".ssh\id_ed25519.pub"));
        assert!(!has(r".ssh\known_hosts"));
        assert!(has(r".aws\credentials"));
        assert!(has(".npmrc"));
        assert!(has(r".kube\config"));
        assert!(!has(".pypirc"));
        let wallet = targets.iter().find(|t| t.name == "MetaMask extension").unwrap();
        assert!(wallet.dir);
        assert_eq!(wallet.category, Category::Wallet);
        let login = targets.iter().find(|t| t.name == "Chrome saved passwords").unwrap();
        assert!(!login.dir);
        assert_eq!(login.category, Category::Browser);
    }

    #[test]
    fn locate_matches_files_and_folder_children() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        touch(p, r"AppData\Roaming\discord\Local Storage\leveldb\000005.ldb");
        touch(p, r".npmrc");
        let targets = resolve(&builtin(), &Roots::under(p));
        let leveldb = p.join(r"AppData\Roaming\discord\Local Storage\leveldb");
        let child = leveldb.join("000005.ldb");
        assert_eq!(locate(&targets, &child.to_string_lossy().to_uppercase()).unwrap().name, "Discord login token");
        assert!(locate(&targets, &format!("{}-other\\x", leveldb.display())).is_none());
        assert_eq!(locate(&targets, &p.join(".npmrc").to_string_lossy()).unwrap().name, "npm token");
        assert!(locate(&targets, &p.join(".npmrc.bak").to_string_lossy()).is_none());
    }

    #[test]
    fn custom_absolute_rule() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), r"vault\secret.kdbx");
        let rule = TargetRule {
            name: "KeePass".into(),
            paths: vec![format!(r"{}\vault\*.kdbx", dir.path().display())],
            ..TargetRule::default()
        };
        let targets = resolve(&[rule], &Roots { profile: None, local: None, roaming: None });
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].category, Category::Custom);
    }

    #[test]
    fn missing_roots_resolve_nothing() {
        let targets = resolve(&builtin(), &Roots { profile: None, local: None, roaming: None });
        assert!(targets.is_empty());
    }

    #[test]
    fn keys_are_normalized() {
        assert_eq!(path_key(r"\\?\C:\Users\A\.npmrc"), r"c:\users\a\.npmrc");
        assert_eq!(path_key("C:/Users/A/.ssh/"), r"c:\users\a\.ssh");
        assert_eq!(path_key(r"C:\"), r"c:\");
    }
}
