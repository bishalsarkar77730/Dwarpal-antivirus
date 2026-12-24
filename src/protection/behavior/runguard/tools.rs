pub const TOOLS: &[&str] = &[
    "node",
    "npm",
    "npx",
    "pnpm",
    "pnpx",
    "yarn",
    "bun",
    "bunx",
    "deno",
    "python",
    "python3",
    "py",
    "pythonw",
    "pip",
    "pip3",
    "uv",
    "uvx",
    "poetry",
    "pytest",
    "cargo",
    "rustc",
    "go",
    "java",
    "javaw",
    "gradle",
    "gradlew",
    "mvn",
    "mvnw",
    "dotnet",
    "msbuild",
    "php",
    "composer",
    "ruby",
    "bundle",
    "bundler",
    "rake",
    "make",
    "mingw32-make",
    "nmake",
    "cmake",
    "docker-compose",
    "dart",
    "flutter",
    "perl",
    "lua",
    "tsx",
    "ts-node",
    "nodemon",
];

const INSTALLERS: &[&str] =
    &["npm", "pnpm", "yarn", "bun", "pip", "pip3", "uv", "poetry", "composer", "bundle", "bundler", "cargo", "go"];
const INSTALL_VERBS: &[&str] =
    &["install", "i", "ci", "add", "update", "upgrade", "sync", "get", "require", "download", "fetch", "lock"];
const SHIM_EXTS: &[&str] = &[".exe", ".cmd", ".bat", ".ps1", ".com"];
const NODE_SCRIPTS: &[(&str, &str)] = &[
    ("npm-cli.js", "npm"),
    ("npx-cli.js", "npx"),
    ("yarn.js", "yarn"),
    ("yarn.cjs", "yarn"),
    ("pnpm.cjs", "pnpm"),
    ("pnpm.mjs", "pnpm"),
    ("pnpx.cjs", "pnpx"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tool {
    pub name: &'static str,
    pub via_shell: bool,
}

fn base_of(path: &str) -> &str {
    let start = path.rfind(['\\', '/']).map(|i| i + 1).unwrap_or(0);
    &path[start..]
}

fn strip_ci<'a>(name: &'a str, ext: &str) -> Option<&'a str> {
    let n = name.len();
    (n > ext.len() && name.is_char_boundary(n - ext.len()) && name[n - ext.len()..].eq_ignore_ascii_case(ext))
        .then(|| &name[..n - ext.len()])
}

pub fn stem_of(path: &str) -> &str {
    let base = base_of(path.trim_matches('"'));
    SHIM_EXTS.iter().find_map(|e| strip_ci(base, e)).unwrap_or(base)
}

fn versioned(stem: &str, prefix: &str) -> bool {
    stem.len() > prefix.len()
        && stem.is_char_boundary(prefix.len())
        && stem[..prefix.len()].eq_ignore_ascii_case(prefix)
        && stem[prefix.len()..].bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

pub fn tool_name(stem: &str, extra: &[String]) -> Option<&'static str> {
    if stem.is_empty() || stem.len() > 32 {
        return None;
    }
    if let Some(t) = TOOLS.iter().find(|t| t.eq_ignore_ascii_case(stem)) {
        return Some(t);
    }
    if versioned(stem, "python") {
        return Some("python");
    }
    if versioned(stem, "pip") {
        return Some("pip");
    }
    if versioned(stem, "lua") {
        return Some("lua");
    }
    extra.iter().any(|e| stem_of(e).eq_ignore_ascii_case(stem)).then_some("tool")
}

#[derive(Debug)]
pub struct Tokens<'a> {
    rest: &'a str,
}

pub fn tokens(text: &str) -> Tokens<'_> {
    Tokens { rest: text }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        loop {
            let s = self.rest.trim_start_matches([' ', '\t', '\r', '\n', '&', '|', '(', ')', '^', ';']);
            if s.is_empty() {
                self.rest = s;
                return None;
            }
            if let Some(body) = s.strip_prefix('"') {
                if let Some(after) = body.strip_prefix('"') {
                    self.rest = if after.is_empty() || after.starts_with([' ', '\t']) { after } else { body };
                    continue;
                }
                let end = body.find('"').unwrap_or(body.len());
                self.rest = body.get(end + 1..).unwrap_or("");
                if end == 0 {
                    continue;
                }
                return Some(&body[..end]);
            }
            let end = s.find([' ', '\t', '\r', '\n', '"', '&', '|', '(', ')', ';']).unwrap_or(s.len());
            self.rest = &s[end..];
            return Some(&s[..end]);
        }
    }
}

fn one_program(text: &str) -> bool {
    let Some(end) = text.find([' ', '\t']) else { return !text.is_empty() };
    text[..end].contains(['\\', '/']) && SHIM_EXTS.iter().any(|e| strip_ci(text, e).is_some())
}

fn without_outer_quotes(command: &str) -> &str {
    let text = command.trim();
    let Some(body) = text.strip_prefix('"') else { return text };
    if one_program(&body[..body.find('"').unwrap_or(body.len())]) {
        return text;
    }
    body.strip_suffix('"').unwrap_or(body)
}

fn shell_command(cmdline: &str) -> Option<&str> {
    let mut it = tokens(cmdline);
    it.next()?;
    while let Some(t) = it.next() {
        if ["/c", "/k", "/r"].iter().any(|s| t.eq_ignore_ascii_case(s)) {
            return Some(without_outer_quotes(it.rest));
        }
    }
    None
}

fn shell_target(cmdline: &str) -> Option<&str> {
    tokens(shell_command(cmdline)?).find(|t| !t.eq_ignore_ascii_case("call"))
}

pub fn classify(image: &str, cmdline: &str, extra: &[String]) -> Option<Tool> {
    let stem = if image.is_empty() { stem_of(tokens(cmdline).next().unwrap_or("")) } else { stem_of(image) };
    if stem.eq_ignore_ascii_case("cmd") {
        let target = shell_target(cmdline)?;
        let name = tool_name(stem_of(target), extra)?;
        return Some(Tool { name, via_shell: true });
    }
    if stem.eq_ignore_ascii_case("docker") {
        return tokens(cmdline)
            .skip(1)
            .any(|t| t.eq_ignore_ascii_case("compose"))
            .then_some(Tool { name: "docker compose", via_shell: false });
    }
    tool_name(stem, extra).map(|name| Tool { name, via_shell: false })
}

fn program_args(tool: Tool, cmdline: &str) -> Vec<&str> {
    let command = if tool.via_shell { shell_command(cmdline).unwrap_or(cmdline) } else { cmdline };
    let mut rest: Vec<&str> = tokens(command).collect();
    if rest.first().is_some_and(|t| t.eq_ignore_ascii_case("call")) {
        rest.remove(0);
    }
    rest
}

pub fn effective_name(tool: Tool, cmdline: &str) -> &'static str {
    let args = program_args(tool, cmdline);
    if tool.name == "node" {
        if let Some(script) = args.get(1) {
            let base = base_of(script);
            if let Some((_, n)) = NODE_SCRIPTS.iter().find(|(s, _)| base.eq_ignore_ascii_case(s)) {
                return n;
            }
        }
    }
    tool.name
}

pub fn describe(tool: Tool, cmdline: &str) -> String {
    let args = program_args(tool, cmdline);
    let name = effective_name(tool, cmdline);
    let skip = if name != tool.name { 2 } else { 1 };
    let mut out = vec![name.to_string()];
    if tool.name == "docker compose" {
        out = vec!["docker".into()];
    }
    let mut code = false;
    for a in args.iter().skip(skip).take(3) {
        if code {
            out.push("<code>".into());
            break;
        }
        code = ["-e", "--eval", "-p", "--print", "-c"].contains(a);
        if a.len() > 40 || a.contains(['\\', '/']) {
            out.push(base_of(a).chars().take(40).collect());
        } else {
            out.push((*a).to_string());
        }
    }
    out.join(" ")
}

pub fn is_installer(tool: Tool, cmdline: &str) -> bool {
    let name = effective_name(tool, cmdline);
    if !INSTALLERS.contains(&name) && name != "python" && name != "py" {
        return false;
    }
    let args = program_args(tool, cmdline);
    let skip = if name != tool.name { 2 } else { 1 };
    let mut words = args.iter().skip(skip).filter(|a| !a.starts_with('-'));
    if name == "python" || name == "py" {
        let all: Vec<&&str> = args.iter().collect();
        return all.windows(3).any(|w| *w[0] == "-m" && w[1].starts_with("pip") && INSTALL_VERBS.contains(w[2]));
    }
    if name == "go" {
        let first = words.next().copied().unwrap_or_default();
        return first == "get" || (first == "mod" && words.next().is_some_and(|w| *w == "download"));
    }
    match words.next() {
        None => matches!(name, "npm" | "pnpm" | "yarn" | "bun" | "composer" | "bundle" | "bundler"),
        Some(w) => INSTALL_VERBS.iter().any(|v| v.eq_ignore_ascii_case(w)),
    }
}

pub fn path_args(cmdline: &str) -> impl Iterator<Item = &str> {
    tokens(cmdline).skip(1).filter(|t| {
        let b = t.as_bytes();
        b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(image: &str, cmd: &str) -> Option<&'static str> {
        classify(image, cmd, &[]).map(|t| t.name)
    }

    #[test]
    fn names_are_matched_without_case_or_extension() {
        assert_eq!(c(r"C:\Program Files\nodejs\node.exe", "node -v"), Some("node"));
        assert_eq!(c(r"C:\Python312\PYTHON.EXE", "python app.py"), Some("python"));
        assert_eq!(c(r"C:\Python312\python3.12.exe", ""), Some("python"));
        assert_eq!(c(r"C:\x\pip3.11.exe", ""), Some("pip"));
        assert_eq!(c(r"C:\Users\a\.cargo\bin\cargo.exe", "cargo run"), Some("cargo"));
        assert_eq!(c(r"C:\Go\bin\go.exe", "go run ."), Some("go"));
        assert_eq!(c(r"C:\x\gradlew.bat", ""), Some("gradlew"));
        assert_eq!(c(r"C:\Windows\System32\notepad.exe", "notepad"), None);
        assert_eq!(c(r"C:\Games\VALORANT.exe", ""), None);
        assert_eq!(c(r"C:\x\nodemon.exe", ""), Some("nodemon"));
        assert_eq!(c(r"C:\x\nodejs-helper.exe", ""), None);
        for name in ["dart", "flutter", "perl", "lua", "tsx", "ts-node"] {
            assert_eq!(c(&format!(r"C:\x\{name}.exe"), ""), Some(name));
            assert_eq!(c(r"C:\Windows\System32\cmd.exe", &format!("cmd /d /s /c {name}.cmd main")), Some(name));
        }
        assert_eq!(c(r"C:\lua\lua5.4.exe", ""), Some("lua"));
        assert_eq!(c(r"C:\x\luac.exe", ""), None);
        assert_eq!(classify(r"C:\x\tox.exe", "", &["tox".into()]).map(|t| t.name), Some("tool"));
    }

    #[test]
    fn shells_and_docker() {
        let npm = r#"C:\WINDOWS\system32\cmd.exe /d /s /c ""C:\Program Files\nodejs\npm.cmd" run dev""#;
        let t = classify(r"C:\WINDOWS\system32\cmd.exe", npm, &[]).unwrap();
        assert_eq!((t.name, t.via_shell), ("npm", true));
        assert_eq!(describe(t, npm), "npm run dev");
        assert_eq!(c(r"C:\Windows\System32\cmd.exe", "cmd.exe /c call yarn.cmd start"), Some("yarn"));
        assert_eq!(c(r"C:\Windows\System32\cmd.exe", "cmd.exe /c echo node"), None);
        assert_eq!(c(r"C:\Windows\System32\cmd.exe", "cmd.exe"), None);
        assert_eq!(c(r"C:\Docker\docker.exe", "docker compose up -d"), Some("docker compose"));
        assert_eq!(c(r"C:\Docker\docker.exe", "docker ps"), None);
    }

    #[test]
    fn quoted_shell_commands_are_unwrapped() {
        let shell = r"C:\WINDOWS\system32\cmd.exe";
        let said = |cmd: &str| classify(shell, cmd, &[]).map(|t| describe(t, cmd));
        for cmd in [
            r#"cmd /d /s /c "npm.cmd run dev""#,
            r#"C:\WINDOWS\system32\cmd.exe /d /s /c "npm run dev""#,
            r#"cmd /d /s /c npm.cmd run dev"#,
            r#"cmd /d /s /c "call npm.cmd run dev""#,
            r#"cmd /c "C:\Program Files\nodejs\npm.cmd" run dev"#,
            r#"cmd /d /s /c ""C:\Program Files\nodejs\npm.cmd" run dev""#,
            r#"cmd /d /s /c "C:\nodejs\npm.cmd run dev""#,
        ] {
            assert_eq!(said(cmd).as_deref(), Some("npm run dev"), "{cmd}");
        }
        assert_eq!(said(r#"cmd /c "C:\Program Files\nodejs\npm.cmd""#).as_deref(), Some("npm"));
        assert_eq!(said(r#"cmd /c "npm.cmd" run "my app""#).as_deref(), Some("npm run my app"));
        assert_eq!(said(r#"cmd /d /s /c "node server.js && echo "x"""#).as_deref(), Some("node server.js echo x"));
        assert_eq!(said(r#"cmd /d /s /c "echo npm run dev""#), None);
        assert_eq!(said(r#"cmd /c """#), None);
        let install = r#"cmd /d /s /c "npm.cmd install express""#;
        assert!(is_installer(classify(shell, install, &[]).unwrap(), install));
    }

    #[test]
    fn node_scripts_are_named_after_the_manager() {
        let cmd =
            r#""C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js" run dev"#;
        let t = classify(r"C:\Program Files\nodejs\node.exe", cmd, &[]).unwrap();
        assert_eq!(effective_name(t, cmd), "npm");
        assert_eq!(describe(t, cmd), "npm run dev");
        assert_eq!(describe(t, r#"node C:\work\app\server.js --port 3000"#), "node server.js --port 3000");
        assert_eq!(describe(t, r#""node" -e "setTimeout(()=>{},1)""#), "node -e <code>");
    }

    #[test]
    fn installers() {
        let t = |name| Tool { name, via_shell: false };
        assert!(is_installer(t("npm"), "npm install express"));
        assert!(is_installer(t("npm"), "npm ci"));
        assert!(is_installer(t("npm"), "npm"));
        assert!(!is_installer(t("npm"), "npm run dev"));
        assert!(is_installer(t("pip"), "pip install -r requirements.txt"));
        assert!(is_installer(t("python"), "python -m pip install requests"));
        assert!(!is_installer(t("python"), "python app.py"));
        assert!(is_installer(t("go"), "go mod download"));
        assert!(!is_installer(t("go"), "go run ."));
        assert!(!is_installer(t("cargo"), "cargo run"));
        assert!(is_installer(t("cargo"), "cargo add serde"));
        assert!(!is_installer(t("node"), "node app.js"));
    }

    #[test]
    fn tokens_and_paths() {
        let toks: Vec<&str> = tokens(r#"a "b c" ""d" e&&f"#).collect();
        assert_eq!(toks, vec!["a", "b c", "d", "e", "f"]);
        let p: Vec<&str> = path_args(r#"python "C:\work\app\main.py" -v D:/x"#).collect();
        assert_eq!(p, vec![r"C:\work\app\main.py", "D:/x"]);
        assert_eq!(stem_of(r#""C:\x\npm.CMD""#), "npm");
    }
}
