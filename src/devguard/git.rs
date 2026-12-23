use super::{deps, file_name, in_dependency_dir, DevGuard, Report};
use crate::config::Home;
use crate::util::normalize;
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub const SKIP_HOOK_ENV: &str = "DWARPAL_SKIP_HOOK";
pub const PRE_COMMIT: &str = "pre-commit";
pub const EXIT_COMMIT_BLOCKED: i32 = 3;

const BEGIN: &str = "# >>> dwarpal devguard >>>";
const END: &str = "# <<< dwarpal devguard <<<";
const HOOKS: &[&str] = &["post-merge", "post-checkout", "post-rewrite", PRE_COMMIT];

fn git(dir: &Path, args: &[&str]) -> Result<String> {
    let out = crate::platform::hidden_command("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .context("running git (is it installed and on PATH?)")?;
    if !out.status.success() {
        bail!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_visible(dir: &Path, args: &[&str]) -> Result<()> {
    let status =
        crate::platform::hidden_command("git").arg("-C").arg(dir).args(args).env(SKIP_HOOK_ENV, "1").status()?;
    if !status.success() {
        bail!("git {} failed", args.join(" "));
    }
    Ok(())
}

fn git_global(args: &[&str]) -> Result<String> {
    let out = crate::platform::hidden_command("git").args(args).output().context("running git")?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn repo_root(dir: &Path) -> Result<PathBuf> {
    Ok(normalize(Path::new(&git(dir, &["rev-parse", "--show-toplevel"]).context("not inside a git repository")?)))
}

pub fn staged_diff(repo: &Path) -> Result<String> {
    let out = crate::platform::hidden_command("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.quotePath=false", "diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv"])
        .args(["-U0", "--diff-filter=ACMR", "--ignore-submodules", "--src-prefix=a/", "--dst-prefix=b/"])
        .output()
        .context("running git (is it installed and on PATH?)")?;
    if !out.status.success() {
        bail!("git diff --cached failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn changed_files(repo: &Path, from: &str, to: &str) -> Result<Vec<String>> {
    let out = git(repo, &["diff", "--name-only", "--diff-filter=ACMRT", "-z", from, to])?;
    Ok(out.split('\0').filter(|s| !s.is_empty()).map(str::to_string).collect())
}

fn read_blobs(repo: &Path, rev: &str, paths: &[String]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut child = crate::platform::hidden_command("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running git cat-file")?;
    let mut stdin = child.stdin.take().context("git stdin")?;
    let input: String = paths.iter().map(|p| format!("{rev}:{p}\n")).collect();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let mut reader = BufReader::new(child.stdout.take().context("git stdout")?);
    let mut out = Vec::new();
    for path in paths {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            break;
        }
        let header = header.trim_end();
        if header.ends_with(" missing") || header.ends_with(" ambiguous") {
            continue;
        }
        let size: usize =
            header.rsplit(' ').next().and_then(|s| s.parse().ok()).context("unexpected git cat-file output")?;
        let mut data = vec![0; size];
        reader.read_exact(&mut data)?;
        let mut newline = [0u8; 1];
        reader.read_exact(&mut newline)?;
        out.push((path.clone(), data));
    }
    let _ = writer.join();
    let _ = child.wait();
    Ok(out)
}

fn scan_blobs(guard: &DevGuard, label: &str, blobs: &[(String, Vec<u8>)]) -> Report {
    let leaf = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let findings = blobs
        .par_iter()
        .filter_map(|(p, data)| guard.scan_blob(&format!("{label}:{p}"), None, &leaf(p), data))
        .collect();
    let mut report = Report { files_scanned: blobs.len(), findings, ..Default::default() };

    let (mut all, mut direct) = (BTreeSet::new(), BTreeSet::new());
    for (p, data) in blobs {
        let name = leaf(p);
        if in_dependency_dir(Path::new(p)) || !deps::is_dependency_file(&name) {
            continue;
        }
        let text = String::from_utf8_lossy(data);
        all.extend(deps::parse_lockfile(&name, &text));
        direct.extend(deps::parse_direct(&name, &text));
    }
    report.merge(guard.audit(&all.into_iter().collect::<Vec<_>>(), &direct.into_iter().collect::<Vec<_>>()));
    report.sort();
    report
}

#[derive(Debug)]
pub struct Incoming {
    pub upstream: String,
    pub sha: String,
    pub commits: usize,
    pub report: Report,
}

pub fn scan_incoming(guard: &DevGuard, repo: &Path) -> Result<Incoming> {
    git_visible(repo, &["fetch", "--quiet"])?;
    let upstream = git(repo, &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"])
        .context("the current branch has no upstream (set one with `git branch --set-upstream-to`)")?;
    let sha = git(repo, &["rev-parse", "@{u}"])?;
    let base = git(repo, &["merge-base", "HEAD", &sha])?;
    let commits = git(repo, &["rev-list", "--count", &format!("{base}..{sha}")])?.parse().unwrap_or(0);
    let report = if commits > 0 {
        let files = changed_files(repo, &base, &sha)?;
        scan_blobs(guard, &upstream, &read_blobs(repo, &sha, &files)?)
    } else {
        Report::default()
    };
    Ok(Incoming { upstream, sha, commits, report })
}

pub fn integrate(repo: &Path, sha: &str) -> Result<()> {
    let rebase = git(repo, &["config", "--get", "pull.rebase"]).unwrap_or_default();
    if !rebase.is_empty() && rebase != "false" {
        git_visible(repo, &["rebase", sha])
    } else {
        git_visible(repo, &["merge", sha])
    }
}

pub fn hook_run(guard: &DevGuard, kind: &str, args: &[String]) -> Result<Option<Report>> {
    if std::env::var_os(SKIP_HOOK_ENV).is_some() {
        return Ok(None);
    }
    let repo = repo_root(&std::env::current_dir()?)?;
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    let (from, to) = match kind {
        "post-merge" => ("ORIG_HEAD".to_string(), "HEAD".to_string()),
        "post-rewrite" if arg(0) == "rebase" => ("ORIG_HEAD".to_string(), "HEAD".to_string()),
        "post-checkout" => {
            if arg(2) != "1" || arg(0) == arg(1) {
                return Ok(None);
            }
            if arg(0).chars().all(|c| c == '0') {
                return Ok(Some(guard.scan_project(&repo)));
            }
            (arg(0).to_string(), arg(1).to_string())
        }
        _ => return Ok(None),
    };
    let files: Vec<PathBuf> =
        changed_files(&repo, &from, &to)?.into_iter().map(|f| repo.join(f)).filter(|p| p.is_file()).collect();
    if files.is_empty() {
        return Ok(None);
    }
    let mut report = guard.scan_files(&files);
    report.merge(guard.audit_files(&files));
    report.sort();
    Ok(Some(report))
}

pub fn hooks_dir(repo: &Path) -> Result<PathBuf> {
    let p = PathBuf::from(git(repo, &["rev-parse", "--git-path", "hooks"])?);
    Ok(if p.is_absolute() { p } else { repo.join(p) })
}

fn sh_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn strip_block(text: &str) -> String {
    if let (Some(s), Some(e)) = (text.find(BEGIN), text.find(END)) {
        if e > s {
            let mut end = e + END.len();
            if text[end..].starts_with('\n') {
                end += 1;
            }
            return format!("{}{}", &text[..s], &text[end..]);
        }
    }
    text.to_string()
}

fn hook_block(hook: &str, exe: &Path, home: &Home) -> String {
    let call = format!("\"{}\" --home \"{}\" dev hook-run {hook} \"$@\"", sh_path(exe), sh_path(&home.root));
    if hook == PRE_COMMIT {
        format!("{BEGIN}\n{call}\nif [ $? -eq {EXIT_COMMIT_BLOCKED} ]; then exit 1; fi\n{END}\n")
    } else {
        format!("{BEGIN}\n{call} || true\n{END}\n")
    }
}

pub fn write_hooks(dir: &Path, exe: &Path, home: &Home) -> Result<()> {
    fs::create_dir_all(dir)?;
    for hook in HOOKS {
        let path = dir.join(hook);
        let block = hook_block(hook, exe, home);
        let existing = strip_block(&fs::read_to_string(&path).unwrap_or_default());
        let content = match existing.split_once('\n') {
            Some((first, rest)) if first.starts_with("#!") => {
                if !first.contains("sh") {
                    bail!("{} is not a shell script; add this line to it manually:\n{block}", path.display());
                }
                format!("{first}\n{block}{rest}")
            }
            _ if existing.trim().is_empty() => format!("#!/bin/sh\n{block}"),
            _ => format!("#!/bin/sh\n{block}{existing}"),
        };
        fs::write(&path, content)?;
        make_executable(&path)?;
    }
    Ok(())
}

pub fn remove_hooks(dir: &Path) -> Result<usize> {
    let mut changed = 0;
    for hook in HOOKS {
        let path = dir.join(hook);
        let Ok(text) = fs::read_to_string(&path) else { continue };
        let stripped = strip_block(&text);
        if stripped == text {
            continue;
        }
        changed += 1;
        if stripped.trim().is_empty() || stripped.trim() == "#!/bin/sh" {
            fs::remove_file(&path)?;
        } else {
            fs::write(&path, stripped)?;
        }
    }
    Ok(changed)
}

fn global_template() -> Option<PathBuf> {
    let t = git_global(&["config", "--global", "--get", "init.templateDir"]).ok()?;
    if t.is_empty() {
        return None;
    }
    Some(match t.strip_prefix("~/") {
        Some(rest) => dirs::home_dir()?.join(rest),
        None => PathBuf::from(t),
    })
}

pub fn install_global(exe: &Path, home: &Home) -> Result<PathBuf> {
    let template = match global_template() {
        Some(t) => t,
        None => {
            let t = home.root.join("git-template");
            git_global(&["config", "--global", "init.templateDir", &sh_path(&t)])?;
            t
        }
    };
    write_hooks(&template.join("hooks"), exe, home)?;
    Ok(template)
}

pub fn global_hooks_installed() -> bool {
    global_template()
        .and_then(|t| fs::read_to_string(t.join("hooks").join("post-checkout")).ok())
        .is_some_and(|text| text.contains(BEGIN))
}

pub fn hook_installed(dir: &Path, hook: &str) -> bool {
    fs::read_to_string(dir.join(hook)).is_ok_and(|text| text.contains(BEGIN))
}

pub fn global_commit_hook_installed() -> bool {
    global_template().is_some_and(|t| hook_installed(&t.join("hooks"), PRE_COMMIT))
}

pub fn uninstall_global(home: &Home) -> Result<()> {
    if let Some(template) = global_template() {
        remove_hooks(&template.join("hooks"))?;
        if normalize(&template) == normalize(&home.root.join("git-template")) {
            git_global(&["config", "--global", "--unset", "init.templateDir"])?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<()> {
    Ok(())
}

pub fn leaf(path: &str) -> String {
    file_name(Path::new(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_block_round_trip() {
        let original = "#!/bin/sh\necho existing\n";
        let with = format!("#!/bin/sh\n{BEGIN}\nx\n{END}\necho existing\n");
        assert_eq!(strip_block(&with), original);
        assert_eq!(strip_block(original), original);
    }

    #[test]
    fn pre_commit_block_propagates_only_the_block_code() {
        let home = Home { root: PathBuf::from("C:/h") };
        let block = hook_block(PRE_COMMIT, Path::new("C:/bin/dwarpal.exe"), &home);
        assert!(block.contains("dev hook-run pre-commit"));
        assert!(block.contains(&format!("if [ $? -eq {EXIT_COMMIT_BLOCKED} ]; then exit 1; fi")));
        assert!(!block.contains("|| true"));
        let other = hook_block("post-merge", Path::new("C:/bin/dwarpal.exe"), &home);
        assert!(other.contains("|| true"));
        let script = format!("#!/bin/sh\n{block}echo existing\n");
        assert_eq!(strip_block(&script), "#!/bin/sh\necho existing\n");
    }

    #[test]
    fn write_and_remove_includes_pre_commit() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().join("home") };
        let hooks = dir.path().join("hooks");
        write_hooks(&hooks, Path::new("dwarpal"), &home).unwrap();
        assert!(hook_installed(&hooks, PRE_COMMIT));
        assert_eq!(remove_hooks(&hooks).unwrap(), HOOKS.len());
        assert!(!hooks.join(PRE_COMMIT).exists());
    }
}
