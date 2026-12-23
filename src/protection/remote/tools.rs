use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct Tool {
    pub id: &'static str,
    pub name: &'static str,
    pub exes: &'static [&'static str],
    pub child_exes: &'static [&'static str],
    pub session_exes: &'static [&'static str],
    pub closable: &'static [&'static str],
    pub session_titles: &'static [&'static str],
    pub viewer_classes: &'static [&'static str],
    pub ports: &'static [u16],
    pub incoming_ports: &'static [u16],
    pub relay_ports: &'static [u16],
    pub idle_conns: usize,
    pub install: &'static [&'static str],
    pub downloads: &'static [&'static str],
    pub logs: &'static [&'static str],
    pub builtin: bool,
}

const BASE: Tool = Tool {
    id: "",
    name: "",
    exes: &[],
    child_exes: &[],
    session_exes: &[],
    closable: &[],
    session_titles: &[],
    viewer_classes: &[],
    ports: &[],
    incoming_ports: &[],
    relay_ports: &[],
    idle_conns: 1,
    install: &[],
    downloads: &[],
    logs: &[],
    builtin: false,
};

pub const RDP: &str = "rdp";

pub const TOOLS: &[Tool] = &[
    Tool {
        id: "anydesk",
        name: "AnyDesk",
        exes: &["anydesk*"],
        incoming_ports: &[7070],
        install: &["pf:AnyDesk\\AnyDesk.exe"],
        downloads: &["anydesk"],
        logs: &["pd:AnyDesk\\connection_trace.txt", "ad:AnyDesk\\connection_trace.txt"],
        ..BASE
    },
    Tool {
        id: "teamviewer",
        name: "TeamViewer",
        exes: &["teamviewer*", "tv_w32.exe", "tv_x64.exe"],
        closable: &["teamviewerqs*"],
        session_titles: &["teamviewer panel"],
        viewer_classes: &["tv_cclientwindowclass"],
        ports: &[5938],
        incoming_ports: &[5938],
        install: &["pf:TeamViewer\\TeamViewer.exe"],
        downloads: &["teamviewer"],
        ..BASE
    },
    Tool {
        id: "rustdesk",
        name: "RustDesk",
        exes: &["rustdesk*"],
        ports: &[21115, 21116, 21117, 21118, 21119],
        incoming_ports: &[21118],
        relay_ports: &[21117],
        install: &["pf:RustDesk\\rustdesk.exe"],
        downloads: &["rustdesk"],
        ..BASE
    },
    Tool {
        id: "hoptodesk",
        name: "HopToDesk",
        exes: &["hoptodesk*"],
        install: &["pf:HopToDesk\\HopToDesk.exe"],
        downloads: &["hoptodesk"],
        ..BASE
    },
    Tool {
        id: "ultraviewer",
        name: "UltraViewer",
        exes: &["ultraviewer*"],
        install: &["pf:UltraViewer\\UltraViewer_Desktop.exe"],
        downloads: &["ultraviewer"],
        ..BASE
    },
    Tool {
        id: "anyviewer",
        name: "AnyViewer",
        exes: &["anyviewer*"],
        install: &["pf:AnyViewer\\AnyViewer.exe"],
        downloads: &["anyviewer"],
        ..BASE
    },
    Tool {
        id: "awesun",
        name: "AweSun",
        exes: &["awesun*", "sunloginclient*"],
        install: &["pf:AweSun\\AweSun.exe", "pf:Oray\\SunLogin\\SunloginClient\\SunloginClient.exe"],
        downloads: &["awesun", "sunlogin"],
        ..BASE
    },
    Tool {
        id: "aeroadmin",
        name: "AeroAdmin",
        exes: &["aeroadmin*"],
        closable: &["aeroadmin*"],
        downloads: &["aeroadmin"],
        ..BASE
    },
    Tool {
        id: "splashtop",
        name: "Splashtop",
        exes: &[
            "splashtop*",
            "srserver.exe",
            "srservice.exe",
            "srmanager.exe",
            "srfeature.exe",
            "srapphelper.exe",
            "sragent.exe",
        ],
        install: &["pf:Splashtop\\Splashtop Remote\\Server\\SRServer.exe"],
        downloads: &["splashtop"],
        ..BASE
    },
    Tool {
        id: "zoho",
        name: "Zoho Assist",
        exes: &["zohoassist*", "za_connect*", "zaservice.exe", "zohours*"],
        downloads: &["zohoassist", "zoho_assist", "za_connect"],
        ..BASE
    },
    Tool {
        id: "screenconnect",
        name: "ScreenConnect",
        exes: &["screenconnect*", "connectwisecontrol*"],
        install: &["pf:ScreenConnect Client*"],
        downloads: &["screenconnect", "connectwise"],
        ..BASE
    },
    Tool {
        id: "goto",
        name: "LogMeIn / GoTo Resolve",
        exes: &["logmein*", "lmiguardian*", "lmi_rescue*", "lmirescue*", "gotoassist*", "g2ax*", "gotoresolve*"],
        install: &["pf:LogMeIn\\x64\\LogMeIn.exe", "pf:GoTo Resolve*"],
        downloads: &["logmein", "lmi_rescue", "gotoassist", "gotoresolve", "support-logmeinrescue"],
        ..BASE
    },
    Tool {
        id: "ammyy",
        name: "Ammyy Admin",
        exes: &["aa_v3*", "ammyy*"],
        closable: &["aa_v3*", "ammyy*"],
        incoming_ports: &[5931],
        downloads: &["aa_v3", "ammyy"],
        ..BASE
    },
    Tool {
        id: "supremo",
        name: "SupRemo",
        exes: &["supremo*"],
        install: &["pf:Supremo\\Supremo.exe"],
        downloads: &["supremo"],
        ..BASE
    },
    Tool {
        id: "remotepc",
        name: "RemotePC",
        exes: &["remotepc*"],
        install: &["pf:RemotePC\\RemotePCService.exe"],
        downloads: &["remotepc"],
        ..BASE
    },
    Tool {
        id: "dwservice",
        name: "DWService",
        exes: &["dwagent*", "dwagsvc*"],
        install: &["pf:DWAgent\\runtime\\dwagent.exe"],
        downloads: &["dwagent"],
        ..BASE
    },
    Tool {
        id: "chromeremote",
        name: "Chrome Remote Desktop",
        exes: &["remoting_host.exe", "remoting_desktop.exe", "remote_assistance_host*"],
        session_exes: &["remoting_desktop.exe"],
        install: &["pf:Google\\Chrome Remote Desktop"],
        ..BASE
    },
    Tool {
        id: "quickassist",
        name: "Quick Assist",
        exes: &["quickassist.exe"],
        child_exes: &["msedgewebview2.exe"],
        closable: &["quickassist.exe"],
        builtin: true,
        ..BASE
    },
    Tool {
        id: "msra",
        name: "Windows Remote Assistance",
        exes: &["msra.exe"],
        closable: &["msra.exe"],
        builtin: true,
        ..BASE
    },
];

pub const RDP_NAME: &str = "Remote Desktop";

pub fn find(key: &str) -> Option<&'static Tool> {
    let k = squash(key);
    TOOLS.iter().find(|t| t.id == k || squash(t.name) == k)
}

pub fn canonical(key: &str) -> Option<(&'static str, &'static str)> {
    let k = squash(key);
    if k == RDP || k == squash(RDP_NAME) || k == "remotedesktopconnection" {
        return Some((RDP, RDP_NAME));
    }
    find(key).map(|t| (t.id, t.name))
}

pub fn display_name(id: &str) -> String {
    canonical(id).map(|(_, n)| n.to_string()).unwrap_or_else(|| id.to_string())
}

fn squash(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

pub fn pattern_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pattern,
    }
}

pub fn any_matches(patterns: &[&str], name: &str) -> bool {
    patterns.iter().any(|p| pattern_matches(p, name))
}

impl Tool {
    pub fn owns(&self, exe: &str) -> bool {
        any_matches(self.exes, exe)
    }

    pub fn counts(&self, remote_port: u16, local_port: u16) -> bool {
        self.ports.is_empty() || self.ports.contains(&remote_port) || self.incoming_ports.contains(&local_port)
    }
}

pub fn tool_for_exe(exe: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.owns(exe))
}

#[derive(Debug, Clone, Default)]
pub struct Roots {
    pub program_files: Vec<PathBuf>,
    pub program_data: Option<PathBuf>,
    pub app_data: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub downloads: Option<PathBuf>,
}

impl Roots {
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var_os(k).map(PathBuf::from);
        let mut program_files: Vec<PathBuf> =
            ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().filter_map(|k| var(k)).collect();
        program_files.dedup();
        Self {
            program_files,
            program_data: var("ProgramData"),
            app_data: var("APPDATA"),
            local_app_data: var("LOCALAPPDATA"),
            downloads: dirs::download_dir(),
        }
    }

    pub fn expand(&self, spec: &str) -> Vec<PathBuf> {
        let Some((root, rel)) = spec.split_once(':') else { return vec![] };
        let bases: Vec<&PathBuf> = match root {
            "pf" => self.program_files.iter().collect(),
            "pd" => self.program_data.iter().collect(),
            "ad" => self.app_data.iter().collect(),
            "la" => self.local_app_data.iter().collect(),
            _ => vec![],
        };
        bases.into_iter().map(|b| b.join(rel)).collect()
    }
}

fn exists_with_wildcard(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    match name.strip_suffix('*') {
        None => path.exists().then(|| path.to_path_buf()),
        Some(prefix) => {
            let prefix = prefix.to_ascii_lowercase();
            let parent = path.parent()?;
            std::fs::read_dir(parent)
                .ok()?
                .flatten()
                .find(|e| e.file_name().to_string_lossy().to_ascii_lowercase().starts_with(&prefix))
                .map(|e| e.path())
        }
    }
}

pub fn installed(tool: &Tool, roots: &Roots) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> =
        tool.install.iter().flat_map(|s| roots.expand(s)).filter_map(|p| exists_with_wildcard(&p)).collect();
    found.dedup();
    found
}

pub fn downloaded(tool: &Tool, roots: &Roots) -> Vec<PathBuf> {
    let Some(dir) = roots.downloads.as_ref() else { return vec![] };
    if tool.downloads.is_empty() {
        return vec![];
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return vec![] };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_ascii_lowercase();
            (n.ends_with(".exe") || n.ends_with(".msi")) && tool.downloads.iter().any(|p| n.starts_with(p))
        })
        .map(|e| e.path())
        .take(5)
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_lowercase() {
        let mut seen = std::collections::HashSet::new();
        for t in TOOLS {
            assert!(seen.insert(t.id), "duplicate {}", t.id);
            assert_eq!(t.id, t.id.to_ascii_lowercase());
            for e in t.exes.iter().chain(t.session_exes).chain(t.closable).chain(t.child_exes) {
                assert_eq!(*e, e.to_ascii_lowercase(), "{e}");
            }
        }
        assert!(!seen.contains(RDP));
    }

    #[test]
    fn exe_patterns() {
        assert_eq!(tool_for_exe("anydesk.exe").unwrap().id, "anydesk");
        assert_eq!(tool_for_exe("anydesk (1).exe").unwrap().id, "anydesk");
        assert_eq!(tool_for_exe("teamviewer_service.exe").unwrap().id, "teamviewer");
        assert_eq!(tool_for_exe("teamviewerqs_x64.exe").unwrap().id, "teamviewer");
        assert_eq!(tool_for_exe("quickassist.exe").unwrap().id, "quickassist");
        assert!(tool_for_exe("chrome.exe").is_none());
        assert!(tool_for_exe("msedgewebview2.exe").is_none());
    }

    #[test]
    fn names_resolve() {
        assert_eq!(canonical("AnyDesk"), Some(("anydesk", "AnyDesk")));
        assert_eq!(canonical("quick assist"), Some(("quickassist", "Quick Assist")));
        assert_eq!(canonical("RDP"), Some((RDP, RDP_NAME)));
        assert_eq!(canonical("Remote Desktop"), Some((RDP, RDP_NAME)));
        assert_eq!(canonical("notepad"), None);
        assert_eq!(display_name("teamviewer"), "TeamViewer");
    }

    #[test]
    fn finds_installs_and_downloads() {
        let dir = tempfile::tempdir().unwrap();
        let pf = dir.path().join("pf");
        let dl = dir.path().join("dl");
        std::fs::create_dir_all(pf.join("AnyDesk")).unwrap();
        std::fs::write(pf.join("AnyDesk").join("AnyDesk.exe"), b"x").unwrap();
        std::fs::create_dir_all(pf.join("ScreenConnect Client (abc123)")).unwrap();
        std::fs::create_dir_all(&dl).unwrap();
        std::fs::write(dl.join("AnyDesk (2).exe"), b"x").unwrap();
        std::fs::write(dl.join("anydesk-notes.txt"), b"x").unwrap();
        let roots = Roots { program_files: vec![pf.clone()], downloads: Some(dl.clone()), ..Default::default() };
        let any = find("anydesk").unwrap();
        assert_eq!(installed(any, &roots), vec![pf.join("AnyDesk").join("AnyDesk.exe")]);
        assert_eq!(downloaded(any, &roots), vec![dl.join("AnyDesk (2).exe")]);
        assert_eq!(installed(find("screenconnect").unwrap(), &roots).len(), 1);
        assert!(installed(find("teamviewer").unwrap(), &roots).is_empty());
    }
}
