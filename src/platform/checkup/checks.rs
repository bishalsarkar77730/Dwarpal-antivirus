use super::{Check, CheckupConfig, FirewallProfile, FixPlan, Hive, RegValue, Source, Status, Step};
use chrono::{DateTime, Local, Utc};

use Hive::{CurrentUser as HKCU, LocalMachine as HKLM};

pub const WU_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
pub const WU_AU_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
pub const WUAUSERV: &str = r"SYSTEM\CurrentControlSet\Services\wuauserv";
pub const SECURE_BOOT: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
pub const HVCI: &str = r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
pub const EXPLORER: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer";
pub const SYSTEM_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\System";
pub const EDGE_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Edge";
pub const EDGE_USER: &str = r"Software\Microsoft\Edge\SmartScreenEnabled";
pub const EDGE_APP: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe";
pub const UAC: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub const TERMINAL_SERVER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
pub const RDP_TCP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
pub const TS_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
pub const LANMAN_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
pub const LANMAN_WORKSTATION: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation";
pub const SMB1_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\srv";
pub const SMB1_CLIENT: &str = r"SYSTEM\CurrentControlSet\Services\mrxsmb10";
pub const DEFENDER: &str = r"SOFTWARE\Microsoft\Windows Defender";
pub const DEFENDER_RTP: &str = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";
pub const DEFENDER_FEATURES: &str = r"SOFTWARE\Microsoft\Windows Defender\Features";
pub const DEFENDER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
pub const DEFENDER_POLICY_RTP: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
pub const WINDEFEND: &str = r"SYSTEM\CurrentControlSet\Services\WinDefend";
pub const FIREWALL: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
pub const FIREWALL_POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
pub const AUTOPLAY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers";
pub const EXPLORER_POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
pub const DEV_MODE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock";
pub const PS_SHELL: &str = r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell";
pub const PS_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell";
pub const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
pub const NT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

pub const HVCI_RUNNING: u32 = 0x400;

pub struct Eval {
    pub status: Status,
    pub value: String,
    pub fix: Option<FixPlan>,
}

impl Eval {
    fn new(status: Status, value: impl Into<String>) -> Eval {
        Eval { status, value: value.into(), fix: None }
    }

    fn fix(mut self, plan: FixPlan) -> Eval {
        self.fix = Some(plan);
        self
    }
}

pub struct Def {
    pub id: &'static str,
    pub title: &'static str,
    pub why: &'static str,
    pub informational: bool,
    pub slow: bool,
    pub eval: fn(&dyn Source, &CheckupConfig) -> Eval,
}

pub const DEFS: &[Def] = &[
    Def {
        id: "windows-update",
        title: "Windows Update",
        why: "Updates close the holes attackers use to break in. A PC that misses updates is the easiest kind to infect.",
        informational: false,
        slow: true,
        eval: windows_update,
    },
    Def {
        id: "defender",
        title: "Microsoft Defender",
        why: "Defender is the antivirus built into Windows. Dwarpal works alongside it, so keep it on: two layers catch more than one. Tamper protection stops malware from switching it off.",
        informational: false,
        slow: false,
        eval: defender,
    },
    Def {
        id: "firewall",
        title: "Windows Firewall",
        why: "The firewall stops other computers on the network from reaching programs on this PC. It matters most on public Wi-Fi in cafes, hotels and airports.",
        informational: false,
        slow: false,
        eval: firewall,
    },
    Def {
        id: "smartscreen",
        title: "SmartScreen for apps",
        why: "SmartScreen warns you before you open a downloaded app that is known to be dangerous or that almost nobody has run before.",
        informational: false,
        slow: false,
        eval: smartscreen,
    },
    Def {
        id: "edge-smartscreen",
        title: "SmartScreen in Edge",
        why: "SmartScreen in Microsoft Edge warns you about fake login pages, scam sites and dangerous downloads before they can do harm.",
        informational: false,
        slow: false,
        eval: edge_smartscreen,
    },
    Def {
        id: "uac",
        title: "User Account Control",
        why: "User Account Control asks you before an app makes changes to Windows. Without it, any program you run can quietly take full control of the PC.",
        informational: false,
        slow: false,
        eval: uac,
    },
    Def {
        id: "secure-boot",
        title: "Secure Boot",
        why: "Secure Boot makes sure only trusted software starts before Windows, so hidden malware can't load before your antivirus does.",
        informational: false,
        slow: false,
        eval: secure_boot,
    },
    Def {
        id: "bitlocker",
        title: "Drive encryption",
        why: "Encryption scrambles everything on the drive. If the PC is lost or stolen, nobody can read your files without your sign-in.",
        informational: false,
        slow: true,
        eval: bitlocker,
    },
    Def {
        id: "memory-integrity",
        title: "Memory integrity",
        why: "Memory integrity stops malware and bad drivers from getting into the deepest part of Windows, where they are hardest to find and remove.",
        informational: false,
        slow: false,
        eval: memory_integrity,
    },
    Def {
        id: "lsa-protection",
        title: "Sign-in secrets protection",
        why: "This protects the part of Windows that holds your sign-in secrets, so password-stealing tools can't read them out of memory.",
        informational: false,
        slow: false,
        eval: lsa_protection,
    },
    Def {
        id: "remote-desktop",
        title: "Remote Desktop",
        why: "Remote Desktop lets other computers sign in to this PC over the network. Attackers scan the internet for it all day to guess passwords. If you don't use it, it is safer off.",
        informational: false,
        slow: false,
        eval: remote_desktop,
    },
    Def {
        id: "smbv1",
        title: "Old file sharing (SMBv1)",
        why: "SMBv1 is a very old way of sharing files with known flaws. The WannaCry ransomware used it to spread from PC to PC. Nothing modern needs it.",
        informational: false,
        slow: false,
        eval: smbv1,
    },
    Def {
        id: "guest-account",
        title: "Guest account",
        why: "The Guest account lets anyone use this PC without a password. Turning it off closes an easy way in.",
        informational: false,
        slow: false,
        eval: guest_account,
    },
    Def {
        id: "autoplay",
        title: "AutoPlay for USB drives",
        why: "AutoPlay pops up actions as soon as a USB drive or disc is plugged in. Infected drives use that moment to trick you into running something.",
        informational: false,
        slow: false,
        eval: autoplay,
    },
    Def {
        id: "powershell-policy",
        title: "PowerShell script policy",
        why: "This decides which PowerShell scripts may run. \"Unrestricted\" or \"Bypass\" lets scripts downloaded from the internet run without any warning.",
        informational: false,
        slow: false,
        eval: powershell_policy,
    },
    Def {
        id: "defender-cloud",
        title: "Defender cloud protection",
        why: "With cloud protection set to High and block at first sight on, Defender stops brand-new malware within seconds instead of waiting for the next update.",
        informational: false,
        slow: false,
        eval: winsec_cloud,
    },
    Def {
        id: "pua-protection",
        title: "Blocking unwanted apps",
        why: "Defender can block adware, bundled toolbars, fake optimizers and hidden crypto miners, but Windows doesn't always turn this on.",
        informational: false,
        slow: false,
        eval: winsec_pua,
    },
    Def {
        id: "asr-rules",
        title: "Attack surface reduction rules",
        why: "These hidden Defender rules stop password theft from Windows sign-in, ransomware-like programs, abused drivers, script downloaders and unsigned programs on USB drives.",
        informational: false,
        slow: false,
        eval: winsec_asr,
    },
    Def {
        id: "network-protection",
        title: "Network protection",
        why: "Network protection blocks every app, not only Edge, from connecting to sites Microsoft knows host phishing, scams or malware.",
        informational: false,
        slow: false,
        eval: winsec_network,
    },
    Def {
        id: "driver-blocklist",
        title: "Vulnerable driver blocklist",
        why: "Windows can refuse to load old drivers with known holes that malware uses to switch off security software.",
        informational: false,
        slow: false,
        eval: winsec_drivers,
    },
    Def {
        id: "developer-mode",
        title: "Developer Mode",
        why: "Developer Mode lets you install apps from any source and turns on tools for building software. That's fine if you write apps; otherwise you don't need it.",
        informational: true,
        slow: false,
        eval: developer_mode,
    },
    Def {
        id: "vulnerable-apps",
        title: "Apps with known security holes",
        why: "Old versions of everyday apps like WinRAR, 7-Zip, PDF readers and remote-desktop tools have security holes that attackers use to break in. Updating closes them.",
        informational: false,
        slow: false,
        eval: vulnerable_apps,
    },
    Def {
        id: "dns-guard",
        title: "DNS guard",
        why: "The DNS guard stops every app on this PC, not just the browser, from reaching known scam and malware sites and fake look-alikes of banks and shops. Your normal DNS stays as the backup, so the internet keeps working if it ever stops.",
        informational: true,
        slow: false,
        eval: dns_guard,
    },
];

pub const APPS_PAGE: &str = "dwarpal:scan/apps";
pub const NETWORK_PAGE: &str = "dwarpal:network";

fn dns_guard(s: &dyn Source, _: &CheckupConfig) -> Eval {
    match s.dns_guard() {
        Some(true) => Eval::new(Status::Good, "On"),
        Some(false) => Eval::new(Status::Warning, "Off")
            .fix(FixPlan::manual("Turn on the DNS guard under Web & Network > DNS", Some(NETWORK_PAGE))),
        None => Eval::new(Status::Unknown, "No connected Wi-Fi or Ethernet adapter"),
    }
}

fn vulnerable_apps(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let Some(apps) = s.risky_apps() else {
        return Eval::new(Status::Unknown, "Could not read the list of installed apps");
    };
    match apps.len() {
        0 => Eval::new(Status::Good, "No installed app is on the list of known-vulnerable versions"),
        n => {
            let shown: Vec<&str> = apps.iter().take(3).map(String::as_str).collect();
            let more = if n > 3 { format!(" and {} more", n - 3) } else { String::new() };
            Eval::new(Status::Risk, format!("{}{more}", shown.join(", ")))
                .fix(FixPlan::manual("Open the App updates page in Dwarpal and update these apps", Some(APPS_PAGE)))
        }
    }
}

pub fn build(def: &Def, source: &dyn Source, cfg: &CheckupConfig) -> Check {
    let e = (def.eval)(source, cfg);
    let fixable = e.fix.as_ref().is_some_and(FixPlan::is_automatic);
    Check {
        id: def.id.to_string(),
        title: def.title.to_string(),
        status: e.status,
        why: def.why.to_string(),
        value: e.value,
        informational: def.informational,
        ignored: cfg.ignore.iter().any(|i| i.eq_ignore_ascii_case(def.id)),
        fixable,
        needs_admin: fixable && e.fix.as_ref().is_some_and(|f| f.needs_admin),
        needs_reboot: e.fix.as_ref().is_some_and(|f| f.needs_reboot),
        undo_available: false,
        fix: e.fix,
    }
}

fn dword(s: &dyn Source, hive: Hive, key: &str, value: &str) -> Option<u32> {
    s.reg(hive, key, value).dword()
}

fn delete(hive: Hive, key: &str, value: &str) -> Step {
    Step::reg(hive, key, value, RegValue::Absent)
}

fn set_dword(hive: Hive, key: &str, value: &str, data: u32) -> Step {
    Step::reg(hive, key, value, RegValue::Dword(data))
}

fn sentence(parts: &[&str]) -> String {
    let joined = parts.join("; ");
    let mut chars = joined.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => joined,
    }
}

fn friendly_date(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%-d %b %Y").to_string()
}

fn windows_update(s: &dyn Source, cfg: &CheckupConfig) -> Eval {
    let mut problems = Vec::new();
    let mut steps = Vec::new();
    if dword(s, HKLM, WU_AU_POLICY, "NoAutoUpdate") == Some(1) {
        problems.push("automatic updates are turned off by a policy");
        steps.push(delete(HKLM, WU_AU_POLICY, "NoAutoUpdate"));
    }
    if dword(s, HKLM, WU_POLICY, "DisableWindowsUpdateAccess") == Some(1) {
        problems.push("access to Windows Update is blocked by a policy");
        steps.push(delete(HKLM, WU_POLICY, "DisableWindowsUpdateAccess"));
    }
    if dword(s, HKLM, WUAUSERV, "Start") == Some(4) {
        problems.push("the Windows Update service is disabled");
        steps.push(set_dword(HKLM, WUAUSERV, "Start", 3));
    }
    let last = s.last_update_install();
    let age = last.map(|t| (s.now() - t).num_days().max(0));
    let last_text = match (last, age) {
        (Some(t), Some(0)) => format!("last update installed today ({})", friendly_date(t)),
        (Some(t), Some(1)) => format!("last update installed yesterday ({})", friendly_date(t)),
        (Some(t), Some(d)) => format!("last update installed {d} days ago ({})", friendly_date(t)),
        _ => "last install date unknown".to_string(),
    };
    if !steps.is_empty() {
        let value = format!("{}; {last_text}", sentence(&problems));
        let plan =
            FixPlan::auto("Turn automatic Windows updates back on", steps).with_link("ms-settings:windowsupdate");
        return Eval::new(Status::Risk, value).fix(plan);
    }
    match age {
        Some(d) if d > i64::from(cfg.stale_update_days) => Eval::new(
            Status::Warning,
            format!("No updates installed for {d} days ({})", friendly_date(last.unwrap_or_default())),
        )
        .fix(FixPlan::manual(
            "Open Windows Update, check for updates and install what's waiting",
            Some("ms-settings:windowsupdate"),
        )),
        Some(_) => Eval::new(Status::Good, format!("Automatic; {last_text}")),
        None => Eval::new(Status::Good, "Automatic updates are on"),
    }
}

fn defender(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let link = Some("windowsdefender://threatsettings");
    if !s.key_exists(HKLM, WINDEFEND) {
        return Eval::new(Status::Unknown, "Microsoft Defender is not installed on this PC");
    }
    if dword(s, HKLM, DEFENDER_POLICY, "DisableAntiSpyware") == Some(1) {
        return Eval::new(Status::Risk, "Turned off by a policy").fix(FixPlan::manual(
            "Open Windows Security and turn real-time protection back on. If it is greyed out, a policy or another program switched it off.",
            link,
        ));
    }
    if dword(s, HKLM, DEFENDER, "PassiveMode") == Some(1) {
        return Eval::new(Status::Good, "Standing by: another antivirus is in charge");
    }
    let rtp_off = dword(s, HKLM, DEFENDER_RTP, "DisableRealtimeMonitoring") == Some(1)
        || dword(s, HKLM, DEFENDER_POLICY_RTP, "DisableRealtimeMonitoring") == Some(1);
    let tamper = dword(s, HKLM, DEFENDER_FEATURES, "TamperProtection");
    let tamper_on = matches!(tamper, Some(5));
    match (rtp_off, tamper_on) {
        (true, _) => Eval::new(Status::Risk, "Real-time protection is off")
            .fix(FixPlan::manual("Open Windows Security and turn real-time protection back on", link)),
        (false, false) if tamper.is_some() => {
            Eval::new(Status::Warning, "Real-time protection on, tamper protection off")
                .fix(FixPlan::manual("Open Windows Security and turn on tamper protection", link))
        }
        (false, false) => Eval::new(Status::Good, "Real-time protection on"),
        (false, true) => Eval::new(Status::Good, "Real-time protection on, tamper protection on"),
    }
}

fn firewall(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let mut off = Vec::new();
    let mut steps = Vec::new();
    for profile in FirewallProfile::ALL {
        let key = format!(r"{FIREWALL}\{}", profile.key());
        let local_on = dword(s, HKLM, &key, "EnableFirewall").unwrap_or(1) != 0;
        let mut forced_off = false;
        for policy in profile.policy_keys() {
            let key = format!(r"{FIREWALL_POLICY}\{policy}");
            if dword(s, HKLM, &key, "EnableFirewall") == Some(0) {
                forced_off = true;
                steps.push(delete(HKLM, &key, "EnableFirewall"));
            }
        }
        if !local_on {
            steps.push(Step::Firewall { profile, on: true });
        }
        if !local_on || forced_off {
            off.push(profile.label());
        }
    }
    if off.is_empty() {
        return Eval::new(Status::Good, "On for all networks");
    }
    let plan = FixPlan::auto("Turn Windows Firewall back on for every kind of network", steps)
        .with_link("windowsdefender://network");
    Eval::new(Status::Risk, format!("Off for {}", off.join(" and "))).fix(plan)
}

fn smartscreen(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let policy = dword(s, HKLM, SYSTEM_POLICY, "EnableSmartScreen");
    let setting = s.reg(HKLM, EXPLORER, "SmartScreenEnabled");
    let setting_off = setting.text().is_some_and(|v| v.trim().eq_ignore_ascii_case("off"));
    let link = "windowsdefender://appbrowser";
    if policy == Some(0) {
        let mut steps = vec![delete(HKLM, SYSTEM_POLICY, "EnableSmartScreen")];
        if setting_off {
            steps.push(Step::reg(HKLM, EXPLORER, "SmartScreenEnabled", RegValue::Sz("Warn".into())));
        }
        let plan = FixPlan::auto("Remove the policy that turns SmartScreen off", steps).with_link(link);
        return Eval::new(Status::Risk, "Turned off by a policy").fix(plan);
    }
    if policy == Some(1) {
        return Eval::new(Status::Good, "On (set by a policy)");
    }
    if setting_off {
        let steps = vec![Step::reg(HKLM, EXPLORER, "SmartScreenEnabled", RegValue::Sz("Warn".into()))];
        let plan = FixPlan::auto("Turn SmartScreen back on so it warns before unknown apps run", steps).with_link(link);
        return Eval::new(Status::Risk, "Off").fix(plan);
    }
    let value = match setting.text().map(|v| v.trim().to_ascii_lowercase()) {
        Some(v) if v == "requireadmin" => "On: unknown apps need an administrator's approval",
        Some(v) if v == "warn" || v == "prompt" => "On: warns before unknown apps run",
        _ => "On",
    };
    Eval::new(Status::Good, value)
}

fn edge_smartscreen(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let policy = dword(s, HKLM, EDGE_POLICY, "SmartScreenEnabled");
    if policy == Some(0) {
        let plan = FixPlan::auto(
            "Remove the policy that turns SmartScreen off in Edge",
            vec![delete(HKLM, EDGE_POLICY, "SmartScreenEnabled")],
        );
        return Eval::new(Status::Risk, "Turned off by a policy").fix(plan);
    }
    if policy == Some(1) {
        return Eval::new(Status::Good, "On (set by a policy)");
    }
    if !s.key_exists(HKLM, EDGE_APP) && !s.key_exists(HKCU, EDGE_APP) {
        return Eval::new(Status::Unknown, "Microsoft Edge is not installed");
    }
    if dword(s, HKCU, EDGE_USER, "") == Some(0) {
        let plan = FixPlan::auto("Turn SmartScreen back on in Microsoft Edge", vec![set_dword(HKCU, EDGE_USER, "", 1)])
            .with_link("windowsdefender://appbrowser");
        return Eval::new(Status::Warning, "Off").fix(plan);
    }
    Eval::new(Status::Good, "On")
}

fn uac(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let lua = dword(s, HKLM, UAC, "EnableLUA").unwrap_or(1);
    let consent = dword(s, HKLM, UAC, "ConsentPromptBehaviorAdmin").unwrap_or(5);
    let secure = dword(s, HKLM, UAC, "PromptOnSecureDesktop").unwrap_or(1);
    let mut steps = Vec::new();
    if lua == 0 {
        steps.push(set_dword(HKLM, UAC, "EnableLUA", 1));
    }
    if consent == 0 {
        steps.push(set_dword(HKLM, UAC, "ConsentPromptBehaviorAdmin", 5));
    }
    if secure == 0 {
        steps.push(set_dword(HKLM, UAC, "PromptOnSecureDesktop", 1));
    }
    let restore = "Set User Account Control back to the Windows default: ask before apps make changes";
    if lua == 0 {
        let plan = FixPlan::auto(restore, steps).reboot();
        return Eval::new(Status::Risk, "Off: apps get full control without asking").fix(plan);
    }
    if consent == 0 {
        return Eval::new(Status::Risk, "Never notify: apps get full control without asking")
            .fix(FixPlan::auto(restore, steps));
    }
    if secure == 0 {
        return Eval::new(Status::Warning, "Asks, but without dimming the screen").fix(FixPlan::auto(restore, steps));
    }
    let value = if consent == 2 { "Always notify" } else { "On: asks before apps make changes (Windows default)" };
    Eval::new(Status::Good, value)
}

fn secure_boot(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let manual = "Turn on Secure Boot in the PC's firmware (BIOS/UEFI) settings. Windows can't change this itself. Settings > System > Recovery > Advanced startup takes you there.";
    match (s.uefi(), dword(s, HKLM, SECURE_BOOT, "UEFISecureBootEnabled")) {
        (Some(false), _) => Eval::new(Status::Warning, "Not available: the PC starts in old BIOS mode")
            .fix(FixPlan::manual(
            "Secure Boot needs the PC to start in UEFI mode. Switching modes needs care; follow your PC maker's guide.",
            None,
        )),
        (_, Some(1)) => Eval::new(Status::Good, "On"),
        (_, Some(_)) => Eval::new(Status::Warning, "Off").fix(FixPlan::manual(manual, Some("ms-settings:recovery"))),
        (Some(true), None) => Eval::new(Status::Warning, "Off or not supported by this PC")
            .fix(FixPlan::manual(manual, Some("ms-settings:recovery"))),
        (None, None) => Eval::new(Status::Unknown, "Couldn't read the Secure Boot state"),
    }
}

fn bitlocker(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let link = Some("ms-settings:deviceencryption");
    let turn_on = "Turn on device encryption (or BitLocker) in Settings > Privacy & security > Device encryption. Keep the recovery key somewhere safe.";
    match s.bitlocker() {
        Some(1) | Some(6) => Eval::new(Status::Good, "On for the system drive"),
        Some(3) => Eval::new(Status::Good, "Encrypting the system drive now"),
        Some(5) => Eval::new(Status::Warning, "Paused: the drive is encrypted but the key is left unlocked")
            .fix(FixPlan::manual("Resume BitLocker protection for the system drive", link)),
        Some(8) => Eval::new(Status::Warning, "Waiting to be switched on: the drive isn't protected yet")
            .fix(FixPlan::manual(
            "Sign in with a Microsoft account or turn on device encryption in Settings to finish protecting the drive",
            link,
        )),
        Some(4) => Eval::new(Status::Warning, "Being turned off (decrypting)").fix(FixPlan::manual(turn_on, link)),
        Some(2) => Eval::new(Status::Warning, "Off for the system drive").fix(FixPlan::manual(turn_on, link)),
        _ => Eval::new(Status::Unknown, "Couldn't read the encryption state, or this PC doesn't support it"),
    }
}

fn memory_integrity(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let configured = dword(s, HKLM, HVCI, "Enabled") == Some(1);
    let running = s.code_integrity().map(|ci| ci & HVCI_RUNNING != 0);
    match (running, configured) {
        (Some(true), _) => Eval::new(Status::Good, "On"),
        (None, true) => Eval::new(Status::Good, "On"),
        (Some(false), true) => Eval::new(Status::Warning, "Turns on after the next restart").fix(
            FixPlan::manual(
                "Restart the PC to finish turning on memory integrity",
                Some("windowsdefender://coreisolation"),
            )
            .reboot(),
        ),
        (_, false) => {
            let plan = FixPlan::auto(
                "Turn on memory integrity. If a driver on this PC isn't compatible, Windows keeps it off and Windows Security names the driver.",
                vec![set_dword(HKLM, HVCI, "Enabled", 1)],
            )
            .reboot()
            .with_link("windowsdefender://coreisolation");
            Eval::new(Status::Warning, "Off").fix(plan)
        }
    }
}

fn lsa_protection(s: &dyn Source, _: &CheckupConfig) -> Eval {
    match dword(s, HKLM, LSA, "RunAsPPL") {
        Some(1) | Some(2) => Eval::new(Status::Good, "On"),
        _ => {
            let build = s.reg(HKLM, NT_VERSION, "CurrentBuildNumber").text().and_then(|b| b.trim().parse::<u32>().ok());
            let data = if build.is_some_and(|b| b >= 22621) { 2 } else { 1 };
            let plan = FixPlan::auto(
                "Turn on protection for sign-in secrets (LSA protection)",
                vec![set_dword(HKLM, LSA, "RunAsPPL", data)],
            )
            .reboot()
            .with_confirm("A few old sign-in add-ons, like some fingerprint or smart-card drivers, may stop working. You can undo this.")
            .with_link("windowsdefender://coreisolation");
            Eval::new(Status::Warning, "Off").fix(plan)
        }
    }
}

fn remote_desktop(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let deny_policy = dword(s, HKLM, TS_POLICY, "fDenyTSConnections");
    let deny = deny_policy.or_else(|| dword(s, HKLM, TERMINAL_SERVER, "fDenyTSConnections")).unwrap_or(1);
    if deny != 0 {
        return Eval::new(Status::Good, "Off");
    }
    let edition = s.reg(HKLM, NT_VERSION, "EditionID");
    if edition.text().is_some_and(|e| e.to_ascii_lowercase().starts_with("core")) {
        return Eval::new(Status::Good, "Off: Windows Home can't accept Remote Desktop connections");
    }
    let nla = dword(s, HKLM, TS_POLICY, "UserAuthentication")
        .or_else(|| dword(s, HKLM, RDP_TCP, "UserAuthentication"))
        .unwrap_or(1);
    let mut steps = Vec::new();
    if deny_policy == Some(0) {
        steps.push(delete(HKLM, TS_POLICY, "fDenyTSConnections"));
    }
    steps.push(set_dword(HKLM, TERMINAL_SERVER, "fDenyTSConnections", 1));
    let plan = FixPlan::auto("Turn off Remote Desktop", steps)
        .with_confirm("Only do this if you don't connect to this PC from another computer. Remote Desktop connections to this PC will stop working.")
        .with_link("ms-settings:remotedesktop");
    if nla == 0 {
        Eval::new(Status::Risk, "On, and anyone can reach the sign-in screen without signing in first").fix(plan)
    } else {
        Eval::new(Status::Warning, "On, people must sign in before they connect").fix(plan)
    }
}

fn smbv1(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let client = s.key_exists(HKLM, SMB1_CLIENT) && dword(s, HKLM, SMB1_CLIENT, "Start") != Some(4);
    let server_flag = dword(s, HKLM, LANMAN_SERVER, "SMB1");
    let server_installed = s.key_exists(HKLM, SMB1_SERVER) && dword(s, HKLM, SMB1_SERVER, "Start") != Some(4);
    let server = server_flag == Some(1) || (server_installed && server_flag != Some(0));
    if !client && !server {
        return Eval::new(Status::Good, "Off");
    }
    let mut steps = Vec::new();
    if server {
        steps.push(set_dword(HKLM, LANMAN_SERVER, "SMB1", 0));
    }
    if client {
        steps.push(set_dword(HKLM, SMB1_CLIENT, "Start", 4));
        let depends = s.reg(HKLM, LANMAN_WORKSTATION, "DependOnService");
        if let Some(list) = depends.multi() {
            if list.iter().any(|d| d.eq_ignore_ascii_case("mrxsmb10")) {
                let kept: Vec<String> = list.iter().filter(|d| !d.eq_ignore_ascii_case("mrxsmb10")).cloned().collect();
                steps.push(Step::reg(HKLM, LANMAN_WORKSTATION, "DependOnService", RegValue::MultiSz(kept)));
            }
        }
    }
    let value = match (server, client) {
        (true, true) => "On for sharing files and for connecting to other PCs",
        (true, false) => "On for sharing this PC's files",
        _ => "On for connecting to other PCs",
    };
    let plan = FixPlan::auto("Turn off the old SMBv1 file-sharing protocol", steps).reboot().with_confirm(
        "Very old network drives or printers that only understand SMBv1 will stop working. You can undo this.",
    );
    Eval::new(Status::Risk, value).fix(plan)
}

fn guest_account(s: &dyn Source, _: &CheckupConfig) -> Eval {
    match s.guest() {
        None => Eval::new(Status::Unknown, "Couldn't read the Guest account"),
        Some(g) if g.disabled => Eval::new(Status::Good, "Off"),
        Some(g) => {
            let plan =
                FixPlan::auto("Turn off the Guest account", vec![Step::GuestAccount { name: g.name, disabled: true }]);
            Eval::new(Status::Risk, "On: anyone can sign in without a password").fix(plan)
        }
    }
}

fn autoplay(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let user_off = dword(s, HKCU, AUTOPLAY, "DisableAutoplay") == Some(1);
    let policy_off = |hive| dword(s, hive, EXPLORER_POLICY, "NoDriveTypeAutoRun").is_some_and(|v| v & 0x04 != 0);
    if user_off || policy_off(HKLM) || policy_off(HKCU) {
        return Eval::new(Status::Good, "Off");
    }
    let plan = FixPlan::auto(
        "Turn off AutoPlay so nothing pops up or runs when a drive is plugged in",
        vec![set_dword(HKCU, AUTOPLAY, "DisableAutoplay", 1)],
    )
    .with_link("ms-settings:autoplay");
    Eval::new(Status::Warning, "On: Windows offers to open USB drives and discs as soon as they're plugged in")
        .fix(plan)
}

fn ps_scope(s: &dyn Source) -> Option<(Hive, &'static str, String, &'static str)> {
    for (hive, label) in [(HKLM, "by a policy for the whole PC"), (HKCU, "by a policy for your account")] {
        match dword(s, hive, PS_POLICY, "EnableScripts") {
            Some(0) => return Some((hive, PS_POLICY, "Restricted".to_string(), label)),
            Some(_) => {
                let p = s.reg(hive, PS_POLICY, "ExecutionPolicy");
                return Some((hive, PS_POLICY, p.text().unwrap_or("Restricted").trim().to_string(), label));
            }
            None => {}
        }
    }
    for (hive, label) in [(HKCU, "for your account"), (HKLM, "for the whole PC")] {
        let p = s.reg(hive, PS_SHELL, "ExecutionPolicy");
        if let Some(text) = p.text().map(str::trim).filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("undefined")) {
            return Some((hive, PS_SHELL, text.to_string(), label));
        }
    }
    None
}

fn powershell_policy(s: &dyn Source, _: &CheckupConfig) -> Eval {
    let Some((hive, key, policy, label)) = ps_scope(s) else {
        return Eval::new(Status::Good, "Restricted (Windows default)");
    };
    let lower = policy.to_ascii_lowercase();
    if lower == "unrestricted" || lower == "bypass" {
        let plan = FixPlan::auto(
            "Set the PowerShell policy to RemoteSigned: your own scripts still run, downloaded ones must be signed",
            vec![Step::reg(hive, key, "ExecutionPolicy", RegValue::Sz("RemoteSigned".into()))],
        );
        return Eval::new(Status::Warning, format!("{policy} (set {label})")).fix(plan);
    }
    Eval::new(Status::Good, format!("{policy} (set {label})"))
}

fn winsec(check: &str, s: &dyn Source) -> Eval {
    let (status, value, fix) = crate::platform::winsec::hooks::evaluate(check, s);
    Eval { status, value, fix }
}

fn winsec_cloud(s: &dyn Source, _: &CheckupConfig) -> Eval {
    winsec("defender-cloud", s)
}

fn winsec_pua(s: &dyn Source, _: &CheckupConfig) -> Eval {
    winsec("pua-protection", s)
}

fn winsec_asr(s: &dyn Source, _: &CheckupConfig) -> Eval {
    winsec("asr-rules", s)
}

fn winsec_network(s: &dyn Source, _: &CheckupConfig) -> Eval {
    winsec("network-protection", s)
}

fn winsec_drivers(s: &dyn Source, _: &CheckupConfig) -> Eval {
    winsec("driver-blocklist", s)
}

fn developer_mode(s: &dyn Source, _: &CheckupConfig) -> Eval {
    if dword(s, HKLM, DEV_MODE, "AllowDevelopmentWithoutDevLicense") == Some(1) {
        return Eval::new(Status::Good, "On").fix(FixPlan::manual(
            "If you don't build or test apps, you can turn Developer Mode off in Settings",
            Some("ms-settings:developers"),
        ));
    }
    Eval::new(Status::Good, "Off")
}

#[cfg(test)]
mod tests {
    use super::super::fake::Fake;
    use super::super::{evaluate, score, Guest};
    use super::*;
    use chrono::Duration;

    fn run(id: &str, f: &Fake) -> Check {
        let def = DEFS.iter().find(|d| d.id == id).unwrap();
        build(def, f, &CheckupConfig::default())
    }

    fn steps(c: &Check) -> Vec<String> {
        c.fix.as_ref().map(|p| p.steps.iter().map(Step::describe).collect()).unwrap_or_default()
    }

    #[test]
    fn ids_are_unique_and_kebab_case() {
        let mut ids: Vec<_> = DEFS.iter().map(|d| d.id).collect();
        assert!(ids.iter().all(|i| i.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')));
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), DEFS.len());
    }

    #[test]
    fn a_healthy_pc_is_all_good() {
        let checks = evaluate(&Fake::healthy(), &CheckupConfig::default());
        for c in &checks {
            assert_eq!(c.status, Status::Good, "{} -> {}", c.id, c.value);
            assert!(!c.fixable, "{}", c.id);
        }
        let s = score(&checks);
        assert_eq!(s.good, s.total);
        assert_eq!(s.percent, 100);
    }

    #[test]
    fn an_empty_registry_never_panics() {
        let checks = evaluate(&Fake::new(), &CheckupConfig::default());
        assert_eq!(checks.len(), DEFS.len());
    }

    #[test]
    fn vulnerable_apps_point_to_the_apps_page() {
        let mut f = Fake::healthy();
        assert_eq!(run("vulnerable-apps", &f).status, Status::Good);
        f.apps = Some(vec!["WinRAR 6.22".into(), "7-Zip 24.08".into(), "PuTTY 0.80".into(), "VLC 3.0.20".into()]);
        let c = run("vulnerable-apps", &f);
        assert_eq!(c.status, Status::Risk);
        assert!(!c.fixable);
        assert_eq!(c.value, "WinRAR 6.22, 7-Zip 24.08, PuTTY 0.80 and 1 more");
        assert_eq!(c.fix.unwrap().link.as_deref(), Some(APPS_PAGE));
        f.apps = None;
        assert_eq!(run("vulnerable-apps", &f).status, Status::Unknown);
    }

    #[test]
    fn windows_update_policy_and_service() {
        let f = Fake::healthy().set(HKLM, WU_AU_POLICY, "NoAutoUpdate", RegValue::Dword(1)).set(
            HKLM,
            WUAUSERV,
            "Start",
            RegValue::Dword(4),
        );
        let c = run("windows-update", &f);
        assert_eq!(c.status, Status::Risk);
        assert!(c.fixable && c.needs_admin && !c.needs_reboot);
        assert_eq!(
            steps(&c),
            vec![
                format!(r"delete HKLM\{WU_AU_POLICY}\NoAutoUpdate"),
                format!(r"set HKLM\{WUAUSERV}\Start = 3 (REG_DWORD)"),
            ]
        );
        assert!(c.value.starts_with("Automatic updates are turned off by a policy"));
    }

    #[test]
    fn windows_update_age() {
        let mut f = Fake::healthy();
        f.last_update = Some(f.now - Duration::days(45));
        let c = run("windows-update", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(c.value.contains("45 days"));
        assert!(!c.fixable);
        assert_eq!(c.fix.unwrap().link.as_deref(), Some("ms-settings:windowsupdate"));
        f.last_update = Some(f.now - Duration::days(29));
        assert_eq!(run("windows-update", &f).status, Status::Good);
        f.last_update = None;
        assert_eq!(run("windows-update", &f).status, Status::Good);
        let cfg = CheckupConfig { stale_update_days: 7, ..CheckupConfig::default() };
        f.last_update = Some(f.now - Duration::days(10));
        let def = DEFS.iter().find(|d| d.id == "windows-update").unwrap();
        assert_eq!(build(def, &f, &cfg).status, Status::Warning);
    }

    #[test]
    fn secure_boot_states() {
        let f = Fake::healthy().set(HKLM, SECURE_BOOT, "UEFISecureBootEnabled", RegValue::Dword(0));
        let c = run("secure-boot", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(!c.fixable);
        let mut f = Fake::healthy();
        f.uefi = Some(false);
        assert!(run("secure-boot", &f).value.contains("BIOS"));
        let mut f = Fake::new();
        f.uefi = None;
        assert_eq!(run("secure-boot", &f).status, Status::Unknown);
    }

    #[test]
    fn bitlocker_states() {
        let mut f = Fake::healthy();
        for (raw, status) in [
            (Some(1), Status::Good),
            (Some(3), Status::Good),
            (Some(6), Status::Good),
            (Some(2), Status::Warning),
            (Some(5), Status::Warning),
            (Some(8), Status::Warning),
            (Some(0), Status::Unknown),
            (None, Status::Unknown),
        ] {
            f.bitlocker = raw;
            let c = run("bitlocker", &f);
            assert_eq!(c.status, status, "{raw:?}");
            assert!(!c.fixable);
            if status == Status::Warning {
                assert_eq!(c.fix.unwrap().link.as_deref(), Some("ms-settings:deviceencryption"));
            }
        }
    }

    #[test]
    fn memory_integrity_plan() {
        let mut f = Fake::healthy().set(HKLM, HVCI, "Enabled", RegValue::Dword(0));
        f.ci = Some(0x1);
        let c = run("memory-integrity", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(c.fixable && c.needs_admin && c.needs_reboot);
        assert_eq!(steps(&c), vec![format!(r"set HKLM\{HVCI}\Enabled = 1 (REG_DWORD)")]);
        let f = f.set(HKLM, HVCI, "Enabled", RegValue::Dword(1));
        let c = run("memory-integrity", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(!c.fixable && c.needs_reboot);
    }

    #[test]
    fn smartscreen_plans() {
        let f = Fake::healthy().set(HKLM, EXPLORER, "SmartScreenEnabled", RegValue::Sz("Off".into()));
        let c = run("smartscreen", &f);
        assert_eq!(c.status, Status::Risk);
        assert_eq!(steps(&c), vec![format!(r#"set HKLM\{EXPLORER}\SmartScreenEnabled = "Warn" (REG_SZ)"#)]);
        let f = f.set(HKLM, SYSTEM_POLICY, "EnableSmartScreen", RegValue::Dword(0));
        let c = run("smartscreen", &f);
        assert_eq!(steps(&c).len(), 2);
        assert!(steps(&c)[0].starts_with("delete"));
        let f = Fake::healthy().set(HKCU, EDGE_USER, "", RegValue::Dword(0));
        let c = run("edge-smartscreen", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(c.fixable && !c.needs_admin);
        assert_eq!(steps(&c), vec![format!(r"set HKCU\{EDGE_USER}\(Default) = 1 (REG_DWORD)")]);
        let f = f.set(HKLM, EDGE_POLICY, "SmartScreenEnabled", RegValue::Dword(0));
        let c = run("edge-smartscreen", &f);
        assert_eq!(c.status, Status::Risk);
        assert!(c.needs_admin);
        let mut f = Fake::new();
        f.uefi = Some(true);
        assert_eq!(run("edge-smartscreen", &f).status, Status::Unknown);
    }

    #[test]
    fn uac_levels() {
        let never = Fake::healthy().set(HKLM, UAC, "ConsentPromptBehaviorAdmin", RegValue::Dword(0)).set(
            HKLM,
            UAC,
            "PromptOnSecureDesktop",
            RegValue::Dword(0),
        );
        let c = run("uac", &never);
        assert_eq!(c.status, Status::Risk);
        assert!(c.value.contains("Never notify"));
        assert!(!c.needs_reboot);
        assert_eq!(
            steps(&c),
            vec![
                format!(r"set HKLM\{UAC}\ConsentPromptBehaviorAdmin = 5 (REG_DWORD)"),
                format!(r"set HKLM\{UAC}\PromptOnSecureDesktop = 1 (REG_DWORD)"),
            ]
        );
        let off = Fake::healthy().set(HKLM, UAC, "EnableLUA", RegValue::Dword(0));
        let c = run("uac", &off);
        assert_eq!(c.status, Status::Risk);
        assert!(c.needs_reboot);
        let dim = Fake::healthy().set(HKLM, UAC, "PromptOnSecureDesktop", RegValue::Dword(0));
        assert_eq!(run("uac", &dim).status, Status::Warning);
        let always = Fake::healthy().set(HKLM, UAC, "ConsentPromptBehaviorAdmin", RegValue::Dword(2));
        assert_eq!(run("uac", &always).value, "Always notify");
    }

    #[test]
    fn remote_desktop_states() {
        let on = Fake::healthy().set(HKLM, TERMINAL_SERVER, "fDenyTSConnections", RegValue::Dword(0)).set(
            HKLM,
            RDP_TCP,
            "UserAuthentication",
            RegValue::Dword(0),
        );
        let c = run("remote-desktop", &on);
        assert_eq!(c.status, Status::Risk);
        let plan = c.fix.clone().unwrap();
        assert!(plan.confirm.is_some());
        assert_eq!(steps(&c), vec![format!(r"set HKLM\{TERMINAL_SERVER}\fDenyTSConnections = 1 (REG_DWORD)")]);
        let nla = on.set(HKLM, RDP_TCP, "UserAuthentication", RegValue::Dword(1));
        assert_eq!(run("remote-desktop", &nla).status, Status::Warning);
        let policy = nla.set(HKLM, TS_POLICY, "fDenyTSConnections", RegValue::Dword(0));
        assert_eq!(steps(&run("remote-desktop", &policy)).len(), 2);
        let home = policy.set(HKLM, NT_VERSION, "EditionID", RegValue::Sz("CoreSingleLanguage".into()));
        assert_eq!(run("remote-desktop", &home).status, Status::Good);
    }

    #[test]
    fn smbv1_plan_drops_the_dependency() {
        let f = Fake::healthy()
            .set(HKLM, SMB1_CLIENT, "Start", RegValue::Dword(2))
            .set(
                HKLM,
                LANMAN_WORKSTATION,
                "DependOnService",
                RegValue::MultiSz(vec!["Bowser".into(), "MRxSmb10".into(), "MRxSmb20".into(), "NSI".into()]),
            )
            .key(HKLM, SMB1_SERVER);
        let c = run("smbv1", &f);
        assert_eq!(c.status, Status::Risk);
        assert!(c.needs_admin && c.needs_reboot);
        assert_eq!(
            steps(&c),
            vec![
                format!(r"set HKLM\{LANMAN_SERVER}\SMB1 = 0 (REG_DWORD)"),
                format!(r"set HKLM\{SMB1_CLIENT}\Start = 4 (REG_DWORD)"),
                format!(r"set HKLM\{LANMAN_WORKSTATION}\DependOnService = [Bowser, MRxSmb20, NSI] (REG_MULTI_SZ)"),
            ]
        );
        let off =
            f.set(HKLM, LANMAN_SERVER, "SMB1", RegValue::Dword(0)).set(HKLM, SMB1_CLIENT, "Start", RegValue::Dword(4));
        assert_eq!(run("smbv1", &off).status, Status::Good);
    }

    #[test]
    fn guest_account_plan() {
        let mut f = Fake::healthy();
        f.guest = Some(Guest { name: "Invité".into(), disabled: false });
        let c = run("guest-account", &f);
        assert_eq!(c.status, Status::Risk);
        assert_eq!(c.fix.unwrap().steps, vec![Step::GuestAccount { name: "Invité".into(), disabled: true }]);
        f.guest = None;
        assert_eq!(run("guest-account", &f).status, Status::Unknown);
    }

    #[test]
    fn defender_is_advice_only() {
        let f = Fake::healthy().set(HKLM, DEFENDER_RTP, "DisableRealtimeMonitoring", RegValue::Dword(1));
        let c = run("defender", &f);
        assert_eq!(c.status, Status::Risk);
        assert!(!c.fixable);
        assert_eq!(c.fix.unwrap().link.as_deref(), Some("windowsdefender://threatsettings"));
        let f = Fake::healthy().set(HKLM, DEFENDER_FEATURES, "TamperProtection", RegValue::Dword(4));
        assert_eq!(run("defender", &f).status, Status::Warning);
        let f = Fake::healthy().set(HKLM, DEFENDER, "PassiveMode", RegValue::Dword(1));
        assert_eq!(run("defender", &f).status, Status::Good);
    }

    #[test]
    fn firewall_plan_per_profile() {
        let f = Fake::healthy()
            .set(HKLM, &format!(r"{FIREWALL}\PublicProfile"), "EnableFirewall", RegValue::Dword(0))
            .set(HKLM, &format!(r"{FIREWALL_POLICY}\DomainProfile"), "EnableFirewall", RegValue::Dword(0));
        let c = run("firewall", &f);
        assert_eq!(c.status, Status::Risk);
        assert!(c.value.contains("public networks") && c.value.contains("domain"));
        let plan = c.fix.unwrap();
        assert_eq!(
            plan.steps,
            vec![
                delete(HKLM, &format!(r"{FIREWALL_POLICY}\DomainProfile"), "EnableFirewall"),
                Step::Firewall { profile: FirewallProfile::Public, on: true },
            ]
        );
        assert!(plan.needs_admin);
    }

    #[test]
    fn autoplay_is_a_user_fix() {
        let f = Fake::healthy().set(HKCU, AUTOPLAY, "DisableAutoplay", RegValue::Dword(0));
        let c = run("autoplay", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(c.fixable && !c.needs_admin && !c.needs_reboot);
        assert_eq!(steps(&c), vec![format!(r"set HKCU\{AUTOPLAY}\DisableAutoplay = 1 (REG_DWORD)")]);
        let f = f.set(HKLM, EXPLORER_POLICY, "NoDriveTypeAutoRun", RegValue::Dword(0xFF));
        assert_eq!(run("autoplay", &f).status, Status::Good);
    }

    #[test]
    fn powershell_policy_scopes() {
        let f = Fake::healthy().set(HKCU, PS_SHELL, "ExecutionPolicy", RegValue::Sz("Unrestricted".into()));
        let c = run("powershell-policy", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(!c.needs_admin);
        assert_eq!(steps(&c), vec![format!(r#"set HKCU\{PS_SHELL}\ExecutionPolicy = "RemoteSigned" (REG_SZ)"#)]);
        let f = Fake::healthy().set(HKLM, PS_SHELL, "ExecutionPolicy", RegValue::Sz("Bypass".into()));
        assert!(run("powershell-policy", &f).needs_admin);
        let f = f.set(HKCU, PS_SHELL, "ExecutionPolicy", RegValue::Sz("RemoteSigned".into()));
        assert_eq!(run("powershell-policy", &f).status, Status::Good);
        let f = f.set(HKCU, PS_POLICY, "EnableScripts", RegValue::Dword(1)).set(
            HKCU,
            PS_POLICY,
            "ExecutionPolicy",
            RegValue::Sz("Unrestricted".into()),
        );
        let c = run("powershell-policy", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(c.needs_admin);
    }

    #[test]
    fn lsa_protection_value_depends_on_build() {
        let f = Fake::healthy().set(HKLM, LSA, "RunAsPPL", RegValue::Dword(0)).set(
            HKLM,
            NT_VERSION,
            "CurrentBuildNumber",
            RegValue::Sz("26100".into()),
        );
        let c = run("lsa-protection", &f);
        assert_eq!(c.status, Status::Warning);
        assert!(c.needs_admin && c.needs_reboot);
        assert_eq!(steps(&c), vec![format!(r"set HKLM\{LSA}\RunAsPPL = 2 (REG_DWORD)")]);
        let old = f.set(HKLM, NT_VERSION, "CurrentBuildNumber", RegValue::Sz("19045".into()));
        assert_eq!(steps(&run("lsa-protection", &old)), vec![format!(r"set HKLM\{LSA}\RunAsPPL = 1 (REG_DWORD)")]);
    }

    #[test]
    fn developer_mode_is_informational() {
        let f = Fake::healthy().set(HKLM, DEV_MODE, "AllowDevelopmentWithoutDevLicense", RegValue::Dword(1));
        let c = run("developer-mode", &f);
        assert!(c.informational);
        assert_eq!(c.value, "On");
        assert!(!c.fixable);
    }

    #[test]
    fn ignored_checks_leave_the_score() {
        let f = Fake::healthy().set(HKLM, LSA, "RunAsPPL", RegValue::Dword(0));
        let cfg = CheckupConfig { ignore: vec!["LSA-protection".into()], ..CheckupConfig::default() };
        let checks = evaluate(&f, &cfg);
        assert!(checks.iter().find(|c| c.id == "lsa-protection").unwrap().ignored);
        assert_eq!(score(&checks).percent, 100);
    }
}
