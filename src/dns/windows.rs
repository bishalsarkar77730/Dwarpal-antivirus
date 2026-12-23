use super::{drifted, Adapter, DnsConfig, Target};
use crate::alerts;
use crate::config::Home;
use crate::platform::is_elevated;
use crate::platform::winreg::RegWatch;
use anyhow::{bail, Context, Result};
use log::{error, info, warn};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const IF_TYPE_ETHERNET: u32 = 6;
const IF_TYPE_WIFI: u32 = 71;
const VIRTUAL_HINTS: &[&str] =
    &["virtual", "hyper-v", "vmware", "virtualbox", "vpn", "tap-", "wireguard", "tailscale", "zerotier", "loopback"];
const TCPIP_INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
const TCPIP6_INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";

fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

fn ansi_to_string(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(p as *const std::ffi::c_char).to_string_lossy().into_owned() }
}

fn sockaddr_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    unsafe {
        match (*sa).sa_family {
            AF_INET => {
                let v4 = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes())))
            }
            AF_INET6 => {
                let v6 = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

pub fn adapters() -> Vec<Adapter> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS {
            ok = true;
            break;
        }
        if rc != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    let mut out = Vec::new();
    if !ok {
        return out;
    }
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let a = unsafe { &*cur };
        let description = wide_to_string(a.Description);
        let lower = description.to_lowercase();
        let mut dns = Vec::new();
        let mut d = a.FirstDnsServerAddress;
        while !d.is_null() {
            let entry = unsafe { &*d };
            if let Some(ip) = sockaddr_ip(entry.Address.lpSockaddr).filter(|ip| !dns.contains(ip)) {
                dns.push(ip);
            }
            d = entry.Next;
        }
        out.push(Adapter {
            guid: ansi_to_string(a.AdapterName),
            name: wide_to_string(a.FriendlyName),
            if_index: unsafe { a.Anonymous1.Anonymous.IfIndex },
            ipv6_index: a.Ipv6IfIndex,
            up: a.OperStatus == 1,
            physical: matches!(a.IfType, IF_TYPE_ETHERNET | IF_TYPE_WIFI)
                && !VIRTUAL_HINTS.iter().any(|h| lower.contains(h)),
            has_gateway: !a.FirstGatewayAddress.is_null(),
            description,
            dns,
        });
        cur = a.Next;
    }
    out
}

fn run_quiet(exe: &str, args: &[String]) -> Result<()> {
    let out = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("running {exe}"))?;
    if !out.status.success() {
        let msg =
            format!("{}{}", String::from_utf8_lossy(&out.stdout).trim(), String::from_utf8_lossy(&out.stderr).trim());
        bail!("{exe} {} failed: {msg}", args.join(" "));
    }
    Ok(())
}

fn netsh(args: &[String]) -> Result<()> {
    run_quiet("netsh", args)
}

fn set_family(family: &str, index: u32, servers: &[IpAddr]) -> Result<()> {
    let Some((first, rest)) = servers.split_first() else { return Ok(()) };
    let base = ["interface".to_string(), family.to_string()];
    let mut set = base.to_vec();
    set.extend([
        "set".into(),
        "dnsservers".into(),
        format!("name={index}"),
        "source=static".into(),
        format!("address={first}"),
        "register=primary".into(),
        "validate=no".into(),
    ]);
    netsh(&set)?;
    for (i, ip) in rest.iter().enumerate() {
        let mut add = base.to_vec();
        add.extend([
            "add".into(),
            "dnsservers".into(),
            format!("name={index}"),
            format!("address={ip}"),
            format!("index={}", i + 2),
            "validate=no".into(),
        ]);
        netsh(&add)?;
    }
    Ok(())
}

fn reset_family(family: &str, index: u32) -> Result<()> {
    netsh(&[
        "interface".into(),
        family.into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={index}"),
        "source=dhcp".into(),
    ])
}

fn register_doh(target: &Target) -> Vec<String> {
    let Some(template) = &target.doh else { return vec![] };
    let mut notes = Vec::new();
    for ip in target.servers() {
        let args = |verb: &str| -> Vec<String> {
            vec![
                "dns".into(),
                verb.into(),
                "encryption".into(),
                format!("server={ip}"),
                format!("dohtemplate={template}"),
                "autoupgrade=yes".into(),
                "udpfallback=yes".into(),
            ]
        };
        if netsh(&args("add")).is_err() && netsh(&args("set")).is_err() {
            notes.push(format!("could not enable encrypted DNS (DoH) for {ip}; it will use classic DNS"));
        }
    }
    notes
}

fn flush() {
    let _ = run_quiet("ipconfig", &["/flushdns".into()]);
}

pub fn apply(target: &Target, adapters: &[Adapter], encrypted: bool) -> Result<Vec<String>> {
    if !is_elevated() {
        bail!("changing DNS needs administrator rights: run this from an administrator terminal");
    }
    let mut notes = Vec::new();
    for a in adapters {
        set_family("ipv4", a.if_index, &target.v4).with_context(|| format!("setting IPv4 DNS on {}", a.name))?;
        if a.ipv6_index != 0 && !target.v6.is_empty() {
            if let Err(e) = set_family("ipv6", a.ipv6_index, &target.v6) {
                notes.push(format!("IPv6 DNS not set on {}: {e:#}", a.name));
            }
        }
    }
    if encrypted {
        notes.extend(register_doh(target));
    }
    flush();
    Ok(notes)
}

pub fn reset(adapters: &[Adapter]) -> Result<()> {
    if !is_elevated() {
        bail!("changing DNS needs administrator rights: run this from an administrator terminal");
    }
    for a in adapters {
        reset_family("ipv4", a.if_index).with_context(|| format!("resetting IPv4 DNS on {}", a.name))?;
        if a.ipv6_index != 0 {
            let _ = reset_family("ipv6", a.ipv6_index);
        }
    }
    flush();
    Ok(())
}

fn managed(cfg: &DnsConfig) -> Vec<Adapter> {
    adapters().into_iter().filter(|a| a.up && cfg.interfaces.contains(&a.guid)).collect()
}

pub fn guard(home: Home) {
    let elevated = is_elevated();
    let mut watch = RegWatch::new(&[TCPIP_INTERFACES, TCPIP6_INTERFACES]);
    let mut warned = false;
    let mut last_check: Option<Instant> = None;
    let mut retry_after: Option<Instant> = None;
    let mut wake = true;
    loop {
        if home.stop_flag().exists() {
            return;
        }
        let due = last_check.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
        if !(wake || due) {
            watch.arm();
            wake = watch.wait(Duration::from_secs(2));
            continue;
        }
        wake = false;
        watch.arm();
        thread::sleep(Duration::from_millis(500));
        last_check = Some(Instant::now());
        let Ok(cfg) = home.load_config().map(|c| c.dns) else { continue };
        if !cfg.locked || super::resolver::active(&home) {
            continue;
        }
        let hijacked: Vec<Adapter> = managed(&cfg).into_iter().filter(|a| drifted(&cfg, a)).collect();
        if hijacked.is_empty() {
            continue;
        }
        for a in &hijacked {
            let found: Vec<String> = a.dns_v4().iter().map(IpAddr::to_string).collect();
            let detail = format!(
                "{} DNS changed to [{}]; expected {} [{}]",
                a.name,
                found.join(", "),
                cfg.label,
                cfg.v4.join(", ")
            );
            error!("DNS HIJACK DETECTED: {detail}");
            alerts::record(&home, "critical", "dns", &a.name, &detail);
        }
        if !elevated {
            if !warned {
                warn!("not running as administrator: DNS changes are reported but cannot be reverted");
                warned = true;
            }
            continue;
        }
        if retry_after.is_some_and(|t| Instant::now() < t) {
            continue;
        }
        match apply(&Target::from_config(&cfg), &hijacked, cfg.doh.is_some()) {
            Ok(_) => {
                info!("DNS restored to {} on {} adapter(s)", cfg.label, hijacked.len());
                retry_after = None;
            }
            Err(e) => {
                error!("could not restore DNS: {e:#}");
                retry_after = Some(Instant::now() + Duration::from_secs(60));
            }
        }
    }
}
