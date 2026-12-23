use super::args::DnsCmd;
use super::commands::{EXIT_FAILURE, EXIT_OK};
use anyhow::Result;
use dwarpal::config::Home;
use dwarpal::dns::{best_latency, Target, PROVIDERS};
use std::net::IpAddr;
use std::time::Duration;

pub fn dns(home: &Home, cmd: DnsCmd) -> Result<i32> {
    match cmd {
        DnsCmd::List => list(),
        DnsCmd::Test { targets } => test(targets),
        DnsCmd::Guard(cmd) => guard::run(home, cmd),
        other => platform::run(home, other),
    }
}

fn list() -> Result<i32> {
    println!("{:<20} {:<30} {:<42} WHAT IT DOES", "NAME", "IPv4", "IPv6");
    for p in PROVIDERS {
        println!("{:<20} {:<30} {:<42} {}", p.id, p.v4.join(", "), p.v6.join(", "), p.description);
    }
    println!();
    println!("Use one with:  dwarpal dns set adguard        (dns.adguard.com / dns.adsguard.com also work)");
    println!("Or your own:   dwarpal dns set 9.9.9.9 149.112.112.112");
    Ok(EXIT_OK)
}

fn fmt_latency(d: Option<Duration>) -> String {
    d.map_or("timeout".to_string(), |d| format!("{} ms", d.as_millis()))
}

fn test(targets: Vec<String>) -> Result<i32> {
    let mut rows: Vec<(String, IpAddr)> = Vec::new();
    if targets.is_empty() {
        for p in PROVIDERS {
            if let Ok(ip) = p.v4[0].parse() {
                rows.push((p.id.to_string(), ip));
            }
        }
        for ip in current_servers() {
            rows.push(("current".to_string(), ip));
        }
    } else {
        for t in &targets {
            let target = Target::parse(std::slice::from_ref(t))?;
            for ip in target.v4.iter().take(1) {
                rows.push((t.clone(), *ip));
            }
        }
    }
    println!("Querying example.com through each server (best of 3)...");
    let results: Vec<(String, IpAddr, Option<Duration>)> = std::thread::scope(|s| {
        let handles: Vec<_> = rows
            .iter()
            .map(|(name, ip)| {
                let (name, ip) = (name.clone(), *ip);
                s.spawn(move || (name, ip, best_latency(ip, 3)))
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut sorted = results;
    sorted.sort_by_key(|(_, _, d)| d.unwrap_or(Duration::MAX));
    for (name, ip, d) in &sorted {
        println!("  {:<22} {:<18} {}", name, ip.to_string(), fmt_latency(*d));
    }
    Ok(if sorted.iter().any(|(_, _, d)| d.is_some()) { EXIT_OK } else { EXIT_FAILURE })
}

#[cfg(windows)]
fn current_servers() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for a in dwarpal::dns::adapters().into_iter().filter(|a| a.is_internet()) {
        for ip in a.dns_v4() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn current_servers() -> Vec<IpAddr> {
    vec![]
}

#[cfg(not(windows))]
mod platform {
    use super::*;
    use anyhow::bail;

    pub fn run(_home: &Home, _cmd: DnsCmd) -> Result<i32> {
        bail!("changing DNS is only supported on Windows")
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use anyhow::bail;
    use dwarpal::dns::{adapters, apply, drifted, provider_for, reset, Adapter};
    use dwarpal::platform::is_elevated;

    pub fn run(home: &Home, cmd: DnsCmd) -> Result<i32> {
        match cmd {
            DnsCmd::Status => status(home),
            DnsCmd::Set { target, interface, doh, no_lock } => set(home, target, interface, doh, !no_lock),
            DnsCmd::Reset { interface } => reset_dns(home, interface),
            DnsCmd::Unlock => {
                let mut cfg = home.load_config()?;
                cfg.dns.locked = false;
                home.save_config(&cfg)?;
                println!("DNS lock turned off: Dwarpal will no longer undo DNS changes.");
                Ok(EXIT_OK)
            }
            DnsCmd::List | DnsCmd::Test { .. } | DnsCmd::Guard(_) => unreachable!(),
        }
    }

    fn describe(servers: &[IpAddr]) -> String {
        match provider_for(servers) {
            Some(p) => p.name.to_string(),
            None if servers.is_empty() => "none".to_string(),
            None => "router / ISP or custom".to_string(),
        }
    }

    fn require_admin() -> Result<()> {
        if !is_elevated() {
            bail!(
                "changing DNS needs administrator rights.\nRight-click Terminal or PowerShell, choose \"Run as administrator\", and run the same command again."
            );
        }
        Ok(())
    }

    fn select(filter: &[String]) -> Result<Vec<Adapter>> {
        let all = adapters();
        if filter.is_empty() {
            let picked: Vec<Adapter> = all.into_iter().filter(Adapter::is_internet).collect();
            if picked.is_empty() {
                bail!(
                    "no connected Wi-Fi or Ethernet adapter found; pick one with --interface (see `dwarpal dns status`)"
                );
            }
            return Ok(picked);
        }
        let mut picked = Vec::new();
        for f in filter {
            let needle = f.to_lowercase();
            let found = all.iter().find(|a| {
                a.name.to_lowercase() == needle
                    || a.guid.to_lowercase() == needle
                    || a.if_index.to_string() == needle
                    || a.description.to_lowercase() == needle
            });
            match found {
                Some(a) => picked.push(a.clone()),
                None => bail!("no network adapter called `{f}`; run `dwarpal dns status` to see them"),
            }
        }
        Ok(picked)
    }

    fn status(home: &Home) -> Result<i32> {
        let cfg = home.load_config()?;
        let all = adapters();
        let shown: Vec<&Adapter> =
            all.iter().filter(|a| a.is_internet() || (a.up && cfg.dns.interfaces.contains(&a.guid))).collect();
        if shown.is_empty() {
            println!("No connected network adapters found.");
        }
        for a in shown {
            let managed = cfg.dns.interfaces.contains(&a.guid);
            let flag = if managed && drifted(&cfg.dns, a) {
                "  [CHANGED BY SOMETHING ELSE]"
            } else if managed {
                "  [managed by Dwarpal]"
            } else {
                ""
            };
            println!("{} (#{}){}", a.name, a.if_index, flag);
            println!("  {}", a.description);
            println!("  DNS: {}", describe(&a.dns));
            for ip in &a.dns {
                println!("       {ip}");
            }
        }
        println!();
        if cfg.dns.v4.is_empty() && cfg.dns.v6.is_empty() {
            println!("Dwarpal DNS: not set (using whatever Windows / your router gives you)");
        } else {
            println!(
                "Dwarpal DNS: {} [{}]{}",
                cfg.dns.label,
                cfg.dns.v4.join(", "),
                if cfg.dns.doh.is_some() { " with encrypted DNS (DoH)" } else { "" }
            );
            println!(
                "Lock     : {}",
                if cfg.dns.locked {
                    "on (if anything changes it, Dwarpal puts it back while protection is running)"
                } else {
                    "off"
                }
            );
        }
        if !is_elevated() {
            println!("Tip      : run from an administrator terminal to change DNS.");
        }
        Ok(EXIT_OK)
    }

    fn set(home: &Home, spec: Vec<String>, interface: Vec<String>, doh: bool, lock: bool) -> Result<i32> {
        let mut target = Target::parse(&spec)?;
        if !doh {
            target.doh = None;
        }
        require_admin()?;
        let chosen = select(&interface)?;
        let notes = apply(&target, &chosen, doh)?;
        let mut cfg = home.load_config()?;
        cfg.dns = target.to_config(lock, chosen.iter().map(|a| a.guid.clone()).collect());
        home.save_config(&cfg)?;
        for a in &chosen {
            println!("{}: DNS set to {} [{}]", a.name, target.label, cfg.dns.v4.join(", "));
        }
        for n in notes {
            println!("note: {n}");
        }
        if doh {
            println!("Encrypted DNS (DNS over HTTPS) registered for these servers.");
        }
        if lock {
            println!("Lock on: while Dwarpal protection is running, any program that changes this DNS gets reverted.");
        }
        println!("Done. Websites may take a few seconds to use the new DNS.");
        Ok(EXIT_OK)
    }

    fn reset_dns(home: &Home, interface: Vec<String>) -> Result<i32> {
        require_admin()?;
        let mut cfg = home.load_config()?;
        let chosen = if interface.is_empty() && !cfg.dns.interfaces.is_empty() {
            let managed: Vec<Adapter> =
                adapters().into_iter().filter(|a| cfg.dns.interfaces.contains(&a.guid)).collect();
            if managed.is_empty() {
                select(&[])?
            } else {
                managed
            }
        } else {
            select(&interface)?
        };
        reset(&chosen)?;
        cfg.dns = Default::default();
        home.save_config(&cfg)?;
        for a in &chosen {
            println!("{}: DNS back to automatic (from your router / ISP)", a.name);
        }
        Ok(EXIT_OK)
    }
}

mod guard {
    use super::super::args::DnsGuardCmd;
    use super::super::commands::{EXIT_FAILURE, EXIT_NEEDS_ADMIN, EXIT_OK, EXIT_THREATS};
    use anyhow::{bail, Result};
    use dwarpal::config::Home;
    use dwarpal::dns::resolver::{self, Report, Stats};
    use dwarpal::platform::{is_elevated, service};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::{Duration, Instant};

    pub fn run(home: &Home, cmd: DnsGuardCmd) -> Result<i32> {
        match cmd {
            DnsGuardCmd::Status { json } => status(home, json),
            DnsGuardCmd::On => on(home),
            DnsGuardCmd::Off => off(home),
            DnsGuardCmd::Test { domain, json } => test(home, &domain, json),
            DnsGuardCmd::Stats { json } => stats(home, json),
        }
    }

    fn needs_admin(what: &str) -> i32 {
        eprintln!(
            "error: turning the DNS guard {what} needs administrator rights.\nRight-click Terminal or PowerShell, choose \"Run as administrator\", and run the same command again."
        );
        EXIT_NEEDS_ADMIN
    }

    fn on(home: &Home) -> Result<i32> {
        if !cfg!(windows) {
            bail!("the DNS guard is only supported on Windows");
        }
        if !is_elevated() {
            return Ok(needs_admin("on"));
        }
        let cfg = resolver::set_enabled(home, true)?;
        println!("DNS guard turned on.");
        let test_port = cfg.dns_guard.port != 53;
        if test_port {
            println!(
                "It answers on 127.0.0.1 port {} only, so Windows keeps its normal DNS (test mode).",
                cfg.dns_guard.port
            );
        }
        if !service::protection_running(home) {
            println!("It starts when protection runs (the Windows service, or `dwarpal start`).");
            return Ok(EXIT_OK);
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(500));
            let r = resolver::report(home);
            if (test_port && r.running) || r.active {
                println!(
                    "Every app now looks up websites through Dwarpal (127.0.0.1), with {} kept as the backup.",
                    r.upstream
                );
                return Ok(EXIT_OK);
            }
            if r.failed.is_some() && !r.active {
                println!("It could not start: {}", r.error.unwrap_or_default());
                println!("Your normal DNS stays in place. Dwarpal tries again in 15 minutes.");
                return Ok(EXIT_FAILURE);
            }
        }
        println!("Protection is running; the DNS guard takes over DNS within a few seconds.");
        Ok(EXIT_OK)
    }

    fn off(home: &Home) -> Result<i32> {
        if !is_elevated() {
            return Ok(needs_admin("off"));
        }
        let cfg = match resolver::set_enabled(home, false) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("warning: the setting could not be saved ({e:#}); restoring DNS anyway");
                home.load_config().unwrap_or_default()
            }
        };
        let restored = resolver::release(home, &cfg)?;
        if restored > 0 {
            println!("DNS guard turned off. Your previous DNS is back on {restored} adapter(s).");
        } else {
            println!("DNS guard turned off.");
        }
        Ok(EXIT_OK)
    }

    fn state_line(r: &Report) -> String {
        match (r.enabled, r.active, r.running) {
            (false, true, _) => "off, but DNS still points at it (run `dwarpal dns guard off`)".into(),
            (false, _, _) => "off".into(),
            (true, true, true) => "on: every app looks up websites through 127.0.0.1".into(),
            (true, false, true) if r.port != 53 => format!("on, test mode on port {}", r.port),
            (true, false, true) => "on, about to switch DNS over".into(),
            (true, true, false) => "on, but not answering right now: Windows uses the backup DNS".into(),
            (true, false, false) => "on, waiting for protection to start".into(),
        }
    }

    fn status(home: &Home, json: bool) -> Result<i32> {
        let r = resolver::report(home);
        if json {
            println!("{}", serde_json::to_string_pretty(&r)?);
            return Ok(EXIT_OK);
        }
        println!("DNS guard : {}", state_line(&r));
        println!("Upstream  : {} ({})", r.upstream, r.transport);
        println!("Blocked   : sites on the Web Shield list and fake look-alike sites get {}", r.block_mode.label());
        if !r.adapters.is_empty() {
            println!("Adapters  : {}", r.adapters.join(", "));
        }
        if let Some(since) = &r.since {
            println!("Since     : {since}");
        }
        if r.running {
            println!(
                "Today     : {} lookups, {} blocked, {} answered from cache",
                r.stats.queries_today, r.stats.blocked_today, r.stats.cached_today
            );
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), r.port);
            let ok = resolver::probe(addr, Duration::from_millis(800));
            println!("Health    : {}", if ok { "answering" } else { "not answering from here" });
        }
        if let Some(when) = &r.failed {
            println!("Problem   : {when}: {}", r.error.as_deref().unwrap_or("unknown"));
        }
        Ok(EXIT_OK)
    }

    fn stats(home: &Home, json: bool) -> Result<i32> {
        let s = Stats::load(home);
        if json {
            println!("{}", serde_json::to_string_pretty(&s)?);
            return Ok(EXIT_OK);
        }
        if s.day.is_empty() {
            println!("No statistics yet: the DNS guard has not run.");
            return Ok(EXIT_OK);
        }
        println!("Day          : {}", s.day);
        println!("Lookups      : {} today, {} in total", s.queries_today, s.queries_total);
        println!("Blocked      : {} today, {} in total", s.blocked_today, s.blocked_total);
        println!("From cache   : {} today (about {:.0} µs each)", s.cached_today, s.cached_us_avg);
        println!("Failed       : {} today", s.failed_today);
        if s.upstream_ms_avg > 0.0 {
            println!(
                "Upstream     : {} over {}, about {:.0} ms per new lookup",
                s.upstream, s.transport, s.upstream_ms_avg
            );
        }
        if !s.updated.is_empty() {
            println!("Updated      : {}", s.updated);
        }
        if !s.top_today.is_empty() {
            println!();
            println!("Most blocked today:");
            for t in s.top_today.iter().take(10) {
                println!("  {:>6}  {}", t.count, t.domain);
            }
        }
        Ok(EXIT_OK)
    }

    fn test(home: &Home, domain: &str, json: bool) -> Result<i32> {
        let (name, d) = resolver::test_domain(home, domain)?;
        let mode = home.load_config().map(|c| c.dns_guard.block_mode).unwrap_or_default();
        if json {
            let v = serde_json::json!({ "domain": name, "blocked": d.blocked, "kind": d.kind, "reason": d.reason });
            println!("{}", serde_json::to_string_pretty(&v)?);
        } else if d.blocked {
            println!("{name}: BLOCKED - {}", d.reason);
            println!("Apps that look it up would get {}.", mode.label());
        } else {
            println!("{name}: allowed - {}", d.reason);
        }
        Ok(if d.blocked { EXIT_THREATS } else { EXIT_OK })
    }
}
