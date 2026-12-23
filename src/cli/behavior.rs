use super::commands::EXIT_NEEDS_ADMIN;
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::behavior::{self, rules::Rule};

#[derive(Debug, Subcommand)]
pub enum BehaviorCmd {
    #[command(about = "Show whether the behaviour monitor is running, what it watches and what it did recently")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(about = "List the behaviour rules with their severity and action")]
    Rules {
        #[arg(long, help = "Print the full rules as JSON")]
        json: bool,
    },
    #[command(about = "Check a command line against the rules without running it, to look for false positives")]
    Test {
        #[arg(help = "The command line to check, in quotes")]
        command: String,
        #[arg(long, value_name = "NAME", help = "Program that starts it, for example winword.exe or a full path")]
        parent: Option<String>,
        #[arg(long, value_name = "NAME", help = "Program that started the parent")]
        grandparent: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "Full path of the program (guessed from the command line if left out)"
        )]
        image: Option<String>,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Stop a rule from acting on a program (use * for every rule)")]
    Allow {
        #[arg(help = "Rule ID, as shown by `dwarpal behavior rules`, or launch.guard")]
        rule: String,
        #[arg(help = "Program name such as powershell.exe, or its full path")]
        image: String,
    },
    #[command(about = "Show what the behaviour monitor did")]
    Log {
        #[arg(long, default_value_t = 20, help = "How many entries to show")]
        limit: usize,
        #[arg(long, help = "Print the entries as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: BehaviorCmd) -> Result<i32> {
    match cmd {
        BehaviorCmd::Status { json } => status(home, json),
        BehaviorCmd::Rules { json } => rules(home, json),
        BehaviorCmd::Test { command, parent, grandparent, image, json } => {
            test(home, &command, parent.as_deref(), grandparent.as_deref(), image.as_deref(), json)
        }
        BehaviorCmd::Allow { rule, image } => allow(home, &rule, &image),
        BehaviorCmd::Log { limit, json } => log(home, limit, json),
    }
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let s = behavior::status(home, &cfg);
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(0);
    }
    let state = if s.active {
        "active"
    } else if s.enabled {
        "not active"
    } else {
        "off"
    };
    println!("Behaviour monitor: {state} ({})", s.message);
    if !s.source.is_empty() {
        let source = match s.source.as_str() {
            "etw" => "ETW process events",
            "snapshot" => "process snapshots every 500 ms",
            other => other,
        };
        println!("  Watching with:     {source}");
    }
    println!("  Rules:             {}", s.rules);
    println!("  Stop programs:     {}", if s.kill { "on" } else { "off (warn only)" });
    println!(
        "  Launch guard:      {}{}",
        on_off(s.launch_guard),
        if s.launch_guard && !s.places.is_empty() { format!(" ({})", s.places.join(", ")) } else { String::new() }
    );
    if let Some(rt) = &s.runtime {
        println!(
            "  Since {}: {} new processes, {} matched, {} stopped, {} quarantined, {} checked on launch",
            if rt.started.is_empty() { "start" } else { &rt.started },
            rt.events,
            rt.matched,
            rt.stopped,
            rt.quarantined,
            rt.checked
        );
        if rt.dropped > 0 {
            println!("  Events dropped under load: {}", rt.dropped);
        }
    }
    if !s.allow.is_empty() {
        println!("\nAllowed:");
        for a in &s.allow {
            println!("  {}  {}", a.rule, a.image);
        }
    }
    if s.recent.is_empty() {
        println!("\nNo behaviour events.");
    } else {
        println!("\nRecent:");
        for e in s.recent.iter().take(10) {
            println!("  {}  [{}]  {}  {} ({})", e.time, e.action, e.rule, short_name(&e.image), e.pid);
        }
    }
    Ok(0)
}

fn short_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn rules(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let engine = behavior::engine_for(home, &cfg);
    let list: Vec<&Rule> = engine.rules().collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(0);
    }
    for r in &list {
        let escalate = match (r.risky_severity, r.risky_action) {
            (None, None) => String::new(),
            (sev, act) => format!(
                "  (from a document, browser, script or unsigned program: {} {})",
                sev.unwrap_or(r.severity).label(),
                act.unwrap_or(r.action).label()
            ),
        };
        println!("{:<28} {:<8} {:<16} {}{escalate}", r.id, r.severity.label(), r.action.label(), r.title);
    }
    if !cfg.behavior.disabled_rules.is_empty() {
        println!("\nTurned off: {}", cfg.behavior.disabled_rules.join(", "));
    }
    println!(
        "\n{} rules. Info rules are only logged. The launch guard (launch.guard) also checks new unsigned programs.",
        list.len()
    );
    Ok(0)
}

fn test(
    home: &Home,
    command: &str,
    parent: Option<&str>,
    grandparent: Option<&str>,
    image: Option<&str>,
    json: bool,
) -> Result<i32> {
    let cfg = home.load_config()?;
    let r = behavior::test_command(home, &cfg, command, parent, image, grandparent);
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(0);
    }
    println!("Program:  {}", if r.image.is_empty() { &r.process } else { &r.image });
    if !r.parent.is_empty() {
        println!("Parent:   {}", r.parent);
    }
    if !r.grandparent.is_empty() {
        println!("Above it: {}", r.grandparent);
    }
    if let Some(text) = &r.decoded {
        println!("Decoded:  {text}");
    }
    if !r.hits.is_empty() {
        println!("\nMatches:");
        for h in &r.hits {
            let why = if h.risky_parent { " (raised: started by a risky parent)" } else { "" };
            println!("  {}  [{} {}]{why}", h.id, h.severity.label(), h.action.label());
            println!("    {}", h.title);
            println!("    {}", h.explain);
        }
    }
    println!("\n{}", r.outcome);
    Ok(0)
}

fn allow(home: &Home, rule: &str, image: &str) -> Result<i32> {
    match behavior::allow(home, rule, image) {
        Ok(true) => {
            println!("Allowed: rule {rule} will leave {image} alone.");
            Ok(0)
        }
        Ok(false) => {
            println!("{image} was already allowed for {rule}.");
            Ok(0)
        }
        Err(e) if dwarpal::config::needs_admin(&e) || dwarpal::config::permission_denied(&e) => {
            eprintln!("error: {e:#}");
            Ok(EXIT_NEEDS_ADMIN)
        }
        Err(e) => Err(e),
    }
}

fn log(home: &Home, limit: usize, json: bool) -> Result<i32> {
    let entries = behavior::recent_log(home, limit.max(1));
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(0);
    }
    if entries.is_empty() {
        println!("The behaviour monitor hasn't done anything yet.");
        return Ok(0);
    }
    for e in &entries {
        println!("{}  [{}] {}  {}", e.time, e.severity, e.action, e.title);
        println!("    {} (pid {})  rule {}", e.image, e.pid, e.rule);
        if !e.chain.is_empty() {
            println!("    {}", e.chain);
        }
    }
    Ok(0)
}
