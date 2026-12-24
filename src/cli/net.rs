use anyhow::{bail, Result};
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::netwatch::{self, AppRow};

#[derive(Debug, Subcommand)]
pub enum NetCmd {
    #[command(about = "Show which programs are using the internet right now")]
    List {
        #[arg(long, help = "Print the list as JSON")]
        json: bool,
    },
    #[command(about = "Stop a program from using the internet (requires administrator)")]
    Block {
        #[arg(help = "Full path of the program")]
        path: String,
    },
    #[command(about = "Let a blocked program use the internet again (requires administrator)")]
    Unblock {
        #[arg(required_unless_present = "all", help = "Full path or file name of the program")]
        app: Option<String>,
        #[arg(long, conflicts_with = "app", help = "Unblock every program")]
        all: bool,
    },
    #[command(about = "Never warn about a program going online")]
    Allow {
        #[arg(help = "Full path of the program")]
        path: String,
    },
    #[command(about = "Stop trusting a program you allowed")]
    Forget {
        #[arg(help = "Full path or file name of the program")]
        app: String,
    },
    #[command(about = "Show whether the watch is on and which programs are blocked or allowed")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: NetCmd) -> Result<i32> {
    match cmd {
        NetCmd::List { json } => list(home, json),
        NetCmd::Block { path } => {
            println!("Blocked: {} can't use the internet.", netwatch::block(home, &path)?);
            Ok(0)
        }
        NetCmd::Unblock { app, all } => unblock(home, app.as_deref().filter(|_| !all)),
        NetCmd::Allow { path } => {
            println!("Dwarpal won't warn about {} going online.", netwatch::allow(home, &path)?);
            Ok(0)
        }
        NetCmd::Forget { app } => {
            println!(
                "{app} {}",
                if netwatch::forget(home, &app)? { "is no longer allowed." } else { "was not allowed." }
            );
            Ok(0)
        }
        NetCmd::Status { json } => status(home, json),
    }
}

fn unblock(home: &Home, app: Option<&str>) -> Result<i32> {
    let gone = netwatch::unblock(home, app)?;
    if gone.is_empty() {
        match app {
            Some(a) => bail!("{a} is not blocked"),
            None => println!("No program is blocked."),
        }
    }
    for p in &gone {
        println!("Unblocked: {p}");
    }
    Ok(0)
}

fn print_row(r: &AppRow) {
    let mut tags = vec![r.signer.clone()];
    if r.blocked {
        tags.push("BLOCKED".into());
    }
    if r.warned && !r.allowed {
        tags.push("new and unknown".into());
    }
    if r.udp > 0 {
        tags.push(format!("{} UDP (Windows doesn't record where to)", r.udp));
    }
    println!("{:<30} {} connection(s), {}", r.name, r.connections, tags.join(", "));
    println!("    {}", r.path);
    if !r.first_seen.is_empty() {
        println!("    first seen online {}", r.first_seen);
    }
    for x in &r.remotes {
        println!("    -> {} port {} ({}) x{}", x.address, x.port, x.what, x.count);
    }
    if r.more > 0 {
        println!("    -> and {} more address(es)", r.more);
    }
}

fn list(home: &Home, json: bool) -> Result<i32> {
    let r = netwatch::report(home)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(0);
    }
    if r.apps.is_empty() {
        println!("No program is using the internet right now.");
    }
    r.apps.iter().for_each(print_row);
    if r.games_skipped > 0 {
        println!("{} game or excluded program(s) are not shown; Dwarpal leaves them alone.", r.games_skipped);
    }
    Ok(0)
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let r = netwatch::report(home)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(0);
    }
    println!("Internet use watch : {}", if r.enabled { "on" } else { "off" });
    println!("Windows Firewall   : {}", if r.firewall_on { "on" } else { "OFF, so blocks may have no effect" });
    println!("Programs online    : {}", r.apps.len());
    println!("Blocked            : {}", r.blocked.len());
    for b in &r.blocked {
        println!("  {}", b.path);
    }
    println!("Allowed            : {}", r.allowed.len());
    for a in &r.allowed {
        println!("  {a}");
    }
    Ok(0)
}
