use super::{Level, Row};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const ORDER: [Level; 4] = [Level::Stopped, Level::Warned, Level::Logged, Level::Quiet];

fn count(rows: &[&Row], level: Level) -> usize {
    rows.iter().filter(|r| r.level == level).count()
}

fn header(out: &mut String, first: &str) {
    out.push_str(&format!("| {first} | cases | stopped | warned only | logged only | missed |\n"));
    out.push_str("|---|---|---|---|---|---|\n");
}

fn line(out: &mut String, name: &str, rows: &[&Row]) {
    let cells: Vec<String> = ORDER.iter().map(|l| count(rows, *l).to_string()).collect();
    out.push_str(&format!("| {name} | {} | {} |\n", rows.len(), cells.join(" | ")));
}

fn table(out: &mut String, first: &str, rows: &[&Row], by: fn(&Row) -> &'static str) {
    let mut groups: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for r in rows {
        groups.entry(by(r)).or_default().push(r);
    }
    header(out, first);
    for (name, list) in &groups {
        line(out, name, list);
    }
    line(out, "**all**", rows);
    out.push('\n');
}

fn normal_table(out: &mut String, rows: &[&Row]) {
    let mut groups: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for r in rows {
        groups.entry(r.group).or_default().push(r);
    }
    out.push_str("| area | cases | fine | warned | wrongly stopped |\n|---|---|---|---|---|\n");
    for (name, list) in groups.iter().map(|(n, l)| (*n, l.as_slice())).chain([("**all**", rows)]) {
        let (warned, stopped) = (count(list, Level::Warned), count(list, Level::Stopped));
        let fine = list.len() - warned - stopped;
        out.push_str(&format!("| {name} | {} | {fine} | {warned} | {stopped} |\n", list.len()));
    }
    out.push('\n');
}

fn names(out: &mut String, title: &str, rows: &[&Row]) {
    out.push_str(&format!("### {title}\n\n"));
    for r in rows {
        out.push_str(&format!("- `{}` ({}): {}\n", r.key, r.group, r.level.word(r.attack)));
    }
    out.push('\n');
}

pub fn markdown(rows: &[Row], show_held_out: bool) -> String {
    let tuned: Vec<&Row> = rows.iter().filter(|r| r.attack && !r.held_out).collect();
    let held: Vec<&Row> = rows.iter().filter(|r| r.held_out).collect();
    let normal: Vec<&Row> = rows.iter().filter(|r| !r.attack).collect();
    let mut out = String::from("# Detection lab\n\n");
    out.push_str("A simulation written by the people who write Dwarpal. It is not a lab score.\n\n");
    out.push_str("## Attack cases used for tuning\n\n");
    table(&mut out, "technique", &tuned, |r| r.group);
    table(&mut out, "part of Dwarpal", &tuned, |r| r.engine);
    out.push_str("## Attack cases held out\n\n");
    if show_held_out {
        table(&mut out, "technique", &held, |r| r.group);
    } else {
        header(&mut out, "technique");
        line(&mut out, "**all**", &held);
        out.push('\n');
    }
    out.push_str("## Normal cases\n\n");
    normal_table(&mut out, &normal);
    let gaps: Vec<&Row> = tuned.iter().copied().filter(|r| r.level < Level::Warned).collect();
    names(&mut out, "Attacks missed or only logged (tuning set)", &gaps);
    let loud: Vec<&Row> = normal.iter().copied().filter(|r| r.level > Level::Logged).collect();
    names(&mut out, "Normal activity that was flagged", &loud);
    out
}

pub fn json(rows: &[Row], show_held_out: bool) -> String {
    let totals = |pick: &dyn Fn(&Row) -> bool| -> Value {
        let list: Vec<&Row> = rows.iter().filter(|r| pick(r)).collect();
        json!({
            "cases": list.len(),
            "stopped": count(&list, Level::Stopped),
            "warned": count(&list, Level::Warned),
            "logged": count(&list, Level::Logged),
            "quiet": count(&list, Level::Quiet),
        })
    };
    let cases: Vec<Value> = rows
        .iter()
        .filter(|r| show_held_out || !r.held_out)
        .map(|r| {
            json!({
                "id": r.key,
                "group": r.group,
                "engine": r.engine,
                "attack": r.attack,
                "held_out": r.held_out,
                "result": r.level.word(r.attack),
            })
        })
        .collect();
    let all = json!({
        "tuning": totals(&|r| r.attack && !r.held_out),
        "held_out": totals(&|r| r.held_out),
        "normal": totals(&|r| !r.attack),
        "cases": cases,
    });
    serde_json::to_string_pretty(&all).unwrap()
}
