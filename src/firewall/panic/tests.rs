use super::*;

const NOW: u64 = 1_800_000_000;

#[derive(Default)]
struct Fake {
    rules: HashMap<String, bool>,
    off: Vec<String>,
    armed: Option<u64>,
    refusal: Option<String>,
    fail_arm: bool,
    fail_add: Option<usize>,
    fail_delete: bool,
    adds: usize,
    calls: Vec<String>,
    state_at_first_change: Option<Loaded>,
    home: Option<Home>,
}

impl Fake {
    fn new(home: &Home) -> Self {
        Self { home: Some(home.clone()), ..Self::default() }
    }

    fn note(&mut self, what: String) {
        if self.state_at_first_change.is_none() {
            self.state_at_first_change = self.home.as_ref().map(read);
        }
        self.calls.push(what);
    }
}

impl Backend for Fake {
    fn refusal(&mut self) -> Option<String> {
        self.refusal.clone()
    }
    fn profiles_off(&mut self) -> Vec<String> {
        self.off.clone()
    }
    fn set_profile(&mut self, profile: &str, on: bool) -> Result<()> {
        self.note(format!("{profile} {on}"));
        self.off.retain(|p| p != profile);
        if !on {
            self.off.push(profile.to_string());
        }
        Ok(())
    }
    fn rules(&mut self) -> HashMap<String, bool> {
        self.rules.clone()
    }
    fn add(&mut self, rule: &RuleSpec) -> Result<()> {
        self.note(format!("add {}", rule.name));
        self.adds += 1;
        if self.fail_add == Some(self.adds) {
            bail!("the firewall service stopped");
        }
        self.rules.insert(rule.name.clone(), true);
        Ok(())
    }
    fn delete(&mut self, name: &str) {
        self.calls.push(format!("delete {name}"));
        if !self.fail_delete {
            self.rules.remove(name);
        }
    }
    fn arm(&mut self, at: u64) -> Result<()> {
        self.calls.push("arm".into());
        if self.fail_arm {
            bail!("the task scheduler is off");
        }
        self.armed = Some(at);
        Ok(())
    }
    fn disarm(&mut self) -> Result<()> {
        self.armed = None;
        Ok(())
    }
}

fn home() -> (tempfile::TempDir, Home) {
    let d = tempfile::tempdir().unwrap();
    let h = Home::resolve(Some(d.path().join("home"))).unwrap();
    (d, h)
}

fn on(home: &Home, fw: &mut Fake) -> PanicState {
    let (state, fresh) = turn_on(home, fw, 60, NOW, false).unwrap();
    assert!(fresh);
    state
}

fn assert_online(home: &Home, fw: &Fake) {
    assert!(fw.rules.is_empty(), "{:?}", fw.rules);
    assert!(fw.armed.is_none());
    assert_eq!(read(home), Loaded::None);
}

#[test]
fn rules_block_everything_except_loopback() {
    let r = rules();
    assert_eq!(r.len(), 4);
    for x in &r {
        assert!(owns(&x.name) && !x.name.contains(' '));
        assert_eq!(x.action, Action::Block);
        assert!(x.program.is_none() && x.protocol.is_none() && x.ports.is_none());
        let args = x.netsh_add();
        assert!(args.iter().any(|a| a.starts_with("remoteip=")));
        assert!(!args.iter().any(|a| a.contains("127.0.0.1") || a.contains("=any,")));
    }
    let v4 = |s: &str| s.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap();
    let ranges: Vec<(u32, u32)> =
        V4.split(',').map(|x| x.split_once('-').map(|(a, b)| (v4(a), v4(b))).unwrap()).collect();
    let hit = |ip: &str| ranges.iter().any(|(a, b)| (*a..=*b).contains(&v4(ip)));
    assert!(!hit("127.0.0.1") && !hit("127.255.255.255"));
    assert!(hit("1.1.1.1") && hit("126.1.2.3") && hit("128.0.0.1") && hit("192.168.1.1") && hit("10.0.0.1"));
    let (a, b) = V6.split_once('-').unwrap();
    let v6 = |s: &str| s.parse::<std::net::Ipv6Addr>().map(u128::from).unwrap();
    assert!(v6("::1") < v6(a));
    assert!(v6("2606:4700::1111") < v6(b) && v6("fe80::1") < v6(b));
}

#[test]
fn state_and_timer_come_before_any_firewall_change() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    fw.off = vec!["publicprofile".into()];
    let s = on(&h, &mut fw);
    assert_eq!(fw.calls[0], "arm");
    assert_eq!(fw.armed, Some(NOW + 3600 + GRACE_SECS));
    let Some(Loaded::State(first)) = fw.state_at_first_change.clone() else { panic!("no state was saved first") };
    assert_eq!(first.phase, Phase::Applying);
    assert_eq!(first.until, s.until);
    assert_eq!(read(&h), Loaded::State(s.clone()));
    assert_eq!(s.phase, Phase::Active);
    assert_eq!(fw.rules.len(), 4);
    assert!(fw.off.is_empty());
}

#[test]
fn turning_it_off_puts_the_profiles_back_exactly() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    fw.off = vec!["privateprofile".into()];
    on(&h, &mut fw);
    assert!(restore(&h, &mut fw).unwrap());
    assert_eq!(fw.off, vec!["privateprofile".to_string()]);
    assert_online(&h, &fw);
    assert!(!restore(&h, &mut fw).unwrap());
    assert_eq!(fw.off, vec!["privateprofile".to_string()]);
}

#[test]
fn a_managed_firewall_is_left_on() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    fw.off = vec!["privateprofile".into()];
    let (s, _) = turn_on(&h, &mut fw, 60, NOW, true).unwrap();
    assert!(s.profiles_off.is_empty());
    restore(&h, &mut fw).unwrap();
    assert!(fw.off.is_empty());
}

#[test]
fn a_failure_halfway_puts_everything_back() {
    for n in 1..=4 {
        let (_d, h) = home();
        let mut fw = Fake::new(&h);
        fw.off = vec!["domainprofile".into()];
        fw.fail_add = Some(n);
        let e = turn_on(&h, &mut fw, 60, NOW, false).unwrap_err();
        assert!(format!("{e:#}").contains("the firewall service stopped"));
        assert_eq!(fw.off, vec!["domainprofile".to_string()]);
        assert_online(&h, &fw);
    }
}

#[test]
fn without_a_timer_or_with_a_policy_nothing_is_changed() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    fw.fail_arm = true;
    assert!(turn_on(&h, &mut fw, 60, NOW, false).is_err());
    assert_eq!(fw.adds, 0);
    assert_online(&h, &fw);
    let mut fw = Fake::new(&h);
    fw.refusal = Some("policy".into());
    assert!(turn_on(&h, &mut fw, 60, NOW, false).is_err());
    assert!(fw.calls.is_empty());
    assert_online(&h, &fw);
}

#[test]
fn a_failed_restore_keeps_the_state_and_is_retried() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    let s = on(&h, &mut fw);
    fw.fail_delete = true;
    assert!(restore(&h, &mut fw).is_err());
    let Loaded::State(kept) = read(&h) else { panic!("the state is gone") };
    assert_eq!(kept.phase, Phase::Restoring);
    assert!(fw.armed.is_some());
    fw.fail_delete = false;
    assert!(Keeper::default().tend_with(&h, &mut fw, s.started + 5).is_some());
    assert_online(&h, &fw);
}

#[test]
fn the_time_limit_and_a_moved_clock_bring_it_back() {
    for later in [NOW + 3600, NOW + 999_999, NOW - 86_400, 0] {
        let (_d, h) = home();
        let mut fw = Fake::new(&h);
        on(&h, &mut fw);
        let mut keeper = Keeper::default();
        assert!(keeper.tend_with(&h, &mut fw, NOW + 60).is_none());
        assert_eq!(fw.rules.len(), 4);
        assert!(keeper.tend_with(&h, &mut fw, later).is_some(), "{later}");
        assert_online(&h, &fw);
    }
}

#[test]
fn time_that_really_passed_counts_even_if_the_clock_stands_still() {
    let s = PanicState { phase: Phase::Active, started: NOW, until: NOW + 600, profiles_off: vec![] };
    let loaded = Loaded::State(s.clone());
    assert_eq!(decide(&loaded, NOW, Duration::from_secs(599)), Step::Mend);
    assert!(matches!(decide(&loaded, NOW, Duration::from_secs(600)), Step::Restore(_)));
    let huge = Loaded::State(PanicState { until: u64::MAX, ..s.clone() });
    assert!(matches!(decide(&huge, NOW, Duration::ZERO), Step::Restore(_)));
    let applying = Loaded::State(PanicState { phase: Phase::Applying, ..s });
    assert_eq!(decide(&applying, NOW + 5, Duration::ZERO), Step::Wait);
    assert!(matches!(decide(&applying, NOW + 500, Duration::ZERO), Step::Restore(_)));
    assert!(matches!(decide(&applying, NOW, Duration::from_secs(500)), Step::Restore(_)));
}

#[test]
fn a_damaged_state_or_leftover_rules_never_keep_the_pc_offline() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    on(&h, &mut fw);
    std::fs::write(state_path(&h), b"{ broken").unwrap();
    assert_eq!(read(&h), Loaded::Broken);
    assert!(!is_active(&h));
    assert!(Keeper::default().tend_with(&h, &mut fw, NOW + 1).is_some());
    assert_online(&h, &fw);

    on(&h, &mut fw);
    std::fs::remove_file(state_path(&h)).unwrap();
    fw.rules.insert(format!("{PREFIX}Older"), true);
    assert!(Keeper::default().tend_with(&h, &mut fw, NOW + 1).is_some());
    assert_online(&h, &fw);
}

#[test]
fn removed_block_rules_are_put_back_and_reported_once() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    on(&h, &mut fw);
    let mut keeper = Keeper::default();
    fw.rules.remove("Dwarpal-Panic-Out-IPv4");
    fw.rules.insert("Dwarpal-Panic-In-IPv4".into(), false);
    assert!(keeper.tend_with(&h, &mut fw, NOW + 10).is_some());
    assert!(fw.rules.len() == 4 && fw.rules.values().all(|v| *v));
    fw.rules.clear();
    keeper.checked = None;
    assert!(keeper.tend_with(&h, &mut fw, NOW + 20).is_none());
    assert_eq!(fw.rules.len(), 4);
}

#[test]
fn pressing_twice_changes_nothing() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    let s = on(&h, &mut fw);
    let adds = fw.adds;
    let (again, fresh) = turn_on(&h, &mut fw, 600, NOW + 30, false).unwrap();
    assert!(!fresh);
    assert_eq!(again, s);
    assert_eq!(fw.adds, adds);
}

#[test]
fn an_old_run_is_cleaned_up_before_a_new_one() {
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    fw.off = vec!["publicprofile".into()];
    on(&h, &mut fw);
    let (s, fresh) = turn_on(&h, &mut fw, 60, NOW + 10_000, false).unwrap();
    assert!(fresh);
    assert_eq!(s.profiles_off, vec!["publicprofile".to_string()]);
    assert_eq!(s.started, NOW + 10_000);
}

#[test]
fn the_limit_is_clamped() {
    assert_eq!(clamp_minutes(0), MIN_MINUTES);
    assert_eq!(clamp_minutes(u64::MAX), MAX_MINUTES);
    assert_eq!(PanicConfig::default().minutes, 60);
    let (_d, h) = home();
    let mut fw = Fake::new(&h);
    let (s, _) = turn_on(&h, &mut fw, u64::MAX, NOW, false).unwrap();
    assert_eq!(s.until, NOW + MAX_MINUTES * 60);
}

#[test]
fn the_restore_task_only_deletes_the_panic_rules() {
    let xml = task_xml(NOW, r"C:\Windows\System32");
    assert!(xml.contains("<StartBoundary>2027-01-15T08:00:00Z</StartBoundary>"), "{xml}");
    assert!(xml.contains("<StartWhenAvailable>true</StartWhenAvailable>"));
    assert_eq!(xml.matches("<Exec>").count(), 4);
    assert_eq!(xml.matches("<Command>C:\\Windows\\System32\\netsh.exe</Command>").count(), 4);
    for r in rules() {
        assert!(xml.contains(&format!("delete rule name={}</Arguments>", r.name)));
    }
    let actions = crate::protection::persistence::sources::task_actions(&xml);
    let sys = r"C:\WINDOWS\system32";
    assert!(actions.iter().all(|a| own_task(&format!("\\{TASK}#1"), a, sys)), "{actions:?}");
    assert!(!own_task(r"\Other", &actions[0], sys));
    assert!(!own_task(TASK, r"C:\bad\netsh.exe advfirewall firewall delete rule name=Dwarpal-Panic-In-IPv4", sys));
    assert!(!own_task(TASK, &format!("{} & calc", actions[0]), sys));
}

#[test]
fn status_never_claims_more_than_the_rules_show() {
    let s = PanicState { phase: Phase::Active, started: NOW, until: NOW + 3600, profiles_off: vec![] };
    let loaded = Loaded::State(s);
    let ok = describe(&loaded, 4, 60, NOW + 600);
    assert!(ok.active && ok.problem.is_none());
    assert_eq!(ok.left_secs, 3000);
    let part = describe(&loaded, 2, 60, NOW + 600);
    assert!(part.active && part.problem.is_some());
    let gone = describe(&loaded, 0, 60, NOW + 600);
    assert!(!gone.active && gone.problem.is_some());
    let late = describe(&loaded, 4, 60, NOW + 9000);
    assert!(late.active && late.problem.is_some());
    assert!(!describe(&Loaded::None, 0, 60, NOW).active);
    assert!(describe(&Loaded::None, 1, 60, NOW).problem.is_some());
}
