use super::*;

fn report(text: &str) -> LinkReport {
    check_text(&LinkCheckConfig::default(), text, None)
}

fn one(text: &str) -> LinkResult {
    let r = report(text);
    assert_eq!(r.links.len(), 1, "expected one link in {text}: {:?}", r.links);
    r.links.into_iter().next().unwrap()
}

fn verdict(text: &str) -> Verdict {
    one(text).verdict
}

fn says(r: &LinkResult, needle: &str) -> bool {
    r.reasons.iter().any(|x| x.text.contains(needle))
}

#[test]
fn indian_scam_links_are_dangerous() {
    for link in [
        "sbi-kyc-update.in",
        "https://onlinesbi.co.in.kyc-verify.xyz/login",
        "hdfcbank-reward.top",
        "paytm-refund.online",
        "incometax-refund.site",
        "https://epfo-claim.web.app/",
        "parivahan-echallan.click",
        "indiapost-parcel.info",
        "https://hdfcbank.secure-login.top/netbanking",
        "http://sbi-rewards.in/SBI_Rewards.apk",
        "https://files-cdn.top/sbi-rewards.apk",
        "https://www.onlinesbi.sbi@kyc-check.xyz/a",
        "https://phonepe-cashback.shop/claim",
        "https://icicibank-ekyc.in/update",
        "axisbank-kyc-update.com",
        "https://uidai-aadhaar-update.online",
        "https://pm-kisan-yojana.site/apply",
        "https://bescom-bill-update.xyz",
        "https://mahadiscom-bijli-bill.in/pay",
        "https://irctc-refund.co/claim",
        "https://flipkart-lucky-winner.club",
        "https://amazon-gift-reward.top",
        "https://whatsapp-verify.online",
        "https://hdfc-bank.com/login",
        "https://sbi.in.net/",
        "https://sbi.co/",
        "https://icicibamk.com",
        "https://paytrn.com/kyc",
        "https://kotak-netbanking-update.web.app",
        "https://sites.google.com/view/sbi-yono-kyc",
    ] {
        let r = one(link);
        assert_eq!(r.verdict, Verdict::Dangerous, "{link}: {:?}", r.reasons);
    }
}

#[test]
fn look_alike_points_at_the_real_site() {
    let r = one("sbi-kyc-update.in");
    assert_eq!(r.imitates, Some(Site { brand: "SBI".into(), domain: "sbi.co.in".into() }));
    assert!(says(&r, "Uses the name SBI"));
    assert!(says(&r, "kyc, update"));
    let r = one("https://onlinesbi.co.in.kyc-verify.xyz/login");
    assert_eq!(r.domain, "kyc-verify.xyz");
    assert!(says(&r, "Starts with onlinesbi.co.in to look like SBI"));
    let r = one("https://hdfcbank.secure-login.top/x");
    assert!(says(&r, "Puts HDFC Bank in front of a different site"));
    assert_eq!(r.imitates.unwrap().domain, "hdfcbank.com");
    let r = one("https://icicibamk.com");
    assert_eq!(r.imitates.unwrap().domain, "icicibank.com");
    let r = one("https://hdfc-bank.com");
    assert!(says(&r, "with a dash"));
}

#[test]
fn punycode_homoglyph_of_icici_is_caught() {
    let fake = format!("https://{}.com/login", punycode::to_ascii("іcicibank"));
    assert!(fake.contains("xn--"));
    let r = one(&fake);
    assert_eq!(r.verdict, Verdict::Dangerous, "{:?}", r.reasons);
    assert_eq!(r.host, "іcicibank.com");
    assert_eq!(r.imitates.as_ref().unwrap().brand, "ICICI Bank");
    assert!(says(&r, "Mixes letters from different alphabets"));
    assert!(says(&r, "plain form is xn--"));
    let r = one("http://xn--80ak6aa92e.com");
    assert_eq!(r.verdict, Verdict::Dangerous, "{:?}", r.reasons);
    assert_eq!(r.imitates.unwrap().brand, "Apple");
}

#[test]
fn shortened_and_odd_links_are_suspicious() {
    let r = one("bit.ly/xyz");
    assert_eq!(r.verdict, Verdict::Suspicious);
    assert!(says(&r, "the real destination is hidden"));
    for link in [
        "https://tinyurl.com/abc",
        "cutt.ly/x1",
        "https://rb.gy/abc",
        "shorturl.at/abcde",
        "https://t.me/earn_daily_tasks",
    ] {
        assert_eq!(verdict(link), Verdict::Suspicious, "{link}");
    }
    let r = one("http://192.168.1.5/login");
    assert!(r.verdict >= Verdict::Suspicious);
    assert!(says(&r, "IP address"));
    assert!(says(&r, "unencrypted (http)"));
    let r = one("https://wa.me/919876543210");
    assert_eq!(r.verdict, Verdict::Suspicious);
    assert!(says(&r, "+919876543210"));
    assert_eq!(verdict("https://example.com:8443/"), Verdict::Suspicious);
    assert_eq!(verdict("https://a.b.c.d.example.com/"), Verdict::Suspicious);
    assert_eq!(verdict("https://cheap-deals.xyz"), Verdict::Suspicious);
    assert_eq!(verdict("https://downloads.example.com/setup.exe"), Verdict::Suspicious);
    assert_eq!(verdict("https://example.com/invoice.scr"), Verdict::Dangerous);
}

#[test]
fn official_sites_look_safe() {
    for (link, brand) in [
        ("onlinesbi.sbi", "SBI"),
        ("https://retail.onlinesbi.sbi/retail/login.htm", "SBI"),
        ("https://sbi.co.in", "SBI"),
        ("www.hdfcbank.com/personal", "HDFC Bank"),
        ("https://netbanking.hdfcbank.com/netbanking/", "HDFC Bank"),
        ("https://incometax.gov.in/iec/foportal/", "Income Tax e-filing"),
        ("paytm.com", "Paytm"),
        ("https://www.irctc.co.in/nget/train-search", "IRCTC"),
        ("https://echallan.parivahan.gov.in/index/accused-challan", "Parivahan / e-Challan"),
        ("https://myaadhaar.uidai.gov.in/", "UIDAI (Aadhaar)"),
        ("https://www.amazon.in/dp/B0C", "Amazon"),
        ("https://amzn.to/3xyz", "Amazon"),
        ("https://login.microsoftonline.com/", "Microsoft"),
        ("https://pay.google.com/", "Google Pay"),
        ("https://accounts.google.com/", "Google"),
    ] {
        let r = one(link);
        assert_eq!(r.verdict, Verdict::Safe, "{link}: {:?}", r.reasons);
        assert_eq!(r.official.as_ref().map(|s| s.brand.as_str()), Some(brand), "{link}");
        assert!(says(&r, "This is the official"));
    }
}

#[test]
fn ordinary_sites_look_safe() {
    for link in [
        "https://github.com",
        "https://www.thehindu.com/business/sbi-kyc-update-deadline-extended/article123.ece",
        "https://indianexpress.com/article/business/banking-and-finance/hdfc-bank-refund-rules/",
        "https://en.wikipedia.org/wiki/State_Bank_of_India",
        "https://www.rbi.org.in/",
        "https://cybercrime.gov.in/",
        "https://www.npci.org.in/what-we-do/upi/product-overview",
        "https://docs.rs/serde",
        "https://pineapple.com",
        "https://kodak.com",
        "https://www.apply.com",
        "https://moneycontrol.com/news/business/markets/paytm-shares/",
        "https://sbi.bank.in/",
        "https://hdfc.bank.in/",
        "https://www.google.co.uk/",
    ] {
        let r = one(link);
        assert_eq!(r.verdict, Verdict::Safe, "{link}: {:?}", r.reasons);
    }
    assert!(says(&one("https://github.com"), "No warning signs found."));
    assert!(says(&one("https://sbi.bank.in/"), "official SBI"));
    assert!(says(&one("https://cybercrime.gov.in/"), "only Indian government bodies"));
}

#[test]
fn official_downloads_still_warn() {
    let r = one("https://www.onlinesbi.sbi/sbijava/YONO.apk");
    assert_eq!(r.verdict, Verdict::Suspicious);
    assert!(r.official.is_some());
    assert!(says(&r, "Downloads a file (.apk)"));
}

#[test]
fn apk_scam_names_the_brand() {
    let r = one("https://cdn-files.example.org/SBI%20Rewards.apk");
    assert_eq!(r.verdict, Verdict::Dangerous);
    assert!(says(&r, "Play Store"));
    assert_eq!(r.imitates.unwrap().brand, "SBI");
}

#[test]
fn hinglish_sms_is_split_into_links() {
    let sms = "Priy grahak, aapka SBI YONO khata aaj raat band ho jayega. Turant PAN update karein: hxxps://sbi-yono-kyc[.]in/verify?id=88 . Bijli bill baaki hai, abhi bharein bit.ly/3xYzAb warna connection kat jayega. Rs.4,999 ka inaam: www.kbc-lottery-winner.top! Dhanyavaad.";
    let r = report(sms);
    let hosts: Vec<&str> = r.links.iter().map(|l| l.host.as_str()).collect();
    assert_eq!(hosts, vec!["sbi-yono-kyc.in", "bit.ly", "kbc-lottery-winner.top"]);
    assert_eq!(r.links[0].verdict, Verdict::Dangerous);
    assert_eq!(r.links[0].link, "https://sbi-yono-kyc.in/verify?id=88");
    assert_eq!(r.links[1].verdict, Verdict::Suspicious);
    assert_eq!(r.links[2].verdict, Verdict::Dangerous);
    assert_eq!(r.verdict, Verdict::Dangerous);
}

#[test]
fn english_bank_sms_with_official_link() {
    let sms = "Dear Customer, Rs.1,500.00 debited from A/c XX1234 on 03-Jan. Not you? Call 18001234 or visit https://www.hdfcbank.com/personal/need-help - HDFC Bank";
    let r = report(sms);
    assert_eq!(r.links.len(), 1);
    assert_eq!(r.verdict, Verdict::Safe);
}

#[test]
fn text_without_links_gives_an_empty_report() {
    let r = report("Your OTP is 482913. Do not share it with anyone.");
    assert!(r.links.is_empty());
    assert_eq!(r.verdict, Verdict::Safe);
    assert!(!r.blocklist.checked);
}

#[test]
fn blocklist_hits_are_dangerous() {
    let (links, _) = extract("https://cdn.evil-example.com/a and https://fine-example.com");
    let bl = Blocklist { sites: 2, blocked: ["evil-example.com".to_string()].into_iter().collect() };
    let r = check_links(&links, false, &LinkCheckConfig::default(), Some(&bl), "x");
    assert_eq!(r.links[0].verdict, Verdict::Dangerous);
    assert!(says(&r.links[0], "Web Shield list"));
    assert_eq!(r.links[1].verdict, Verdict::Safe);
    assert!(r.blocklist.checked);
}

#[test]
fn blocklist_file_is_read_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::with_secure_root(dir.path().to_path_buf(), dir.path().to_path_buf());
    let mut cfg = Config::default();
    let r = check(&home, &cfg, "evil-example.com");
    assert!(r.blocklist.note.contains("Web Shield is off"));
    assert_eq!(r.links[0].verdict, Verdict::Safe);
    cfg.web.enabled = true;
    let r = check(&home, &cfg, "evil-example.com");
    assert!(r.blocklist.note.contains("hasn't been downloaded"));
    std::fs::write(super::super::blocklist_path(&home), "evil-example.com\nother.example.net\n").unwrap();
    let r = check(&home, &cfg, "https://login.evil-example.com/x");
    assert!(r.blocklist.checked);
    assert_eq!(r.blocklist.sites, 2);
    assert_eq!(r.links[0].verdict, Verdict::Dangerous);
}

#[test]
fn config_extends_brands_shorteners_and_trust() {
    let mut cfg = LinkCheckConfig::default();
    cfg.extra_official.insert("Saraswat Bank".into(), vec!["saraswatbank.com".into()]);
    cfg.extra_official.insert("SBI".into(), vec!["sbiyono.example".into()]);
    cfg.extra_shorteners.push("go.example".into());
    cfg.allow.push("https://www.my-kyc-update.xyz/".into());
    let r = check_text(&cfg, "https://saraswatbank-kyc.top/login", None).links.remove(0);
    assert_eq!(r.verdict, Verdict::Dangerous);
    assert_eq!(r.imitates.unwrap().domain, "saraswatbank.com");
    let r = check_text(&cfg, "https://saraswatbank.com/", None).links.remove(0);
    assert_eq!(r.verdict, Verdict::Safe);
    assert_eq!(check_text(&cfg, "https://sbiyono.example/", None).links[0].official.as_ref().unwrap().brand, "SBI");
    assert_eq!(check_text(&cfg, "https://go.example/abc", None).links[0].verdict, Verdict::Suspicious);
    let r = check_text(&cfg, "my-kyc-update.xyz", None).links.remove(0);
    assert_eq!(r.verdict, Verdict::Safe);
    assert!(says(&r, "You marked my-kyc-update.xyz as trusted."));
}

#[test]
fn config_defaults_and_partial_json() {
    let c = LinkCheckConfig::default();
    assert!(c.check_clipboard);
    assert!(c.extra_official.is_empty() && c.extra_shorteners.is_empty() && c.allow.is_empty());
    let parsed: LinkCheckConfig = serde_json::from_str(r#"{"allow": ["example.in"]}"#).unwrap();
    assert!(parsed.check_clipboard);
    assert_eq!(parsed.allow, vec!["example.in"]);
    let cfg: Config = serde_json::from_str(r#"{"links": {"check_clipboard": false}}"#).unwrap();
    assert!(!cfg.links.check_clipboard);
}

#[test]
fn report_serialises_for_the_app() {
    let r = report("sbi-kyc-update.in");
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["verdict"], "dangerous");
    assert_eq!(v["links"][0]["imitates"]["domain"], "sbi.co.in");
    assert_eq!(v["links"][0]["reasons"][0]["level"], "danger");
    assert!(v["limits"].as_str().unwrap().contains("without opening the link"));
}

#[test]
fn reasons_are_sorted_worst_first_and_verdicts_map_to_exit_codes() {
    let r = one("https://hdfcbank-reward.top/x");
    let levels: Vec<Level> = r.reasons.iter().map(|x| x.level).collect();
    let mut sorted = levels.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(levels, sorted);
    assert_eq!(Verdict::Safe.exit_code(), 0);
    assert_eq!(Verdict::Suspicious.exit_code(), 1);
    assert_eq!(Verdict::Dangerous.exit_code(), 2);
    assert_eq!(Verdict::Dangerous.label(), "Looks like a scam");
}

#[test]
fn free_hosting_alone_is_only_a_note() {
    let r = one("https://my-portfolio.netlify.app/");
    assert_eq!(r.verdict, Verdict::Safe);
    assert!(says(&r, "free website service"));
    let r = one("https://forms.gle/AbCdEf123");
    assert_eq!(r.verdict, Verdict::Safe);
    assert!(says(&r, "free tool"));
}

#[test]
fn similar_brand_word_alone_is_only_suspicious() {
    let r = one("https://sbibank.com");
    assert_eq!(r.verdict, Verdict::Suspicious, "{:?}", r.reasons);
    assert!(says(&r, "isn't one of SBI's known sites"));
}

#[test]
fn domain_verdicts_for_dns() {
    let cfg = LinkCheckConfig::default();
    let v = |d: &str| domain_verdict(&cfg, d);
    let d = v("sbi-kyc-update.in").unwrap();
    assert_eq!(d.level, Level::Danger);
    assert_eq!(d.brand.as_deref(), Some("SBI"));
    assert_eq!(v("onlinesbi.co.in.kyc-verify.xyz.").unwrap().level, Level::Danger);
    assert_eq!(v("hdfcbank.secure-login.top").unwrap().brand.as_deref(), Some("HDFC Bank"));
    assert_eq!(v("icicibamk.com").unwrap().level, Level::Danger);
    assert_eq!(v(&punycode::to_ascii("іcicibank.com")).unwrap().level, Level::Danger);
    assert_eq!(v("XN--80AK6AA92E.COM").unwrap().brand.as_deref(), Some("Apple"));
    assert_eq!(v("random-site.xyz").unwrap().level, Level::Warn);
    for clean in [
        "onlinesbi.sbi",
        "netbanking.hdfcbank.com",
        "github.com",
        "bit.ly",
        "t.me",
        "a.b.c.d.example.com",
        "www.hdfcbank.com.edgekey.net",
        "e1234.dscb.akamaiedge.net",
        "s3.amazonaws.com",
        "mybucket.s3.amazonaws.com",
        "microsoftedge.microsoft.com",
        "kyc-update.in",
        "pf.example.com",
        "apple-cloudkit.com",
        "cred.club",
        "incometax.gov.in",
        "localhost",
        "",
        "192.168.1.1",
        "5.1.168.192.in-addr.arpa",
    ] {
        assert_eq!(v(clean), None, "{clean}");
    }
    assert_eq!(v("sbi-kyc-update.in"), v("SBI-KYC-UPDATE.IN"));
    let mut trusting = LinkCheckConfig::default();
    trusting.allow.push("sbi-kyc-update.in".into());
    assert_eq!(domain_verdict(&trusting, "sbi-kyc-update.in"), None);
    assert!(domain_verdict(&cfg, "sbi-kyc-update.in").is_some());
}

#[test]
fn domain_verdict_is_fast_once_warm() {
    let cfg = LinkCheckConfig::default();
    let names: Vec<String> = (0..2000).map(|i| format!("host{i}.example-cdn{}.net", i % 37)).collect();
    for n in &names {
        domain_verdict(&cfg, n);
    }
    let start = std::time::Instant::now();
    for n in &names {
        domain_verdict(&cfg, n);
    }
    assert!(start.elapsed() < std::time::Duration::from_millis(500), "{:?}", start.elapsed());
}

#[test]
fn brand_owned_tenants_on_hosting_services_are_official() {
    let cfg = LinkCheckConfig::default();
    for host in [
        "microsoft.github.io",
        "google.github.io",
        "facebook.github.io",
        "apple.github.io",
        "amazon.github.io",
        "microsoftedge.github.io",
        "microsoftdocs.github.io",
        "microsoft.sharepoint.com",
        "microsoft-my.sharepoint.com",
    ] {
        assert_eq!(domain_verdict(&cfg, host), None, "{host}");
        let r = one(&format!("https://{host}/"));
        assert_eq!(r.verdict, Verdict::Safe, "{host}: {:?}", r.reasons);
        assert!(r.official.is_some(), "{host}");
    }
    assert!(one("https://microsoft.github.io.evil-host.xyz/").official.is_none());
}

#[test]
fn brand_on_free_hosting_warns_but_does_not_block_dns() {
    let cfg = LinkCheckConfig::default();
    let v = domain_verdict(&cfg, "paytm.github.io").unwrap();
    assert_eq!(v.level, Level::Warn, "{v:?}");
    assert_eq!(domain_verdict(&cfg, "sbi-kyc.web.app").unwrap().level, Level::Danger);
    assert_eq!(verdict("https://paytm.github.io/"), Verdict::Dangerous);
    assert_eq!(verdict("https://epfo-claim.web.app/"), Verdict::Dangerous);
}
