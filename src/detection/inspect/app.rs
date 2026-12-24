use super::apk::App;
use crate::web::links::names;
use crate::web::links::LinkCheckConfig;
use serde::{Deserialize, Serialize};

pub const PREFIX: &str = "Android app: ";
pub const SCORE: u32 = 60;
pub const ADVICE: &str = "Don't install apps sent on WhatsApp, SMS or email. Get apps only from the Play Store.";
pub const NOT_PROOF: &str =
    "This is not proof that the app is safe. Dwarpal reads what the app asks for, not what it does.";
pub const DAMAGED: &str = "Some harmful Android apps are damaged on purpose so that they can't be checked";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Nothing,
    Some,
    Risky,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::Nothing => "Nothing obvious found",
            Risk::Some => "Some risky permissions",
            Risk::Risky => "Looks risky",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            Risk::Nothing => 0,
            Risk::Some => 1,
            Risk::Risky => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppReport {
    pub risk: Risk,
    pub title: String,
    pub name: String,
    pub package: String,
    pub reasons: Vec<String>,
    pub can: Vec<String>,
    pub signer: String,
    pub notes: Vec<String>,
    pub advice: String,
}

impl AppReport {
    pub fn alert(&self) -> String {
        let who = if self.name.is_empty() { &self.package } else { &self.name };
        match self.reasons.first() {
            Some(why) if self.risk == Risk::Risky => format!("{PREFIX}{who} looks risky. {why} {ADVICE}"),
            _ if self.risk == Risk::Some => {
                format!("{PREFIX}{who} can {}. {ADVICE}", self.can.join("; "))
            }
            _ => format!("{PREFIX}nothing obvious was found in {who}. {NOT_PROOF} {ADVICE}"),
        }
    }
}

struct Powers {
    sms: bool,
    send: bool,
    screen: bool,
    notices: bool,
    admin: bool,
    install: bool,
    overlay: bool,
    calls: bool,
    call_log: bool,
}

impl Powers {
    fn of(app: &App) -> Self {
        Self {
            sms: app.asks(&["READ_SMS", "RECEIVE_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH"]),
            send: app.asks(&["SEND_SMS"]),
            screen: app.accessibility,
            notices: app.notifications,
            admin: app.admin,
            install: app.asks(&["REQUEST_INSTALL_PACKAGES", "INSTALL_PACKAGES"]),
            overlay: app.asks(&["SYSTEM_ALERT_WINDOW"]),
            calls: app.asks(&["CALL_PHONE", "MODIFY_PHONE_STATE"]),
            call_log: app.asks(&["READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS", "ANSWER_PHONE_CALLS"]),
        }
    }

    fn list(&self) -> Vec<String> {
        [
            (self.sms, "read your SMS messages, including bank OTPs"),
            (self.send, "send SMS messages from your phone"),
            (self.notices, "read your notifications, which can show OTPs"),
            (self.screen, "see your screen and press buttons for you (accessibility)"),
            (self.admin, "become a device admin, which makes it hard to remove"),
            (self.install, "install other apps"),
            (self.overlay, "draw over other apps, such as a fake login page"),
            (self.calls, "make calls and turn on call forwarding"),
            (self.call_log, "see or control your calls"),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, text)| text.to_string())
        .collect()
    }

    fn strong(&self) -> bool {
        self.sms || self.send || self.screen || self.notices || self.admin || self.install
    }
}

pub fn judge(app: &App, cfg: &LinkCheckConfig) -> AppReport {
    let name = if app.icon_label.is_empty() { &app.label } else { &app.icon_label };
    let look = names::look(cfg, &format!("{} {}", app.icon_label, app.label), &app.package);
    let p = Powers::of(app);
    let sms = p.sms && !app.sms_app;
    let codes = p.sms || p.notices;
    let mut reasons = Vec::new();
    if let Some(l) = &look.likeness {
        if l.misspelt && p.strong() {
            reasons.push(format!("Its name is spelled like {}, but it is not the same.", l.brand));
        } else if !l.same_package && p.strong() {
            reasons.push(format!(
                "It uses the name {}, but its package name ({}) does not look like {}'s.",
                l.brand, app.package, l.brand
            ));
        }
    }
    if !look.themes.is_empty() && (codes || p.screen || p.admin || p.install) {
        reasons.push(format!("Scam apps often use names like this one ({}).", look.themes.join(", ")));
    }
    if p.screen && sms {
        reasons.push("It can control your screen and read your SMS, the mix that bank-robbing apps ask for.".into());
    }
    if p.screen && p.install && p.overlay {
        reasons.push("It can control your screen, cover other apps and install more apps.".into());
    }
    if p.admin && sms {
        reasons.push("It can read your SMS and make itself hard to remove.".into());
    }
    if !app.launcher && (sms || p.screen) {
        reasons.push("It has no app icon, so it can hide after it is installed.".into());
    }
    if super::cert::is_debug(&app.signer) && (codes || p.screen) {
        reasons.push("It is signed with a test key, which app stores do not accept.".into());
    }
    let can = p.list();
    let risk = if !reasons.is_empty() {
        Risk::Risky
    } else if can.is_empty() {
        Risk::Nothing
    } else {
        Risk::Some
    };
    let mut notes = Vec::new();
    if let Some(l) = look.likeness.as_ref().filter(|l| l.same_package) {
        notes.push(format!(
            "It says it is from {}. Anyone can copy a name, so get it from the Play Store or {} instead.",
            l.brand, l.site
        ));
    }
    if app.partial {
        notes.push("Some parts of the file could not be read.".into());
    }
    if risk != Risk::Risky {
        notes.push(NOT_PROOF.into());
    }
    AppReport {
        risk,
        title: risk.label().into(),
        name: name.clone(),
        package: app.package.clone(),
        reasons,
        can,
        signer: signer(app),
        notes,
        advice: ADVICE.into(),
    }
}

fn signer(app: &App) -> String {
    let kind = match (app.old_signature, app.new_signature) {
        (true, true) => "v1 and v2 or newer",
        (true, false) => "v1",
        (false, true) => "v2 or newer only",
        (false, false) => return "No signature was found. Android refuses to install such a file.".into(),
    };
    if app.signer.is_empty() {
        format!("Signed ({kind}), but the signer's name could not be read.")
    } else {
        format!("Signed as \"{}\" ({kind}). The signer types this name, so it proves nothing.", app.signer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(label: &str, package: &str, permissions: &[&str]) -> App {
        App {
            label: label.into(),
            package: package.into(),
            permissions: permissions.iter().map(|p| format!("android.permission.{p}")).collect(),
            launcher: true,
            new_signature: true,
            ..App::default()
        }
    }

    fn risk(a: &App) -> Risk {
        judge(a, &LinkCheckConfig::default()).risk
    }

    #[test]
    fn copies_of_bank_apps_look_risky() {
        let r = judge(&app("SBI Reward", "com.helper.app", &["RECEIVE_SMS"]), &LinkCheckConfig::default());
        assert_eq!(r.risk, Risk::Risky);
        assert!(r.reasons[0].contains("SBI"), "{:?}", r.reasons);
        assert!(r.alert().starts_with(PREFIX) && r.alert().contains("WhatsApp"));
        assert_eq!(risk(&app("RTO E Challan", "com.x.y", &["REQUEST_INSTALL_PACKAGES"])), Risk::Risky);
        assert_eq!(risk(&app("Customer Care", "com.x.y", &["READ_SMS"])), Risk::Risky);
    }

    #[test]
    fn genuine_apps_with_some_permissions_are_not_called_risky() {
        let bank = app("YONO SBI", "com.sbi.lotusintouch", &["SEND_SMS", "RECEIVE_SMS", "CALL_PHONE"]);
        assert_eq!(risk(&bank), Risk::Some);
        let messages = App {
            sms_app: true,
            notifications: true,
            ..app("Messages", "com.google.android.apps.messaging", &["READ_SMS", "SEND_SMS", "CALL_PHONE"])
        };
        assert_eq!(risk(&messages), Risk::Some);
        let store = app("App Store", "org.fdroid.fdroid", &["REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW"]);
        assert_eq!(risk(&store), Risk::Some);
        let watch = App { notifications: true, ..app("Watch", "com.watch", &["READ_SMS", "READ_CALL_LOG"]) };
        assert_eq!(risk(&watch), Risk::Some);
        let vault = App { accessibility: true, ..app("Passwords", "com.vault", &["SYSTEM_ALERT_WINDOW"]) };
        assert_eq!(risk(&vault), Risk::Some);
    }

    #[test]
    fn nothing_found_is_never_called_safe() {
        let r = judge(&app("Chess", "com.chess", &["INTERNET"]), &LinkCheckConfig::default());
        assert_eq!(r.risk, Risk::Nothing);
        assert!(r.notes.iter().any(|n| n == NOT_PROOF));
        assert!(r.alert().contains("not proof"));
        assert!(!r.title.to_lowercase().contains("safe"));
    }

    #[test]
    fn strong_mixes_look_risky_without_a_known_name() {
        let spy = App { accessibility: true, ..app("Tool", "a.b", &["READ_SMS"]) };
        assert_eq!(risk(&spy), Risk::Risky);
        let hidden = App { launcher: false, ..app("Tool", "a.b", &["READ_SMS"]) };
        assert_eq!(risk(&hidden), Risk::Risky);
        let test_key = App { signer: "Android Debug, US".into(), ..app("Tool", "a.b", &["READ_SMS"]) };
        assert_eq!(risk(&test_key), Risk::Risky);
        let own = App { signer: "Android Debug, US".into(), ..app("My app", "a.b", &["CAMERA"]) };
        assert_eq!(risk(&own), Risk::Nothing);
    }
}
