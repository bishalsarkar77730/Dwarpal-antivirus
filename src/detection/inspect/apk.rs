use super::axml::{self, Element, Event, Value};
use super::{arsc, cert, clean, Facts, Kind};
use crate::detection::unpack::{self, Limits};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::ops::ControlFlow;

pub const EXTENSIONS: &[&str] = &["apk", "apks", "xapk", "apkm"];

const MANIFEST: &str = "AndroidManifest.xml";
const TABLE: &str = "resources.arsc";
const MAX_PERMISSIONS: usize = 300;
const MAX_DEPTH: usize = 64;
const PARTS: Limits = Limits { member_max: 24 * 1024 * 1024, total_max: 64 * 1024 * 1024, files_max: 12 };
const INNER: Limits = Limits { member_max: 64 * 1024 * 1024, total_max: 192 * 1024 * 1024, files_max: 8 };

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct App {
    pub package: String,
    pub label: String,
    pub icon_label: String,
    pub permissions: Vec<String>,
    pub sms_app: bool,
    pub notifications: bool,
    pub accessibility: bool,
    pub admin: bool,
    pub launcher: bool,
    pub signer: String,
    pub old_signature: bool,
    pub new_signature: bool,
    pub parts: u32,
    pub partial: bool,
}

impl Facts for App {
    const KIND: Kind = Kind::Android;

    fn read<R: Read + Seek>(mut input: R) -> Result<Self> {
        if let Some((app, _)) = single(&mut input)? {
            return Ok(app);
        }
        bundle(&mut input)
    }

    fn tidy(&mut self) {
        self.package = clean(&self.package, 200);
        self.label = clean(&self.label, 100);
        self.icon_label = clean(&self.icon_label, 100);
        self.signer = clean(&self.signer, 300);
        self.permissions.truncate(MAX_PERMISSIONS);
        for p in &mut self.permissions {
            *p = clean(p, 150);
        }
    }
}

impl App {
    pub fn asks(&self, names: &[&str]) -> bool {
        self.permissions
            .iter()
            .filter_map(|p| p.strip_prefix("android.permission."))
            .any(|p| names.iter().any(|n| p.eq_ignore_ascii_case(n)))
    }

    fn join(&mut self, other: App) {
        for p in other.permissions {
            self.allow(p);
        }
        self.sms_app |= other.sms_app;
        self.notifications |= other.notifications;
        self.accessibility |= other.accessibility;
        self.admin |= other.admin;
        self.launcher |= other.launcher;
        self.partial |= other.partial;
    }

    fn allow(&mut self, permission: String) {
        if !permission.is_empty() && self.permissions.len() < MAX_PERMISSIONS && !self.permissions.contains(&permission)
        {
            self.permissions.push(permission);
        }
    }
}

fn single<R: Read + Seek>(input: &mut R) -> Result<Option<(App, bool)>> {
    let mut manifest = None;
    let mut table = None;
    let mut signer = None;
    let mut old = false;
    let wanted = |name: &str| {
        let signature = name
            .strip_prefix("META-INF/")
            .is_some_and(|n| !n.contains('/') && matches!(super::extension(n).as_str(), "rsa" | "dsa" | "ec"));
        name == MANIFEST || name == TABLE || signature
    };
    let walked = unpack::pick(&mut *input, PARTS, &wanted, &mut |name, data| {
        match name {
            MANIFEST => manifest = Some(data.to_vec()),
            TABLE => table = Some(data.to_vec()),
            _ => {
                old = true;
                signer = signer.take().or_else(|| cert::signer_in_pkcs7(data));
            }
        }
        ControlFlow::Continue(())
    });
    let Some(manifest) = manifest else {
        return match walked.problem {
            Some(why) => bail!("{why}"),
            None => Ok(None),
        };
    };
    let (mut app, split) = describe(&manifest, table.as_deref())?;
    let block = cert::block(input);
    app.signer = block.signer.or(signer).unwrap_or_default();
    app.old_signature = old;
    app.new_signature = block.present;
    app.partial = walked.problem.is_some();
    app.parts = 1;
    Ok(Some((app, split)))
}

fn bundle<R: Read + Seek>(input: &mut R) -> Result<App> {
    input.seek(SeekFrom::Start(0))?;
    let mut base: Option<App> = None;
    let mut others: Vec<App> = Vec::new();
    let mut unread = false;
    let inside = |name: &str| super::extension(name) == "apk";
    let walked = unpack::pick(&mut *input, INNER, &inside, &mut |_, data| {
        match single(&mut Cursor::new(data)) {
            Ok(Some((app, false))) if base.is_none() => base = Some(app),
            Ok(Some((app, _))) => others.push(app),
            _ => unread = true,
        }
        ControlFlow::Continue(())
    });
    if base.is_none() && !others.is_empty() {
        base = Some(others.remove(0));
    }
    let Some(mut app) = base else { bail!("no Android app description was found inside") };
    app.parts = 1 + others.len() as u32;
    others.into_iter().for_each(|o| app.join(o));
    app.partial |= unread || walked.problem.is_some() || walked.members >= INNER.files_max;
    Ok(app)
}

#[derive(Default)]
struct Component {
    kind: String,
    label: Option<Value>,
    main: bool,
    icon: bool,
}

fn describe(manifest: &[u8], table: Option<&[u8]>) -> Result<(App, bool)> {
    let mut app = App::default();
    let mut split = false;
    let mut label: Option<Value> = None;
    let mut icon_label: Option<Value> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut deeper = 0usize;
    let mut now = Component::default();
    axml::walk(manifest, &mut |event| {
        let e: &Element = match event {
            Event::Open(e) => e,
            Event::Close => {
                if deeper > 0 {
                    deeper -= 1;
                } else {
                    tags.pop();
                }
                return;
            }
        };
        if tags.len() >= MAX_DEPTH {
            deeper += 1;
            return;
        }
        match e.tag.as_str() {
            "manifest" => {
                if let Some(p) = e.by_name("package").and_then(Value::text) {
                    app.package = p.to_string();
                }
                split |= e.by_name("split").is_some();
            }
            "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m" => app.allow(e.name().to_string()),
            "application" => label = e.by_id(axml::LABEL).cloned(),
            "activity" | "activity-alias" | "service" | "receiver" => {
                now = Component { kind: e.tag.clone(), label: e.by_id(axml::LABEL).cloned(), ..Component::default() };
                match e.by_id(axml::PERMISSION).and_then(Value::text).unwrap_or("") {
                    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" => app.notifications = true,
                    "android.permission.BIND_ACCESSIBILITY_SERVICE" => app.accessibility = true,
                    "android.permission.BIND_DEVICE_ADMIN" => app.admin = true,
                    _ => {}
                }
            }
            "intent-filter" => (now.main, now.icon) = (false, false),
            "action" => match e.name() {
                "android.intent.action.MAIN" => now.main = true,
                "android.provider.Telephony.SMS_DELIVER" => app.sms_app = true,
                "android.service.notification.NotificationListenerService" => app.notifications = true,
                "android.accessibilityservice.AccessibilityService" => app.accessibility = true,
                "android.app.action.DEVICE_ADMIN_ENABLED" => app.admin = true,
                _ => {}
            },
            "category" => {
                now.icon |= matches!(
                    e.name(),
                    "android.intent.category.LAUNCHER" | "android.intent.category.LEANBACK_LAUNCHER"
                );
            }
            _ => {}
        }
        if now.main && now.icon && now.kind.starts_with("activity") && !app.launcher {
            app.launcher = true;
            icon_label = now.label.take();
        }
        tags.push(e.tag.clone());
    })?;
    let read = |v: Option<Value>| match v {
        Some(Value::Text(t)) => t,
        Some(Value::Link(id)) => table.and_then(|t| arsc::text(t, id)).unwrap_or_default(),
        _ => String::new(),
    };
    app.label = read(label);
    app.icon_label = read(icon_label);
    if app.icon_label == app.label {
        app.icon_label.clear();
    }
    if app.package.is_empty() {
        bail!("the app description has no package name");
    }
    Ok((app, split))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::inspect::samples::{self, axml::tag, zipped};

    fn look(data: &[u8]) -> Result<App> {
        let mut app = App::read(Cursor::new(data))?;
        app.tidy();
        Ok(app)
    }

    #[test]
    fn an_app_is_described() {
        let service =
            tag("service", &[("name", ".S"), ("permission", "android.permission.BIND_ACCESSIBILITY_SERVICE")], vec![]);
        let file = samples::apk(
            "in.example.app",
            "@7f010000",
            &["android.permission.READ_SMS", "android.permission.READ_SMS", "android.permission.INTERNET"],
            vec![samples::launcher(), service],
        );
        let app = look(&file).unwrap();
        assert_eq!((app.package.as_str(), app.label.as_str()), ("in.example.app", ""));
        assert_eq!(app.permissions.len(), 2);
        assert!(app.launcher && app.accessibility && !app.admin && !app.notifications && !app.sms_app);
        assert!(app.asks(&["READ_SMS"]) && !app.asks(&["SEND_SMS"]));
        let manifest = samples::manifest("in.example.app", "@7f010000", &[], vec![]);
        let table = samples::arsc::table(&["Example Bank"]);
        let app = look(&zipped(&[
            ("AndroidManifest.xml", manifest),
            ("resources.arsc", table),
            ("META-INF/CERT.RSA", samples::cert::pkcs7("Android Debug")),
        ]))
        .unwrap();
        assert_eq!((app.label.as_str(), app.signer.as_str()), ("Example Bank", "Android Debug, IN"));
        assert!(app.old_signature && !app.new_signature && !app.launcher);
    }

    #[test]
    fn newer_signatures_are_named_too() {
        let file = samples::cert::add_block(&samples::apk("a.b", "A", &[], vec![]), "Example Ltd");
        let app = look(&file).unwrap();
        assert!(app.new_signature && !app.old_signature);
        assert_eq!(app.signer, "Example Ltd, IN");
    }

    #[test]
    fn bundles_are_joined() {
        let base = samples::apk("a.b", "Base", &["android.permission.INTERNET"], vec![samples::launcher()]);
        let part = tag(
            "manifest",
            &[("package", "a.b"), ("split", "x")],
            vec![tag("uses-permission", &[("name", "android.permission.READ_SMS")], vec![])],
        );
        let part = zipped(&[("AndroidManifest.xml", samples::axml::document(&part, false))]);
        let app = look(&zipped(&[("split.apk", part), ("base.apk", base), ("info.json", vec![b'{'])])).unwrap();
        assert_eq!((app.label.as_str(), app.parts), ("Base", 2));
        assert!(app.asks(&["read_sms"]) && app.launcher && !app.partial);
    }

    #[test]
    fn unreadable_apps_are_errors() {
        assert!(look(b"not a zip").is_err());
        assert!(look(&zipped(&[("classes.dex", vec![1])])).is_err());
        assert!(look(&zipped(&[("AndroidManifest.xml", vec![0; 90])])).is_err());
    }
}
