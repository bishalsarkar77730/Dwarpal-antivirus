use serde::Serialize;

pub const FILE_READ_DATA: u32 = 0x1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccessEvent {
    pub event_id: u32,
    pub time: String,
    pub pid: u32,
    pub process: String,
    pub object: String,
    pub object_type: String,
    pub access_mask: u32,
    pub user: String,
}

impl AccessEvent {
    pub fn is_read(&self) -> bool {
        self.object_type.eq_ignore_ascii_case("File") && self.access_mask & FILE_READ_DATA != 0
    }
}

fn unescape(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.bytes().take(11).position(|b| b == b';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            e if e.starts_with("#x") || e.starts_with("#X") => {
                u32::from_str_radix(&e[2..], 16).ok().and_then(char::from_u32)
            }
            e if e.starts_with('#') => e[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn element_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(i) = xml[from..].find(&open) {
        let start = from + i + open.len();
        let next = xml[start..].chars().next()?;
        if next == '>' || next.is_whitespace() {
            let gt = start + xml[start..].find('>')?;
            if xml[..gt].ends_with('/') {
                return Some("");
            }
            let close = format!("</{tag}>");
            let end = gt + 1 + xml[gt + 1..].find(&close)?;
            return Some(&xml[gt + 1..end]);
        }
        from = start;
    }
    None
}

fn attribute<'a>(xml: &'a str, tag: &str, attr: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let i = xml.find(&open)?;
    let gt = i + xml[i..].find('>')?;
    let head = &xml[i + open.len()..gt];
    let key = format!("{attr}=");
    let k = head.find(&key)?;
    let after = &head[k + key.len()..];
    let quote = after.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let body = &after[1..];
    Some(&body[..body.find(quote)?])
}

pub fn data_fields(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Data") {
        let tail = &rest[i + 5..];
        let Some(gt) = tail.find('>') else { break };
        let head = &tail[..gt];
        let name = head
            .find("Name=")
            .and_then(|k| {
                let after = &head[k + 5..];
                let q = after.chars().next()?;
                let body = after.get(1..)?;
                body.find(q).map(|e| body[..e].to_string())
            })
            .unwrap_or_default();
        if head.ends_with('/') {
            out.push((name, String::new()));
            rest = &tail[gt + 1..];
            continue;
        }
        let body = &tail[gt + 1..];
        let Some(end) = body.find("</Data>") else { break };
        out.push((name, unescape(&body[..end])));
        rest = &body[end + 7..];
    }
    out
}

fn number(raw: &str) -> Option<u32> {
    let t = raw.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => t.parse().ok(),
    }
}

pub fn parse(xml: &str) -> Option<AccessEvent> {
    let event_id = number(element_text(xml, "EventID")?)?;
    if event_id != 4663 && event_id != 4656 {
        return None;
    }
    let mut ev = AccessEvent {
        event_id,
        time: attribute(xml, "TimeCreated", "SystemTime").unwrap_or_default().to_string(),
        ..AccessEvent::default()
    };
    for (name, value) in data_fields(xml) {
        match name.as_str() {
            "ProcessId" => ev.pid = number(&value).unwrap_or(0),
            "ProcessName" => ev.process = value.trim().to_string(),
            "ObjectName" => ev.object = value.trim().to_string(),
            "ObjectType" => ev.object_type = value.trim().to_string(),
            "AccessMask" => ev.access_mask = number(&value).unwrap_or(0),
            "SubjectUserName" => ev.user = value.trim().to_string(),
            _ => {}
        }
    }
    (!ev.object.is_empty()).then_some(ev)
}

pub fn query() -> &'static str {
    "*[System[(EventID=4663)] and EventData[Data[@Name='ObjectType']='File']]"
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_4663: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4663</EventID><Version>1</Version><Level>0</Level><Task>12800</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-23T09:41:07.5551230Z'/><EventRecordID>918273</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='9120'/><Channel>Security</Channel><Computer>DESKTOP-TEST</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1111111111-2222222222-3333333333-1001</Data><Data Name='SubjectUserName'>tester</Data><Data Name='SubjectDomainName'>DESKTOP-TEST</Data><Data Name='SubjectLogonId'>0x2c1a3</Data><Data Name='ObjectServer'>Security</Data><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>C:\Users\tester\AppData\Local\Google\Chrome\User Data\Default\Login Data</Data><Data Name='HandleId'>0x5d8</Data><Data Name='AccessList'>%%4416
				</Data><Data Name='AccessMask'>0x1</Data><Data Name='ProcessId'>0x1a2c</Data><Data Name='ProcessName'>C:\Users\tester\AppData\Local\Temp\x7\svc&amp;host.exe</Data><Data Name='ResourceAttributes'>S:AI</Data></EventData></Event>"#;

    const SAMPLE_4656: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID Qualifiers="">4656</EventID><TimeCreated SystemTime="2026-12-23T09:41:07.5Z"/></System><EventData><Data Name="ObjectType">File</Data><Data Name="ObjectName">C:\Users\tester\.aws\credentials</Data><Data Name="AccessMask">0x120089</Data><Data Name="ProcessId">4242</Data><Data Name="ProcessName">C:\Program Files\Amazon\AWSCLIV2\aws.exe</Data><Data Name="RestrictedSidCount"/></EventData></Event>"#;

    #[test]
    fn parses_4663() {
        let ev = parse(SAMPLE_4663).unwrap();
        assert_eq!(ev.event_id, 4663);
        assert_eq!(ev.pid, 0x1a2c);
        assert_eq!(ev.process, r"C:\Users\tester\AppData\Local\Temp\x7\svc&host.exe");
        assert_eq!(ev.object, r"C:\Users\tester\AppData\Local\Google\Chrome\User Data\Default\Login Data");
        assert_eq!(ev.object_type, "File");
        assert_eq!(ev.access_mask, 1);
        assert_eq!(ev.user, "tester");
        assert_eq!(ev.time, "2026-12-23T09:41:07.5551230Z");
        assert!(ev.is_read());
    }

    #[test]
    fn parses_4656_with_double_quotes_and_empty_fields() {
        let ev = parse(SAMPLE_4656).unwrap();
        assert_eq!(ev.event_id, 4656);
        assert_eq!(ev.pid, 4242);
        assert_eq!(ev.process, r"C:\Program Files\Amazon\AWSCLIV2\aws.exe");
        assert_eq!(ev.access_mask, 0x120089);
        assert!(ev.is_read());
        let fields = data_fields(SAMPLE_4656);
        assert!(fields.contains(&("RestrictedSidCount".to_string(), String::new())));
    }

    #[test]
    fn rejects_other_events_and_non_reads() {
        assert!(parse(&SAMPLE_4663.replace("<EventID>4663<", "<EventID>4624<")).is_none());
        assert!(parse("<Event><System></System></Event>").is_none());
        assert!(parse("garbage").is_none());
        let write = parse(&SAMPLE_4663.replace("'AccessMask'>0x1<", "'AccessMask'>0x2<")).unwrap();
        assert!(!write.is_read());
        let key = parse(&SAMPLE_4663.replace("'ObjectType'>File<", "'ObjectType'>Key<")).unwrap();
        assert!(!key.is_read());
    }

    #[test]
    fn unescapes_entities() {
        assert_eq!(unescape("a&amp;b&lt;c&gt;&quot;&apos;&#65;&#x42;"), "a&b<c>\"'AB");
        assert_eq!(unescape("no entities"), "no entities");
        assert_eq!(unescape("broken & stuff &zz;"), "broken & stuff &zz;");
    }
}
