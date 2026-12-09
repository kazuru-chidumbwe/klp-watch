//! Notifications from `klp-watch agent`: which alerts are sent (minimum severity, a cooldown per condition, an
//! hourly cap), and the message for each target (generic JSON webhook, Slack, Microsoft Teams, mail). Delivery
//! itself (curl, sendmail) is in the binary; nothing here does I/O.

use std::collections::BTreeMap;

use serde_json::json;

use crate::{agent::AlertState, record::Record, status::Severity};

/// A notification target, from the webhook file: one per line, `<kind> <url>`, kind generic, slack or teams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Generic(String),
    Slack(String),
    Teams(String),
}

impl Target {
    pub fn url(&self) -> &str {
        match self {
            Target::Generic(u) | Target::Slack(u) | Target::Teams(u) => u,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Target::Generic(_) => "generic",
            Target::Slack(_) => "slack",
            Target::Teams(_) => "teams",
        }
    }
}

/// Parse the webhook file. Blank lines and lines starting with # are skipped. A line with only a URL is generic.
/// The error names the line number, never the URL (it holds a secret).
pub fn parse_targets(text: &str) -> Result<Vec<Target>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (kind, url) = match line.split_once(char::is_whitespace) {
            Some((k, u)) => (k, u.trim()),
            None => ("generic", line),
        };
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(format!("webhook file line {}: not an http(s) URL", n + 1));
        }
        out.push(match kind {
            "generic" => Target::Generic(url.to_string()),
            "slack" => Target::Slack(url.to_string()),
            "teams" => Target::Teams(url.to_string()),
            other => {
                return Err(format!(
                    "webhook file line {}: unknown kind {other} (generic, slack or teams)",
                    n + 1
                ));
            }
        });
    }
    Ok(out)
}

/// The parts of an alert record a notification needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    pub severity: Severity,
    pub code: String,
    pub patch: Option<String>,
    pub message: String,
    pub state: AlertState,
    pub wall_ns: u64,
    pub hint: Option<String>,
}

impl Alert {
    pub fn from_record(r: &Record) -> Option<Self> {
        match r {
            Record::Alert {
                wall_ns,
                severity,
                code,
                patch,
                message,
                state,
                hint,
            } => Some(Self {
                severity: *severity,
                code: code.clone(),
                patch: patch.clone(),
                message: message.clone(),
                state: *state,
                wall_ns: *wall_ns,
                hint: hint.clone(),
            }),
            _ => None,
        }
    }

    fn key(&self) -> (String, String) {
        (self.code.clone(), self.patch.clone().unwrap_or_default())
    }

    /// One line for chat and mail subjects: "[CRITICAL] host: message".
    pub fn headline(&self, host: &str) -> String {
        let (tag, message) = match self.state {
            AlertState::Resolved => (
                "RESOLVED".to_string(),
                self.message
                    .strip_prefix("resolved: ")
                    .unwrap_or(&self.message),
            ),
            _ => (self.severity.label().to_string(), self.message.as_str()),
        };
        format!("[{tag}] {host}: {message}")
    }
}

/// When to send.
#[derive(Clone, Debug)]
pub struct Policy {
    /// Alerts below this severity are not sent (their resolution is not sent either).
    pub min_severity: Severity,
    /// A one-off event of the same code and patch is not sent again within this many seconds.
    pub cooldown_secs: u64,
    /// At most this many notifications an hour; the rest are counted and reported with the next one sent.
    pub max_per_hour: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_severity: Severity::Warning,
            cooldown_secs: 600,
            max_per_hour: 30,
        }
    }
}

/// Decides, alert by alert, what to send.
#[derive(Debug, Default)]
pub struct Notifier {
    policy: Policy,
    /// Conditions whose firing was sent, so their resolution is sent too.
    sent_firing: BTreeMap<(String, String), ()>,
    /// Last time (seconds) an event of a code and patch was sent.
    last_event: BTreeMap<(String, String), u64>,
    window_start: u64,
    window_count: u32,
    suppressed: u32,
}

/// What to send for one alert: the alert and how many earlier notifications the hourly cap held back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Send {
    pub alert: Alert,
    pub suppressed_before: u32,
}

impl Notifier {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }

    /// Decide whether to send `a` at time `now` (seconds).
    pub fn decide(&mut self, a: &Alert, now: u64) -> Option<Send> {
        // Every patch passes through a transition, usually in seconds: that is normal operation, not news.
        // A transition that does not finish becomes transition-stalled, which is sent.
        if a.code == "in-transition" {
            return None;
        }
        let key = a.key();
        let wanted = match a.state {
            AlertState::Resolved => self.sent_firing.remove(&key).is_some(),
            AlertState::Firing => {
                let ok = a.severity >= self.policy.min_severity && a.severity != Severity::Ok;
                if ok {
                    self.sent_firing.insert(key.clone(), ());
                }
                ok
            }
            AlertState::Event => {
                let ok = a.severity >= self.policy.min_severity
                    && self
                        .last_event
                        .get(&key)
                        .is_none_or(|t| now.saturating_sub(*t) >= self.policy.cooldown_secs);
                if ok {
                    self.last_event.insert(key.clone(), now);
                }
                ok
            }
        };
        if !wanted {
            return None;
        }
        if now.saturating_sub(self.window_start) >= 3600 {
            self.window_start = now;
            self.window_count = 0;
        }
        if self.window_count >= self.policy.max_per_hour {
            self.suppressed += 1;
            return None;
        }
        self.window_count += 1;
        let suppressed_before = std::mem::take(&mut self.suppressed);
        Some(Send {
            alert: a.clone(),
            suppressed_before,
        })
    }
}

fn note(s: &Send) -> String {
    if s.suppressed_before > 0 {
        format!(
            " ({} earlier notification(s) held back by the hourly limit)",
            s.suppressed_before
        )
    } else {
        String::new()
    }
}

/// The JSON body for a webhook target.
pub fn webhook_body(t: &Target, s: &Send, host: &str) -> String {
    let a = &s.alert;
    let advice = match (&a.state, &a.hint) {
        (AlertState::Resolved, _) | (_, None) => String::new(),
        (_, Some(h)) => format!("\nWhat to do: {h}"),
    };
    let text = format!("{}{}{advice}", a.headline(host), note(s));
    let v = match t {
        Target::Generic(_) => json!({
            "source": "klp-watch",
            "host": host,
            "severity": a.severity,
            "state": a.state,
            "code": a.code,
            "patch": a.patch,
            "message": a.message,
            "wall_ns": a.wall_ns,
            "suppressed_before": s.suppressed_before,
            "hint": a.hint,
        }),
        Target::Slack(_) => json!({ "text": text }),
        Target::Teams(_) => json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [{ "type": "TextBlock", "text": text, "wrap": true }]
                }
            }]
        }),
    };
    v.to_string()
}

/// A complete message for `sendmail -t`.
pub fn mail_message(to: &[String], s: &Send, host: &str) -> String {
    let a = &s.alert;
    let subject: String = format!("[klp-watch] {}", a.headline(host))
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .take(200)
        .collect();
    format!(
        "To: {}\nSubject: {subject}\nContent-Type: text/plain; charset=utf-8\n\n{}{}\n{}\nhost: {host}\ncode: {}\npatch: {}\nseverity: {}\nstate: {:?}\n\n-- \nklp-watch agent\n",
        to.join(", "),
        a.message,
        note(s),
        a.hint
            .as_deref()
            .filter(|_| a.state != AlertState::Resolved)
            .map(|h| format!("\nWhat to do: {h}\n"))
            .unwrap_or_default(),
        a.code,
        a.patch.as_deref().unwrap_or("-"),
        a.severity.label(),
        a.state,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(sev: Severity, code: &str, patch: Option<&str>, state: AlertState) -> Alert {
        Alert {
            severity: sev,
            code: code.into(),
            patch: patch.map(String::from),
            message: format!("{code} message"),
            state,
            wall_ns: 1,
            hint: Some("look at the stacks".into()),
        }
    }

    #[test]
    fn targets_file() {
        let t = parse_targets(
            "# comment\n\nhttps://example.invalid/a\nslack https://hooks.example.invalid/s\nteams  https://t.example.invalid/x\n",
        )
        .unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!(t[0].kind(), "generic");
        assert_eq!(
            t[1],
            Target::Slack("https://hooks.example.invalid/s".into())
        );
        assert_eq!(t[2].kind(), "teams");
        assert_eq!(t[0].url(), "https://example.invalid/a");
        assert_eq!(t[2].url(), "https://t.example.invalid/x");
        let e = parse_targets("pager https://secret.example.invalid/token").unwrap_err();
        assert!(e.contains("line 1") && !e.contains("secret"), "{e}");
        assert!(parse_targets("slack ftp://x").is_err());
    }

    #[test]
    fn firing_then_resolved_and_min_severity() {
        let mut n = Notifier::new(Policy {
            min_severity: Severity::Critical,
            ..Policy::default()
        });
        let warn = alert(
            Severity::Warning,
            "in-transition",
            Some("p"),
            AlertState::Firing,
        );
        assert!(n.decide(&warn, 10).is_none(), "below the minimum");
        let warn_res = alert(
            Severity::Warning,
            "in-transition",
            Some("p"),
            AlertState::Resolved,
        );
        assert!(n.decide(&warn_res, 11).is_none(), "its firing was not sent");
        let crit = alert(
            Severity::Critical,
            "transition-stalled",
            Some("p"),
            AlertState::Firing,
        );
        assert!(n.decide(&crit, 12).is_some());
        let crit_res = alert(
            Severity::Critical,
            "transition-stalled",
            Some("p"),
            AlertState::Resolved,
        );
        assert!(
            n.decide(&crit_res, 13).is_some(),
            "resolution of a sent firing"
        );
        assert!(n.decide(&crit_res, 14).is_none(), "only once");
    }

    #[test]
    fn transitions_in_progress_are_not_sent() {
        let mut n = Notifier::new(Policy::default());
        let a = alert(
            Severity::Warning,
            "in-transition",
            Some("p"),
            AlertState::Firing,
        );
        assert!(n.decide(&a, 1).is_none());
        let r = alert(
            Severity::Warning,
            "in-transition",
            Some("p"),
            AlertState::Resolved,
        );
        assert!(n.decide(&r, 2).is_none());
    }

    #[test]
    fn resolved_headline_says_it_once() {
        let mut a = alert(
            Severity::Warning,
            "module-without-patch",
            Some("p"),
            AlertState::Resolved,
        );
        a.message = "resolved: module p is loaded".into();
        assert_eq!(a.headline("h"), "[RESOLVED] h: module p is loaded");
    }

    #[test]
    fn events_cool_down() {
        let mut n = Notifier::new(Policy::default());
        let ev = alert(Severity::Critical, "enable-failed", None, AlertState::Event);
        assert!(n.decide(&ev, 100).is_some());
        assert!(n.decide(&ev, 200).is_none());
        assert!(n.decide(&ev, 700).is_some());
    }

    #[test]
    fn hourly_cap_reports_what_it_held_back() {
        let mut n = Notifier::new(Policy {
            max_per_hour: 2,
            cooldown_secs: 0,
            ..Policy::default()
        });
        let ev = |c: &str| alert(Severity::Warning, c, None, AlertState::Event);
        assert!(n.decide(&ev("a"), 0).is_some());
        assert!(n.decide(&ev("b"), 1).is_some());
        assert!(n.decide(&ev("c"), 2).is_none());
        assert!(n.decide(&ev("d"), 3).is_none());
        let next = n.decide(&ev("e"), 3700).unwrap();
        assert_eq!(next.suppressed_before, 2);
    }

    #[test]
    fn bodies() {
        let s = Send {
            alert: alert(Severity::Critical, "enable-failed", None, AlertState::Event),
            suppressed_before: 0,
        };
        let g: serde_json::Value =
            serde_json::from_str(&webhook_body(&Target::Generic("u".into()), &s, "h1")).unwrap();
        assert_eq!(g["severity"], "critical");
        assert_eq!(g["state"], "event");
        assert_eq!(g["host"], "h1");
        let sl: serde_json::Value =
            serde_json::from_str(&webhook_body(&Target::Slack("u".into()), &s, "h1")).unwrap();
        assert_eq!(
            sl["text"],
            "[CRITICAL] h1: enable-failed message\nWhat to do: look at the stacks"
        );
        let tm: serde_json::Value =
            serde_json::from_str(&webhook_body(&Target::Teams("u".into()), &s, "h1")).unwrap();
        assert_eq!(
            tm["attachments"][0]["content"]["body"][0]["text"],
            "[CRITICAL] h1: enable-failed message\nWhat to do: look at the stacks"
        );
        assert_eq!(g["hint"], "look at the stacks");
        let m = mail_message(&["ops@example.invalid".into()], &s, "h1");
        assert!(m.starts_with(
            "To: ops@example.invalid\nSubject: [klp-watch] [CRITICAL] h1: enable-failed message\n"
        ));
        assert!(m.contains("\nWhat to do: look at the stacks\n"));
        let r = Send {
            alert: alert(
                Severity::Critical,
                "transition-stalled",
                Some("p"),
                AlertState::Resolved,
            ),
            suppressed_before: 3,
        };
        let sl: serde_json::Value =
            serde_json::from_str(&webhook_body(&Target::Slack("u".into()), &r, "h1")).unwrap();
        assert!(sl["text"].as_str().unwrap().starts_with("[RESOLVED] h1:"));
        assert!(
            !sl["text"].as_str().unwrap().contains("What to do"),
            "no advice on a resolution"
        );
        assert!(
            sl["text"]
                .as_str()
                .unwrap()
                .contains("3 earlier notification(s)")
        );
    }

    #[test]
    fn alerts_are_kept_apart_by_code_and_patch() {
        let mut n = Notifier::new(Policy::default());
        let ev = |code: &str, patch| alert(Severity::Critical, code, patch, AlertState::Event);
        assert!(n.decide(&ev("enable-failed", Some("p")), 100).is_some());
        // Another patch, or another code, is not held back by the first one's cool-down.
        assert!(n.decide(&ev("enable-failed", Some("q")), 101).is_some());
        assert!(n.decide(&ev("forced-transition", Some("p")), 102).is_some());
        assert!(n.decide(&ev("enable-failed", Some("p")), 103).is_none());
    }

    #[test]
    fn a_firing_alert_below_the_minimum_or_ok_is_not_sent() {
        let firing = |sev, code: &str| alert(sev, code, Some("p"), AlertState::Firing);
        let mut n = Notifier::new(Policy {
            min_severity: Severity::Critical,
            ..Policy::default()
        });
        assert!(
            n.decide(&firing(Severity::Warning, "module-without-patch"), 1)
                .is_none()
        );
        let mut n = Notifier::new(Policy {
            min_severity: Severity::Ok,
            ..Policy::default()
        });
        assert!(n.decide(&firing(Severity::Ok, "status"), 1).is_none());
        assert!(
            n.decide(&firing(Severity::Warning, "module-without-patch"), 2)
                .is_some()
        );
    }

    #[test]
    fn an_alert_record_becomes_an_alert() {
        let r = Record::Alert {
            wall_ns: 5,
            severity: Severity::Warning,
            code: "transition-stalled".into(),
            patch: Some("p".into()),
            message: "m".into(),
            state: AlertState::Firing,
            hint: Some("h".into()),
        };
        let a = Alert::from_record(&r).unwrap();
        assert_eq!(
            (
                a.severity,
                a.code.as_str(),
                a.patch.as_deref(),
                a.message.as_str(),
                a.state,
                a.wall_ns,
                a.hint.as_deref()
            ),
            (
                Severity::Warning,
                "transition-stalled",
                Some("p"),
                "m",
                AlertState::Firing,
                5,
                Some("h")
            )
        );
        let other = Record::Start {
            version: "x".into(),
            kernel: "x".into(),
            wall_ns: 0,
        };
        assert!(Alert::from_record(&other).is_none());
    }

    #[test]
    fn mail_subject_has_no_line_breaks() {
        let mut a = alert(Severity::Critical, "enable-failed", None, AlertState::Event);
        a.message = "first\nsecond\r".into();
        let s = Send {
            alert: a,
            suppressed_before: 0,
        };
        let m = mail_message(&["ops@example.invalid".into()], &s, "h1");
        assert!(
            m.contains("\nSubject: [klp-watch] [CRITICAL] h1: firstsecond\n"),
            "{m}"
        );
    }
}
