//! logsift: read your own web server and SSH logs and say what looks wrong. It only reads the
//! files it is given. It never blocks, bans, runs or fetches anything, and it never prints
//! what an attacker typed (only a short label), a failed user name, or a cookie.

pub mod about;
pub mod auth;
pub mod demo;
pub mod detect;
pub mod formats;
pub mod input;
pub mod pages;
pub mod report;
pub mod time;
pub mod web;

pub use kindware_core::text::clean;
pub use kindware_core::{Finding, Severity};

use std::io::BufRead;

/// The thresholds. A scan with other numbers finds other things, so they are options.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Different missing or refused paths from one address within `window` that make a scan.
    pub burst: usize,
    /// Seconds.
    pub window: i64,
    /// Server errors (5xx) in one minute that make a spike.
    pub spike: usize,
    /// Refused SSH logins from one address within `auth_window` that make guessing.
    pub fails: usize,
    /// Refused SSH logins from one address in all, however slow, that make guessing.
    pub slow: usize,
    /// Web sign-in attempts from one address within `auth_window` that make guessing.
    pub logins: usize,
    /// Seconds.
    pub auth_window: i64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            burst: 20,
            window: 60,
            spike: 30,
            fails: 5,
            slow: 50,
            logins: 20,
            auth_window: 600,
        }
    }
}

/// Up to three addresses, then how many more.
pub fn some(ips: &std::collections::BTreeSet<String>) -> String {
    let shown: Vec<&str> = ips.iter().take(3).map(String::as_str).collect();
    match ips.len().saturating_sub(shown.len()) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

/// Where a line is: the number of the file and of the line in it, from 1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct At {
    pub file: u32,
    pub line: u64,
}

/// The names of the files that were read, in the order they were read.
#[derive(Debug, Clone, Default)]
pub struct Files {
    names: Vec<String>,
}

impl Files {
    /// `access.log.1 line 42`.
    pub fn show(&self, at: At) -> String {
        match self.names.get(at.file as usize) {
            Some(name) => format!("{} line {}", clean(name, 200), at.line),
            None => format!("line {}", at.line),
        }
    }

    /// The same without the folders.
    pub fn short(&self, at: At) -> String {
        let s = self.show(at);
        s.rsplit(['/', '\\']).next().unwrap_or(&s).to_string()
    }
}

/// The longest line read; the rest of a longer line is dropped.
pub const MAX_LINE: usize = 64 * 1024;

/// Reads the next line into `out` (cut at `MAX_LINE`). False at the end of the input.
pub fn next_line<R: BufRead + ?Sized>(r: &mut R, out: &mut String) -> std::io::Result<bool> {
    out.clear();
    let mut buf: Vec<u8> = Vec::new();
    let mut any = false;
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        any = true;
        let (take, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if buf.len() < MAX_LINE {
            let room = MAX_LINE - buf.len();
            buf.extend_from_slice(&chunk[..take.min(room)]);
        }
        r.consume(take);
        if done {
            break;
        }
    }
    if !any {
        return Ok(false);
    }
    out.push_str(String::from_utf8_lossy(&buf).trim_end_matches(['\n', '\r']));
    Ok(true)
}

/// What one line is.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    Web(formats::Entry),
    Ssh(auth::Event),
    /// Understood, with nothing to judge in it (another program's line, a header).
    Other(Option<i64>),
    /// In no format this program knows.
    Unknown,
}

impl Line {
    pub fn time(&self) -> Option<i64> {
        match self {
            Line::Web(e) => Some(e.time),
            Line::Ssh(
                auth::Event::Failed { time, .. }
                | auth::Event::GaveUp { time, .. }
                | auth::Event::Accepted { time, .. },
            ) => Some(*time),
            Line::Other(t) => *t,
            Line::Unknown => None,
        }
    }
}

/// Tells lines apart by their shape. Every line is looked at on its own, so files can be
/// mixed; only an IIS log needs its header remembered.
#[derive(Debug, Clone)]
pub struct Reader {
    clock: time::Clock,
    iis: formats::Iis,
}

/// `web-1  | the line`, as `docker compose logs` shows it.
fn after_service_name(line: &str) -> Option<&str> {
    let (name, rest) = line.split_once(" | ").or_else(|| line.split_once("\t| "))?;
    let name = name.trim_end();
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    (!name.is_empty() && name.len() <= 64 && name.bytes().all(plain)).then_some(rest)
}

impl Reader {
    pub fn new(clock: time::Clock) -> Reader {
        Reader {
            clock,
            iis: formats::Iis::default(),
        }
    }

    pub fn read(&mut self, line: &str) -> Line {
        if self.iis.header(line) {
            return Line::Other(None);
        }
        if line.starts_with('{') {
            // Docker keeps every line of a container inside a line of its own
            return match formats::docker_line(line) {
                Some(inner) if !inner.starts_with('{') => self.read_text(&inner),
                Some(inner) => formats::parse_json(&inner).map_or(Line::Other(None), Line::Web),
                None => formats::parse_json(line).map_or(Line::Unknown, Line::Web),
            };
        }
        match self.read_text(line) {
            Line::Unknown => after_service_name(line).map_or(Line::Unknown, |inner| {
                match formats::parse_json(inner) {
                    Some(e) => Line::Web(e),
                    None => self.read_text(inner),
                }
            }),
            known => known,
        }
    }

    fn read_text(&mut self, line: &str) -> Line {
        if line.starts_with('[') {
            return match formats::parse_npm(line) {
                Some(e) => Line::Web(e),
                None => formats::npm_stream(line).map_or(Line::Unknown, |t| Line::Other(Some(t))),
            };
        }
        if let Some(e) = formats::parse_clf(line).or_else(|| self.iis.parse(line)) {
            return Line::Web(e);
        }
        match auth::parse_line(line, self.clock) {
            Some(auth::Syslog::Ssh(e)) => Line::Ssh(e),
            // a web server that logs to the journal: the message is the log line
            Some(auth::Syslog::Other(t, msg)) => formats::parse_json(msg)
                .or_else(|| formats::parse_clf(msg))
                .or_else(|| formats::parse_npm(msg))
                .map_or(Line::Other(Some(t)), Line::Web),
            None => Line::Unknown,
        }
    }
}

/// `access.log`, `access.log.1`, `access.log.2.gz` and `access.log-20261219` are one log.
pub fn log_family(name: &str) -> &str {
    let mut s = name;
    loop {
        let before = s;
        for end in [".gz", ".log", ".txt"] {
            s = s.strip_suffix(end).unwrap_or(s);
        }
        let digits = s.len() - s.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let bare = &s[..s.len() - digits];
        // `.1` is a rotation and six digits or more are a date; `site2` is another site
        if digits > 0 && (digits >= 6 || bare.ends_with('.')) {
            s = bare.trim_end_matches(['.', '-', '_']);
        }
        if s.is_empty() {
            return name;
        }
        if s == before {
            return s;
        }
    }
}

#[derive(Debug, Default)]
pub struct Analysis {
    pub lines: u64,
    pub web_lines: u64,
    pub auth_lines: u64,
    /// Understood, but neither a web request nor a login.
    pub other_lines: u64,
    pub not_understood: u64,
    /// Older than `--since`.
    pub too_old: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub notes: Vec<String>,
    pub findings: Vec<Finding>,
    /// Files in which nothing was understood.
    pub strange: Vec<String>,
    /// For `--about`.
    pub about: Option<about::About>,
    /// What the serious findings are about.
    pub reported: std::collections::BTreeSet<detect::Place>,
}

/// One file while it is read.
#[derive(Default)]
struct Current {
    lines: u64,
    unknown: u64,
    family: u32,
}

pub struct Analyzer {
    reader: Reader,
    since: Option<i64>,
    web: detect::Detector,
    auth: auth::Detector,
    files: Files,
    families: Vec<String>,
    current: Current,
    /// Lines of the files in which nothing was understood.
    strange_lines: u64,
    done: Analysis,
}

impl Analyzer {
    /// `since`: lines older than this time are left out.
    pub fn new(limits: Limits, clock: time::Clock, since: Option<i64>) -> Analyzer {
        Analyzer {
            reader: Reader::new(clock),
            since,
            web: detect::Detector::new(limits.clone()),
            auth: auth::Detector::new(limits),
            files: Files::default(),
            families: Vec::new(),
            current: Current::default(),
            strange_lines: 0,
            done: Analysis::default(),
        }
    }

    /// Also collect everything one address did.
    pub fn about(&mut self, ip: &str) {
        self.done.about = Some(about::About::new(ip));
    }

    /// The lines from here on are from this file.
    pub fn file(&mut self, name: &str) {
        self.end_file();
        self.files.names.push(name.to_string());
        let family = log_family(name);
        let i = self.families.iter().position(|f| f == family);
        self.current.family = i.unwrap_or_else(|| {
            self.families.push(family.to_string());
            self.families.len() - 1
        }) as u32;
    }

    fn end_file(&mut self) {
        let c = std::mem::take(&mut self.current);
        if c.lines > 0
            && c.unknown == c.lines
            && let Some(name) = self.files.names.last()
        {
            self.done.strange.push(clean(name, 200));
            self.strange_lines += c.lines;
        }
    }

    /// One log line, of any kind.
    pub fn feed(&mut self, line: &str) {
        self.current.lines += 1;
        if line.trim().is_empty() {
            // counted for the line number, and understood
            return;
        }
        let at = At {
            file: (self.files.names.len() as u32).saturating_sub(1),
            line: self.current.lines,
        };
        let d = &mut self.done;
        d.lines += 1;
        let l = self.reader.read(line);
        if let Some(t) = l.time() {
            if self.since.is_some_and(|s| t < s) {
                d.too_old += 1;
                return;
            }
            d.first = Some(d.first.map_or(t, |f| f.min(t)));
            d.last = Some(d.last.map_or(t, |f| f.max(t)));
        }
        if let Some(a) = &mut d.about {
            a.add(&l, at, self.current.family);
        }
        match l {
            Line::Web(e) => {
                d.web_lines += 1;
                self.web.add(&e, at, self.current.family);
            }
            Line::Ssh(e) => {
                d.auth_lines += 1;
                self.auth.add(e, at);
            }
            Line::Other(_) => d.other_lines += 1,
            Line::Unknown => {
                d.not_understood += 1;
                self.current.unknown += 1;
            }
        }
    }

    pub fn finish(mut self) -> (Analysis, Files) {
        self.end_file();
        let mut d = self.done;
        if self.web.capped() || self.auth.capped() {
            d.notes.push("some tables were full: very many different addresses or paths, so a few were not tracked".to_string());
        }
        let (totals, mut findings) = self.web.finish(&self.files);
        let (ssh_guessing, more) = self.auth.finish(&self.files);
        findings.extend(more);
        if let Some(ip) = &totals.proxy {
            d.notes.push(format!(
                "nearly every request comes from {ip}, a private address: the log shows your proxy, not the visitors. Let the web server log the visitor's address, or findings about addresses mean little"
            ));
        }
        if !d.strange.is_empty() && d.not_understood < d.lines {
            let shown = d.strange.iter().take(5).cloned().collect::<Vec<_>>();
            let more = d.strange.len() - shown.len();
            d.notes.push(format!(
                "not a web or SSH log that logsift knows, so nothing was judged in: {}{}",
                shown.join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                }
            ));
        }
        // the files above are told already
        let mixed = d.not_understood - self.strange_lines;
        if mixed * 2 > d.lines - self.strange_lines {
            d.notes.push("more than half of the lines are in a format logsift does not know, so this says little about them".to_string());
        }
        let quiet: Vec<String> = [
            (totals.scanners, "scanned the site"),
            (totals.guessing, "guessed passwords at a web login"),
            (ssh_guessing, "guessed SSH logins"),
        ]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        if !quiet.is_empty() {
            d.notes.push(format!(
                "the usual background noise, by number of addresses: {} (--min-severity low lists them)",
                quiet.join(", ")
            ));
        }
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.kind.cmp(b.kind))
                .then(a.subject.cmp(&b.subject))
                .then(a.distinguisher.cmp(&b.distinguisher))
        });
        findings.dedup_by(|a, b| a.id() == b.id());
        d.findings = findings;
        d.reported = totals.reported;
        (d, self.files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn lines_are_read_capped_and_cleaned() {
        let long = "a".repeat(MAX_LINE * 3);
        let text = format!("one\r\ntwo\n{long}\nlast");
        let mut r = Cursor::new(text.into_bytes());
        let mut s = String::new();
        let mut got = Vec::new();
        while next_line(&mut r, &mut s).unwrap() {
            got.push(s.clone());
        }
        assert_eq!(got.len(), 4);
        assert_eq!(got[0], "one");
        assert_eq!(got[1], "two");
        assert_eq!(got[2].len(), MAX_LINE);
        assert_eq!(got[3], "last");
    }

    #[test]
    fn each_line_is_known_by_its_shape() {
        let mut r = Reader::new(time::Clock::fixed(2026));
        let json = r#"{"ts":1797674400.5,"request":{"remote_ip":"203.0.113.9","method":"GET","uri":"/"},"size":1,"status":200}"#;
        assert!(matches!(r.read(json), Line::Web(_)));
        // the same line as the journal shows it
        let journal = format!("2026-12-19T10:00:00+0000 srv caddy[5]: {json}");
        assert!(matches!(r.read(&journal), Line::Web(_)));
        let clf = "203.0.113.9 - - [19/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1";
        assert!(matches!(r.read(clf), Line::Web(_)));
        assert!(matches!(
            r.read("Dec 19 10:00:00 h sshd[1]: Invalid user x from 203.0.113.9 port 1"),
            Line::Ssh(_)
        ));
        assert!(matches!(
            r.read("Dec 19 10:00:00 h cron[1]: x"),
            Line::Other(Some(_))
        ));
        assert_eq!(r.read("-- Journal begins --"), Line::Unknown);
        let iis = "2026-12-19 10:00:00 GET / 203.0.113.9 200";
        assert_eq!(r.read(iis), Line::Unknown);
        r.read("#Fields: date time cs-method cs-uri-stem c-ip sc-status");
        assert!(matches!(r.read(iis), Line::Web(_)));
    }

    #[test]
    fn since_leaves_old_lines_out() {
        let t = time::parse_clf("19/Dec/2026:00:00:00 +0000");
        let mut a = Analyzer::new(Limits::default(), time::Clock::fixed(2026), t);
        for day in [17, 18, 19] {
            a.feed(&format!(
                "203.0.113.9 - - [{day}/Dec/2026:10:00:00 +0000] \"GET /.env HTTP/1.1\" 200 1"
            ));
        }
        let (r, _) = a.finish();
        assert_eq!((r.lines, r.too_old, r.web_lines), (3, 2, 1));
        assert!(r.findings[0].detail.contains("in 1 request"));
    }

    #[test]
    fn rotated_parts_are_one_log_and_other_sites_are_not() {
        for (name, family) in [
            ("access.log", "access"),
            ("access.log.1", "access"),
            ("access.log.12.gz", "access"),
            ("/var/log/access.log-20261219.gz", "/var/log/access"),
            ("C:\\logs\\W3SVC1\\u_ex261219.log", "C:\\logs\\W3SVC1\\u_ex"),
            ("site2.log", "site2"),
            ("site2.log.3", "site2"),
            ("proxy-host-7_access.log", "proxy-host-7_access"),
            (".log", ".log"),
        ] {
            assert_eq!(log_family(name), family, "{name}");
        }
    }

    #[test]
    fn lines_that_docker_wrapped() {
        let mut r = Reader::new(time::Clock::fixed(2026));
        let clf = "203.0.113.9 - - [19/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1";
        let want = r.read(clf);
        assert!(matches!(want, Line::Web(_)));
        let wrapped = serde_json::json!({
            "log": format!("{clf}\n"), "stream": "stdout", "time": "2026-12-19T10:00:01.1Z"
        });
        assert_eq!(r.read(&wrapped.to_string()), want);
        assert_eq!(r.read(&format!("web-1  | {clf}")), want);
        let app = r#"{"log":"{\"msg\":\"started\"}\n","stream":"stdout","time":"x"}"#;
        assert_eq!(r.read(app), Line::Other(None));
        assert_eq!(r.read("some words | and more"), Line::Unknown);
    }
}
