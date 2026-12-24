//! SSH login attempts from an `auth.log` or `journalctl -u ssh` text, and what looks like
//! guessing passwords. Failed user names are never printed (people type passwords there).
//!
//! A server that only accepts keys never logs "Failed password". There, guessing shows up as
//! "Invalid user", "Connection closed by authenticating user" and "maximum authentication
//! attempts exceeded", so those count too, once per connection.

use crate::formats::address;
use crate::time::{self, Clock};
use crate::{At, Files, Finding, Limits, Severity, clean};
use kindware_core::baseline::fnv1a;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// One refused password or key.
    Failed {
        ip: String,
        port: u16,
        /// Hash of the user name, so different names can be counted without keeping them.
        user: u64,
        time: i64,
        /// More than one when the log says "message repeated N times".
        times: u32,
    },
    /// A connection that tried to log in and did not, from a line about the connection.
    GaveUp {
        ip: String,
        port: u16,
        user: u64,
        time: i64,
    },
    Accepted {
        ip: String,
        user: String,
        method: String,
        time: i64,
    },
}

/// A line that starts with a time and names a process.
#[derive(Debug, PartialEq, Eq)]
pub enum Syslog<'a> {
    Ssh(Event),
    /// Understood, and not about a login: its time and the message after `process: `.
    Other(i64, &'a str),
}

/// `IP port N ...` at the start.
fn address_port(s: &str) -> Option<(String, u16)> {
    let mut w = s.split_whitespace();
    let ip = address(w.next()?)?;
    let port = match (w.next(), w.next()) {
        (Some("port"), Some(p)) => p.parse().ok()?,
        _ => return None,
    };
    Some((ip, port))
}

/// `USER from IP port N ...`. The user name is whatever the stranger typed, and it may itself
/// contain ` from 192.0.2.1 port 22`, to put the blame on someone else. sshd writes the real
/// address after it, so the last ` from ` is the true one.
fn user_from(s: &str) -> Option<(u64, String, u16)> {
    let (user, rest) = s.rsplit_once(" from ")?;
    let (ip, port) = address_port(rest)?;
    Some((fnv1a(user), ip, port))
}

/// `USER IP port N`, the order sshd uses in lines about a connection. Read from the end for
/// the same reason.
fn user_then_address(s: &str) -> Option<(u64, String, u16)> {
    let s = s.strip_suffix(" [preauth]").unwrap_or(s);
    let (rest, port) = s.rsplit_once(" port ")?;
    let port = port.split(':').next()?.trim().parse().ok()?;
    let (user, ip) = rest.rsplit_once(' ')?;
    Some((fnv1a(user), address(ip)?, port))
}

fn ssh_event(msg: &str, time: i64) -> Option<Event> {
    if let Some(rest) = msg.strip_prefix("message repeated ") {
        let (n, rest) = rest.split_once(" times: [ ")?;
        let mut e = ssh_event(rest.trim_end().trim_end_matches(']').trim_end(), time)?;
        if let Event::Failed { times, .. } = &mut e {
            *times = n.parse().ok()?;
        }
        return Some(e);
    }
    if let Some(m) = msg.strip_prefix("Failed ") {
        let m = m.split_once(' ')?.1.strip_prefix("for ")?;
        let (user, ip, port) = user_from(m.strip_prefix("invalid user ").unwrap_or(m))?;
        return Some(Event::Failed {
            ip,
            port,
            user,
            time,
            times: 1,
        });
    }
    if let Some(m) = msg.strip_prefix("Accepted ") {
        // a real account name has no spaces, but a certificate's name later in the line may
        // hold anything, so here the first " from " is the true one
        let (method, m) = m.split_once(' ')?;
        let (user, m) = m.strip_prefix("for ")?.split_once(" from ")?;
        return Some(Event::Accepted {
            ip: address_port(m)?.0,
            user: clean(user, 32),
            method: clean(method, 24),
            time,
        });
    }
    let (user, ip, port) = if let Some(m) = msg.strip_prefix("Invalid user ") {
        user_from(m)?
    } else if let Some(m) = msg.strip_prefix("error: maximum authentication attempts exceeded for ")
    {
        user_from(m.strip_prefix("invalid user ").unwrap_or(m))?
    } else {
        let m = [
            "Connection closed by ",
            "Connection reset by ",
            "Disconnected from ",
            "Disconnecting ",
        ]
        .iter()
        .find_map(|p| msg.strip_prefix(p))?;
        let m = m
            .strip_prefix("authenticating user ")
            .or_else(|| m.strip_prefix("invalid user "))?;
        user_then_address(m)?
    };
    Some(Event::GaveUp {
        ip,
        port,
        user,
        time,
    })
}

/// A syslog or journal line such as
/// `Dec 19 10:00:00 host sshd[812]: Failed password for x from 192.0.2.4 port 5 ssh2`.
pub fn parse_line(line: &str, clock: Clock) -> Option<Syslog<'_>> {
    let (time, rest) = time::parse_stamp(line, clock)?;
    // `host process[pid]: message`; OpenSSH 9.8 and later logs as sshd-session or sshd-auth
    let Some((process, msg)) = rest
        .split_once(' ')
        .and_then(|(_host, tail)| tail.split_once(": "))
    else {
        return Some(Syslog::Other(time, ""));
    };
    let name = process.split('[').next().unwrap_or(process);
    if (name == "sshd" || name.starts_with("sshd-"))
        && let Some(e) = ssh_event(msg, time)
    {
        return Some(Syslog::Ssh(e));
    }
    Some(Syslog::Other(time, msg))
}

#[derive(Default)]
struct IpState {
    /// Times of recent failures, within `auth_window`.
    recent: VecDeque<i64>,
    /// Failures since the last login that worked, within a day of each other.
    streak: u64,
    last: i64,
    total: u64,
    users: HashSet<u64>,
    /// The connection seen last, and whether it was counted from a line about the connection
    /// (so the first "Failed" line of the same connection is the same attempt).
    connection: Option<(u16, bool)>,
    /// When the first burst started and the most failures seen in the window.
    flagged: Option<(i64, usize)>,
}

/// Attempts at one user name from everywhere, on one day (UTC) and the day before it.
#[derive(Default)]
struct Name {
    day: i64,
    today: (u64, HashSet<u64>),
    before: (u64, HashSet<u64>),
}

impl Name {
    /// Makes `day` the current day, unless the line is older than that.
    fn turn(&mut self, day: i64) {
        if day > self.day {
            let last = std::mem::take(&mut self.today);
            self.before = if day == self.day + 1 {
                last
            } else {
                Default::default()
            };
            self.day = day;
        }
    }
}

/// Logins that worked, for one address, user and method.
struct Login {
    n: u64,
    first: i64,
    last: i64,
    at: At,
}

/// So many refused attempts at one name, from so many other addresses, are guessing that is
/// spread out to stay under the limit for one address.
const NAME_TRIES: u64 = 20;
const NAME_FROM: usize = 5;
const MAX_NAMES: usize = 50_000;
const MAX_LOGINS: usize = 10_000;

const MAX_IPS: usize = 100_000;
const MAX_USERS: usize = 1_000;
const MAX_REPEAT: u32 = 10_000;
/// Failures older than this say nothing about a login that works now.
const FORGET: i64 = 86_400;

pub struct Detector {
    limits: Limits,
    per_ip: BTreeMap<String, IpState>,
    names: HashMap<u64, Name>,
    logins: BTreeMap<(String, String, String), Login>,
    after: BTreeMap<(String, String), (Severity, &'static str, String, At)>,
    capped: bool,
}

impl Detector {
    pub fn new(limits: Limits) -> Detector {
        Detector {
            limits,
            per_ip: BTreeMap::new(),
            names: HashMap::new(),
            logins: BTreeMap::new(),
            after: BTreeMap::new(),
            capped: false,
        }
    }

    pub fn capped(&self) -> bool {
        self.capped
    }

    fn failed(&mut self, ip: String, port: u16, user: u64, time: i64, times: u32, named: bool) {
        if !self.per_ip.contains_key(&ip) && self.per_ip.len() >= MAX_IPS {
            self.capped = true;
            return;
        }
        let from = fnv1a(&ip);
        let st = self.per_ip.entry(ip).or_default();
        if st.users.len() < MAX_USERS {
            st.users.insert(user);
        }
        let mut times = times.min(MAX_REPEAT);
        match st.connection {
            // a second line about a connection that is counted already
            Some((p, _)) if p == port && !named => return,
            // the password of a connection that "Invalid user" announced
            Some((p, true)) if p == port => times -= 1,
            _ => {}
        }
        st.connection = Some((port, !named));
        if times == 0 {
            return;
        }
        if self.names.len() < MAX_NAMES || self.names.contains_key(&user) {
            let name = self.names.entry(user).or_default();
            let day = time.div_euclid(FORGET);
            name.turn(day);
            let (n, ips) = if day == name.day {
                &mut name.today
            } else {
                &mut name.before
            };
            *n += u64::from(times);
            if ips.len() < MAX_USERS {
                ips.insert(from);
            }
        } else {
            self.capped = true;
        }
        // an older file read after a newer one starts over
        if time < st.last - self.limits.auth_window {
            st.recent.clear();
        }
        if (time - st.last).abs() > FORGET {
            st.streak = 0;
        }
        st.last = time;
        st.total += u64::from(times);
        st.streak += u64::from(times);
        for _ in 0..times {
            st.recent.push_back(time);
        }
        while st
            .recent
            .front()
            .is_some_and(|t| *t < time - self.limits.auth_window)
        {
            st.recent.pop_front();
        }
        while st.recent.len() > MAX_REPEAT as usize {
            st.recent.pop_front();
        }
        if st.recent.len() >= self.limits.fails {
            let start = st.recent.front().copied().unwrap_or(time);
            st.flagged = Some(match st.flagged {
                None => (start, st.recent.len()),
                Some((t, n)) => (t, n.max(st.recent.len())),
            });
        }
    }

    pub fn add(&mut self, e: Event, at: At) {
        match e {
            Event::Failed {
                ip,
                port,
                user,
                time,
                times,
            } => self.failed(ip, port, user, time, times, true),
            Event::GaveUp {
                ip,
                port,
                user,
                time,
            } => self.failed(ip, port, user, time, 1, false),
            Event::Accepted {
                ip,
                user,
                method,
                time,
            } => self.accepted(ip, user, method, time, at),
        }
    }

    fn accepted(&mut self, ip: String, user: String, method: String, time: i64, at: At) {
        let key = (ip.clone(), user.clone(), method.clone());
        if self.logins.len() < MAX_LOGINS || self.logins.contains_key(&key) {
            let l = self.logins.entry(key).or_insert(Login {
                n: 0,
                first: time,
                last: time,
                at,
            });
            l.n += 1;
            l.first = l.first.min(time);
            l.last = l.last.max(time);
        } else {
            self.capped = true;
        }

        let (mut streak, mut last) = (0, time);
        if let Some(st) = self.per_ip.get_mut(&ip) {
            streak = std::mem::take(&mut st.streak);
            last = st.last;
        }
        let when = time::show(time);
        // a password can be guessed; a key cannot, so a key login is almost certainly its owner
        let by_key = method == "publickey" || method.starts_with("gssapi");
        let told = if streak >= self.limits.fails as u64 && (0..=FORGET).contains(&(time - last)) {
            if by_key {
                (
                    Severity::Info,
                    "ssh-key-login-after-failures",
                    format!(
                        "user {user} logged in with a key at {when} after {streak} refused attempts from the same address. A key cannot be guessed, so this is most likely you"
                    ),
                )
            } else {
                (
                    Severity::High,
                    "ssh-success-after-failures",
                    format!(
                        "user {user} logged in with {method} at {when} after {streak} refused attempts from the same address within a day. If that was not you, change the password and look at what the session did"
                    ),
                )
            }
        } else if !by_key && let Some((n, others)) = self.guessed_elsewhere(&user, &ip, time) {
            (
                Severity::Medium,
                "ssh-login-to-guessed-name",
                format!(
                    "user {user} logged in with {method} at {when}, while {others} other addresses were guessing at that name ({n} refused attempts that day and the day before). If this address is not yours, change the password now; if it is, log in with a key and switch passwords off"
                ),
            )
        } else {
            return;
        };
        let (severity, kind, detail) = told;
        self.after
            .entry((ip, user))
            .and_modify(|old| {
                if severity > old.0 {
                    *old = (severity, kind, detail.clone(), at);
                }
            })
            .or_insert((severity, kind, detail.clone(), at));
    }

    /// Refused attempts at this name from other addresses, when they are many.
    fn guessed_elsewhere(&mut self, user: &str, ip: &str, time: i64) -> Option<(u64, usize)> {
        let name = self.names.get_mut(&fnv1a(user))?;
        name.turn(time.div_euclid(FORGET));
        let ips: HashSet<u64> = name.today.1.union(&name.before.1).copied().collect();
        let others = ips.len() - usize::from(ips.contains(&fnv1a(ip)));
        let n = name.today.0 + name.before.0;
        (n >= NAME_TRIES && others >= NAME_FROM).then_some((n, others))
    }

    /// Addresses that guessed, and the findings.
    pub fn finish(self, files: &Files) -> (usize, Vec<Finding>) {
        let mut v = Vec::new();
        for ((ip, user), (severity, kind, detail, at)) in self.after {
            let detail = format!("{detail}. Line: {}", files.show(at));
            v.push(Finding::new(severity, kind, ip, detail).distinguished_by(user));
        }
        for ((ip, user, method), l) in self.logins {
            let when = if l.n == 1 {
                format!("once, at {}", time::show(l.first))
            } else {
                format!(
                    "{} times, {} to {}",
                    l.n,
                    time::show(l.first),
                    time::show(l.last)
                )
            };
            v.push(
                Finding::new(
                    Severity::Info,
                    "ssh-login",
                    ip,
                    format!(
                        "user {user} logged in with {method} {when}. First: {}",
                        files.show(l.at)
                    ),
                )
                .distinguished_by(format!("{user}|{method}")),
            );
        }
        let mut guessing = 0;
        for (ip, st) in self.per_ip {
            let slow = st.total >= self.limits.slow as u64;
            let how = match st.flagged {
                Some((t, n)) => format!(
                    "{n} refused attempts within {} s, from {}",
                    self.limits.auth_window,
                    time::show(t)
                ),
                None if slow => "slowly, staying under the burst limit".to_string(),
                None => continue,
            };
            guessing += 1;
            v.push(Finding::new(
                Severity::Low,
                "ssh-guessing",
                ip,
                format!(
                    "{how} ({} in all, {} different user names)",
                    st.total,
                    st.users.len()
                ),
            ));
        }
        (guessing, v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Y: Clock = Clock {
        year: time::Year::Fixed(2026),
        zone: 0,
    };

    fn ssh(msg: &str) -> Option<Event> {
        match parse_line(&format!("Dec 19 10:00:00 vps sshd[812]: {msg}"), Y) {
            Some(Syslog::Ssh(e)) => Some(e),
            _ => None,
        }
    }

    fn who(e: &Event) -> (&str, u16) {
        match e {
            Event::Failed { ip, port, .. } | Event::GaveUp { ip, port, .. } => (ip, *port),
            Event::Accepted { ip, .. } => (ip, 0),
        }
    }

    #[test]
    fn every_kind_of_line() {
        for (msg, ip, port) in [
            (
                "Failed password for root from 203.0.113.5 port 4242 ssh2",
                "203.0.113.5",
                4242,
            ),
            (
                "Failed password for invalid user admin from 2001:db8::5 port 1 ssh2",
                "2001:db8::5",
                1,
            ),
            (
                "Failed keyboard-interactive/pam for root from 203.0.113.5 port 2 ssh2",
                "203.0.113.5",
                2,
            ),
            (
                "Invalid user admin from 203.0.113.5 port 3",
                "203.0.113.5",
                3,
            ),
            ("Invalid user  from 203.0.113.5 port 4", "203.0.113.5", 4),
            (
                "error: maximum authentication attempts exceeded for invalid user x from 203.0.113.5 port 5 ssh2 [preauth]",
                "203.0.113.5",
                5,
            ),
            (
                "error: maximum authentication attempts exceeded for root from 203.0.113.5 port 6 ssh2 [preauth]",
                "203.0.113.5",
                6,
            ),
            (
                "Connection closed by authenticating user root 203.0.113.5 port 7 [preauth]",
                "203.0.113.5",
                7,
            ),
            (
                "Connection reset by invalid user x 203.0.113.5 port 8 [preauth]",
                "203.0.113.5",
                8,
            ),
            (
                "Disconnecting authenticating user root 203.0.113.5 port 9: Too many authentication failures [preauth]",
                "203.0.113.5",
                9,
            ),
            (
                "Disconnected from invalid user  203.0.113.5 port 10 [preauth]",
                "203.0.113.5",
                10,
            ),
        ] {
            let e = ssh(msg).unwrap_or_else(|| panic!("not understood: {msg}"));
            assert_eq!(who(&e), (ip, port), "{msg}");
        }
        let e = ssh(
            "Accepted publickey for lazyfrog from 203.0.113.5 port 4242 ssh2: ED25519 SHA256:x",
        )
        .unwrap();
        assert!(
            matches!(e, Event::Accepted { ref user, ref method, .. } if user == "lazyfrog" && method == "publickey")
        );
        let e = ssh(
            "message repeated 4 times: [ Failed password for root from 203.0.113.5 port 22 ssh2]",
        )
        .unwrap();
        assert!(
            matches!(
                e,
                Event::Failed {
                    times: 4,
                    port: 22,
                    ..
                }
            ),
            "{e:?}"
        );
        // lines that are not about a login attempt
        for no in [
            "Connection closed by 203.0.113.5 port 1",
            "Server listening on 0.0.0.0 port 22.",
            "pam_unix(sshd:session): session opened for user x(uid=1000) by x(uid=0)",
            "Failed password for x from not-an-address port 1",
        ] {
            assert_eq!(ssh(no), None, "{no}");
        }
        assert!(matches!(
            parse_line(
                "Dec 19 10:00:00 vps cron[1]: Failed password for x from 1.2.3.4 port 1",
                Y
            ),
            Some(Syslog::Other(..))
        ));
        assert!(parse_line("garbage", Y).is_none());
    }

    #[test]
    fn newer_openssh_names_the_process_sshd_session() {
        for l in [
            "2026-12-18T00:28:26+00:00 srv sshd-session[1356]: Accepted password for root from 203.0.113.5 port 59132 ssh2",
            "2026-12-18T00:28:26+0000 srv sshd-session[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
        ] {
            assert!(matches!(parse_line(l, Y), Some(Syslog::Ssh(_))), "{l}");
        }
    }

    #[test]
    fn a_user_name_cannot_put_the_blame_on_another_address() {
        for msg in [
            "Failed password for invalid user x from 192.0.2.1 port 22 ssh2 from 203.0.113.66 port 9 ssh2",
            "Invalid user x from 192.0.2.1 port 22 from 203.0.113.66 port 9",
            "Connection closed by invalid user root 192.0.2.1 port 22 203.0.113.66 port 9 [preauth]",
        ] {
            assert_eq!(who(&ssh(msg).unwrap()), ("203.0.113.66", 9), "{msg}");
        }
    }

    fn fail(ip: &str, port: u16, t: i64, user: &str) -> Event {
        Event::Failed {
            ip: ip.into(),
            port,
            user: fnv1a(user),
            time: t,
            times: 1,
        }
    }

    fn login(ip: &str, t: i64, method: &str) -> Event {
        Event::Accepted {
            ip: ip.into(),
            user: "lazyfrog".into(),
            method: method.into(),
            time: t,
        }
    }

    fn run(events: Vec<Event>) -> Vec<Finding> {
        let mut d = Detector::new(Limits::default());
        for e in events {
            d.add(e, At::default());
        }
        let mut f = d.finish(&Files::default()).1;
        f.retain(|f| f.kind != "ssh-login");
        f
    }

    #[test]
    fn guessing_and_then_getting_in() {
        let mut v: Vec<Event> = (0..6u16)
            .map(|i| fail("203.0.113.5", i, 1000 + i64::from(i) * 5, &format!("u{i}")))
            .collect();
        v.push(login("203.0.113.5", 1100, "password"));
        // one typo and then the right password is nothing
        v.push(fail("203.0.113.6", 1, 1000, "me"));
        v.push(login("203.0.113.6", 1010, "password"));
        let f = run(v);
        let k: Vec<_> = f
            .iter()
            .map(|f| (f.kind, f.subject.as_str(), f.severity))
            .collect();
        assert_eq!(
            k,
            [
                ("ssh-success-after-failures", "203.0.113.5", Severity::High),
                ("ssh-guessing", "203.0.113.5", Severity::Low)
            ]
        );
        assert!(
            f[1].detail.contains("6 different user names"),
            "{}",
            f[1].detail
        );
        assert!(
            !format!("{f:?}").contains("u3"),
            "failed names are never printed"
        );
    }

    #[test]
    fn a_key_login_after_failures_is_only_information() {
        let mut v: Vec<Event> = (0..6).map(|i| fail("203.0.113.5", i, 1000, "x")).collect();
        v.push(login("203.0.113.5", 1100, "publickey"));
        let f = run(v);
        assert!(f.iter().all(|f| f.severity < Severity::Medium), "{f:?}");
        assert!(f.iter().any(|f| f.kind == "ssh-key-login-after-failures"));
    }

    #[test]
    fn typos_spread_over_weeks_do_not_make_a_login_suspicious() {
        let mut v = Vec::new();
        for day in 0..10 {
            v.push(fail("203.0.113.7", 5, day * 3 * 86_400, "me"));
            v.push(login("203.0.113.7", day * 3 * 86_400 + 5, "password"));
        }
        assert_eq!(run(v), []);
        // and without the logins in between
        let mut v: Vec<Event> = (0..10)
            .map(|d| fail("203.0.113.7", d as u16, d * 3 * 86_400, "me"))
            .collect();
        v.push(login("203.0.113.7", 28 * 86_400, "password"));
        assert_eq!(run(v), []);
    }

    #[test]
    fn one_connection_is_one_attempt_however_many_lines_it_writes() {
        let mut d = Detector::new(Limits::default());
        let gave = |port| Event::GaveUp {
            ip: "203.0.113.5".into(),
            port,
            user: 1,
            time: 1000,
        };
        // "Invalid user", its password, and the two closing lines: one attempt
        d.add(gave(1), At::default());
        d.add(fail("203.0.113.5", 1, 1000, "x"), At::default());
        d.add(gave(1), At::default());
        d.add(gave(1), At::default());
        assert_eq!(d.per_ip["203.0.113.5"].total, 1);
        // a second password on the same connection is a second attempt
        d.add(fail("203.0.113.5", 1, 1001, "x"), At::default());
        assert_eq!(d.per_ip["203.0.113.5"].total, 2);
        // a server that only takes keys writes no "Failed" line at all
        for p in 2..6 {
            d.add(gave(p), At::default());
            d.add(gave(p), At::default());
        }
        assert_eq!(d.per_ip["203.0.113.5"].total, 6);
        let (n, f) = d.finish(&Files::default());
        assert_eq!((n, f[0].kind), (1, "ssh-guessing"));
    }

    #[test]
    fn slow_guessing_is_seen_by_its_total() {
        let few = (0..40u16).map(|i| fail("203.0.113.7", i, i64::from(i) * 3600, "x"));
        assert_eq!(run(few.collect()), []);
        let many = (0..60u16).map(|i| fail("203.0.113.7", i, i64::from(i) * 3600, "x"));
        let f = run(many.collect());
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("slowly"), "{}", f[0].detail);
    }

    #[test]
    fn guessing_from_everywhere_and_then_a_login_from_somewhere_new() {
        let guesses = |per_ip: u16| -> Vec<Event> {
            (0..30u16)
                .map(|i| {
                    fail(
                        &format!("203.0.113.{}", 1 + i / per_ip),
                        i,
                        i64::from(i) * 600,
                        "lazyfrog",
                    )
                })
                .collect()
        };
        let mut v = guesses(3);
        v.push(login("198.51.100.5", 20_000, "password"));
        let f = run(v);
        let hit = f
            .iter()
            .find(|f| f.kind == "ssh-login-to-guessed-name")
            .unwrap();
        assert_eq!(
            (hit.severity, hit.subject.as_str()),
            (Severity::Medium, "198.51.100.5")
        );
        assert!(
            hit.detail.contains("10 other addresses") && hit.detail.contains("30 refused"),
            "{}",
            hit.detail
        );
        let none = |v| {
            assert!(
                run(v).iter().all(|f| f.severity < Severity::Medium),
                "nothing to tell"
            );
        };
        // a key, another name, days later, or one guesser only
        let mut v = guesses(3);
        v.push(login("198.51.100.5", 20_000, "publickey"));
        none(v);
        let mut v = guesses(3);
        v.push(Event::Accepted {
            ip: "198.51.100.5".into(),
            user: "bob".into(),
            method: "password".into(),
            time: 20_000,
        });
        none(v);
        let mut v = guesses(3);
        v.push(login("198.51.100.5", 4 * 86_400, "password"));
        none(v);
        let mut v = guesses(30);
        v.push(login("198.51.100.5", 20_000, "password"));
        none(v);
    }

    #[test]
    fn every_login_is_listed_once_per_address_user_and_method() {
        let mut d = Detector::new(Limits::default());
        for t in [500, 100, 900] {
            d.add(login("203.0.113.6", t, "publickey"), At::default());
        }
        d.add(login("203.0.113.6", 1000, "password"), At::default());
        let f = d.finish(&Files::default()).1;
        let list: Vec<_> = f.iter().map(|f| f.detail.as_str()).collect();
        assert_eq!(list.len(), 2, "{list:?}");
        assert!(list[0].contains("password once"), "{list:?}");
        assert!(
            list[1].contains("publickey 3 times, 1970-01-01 00:01:40 UTC"),
            "{list:?}"
        );
        assert_ne!(f[0].id(), f[1].id());
    }
}
