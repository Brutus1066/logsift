//! Judging a web server's log: probing, scanning, planted web shells, exploit attempts and
//! password guessing.
//!
//! The hard part is not finding probes, every public site is probed all day. It is telling
//! which of them got something. A site that answers "200 OK" with its normal page to any
//! address has not leaked its `.env`, so answers are judged by their size, for every site on
//! its own; `pages` learns what the normal page of a site looks like.

use crate::formats::Entry;
use crate::pages::{Is, Pages, Seen};
use crate::time;
use crate::web::{Class, exploit, full_of, login_route, probe, static_file};
use crate::{At, Files, Finding, Limits, Severity, clean, some};
use kindware_core::baseline::fnv1a;
use std::collections::btree_map::Entry as Slot;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// What came back for something, and to whom.
#[derive(Default, Clone)]
struct Tally {
    served: u64,
    redirected: u64,
    refused: u64,
    failed: u64,
    ips: BTreeSet<String>,
}

/// More addresses than this are counted, not kept.
const KEEP: usize = 50;

fn keep(set: &mut BTreeSet<String>, s: &str) {
    if set.len() < KEEP && !set.contains(s) {
        set.insert(s.to_string());
    }
}

impl Tally {
    fn add(&mut self, e: &Entry) {
        match e.status {
            200..300 => self.served += 1,
            300..400 => self.redirected += 1,
            500.. => self.failed += 1,
            _ => self.refused += 1,
        }
        keep(&mut self.ips, &e.ip);
    }

    fn merge(&mut self, other: Tally) {
        self.served += other.served;
        self.redirected += other.redirected;
        self.refused += other.refused;
        self.failed += other.failed;
        other.ips.iter().for_each(|ip| keep(&mut self.ips, ip));
    }

    fn all(&self) -> u64 {
        self.served + self.redirected + self.refused + self.failed
    }

    /// `3 refused, 1 redirected, 1 server error`.
    fn not_served(&self) -> String {
        let mut v = Vec::new();
        for (n, what) in [
            (self.refused, "refused"),
            (self.redirected, "redirected"),
            (self.failed, "server error"),
        ] {
            if n > 0 {
                v.push(format!("{n} {what}"));
            }
        }
        v.join(", ")
    }
}

/// One kind of 2xx answer for one path.
struct Sample {
    route: String,
    len: u64,
    size: Option<u64>,
    n: u64,
    ips: BTreeSet<String>,
    at: At,
}

/// Everything asked about one private file or folder of one site.
struct Group {
    class: Class,
    family: &'static str,
    tally: Tally,
    samples: Vec<Sample>,
    /// Different paths that got a 2xx answer.
    routes: HashSet<u64>,
    /// Answers beyond the samples.
    more: u64,
}

/// Samples kept for one group, and for one size within it.
const SAMPLES: usize = 200;
const SAMPLES_OF_A_SIZE: usize = 3;
const MAX_FILES: usize = 100_000;

impl Group {
    fn new(class: Class, family: &'static str) -> Group {
        Group {
            class,
            family,
            tally: Tally::default(),
            samples: Vec::new(),
            routes: HashSet::new(),
            more: 0,
        }
    }

    fn add(&mut self, e: &Entry, route: &str, key: u64, at: At) {
        self.tally.add(e);
        if !(200..300).contains(&e.status) {
            return;
        }
        if self.routes.len() < MAX_FILES {
            self.routes.insert(key);
        }
        let len = e.path.len() as u64;
        let mut same_size = 0;
        for s in &mut self.samples {
            if s.size == e.size {
                if s.len == len && s.route == route {
                    s.n += 1;
                    keep(&mut s.ips, &e.ip);
                    return;
                }
                same_size += 1;
            }
        }
        if same_size >= SAMPLES_OF_A_SIZE || self.samples.len() >= SAMPLES {
            self.more += 1;
            return;
        }
        self.samples.push(Sample {
            route: route.to_string(),
            len,
            size: e.size,
            n: 1,
            ips: BTreeSet::from([e.ip.clone()]),
            at,
        });
    }
}

/// The answers of an ordinary page.
#[derive(Default)]
struct Usual {
    n: u64,
    /// (length of the request, size of the answer), different ones only.
    seen: Vec<(u64, u64)>,
}

/// A page with this many sizes changes all the time, so its size proves nothing.
const VARIES: usize = 8;
/// A page must have been seen this often, always with one size, before another size means
/// something.
const STEADY: u64 = 3;

impl Usual {
    fn steady(&self) -> bool {
        self.n >= STEADY && self.seen.windows(2).all(|w| w[0].1 == w[1].1)
    }

    /// The usual answer, or one that only differs because the page repeats the request.
    fn explains(&self, len: u64, size: u64) -> bool {
        self.seen.iter().any(|(l, s)| {
            *s == size
                || (len > *l && size > *s && (1..=4).any(|times| size - s == times * (len - l)))
        })
    }
}

/// One address's recent missing or refused paths.
#[derive(Default)]
struct IpState {
    q: VecDeque<(i64, u64)>,
    counts: HashMap<u64, u32>,
    last: i64,
    /// When the first burst started and the most different paths seen in the window.
    flagged: Option<(i64, usize)>,
}

/// One address signing in at one place.
struct Logins {
    place: String,
    recent: VecDeque<i64>,
    last: i64,
    /// The answer it keeps getting, and how many times in a row.
    answer: u16,
    streak: u64,
    total: u64,
    flagged: bool,
    /// The streak, the new answer, when and where the answer changed to a good one.
    got_in: Option<(u64, u16, i64, At)>,
}

/// An exploit attempt that got a 2xx answer, judged at the end.
struct Answered {
    label: &'static str,
    site: u32,
    key: u64,
    route: String,
    len: u64,
    size: Option<u64>,
    ip: String,
    /// The pattern is in the path itself, so there is no "same page without it".
    in_path: bool,
    at: At,
}

/// Something that got an answer of its own, ready to be told.
struct Leak {
    class: Class,
    family: &'static str,
    group: String,
    hosts: BTreeSet<String>,
    requests: u64,
    files: usize,
    examples: Vec<String>,
    ips: BTreeSet<String>,
    at: At,
}

/// Paths of one site whose answers the log cannot explain.
struct Unclear {
    groups: Vec<String>,
    ips: BTreeSet<String>,
    at: At,
}

impl Leak {
    fn merge(&mut self, o: Leak) {
        self.requests += o.requests;
        self.files = self.files.max(o.files);
        self.at = self.at.min(o.at);
        self.hosts.extend(o.hosts);
        o.ips.iter().for_each(|ip| keep(&mut self.ips, ip));
    }
}

/// Site, path or folder, and attack pattern of what the serious findings are about.
type Told = BTreeSet<(u32, String, Option<&'static str>)>;

const MAX_IPS: usize = 100_000;
const MAX_PATHS: usize = 5_000;
const MAX_QUEUE: usize = 10_000;
const MAX_ROUTES: usize = 20_000;
const MAX_ANSWERED: usize = 20_000;
/// Host names are chosen by the visitor too, so there can be any number of them.
const MAX_SITES: usize = 2_000;
/// The same thing on more sites than this is told once.
const SAME_ON_SITES: usize = 3;

pub struct Detector {
    limits: Limits,
    /// The host of every site.
    sites: Vec<String>,
    /// By host and log; the log only counts when the host is not known.
    site_ids: HashMap<(String, u32), u32>,
    per_ip: HashMap<String, IpState>,
    logins: HashMap<(String, u32, u64), Logins>,
    probed: BTreeMap<(u32, String), Group>,
    statics: BTreeMap<(u32, String), Group>,
    exploits: BTreeMap<&'static str, Tally>,
    answered: Vec<Answered>,
    /// Ordinary 2xx answers, by site and path (as a hash).
    ordinary: HashMap<(u32, u64), Usual>,
    errors: BTreeMap<i64, usize>,
    seen: u64,
    from_private: HashMap<String, u64>,
    capped: bool,
}

/// A path or private folder of one site.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    host: String,
    /// Which log, when the lines do not name the host.
    log: u32,
    what: String,
    /// Asked for with this attack pattern.
    exploit: Option<&'static str>,
}

impl Place {
    pub fn new(host: &str, log: u32, what: &str, exploit: Option<&'static str>) -> Place {
        Place {
            host: host.to_string(),
            log: if host.is_empty() { log } else { 0 },
            what: what.to_string(),
            exploit,
        }
    }

    /// `route` is empty when the pattern is in the path itself.
    pub fn attacked(host: &str, log: u32, route: &str, label: &'static str) -> Place {
        Place::new(host, log, &clean(route, 80), Some(label))
    }
}

/// What `finish` gives back besides the findings.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Totals {
    /// What the serious findings are about.
    pub reported: BTreeSet<Place>,
    pub scanners: usize,
    pub guessing: usize,
    /// The one private address nearly every request comes from: a proxy.
    pub proxy: Option<String>,
}

fn is_private(ip: &str) -> bool {
    match ip.parse() {
        Ok(std::net::IpAddr::V4(a)) => a.is_private() || a.is_loopback() || a.is_link_local(),
        Ok(std::net::IpAddr::V6(a)) => a.is_loopback() || a.is_unique_local(),
        Err(_) => false,
    }
}

fn requests(n: u64) -> String {
    match n {
        1 => "1 request".to_string(),
        n => format!("{n} requests"),
    }
}

/// `/a, /b and 3 more`.
fn list(names: &[String], all: usize) -> String {
    let shown: Vec<String> = names.iter().take(3).map(|n| clean(n, 60)).collect();
    match all.saturating_sub(shown.len()) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

impl Detector {
    pub fn new(limits: Limits) -> Detector {
        Detector {
            limits,
            sites: Vec::new(),
            site_ids: HashMap::new(),
            per_ip: HashMap::new(),
            logins: HashMap::new(),
            probed: BTreeMap::new(),
            statics: BTreeMap::new(),
            exploits: BTreeMap::new(),
            answered: Vec::new(),
            ordinary: HashMap::new(),
            errors: BTreeMap::new(),
            seen: 0,
            from_private: HashMap::new(),
            capped: false,
        }
    }

    pub fn capped(&self) -> bool {
        self.capped
    }

    fn site(&mut self, host: &str, log: u32) -> u32 {
        let id = if host.is_empty() {
            (String::new(), log)
        } else {
            (host.to_string(), 0)
        };
        if let Some(i) = self.site_ids.get(&id) {
            return *i;
        }
        // the last one stands for all that come after it
        if self.sites.len() >= MAX_SITES {
            self.capped = true;
            return MAX_SITES as u32 - 1;
        }
        let i = self.sites.len() as u32;
        self.sites.push(id.0.clone());
        self.site_ids.insert(id, i);
        i
    }

    /// `log`: which log the line is from, all rotated parts of one log being the same. It
    /// tells sites apart when the lines do not name the host.
    pub fn add(&mut self, e: &Entry, at: At, log: u32) {
        self.seen += 1;
        if is_private(&e.ip)
            && (self.from_private.len() < KEEP || self.from_private.contains_key(&e.ip))
        {
            *self.from_private.entry(e.ip.clone()).or_default() += 1;
        }
        let site = self.site(&e.host, log);
        let full = full_of(&e.path);
        let route = full.split(['?', '#']).next().unwrap_or("");
        let key = fnv1a(route);
        let served = (200..300).contains(&e.status);

        let in_path = exploit(route).is_some();
        let probed = if in_path { None } else { probe(route) };
        let ordinary = probed.is_none();
        // people ask for shells that are not there all day; only an answer is worth a place
        if let Some(p) = probed.filter(|p| served || p.class != Class::Shell) {
            let id = (site, p.group);
            if self.probed.len() < MAX_PATHS || self.probed.contains_key(&id) {
                self.probed
                    .entry(id)
                    .or_insert_with(|| Group::new(p.class, p.family))
                    .add(e, route, key, at);
            } else {
                self.capped = true;
            }
        }
        if ordinary && served && matches!(&*e.method, "POST" | "PUT") && static_file(route) {
            let id = (site, route.to_string());
            if self.statics.len() < MAX_PATHS || self.statics.contains_key(&id) {
                self.statics
                    .entry(id)
                    .or_insert_with(|| Group::new(Class::Detail, "static"))
                    .add(e, route, key, at);
            } else {
                self.capped = true;
            }
        }
        if let Some(label) = exploit(&full) {
            self.exploits.entry(label).or_default().add(e);
            if served {
                if self.answered.len() < MAX_ANSWERED {
                    self.answered.push(Answered {
                        label,
                        site,
                        key,
                        route: if in_path {
                            String::new()
                        } else {
                            clean(route, 80)
                        },
                        len: e.path.len() as u64,
                        size: e.size,
                        ip: e.ip.clone(),
                        in_path,
                        at,
                    });
                } else {
                    self.capped = true;
                }
            }
        } else if served
            && ordinary
            && let Some(size) = e.size
            && (self.ordinary.len() < MAX_ROUTES || self.ordinary.contains_key(&(site, key)))
        {
            let usual = self.ordinary.entry((site, key)).or_default();
            usual.n += 1;
            let pair = (e.path.len() as u64, size);
            if usual.seen.len() < VARIES && !usual.seen.contains(&pair) {
                usual.seen.push(pair);
            }
        }
        if e.method == "POST" && login_route(route) {
            self.login(e, site, route, key, at);
        }
        if e.status >= 500 {
            *self.errors.entry(e.time.div_euclid(60)).or_default() += 1;
        }
        if (400..500).contains(&e.status) {
            self.refused(e, key);
        }
    }

    fn refused(&mut self, e: &Entry, key: u64) {
        if !self.per_ip.contains_key(&e.ip) && self.per_ip.len() >= MAX_IPS {
            self.capped = true;
            return;
        }
        let window = self.limits.window;
        let st = self.per_ip.entry(e.ip.clone()).or_default();
        // an older file read after a newer one starts over
        if e.time < st.last - window {
            st.q.clear();
            st.counts.clear();
        }
        st.last = e.time;
        st.q.push_back((e.time, key));
        *st.counts.entry(key).or_default() += 1;
        while let Some(&(t, old)) = st.q.front() {
            if t >= e.time - window && st.q.len() <= MAX_QUEUE {
                break;
            }
            st.q.pop_front();
            if let Some(c) = st.counts.get_mut(&old) {
                *c -= 1;
                if *c == 0 {
                    st.counts.remove(&old);
                }
            }
        }
        let distinct = st.counts.len();
        if distinct >= self.limits.burst {
            let start = st.q.front().map_or(e.time, |q| q.0);
            st.flagged = Some(match st.flagged {
                None => (start, distinct),
                Some((t, m)) => (t, m.max(distinct)),
            });
        }
    }

    /// A refused password usually gets the same answer every time. When the answer changes to
    /// a good one after many, someone may have got in.
    fn login(&mut self, e: &Entry, site: u32, route: &str, key: u64, at: At) {
        let k = (e.ip.clone(), site, key);
        if !self.logins.contains_key(&k) && self.logins.len() >= MAX_IPS {
            self.capped = true;
            return;
        }
        let window = self.limits.auth_window;
        let st = self.logins.entry(k).or_insert_with(|| Logins {
            place: clean(&format!("{}{route}", e.host), 120),
            recent: VecDeque::new(),
            last: e.time,
            answer: e.status,
            streak: 0,
            total: 0,
            flagged: false,
            got_in: None,
        });
        if (e.time - st.last).abs() > window {
            st.recent.clear();
            st.streak = 0;
            st.answer = e.status;
        }
        st.last = e.time;
        st.total += 1;
        if e.status == st.answer {
            st.streak += 1;
        } else {
            let good = matches!(e.status, 200..=204 | 301..=303);
            if good && st.streak >= self.limits.logins as u64 && st.got_in.is_none() {
                st.got_in = Some((st.streak, e.status, e.time, at));
            }
            st.answer = e.status;
            st.streak = 1;
        }
        st.recent.push_back(e.time);
        while st.recent.front().is_some_and(|t| *t < e.time - window) || st.recent.len() > MAX_QUEUE
        {
            st.recent.pop_front();
        }
        st.flagged |= st.recent.len() >= self.limits.logins;
    }

    /// `. 198.51.100.9 was scanning the site at the time`, when one of them was.
    fn scanning(&self, ips: &BTreeSet<String>) -> String {
        ips.iter()
            .find(|ip| self.per_ip.get(*ip).is_some_and(|s| s.flagged.is_some()))
            .map_or(String::new(), |ip| {
                format!(". {ip} was scanning the site at the time")
            })
    }

    /// What the normal page of every site looks like.
    fn pages(&self) -> Pages<'_> {
        let mut p = Pages::new(self.sites.len());
        for ((site, group), g) in &self.probed {
            // scripts that were not there are not kept, so they say nothing here
            if g.tally.refused > 0 {
                p.refuses(*site as usize);
            }
            for s in &g.samples {
                if let Some(size) = s.size {
                    p.probe(
                        *site as usize,
                        Seen {
                            group,
                            family: g.family,
                            len: s.len,
                            size,
                        },
                    );
                }
            }
        }
        for home in ["/", "/index.html", "/index.php"] {
            for site in 0..self.sites.len() {
                if let Some(u) = self.ordinary.get(&(site as u32, fnv1a(home))) {
                    u.seen.iter().for_each(|(l, s)| p.home(site, *l, *s));
                }
            }
        }
        p.learn();
        p
    }

    pub fn finish(self, files: &Files) -> (Totals, Vec<Finding>) {
        let pages = self.pages();
        let mut v = Vec::new();
        let mut told = BTreeSet::new();
        self.path_findings(&pages, files, &mut v, &mut told);
        self.exploit_findings(&pages, files, &mut v, &mut told);
        let mut logs = vec![0; self.sites.len()];
        for ((_, log), site) in &self.site_ids {
            logs[*site as usize] = *log;
        }
        let reported = told
            .into_iter()
            .map(|(site, what, label)| {
                let i = site as usize;
                Place::new(&self.sites[i], logs[i], &what, label)
            })
            .collect();
        let guessing = self.login_findings(files, &mut v);
        let mut scanners = 0;
        for (ip, st) in &self.per_ip {
            if let Some((t, n)) = st.flagged {
                scanners += 1;
                v.push(Finding::new(
                    Severity::Low,
                    "scanner-burst",
                    ip.clone(),
                    format!(
                        "{n} different missing or refused paths within {} s, from {}",
                        self.limits.window,
                        time::show(t)
                    ),
                ));
            }
        }
        self.error_findings(&mut v);
        let proxy = self
            .from_private
            .iter()
            .find(|(_, n)| self.seen >= 100 && **n * 10 >= self.seen * 9)
            .map(|(ip, _)| ip.clone());
        (
            Totals {
                reported,
                scanners,
                guessing,
                proxy,
            },
            v,
        )
    }

    /// How one answer looks, apart from its size.
    fn judge(&self, pages: &Pages, site: u32, class: Class, s: &Sample) -> Is {
        match s.size {
            // an empty answer gave nothing away, but a script may have run
            Some(0) if class != Class::Shell || s.route.ends_with("/index.php") => {
                return Is::Normal;
            }
            // a script that holds passwords runs and says nothing; its source is longer. Some
            // logs count the headers too, so "nothing" is not always 0
            Some(n) if class == Class::Secret && n < 600 && s.route.ends_with(".php") => {
                return Is::Normal;
            }
            _ => {}
        }
        pages.judge(site as usize, s.len, s.size)
    }

    fn path_findings(&self, pages: &Pages, files: &Files, v: &mut Vec<Finding>, told: &mut Told) {
        let mut leaks: BTreeMap<(Class, String), Leak> = BTreeMap::new();
        let mut quiet: BTreeMap<String, Tally> = BTreeMap::new();
        // per host: paths that got the normal page, and those nobody can judge from a log
        let mut normal: BTreeMap<&str, usize> = BTreeMap::new();
        let mut unsure: BTreeMap<&str, Unclear> = BTreeMap::new();
        for ((site, group), g) in &self.probed {
            let host = self.sites[*site as usize].as_str();
            let judged: Vec<(Is, &Sample)> = g
                .samples
                .iter()
                .map(|s| (self.judge(pages, *site, g.class, s), s))
                .collect();
            let own: Vec<&Sample> = judged
                .iter()
                .filter(|(is, _)| *is == Is::Own)
                .map(|(_, s)| *s)
                .collect();
            if let Some(first) = own.iter().map(|s| s.at).min() {
                told.insert((*site, group.clone(), None));
                let mut examples: Vec<String> = Vec::new();
                for s in &own {
                    if !examples.contains(&s.route) {
                        examples.push(s.route.clone());
                    }
                }
                let mut leak = Leak {
                    class: g.class,
                    family: g.family,
                    group: group.clone(),
                    hosts: BTreeSet::from([host.to_string()]),
                    requests: own.iter().map(|s| s.n).sum::<u64>() + g.more,
                    files: if own.len() == judged.len() {
                        g.routes.len()
                    } else {
                        examples.len()
                    },
                    examples,
                    ips: BTreeSet::new(),
                    at: first,
                };
                for s in &own {
                    s.ips.iter().for_each(|ip| keep(&mut leak.ips, ip));
                }
                // several logs of sites without a name can hold the same path
                match leaks.entry((g.class, format!("{host}{group}"))) {
                    Slot::Occupied(mut o) => o.get_mut().merge(leak),
                    Slot::Vacant(o) => {
                        o.insert(leak);
                    }
                }
                continue;
            }
            if let Some(first) = judged
                .iter()
                .filter(|(is, _)| *is == Is::Unsure)
                .map(|(_, s)| s.at)
                .min()
            {
                let u = unsure.entry(host).or_insert_with(|| Unclear {
                    groups: Vec::new(),
                    ips: BTreeSet::new(),
                    at: first,
                });
                told.insert((*site, group.clone(), None));
                u.groups.push(group.clone());
                g.tally.ips.iter().for_each(|ip| keep(&mut u.ips, ip));
                u.at = u.at.min(first);
                continue;
            }
            if g.tally.served > 0 {
                *normal.entry(host).or_default() += 1;
            }
            if g.class != Class::Shell {
                quiet
                    .entry(clean(&format!("{host}{group}"), 120))
                    .or_default()
                    .merge(g.tally.clone());
            }
        }
        for leak in same_on_many_sites(leaks) {
            v.push(self.leak_finding(leak, files));
        }
        for (host, u) in unsure {
            let n = u.groups.len();
            v.push(Finding::new(
                Severity::Medium,
                "sensitive-path-unclear",
                if host.is_empty() { "site" } else { host },
                format!(
                    "{n} probed path(s) got a 2xx answer that may be the site's normal page or the real thing; the log cannot tell: {}, from {}. First: {}. Open them yourself and look",
                    list(&u.groups, n),
                    some(&u.ips),
                    files.show(u.at)
                ),
            ));
        }
        for (subject, t) in quiet {
            let mut parts = Vec::new();
            if t.served > 0 {
                parts.push(format!(
                    "{} answered with the site's normal page or nothing",
                    t.served
                ));
            }
            if t.served < t.all() {
                parts.push(t.not_served());
            }
            v.push(Finding::new(
                Severity::Info,
                "sensitive-path-probed",
                subject,
                format!(
                    "{} request(s) from {} address(es): {}",
                    t.all(),
                    t.ips.len(),
                    parts.join(", ")
                ),
            ));
        }
        for (host, n) in normal {
            v.push(Finding::new(
                Severity::Low,
                "missing-pages-answer-200",
                if host.is_empty() { "site" } else { host },
                format!(
                    "{n} probed path(s) got a 2xx answer that is the site's normal page or empty, so they are not counted as leaks. Answering 404 for what does not exist makes real leaks stand out"
                ),
            ));
        }
        for ((site, route), g) in &self.statics {
            let own: Vec<&Sample> = g
                .samples
                .iter()
                .filter(|s| pages.judge(*site as usize, s.len, s.size) != Is::Normal)
                .collect();
            let Some(first) = own.first() else { continue };
            told.insert((*site, route.clone(), None));
            v.push(Finding::new(
                Severity::Medium,
                "post-to-static-file",
                clean(&format!("{}{route}", self.sites[*site as usize]), 120),
                format!(
                    "{} successful POST/PUT request(s), from {}. First: {}. A picture or stylesheet takes no data: a script may be hidden in the file",
                    own.iter().map(|s| s.n).sum::<u64>() + g.more,
                    some(&g.tally.ips),
                    files.show(first.at)
                ),
            ));
        }
    }

    fn leak_finding(&self, l: Leak, files: &Files) -> Finding {
        let hosts: Vec<String> = l.hosts.iter().cloned().collect();
        let many = hosts.len() > SAME_ON_SITES;
        let subject = if many {
            l.group.clone()
        } else {
            format!("{}{}", hosts[0], l.group)
        };
        let mut what = String::new();
        if many {
            what = format!(
                "on {} host names ({}): ",
                hosts.len(),
                list(&hosts, hosts.len())
            );
        }
        if l.files > 1 {
            what += &format!(
                "gave out {} files, such as {}",
                l.files,
                list(&l.examples, l.examples.len().min(3))
            );
        } else {
            what += "answered with something that is not the site's normal page";
        }
        let advice = match (l.class, l.family) {
            (Class::Secret, ".git" | ".svn" | ".hg" | ".bzr") => {
                "Anyone can rebuild the source code and its history from this folder. Block it, and change every password that was ever in the code"
            }
            (Class::Secret, "backup") => {
                "If it is a real copy or dump, take it out of the website and treat what is in it as read by others"
            }
            (Class::Secret, _) => {
                "If it is the real file, block it and change every password and key in it: blocking it does not take back what was read"
            }
            (Class::Shell, _) if l.group.ends_with("/eval-stdin.php") => {
                "This file of PHPUnit runs whatever it is sent. Remove it, and look for files that do not belong"
            }
            (Class::Shell, _) => {
                "It is a script in an upload folder, with a double extension, or with a name web shells use. Check the file and how it got there"
            }
            (Class::Admin, _) => {
                "If you use this page, let only your own addresses reach it; if not, remove it"
            }
            (Class::Detail, _) => "It tells visitors how the site is built. Remove it or block it",
        };
        let (severity, kind) = match l.class {
            Class::Secret => (Severity::High, "sensitive-path-served"),
            Class::Shell => (Severity::High, "possible-webshell-served"),
            Class::Admin => (Severity::Medium, "admin-page-answered"),
            Class::Detail => (Severity::Medium, "site-details-served"),
        };
        Finding::new(
            severity,
            kind,
            clean(&subject, 120),
            format!(
                "{what}, in {} from {}. First: {}{}. {advice}",
                requests(l.requests),
                some(&l.ips),
                files.show(l.at),
                self.scanning(&l.ips)
            ),
        )
    }

    fn exploit_findings(
        &self,
        pages: &Pages,
        files: &Files,
        v: &mut Vec<Finding>,
        told: &mut Told,
    ) {
        for (label, t) in &self.exploits {
            // an answer unlike the page's usual one is told per page; the rest per pattern
            let mut other: BTreeMap<String, (u64, BTreeSet<String>, At)> = BTreeMap::new();
            let mut unclear: Option<(u64, BTreeSet<String>, At)> = None;
            // success does not show in the size of the answer
            let hidden = matches!(*label, "jndi-lookup" | "sql-injection");
            let may_be_silent = matches!(*label, "command-in-url" | "php-option-injection");
            for a in self.answered.iter().filter(|a| a.label == *label) {
                let usual = self.ordinary.get(&(a.site, a.key));
                let expected = match a.size {
                    Some(0) => !may_be_silent,
                    Some(s) => {
                        pages.judge(a.site as usize, a.len, a.size) == Is::Normal
                            || usual.is_some_and(|u| u.explains(a.len, s))
                    }
                    None => false,
                };
                if expected && *label != "jndi-lookup" {
                    continue;
                }
                told.insert((a.site, a.route.clone(), Some(*label)));
                let comparable = a.size.is_some_and(|s| s > 0)
                    && (a.in_path || usual.is_some_and(Usual::steady));
                if hidden || !comparable {
                    let u = unclear.get_or_insert_with(|| (0, BTreeSet::new(), a.at));
                    u.0 += 1;
                    keep(&mut u.1, &a.ip);
                    u.2 = u.2.min(a.at);
                } else {
                    let place = format!("{}{}", self.sites[a.site as usize], a.route);
                    let o = other
                        .entry(place)
                        .or_insert_with(|| (0, BTreeSet::new(), a.at));
                    o.0 += 1;
                    keep(&mut o.1, &a.ip);
                    o.2 = o.2.min(a.at);
                }
            }
            let nothing = other.is_empty() && unclear.is_none();
            for (place, (n, ips, at)) in other {
                let on = if place.is_empty() {
                    String::new()
                } else {
                    format!("{place}: ")
                };
                v.push(
                    Finding::new(
                        Severity::High,
                        "exploit-string-answered",
                        *label,
                        format!(
                            "{on}{n} request(s) with this pattern got a 2xx answer that is not the usual one, from {}. First: {}. Repeat the request yourself and look at the answer",
                            some(&ips),
                            files.show(at)
                        ),
                    )
                    .distinguished_by(place),
                );
            }
            if let Some((n, ips, at)) = unclear {
                let advice = if *label == "jndi-lookup" {
                    "The answer cannot show whether it worked: if anything here runs Java, check that Log4j is 2.17.1 or newer"
                } else {
                    "The size of the answer cannot show whether it worked; check how the page handles its input"
                };
                v.push(Finding::new(
                    Severity::Medium,
                    "exploit-string-unclear",
                    *label,
                    format!(
                        "{n} of {} request(s) with this pattern got a 2xx answer, from {}. First: {}. {advice}",
                        t.all(),
                        some(&ips),
                        files.show(at)
                    ),
                ));
            }
            if nothing {
                v.push(Finding::new(
                    Severity::Low,
                    "exploit-string-attempt",
                    *label,
                    format!(
                        "{} request(s) carried this pattern and got nothing unusual back, from {}",
                        t.all(),
                        some(&t.ips)
                    ),
                ));
            }
        }
    }

    fn login_findings(&self, files: &Files, v: &mut Vec<Finding>) -> usize {
        let mut guessing = 0;
        for ((ip, _, _), st) in &self.logins {
            let place = &st.place;
            if let Some((n, status, t, at)) = st.got_in {
                v.push(
                    Finding::new(
                        Severity::High,
                        "web-login-after-guessing",
                        ip.clone(),
                        format!(
                            "after {n} sign-in attempts at {place} with the same answer, the answer changed to {status} at {} ({}). That can be a guessed password: look at that account",
                            time::show(t),
                            files.show(at)
                        ),
                    )
                    .distinguished_by(place.clone()),
                );
            }
            if st.flagged {
                guessing += 1;
                v.push(
                    Finding::new(
                        Severity::Low,
                        "web-login-guessing",
                        ip.clone(),
                        format!("{} sign-in attempts at {place}", st.total),
                    )
                    .distinguished_by(place.clone()),
                );
            }
        }
        guessing
    }

    /// Minutes with many server errors; minutes in a row are one finding.
    fn error_findings(&self, v: &mut Vec<Finding>) {
        let mut runs: Vec<(i64, i64, usize)> = Vec::new();
        for (m, n) in self.errors.iter().filter(|(_, n)| **n >= self.limits.spike) {
            match runs.last_mut() {
                Some((_, end, sum)) if *m - *end <= 2 => {
                    *end = *m;
                    *sum += n;
                }
                _ => runs.push((*m, *m, *n)),
            }
        }
        for (start, end, n) in runs {
            v.push(Finding::new(
                Severity::Medium,
                "error-spike",
                time::show(start * 60),
                format!("{n} server errors (5xx) in {} minute(s)", end - start + 1),
            ));
        }
    }
}

/// The same thing on many host names is one mistake in one server, or a visitor who makes up
/// host names, and not many findings.
fn same_on_many_sites(leaks: BTreeMap<(Class, String), Leak>) -> Vec<Leak> {
    let mut groups: BTreeMap<(Class, String), Vec<Leak>> = BTreeMap::new();
    for ((class, _), leak) in leaks {
        groups
            .entry((class, leak.group.clone()))
            .or_default()
            .push(leak);
    }
    let mut v = Vec::new();
    for (_, mut same) in groups {
        if same.len() > SAME_ON_SITES {
            let mut first = same.remove(0);
            same.into_iter().for_each(|l| first.merge(l));
            v.push(first);
        } else {
            v.extend(same);
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::parse_clf;

    fn sized(ip: &str, sec: u32, req: &str, status: u16, size: u64) -> String {
        format!(
            "{ip} - - [19/Dec/2026:{:02}:{:02}:{:02} +0000] \"{req}\" {status} {size} \"-\" \"ua\"",
            10 + sec / 3600,
            sec % 3600 / 60,
            sec % 60
        )
    }

    fn line(ip: &str, sec: u32, req: &str, status: u16) -> String {
        sized(ip, sec, req, status, 512)
    }

    fn totals(lines: &[String]) -> (Totals, Vec<Finding>) {
        let mut d = Detector::new(Limits::default());
        for (i, l) in lines.iter().enumerate() {
            let e = parse_clf(l).unwrap_or_else(|| panic!("not parsed: {l}"));
            let at = At {
                file: 0,
                line: i as u64 + 1,
            };
            d.add(&e, at, 0);
        }
        d.finish(&Files::default())
    }

    fn run(lines: &[String]) -> Vec<Finding> {
        totals(lines).1
    }

    fn kinds(f: &[Finding]) -> Vec<(&'static str, &str, Severity)> {
        f.iter()
            .map(|f| (f.kind, f.subject.as_str(), f.severity))
            .collect()
    }

    #[test]
    fn a_served_secret_is_high_and_a_probe_is_info_with_the_true_answers() {
        let f = run(&[
            line("198.51.100.7", 1, "GET /.env HTTP/1.1", 404),
            line("198.51.100.8", 2, "GET /%2eenv HTTP/1.1", 200),
            line("198.51.100.7", 3, "GET /.git/config HTTP/1.1", 403),
            line("198.51.100.7", 3, "GET /.git/config HTTP/1.1", 301),
            line("198.51.100.7", 4, "GET /index.html HTTP/1.1", 304),
        ]);
        assert_eq!(
            kinds(&f),
            [
                ("sensitive-path-served", "/.env", Severity::High),
                ("sensitive-path-probed", "/.git/", Severity::Info),
            ]
        );
        assert!(
            f[0].detail
                .contains("in 1 request from 198.51.100.8. First: line 2"),
            "{}",
            f[0].detail
        );
        assert!(
            f[1].detail.ends_with("1 refused, 1 redirected"),
            "{}",
            f[1].detail
        );
    }

    #[test]
    fn a_site_that_answers_200_to_everything_has_not_leaked_its_secrets() {
        let mut lines: Vec<String> = ["/.env", "/.git/config", "/dump.sql", "/uploads/x.php"]
            .iter()
            .map(|p| sized("198.51.100.7", 1, &format!("GET {p} HTTP/1.1"), 200, 4321))
            .collect();
        let f = run(&lines);
        assert!(f.iter().all(|f| f.severity < Severity::Medium), "{f:?}");
        assert!(f.iter().any(|f| f.kind == "missing-pages-answer-200"));
        // a real leak has its own size, and still shows among them
        lines.push(sized(
            "198.51.100.7",
            2,
            "GET /backup.sql HTTP/1.1",
            200,
            99_999,
        ));
        let f = run(&lines);
        let high: Vec<_> = f.iter().filter(|f| f.severity == Severity::High).collect();
        assert_eq!(high.len(), 1);
        assert_eq!(high[0].subject, "/backup.sql");
        // the size of the front page is enough to recognise one such answer
        let home = sized("198.51.100.1", 1, "GET / HTTP/1.1", 200, 777);
        let probe = sized("198.51.100.7", 2, "GET /.env HTTP/1.1", 200, 777);
        let f = run(&[home.clone(), probe.clone()]);
        assert!(f.iter().all(|f| f.severity < Severity::Medium), "{f:?}");
        // a path that leaked once is not excused by also having answered the normal page
        let leak = sized("198.51.100.7", 3, "GET /.env HTTP/1.1", 200, 120);
        let f = run(&[home, probe, leak]);
        assert!(f.iter().any(|f| f.kind == "sensitive-path-served"), "{f:?}");
    }

    #[test]
    fn a_scan_is_many_different_paths_not_one_broken_image() {
        let mut lines = Vec::new();
        for i in 0..30 {
            lines.push(line("198.51.100.9", i, &format!("GET /p{i} HTTP/1.1"), 404));
        }
        for i in 0..40 {
            lines.push(line("198.51.100.10", i, "GET /missing.png HTTP/1.1", 404));
        }
        let (t, f) = totals(&lines);
        assert_eq!(
            kinds(&f),
            [("scanner-burst", "198.51.100.9", Severity::Low)]
        );
        assert_eq!(t.scanners, 1);
        assert!(f[0].detail.starts_with("30 different"), "{}", f[0].detail);
        // requests spread over much more than the window are not a burst
        let slow: Vec<String> = (0..30)
            .map(|i| {
                line(
                    "198.51.100.11",
                    i * 300,
                    &format!("GET /p{i} HTTP/1.1"),
                    404,
                )
            })
            .collect();
        assert_eq!(run(&slow), []);
        // nor are they when the lines come newest first
        let backwards: Vec<String> = slow.into_iter().rev().collect();
        assert_eq!(run(&backwards), []);
    }

    #[test]
    fn a_scanner_that_found_something_is_named_in_the_finding() {
        let mut lines: Vec<String> = (0..25)
            .map(|i| line("198.51.100.9", i, &format!("GET /p{i} HTTP/1.1"), 404))
            .collect();
        lines.push(line("198.51.100.9", 26, "GET /.env HTTP/1.1", 200));
        let f = run(&lines);
        let high = f.iter().find(|f| f.severity == Severity::High).unwrap();
        assert!(
            high.detail.contains("198.51.100.9 was scanning"),
            "{}",
            high.detail
        );
    }

    #[test]
    fn exploit_attempts_are_judged_by_the_answer() {
        let get = |sec, query: &str, size| {
            sized(
                "198.51.100.22",
                sec,
                &format!("GET /page{query} HTTP/1.1"),
                200,
                size,
            )
        };
        let first = |lines: &[String]| {
            let f = run(lines);
            assert_eq!(f.len(), 1, "{f:?}");
            assert!(
                !format!("{f:?}").contains("ldap") && !format!("{f:?}").contains("passwd"),
                "attacker text is never copied"
            );
            (f[0].kind, f[0].severity)
        };
        let trav = "?f=../../etc/passwd";
        // the page's usual size: the page ignored it
        assert_eq!(
            first(&[get(1, "", 500), get(2, trav, 500)]),
            ("exploit-string-attempt", Severity::Low)
        );
        // another size than the one it always has: look
        let mut steady: Vec<String> = (0..4).map(|i| get(i, "", 500)).collect();
        steady.push(get(5, trav, 2100));
        assert_eq!(first(&steady), ("exploit-string-answered", Severity::High));
        // seen once is not "always"
        assert_eq!(
            first(&[get(1, "", 500), get(2, trav, 2100)]),
            ("exploit-string-unclear", Severity::Medium)
        );
        // the page only repeats what was asked for, twice
        let more = 500 + 2 * trav.len() as u64;
        assert_eq!(
            first(&[get(1, "", 500), get(2, trav, more)]),
            ("exploit-string-attempt", Severity::Low)
        );
        // never asked for without the pattern: there is no usual size to differ from
        assert_eq!(
            first(&[get(2, trav, 2100)]),
            ("exploit-string-unclear", Severity::Medium)
        );
        // but a system file asked for by its path is no page of the site
        assert_eq!(
            first(&[sized(
                "198.51.100.22",
                1,
                "GET /static/..%2f..%2fetc/passwd HTTP/1.1",
                200,
                2100
            )]),
            ("exploit-string-answered", Severity::High)
        );
        // a page whose size always changes proves nothing
        let mut lines: Vec<String> = (0..10).map(|i| get(i, "", 500 + u64::from(i))).collect();
        lines.push(get(11, trav, 2100));
        assert_eq!(first(&lines), ("exploit-string-unclear", Severity::Medium));
        // a Log4j lookup never shows in the answer, whatever its size
        assert_eq!(
            first(&[get(1, "", 500), get(2, "?x=${jndi:ldap://e/a}", 500)]),
            ("exploit-string-unclear", Severity::Medium)
        );
        // refused
        assert_eq!(
            first(&[line(
                "198.51.100.21",
                4,
                "GET /?x=${jndi:ldap://e/a} HTTP/1.1",
                400
            )]),
            ("exploit-string-attempt", Severity::Low)
        );
    }

    #[test]
    fn password_guessing_on_a_web_login() {
        let post = |sec, status| line("198.51.100.30", sec, "POST /wp-login.php HTTP/1.1", status);
        let mut lines: Vec<String> = (0..25).map(|i| post(i, 200)).collect();
        let (t, f) = totals(&lines);
        assert_eq!(t.guessing, 1);
        assert_eq!(
            kinds(&f),
            [("web-login-guessing", "198.51.100.30", Severity::Low)]
        );
        // a block is not a way in
        lines.push(post(26, 403));
        assert_eq!(run(&lines).len(), 1);
        lines.pop();
        lines.push(post(26, 302));
        let f = run(&lines);
        assert_eq!(
            (f[0].kind, f[0].severity),
            ("web-login-after-guessing", Severity::High)
        );
        // a person who mistypes twice
        assert_eq!(run(&[post(1, 200), post(5, 200), post(9, 302)]), []);
    }

    #[test]
    fn shells_posts_and_spikes() {
        let mut lines = vec![
            line(
                "198.51.100.20",
                1,
                "GET /wp-content/uploads/a.php HTTP/1.1",
                200,
            ),
            line(
                "198.51.100.20",
                2,
                "GET /wp-content/uploads/b.php HTTP/1.1",
                404,
            ),
            line("198.51.100.21", 3, "POST /images/logo.png HTTP/1.1", 200),
        ];
        // two minutes of errors in a row are one finding
        for i in 0..120 {
            lines.push(line("198.51.100.30", 60 + i, "GET /api HTTP/1.1", 502));
        }
        let f = run(&lines);
        assert_eq!(
            kinds(&f),
            [
                (
                    "possible-webshell-served",
                    "/wp-content/uploads/a.php",
                    Severity::High
                ),
                ("post-to-static-file", "/images/logo.png", Severity::Medium),
                ("error-spike", "2026-12-19 10:01:00 UTC", Severity::Medium),
            ]
        );
        assert!(
            f[2].detail
                .starts_with("120 server errors (5xx) in 2 minute(s)"),
            "{}",
            f[2].detail
        );
    }

    #[test]
    fn a_log_full_of_the_proxys_address_says_so() {
        let lines: Vec<String> = (0..200)
            .map(|i| line("10.0.0.2", i, "GET / HTTP/1.1", 200))
            .collect();
        assert_eq!(totals(&lines).0.proxy.as_deref(), Some("10.0.0.2"));
        assert_eq!(totals(&lines[..50]).0.proxy, None);
    }

    #[test]
    fn a_whole_private_folder_is_one_finding() {
        let mut lines: Vec<String> = (0..300)
            .map(|i| {
                let get = format!("GET /.git/objects/{:02x}/{i} HTTP/1.1", i % 256);
                // many objects of a repository have the same size
                sized("198.51.100.7", i, &get, 200, 100 + u64::from(i % 40))
            })
            .collect();
        lines.push(line("198.51.100.7", 301, "GET /.htpasswd HTTP/1.1", 404));
        let f = run(&lines);
        let high: Vec<_> = f.iter().filter(|f| f.severity > Severity::Low).collect();
        assert_eq!(high.len(), 1, "{high:?}");
        assert_eq!(high[0].subject, "/.git/");
        assert!(
            high[0]
                .detail
                .starts_with("gave out 300 files, such as /.git/objects/00/0,"),
            "{}",
            high[0].detail
        );
        assert!(high[0].detail.contains("in 300 requests"));
    }

    fn on(host: &str, l: String) -> String {
        format!("{host}:443 {l}")
    }

    #[test]
    fn every_site_is_judged_on_its_own() {
        let mut lines = Vec::new();
        for (i, p) in ["/.env", "/.git/config", "/dump.sql", "/pma/"]
            .iter()
            .enumerate()
        {
            let get = format!("GET {p} HTTP/1.1");
            let app = sized("198.51.100.7", i as u32, &get, 200, 1893);
            lines.push(on("app.example", app));
            let status = if *p == "/.env" { 200 } else { 404 };
            let shop = sized("198.51.100.7", i as u32, &get, status, 311);
            lines.push(on("shop.example", shop));
        }
        let f = run(&lines);
        let high: Vec<_> = f.iter().filter(|f| f.severity > Severity::Low).collect();
        assert_eq!(high.len(), 1, "{high:?}");
        assert_eq!(high[0].subject, "shop.example/.env");
        // a made-up host name for every request is still one finding
        let lines: Vec<String> = (0..50)
            .map(|i| {
                let l = sized("198.51.100.7", i, "GET /.env HTTP/1.1", 200, 311);
                on(&format!("h{i}.example"), l)
            })
            .collect();
        let f = run(&lines);
        let high: Vec<_> = f.iter().filter(|f| f.severity > Severity::Low).collect();
        assert_eq!((high.len(), high[0].subject.as_str()), (1, "/.env"));
        assert!(
            high[0].detail.contains("on 50 host names") && high[0].detail.contains("50 requests"),
            "{}",
            high[0].detail
        );
    }

    #[test]
    fn empty_answers_and_running_scripts_gave_nothing_away() {
        let served = |path: &str, size| {
            let get = format!("GET {path} HTTP/1.1");
            let f = run(&[
                sized("198.51.100.7", 1, &get, 200, size),
                line("198.51.100.7", 2, "GET /.htpasswd HTTP/1.1", 404),
            ]);
            f.iter().any(|f| f.severity > Severity::Low)
        };
        assert!(!served("/.env", 0));
        assert!(served("/.env", 1));
        // it runs and prints nothing; the source of it is long
        assert!(!served("/wp-config.php", 230));
        assert!(served("/wp-config.php", 3200));
        assert!(!served("/wp-content/uploads/index.php", 0));
        assert!(served("/wp-content/uploads/x.php", 0));
    }

    #[test]
    fn what_the_log_cannot_tell_is_one_medium_finding() {
        // no sizes, and nothing was ever refused
        let lines: Vec<String> = ["/.env", "/.git/config", "/dump.sql"]
            .iter()
            .map(|p| {
                format!("198.51.100.7 - - [19/Dec/2026:10:00:01 +0000] \"GET {p} HTTP/1.1\" 200")
            })
            .collect();
        let f = run(&lines);
        assert_eq!(
            kinds(&f),
            [("sensitive-path-unclear", "site", Severity::Medium)]
        );
        assert!(
            f[0].detail.starts_with("3 probed path(s)"),
            "{}",
            f[0].detail
        );
    }

    #[test]
    fn admin_pages_and_editor_folders_are_medium() {
        let f = run(&[
            sized(
                "198.51.100.7",
                1,
                "GET /phpmyadmin/index.php HTTP/1.1",
                200,
                9000,
            ),
            sized("198.51.100.7", 1, "GET /phpmyadmin/a.js HTTP/1.1", 200, 100),
            sized(
                "198.51.100.7",
                1,
                "GET /.vscode/settings.json HTTP/1.1",
                200,
                50,
            ),
            sized("198.51.100.7", 1, "GET /.env HTTP/1.1", 404, 50),
        ]);
        assert_eq!(
            kinds(&f)[..2],
            [
                ("admin-page-answered", "/phpmyadmin", Severity::Medium),
                ("site-details-served", "/.vscode/", Severity::Medium),
            ]
        );
    }

    #[test]
    fn a_table_that_is_full_says_so_instead_of_growing() {
        let mut d = Detector::new(Limits::default());
        for i in 0..(MAX_PATHS + 10) {
            let l = line("198.51.100.40", 1, &format!("GET /.env.{i} HTTP/1.1"), 404);
            d.add(&parse_clf(&l).unwrap(), At::default(), 0);
        }
        assert!(d.capped());
        let f = d.finish(&Files::default()).1;
        let n = f.iter().filter(|f| f.kind == "sensitive-path-probed");
        assert_eq!(n.count(), MAX_PATHS);
    }
}
