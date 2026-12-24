//! What the normal page of a site looks like, learned from its own answers.
//!
//! Many sites answer "200 OK" with one and the same page to any address. Asked for `/.env`,
//! `/.git/config` and `/dump.sql`, they give that page three times, and nothing has leaked.
//! The page is recognised by its size: always the same, longer by the length of the address
//! when the page repeats it, or nearly the same when it holds a token or the time.
//!
//! The other way round matters as much. Three copies of one `.env` have one size too, and so
//! have many files of a `.git` folder, and those are leaks. So a size only counts as the
//! normal page when things of several *kinds* share it.

use std::collections::{BTreeMap, BTreeSet};

/// A 2xx answer to a path that people only ask for to see whether it is there.
#[derive(Debug, Clone, Copy)]
pub struct Seen<'a> {
    pub group: &'a str,
    pub family: &'static str,
    /// Length of the path as it was sent.
    pub len: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Is {
    /// The site's normal page.
    Normal,
    /// An answer of its own.
    Own,
    /// The log cannot tell.
    Unsure,
}

/// This many kinds of things, or this many different ones of few kinds, share a page.
const KINDS: usize = 3;
const MANY: usize = 8;
/// Nearly the same size proves less, so it takes more of them.
const KINDS_NEAR: usize = 4;
/// Below this, answers of nearly the same size are just small files.
const PAGE: u64 = 512;
/// A site that answered this many kinds of probes and refused none answers everything.
const KINDS_OPEN: usize = 5;
/// How often a page may repeat the address.
const REPEATS: std::ops::RangeInclusive<u64> = 1..=4;

/// How much a page with a token or a clock in it changes in size.
fn play(size: u64) -> u64 {
    (size / 50).max(64)
}

/// Who shares something: how many kinds and how many different ones.
#[derive(Default)]
struct Sharing<'a> {
    kinds: BTreeSet<&'static str>,
    groups: BTreeSet<&'a str>,
    lens: BTreeSet<u64>,
}

impl<'a> Sharing<'a> {
    fn add(&mut self, s: &Seen<'a>) {
        self.kinds.insert(s.family);
        self.groups.insert(s.group);
        self.lens.insert(s.len);
    }

    fn enough(&self, kinds: usize) -> bool {
        self.kinds.len() >= kinds || self.groups.len() >= MANY
    }
}

#[derive(Default)]
struct Site<'a> {
    probes: Vec<Seen<'a>>,
    /// (length of the path, size) of the front page.
    home: Vec<(u64, u64)>,
    refuses: bool,
    exact: BTreeSet<u64>,
    /// (how often the address is repeated, size without it).
    echo: BTreeSet<(u64, u64)>,
    near: Vec<(u64, u64)>,
    /// For a site that answers everything: about how large its answers are.
    open: Option<u64>,
}

impl Site<'_> {
    fn learn(&mut self) {
        self.exact = self
            .home
            .iter()
            .map(|(_, s)| *s)
            .filter(|s| *s > 0)
            .collect();
        let mut by_size: BTreeMap<u64, Sharing> = BTreeMap::new();
        for s in self.probes.iter().filter(|s| s.size > 0) {
            by_size.entry(s.size).or_default().add(s);
        }
        let shared = by_size.iter().filter(|(_, w)| w.enough(KINDS));
        self.exact.extend(shared.map(|(size, _)| *size));

        for times in REPEATS {
            let rest = |len: u64, size: u64| size.checked_sub(times * len).filter(|r| *r > 0);
            let home: BTreeSet<u64> = self.home.iter().filter_map(|(l, s)| rest(*l, *s)).collect();
            let mut by_rest: BTreeMap<u64, Sharing> = BTreeMap::new();
            for s in &self.probes {
                if let Some(r) = rest(s.len, s.size) {
                    by_rest.entry(r).or_default().add(s);
                }
            }
            for (r, w) in by_rest {
                // addresses of one length cannot show that the page repeats them
                let shown = w.lens.len() >= 3 && w.enough(KINDS);
                if shown || (home.contains(&r) && w.groups.len() >= 2 && w.lens.len() >= 2) {
                    self.echo.insert((times, r));
                }
            }
        }

        let mut sizes: Vec<&Seen> = self.probes.iter().filter(|s| s.size >= PAGE).collect();
        sizes.sort_by_key(|s| s.size);
        for (i, low) in sizes.iter().enumerate() {
            let mut w = Sharing::default();
            let mut high = low.size;
            for s in sizes[i..]
                .iter()
                .take_while(|s| s.size - low.size <= play(low.size))
            {
                w.add(s);
                high = s.size;
            }
            if w.enough(KINDS_NEAR) && self.near.last().is_none_or(|(_, h)| *h < high) {
                self.near.push((low.size, high));
            }
        }

        let kinds: BTreeSet<&str> = self.probes.iter().map(|s| s.family).collect();
        if !self.refuses && kinds.len() >= KINDS_OPEN && !sizes.is_empty() {
            self.open = Some(sizes[sizes.len() / 2].size);
        }
    }

    fn normal(&self, len: u64, size: u64) -> bool {
        self.exact.contains(&size)
            || self.near.iter().any(|(l, h)| (*l..=*h).contains(&size))
            || self
                .echo
                .iter()
                .any(|(times, rest)| size.checked_sub(times * len) == Some(*rest))
    }
}

/// All sites of a log.
pub struct Pages<'a> {
    sites: Vec<Site<'a>>,
    /// Normal pages of every site: a server gives the page of one of its sites to a host name
    /// it does not know.
    any: BTreeSet<u64>,
}

impl<'a> Pages<'a> {
    pub fn new(sites: usize) -> Pages<'a> {
        Pages {
            sites: (0..sites).map(|_| Site::default()).collect(),
            any: BTreeSet::new(),
        }
    }

    pub fn probe(&mut self, site: usize, s: Seen<'a>) {
        self.sites[site].probes.push(s);
    }

    pub fn home(&mut self, site: usize, len: u64, size: u64) {
        self.sites[site].home.push((len, size));
    }

    /// The site has refused such a path at least once, so a 2xx answer means something.
    pub fn refuses(&mut self, site: usize) {
        self.sites[site].refuses = true;
    }

    pub fn learn(&mut self) {
        for s in &mut self.sites {
            s.learn();
            self.any.extend(&s.exact);
        }
    }

    pub fn judge(&self, site: usize, len: u64, size: Option<u64>) -> Is {
        let site = &self.sites[site];
        let Some(size) = size else {
            return if site.refuses { Is::Own } else { Is::Unsure };
        };
        if site.normal(len, size) || self.any.contains(&size) {
            return Is::Normal;
        }
        let near_home = site
            .home
            .iter()
            .any(|(_, h)| *h >= PAGE && h.abs_diff(size) <= play(*h));
        let like_the_rest = site
            .open
            .is_some_and(|usual| usual.abs_diff(size) <= usual / 4);
        if near_home || like_the_rest {
            Is::Unsure
        } else {
            Is::Own
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBES: [(&str, &str, u64); 6] = [
        ("/.env", ".env", 5),
        ("/.git/", ".git", 12),
        ("/dump.sql", "backup", 9),
        ("/pma", "pma", 4),
        ("/.aws/", ".aws", 17),
        ("/.htpasswd", ".htpasswd", 10),
    ];

    /// One site whose answer to every probe has the size `f(number, length of the path)`.
    fn site(refuses: bool, home: &[(u64, u64)], f: impl Fn(u64, u64) -> u64) -> Pages<'static> {
        let mut p = Pages::new(1);
        for (i, (group, family, len)) in PROBES.into_iter().enumerate() {
            let size = f(i as u64, len);
            p.probe(
                0,
                Seen {
                    group,
                    family,
                    len,
                    size,
                },
            );
        }
        home.iter().for_each(|(l, s)| p.home(0, *l, *s));
        if refuses {
            p.refuses(0);
        }
        p.learn();
        p
    }

    #[test]
    fn one_page_for_every_address() {
        let p = site(false, &[], |_, _| 1893);
        assert_eq!(p.judge(0, 5, Some(1893)), Is::Normal);
        assert_eq!(p.judge(0, 5, Some(60)), Is::Own);
        assert_eq!(p.judge(0, 5, Some(90_000)), Is::Own);
    }

    #[test]
    fn a_page_that_repeats_the_address() {
        let p = site(false, &[], |_, len| 3000 + 2 * len);
        assert_eq!(p.judge(0, 33, Some(3066)), Is::Normal);
        assert_eq!(p.judge(0, 33, Some(120)), Is::Own);
        // one probe is enough when the front page shows the same
        let mut p = Pages::new(1);
        p.home(0, 1, 101);
        for (group, len) in [("/.env", 5), ("/.env.old", 9)] {
            p.probe(
                0,
                Seen {
                    group,
                    family: ".env",
                    len,
                    size: 100 + len,
                },
            );
        }
        p.learn();
        assert_eq!(p.judge(0, 5, Some(105)), Is::Normal);
    }

    #[test]
    fn a_page_with_something_new_in_it_every_time() {
        let p = site(false, &[], |i, _| 7000 + i * 11);
        assert_eq!(p.judge(0, 5, Some(7030)), Is::Normal);
        // outside what was seen, but like the rest of a site that refuses nothing
        assert_eq!(p.judge(0, 5, Some(7300)), Is::Unsure);
        assert_eq!(p.judge(0, 5, Some(300)), Is::Own);
        // small files of nearly one size are not a page
        let p = site(true, &[], |i, _| 100 + i * 7);
        assert_eq!(p.judge(0, 5, Some(107)), Is::Own);
    }

    #[test]
    fn copies_of_one_secret_are_not_the_normal_page() {
        let mut p = Pages::new(1);
        for (group, len) in [("/.env", 5), ("/.env.bak", 9), ("/.env.old", 10)] {
            let s = Seen {
                group,
                family: ".env",
                len,
                size: 211,
            };
            p.probe(0, s);
        }
        p.learn();
        assert_eq!(p.judge(0, 5, Some(211)), Is::Own);
    }

    #[test]
    fn the_front_page_and_other_sites_help() {
        let p = site(true, &[(1, 777)], |i, _| 40 + 100 * i);
        assert_eq!(p.judge(0, 5, Some(777)), Is::Normal);
        assert_eq!(p.judge(0, 5, Some(790)), Is::Unsure);
        assert_eq!(p.judge(0, 5, Some(2000)), Is::Own);
        let mut p = Pages::new(2);
        p.home(0, 1, 777);
        p.learn();
        assert_eq!(p.judge(1, 5, Some(777)), Is::Normal);
    }

    #[test]
    fn an_answer_without_a_size() {
        assert_eq!(site(true, &[], |_, _| 0).judge(0, 5, None), Is::Own);
        assert_eq!(site(false, &[], |_, _| 0).judge(0, 5, None), Is::Unsure);
    }
}
