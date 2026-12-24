//! `--demo`: made-up logs of made-up sites, to show what a report looks like. All addresses
//! are from the ranges kept for examples.

/// (file name, lines).
pub fn logs() -> Vec<(&'static str, Vec<String>)> {
    let web = |host: &str, ip: &str, sec: u32, request: &str, status: u16, size: usize| {
        format!(
            "{host}:443 {ip} - - [19/Dec/2026:03:{:02}:{:02} +0000] \"{request} HTTP/1.1\" {status} {size} \"-\" \"-\"",
            sec / 60 % 60,
            sec % 60
        )
    };
    let (shop, app) = ("shop.example", "app.example");
    let (visitor, scanner) = ("192.0.2.44", "198.51.100.7");
    let mut access = Vec::new();
    for (i, page) in ["/", "/boots", "/cart", "/", "/boots"].iter().enumerate() {
        let size = 4000 + page.len() * 531;
        access.push(web(
            shop,
            visitor,
            i as u32,
            &format!("GET {page}"),
            200,
            size,
        ));
    }
    // both sites are scanned for the same things; the app answers all with one page
    let probes = [
        "/.env",
        "/.aws/credentials",
        "/wp-config.php.bak",
        "/dump.sql",
        "/server-status",
        "/.htpasswd",
    ];
    let missing = (0..30).map(|i| format!("/old/page-{i}"));
    let paths: Vec<String> = probes
        .iter()
        .map(|p| p.to_string())
        .chain(missing)
        .collect();
    for (i, p) in paths.iter().enumerate() {
        let sec = 60 + i as u32;
        let (status, size) = if p == "/.env" { (200, 311) } else { (404, 146) };
        access.push(web(shop, scanner, sec, &format!("GET {p}"), status, size));
        access.push(web(app, scanner, sec, &format!("GET {p}"), 200, 1893));
    }
    for (i, p) in ["config", "HEAD", "index"].iter().enumerate() {
        let p = format!("GET /.git/{p}");
        access.push(web(shop, scanner, 110 + i as u32, &p, 200, 21 + i * 260));
    }
    for i in 0..48 {
        let p = format!("GET /.git/objects/{i:02x}/made-up-{}", i * i);
        access.push(web(shop, scanner, 120 + i, &p, 200, 90 + i as usize * 7));
    }

    let mut auth = Vec::new();
    for i in 0..40u32 {
        let ip = 10 + i % 9;
        auth.push(format!(
            "2026-12-19T03:{:02}:10+00:00 web sshd-session[{i}]: Failed password for root from 203.0.113.{ip} port {} ssh2",
            i % 60,
            4000 + i
        ));
    }
    for i in 0..7 {
        auth.push(format!(
            "2026-12-19T04:10:{:02}+00:00 web sshd-session[77]: Failed password for backup from 198.51.100.99 port {} ssh2",
            i * 6,
            5000 + i
        ));
    }
    auth.push("2026-12-19T04:11:02+00:00 web sshd-session[78]: Accepted password for backup from 198.51.100.99 port 5012 ssh2".into());
    vec![("demo/access.log", access), ("demo/auth.log", auth)]
}

#[cfg(test)]
mod tests {
    use crate::{Analyzer, Limits, Severity, time::Clock};

    #[test]
    fn the_demo_shows_what_matters_and_nothing_else() {
        let mut a = Analyzer::new(Limits::default(), Clock::fixed(2026), None);
        for (name, lines) in super::logs() {
            a.file(name);
            lines.iter().for_each(|l| a.feed(l));
        }
        let (r, _) = a.finish();
        assert_eq!(r.not_understood, 0);
        let shown: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::Medium)
            .map(|f| (f.kind, f.subject.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                ("sensitive-path-served", "shop.example/.env"),
                ("sensitive-path-served", "shop.example/.git/"),
                ("ssh-success-after-failures", "198.51.100.99"),
            ]
        );
    }
}
