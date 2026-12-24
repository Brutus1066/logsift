//! Web access logs, whatever wrote them. Every parser turns one line into the same `Entry`:
//!
//! - nginx and Apache common/combined, also with the virtual host in front (Apache's
//!   `vhost_combined`);
//! - JSON lines: Caddy, Traefik, and nginx with a JSON `log_format` using nginx's own names;
//! - Nginx Proxy Manager, which puts the time first and the visitor in `[Client ...]`;
//! - IIS (W3C extended), whose `#Fields:` line says what the columns are.

use crate::time;
use serde_json::Value;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ip: String,
    pub time: i64,
    /// The site that was asked for, lower-case and without the port. Empty when the log does
    /// not say, or when what the visitor sent is not a host name.
    pub host: String,
    /// Empty when the request line was not a request at all (TLS sent to a plain port).
    pub method: String,
    /// As sent: percent-encoded, with the query.
    pub path: String,
    pub status: u16,
    /// Bytes in the answer. None when the log does not say, and for HEAD, where the number
    /// says nothing about the page.
    pub size: Option<u64>,
}

/// An address in one spelling: `::ffff:1.2.3.4` is `1.2.3.4`.
pub fn address(s: &str) -> Option<String> {
    let s = s.trim_start_matches('[').trim_end_matches(']');
    s.parse::<IpAddr>()
        .ok()
        .map(|i| i.to_canonical().to_string())
}

fn is_method(m: &str) -> bool {
    !m.is_empty() && m.len() <= 10 && m.bytes().all(|b| b.is_ascii_uppercase())
}

fn valid_status(s: u64) -> Option<u16> {
    (100..600).contains(&s).then_some(s as u16)
}

fn entry(ip: String, time: i64, method: &str, path: &str, status: u16, size: Option<u64>) -> Entry {
    Entry {
        ip,
        time,
        host: String::new(),
        method: method.to_string(),
        path: path.to_string(),
        status,
        size: size.filter(|_| method != "HEAD"),
    }
}

impl Entry {
    fn on(mut self, host: &str) -> Entry {
        self.host = host_name(host);
        self
    }
}

/// `Shop.example:443` is `shop.example`. The visitor chooses this text, so anything that is
/// not a plain host name becomes empty.
fn host_name(s: &str) -> String {
    let s = match s.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => match s.rsplit_once(':') {
            Some((h, port)) if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => s,
        },
    };
    let s = s.trim_end_matches('.');
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':');
    if s.len() > 253 || !s.bytes().any(|b| b.is_ascii_alphanumeric()) || !s.bytes().all(plain) {
        return String::new();
    }
    s.to_ascii_lowercase()
}

/// The method and path of a request line, or the whole text when it is not a request.
fn request_line(request: &str) -> (&str, &str) {
    let mut parts = request.split(' ');
    match (parts.next(), parts.next()) {
        (Some(m), Some(p)) if is_method(m) => (m, p),
        _ => ("", request),
    }
}

/// The end of a quoted field: the first `"` that is not escaped.
fn closing_quote(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// `[vhost:port ]IP ident user [time] "METHOD path PROTO" status bytes ...`
pub fn parse_clf(line: &str) -> Option<Entry> {
    let (first, rest) = line.split_once(' ')?;
    let (host, ip, rest) = match address(first.trim_end_matches(',')) {
        // `X-Forwarded-For` logged as the address: `visitor, proxy, proxy - - [`
        Some(ip) => ("", ip, rest),
        // the virtual host comes first; the address is the second word
        None => {
            let (second, rest) = rest.split_once(' ')?;
            (first, address(second.trim_end_matches(','))?, rest)
        }
    };
    let open = rest.find('[')?;
    if open > 80 {
        return None;
    }
    let close = open + rest[open..].find(']')?;
    let time = time::parse_clf(&rest[open + 1..close])?;
    let rest = rest[close + 1..].trim_start().strip_prefix('"')?;
    let end = closing_quote(rest)?;
    let (method, path) = request_line(&rest[..end]);
    let mut after = rest[end + 1..].split_whitespace();
    let status = valid_status(after.next()?.parse().ok()?)?;
    let size = match after.next() {
        Some("-") => Some(0),
        Some(n) => n.parse().ok(),
        None => None,
    };
    Some(entry(ip, time, method, path, status, size).on(host))
}

/// Nginx Proxy Manager, both of its formats:
/// `[time] cache upstream status - METHOD scheme host "path" [Client IP] [Length N] ...` and
/// the same without `cache upstream`.
pub fn parse_npm(line: &str) -> Option<Entry> {
    let (stamp, rest) = line.strip_prefix('[')?.split_once("] ")?;
    let time = time::parse_clf(stamp)?;
    let (head, rest) = rest.split_once('"')?;
    // from the end, because the upstream's status can be several words
    let mut words = head.split_whitespace().rev();
    let (host, _scheme, method) = (words.next()?, words.next()?, words.next()?);
    if words.next()? != "-" {
        return None;
    }
    let status = valid_status(words.next()?.parse().ok()?)?;
    let end = closing_quote(rest)?;
    let (ip, after) = rest[end + 1..]
        .trim_start()
        .strip_prefix("[Client ")?
        .split_once(']')?;
    let size = after
        .trim_start()
        .strip_prefix("[Length ")
        .and_then(|l| l.split(']').next())
        .and_then(|n| n.parse().ok());
    let method = if is_method(method) { method } else { "" };
    Some(entry(address(ip)?, time, method, &rest[..end], status, size).on(host))
}

/// The time of a line about a plain TCP or UDP connection in Nginx Proxy Manager's format:
/// understood, and no web request.
pub fn npm_stream(line: &str) -> Option<i64> {
    let (stamp, rest) = line.strip_prefix('[')?.split_once("] ")?;
    rest.starts_with("[Client ")
        .then(|| time::parse_clf(stamp))?
}

fn text<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| v.get(k).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
}

/// A number that some servers write as a string.
fn number(v: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|k| match v.get(k)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    })
}

fn json_time(v: &Value) -> Option<i64> {
    const KEYS: [&str; 8] = [
        "ts",
        "time",
        "timestamp",
        "@timestamp",
        "time_iso8601",
        "time_local",
        "StartUTC",
        "msec",
    ];
    KEYS.iter().find_map(|k| match v.get(k)? {
        Value::Number(n) => {
            let t = n.as_f64()?;
            // seconds, or milliseconds when that large
            let t = if t > 1e11 { t / 1000.0 } else { t };
            (0.0..7_258_118_400.0).contains(&t).then_some(t as i64)
        }
        Value::String(s) => time::parse_iso(s)
            .or_else(|| time::parse_clf(s))
            .or_else(|| s.parse::<f64>().ok().filter(|t| *t > 0.0).map(|t| t as i64)),
        _ => None,
    })
}

/// The line inside a line of Docker's own log files: `{"log":"...","stream":"stdout","time":...}`.
pub fn docker_line(line: &str) -> Option<String> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    v.get("stream")?.as_str()?;
    Some(v.get("log")?.as_str()?.trim_end().to_string())
}

/// One JSON object. Names are those of Caddy, Traefik and nginx's variables.
pub fn parse_json(line: &str) -> Option<Entry> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let status = valid_status(number(
        &v,
        &["status", "DownstreamStatus", "OriginStatus", "status_code"],
    )?)?;
    let time = json_time(&v)?;
    let size = number(
        &v,
        &[
            "size",
            "DownstreamContentSize",
            "body_bytes_sent",
            "bytes_sent",
            "bytes",
        ],
    );
    // Caddy keeps the request in an object of its own; nginx's `request` is the request line.
    let req = v.get("request").filter(|r| r.is_object()).unwrap_or(&v);
    let ip = text(
        req,
        &[
            "client_ip",
            "remote_ip",
            "ClientHost",
            "remote_addr",
            "clientip",
            "remote_host",
        ],
    )
    .and_then(address)?;
    let host = text(
        req,
        &["host", "RequestHost", "http_host", "server_name", "vhost"],
    )
    .unwrap_or("");
    if let Some(line) = v.get("request").and_then(Value::as_str) {
        let (m, p) = request_line(line);
        return Some(entry(ip, time, m, p, status, size).on(host));
    }
    let method = text(req, &["method", "RequestMethod", "request_method"])
        .filter(|m| is_method(m))
        .unwrap_or("");
    let path = text(req, &["uri", "RequestPath", "request_uri", "url", "path"])?;
    Some(entry(ip, time, method, path, status, size).on(host))
}

/// The columns of an IIS log, from its last `#Fields:` line.
#[derive(Debug, Default, Clone)]
pub struct Iis {
    fields: Vec<String>,
}

impl Iis {
    /// Reads a `#` line. True when it is one (there is nothing else to learn from it).
    pub fn header(&mut self, line: &str) -> bool {
        if let Some(f) = line.strip_prefix("#Fields:") {
            self.fields = f.split_whitespace().map(str::to_ascii_lowercase).collect();
        }
        line.starts_with('#')
    }

    pub fn parse(&self, line: &str) -> Option<Entry> {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if self.fields.is_empty() || cols.len() != self.fields.len() {
            return None;
        }
        let get = |name: &str| {
            let i = self.fields.iter().position(|f| f == name)?;
            Some(cols[i]).filter(|c| *c != "-")
        };
        let time = time::parse_iso(&format!("{}T{}Z", get("date")?, get("time")?))?;
        let path = match (get("cs-uri-stem")?, get("cs-uri-query")) {
            (p, Some(q)) => format!("{p}?{q}"),
            (p, None) => p.to_string(),
        };
        Some(
            entry(
                address(get("c-ip")?)?,
                time,
                get("cs-method").filter(|m| is_method(m)).unwrap_or(""),
                &path,
                valid_status(get("sc-status")?.parse().ok()?)?,
                get("sc-bytes").and_then(|b| b.parse().ok()),
            )
            .on(get("cs-host").unwrap_or("")),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_797_674_400; // 2026-12-19 10:00:00 UTC

    #[test]
    fn common_and_combined() {
        let e = parse_clf(
            "203.0.113.9 - bob [19/Dec/2026:11:00:00 +0100] \"GET /a%20b?x=1 HTTP/1.1\" 404 12 \"-\" \"curl/8\"",
        )
        .unwrap();
        assert_eq!(
            e,
            entry("203.0.113.9".into(), T, "GET", "/a%20b?x=1", 404, Some(12))
        );
        // IPv6, a quote escaped inside the request, and `-` for no bytes
        let e = parse_clf(
            "2001:db8::1 - - [19/Dec/2026:10:00:00 +0000] \"GET /q\\\"x HTTP/1.1\" 200 -",
        )
        .unwrap();
        assert_eq!(
            (e.ip.as_str(), e.path.as_str(), e.size),
            ("2001:db8::1", "/q\\\"x", Some(0))
        );
        // an IPv4 address written as IPv6 is the same visitor
        let e = parse_clf(
            "::ffff:203.0.113.9 - - [19/Dec/2026:10:00:00 +0000] \"HEAD / HTTP/1.1\" 200 99",
        )
        .unwrap();
        assert_eq!((e.ip.as_str(), e.size), ("203.0.113.9", None));
        // TLS bytes sent to a plain port are not a request but still an answer
        let e = parse_clf(
            "203.0.113.9 - - [19/Dec/2026:10:00:00 +0000] \"\\x16\\x03\\x01\" 400 150 \"-\" \"-\"",
        )
        .unwrap();
        assert_eq!((e.method.as_str(), e.status), ("", 400));
        for bad in [
            "",
            "not a log line",
            "999.1.1.1 - - [19/Dec/2026:10:00:01 +0000] \"GET / HTTP/1.1\" 200 1",
            "1.2.3.4 - - [19/Dec/2026:10:00:01 +0000] \"GET / HTTP/1.1\" 999 1",
            "1.2.3.4 - - [bad time] \"GET / HTTP/1.1\" 200 1",
        ] {
            assert!(parse_clf(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn apache_with_the_virtual_host_in_front() {
        let e = parse_clf(
            "www.example.org:443 203.0.113.9 - - [19/Dec/2026:10:00:00 +0000] \"GET /x HTTP/1.1\" 200 7 \"-\" \"-\"",
        )
        .unwrap();
        assert_eq!(
            e,
            entry("203.0.113.9".into(), T, "GET", "/x", 200, Some(7)).on("www.example.org")
        );
    }

    #[test]
    fn a_host_is_a_plain_name_or_nothing() {
        for (given, want) in [
            ("Shop.Example:8443", "shop.example"),
            ("shop.example.", "shop.example"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("203.0.113.1", "203.0.113.1"),
            ("-", ""),
            ("", ""),
            ("${jndi:ldap://e/x}", ""),
            ("a b", ""),
        ] {
            assert_eq!(host_name(given), want, "{given}");
        }
    }

    #[test]
    fn forwarded_addresses_name_the_visitor_and_not_the_proxy() {
        let e = parse_clf(
            "203.0.113.9, 10.0.0.1 - - [19/Dec/2026:10:00:00 +0000] \"GET /x HTTP/1.1\" 200 7",
        )
        .unwrap();
        assert_eq!((e.ip.as_str(), e.host.as_str()), ("203.0.113.9", ""));
    }

    #[test]
    fn nginx_proxy_manager_both_formats() {
        let want = |status, size| {
            entry("203.0.113.9".into(), T, "GET", "/a?b=1", status, size).on("shop.example")
        };
        for (l, e) in [
            (
                r#"[19/Dec/2026:10:00:00 +0000] - 200 200 - GET https shop.example "/a?b=1" [Client 203.0.113.9] [Length 1234] [Gzip -] [Sent-to 10.0.0.9] "Mozilla/5.0" "-""#,
                want(200, Some(1234)),
            ),
            // two upstreams were tried
            (
                r#"[19/Dec/2026:10:00:00 +0000] MISS 502, 200 200 - GET https shop.example "/a?b=1" [Client 203.0.113.9] [Length 1234] [Gzip 2.1] [Sent-to 10.0.0.9] "x" "-""#,
                want(200, Some(1234)),
            ),
            (
                r#"[19/Dec/2026:10:00:00 +0000] 404 - GET https shop.example "/a?b=1" [Client 203.0.113.9] [Length 9] [Gzip -] "x" "-""#,
                want(404, Some(9)),
            ),
        ] {
            assert_eq!(parse_npm(l), Some(e), "{l}");
        }
        let stream = "[19/Dec/2026:10:00:00 +0000] [Client 203.0.113.9:5000] TCP 200 1 2 0.1 [Sent-to 10.0.0.9:22] [Sent 1] [Received 2] [Time 0.0] - -";
        assert_eq!(parse_npm(stream), None);
        assert_eq!(npm_stream(stream), Some(T));
        assert_eq!(npm_stream("[error] x"), None);
    }

    #[test]
    fn a_line_from_dockers_own_file() {
        assert_eq!(
            docker_line(r#"{"log":"a \"b\"\n","stream":"stdout","time":"2026-12-19T10:00:00Z"}"#),
            Some("a \"b\"".into())
        );
        assert_eq!(docker_line(r#"{"log":"a"}"#), None);
    }

    #[test]
    fn caddy_traefik_and_nginx_json() {
        let want = entry("203.0.113.9".into(), T, "GET", "/a?b=1", 200, Some(10900));
        assert_eq!(
            parse_json(r#"{"ClientHost":"203.0.113.9","RequestMethod":"GET","RequestHost":"X.org:443","RequestPath":"/","DownstreamStatus":200,"StartUTC":"2026-12-19T10:00:00Z"}"#)
                .unwrap()
                .host,
            "x.org"
        );
        for l in [
            r#"{"level":"info","ts":1797674400.52,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"172.16.0.1","remote_port":"41342","client_ip":"203.0.113.9","proto":"HTTP/2.0","method":"GET","uri":"/a?b=1","headers":{"Cookie":["REDACTED"]}},"duration":0.0009,"size":10900,"status":200}"#,
            r#"{"ClientHost":"203.0.113.9","RequestMethod":"GET","RequestPath":"/a?b=1","DownstreamStatus":200,"DownstreamContentSize":10900,"StartUTC":"2026-12-19T10:00:00.1Z"}"#,
            r#"{"time_iso8601":"2026-12-19T11:00:00+01:00","remote_addr":"203.0.113.9","request":"GET /a?b=1 HTTP/1.1","status":"200","body_bytes_sent":"10900"}"#,
            r#"{"time_local":"19/Dec/2026:10:00:00 +0000","remote_addr":"203.0.113.9","request_method":"GET","request_uri":"/a?b=1","status":200,"body_bytes_sent":10900}"#,
        ] {
            assert_eq!(parse_json(l).as_ref(), Some(&want), "{l}");
        }
        for other in [
            r#"{"level":"info","ts":1797674400.52,"msg":"serving initial configuration"}"#,
            r#"{"status":200}"#,
            "{ not json",
            "[1,2]",
        ] {
            assert!(parse_json(other).is_none(), "{other}");
        }
    }

    #[test]
    fn iis_columns_come_from_the_fields_line() {
        let mut i = Iis::default();
        let line = "2026-12-19 10:00:00 10.0.0.5 GET /a b=1 443 - 203.0.113.9 Mozilla/5.0+(x) - 200 0 0 15";
        assert!(i.parse(line).is_none(), "no #Fields line yet");
        assert!(i.header("#Software: Microsoft Internet Information Services 10.0"));
        assert!(i.header("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken"));
        assert!(!i.header(line));
        assert_eq!(
            i.parse(line),
            Some(entry("203.0.113.9".into(), T, "GET", "/a?b=1", 200, None))
        );
        assert!(i.parse("2026-12-19 10:00:00 too few").is_none());
    }
}
