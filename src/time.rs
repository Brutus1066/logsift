//! Times in the two log styles, as seconds since 1970 (UTC), without any date library.

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Days since 1970-01-01 of a calendar date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The calendar date of a day count: the inverse of `days_from_civil`.
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn epoch(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    let ok = (1..=12).contains(&mo)
        && (1..=31).contains(&d)
        && (0..24).contains(&h)
        && (0..60).contains(&mi)
        && (0..=60).contains(&s)
        && (1970..=2200).contains(&y);
    ok.then(|| days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s)
}

/// `2026-12-19 10:00:00 UTC`.
pub fn show(t: i64) -> String {
    let (y, m, d) = civil_from_days(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

fn month(name: &str) -> Option<i64> {
    MONTHS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(name))
        .map(|i| i as i64 + 1)
}

/// `+0100`, `-05:30` or `Z`, in seconds east of UTC.
pub fn offset(tz: &str) -> Option<i64> {
    if tz == "Z" || tz == "z" {
        return Some(0);
    }
    let sign = match tz.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = tz[1..].chars().filter(|c| *c != ':').collect();
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: i64 = digits[..2].parse().ok()?;
    let m: i64 = digits[2..].parse().ok()?;
    (h < 24 && m < 60).then_some(sign * (h * 3600 + m * 60))
}

/// A web server's time: `19/Dec/2026:10:00:00 +0100`.
pub fn parse_clf(s: &str) -> Option<i64> {
    let (stamp, tz) = s.trim().split_once(' ').unwrap_or((s.trim(), "+0000"));
    let (date, time) = stamp.split_once(':')?;
    let mut d = date.split('/');
    let day: i64 = d.next()?.parse().ok()?;
    let mo = month(d.next()?)?;
    let y: i64 = d.next()?.parse().ok()?;
    let mut t = time.split(':');
    let h: i64 = t.next()?.parse().ok()?;
    let mi: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next()?.parse().ok()?;
    Some(epoch(y, mo, day, h, mi, sec)? - offset(tz)?)
}

/// `2026-12-19T10:00:00.1+01:00`; no offset means UTC.
pub fn parse_iso(s: &str) -> Option<i64> {
    let (date, time) = s.trim().split_once(['T', ' '])?;
    let mut d = date.split('-');
    let (y, mo, day) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let cut = time.find(['Z', 'z', '+', '-']).unwrap_or(time.len());
    let (clock, tz) = time.split_at(cut);
    let (h, mi, s) = clock_of(clock.split('.').next()?)?;
    let tz = if tz.is_empty() { "Z" } else { tz };
    Some(epoch(y, mo, day, h, mi, s)? - offset(tz)?)
}

/// `10:00:00`.
fn clock_of(s: &str) -> Option<(i64, i64, i64)> {
    let mut t = s.split(':');
    let hms = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    t.next().is_none().then_some(hms)
}

/// `90s`, `30m`, `24h`, `7d` or `2w`, in seconds.
pub fn parse_duration(s: &str) -> Option<i64> {
    let s = s.trim();
    let unit = match s.chars().last()? {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        'w' => 7 * 86_400,
        _ => return None,
    };
    let n: i64 = s[..s.len() - 1].parse().ok()?;
    (1..=1_000_000).contains(&n).then(|| n * unit)
}

/// Which year a log line without a year belongs to.
#[derive(Debug, Clone, Copy)]
pub enum Year {
    /// Given with `--year`.
    Fixed(i64),
    /// This year, or last year when that would put the line in the future (December logs
    /// read in January). The number is the current time.
    Infer(i64),
}

/// What a line leaves out: the year, and how far its clock is from UTC.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    pub year: Year,
    /// Seconds east of UTC, for lines that name no time zone.
    pub zone: i64,
}

impl Clock {
    /// Lines in UTC, all from one year.
    pub fn fixed(year: i64) -> Clock {
        Clock {
            year: Year::Fixed(year),
            zone: 0,
        }
    }
}

/// The time at the start of a log line, and the rest of the line after it. Two styles:
/// `Dec 19 10:00:00 host ...` (no year, no zone) and
/// `2026-12-19T10:00:00.123456+00:00 host ...`.
pub fn parse_stamp(line: &str, clock: Clock) -> Option<(i64, &str)> {
    let line = line.trim_start();
    let (first, rest) = line.split_once(' ')?;
    if first.len() >= 19 && first.as_bytes().get(10) == Some(&b'T') {
        return Some((parse_iso(first)?, rest));
    }
    let mo = month(first)?;
    let rest = rest.trim_start();
    let (day, rest) = rest.split_once(' ')?;
    let rest = rest.trim_start();
    let (hms, rest) = rest.split_once(' ')?;
    let day: i64 = day.parse().ok()?;
    let (h, mi, s) = clock_of(hms)?;
    let at = |y| Some(epoch(y, mo, day, h, mi, s)? - clock.zone);
    let secs = match clock.year {
        Year::Fixed(y) => at(y)?,
        Year::Infer(now) => {
            let this = civil_from_days(now.div_euclid(86_400)).0;
            let t = at(this)?;
            if t > now + 86_400 { at(this - 1)? } else { t }
        }
    };
    Some((secs, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        for d in [-800, 0, 59, 60, 365, 11_016, 11_017, 20_000, 47_482] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d, "{y}-{m}-{dd}");
        }
        assert_eq!(show(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(show(1_797_674_400), "2026-12-19 10:00:00 UTC");
    }

    #[test]
    fn web_server_times() {
        let t = parse_clf("19/Dec/2026:10:00:00 +0000").unwrap();
        assert_eq!(show(t), "2026-12-19 10:00:00 UTC");
        assert_eq!(parse_clf("19/Dec/2026:11:00:00 +0100"), Some(t));
        assert_eq!(parse_clf("19/Dec/2026:04:30:00 -0530"), Some(t));
        assert_eq!(parse_clf("19/Dec/2026:10:00:00"), Some(t));
        assert_eq!(parse_clf("32/Dec/2026:10:00:00 +0000"), None);
        assert_eq!(parse_clf("19/Foo/2026:10:00:00 +0000"), None);
        assert_eq!(parse_clf("19/Dec/2026:25:00:00 +0000"), None);
        assert_eq!(parse_clf("garbage"), None);
    }

    #[test]
    fn log_line_stamps() {
        let want = parse_clf("19/Dec/2026:10:00:00 +0000").unwrap();
        let y = Clock::fixed(2026);
        let (t, rest) = parse_stamp("Dec 19 10:00:00 host sshd[1]: x", y).unwrap();
        assert_eq!((t, rest), (want, "host sshd[1]: x"));
        let (t, rest) = parse_stamp("Dec  9 10:00:00 host x", y).unwrap();
        assert_eq!(show(t), "2026-12-09 10:00:00 UTC");
        assert_eq!(rest, "host x");
        let (t, rest) = parse_stamp("2026-12-19T10:00:00.123456+00:00 host x", y).unwrap();
        assert_eq!((t, rest), (want, "host x"));
        let (t, _) = parse_stamp("2026-12-19T11:00:00+01:00 host", y).unwrap();
        assert_eq!(t, want);
        assert_eq!(parse_stamp("2026-12-19T10:00:00Z h", y).unwrap().0, want);
        assert!(parse_stamp("not a stamp at all", y).is_none());
        // a server whose clock is two hours ahead; a line that names its zone is not moved
        let east = Clock {
            zone: 7200,
            ..Clock::fixed(2026)
        };
        assert_eq!(parse_stamp("Dec 19 12:00:00 host x", east).unwrap().0, want);
        assert_eq!(parse_stamp("2026-12-19T10:00:00Z h", east).unwrap().0, want);
        assert!(parse_stamp("Foo 19 10:00:00 host", y).is_none());
    }

    #[test]
    fn iso_times_and_durations() {
        let want = parse_clf("19/Dec/2026:10:00:00 +0000");
        for s in [
            "2026-12-19T10:00:00Z",
            "2026-12-19 10:00:00",
            "2026-12-19T10:00:00.123456789Z",
            "2026-12-19T05:00:00-05:00",
        ] {
            assert_eq!(parse_iso(s), want, "{s}");
        }
        for bad in [
            "",
            "2026-12-19",
            "2026-13-19T10:00:00Z",
            "2026-12-19T10:00Z",
            "x T y",
        ] {
            assert_eq!(parse_iso(bad), None, "{bad}");
        }
        assert_eq!(parse_duration("24h"), Some(86_400));
        assert_eq!(parse_duration("2w"), Some(1_209_600));
        for bad in [
            "",
            "h",
            "0d",
            "-1d",
            "7",
            "7y",
            "99999999999999999999d",
            "\u{e9}",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_december_line_read_in_january_belongs_to_last_year() {
        let jan = parse_clf("05/Jan/2027:00:00:00 +0000").unwrap();
        let clock = Clock {
            year: Year::Infer(jan),
            zone: 0,
        };
        let (t, _) = parse_stamp("Dec 30 10:00:00 h x", clock).unwrap();
        assert_eq!(show(t), "2026-12-30 10:00:00 UTC");
        let (t, _) = parse_stamp("Jan 02 10:00:00 h x", clock).unwrap();
        assert_eq!(show(t), "2027-01-02 10:00:00 UTC");
    }
}
