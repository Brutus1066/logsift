use clap::Parser;
use kindware_core::cli::Common;
use kindware_core::{baseline, exit};
use logsift::time::{self, Clock, Year};
use logsift::{Analyzer, Finding, Limits, Severity, demo, formats, input, next_line, report};
use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

/// Which of the probes in your web server and SSH logs got something? Read-only: it never
/// blocks, bans, runs or fetches anything, and never prints what an attacker typed.
///
/// Reads nginx, Apache, Caddy, Traefik, Nginx Proxy Manager and IIS access logs, Docker's log
/// files, auth.log and `journalctl` text, plain or gzip, in any mix and any order.
///
/// Exit codes: 0 nothing to report, 1 findings at or above --fail-on, 2 could not run, could
/// not read everything, or understood nothing.
#[derive(Parser)]
#[command(
    name = "logsift",
    version,
    after_help = "Only for the logs of servers you run."
)]
struct Args {
    /// Log files, or folders of them (/var/log). Use - for standard input.
    #[arg(required_unless_present = "demo", value_name = "FILE")]
    files: Vec<String>,
    /// Show what it says about made-up logs.
    #[arg(long, conflicts_with = "files")]
    demo: bool,
    /// Everything this address did in these logs, instead of the findings.
    #[arg(long, value_name = "ADDRESS", conflicts_with_all = ["demo", "jsonl", "baseline"])]
    about: Option<String>,
    #[command(flatten)]
    common: Common,
    /// Only lines from the last such as 24h, 7d or 2w.
    #[arg(long, value_name = "TIME")]
    since: Option<String>,
    /// Different missing or refused paths from one address within --window that make a scan.
    #[arg(long, default_value_t = 20, value_name = "N")]
    burst: usize,
    /// Seconds for --burst.
    #[arg(long, default_value_t = 60, value_name = "SECONDS")]
    window: i64,
    /// Server errors (5xx) in one minute that make a spike.
    #[arg(long, default_value_t = 30, value_name = "N")]
    spike: usize,
    /// Refused SSH logins from one address within --auth-window that make guessing.
    #[arg(long, default_value_t = 5, value_name = "N")]
    fails: usize,
    /// Refused SSH logins from one address in all, however slow, that make guessing.
    #[arg(long, default_value_t = 50, value_name = "N")]
    slow: usize,
    /// Web sign-in attempts from one address within --auth-window that make guessing.
    #[arg(long, default_value_t = 20, value_name = "N")]
    logins: usize,
    /// Seconds for --fails and --logins.
    #[arg(long, default_value_t = 600, value_name = "SECONDS")]
    auth_window: i64,
    /// The year of log lines that have none (auth.log). Default: this year, or last year for
    /// a line that would be in the future.
    #[arg(long)]
    year: Option<i64>,
    /// The server's time zone, such as +02:00, for log lines that name none (auth.log).
    #[arg(
        long,
        value_name = "OFFSET",
        default_value = "+00:00",
        allow_hyphen_values = true
    )]
    zone: String,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("logsift: {e}");
            exit::could_not_run()
        }
    }
}

fn run(args: &Args) -> Result<ExitCode, String> {
    let settings = args.common.settings()?;
    let known = match &args.common.baseline {
        Some(p) => baseline::load(p)?,
        None => HashSet::new(),
    };
    if [args.burst, args.fails, args.spike, args.slow, args.logins].contains(&0)
        || args.window < 1
        || args.auth_window < 1
    {
        return Err(
            "--burst, --window, --spike, --fails, --slow, --logins and --auth-window must be above 0"
                .into(),
        );
    }
    let since = match &args.since {
        Some(s) => {
            let back =
                time::parse_duration(s).ok_or("--since needs a time such as 90m, 24h, 7d or 2w")?;
            Some(now() - back)
        }
        None => None,
    };
    let limits = Limits {
        burst: args.burst,
        window: args.window,
        spike: args.spike,
        fails: args.fails,
        slow: args.slow,
        logins: args.logins,
        auth_window: args.auth_window,
    };
    let clock = Clock {
        year: args.year.map_or(Year::Infer(now()), Year::Fixed),
        zone: time::offset(&args.zone).ok_or("--zone needs an offset such as +02:00 or -0500")?,
    };
    let about = match &args.about {
        Some(a) => Some(formats::address(a).ok_or("--about needs an IP address")?),
        None => None,
    };

    let mut unread = Vec::new();
    let mut files = Vec::new();
    for name in args.files.iter().filter(|n| *n != "-") {
        let path = Path::new(name);
        let found =
            input::expand(path, &mut unread).map_err(|e| format!("cannot read {name}: {e}"))?;
        if found.is_empty() && unread.is_empty() {
            return Err(format!("no log files in the folder {name}"));
        }
        let named = !path.is_dir();
        files.extend(found.into_iter().map(|f| (f, named)));
    }
    let mut an = Analyzer::new(limits, clock, since.filter(|_| !args.demo));
    if let Some(ip) = &about {
        an.about(ip);
    }
    for f in &input::oldest_first(files, clock, &mut unread)? {
        an.file(&f.display().to_string());
        input::open(f)
            .and_then(|mut r| read_all(&mut r, &mut an))
            .map_err(|e| format!("cannot read {}: {e}", f.display()))?;
    }
    if args.files.iter().any(|n| n == "-") {
        an.file("standard input");
        read_all(&mut std::io::stdin().lock(), &mut an)
            .map_err(|e| format!("cannot read standard input: {e}"))?;
    }
    if args.demo {
        for (name, lines) in demo::logs() {
            an.file(name);
            lines.iter().for_each(|l| an.feed(l));
        }
    }

    let (r, names) = an.finish();
    // "nothing wrong" about lines nobody understood would be a lie
    if r.lines > 0 && r.not_understood == r.lines {
        return Err(format!(
            "none of the {} lines are in a log format it knows (see --help)",
            r.lines
        ));
    }
    let mut err = anstream::stderr().lock();
    let mut read = format!("{} lines", r.lines);
    if let (Some(a), Some(b)) = (r.first, r.last) {
        read += &format!(", {} to {}", time::show(a), time::show(b));
    }
    if let Some(a) = &r.about {
        let mut out = anstream::stdout().lock();
        write_out(write!(out, "{}", a.text(&names, &r.reported)))?;
        let _ = writeln!(err, "\n{read}.");
        return Ok(tell_unread(&unread, &mut err, false));
    }

    if let Some(p) = args
        .common
        .baseline
        .as_ref()
        .filter(|_| args.common.save_baseline)
    {
        let ids: Vec<String> = r.findings.iter().map(Finding::id).collect();
        baseline::save(p, &ids)?;
        let _ = writeln!(
            err,
            "baseline saved: {} finding(s) in {}",
            ids.len(),
            p.display()
        );
    }
    let shown: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.severity >= settings.min && !known.contains(&f.id()))
        .collect();
    let mut out = anstream::stdout().lock();
    write_out(if settings.jsonl {
        shown.iter().try_for_each(|f| writeln!(out, "{}", f.json()))
    } else {
        report::print(&shown, &mut out)
    })?;

    for n in &r.notes {
        let _ = writeln!(err, "note: {n}");
    }
    if shown.iter().any(|f| f.severity == Severity::High) && !args.demo {
        let _ = writeln!(
            err,
            "note: --about ADDRESS shows everything one address did in these logs"
        );
    }
    if r.lines == 0 {
        let _ = writeln!(err, "note: there were no lines to read");
    }
    let count = |s: Severity| shown.iter().filter(|f| f.severity == s).count();
    let parts: Vec<String> = [
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ]
    .into_iter()
    .filter(|s| count(*s) > 0)
    .map(|s| format!("{} {}", count(s), s.name()))
    .collect();
    let found = if parts.is_empty() {
        "Nothing found".to_string()
    } else {
        parts.join(", ")
    };
    let mut line = format!(
        "{found} in {read} ({} web, {} ssh, {} other, {} not understood",
        r.web_lines, r.auth_lines, r.other_lines, r.not_understood
    );
    if r.too_old > 0 {
        line += &format!(", {} older than --since", r.too_old);
    }
    line.push(')');
    let hidden = r.findings.len() - shown.len();
    if hidden > 0 {
        line += &format!(
            "; {hidden} smaller or known ones are not shown (--min-severity info shows more)"
        );
    }
    let _ = writeln!(err, "{line}.");
    let failing = shown.iter().any(|f| f.severity >= settings.fail_on);
    let code = tell_unread(&unread, &mut err, failing);
    Ok(if args.demo { ExitCode::SUCCESS } else { code })
}

/// Names what could not be read, and gives the exit code: a problem that was found beats an
/// incomplete reading, and that is never a clean result.
fn tell_unread(unread: &[String], err: &mut impl Write, failing: bool) -> ExitCode {
    for u in unread.iter().take(10) {
        let _ = writeln!(err, "not read: {u}");
    }
    if unread.len() > 10 {
        let _ = writeln!(err, "not read: {} more", unread.len() - 10);
    }
    if !unread.is_empty() {
        let _ = writeln!(
            err,
            "Not everything could be read, so this is not the whole picture (sudo may help)."
        );
    }
    exit::summary(failing, !unread.is_empty(), false)
}

/// A reader that has seen enough (`| head`) is no error.
fn write_out(r: std::io::Result<()>) -> Result<(), String> {
    match r {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(format!("cannot write the report: {e}"))
        }
        _ => Ok(()),
    }
}

fn read_all<R: BufRead + ?Sized>(r: &mut R, an: &mut Analyzer) -> std::io::Result<()> {
    let mut line = String::new();
    while next_line(r, &mut line)? {
        an.feed(&line);
    }
    Ok(())
}
