# Notes for whoever works on logsift next

Rules: read-only; never print attacker text, failed user names, query strings, user agents or cookies; no advice about getting around anything; no auto-blocking.

Where: `src/formats.rs` one line of any web log -> `Entry`; `src/web.rs` what a path says; `src/pages.rs` learns a site's normal page; `src/detect.rs` judges the answers; `src/auth.rs` sshd lines and guessing; `src/about.rs` one address; `src/input.rs` files, gzip, order; `src/time.rs` dates without a date library; `src/lib.rs` tells lines apart and holds it together.

Lessons, all from real logs and real traffic:

- Debian 13 logs `sshd-session[pid]`, not `sshd[pid]`. A server that only takes keys writes no "Failed password" at all.
- Sites that answer 200 to everything make every probe look like a leak. Judge by size, per site, and learn from several *kinds* of probes: copies of one file share a size too.
- Debian's Apache logs `%O`, which counts the headers, so an empty answer is not 0 bytes there.
- With nothing to compare an answer with, say "unclear", never "different".
- Host names in a log are chosen by the visitor. They are checked, counted up to a limit, and the same thing on many of them is one finding.
- In a test, a page whose size is its address plus a constant looks like a page that repeats the address. Give pages sizes of their own.

Ideas not started: follow mode, slow-request findings, gaps in a log, Dropbear and HAProxy lines.
