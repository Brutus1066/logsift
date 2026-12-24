# Changelog

## 1.0.0

Judging is new. On eight made-up sites with 5 leaks between them, 0.2.0 raised 110 alarms and missed three copies of a `.env`; 1.0.0 raises the 5.

- Every site is judged on its own when the log names the host, and findings name it.
- Learns the normal page of a site also when it repeats the address or changes a little each time. Several copies of one secret are no longer taken for the normal page.
- A private folder such as `.git` is one finding with the number of files, not one for every file.
- Findings name the file and line where they begin, and say what to do.
- `--about ADDRESS`: everything one address did. `--demo`: a report on made-up logs. `--zone`: the time zone of lines that name none.
- Reads Nginx Proxy Manager, Docker's own log files, `docker compose logs`, and lines with several forwarded addresses in front.
- A folder is searched with its folders, so `/var/log` works. What cannot be read is named, and the exit code is then never 0. Files packed with xz, zstd or bzip2, and UTF-16, are recognised and told apart from damage.
- SSH: a password login to a name that many other addresses are guessing at; `--min-severity info` lists all logins.
- Knows more secrets (keys, `credentials.json`, `docker-compose.yml`, site archives, Spring's `heapdump` and others). Admin pages are a medium finding of their own. Pages of a code forge about such files are not findings.
- An attack pattern is only called answered when the page always had another size before.
- New report for people; `--jsonl` is as it was. Ids in a baseline change for findings that now name a host or a folder: save the baseline again.

## 0.2.0

First public release (crates.io only).

- Reads nginx and Apache (also with the virtual host in front), Caddy and Traefik JSON, nginx JSON, IIS W3C, `auth.log` and journal text; plain or gzip; single files, folders or standard input. Files are read oldest first whatever order they are named in.
- Judges the answer, not the probe: a 2xx answer that is the site's normal page is not reported as a leak, and an exploit string only counts when the page answered it differently.
- SSH: also sees guessing on servers that only take keys, counts a connection once, finds slow guessing, and reads the address from where sshd writes it, so a user name cannot put the blame on someone else.
- Web sign-in guessing, and the moment when the answer changes after it.
- Background noise (scans, guessing) is counted in one line instead of listed; `--min-severity low` lists it.
- `--since 24h` for scheduled runs.
- Exits with 2, not 0, when it understood nothing in a log.

## 0.1.0

Private first version, not published.
