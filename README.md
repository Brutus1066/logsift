# logsift

Your server is probed all day. Which of those probes **got something**?

logsift reads your web server and SSH logs and shows only the few things that matter: a `.env` or `.git` folder that was really handed out, a planted script that answered, a password login that worked after many wrong ones. Everything that was refused is counted, not listed.

![logsift on made-up logs: an .env file that was served, a .git folder that gave out 51 files, and an SSH login after 7 wrong passwords](docs/logsift.png)

It only reads. It never blocks, bans, runs or fetches anything, needs no setup, and sends nothing anywhere. Only for the logs of servers you run.

## Install

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/logsift/main/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/logsift/main/install.ps1 | iex
```

Both check the SHA-256 of what they download. Or take a file from [Releases](https://github.com/Brutus1066/logsift/releases), or use `cargo install logsift --locked` with Rust 1.89 or newer.

## Use

```
logsift --demo                                  # what it says about made-up logs
sudo logsift /var/log                           # every log in a folder and its folders, rotated and .gz too
logsift access.log access.log.1 auth.log.2.gz   # any mix, any order
journalctl -u ssh -o short-iso | logsift -      # standard input
logsift /var/log/nginx --about 198.51.100.7     # everything one address did
logsift /var/log/nginx --min-severity info      # everything, also the refused probes and all SSH logins
```

A daily check that only speaks up when something is wrong:

```
logsift /var/log --since 24h > /tmp/logsift.txt 2>&1 || mail -s "logsift" you@example.org < /tmp/logsift.txt
```

To see only what is new since you last looked:

```
logsift /var/log --baseline seen --save-baseline   # once: these are known
logsift /var/log --baseline seen                   # later
```

## What it reads

| Log | Notes |
|-----|-------|
| nginx, Apache | common and combined format, also with the virtual host or several forwarded addresses in front |
| Nginx Proxy Manager | its proxy host logs, as they are |
| Caddy, Traefik | JSON access logs, also from the journal |
| nginx with a JSON `log_format` | when it uses nginx's own variable names |
| IIS | W3C extended; the columns come from its `#Fields:` line |
| Docker | the `*-json.log` files of containers, and the output of `docker compose logs` |
| SSH | `auth.log`, `secure`, and `journalctl -u ssh` text; OpenSSH 9.8 and later (`sshd-session`) too |

Each line is recognised by its shape, so files can be mixed. Files are read oldest first, whatever order you name them in. Files that hold something else are named, and what cannot be read makes the exit code `2`, never "nothing found".

## What it finds

| Finding | Severity | Meaning |
|---------|----------|---------|
| `sensitive-path-served` | high | a file with secrets (`.env`, `.aws`, keys, `wp-config`), a `.git` folder, a dump or a backup was handed out. A folder is one finding, with the number of files |
| `possible-webshell-served` | high | a script in an upload folder, with a double extension (`x.php.jpg`) or a name web shells use, answered |
| `exploit-string-answered` | high | a request with a known attack pattern got an answer unlike the one that page always gives |
| `ssh-success-after-failures` | high | a password login worked after 5 or more refused ones from that address within a day |
| `web-login-after-guessing` | high | after 20 or more identical answers at a sign-in page, the answer changed to a good one |
| `ssh-login-to-guessed-name` | medium | a password login, while many other addresses were guessing at that same user name |
| `admin-page-answered` | medium | phpMyAdmin, Adminer, `server-status` or the like answered |
| `site-details-served` | medium | `.vscode`, `.htaccess`, `phpinfo.php` and others that describe the site |
| `sensitive-path-unclear`, `exploit-string-unclear` | medium | it got an answer, and the log cannot show whether that means anything |
| `post-to-static-file` | medium | a picture or stylesheet accepted a POST or PUT |
| `error-spike` | medium | 30 or more server errors in a minute; minutes in a row are one finding |

Every serious finding names the file and line where it begins, so you can look for yourself.

Background noise is counted in a note and listed with `--min-severity low`: `scanner-burst`, `ssh-guessing` (fast or slow), `web-login-guessing`, `exploit-string-attempt` and `missing-pages-answer-200`. With `info` also `sensitive-path-probed`, `ssh-login` (every address, user and method that logged in) and `ssh-key-login-after-failures`.

The numbers are options: `--burst`, `--window`, `--spike`, `--fails`, `--slow`, `--logins`, `--auth-window`.

## How it avoids crying wolf

**A 200 is not a leak.** Many sites answer "200 OK" with their normal page to any address. logsift learns, for every site on its own, how large that page is: always the same, longer when it repeats the address, or a little different each time when it holds a token. Only an answer that does not fit counts.

**And copies are not a page.** Three copies of one `.env` have one size too. A size only counts as the normal page when *different kinds* of things share it.

The test logs show what this is worth. Eight made-up sites were visited and scanned over real HTTP; between them they leak 5 things, one of which is a `.git` folder with 203 files.

| | alarms | real leaks missed |
|---|---|---|
| version 0.2.0 | 110 | 3 (three copies of one `.env`) |
| version 1.0.0 | 5 | 0 |

The other rules:

- **An attack pattern is judged by the answer.** The page's usual answer, or one that only repeats what was asked: ignored. Something else from a page that always had one size: look. Anything in between: it says that it cannot tell.
- **A code forge is allowed to show files.** A page about somebody's `.env.example` in Gitea or GitLab is not your `.env`.
- **A connection is one attempt**, however many lines sshd writes about it. Servers that only take keys never log "Failed password"; their refused connections are counted too.
- **Typos are not attacks.** Failures count against a login only when they are recent and no login has worked in between.
- **Nobody can frame someone else.** A stranger can type `x from 192.0.2.1` as a user name to put another address in your log; the address is read from where sshd writes it.

Every change is also tested against logs that a real nginx, Apache and OpenSSH server have just written ([tests/real-servers.sh](tests/real-servers.sh)).

## What it never prints

The text of an attack (only a label such as `jndi-lookup`), the user names of failed logins (people type passwords there), query strings, user agents, referrers or cookies. It prints addresses, host names, the paths that were asked for (cleaned and cut) and counts.

## Exit codes

The same in every Kindware tool: `0` nothing to report, `1` a shown finding is at or above `--fail-on` (default `high`), `2` could not run, could not read everything, or understood nothing. (`3`, "changed but fine", is not used here.) `--jsonl` prints one JSON object per finding (schema `kindware.finding/1`).

## Limits

- It knows what the log knows. A web shell with an ordinary name in an ordinary folder looks like a page, and a leak that happens to have the size of your normal page is not seen.
- Logs without the size of the answer (IIS, unless you switch on `sc-bytes`) can often only give "unclear".
- When the log does not name the host, all sites in one file are judged as one. `$host` in the log format helps.
- Behind a proxy the log may hold the proxy's address instead of the visitor's; logsift notices and says so.
- Lines without a time zone (`auth.log`) are taken as UTC; `--zone +02:00` says otherwise. Lines without a year get this year, or last year if that would be in the future (`--year` sets it).
- Tables have an upper limit, so that a flood cannot fill the memory. When one is full, a note says so.
- A clean report means that nothing it knows was found, not that nothing happened.

## More

Part of [Kindware](https://kindware.dev/apps/logsift/): small, free tools. License: MIT or Apache-2.0, as you like.
