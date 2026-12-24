#!/bin/bash
# Real nginx, Apache and sshd write the logs, and logsift must judge them rightly. For a
# throw-away Linux machine only (CI): it makes a user and lets it log in with a password.
#   tests/real-servers.sh target/debug/logsift
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only for CI: it changes the machine it runs on" >&2; exit 2; }
logsift=$(realpath "$1")
lab=$(mktemp -d)
cd "$lab"
chmod 755 "$lab"
trap 'sudo nginx -s stop -c "$lab/nginx.conf" 2>/dev/null || true; sudo apache2 -d "$lab" -f "$lab/apache.conf" -k stop 2>/dev/null || true' EXIT

trap 'echo "stopped at line $LINENO" >&2' ERR

mkdir -p shop app logs
echo "<h1>shop</h1>$(head -c 5000 /dev/zero | tr '\0' s)" > shop/index.html
echo "<h1>about</h1>$(head -c 2100 /dev/zero | tr '\0' a)" > shop/about.html
printf 'DB_PASSWORD=made-up\nAPP_KEY=made-up-too\n' > shop/.env
cp shop/.env shop/.env.bak
echo "<h1>app</h1>$(head -c 1800 /dev/zero | tr '\0' p)" > app/index.html
(cd shop && git init -q && for i in $(seq 40); do echo "$i" > "f$i.txt"; git add "f$i.txt"; git -c user.name=x -c user.email=x@example.org commit -qm "$i"; done)

cat > nginx.conf <<EOF
pid $lab/nginx.pid;
error_log $lab/logs/nginx-error.log;
events {}
http {
  log_format npm '[\$time_local] \$upstream_cache_status \$upstream_status \$status - \$request_method \$scheme \$host "\$request_uri" [Client \$remote_addr] [Length \$body_bytes_sent] [Gzip \$gzip_ratio] [Sent-to \$server_name] "\$http_user_agent" "\$http_referer"';
  log_format js escape=json '{"time_iso8601":"\$time_iso8601","remote_addr":"\$remote_addr","host":"\$host","request":"\$request","status":"\$status","body_bytes_sent":"\$body_bytes_sent"}';
  server {
    listen 127.0.0.1:8081; server_name shop.test; root $lab/shop;
    access_log $lab/logs/nginx-shop.log combined;
    access_log $lab/logs/nginx-npm.log npm;
    access_log $lab/logs/nginx-js.log js;
  }
  server {
    listen 127.0.0.1:8081; server_name app.test; root $lab/app;
    location / { try_files /index.html =404; }
    access_log $lab/logs/nginx-app.log combined;
    access_log $lab/logs/nginx-npm.log npm;
    access_log $lab/logs/nginx-js.log js;
  }
}
EOF
# Debian's own log line for Apache: %O counts the headers too
cat > apache.conf <<EOF
ServerRoot $lab
ServerName localhost
PidFile $lab/apache.pid
Listen 127.0.0.1:8082
User www-data
Group www-data
$(for m in mpm_event authz_core dir; do echo "LoadModule ${m}_module /usr/lib/apache2/modules/mod_$m.so"; done)
ErrorLog $lab/logs/apache-error.log
LogFormat "%v:%p %h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" vhost_combined
CustomLog $lab/logs/apache-vhosts.log vhost_combined
<Directory $lab>
  Require all granted
</Directory>
<VirtualHost 127.0.0.1:8082>
  ServerName shop.test
  DocumentRoot $lab/shop
</VirtualHost>
<VirtualHost 127.0.0.1:8082>
  ServerName app.test
  DocumentRoot $lab/app
  DirectoryIndex index.html
  FallbackResource /index.html
</VirtualHost>
EOF
sudo nginx -c "$lab/nginx.conf"
sudo apache2 -d "$lab" -f "$lab/apache.conf" -k start
sleep 1

ask() { curl -s -o /dev/null --path-as-is -H "Host: $2" "http://127.0.0.1:$1$3"; }
for port in 8081 8082; do
  for host in shop.test app.test; do
    for p in / /about.html / / /.env /.env.bak /.git/HEAD /.git/config /dump.sql /.aws/credentials \
      /wp-config.php.bak /phpmyadmin/ /server-status /uploads/x.php /.vscode/sftp.json '/?x=../../etc/passwd' \
      '/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd' $(seq -f '/none-%g' 25); do
      ask $port $host "$p"
    done
  done
  (cd shop && find .git -type f) | while read -r f; do ask $port shop.test "/$f"; done
done
sudo chmod -R a+rX logs

failed=0
check() { # name, wanted subjects (sorted), files...
  local name=$1 want=$2 got
  shift 2
  got=$({ "$logsift" --jsonl "$@" 2> err.txt || [ $? = 1 ]; } | python3 -c 'import json,sys; print(" ".join(sorted(json.loads(l)["subject"] for l in sys.stdin)))')
  if [ "$got" = "$want" ]; then
    echo "ok: $name"
  else
    echo "WRONG: $name"; echo "  wanted: $want"; echo "  got:    $got"; cat err.txt; failed=1
  fi
}
three="/.env /.env.bak /.git/"
named="shop.test/.env shop.test/.env.bak shop.test/.git/"
check "nginx, the shop" "$three" logs/nginx-shop.log
check "nginx, the app that answers everything" "" logs/nginx-app.log
check "nginx, both logs" "$three" logs/nginx-shop.log logs/nginx-app.log
check "Nginx Proxy Manager's format" "$named" logs/nginx-npm.log
check "nginx with JSON" "$named" logs/nginx-js.log
check "Apache with the host in front" "$named" logs/apache-vhosts.log

# sshd: seven wrong passwords and then the right one
sudo useradd -m logsift-test
password=$(head -c 12 /dev/urandom | base64 | tr -dc a-zA-Z0-9)
echo "logsift-test:$password" | sudo chpasswd
printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/00-logsift.conf > /dev/null
sudo systemctl restart ssh
login() { sshpass -p "$1" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o LogLevel=ERROR "$2@127.0.0.1" true; }
for i in $(seq 7); do login "wrong-$i" logsift-test && exit 1; done
login "$password" logsift-test
login "wrong" no-such-person && exit 1
sleep 1
for style in short short-iso; do
  sudo journalctl -u ssh -o "$style" --since '-10 min' > "logs/ssh-$style.txt"
  check "sshd, journal as $style" "127.0.0.1" "logs/ssh-$style.txt"
  "$logsift" --min-severity info --jsonl "logs/ssh-$style.txt" 2>/dev/null > found.txt || true
  grep -q 'after 7 refused attempts' found.txt || { echo "WRONG: not 7 attempts"; cat found.txt; failed=1; }
  if grep -q no-such-person found.txt; then echo "WRONG: a failed user name was printed"; failed=1; fi
done

# only what leaked is marked, not the same address on the app
"$logsift" --about 127.0.0.1 logs/ > about.txt || [ $? = 1 ]
cat about.txt
marked=$(sed -n 's/^  !.*GET  \([^ ]*\) .*/\1/p' about.txt | LC_ALL=C sort | xargs)
[ "$marked" = "$three $named" ] || { echo "WRONG: marked $marked"; failed=1; }
exit $failed
