#!/usr/bin/env bash
# 使い捨ての Linux (systemd、nginx) で、webscan の role を入れ、本物の nginx と nftables で、遮断すること、
# 繰り返す相手を長く止めること、起動し直しても遮断と回数が残ること、人が外した相手を戻さないことを確かめる。
# root で使う。nginx、nftables、ansible-core、iproute2、curl が要る。
#   HELL_AUDIT_DISPOSABLE=1 tools/test-webscan.sh
set -euo pipefail
[[ -n "${HELL_AUDIT_DISPOSABLE:-}" ]] || {
  echo "使い捨ての環境でだけ動かす (HELL_AUDIT_DISPOSABLE=1 で動く)" >&2
  exit 2
}
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
peer="ip netns exec hdw-peer"
unit=hell-defense-webscan-ban.service
records=/var/lib/hell-defense-webscan/bans.txt
SERVER=11.22.99.1 BAD=11.22.33.44 BAD2=11.22.44.45 FRIEND=11.22.55.7 SLOW=11.22.66.8 LOST=11.22.77.9 LOST2=11.22.77.10
cleanup() {
  ip netns del hdw-peer 2>/dev/null || true
  ip link del hdw0 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "失敗: $*" >&2; journalctl -u $unit --no-pager -n 30 >&2 || true; exit 1; }
ok() { echo "ok: $1"; }

ip netns add hdw-peer
ip link add hdw0 type veth peer name hdw1 netns hdw-peer
ip addr add $SERVER/24 dev hdw0
ip link set hdw0 up
$peer ip link set lo up
$peer ip link set hdw1 up
for a in $BAD $BAD2 $FRIEND $SLOW $LOST $LOST2; do $peer ip addr add $a/32 dev hdw1; done
$peer ip route add 11.22.99.0/24 dev hdw1
for n in 33 44 55 66 77; do ip route add 11.22.$n.0/24 dev hdw0; done

extra=""   # 足す変数
play() { # $1: present か absent
  cat >"$work/hosts.yml" <<EOF2
audited:
  hosts:
    localhost:
      ansible_connection: local
      ansible_python_interpreter: /usr/bin/python3
      helldef_allow: [$FRIEND]
      helldef_webscan: $1
      helldef_webscan_trap: [boaform, wp-login]
      helldef_webscan_ignore_query_prefixes: [/app/]
      helldef_webscan_notfound_ignore_prefixes: [/app/]
$extra
EOF2
  (cd "$root/ansible" && ansible-playbook -i "$work/hosts.yml" defense.yml "${@:2}") >"$work/play.log" 2>&1 ||
    { tail -40 "$work/play.log" >&2; fail "role ($1)"; }
}
ask() { $peer curl -s -o /dev/null -m 3 --interface "$1" "http://$SERVER$2"; }
# 続けて起動し直すので、起動の回数の上限 (10 分に 5 回) を数え直させる
again() { systemctl reset-failed $unit; systemctl "$1" $unit; }
until_log() { # $1: 出るはずの行
  for _ in $(seq 20); do
    journalctl -u $unit --no-pager -q -o cat | grep -qF -- "$1" && return
    sleep 0.5
  done
  fail "ログに無い: $1"
}
held() { nft list set inet hell_webscan ban4 | grep -q "$1"; }
# 遮断が 25 時間前に始まり、1 時間前に明けたことにする
age() {
  systemctl stop $unit
  python3 - "$records" "$1" <<'EOF2'
import sys, time
path, ip = sys.argv[1:]
now, rows = int(time.time()), [l.split() for l in open(path)]
with open(path, "w") as fh:
    for k, n, start, end in rows:
        if k == ip: start, end = now - 25 * 3600, now - 3600
        print(k, n, start, end, file=fh)
EOF2
  # 前の要求を読み直さないように
  journalctl --rotate -q; journalctl --vacuum-time=1s -q 2>/dev/null
  again start
  sleep 1   # 起動の前の要求は、読み直した分 (restore) として書かれる
}

# IPv6 を切ったカーネルでは、既定のサイトの [::]:80 で nginx が起動できない
[[ -e /proc/net/if_inet6 ]] || sed -i '/listen \[::\]/d' /etc/nginx/sites-enabled/default
systemctl start nginx
ask $BAD / || fail "nginx に届かない"
play present
[[ "$(systemctl show -p DynamicUser --value $unit)" == yes ]]
play present
grep -qE '^localhost +:.* changed=0 ' "$work/play.log" || { grep -B1 '^changed' "$work/play.log" >&2; fail "2 回目で変わった"; }
ok "入る。2 回目は変化なし"

# 決めたパスでは、クエリの中身に印を付けない。パスの探査と、ほかのパスのクエリには付ける
mark() { # $1: 要求、$2: 正しい印 (無ければ空)
  local since got
  since="$(date +%s.%N)"
  # --path-as-is が無いと、curl が ../ を先に片付ける
  $peer curl -s -o /dev/null -m 3 --path-as-is --interface $FRIEND "http://$SERVER$1" || true
  sleep 0.3
  got="$(journalctl -q -t webscan --since "@$since" -o cat | cut -d' ' -f2)"
  [[ "$got" == "$2" ]] || fail "印が違う: $1 → '$got' (正しくは '$2')"
}
mark '/app/add?url=https://example.com/wp-login.php' ''
mark '/app/search?q=/etc/passwd' ''
mark '/app/search?q=a/.env' ''
mark '/app/.env' probe
mark '/app/.env?q=1' probe
mark '/app/../.env' probe
mark '/app/%2e%2e/x?q=1' probe
mark '/app/wp-login.php?q=1' trap
mark '/search?q=/etc/passwd' probe
mark '/apps/search?q=/etc/passwd' probe
mark '/x?next=/app/&q=/etc/passwd' probe
ok "決めたパスだけ、クエリを見ない"

# 404 の弱い印。ほかの印があれば付けない。ブラウザが取りに来るものと、決めたアプリの下には付けない
mark / ''
mark '/wp-login-old' notfound
mark '/wp-login' trap
mark '/robots.txt?x=1' ''
mark '/robots-old.txt' notfound
mark '/apple-touch-icon-120x120.png' ''
mark '/.well-known/security.txt' ''
mark '/.well-known/unknown-name' notfound
mark '/.well-known/acme-challenge/x' ''
mark '/app/old-page' ''
mark '/apps/old-page' notfound
since="$(date +%s.%N)"
$peer curl -s -o /dev/null --interface $FRIEND "http://$SERVER/old/$(printf 'a%.0s' $(seq 600))?token=SECRET"
sleep 0.3
line="$(journalctl -q -t webscan --since "@$since" -o cat)"
[[ "$line" == "$FRIEND notfound 404 80 \"GET /old/aaa"* && "$line" != *SECRET* && ${#line} -lt 600 ]] || fail "404 の行が違う: $line"
ok "404 の弱い印。クエリは残さない"

# UTF-8 でない 1 バイトや、長いクエリを足しても、数えられずには済まない
raw() { # $1: 送信元、$2: クエリを作る Python の式
  $peer python3 - "$1" "$SERVER" <<EOF2
import socket, sys
s = socket.create_connection((sys.argv[2], 80), source_address=(sys.argv[1], 0), timeout=3)
s.sendall(b"GET /boaform/x?" + $2 + b" HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n")
assert b" 404 " in s.recv(100)
EOF2
}
raw $LOST 'b"\xff"'
until_log "[webscan ban] SRC=$LOST CLASS=trap "
raw $LOST2 'b"a" * 8150'
until_log "[webscan ban] SRC=$LOST2 CLASS=trap "
nft flush set inet hell_webscan ban4n
ok "壊れた文字や長いクエリでも数える"

ask $BAD /boaform/x || true
until_log "[webscan ban] SRC=$BAD CLASS=trap HITS=1 SECONDS=86400 TIMES=1"
held $BAD || fail "集合に無い"
ask $BAD / && fail "遮断した相手が届いた"
ask $BAD2 / || fail "ほかの相手まで止まった"
[[ "$(stat -Lc %a "$(dirname $records)")" == 700 ]] || fail "控えのフォルダが 700 でない"
ok "1 回目は 1 日止める"

again restart
until_log "[webscan restore] SRC=$BAD "
held $BAD || fail "起動し直したら外れた"
ok "起動し直しても残る"

age $BAD
sleep 1
held $BAD && fail "明けた遮断が戻った"
ask $BAD / || fail "明けたのに届かない"
ask $BAD /boaform/x || true
until_log "[webscan ban] SRC=$BAD CLASS=trap HITS=1 SECONDS=604800 TIMES=2"
nft list set inet hell_webscan ban4 | grep -qE "$BAD timeout (7d|6d23h59m)" || fail "7 日になっていない"
age $BAD
ask $BAD /boaform/x || true
until_log "[webscan ban] SRC=$BAD CLASS=trap HITS=1 SECONDS=2592000 TIMES=3"
ok "2 回目は 7 日、3 回目は 30 日止める"

ask $BAD2 /boaform/x || true
until_log "[webscan ban] SRC=$BAD2 "
nft delete element inet hell_webscan ban4 "{ $BAD }"
again restart
sleep 2
held $BAD && fail "人が外した相手が戻った"
held $BAD2 || fail "外していない相手まで外れた"
ok "人が外した相手は、起動し直しても戻さない"

systemctl reset-failed $unit
systemctl kill -s KILL $unit
sleep 12
held $BAD2 || fail "落ちたあとに戻らない"
ok "落ちても、控えから戻る"

# 間を空けた探査。10 分の規則に当たらないように、そちらのしきい値を上げる。前の要求を読み直さないようにしておく
journalctl --rotate -q; journalctl --vacuum-time=1s -q 2>/dev/null
extra="      helldef_webscan_limits: {probe: 99, trap: 1, bad: 10, waf: 3, attack: 1}
      helldef_webscan_notfound_limit: 5"
systemctl reset-failed $unit
play present
ask $SLOW '/x?q=/etc/passwd' || true
ask $SLOW '/x?q=a/etc/passwd' || true
ask $SLOW '/.env' || true
again restart
sleep 2
held $SLOW && fail "違うパスが 2 つで止まった"
ask $SLOW '/.git/config' || true
until_log "[webscan ban] SRC=$SLOW CLASS=probe HITS=3 RULE=probe_slow WINDOW=86400 SECONDS=86400 TIMES=1"
held $SLOW || fail "ゆっくり探す相手が集合に無い"
ok "1 日に違うパスを 3 つ探した相手を止める。起動し直しても数え続ける"

nft delete element inet hell_webscan ban4 "{ $LOST2 }" 2>/dev/null || true
again restart
sleep 2     # 起動の直後の要求は、読み直した分として扱われ、[webscan watch] に出ない
for n in 1 2 3 4 5; do ask $LOST2 "/old-$n.html" || true; done
until_log "[webscan watch] SRC=$LOST2 RULE=notfound COUNT=5 WINDOW=600 ALSO=no"
held $LOST2 && fail "記録だけの規則で止まった"
ok "404 は記録だけ"

extra+="
      helldef_webscan_ban_rules: [probe_slow, notfound]"
systemctl reset-failed $unit
play present
# 起動の前の 5 つを読み直して、すぐに止める
until_log "[webscan restore] SRC=$LOST2 "
grep -qE "^$LOST2 -1 " $records || fail "404 の遮断が、続けて何回目かに数えられた"
ok "選べば、404 でも止める"

# 404 を大量に起こされても、危険な印は journald に捨てられない
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nRateLimitIntervalSec=30s\nRateLimitBurst=20\n' >/etc/systemd/journald.conf.d/hell-test.conf
systemctl restart systemd-journald
since="$(date +%s.%N)"
seq 1 3000 | sed "s|.*|url = \"http://$SERVER/flood-&\"\noutput = /dev/null|" >"$work/flood"
$peer curl -s --interface $FRIEND -K "$work/flood"
mark /.env probe
seen="$(journalctl -q -t webscan --since "@$since" -o cat | grep -c ' notfound ')"
((seen < 3000)) || fail "journald の制限が効いていないので、試験になっていない"
rm /etc/systemd/journald.conf.d/hell-test.conf
systemctl restart systemd-journald
ok "404 が捨てられるほど来ても、危険な印は残る ($seen / 3000)"

journalctl -u $unit -q --no-pager | grep -F '[webscan error]' && fail "サービスの誤りが出た"
play absent
nft list table inet hell_webscan >/dev/null 2>&1 && fail "表が残った"
[[ ! -e /var/lib/private/hell-defense-webscan && ! -L /var/lib/hell-defense-webscan ]] || fail "控えが残った"
echo "webscan の確かめ: 合格"
