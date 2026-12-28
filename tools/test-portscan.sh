#!/usr/bin/env bash
# 使い捨ての Linux (systemd) で、portscan の role を入れ、本物の nftables とカーネルのログで、遮断すること、
# 繰り返す相手を長く止めること、読み込み直しても遮断と回数が残ること、人が外した相手を戻さないことを確かめる。
# root で使う。nftables、ansible-core、iproute2、python3 が要る。
#   HELL_AUDIT_DISPOSABLE=1 tools/test-portscan.sh
set -euo pipefail
[[ -n "${HELL_AUDIT_DISPOSABLE:-}" ]] || {
  echo "使い捨ての環境でだけ動かす (HELL_AUDIT_DISPOSABLE=1 で動く)" >&2
  exit 2
}
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
unit=hell-defense-portscan-ban.service rules=hell-defense-portscan.service
records=/var/lib/hell-defense-portscan/bans.txt
SERVER=11.22.98.1 BAD=11.22.35.44 BAD2=11.22.45.45
cleanup() {
  ip netns del hdp-peer 2>/dev/null || true
  ip link del hdp0 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "失敗: $*" >&2; journalctl -u $unit --no-pager -n 30 >&2 || true; exit 1; }
ok() { echo "ok: $1"; }

ip netns add hdp-peer
ip link add hdp0 type veth peer name hdp1 netns hdp-peer
ip addr add $SERVER/24 dev hdp0
ip link set hdp0 up
ip -n hdp-peer link set lo up
ip -n hdp-peer link set hdp1 up
for a in $BAD $BAD2; do ip -n hdp-peer addr add $a/32 dev hdp1; done
ip -n hdp-peer route add 11.22.98.0/24 dev hdp1
for n in 35 45; do ip route add 11.22.$n.0/24 dev hdp0; done

play() { # $1: present か absent、$2: 延ばす日数
  cat >"$work/hosts.yml" <<EOF2
audited:
  hosts:
    localhost:
      ansible_connection: local
      ansible_python_interpreter: /usr/bin/python3
      helldef_portscan: $1
      helldef_portscan_repeat_ban_days: ${2:-[7, 30]}
EOF2
  (cd "$root/ansible" && ansible-playbook -i "$work/hosts.yml" defense.yml) >"$work/play.log" 2>&1 ||
    { tail -40 "$work/play.log" >&2; fail "role ($1)"; }
}
scan() { # $1: 送信元。閉じたポート 4 つに接続を試す
  ip netns exec hdp-peer python3 -c '
import socket, sys
for port in range(7001, 7005):
    s = socket.socket(); s.settimeout(0.3); s.bind((sys.argv[1], 0)); s.connect_ex((sys.argv[2], port)); s.close()
' "$1" $SERVER
}
# 続けて起動し直すので、起動の回数の上限 (10 分に 5 回) を数え直させる
again() { systemctl reset-failed $unit; systemctl "$1" "${2:-$unit}"; }
until_log() { # $1: 出るはずの行
  for _ in $(seq 20); do
    journalctl -u $unit --no-pager -q -o cat | grep -qF -- "$1" && return
    sleep 0.5
  done
  fail "ログに無い: $1"
}
held() { nft list set inet hell_portscan ban4 | grep -q "$1"; }
# 遮断が 25 時間前に始まり、1 時間前に明けたことにする
age() {
  systemctl stop $rules
  python3 - "$records" "$1" <<'EOF2'
import sys, time
path, ip = sys.argv[1:]
now, rows = int(time.time()), [l.split() for l in open(path)]
with open(path, "w") as fh:
    for k, n, start, end in rows:
        if k == ip: start, end = now - 25 * 3600, now - 3600
        print(k, n, start, end, file=fh)
EOF2
  # 前の行を読み直さないように
  journalctl --rotate -q; journalctl --vacuum-time=1s -q 2>/dev/null
  again start
  sleep 1   # 起動の前の行は、読み直した分 (restore) として書かれる
}

play present
[[ "$(systemctl show -p DynamicUser --value $unit)" == yes ]]
play present
grep -qE '^localhost +:.* changed=0 ' "$work/play.log" || { grep -B1 '^changed' "$work/play.log" >&2; fail "2 回目で変わった"; }
ok "入る。2 回目は変化なし"

scan $BAD
until_log "[portscan ban] SRC=$BAD SECONDS=86400 TIMES=1"
held $BAD || fail "集合に無い"
[[ "$(stat -Lc %a "$(dirname $records)")" == 700 ]] || fail "控えのフォルダが 700 でない"
ok "1 回目は 1 日止める"

systemctl reload $rules
until_log "[portscan restore] SRC=$BAD "
held $BAD || fail "読み込み直したら外れた"
# 続けて読み込み直しても、起動の回数の上限 (10 分に 5 回) で止まらない
for _ in 1 2 3 4 5 6; do systemctl reload $rules; sleep 0.5; done
sleep 1
systemctl is-active -q $unit || fail "続けて読み込み直したら、延ばすサービスが止まった"
held $BAD || fail "続けて読み込み直したら外れた"
ok "読み込み直しても残る"

age $BAD
held $BAD && fail "明けた遮断が戻った"
scan $BAD
until_log "[portscan ban] SRC=$BAD SECONDS=604800 TIMES=2"
nft list set inet hell_portscan ban4 | grep -qE "$BAD (timeout (7d|6d23h59m))" || fail "7 日になっていない"
again restart $rules
sleep 2
nft list set inet hell_portscan ban4 | grep -qE "$BAD (timeout (7d|6d23h59m))" || fail "起動し直したら 7 日でなくなった"
age $BAD
scan $BAD
until_log "[portscan ban] SRC=$BAD SECONDS=2592000 TIMES=3"
ok "2 回目は 7 日、3 回目は 30 日止める"

scan $BAD2
until_log "[portscan ban] SRC=$BAD2 "
nft delete element inet hell_portscan ban4 "{ $BAD }"
again restart
sleep 2
held $BAD && fail "人が外した相手が戻った"
held $BAD2 || fail "外していない相手まで外れた"
systemctl reload $rules
sleep 2
held $BAD && fail "読み込み直したら、人が外した相手が戻った"
held $BAD2 || fail "読み込み直したら、外していない相手まで外れた"
nft delete element inet hell_portscan ban4 "{ $BAD2 }"
systemctl reload $rules
sleep 2
held $BAD2 && fail "外してすぐに読み込み直したら、人が外した相手が戻った"
systemctl is-active -q $unit || fail "読み込み直したら、延ばすサービスが止まった"
ok "人が外した相手は、起動し直しても戻さない"

systemctl stop $unit
nft flush set inet hell_portscan cand4; nft flush set inet hell_portscan seen4
scan $BAD2
held $BAD2 || fail "延ばすサービスが止まっていると、遮断しない"
ok "延ばすサービスが止まっていても、規則が遮断する"

play present '[2]'
grep -q '"repeat_ban_days": \[' /etc/hell-defense/portscan.json || fail "設定に日数が無い"
until_log "ban=86400,172800"
ok "延ばす日数を設定で変えられる"
# 28 時間前に始まった長い遮断は、延ばすのをやめたら外れる
systemctl stop $unit
now=$(date +%s)
echo "11.22.36.7 3 $((now - 100000)) $((now + 2492000))" >>$records
again start
until_log "[portscan restore] SRC=11.22.36.7 "
play present '[]'
sleep 1
held 11.22.36.7 && fail "延ばすのをやめても、長い遮断が残った"
ok "延ばすのをやめると、長い遮断は縮む"
for bad in '[31]' '[7, 3]' '[0]' '[1, x]'; do
  if (play present "$bad") >/dev/null 2>&1; then fail "おかしい日数を通した: $bad"; fi
done
ok "おかしい日数は断る"

journalctl -u $unit -q --no-pager | grep -F '[portscan error]' && fail "サービスの誤りが出た"
play absent
nft list table inet hell_portscan >/dev/null 2>&1 && fail "表が残った"
[[ ! -e /var/lib/private/hell-defense-portscan && ! -L /var/lib/hell-defense-portscan ]] || fail "控えが残った"
systemctl list-unit-files -q | grep hell-defense-portscan && fail "unit が残った"
echo "portscan の確かめ: 合格"
