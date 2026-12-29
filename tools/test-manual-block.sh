#!/usr/bin/env bash
# 使い捨ての Linux (systemd) で、手動の遮断の role (hell_defense_manual) を入れ、本物の sshd 越しに確かめる。
# 別の netns を監査サーバーと攻撃者に見立てる。root で使う。sshd、nftables、ansible-core、iproute2 が要る。
#   HELL_AUDIT_DISPOSABLE=1 tools/test-manual-block.sh [block|release|key|remove]...
# 何も書かなければ全部。部分どうしは独立しているので、別々のコンテナで同時に動かしてよい。
set -euo pipefail
[[ -n "${HELL_AUDIT_DISPOSABLE:-}" ]] || {
  echo "使い捨ての環境でだけ動かす (HELL_AUDIT_DISPOSABLE=1 で動く)" >&2
  exit 2
}
parts=" ${*:-block release key remove} "
want() { [[ "$parts" == *" $1 "* ]]; }
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
peer="ip netns exec hdm-peer"
SERVER=11.22.99.1 MON=11.22.44.1 BAD=11.22.33.44 BAD2=11.22.33.45 ALLOWED=11.22.55.7
cleanup() {
  jobs -p | xargs -r kill 2>/dev/null || true
  ip netns del hdm-peer 2>/dev/null || true
  ip link del hdm0 2>/dev/null || true
  nft delete table inet webscan 2>/dev/null || true
  userdel -rf hdm-control 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "失敗: $*" >&2; journalctl -u hell-defense-manual --no-pager -n 20 >&2 || true; exit 1; }
is() { [[ "$2" == "$3" ]] || fail "$1: $2 (正しくは $3)"; echo "ok: $1"; }

# --- 相手のマシン
ip netns add hdm-peer
ip link add hdm0 type veth peer name hdm1 netns hdm-peer
ip addr add $SERVER/24 dev hdm0
ip link set hdm0 up
$peer ip link set lo up
$peer ip link set hdm1 up
for a in $MON $BAD $BAD2 $ALLOWED; do $peer ip addr add $a/32 dev hdm1; done
$peer ip route add 11.22.99.0/24 dev hdm1
for n in 33 44 55; do ip route add 11.22.$n.0/24 dev hdm0; done
# IPv6 を切ったカーネルでは、IPv6 は表に入るところまでを見る
v6=false
if [[ -e /proc/net/if_inet6 ]]; then
  v6=true
  ip -6 addr add 2a00:99::1/64 dev hdm0 nodad
  $peer ip -6 addr add 2a00:33::44/64 dev hdm1 nodad
  $peer ip -6 route add 2a00:99::/64 dev hdm1
  ip -6 route add 2a00:33::/64 dev hdm0
fi

ssh-keygen -q -t ed25519 -N '' -C hell-mon -f "$work/key"
ssh-keygen -q -t ed25519 -N '' -f "$work/other"
mkdir -p /run/sshd
ssh-keygen -A >/dev/null
systemctl start ssh.service 2>/dev/null || systemctl start sshd.service
sed "s/^/$SERVER /" /etc/ssh/ssh_host_ed25519_key.pub >"$work/known"

# --- role
play() { # $1: 名前、$2: 状態 (portscan だけ変えるときは PORTSCAN)、残り: ansible-playbook の引数
  local name="$1" state="$2"
  shift 2
  cat >"$work/hosts.yml" <<EOF2
audited:
  hosts:
    localhost:
      ansible_connection: local
      ansible_python_interpreter: /usr/bin/python3
      helldef_allow: [$ALLOWED]
      helldef_portscan: ${PORTSCAN:-$state}
      helldef_manual: $state
      helldef_manual_key: "$(cat "$work/key.pub")"
      helldef_manual_from: [$MON]
      helldef_manual_max: 4
      helldef_manual_max_releases: 2
EOF2
  (cd "$root/ansible" && ansible-playbook -i "$work/hosts.yml" defense.yml "$@") >"$work/$name.log" 2>&1 || {
    [[ "$name" == bad* || "$name" == guard* ]] && return 1
    tail -25 "$work/$name.log" | cut -c1-600 >&2
    fail "role ($name)"
  }
}
changed() { grep -E '^localhost +:' "$work/$1.log" | sed -E 's/.*changed=([0-9]+).*/\1/'; }
if want remove; then
play badkey present -e '{"helldef_manual_key":"ssh-ed25519 AAAA x\nssh-ed25519 BBBB"}' && fail "2 行の鍵を受け入れた"
play badfrom present -e '{"helldef_manual_from":["11.22.44.1\",command=\"id"]}' && fail "引用符の入った接続元を受け入れた"
[[ ! -e /home/hell-block ]] || fail "断ったのに利用者のフォルダがある"
echo "ok: 形の違う鍵と接続元を断る"
fi
play present present
if want remove; then
  play again present
  is "2 回目は変わらない" "$(changed again)" 0
fi

# --- 命じる
opts=(-F none -T -i "$work/key" -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/known" -o ConnectTimeout=5 -b "$MON")
gate() { printf '%s\n' "$1" | $peer ssh "${opts[@]}" hell-block@$SERVER 2>/dev/null; }
get() { python3 -Ic 'import json,sys; r=json.loads(sys.argv[1]); print(r.get(sys.argv[2]) if not isinstance(r.get(sys.argv[2]), list) else ",".join(r[sys.argv[2]]))' "$1" "$2"; }
block() { gate "{\"op\":\"block\",\"target\":\"$1\",\"seconds\":${2:-3600}}"; }
unblock() { gate "{\"op\":\"unblock\",\"target\":\"$1\"}"; }
release() { gate "{\"op\":\"release\",\"target\":\"$1\",\"seconds\":${2:-3600}}"; }

cat >"$work/echo.py" <<'EOF2'
import socket, sys, threading
fam = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(16)
def one(c):
    while (d := c.recv(64)): c.sendall(d)
while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
EOF2
cat >"$work/reach.py" <<'EOF2'
import socket, sys
src, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    s = socket.create_connection((dst, port), 1.5, (src, 0)); s.sendall(b"x"); print("yes" if s.recv(1) == b"x" else "no")
except OSError: print("no")
EOF2
python3 "$work/echo.py" $SERVER 8080 &
[[ $v6 == false ]] || python3 "$work/echo.py" 2a00:99::1 8080 &
$peer python3 "$work/echo.py" $BAD 9090 &
sleep 1
in_from() { $peer python3 "$work/reach.py" "$1" "${2:-$SERVER}" 8080; }

# 1 分の回数の上限を数え直す (上限そのものは最後に確かめる)
recount() {
  systemctl reset-failed hell-defense-manual.service hell-defense-manual.socket
  systemctl restart hell-defense-manual.service
}

code() { get "$1" code; }

is "はじめは届く" "$(in_from $BAD)" yes

if want block; then
# つないだままの相手
$peer python3 - $BAD $SERVER >"$work/kept" <<'EOF2' &
import socket, sys, time
s = socket.create_connection((sys.argv[2], 8080), 2, (sys.argv[1], 0)); s.sendall(b"x"); s.recv(1); print("up", flush=True)
time.sleep(4); s.settimeout(2); s.sendall(b"y")
try: print("alive" if s.recv(1) else "closed")
except OSError: print("cut")
EOF2
kept=$!
sleep 1
is "遮断" "$(get "$(block $BAD)" result)" blocked
is "遮断した相手は届かない" "$(in_from $BAD)" no
is "ほかの相手は届く" "$(in_from $BAD2)" yes
is "サーバーから出る通信は止めない" "$(python3 "$work/reach.py" $SERVER $BAD 9090)" yes
wait $kept || true
is "つながっていた通信も切れる" "$(tail -1 "$work/kept")" cut
is "/24 の遮断" "$(get "$(block 11.22.33.0/24)" result)" blocked
is "/24 の中は届かない" "$(in_from $BAD2)" no
r="$(unblock $BAD)"
is "解除" "$(get "$r" result)" unblocked
is "/24 が残っていると知らせる" "$(get "$r" covered)" manual
is "まだ届かない" "$(in_from $BAD)" no
is "/24 の解除" "$(get "$(unblock 11.22.33.0/24)" result)" unblocked
is "解除したら届く" "$(in_from $BAD)" yes
is "無いものの解除" "$(get "$(unblock $BAD)" result)" not_found
is "IPv6 の /64 の遮断" "$(get "$(block 2a00:33::/64)" result)" blocked
nft list set inet hell_manual ban6n | grep -q 2a00:33:: || fail "表に IPv6 が無い"
[[ $v6 == false ]] || is "IPv6 は届かない" "$(in_from 2a00:33::44 2a00:99::1)" no
unblock 2a00:33::/64 >/dev/null
if [[ $v6 == true ]]; then is "IPv6 の解除" "$(in_from 2a00:33::44 2a00:99::1)" yes; else echo "IPv6 の通信は試していない (カーネルで切ってある)"; fi

# --- 断るもの
recount
is "命じた相手自身" "$(code "$(block $MON)")" self
is "命じた相手を含む /24" "$(code "$(block 11.22.44.0/24)")" self
is "許可の一覧の相手" "$(code "$(block $ALLOWED)")" allow
block 11.22.55.0/24 >/dev/null
is "許可の一覧を含む /24 でも、許可した相手は通す" "$(in_from $ALLOWED)" yes
unblock 11.22.55.0/24 >/dev/null
for t in 10.0.0.1 100.64.0.1 127.0.0.1 192.168.1.0/24 203.0.113.5 ::1 fe80::1 ::ffff:11.22.33.44; do
  is "特別な範囲 $t" "$(code "$(block $t)")" reserved
done
for t in 11.0.0.0/8 0.0.0.0/0 11.22.33.0/23 11.22.33.44/24 2a00::/32 example.com '11.22.33.44; id' '' ; do
  is "形の違う相手「$t」" "$(code "$(block "$t")")" bad
done
recount
for q in '{"op":"block","target":"11.22.33.44"}' '{"op":"block","target":"11.22.33.44","seconds":0}' \
  '{"op":"block","target":"11.22.33.44","seconds":604801}' '{"op":"block","target":"11.22.33.44","seconds":true}' \
  '{"op":"block","target":"11.22.33.44","seconds":3600,"x":1}' '{"op":"list"}' '{"op":"clear"}' '[]' 'x'; do
  is "断る要求 $q" "$(code "$(gate "$q")")" bad
done
recount
for i in 1 2 3 4; do block 11.23.0.$i >/dev/null; done
is "数の上限" "$(code "$(block 11.23.0.5)")" full
is "上限でも、同じ相手の期限は変えられる" "$(get "$(block 11.23.0.4 7200)" result)" blocked

# --- 起動し直しても残り、表が消えたら戻る
systemctl restart hell-defense-manual.service
is "起動し直しても残る" "$(/usr/local/sbin/hell-defense-manual list | grep -c '^遮断')" 4
nft list set inet hell_manual ban4 | grep -q 11.23.0.4 || fail "表に無い"
/usr/local/sbin/hell-defense-manual clear >/dev/null
is "サーバーで全部消せる" "$(/usr/local/sbin/hell-defense-manual list | wc -l)" 0
nft list set inet hell_manual ban4 | grep -q 11.23 && fail "表に残った"

fi

if want release; then
# --- 自動遮断の解除。role の portscan の表と、前身のツールと同じ形の webscan の表
nft -f - <<'EOF2'
table inet webscan {
  set ban4 { type ipv4_addr; flags timeout; size 65536; }
  set ban4n { type ipv4_addr; flags interval, timeout; }
  chain input { type filter hook input priority filter - 7; ip saddr @ban4 drop; ip saddr @ban4n drop; }
}
EOF2
nft add element inet webscan ban4 "{ $BAD timeout 1h, $BAD2 timeout 1h }"
nft add element inet hell_portscan ban4 "{ $BAD timeout 1h }"
is "自動遮断で届かない" "$(in_from $BAD)" no
r="$(unblock $BAD)"
is "手動の解除は自動遮断に触らない" "$(get "$r" result):$(get "$r" covered)" not_found:portscan,webscan
r="$(release $BAD)"
is "自動遮断の解除" "$(get "$r" result):$(get "$r" covered)" released:
is "解除した相手は届く" "$(in_from $BAD)" yes
is "ほかの相手の自動遮断は残る" "$(in_from $BAD2)" no
nft add element inet webscan ban4 "{ $BAD timeout 1h }"
nft add element inet hell_portscan ban4 "{ $BAD timeout 1h }"
is "また入れられた直後" "$(in_from $BAD)" no
sleep 17
is "入れ直されても外れる" "$(in_from $BAD)" yes
systemctl restart hell-defense-manual.service
is "起動し直しても、外した相手を覚えている" "$(/usr/local/sbin/hell-defense-manual list | grep -c '^自動遮断から外した')" 1
is "遮断していない相手" "$(get "$(release 11.24.0.1)" result)" not_found
nft add element inet webscan ban4n "{ 11.22.33.0/24 timeout 1h }"
is "/24 で止まっていると知らせる" "$(get "$(release $BAD)" covered)" webscan
is "/24 の自動遮断の解除" "$(get "$(release 11.22.33.0/24)" result)" released
nft list set inet webscan ban4n | grep -q 11.22.33 && fail "/24 が残った"
is "同時に外せる数の上限" "$(code "$(release $BAD2)")" full
is "解除の期限の上限" "$(code "$(release $BAD2 86401)")" bad
is "手動で遮断すると、外した相手から消える" "$(block $BAD >/dev/null; /usr/local/sbin/hell-defense-manual list | grep -c '^自動遮断から外した' || true)" 0
unblock $BAD >/dev/null
fi

if want key; then
# --- この鍵で、ほかに何かできないか
# 同じことを、制限の無い鍵の利用者 (hdm-control) でも試し、確かめ方そのものが働いていることも見る
userdel -rf hdm-control 2>/dev/null || true
useradd -m -s /bin/sh -p '*' hdm-control
install -d -m 700 -o hdm-control /home/hdm-control/.ssh
install -m 600 -o hdm-control "$work/key.pub" /home/hdm-control/.ssh/authorized_keys
s() { $peer timeout 8 ssh "${opts[@]}" "$@" </dev/null 2>&1 || true; }
copy=(-F none -i "$work/key" -o BatchMode=yes -o UserKnownHostsFile="$work/known" -o BindAddress="$MON")
echo 'ls /etc/passwd' >"$work/batch"
try() { # $1: 利用者、$2: 試すこと。できたら yes
  local to="$1@$SERVER" out="" port pid
  case "$2" in
    command) out="$(s "$to" 'id -un')"; [[ "$out" == "$1" ]] && echo yes && return ;;
    pty) out="$(s -tt "$to" 'tty; tty')"; [[ "$out" == */dev/pts/* ]] && echo yes && return ;;
    sftp) $peer timeout 8 sftp -b "$work/batch" "${copy[@]}" "$to" >"$work/sftp" 2>&1 || true
      grep -q '^/etc/passwd' "$work/sftp" && echo yes && return ;;
    scp) rm -f "$work/stolen"
      $peer timeout 8 scp -O "${copy[@]}" "$to:/etc/passwd" "$work/stolen" >/dev/null 2>&1 || true
      [[ -s "$work/stolen" ]] && echo yes && return ;;
    stdio) [[ "$(s -W 127.0.0.1:22 "$to")" == *SSH-2.0* ]] && echo yes && return ;;
    agent) # 転送された先に、鍵の窓口 (SSH_AUTH_SOCK) ができるか
      s -A "$to" 'test -n "$SSH_AUTH_SOCK" && echo socket' >"$work/agent"
      grep -qx socket "$work/agent" && echo yes && return ;;
    local | remote | dynamic)
      local how side="$peer"
      case "$2" in
        local) port=7001 how="-L 127.0.0.1:7001:127.0.0.1:22" ;;
        remote) port=7002 how="-R 127.0.0.1:7002:$BAD:9090" side="" ;;
        dynamic) port=7003 how="-D 127.0.0.1:7003" ;;
      esac
      # shellcheck disable=SC2086
      $peer timeout 6 ssh "${opts[@]}" -N $how "$to" </dev/null >/dev/null 2>&1 &
      pid=$!
      sleep 1.5
      # shellcheck disable=SC2086
      out="$($side python3 "$work/through.py" "$port")"
      kill $pid 2>/dev/null || true
      wait $pid 2>/dev/null || true
      [[ "$out" == open ]] && echo yes && return ;;
  esac
  echo no
}
cat >"$work/through.py" <<'EOF2'
import socket, sys
port = int(sys.argv[1])
try:
    s = socket.create_connection(("127.0.0.1", port), 2); s.settimeout(2)
    if port == 7003:
        s.sendall(b"\x05\x01\x00"); s.recv(2)
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x16")
        print("open" if s.recv(10)[1:2] == b"\x00" else "shut")
    else:
        s.sendall(b"x\n"); print("open" if s.recv(8) else "shut")
except OSError: print("shut")
EOF2
for what in command pty sftp scp stdio local remote dynamic; do
  is "制限の無い鍵なら $what はできる" "$(try hdm-control $what)" yes
  is "この鍵では $what はできない" "$(try hell-block $what)" no
done
eval "$(ssh-agent -s)" >/dev/null
ssh-add -q "$work/other"
opts_saved=("${opts[@]}")
opts=("${opts[@]/IdentityAgent=none/IdentityAgent=$SSH_AUTH_SOCK}")
is "制限の無い鍵なら agent はできる" "$(try hdm-control agent)" yes
is "この鍵では agent はできない" "$(try hell-block agent)" no
opts=("${opts_saved[@]}")
ssh-agent -k >/dev/null
is "コマンドを書いても、窓口が読むのは標準入力だけ" "$(code "$(s hell-block@$SERVER 'id; cat /etc/passwd')")" bad
is "ほかの接続元からは入れない" "$(printf '{}\n' | $peer ssh "${opts[@]}" -b $ALLOWED hell-block@$SERVER 2>&1 | grep -c 'Permission denied' || true)" 1
is "ほかの鍵では入れない" "$(printf '{}\n' | $peer ssh "${opts[@]/$work\/key/$work/other}" hell-block@$SERVER 2>&1 | grep -c 'Permission denied' || true)" 1
as() { runuser -u hell-block -- "$@" >/dev/null 2>&1 && fail "hell-block ができた: $*"; echo "ok: hell-block は $1 $2 できない"; }
as sh -c 'echo x >>/home/hell-block/.ssh/authorized_keys'
as sh -c 'mv /home/hell-block/.ssh /home/hell-block/x'
as sudo -n true
as nft list ruleset
as cat /var/lib/private/hell-defense-manual/blocks.json
runuser -u nobody -- python3 -Ic 'import socket; socket.socket(socket.AF_UNIX).connect("/run/hell-defense-manual.sock")' 2>/dev/null && fail "関係のない利用者が窓口につなげた"
echo "ok: ほかの利用者は窓口につなげない"
# 回数の上限は、鍵の側だけ。サーバーにいる人は止めない
for _ in $(seq 32); do runuser -u hell-block -- env SSH_CONNECTION="$MON 1 $SERVER 22" /usr/local/sbin/hell-defense-manual gate <<<'{}' >"$work/last"; done
is "1 分の回数の上限" "$(code "$(cat "$work/last")")" busy
/usr/local/sbin/hell-defense-manual list >/dev/null || fail "上限のあいだ、サーバーで使えない"

fi

if want remove; then
# --- 外したら何も残らない。確かめに失敗したら元に戻る
play absent absent
for f in /home/hell-block /usr/local/sbin/hell-defense-manual /var/lib/private/hell-defense-manual /run/hell-defense-manual.sock; do
  [[ ! -e $f ]] || fail "$f が残った"
done
getent passwd hell-block >/dev/null && fail "利用者が残った"
nft list table inet hell_manual >/dev/null 2>&1 && fail "表が残った"
play absent2 absent
is "外した後の 2 回目は変わらない" "$(changed absent2)" 0
# 入っていない状態から
PORTSCAN=absent play guard present -e '{"guard_check":["false"]}' && fail "確かめに失敗したのに止まらなかった"
nft list table inet hell_manual >/dev/null 2>&1 && fail "元に戻したのに表が残った"
grep -q "元に戻した" "$work/guard.log" || fail "元に戻していない"
echo "ok: 確かめに失敗したら、元に戻す"
fi
echo "手動の遮断の role の確かめ: 合格 ($parts)"
