#!/usr/bin/env bash
# 使い捨ての Linux で、防御の role を全部入れて、2 回目は何も変わらないこと、確かめに失敗したら
# 元に戻ること、外せることを確かめる。sudo の使える利用者で使う (root でなくてよい)。
# ファイアウォールを有効にし、遮断の表を入れ、RIR の統計を取りに行く (geoblock) ので、使い捨ての環境でだけ。
#   tools/test-defense.sh [CRS のアーカイブ]
# CRS のアーカイブ (coreruleset-<版>-minimal.tar.gz) を渡したときだけ、ModSecurity も試す (nginx が要る)
set -euo pipefail
[[ -n "${HELL_AUDIT_DISPOSABLE:-}" ]] || {
  echo "使い捨ての環境でだけ動かす (HELL_AUDIT_DISPOSABLE=1 で動く)" >&2
  exit 2
}
crs="${1:-}"
work="$(mktemp -d)"
trap 'rm -rf "$work"; sudo rm -rf /var/opt/hell-defense-test-repo' EXIT
nginx=false
command -v nginx >/dev/null && nginx=true

inventory() { # $1: present か absent
  cat <<EOF2
audited:
  hosts:
    localhost:
      ansible_connection: local
      ansible_python_interpreter: /usr/bin/python3
      helldef_allow: [11.22.33.99]
      helldef_sysctl: $1
      helldef_auditd: $1
      helldef_firewall: $1
      helldef_firewall_rules: [{port: 22, comment: SSH}, {port: 80}, {port: 443}]
      helldef_scanblock: $1
      helldef_scanblock_list: [11.22.33.44]
      helldef_scanblock_learn: true
      helldef_geoblock: $1
      helldef_geoblock_countries: [KP]
      helldef_portscan: $1
      helldef_webscan: $([[ $nginx == true ]] && echo "$1" || echo '""')
      helldef_modsecurity: $([[ $nginx == true && -n $crs ]] && echo "$1" || echo '""')
      helldef_modsecurity_crs_archive: "${crs:-unused}"
      helldef_backup: $1
      helldef_backup_repository: /var/opt/hell-defense-test-repo
      helldef_backup_password: test-only-password
      helldef_updates: $1
      helldef_updates_times: ["04:30", "12:00"]
      helldef_updates_scope: all
      helldef_lynis: $1
      helldef_lynis_ssh_no_forwarding: true
EOF2
}
play() { # $1: 名前、$2: present か absent、残り: ansible-playbook の引数
  local name="$1" state="$2"
  shift 2
  inventory "$state" >"$work/hosts.yml"
  if (cd "$(dirname "$0")/../ansible" && sudo ansible-playbook -i "$work/hosts.yml" defense.yml "$@") >"$work/$name.log" 2>&1; then
    echo "$name: $(grep -E '^localhost +:' "$work/$name.log")"
  else
    echo "$name: 失敗" >&2
    tail -40 "$work/$name.log" >&2
    return 1
  fi
}
changed() { grep -E '^localhost +:' "$work/$1.log" | sed -E 's/.*changed=([0-9]+).*/\1/'; }

# geoblock の統計は、暗号化していない先へ転送されたら取らない (途中で一覧を書き換えられないように)
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
mkdir "$work/geo"
cat >"$work/redirect.py" <<'EOF2'
import http.server, ssl, subprocess, sys, threading
work, fetch = sys.argv[1:]
ROWS = b"apnic|KP|ipv4|175.45.176.0|1024|20091221|allocated|x\n"
class Plain(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(ROWS)
    def log_message(self, *a): pass
class Tls(Plain):
    def do_GET(self):
        if self.path == "/ok": return super().do_GET()
        to = f"https://localhost:{tls.server_port}/ok" if self.path == "/tls" else f"http://localhost:{plain.server_port}/"
        self.send_response(302); self.send_header("Location", to); self.end_headers()
plain = http.server.HTTPServer(("localhost", 0), Plain)
tls = http.server.HTTPServer(("localhost", 0), Tls)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{work}/cert.pem", f"{work}/key.pem")
tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
for s in (plain, tls): threading.Thread(target=s.serve_forever, daemon=True).start()
def run(path):
    return subprocess.run([sys.executable, "-I", fetch, "--state", f"{work}/geo", "--country", "KP",
        "--source", f"https://localhost:{tls.server_port}/{path}"], env={"SSL_CERT_FILE": f"{work}/cert.pem"}, timeout=60,
        capture_output=True, text=True)
if run("tls").returncode != 0: sys.exit("https への転送まで断った: " + run("tls").stderr)
if run("plain").returncode == 0: sys.exit("http への転送に付いていった")
EOF2
/usr/bin/python3 "$work/redirect.py" "$work" "$(dirname "$0")/../ansible/roles/hell_defense_geoblock/files/hell-defense-geoblock-fetch"
echo "geoblock: http への転送を断った"

# 逃した時刻の分の更新が試験の途中で動くと、パッケージの道具を取り合う。たった今動いたことにしておく
sudo mkdir -p /var/lib/systemd/timers
sudo touch /var/lib/systemd/timers/stamp-{apt-daily-upgrade,dnf-automatic}.timer

cron_modes="$(stat -c %a /etc/crontab /etc/cron.d | xargs)"
# 切ってあるサーバーでも有効になること。外したら、入れる前の値に戻ること
sudo sysctl -q -w net.ipv4.tcp_syncookies=0
play present present
play again present
[[ "$(changed again)" == 0 ]] || { echo "2 回目で変わったものがある" >&2; grep -B1 '^changed' "$work/again.log" >&2; exit 1; }
for t in hell_scanblock hell_geoblock hell_portscan; do
  sudo nft list table inet "$t" >/dev/null
done
[[ $nginx == true ]] && sudo nft list table inet hell_webscan >/dev/null
# 決めた相手はすべての向きで、学んだ相手 (偽れる送信元) は入ってくる向きだけで止める (D63)
sudo nft list set inet hell_scanblock v4 | grep -q '11.22.33.44' || { echo "scanblock に決めた相手が無い" >&2; exit 1; }
sudo nft list set inet hell_scanblock inv4 >/dev/null
if sudo nft list chain inet hell_scanblock output | grep -q '@inv'; then
  echo "scanblock が学んだ相手への外向きの通信を止めている" >&2
  exit 1
fi

[[ "$(sysctl -n net.ipv4.tcp_syncookies)" == 1 ]] || { echo "SYN cookies が有効でない" >&2; exit 1; }

# 自動更新は、書いた時刻だけで動く (パッケージの既定の 6:00 が残らない)
updates_timer=dnf-automatic.timer
[[ -f /etc/debian_version ]] && updates_timer=apt-daily-upgrade.timer
times="$(systemctl show "$updates_timer" -p TimersCalendar | grep -oE 'OnCalendar=[^;]+' | sort | tr -d '\n')"
[[ "$times" == "OnCalendar=*-*-* 04:30:00 OnCalendar=*-*-* 12:00:00 " ]] || { echo "自動更新の時刻が違う: $times" >&2; exit 1; }
systemctl is-enabled -q "$updates_timer"
# lynis: sshd の値が効いていて、プロトコルが読み込めず、cron の設定が root だけのものになっている
# パイプで grep -q に渡すと、sshd が先に閉じられて失敗することがあるので、変数に受ける
sshd_now="$(sudo sh -c 'mkdir -p /run/sshd; /usr/sbin/sshd -T -C user=doesnotexist,host=none,addr=none')"
grep -qix 'loglevel verbose' <<<"$sshd_now" || { echo "sshd の LogLevel が VERBOSE でない" >&2; exit 1; }
grep -qix 'allowtcpforwarding no' <<<"$sshd_now" || { echo "sshd のポート転送が止まっていない" >&2; exit 1; }
if sudo modprobe sctp 2>/dev/null; then echo "sctp を読み込めた" >&2; exit 1; fi
[[ "$(stat -c %a /etc/crontab /etc/cron.d | xargs)" == "600 700" ]] || { echo "cron の権限が絞られていない" >&2; exit 1; }

# 確かめに失敗したら、すぐに元に戻ること (入っていない状態から)
play absent absent
[[ "$(sysctl -n net.ipv4.tcp_syncookies)" == 0 ]] || { echo "SYN cookies が入れる前の値に戻っていない" >&2; exit 1; }
sudo sysctl -q -w net.ipv4.tcp_syncookies=1
[[ "$(stat -c %a /etc/crontab /etc/cron.d | xargs)" == "$cron_modes" ]] || { echo "cron の権限が戻っていない" >&2; exit 1; }
if sudo ls /etc/ssh/sshd_config.d | grep -q hell-defense; then echo "sshd の設定が残った" >&2; exit 1; fi
for role in firewall scanblock portscan lynis; do
  inventory absent | sed "s/helldef_$role: absent/helldef_$role: present/" >"$work/hosts.yml"
  if (cd "$(dirname "$0")/../ansible" && sudo ansible-playbook -i "$work/hosts.yml" defense.yml \
    -e '{"guard_check":["false"]}') >"$work/guard-$role.log" 2>&1; then
    echo "guard-$role: 確かめに失敗したのに止まらなかった" >&2
    exit 1
  fi
  grep -q '元に戻した' "$work/guard-$role.log"
  if sudo systemctl is-active -q "hell-defense-rollback-$role.timer"; then
    echo "guard-$role: タイマーが残った" >&2
    exit 1
  fi
  echo "guard-$role: 元に戻した"
done
sudo nft list tables | grep -q 'inet hell_' && { echo "遮断の表が残った" >&2; exit 1; }

play absent2 absent
[[ ! -e "/etc/systemd/system/$updates_timer.d/hell-defense.conf" ]] || { echo "自動更新の設定が残った" >&2; exit 1; }
[[ "$(changed absent2)" == 0 ]] || { echo "外したあとで、2 回目に変わったものがある" >&2; exit 1; }
echo "防御の role の確かめ: 合格"
