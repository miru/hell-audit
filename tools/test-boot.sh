#!/usr/bin/env bash
# 防御の role を入れたサーバーが、再起動のあとも起動し終え、ネットワークが始まり、遮断の表が戻ることを確かめる。
# cloud-init と systemd-networkd が有効な Ubuntu のコンテナを作り、role を入れて、コンテナごと起動し直す
# 途中まで数えていた Web の探査を、起動し直したあとも数え続けることも確かめる。
# (cloud-init は sysinit.target の前にネットワークを待つので、unit の順序の誤りで互いに待ち続けることがある。
# systemd は、これを順序の輪としては見つけない)。docker が要る。1〜3 分かかる。
#   tools/test-boot.sh [イメージ (既定は ubuntu:26.04)]
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
base="${1:-ubuntu:26.04}"
image="hell-test-boot:${base//[^A-Za-z0-9.]/-}"
id=""
trap '[[ -z "$id" ]] || docker rm -f "$id" >/dev/null' EXIT
inside() { docker exec "$id" "$@"; }
fail() {
  echo "失敗: $*" >&2
  inside sh -c 'systemctl list-jobs --no-pager; systemctl --failed --no-pager' >&2 || true
  exit 1
}

docker build -q --network host -t "$image" - >/dev/null <<EOF2
FROM $base
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  systemd systemd-sysv dbus cloud-init nginx nftables ansible-core openssh-server python3 python3-apt iproute2 curl
RUN systemctl enable systemd-networkd systemd-networkd-wait-online && \
  mkdir -p /var/lib/cloud/seed/nocloud && \
  echo 'instance-id: hell-test' >/var/lib/cloud/seed/nocloud/meta-data && \
  echo '#cloud-config' >/var/lib/cloud/seed/nocloud/user-data && \
  echo 'policy: enabled' >/etc/cloud/ds-identify.cfg && \
  sed -i '/listen \[::\]/d' /etc/nginx/sites-enabled/default
# cgroup v1 の docker でも、新しい systemd が動くようにする
RUN printf '%s\n' '#!/bin/sh' \
  'if ! [ -e /sys/fs/cgroup/cgroup.controllers ]; then umount -R /sys/fs/cgroup; mount -t cgroup2 none /sys/fs/cgroup; fi' \
  'exec /sbin/init' >/init.sh
CMD ["sh", "/init.sh"]
EOF2

booted() { # 起動し終えるまで、90 秒まで待つ (コンテナでは動かない unit があるので degraded でよい)
  local state=""
  for _ in $(seq 45); do
    state="$(inside systemctl is-system-running 2>/dev/null || true)"
    [[ "$state" == running || "$state" == degraded ]] && return
    sleep 2
  done
  fail "$1: 起動し終えない ($state)"
}

# 中に置いた別の機器 (11.22.33.55) から要求する。起動し直すと消えるので、そのたびに作る
probe() { # $1: パス
  docker exec -i "$id" sh -s "$1" <<'EOF2'
ip netns add peer 2>/dev/null && {
  ip link add hdb0 type veth peer name hdb1 netns peer
  ip addr add 11.22.99.1/24 dev hdb0; ip link set hdb0 up; ip route add 11.22.33.0/24 dev hdb0
  ip -n peer link set hdb1 up; ip -n peer addr add 11.22.33.55/32 dev hdb1; ip -n peer route add 11.22.99.0/24 dev hdb1
}
ip netns exec peer curl -s -o /dev/null -m 3 "http://11.22.99.1$1" || true
EOF2
}
banned() { inside nft list set inet hell_webscan ban4 | grep 11.22.33.55 >/dev/null; }

id="$(docker run -d --privileged --cgroupns=private --tmpfs /run -v "$root:/src:ro" "$image")"
booted "role を入れる前"
[[ "$(inside systemctl is-active systemd-networkd)" == active ]] || fail "role を入れる前から、ネットワークが始まらない"
echo "ok: role を入れる前は起動する"

# 24.04 の sshd は、つながるまで動かない。Ansible で入るサーバーでは動いているので、合わせる
inside systemctl start ssh
docker exec -i "$id" sh -c 'cat >/tmp/hosts.yml && cd /src/ansible && ansible-playbook -i /tmp/hosts.yml defense.yml >/tmp/play.log 2>&1' <<EOF2 ||
audited:
  hosts:
    localhost:
      ansible_connection: local
      ansible_python_interpreter: /usr/bin/python3
      helldef_scanblock: present
      helldef_scanblock_list: [11.22.33.44]
      helldef_portscan: present
      helldef_webscan: present
      # 10 分の規則には当たらないようにして、1 日の規則 (違うパスを 3 つ) だけを見る
      helldef_webscan_limits: {probe: 99, trap: 1, bad: 10, waf: 3, attack: 1}
      helldef_manual: present
      helldef_manual_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f test"
      helldef_manual_from: [11.22.44.1]
EOF2
  { inside tail -30 /tmp/play.log >&2; fail "role を入れられない"; }
inside grep -E "^localhost +:.* changed=[1-9]" /tmp/play.log >/dev/null || fail "role が何も入れていない"
probe /.env
probe /.git/config
sleep 1
banned && fail "違うパスが 2 つで止まった"
docker restart -t 20 "$id" >/dev/null
booted "role を入れたあと"
for unit in systemd-networkd sysinit.target nginx hell-defense-scanblock hell-defense-portscan \
  hell-defense-portscan-ban hell-defense-webscan-ban hell-defense-manual; do
  [[ "$(inside systemctl is-active "$unit")" == active ]] || fail "再起動のあと、$unit が動いていない"
done
for table in hell_scanblock hell_portscan hell_webscan hell_manual; do
  inside nft list table inet "$table" >/dev/null || fail "再起動のあと、表 $table が無い"
done
echo "ok: role を入れたあとも、起動し、ネットワークが始まり、遮断の表がある"
probe /a.sql
sleep 2
banned || fail "再起動の前の探査を、数え続けていない"
echo "ok: 再起動の前と後の探査を、合わせて数える"
echo "再起動の確かめ: 合格"
