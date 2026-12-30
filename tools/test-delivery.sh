#!/usr/bin/env bash
# 使い捨ての Linux に hell-mon の受け口を入れ、2 台のコンテナの role から報告を送らせ、
# 受け取ったものを hell-audit report で読む。sudo と Docker を使う。
#   tools/test-delivery.sh <ビルドした実行ファイルのフォルダ> <hell-mon のリポジトリ>
set -euo pipefail
[[ -n "${HELL_AUDIT_DISPOSABLE:-}" ]] || {
  echo "使い捨ての環境でだけ動かす (HELL_AUDIT_DISPOSABLE=1 で動く)" >&2
  exit 2
}
root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$(cd "$1" && pwd)"
mon="$(cd "$2" && pwd)"
work="$(mktemp -d)"
mkdir "$work/logs" "$work/web1" "$work/db1"
. "$root/tools/container-systemd.sh"
declare -A id=()
# 送れなかったとき、受け口とサーバーのどちらの問題かを分けられるようにする (トークンは出さない)
explain() {
  echo "== 失敗したときの様子" >&2
  receive list || true
  sudo journalctl -u hell-mon-receive --no-pager | tail -n 30
  [[ -n "${token-}" ]] || return 0
  echo "このマシンから直接送ると:"
  printf 'header = "Authorization: Bearer %s"\n' "$token" |
    curl -sS -K - --cacert "$work/cert.pem" -H 'Content-Type: application/json' --data '{}' \
      -o /dev/null -w 'HTTP %{http_code}\n' "https://$gateway:8318/ingest/v1/inventory" || true
  echo "$host の中で、トークンのファイルは:"
  docker exec "${id[$host]-}" sh -c '
    ls -l /etc/hell-audit; wc -c /etc/hell-audit/receive-header; systemctl --version | head -n 1; curl --version | head -n 1
    systemd-run --quiet --wait --pipe -p User=hell-audit sh -c "id; wc -c /etc/hell-audit/receive-header"' || true
}
cleanup() {
  [[ $? -eq 0 ]] || explain || true
  [[ ${#id[@]} -eq 0 ]] || docker rm -f "${id[@]}" >/dev/null
  rm -rf "$work"
}
trap cleanup EXIT

echo "== 受け口を入れる"
# コンテナから見た、このマシンのアドレス
gateway="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')"
(cd "$mon/ansible" && ansible-playbook install.yml -e hellmon_geoip=false -e hellmon_tls=true \
  -e "hellmon_log_root=$work/logs" \
  -e "{\"hellmon_reports\": true, \"hellmon_reports_listen\": [\"https://$gateway:8318\"]}")
receive() { sudo -u hell-mon hell-mon receive "$@"; }
sudo cat /var/lib/hell-mon/tls/cert.pem >"$work/cert.pem"

finished='Finished hell-audit(-send\.service|: 報告を送る)'
finished_packages='Finished hell-audit(-send-packages\.service|: パッケージの版だけの報告を送る)'
declare -A image=([web1]=rockylinux/rockylinux:9 [db1]=ubuntu:24.04)
declare -A packages=([web1]="ansible-core dnf-utils curl-minimal" [db1]="ansible-core curl ca-certificates")
for host in web1 db1; do
  echo "== $host (${image[$host]})"
  token="$(receive add "$host")"
  cat >"$work/$host/hosts.yml" <<EOF
audited:
  hosts:
    $host:
      ansible_connection: local
      hellaudit_agent_src: /bin-dir/hell-audit-agent
      hellaudit_agent_sha256: $(sha256sum "$bin/hell-audit-agent" | cut -d' ' -f1)
      hellaudit_receive_url: https://$gateway:8318
      hellaudit_receive_token: $token
      hellaudit_receive_ca_src: /conf/cert.pem
      hellaudit_packages_on_calendar: "*-*-* 01/2:40:00"
EOF
  cp "$work/cert.pem" "$work/$host/"
  # shellcheck disable=SC2086
  id[$host]="$(start_systemd -v "$root:/src:ro" -v "$bin:/bin-dir:ro" -v "$work/$host:/conf:ro" \
    "${image[$host]}" ${packages[$host]})"
  in_host() { docker exec "${id[$host]}" "$@"; }
  play() { docker exec -w /src/ansible "${id[$host]}" ansible-playbook -i /conf/hosts.yml audited.yml "$@"; }

  # 集めるだけの状態から、送るようにする。見るだけでも止まらない
  play -e hellaudit_receive_url= >/dev/null
  in_host systemctl start hell-audit-collect.service
  [[ "$(in_host stat -c '%a %U:%G' /var/lib/hell-audit)" == "700 root:root" ]]
  play --check --diff | tee "$work/check"
  if grep -qF "$token" "$work/check"; then
    echo "トークンが Ansible の出力に出ている" >&2
    exit 1
  fi
  play
  [[ "$(in_host stat -c '%a %U:%G' /var/lib/hell-audit /etc/hell-audit/receive-header | xargs)" == "2750 root:hell-audit 640 root:hell-audit" ]]
  # 集め終わると、送る unit が始まる
  in_host systemctl start hell-audit-collect.service
  for _ in $(seq 60); do
    sent="$(in_host journalctl -u hell-audit-send.service --no-pager)"
    # 成功したときだけ出る。unit の名前でなく説明を書く版もある (RHEL 9)
    [[ ! "$sent" =~ $finished ]] || break
    sleep 2
  done
  tail -n 15 <<<"$sent"
  [[ "$sent" =~ $finished ]]
  # パッケージの版だけの報告は、別の unit が別の送り先に送る
  in_host systemctl start hell-audit-packages.service
  for _ in $(seq 30); do
    packages_sent="$(in_host journalctl -u hell-audit-send-packages.service --no-pager)"
    [[ ! "$packages_sent" =~ $finished_packages ]] || break
    sleep 2
  done
  [[ "$packages_sent" =~ $finished_packages ]]
  # 読めないファイルを、空のまま送っていない
  if grep -F 'HTTP 4' <<<"$sent"; then exit 1; fi
  if in_host journalctl --no-pager | grep -qF "$token"; then
    echo "トークンがログに出ている" >&2
    exit 1
  fi
  play | tee "$work/again"
  grep -q 'changed=0 ' "$work/again"
done

echo "== 受け取ったもの"
receive list
exported="$(sudo -u hell-mon mktemp -d)"
receive export "$exported"
sudo cp -R "$exported" "$work/reports"
exported="$(sudo -u hell-mon mktemp -d)"
receive export --packages "$exported"
sudo cp -R "$exported" "$work/packages"
sudo chown -R "$(id -u)" "$work/reports" "$work/packages"
for host in web1 db1; do
  ls "$work/reports/$host"/*.json
  jq -se 'length == 1 and .[0].partial' "$work/packages/$host"/*.json >/dev/null
  jq -se 'length > 0 and all(.partial | not)' "$work/reports/$host"/*.json >/dev/null
done
[[ "$(jq -r .os.id "$work/reports/web1/"*.json | sort -u) $(jq -r .os.id "$work/reports/db1/"*.json | sort -u)" == "rocky ubuntu" ]]
code=0
"$bin/hell-audit" report "$work/reports" >"$work/report.md" || code=$?
((code < 2))
grep -q web1 "$work/report.md"
grep -q db1 "$work/report.md"
if grep -E 'report_(unreadable|missing|stale)' "$work/report.md"; then exit 1; fi

echo "== トークンを作り直すと、前のトークンでは送れず、送り直しを待つ"
receive rotate web1 >/dev/null
docker exec "${id[web1]}" systemctl --no-block restart hell-audit-send.service
for _ in $(seq 30); do
  state="$(docker exec "${id[web1]}" systemctl show -p SubState --value hell-audit-send.service)"
  [[ "$state" != auto-restart* ]] || break
  sleep 1
done
[[ "$state" == auto-restart* ]]
docker exec "${id[web1]}" journalctl -u hell-audit-send.service --no-pager | grep -F 'HTTP 401'

echo "== 外す"
host=web1
play -e hellaudit_state=absent
for path in /etc/hell-audit /var/lib/hell-audit /usr/local/bin/hell-audit-send /etc/systemd/system/hell-audit-send.service; do
  if docker exec "${id[web1]}" test -e "$path"; then echo "$path が残っている" >&2; exit 1; fi
done
if docker exec "${id[web1]}" id hell-audit; then exit 1; fi
