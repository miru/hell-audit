#!/usr/bin/env bash
# systemd を動かした RHEL 系のコンテナで、role と、systemd が要るモジュールを確かめる。
#   tools/test-role-in-container.sh <イメージ> <ビルドした実行ファイルのフォルダ>
set -euo pipefail
image="$1"
bin="$(cd "$2" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"

. "$root/tools/container-systemd.sh"
id="$(start_systemd -v "$root:/src:ro" -v "$bin:/bin-dir:ro" "$image" \
  ansible-core dnf-utils lynis firewalld openssh-server chrony iproute jq)"
trap 'docker rm -f "$id" >/dev/null' EXIT

docker exec -e HELL_AUDIT_DISPOSABLE=1 "$id" /src/tools/test-role.sh /bin-dir /tmp/report.json
out="$(mktemp -d)"
docker cp "$id:/tmp/report.json" "$out/report.json"
jq '.modules | map_values({status, reason, errors, metrics: .facts.metrics})' "$out/report.json"
# 入っていないものは skipped でよい。失敗と、一部の欠けは認めない。
# カーネルの監査はコンテナから触れないので、auditd だけは、そのことを失敗として報告しているのが正しい
jq -e '
  .os.family == "rhel"
  and (.modules.auditd | .status == "failed" and (.reason | contains("Operation not permitted")))
  and ([.modules | del(.auditd)[] | .status != "failed" and (.errors // [] | length) == 0] | all)
  and ([.modules | .services, .time, .ports, .lynis, .firewall, .updates, .integrity, .aide, .cargo | .status == "ok"] | all)
' "$out/report.json" >/dev/null || { echo "$image: 報告が正しくない" >&2; exit 1; }
code=0
"$bin/hell-audit" evaluate --host rhel "$out/report.json" || code=$?
((code < 2))
