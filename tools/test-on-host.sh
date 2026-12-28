#!/usr/bin/env bash
# 使い捨ての Linux で、全部のモジュールを動かして確かめる。root で使う。
#   tools/test-on-host.sh <ビルドした実行ファイルのフォルダ>
# /etc/letsencrypt に試験用の証明書を置くので、実際のサーバーでは動かさない。
set -euo pipefail
[[ -n "${HELL_AUDIT_DISPOSABLE:-}" ]] || {
  echo "使い捨ての環境でだけ動かす (HELL_AUDIT_DISPOSABLE=1 で動く)" >&2
  exit 2
}
bin="$(cd "$1" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

live=/etc/letsencrypt/live/example.test
[[ ! -e "$live" ]] || { echo "$live がもうある" >&2; exit 2; }
mkdir -p "$live"
# 失敗して終わっても、次の回が「もうある」で止まらないように消す
trap 'rm -rf "$out" "$live"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 10 -subj /CN=example.test \
  -keyout "$out/key.pem" -out "$live/fullchain.pem" 2>/dev/null

# 数を確かめるための、何も止めない集合
nft add table inet hell_audit_test
nft add set inet hell_audit_test ban4 '{ type ipv4_addr; }'
nft add element inet hell_audit_test ban4 '{ 192.0.2.1, 192.0.2.2 }'
trap 'nft delete table inet hell_audit_test; rm -rf "$out" "$live"' EXIT

# 監査の規則に当たる出来事を 1 つ起こす
# audit-rules は、始まるときに規則を全部消して読み直す。auditd だけを始めると、
# その終わりを待たずに戻るので、足した規則が消えることがある
systemctl start auditd audit-rules
auditctl -w "$out" -p wa -k hell_audit_test
touch "$out/watched"

# 弱い所を探すリクエストを 1 回。404 か 403 が返る
# ModSecurity にも、見るだけの動きで記録させる
cat >/etc/nginx/conf.d/hell-audit-test.conf <<'EOF'
modsecurity on;
modsecurity_rules '
  SecRuleEngine DetectionOnly
  SecAuditEngine RelevantOnly
  SecAuditLogParts ABHZ
  SecAuditLogFormat JSON
  SecAuditLogType Serial
  SecAuditLog /var/log/modsec_audit.log
  SecRule REQUEST_URI "@contains /.env" "id:1000,phase:1,pass,log,auditlog,tag:attack-test"
';
EOF
systemctl restart nginx
curl -s -o /dev/null http://127.0.0.1/.env

echo "集める前の規則: $(auditctl -l)"
# 実際のサーバーと同じように、role で入れた systemd の unit から動かす
"$(dirname "$0")/test-role.sh" "$bin" "$out/report.json"
journalctl -b -u audit-rules -o short-precise --no-pager | tail -n 5
echo "報告の大きさ (バイト): $(stat -c %s "$out/report.json")"
# integrity は、パッケージのファイルを全部読む
echo "パッケージの大きさ (KiB): $(dpkg-query -W -f '${Installed-Size}\n' | awk '{ n += $1 } END { print n }')"
jq -r '"かかった時間 (秒):", (.modules | to_entries | sort_by(-.value.duration_ms)[] | "  \(.key) \(.value.duration_ms / 1000)")' "$out/report.json"
jq '.modules | map_values({status, reason, errors, metrics: .facts.metrics})' "$out/report.json"
# tailscale と webscan (防御の role) は入っていなければ使わない。ほかは全部が動き、失敗が無い
jq -e '
  (.modules | length) == 28 and
  ([.modules | to_entries[]
    | select((.key == "tailscale" or .key == "webscan") and .value.status == "skipped" | not)
    | .value.status == "ok" and (.value.errors // [] | length) == 0] | all)
' "$out/report.json" >/dev/null || { echo "動かないモジュールがある" >&2; exit 1; }

# 待ち受けのプロセスの実行ファイルを読めている (ports の ignore_processes が使う)
jq -e '[.modules.ports.facts.data.listeners[] | select(.process == "sshd" and (.exe // "" | startswith("/usr/")))] | length > 0' \
  "$out/report.json" >/dev/null || { echo "ports が実行ファイルを読めていない" >&2; exit 1; }
# この試験を sudo で動かしていれば、その sudo を本物の実行ファイル (_EXE) から数えている
if [[ -n "${SUDO_USER:-}" ]]; then
  jq -e --arg u "$SUDO_USER" '.modules.logins.facts.data.sudo[$u] >= 1' "$out/report.json" >/dev/null ||
    { echo "logins が sudo を数えていない" >&2; exit 1; }
fi
jq -e '.modules.nftables.facts.data.tables["inet hell_audit_test"].sets == 1' "$out/report.json" >/dev/null ||
  { echo "nftables の表を読めていない" >&2; exit 1; }

jq -e '(.modules.exposure.facts.data.units | length) > 0 and (.modules.configs.facts.data.files | length) > 0' \
  "$out/report.json" >/dev/null || { echo "systemd の隔離か設定のファイルを読めていない" >&2; exit 1; }

jq -e '.modules.blocks.facts.data.sets["inet hell_audit_test ban4"] == 2' "$out/report.json" >/dev/null ||
  { echo "nftables の集合の数が違う" >&2; exit 1; }

# 動いているカーネルが、1 つだけ見分けられている
jq -e '[.modules.packages.facts.data.packages[] | select(.kernel)] | length == 1' "$out/report.json" >/dev/null ||
  { echo "動いているカーネルのパッケージが分からない" >&2; exit 1; }

jq -e '.modules.auditd.facts.data | .keys.hell_audit_test.count >= 1 and (.rules | length) >= 1' "$out/report.json" >/dev/null ||
  { echo "監査のログか規則を読めていない" >&2; exit 1; }

jq -e '.modules.nginx.facts.data | (.servers | length) > 0 and .access.probes >= 1' "$out/report.json" >/dev/null ||
  { echo "nginx の設定かログを読めていない" >&2; exit 1; }

jq -e '.modules.modsecurity.facts.data | .enabled and .log.matched >= 1 and .log.unreadable == 0
  and .log.engine == "DetectionOnly" and .log.rules["1000"] >= 1 and .log.attacks.test >= 1' "$out/report.json" >/dev/null ||
  { echo "ModSecurity の監査ログを読めていない" >&2; exit 1; }

code=0
"$bin/hell-audit" evaluate --host host --format json "$out/report.json" >"$out/findings.json" || code=$?
((code == 1))
# 方針のサンプルに書いてある項目を全部効かせても、どのモジュールも判定できる (綴りと値の形が合っている)
sed -E 's/^#( {2}|[^ #])/\1/' "$(dirname "$0")/../examples/policy.toml" >"$out/policy.toml"
code=0
"$bin/hell-audit" evaluate --host web1 --policy "$out/policy.toml" --format json "$out/report.json" >"$out/sample.json" || code=$?
((code == 1))
jq -e 'any(.[]; .code == "evaluation_failed") | not' "$out/sample.json" >/dev/null ||
  { echo "方針のサンプルに、読めない項目がある" >&2; jq '.[] | select(.code == "evaluation_failed")' "$out/sample.json" >&2; exit 1; }
# 10 日で切れる証明書が、決めたとおりに見つかる
jq -e 'any(.[]; .code == "cert_expiring" and .severity == "warning" and .subject == "example.test")' "$out/findings.json" >/dev/null
# レポートにまとめても、同じ所見が出る
mkdir -p "$out/reports/host"
cp "$out/report.json" "$out/reports/host/"
code=0
"$bin/hell-audit" report "$out/reports" >"$out/report.md" || code=$?
((code == 1))
grep -q 'certs/cert_expiring' "$out/report.md"
jq -r '.[] | "\(.severity) \(.module)/\(.code) \(.message)"' "$out/findings.json"
