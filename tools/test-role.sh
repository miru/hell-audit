#!/usr/bin/env bash
# 使い捨ての Linux で、agent を配る role を入れて、集めて、外す。root で使う。
#   tools/test-role.sh <ビルドした実行ファイルのフォルダ> <集めた報告を置く先>
set -euo pipefail
[[ -n "${HELL_AUDIT_DISPOSABLE:-}" ]] || {
  echo "使い捨ての環境でだけ動かす (HELL_AUDIT_DISPOSABLE=1 で動く)" >&2
  exit 2
}
bin="$(cd "$1" && pwd)"
report="$2"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cat >"$work/hosts.yml" <<EOF
audited:
  hosts:
    localhost:
      ansible_connection: local
      hellaudit_agent_src: $bin/hell-audit-agent
      hellaudit_agent_sha256: $(sha256sum "$bin/hell-audit-agent" | cut -d' ' -f1)
      hellaudit_aide: true
      hellaudit_aide_paths: [/etc, /usr/local/bin]
      hellaudit_cargo_locks: {hell-audit: $work/Cargo.lock}
EOF
cp "$(dirname "$0")/../Cargo.lock" "$work/Cargo.lock"
play() {
  (cd "$(dirname "$0")/../ansible" && ansible-playbook -i "$work/hosts.yml" audited.yml "$@")
}
placed=(/usr/local/bin/hell-audit-agent /var/lib/hell-audit /etc/hell-audit
  /etc/systemd/system/hell-audit-packages.{service,timer}
  /usr/local/sbin/hell-audit-aide-accept
  /etc/systemd/system/hell-audit-collect.{service,timer})
none_left() {
  for path in "${placed[@]}"; do
    [[ ! -e "$path" ]] || { echo "$path がある" >&2; return 1; }
  done
}

echo "== 見るだけなら、何も置かない"
play --check --diff
none_left

echo "== 違うファイルは配らない"
if play -e "hellaudit_agent_sha256=$(printf '0%.0s' {1..64})"; then exit 1; fi
none_left

echo "== 入れる"
play
systemctl is-active hell-audit-collect.timer
systemctl list-timers --no-pager hell-audit-collect.timer
# role がもう始めているので、その終わりを待つことになる
systemctl start hell-audit-collect.service || {
  journalctl -u hell-audit-collect.service --no-pager | tail -n 30
  exit 1
}
[[ "$(stat -c '%a %U' /var/lib/hell-audit /var/lib/hell-audit/report.json | xargs)" == "700 root 640 root" ]]
cp /var/lib/hell-audit/report.json "$report"
grep -q '"rustix":\["' "$report"

echo "== もう一度入れても、何も変わらない"
play | tee "$work/again"
grep -q 'changed=0 ' "$work/again"

echo "== モジュールを切ると、動かさずに、切ったことを報告に残す"
if play -e '{"hellaudit_modules": {"host": false}}' >/dev/null; then echo "コアのモジュールを切れてしまう" >&2; exit 1; fi
if grep -q host /etc/hell-audit/agent.toml; then echo "間違った設定を置いた" >&2; exit 1; fi
play -e '{"hellaudit_modules": {"lynis": false, "integrity": true}}' >/dev/null
/usr/local/bin/hell-audit-agent collect --output "$work/off.json"
jq -e '.disabled == ["lynis"] and (.modules | has("lynis") | not) and (.modules | has("integrity"))' "$work/off.json" >/dev/null
# 名前を挙げれば、切っていても動かせる
/usr/local/bin/hell-audit-agent collect --module lynis | jq -e '.modules | has("lynis")' >/dev/null
# サーバーごとの設定は、全体の設定に項目ごとに重なる
play -e '{"hellaudit_modules": {"lynis": false, "docker": false}, "hellaudit_host_modules": {"lynis": true, "webscan": false}}' >/dev/null
[[ "$(grep = /etc/hell-audit/agent.toml | xargs)" == "docker = false lynis = true webscan = false" ]]
play >/dev/null
if grep -q lynis /etc/hell-audit/agent.toml; then echo "設定が元に戻らない" >&2; exit 1; fi

echo "== パッケージの版だけを、別のファイルに、別の時刻で集める"
[[ ! -e /etc/systemd/system/hell-audit-packages.timer ]]
packages='{"hellaudit_packages_on_calendar": "*-*-* 01/2:40:00"}'
play -e "$packages" >/dev/null
play -e "$packages" | tee "$work/again"
grep -q 'changed=0 ' "$work/again"
systemctl is-active hell-audit-packages.timer
# role が始めた、毎日の収集の終わりを待ってから比べる
systemctl start hell-audit-collect.service
daily="$(sha256sum /var/lib/hell-audit/report.json)"
systemctl start hell-audit-packages.service
jq -e '.partial and (.modules | keys == ["cargo", "packages"])' /var/lib/hell-audit/packages.json >/dev/null
# 毎日の報告には触れない
sha256sum --check --quiet <<<"$daily"
play >/dev/null
[[ ! -e /etc/systemd/system/hell-audit-packages.timer && ! -e /var/lib/hell-audit/packages.json ]]
if systemctl is-active --quiet hell-audit-packages.timer; then exit 1; fi
# 外すときの確かめのために、もう一度入れておく
play -e "$packages" >/dev/null

echo "== AIDE が、増えたファイルを見つける"
# 指標は小数なので、整数に直す (jq 1.7 は 1.0 と書く)
aide_count() { /usr/local/bin/hell-audit-agent collect --module aide | jq '.modules.aide.facts.metrics.aide_differences | floor'; }
aide_finds() { # <差分の数>
  local n
  n="$(aide_count)"
  [[ "$n" == "$1" ]] || { echo "差分は $1 件のはずが $n" >&2; return 1; }
}
before="$(aide_count)"
touch /etc/hell-audit-test
# 増えたファイルと、数が変わったフォルダ /etc で、1 つか 2 つ増える
after="$(aide_count)"
((after > before)) || { echo "増えたファイルに気付かない ($before → $after)" >&2; exit 1; }
if /usr/local/sbin/hell-audit-aide-accept </dev/null >/dev/null; then exit 1; fi
aide_finds "$after"
/usr/local/sbin/hell-audit-aide-accept <<<"試験" | tail -n 2
aide_finds 0
[[ "$(wc -l </var/lib/hell-audit/aide/accepted.log)" == 2 ]]
rm /etc/hell-audit-test
/usr/local/sbin/hell-audit-aide-accept <<<"試験 2" >/dev/null
aide_facts() { /usr/local/bin/hell-audit-agent collect --module aide | jq -r ".modules.aide.facts.data$1"; }
# 基準に入っていないファイルの中身が、もう 1 度変わる
added='.added.paths["/etc/hell-audit-test2"]'
echo 1 >/etc/hell-audit-test2; one="$(aide_facts "$added")"
echo 2 >/etc/hell-audit-test2; two="$(aide_facts "$added")"
[[ -n "$one" && "$one" != null && "$one" != "$two" ]] || { echo "増えたファイルの中身が変わったことに気付かない" >&2; exit 1; }
/usr/local/sbin/hell-audit-aide-accept <<<"試験 3" >/dev/null
aide_finds 0
# ケーパビリティだけを付ける。拡張属性の違いとして 1 件だけ出る
setcap cap_net_raw+ep /etc/hell-audit-test2
aide_finds 1
[[ "$(aide_facts .uncompared.count)" == 0 ]]
/usr/local/sbin/hell-audit-aide-accept <<<"試験 4" >/dev/null
aide_finds 0
# 読めないファイル。AIDE は差分に数えず、終了コードも 0 のまま
install -m 600 /dev/null /etc/hell-audit-test3
/usr/local/sbin/hell-audit-aide-accept <<<"試験 5" >/dev/null
[[ "$(aide_facts .warnings.count)" == 0 ]]
mount --bind /proc/1/mem /etc/hell-audit-test3
# SELinux が動いていると、ラベルの違いも出る
[[ "$(getenforce 2>/dev/null)" == Enforcing ]] || aide_finds 0
[[ "$(aide_facts '.uncompared.paths | keys[0]')" == /etc/hell-audit-test3 && "$(aide_facts .warnings.count)" == 1 ]] ||
  { echo "読めないファイルに気付かない" >&2; exit 1; }
# 差分が無くても、見せてから理由を聞く
if /usr/local/sbin/hell-audit-aide-accept </dev/null >"$work/accept"; then exit 1; fi
grep -q '読めなかったものがある' "$work/accept"
grep -q '基準と比べられないファイルがある' "$work/accept"
umount /etc/hell-audit-test3
aide_finds 0
[[ "$(aide_facts .uncompared.count)" == 0 ]]
# 置き換えられた基準は、差分が無くても理由を聞く
[[ "$(aide_facts .accepted.reason)" == "試験 5" ]]
sed -i '$d' /var/lib/hell-audit/aide/accepted.log
[[ "$(aide_facts .accepted)" == null ]]
/usr/local/sbin/hell-audit-aide-accept <<<"試験 6" >/dev/null
[[ "$(aide_facts .accepted.reason)" == "試験 6" ]]
rm /etc/hell-audit-test2 /etc/hell-audit-test3

echo "== 見るフォルダがリンクなら止まる"
ln -s /etc "$work/link"
if play -e "{\"hellaudit_aide_paths\": [\"$work/link\"]}" >/dev/null; then echo "リンクなのに止まらない" >&2; exit 1; fi

echo "== 読む Cargo.lock を減らすと、リンクだけが消える"
play -e '{"hellaudit_cargo_locks": {}}'
[[ -z "$(ls /etc/hell-audit/cargo)" && -s "$work/Cargo.lock" ]]

echo "== 別の道具が使っている AIDE の基準と webscan を、読むだけで見る"
site="$work/site"
mkdir "$site"
cat >"$site/site.conf" <<EOF
database_in=file:$site/aide.db.gz
database_out=file:$site/aide.db.new.gz
gzip_dbout=yes
/etc ftype+l+p+u+g+s+n+sha256
EOF
site_accept() { # <理由>
  aide --config "$site/site.conf" --init >/dev/null
  mv "$site/aide.db.new.gz" "$site/aide.db.gz"
  # 理由の前に、ほかの欄がある道具もある
  printf '%s\troot\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$(sha256sum "$site/aide.db.gz" | cut -d' ' -f1)" "件数" "$1" >>"$site/accepted.log"
}
site_accept "最初"
cat >/etc/systemd/system/site-ban.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/echo '[webscan ban] SRC=203.0.113.9 CLASS=trap HITS=1'
EOF
systemctl daemon-reload
systemctl start site-ban.service
existing="{\"hellaudit_aide\": false, \"hellaudit_webscan_unit\": \"/etc/systemd/system/site-ban.service\", \"hellaudit_aide_existing\": {\"config\": \"$site/site.conf\", \"database\": \"$site/aide.db.gz\", \"accepted\": \"$site/accepted.log\"}}"
own="$(sha256sum /var/lib/hell-audit/aide/aide.db.gz /var/lib/hell-audit/aide/accepted.log)"
if play -e "$existing" >/dev/null; then echo "hell-audit の基準があるのに置き換える" >&2; exit 1; fi
sha256sum --check --quiet <<<"$own"
if play -e "$existing" -e '{"hellaudit_aide": true}' >/dev/null; then echo "2 つの AIDE の設定を一緒に使える" >&2; exit 1; fi
play -e '{"hellaudit_aide": false}' >/dev/null
[[ ! -e /var/lib/hell-audit/aide && ! -e /etc/hell-audit/aide-json.conf ]]
play -e "$existing" >/dev/null
# role が始めた収集の終わりを待つ
systemctl start hell-audit-collect.service
[[ ! -e /usr/local/sbin/hell-audit-aide-accept && -L /var/lib/hell-audit/aide/aide.db.gz ]]
site_accept "確かめた"
aide_finds 0
[[ "$(aide_facts .accepted.reason)" == "件数 確かめた" ]]
kept="$(sha256sum "$site"/*; stat -c '%a %U %G %n' "$site"/* /etc/systemd/system/site-ban.service)"
echo 1 >/etc/hell-audit-test4
(("$(aide_count)" >= 1))
rm /etc/hell-audit-test4
[[ "$(/usr/local/bin/hell-audit-agent collect --module webscan | jq -c '.modules.webscan | [.status, .facts.data.bans, .facts.data.banned]')" == '["ok",1,{"203.0.113.9":1}]' ]]
play -e "$existing" | tee "$work/again"
grep -q 'changed=0 ' "$work/again"
unchanged() {
  [[ "$(sha256sum "$site"/*; stat -c '%a %U %G %n' "$site"/* /etc/systemd/system/site-ban.service)" == "$kept" ]] ||
    { echo "別の道具のファイルが変わった" >&2; return 1; }
}
unchanged
# 自分の基準に変えると、リンクだけが消えて、別の基準ができる
play >/dev/null
[[ -f /var/lib/hell-audit/aide/aide.db.gz && ! -L /var/lib/hell-audit/aide/aide.db.gz && ! -e /etc/hell-audit/webscan ]]
[[ "$(aide_facts .accepted.reason)" == "最初の基準 (role が作った)" ]]
unchanged
play -e '{"hellaudit_aide": false}' >/dev/null
play -e "$existing" >/dev/null
systemctl start hell-audit-collect.service

echo "== 外す"
play -e hellaudit_state=absent
none_left
if systemctl is-active --quiet hell-audit-collect.timer; then exit 1; fi
play -e hellaudit_state=absent | tee "$work/again"
grep -q 'changed=0 ' "$work/again"
unchanged
rm /etc/systemd/system/site-ban.service
systemctl daemon-reload
