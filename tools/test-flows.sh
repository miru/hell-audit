#!/usr/bin/env bash
# 監査サーバーの 2 つの流れ (daily-audit.sh と cve-watch.sh) を、偽の hell-mon と偽の curl で通しで動かす。
# 外には何も送らない。Linux だけ (curl を差し替えるのに、マウントの名前空間を使う)。
#   tools/test-flows.sh <ビルドした hell-audit>
set -euo pipefail
if [[ -z "${IN_NAMESPACE-}" ]]; then
  IN_NAMESPACE=1 exec unshare --user --map-root-user --mount "$0" "$@"
fi
audit="$(realpath "$1")"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
home="$work/home"
mkdir -p "$work/daily/web1" "$work/packages/web1" "$home"
fail() { echo "失敗: $*" >&2; exit 1; }

# hell-audit は決まったフォルダの curl しか使わず、環境変数も引き継がないので、ファイルごと差し替える
cat >"$work/curl" <<EOF
#!/usr/bin/env python3
import json, os, re, sys
work = "$work"
EOF
cat >>"$work/curl" <<'EOF'
args = sys.argv[1:]
def after(flag):
    return args[args.index(flag) + 1] if flag in args else None
pairs = [(args[-1], None)]
if after("--config"):
    text = open(after("--config")).read()
    urls, outs = re.findall(r'url = "(.*)"', text), re.findall(r'output = "(.*)"', text)
    pairs = [(u, outs[i] if outs else None) for i, u in enumerate(urls)]
data = open(after("--data-binary")[1:]).read() if after("--data-binary") else ""
# {CVE: 直る版}
cves = json.load(open(work + "/cves.json"))
def answer(url):
    if url == "https://hooks.test/x":
        if os.path.exists(work + "/hook-down"):
            sys.exit(22)
        with open(work + "/sent", "a") as f:
            f.write(json.loads(data)["text"].replace("\n", " ") + "\n")
        return {}
    if url.endswith("/v1/querybatch"):
        hits = [{"id": "UBUNTU-" + c, "modified": "1"} for c in cves]
        return {"results": [{"vulns": hits} if q["package"]["name"] == "nginx" else {} for q in json.loads(data)["queries"]]}
    if "/v1/vulns/" in url:
        cve = url.rsplit("/UBUNTU-", 1)[1]
        return {"id": "UBUNTU-" + cve, "upstream": [cve], "severity": [{"type": "Ubuntu", "score": "high"}],
                "affected": [{"package": {"ecosystem": "Ubuntu:26.04:LTS", "name": "nginx"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": cves[cve]}]}]}]}
    if "cisa.gov" in url:
        return {"vulnerabilities": [{"cveID": "CVE-2000-0001"}]}
    if "first.org" in url:
        return {"data": []}
    sys.exit(22)
for url, out in pairs:
    body = json.dumps(answer(url))
    open(out, "w").write(body) if out else print(body)
EOF
chmod +x "$work/curl"
for curl in /usr/sbin/curl /usr/bin/curl /sbin/curl /bin/curl; do
  # hell-audit が使うのは、最初に見つかったもの
  [[ -f "$curl" ]] || continue
  mount --bind "$work/curl" "$curl"
  break
done

cat >"$work/hell-mon" <<EOF
#!/usr/bin/env bash
# receive export [--packages] <フォルダ>
[[ "\$1 \$2" == "receive export" ]] || exit 9
from="$work/daily"
[[ "\$3" != --packages ]] || { from="$work/packages"; shift; }
cp -R "\$from" "\$3"
[[ ! -e "$work/mon-down" ]] || { echo "断った報告がある" >&2; exit 1; }
EOF
chmod +x "$work/hell-mon"

report() { # <ファイル> <何分前> <nginx の版> [partial]
  python3 - "$@" <<'EOF'
import datetime, json, sys
path, ago, version, *partial = sys.argv[1:]
at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=int(ago))
ok = lambda data: {"version": 2, "duration_ms": 1, "status": "ok", "facts": {"data": data}}
packages = {"kernel_release": "7.0.0-1-generic", "packages": [{"source": "nginx", "version": version, "official": True}]}
report = {"schema": 1, "agent_version": "0", "hostname": "x", "generated_at": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
          "os": {"id": "ubuntu", "version_id": "26.04", "pretty_name": "Ubuntu", "family": "debian"},
          "modules": {"packages": ok(packages)}}
if partial:
    report["partial"] = True
else:
    report["modules"]["host"] = {"version": 1, "duration_ms": 1, "status": "failed", "reason": "試験"}
json.dump(report, open(path, "w"))
EOF
}
touch "$work/sent"
printf 'https://hooks.test/x\n' >"$work/hook"
chmod 600 "$work/hook"
printf '[[destination]]\nkind = "webhook"\nurl_file = "hook"\n' >"$work/notify.toml"
sed 's/slack-webhook/hook/; s/"slack"/"webhook"/' "$root/examples/notify-cve.toml" >"$work/notify-cve.toml"
printf '[modules.cve]\nwatch_max_age_hours = 6\n' >"$work/policy.toml"
# 前の版のための設定。この版でも、そのまま動く
cat >"$work/old.sh" <<EOF
HELL_AUDIT=$audit
HELL_AUDIT_HOME=$home
HELL_AUDIT_POLICY=
HELL_MON=$work/hell-mon
HELL_AUDIT_NOTIFY=$work/notify.toml
EOF
{
  cat "$work/old.sh"
  echo "HELL_AUDIT_POLICY=$work/policy.toml"
  echo "HELL_AUDIT_NOTIFY_CVE=$work/notify-cve.toml"
} >"$work/watch.sh"
{ cat "$work/watch.sh"; echo "HELL_AUDIT_PACKAGES=yes"; } >"$work/packages.sh"
daily() { "$root/tools/daily-audit.sh" "$work/$1.sh" >"$work/log" 2>&1; }
watch() { "$root/tools/cve-watch.sh" "$work/$1.sh" >"$work/log" 2>&1; }
watched() { watch "$1" || { cat "$work/log" >&2; fail "短い間隔の照合"; }; }
sent() { wc -l <"$work/sent"; }
last() { tail -n 1 "$work/sent"; }
# 毎日の流れのもの。中身と時刻
daily_files() { (cd "$home" && find reports out notify last-run.json -type f -printf '%p %T@ ' -exec sha256sum {} \; | sort); }
day="$(date -u +%Y-%m-%d)"
summary() { python3 -c "import json,sys; h=json.load(open('$home/out/$day/summary.json'))['hosts'][0]; print($1)"; }
codes='" ".join(sorted(f["module"] + "/" + f["code"] for f in h["findings"] if f["severity"] != "info"))'

echo "== 前の版の設定のまま、毎日の流れが動く"
echo '{"CVE-2026-1001": "1.2"}' >"$work/cves.json"
report "$work/daily/web1/old.json" 1500 1.0
report "$work/daily/web1/new.json" 60 1.0
daily old || { cat "$work/log"; fail "毎日の流れ"; }
[[ "$(sent)" == 1 && ! -e "$home/packages" ]] || fail "毎日の通知"
before="$(daily_files)"
findings="$(summary "$codes")"
[[ "$findings" == *cve/cve_update_pending* && "$findings" != *cve_watch_stale* ]] || fail "$findings"

echo "== 短い間隔の照合は、毎日の流れのものに触れない"
watched watch
[[ "$(sent)" == 2 && "$(last)" == *"知らせる範囲は cve の critical だけ"*"CVE-2026-1001"* ]] || fail "$(last)"
[[ "$(last)" != *module_failed* ]] || fail "CVE でない所見を知らせた"
grep -q finished_at "$home/cve-last-run.json"
watched watch
[[ "$(sent)" == 2 ]] || fail "同じことをもう一度知らせた"
echo '{"CVE-2026-1001": "1.2", "CVE-2026-1002": "1.3"}' >"$work/cves.json"
watched watch
[[ "$(sent)" == 3 && "$(last)" == *"新しい CVE CVE-2026-1002。"* ]] || fail "$(last)"
[[ "$(daily_files)" == "$before" ]] || fail "毎日の流れのファイルが変わった"
[[ -z "$(ls -A "$home/cve-watch")" ]] || fail "作業のフォルダが残った"

echo "== パッケージだけの報告で、直したことが分かる"
report "$work/packages/web1/p.json" 1 1.3 partial
watched packages
[[ "$(sent)" == 4 && "$(last)" == *"問題はなくなりました"* ]] || fail "$(last)"
[[ "$(daily_files)" == "$before" ]] || fail "毎日の流れのファイルが変わった"
# 毎日の流れも新しい一覧で照らすので、直した問題は戻らない。ほかの所見は変わらない
daily packages || { cat "$work/log"; fail "毎日の流れ"; }
[[ "$(summary "$codes")" == "${findings/ cve\/cve_update_pending/}" || "$(summary "$codes")" == "${findings/cve\/cve_update_pending /}" ]] ||
  fail "$findings → $(summary "$codes")"
[[ "$(summary 'len([f for f in h["findings"] if f["change"] == "new"])')" == 0 ]] || fail "新しい所見に見えた"
[[ -z "$(ls -A "$home/reports.old" "$home/packages.new" 2>/dev/null)" ]] || fail "途中のフォルダが残った"

echo "== 同時に動いても、どちらも終わる"
"$root/tools/daily-audit.sh" "$work/packages.sh" >"$work/log1" 2>&1 & a=$!
"$root/tools/cve-watch.sh" "$work/packages.sh" >"$work/log2" 2>&1 & b=$!
wait "$a" || { cat "$work/log1"; fail "毎日の流れ"; }
wait "$b" || { cat "$work/log2"; fail "短い間隔の照合"; }

echo "== 失敗は 1 度だけ知らせ、終わった時刻を書かない"
rm "$home/cve-last-run.json"
count="$(sent)"
touch "$work/mon-down"
for _ in 1 2; do if watch packages; then fail "失敗したのに 0 で終わった"; fi; done
[[ "$(sent)" == $((count + 1)) && "$(last)" == *"毎日の報告の書き出し"*"が失敗した"* && ! -e "$home/cve-last-run.json" ]] || fail "$(last)"
grep -q "断った報告がある" "$work/log"
rm "$work/mon-down"
# 送れなかったものは、次の回に送る
echo '{"CVE-2026-1003": "1.9"}' >"$work/cves.json"
touch "$work/hook-down"
if watch packages; then fail "送れないのに 0 で終わった"; fi
rm "$work/hook-down"
watched packages
[[ "$(last)" == *CVE-2026-1003* ]] || fail "$(last)"

echo "== 報告が 1 つも無ければ、問題なしにしない"
mv "$work/daily" "$work/kept" && mkdir -p "$work/daily/web1"
if watch packages; then fail "照らしていないのに 0 で終わった"; fi
[[ "$(last)" == *"照らせた報告が 1 つも無い"* ]] || fail "$(last)"
rm -r "$work/daily" && mv "$work/kept" "$work/daily"

echo "== hell-mon を使わず、置いてある報告を読む"
{ cat "$work/packages.sh"; echo "HELL_MON="; } >"$work/files.sh"
rm -rf "$home/packages" && cp -R "$work/packages" "$home/packages"
before="$(daily_files)"
watched files
[[ "$(daily_files)" == "$before" ]] || fail "置いてある報告が変わった"
echo "済"
