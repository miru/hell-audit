#!/usr/bin/env bash
# ディストリビューションのコンテナで agent を動かし、報告の中身を確かめる。
#   tools/test-in-container.sh <イメージ> <ビルドした実行ファイルのフォルダ>
set -euo pipefail
image="$1"
bin="$(cd "$2" && pwd)"

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
report="$out/report.json"

docker run --rm -v "$bin/hell-audit-agent:/usr/local/bin/hell-audit-agent:ro" "$image" sh -ec '
  # 手元の一覧を新しくするのは、ふだんは OS のタイマーの仕事
  if command -v apt-get >/dev/null; then apt-get update; else dnf -y install dnf-utils; dnf makecache; fi >&2
  hell-audit-agent collect --module host --module updates --module packages --module access --module integrity
' >"$report"

jq -e '
  .os.family != "other"
  and (.modules | keys == ["access", "host", "integrity", "packages", "updates"])
  and (.modules.packages.facts.data.packages | length > 50 and all(.official))
  and ([.modules[] | .status == "ok" and (.errors // [] | length) == 0] | all)
' "$report" >/dev/null || { jq . "$report"; echo "$image: 報告が正しくない" >&2; exit 1; }
echo "報告の大きさ (バイト): $(wc -c <"$report")"
jq -c '{os: .os.pretty_name, packages: (.modules.updates.facts.data.packages | length), metrics: .modules.updates.facts.metrics, integrity: .modules.integrity.facts.data}' "$report"

# 判定まで通るか。所見があれば 1 なので、判定できないとき (2) だけを失敗にする
code=0
"$bin/hell-audit" evaluate --host container "$report" || code=$?
((code < 2))

# 本物の OSV.dev、KEV、EPSS と照らす。送るのは、イメージに入っているパッケージの名前と版だけ
code=0
"$bin/hell-audit" cve --host container --cache "$out/cache" "$report" | tee "$out/cve" || code=$?
((code < 2))
! grep -E 'cve_(incomplete|source_failed|unsupported_os)' "$out/cve"
