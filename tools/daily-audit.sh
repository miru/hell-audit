#!/usr/bin/env bash
# 監査サーバーの毎日の流れ。AI を使わずに、書き出し、CVE の照合、レポート、通知までを行う。
# AI (Claude の定期タスク) が止まっていても、これだけで監査と通知が動く。
#
#   tools/daily-audit.sh <設定のファイル>
#
# 設定のファイルは、次の変数を書いたシェルの断片 (例は docs/guide/ai_ja.md)。
#   HELL_AUDIT            hell-audit の実行ファイル
#   HELL_AUDIT_HOME       作業のフォルダ。reports/、cve/、notify/、out/<日付>/、last-run.json を置く
#   HELL_AUDIT_POLICY     判定の方針 (空なら使わない)
#   HELL_MON              hell-mon の実行ファイル。空なら書き出さず、reports/ をそのまま使う
#   HELL_AUDIT_PACKAGES   yes なら、パッケージだけの報告も CVE の照合に使う (tools/cve-watch.sh と同じ設定にする)。
#                         packages/<ホスト>/ に置く。書かなければ使わない
#   HELL_AUDIT_NOTIFY     通知の設定 (notify.toml。送り先と送る条件)。空なら知らせない
#
# 終了コード: 0 は全部の段階が動いた (問題の有無は通知とレポートで分かる)。1 はどこかの段階が失敗した。
set -uo pipefail
umask 077

config="${1-}"
[[ -n "$config" && -f "$config" ]] || { echo "使い方: $0 <設定のファイル>" >&2; exit 2; }
# shellcheck source=/dev/null
. "$config"
: "${HELL_AUDIT:?}" "${HELL_AUDIT_HOME:?}"
policy=()
[[ -n "${HELL_AUDIT_POLICY-}" ]] && policy=(--policy "$HELL_AUDIT_POLICY")
day="$(date -u +%Y-%m-%d)"
home="$HELL_AUDIT_HOME"
out="$home/out/$day"
mkdir -p "$home/reports" "$home/cve" "$home/notify" "$out" || exit 1

failed=()

# 1. 受け口に届いた報告を書き出す。断った報告があっても、書き出した分で続ける
if [[ -n "${HELL_MON-}" ]]; then
  fresh="$home/reports.new"
  rm -rf "$fresh"
  if "$HELL_MON" receive export "$fresh" 2>"$out/export.log"; then
    :
  else
    failed+=("書き出し (export.log)")
  fi
  if [[ -d "$fresh" ]]; then
    rm -rf "$home/reports.old"
    mv "$home/reports" "$home/reports.old" && mv "$fresh" "$home/reports" && rm -rf "$home/reports.old"
  fi
  if [[ -n "${HELL_AUDIT_PACKAGES-}" ]]; then
    fresh="$home/packages.new"
    rm -rf "$fresh"
    "$HELL_MON" receive export --packages "$fresh" 2>"$out/export-packages.log" ||
      failed+=("パッケージだけの報告の書き出し (export-packages.log)")
    # 書き出せなければ、前の回の一覧も使わず、毎日の報告の一覧で照らす
    rm -rf "$home/packages"
    [[ -d "$fresh" ]] && mv "$fresh" "$home/packages"
  fi
fi

# 2. ホストごとに、いちばん新しい報告 (レポートが判定するのと同じ、generated_at の順) の CVE を照らす。
#    終了コード 1 は「問題あり」で、失敗ではない
for dir in "$home"/reports/*/; do
  [[ -d "$dir" ]] || continue
  host="$(basename "$dir")"
  [[ -n "$(find "$dir" -maxdepth 1 -name '*.json' -type f | head -n 1)" ]] || continue
  # 短い間隔の流れより古い一覧で照らすと、直したはずの問題が毎朝戻って見える
  newer=()
  [[ -n "${HELL_AUDIT_PACKAGES-}" && -d "$home/packages/$host" ]] && newer=(--packages "$home/packages/$host")
  "$HELL_AUDIT" cve --host "$host" --cache "$home/cve" ${policy[@]+"${policy[@]}"} \
    ${newer[@]+"${newer[@]}"} "$dir" >"$out/cve-$host.txt" 2>&1
  (($? <= 1)) || failed+=("CVE の照合 ($host)")
done

# 同じ日の 2 回目で、レポートが失敗したのに前の回の要約で通知しないように、先に消す
rm -f "$out/summary.json" "$out/report.md" "$out/dashboard.svg" || failed+=("前の回の出力を消す")

# 3. レポート。AI の見立ては入れない (AI の定期タスクが、後で見立てを入れたものを別に作る)
"$HELL_AUDIT" report "$home/reports" --cve-cache "$home/cve" ${policy[@]+"${policy[@]}"} \
  --json "$out/summary.json" --svg "$out/dashboard.svg" >"$out/report.md.tmp" 2>"$out/report.log"
code=$?
if ((code <= 1)); then
  mv "$out/report.md.tmp" "$out/report.md"
else
  failed+=("レポート (report.log)")
fi

# 4. 120 日より古い報告、毎日の出力、使わなくなった CVE の控えを消す。どれも新しいほうは残る
"$HELL_AUDIT" prune --reports "$home/reports" --out "$home/out" --cve-cache "$home/cve" \
  >"$out/prune.log" 2>&1 || failed+=("古いファイルの片付け (prune.log)")

# 5. 通知
if [[ -n "${HELL_AUDIT_NOTIFY-}" ]]; then
  notify=("$HELL_AUDIT" notify --config "$HELL_AUDIT_NOTIFY")
  if [[ -f "$out/report.md" ]]; then
    "${notify[@]}" --summary "$out/summary.json" --state "$home/notify" || failed+=("通知")
  fi
  if ((${#failed[@]})); then
    # IFS に複数バイトの文字を入れると、bash 3.2 は 1 バイト目だけで区切る
    message=""
    for step in "${failed[@]}"; do message="${message:+$message、}$step"; done
    # 作業のフォルダの絶対パスは通知の先に出さない
    message="$message が失敗した (out/$day)"
    "${notify[@]}" --failure "$message" || true
  fi
fi

if ((${#failed[@]})); then
  printf '失敗: %s\n' "${failed[@]}" >&2
  exit 1
fi
# 6. 終わった時刻を残す。hell-mon がこれを読み、古くなったら毎日の流れが止まったと知らせる。
#    どこかの段階が失敗した日は書かない
printf '{"finished_at":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$home/last-run.json.tmp" &&
  mv "$home/last-run.json.tmp" "$home/last-run.json" || exit 1
echo "済: $out"
