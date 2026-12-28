#!/usr/bin/env bash
# hell-audit 自身の監査。CI でも、リリースの前にも、同じものを動かす。
#
#   tools/self-audit.sh                  機械でできる確かめ
#   tools/self-audit.sh --release v1.2.3 それに加えて、リリースしてよい状態かを確かめる
#
# 1 つでも失敗すれば終了コード 1。道具が無いときも「問題なし」にはせず失敗にする。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

release=""
case "${1-}" in
  "") ;;
  --release)
    release="${2-}"
    [[ "$release" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "版は v1.2.3 の形で書く" >&2; exit 2; }
    ;;
  *) echo "使い方: $0 [--release vX.Y.Z]" >&2; exit 2 ;;
esac

failed=0
check() {
  local name="$1"; shift
  echo "== $name"
  if "$@"; then echo "   OK"; else echo "   失敗: $name" >&2; failed=1; fi
}

# 追跡しているファイルと、まだ add していないファイル (無視するものは除く)
files() { git ls-files -z --cached --others --exclude-standard; }

dependencies() {
  command -v cargo-deny >/dev/null || { echo "cargo-deny が無い (cargo install cargo-deny --locked)" >&2; return 1; }
  cargo deny --locked check
}

# タグは後から別のコミットに付け替えられるので、action はコミットで固定する
actions_pinned() {
  ! grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' .github/workflows/*.yml | grep -vE '@[0-9a-f]{40}([[:space:]]|$)'
}

no_secrets() {
  local pattern='BEGIN [A-Z ]*PRIVATE KEY|gh[pousr]_[A-Za-z0-9]{30}|github_pat_[A-Za-z0-9_]{30}|AKIA[0-9A-Z]{16}|xox[abprs]-[0-9A-Za-z-]{10}|sk-ant-[A-Za-z0-9_-]{20}'
  local found
  found="$(files | xargs -0 grep -nIE -- "$pattern")"
  [[ -z "$found" ]] || { echo "$found" | cut -d: -f1,2 >&2; return 1; }
}

# 外部コマンドは core の runner だけが動かす
one_runner() {
  ! grep -rnE 'process::Command|Command::new' crates/*/src contrib/*/src | grep -v '^crates/core/src/runner.rs:'
}

# 外部モジュールの決まり (contrib/clippy.toml) を、モジュールの側で外していない。ビルドのときに動くコードも無い
contrib_guarded() {
  local found
  found="$(grep -rnE 'clippy::disallowed|clippy::(all|style)\b|allow\(warnings' contrib/*/src contrib/*/Cargo.toml)"
  [[ -z "$found" ]] || { echo "$found" >&2; return 1; }
  found="$(find contrib -mindepth 2 \( -name build.rs -o -name clippy.toml -o -name .clippy.toml \))"
  [[ -z "$found" ]] || { echo "$found" >&2; return 1; }
  ! grep -nE '(^|[{,[:space:]])(build|proc-macro|path|git)[[:space:]]*=' contrib/*/Cargo.toml
}

no_unsafe() {
  local manifest
  grep -q '^unsafe_code = "forbid"' Cargo.toml || return 1
  for manifest in crates/*/Cargo.toml contrib/*/Cargo.toml; do
    grep -A1 '^\[lints\]' "$manifest" | grep -q '^workspace = true' || { echo "$manifest: lints を引き継いでいない" >&2; return 1; }
  done
}

# sysinit.target の後に始まる unit を network-pre.target の前に置くと、cloud-init のあるサーバーが起動し終えない
boot_order() {
  local file
  while IFS= read -r file; do
    grep -qx 'DefaultDependencies=no' "$file" || { echo "$file: Before=network-pre.target には DefaultDependencies=no が要る" >&2; return 1; }
  done < <(grep -rlE '^Before=(.* )?network-pre\.target' ansible/roles)
}

version_matches() {
  grep -qx "version = \"${release#v}\"" Cargo.toml
}

clean_tree() {
  [[ -z "$(git status --porcelain)" ]]
}

# 人か AI が読んだ結果の記録。見たコミットのあとにコードが変わっていれば、見直しが要る
review_recorded() {
  local record="docs/audits/$release.md" commit
  [[ -f "$record" ]] || { echo "$record が無い (docs/audits/TEMPLATE.md から作る)" >&2; return 1; }
  if grep -n '\[ \]' "$record"; then echo "$record に終わっていない項目がある" >&2; return 1; fi
  grep -qx -- '- 判定: 合格' "$record" || { echo "$record の判定が合格でない" >&2; return 1; }
  commit="$(sed -nE 's/^- 対象のコミット: ([0-9a-f]{40})$/\1/p' "$record")"
  [[ -n "$commit" ]] || { echo "$record に対象のコミットが無い" >&2; return 1; }
  git merge-base --is-ancestor "$commit" HEAD || { echo "$commit は今の履歴に無い" >&2; return 1; }
  git diff --quiet "$commit" HEAD -- . ':!docs' ':!changelog.md' || { echo "見直したあとにコードが変わっている" >&2; return 1; }
}

check "書式" cargo fmt --all --check
check "lint" cargo clippy --workspace --all-targets --locked -- -D warnings
check "試験" cargo test --workspace --locked --quiet
check "webscan と portscan の遮断の数え方" /usr/bin/python3 -I tools/test-ban.py
check "依存の脆弱性、ライセンス、出どころ" dependencies
check "unsafe を使っていない" no_unsafe
check "外部コマンドの実行が 1 か所だけ" one_runner
check "外部モジュールが決まりを外していない" contrib_guarded
check "遮断の unit が、起動の順序を止めない" boot_order
check "GitHub Actions をコミットで固定している" actions_pinned
check "秘密らしい文字列が無い" no_secrets
if [[ -n "$release" ]]; then
  check "版が合っている" version_matches
  check "コミットしていない変更が無い" clean_tree
  check "セキュリティの見直しの記録がある" review_recorded
fi

if ((failed)); then echo "自己監査: 失敗" >&2; exit 1; fi
echo "自己監査: 合格"
