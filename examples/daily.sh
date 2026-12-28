# shellcheck shell=bash disable=SC2034
# 毎日の流れ (tools/daily-audit.sh) の設定のサンプル。監査サーバーに置く。
#   install -m 600 examples/daily.sh ~/.config/hell-audit/daily.sh
#   tools/daily-audit.sh ~/.config/hell-audit/daily.sh
# 説明: docs/guide/ai_ja.md の「毎日の流れを置く」。

# hell-audit の実行ファイル (必須)。Ansible が配布元で作ったものなら <リポジトリ>/target/release/hell-audit
HELL_AUDIT=/usr/local/bin/hell-audit

# 作業のフォルダ (必須)。reports/、cve/、notify/、out/<日付>/、last-run.json を作る
HELL_AUDIT_HOME=$HOME/hell-audit

# 判定の方針 (examples/policy.toml)。空なら既定値で判定する
HELL_AUDIT_POLICY=$HOME/hell-audit/policy.toml

# hell-mon の実行ファイル。受け口に届いた報告を書き出す。
# SSH で取りに行く運用なら空にし、報告を reports/<サーバー>/ に自分で置く
HELL_MON=/usr/local/bin/hell-mon

# 通知の設定 (examples/notify.toml)。空なら知らせない
HELL_AUDIT_NOTIFY=$HOME/.config/hell-audit/notify.toml
