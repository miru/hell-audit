#!/usr/bin/env bash
# 手元の Lima の VM に今のコードを送り、その中でコマンドを動かす (GitHub Actions を使わずに確かめるため)。
# まだコミットしていない変更も送る。git に足していない新しいファイルは送らない。
#   tools/in-vm.sh <VM の名前> <VM の中の hell-audit のフォルダで動かすコマンド>
# 例: tools/in-vm.sh hell-audit 'cargo build --release --locked --target aarch64-unknown-linux-musl'
set -euo pipefail
vm="$1"
cd "$(dirname "$0")/.."
in_vm() {
  ssh -F "$HOME/.lima/$vm/ssh.config" -o ControlMaster=no -o ControlPath=none "lima-$vm" "$@"
}
changed="$(git stash create)"
git archive --format=tar "${changed:-HEAD}" | in_vm '
  mkdir -p hell-audit && cd hell-audit &&
  find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} + && tar x'
in_vm "cd hell-audit && $2"
