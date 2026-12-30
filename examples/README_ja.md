# 設定ファイルのサンプル

[English](README.md)

自分で用意する設定ファイルの、コメント付きのサンプル。写してから、自分の環境の値に書き換える。書ける項目と既定値もここで分かる。

| サンプル | 置く所 | 使うもの | 要るか | 説明 |
| --- | --- | --- | --- | --- |
| [inventories/example-basic/](../ansible/inventories/example-basic) の [hosts.yml](../ansible/inventories/example-basic/hosts.yml) | 配布元の `ansible/inventories/<名前>/` | Ansible | 必須 | 監査するサーバーの一覧 |
| 同じフォルダの [group_vars/audited.yml](../ansible/inventories/example-basic/group_vars/audited.yml) | 同じ | Ansible | 任意 | 全部のサーバーの設定 (`hellaudit_modules` など) |
| 同じフォルダの [host_vars/web1.yml](../ansible/inventories/example-basic/host_vars/web1.yml) | 同じ。ファイルの名前はサーバーの名前 | Ansible | 任意 | サーバーごとの設定 (`hellaudit_host_modules`、トークン、防御) |
| [policy.toml](policy.toml) | 監査サーバー。例: `~/hell-audit/policy.toml` | `hell-audit` の `--policy` | 任意 | 判定のしきい値と前提 |
| [daily.sh](daily.sh) | 監査サーバーの `~/.config/hell-audit/daily.sh` | `tools/daily-audit.sh`、`tools/cve-watch.sh` | 毎日動かすなら必須 | 毎日の流れと、短い間隔の CVE の照合のパスの設定 |
| [notify.toml](notify.toml) | 監査サーバーの `~/.config/hell-audit/notify.toml` | `hell-audit notify` | 通知するなら必須 | 通知の送り先 |
| [notify-cve.toml](notify-cve.toml) | 監査サーバーの `~/.config/hell-audit/notify-cve.toml` | `tools/cve-watch.sh` | 任意 | 短い間隔の CVE の照合の、通知の送り先と範囲 |
| [launchd/](launchd/) の `daily` と `cve` | `~/Library/LaunchAgents/` | macOS の監査サーバー | 毎日動かすなら `daily` | 毎日の流れと、短い間隔の CVE の照合 (任意) を動かす時刻 |
| [systemd/](systemd/) の `daily` と `cve` の `.service` と `.timer` | `~/.config/systemd/user/` | Linux の監査サーバー | 毎日動かすなら `daily` | 同じ |
| [agent.toml](agent.toml) | 監査されるサーバーの `/etc/hell-audit/agent.toml` | `hell-audit-agent` | Ansible なら不要 (role が作る) | 使うモジュール |

レポートの見本と、AI の見立てを入れたレポートを自分の環境で作るためのテンプレートは [ai-report/](ai-report/README_ja.md) にある。

## 書き方

```toml
# 説明 ("#" と空白 1 つで始まる)
#disk_warning_pct = 80
```

- `#` のすぐ後ろか、空白 2 つ以上の後ろに文字がある行が設定で、`#` を消すと効く
- 「既定」と書いた項目は、外しても今と同じ動きになる。変えたいものだけを外す
- 「例」と書いた項目は、自分の環境の値に書き換えてから使う
- `policy.toml`、`agent.toml`、inventory は、写しただけでは何も変わらない

トークン、パスワード、Webhook の URL は、どのファイルにも平文で書かない。inventory では `ansible-vault` で暗号化し、Webhook の URL は自分だけが読める別のファイルに置く。自分の値を書いたファイルは git に入れない (`ansible/inventories/` の `example-` で始まらないフォルダと、リポジトリの一番上の `policy.toml` は、はじめから入らない)。
