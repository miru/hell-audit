# はじめての監査

[English](getting-started_en.md)

1 台のサーバーで事実を集め、手元の監査サーバーで判定し、脆弱性を照らし、レポートにするまでを手で行う。毎日自動で動かす形は[配布の手引き](deploy_ja.md)にある。

## 流れ

```mermaid
flowchart TB
  subgraph S["監査されるサーバー"]
    direction LR
    A["sudo hell-audit-agent collect"] --> R[("report.json")]
  end
  subgraph M["監査サーバー"]
    direction LR
    D["reports/web1/<時刻>.json"] --> E["hell-audit evaluate<br>所見を画面に"]
    D --> C["hell-audit cve<br>CVE の所見と控え"]
    D --> P["hell-audit report<br>report.md"]
  end
  S -- "scp などで移す" --> M
```

| コマンド | 動く所 | 読むもの | 書くもの |
| --- | --- | --- | --- |
| `hell-audit-agent collect` | 監査されるサーバー (root) | OS のコマンドとファイル | 報告 (JSON) |
| `hell-audit evaluate` | 監査サーバー | 報告、前の報告、方針 | 所見 (標準出力) |
| `hell-audit cve` | 監査サーバー | 報告、控え | 所見 (標準出力)、控え |
| `hell-audit report` | 監査サーバー | 報告のフォルダ、控え、方針 | Markdown (標準出力) |

## 1. ビルドする

Rust 1.88 以上が要る。

```bash
cargo build --release --locked
```

`target/release/` に `hell-audit` と `hell-audit-agent` ができる。`hell-audit-agent` は Linux 用。監査されるサーバーに置くものは、Linux で静的にリンクしてビルドすると、サーバーに Rust もライブラリも要らない。

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

ARM のサーバーなら `aarch64-unknown-linux-musl` にする。Ansible で配るなら、ここは手で行わなくてよい。playbook がサーバーの CPU に合わせてビルドする ([配布の手引き](deploy_ja.md#1-入れる))。

## 2. サーバーを準備する

agent は OS と、入っている道具の出力を読む。入っていない道具のモジュールは `skipped` になるだけで、止まらない。

RHEL 系 (RHEL、Rocky Linux、AlmaLinux、CentOS Stream) では、lynis や nginx の ModSecurity (`nginx-mod-modsecurity`) が OS の標準のリポジトリに無く、EPEL にある。EPEL を有効にしてから入れる。

```bash
# Rocky Linux、AlmaLinux
sudo dnf config-manager --set-enabled crb
sudo dnf install epel-release
```

EPEL の説明は、EPEL のパッケージが使うことのある CRB (CodeReady Builder) も有効にするよう勧めている。lynis と `nginx-mod-modsecurity` は、試験の VM (Rocky Linux 9.9) では CRB を有効にしなくても入った。

RHEL 本体では、サブスクリプションで CodeReady Builder を有効にしてから、EPEL の `epel-release` を入れる。手順は [EPEL の説明](https://docs.fedoraproject.org/en-US/epel/getting-started/)にある。EPEL は Fedora のプロジェクトが作る、OS とは別のリポジトリなので、使ってよいかはサーバーごとに決める。

## 3. 事実を集める

監査されるサーバーで、root で動かす。書く先のフォルダは先に作る。root の持ち物で、ほかの人が書けないものに限る。

```bash
sudo install -d -m 0700 /var/lib/hell-audit
sudo /usr/local/bin/hell-audit-agent collect --output /var/lib/hell-audit/report.json
```

時間の大半は `lynis` と `integrity` (全部のパッケージのファイルを読む) で、試験の VM (Ubuntu 26.04) では全部で 1 分ほどだった。`integrity` はパッケージのファイルの量に比例し、約 10 GB の環境では 8 分かかった。1 つのモジュールだけを試すときは `--module host` のように書く (何度でも書ける)。`host` だけなら root でなくてよい。

モジュールの一覧は次で見られる。

```bash
hell-audit-agent modules
```

## 4. 判定する

報告を監査サーバーに移す。置き場所は `reports/<ホストの名前>/<時刻>.json` にしておくと、後で `hell-audit report` がそのまま読める。

```bash
mkdir -p reports/web1
scp web1:/var/lib/hell-audit/report.json "reports/web1/$(date -u +%Y%m%dT%H%M%SZ).json"
```

`scp` で読めない場合 (報告は root だけが読める) は、[配布の手引き](deploy_ja.md#ssh-で取りに行く)の、大きさに上限を付けた取り方を使う。

判定する。`--host` には、監査する側で決めた名前を書く。報告の中のホスト名は使わない。

```bash
hell-audit evaluate --host web1 reports/web1/20261216T050000Z.json
```

1 行に 1 つの所見が、重い順に出る。

```text
critical web1 firewall/firewall_inactive ufw が動いていない
warning  web1 auditd/audit_cmdline カーネルを audit=1 で起動していない (auditd が動くまでの出来事が残らない)
warning  web1 certs/cert_expiring 証明書 example.test の期限まで 9 日
warning  web1 correlate/sudo_without_audit admin の sudo が journal に 56 回あるのに、監査の記録に root のコマンドが無い
info     web1 agent/module_skipped tailscale は使っていない: tailscale が入っていない
info     web1 nginx/nginx_shows_version nginx の版を見せるサイト (server_tokens): _
```

(試験の VM での出力の一部)

左から、重大度、ホスト、モジュール/code、説明。code の意味は[仕様書](../SPEC_ja.md)で引ける。`--format json` にすると、id や subject も付いた JSON になる。

| 終了コード | 意味 |
| --- | --- |
| 0 | warning 以上の所見が無い |
| 1 | warning 以上の所見がある |
| 2 | 判定できなかった (報告が読めない、方針が壊れている など) |

前の報告を `--history` で渡すと、増えた警告や、数値の悪化も見る。しきい値を変えるときは `--policy` で方針のファイルを渡す ([サンプル](../../examples/policy.toml)、[方針の書き方](policy_ja.md))。

```bash
hell-audit evaluate --host web1 --policy policy.toml \
  --history reports/web1/20261215T050000Z.json \
  reports/web1/20261216T050000Z.json
```

## 5. 脆弱性を照らす

入っているパッケージとクレートの版を、OSV.dev、CISA KEV、FIRST EPSS と照らす。`curl` 7.66 以上が要る。

```bash
hell-audit cve --host web1 --cache ~/.local/state/hell-audit/cve reports/web1/20261216T050000Z.json
```

- `--cache` には取った一覧と前の結果を置く。毎回同じフォルダを使う
- 初めての照合は、カーネルの記録が多い Ubuntu で 5 分ほどかかる
- 外に送るのは、OSV.dev にパッケージの名前と版、FIRST に CVE の番号、GitHub に方針の `ghsa` に書いたリポジトリの名前だけ。どのサーバーのものかは送らない
- OSV.dev に無い、作者が GitHub で出しただけの勧告とも照らせる。部品ごとに[方針](policy_ja.md#作者が-github-で出した勧告と照らす)に書く
- CentOS Stream は OSV.dev に一覧が無いので照らせない。照らせなかったことは所見に出る

## 6. レポートにする

何台分かを、1 つの Markdown にまとめる。

```bash
hell-audit report reports --cve-cache ~/.local/state/hell-audit/cve > report.md
```

ホストごとに、いちばん新しい報告の所見、前の報告から増えた問題と直った問題、数値の推移、何台かに共通する問題が並ぶ。問題の重いホストが先に出る。

## 次に読むもの

- 毎日自動で集めて送る: [配布の手引き](deploy_ja.md)
- 所見が出たらどうするか: [日々の運用](operations_ja.md)
- しきい値やホストごとの設定: [方針の書き方](policy_ja.md)
- 各モジュールが何を見るか: [モジュールの一覧](../modules_ja.md)
