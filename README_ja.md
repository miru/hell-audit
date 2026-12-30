# hell-audit

複数の Linux サーバーを監査するツール群。OS の標準の機能を見る**コアモジュール**に、nginx や Docker などを見る**標準添付モジュール**を重ね、同じ形で集めて 1 か所で判定する。標準添付モジュールは設定で ON/OFF でき、第三者が作ったモジュールも組み込める。脆弱性が残っていないか、ソフトウェアが新しいか、どんな攻撃を受けて自動で遮断したかを、何台分もまとめて見られる。

[English](README.md) ・ [文書の地図](docs/README_ja.md) ・ [仕様書](docs/SPEC_ja.md) ・ [変更の記録](changelog.md)

## しくみ

サーバーは事実を集めるだけで、良し悪しは監査サーバーで決める。サーバーの設定は変えない。

```mermaid
flowchart LR
  subgraph S["監査されるサーバー"]
    direction TB
    T["タイマー<br>1 日 1 回"] --> A["hell-audit-agent<br>root、読むだけ"] --> R[("報告 JSON")]
  end
  subgraph M["監査サーバー"]
    direction TB
    HM["hell-mon receive"] --> HA["hell-audit<br>判定、CVE の照合"] --> MD["Markdown の<br>レポート"]
  end
  S -- "HTTPS で送る<br>か SSH で取る" --> M
  M -- "名前と版だけ" --> X["OSV.dev<br>CISA KEV<br>FIRST EPSS"]
```

監査されるサーバーには、Ansible の role で agent とタイマーを入れる。報告は root でない専用のユーザーが [hell-mon](https://github.com/miru/hell-mon) に送るか、監査サーバーから SSH で取りに行く。外に出るのは、パッケージの名前と版、CVE の番号だけ。

## 今できること

- `hell-audit-agent` が、監査されるサーバーで、コア 19 と標準添付 9 のモジュールの事実を集めて JSON に書く
- `hell-audit evaluate` が、報告を判定して所見を出す。前の報告と比べ、増えた問題や悪化も見る
- `hell-audit cve` が、入っているパッケージと Rust のクレートを OSV.dev、CISA KEV、FIRST EPSS と照らす。方針に書いた部品は、作者が GitHub で出した勧告 (GHSA) とも照らす。ModSecurity の OWASP CRS より新しい版も探す
- `hell-audit report` が、何台分かを 1 つの Markdown にまとめる。新しく出た問題、直った問題、推移、何台かに共通する問題を出す
- 複数のモジュールを突き合わせ、食い違いも出す (設定が変わったのに監査の記録が無い、など)
- Ansible の role で、agent と 1 日 1 回のタイマーを入れ、報告を hell-mon に送れる
- 別の playbook で、ファイアウォール、自動遮断、WAF、バックアップなどの防御を、サーバーごとに選んで入れられる ([防御の手引き](docs/guide/defense_ja.md))
- 毎日の監査、問題の Slack などへの通知、AI (Claude) が MCP で読んで書く横断の見立てを、AI が止まっていても監査と通知が動く形で回せる ([手引き](docs/guide/ai_ja.md))

hell-mon の画面での表示はまだ無い。メッセージとコマンドの説明は日本語。

## レポートの例

毎日のレポートに AI の見立てを入れたもの (`report-ai.md`) の抜粋。サーバーの名前、アドレス、パッケージ、CVE の番号は、どれも架空のもの。全文は [examples/ai-report/report-ai.md](examples/ai-report/report-ai.md) にある。

> **サーバー監査レポート**
>
> 2 台を監査し、critical が 0 件、warning が 7 件ありました。時刻は UTC で、このレポートは 2026-01-15 22:55 に作りました。
>
> | ホスト | 状態 | critical | warning | OS | 最後の報告 | CVE の照合 |
> | --- | --- | --- | --- | --- | --- | --- |
> | db1 | 🟡 注意 | 0 | 3 | Rocky Linux 9 | 2026-01-15 21:15 | 2026-01-15 22:30 |
> | web1 | 🟡 注意 | 0 | 4 | Ubuntu 26.04 LTS | 2026-01-15 21:15 | 2026-01-15 22:30 |
>
> **結論: 🟡 問題あり**
>
> AI の判断です。決まった規則での判定は 🟡 注意 (critical 0 件、warning 7 件) です。
>
> 侵入を疑う点はありません。急いで見るものは、2 台に残っているセキュリティ更新の 1 件です。
>
> **前回の申し送りの確認結果**
>
> | # | 申し送り | 結果 | 確かめたこと |
> | --- | --- | --- | --- |
> | 2 | 2 台のセキュリティ更新 | 🟡 引き続き見る | 今回も 2 台とも残っている。 |
> | 3 | web1 の /var の増え方 | 🔴 悪くなった | 79% から 86% に増え、警告のしきい値を超えた。 |
>
> **起きたことと判断**
>
> | # | 優先度 | 起きたこと | 原因 | 判断 | 追加で確かめること |
> | --- | --- | --- | --- | --- | --- |
> | 1 | 高 | 2 台に、同じ CVE を直すセキュリティ更新が残っている | 2 台とも、配られた更新を 3 日間入れていない。 | 🟡 要確認 | libexample1 と example-libs を使うサービスが、外から届くかを確かめる。 |
> | 2 | 中 | web1 の /var の使用率が 86% になった | まだ分からない。ログか、パッケージの控えが増えたと推測する。 | 🟡 要確認 | /var の中で、この 3 日に大きくなったフォルダを確かめる。 |
> | 4 | 低 | web1 の nginx.conf が変わった | alice が、作業の記録にある設定の変更を行った。 | 🟢 安全 | — |
>
> **申し送り (次の回に確かめること)**
>
> | # | 申し送った日 | 何を | どう確かめるか |
> | --- | --- | --- | --- |
> | 2 | 2026-01-14 | web1 の /var の増え方 | disk\_high の使用率が下がったか、増えた原因が分かったかを見る。 |

この後に、意見ごとの説明と推奨、ホストごとの所見の一覧、数値の推移が続く。同じ様式のレポートを自分の環境で作る手順は [AI の見立てを入れたレポートのテンプレート](examples/ai-report/README_ja.md) にある。AI を使わなくても、AI の見立てを除いたレポートは作れる。

## モジュール

| 層 | 見るもの | 数 | ON/OFF |
| --- | --- | --- | --- |
| **コア** | OS の標準の機能 | 19 | いつも動く |
| **標準添付** | OSS やサービス | 9 | 設定で切れる。既定は ON |
| **外部** | 第三者が作ったもの | 0 (自分で組み込む) | 設定で切れる |

### コアモジュール

OS に初めからあるものだけを見る。

| 見るもの | モジュール |
| --- | --- |
| サーバーの状態 | host、kernel、services、ports、time |
| 更新と版 | updates、pro、packages |
| だれが入れるか、だれが入ったか | access、sshd、logins、auditd、apparmor |
| サービスの隔離 | exposure |
| ファイルが変わっていないか | integrity、configs |
| 外から来た通信と、それを止めた記録 | firewall、blocks、nftables |

### 標準添付モジュール

対象のソフトが入っていないサーバーでは、ON のままでも何もしない。

| モジュール | 見るもの |
| --- | --- |
| nginx | 設定と、弱い所を探すリクエスト |
| modsecurity | WAF (ModSecurity) の状態と、止めた攻撃 |
| webscan | Web の探査の自動遮断 |
| docker | コンテナの状態 |
| tailscale | VPN のつながり |
| certs | certbot の証明書の期限 |
| cargo | 自分でビルドした Rust のプログラムの依存 |
| lynis | lynis による設定の点検 |
| aide | AIDE によるファイルの変化 |

それぞれの詳しい説明は[モジュールの一覧](docs/modules_ja.md)にある。

### ON/OFF の切り替え

集めないサーバーでは、Ansible の inventory に書く。サーバーの `/etc/hell-audit/agent.toml` になる。

```yaml
# group_vars/audited.yml (全部のサーバー)
hellaudit_modules:
  webscan: false
```

```yaml
# host_vars/web1.yml (web1 だけ。上の設定に項目ごとに重なる)
hellaudit_host_modules:
  docker: false
```

集めた結果を監査サーバーで使わないだけなら、`policy.toml` に書く。

```toml
[modules.docker]
enabled = false
```

切ったモジュールは所見に出るので、知らない間に監査が減ることは無い。詳しくは[方針の書き方](docs/guide/policy_ja.md#モジュールを切る)と[配布の手引き](docs/guide/deploy_ja.md#使うモジュールを選ぶ)にある。

### モジュールを作る

決まりと見本があり、AI に頼んで作れる。[モジュール開発の標準](docs/module-dev_ja.md)に、頼み方の例、守る決まり、自動の確かめ方、組み込む前に人が見る所がある。モジュールは root で動くので、読んで確かめたものだけを組み込む。

## 対応する OS

| 役割 | OS |
| --- | --- |
| 監査されるサーバー | Ubuntu、RHEL 系 (RHEL、Rocky Linux、AlmaLinux、CentOS Stream) |
| 監査サーバー | macOS、Linux |

RHEL 系では、lynis や nginx の ModSecurity が EPEL にあるので、EPEL を有効にして使う ([手順](docs/guide/getting-started_ja.md#2-サーバーを準備する))。

## サーバーに入れる、更新する

配布元のマシン (macOS か Linux。`ansible-core` と `rustup` が要る) で動かす。ビルド、配布、設定まで Ansible が行う。

```bash
git clone https://github.com/miru/hell-audit.git
cd hell-audit/ansible
cp -R inventories/example-basic inventories/mine   # サーバーと、使うモジュールを書く
ansible-playbook -i inventories/mine audited.yml --check --diff
ansible-playbook -i inventories/mine audited.yml
```

更新は、`git pull` の後に同じ playbook を流す。詳しくは[配布の手引き](docs/guide/deploy_ja.md)にある。

設定ファイル (inventory、`policy.toml`、`notify.toml` など) のコメント付きのサンプルと、それぞれの置き場所は [examples/](examples/README_ja.md) にある。

## 手で試す

Rust 1.88 以上でビルドする。

```bash
cargo build --release --locked
```

監査されるサーバーで、root で事実を集める。

```bash
sudo install -d -m 0700 /var/lib/hell-audit
sudo /usr/local/bin/hell-audit-agent collect --output /var/lib/hell-audit/report.json
```

報告を監査サーバーに移して判定する。`--host` には、監査する側で決めた名前を書く。

```bash
hell-audit evaluate --host web1 report.json
```

終了コードは、0 が問題なし、1 が warning 以上の所見あり、2 が判定できなかったとき。続きは[はじめての監査](docs/guide/getting-started_ja.md)にある。

## 文書

| 知りたいこと | 文書 |
| --- | --- |
| 手で 1 台を監査する | [はじめての監査](docs/guide/getting-started_ja.md) |
| Ansible で配り、毎日集める | [配布の手引き](docs/guide/deploy_ja.md) |
| 所見に対処する、届かないときに調べる | [日々の運用](docs/guide/operations_ja.md) |
| しきい値やホストごとの設定 | [方針の書き方](docs/guide/policy_ja.md) |
| 所見の code と条件 | [仕様書](docs/SPEC_ja.md) |
| 中の仕組み | [内部構造](docs/architecture_ja.md) |
| 防御を入れる | [防御の手引き](docs/guide/defense_ja.md) |
| 毎日自動で監査し、Slack に知らせ、AI に見立てを書かせる | [毎日の監査、通知、AI の見立て](docs/guide/ai_ja.md) |
| CVE の照合だけを 1 日に何度も動かす | [CVE の照合を 1 日に何度も動かす](docs/guide/ai_ja.md#cve-の照合を-1-日に何度も動かす) |
| モジュールを作る (AI に頼む) | [モジュール開発の標準](docs/module-dev_ja.md) |
| 本体を直す | [開発者向けの手引き](docs/development_ja.md) |

全部の文書は[文書の地図](docs/README_ja.md)にある。

## 開発

```bash
tools/self-audit.sh
```

書式、lint、試験、依存の脆弱性などをまとめて確かめる。[cargo-deny](https://github.com/EmbarkStudios/cargo-deny) が要る。詳しくは[開発者向けの手引き](docs/development_ja.md)にある。

## 脆弱性の報告

公開の Issue に書かず、[SECURITY_ja.md](SECURITY_ja.md) の方法で非公開で知らせてください。

## ライセンス

MIT か Apache-2.0 の、使う人が選んだ方 ([LICENSE-MIT](LICENSE-MIT)、[LICENSE-APACHE](LICENSE-APACHE))。[hell-mon](https://github.com/miru/hell-mon) と同じ。送られた変更 (プルリクエストなど) は、特に断りが無ければ同じ 2 つのライセンスで出されたものとして扱う。`contrib/` の外部モジュールは、それぞれの `README.md` と `Cargo.toml` に書いたライセンスに従う。
