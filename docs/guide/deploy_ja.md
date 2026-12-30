# 配布の手引き

[English](deploy_en.md)

配布元のマシンでリポジトリを取得し、あとは Ansible だけで、agent のビルド、配布、更新、使うモジュールの切り替えを行う。role `hell_audit_agent` が、監査されるサーバーに agent と 1 日 1 回のタイマーを入れる。既定では集めるだけで、どこにも送らない。集めた報告は、hell-mon の受け口に送らせるか、監査サーバーから SSH で取りに行く。

## 全体の形

```mermaid
flowchart LR
  subgraph C["配布元 (Ansible を動かすマシン)"]
    direction TB
    G["git clone / git pull"] --> B["CPU ごとに<br>agent をビルド"]
    I["inventory<br>サーバーと、使うモジュール"]
  end
  subgraph S["監査されるサーバー"]
    direction TB
    T["タイマー"] --> COL["集める (root)"] --> R[("report.json")] --> SEND["送る<br>(hell-audit ユーザー)"]
  end
  subgraph M["監査サーバー"]
    direction TB
    HM["hell-mon receive"] -- "export" --> DIR["reports/<ホスト>/"] --> HA["hell-audit report"]
  end
  C -- "ansible-playbook" --> S
  S -- "HTTPS で送る<br>か SSH で取る" --> M
```

## 要るもの

| 場所 | 要るもの |
| --- | --- |
| 配布元 (Ansible を動かすマシン。macOS か Linux) | `git`、`ansible-core` 2.14 以上、[rustup](https://rustup.rs) と Rust 1.88 以上、C のリンカ (macOS は Xcode の Command Line Tools、Linux は `gcc` など)、サーバーに SSH で入れること。ビルドのときにクレートと標準ライブラリをダウンロードするので、外への通信 |
| 監査されるサーバー | Ubuntu か RHEL 系、systemd。送るなら systemd 244 以上 (RHEL 9、Ubuntu 22.04 なら足りる) と `curl` |
| RHEL 系のサーバー | lynis や ModSecurity を使うなら EPEL ([はじめての監査](getting-started_ja.md#2-サーバーを準備する)) |
| 監査サーバー | 送らせるなら hell-mon の受け口 (`hell-mon receive`) |

## 1. 入れる

1. 配布元でリポジトリを取得する

   ```bash
   git clone https://github.com/miru/hell-audit.git
   cd hell-audit/ansible
   ```

2. 例を写して、自分の inventory を作る (`example-` で始まらないフォルダは git に入らないので、`git pull` とぶつからない)

   ```bash
   cp -R inventories/example-basic inventories/mine
   ```

   | ファイル | 書くこと |
   | --- | --- |
   | `hosts.yml` | 監査するサーバー。`audited` グループに入れる |
   | `group_vars/audited.yml` | 全部のサーバーに効く設定 |
   | `host_vars/<サーバー>.yml` | そのサーバーだけの設定。[使うモジュール](#使うモジュールを選ぶ)など。`web1.yml` を写して、サーバーの名前にする |

   どのファイルにも、書ける項目がコメントで入っている。使う行の `#` を外す。ほかの設定ファイルのサンプルは [examples/](../../examples/README_ja.md) にある

3. 何が変わるかを見てから、1 台ずつ入れる。sudo にパスワードが要るサーバーでは `-K` を付ける

   ```bash
   ansible-playbook -i inventories/mine audited.yml --check --diff --limit web1
   ansible-playbook -i inventories/mine audited.yml --limit web1
   ```

4. 残りのサーバーにも入れる

   ```bash
   ansible-playbook -i inventories/mine audited.yml
   ```

最後に、サーバーごとに、OS、agent の SHA-256、切ったモジュールが 1 行で出る。

### ビルドの中身

playbook は、サーバーに入る前に、配布元で次を行う (`--check` でも行う)。

- `ansible_facts` の CPU を見て、要る分 (`x86_64`、`aarch64`) だけを `target/<CPU>-unknown-linux-musl/release/` に作る。足りない標準ライブラリは `rustup target add` で入れる
- 同じ版の `hell-audit` (監査サーバーで使う方) を `target/release/` に作る。要らなければ `hellaudit_build_cli: false`

ディストリビューションごとのビルドは要らない。agent は静的にリンクしてあり、Ubuntu でも RHEL 系でも、CPU が同じなら同じファイルが動く。コマンドの違い (apt と dnf など) は、agent が動くときに見分ける。

サーバーには、コンパイラも Rust も入らず、サーバーが外から何かをダウンロードすることも無い。

別の所でビルドしたものを配るときは、`hellaudit_agent_src` と `hellaudit_agent_sha256` を両方書く。このときはビルドせず、SHA-256 が合わなければサーバーに触る前に止まる。CPU ごとに違うファイルになるので、混ざっているなら `host_vars` に書く。

### 更新する

```bash
git pull
cd ansible
ansible-playbook -i inventories/mine audited.yml --check --diff
ansible-playbook -i inventories/mine audited.yml
```

変わった所だけを作り直し、中身が変わったサーバーだけ入れ替える。agent と監査サーバーの `hell-audit` は同じ版に揃える。監査サーバーが配布元と別のマシンなら、そちらでも `git pull` と `cargo build --release --locked` を行う。前の版に戻すときは、`git checkout <前のコミット>` の後に同じ playbook を流す。

[外部モジュール](../module-dev_ja.md)を組み込んだときも、同じ playbook で配れる。

### 主な設定

全部の項目と既定値は [defaults/main.yml](../../ansible/roles/hell_audit_agent/defaults/main.yml) にある。

| 変数 | 既定 | 意味 |
| --- | --- | --- |
| `hellaudit_state` | `present` | `absent` で外す。集めた報告も消える |
| `hellaudit_agent_src` | `""` | 空なら配布元でビルドする。別の所でビルドしたものを配るときだけ、そのパス (配布元の上) |
| `hellaudit_agent_sha256` | `""` | `hellaudit_agent_src` の SHA-256。`hellaudit_agent_src` を書いたら必須 |
| `hellaudit_build_cli` | `true` | ビルドのとき、監査サーバーで使う `hell-audit` も作る |
| `hellaudit_on_calendar` | `*-*-* 05:00:00` | 集める時刻。サーバーごとに最大 30 分ずれるが、毎日同じ時刻になる |
| `hellaudit_packages_on_calendar` | `""` | パッケージの版だけを集めて送る時刻 ([下](#パッケージの一覧だけを何度も送る))。空なら使わない |
| `hellaudit_modules` | `{}` | 切るモジュール ([下](#使うモジュールを選ぶ))。空なら全部を使う |
| `hellaudit_host_modules` | `{}` | そのサーバーだけの違い。`hellaudit_modules` に項目ごとに重なる |
| `hellaudit_cargo_locks` | `{}` | 照らす `Cargo.lock` ([下](#自分でビルドした-rust-のプログラム)) |
| `hellaudit_aide` | `false` | AIDE でファイルの変化を見る ([下](#ファイルの変化を-aide-で見る)) |
| `hellaudit_aide_existing` | `{}` | 別の道具が使っている AIDE の基準を、読むだけで見る ([下](#別の道具が使っている-aide-の基準を見る)) |
| `hellaudit_webscan_unit` | `""` | 防御の role でない道具の、Web の探査の遮断を見る ([下](#別の道具の-web-の探査の遮断を見る)) |
| `hellaudit_receive_url` | `""` | 送る先。空なら送らない ([下](#hell-mon-に送る)) |

「この 24 時間」を数えるモジュール (logins、blocks、nginx など) があるので、集めるのは 1 日 1 回にする。1 日に何度も集めてよいのは、パッケージの版だけ。

### 使うモジュールを選ぶ

何も書かなければ全部のモジュールが ON で、対象のソフトが入っていないものは何もしない。[標準添付モジュール](../modules_ja.md#標準添付モジュール)と外部モジュールは、inventory で切れる。全体の設定を `hellaudit_modules` に、サーバーごとの違いを `hellaudit_host_modules` に書く。

```yaml
# group_vars/audited.yml (全部のサーバー)
hellaudit_modules:
  webscan: false
  lynis: false
```

```yaml
# host_vars/web1.yml (web1 だけ)
hellaudit_host_modules:
  webscan: true
  docker: false
```

この例では、web1 は `lynis` と `docker` が OFF、ほかのサーバーは `webscan` と `lynis` が OFF になる。`host_vars` に `hellaudit_modules` を書くと、重ならずに全体の設定を丸ごと置き換える (Ansible の変数の決まり)。

変えたら、同じ playbook をもう一度流す。

role が `/etc/hell-audit/agent.toml` を書き、置く前に agent に確かめさせる。知らない名前やコアモジュールを書くと、置かずに失敗する。`hellaudit_aide: true` のまま `aide` を切ることもできない。行を消してもう一度 role を実行すると、ON に戻る。

切ったことは、監査サーバーの所見に `module_disabled` か `module_disappeared` で出る。監査サーバーの側だけで切る方法は[方針の書き方](policy_ja.md#モジュールを切る)にある。

## 2. サーバーに置かれるもの

```mermaid
flowchart TD
  subgraph ROOT["root"]
    BIN["/usr/local/bin/<br>hell-audit-agent"]
    CU["hell-audit-collect.service<br>hell-audit-collect.timer"]
    DIR["/var/lib/hell-audit/<br>report.json (0640)"]
  end
  subgraph SENDER["ユーザー hell-audit<br>(送るときだけ)"]
    SU["hell-audit-send.service"]
    SB["/usr/local/bin/hell-audit-send"]
    TK["/etc/hell-audit/receive-header<br>トークン<br>root:hell-audit 0640"]
  end
  CU --> BIN --> DIR
  SU --> SB
  SB -- "読む" --> DIR
  SB -- "読む" --> TK
```

| パス | 持ち主と権限 | 中身 |
| --- | --- | --- |
| `/usr/local/bin/hell-audit-agent` | `root:root 0755` | agent |
| `/etc/systemd/system/hell-audit-collect.{service,timer}` | `root:root 0644` | 集める unit |
| `/var/lib/hell-audit/` | 集めるだけなら `root:root 0700`、送るなら `root:hell-audit 2750` | 報告 `report.json` |
| `/etc/hell-audit/agent.toml` | `root:root 0644` | 使うモジュールの設定 (`hellaudit_modules`、`hellaudit_host_modules`) |
| `/etc/hell-audit/receive-header` | `root:hell-audit 0640` | 送るときのトークン |
| `/etc/hell-audit/receive-ca.pem` | `root:root 0644` | 受け口の自己署名の証明書 (書いたときだけ) |
| `/usr/local/bin/hell-audit-send`、`hell-audit-send.service` | `root:root` | 送るコマンドと unit |
| `/etc/hell-audit/cargo/<名前>.lock` | | 照らす `Cargo.lock` へのリンク |
| `/etc/hell-audit/webscan/ban.service` | | 別の道具の遮断のサービスを見るとき、その unit へのリンク |
| `/usr/local/sbin/hell-audit-aide-accept` | | AIDE の基準を作り直すコマンド (AIDE を使うときだけ) |

集める unit は root で動き、`Nice=19` と I/O の優先度を下げて動く。時間の上限は 3 時間。

## 3. 報告を監査サーバーに集める

方法は 2 つある。

| 方法 | 向くとき | 要るもの |
| --- | --- | --- |
| hell-mon に送らせる | 台数が多い。監査サーバーからサーバーに入りたくない | hell-mon の受け口 |
| SSH で取りに行く | 台数が少ない。受け口を立てたくない | サーバーに sudo で入れること |

### hell-mon に送る

監査サーバーで [hell-mon](https://github.com/miru/hell-mon) の受け口 (`hell-mon receive`) を動かしておく。入れ方は hell-mon の README にある。

1. 受け口で `hell-mon receive add web1` を実行し、出たトークンを `ansible-vault` で暗号化して `host_vars/web1.yml` の `hellaudit_receive_token` に書く。サーバーごとに違うトークンを使う
2. `group_vars/audited.yml` に `hellaudit_receive_url` (`https://<アドレス>:8318`) を書く。受け口の証明書が自己署名なら、その `cert.pem` の場所を `hellaudit_receive_ca_src` に書く
3. 「1. 入れる」と同じように role を実行する

集め終わるたびに、送信の unit が報告を送る。

```mermaid
sequenceDiagram
  participant T as タイマー
  participant C as 集める (root)
  participant F as report.json
  participant S as 送る (hell-audit)
  participant R as hell-mon receive
  T->>C: 毎日決まった時刻
  C->>F: 書いて置き換える
  C->>S: 成功したら起こす
  S->>F: 読む
  S->>R: HTTPS で POST
  alt 201 か 200
    R-->>S: 成功
  else それ以外、つながらない
    R-->>S: 失敗
    Note over S: 30 分後に送り直す
  end
```

送り直しは、20 時間のうちに 12 回まで。新しい報告を集めるか、送る設定を変えると、数え直す。

```mermaid
stateDiagram-v2
  [*] --> 送る: 集め終わった
  送る --> 済み: 200 か 201
  送る --> 待つ: ほかの答え、つながらない
  待つ --> 送る: 30 分後
  待つ --> あきらめる: 20 時間で 12 回に達した
  あきらめる --> 送る: 次の日に集め終わった
  済み --> [*]
```

確かめ方:

```bash
# サーバーで
journalctl -u hell-audit-send
# 受け口で
hell-mon receive list
```

届いた報告は、受け口で書き出してから読む。最後に受け取った後で断った報告があると、`export` は理由を出して 0 以外で終わるが、書き出しは終わっている。

```bash
hell-mon receive export reports; hell-audit report reports > report.md
```

`export` は、ホストごとにいちばん新しい報告と、その前の 7 日分の、日ごとの最後のものを書き出す。

### パッケージの一覧だけを何度も送る

監査サーバーで [CVE の照合を 1 日に何度も動かす](ai_ja.md#cve-の照合を-1-日に何度も動かす)とき、更新を当てたことがすぐに分かるように、パッケージとクレートの版だけを短い間隔で集めて送れる。`group_vars/audited.yml` に次を書いて role を実行する。

```yaml
hellaudit_packages_on_calendar: "*-*-* 01/2:40:00"   # 2 時間ごと。最大 5 分ずれる
```

| unit | すること |
| --- | --- |
| `hell-audit-packages.timer`、`.service` | `hell-audit-agent collect --packages-only` で `/var/lib/hell-audit/packages.json` を書く (root) |
| `hell-audit-send-packages.service` | 受け口の `/ingest/v1/packages` に送る。失敗したら 10 分おきに 3 回まで |

- 毎日の報告 (`report.json`) とは別のファイルに書き、受け口でも別に置くので、毎日の判定と推移には影響しない
- **先に受け口の hell-mon を、`/ingest/v1/packages` を受ける版にする。** 古い受け口は 404 で断り、送る unit が失敗のまま残る (毎日の報告は届く)
- 書き出しは `hell-mon receive export --packages <フォルダ>`。`tools/cve-watch.sh` と `tools/daily-audit.sh` が、`HELL_AUDIT_PACKAGES=yes` のとき自分で行う
- やめるときは、空に戻して role を実行する。unit とファイルが消える

SSH で取りに行くときは、`packages.json` を `HELL_AUDIT_HOME` の `packages/web1/packages.json` に、下と同じ書き方で上書きする。

### SSH で取りに行く

報告は root だけが読めるので、sudo で読む。相手が送ってくる量に上限を付ける (報告の読み込みの上限は 2 MiB)。

```bash
set -o pipefail
mkdir -p reports/web1
ssh -a web1 sudo cat /var/lib/hell-audit/report.json | head -c 2097153 > reports/web1/new.part &&
  mv reports/web1/new.part "reports/web1/$(date -u +%Y%m%dT%H%M%SZ).json"
```

上限より 1 バイト多く読むのは、大きすぎる報告を読み込むときに断らせるため。`-a` は、乗っ取られたサーバーに手元の SSH エージェントを使わせないため。

## 4. 追加の設定

### 自分でビルドした Rust のプログラム

`Cargo.lock` の場所を書くと、使っている crates.io のクレートも `hell-audit cve` で照らす。読むだけで、ビルドはしない。

```yaml
hellaudit_cargo_locks:
  app1: /srv/app1/Cargo.lock
```

所見には `app1:<クレート>` の名前で出る。外から届くプログラムは、方針の `[modules.cve]` の `internet` に `app1` と書く ([方針の書き方](policy_ja.md))。`Cargo.lock` にあっても、実際には組み込まれていないクレートもある。

### ファイルの変化を AIDE で見る

`hellaudit_aide: true` と書くと、AIDE (0.18 以上) を入れ、`/etc`、`/boot`、`/usr/local`、`/opt` などを、入れたときの状態と比べる。見る場所は `hellaudit_aide_paths`、見ないものは `hellaudit_aide_excludes` で変える。

- `hellaudit_aide_paths` にはリンクでない本当のパスを書く (リンクなら role が止まる)
- 大きなファイルがあって 30 分で終わらないときは、`hellaudit_aide_excludes` に足す
- RHEL 9 の古い AIDE (0.16) では role が止まる

差分が出たときの扱いは[日々の運用](operations_ja.md#aide-の差分が出たとき)にある。

#### 別の道具が使っている AIDE の基準を見る

AIDE をもう別の道具で使っているサーバーでは、基準を 2 つ持たずに、今ある基準を読むだけで見られる。`hellaudit_aide` は書かない。

```yaml
hellaudit_aide_existing:
  config: /etc/aide/site.conf
  database: /var/lib/site-aide/aide.db.gz
  accepted: /var/lib/site-aide/accepted.log
```

- `config` は、見る場所と `database_in` を書いた AIDE の設定。報告の設定 (`report_format`、`report_url` など) は書いていないものを選ぶ (role が足す)
- `accepted` は基準を作り直した記録で、1 行がタブ区切りの 時刻、ユーザー、基準の SHA-256、理由。無いか形が違うと、`aide_baseline_unexplained` が出る
- 基準も記録も、role と agent は書き換えない。差分を基準に入れるのは、今までどおりその道具で行う (`hell-audit-aide-accept` は入らない)
- 集めるたびに `aide --check` を 1 回動かす。その道具の検査と重ならない時刻にする (`hellaudit_on_calendar`)
- hell-audit が作った基準があると role が止まる。`hellaudit_aide: true` に変えると、元の基準はそのままで、hell-audit の基準を新しく作る

### 別の道具の Web の探査の遮断を見る

`webscan` モジュールは、防御の role `helldef_webscan` が入れたものを見る。同じ形のログを書く別の道具で遮断しているサーバーでは、その遮断のサービスの unit のファイルを書く。サービスには触れない。

```yaml
hellaudit_webscan_unit: /etc/systemd/system/web-ban.service
```

読む形は次の 2 つ。違う形なら、`webscan_log_unreadable` が出るか、数が 0 になる。

- nginx (`nginx.service`、名前は `webscan`): `<送信元> <印> <応答コード> <ポート> "…"`。印は `probe`、`trap`、`bad`、`waf`、`attack`
- 遮断のサービス: `[webscan ban] SRC=<アドレス> …`。`ban` のほかに `net`、`restore`、`skip`、`error`、`start`

`helldef_webscan` に移すときは、この行を消す (残すと、書いた unit のほうを見る)。

## 5. 外す

```bash
ansible-playbook -i inventories/mine audited.yml -e hellaudit_state=absent --limit web1
```

実行ファイル、unit、送る設定、集めた報告が消える。

## 次に読むもの

- 毎日の確かめ方と、所見への対処: [日々の運用](operations_ja.md)
- 中の仕組み: [内部構造](../architecture_ja.md#配布と送信)
