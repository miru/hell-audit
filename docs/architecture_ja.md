# 内部構造

[English](architecture_en.md)

hell-audit の中がどう分かれ、データがどう流れ、どこを信用しないかを説明する。所見の code と条件、方針の項目の正確な定義は[仕様書](SPEC_ja.md)にある。まだ作っていない部分も含む目指す形は [docs/ai/DESIGN.md](ai/DESIGN.md) にある。

## 全体の分け方

いちばん大事な決まりは「サーバーは事実を集めるだけで、良し悪しは監査サーバーで決める」こと。しきい値を変えても、サーバーへの配布をやり直さなくてよい。

```mermaid
flowchart LR
  subgraph S["監査されるサーバー (Linux)"]
    A["hell-audit-agent<br>root で動く。読むだけ"]
    R[("報告<br>report.json")]
    A --> R
  end
  subgraph M["監査サーバー (macOS、Linux)"]
    E["hell-audit evaluate<br>判定"]
    C["hell-audit cve<br>脆弱性の照合"]
    P["hell-audit report<br>何台分かのレポート"]
  end
  R -- "hell-mon で受けるか<br>SSH で取る" --> E
  R --> C
  R --> P
  C -- "名前と版だけ" --> X["OSV.dev<br>CISA KEV<br>FIRST EPSS<br>GitHub"]
```

| 動く所 | 実行ファイル | すること | しないこと |
| --- | --- | --- | --- |
| 監査されるサーバー | `hell-audit-agent` | コマンドとファイルを読んで、事実を JSON に書く | 設定を変える、待ち受ける、外と通信する、良し悪しを決める |
| 監査サーバー | `hell-audit` | 報告を判定し、脆弱性の一覧と照らし、レポートを書く | サーバーに触る |

## crate の分け方

`hell-audit-agent` は脆弱性の照合 (`crates/cve`) を含まない。root で動く実行ファイルに、外からデータを取る部品を入れないため。

```mermaid
flowchart TD
  agent["crates/agent<br>hell-audit-agent"] --> modules["crates/modules<br>コアと標準添付の<br>モジュール"]
  agent --> core["crates/core<br>共通の型、trait<br>コマンドの実行、判定の流れ"]
  cli["crates/hell-audit<br>hell-audit"] --> modules
  cli --> core
  cli --> cve["crates/cve<br>OSV.dev、KEV、EPSS<br>GitHub の勧告、CRS との照合"]
  cve --> modules
  cve --> core
  modules --> core
  modules -. "登録したものだけ" .-> contrib["contrib/(id)<br>外部モジュール"]
  contrib --> core
```

| crate | 中の主なファイル | 役割 |
| --- | --- | --- |
| `crates/core` | `module.rs` (trait)、`host.rs` (サーバーへの窓口)、`runner.rs` (コマンドの実行)、`collect.rs` (集める流れ)、`audit.rs` (判定の流れ)、`report.rs`、`finding.rs`、`policy.rs`、`settings.rs` (サーバー側の ON/OFF)、`tools.rs` (ログを数えるなど)、`testing/contract.rs` (モジュールの決まりの確かめ) | どのモジュールにも共通の部品 |
| `crates/modules` | モジュールごとに 1 ファイル。コアは `src/`、標準添付は `src/bundled/`、外部モジュールの登録は `src/external.rs` | コア 19、標準添付 9 のモジュールと、突き合わせ (`correlate.rs`) |
| `contrib/<id>` | `src/lib.rs` | 外部モジュール。`example-service` は写して使う見本で、組み込まない |
| `crates/agent` | `main.rs` | `collect`、`modules`、`check-config` のコマンド。報告を権限 0640 で書く |
| `crates/hell-audit` | `main.rs`、`report.rs` | `evaluate`、`cve`、`report`、`modules` のコマンド |
| `crates/cve` | `osv.rs`、`feeds.rs` (KEV、EPSS)、`crs.rs`、`judge.rs`、`web.rs` (OS の `curl`) | 脆弱性の照合 |

## モジュール

モジュールは `Module` trait を実装したもの。5 つの関数のうち 4 つはサーバーで、最後の 1 つだけが監査サーバーで動く。

```mermaid
sequenceDiagram
  autonumber
  participant C as 集める流れ
  participant M as モジュール
  participant H as HostCtx
  participant E as 判定の流れ
  Note over C,H: 監査されるサーバー
  C->>M: manifest()
  Note right of C: OS と権限を確かめる
  C->>M: detect(host)
  M->>H: 道具はあるか
  C->>M: collect(host)
  M->>H: コマンド、ファイル
  H-->>M: 生の出力
  C->>M: parse(生の出力)
  M-->>C: 事実 (JSON)
  Note over C,E: 報告だけが監査サーバーへ渡る
  E->>M: evaluate(事実、前の事実、方針)
  M-->>E: 所見
```

| 関数 | 動く所 | 仕事 |
| --- | --- | --- |
| `manifest` | 両方 | id、版、使うコマンドの一覧、対応する OS、root が要るか |
| `detect` | サーバー | 使えるか。使えなければ理由を返し、報告では `skipped` になる |
| `collect` | サーバー | コマンドの出力とファイルの中身を集める。`HostCtx` だけを通す |
| `parse` | サーバー | 集めたテキストを事実にする。外に触らない純粋な変換 |
| `evaluate` | 監査サーバー | 事実、同じホストの前の事実、方針から所見を出す。純粋な変換 |

生の出力は報告に入らない。報告に入るのは `parse` が作った事実だけなので、ログの全文や設定の全文がサーバーの外に出ない。

1 つのモジュールが失敗しても、ほかのモジュールは続ける。モジュールの中の不具合 (panic) も、そのモジュールの `failed` として報告に残る。監査サーバーの判定の中の不具合は、そのモジュールの `evaluation_failed` になり、残りのモジュールとほかのサーバーの監査は続く。

### モジュールの層

```mermaid
flowchart TD
  core["コア 19<br>OS の標準の機能<br>いつも動く"] --> set["ModuleSet<br>agent と監査サーバーが<br>同じ一覧を使う"]
  bundled["標準添付 9<br>OSS やサービス<br>設定で切れる"] --> set
  external["外部<br>第三者が作る<br>設定で切れる"] --> set
```

- 層はモジュールが名乗るのではなく、登録の関数 (`with`、`bundled`、`external`) で決まる。外部モジュールがコアを名乗って「切れない」ことにはできない
- コアのモジュールは、標準添付や外部のモジュールを使わない。逆はよい
- id の形を層で分け (外部だけが `-` を含む)、重なりを防ぐ。合わないものは登録されず、試験が失敗する
- 外部モジュールはビルドのときに組み込む。実行時に読み込む仕組みは無い。agent は root で動くので、後から置かれたファイルを動かす入り口を作らないため
- 切る所は 2 つ。サーバーの `agent.toml` は集めるかどうか、監査サーバーの方針の `enabled` は使うかどうか。切ったことは報告の `disabled` に残り、所見に出る ([仕様書](SPEC_ja.md#モジュールの-onoff))

### モジュールの結果の 3 つの状態

```mermaid
stateDiagram-v2
  [*] --> 対応するOSか
  対応するOSか --> skipped: いいえ
  対応するOSか --> 権限は足りるか: はい
  権限は足りるか --> failed: root が要るのに root でない
  権限は足りるか --> detect: はい
  detect --> skipped: 道具が無いなど
  detect --> 集めて解釈する: 使える
  集めて解釈する --> ok: 成功 (一部の失敗は errors に残る)
  集めて解釈する --> failed: 失敗
```

`skipped` は「このサーバーでは使っていない」、`failed` は「集められなかった」。どちらも所見になり、「問題なし」には見えない。前の報告で `ok` だったモジュールが `skipped` になると `module_disappeared` が出る (AIDE の設定が消えたときなど)。

### 突き合わせ

1 つのモジュールだけでは分からない食い違いは、`Correlation` trait で見る。監査サーバーだけで動き、報告全体と前の報告を読む。所見のモジュール名は `correlate`。

例: `configs` で設定のファイルが変わったのに、`auditd` にその記録が無い。`logins` の sudo が `auditd` に無い。`auditd` にあるログインが journal に無い。

## サーバーへの窓口と、コマンドの実行

モジュールがサーバーに触れるのは `HostCtx` を通したときだけ。コマンドを動かすのは `crates/core/src/runner.rs` の 1 か所だけで、`tools/self-audit.sh` がそれを確かめる。

```mermaid
flowchart LR
  M["モジュール"] --> H["HostCtx"]
  H -- "manifest の commands に<br>あるものだけ" --> R["runner.rs"]
  H -- "コードに書いた<br>決まったパスだけ" --> F["ファイルを読む<br>上限付き"]
  R --> P["/usr/sbin /usr/bin /sbin /bin<br>の中のコマンド"]
```

| 制限 | 中身 | 理由 |
| --- | --- | --- |
| コマンドの一覧 | `Manifest::commands` に無いものは動かせない | 何を動かすかをコードを読めば分かるようにする |
| 探す場所 | `/usr/sbin`、`/usr/bin`、`/sbin`、`/bin` だけ。名前に `/` を含むものは断る | `PATH` に置いた偽物を動かさない |
| シェル | 通さない | 引数の中の記号が働かない |
| 環境変数 | 引き継がない。`PATH`、`LC_ALL=C.UTF-8`、`LANG`、`HOME=/` だけ | 出力の形と動きを揃える |
| 時間と量 | コマンドごとに時間切れと出力の上限。切れた一覧は失敗にする | 途中までの一覧を「全部」と取り違えない |
| 引数 | サーバーの中のデータ (ファイル名、パッケージ名、ログ) を入れない | 細工した名前でコマンドの動きを変えさせない |
| ファイル | 読むパスは `&'static str` (コードに書いたもの) で、大きさに上限。例外は `/proc/<pid>/exe` のリンクの先を読むことだけ (pid は数) | 攻撃者が置いた巨大なファイルで止めさせない |
| 同じコマンド | `CommandSpec::shared()` を付けたものは、1 回の収集の中で結果を分け合う (`runner::Shared`)。カーネルのログ (kernel と blocks) と `nginx -T` (nginx と modsecurity) | 大きなログを 2 度読まない |

## 報告

agent が書く JSON。どのホストの報告かは、中の `hostname` ではなく、受け取り方 (`--host`、フォルダの名前、hell-mon のトークン) で決める。

```mermaid
classDiagram
  class Report {
    schema: 1
    agent_version
    hostname (使わない)
    os
    generated_at
    modules: id → ModuleReport
  }
  class OsInfo {
    id
    version_id
    pretty_name
    family: debian | rhel
  }
  class ModuleReport {
    version
    duration_ms
    status: ok | skipped | failed
    facts (ok のとき)
    reason (skipped、failed のとき)
    errors: what と error の一覧
  }
  class Facts {
    data: モジュールごとの形
    metrics: 名前 → 数値
  }
  Report --> OsInfo
  Report --> ModuleReport
  ModuleReport --> Facts
```

- `facts.data` の形はモジュールごとに違う。形を変えたらモジュールの `version` を上げる。版が違う前の事実は比べる相手にしない
- `metrics` は推移を見る数値。`hell-audit report` が表にする
- 読み込む上限は 2 MiB、値の数は約 10 万個。全部のモジュールが動いた報告で 100 KB ほど
- agent は一時ファイルに書いてから置き換え、権限を 0640 にする。読む側が書きかけを見ることはない

## 判定の流れ

`hell-audit evaluate` と `hell-audit report` は、同じ `audit::evaluate` を通る。

```mermaid
flowchart TD
  IN["今の報告、前の報告、方針"] --> FR["報告の枠を見る<br>古さ、知らないモジュール"]
  FR --> LOOP{"モジュールごとの結果"}
  LOOP -- "無い、skipped、failed" --> F1["agent の所見<br>module_absent など"]
  LOOP -- "ok だが版が違う" --> F2["evaluation_failed"]
  LOOP -- "ok" --> EV["evaluate<br>事実、同じ版の前の事実<br>方針"]
  EV --> OUT["所見"]
  F1 --> OUT
  F2 --> OUT
  IN --> CO["突き合わせ (correlate)"] --> OUT
  OUT --> LIM["重い順に並べる<br>同じ所見は 1 台で 100 件まで"]
```

- 前の報告は、今の報告より古いものだけを、新しい順に使う
- 方針は、全体の `[modules.<id>]` に、ホストごとの `[hosts.<名前>.modules.<id>]` を項目単位で重ねたもの ([方針の書き方](guide/policy_ja.md))
- 所見の `id` はホスト、モジュール、code、subject から作るので、同じ問題なら毎回同じになる。`hell-audit report` はこれで「新しく出た」「直った」を見分ける
- 終了コードは、warning 以上が 1 つでもあれば 1、無ければ 0。判定できなかったとき (読めない報告、壊れた方針) は 2

## CVE の照合

`hell-audit cve` は監査サーバーで動く。サーバーは版を書き出すだけで、外とは通信しない。

```mermaid
sequenceDiagram
  participant H as hell-audit cve
  participant K as 控え
  participant O as OSV.dev
  participant V as KEV、EPSS
  participant G as GitHub
  H->>K: 前の結果を読む
  H->>O: 名前と版
  O-->>H: 脆弱性と直った版
  H->>V: KEV の一覧、CVE の番号
  V-->>H: 載っているか、見込みの値
  H->>G: CRS のリリース、方針に書いた部品の作者の勧告
  H->>K: 結果を書く
  Note over H: 照らせなかったものも所見に出す
```

- 外に出るのは、パッケージやクレートの名前と版、CVE の番号、方針の `ghsa` に書いた GitHub のリポジトリの名前だけ。どのサーバーのものかは送らない
- 通信は OS の `curl` (7.66 以上) で行う。TLS の更新を OS に任せるため。`https_proxy` を使える
- 照らせないもの (snap、ディストリビューションが作っていないパッケージ、CentOS Stream など) は、黙って飛ばさずに `cve_not_checked` や `cve_unsupported_os` で知らせる
- `hell-audit report --cve-cache` は、この控えから最後の照合の結果を読む。36 時間 (方針の `check_max_age_hours`) より古ければ `cve_check_stale`
- 1 日に何度も照らすときは `tools/cve-watch.sh` を使う。サーバーからパッケージだけの報告 (`"partial": true`) を受け取れば、`--packages` で全体の報告に重ねる。CRS の版など、ほかの事実は全体の報告から読む。`"partial": true` の報告は、毎日の判定と推移では無いものとして扱う
- 控えのフォルダは鍵 (`lock`、`crates/core/src/lock.rs`) で 1 つずつ使う。ほかの照合が動いていれば `--wait` 秒 (既定 600) まで待つ。短い間隔の照合 (`--watch`) は時刻を別に残し、止まったら `cve_watch_stale` で分かる

## 何台分かのレポート

`hell-audit report <フォルダ>` は `<フォルダ>/<ホスト>/*.json` を読む。

```mermaid
flowchart TD
  D["reports/<ホスト>/*.json"] --> N["ホストごとに<br>新しい順に並べる"]
  N --> J1["いちばん新しい報告を<br>前の 7 件と判定"]
  N --> J0["1 つ前の報告を<br>その時点で判定"]
  C["CVE の控え"] --> J1
  J1 & J0 --> DIFF["所見の id を比べる<br>新しく出た、直った"]
  J1 --> TR["推移<br>2 台以上に出ている問題"]
  DIFF & TR --> MD["Markdown<br>重いホストから順に"]
```

- 方針に `[hosts.<名前>]` を書いたホストは、報告が 1 つも無くても `report_missing` で出る
- 読めない報告は `report_unreadable` にし、ほかのホストの判定は続ける
- 報告の中の文は攻撃者が書けるので、Markdown、HTML、リンクとして働かないようにしてから入れる

## 信頼の境界

報告は、乗っ取られたサーバーが書いたものかもしれないとして扱う。図で「攻撃者が書ける」と書いたものは、攻撃者が中身を書けるかもしれない。

```mermaid
flowchart TD
  subgraph SV["監査されるサーバー"]
    L["ログ、設定<br>パッケージ名、ファイル名<br>(攻撃者が書ける)"]
    AG["hell-audit-agent (root)<br>外と通信しない"]
    REP["報告 JSON<br>(攻撃者が書ける)"]
    SN["hell-audit-send<br>専用ユーザー<br>読んで送るだけ"]
    L --> AG --> REP --> SN
  end
  subgraph AU["監査サーバー"]
    HA["hell-audit<br>大きさ、形、名前<br>制御文字を確かめる<br>報告の hostname を使わない"]
  end
  NET["OSV.dev など"]
  SN --> HA
  NET -- "外から取ったデータ" --> HA
```

| 決まり | 中身 |
| --- | --- |
| root の部分は外のデータを読まない | 脆弱性の一覧などは監査サーバーだけが取る |
| 送るのは root でないユーザー | 送信の unit は報告を読めるが書き換えられない。トークンは引数にも syslog にも出さない |
| 報告を疑う | 大きさと値の数に上限。名前は英数字と `.` `-` `_` だけ。文は制御文字を除いて出す |
| 1 台で全体を止めない | 壊れた報告や細工した報告は、そのホストの所見にして、ほかのホストの判定を続ける |
| ログの文は指示ではない | AI に渡すときも、データとして扱う |
| 失敗を隠さない | 集められなかった、照らせなかった、判定できなかったことは、どれも所見に出す |

決めた経緯は [docs/ai/DECISIONS.md](ai/DECISIONS.md) の D9〜D13、D16、D18、D21〜D23 にある。

## 配布と送信

Ansible の role が、サーバーに agent と systemd の unit を入れる。詳しい手順は[配布の手引き](guide/deploy_ja.md)にある。

```mermaid
flowchart TD
  T["hell-audit-collect.timer<br>1 日 1 回"] --> C["hell-audit-collect.service<br>root"]
  C -- "書く" --> R[("/var/lib/hell-audit/<br>report.json")]
  C -- "成功したら起こす<br>(送る設定のときだけ)" --> S["hell-audit-send.service<br>ユーザー hell-audit"]
  R -- "読む" --> S
  S -- "HTTPS (OS の curl)" --> HM["hell-mon receive"]
```

## 防御

防御の role (`ansible/defense.yml`、`ansible/roles/hell_defense_*`) は、監査の agent とは別に、サーバーごとに選んだ防御を入れる。ディストリビューションの違いは `hell_defense_base` の `vars/` に集め、変更のたびに元に戻すタイマーを仕掛ける。使い方は[防御の手引き](guide/defense_ja.md)、設計は [docs/ai/DESIGN.md](ai/DESIGN.md) の「防御」にある。まだ実際のサーバーには入れていない (P4 の並行稼働と一緒に入れる)。

## AI 連携

監査サーバーの毎日の流れ (`tools/daily-audit.sh`) が、書き出し、CVE の照合、レポート、通知 (`hell-audit notify`) までを AI 無しで行う。AI (Claude の定期タスク) は後で、`hell-audit mcp` (読むだけ。所見、状態、数値) と hell-mon の MCP (ログ) で読み、根拠の所見の id を添えた見立ての JSON を書く。`hell-audit report --notes` が id を確かめてから、別のレポートに入れる。使い方は[手引き](guide/ai_ja.md)、設計は [docs/ai/DESIGN.md](ai/DESIGN.md) の「AI 連携 (P5)」にある。

```mermaid
flowchart LR
  subgraph T["信頼の境界"]
    R["報告<br>(サーバーが書く)"] --> H["hell-audit<br>決まった規則で判定"]
    H --> F["所見"]
  end
  F --> MCP["hell-audit mcp<br>読むだけ"] --> AI["AI"]
  AI --> J["見立ての JSON"] --> V["hell-audit report --notes<br>形と id を確かめる"]
  F --> N["hell-audit notify<br>AI を使わない"]
```

AI の出力も、報告と同じく外から来たものとして扱う。重大度の欄は無く、根拠の id が今の所見に無い意見は捨て、文は Markdown や HTML として働かないようにして出す。

## まだ作っていないもの

- hell-mon の画面での表示

今の進み具合は [docs/ai/STATE.md](ai/STATE.md) にある。
