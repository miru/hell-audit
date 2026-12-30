# 毎日の監査、通知、AI の見立て

[English](ai_en.md)

監査サーバーで毎日の監査を自動で回し、問題を Slack などに知らせ、AI (Claude) に横断の見立てを書かせる手順。

AI が止まっていても、監査と通知は動く。決まった処理 (`tools/daily-audit.sh`) が先にレポートと通知を済ませ、AI はその後で意見を足すだけにしている。

## 全体の流れ

```mermaid
flowchart TD
  subgraph D["決まった処理 (AI を使わない)。tools/daily-audit.sh を 1 日 1 回"]
    E["hell-mon receive export<br>報告を書き出す"] --> C["hell-audit cve<br>ホストごとに"]
    C --> R["hell-audit report<br>--json --svg"]
    R --> N["hell-audit notify<br>Slack などに送る"]
    R --> O[("out/日付/<br>report.md<br>summary.json<br>dashboard.svg")]
  end
  subgraph A["AI の見立て (Claude の定期タスク)"]
    M["hell-audit mcp<br>所見、状態、数値"] --> AI["Claude"]
    HM["hell-mon の MCP<br>ログ"] --> AI
    AI --> J[("notes/日付.json")]
    J --> RA["hell-audit report --notes"]
    RA --> O2[("out/日付/<br>report-ai.md")]
  end
  O -.-> AI
```

| 部品 | 何をするか | AI が止まったら |
| --- | --- | --- |
| `tools/daily-audit.sh` | 書き出し、CVE の照合、レポート、通知 | 影響なし |
| `hell-audit notify` | 問題がある日は毎日 1 件、なくなったら 1 回知らせる | 影響なし |
| `hell-audit mcp` | AI が監査の結果を読む口。読むだけ | 使われないだけ |
| AI の定期タスク | 横断の見立てを JSON で書き、`report-ai.md` を作る | `report-ai.md` ができない |

## 1. 毎日の流れを置く

サンプル [examples/daily.sh](../../examples/daily.sh) を、自分だけが読めるように写して、パスを書き換える。

```bash
mkdir -p ~/.config/hell-audit
install -m 600 examples/daily.sh ~/.config/hell-audit/daily.sh
```

中身は次のとおり。

```bash
# ~/.config/hell-audit/daily.sh
HELL_AUDIT=/usr/local/bin/hell-audit
HELL_AUDIT_HOME=$HOME/hell-audit          # reports/、cve/、notify/、out/<日付>/、last-run.json を作る
HELL_AUDIT_POLICY=$HOME/hell-audit/policy.toml
HELL_MON=/usr/local/bin/hell-mon          # SSH で取る運用なら空にし、reports/ に自分で置く
HELL_AUDIT_NOTIFY=$HOME/.config/hell-audit/notify.toml   # 通知の設定。空なら知らせない
```

手で 1 回動かして確かめる。

```bash
tools/daily-audit.sh ~/.config/hell-audit/daily.sh
```

| 終了コード | 意味 |
| --- | --- |
| 0 | 全部の段階が動いた。問題の有無は通知とレポートで分かる |
| 1 | どこかの段階が失敗した。何が失敗したかを通知の送り先に送り (`--failure`)、`out/<日付>/` にログを残す |

1 日 1 回動かす。サーバーの報告が届いた後 (送信の unit は 1 日 1 回、同じ時刻に送る) にする。

macOS は launchd、Linux は systemd のユーザーの unit で動かす。サンプルを写して、リポジトリとホームのパス (`/path/to`、`/Users/you`) と時刻を書き換えてから動かす。

```bash
# macOS
cp examples/launchd/com.example.hell-audit.daily.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.hell-audit.daily.plist
```

```bash
# Linux
mkdir -p ~/.config/systemd/user
cp examples/systemd/hell-audit-daily.* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now hell-audit-daily.timer
loginctl enable-linger    # ログアウトしている間も動かす
```

120 日より古い報告、毎日の出力、使わなくなった CVE の控えは、毎回消す ([古いファイルの片付け](operations_ja.md#古いファイルの片付け))。

### 止まったことに気付けるようにする

毎日の流れが動かなければ、通知も出ない。全部の段階が動いた日は、終わった時刻を `HELL_AUDIT_HOME` の `last-run.json` に書くので、hell-mon にこれを見させる。hell-mon の設定 (`config.toml`) に次を足し、`serve` を起動し直す。

```toml
[audit]
last_run = "~/hell-audit/last-run.json"
max_age_hours = 36
```

最後に終わってから 36 時間を過ぎると、hell-mon の画面の上と MCP の `list_sources` に警告が出る。hell-mon が読めるように、毎日の流れは hell-mon の `serve` と同じユーザーで動かす。

## CVE の照合を 1 日に何度も動かす

毎日の流れとは別に、CVE の照合と通知だけを `tools/cve-watch.sh` で短い間隔 (2 時間ごとなど) に動かせる。使わなくてもよい。

```mermaid
flowchart LR
  P["サーバー<br>パッケージだけの報告<br>(任意)"] --> X["作業のフォルダ<br>(終わったら消す)"]
  D["毎日の報告"] --> X
  X --> C["hell-audit cve --watch"]
  C <--> K[("cve/<br>毎日の流れと同じ控え")]
  C --> N["hell-audit notify<br>CVE の critical だけ"]
  N <--> S[("notify-cve/")]
```

| 使うもの | 毎日の流れ | 短い間隔の照合 |
| --- | --- | --- |
| `reports/`、`out/`、`notify/`、`last-run.json` | 書く | 書かない (`HELL_MON` が空なら `reports/` を読む) |
| `cve/` (CVE の控え) | 書く | 書く。同時に動いたら、後の方が 10 分まで待つ |
| `notify-cve/`、`cve-last-run.json` | 使わない | 書く |

控えは 1 つなので、CVE を初めて見つけた時刻は両方で同じになる。毎日の判定、推移、「新しい」「なくなった」は変わらない (CVE の所見は、もともと前の報告と比べない)。

1. 通知の設定を写す。毎日の通知とは別のファイルにする

   ```bash
   install -m 600 examples/notify-cve.toml ~/.config/hell-audit/notify-cve.toml
   ```

2. `daily.sh` に次を足す。毎日の流れも同じファイルを読むので、`HELL_AUDIT_PACKAGES` は両方に効く

   ```bash
   HELL_AUDIT_NOTIFY_CVE=$HOME/.config/hell-audit/notify-cve.toml
   HELL_AUDIT_PACKAGES=yes    # パッケージだけの報告も使うとき。使わないなら空
   ```

3. 手で 1 回動かし、サンプル ([launchd](../../examples/launchd/com.example.hell-audit.cve.plist)、[systemd](../../examples/systemd/)) を毎日の流れと同じように置く

   ```bash
   tools/cve-watch.sh ~/.config/hell-audit/daily.sh
   ```

`HELL_AUDIT_PACKAGES` が空なら、照らすのは毎日の報告の一覧だけ。新しく公表された CVE は見つかるが、サーバーで更新を当てたことは、次の毎日の報告まで分からない。すぐに分かるようにするには、サーバーから[パッケージの一覧だけを何度も送らせる](deploy_ja.md#パッケージの一覧だけを何度も送る)。

止まったことに気付くには、方針に期限を書く。毎日の流れのレポートと通知に、所見 `cve_watch_stale` と `cve_packages_stale` が出る ([方針の書き方](policy_ja.md#cve-の照合が止まったら知らせる))。

同じ失敗は、20 時間 (`repeat_hours`) に 1 回だけ知らせる。失敗した段階の出力は標準エラー (launchd と systemd の記録) に出る。

## 2. 通知の送り先を決める

送り先は、通知の設定のファイル (`notify.toml`) で選ぶ。送り先を変える、増やすときは、このファイルだけを書き換える。

1. 送り先で Webhook を作る (Slack なら Incoming Webhook を作り、知らせるチャンネル (#alerts など) を選ぶ)
2. URL を 1 行だけ書いたファイルを作り、`chmod 600` にする。持ち主のほかが読めるファイルは `hell-audit` が断る
3. `notify.toml` に送り先を書き、毎日の流れの設定の `HELL_AUDIT_NOTIFY` にそのパスを書く

```bash
install -m 600 examples/notify.toml ~/.config/hell-audit/notify.toml   # サンプル
```

```toml
# ~/.config/hell-audit/notify.toml
only_changes = false          # true なら、新しい問題か、なくなった問題がある日だけ送る
# min_severity = "critical"   # この重さから知らせる。既定は warning
# modules = ["cve"]           # このモジュールの所見だけを知らせる。既定は全部
# repeat_hours = 20           # 変わっていないことを、もう一度知らせるまでの時間 (下の説明)

[[destination]]
kind = "slack"                # slack、discord、webhook
url_file = "slack-webhook"    # 相対のパスは、このファイルのフォルダから

# 2 つ以上書くと、全部に送る
# [[destination]]
# kind = "discord"
# url_file = "discord-webhook"
```

| `kind` | 送り先 | 外から来た文の扱い |
| --- | --- | --- |
| `slack` | Slack の Incoming Webhook。チャンネルは Webhook を作るときに決まる | `&`、`<`、`>` を逃がし、リンクやメンション (`<!channel>` など) として働かせない |
| `discord` | Discord の Webhook | コードの枠に入れて書式とリンクを止め、メンションを鳴らさない。2000 文字に切る |
| `webhook` | `{"text": "…"}` を受けるほかの Webhook | そのまま送る。受け手の側で、文を書式として働かせないようにする |

URL はコマンドの引数に出さない (curl の設定のファイルで渡す)。送れなかったときのエラーにも URL を出さない。送り先を 2 つ以上書いたときは、1 つでも送れなければ失敗にし、控えを書き換えない (次の日に、全部の送り先にまた新しい問題として送る)。

```mermaid
stateDiagram-v2
  [*] --> 問題なし
  問題なし --> 問題あり: warning 以上の所見が出た / 送る (新しい問題として)
  問題あり --> 問題あり: 次の日も残っている / 送る (前から知らせている、と書く)
  問題あり --> 問題なし: なくなった / 1 回だけ送る
```

| 送るとき | 中身 |
| --- | --- |
| warning 以上の所見がある日 | 何台に問題があるか、新しい問題 (15 件まで 1 行ずつ)、前から知らせている問題の数、なくなった問題の数 |
| 問題がなくなった日 | そのことを 1 回 |
| どこかの段階が失敗した日 | 失敗した段階の名前 |

「新しい問題」は、前に知らせていない所見、前より重くなった所見、critical の CVE の番号が増えた所見 (CVE の所見は部品ごとに 1 件なので、番号も見る)。送れなかった日は控えを書き換えないので、次の日にまた新しい問題として送る。`only_changes = true` (または `--only-changes`) なら、新しい問題かなくなった問題があるときだけ送る。

`only_changes` で短い間隔で動かしても、次のものは `repeat_hours` (既定は 20 時間) が過ぎるまで繰り返さない。

- 前に問題を知らせたのに、監査に出てこないホスト
- `--state` を付けた `--failure` の、同じ文 (`--state` を付けなければ毎回送る)。いったん直って、時間内にまた同じ失敗をしたときも送らない

`min_severity` か `modules` で絞ったときは、通知の文に範囲を書く。範囲から外れただけの問題は「なくなった」と言わない。範囲を変えるときは、控えのフォルダ (`--state`) も別にする。同じ控えを使う通知が同時に動いたら、後の方が 5 分まで待つ。

## 3. AI に MCP で読ませる

Claude Code に、hell-audit の MCP のサーバーを登録する。報告のフォルダは、毎日の流れと同じものにする。

```bash
claude mcp add hell-audit --scope user -- /usr/local/bin/hell-audit mcp \
  ~/hell-audit/reports --cve-cache ~/hell-audit/cve --policy ~/hell-audit/policy.toml
```

| 道具 | 返すもの |
| --- | --- |
| `list_hosts` | ホストごとの状態、所見の数 (承認済みの数も)、OS、最後の報告と CVE の照合の時刻 |
| `get_findings` | 所見 (既定は warning 以上)。ホスト、重大度、モジュール、code、新しいものだけ、で絞れる。300 件まで |
| `get_host` | 1 台のモジュールごとの結果 (ok、skipped、failed と理由)、切ったモジュール、所見 (300 件まで)、なくなった問題、報告ごとの所見の数。監査サーバーが知らないモジュールは数と名前 10 個だけ |
| `get_trends` | 報告ごとの数値 (`host/root_disk_pct` など)。古い順。監査サーバーが知っているモジュールの数値だけを 200 系列まで |

道具はどれも読むだけで、呼ばれるたびに報告のフォルダを読み直す。乗っ取られた 1 台が AI の文脈を埋めないように、返す量に上限がある。`get_findings` は同じ重さの中でホストを順に回すので、1 台が所見をたくさん出しても、ほかのホストの所見が上限で切られない。報告の事実そのもの (パッケージの一覧、ログの抜き出しなど) は、秘密を消す仕組みが無いので返さない。ログは hell-mon の MCP (取り込みのときに秘密を消している) で読む。

## 4. AI の定期タスクを作る

できあがるレポートの見本、様式の説明、貼ってから確かめるまでの手順は [AI の見立てを入れたレポートのテンプレート](../../examples/ai-report/README_ja.md) にまとめてある。

Claude のデスクトップアプリで定期タスクを作り、[指示のひな形](../../tools/ai/daily-review.md) の `<...>` を自分の値に置き換えて貼る。決まった処理より後の時刻 (例: 7:30) にする。タスクには、hell-audit と hell-mon の MCP と、`hell-audit report` を動かすことを許す。

AI が書くのは、根拠の所見の id を添えた意見だけ。`hell-audit report --notes` が確かめてから「AI の見立て」の節に入れる。

```mermaid
flowchart LR
  J["AI の JSON"] --> V{"形が合うか<br>36 時間以内か"}
  V -- いいえ --> X["使わない<br>(理由をレポートに書く)"]
  V -- はい --> I{"意見ごとに<br>根拠の id が今の所見にあるか<br>余計な欄が無いか"}
  I -- いいえ --> D["その意見を捨てる<br>(数と最初の理由を書く)"]
  I -- はい --> U["レポートに入れる<br>優先度の順"]
```

- AI は所見の重大度を変えたり、所見を消したりできない。JSON にその欄は無く、書けばその意見が捨てられる
- AI の文は、ログや報告の文 (攻撃者が書ける) を読んで書かれる。レポートでは、ほかの文と同じく Markdown や HTML として働かないようにして出す
- 形は[仕様書](../SPEC_ja.md#ai-の見立て)にある

## ダッシュボードの図

`hell-audit report --svg <ファイル>` は、ホストごとに、報告ごとの warning 以上の所見の数と、推移を見る数値 (`/` の使用率、セキュリティ更新、lynis の点数、SSH の失敗、止めた通信、弱い所を探すリクエスト、改ざんの疑い) を小さなグラフで並べる。レポートの Markdown からはファイルの名前で参照するので、同じフォルダに置く。点にポインタを置くと、時刻と値が出る。画面が暗い設定なら暗い色で描く。

## 分かっている限界

- 毎日の流れが止まったことは hell-mon の画面と MCP にだけ出て、Slack などには届かない。hell-mon も同じマシンで動くので、マシンごと止まっている間は何も出ない
- 送り先は Webhook (Slack、Discord、ほかの JSON の Webhook) だけ。メールは送れない
- AI が前の回の見立てから読むのは、申し送りだけ。続いている問題も、その日の所見から書き直す
