# AI の見立てを入れたレポートのテンプレート

[English](README.md)

毎朝の監査の結果を AI (Claude) に読ませて、結論、起きたことと判断、申し送りの形にまとめたレポート `report-ai.md` を作るための一式。ここの見本のサーバーの名前、アドレス、利用者、パッケージ、CVE の番号は、どれも架空のもの。

| ファイル | 中身 | 使い方 |
| --- | --- | --- |
| [report-ai.md](report-ai.md) | できあがりの見本 | まずこれを読む |
| [指示のひな形](../../tools/ai/daily-review.md) | AI に渡す指示 | `<...>` を置き換えて、定期タスクに貼る |
| [notes.json](notes.json) | AI が書く見立ての JSON の見本 | 欄の埋め方の例 |
| [reports/](reports/)、[cve/](cve/) | 見本の元の、2 台の 3 日分の報告と、CVE の照合の結果 | 手元で試すときの入力 |
| [dashboard.svg](dashboard.svg) | レポートに付く図の見本 | |

## しくみ

AI が書くのは JSON だけで、レポートの見出しと表は `hell-audit report` が作る。だから、様式は毎日同じになる。

```mermaid
flowchart LR
  P["指示のひな形"] --> AI["Claude の<br>定期タスク"]
  F["監査の結果<br>(MCP)"] --> AI
  L["前の回の<br>申し送り"] --> AI
  AI --> N[("notes/日付.json")]
  N --> R["hell-audit report<br>--notes<br>形と根拠を確かめる"]
  R --> O[("out/日付/<br>report-ai.md")]
  N -. "次の回が読む" .-> L
```

## 様式

レポートの見出しと、JSON の欄の対応。

| レポートの見出し | JSON の欄 | 読む人に分かること |
| --- | --- | --- |
| 結論: 🟢 安全 / 🟡 問題あり / 🔴 重大な問題 | `verdict`、`summary` | 今日、急いで見るものがあるか。決まった規則での判定も並ぶ |
| 前回の申し送りの確認結果 | `handover_results` | 前に気になったことが、済んだか (🟢)、続いているか (🟡)、悪くなったか (🔴) |
| 起きたことと判断 (表) | `items` の `title`、`cause`、`safety`、`check` | 何が起きたか、原因、安全か (🟢 安全 / 🟡 要確認 / 🔴 危険)、次に何を確かめるか |
| 1. 題 (優先度、判断) | `items` の `opinion`、`recommendation`、`findings` | くわしい説明、人がすること、根拠の所見 |
| 申し送り (次の回に確かめること) | `handover` | 明日以降に見続けること |

AI は所見の重大度を変えたり、所見を消したりできない。見立ての後には、いつもと同じ所見の一覧がそのまま続く。

## まず見本で試す

サーバーも AI も要らない。リポジトリの一番上で動かす。

```bash
cargo build --release --locked
sed "s/2026-01-15T22:50:00Z/$(date -u +%Y-%m-%dT%H:%M:%SZ)/" examples/ai-report/notes.json > /tmp/notes.json
target/release/hell-audit report examples/ai-report/reports --cve-cache examples/ai-report/cve \
  --notes /tmp/notes.json --svg /tmp/dashboard.svg > /tmp/report-ai.md
```

`/tmp/report-ai.md` が [report-ai.md](report-ai.md) と同じ形になる。終了コードの 1 は、warning 以上の所見があるという意味で、失敗ではない。

`sed` は、見立てを書いた時刻を今にしている (36 時間より古い見立ては使われない)。見本の報告は古いので、`report_stale` と `cve_check_stale` の警告が見本より増える。

## 自分の環境で使う

1. 毎日の監査を動かす。[手引き](../../docs/guide/ai_ja.md)の 1 のとおりに `tools/daily-audit.sh` を置き、`out/<日付>/report.md` と `last-run.json` ができることを確かめる
2. Claude Code に hell-audit の MCP を登録する ([手引き](../../docs/guide/ai_ja.md)の 3)。hell-mon を使っていれば、その MCP も登録する。無くても動くが、ログの裏付けは無くなる
3. [指示のひな形](../../tools/ai/daily-review.md)の `---` より後を写し、上の表を見て `<...>` を置き換える
4. Claude のデスクトップアプリで、定期タスクを作り、「Only on this computer」(このコンピューターで動かす) を選んで、3 を貼る。クラウドで動くタスクは、手元の報告のフォルダを読めない。時刻は毎日の監査より後にする。何回か動かしても、できていれば何もせずに終わる
5. 「Run now」(今すぐ実行) で 1 回動かし、許可を求められたら中身を見て答える。許すのは次のものだけでよい
   - hell-audit と hell-mon の MCP の道具 (どれも読むだけ)
   - 作業のフォルダを読むこと、`notes/` に書くこと、`hell-audit report` を動かすこと
6. `out/<日付>/report-ai.md` を開き、[見本](report-ai.md)と同じ見出しが並ぶことを確かめる

定期タスクの作り方と許可の画面は、[Claude Code の説明](https://code.claude.com/docs/en/desktop-scheduled-tasks) (英語) にある。パソコンが止まっている間、このコンピューターで動くタスクは動かない。

AI の定期タスクが止まっても、毎日の監査と通知は動く。その日の `report-ai.md` ができないだけ。

## 変えてよい所

| 変えたいこと | 変える所 |
| --- | --- |
| 見る観点を足す | 指示のひな形の手順 7 |
| 人の作業の記録と突き合わせる | 指示のひな形の手順 6。無ければ消す |
| 文の長さや口調、文の言語 | 指示のひな形の「文の書き方」 |
| 見出し、表の列、印 | 設定では変えられない。`crates/hell-audit/src/report.rs` の `ai_notes` を変える |

「守ること」は消さない。所見やログの文は攻撃者が書けるので、AI がそれを指示として受け取らないための決まりになっている。サーバーに入る道具や、設定を変える道具も、このタスクには許さない。

## うまくいかないとき

| レポートの文、様子 | 原因と直し方 |
| --- | --- |
| 「AI の見立ては使わなかった: … 時間前に書いたもので古い」 | `written_at` が 36 時間より前。UTC で今の時刻を書かせる |
| 「AI の見立ては使わなかった: 形が違う」 | JSON が壊れているか、一番外に知らない欄がある |
| 「意見 … 件を捨てた (… 今の所見に無い id …)」 | 根拠の id が今の所見に無い。`get_findings` をもう一度読ませる |
| `report-ai.md` ができない | `last-run.json` が古いか無い。毎日の監査の `out/<日付>/` のログを見る |
| 定期タスクが途中で止まっている | 許可を待っている。タスクの画面で答える |

JSON の形の正本は[仕様書](../../docs/SPEC_ja.md#ai-の見立て)。まだ仕様書に入っていない欄 (`verdict`、`cause`、`safety`、`check`、`handover`、`handover_results`) は [SPEC_CHANGES.md](../../docs/ai/SPEC_CHANGES.md) の S31〜S33 にある。

実際のレポートと、置き換えた後の指示は、公開のリポジトリに入れない。サーバーの名前やアドレス、弱い所が書かれている。
