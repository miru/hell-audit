# 日々の運用

[English](operations_en.md)

毎日のレポートの読み方と、所見が出たときの扱い、報告が届かないときの調べ方をまとめる。所見の code ごとの条件は[仕様書](../SPEC_ja.md)で引ける。

## 毎日すること

```bash
# hell-mon に送らせているとき
hell-mon receive export reports
hell-audit cve --host web1 --cache ~/.local/state/hell-audit/cve reports/web1   # ホストごとに。フォルダを渡すと、報告の時刻がいちばん新しいものを照らす
hell-audit report reports --cve-cache ~/.local/state/hell-audit/cve --policy policy.toml > report.md
```

毎日自動で動かし、問題を Slack に知らせるときは [毎日の監査、通知、AI の見立て](ai_ja.md) の `tools/daily-audit.sh` を使う。

`hell-audit report` はホストごとに、いちばん新しい報告を前の報告と比べ、次を出す。

| 欄 | 中身 |
| --- | --- |
| 所見 | いちばん新しい報告の所見。重い順 |
| 新しく出た | 1 つ前の報告には無かった所見 |
| 直った | 1 つ前の報告にあって、今は無い warning 以上の所見 |
| 承認済みの問題 | 方針で理由と期限を付けて承認した所見。期限までは知らせない |
| 推移 | `/` の使用率、セキュリティ更新、lynis の点数、SSH の失敗、止めた通信、弱い所を探すリクエスト、改ざんの疑い |
| 2 台以上に出ている問題 | 同じ code が何台にも出ているもの |

所見の `id` は、ホスト、モジュール、code、対象から作るので、同じ問題なら毎回同じになる。「新しく出た」と「直った」はこれで見分ける。

## 重大度と終了コード

| 重大度 | 意味 | 目安 |
| --- | --- | --- |
| `critical` | 今の時点で危ない、または監査が成り立たない | その日のうちに見る |
| `warning` | 放っておくと問題になる、または確かめが要る | 数日のうちに見る |
| `info` | 知っておくとよい。それだけでは問題でない | レポートで目を通す |

```mermaid
flowchart LR
  A{"判定できたか"} -- "いいえ<br>(報告や方針が読めない)" --> X["終了コード 2"]
  A -- はい --> B{"warning 以上の<br>所見があるか"}
  B -- ある --> Y["終了コード 1"]
  B -- 無い --> Z["終了コード 0"]
```

cron やスクリプトから動かすときは、終了コード 2 を「問題なし」と取り違えないようにする。

## 所見が出たら

agent の所見 (`report_stale`、`module_failed` など) は、監査そのものが動いていないことを表す。ほかの所見は、自分の変更や更新で説明できるかで分ける。

```mermaid
flowchart TD
  F["所見"] --> Q1{"agent の所見か"}
  Q1 -- はい --> T["監査が動いていない<br>下の「届かないとき」へ"]
  Q1 -- いいえ --> Q2{"説明できるか"}
  Q2 -- できる --> Q3{"この先も<br>続くか"}
  Q3 -- はい --> P["方針に書く<br>allowed、required<br>acknowledged など"]
  Q3 -- "一度だけ" --> N["そのまま。次の報告で消える<br>(AIDE なら基準を作り直す)"]
  Q2 -- できない --> I["調べる<br>そのサーバーのログ<br>変更の記録"]
  I --> Q4{"侵入の<br>疑いは"}
  Q4 -- ある --> R["サーバーの報告を信用せずに<br>外から調べる"]
  Q4 -- 無い --> FIX["直す (更新、設定)"]
```

報告はサーバー自身が書くので、root を取られたサーバーは報告をごまかせる。侵入を疑うときは、そのサーバーの報告だけで「問題なし」と判断しない。

### よく出る所見

| 所見 | まずすること |
| --- | --- |
| `report_stale`、`report_missing` | 下の「報告が届かないとき」 |
| `module_failed`、`collection_error` | 理由を読む。root で動いていない、コマンドが時間切れ、など |
| `module_skipped` | 道具が入っていないだけなら問題ない。入れたはずなら確かめる |
| `module_disappeared` | 前は使っていたモジュールが使えなくなったか、サーバーの設定で切られた。設定や道具が消えていないか、自分で切ったか |
| `module_disabled` | 自分で切ったなら問題ない。warning なら、方針で必ず使うと決めたモジュールがサーバーで切られている。だれが `/etc/hell-audit/agent.toml` を変えたかを調べる |
| `evaluation_failed` | 方針の綴り、または agent と hell-audit の版の違い。両方を同じ版にそろえる |
| `security_updates_pending` | 同じセキュリティ更新が 3 回続けて残っている。更新を当てる |
| `cve_update_pending`、`cve_exploited` | 直った版を入れる。外から届く部品かを方針の `internet` で教える |
| `cve_check_stale`、`cve_watch_stale` | 毎日の流れか、短い間隔の照合 (`tools/cve-watch.sh`) が止まっている。launchd か systemd の記録を見る |
| `cve_packages_stale` | サーバーからパッケージの一覧が届いていない。サーバーで `systemctl status hell-audit-packages.timer hell-audit-send-packages`、受け口で `hell-mon receive list` |
| `firewall_inactive` | ファイアウォールが止まっている。意図したものか確かめる |
| `config_change_without_audit` | 設定が変わったのに監査の記録が無い。誰が変えたか確かめる |
| `aide_changed` などの aide の所見 | 下の「AIDE の差分が出たとき」 |

### 所見を承認する

直さないと決めた所見は、方針の `[[hosts.<名前>.acknowledged]]` に理由と期限を付けて書く。期限までは通知せず、過ぎるとまた出る ([方針の書き方](policy_ja.md#分かっている所見を承認する))。

### CVE を承認する

影響が無いと確かめた CVE は、方針の `acknowledged` に理由と期限を付けて書く。info の `cve_acknowledged` に変わり、期限を過ぎるとまた出る ([方針の書き方](policy_ja.md#影響が無いと確かめた-cve-を承認する))。

## 古いファイルの片付け

`tools/daily-audit.sh` は毎回、120 日より古いものを `hell-audit prune` で消す。手で動かすときは次のとおり。渡したフォルダだけを見る。

```bash
hell-audit prune --reports reports --out out --cve-cache ~/.local/state/hell-audit/cve   # --days で日数を変える (30 以上)
```

| 消すもの | 古さの決め方 | 古くても残すもの |
| --- | --- | --- |
| `reports/<ホスト>/*.json` | ファイルの更新時刻 | ホストごとに新しい 8 件。止まったホストの最後の報告は消えない |
| `out/<年-月-日>/` (通知の要約、レポート、AI の見立てを入れたレポート) | フォルダの名前の日付 | 新しい 8 日分 |
| `cve/` の脆弱性の記録と、ホストごとの前の結果 | 最後に照合で使った日 | 使っているもの |

ほかの名前のファイルと、リンクの先には触れない。hell-mon に届いた報告は、hell-mon の設定 (`[receive]` の `retention_days`、既定は 90 日) で消える。

## AIDE の差分が出たとき

自分の変更やパッケージの更新でも差分が出る。サーバーで差分を見て、説明できるものだけなら、理由を付けて新しい基準にする。

```bash
sudo /usr/local/sbin/hell-audit-aide-accept --check   # 差分を見るだけ
sudo /usr/local/sbin/hell-audit-aide-accept           # 理由を書いて基準を作り直す
```

```mermaid
sequenceDiagram
  actor P as 人
  participant A as hell-audit-aide-accept
  participant D as 基準と記録<br>/var/lib/hell-audit/aide
  P->>A: 実行
  A->>D: 今の基準と比べる
  A-->>P: 差分、読めなかったもの、比べられなかったもの
  alt 説明できる
    P->>A: 理由を書く
    A->>D: 新しい基準と、理由の記録
  else 説明できない
    P->>A: 空のまま Enter
    Note over A,D: 基準は変えない。調べる
  end
```

- 「読めなかったものがある」と出たら、そのまま基準にしない。そのファイルの改ざんに気付けなくなる
- 「今の基準には、理由の記録が無い」と出たら、誰かが基準を置き換えたかもしれない
- 30 分で終わらないときは、大きなファイルを `hellaudit_aide_excludes` に足す

基準も記録もサーバーの中にあるので、root を取った相手には書き換えられる。

## 報告が届かないとき

```mermaid
flowchart TD
  S["report_stale<br>report_missing"] --> A{"タイマーは動いているか"}
  A -- いいえ --> A1["role を入れ直す"]
  A -- はい --> B{"集め終わっているか"}
  B -- いいえ --> B1["collect のログを読む"]
  B -- はい --> C{"送れているか"}
  C -- "401" --> C1["トークン"]
  C -- "422" --> C3["時計のずれ、版の違い"]
  C -- "413、507" --> C4["大きさ、容量"]
  C -- "つながらない" --> C2["アドレス、証明書"]
  C -- はい --> D{"受け口に届いているか"}
  D -- はい --> D1["export を忘れていないか"]
```

| 確かめること | コマンド、見るもの |
| --- | --- |
| タイマー | `systemctl list-timers hell-audit-collect.timer` (サーバー) |
| 集める、送るのログ | `journalctl -u hell-audit-collect -u hell-audit-send --since -2d` (サーバー) |
| 報告のファイル | `sudo ls -l /var/lib/hell-audit/` (サーバー) |
| 受け口に届いたか | `hell-mon receive list` (受け口) |
| 401 | `hell-mon receive add` をやり直し、トークンを入れ直す |
| 422 | サーバーの時計が 10 分より進んでいないか。agent と受け口の版 |
| 413、507 | 報告が大きすぎる、受け口の容量の上限 |
| つながらない | `hellaudit_receive_url`、受け口の証明書 (`hellaudit_receive_ca_src`) |

HTTP の番号は `journalctl -u hell-audit-send` に「受け取られなかった: HTTP 401」のように出る。

送り直しは 20 時間のうちに 12 回まで。あきらめた後は、次の日に集め終わるまで送らない。すぐ送り直すときは、サーバーで次を動かす。

```bash
sudo systemctl reset-failed hell-audit-send
sudo systemctl start hell-audit-send
```

受け口が混んでいるとき (HTTP 429) は、30 分後の送り直しで通るので、何もしなくてよい。

## 分かっている限界

- 「この 24 時間」を見るモジュール (logins、blocks、nginx、modsecurity、auditd、kernel) は、集める間隔が 24 時間より空くと、その間の出来事を見落とす
- 報告はサーバー自身が書く。root を取った相手はごまかせる
